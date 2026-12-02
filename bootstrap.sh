#!/usr/bin/env bash
set -euo pipefail

repository="${CHOSENBBH_REPOSITORY_URL:-https://github.com/Chosenbrain-BBH/chosenbbh.git}"
ref="${CHOSENBBH_REPOSITORY_REF:-}"
source_root="${CHOSENBBH_SOURCE_ROOT:-$HOME/.local/share/chosenbbh}"
runtime_home="${CHOSENBBH_HOME:-$HOME/.chosenbbh}"
domain=""
email=""

usage() {
  cat <<'EOF'
Install ChosenBBH from its public repository.

Usage:
  bootstrap.sh --domain chosenbbh.example.com --email owner@example.com --ref COMMIT

Options:
  --domain NAME       DNS name already pointing at this server
  --email ADDRESS     First owner account email
  --home PATH         Persistent private data directory (default: ~/.chosenbbh)
  --source-root PATH  Release source directory (default: ~/.local/share/chosenbbh)
  --repository URL    Alternate Git repository
  --ref COMMIT        Required immutable 40-character Git commit
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --domain) domain="${2:-}"; shift 2 ;;
    --email) email="${2:-}"; shift 2 ;;
    --home) runtime_home="${2:-}"; shift 2 ;;
    --source-root) source_root="${2:-}"; shift 2 ;;
    --repository) repository="${2:-}"; shift 2 ;;
    --ref) ref="${2:-}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

if [[ ! "$domain" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$ || "$domain" != *.* ]]; then
  echo "--domain must be a DNS name already pointing at this server" >&2
  exit 2
fi
if [[ ! "$email" =~ ^[^[:space:]@]+@[^[:space:]@]+\.[^[:space:]@]+$ ]]; then
  echo "--email must be the first owner's valid email address" >&2
  exit 2
fi
for path in "$source_root" "$runtime_home"; do
  if [[ ! "$path" = /* || "$path" == "/" ]]; then
    echo "Installation paths must be specific absolute directories" >&2
    exit 2
  fi
  if [[ -L "$path" ]]; then
    echo "Installation paths must not be symbolic links" >&2
    exit 2
  fi
done
if [[ -z "$repository" || "$repository" == -* || "$repository" =~ [[:space:]] ]]; then
  echo "--repository must be a nonempty Git URL without whitespace" >&2
  exit 2
fi
if [[ ! "$ref" =~ ^[0-9a-f]{40}$ ]]; then
  echo "--ref must be the immutable 40-character release commit" >&2
  exit 2
fi

command -v git >/dev/null || { echo "Git is required" >&2; exit 1; }
command -v docker >/dev/null || { echo "Docker is required" >&2; exit 1; }
docker compose version >/dev/null || { echo "Docker Compose is required" >&2; exit 1; }
docker info >/dev/null || { echo "The Docker service is not running" >&2; exit 1; }

umask 077
mkdir -p "$source_root/releases"

secure_directory() {
  local path="$1" owner mode details
  if details="$(stat -c '%u %a' "$path" 2>/dev/null)"; then
    read -r owner mode <<<"$details"
  elif details="$(stat -f '%u %Lp' "$path" 2>/dev/null)"; then
    read -r owner mode <<<"$details"
  else
    echo "Cannot verify installation directory ownership: $path" >&2
    exit 1
  fi
  if [[ "$owner" != "$(id -u)" ]] || (( (8#$mode & 0022) != 0 )); then
    echo "Installation directory must be owned by the current user and not group/world writable: $path" >&2
    exit 1
  fi
}

secure_directory "$source_root"
secure_directory "$source_root/releases"
temporary="$source_root/releases/.incoming-$$"
cleanup() { rm -rf -- "$temporary"; }
trap cleanup EXIT

git init -q "$temporary"
git -C "$temporary" remote add origin "$repository"
git -C "$temporary" fetch -q --depth 1 origin "$ref"
git -C "$temporary" checkout -q --detach FETCH_HEAD
commit="$(git -C "$temporary" rev-parse --verify HEAD)"
if [[ "$commit" != "$ref" ]]; then
  echo "Fetched source does not match the requested release commit" >&2
  exit 1
fi
release="$source_root/releases/$commit"
if [[ -e "$release" || -L "$release" ]]; then
  if [[ -L "$release" || ! -d "$release" ]]; then
    echo "Existing release path is not a replaceable directory: $release" >&2
    exit 1
  fi
  previous="$source_root/releases/.replaced-$commit-$$"
  mv -- "$release" "$previous"
  if ! mv -- "$temporary" "$release"; then
    mv -- "$previous" "$release"
    exit 1
  fi
  rm -rf -- "$previous"
else
  mv -- "$temporary" "$release"
fi
trap - EXIT
rm -rf -- "$temporary"

if [[ ! -x "$release/install.sh" ]]; then
  echo "The selected source does not contain an executable ChosenBBH installer" >&2
  exit 1
fi

ln -sfn "$release" "$source_root/current"
CHOSENBBH_HOME="$runtime_home" CHOSENBBH_VERIFIED_RELEASE_COMMIT="$commit" \
  "$release/install.sh" \
  --domain "$domain" --email "$email" --home "$runtime_home"

echo "Installed source: $release"
echo "Current source link: $source_root/current"
