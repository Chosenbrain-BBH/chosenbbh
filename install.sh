#!/usr/bin/env bash
set -euo pipefail

PYTHON_IMAGE='python:3.12.12-slim-bookworm@sha256:593bd06efe90efa80dc4eee3948be7c0fde4134606dd40d8dd8dbcade98e669c'
POSTGRES_IMAGE='postgres:16.11-alpine@sha256:4327b9fd295502f326f44153a1045a7170ddbfffed1c3829798328556cfd09e2'
CADDY_IMAGE='caddy:2.10.2-alpine@sha256:4c6e91c6ed0e2fa03efd5b44747b625fec79bc9cd06ac5235a779726618e530d'

root="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
home="${CHOSENBBH_HOME:-$HOME/.chosenbbh}"
domain="${CHOSENBBH_DOMAIN:-}"
email="${CHOSENBBH_OWNER_EMAIL:-}"
http_port="${CHOSENBBH_HTTP_PORT:-80}"
https_port="${CHOSENBBH_HTTPS_PORT:-443}"
verified_release_commit="${CHOSENBBH_VERIFIED_RELEASE_COMMIT:-}"

usage() {
  echo "Usage: ./install.sh --domain chosenbbh.example.com --email owner@example.com [--home /absolute/path]"
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --domain) domain="${2:-}"; shift 2 ;;
    --email) email="${2:-}"; shift 2 ;;
    --home) home="${2:-}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

if [[ ! "$home" = /* || "$home" == "/" ]]; then
  echo "--home must be a specific absolute directory" >&2
  exit 2
fi
if [[ ! "$domain" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$ || "$domain" != *.* ]]; then
  echo "--domain must be a DNS name already pointing at this server" >&2
  exit 2
fi
if [[ ! "$email" =~ ^[^[:space:]@]+@[^[:space:]@]+\.[^[:space:]@]+$ ]]; then
  echo "--email must be the first owner's valid email address" >&2
  exit 2
fi
if [[ ! "$verified_release_commit" =~ ^[0-9a-f]{40}$ ]]; then
  echo "Run the verified bootstrap command with an immutable release commit" >&2
  exit 2
fi
command -v git >/dev/null || { echo "Git is required" >&2; exit 1; }
installed_commit="$(git -C "$root" rev-parse --verify HEAD 2>/dev/null || true)"
if [[ "$installed_commit" != "$verified_release_commit" ]]; then
  echo "Installer source does not match the verified release commit" >&2
  exit 1
fi
if [[ ! "$http_port" =~ ^[0-9]+$ || ! "$https_port" =~ ^[0-9]+$ ]] \
    || (( 10#$http_port < 1 || 10#$http_port > 65535 \
          || 10#$https_port < 1 || 10#$https_port > 65535 \
          || 10#$http_port == 10#$https_port )); then
  echo "HTTP and HTTPS ports must be different values between 1 and 65535" >&2
  exit 2
fi
command -v docker >/dev/null || { echo "Docker is required" >&2; exit 1; }
command -v base64 >/dev/null || { echo "The base64 utility is required" >&2; exit 1; }
command -v id >/dev/null || { echo "The id utility is required" >&2; exit 1; }
command -v mktemp >/dev/null || { echo "The mktemp utility is required" >&2; exit 1; }
command -v stat >/dev/null || { echo "The stat utility is required" >&2; exit 1; }
docker compose version >/dev/null || { echo "Docker Compose is required" >&2; exit 1; }
docker info >/dev/null || { echo "The Docker service is not running" >&2; exit 1; }

current_uid="$(id -u)"
home_existed=false

require_normal_absolute_path() {
  local path="$1"
  if [[ "$path" == *//* || "$path" == *'/./'* || "$path" == */. \
        || "$path" == *'/../'* || "$path" == */.. ]]; then
    echo "Installation paths must not contain ambiguous components: $path" >&2
    exit 1
  fi
}

path_has_no_symlink_components() {
  local absolute="$1" candidate="/" part
  local -a components
  IFS='/' read -r -a components <<< "${absolute#/}"
  for part in "${components[@]}"; do
    [[ -n "$part" ]] || continue
    candidate="${candidate%/}/$part"
    [[ ! -L "$candidate" ]] || return 1
  done
}

secure_path_ancestors() {
  local absolute="$1" candidate="/" part owner mode
  local -a components
  IFS='/' read -r -a components <<< "${absolute#/}"
  for part in "${components[@]}"; do
    [[ -n "$part" ]] || continue
    candidate="${candidate%/}/$part"
    [[ -e "$candidate" || -L "$candidate" ]] || continue
    [[ -d "$candidate" && ! -L "$candidate" ]] || {
      echo "Installation path has an unsafe ancestor: $candidate" >&2
      exit 1
    }
    owner="$(stat -c '%u' -- "$candidate")"
    mode="$(stat -c '%a' -- "$candidate")"
    if [[ "$owner" != "$current_uid" && "$owner" != "0" ]] \
        || (( (8#$mode & 0022) != 0 )); then
      echo "Installation path ancestors must be trusted and not group/world writable: $candidate" >&2
      exit 1
    fi
  done
}

secure_directory() {
  local path="$1" owner
  if [[ -e "$path" || -L "$path" ]]; then
    [[ -d "$path" && ! -L "$path" ]] || {
      echo "Unsafe installation directory: $path" >&2
      exit 1
    }
  else
    mkdir -m 700 -- "$path"
  fi
  path_has_no_symlink_components "$path" || {
    echo "Installation paths cannot contain symbolic links: $path" >&2
    exit 1
  }
  owner="$(stat -c '%u' -- "$path")"
  [[ "$owner" == "$current_uid" ]] || {
    echo "Installation directory is owned by another account: $path" >&2
    exit 1
  }
  chmod 700 "$path"
}

require_safe_file_or_missing() {
  local path="$1" alternate_owner="${2:-}" owner links
  if [[ -e "$path" || -L "$path" ]]; then
    [[ -f "$path" && ! -L "$path" ]] || {
      echo "Unsafe installation file: $path" >&2
      exit 1
    }
    owner="$(stat -c '%u' -- "$path")"
    links="$(stat -c '%h' -- "$path")"
    [[ ( "$owner" == "$current_uid" || ( -n "$alternate_owner" && "$owner" == "$alternate_owner" ) ) \
          && "$links" == "1" ]] || {
      echo "Installation file has unsafe ownership or links: $path" >&2
      exit 1
    }
  fi
}

atomic_private_write() {
  local target="$1" directory temporary
  directory="$(dirname -- "$target")"
  temporary="$(mktemp "$directory/.chosenbbh-write.XXXXXX")"
  if ! cat > "$temporary"; then
    rm -f -- "$temporary"
    return 1
  fi
  chmod 600 "$temporary"
  mv -f -- "$temporary" "$target"
}

require_normal_absolute_path "$root"
require_normal_absolute_path "$home"
secure_path_ancestors "$root"
secure_path_ancestors "$home"
if [[ -e "$home" || -L "$home" ]]; then
  home_existed=true
else
  parent="$(dirname -- "$home")"
  [[ -d "$parent" && ! -L "$parent" ]] || {
    echo "The parent of --home must be an existing real directory" >&2
    exit 1
  }
  path_has_no_symlink_components "$parent" || {
    echo "Installation paths cannot contain symbolic links: $parent" >&2
    exit 1
  }
fi
secure_directory "$home"

private="$home/private"
research="$home/research"
compose_env="$home/compose.env"
app_env="$private/application.env"
postgres_password_file="$private/postgres_password"
owner_password_file="$private/owner_password"
complete="$home/installation.complete"
compose_file="$root/deployment/compose.standalone.yml"

umask 077
if [[ "$home_existed" == true && ! -e "$complete" && ! -L "$complete" ]]; then
  shopt -s nullglob dotglob
  existing_entries=("$home"/*)
  shopt -u nullglob dotglob
  if (( ${#existing_entries[@]} > 0 )); then
    echo "Refusing a pre-populated --home without a valid ChosenBBH installation marker" >&2
    exit 1
  fi
fi

require_safe_file_or_missing "$complete"
secure_directory "$private"
secure_directory "$research"
# The parent runtime directory remains 0700. The direct read-only container
# mount still needs to traverse and list this managed import directory.
chmod 755 "$research"
for private_file in "$compose_env" "$app_env"; do
  require_safe_file_or_missing "$private_file"
done
require_safe_file_or_missing "$postgres_password_file" 10001
require_safe_file_or_missing "$owner_password_file" 10001

compose() {
  docker compose --project-name chosenbbh --env-file "$compose_env" -f "$compose_file" "$@"
}

new_mfa_key() {
  dd if=/dev/urandom bs=32 count=1 2>/dev/null \
    | base64 | tr -d '\r\n' | tr '/+' '_-'
}

ensure_security_config() {
  [[ -f "$app_env" && ! -L "$app_env" ]] || {
    echo "The private application configuration is missing or unsafe" >&2
    exit 1
  }
  local temporary line require_written=false key_present=false \
    manifest_key_present=false mfa_key source_manifest_key
  temporary="$(mktemp "$private/.application.env.XXXXXX")"
  while IFS= read -r line || [[ -n "$line" ]]; do
    case "$line" in
      CHOSENBBH_REQUIRE_MFA=*)
        if [[ "$require_written" == false ]]; then
          printf '%s\n' 'CHOSENBBH_REQUIRE_MFA=true' >> "$temporary"
          require_written=true
        fi
        ;;
      CHOSENBBH_MFA_ENCRYPTION_KEY=*|CHOSENBBH_MFA_ENCRYPTION_KEYS=*)
        printf '%s\n' "$line" >> "$temporary"
        key_present=true
        ;;
      CHOSENBBH_SOURCE_MANIFEST_KEY=*)
        source_manifest_key="${line#*=}"
        if [[ "$manifest_key_present" == false \
              && ${#source_manifest_key} -ge 32 ]]; then
          printf '%s\n' "$line" >> "$temporary"
          manifest_key_present=true
        fi
        ;;
      *) printf '%s\n' "$line" >> "$temporary" ;;
    esac
  done < "$app_env"
  if [[ "$require_written" == false ]]; then
    printf '%s\n' 'CHOSENBBH_REQUIRE_MFA=true' >> "$temporary"
  fi
  if [[ "$key_present" == false ]]; then
    mfa_key="$(new_mfa_key)"
    printf 'CHOSENBBH_MFA_ENCRYPTION_KEY=%s\n' "$mfa_key" >> "$temporary"
    unset mfa_key
  fi
  if [[ "$manifest_key_present" == false ]]; then
    source_manifest_key="$(new_mfa_key)"
    printf 'CHOSENBBH_SOURCE_MANIFEST_KEY=%s\n' "$source_manifest_key" >> "$temporary"
    unset source_manifest_key
  fi
  chmod 600 "$temporary"
  mv -f -- "$temporary" "$app_env"
}

if [[ -f "$complete" ]]; then
  ensure_security_config
  # Upgrade the persistent schema with the newly built release before any
  # long-running service starts and enforces require_current(). The one-off
  # container uses the same private database secret and isolated network as the
  # API, and the additive migration is safe to repeat after an interrupted run.
  compose build api
  compose up -d database
  compose run --rm api python -m chosenbbh.standalone_migrate
  compose up -d --build database api research-worker owned-web-probe-worker owned-web-recheck-worker source-security-worker source-security-recheck-worker scheduler caddy
  echo "ChosenBBH is running at https://$domain/app"
  exit 0
fi

read -r -s -p "Create the ChosenBBH owner password: " owner_password
echo
read -r -s -p "Confirm the owner password: " owner_password_confirmation
echo
if [[ "$owner_password" != "$owner_password_confirmation" || ${#owner_password} -lt 12 || ${#owner_password} -gt 256 ]]; then
  echo "Passwords must match and contain 12 to 256 characters" >&2
  exit 2
fi

postgres_password="$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')"
mfa_key="$(new_mfa_key)"
source_manifest_key="$(new_mfa_key)"
printf '%s\n' "$postgres_password" | atomic_private_write "$postgres_password_file"
printf '%s\n' "$owner_password" | atomic_private_write "$owner_password_file"
unset owner_password owner_password_confirmation

atomic_private_write "$app_env" <<EOF
CHOSENBBH_ENV=production
CHOSENBBH_REQUIRE_MFA=true
CHOSENBBH_MFA_ENCRYPTION_KEY=$mfa_key
CHOSENBBH_SOURCE_MANIFEST_KEY=$source_manifest_key
CHOSENBBH_DATABASE_HOST=database
CHOSENBBH_DATABASE_PORT=5432
CHOSENBBH_DATABASE_USER=chosenbbh
CHOSENBBH_DATABASE_NAME=chosenbbh
CHOSENBBH_DATABASE_PASSWORD_FILE=/run/secrets/postgres_password
EOF
unset mfa_key source_manifest_key

atomic_private_write "$compose_env" <<EOF
CHOSENBBH_HOME=$home
CHOSENBBH_DOMAIN=$domain
CHOSENBBH_HTTP_PORT=$http_port
CHOSENBBH_HTTPS_PORT=$https_port
CHOSENBBH_OWNER_EMAIL=$email
CHOSENBBH_PRIVATE_ENV_FILE=$app_env
CHOSENBBH_POSTGRES_PASSWORD_FILE=$postgres_password_file
CHOSENBBH_OWNER_PASSWORD_FILE=$owner_password_file
CHOSENBBH_RESEARCH_ROOT=$research
CHOSENBBH_BASE_IMAGE=$PYTHON_IMAGE
CHOSENBBH_POSTGRES_IMAGE=$POSTGRES_IMAGE
CHOSENBBH_CADDY_IMAGE=$CADDY_IMAGE
EOF

cleanup_owner_password() {
  rm -f -- "$owner_password_file"
}
trap cleanup_owner_password EXIT

compose build api

prepare_container_secret() {
  local path="$1" details
  chmod 400 "$path"
  docker run --rm --read-only --network none \
    --cap-drop ALL --cap-add CHOWN \
    --security-opt no-new-privileges:true \
    --user 0:0 \
    --mount "type=bind,source=$path,target=/run/chosenbbh-secret" \
    --entrypoint /usr/bin/chown \
    chosenbbh-local:latest 10001:10001 /run/chosenbbh-secret
  details="$(stat -c '%u %g %a' -- "$path")"
  [[ "$details" == "10001 10001 400" ]] || {
    echo "Could not prepare a container-readable private secret" >&2
    exit 1
  }
}

prepare_container_secret "$postgres_password_file"
prepare_container_secret "$owner_password_file"
compose up -d database
compose --profile setup run --rm bootstrap
compose up -d api research-worker owned-web-probe-worker owned-web-recheck-worker source-security-worker source-security-recheck-worker scheduler caddy
printf '%s\n' 'complete' | atomic_private_write "$complete"
cleanup_owner_password
trap - EXIT

echo
echo "ChosenBBH is running at https://$domain/app"
echo "Sign in with $email and the owner password you just created."
