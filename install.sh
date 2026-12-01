#!/usr/bin/env bash
set -euo pipefail

PYTHON_IMAGE='python:3.12.12-slim-bookworm@sha256:593bd06efe90efa80dc4eee3948be7c0fde4134606dd40d8dd8dbcade98e669c'
POSTGRES_IMAGE='postgres:16.11-alpine@sha256:4327b9fd295502f326f44153a1045a7170ddbfffed1c3829798328556cfd09e2'
CADDY_IMAGE='caddy:2.10.2-alpine@sha256:4c6e91c6ed0e2fa03efd5b44747b625fec79bc9cd06ac5235a779726618e530d'

root="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
home="${CHOSENBBH_HOME:-$HOME/.chosenbbh}"
domain="${CHOSENBBH_DOMAIN:-}"
email="${CHOSENBBH_OWNER_EMAIL:-}"
http_port="${CHOSENBBH_HTTP_PORT:-80}"
https_port="${CHOSENBBH_HTTPS_PORT:-443}"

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
if [[ ! "$http_port" =~ ^[0-9]+$ || ! "$https_port" =~ ^[0-9]+$ ]] \
    || (( 10#$http_port < 1 || 10#$http_port > 65535 \
          || 10#$https_port < 1 || 10#$https_port > 65535 \
          || 10#$http_port == 10#$https_port )); then
  echo "HTTP and HTTPS ports must be different values between 1 and 65535" >&2
  exit 2
fi
command -v docker >/dev/null || { echo "Docker is required" >&2; exit 1; }
command -v base64 >/dev/null || { echo "The base64 utility is required" >&2; exit 1; }
docker compose version >/dev/null || { echo "Docker Compose is required" >&2; exit 1; }
docker info >/dev/null || { echo "The Docker service is not running" >&2; exit 1; }

private="$home/private"
research="$home/research"
compose_env="$home/compose.env"
app_env="$private/application.env"
postgres_password_file="$private/postgres_password"
owner_password_file="$private/owner_password"
complete="$home/installation.complete"
compose_file="$root/deployment/compose.standalone.yml"

umask 077
mkdir -p "$private" "$research"

compose() {
  docker compose --project-name chosenbbh --env-file "$compose_env" -f "$compose_file" "$@"
}

new_mfa_key() {
  dd if=/dev/urandom bs=32 count=1 2>/dev/null \
    | base64 | tr -d '\r\n' | tr '/+' '_-'
}

ensure_mfa_config() {
  [[ -f "$app_env" && ! -L "$app_env" ]] || {
    echo "The private application configuration is missing or unsafe" >&2
    exit 1
  }
  local temporary line require_written=false key_present=false mfa_key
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
  chmod 600 "$temporary"
  mv -f -- "$temporary" "$app_env"
}

if [[ -f "$complete" ]]; then
  ensure_mfa_config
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
printf '%s\n' "$postgres_password" > "$postgres_password_file"
printf '%s\n' "$owner_password" > "$owner_password_file"
unset owner_password owner_password_confirmation

cat > "$app_env" <<EOF
CHOSENBBH_ENV=production
CHOSENBBH_REQUIRE_MFA=true
CHOSENBBH_MFA_ENCRYPTION_KEY=$mfa_key
CHOSENBBH_DATABASE_HOST=database
CHOSENBBH_DATABASE_PORT=5432
CHOSENBBH_DATABASE_USER=chosenbbh
CHOSENBBH_DATABASE_NAME=chosenbbh
CHOSENBBH_DATABASE_PASSWORD_FILE=/run/secrets/postgres_password
EOF
unset mfa_key

cat > "$compose_env" <<EOF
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
compose up -d database
compose --profile setup run --rm bootstrap
compose up -d api research-worker owned-web-probe-worker owned-web-recheck-worker source-security-worker source-security-recheck-worker scheduler caddy
touch "$complete"
cleanup_owner_password
trap - EXIT

echo
echo "ChosenBBH is running at https://$domain/app"
echo "Sign in with $email and the owner password you just created."
