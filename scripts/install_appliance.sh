#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C

SOURCE_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
COLLECTOR_DIR=/etc/kiwidefender
APPLIANCE_DIR=/etc/kiwidefender-appliance
BIN_DIR=/usr/local/bin
UNIT_DIR=/etc/systemd/system
SYSTEMD_DIR=/run/systemd/system

die() { printf 'Installation failed: %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<'EOF'
Install the collector and scanner on a Linux systemd host from local binaries.

Usage: sudo bash scripts/install_appliance.sh \
  --index-url https://index.example:4330 --token-file ./edge-01.token \
  --environment production --region brisbane [--ca-file ./index-ca.crt] [--dry-run]

Both --option=value and --option value are accepted.
The appliance token must already be provisioned and stored in a private file.
Omit --ca-file to use system certificate trust. HTTP is allowed only on loopback.
--dry-run validates and previews installation without changing files or services.
Repeat the command to upgrade; existing collector credentials and state are kept.
Requires Bash, coreutils, OpenSSL, systemd and useradd. No Python is required.
EOF
}

read_token() {
  local path=$1 metadata mode links size
  [[ -f $path && ! -L $path && -r $path ]] || die "expected a private regular token file: $path"
  metadata=$(stat -c '%a %h %s' -- "$path")
  read -r mode links size <<< "$metadata"
  (( (8#$mode & 077) == 0 && links == 1 && size <= 257 )) || die "unsafe token permissions, links or size: $path"
  # Read through EOF, retaining newlines; the byte count also rejects embedded NULs.
  token_value=''
  IFS= read -r -d '' token_value < "$path" || true
  (( ${#token_value} == size )) || die "invalid token bytes: $path"
  token_value=${token_value%$'\n'}
  token_value=${token_value%$'\r'}
  [[ $token_value =~ ^[!-~]{32,256}$ ]] || die "token must contain 32..256 non-space ASCII characters: $path"
}

write_file() {
  local destination=$1 mode=$2 owner=${3:-root:root}
  # Replace the inode so running binaries and credentials are never truncated.
  pending=$(mktemp "$(dirname -- "$destination")/.install-XXXXXX")
  cat > "$pending"
  chown "$owner" "$pending"
  chmod "$mode" "$pending"
  sync -f "$pending"
  mv -fT -- "$pending" "$destination"
  pending=''
}

main() {
  local index_url='' token_file='' environment='' region='' ca_file='' dry_run=false
  local host port scheme octet binary name path directory account_uid account_gid group_entry
  local token_value appliance_token binaries line config ca_path='' pending=''
  local origin_pattern='^(https?)://([A-Za-z0-9.-]+|\[[0-9A-Fa-f:]+\])(:([0-9]{1,5}))?/?$'
  while (( $# )); do
    case $1 in --*=*) set -- "${1%%=*}" "${1#*=}" "${@:2}" ;; esac
    case $1 in
      --index-url|--token-file|--environment|--region|--ca-file)
        (( $# >= 2 )) && [[ -n $2 ]] || die "missing value for $1"
        case $1 in
          --index-url) index_url=$2 ;; --token-file) token_file=$2 ;;
          --environment) environment=$2 ;; --region) region=$2 ;; --ca-file) ca_file=$2 ;;
        esac
        shift 2 ;;
      --dry-run) dry_run=true; shift ;;
      -h|--help) usage; return ;;
      *) die "unknown option: $1" ;;
    esac
  done
  [[ -n $index_url && -n $token_file && -n $environment && -n $region ]] || die "index-url, token-file, environment and region are required (see --help)"
  [[ $index_url =~ $origin_pattern ]] || die "index-url must be an HTTPS origin (HTTP only for a literal loopback IP)"
  scheme=${BASH_REMATCH[1]} host=${BASH_REMATCH[2]} port=${BASH_REMATCH[4]}
  [[ -z $port ]] || (( 10#$port >= 1 && 10#$port <= 65535 )) || die "invalid index port"
  if [[ $scheme == http && $host != '[::1]' && $host != '[0:0:0:0:0:0:0:1]' ]]; then
    [[ $host =~ ^127\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]] || die "remote ingestion requires HTTPS"
    for octet in "${BASH_REMATCH[@]:1}"; do
      [[ $octet == 0 || $octet != 0* ]] && (( 10#$octet <= 255 )) || die "invalid loopback IP"
    done
  fi
  for name in "$environment" "$region"; do
    [[ $name =~ ^[A-Za-z0-9_.-]{1,128}$ ]] || die "environment and region require 1..128 letters, digits, dots, underscores or hyphens"
  done
  [[ $(uname -s) == Linux && -d $SYSTEMD_DIR ]] || die "a running Linux systemd host is required"
  for name in openssl stat timeout systemctl getent id chown chmod sync mv mktemp cat; do
    command -v "$name" >/dev/null || die "required command not found: $name"
  done
  [[ $dry_run == true || $(id -u) == 0 ]] || die "run with sudo to install, or use --dry-run"
  read_token "$token_file"
  appliance_token=$token_value
  if [[ -n $ca_file ]]; then
    openssl x509 -in "$ca_file" -noout >/dev/null 2>&1 || die "invalid CA certificate: $ca_file"
    ca_path=$APPLIANCE_DIR/index-ca.crt
  fi
  binaries=$SOURCE_DIR
  [[ -f $binaries/kiwidefender ]] || binaries=$SOURCE_DIR/bin
  for name in kiwidefender kiwidefender-scan; do
    binary=$binaries/$name
    [[ -f $binary && -x $binary ]] || die "missing executable $binary; run make build or extract a verified release for this architecture"
    timeout 10 "$binary" --version >/dev/null
  done
  for name in kiwidefender kiwidefender-appliance; do
    [[ -r $SOURCE_DIR/deploy/$name.service ]] || die "missing service template: $name"
  done
  [[ -r $SOURCE_DIR/deploy/appliance.environment.example ]] || die "missing appliance environment template"
  for directory in "$COLLECTOR_DIR" "$APPLIANCE_DIR" "$BIN_DIR" "$UNIT_DIR"; do
    [[ ! -L $directory && ( ! -e $directory || -d $directory ) ]] || die "expected a directory, not a link: $directory"
  done
  for path in "$COLLECTOR_DIR/token" "$APPLIANCE_DIR/token" "$APPLIANCE_DIR/environment" "$APPLIANCE_DIR/index-ca.crt" \
      "$BIN_DIR/kiwidefender" "$BIN_DIR/kiwidefender-scan" "$UNIT_DIR/kiwidefender.service" "$UNIT_DIR/kiwidefender-appliance.service"; do
    [[ ! -L $path && ( ! -e $path || -f $path ) ]] || die "expected a regular file, not a link: $path"
  done
  if [[ -e $APPLIANCE_DIR/token ]]; then
    read_token "$APPLIANCE_DIR/token"
    [[ $token_value == "$appliance_token" ]] || die "installed appliance token differs; use the documented rotation procedure"
  fi
  if [[ -e $COLLECTOR_DIR/token ]]; then read_token "$COLLECTOR_DIR/token"; fi
  if [[ $dry_run == true ]]; then
    printf 'Would install collector + scanner from %s, configure %s, and enable/restart both services.\n' "$binaries" "$APPLIANCE_DIR"
    printf 'Index: %s; environment=%s; region=%s; Docker disabled.\n' "$index_url" "$environment" "$region"
    return
  fi

  trap 'if [[ -n ${pending:-} ]]; then rm -f -- "$pending"; fi' EXIT
  if ! id -u kiwidefender >/dev/null 2>&1; then
    command -v useradd >/dev/null || die "useradd is required to create the service account"
    path=$(command -v nologin) || die "nologin is required to create the service account"
    useradd --system --user-group --no-create-home --shell "$path" kiwidefender
  fi
  account_uid=$(id -u kiwidefender)
  account_gid=$(id -g kiwidefender)
  group_entry=$(getent group kiwidefender) || die "kiwidefender group is required"
  [[ $account_uid != 0 && $account_gid != 0 && $group_entry == kiwidefender:*:"$account_gid":* ]] || die "kiwidefender must be a dedicated non-root service account"
  for directory in "$COLLECTOR_DIR" "$APPLIANCE_DIR"; do
    mkdir -p -- "$directory"
    chmod 0700 "$directory"
    chown kiwidefender:kiwidefender "$directory"
  done
  mkdir -p -- "$BIN_DIR" "$UNIT_DIR"
  if [[ ! -e $COLLECTOR_DIR/token ]]; then
    token_value=$(openssl rand -hex 32)
    write_file "$COLLECTOR_DIR/token" 0600 kiwidefender:kiwidefender <<< "$token_value"
  else
    chown kiwidefender:kiwidefender "$COLLECTOR_DIR/token"
  fi
  write_file "$APPLIANCE_DIR/token" 0600 kiwidefender:kiwidefender <<< "$appliance_token"
  if [[ -n $ca_file ]]; then
    write_file "$APPLIANCE_DIR/index-ca.crt" 0600 kiwidefender:kiwidefender < "$ca_file"
  fi
  # Keep the shipped defaults (including Docker off), substituting only these options.
  config=$(while IFS= read -r line; do
    case $line in
      KIWIDEFENDER_INDEX_URL=*) line=KIWIDEFENDER_INDEX_URL=$index_url ;;
      KIWIDEFENDER_INDEX_CA=*) line=KIWIDEFENDER_INDEX_CA=$ca_path ;;
      KIWIDEFENDER_ENVIRONMENT=*) line=KIWIDEFENDER_ENVIRONMENT=$environment ;;
      KIWIDEFENDER_REGION=*) line=KIWIDEFENDER_REGION=$region ;;
    esac
    printf '%s\n' "$line"
  done < "$SOURCE_DIR/deploy/appliance.environment.example")
  write_file "$APPLIANCE_DIR/environment" 0600 <<< "$config"
  for name in kiwidefender kiwidefender-scan; do
    write_file "$BIN_DIR/$name" 0755 < "$binaries/$name"
  done
  for name in kiwidefender kiwidefender-appliance; do
    write_file "$UNIT_DIR/$name.service" 0644 < "$SOURCE_DIR/deploy/$name.service"
  done
  systemctl daemon-reload
  systemctl enable kiwidefender kiwidefender-appliance
  # The collector creates the log directory required by the scanner's sandbox.
  systemctl restart kiwidefender
  systemctl restart kiwidefender-appliance
  systemctl is-active --quiet kiwidefender kiwidefender-appliance
  printf '%s\n' 'Installed and started collector + scanner. Check Fleet index for delivery and coverage.' \
    'Logs: sudo journalctl -u kiwidefender -u kiwidefender-appliance -n 50 --no-pager'
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then main "$@"; fi
