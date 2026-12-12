#!/usr/bin/env bash
set -euo pipefail

INSTALLER=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)/install_appliance.sh
TEST_ROOT=$(mktemp -d)
export INSTALLER TEST_ROOT
trap 'rm -rf -- "$TEST_ROOT"' EXIT
mkdir -p "$TEST_ROOT/source/bin" "$TEST_ROOT/etc" "$TEST_ROOT/systemd"
cp -r "$(dirname -- "$INSTALLER")/../deploy" "$TEST_ROOT/source/"
for name in kiwidefender kiwidefender-scan; do
  printf '#!/usr/bin/env bash\nexit 0\n' > "$TEST_ROOT/source/bin/$name"
  chmod +x "$TEST_ROOT/source/bin/$name"
done
printf '%064d\n' 1 > "$TEST_ROOT/edge.token"
chmod 0600 "$TEST_ROOT/edge.token"
cat > "$TEST_ROOT/runner" <<'EOF'
#!/usr/bin/env bash
source "$INSTALLER"
SOURCE_DIR=$TEST_ROOT/source
COLLECTOR_DIR=$TEST_ROOT/etc/kiwidefender
APPLIANCE_DIR=$TEST_ROOT/etc/kiwidefender-appliance
BIN_DIR=$TEST_ROOT/bin
UNIT_DIR=$TEST_ROOT/etc/systemd/user
STATE_DIR=$TEST_ROOT/state
SYSTEMD_DIR=$TEST_ROOT/systemd
# Only host administration is mocked. All installer file operations are real.
uname() { printf 'Linux\n'; }
id() { printf '%s\n' "${TEST_UID:-1000}"; }
useradd() { exit 99; }
chown() { exit 99; }
sudo() { exit 99; }
sync() { :; }
systemctl() {
  printf '%s\n' "$*" >> "$TEST_ROOT/services"
  [[ ${FAIL_SERVICE:-} != "$*" ]]
}
main "$@"
EOF
args=(--index-url=https://index.example:4330 --token-file "$TEST_ROOT/edge.token"
      --environment production --region brisbane)
run() { bash "$TEST_ROOT/runner" "${args[@]}" "$@" > "$TEST_ROOT/output" 2>&1; }
reject() { if run "$@"; then printf 'Unexpected success: %s\n' "$*" >&2; exit 1; fi; }

run --dry-run
[[ ! -e $TEST_ROOT/account && ! -e $TEST_ROOT/services && ! -e $TEST_ROOT/etc/kiwidefender ]]
for url in http://index.example:4330 https://user@index.example https://index.example/path \
    https://index.example:99999 http://127.0.0.999:4330 $'https://index.example\nBAD=1'; do
  reject --index-url "$url"
done
reject --region $'brisbane\nBAD=1'
reject --ca-file "$TEST_ROOT/edge.token"
reject --unknown
reject --region
TEST_UID=0 reject
chmod 0644 "$TEST_ROOT/edge.token"
reject
chmod 0600 "$TEST_ROOT/edge.token"
ln -s "$TEST_ROOT/edge.token" "$TEST_ROOT/link"
reject --token-file "$TEST_ROOT/link"
printf '%064d\0\n' 1 > "$TEST_ROOT/nul.token"
chmod 0600 "$TEST_ROOT/nul.token"
reject --token-file "$TEST_ROOT/nul.token"
[[ ! -e $TEST_ROOT/account && ! -e $TEST_ROOT/services ]]

FAIL_SERVICE='--user show-environment' reject
[[ ! -e $TEST_ROOT/etc/kiwidefender ]]
: > "$TEST_ROOT/services"
run
cp "$TEST_ROOT/etc/kiwidefender/token" "$TEST_ROOT/original.token"
cmp "$TEST_ROOT/edge.token" "$TEST_ROOT/etc/kiwidefender-appliance/token"
[[ $(stat -c '%a' "$TEST_ROOT/etc/kiwidefender/token") == 600 ]]
[[ $(stat -c '%a' "$TEST_ROOT/etc/kiwidefender-appliance") == 700 ]]
[[ $(stat -c '%a' "$TEST_ROOT/bin/kiwidefender") == 755 ]]
grep -qx 'KIWIDEFENDER_INDEX_URL=https://index.example:4330' "$TEST_ROOT/etc/kiwidefender-appliance/environment"
grep -qx 'KIWIDEFENDER_INDEX_CA=""' "$TEST_ROOT/etc/kiwidefender-appliance/environment"
grep -qx 'KIWIDEFENDER_DOCKER_SOCKET=' "$TEST_ROOT/etc/kiwidefender-appliance/environment"
printf '%s\n' '--user show-environment' '--user daemon-reload' '--user enable kiwidefender kiwidefender-appliance' \
  '--user restart kiwidefender' '--user restart kiwidefender-appliance' \
  '--user is-active --quiet kiwidefender kiwidefender-appliance' > "$TEST_ROOT/expected"
cmp "$TEST_ROOT/expected" "$TEST_ROOT/services"
for name in kiwidefender kiwidefender-appliance; do
  cmp "$TEST_ROOT/source/deploy/$name.user.service" "$TEST_ROOT/etc/systemd/user/$name.service"
done
# Release layout, loopback support and upgrades retain the collector token.
mv "$TEST_ROOT/source/bin/kiwidefender" "$TEST_ROOT/source/kiwidefender"
mv "$TEST_ROOT/source/bin/kiwidefender-scan" "$TEST_ROOT/source/kiwidefender-scan"
run --index-url http://127.0.0.1:4330
run --index-url 'http://[::1]:4330' --dry-run
cmp "$TEST_ROOT/original.token" "$TEST_ROOT/etc/kiwidefender/token"
if grep -qFf "$TEST_ROOT/edge.token" "$TEST_ROOT/output"; then exit 1; fi
printf '%064d\n' 2 > "$TEST_ROOT/edge.token"
reject
printf '%064d\n' 1 > "$TEST_ROOT/edge.token"
cmp "$TEST_ROOT/edge.token" "$TEST_ROOT/etc/kiwidefender-appliance/token"
FAIL_SERVICE='--user restart kiwidefender' reject
if grep -q 'Installed and started' "$TEST_ROOT/output"; then exit 1; fi
printf '%s\n' 'Installer smoke passed: validation, dry run, installation, upgrades, credential preservation and service failures.'
