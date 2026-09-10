#!/bin/sh
# Configure native Debian unattended-upgrades in an explicit maintenance window.
set -eu
calendar=${1:-'*-*-* 03:00:00 Australia/Brisbane'}
scope=${2:-security}
[ "$(id -u)" -eq 0 ] || { echo 'Run as root' >&2; exit 1; }
. /etc/os-release
[ "$ID" = debian ] || { echo 'This installer supports Debian only' >&2; exit 1; }
case "$scope" in security|all) ;; *) echo 'scope must be security or all' >&2; exit 1;; esac
case "$calendar" in *'
'*|*''*) echo 'calendar must be one line' >&2; exit 1;; esac
systemd-analyze calendar "$calendar" >/dev/null
if ! command -v unattended-upgrade >/dev/null; then
 apt-get update
 DEBIAN_FRONTEND=noninteractive apt-get install -y unattended-upgrades
fi
install -d /etc/apt/apt.conf.d
cat > /etc/apt/apt.conf.d/99kiwidefender-updates <<'CONFIG'
#clear Unattended-Upgrade::Origins-Pattern;
#clear Unattended-Upgrade::Allowed-Origins;
Unattended-Upgrade::Origins-Pattern {
 "origin=Debian,codename=${distro_codename}-security,label=Debian-Security";
};
Unattended-Upgrade::Automatic-Reboot "false";
Unattended-Upgrade::Remove-Unused-Dependencies "false";
Unattended-Upgrade::Remove-New-Unused-Dependencies "false";
// The explicit KiwiDefender maintenance timer owns installation scheduling.
APT::Periodic::Unattended-Upgrade "0";
CONFIG
if [ "$scope" = all ]; then
 cat >> /etc/apt/apt.conf.d/99kiwidefender-updates <<'CONFIG'
Unattended-Upgrade::Origins-Pattern {
 "origin=Debian,codename=${distro_codename},label=Debian";
 "origin=Debian,codename=${distro_codename}-updates,label=Debian";
};
CONFIG
fi
cat > /etc/systemd/system/kiwidefender-updates.service <<'UNIT'
[Unit]
Description=KiwiDefender scheduled Debian package updates
Wants=network-online.target
After=network-online.target
[Service]
Type=oneshot
ExecStart=/usr/bin/apt-get -o DPkg::Lock::Timeout=300 update
ExecStart=/usr/bin/unattended-upgrade
TimeoutStartSec=2h
Nice=10
IOSchedulingClass=idle
UNIT
cat > /etc/systemd/system/kiwidefender-updates.timer <<UNIT
[Unit]
Description=KiwiDefender maintenance window
[Timer]
OnCalendar=$calendar
RandomizedDelaySec=5m
Persistent=false
[Install]
WantedBy=timers.target
UNIT
systemd-analyze verify /etc/systemd/system/kiwidefender-updates.service /etc/systemd/system/kiwidefender-updates.timer
systemctl daemon-reload
systemctl disable --now apt-daily-upgrade.timer
systemctl enable --now kiwidefender-updates.timer
systemctl list-timers kiwidefender-updates.timer --no-pager
printf 'Scope: %s; automatic reboots disabled. No updates were started by this installer.\n' "$scope"
