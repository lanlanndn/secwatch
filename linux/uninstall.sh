#!/usr/bin/env bash
# secwatch — désinstallation (sudo). Les paquets (aide, clamav…) restent installés.
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "À lancer avec sudo." >&2; exit 1; }
systemctl disable --now secwatch-aide.timer secwatch-cve.timer secwatch-rkhunter.timer \
  secwatch-lynis.timer secwatch-publish.timer secwatch-digest.timer secwatch-ports.timer \
  secwatch-clamav.timer secwatch-clamav-full.timer secwatch-journal.service secwatch-dashboard.service \
  secwatch-net.service 2>/dev/null || true
rm -f /etc/systemd/system/secwatch-*
rm -rf /etc/systemd/system/cockpit.socket.d /etc/systemd/system/clamav-freshclam-once.service.d/secwatch-retry.conf
rm -rf /usr/local/lib/secwatch /etc/secwatch /var/lib/secwatch /var/log/secwatch /var/lib/secwatch-cve
rm -rf /var/lib/private/secwatch-journal /var/lib/secwatch-journal /var/lib/secwatch-net
rm -f /etc/netdata/statsd.d/secwatch.conf /etc/rkhunter.conf.local
[[ -f /etc/netdata/netdata.conf.orig-secwatch ]] && mv /etc/netdata/netdata.conf.orig-secwatch /etc/netdata/netdata.conf
systemctl daemon-reload
echo "secwatch retiré. Les paquets installés (aide, clamav, rkhunter, lynis, netdata, tshark…) sont conservés :"
echo "retirez-les avec votre gestionnaire de paquets si vous n'en avez plus besoin."
