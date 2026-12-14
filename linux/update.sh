#!/usr/bin/env bash
# secwatch — met à jour les scripts et unités depuis le dépôt (sans paquets ni scans). sudo.
#   git pull && sudo ./linux/update.sh
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "À lancer avec sudo." >&2; exit 1; }
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LIB=/usr/local/lib/secwatch
install -m 644 "$ROOT/src/common/secwatch_common.py" "$ROOT/src/common/dashboard.html" $LIB/
install -m 755 "$ROOT"/src/common/secwatch-* "$ROOT"/src/linux/secwatch-* $LIB/
install -m 644 "$ROOT"/linux/systemd/secwatch-* /etc/systemd/system/
[[ -d /etc/netdata/statsd.d ]] && install -m 644 "$ROOT/linux/netdata/statsd-secwatch.conf" /etc/netdata/statsd.d/secwatch.conf
systemctl daemon-reload
systemctl restart secwatch-journal secwatch-dashboard
systemctl is-enabled -q secwatch-net 2>/dev/null && systemctl restart secwatch-net
systemctl is-active -q netdata && systemctl restart netdata
echo "secwatch à jour (la configuration AIDE n'est pas régénérée : relancez install.sh pour cela)."
