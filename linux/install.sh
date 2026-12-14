#!/usr/bin/env bash
# secwatch — installation Linux (à lancer avec sudo). Idempotent : peut être relancé.
#
#   sudo ./linux/install.sh [--no-netdata] [--no-network] [--with-cockpit] [--with-opensnitch]
#
# Distributions prises en charge : Arch (et dérivées), Debian/Ubuntu (et dérivées),
# Fedora/RHEL (et dérivées). Nécessite systemd et Python 3.8+.
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "À lancer avec sudo." >&2; exit 1; }
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LIB=/usr/local/lib/secwatch
NETDATA=1 NETWORK=1 COCKPIT=0 OPENSNITCH=0
for a in "$@"; do
  case $a in
    --no-netdata) NETDATA=0 ;;
    --no-network) NETWORK=0 ;;
    --with-cockpit) COCKPIT=1 ;;
    --with-opensnitch) OPENSNITCH=1 ;;
    -h|--help) sed -n '2,8p' "$0"; exit 0 ;;
    *) echo "Option inconnue : $a" >&2; exit 2 ;;
  esac
done
step() { printf '\n\033[1m==> %s\033[0m\n' "$*"; }
warn() { printf '\033[33m  ! %s\033[0m\n' "$*"; }
has_unit() { systemctl list-unit-files "$1" --no-legend 2>/dev/null | grep -q .; }

# ---------------------------------------------------------------- distribution
. /etc/os-release
FAMILY=""
for id in $ID ${ID_LIKE:-}; do
  case $id in
    arch) FAMILY=arch; break ;;
    debian|ubuntu) FAMILY=debian; break ;;
    fedora|rhel|centos) FAMILY=fedora; break ;;
  esac
done
[[ -n $FAMILY ]] || { echo "Distribution non reconnue ($ID). Installez à la main : aide clamav rkhunter lynis, puis relancez." >&2; exit 1; }
command -v systemctl >/dev/null || { echo "systemd est requis." >&2; exit 1; }
command -v python3 >/dev/null || { echo "python3 est requis." >&2; exit 1; }

step "1/9 Paquets ($FAMILY)"
EXTRA=()
case $FAMILY in
  arch)
    PKGS=(clamav rkhunter lynis arch-audit)
    ((NETDATA)) && PKGS+=(netdata)
    ((NETWORK)) && PKGS+=(wireshark-cli)
    ((COCKPIT)) && EXTRA+=(cockpit)
    ((OPENSNITCH)) && EXTRA+=(opensnitch)
    pacman -S --needed --noconfirm "${PKGS[@]}" "${EXTRA[@]}"
    if ! command -v aide >/dev/null; then
      echo "AIDE n'est pas dans les dépôts officiels d'Arch : installez-le depuis l'AUR" >&2
      echo "(par exemple : yay -S aide), puis relancez ce script." >&2
      exit 1
    fi ;;
  debian)
    export DEBIAN_FRONTEND=noninteractive
    PKGS=(aide clamav clamav-freshclam rkhunter lynis debsecan)
    ((NETDATA)) && PKGS+=(netdata)
    ((NETWORK)) && PKGS+=(tshark)
    ((COCKPIT)) && EXTRA+=(cockpit)
    ((OPENSNITCH)) && EXTRA+=(opensnitch)
    echo 'wireshark-common wireshark-common/install-setuid boolean false' | debconf-set-selections
    apt-get update -q
    apt-get install -y -q "${PKGS[@]}"
    for p in "${EXTRA[@]}"; do apt-get install -y -q "$p" || warn "$p indisponible dans vos dépôts, ignoré"; done ;;
  fedora)
    PKGS=(aide clamav clamav-update rkhunter lynis)
    ((NETDATA)) && PKGS+=(netdata)
    ((NETWORK)) && PKGS+=(wireshark-cli)
    ((COCKPIT)) && EXTRA+=(cockpit)
    ((OPENSNITCH)) && EXTRA+=(opensnitch)
    dnf install -y "${PKGS[@]}" || { warn "certains paquets manquent (Lynis/rkhunter/netdata sont dans EPEL sur RHEL)"; dnf install -y aide clamav clamav-update; }
    for p in "${EXTRA[@]}"; do dnf install -y "$p" || warn "$p indisponible dans vos dépôts, ignoré"; done ;;
esac
# Les distributions planifient parfois leur propre AIDE avec leur propre base : doublon inutile.
for t in dailyaidecheck.timer aidecheck.timer; do
  systemctl is-enabled -q "$t" 2>/dev/null && { systemctl disable --now "$t"; warn "$t désactivé (secwatch planifie AIDE lui-même)"; }
done

step "2/9 Sujet ntfy (notifications sur le téléphone)"
install -d -m 700 /etc/secwatch
if [[ ! -s /etc/secwatch/ntfy.env ]]; then
  TOPIC="sw-$(python3 -I -c 'import secrets;print(secrets.token_urlsafe(18).replace("_","x").replace("-","y"))')"
  ( umask 077; printf 'NTFY_SERVER=https://ntfy.sh\nNTFY_TOPIC=%s\n' "$TOPIC" > /etc/secwatch/ntfy.env )
  echo
  echo "  Sujet ntfy créé (gardez-le secret : quiconque le connaît peut lire vos alertes) :"
  echo
  printf '      \033[1m%s\033[0m\n' "$TOPIC"
  echo
  echo "  Installez l'appli ntfy (Android / iOS) et abonnez-vous à ce sujet."
  echo "  Il reste lisible plus tard avec : sudo cat /etc/secwatch/ntfy.env"
  unset TOPIC
fi
[[ -f /etc/secwatch/secwatch.ini ]] || install -m 644 "$ROOT/secwatch.example.ini" /etc/secwatch/secwatch.ini

step "3/9 Scripts et configuration AIDE"
install -d -m 755 $LIB
install -m 644 "$ROOT/src/common/secwatch_common.py" "$ROOT/src/common/dashboard.html" $LIB/
install -m 755 "$ROOT"/src/common/secwatch-* "$ROOT"/src/linux/secwatch-* $LIB/
python3 -I - "$ROOT/linux/conf/aide.conf.in" /etc/secwatch/aide.conf <<'PY'
import re, sys
sys.path.insert(0, "/usr/local/lib/secwatch")
from secwatch_common import user_homes
src, dst = sys.argv[1:3]
homes = [re.sub(r"([.+()\[\]{}^$|?*\\])", r"\\\1", h) for h in user_homes()]
out = []
for line in open(src, encoding="utf-8"):
    out += [line.replace("@HOME@", h) for h in homes] if "@HOME@" in line else [line]
open(dst, "w", encoding="utf-8").writelines(out)
print("  dossiers personnels surveillés :", ", ".join(user_homes()) or "aucun")
PY
chmod 600 /etc/secwatch/aide.conf
install -m 644 "$ROOT/linux/conf/rkhunter.conf.local" /etc/rkhunter.conf.local
install -d -m 700 /var/lib/secwatch /var/log/secwatch
aide -c /etc/secwatch/aide.conf --config-check
command -v rkhunter >/dev/null && rkhunter --propupd --nocolors >/dev/null 2>&1 || true

step "4/9 Unités systemd"
install -m 644 "$ROOT"/linux/systemd/secwatch-* /etc/systemd/system/
if has_unit clamav-freshclam-once.timer; then
  install -d /etc/systemd/system/clamav-freshclam-once.service.d
  install -m 644 "$ROOT/linux/conf/freshclam-retry.conf" /etc/systemd/system/clamav-freshclam-once.service.d/secwatch-retry.conf
  systemctl daemon-reload
  systemctl enable --now clamav-freshclam-once.timer
elif has_unit clamav-freshclam.service; then
  systemctl daemon-reload
  systemctl enable --now clamav-freshclam.service
else
  systemctl daemon-reload
  warn "aucun service de mise à jour des signatures ClamAV trouvé : lancez « freshclam » régulièrement"
fi
ls /var/lib/clamav/daily.c[lv]d >/dev/null 2>&1 || { echo "  premières signatures ClamAV (quelques minutes)…"; freshclam --quiet || warn "freshclam a échoué, nouvelle tentative plus tard"; }

if ((NETDATA)) && command -v netdata >/dev/null; then
  step "5/9 Netdata (127.0.0.1:19999, télémétrie et cloud coupés, ML désactivé)"
  [[ -f /etc/netdata/netdata.conf && ! -f /etc/netdata/netdata.conf.orig-secwatch ]] \
    && cp -a /etc/netdata/netdata.conf /etc/netdata/netdata.conf.orig-secwatch
  install -m 644 "$ROOT/linux/netdata/netdata.conf" /etc/netdata/netdata.conf
  install -d -m 755 /etc/netdata/statsd.d
  install -m 644 "$ROOT/linux/netdata/statsd-secwatch.conf" /etc/netdata/statsd.d/secwatch.conf
  touch /etc/netdata/.opt-out-from-anonymous-statistics
  install -d -o netdata -g netdata -m 770 /var/lib/netdata/cloud.d
  printf '[global]\n    enabled = no\n' > /var/lib/netdata/cloud.d/cloud.conf
  chown netdata:netdata /var/lib/netdata/cloud.d/cloud.conf
  STOCK=$(ls /usr/lib/netdata/conf.d/health_alarm_notify.conf /usr/lib64/netdata/conf.d/health_alarm_notify.conf 2>/dev/null | head -1 || true)
  if [[ -n $STOCK ]]; then
    cp "$STOCK" /etc/netdata/health_alarm_notify.conf
    python3 -I - /etc/netdata/health_alarm_notify.conf /etc/secwatch/ntfy.env <<'PY'
import re, sys
path, env = sys.argv[1:3]
c = dict(l.strip().split("=", 1) for l in open(env) if "=" in l and not l.startswith("#"))
url = c.get("NTFY_SERVER", "https://ntfy.sh").rstrip("/") + "/" + c["NTFY_TOPIC"]
s = open(path).read()
for k, v in {"SEND_NTFY": "YES", "DEFAULT_RECIPIENT_NTFY": url + "|critical", "SEND_EMAIL": "NO"}.items():
    s, n = re.subn(r'(?m)^%s=.*$' % k, '%s="%s"' % (k, v), s, count=1)
    if n != 1:
        sys.exit("clé %s absente de health_alarm_notify.conf" % k)
open(path, "w").write(s)
PY
    chown root:netdata /etc/netdata/health_alarm_notify.conf
    chmod 640 /etc/netdata/health_alarm_notify.conf
  else
    warn "health_alarm_notify.conf introuvable : alarmes Netdata non reliées à ntfy"
  fi
  systemctl enable netdata
  systemctl restart netdata
else
  step "5/9 Netdata : ignoré"
fi

if ((COCKPIT)) && has_unit cockpit.socket; then
  step "6/9 Cockpit (127.0.0.1:9090, démarre à la demande)"
  install -d /etc/systemd/system/cockpit.socket.d
  install -m 644 "$ROOT/linux/conf/cockpit-listen.conf" /etc/systemd/system/cockpit.socket.d/listen.conf
  systemctl daemon-reload
  systemctl enable --now cockpit.socket
else
  step "6/9 Cockpit : ignoré"
fi

if ((OPENSNITCH)) && has_unit opensnitchd.service; then
  step "7/9 OpenSnitch (action par défaut : autoriser ; à affiner avec des règles)"
  OSC=/etc/opensnitchd/default-config.json
  if [[ -f $OSC ]]; then
    python3 -I - "$OSC" <<'PY'
import json, sys
p = sys.argv[1]; c = json.load(open(p))
c["DefaultAction"] = "allow"
json.dump(c, open(p, "w"), indent=4)
PY
  fi
  systemctl enable --now opensnitchd
else
  step "7/9 OpenSnitch : ignoré"
fi

step "8/9 Timers, veille du journal et analyse du réseau"
systemctl enable --now secwatch-aide.timer secwatch-cve.timer secwatch-rkhunter.timer \
  secwatch-lynis.timer secwatch-publish.timer secwatch-digest.timer secwatch-ports.timer \
  secwatch-clamav.timer secwatch-clamav-full.timer
systemctl enable --now secwatch-journal.service secwatch-dashboard.service
if ((NETWORK)) && command -v tshark >/dev/null && command -v dumpcap >/dev/null; then
  systemctl enable --now secwatch-net.service
elif ((NETWORK)); then
  warn "tshark introuvable : analyse du réseau non activée (installez-le puis relancez ce script)"
else
  systemctl disable --now secwatch-net.service 2>/dev/null || true
fi

step "9/9 Test ntfy puis premiers scans (en arrière-plan)"
$LIB/secwatch-report test && echo "  Message de test envoyé : vérifiez votre téléphone."
systemctl start --no-block secwatch-cve.service secwatch-aide.service \
  secwatch-rkhunter.service secwatch-lynis.service secwatch-ports.service

PORT=$(python3 -I -c "import sys;sys.path.insert(0,'$LIB');from secwatch_common import config;print(config().get('dashboard','port'))")
cat <<EOF

Installation terminée.
  Tableau de bord : http://127.0.0.1:$PORT
  Netdata         : http://127.0.0.1:19999   (si installé)
  Suivi           : systemctl list-timers 'secwatch-*'  ·  journalctl -u 'secwatch-*' -f
La base AIDE initiale se construit maintenant (quelques minutes, priorité minimale).
EOF
