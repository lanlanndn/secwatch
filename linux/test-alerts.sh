#!/usr/bin/env bash
# secwatch — test de bout en bout des alertes ntfy, contrôle par contrôle. sudo.
# Vrais événements quand c'est sans risque (AIDE, ports, ClamAV, journal, Netdata) ;
# sorties simulées pour CVE / rkhunter / Lynis (leur historique réel n'est pas touché).
# Tous les messages commencent par « 🧪 TEST ».
set -uo pipefail
[[ $EUID -eq 0 ]] || { echo "À lancer avec sudo." >&2; exit 1; }
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
L=/usr/local/lib/secwatch
U="${SUDO_USER:-}"
[[ -n $U && $U != root ]] || { echo "Lancez avec sudo depuis votre compte utilisateur (SUDO_USER requis)." >&2; exit 1; }
UHOME="$(getent passwd "$U" | cut -d: -f6)"
export SECWATCH_TEST=1
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
declare -A R
ok()  { R[$1]="✅ $2"; printf '  ✅ %s\n' "$2"; }
ko()  { R[$1]="❌ $2"; printf '  ❌ %s\n' "$2"; }
since() { date '+%Y-%m-%d %H:%M:%S'; }
# lance un contrôle ; échoue si l'envoi ntfy a échoué (message « ntfy: … » sur stderr)
run() { "$@" 2>"$T/err"; local rc=$?; cat "$T/err" >&2; grep -q 'ntfy:' "$T/err" && return 99; return $rc; }
step() { printf '\n\033[1m[%s] %s\033[0m\n' "$1" "$2"; }


step 1 "ntfy de base"
run $L/secwatch-report test && ok base "message de test" || ko base "envoi impossible"

step 2 "Alerte « service en échec »"
systemctl start secwatch-failure@secwatch-TEST.service && ok failure "service en échec" || ko failure "OnFailure"

step 3 "AIDE — fichier setuid déposé dans /usr/local/bin (vrai scan, ~1 min)"
F=/usr/local/bin/secwatch-test-aide
printf '#!/bin/sh\necho test\n' > $F; chmod 4755 $F
run $L/secwatch-aide; rc=$?
[[ $rc -eq 0 ]] && ok aide "🔴 fichier setuid détecté" || ko aide "code $rc"
rm -f $F
echo "  (nettoyage : nouveau scan pour enregistrer la suppression, ~1 min)"
$L/secwatch-aide >/dev/null

step 4 "Ports — serveur ouvert sur 0.0.0.0:47999"
runuser -u $U -- python3 -m http.server 47999 --bind 0.0.0.0 >/dev/null 2>&1 &
SP=$!; sleep 2
run $L/secwatch-ports; rc=$?
kill $SP 2>/dev/null; wait $SP 2>/dev/null
K=/var/lib/secwatch/ports/known.json
python3 -I -c "import json,sys;p=sys.argv[1];k=json.load(open(p));json.dump([x for x in k if not x.endswith('|47999')],open(p,'w'))" $K
[[ $rc -eq 0 ]] && ok ports "nouveau port réseau détecté" || ko ports "code $rc"

step 5 "ClamAV — fichier de test EICAR dans Téléchargements"
if systemctl is-active -q secwatch-clamav-full.service; then
  echo "  (attente de la fin du premier scan complet…)"
  while systemctl is-active -q secwatch-clamav-full.service; do sleep 10; done
fi
mkdir -p "$UHOME/Downloads"
E=$UHOME/Downloads/secwatch-test-eicar.txt
printf '%s' 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' > $E; chown $U: $E
run $L/secwatch-clamav; rc=$?
rm -f $E
INF=$(python3 -I -c "import json;print(json.load(open('/var/lib/secwatch/clamav/status.json'))['metrics']['clamav_infected'])")
[[ $rc -eq 0 && $INF -ge 1 ]] && ok clamav "EICAR détecté" || ko clamav "code $rc, menaces=$INF"

step 6 "Veille du journal — mot de passe sudo erroné (alerte groupée sous ~1 min)"
S=$(since)
runuser -u $U -- sudo -S -k -p '' true <<<'secwatch-mauvais-mot-de-passe' 2>/dev/null
faillock --user $U --reset 2>/dev/null
echo "  (attente du regroupement, 75 s…)"; sleep 75
if journalctl -u secwatch-journal --since "$S" --no-pager -o cat | grep -q 'ntfy: échec'; then
  ko journal "envoi échoué"
elif systemctl is-active -q secwatch-journal; then ok journal "échec d'authentification signalé"
else ko journal "service arrêté"; fi

export SECWATCH_TEST_SIMULATED=1
mkfake() { printf '#!/bin/sh\n%s\n' "$2" > "$T/bin/$1"; chmod 755 "$T/bin/$1"; }
mkdir -p "$T/bin"

step 7 "CVE (simulé) — paquet vulnérable avec correctif"
mkfake arch-audit 'echo "paquet-de-test|High|1.0-2|CVE-0000-0001,CVE-0000-0002"'
mkdir -p "$T/cve"
STATE_DIRECTORY="$T/cve" PATH="$T/bin:$PATH" run $L/secwatch-cve && ok cve "CVE corrigeable signalée" || ko cve "échec"

step 8 "rkhunter (simulé) — nouvel avertissement"
mkfake rkhunter 'echo "Warning: TEST secwatch — fichier suspect simulé /usr/bin/exemple"; exit 1'
mkdir -p "$T/rk"; echo '[]' > "$T/rk/warnings.json"
STATE_DIRECTORY="$T/rk" PATH="$T/bin:$PATH" run $L/secwatch-rkhunter && ok rkhunter "avertissement signalé" || ko rkhunter "échec"

step 9 "Lynis (simulé, rapport réel du dernier audit)"
mkfake lynis 'exit 0'
mkdir -p "$T/ly"
STATE_DIRECTORY="$T/ly" PATH="$T/bin:$PATH" run $L/secwatch-lynis && ok lynis "rapport d'audit envoyé" || ko lynis "échec"

step 10 "Résumé hebdomadaire"
run $L/secwatch-report digest && ok digest "résumé envoyé" || ko digest "échec"

step 11 "Netdata — alarme critique de test (WARNING filtré, CRITICAL envoyé)"
AN=$(ls /usr/lib/netdata/plugins.d/alarm-notify.sh /usr/libexec/netdata/plugins.d/alarm-notify.sh 2>/dev/null | head -1 || true)
[[ -n $AN ]] && out=$(sudo -u netdata "$AN" test 2>&1) || out="netdata absent"
if grep -qi 'sent ntfy' <<<"$out" && ! grep -qi 'failed' <<<"$(grep -i ntfy <<<"$out")"; then
  ok netdata "alarme critique envoyée"
else
  ko netdata "voir la sortie ci-dessous"; grep -i ntfy <<<"$out" | sed 's#ntfy[.]sh/[A-Za-z0-9_-]*#ntfy.sh/***#g' | head -5
fi

unset SECWATCH_TEST SECWATCH_TEST_SIMULATED
printf '\n\033[1m==== Bilan ====\033[0m\n'
for k in base failure aide ports clamav journal cve rkhunter lynis digest netdata; do
  printf '%-9s %s\n' "$k" "${R[$k]:-?}"
done
echo
echo "Vous devriez avoir reçu ~13 messages « 🧪 TEST » (Netdata envoie les siens sans préfixe)."
