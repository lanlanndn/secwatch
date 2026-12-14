"""Fonctions partagées par les scripts secwatch (bibliothèque standard uniquement).

Fonctionne sous Linux et Windows :
- notify()      : notification ntfy sur le téléphone (le sujet n'est jamais journalisé)
- gauge()       : métrique statsd vers Netdata (UDP 127.0.0.1:8125), ignorée si absent
- write_status(): état JSON de chaque contrôle, lu par le tableau de bord et le résumé
- CHECKS        : liste des contrôles de la plateforme (source unique pour tout le projet)
"""
import configparser
import json
import os
import socket
import sys
import time
import urllib.request

# SECWATCH_DEMO_PLATFORM : uniquement pour `secwatch-dashboard --demo=windows` (captures)
IS_WINDOWS = os.name == "nt" or os.environ.get("SECWATCH_DEMO_PLATFORM") == "windows"
HOST = socket.gethostname()

if IS_WINDOWS:
    _PD = os.environ.get("ProgramData", r"C:\ProgramData")
    CONF_DIR = os.path.join(_PD, "secwatch")
    STATE_ROOT = os.path.join(CONF_DIR, "state")
    REPORTS = os.path.join(CONF_DIR, "reports")
else:
    CONF_DIR = "/etc/secwatch"
    STATE_ROOT = "/var/lib/secwatch"
    REPORTS = "/var/log/secwatch"

if os.name == "nt":  # tâches planifiées : console en cp1252, les emojis feraient planter print()
    for _s in (sys.stdout, sys.stderr):
        try:
            _s.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass

SECRETS = os.path.join(CONF_DIR, "ntfy.env")
CONFIG = os.path.join(CONF_DIR, "secwatch.ini")
INSTALL_DIR = os.path.dirname(os.path.realpath(__file__))


def log(msg):
    print(msg, file=sys.stderr, flush=True)


# ------------------------------------------------------------ configuration ---

_DEFAULTS = {
    "general": {"users": "auto"},
    "antivirus": {"folders": "Downloads, Desktop, Documents", "max_size_mb": "500"},
    "integrity": {"explained_by_unit": ""},
    "dashboard": {"port": "19990"},
    "network": {"interface": "auto", "ignore_domains": "", "dns_allowed": ""},
    "netdata": {"url": "http://127.0.0.1:19999"},
}


def config():
    """secwatch.ini (facultatif) fusionné avec les valeurs par défaut."""
    c = configparser.ConfigParser(interpolation=None)
    c.read_dict(_DEFAULTS)
    c.read(CONFIG, encoding="utf-8")
    return c


def user_homes():
    """Dossiers personnels surveillés : [general] users = auto | nom1, nom2."""
    want = config().get("general", "users").strip()
    names = None if want in ("", "auto") else {n.strip() for n in want.split(",") if n.strip()}
    homes = []
    if IS_WINDOWS:
        base = os.path.join(os.environ.get("SystemDrive", "C:") + os.sep, "Users")
        skip = {"Public", "Default", "Default User", "All Users", "defaultuser0"}
        try:
            for n in sorted(os.listdir(base)):
                p = os.path.join(base, n)
                if n in skip or not os.path.isdir(p) or (names and n not in names):
                    continue
                homes.append(p)
        except OSError:
            pass
        return homes
    try:
        import pwd
        for pw in pwd.getpwall():
            if pw.pw_uid < 1000 or pw.pw_uid >= 60000 or not pw.pw_dir.startswith("/home/"):
                continue
            if names and pw.pw_name not in names:
                continue
            if os.path.isdir(pw.pw_dir):
                homes.append(pw.pw_dir)
    except ImportError:
        pass
    return sorted(set(homes))


# -------------------------------------------------------------- contrôles ---
# clé -> label, outil/fréquence, période attendue (s), unité systemd ou tâche planifiée,
#        dossier d'état, retard toléré avant rattrapage (s, None = pas de rattrapage)

if IS_WINDOWS:
    CHECKS = {
        "integrity": {"label": "Intégrité et persistance", "tool": "empreintes + registre · chaque nuit",
                      "period": 86400, "task": "integrity", "grace": 6 * 3600},
        "defender": {"label": "Antivirus", "tool": "Microsoft Defender · chaque nuit + samedi",
                     "period": 86400, "task": "defender", "grace": 6 * 3600},
        "updates": {"label": "Mises à jour de sécurité", "tool": "Windows Update · chaque matin",
                    "period": 86400, "task": "updates", "grace": 6 * 3600},
        "hardening": {"label": "Durcissement", "tool": "audit intégré · chaque lundi",
                      "period": 7 * 86400, "task": "hardening", "grace": 24 * 3600},
        "ports": {"label": "Ports réseau", "tool": "toutes les 10 min",
                  "period": 600, "task": "ports", "grace": None},
        "events": {"label": "Veille des événements", "tool": "journal Windows · toutes les 5 min",
                   "period": 900, "task": "events", "grace": None},
    }
else:
    CHECKS = {
        "aide": {"label": "Intégrité des fichiers", "tool": "AIDE · chaque nuit",
                 "period": 86400, "unit": "secwatch-aide.service", "grace": 6 * 3600},
        "clamav": {"label": "Antivirus", "tool": "ClamAV · chaque nuit + samedi",
                   "period": 86400, "unit": "secwatch-clamav.service", "grace": 6 * 3600},
        "cve": {"label": "Failles des paquets (CVE)", "tool": "arch-audit / debsecan / dnf · chaque matin",
                "period": 86400, "unit": "secwatch-cve.service", "grace": 6 * 3600,
                "state": "/var/lib/secwatch-cve"},
        "rkhunter": {"label": "Rootkits", "tool": "rkhunter · dimanche",
                     "period": 7 * 86400, "unit": "secwatch-rkhunter.service", "grace": 12 * 3600},
        "lynis": {"label": "Durcissement", "tool": "Lynis · le 1er du mois",
                  "period": 31 * 86400, "unit": "secwatch-lynis.service", "grace": 24 * 3600},
        "ports": {"label": "Ports réseau", "tool": "toutes les 10 min",
                  "period": 600, "unit": "secwatch-ports.service", "grace": None},
        "journal": {"label": "Veille du journal", "tool": "journald · en continu",
                    "period": 3600, "unit": None, "grace": None,
                    "state": "/var/lib/secwatch-journal"},
        "net": {"label": "Analyse du réseau", "tool": "tshark · en continu",
                "period": 3600, "unit": None, "grace": None,
                "state": "/var/lib/secwatch-net"},
    }


def check_state_dir(key):
    return CHECKS.get(key, {}).get("state") or os.path.join(STATE_ROOT, key)


def status_path(key):
    return os.path.join(check_state_dir(key), "status.json")


# ----------------------------------------------------------------- ntfy ---

def _creds():
    paths = []
    cd = os.environ.get("CREDENTIALS_DIRECTORY")  # systemd LoadCredential=
    if cd:
        paths.append(os.path.join(cd, "ntfy.env"))
    paths.append(SECRETS)
    for p in paths:
        try:
            d = {}
            with open(p, encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith("#") and "=" in line:
                        k, v = line.split("=", 1)
                        d[k.strip()] = v.strip().strip('"')
            if d.get("NTFY_TOPIC"):
                return d
        except OSError:
            continue
    return None


ALERT_LOG_MAX = 500


def record_alert(text, silent, sent):
    """Garde une copie locale de chaque alerte (historique du tableau de bord)."""
    if os.environ.get("SECWATCH_TEST"):
        return
    root = os.environ.get("STATE_DIRECTORY") or STATE_ROOT
    path = os.path.join(root.split(":")[0], "alerts.jsonl")
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "a", encoding="utf-8") as f:
            f.write(json.dumps({"ts": int(time.time()), "text": text, "silent": silent,
                                "sent": sent}, ensure_ascii=False) + "\n")
        if not IS_WINDOWS:
            os.chmod(path, 0o600)
        if os.path.getsize(path) > 400_000:
            with open(path, encoding="utf-8") as f:
                lines = f.readlines()[-ALERT_LOG_MAX:]
            with open(path + ".tmp", "w", encoding="utf-8") as f:
                f.writelines(lines)
            os.replace(path + ".tmp", path)
    except OSError:
        pass


def notify(text, silent=False):
    """Envoie une notification ntfy en texte brut. Retourne True si acceptée."""
    ok = _send(text, silent)
    record_alert(text, silent, ok)
    return ok


def _priority(text, silent):
    """2 = discret, 4 = haute, 5 = urgente (sonne même en « Ne pas déranger »)."""
    if silent:
        return 2
    return 5 if "🔴" in text else 4


def _send(text, silent):
    c = _creds()
    if not c:
        log("ntfy: identifiants introuvables (%s)" % SECRETS)
        return False
    if os.environ.get("SECWATCH_TEST"):
        text = "🧪 TEST — " + text
    if len(text.encode()) > 3900:  # au-delà de 4 Ko, ntfy en ferait une pièce jointe
        text = text.encode()[:3880].decode(errors="ignore") + "\n[…]"
    first, _, rest = text.partition("\n")
    body = {
        "topic": c["NTFY_TOPIC"],
        "title": first[:120] if rest.strip() else "secwatch — " + HOST,
        "message": rest.strip() if rest.strip() else first,
        "priority": _priority(text, silent),
        "tags": ["shield"],
    }
    req = urllib.request.Request(
        (c.get("NTFY_SERVER") or "https://ntfy.sh").rstrip("/"),
        data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json"},
    )
    if c.get("NTFY_TOKEN"):
        req.add_header("Authorization", "Bearer " + c["NTFY_TOKEN"])
    err = "?"
    for attempt in range(3):
        try:
            with urllib.request.urlopen(req, timeout=20) as r:
                if r.status == 200:
                    return True
                err = "HTTP %d" % r.status
        except Exception as e:  # ne jamais afficher str(e) : pourrait contenir le sujet
            err = type(e).__name__
        time.sleep(5 * (attempt + 1))
    log("ntfy: échec de l'envoi (%s)" % err)
    return False


# --------------------------------------------------------------- Netdata ---

def gauge(metrics):
    """metrics: dict nom -> valeur. Envoie secwatch.<nom>:<valeur>|g (sans effet sans Netdata)."""
    if not metrics or os.environ.get("SECWATCH_TEST_SIMULATED"):
        return
    payload = "\n".join("secwatch.%s:%s|g" % (k, float(v)) for k, v in metrics.items())
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.sendto(payload.encode(), ("127.0.0.1", 8125))
        s.close()
    except OSError as e:
        log("statsd: %s" % type(e).__name__)


# ----------------------------------------------------------------- état ---

def state_dir(name):
    d = os.environ.get("STATE_DIRECTORY") or check_state_dir(name)
    d = d.split(":")[0] if not IS_WINDOWS else d
    os.makedirs(d, mode=0o700, exist_ok=True)
    return d


def load_json(path, default):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def save_json(path, obj):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, indent=1)
    if not IS_WINDOWS:
        os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def write_status(name, ok, summary, metrics, extra=None):
    st = {"name": name, "last_run": int(time.time()), "ok": ok,
          "summary": summary, "metrics": metrics}
    if extra:
        st.update(extra)
    save_json(os.path.join(state_dir(name), "status.json"), st)
    gauge(metrics)
    return st


def fmt_time(ts):
    return time.strftime("%d/%m %H:%M", time.localtime(ts))
