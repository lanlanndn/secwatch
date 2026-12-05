"""Aides Windows pour secwatch : PowerShell → JSON, tâches planifiées.

Les commandes PowerShell renvoient du JSON (ConvertTo-Json) : les champs sont des
noms d'API, indépendants de la langue de Windows (pas d'analyse de texte localisé).
"""
import base64
import json
import os
import subprocess

POWERSHELL = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"),
                          r"System32\WindowsPowerShell\v1.0\powershell.exe")
TASK_FOLDER = "\\secwatch\\"
NO_WINDOW = 0x08000000  # CREATE_NO_WINDOW : pas de console qui clignote


class PSError(RuntimeError):
    pass


def ps(script, timeout=300):
    """Exécute un script PowerShell (encodé en base64 : pas de problème de guillemets)."""
    pre = ("$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue';"
           "[Console]::OutputEncoding=[Text.Encoding]::UTF8;")
    enc = base64.b64encode((pre + script).encode("utf-16-le")).decode()
    p = subprocess.run([POWERSHELL, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                        "-EncodedCommand", enc],
                       capture_output=True, timeout=timeout, creationflags=NO_WINDOW)
    out = p.stdout.decode("utf-8", "replace")
    if p.returncode != 0:
        raise PSError(p.stderr.decode("utf-8", "replace").strip()[:400] or "code %d" % p.returncode)
    return out


def ps_json(script, timeout=300):
    """Comme ps(), mais le script doit produire du JSON ; renvoie toujours une liste ou un dict."""
    out = ps(script + " | ConvertTo-Json -Depth 5 -Compress", timeout).strip()
    if not out:
        return []
    return json.loads(out)


def as_list(v):
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


def ps_date(v):
    """Date renvoyée par ConvertTo-Json (« /Date(1700000000000)/ » ou ISO) → epoch."""
    if v is None:
        return None
    if isinstance(v, (int, float)):
        return v
    s = str(v)
    if s.startswith("/Date("):
        import re
        m = re.match(r"/Date\((-?\d+)", s)
        ms = int(m.group(1)) if m else 0
        return ms / 1000 if ms > 0 else None   # 0001-01-01 = « jamais »
    try:
        from datetime import datetime
        return datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def task_name(key):
    return TASK_FOLDER + key


def run_task(key):
    """Lance une tâche planifiée secwatch (le tableau de bord tourne en SYSTEM)."""
    p = subprocess.run(["schtasks", "/Run", "/TN", task_name(key)],
                       capture_output=True, timeout=30, creationflags=NO_WINDOW)
    return p.returncode == 0, p.stderr.decode("utf-8", "replace").strip()[:200]


def tasks_info():
    """État de toutes les tâches secwatch : {clé: {state, next, last, result}}."""
    try:
        rows = as_list(ps_json(
            "Get-ScheduledTask -TaskPath '%s' | ForEach-Object { $i = $_ | Get-ScheduledTaskInfo; "
            "[pscustomobject]@{name=$_.TaskName; state=[string]$_.State; "
            "next=$i.NextRunTime; last=$i.LastRunTime; result=$i.LastTaskResult} }" % TASK_FOLDER,
            timeout=60))
    except Exception:
        return {}
    out = {}
    for r in rows:
        out[r.get("name")] = {"state": r.get("state"), "next": ps_date(r.get("next")),
                              "last": ps_date(r.get("last")), "result": r.get("result")}
    return out


def guarded(name, main):
    """Lance main() ; en cas de plantage : état « erreur » + alerte (équivalent d'OnFailure=)."""
    import traceback
    from secwatch_common import HOST, log, notify, write_status
    try:
        main()
    except SystemExit:
        raise
    except Exception as e:
        log(traceback.format_exc())
        write_status(name, False, "erreur : %s" % type(e).__name__, {})
        notify("⚠️ secwatch — %s\nLe contrôle « %s » a échoué (%s).\n"
               "Voir : Observateur d'événements › Planificateur de tâches › secwatch"
               % (HOST, name, type(e).__name__))
        raise SystemExit(1)
