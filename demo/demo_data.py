"""Données fictives pour `secwatch-dashboard --demo` (captures d'écran, découverte).

Tout est inventé : nom de machine, utilisateur « alice », chemins, alertes.
"""
import math
import random
import time

HOST = "demo-laptop"
NOW = time.time()
H, DAY = 3600, 86400


def _hist(n=30, seed=1):
    r = random.Random(seed)
    return [[int(NOW - (n - i) * DAY), r.choice([0, 0, 0, 1, 0, 2, 0]), 0] for i in range(n)]


def _daily(seed=2):
    r = random.Random(seed)
    out = {}
    for i in range(30):
        d = time.strftime("%Y-%m-%d", time.localtime(NOW - i * DAY))
        out[d] = {"auth_fail": r.choice([0, 0, 1, 2, 0, 3]), "usb": r.choice([0, 0, 1]), "oom": r.choice([0, 0, 0, 1])}
    return out


def statuses(windows):
    if windows:
        return {
            "integrity": {"last_run": NOW - 7 * H, "ok": True, "summary": "1 inexpliqué(s) dont 1 sensible(s), 14 expliqué(s)",
                          "metrics": {}, "history": _hist(),
                          "report": {"scan": NOW - 7 * H, "explained": 14, "alerts": [
                              ["🔴", "ajouté", r"[registre] HKU\S-1-5-21-1000\Software\Microsoft\Windows\CurrentVersion\Run\Updater",
                               r"valeur : C:\Users\alice\AppData\Local\Temp\upd.exe"]]}},
            "defender": {"last_run": NOW - 6 * H, "ok": True, "mode": "rapide", "last_full": NOW - 5 * DAY,
                         "summary": "scan rapide : 0 menace(s), temps réel actif, signatures de 0.3 j",
                         "metrics": {"av_infected": 0, "av_sig_age_days": 0.3, "av_realtime": 1}, "infected": []},
            "updates": {"last_run": NOW - 3 * H, "ok": True, "last_install": NOW - 9 * DAY,
                        "summary": "2 mise(s) à jour de sécurité en attente, 1 autre(s)",
                        "metrics": {"cve_fixable": 2, "cve_high": 1},
                        "fixable": ["2026-11 Mise à jour cumulative pour Windows 11 (KB5099999) [Critical]",
                                    "Mise à jour de la plateforme Microsoft Defender (KB4052623)"]},
            "hardening": {"last_run": NOW - 2 * DAY, "ok": True, "summary": "indice 82/100, 1 avertissement(s), 3 suggestion(s)",
                          "metrics": {"lynis_index": 82},
                          "warnings": [["WIN-SMB1", "SMBv1 activé (protocole obsolète, vecteur de WannaCry)"]],
                          "suggestions": [["WIN-DISK1", "Disque système non chiffré (BitLocker) : données lisibles en cas de vol"],
                                          ["WIN-LSA1", "Protection LSA (RunAsPPL) désactivée"],
                                          ["WIN-AR1", "Exécution automatique (AutoRun) non désactivée pour tous les lecteurs"]]},
            "ports": {"last_run": NOW - 240, "ok": True, "summary": "3 port(s) exposé(s), 9 local(aux)",
                      "metrics": {"ports_local": 9},
                      "exposed": ["System TCP/445 sur toutes interfaces", "svchost TCP/135 sur toutes interfaces",
                                  "spoolsv TCP/49668 sur toutes interfaces"]},
            "events": {"last_run": NOW - 120, "ok": True, "summary": "veille active",
                       "metrics": {"j_auth_fail_24h": 3, "j_oom_24h": 0, "j_usb_24h": 1}, "daily": _daily(),
                       "events": [[int(NOW - 5 * H), "usb", "🟠", "event 1006", "disque branché : SanDisk Ultra USB 3.0"],
                                  [int(NOW - 2 * H), "auth_fail", "🔴", "event 4625", "échec d'ouverture de session pour « alice » (local)"],
                                  [int(NOW - 2 * H + 20), "auth_fail", "🔴", "event 4625", "échec d'ouverture de session pour « alice » (local)"]]},
        }
    return {
        "aide": {"last_run": NOW - 7 * H, "ok": True, "summary": "1 inexpliqué(s) dont 0 sensible(s), 213 expliqué(s)",
                 "metrics": {}, "history": _hist()},
        "_aide_report": {"scan": NOW - 7 * H, "explained": 213,
                         "alerts": [["🟠", "modifié", "/etc/nginx/nginx.conf", "config du paquet nginx modifiée"]]},
        "clamav": {"last_run": NOW - 6 * H, "ok": True, "mode": "incrémental", "last_full": NOW - 4 * DAY,
                   "summary": "scan incrémental : 37 fichier(s), 0 menace(s), signatures de 0.4 j",
                   "metrics": {"clamav_sig_age_days": 0.4}, "infected": [],
                   "roots": ["/home/alice/Downloads", "/home/alice/Desktop", "/home/alice/Documents"]},
        "cve": {"last_run": NOW - 4 * H, "ok": True, "engine": "arch-audit",
                "summary": "2 corrigeable(s), 5 sans correctif amont",
                "metrics": {"cve_fixable": 2, "cve_unfixed": 5, "cve_high": 1}, "fixable": ["openssl", "libxml2"]},
        "rkhunter": {"last_run": NOW - 3 * DAY, "ok": True, "summary": "0 avertissement(s), 0 nouveau(x)", "metrics": {}},
        "_rk": [],
        "lynis": {"last_run": NOW - 9 * DAY, "ok": True, "summary": "indice 74/100, 1 avertissement(s), 12 suggestion(s)",
                  "metrics": {"lynis_index": 74},
                  "warnings": [["FIRE-4512", "iptables module(s) loaded, but no rules active"]],
                  "suggestions": [["SSH-7408", "Consider hardening SSH configuration"],
                                  ["KRNL-6000", "One or more sysctl values differ from the scan profile"],
                                  ["AUTH-9230", "Configure password hashing rounds in /etc/login.defs"]]},
        "ports": {"last_run": NOW - 240, "ok": True, "summary": "2 port(s) exposé(s), 6 local(aux)",
                  "metrics": {"ports_local": 6},
                  "exposed": ["avahi-daemon UDP (ports UDP aléatoires)", "syncthing TCP/22000 sur toutes interfaces"]},
        "journal": {"last_run": NOW - 60, "ok": True, "summary": "veille active",
                    "metrics": {"j_auth_fail_24h": 2, "j_oom_24h": 0, "j_usb_24h": 1}, "daily": _daily(),
                    "events": [[int(NOW - 5 * H), "usb", "🟠", "kernel", "[sdb] Attached SCSI removable disk"],
                               [int(NOW - 2 * H), "auth_fail", "🔴", "sudo",
                                "pam_unix(sudo:auth): authentication failure; logname=alice uid=1000 user=alice"]]},
        "net": network(),
    }


def _buckets(seed=3):
    """Volumes par tranche de 10 min sur 7 jours : chiffré, QUIC, DNS, en clair, autre, paquets."""
    r = random.Random(seed)
    out = []
    start = int(NOW // 600 * 600) - 7 * DAY
    for i in range(7 * DAY // 600 + 1):
        t = start + i * 600
        hour = time.localtime(t).tm_hour
        day = 1.0 if 8 <= hour <= 23 else 0.08
        mb = 1 << 20
        row = [int(r.uniform(4, 30) * day * mb), int(r.uniform(0, 22) * day * mb), int(r.uniform(.05, .2) * mb),
               int((r.uniform(1, 3) if r.random() < .03 else r.uniform(0, .02)) * mb), int(r.uniform(.1, .8) * mb)]
        out.append([t] + row + [sum(row) // 900])
    return out


def network():
    b = _buckets()
    day = [x for x in b if x[0] >= NOW - DAY]
    tot = sum(sum(x[1:6]) for x in day)
    enc = sum(x[1] + x[2] for x in day)
    return {
        "last_run": NOW - 40, "ok": True, "iface": "wlan0", "learning": False, "started": NOW - 41 * DAY,
        "summary": "24 h : %.1f Go analysés, 612 domaine(s) dont 38 nouveau(x), 3 flux en clair, 1 domaine(s) suspect(s)"
                   % (tot / (1 << 30)),
        "metrics": {"net_bytes_24h": tot, "net_domains_24h": 612, "net_domains_new_24h": 38,
                    "net_clear_24h": 3, "net_suspect_24h": 1, "net_arp_conflicts": 0},
        "totals": {"bytes": tot, "pkts": sum(x[6] for x in day), "enc_pct": round(100 * enc / tot)},
        "cats": ["chiffre", "quic", "dns", "clair", "autre"], "buckets": b,
        "attention": [
            [int(NOW - 2 * H), "urgent", "Domaine au nom aléatoire interrogé : x7k2qp9vd3m1zt.top "
                                         "(typique d'un logiciel malveillant qui cherche son serveur)"],
            [int(NOW - 17 * H), "haute", "Identifiants HTTP envoyés en clair vers 192.168.1.30:80"],
            [int(NOW - 20 * H), "haute", "Requêtes DNS vers un résolveur non configuré : 8.8.8.8 "
                                         "(un programme contourne le DNS du système)"],
        ],
        "clear": [["HTTP", "192.168.1.30:80", 1_250_000, int(NOW - 17 * H)],
                  ["HTTP", "neverssl.com:80", 34_000, int(NOW - 5 * H)],
                  ["FTP", "ftp.example.org:21", 8_200, int(NOW - 22 * H)]],
        "domains_24h": 612, "new_count": 38,
        "new_domains": [["x7k2qp9vd3m1zt.top", 214, int(NOW - 2 * H), "aléatoire"],
                        ["cdn.jsdelivr.net", 12, int(NOW - 3 * H), ""],
                        ["api.openweathermap.org", 48, int(NOW - 6 * H), ""],
                        ["fonts.gstatic.com", 9, int(NOW - 7 * H), ""],
                        ["telemetry.vendor-app.example", 96, int(NOW - 16 * H), ""],
                        ["releases.example-editor.dev", 3, int(NOW - 19 * H), ""]],
        "suspects": ["x7k2qp9vd3m1zt.top"],
        "dest": [["googlevideo.com", "QUIC", 2_040_000_000], ["steamcontent.com", "TLS", 960_000_000],
                 ["github.com", "TLS", 451_000_000], ["claude.ai", "TLS", 325_000_000],
                 ["tailscale.com", "TLS", 128_000_000], ["192.168.1.30", "HTTP", 1_250_000],
                 ["x7k2qp9vd3m1zt.top", "TLS", 4_100_000]],
        "lan": {"gateway": "192.168.1.1", "gw_mac": "3c:a6:2f:5e:81:12", "gw_since": int(NOW - 41 * DAY),
                "devices": 9, "conflicts": [], "resolvers": ["192.168.1.1"]},
    }


def captures():
    return [{"name": time.strftime("%Y-%m-%d_%H%M%S", time.localtime(NOW - 2 * H)) + "_60s.pcapng",
             "bytes": 18_400_000, "expires": int(NOW - 2 * H + 7 * DAY)},
            {"name": time.strftime("%Y-%m-%d_%H%M%S", time.localtime(NOW - 2 * DAY)) + "_30s.pcapng",
             "bytes": 6_100_000, "expires": int(NOW - 2 * DAY + 7 * DAY)}]


def sched(windows):
    keys = ["integrity", "defender", "updates", "hardening", "ports", "events", "defender-full"] if windows else \
        ["aide", "clamav", "cve", "rkhunter", "lynis", "ports", "journal", "net", "clamav-full",
         "net-capture-30", "net-capture-60", "net-capture-300"]
    nxt = {"aide": 17 * H, "clamav": 18 * H, "cve": 2 * H, "rkhunter": 3 * DAY, "lynis": 21 * DAY, "ports": 360,
           "integrity": 17 * H, "defender": 18 * H, "updates": 2 * H, "hardening": 4 * DAY, "events": 180}
    return {k: {"running": k in ("journal", "net"), "failed": False, "next": NOW + nxt[k] if k in nxt else None} for k in keys}


def alerts(windows):
    if windows:
        return [
            {"ts": int(NOW - 7 * H), "silent": False, "sent": True,
             "text": "🛡️ secwatch/intégrité — DESKTOP-DEMO\n1 changement(s) non expliqué(s) depuis hier :\n"
                     "🔴 ajouté [registre] HKU\\…\\CurrentVersion\\Run\\Updater (valeur : C:\\Users\\alice\\AppData\\Local\\Temp\\upd.exe)"},
            {"ts": int(NOW - 2 * H), "silent": False, "sent": True,
             "text": "👁️ secwatch/événements — DESKTOP-DEMO\n🔴 🔑 échec de connexion ×2\n   14:02:11 échec d'ouverture de session pour « alice » (local)"},
            {"ts": int(NOW - 3 * DAY), "silent": True, "sent": True,
             "text": "📊 secwatch — résumé hebdo — DESKTOP-DEMO\n✅ Antivirus : scan rapide : 0 menace(s)\n✅ Ports réseau : 3 port(s) exposé(s)"},
        ]
    return [
        {"ts": int(NOW - 2 * H), "silent": False, "sent": True,
         "text": "👁️ secwatch/journal — demo-laptop\n🔴 🔑 échec d'authentification ×1\n   14:02:11 sudo: pam_unix(sudo:auth): authentication failure; user=alice"},
        {"ts": int(NOW - 4 * H), "silent": False, "sent": True,
         "text": "🩹 secwatch/CVE — demo-laptop\n2 paquet(s) vulnérable(s) avec correctif disponible :\n"
                 "• openssl → 3.4.1-1 (High, 2 avis)\n• libxml2 → 2.13.6-1 (Medium, 1 avis)\n\nAction : mettre à jour (yay -Syu (ou pacman -Syu))."},
        {"ts": int(NOW - 7 * H), "silent": True, "sent": True,
         "text": "🛡️ secwatch/AIDE — demo-laptop\n1 changement(s) non expliqué(s) par les paquets depuis le 03/12 03:41 :\n"
                 "🟠 modifié /etc/nginx/nginx.conf (config du paquet nginx modifiée)"},
        {"ts": int(NOW - 3 * DAY), "silent": True, "sent": True,
         "text": "📊 secwatch — résumé hebdo — demo-laptop\n✅ Intégrité des fichiers : 0 inexpliqué(s)\n✅ Antivirus : 0 menace(s)"},
    ]


def resources(windows):
    if windows:
        return {"units": [{"label": "Ce tableau de bord", "active": True, "mem": 31 << 20},
                          {"label": "Contrôles planifiés (seulement pendant leur exécution)", "active": False, "mem": None}],
                "disk": [{"label": "Bases, états et rapports secwatch", "bytes": 14 << 20}],
                "ram_note": "Les contrôles sont des tâches planifiées : ils ne consomment de la mémoire que pendant leur exécution.",
                "disk_note": "Defender et Windows Update font partie de Windows : non comptés."}
    return {"units": [{"label": "Netdata (performances + graphiques)", "active": True, "mem": 142 << 20},
                      {"label": "Veille du journal", "active": True, "mem": 18 << 20},
                      {"label": "Analyse du réseau (tshark)", "active": True, "mem": 71 << 20},
                      {"label": "Ce tableau de bord", "active": True, "mem": 27 << 20}],
            "disk": [{"label": "Netdata (historique)", "bytes": 610 << 20},
                     {"label": "Signatures ClamAV", "bytes": 345 << 20},
                     {"label": "Base AIDE + rapports", "bytes": 61 << 20},
                     {"label": "Analyse du réseau + captures", "bytes": 27 << 20}],
            "ram_note": "Mémoire comptée par systemd (cache inclus). Les scans nocturnes ne consomment de la RAM que pendant leur exécution.",
            "disk_note": "Historique Netdata plafonné à ~900 Mo (7 j détaillé, 3 mois, 2 ans)."}


def perf(rng):
    n, r = 150, random.Random(rng)
    t0 = int(NOW) - rng
    xs = [t0 + i * rng // n for i in range(n)]

    def wave(base, amp, noise, period=0.35):
        return [max(0, base + amp * math.sin(i * period / 6) + r.uniform(-noise, noise)) for i in range(n)]
    cpu, temp, nvme, load = wave(14, 8, 6), wave(52, 7, 3), wave(38, 3, 1), wave(1.1, .6, .3)
    used, rx, tx, rd, wr = wave(48, 6, 2), wave(3200, 2500, 1500), wave(400, 300, 200), wave(4000, 3000, 2500), wave(6000, 4000, 3000)
    bat = [max(20, 95 - i * 0.4) for i in range(n)]

    def series(labels, cols):
        return {"labels": ["time"] + labels, "data": [[xs[i]] + [c[i] for c in cols] for i in reversed(range(n))][::-1]}
    return {
        "cpu": series(["user", "system"], [[c * .7 for c in cpu], [c * .3 for c in cpu]]),
        "ram": series(["free", "used", "cached", "buffers"], [[100 - u - 20 for u in used], used, [18] * n, [2] * n]),
        "temp": series(["temp"], [temp]), "nvme": series(["temp"], [nvme]), "battery": series(["capacity"], [bat]),
        "net": series(["received", "sent"], [rx, tx]), "io": series(["reads", "writes"], [rd, wr]),
        "load": series(["load1"], [load]),
    }
