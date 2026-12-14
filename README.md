# secwatch

**Veille de sécurité pour un PC personnel, Linux ou Windows : antivirus, intégrité des fichiers, failles, ports, journaux. Alertes sur le téléphone et tableau de bord local.**

> 🇬🇧 *secwatch is a lightweight security watch for a personal computer (Linux or Windows). It schedules proven tools (ClamAV / Microsoft Defender, AIDE, rkhunter, Lynis, package CVE trackers…), sorts their findings so you only hear about what matters, pushes alerts to your phone through [ntfy](https://ntfy.sh), and serves a local dashboard on `127.0.0.1`. Pure Python standard library, no cloud account, no telemetry. The interface and messages are in French.*

secwatch n'est pas un antivirus de plus. Il **orchestre des outils reconnus**, déjà présents ou disponibles sur votre système, et fait le tri pour vous :

- un changement de fichier système qui correspond à une mise à jour officielle est **expliqué**, donc pas d'alerte ;
- un fichier modifié hors de toute mise à jour, ou un programme ajouté au démarrage, déclenche **une alerte, une seule fois** ;
- tout le reste est consultable dans le tableau de bord, sans bruit.

![Vue d'ensemble (Linux)](docs/screenshots/linux-overview.png)

<details>
<summary><b>Autres captures</b> (Windows, détails, performances, thème sombre)</summary>

| | |
|---|---|
| ![Windows](docs/screenshots/windows-overview.png) | ![Détails Windows](docs/screenshots/windows-details.png) |
| ![Détails Linux](docs/screenshots/linux-details.png) | ![Performances](docs/screenshots/linux-performance.png) |
| ![Alertes](docs/screenshots/linux-alerts.png) | ![Thème sombre](docs/screenshots/linux-overview-dark.png) |

*Toutes les captures utilisent le mode démo (`--demo`) : machine, utilisateur et alertes fictifs.*
</details>

---

## Ce qui est surveillé

| Contrôle | Linux | Windows | Fréquence |
|---|---|---|---|
| **Intégrité / persistance** | [AIDE](https://aide.github.io/) + tri par empreintes des paquets (pacman, dpkg, rpm) | Empreintes des pilotes, tâches planifiées, dossiers Démarrage, fichier hosts + registre (Run, services, Winlogon, IFEO…) ; tri par signature Microsoft | chaque nuit |
| **Antivirus** | [ClamAV](https://www.clamav.net/) : scan incrémental des dossiers personnels + supports amovibles, complet le samedi | Microsoft Defender : scan rapide, complet le samedi, état de la protection en temps réel | chaque nuit |
| **Failles connues** | `arch-audit` / `debsecan` / `dnf updateinfo` : paquets vulnérables **avec correctif disponible** | Windows Update : mises à jour de sécurité critiques/importantes en attente | chaque matin |
| **Rootkits** | [rkhunter](https://rkhunter.sourceforge.net/) | (couvert par Defender) | dimanche |
| **Durcissement** | [Lynis](https://cisofy.com/lynis/) : indice /100 + avertissements | Audit intégré : pare-feu, UAC, BitLocker, Secure Boot, SMBv1, RDP, LSA… indice /100 | mensuel / hebdo |
| **Ports réseau** | Nouveau service joignable depuis le réseau (`ss`) | Idem (`Get-NetTCPConnection`) | 10 min |
| **Analyse du réseau** | [tshark](https://www.wireshark.org/docs/man-pages/tshark.html) (métadonnées uniquement) : domaines résolus, trafic en clair, usurpation ARP, domaines aléatoires et tunnels DNS, résolveurs contournés ; capture `.pcapng` à la demande pour Wireshark | — | continu |
| **Journaux** | journald en continu : échecs de connexion/sudo, verrouillages, OOM, clé USB, comptes modifiés | Journal d'événements : 4625, 4740, 4720-4738, saturation mémoire, disque amovible | continu / 5 min |
| **Performances** *(facultatif)* | [Netdata](https://github.com/netdata/netdata) local : CPU, RAM, température, batterie, réseau, disque, historique 2 ans | Netdata pour Windows si installé | continu |

**Résumé hebdomadaire** chaque lundi, alerte si un contrôle **échoue ou ne tourne plus**, et **rattrapage** automatique des scans manqués (PC éteint la nuit).

### Les alertes

Elles arrivent sur le téléphone via **ntfy** (application libre Android/iOS, sans compte) :

- 🔴 **urgente** (sonne même en mode Ne pas déranger) : fichier sensible modifié, nouveau programme au démarrage, menace détectée, protection coupée, nouveau port ouvert, échec de connexion, usurpation ARP de la passerelle, domaine au nom aléatoire…
- 🟠 **haute** : changement inexpliqué hors zone sensible, signatures périmées, mot de passe envoyé en clair, DNS qui contourne le résolveur du système…
- **discrète** : premiers scans de référence, résumé hebdo quand tout va bien.

Limite de 10 messages par heure pour la veille des journaux, regroupement par minute. Chaque alerte est aussi archivée dans le tableau de bord.

---

## Installation

### Linux

Prérequis : **systemd**, **Python 3.8+**, et une distribution Arch, Debian/Ubuntu ou Fedora (ou une dérivée).

```bash
git clone https://github.com/lanlanndn/secwatch.git
cd secwatch
sudo ./linux/install.sh                       # installation standard (avec Netdata)
sudo ./linux/install.sh --no-netdata          # sans les graphiques de performance
sudo ./linux/install.sh --no-network          # sans l'analyse du réseau (tshark)
sudo ./linux/install.sh --with-cockpit --with-opensnitch   # + console web Cockpit + pare-feu applicatif
```

L'installateur :
1. installe les paquets (`aide clamav rkhunter lynis` + `arch-audit` / `debsecan`, `netdata` et `tshark` / `wireshark-cli`). Sous **Arch**, AIDE vient de l'AUR : installez-le d'abord (`yay -S aide`) ;
2. génère un **sujet ntfy aléatoire** et l'affiche **une fois** : abonnez-vous-y dans l'appli ntfy ;
3. copie les scripts dans `/usr/local/lib/secwatch`, la configuration dans `/etc/secwatch` (droits `root` uniquement) ;
4. génère la configuration AIDE pour chaque dossier personnel, installe les unités systemd (durcies : `ProtectSystem`, `NoNewPrivileges`, `DynamicUser` quand c'est possible…) ;
5. envoie un message de test et lance les premiers scans en arrière-plan.

Mise à jour : `git pull && sudo ./linux/update.sh`

### Windows 10 / 11

Prérequis : **Python 3.8+ installé pour tous les utilisateurs**. Les tâches tournent en compte SYSTEM : un Python placé dans votre profil serait modifiable sans droits d'administrateur, et l'installateur le refuse.

```powershell
# PowerShell en administrateur
winget install -e --id Python.Python.3.12 --scope machine
git clone https://github.com/lanlanndn/secwatch.git    # ou « Code › Download ZIP » puis extraire
cd secwatch
Set-ExecutionPolicy -Scope Process Bypass
.\windows\install.ps1
```

L'installateur :
1. copie les scripts dans `C:\Program Files\secwatch` et les données dans `C:\ProgramData\secwatch` (accès **SYSTEM + Administrateurs** uniquement) ;
2. génère et affiche le **sujet ntfy** ;
3. active l'**audit** nécessaire (échecs de connexion, verrouillages, gestion des comptes et groupes) via `auditpol`, par GUID, donc indépendant de la langue de Windows ;
4. crée les **tâches planifiées** dans `\secwatch\` (Planificateur de tâches), dont le tableau de bord au démarrage ;
5. envoie un message de test et lance les premiers contrôles.

> ⚠️ **État de la version Windows** : elle a été écrite et relue avec soin (API stables, sorties JSON de PowerShell plutôt que du texte traduit), et ses analyseurs sont couverts par les tests. Elle n'a **pas encore été éprouvée sur de nombreuses machines Windows réelles**. Les retours (issues) sont bienvenus.

---

## Utilisation

| | Linux | Windows |
|---|---|---|
| Tableau de bord | http://127.0.0.1:19990 | http://127.0.0.1:19990 |
| Lancer un contrôle | bouton « Lancer maintenant », ou `sudo systemctl start secwatch-aide` | bouton, ou `Start-ScheduledTask -TaskPath \secwatch\ -TaskName integrity` |
| Prochains passages | `systemctl list-timers 'secwatch-*'` | Planificateur de tâches › secwatch |
| Journaux | `journalctl -u 'secwatch-*' -f` | Observateur d'événements › Planificateur de tâches |
| Tester toutes les alertes | `sudo ./linux/test-alerts.sh` (EICAR, faux setuid, port ouvert, mauvais mot de passe… tous préfixés 🧪 TEST) | `& "C:\Program Files\Python312\python.exe" -I "C:\Program Files\secwatch\secwatch-report" test` |

**Mode démo**, pour découvrir l'interface sans rien installer (données fictives) :

```bash
python3 src/common/secwatch-dashboard --demo --port=19995            # version Linux
python3 src/common/secwatch-dashboard --demo=windows --port=19996    # version Windows
```

### Configuration (facultative)

`/etc/secwatch/secwatch.ini` ou `C:\ProgramData\secwatch\secwatch.ini`. Voir [`secwatch.example.ini`](secwatch.example.ini) :

```ini
[general]
users = auto                 ; ou : alice, bob
[antivirus]
folders = Downloads, Desktop, Documents
[integrity]
explained_by_unit = /etc/hosts:mon-blocage-pub.service   ; service autorisé à modifier un fichier
[dashboard]
port = 19990
```

Serveur ntfy auto-hébergé ou protégé par jeton : éditez `ntfy.env` (`NTFY_SERVER=…`, `NTFY_TOKEN=…`).

---

## Fonctionnement

```
  planificateur (systemd timers / Planificateur de tâches)
        │
        ▼
  secwatch-<contrôle>  ──▶  outil (aide, clamscan, Defender, Lynis…)
        │                       │
        │  tri : expliqué / info / alerte (🔴 sensible, 🟠 autre)
        ▼
  status.json par contrôle ──▶ tableau de bord 127.0.0.1:19990 (lecture)
        │                └──▶ Netdata statsd (graphiques, facultatif)
        ▼
  ntfy (une seule fois par nouveauté) ──▶ téléphone
```

- **Bibliothèque standard Python uniquement** : rien à `pip install`, aucune dépendance tierce à surveiller.
- **Une alerte par nouveauté** : la base d'intégrité est remplacée après chaque scan, les avertissements déjà signalés (CVE, rkhunter, Lynis, ports) sont mémorisés.
- **Code commun aux deux systèmes** : notifications, ports, résumé, tableau de bord. Contrôles spécifiques dans `src/linux` et `src/windows`.

```
src/common/    secwatch_common.py, secwatch-ports, secwatch-report, secwatch-dashboard, dashboard.html
src/linux/     secwatch-aide, -clamav, -cve, -journal, -rkhunter, -lynis, -net
src/windows/   secwatch-integrity, -defender, -updates, -events, -hardening, secwatch_win.py
linux/         install.sh, update.sh, uninstall.sh, test-alerts.sh, systemd/, conf/, netdata/
windows/       install.ps1, uninstall.ps1
demo/          données fictives du mode démo
tests/         python3 -m unittest discover tests
```

### Analyse du réseau (Linux)

Le service `secwatch-net` lit le trafic de l'interface principale (Wi-Fi ou Ethernet) avec `dumpcap`, le passe à `tshark` **en mémoire**, et ne garde que des métadonnées : noms DNS demandés, adresses et ports, nom TLS (SNI), volumes par protocole, couples IP / MAC du réseau local. **Aucun contenu n'est enregistré.** Le tableau de bord gagne un onglet « Réseau » :

- volume par protocole (chiffré, QUIC, DNS, en clair) sur 1 h, 24 h ou 7 jours ;
- nouveaux domaines (jamais résolus avant sur la machine), principales destinations ;
- trafic en clair (HTTP, FTP, Telnet, POP3…) et état du réseau local (passerelle, appareils, conflits ARP) ;
- bouton **« Capturer maintenant »** (30 s, 60 s ou 5 min) : fichier `.pcapng` complet à ouvrir dans Wireshark, lisible par root seulement, supprimé après 7 jours (10 fichiers et 200 Mo par capture au plus).

| Alerte | Quand |
|---|---|
| 🔴 Usurpation ARP | la passerelle répond avec une autre adresse MAC pendant la même connexion (changer de réseau ne déclenche rien) |
| 🔴 Domaine aléatoire / tunnel DNS | nom typique d'un logiciel malveillant qui cherche son serveur, ou requêtes aux sous-domaines longs et aléatoires |
| 🟠 Identifiants en clair | en-tête HTTP `Authorization`, `PASS` FTP ou POP3, session Telnet (le secret lui-même n'est jamais conservé) |
| 🟠 Résolveur contourné | requêtes DNS envoyées à un serveur qui n'est pas celui du système |

Les 24 premières heures servent d'apprentissage : tous les domaines y sont « nouveaux ». Réglages dans `[network]` de `secwatch.ini` (interface, domaines à ignorer, résolveurs autorisés). Limites : le DNS chiffré (DoH, DoT) d'un navigateur n'est pas visible, et l'origine d'un paquet (quel programme) n'est pas connue. Le service tourne en root réduit aux seuls droits de capture (`CAP_NET_RAW`, `CAP_NET_ADMIN`), avec 30 % d'un cœur et 256 Mo de RAM au plus.

### Sécurité du tableau de bord

- Écoute **uniquement sur `127.0.0.1`**, jamais sur le réseau.
- Vérification des en-têtes `Host` (contre le DNS rebinding) et `Origin`, **jeton aléatoire** régénéré à chaque démarrage pour le seul bouton d'action (relancer un contrôle de la liste blanche), CSP stricte, `X-Frame-Options: DENY`.
- Sous Linux, service systemd sans privilèges (`CapabilityBoundingSet=CAP_DAC_READ_SEARCH`, `IPAddressAllow=localhost`, système de fichiers en lecture seule…).
- Le **sujet ntfy n'est jamais journalisé** ni affiché dans les erreurs. Quiconque le connaît peut lire vos alertes : traitez-le comme un mot de passe, ou utilisez un serveur ntfy privé avec jeton.

### Ressources

Linux : ~50 Mo de RAM en permanence (veille du journal + tableau de bord), plus Netdata (~150 Mo) s'il est installé, et l'analyse du réseau (~60 à 120 Mo, un peu de CPU proportionnel au trafic). Les scans nocturnes tournent en priorité minimale (CPU et disque). Disque : ~400 Mo de signatures ClamAV, ~60 Mo de base AIDE, historique Netdata plafonné à ~900 Mo.
Windows : le tableau de bord (~30 Mo) ; les contrôles ne consomment que pendant leur exécution.

---

## Désinstallation

```bash
sudo ./linux/uninstall.sh            # les paquets (aide, clamav…) sont conservés
```
```powershell
.\windows\uninstall.ps1              # -KeepData pour garder l'historique et le sujet ntfy
```
Sous Windows, les réglages d'audit restent activés (sans risque). Pour revenir aux valeurs par défaut : `auditpol /clear` (réinitialise **toute** la stratégie d'audit locale).

## Limites

- secwatch **détecte et prévient**, il ne bloque rien et ne supprime aucun fichier. Il complète (sans les remplacer) les mises à jour régulières, un pare-feu et des sauvegardes.
- Un attaquant **root/administrateur** peut le désactiver : l'alerte « contrôle qui ne tourne plus » du résumé hebdomadaire rend cela visible, sans l'empêcher.
- Interface et messages en **français**.

## Licence

[MIT](LICENSE)
