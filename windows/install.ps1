# secwatch — installation Windows 10/11 (PowerShell en administrateur). Idempotent.
#
#   Set-ExecutionPolicy -Scope Process Bypass
#   .\windows\install.ps1
#
# Prérequis : Python 3.8+ installé « pour tous les utilisateurs » (dans Program Files),
# par exemple : winget install -e --id Python.Python.3.12 --scope machine
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [string]$Python = ""
)
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$Lib = Join-Path $env:ProgramFiles "secwatch"
$Data = Join-Path $env:ProgramData "secwatch"
function Step($m) { Write-Host "`n==> $m" -ForegroundColor Cyan }
function Warn($m) { Write-Host "  ! $m" -ForegroundColor Yellow }

# ------------------------------------------------------------------ Python
Step "1/7 Python"
if (-not $Python) {
    $cands = @()
    $cands += Get-ChildItem "$env:ProgramFiles\Python3*\python.exe" -ErrorAction SilentlyContinue | Sort-Object FullName -Descending | ForEach-Object FullName
    $py = Get-Command py.exe -ErrorAction SilentlyContinue
    if ($py) { try { $cands += (& $py.Source -3 -c "import sys;print(sys.executable)" 2>$null) } catch {} }
    $Python = $cands | Where-Object { $_ -and (Test-Path $_) } | Select-Object -First 1
}
if (-not $Python) {
    throw "Python introuvable. Installez-le pour tous les utilisateurs : winget install -e --id Python.Python.3.12 --scope machine"
}
# Les tâches tournent en SYSTEM : un python.exe modifiable par un simple utilisateur
# (installation dans le profil) permettrait une élévation de privilèges.
if ($Python -like "$env:SystemDrive\Users\*") {
    throw "Python est installé dans un profil utilisateur ($Python). Réinstallez-le pour tous les utilisateurs (--scope machine)."
}
$ver = & $Python -c "import sys;print('%d.%d' % sys.version_info[:2])"
if ([version]$ver -lt [version]"3.8") { throw "Python $ver trop ancien (3.8 minimum)." }
Write-Host "  $Python (Python $ver)"

# ------------------------------------------------------------ fichiers
Step "2/7 Fichiers ($Lib, $Data)"
New-Item -ItemType Directory -Force -Path $Lib, $Data, "$Data\state", "$Data\reports" | Out-Null
Copy-Item -Force "$Root\src\common\*" $Lib
Copy-Item -Force "$Root\src\windows\*" $Lib
# Données : SYSTEM et Administrateurs uniquement (le sujet ntfy est un secret).
& icacls $Data /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" /T /Q | Out-Null
& icacls $Lib /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-32-545:(OI)(CI)RX" /T /Q | Out-Null

Step "3/7 Sujet ntfy (notifications sur le téléphone)"
$envFile = Join-Path $Data "ntfy.env"
if (-not (Test-Path $envFile) -or (Get-Item $envFile).Length -eq 0) {
    $topic = "sw-" + (& $Python -I -c "import secrets;print(secrets.token_urlsafe(18).replace('_','x').replace('-','y'))")
    [IO.File]::WriteAllText($envFile, "NTFY_SERVER=https://ntfy.sh`nNTFY_TOPIC=$topic`n", (New-Object Text.UTF8Encoding $false))
    Write-Host "`n  Sujet ntfy créé (gardez-le secret : quiconque le connaît peut lire vos alertes) :`n"
    Write-Host "      $topic`n" -ForegroundColor Green
    Write-Host "  Installez l'appli ntfy (Android / iOS) et abonnez-vous à ce sujet."
    Write-Host "  Il reste lisible plus tard (en administrateur) dans $envFile"
    Remove-Variable topic
}
$ini = Join-Path $Data "secwatch.ini"
if (-not (Test-Path $ini)) { Copy-Item "$Root\secwatch.example.ini" $ini }

# ------------------------------------------------------------- audit
Step "4/7 Journalisation (audit des connexions et des comptes)"
# GUID des sous-catégories : indépendants de la langue de Windows.
& auditpol /set /subcategory:"{0CCE9215-69AE-11D9-BED3-505054503030}" /failure:enable | Out-Null   # Ouverture de session
& auditpol /set /subcategory:"{0CCE9217-69AE-11D9-BED3-505054503030}" /failure:enable | Out-Null   # Verrouillage du compte
& auditpol /set /subcategory:"{0CCE9235-69AE-11D9-BED3-505054503030}" /success:enable /failure:enable | Out-Null  # Gestion des comptes
& auditpol /set /subcategory:"{0CCE9237-69AE-11D9-BED3-505054503030}" /success:enable | Out-Null   # Gestion des groupes de sécurité
try { & wevtutil sl "Microsoft-Windows-Partition/Diagnostic" /e:true 2>$null } catch {}
Write-Host "  échecs de connexion, verrouillages, comptes et groupes : journalisés"

# ------------------------------------------------------------- tâches
Step "5/7 Tâches planifiées (\secwatch\, compte SYSTEM)"
$principal = New-ScheduledTaskPrincipal -UserId "S-1-5-18" -LogonType ServiceAccount -RunLevel Highest
function Register-Secwatch($name, $script, $trigger, [string]$extra = "", [int]$hours = 4, [int]$prio = 7) {
    $arg = "-I `"$Lib\$script`" $extra".Trim()
    $action = New-ScheduledTaskAction -Execute $Python -Argument $arg -WorkingDirectory $Lib
    $set = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
        -MultipleInstances IgnoreNew -Priority $prio -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 20) `
        -ExecutionTimeLimit (New-TimeSpan -Hours $hours)
    Register-ScheduledTask -TaskPath "\secwatch\" -TaskName $name -Action $action -Trigger $trigger `
        -Principal $principal -Settings $set -Force | Out-Null
    Write-Host "  \secwatch\$name"
}
function Every($minutes) {
    $t = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(2) -RepetitionInterval (New-TimeSpan -Minutes $minutes)
    $t
}
function Daily($at) { New-ScheduledTaskTrigger -Daily -At $at -RandomDelay (New-TimeSpan -Minutes 30) }
function Weekly($day, $at) { New-ScheduledTaskTrigger -Weekly -DaysOfWeek $day -At $at -RandomDelay (New-TimeSpan -Minutes 30) }

Register-Secwatch "integrity"     "secwatch-integrity"  (Daily "03:30")              -hours 3
Register-Secwatch "defender"      "secwatch-defender"   (Daily "04:15")              -hours 6
Register-Secwatch "defender-full" "secwatch-defender"   (Weekly Saturday "05:00") "--full" -hours 10
Register-Secwatch "updates"       "secwatch-updates"    (Daily "09:00")              -hours 1  -prio 6
Register-Secwatch "hardening"     "secwatch-hardening"  (Weekly Monday "10:00")      -hours 1  -prio 6
Register-Secwatch "ports"         "secwatch-ports"      (Every 10)                   -hours 1  -prio 6
Register-Secwatch "events"        "secwatch-events"     (Every 5)                    -hours 1  -prio 6
Register-Secwatch "publish"       "secwatch-report"     (Every 15) "publish"         -hours 1  -prio 6
Register-Secwatch "digest"        "secwatch-report"     (Weekly Monday "09:30") "digest" -hours 1 -prio 6

# Tableau de bord : au démarrage, sans limite de durée, relancé s'il s'arrête.
$action = New-ScheduledTaskAction -Execute $Python -Argument "-I `"$Lib\secwatch-dashboard`"" -WorkingDirectory $Lib
$set = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
    -MultipleInstances IgnoreNew -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero)
Register-ScheduledTask -TaskPath "\secwatch\" -TaskName "dashboard" -Action $action -Trigger (New-ScheduledTaskTrigger -AtStartup) `
    -Principal $principal -Settings $set -Force | Out-Null
Write-Host "  \secwatch\dashboard"

# ------------------------------------------------------------- démarrage
Step "6/7 Test ntfy"
& $Python -I "$Lib\secwatch-report" test
if ($LASTEXITCODE -eq 0) { Write-Host "  Message de test envoyé : vérifiez votre téléphone." } else { Warn "envoi ntfy impossible (réseau ? pare-feu ?)" }

Step "7/7 Premiers contrôles (en arrière-plan)"
Start-ScheduledTask -TaskPath "\secwatch\" -TaskName "dashboard"
foreach ($t in "ports", "events", "integrity", "updates", "hardening", "defender") {
    Start-ScheduledTask -TaskPath "\secwatch\" -TaskName $t
}
$port = & $Python -I -c "import sys;sys.path.insert(0,r'$Lib');from secwatch_common import config;print(config().get('dashboard','port'))"
Write-Host @"

Installation terminée.
  Tableau de bord : http://127.0.0.1:$port
  Tâches          : Planificateur de tâches › Bibliothèque › secwatch
  Données         : $Data   (administrateurs uniquement)
La base d'intégrité initiale se construit maintenant (quelques minutes).
"@
