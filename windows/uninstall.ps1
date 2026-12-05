# secwatch — désinstallation Windows (PowerShell en administrateur).
#   .\windows\uninstall.ps1            supprime tâches, programme et données
#   .\windows\uninstall.ps1 -KeepData  conserve C:\ProgramData\secwatch (sujet ntfy, historique)
#Requires -RunAsAdministrator
param([switch]$KeepData)
$ErrorActionPreference = "Stop"
Get-ScheduledTask -TaskPath "\secwatch\" -ErrorAction SilentlyContinue | ForEach-Object {
    Stop-ScheduledTask -TaskPath "\secwatch\" -TaskName $_.TaskName -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskPath "\secwatch\" -TaskName $_.TaskName -Confirm:$false
}
try { $s = New-Object -ComObject Schedule.Service; $s.Connect(); $s.GetFolder("\").DeleteFolder("secwatch", 0) } catch {}
Remove-Item -Recurse -Force (Join-Path $env:ProgramFiles "secwatch") -ErrorAction SilentlyContinue
if (-not $KeepData) { Remove-Item -Recurse -Force (Join-Path $env:ProgramData "secwatch") -ErrorAction SilentlyContinue }
Write-Host "secwatch retiré. Les réglages d'audit (auditpol) activés à l'installation sont conservés :"
Write-Host "ils sont sans risque et utiles ; voir README pour les remettre par défaut."
