<#
.SYNOPSIS
  Completely removes the SOC monitoring agent from THIS computer and RESTORES the Windows settings
  that the install changed (audit policy, firewall logging).

.DESCRIPTION
  1. restores every Windows setting that was changed (each is verified; if a restore fails, NOTHING is deleted)
  2. stops and deletes the 'SOCAgent' scheduled task
  3. deletes C:\ProgramData\SOCAgent
  4. verifies that nothing is left

.EXAMPLE
  .\uninstall_agent.ps1 -DryRun     # show what would be removed/restored, change nothing
  .\uninstall_agent.ps1             # remove (Administrator window)
  .\uninstall_agent.ps1 -KeepLogs   # keep the logs folder
#>
[CmdletBinding()]
param([switch]$KeepLogs, [switch]$DryRun)

$ErrorActionPreference = "Stop"
$TaskName   = "SOCAgent"
$InstallDir = Join-Path $env:ProgramData "SOCAgent"
$Restorers = @(
    [pscustomobject]@{ Name = "audit_logon";      File = "audit_logon.ps1";      Backup = (Join-Path $env:ProgramData "SOCAgent_audit_backup.json");    What = "Windows audit policy 'Logon'" },
    [pscustomobject]@{ Name = "firewall_logging"; File = "firewall_logging.ps1"; Backup = (Join-Path $env:ProgramData "SOCAgent_firewall_backup.json"); What = "Windows Firewall blocked-connection logging" }
)

function Test-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    return ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}
function Find-Helper($file) {
    foreach ($dir in @($PSScriptRoot, $InstallDir)) {
        $p = Join-Path $dir $file
        if (Test-Path $p) { return $p }
    }
    return $null
}

$task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
$folderExists = Test-Path $InstallDir
$toRestore = @($Restorers | Where-Object { Test-Path $_.Backup })

Write-Host ""
Write-Host "=== SOC agent removal plan ===" -ForegroundColor Cyan
if ($toRestore.Count -gt 0) {
    Write-Host "  will FIRST restore these Windows settings to their original values:" -ForegroundColor Yellow
    foreach ($r in $toRestore) {
        Write-Host "    $($r.What)"
        $h = Find-Helper $r.File
        if ($h) { try { & $h -Restore -DryRun | ForEach-Object { Write-Host "        $_" } } catch { Write-Host "        (open an Administrator window to see details)" } }
        else    { Write-Host "        WARNING: $($r.File) not found - copy it next to this script" -ForegroundColor Red }
    }
} else {
    Write-Host "  Windows settings to restore: none recorded (this install changed none, or they were already restored)" -ForegroundColor Green
}
if ($task)         { Write-Host "  will stop and delete the scheduled task '$TaskName'" } else { Write-Host "  scheduled task '$TaskName': not found (nothing to remove)" }
if ($folderExists) { Write-Host "  will delete the folder $InstallDir" } else { Write-Host "  folder $InstallDir : not found (nothing to remove)" }
if ($KeepLogs)     { Write-Host "  (the logs folder will be kept)" }
Write-Host ""

if ($DryRun) { Write-Host "Dry run only - nothing was changed."; return }
if (-not (Test-Admin)) { throw "Run this in an Administrator PowerShell window (right-click PowerShell > Run as administrator)." }
if ((-not $task) -and (-not $folderExists) -and ($toRestore.Count -eq 0)) { Write-Host "Nothing is installed. Done."; return }
$answer = Read-Host "Type YES to remove the agent and restore the settings"
if ($answer -ne "YES") { Write-Host "Cancelled. Nothing was changed."; return }

# 1. restore Windows settings FIRST; if any restore fails, stop before deleting anything
foreach ($r in $toRestore) {
    $h = Find-Helper $r.File
    if (-not $h) { throw "Cannot restore $($r.What): $($r.File) was not found. Nothing was removed." }
    & $h -Restore
}

# 2. task + any running agent
if ($task) {
    Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
}
Get-CimInstance Win32_Process -Filter "Name='python.exe' OR Name='pythonw.exe'" |
    Where-Object { $_.CommandLine -like "*soc_agent.py*" } |
    ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
Start-Sleep -Seconds 1

# 3. files
if ($folderExists) {
    if ($KeepLogs) { Get-ChildItem $InstallDir -Force | Where-Object { $_.Name -ne "logs" } | Remove-Item -Recurse -Force }
    else { Remove-Item $InstallDir -Recurse -Force }
}

# 4. verify
Write-Host ""
$leftTask   = [bool](Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue)
$leftProc   = [bool](Get-CimInstance Win32_Process -Filter "Name='python.exe' OR Name='pythonw.exe'" | Where-Object { $_.CommandLine -like "*soc_agent.py*" })
$leftFolder = (Test-Path $InstallDir) -and (-not $KeepLogs)
$leftBackup = @($Restorers | Where-Object { Test-Path $_.Backup }).Count -gt 0
if ($leftTask -or $leftProc -or $leftFolder -or $leftBackup) {
    Write-Host "Something is still there: task=$leftTask process=$leftProc folder=$leftFolder settings-backup=$leftBackup" -ForegroundColor Red
    exit 1
}
Write-Host "Removed. No scheduled task, no running agent, no files left, and the Windows settings are back to their original values." -ForegroundColor Green
