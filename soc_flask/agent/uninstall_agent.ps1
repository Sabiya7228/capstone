<#
.SYNOPSIS
  Completely removes the SOC monitoring agent from THIS computer.

.DESCRIPTION
  Stops and deletes the 'SOCAgent' scheduled task, then deletes C:\ProgramData\SOCAgent.
  If the install recorded any Windows setting it had changed (audit policy, firewall logging in
  later phases), those are listed here from install_manifest.json. This Phase 2 version changes
  no such setting, so there is nothing to restore.

.EXAMPLE
  .\uninstall_agent.ps1 -DryRun     # show what would be removed, change nothing
  .\uninstall_agent.ps1             # remove (Administrator window)
  .\uninstall_agent.ps1 -KeepLogs   # remove everything except the logs folder
#>
[CmdletBinding()]
param(
    [switch]$KeepLogs,
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"
$TaskName     = "SOCAgent"
$InstallDir   = Join-Path $env:ProgramData "SOCAgent"
$ManifestPath = Join-Path $InstallDir "install_manifest.json"

function Test-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    return ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

$task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
$folderExists = Test-Path $InstallDir

Write-Host ""
Write-Host "=== SOC agent removal plan ===" -ForegroundColor Cyan
if ($task)         { Write-Host "  will stop and delete the scheduled task '$TaskName'" } else { Write-Host "  scheduled task '$TaskName': not found (nothing to remove)" }
if ($folderExists) { Write-Host "  will delete the folder $InstallDir" } else { Write-Host "  folder $InstallDir : not found (nothing to remove)" }
if ($KeepLogs)     { Write-Host "  (the logs folder will be kept)" }

$pending = @()
if ((Test-Path $ManifestPath) -and (Test-Admin)) {
    $m = Get-Content $ManifestPath -Raw | ConvertFrom-Json
    if ($m.settings_changed) { $pending = @($m.settings_changed) }
}
if ($pending.Count -gt 0) {
    Write-Host "  Windows settings this install had changed (recorded with their original values):" -ForegroundColor Yellow
    $pending | ForEach-Object { Write-Host "    $($_ | ConvertTo-Json -Compress)" }
    Write-Host "  This version of the script cannot restore them automatically. Do NOT delete the manifest;" -ForegroundColor Red
    Write-Host "  ask for the matching restore script." -ForegroundColor Red
} else {
    Write-Host "  Windows settings to restore: none (this install changed no audit, firewall or network setting)" -ForegroundColor Green
}
Write-Host ""

if ($DryRun) { Write-Host "Dry run only - nothing was changed."; return }
if (-not (Test-Admin)) { throw "Run this in an Administrator PowerShell window (right-click PowerShell > Run as administrator)." }
if ($pending.Count -gt 0) { throw "Recorded Windows settings need restoring first. Nothing was removed." }
if ((-not $task) -and (-not $folderExists)) { Write-Host "Nothing is installed. Done."; return }
$answer = Read-Host "Type YES to remove the agent"
if ($answer -ne "YES") { Write-Host "Cancelled. Nothing was changed."; return }

if ($task) {
    Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
}
# make sure no agent process is left running
Get-CimInstance Win32_Process -Filter "Name='python.exe' OR Name='pythonw.exe'" |
    Where-Object { $_.CommandLine -like "*soc_agent.py*" } |
    ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
Start-Sleep -Seconds 1

if ($folderExists) {
    if ($KeepLogs) {
        Get-ChildItem $InstallDir -Force | Where-Object { $_.Name -ne "logs" } | Remove-Item -Recurse -Force
    } else {
        Remove-Item $InstallDir -Recurse -Force
    }
}

Write-Host ""
$leftTask   = [bool](Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue)
$leftProc   = [bool](Get-CimInstance Win32_Process -Filter "Name='python.exe' OR Name='pythonw.exe'" | Where-Object { $_.CommandLine -like "*soc_agent.py*" })
$leftFolder = (Test-Path $InstallDir) -and (-not $KeepLogs)
if ($leftTask -or $leftProc -or $leftFolder) {
    Write-Host "Something is still there: task=$leftTask process=$leftProc folder=$leftFolder" -ForegroundColor Red
    exit 1
}
Write-Host "Removed. No scheduled task, no running agent, no files left. Your Windows settings were not touched." -ForegroundColor Green
