<#
.SYNOPSIS
  Reads, turns on, or restores Windows Firewall logging of BLOCKED connections, so that blocked
  inbound attempts (for example a port scan) are written to the firewall log file.

.DESCRIPTION
  -Status   show the current setting for the Domain, Private and Public profiles (read-only)
  -Enable   save the ORIGINAL value of each profile, then turn on "log blocked connections"
            (log file location and size are NOT changed; allowed traffic is NOT logged)
  -Restore  put every profile back exactly as the backup says, verify it, delete the backup
  -DryRun   with -Enable or -Restore: show what would happen, change nothing
  Needs an Administrator PowerShell window.

.EXAMPLE
  .\firewall_logging.ps1 -Status
  .\firewall_logging.ps1 -Enable -DryRun
  .\firewall_logging.ps1 -Enable
  .\firewall_logging.ps1 -Restore
#>
[CmdletBinding()]
param([switch]$Status, [switch]$Enable, [switch]$Restore, [switch]$DryRun)

$ErrorActionPreference = "Stop"
$Backup = Join-Path $env:ProgramData "SOCAgent_firewall_backup.json"

function Test-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    return ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-Profiles { return @(Get-NetFirewallProfile -All | ForEach-Object { [pscustomobject]@{ Name = "$($_.Name)"; LogBlocked = "$($_.LogBlocked)"; LogFileName = "$($_.LogFileName)" } }) }

if (-not ($Status -or $Enable -or $Restore)) { throw "Choose one: -Status, -Enable or -Restore" }
if (-not (Test-Admin)) { throw "Run this in an Administrator PowerShell window (right-click PowerShell > Run as administrator)." }

$now = Get-Profiles

if ($Status) {
    $now | ForEach-Object { Write-Host "Firewall profile $($_.Name): log blocked connections = $($_.LogBlocked)   (log file: $($_.LogFileName))" }
    if (Test-Path $Backup) { Write-Host "(a backup of the original settings exists: $Backup)" }
    return
}

if ($Enable) {
    $off = @($now | Where-Object { $_.LogBlocked -ne "True" })
    if ($off.Count -eq 0) { Write-Host "Blocked-connection logging is already ON for every profile. Nothing to change."; return }
    $off | ForEach-Object { Write-Host "Profile $($_.Name): log blocked connections = $($_.LogBlocked)  ->  will become = True" }
    if ($DryRun) { Write-Host "Dry run only - nothing was changed."; return }
    if (-not (Test-Path $Backup)) {
        $b = [ordered]@{ recorded_at = (Get-Date).ToString("o")
                         profiles = @($now | ForEach-Object { [ordered]@{ name = $_.Name; original_log_blocked = $_.LogBlocked } }) }
        ($b | ConvertTo-Json -Depth 4) | Set-Content -Path $Backup -Encoding UTF8
    }
    foreach ($p in $off) { Set-NetFirewallProfile -Name $p.Name -LogBlocked True }
    $after = Get-Profiles
    if (@($after | Where-Object { $_.LogBlocked -ne "True" }).Count -gt 0) { throw "The setting did not change for every profile." }
    Write-Host "Done. Blocked-connection logging is ON. The original values are saved in $Backup" -ForegroundColor Green
    Write-Host "Log file: $(($after | Select-Object -First 1).LogFileName)"
    return
}

if ($Restore) {
    if (-not (Test-Path $Backup)) {
        Write-Host "No backup found, so this tool has not changed the firewall logging setting. Nothing to restore."
        return
    }
    $b = Get-Content $Backup -Raw | ConvertFrom-Json
    foreach ($p in @($b.profiles)) {
        $cur = ($now | Where-Object { $_.Name -eq $p.name }).LogBlocked
        Write-Host "Profile $($p.name): log blocked connections = $cur  ->  will be restored to = $($p.original_log_blocked)"
    }
    if ($DryRun) { Write-Host "Dry run only - nothing was changed."; return }
    foreach ($p in @($b.profiles)) { Set-NetFirewallProfile -Name $p.name -LogBlocked $p.original_log_blocked }
    $after = Get-Profiles
    foreach ($p in @($b.profiles)) {
        if (($after | Where-Object { $_.Name -eq $p.name }).LogBlocked -ne $p.original_log_blocked) {
            throw "The restore could not be verified for profile $($p.name). The backup file was kept: $Backup"
        }
    }
    Remove-Item $Backup -Force
    Write-Host "Restored. Firewall logging is back to its original settings." -ForegroundColor Green
}
