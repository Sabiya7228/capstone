<#
.SYNOPSIS
  Reads, turns on, or restores the Windows "Audit Logon" FAILURE setting, so that failed logons are
  written to the Security log as event 4625.

.DESCRIPTION
  -Status   show the current setting (read-only)
  -Enable   save the ORIGINAL setting to a backup file, then turn on failure auditing
            (success auditing is left exactly as it was)
  -Restore  put the setting back exactly as the backup says, verify it, delete the backup
  -DryRun   with -Enable or -Restore: show what would happen, change nothing
  Needs an Administrator PowerShell window. English Windows only.

.EXAMPLE
  .\audit_logon.ps1 -Status
  .\audit_logon.ps1 -Enable -DryRun
  .\audit_logon.ps1 -Enable
  .\audit_logon.ps1 -Restore
#>
[CmdletBinding()]
param([switch]$Status, [switch]$Enable, [switch]$Restore, [switch]$DryRun)

$ErrorActionPreference = "Stop"
$Backup = Join-Path $env:ProgramData "SOCAgent_audit_backup.json"

function Test-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    return ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-LogonAudit {
    $out = & auditpol.exe /get /subcategory:"Logon" /r 2>&1
    if ($LASTEXITCODE -ne 0) { throw "auditpol could not read the setting: $out" }
    $row = @($out | Where-Object { $_ -and ("$_").Trim() } | ConvertFrom-Csv)[0]
    $text = $row."Inclusion Setting"
    $flags = switch ($text) {
        "No Auditing"         { @{ Success = $false; Failure = $false } }
        "Success"             { @{ Success = $true;  Failure = $false } }
        "Failure"             { @{ Success = $false; Failure = $true  } }
        "Success and Failure" { @{ Success = $true;  Failure = $true  } }
        default               { throw "Unrecognised audit setting '$text' (this tool supports English Windows only)." }
    }
    return [pscustomobject]@{ Text = $text; Success = $flags.Success; Failure = $flags.Failure }
}

function Set-LogonAudit([bool]$Success, [bool]$Failure) {
    $s = "disable"; if ($Success) { $s = "enable" }
    $f = "disable"; if ($Failure) { $f = "enable" }
    & auditpol.exe /set /subcategory:"Logon" /success:$s /failure:$f | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "auditpol could not change the setting." }
}

if (-not ($Status -or $Enable -or $Restore)) { throw "Choose one: -Status, -Enable or -Restore" }
if (-not (Test-Admin)) { throw "Run this in an Administrator PowerShell window (right-click PowerShell > Run as administrator)." }

$now = Get-LogonAudit

if ($Status) {
    Write-Host "Windows audit setting 'Logon': $($now.Text)"
    if (Test-Path $Backup) { Write-Host "(a backup of the original setting exists: $Backup)" }
    return
}

if ($Enable) {
    if ($now.Failure) {
        Write-Host "Failure auditing for 'Logon' is already ON ($($now.Text)). Nothing to change."
        return
    }
    $target = "Failure"; if ($now.Success) { $target = "Success and Failure" }
    Write-Host "Audit 'Logon': current = $($now.Text)  ->  will become = $target"
    if ($DryRun) { Write-Host "Dry run only - nothing was changed."; return }
    if (-not (Test-Path $Backup)) {
        $b = [ordered]@{ subcategory = "Logon"; original_setting = $now.Text
                         original_success = $now.Success; original_failure = $now.Failure
                         recorded_at = (Get-Date).ToString("o") }
        ($b | ConvertTo-Json) | Set-Content -Path $Backup -Encoding UTF8
    }
    Set-LogonAudit $now.Success $true
    $after = Get-LogonAudit
    if (-not $after.Failure) { throw "The setting did not change." }
    Write-Host "Done. 'Logon' auditing is now: $($after.Text). The original value ($($now.Text)) is saved in $Backup" -ForegroundColor Green
    return
}

if ($Restore) {
    if (-not (Test-Path $Backup)) {
        Write-Host "No backup found, so this tool has not changed the audit setting (current: $($now.Text)). Nothing to restore."
        return
    }
    $b = Get-Content $Backup -Raw | ConvertFrom-Json
    Write-Host "Audit 'Logon': current = $($now.Text)  ->  will be restored to = $($b.original_setting)"
    if ($DryRun) { Write-Host "Dry run only - nothing was changed."; return }
    Set-LogonAudit ([bool]$b.original_success) ([bool]$b.original_failure)
    $after = Get-LogonAudit
    if (($after.Success -ne [bool]$b.original_success) -or ($after.Failure -ne [bool]$b.original_failure)) {
        throw "The restore could not be verified. The backup file was kept: $Backup"
    }
    Remove-Item $Backup -Force
    Write-Host "Restored. 'Logon' auditing is back to: $($after.Text)." -ForegroundColor Green
}
