<#
.SYNOPSIS
  Installs the SOC monitoring agent on THIS computer (Phase 2: heartbeat only).

.DESCRIPTION
  Read-only monitoring. Creates ONE folder and ONE scheduled task.
  It changes NO Windows security, audit, firewall or network setting.
  Remove everything again with uninstall_agent.ps1.

.EXAMPLE
  .\install_agent.ps1 -SocUrl http://172.20.10.4:5000 -ApiKey demo123 -DryRun   # show the plan, change nothing
  .\install_agent.ps1 -SocUrl http://172.20.10.4:5000 -ApiKey demo123           # install (Administrator window)
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$SocUrl,
    [Parameter(Mandatory = $true)][string]$ApiKey,
    [string]$SourceId = $env:COMPUTERNAME,
    [string]$PythonPath = "",
    [switch]$RunAsCurrentUser,   # fallback if the SYSTEM account cannot run your Python
    [switch]$DryRun              # show what would happen; change nothing
)

$ErrorActionPreference = "Stop"
$TaskName     = "SOCAgent"
$InstallDir   = Join-Path $env:ProgramData "SOCAgent"
$LogDir       = Join-Path $InstallDir "logs"
$CfgPath      = Join-Path $InstallDir "config.json"
$AgentDest    = Join-Path $InstallDir "soc_agent.py"
$ManifestPath = Join-Path $InstallDir "install_manifest.json"
$AgentSrc     = Join-Path $PSScriptRoot "soc_agent.py"

function Test-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    return ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

if (-not (Test-Path $AgentSrc)) { throw "soc_agent.py must be in the same folder as this script ($PSScriptRoot)." }

# ---- find Python ------------------------------------------------------------------------
if (-not $PythonPath) {
    $cmd = Get-Command python -ErrorAction SilentlyContinue
    if (-not $cmd) { throw "Python was not found. Install Python 3, or pass -PythonPath C:\path\to\python.exe" }
    $PythonPath = (& $cmd.Source -c "import sys; print(sys.executable)").Trim()
}
if (-not (Test-Path $PythonPath)) { throw "Python not found at: $PythonPath" }
if ((& $PythonPath -c "import sys; print(sys.version_info >= (3, 9))").Trim() -ne "True") { throw "Python 3.9 or newer is required." }
if (($PythonPath -like "*\WindowsApps\*") -and (-not $RunAsCurrentUser)) {
    throw "This Python is a Microsoft Store app, which the SYSTEM account cannot run. Re-run with -RunAsCurrentUser."
}
$RunExe = $PythonPath
if ($RunAsCurrentUser) {                                  # pythonw = no console window
    $pw = Join-Path (Split-Path $PythonPath) "pythonw.exe"
    if (Test-Path $pw) { $RunExe = $pw }
}
$RunAsText = "SYSTEM account, starts at boot (hidden)"
if ($RunAsCurrentUser) { $RunAsText = "your user account, starts at logon (hidden)" }

# ---- show the plan ------------------------------------------------------------------------
Write-Host ""
Write-Host "=== SOC agent installation plan ===" -ForegroundColor Cyan
Write-Host "Computer name shown on the SOC : $SourceId"
Write-Host "SOC server                     : $SocUrl"
Write-Host "Python used                    : $PythonPath"
Write-Host ""
Write-Host "WILL CREATE" -ForegroundColor Yellow
Write-Host "  folder  $InstallDir"
Write-Host "          (only Administrators/SYSTEM can read it; its 'logs' subfolder is readable by everyone)"
Write-Host "  files   soc_agent.py, config.json (SOC address + API key), install_manifest.json"
Write-Host "  task    '$TaskName' - runs as: $RunAsText; restarts itself if it stops"
Write-Host "WILL SEND  a heartbeat every 15 seconds. No files, passwords, keystrokes or network traffic."
Write-Host "WILL NOT CHANGE  audit policy, Windows Firewall, network settings, user accounts, startup apps, anything else." -ForegroundColor Green
Write-Host ""

if ($DryRun) { Write-Host "Dry run only - nothing was changed."; return }
if (-not (Test-Admin)) { throw "Run this in an Administrator PowerShell window (right-click PowerShell > Run as administrator)." }
if ((Test-Path $InstallDir) -or (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue)) {
    throw "The agent is already installed. Run .\uninstall_agent.ps1 first."
}
$answer = Read-Host "Type YES to install"
if ($answer -ne "YES") { Write-Host "Cancelled. Nothing was changed."; return }

# ---- install (rolls back if anything fails) -----------------------------------------------
$created = $false
try {
    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    $created = $true
    Copy-Item $AgentSrc $AgentDest -Force

    $config = [ordered]@{
        soc_url = $SocUrl.TrimEnd('/'); api_key = $ApiKey; source_id = $SourceId
        heartbeat_seconds = 15; source_type = "endpoint"
    }
    ($config | ConvertTo-Json) | Set-Content -Path $CfgPath -Encoding UTF8

    # Only SYSTEM (S-1-5-18) and Administrators (S-1-5-32-544) may read the folder (it holds the API key).
    & icacls $InstallDir /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" | Out-Null
    if ($RunAsCurrentUser) {
        & icacls $InstallDir /grant "$($env:USERDOMAIN)\$($env:USERNAME):(OI)(CI)M" | Out-Null
    }
    New-Item -ItemType Directory -Path $LogDir -Force | Out-Null
    & icacls $LogDir /grant "*S-1-5-32-545:(OI)(CI)RX" | Out-Null     # Users: may read the log (it has no secrets)

    Write-Host "Checking the configuration..."
    & $PythonPath $AgentDest --config $CfgPath --check
    if ($LASTEXITCODE -ne 0) { throw "The agent rejected the configuration (see the message above)." }

    $manifest = [ordered]@{
        agent_version = "0.2.0"; installed_at = (Get-Date).ToString("o"); task = $TaskName
        folder = $InstallDir; run_as = $RunAsText
        settings_changed = @()      # later phases record the ORIGINAL value of any Windows setting they change
    }
    ($manifest | ConvertTo-Json) | Set-Content -Path $ManifestPath -Encoding UTF8

    $action   = New-ScheduledTaskAction -Execute $RunExe -Argument "`"$AgentDest`" --config `"$CfgPath`"" -WorkingDirectory $InstallDir
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable `
                  -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) `
                  -ExecutionTimeLimit (New-TimeSpan -Seconds 0) -MultipleInstances IgnoreNew
    if ($RunAsCurrentUser) {
        $who       = "$($env:USERDOMAIN)\$($env:USERNAME)"
        $trigger   = New-ScheduledTaskTrigger -AtLogOn -User $who
        $principal = New-ScheduledTaskPrincipal -UserId $who -LogonType Interactive -RunLevel Limited
    } else {
        $trigger   = New-ScheduledTaskTrigger -AtStartup
        $principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
    }
    Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Settings $settings -Principal $principal `
        -Description "SOC demo monitoring agent (heartbeat only). Remove with uninstall_agent.ps1." | Out-Null

    Start-ScheduledTask -TaskName $TaskName
    Start-Sleep -Seconds 6
    Write-Host ""
    Write-Host "Installed. Task state: $((Get-ScheduledTask -TaskName $TaskName).State)" -ForegroundColor Green
    $logFile = Join-Path $LogDir "agent.log"
    if (Test-Path $logFile) { Write-Host "Last log lines:"; Get-Content $logFile -Tail 5 }
    else { Write-Host "(no log yet - wait a few seconds, then: Get-Content '$logFile' -Tail 10)" }
    Write-Host ""
    Write-Host "Stop for now : Stop-ScheduledTask -TaskName $TaskName"
    Write-Host "Start again  : Start-ScheduledTask -TaskName $TaskName"
    Write-Host "Remove all   : .\uninstall_agent.ps1"
}
catch {
    Write-Host "Installation failed: $($_.Exception.Message)" -ForegroundColor Red
    Write-Host "Rolling back..."
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
    if ($created) { Remove-Item $InstallDir -Recurse -Force -ErrorAction SilentlyContinue }
    Write-Host "Rolled back. Nothing is left installed." -ForegroundColor Yellow
    exit 1
}
