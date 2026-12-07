<#
.SYNOPSIS
  Installs the SOC monitoring agent on THIS computer.

.DESCRIPTION
  Read-only monitoring. Always creates ONE folder and ONE scheduled task.
  Optional collectors (each one is opt-in and shown in the plan before anything changes):
    -CollectFailedLogons  reads failed Windows logons (event 4625). Turns on Windows "Audit Logon: Failure"
                          (original value saved; restored by uninstall_agent.ps1).
    -CollectNetwork       reads the Windows Firewall log of BLOCKED inbound connections. Turns on firewall
                          "log blocked connections" (original values saved; restored by uninstall_agent.ps1).
    -CollectAll           both of the above.
  It never collects passwords, files, keystrokes or packet contents.
  Remove everything again with uninstall_agent.ps1.

.EXAMPLE
  .\install_agent.ps1 -SocUrl http://192.168.29.85:5000 -ApiKey KEY -CollectAll -DryRun   # show the plan only
  .\install_agent.ps1 -SocUrl http://192.168.29.85:5000 -ApiKey KEY -CollectAll           # install
  .\install_agent.ps1 -SocUrl http://192.168.29.85:5000 -ApiKey KEY                       # heartbeat only
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$SocUrl,
    [Parameter(Mandatory = $true)][string]$ApiKey,
    [string]$SourceId = $env:COMPUTERNAME,
    [string]$PythonPath = "",
    [switch]$CollectFailedLogons,
    [switch]$CollectNetwork,
    [switch]$CollectAll,
    [switch]$RunAsCurrentUser,   # fallback if the SYSTEM account cannot run your Python (heartbeat only)
    [switch]$DryRun              # show what would happen; change nothing
)

$ErrorActionPreference = "Stop"
if ($CollectAll) { $CollectFailedLogons = $true; $CollectNetwork = $true }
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
if (($CollectFailedLogons -or $CollectNetwork) -and $RunAsCurrentUser) {
    throw "The collectors need the SYSTEM account (to read the Security and firewall logs). Do not combine them with -RunAsCurrentUser."
}

# Windows settings this install will change (each script saves the original value and can restore it)
$changers = @()
if ($CollectFailedLogons) { $changers += [pscustomobject]@{ Name = "audit_logon";      Script = (Join-Path $PSScriptRoot "audit_logon.ps1");      What = "Windows audit policy 'Logon': failure auditing ON" } }
if ($CollectNetwork)      { $changers += [pscustomobject]@{ Name = "firewall_logging"; Script = (Join-Path $PSScriptRoot "firewall_logging.ps1"); What = "Windows Firewall: log BLOCKED connections ON" } }
foreach ($c in $changers) { if (-not (Test-Path $c.Script)) { throw "$($c.Script) is missing (it must be in the same folder)." } }

# ---- find Python ------------------------------------------------------------------------
if (-not $PythonPath) {
    $cmd = Get-Command python -ErrorAction SilentlyContinue
    if (-not $cmd) { throw "Python was not found. Install Python 3, or pass -PythonPath C:\path\to\python.exe" }
    $PythonPath = (& $cmd.Source -c "import sys; print(sys.executable)").Trim()
}
if (-not (Test-Path $PythonPath)) { throw "Python not found at: $PythonPath" }
if ((& $PythonPath -c "import sys; print(sys.version_info >= (3, 9))").Trim() -ne "True") { throw "Python 3.9 or newer is required." }
if (($PythonPath -like "*\WindowsApps\*") -and (-not $RunAsCurrentUser)) {
    throw "This Python is a Microsoft Store app, which the SYSTEM account cannot run. Re-run with -RunAsCurrentUser (heartbeat only)."
}
$RunExe = $PythonPath
if ($RunAsCurrentUser) {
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
Write-Host "  files   soc_agent.py, config.json (SOC address + API key), install_manifest.json, the .ps1 helper scripts"
Write-Host "  task    '$TaskName' - runs as: $RunAsText; restarts itself if it stops"
Write-Host "WILL SEND" -ForegroundColor Yellow
Write-Host "  a heartbeat (computer name only) every few seconds"
if ($CollectFailedLogons) { Write-Host "  failed Windows logons: time, the user name that was tried, source IP (NEVER passwords)" }
if ($CollectNetwork)      { Write-Host "  blocked inbound connection attempts from the firewall log: source IP, destination IP, port, protocol, size (NOT packet contents)" }
if ($changers.Count -gt 0) {
    Write-Host "WILL CHANGE (reversible - the original value is saved first and restored by uninstall_agent.ps1)" -ForegroundColor Yellow
    foreach ($c in $changers) {
        Write-Host "  $($c.What)"
        try { & $c.Script -Enable -DryRun | ForEach-Object { Write-Host "      $_" } }
        catch { Write-Host "      (open an Administrator window to see the current value)" }
    }
}
Write-Host "WILL NOT CHANGE  network settings, user accounts, startup apps, firewall rules, anything not listed above." -ForegroundColor Green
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
$applied = @()
try {
    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    $created = $true
    Copy-Item $AgentSrc $AgentDest -Force
    foreach ($c in $changers) { Copy-Item $c.Script (Join-Path $InstallDir (Split-Path $c.Script -Leaf)) -Force }

    $config = [ordered]@{
        soc_url = $SocUrl.TrimEnd('/'); api_key = $ApiKey; source_id = $SourceId
        heartbeat_seconds = 15; source_type = "endpoint"
    }
    $collectors = [ordered]@{}
    if ($CollectFailedLogons) { $collectors["failed_logons"] = $true }
    if ($CollectNetwork)      { $collectors["firewall_log"] = $true }
    if ($collectors.Count -gt 0) { $config["collectors"] = $collectors }
    ($config | ConvertTo-Json -Depth 4) | Set-Content -Path $CfgPath -Encoding UTF8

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

    foreach ($c in $changers) {
        Write-Host "Applying: $($c.What)"
        & $c.Script -Enable
        $applied += $c
    }

    $manifest = [ordered]@{
        agent_version = "0.4.0"; installed_at = (Get-Date).ToString("o"); task = $TaskName
        folder = $InstallDir; run_as = $RunAsText
        settings_changed = @($applied | ForEach-Object { $_.Name })
    }
    ($manifest | ConvertTo-Json -Depth 4) | Set-Content -Path $ManifestPath -Encoding UTF8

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
        -Description "SOC demo monitoring agent. Remove with uninstall_agent.ps1." | Out-Null

    Start-ScheduledTask -TaskName $TaskName
    Start-Sleep -Seconds 6
    Write-Host ""
    Write-Host "Installed. Task state: $((Get-ScheduledTask -TaskName $TaskName).State)" -ForegroundColor Green
    $logFile = Join-Path $LogDir "agent.log"
    if (Test-Path $logFile) { Write-Host "Last log lines:"; Get-Content $logFile -Tail 6 }
    else { Write-Host "(no log yet - wait a few seconds, then: Get-Content '$logFile' -Tail 10)" }
    Write-Host ""
    Write-Host "Stop for now : Stop-ScheduledTask -TaskName $TaskName"
    Write-Host "Start again  : Start-ScheduledTask -TaskName $TaskName"
    Write-Host "Remove all   : .\uninstall_agent.ps1   (also restores the Windows settings changed above)"
}
catch {
    Write-Host "Installation failed: $($_.Exception.Message)" -ForegroundColor Red
    Write-Host "Rolling back..."
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
    foreach ($c in $applied) {
        try { & $c.Script -Restore } catch { Write-Host "COULD NOT RESTORE $($c.Name): $($_.Exception.Message). Run: $($c.Script) -Restore" -ForegroundColor Red }
    }
    if ($created) { Remove-Item $InstallDir -Recurse -Force -ErrorAction SilentlyContinue }
    Write-Host "Rolled back." -ForegroundColor Yellow
    exit 1
}
