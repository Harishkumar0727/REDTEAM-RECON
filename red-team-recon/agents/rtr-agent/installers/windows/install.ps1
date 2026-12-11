<#
.SYNOPSIS
    Installs rtr-agent as a read-only scheduled collector task under ProgramData\RedTeamRecon.
#>
param(
    [string]$BackendUrl = "http://127.0.0.1:8000",
    [string]$AssessmentId = "ASM-INTERNAL-BASELINE",
    [int]$IntervalMinutes = 5
)

$ErrorActionPreference = "Stop"
$AgentRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$InstallDir = Join-Path $env:ProgramData "RedTeamRecon\agent"
$VenvDir = Join-Path $InstallDir "venv"

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
if (-not (Test-Path (Join-Path $VenvDir "Scripts\python.exe"))) {
    python -m venv $VenvDir
}
& (Join-Path $VenvDir "Scripts\pip.exe") install --upgrade pip | Out-Null
& (Join-Path $VenvDir "Scripts\pip.exe") install $AgentRoot | Out-Null

$Exe = Join-Path $VenvDir "Scripts\rtr-agent.exe"
$Action = New-ScheduledTaskAction -Execute $Exe -Argument "--state-dir `"$InstallDir`" run-once"
$Trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes $IntervalMinutes)
$Principal = New-ScheduledTaskPrincipal -UserId "NT AUTHORITY\LOCAL SERVICE" -LogonType ServiceAccount -RunLevel Limited
$Settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable

Register-ScheduledTask -TaskName "RedTeamReconAgent" -Action $Action -Trigger $Trigger -Principal $Principal -Settings $Settings -Force | Out-Null
Write-Output "Registered RedTeamReconAgent scheduled task running as NT AUTHORITY\LOCAL SERVICE."
