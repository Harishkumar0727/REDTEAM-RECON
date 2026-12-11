<#
.SYNOPSIS
    Cleanly removes the RedTeamReconAgent scheduled task and local encrypted queue/state.
#>
$ErrorActionPreference = "Stop"
Unregister-ScheduledTask -TaskName "RedTeamReconAgent" -Confirm:$false -ErrorAction SilentlyContinue
$InstallDir = Join-Path $env:ProgramData "RedTeamRecon\agent"
if (Test-Path $InstallDir) {
    Remove-Item -Recurse -Force $InstallDir
}
Write-Output "Uninstalled RedTeamReconAgent and removed $InstallDir."
