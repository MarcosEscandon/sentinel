param(
  [string]$HomeDir = "$env:ProgramData\Sentinel",
  [string]$User = $env:USERNAME
)

# Best-effort ACL hardening template for a Sentinel home directory.
# Run in an elevated PowerShell only when you explicitly want to apply it.
# This script does NOT install/start services.

$ErrorActionPreference = 'Stop'
if (-not (Test-Path -LiteralPath $HomeDir)) {
  New-Item -ItemType Directory -Force -Path $HomeDir | Out-Null
}

icacls $HomeDir /inheritance:r | Out-Null
icacls $HomeDir /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F" "$User:(OI)(CI)M" | Out-Null
Write-Host "ACLs applied to $HomeDir for SYSTEM/Administrators/$User"
Write-Host "Review before use in production; adjust principal to the service account."
