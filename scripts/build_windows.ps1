# Build the schat desktop application for Windows.
# Requires: pip install pyinstaller
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")
python scripts/build_app.py --mode pyinstaller
Write-Host "Application built under dist\gehlen\gehlen.exe"
