# RescueKit ISO build (Windows, PowerShell). Yagona talab — Docker Desktop.
# Natija: .\out\rescuekit.iso
# Ishga tushirish:  powershell -ExecutionPolicy Bypass -File .\build.ps1
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    Write-Error "Docker topilmadi. Docker Desktop'ni o'rnating: https://docs.docker.com/get-docker/"
    exit 1
}

$out = Join-Path $PSScriptRoot "out"
New-Item -ItemType Directory -Force -Path $out | Out-Null

Write-Host "RescueKit ISO build — Docker orqali (bir necha daqiqa olishi mumkin)..."
$env:DOCKER_BUILDKIT = "1"

docker build `
    -f build/Dockerfile `
    --target artifact `
    --output "type=local,dest=$out" `
    .

if ($LASTEXITCODE -ne 0) { Write-Error "Build xatosi."; exit 1 }

Write-Host ""
Write-Host "Tayyor: $out\rescuekit.iso"
Write-Host "Fleshkaga yozish uchun Rufus yoki balenaEtcher dan foydalaning (ISO -> USB)."
