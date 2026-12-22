#!/bin/sh
# RescueKit ISO build (Linux / macOS). Yagona talab — Docker.
# Natija: ./out/rescuekit.iso
set -e
cd "$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"

OUT="${1:-$PWD/out}"

# Dvigatelni tanlaymiz: ishlaydigan docker'ni afzal ko'ramiz, aks holda podman.
# (docker o'rnatilgan bo'lib, demon ishlamasligi mumkin — u holda rootless podman.)
if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
  ENGINE=docker
elif command -v podman >/dev/null 2>&1; then
  ENGINE=podman
elif command -v docker >/dev/null 2>&1; then
  ENGINE=docker   # bor, lekin demonga ulanib bo'lmadi — aniq xato chiqsin
else
  echo "XATO: Docker (yoki Podman) topilmadi."
  echo "O'rnatish: https://docs.docker.com/get-docker/"
  exit 1
fi

echo "RescueKit ISO build — $ENGINE orqali (bir necha daqiqa olishi mumkin)…"
mkdir -p "$OUT"

DOCKER_BUILDKIT=1 "$ENGINE" build \
  -f build/Dockerfile \
  --target artifact \
  --output "type=local,dest=$OUT" \
  .

echo ""
echo "✅ Tayyor: $OUT/rescuekit.iso"
echo "   Fleshkaga yozish (Linux):"
echo "   sudo dd if=\"$OUT/rescuekit.iso\" of=/dev/sdX bs=4M status=progress conv=fsync; sync"
