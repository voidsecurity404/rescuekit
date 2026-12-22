#!/bin/sh
# Mavjud (ishlaydigan, /rkapks offline repo'li) ISO ustiga boot-konfiglarni
# qayta qo'llaydi — build-iso.sh noldan qurganda /rkapks yo'qoladi, bu esa saqlaydi.
# Ishlatish: sh patch-iso-cfg.sh <manba.iso> <chiqish.iso>
set -e
SRC=${1:-/home/sar1k/rescuekit-lab/iso/sarvar-rescue-12of12-working.iso}
OUT=${2:-/home/sar1k/rescuekit-lab/iso/sarvar-rescue.iso}
CFG=/home/sar1k/rescuekit/lab/isocfg
[ -f "$SRC" ] || { echo "Manba ISO topilmadi: $SRC"; exit 1; }
rm -f "$OUT"
xorriso -indev "$SRC" -outdev "$OUT" -boot_image any replay \
  -map "$CFG/grub.cfg" /boot/grub/grub.cfg \
  -map "$CFG/syslinux.cfg" /boot/syslinux/syslinux.cfg -end
echo "Tayyor: $OUT"
echo "Fleshkaga: sudo dd if=$OUT of=/dev/sdX bs=4M conv=fsync; sync"
