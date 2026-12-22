#!/bin/sh
# Mavjud ishlaydigan ISO (/rkapks offline repo + grub.cfg) ustiga YANGI apkovl'ni
# (rescuekit binar + boot skriptlari) qo'yadi — /rkapks saqlanadi.
# build-iso.sh noldan (alpine-virt base'dan) qurganda /rkapks yo'qoladi, bu esa saqlaydi.
# Ishlatish: sh patch-iso-apkovl.sh [manba.iso] [chiqish.iso]
set -e
LAB=/home/sar1k/rescuekit-lab
B=$LAB/isobuild
BIN=/home/sar1k/rescuekit/target/x86_64-unknown-linux-gnu/release/rescuekit
OVL=/home/sar1k/rescuekit/lab/overlay   # YAGONA manba — repo overlay (drift bo'lmasin)
SRC=${1:-$LAB/iso/sarvar-rescue.iso}
OUT=${2:-$LAB/iso/sarvar-rescue.patched.iso}
( cd /home/sar1k/rescuekit && cargo build --release --target x86_64-unknown-linux-gnu )
# Overlay'ni har safar repo'dan yangilaymiz (binardan tashqari), so'ng binarni qo'yamiz.
mkdir -p "$B/overlay"
rsync -a --delete --exclude 'usr/local/bin/rescuekit' "$OVL/" "$B/overlay/"
cp "$BIN" "$B/overlay/usr/local/bin/rescuekit"
( cd "$B/overlay" && tar -czf ../localhost.apkovl.tar.gz etc usr )
rm -f "$OUT"
xorriso -indev "$SRC" -outdev "$OUT" -boot_image any replay \
  -map "$B/localhost.apkovl.tar.gz" /localhost.apkovl.tar.gz -end
echo "Tayyor: $OUT"
