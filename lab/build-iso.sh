#!/bin/sh
# Sarvar Rescue ISO — Alpine asosida RescueKit live rescue muhiti.
# Talab: xorriso, oldindan yuklangan alpine-virt ISO.
set -e
LAB=/home/sar1k/rescuekit-lab
BIN=/home/sar1k/rescuekit/target/x86_64-unknown-linux-gnu/release/rescuekit
OVL=/home/sar1k/rescuekit/lab/overlay   # YAGONA manba — repo overlay (drift bo'lmasin)
B=$LAB/isobuild
( cd /home/sar1k/rescuekit && cargo build --release --target x86_64-unknown-linux-gnu )
# Overlay'ni har safar repo'dan yangilaymiz (binardan tashqari), so'ng binarni qo'yamiz.
mkdir -p "$B/overlay"
rsync -a --delete --exclude 'usr/local/bin/rescuekit' "$OVL/" "$B/overlay/"
cp "$BIN" "$B/overlay/usr/local/bin/rescuekit"
( cd "$B/overlay" && tar -czf ../localhost.apkovl.tar.gz etc usr )
# Boot konfiguratsiyalari repo'dagi isocfg'dan (yagona manba)
mkdir -p "$B/cfg"
cp /home/sar1k/rescuekit/lab/isocfg/grub.cfg "$B/cfg/grub.cfg"
cp /home/sar1k/rescuekit/lab/isocfg/syslinux.cfg "$B/cfg/syslinux.cfg"
# Eski chiqish ISO'ni o'chiramiz — xorriso -outdev bo'sh bo'lishini talab qiladi.
rm -f "$LAB/iso/sarvar-rescue.iso"
xorriso -indev "$LAB/iso/alpine-virt.iso" -outdev "$LAB/iso/sarvar-rescue.iso" \
  -boot_image any replay -volid "SARVAR_RESCUE" \
  -map "$B/localhost.apkovl.tar.gz" /localhost.apkovl.tar.gz \
  -map "$B/cfg/syslinux.cfg" /boot/syslinux/syslinux.cfg \
  -map "$B/cfg/grub.cfg" /boot/grub/grub.cfg -end
echo "Tayyor: $LAB/iso/sarvar-rescue.iso"
echo "Fleshkaga: sudo dd if=$LAB/iso/sarvar-rescue.iso of=/dev/sdX bs=4M conv=fsync; sync"
