# RescueKit — VM integratsiya testlari

Haqiqiy VirtualBox VM ichida reset modullarini sinaydi (serial konsol orqali,
to'liq avtomatik).

## Linux parol reset (o'tdi ✅)
`drive_linux.py` — Alpine live VM'ni serial orqali boshqaradi:
1. `/dev/sda` ni ext4 qiladi, soxta Linux (`/etc/passwd`,`/etc/shadow`) yasaydi
2. host'dan statik `rescuekit` binarini oladi (NAT 10.0.2.2:8099)
3. `rescuekit reset-linux /dev/sda sarvar` — parolni ochadi
4. tekshiradi: `sarvar::...` (parol maydoni bo'sh) → PASS

Natija: parol hash'li qatordan parolsizga aylandi, zaxira saqlandi.

## Statik binar
Alpine (musl)da ishlashi uchun:
`cargo build --release --target x86_64-unknown-linux-gnu` (crt-static).
Shu sabab `cargo test` ham `--target x86_64-unknown-linux-gnu` bilan ishga tushiriladi.
