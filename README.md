# 🔧 RescueKit

Bootable **recovery / parol-reset "Shvetsariya pichog'i"** — Rust'da yozilgan.
Bloklangan yoki buzilgan kompyuterni (Windows yoki Linux) tashqi USB/ISO'dan
yuklab, egasining ruxsati bilan: parolni ochish, fayllarni USB ga saqlash,
disk himoyasini tekshirish.

> ⚠️ **Faqat qonuniy foydalanish uchun.** O'zingning mashinang, o'z laboratoriyang
> yoki **egasining yozma ruxsati** bilan (IT/recovery ishi). Ruxsatsiz begona
> kompyuterga kirish — jinoyat.

## Nega bu ishlaydi?

Operatsion tizim **o'chiq** bo'lganda, uning parol va ruxsat qoidalari kuchga
kirmaydi. Tashqi tizimdan yuklab, ichki diskni oddiy fayl sifatida ko'ramiz.
**Lekin** disk to'liq shifrlangan bo'lsa (BitLocker / LUKS), kalitsiz hech narsa
ko'rinmaydi — bu to'g'ri himoya. RescueKit buni ham ko'rsatadi.

## Imkoniyatlar (tig'lar)

| # | Funksiya | Tavsif |
|---|----------|--------|
| 🧠 | **OS avtomatik tanish** | Barcha disklarni skanlab, Windows / Linux / dual-boot / EFI ni aniqlaydi (btrfs `@` subvolume'ni ham) |
| 🔑 | **Linux parol reset** | `/etc/shadow` dagi parolni bo'shatadi, zaxira saqlaydi |
| 🔑 | **Windows parol reset** | `chntpw` orqali SAM registry'dan parolni o'chiradi |
| 💾 | **Fayl recovery** | Foydalanuvchi papkalarini (uy, Users) topib, USB ga ko'chiradi |
| 🔒 | **Himoya tekshiruvi** | LUKS / BitLocker / Secure Boot / TPM holatini ko'rsatadi |

Barcha operatsiyalar **tirik tizim (`/`) ni o'zgartirmaslik** himoyasi bilan.

## Ishlatish

```bash
sudo rescuekit            # interaktiv menyu
sudo rescuekit scan       # bir martalik disk hisoboti
```

Skriptli (avtomatlashtirish / test):
```bash
rescuekit reset-linux /dev/sda1 username
rescuekit win-reset  /dev/sda2 ntfs Administrator
rescuekit copy-out   /dev/sda1 ext4 home/user /mnt/usb
```

## Yuklab olish (tayyor ISO)

Har release'da `rescuekit.iso` avtomatik yasaladi va **Releases** sahifasiga
qo'yiladi. Build qilishni xohlamasangiz — o'shandan yuklab oling va fleshkaga yozing:

- **Linux:** `sudo dd if=rescuekit.iso of=/dev/sdX bs=4M status=progress conv=fsync; sync`
- **Windows / macOS:** [balenaEtcher](https://etcher.balena.io/) yoki Rufus (ISO → USB)

SHA256 ni `rescuekit.iso.sha256` bilan tekshiring.

## O'zi build qilish (rescuekit.iso)

Yagona talab — **Docker** (yoki Podman). Windows, macOS va Linux'da **bir xil**
ishlaydi, chunki hamma narsa konteyner ichida yig'iladi (toolchain o'rnatish shart emas):

```bash
# Linux / macOS:
./build.sh

# Windows (PowerShell):
powershell -ExecutionPolicy Bypass -File .\build.ps1
```

Natija: **`out/rescuekit.iso`**. Build vaqtida internet kerak (Alpine bazaviy ISO +
offline paketlar yuklanadi); natija esa to'liq **offline** ishlaydigan ISO.

Ichida nima bo'layotganini ko'rish uchun: [`build/Dockerfile`](build/Dockerfile).
Qotirilgan bazaviy ISO versiyasi va SHA256 — qayta-tiklanadigan (reproducible) build uchun.

## Dasturchi uchun (faqat binar)

```bash
cargo build --release          # musl statik binar (Alpine muhitida)
cargo test --release           # 34 unit test
```

## Test

- **34 unit test** — sof mantiq (parol tahrir, OS tanish, nusxa) mount'siz tekshiriladi
- **VM integratsiya** (`lab/`) — haqiqiy VirtualBox VM ichida serial-konsol orqali
  to'liq avtomatik: Linux reset real diskda **PASS**

## Arxitektura

```
src/
  detect.rs    OS tanish "miyasi" (lsblk + imzolar)
  menu.rs      interaktiv dasta
  reset.rs     Linux parol reset
  winreset.rs  Windows parol reset (chntpw)
  recover.rs   fayl recovery
  protect.rs   himoya tekshiruvi
```

Dizayn tamoyili: **mantiq va mount ajratilgan** — og'ir mantiq sof funksiya,
I/O esa ustida yupqa qatlam. Shuning uchun test qilish oson va ishonchli.
