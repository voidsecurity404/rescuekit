//! Professional usta vositalari — disk/bo'lim/boot/chroot.
//! Mavjud live vositalar bilan ishlaydi: dd, sfdisk, blkid, e2fsprogs, ntfs-3g,
//! smartmontools, mount, chroot. Xavfsizlik: mount qilingan (tirik) qurilmalarga tegmaymiz.

use std::path::{Path, PathBuf};
use std::process::Command;

fn log(s: &str) { crate::rklog::line(s); }

/// Qurilma (yoki uning biror bo'limi) HOZIR mount qilinganmi? (tirik tizimni himoya)
fn is_in_use(dev: &str) -> bool {
    if let Ok(m) = std::fs::read_to_string("/proc/mounts") {
        for l in m.lines() {
            if let Some(src) = l.split(' ').next() {
                // Qurilmaning o'zi yoki uning bo'limi mount qilinganmi.
                // Diqqat: oddiy starts_with /dev/sda ni /dev/sdaa (boshqa disk) bilan
                // adashtiradi. Shuning uchun faqat raqam yoki 'p' bilan davom etsa bo'lim deb bilamiz:
                // /dev/sda→/dev/sda1,  /dev/nvme0n1→/dev/nvme0n1p1.
                if src == dev { return true; }
                if let Some(rest) = src.strip_prefix(dev) {
                    let next = rest.chars().next();
                    if matches!(next, Some(c) if c.is_ascii_digit()) || rest.starts_with('p') {
                        return true;
                    }
                }
            }
        }
    }
    false
}

/// blkid orqali fayl tizim turini aniqlaydi
pub fn fstype_of(dev: &str) -> String {
    blkid_tag(dev, "TYPE")
}

/// Значение тега blkid (TYPE/LABEL/UUID), устойчиво к busybox.
/// util-linux: `-o value -s TAG` даёт чистое значение. busybox blkid
/// игнорирует эти флаги и печатает всю строку `/dev/..: LABEL="x" TYPE="y"` —
/// тогда парсим `TAG="..."` сами.
pub fn blkid_tag(dev: &str, tag: &str) -> String {
    if let Ok(o) = Command::new("blkid").args(["-o", "value", "-s", tag, dev]).output() {
        let s = String::from_utf8_lossy(&o.stdout).trim().to_string();
        // чистое значение (без ':' и '=') — это util-linux, годится как есть
        if !s.is_empty() && !s.contains('=') && !s.contains(':') { return s; }
    }
    // запасной разбор полной строки blkid
    if let Ok(o) = Command::new("blkid").arg(dev).output() {
        let line = String::from_utf8_lossy(&o.stdout);
        return parse_blkid_tag(&line, tag);
    }
    String::new()
}

/// Из строки `/dev/sdb: LABEL="RKLOGS" UUID="…" TYPE="vfat"` вынимает TAG="…".
pub fn parse_blkid_tag(line: &str, tag: &str) -> String {
    let needle = format!("{tag}=\"");
    if let Some(i) = line.find(&needle) {
        let rest = &line[i + needle.len()..];
        if let Some(j) = rest.find('"') { return rest[..j].to_string(); }
    }
    String::new()
}

fn run_capture(prog: &str, args: &[&str]) -> Result<String, String> {
    log(&format!("$ {prog} {}", args.join(" ")));
    let o = Command::new(prog).args(args).output()
        .map_err(|e| format!("{prog} не запустился: {e} (установлен?)"))?;
    let out = format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
    if o.status.success() { Ok(out) } else { Err(out.trim().to_string()) }
}

// ───────────────────────── Disk klon ─────────────────────────
/// Diskni/bo'limni boshqasiga nusxalaydi (dd). Manba o'qiladi, nishon TO'LIQ yoziladi.
pub fn clone(src: &str, dst: &str) -> Result<String, String> {
    if src == dst { return Err("источник и приёмник совпадают".into()); }
    if is_in_use(dst) { return Err(format!("{dst} смонтирован — сначала размонтируйте (защита живой системы)")); }
    log(&format!("КЛОН: {src} -> {dst}"));
    let o = Command::new("dd")
        .args([&format!("if={src}"), &format!("of={dst}"), "bs=4M", "conv=fsync", "status=progress"])
        .output().map_err(|e| format!("dd: {e}"))?;
    let err = String::from_utf8_lossy(&o.stderr);
    if o.status.success() {
        let _ = Command::new("sync").status();
        Ok(format!("Клонирование завершено: {src} -> {dst}\n{}", err.lines().last().unwrap_or("")))
    } else {
        Err(format!("ошибка dd: {}", err.trim()))
    }
}

// ───────────────────────── Xavfsiz tozalash ─────────────────────────
/// Diskni/bo'limni tozalaydi. mode: "zero" (nollar) yoki "random" (tasodifiy).
pub fn wipe(dev: &str, mode: &str) -> Result<String, String> {
    if is_in_use(dev) { return Err(format!("{dev} смонтирован — очистка невозможна")); }
    let src = if mode == "random" { "/dev/urandom" } else { "/dev/zero" };
    log(&format!("WIPE: {dev} ({mode}) <- {src}"));
    let o = Command::new("dd")
        .args([&format!("if={src}"), &format!("of={dev}"), "bs=4M", "status=progress"])
        .output().map_err(|e| format!("dd: {e}"))?;
    let err = String::from_utf8_lossy(&o.stderr);
    // dd disk oxiriga yetganda "No space left" bilan tugaydi — bu NORMAL
    let done = err.contains("No space left") || o.status.success();
    let _ = Command::new("sync").status();
    if done {
        Ok(format!("{dev} очищен ({mode}).\n{}", err.lines().last().unwrap_or("")))
    } else {
        Err(format!("ошибка очистки: {}", err.trim()))
    }
}

// ───────────────────────── Fayl tizimini tekshirish/tuzatish ─────────────────────────
/// Fayl tizimini avtomatik aniqlab, mos vosita bilan tekshiradi/tuzatadi.
pub fn fscheck(dev: &str) -> Result<String, String> {
    if is_in_use(dev) { return Err(format!("{dev} смонтирован — сначала размонтируйте")); }
    let fs = fstype_of(dev);
    log(&format!("FSCK: {dev} (fs={fs})"));
    match fs.as_str() {
        "ext2" | "ext3" | "ext4" => run_capture("e2fsck", &["-f", "-y", dev]),
        "ntfs" => run_capture("ntfsfix", &[dev]),
        "vfat" | "fat" | "msdos" => run_capture("fsck.vfat", &["-a", dev])
            .or_else(|_| run_capture("dosfsck", &["-a", dev])),
        "btrfs" => run_capture("btrfs", &["check", "--repair", dev])
            .or_else(|_| run_capture("btrfs", &["check", dev])),
        "xfs" => run_capture("xfs_repair", &[dev]),
        "f2fs" => run_capture("fsck.f2fs", &["-f", dev]),
        "" => Err("файловая система не определена".into()),
        other => Err(format!("нет инструмента проверки для {other}")),
    }
}

/// Bad-sektor skani (faqat o'qish — xavfsiz).
pub fn badblocks(dev: &str) -> Result<String, String> {
    log(&format!("BADBLOCKS (ro): {dev}"));
    let o = Command::new("badblocks").args(["-sv", dev]).output()
        .map_err(|e| format!("badblocks: {e}"))?;
    let out = format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
    Ok(out.trim().to_string())
}

// ───────────────────────── Format ─────────────────────────
/// Bo'limni formatlaydi. fstype: ext4/ext3/ext2/ntfs/vfat/btrfs/xfs/f2fs (vosita bo'lsa).
pub fn format(dev: &str, fstype: &str, label: &str) -> Result<String, String> {
    if is_in_use(dev) { return Err(format!("{dev} смонтирован — форматирование невозможно")); }
    log(&format!("FORMAT: {dev} -> {fstype} (label='{label}')"));
    let res = match fstype {
        "ext2" | "ext3" | "ext4" => {
            let mkfs = format!("mkfs.{fstype}");
            let mut a = vec!["-F".to_string()];
            if !label.is_empty() { a.push("-L".into()); a.push(label.into()); }
            a.push(dev.into());
            let args: Vec<&str> = a.iter().map(|s| s.as_str()).collect();
            run_capture(&mkfs, &args)
        }
        "vfat" | "fat32" => {
            let mut a: Vec<String> = vec!["-F".into(), "32".into()];
            if !label.is_empty() { a.push("-n".into()); a.push(label.into()); }
            a.push(dev.into());
            let args: Vec<&str> = a.iter().map(|s| s.as_str()).collect();
            run_capture("mkfs.vfat", &args)
        }
        "ntfs" => {
            let mut a: Vec<String> = vec!["-f".into(), "-F".into()]; // tez, majburiy
            if !label.is_empty() { a.push("-L".into()); a.push(label.into()); }
            a.push(dev.into());
            let args: Vec<&str> = a.iter().map(|s| s.as_str()).collect();
            run_capture("mkntfs", &args).or_else(|_| run_capture("mkfs.ntfs", &args))
        }
        "btrfs" => {
            let mut a: Vec<String> = vec!["-f".into()];
            if !label.is_empty() { a.push("-L".into()); a.push(label.into()); }
            a.push(dev.into());
            let args: Vec<&str> = a.iter().map(|s| s.as_str()).collect();
            run_capture("mkfs.btrfs", &args)
        }
        "xfs" => {
            let mut a: Vec<String> = vec!["-f".into()];
            if !label.is_empty() { a.push("-L".into()); a.push(label.into()); }
            a.push(dev.into());
            let args: Vec<&str> = a.iter().map(|s| s.as_str()).collect();
            run_capture("mkfs.xfs", &args)
        }
        "f2fs" => run_capture("mkfs.f2fs", &["-f", dev]),
        other => return Err(format!("тип формата «{other}» не поддерживается")),
    };
    res.map(|_| format!("{dev} отформатирован в {fstype}"))
}

// ───────────────────────── Bo'lim boshqaruvi ─────────────────────────
/// Disk bo'limlari jadvalini ko'rsatadi.
pub fn part_list(disk: &str) -> Result<String, String> {
    let a = run_capture("sfdisk", &["-l", disk]).unwrap_or_default();
    let b = run_capture("lsblk", &["-o", "NAME,SIZE,FSTYPE,LABEL,TYPE,MOUNTPOINT", disk]).unwrap_or_default();
    Ok(format!("{a}\n{b}"))
}

/// Bo'limni o'chiradi (raqam bo'yicha).
pub fn part_delete(disk: &str, num: u32) -> Result<String, String> {
    let partdev = part_path(disk, num);
    if is_in_use(&partdev) { return Err(format!("{partdev} смонтирован")); }
    run_capture("sfdisk", &["--delete", disk, &num.to_string()])?;
    let _ = Command::new("partprobe").arg(disk).status();
    Ok(format!("{disk}: раздел {num} удалён"))
}

/// Bo'sh joyda yangi bo'lim yaratadi (standart: keyingi bo'sh joy, qolgan hammasi, Linux).
/// Diskda jadval bo'lsa — qo'shadi (--append); bo'sh disk bo'lsa — yangi DOS jadval yaratadi.
pub fn part_create(disk: &str, spec: &str) -> Result<String, String> {
    if is_in_use(disk) { return Err(format!("{disk} используется (смонтирован)")); }
    use std::io::Write;
    // sfdisk qator formati: start,size,type ; bo'sh = standart (hamma bo'sh joy, Linux)
    let line = if spec.trim().is_empty() { ",".to_string() } else { spec.to_string() };

    // Diskda bo'lim jadvali bormi? (sfdisk -d muvaffaqiyatli va "label:" chiqarsa)
    let has_table = Command::new("sfdisk").args(["-d", disk]).output()
        .map(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).contains("label:"))
        .unwrap_or(false);

    let (args, stdin): (Vec<&str>, String) = if has_table {
        (vec!["--append", disk], format!("{line}\n"))
    } else {
        // Bo'sh disk — yangi DOS jadval + bitta bo'lim
        (vec![disk], format!("label: dos\n{line}\n"))
    };
    log(&format!("PART-CREATE: {disk} (таблица={has_table}) <- '{}'", stdin.replace('\n', " | ")));
    let mut child = Command::new("sfdisk").args(&args)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn().map_err(|e| format!("sfdisk: {e}"))?;
    if let Some(mut si) = child.stdin.take() { let _ = si.write_all(stdin.as_bytes()); }
    let o = child.wait_with_output().map_err(|e| format!("sfdisk: {e}"))?;
    let _ = Command::new("partprobe").arg(disk).status();
    let _ = Command::new("udevadm").arg("settle").status();
    if o.status.success() { Ok(format!("на {disk} создан новый раздел")) }
    else { Err(format!("{} {}", String::from_utf8_lossy(&o.stdout).trim(), String::from_utf8_lossy(&o.stderr).trim()).trim().to_string()) }
}

/// Bo'lim qurilma yo'li: /dev/sda + 1 => /dev/sda1 ; /dev/nvme0n1 + 1 => /dev/nvme0n1p1
pub fn part_path(disk: &str, num: u32) -> String {
    let last = disk.chars().last().unwrap_or(' ');
    if last.is_ascii_digit() { format!("{disk}p{num}") } else { format!("{disk}{num}") }
}

// ───────────────────────── Mount yordamchi ─────────────────────────
fn mount_rw(dev: &str, target: &Path) -> Result<(), String> {
    std::fs::create_dir_all(target).map_err(|e| format!("папка: {e}"))?;
    let attempts: &[Vec<&str>] = &[
        vec!["-o", "rw"],
        vec!["-o", "rw", "-t", "ext4"],
        vec!["-o", "rw", "-t", "btrfs"],
        vec!["-o", "rw", "-t", "xfs"],
        vec!["-o", "rw", "-t", "f2fs"],
    ];
    for a in attempts {
        if let Ok(o) = Command::new("mount").args(a).arg(dev).arg(target).output() {
            if o.status.success() {
                if mount_is_rw(target) { return Ok(()); }
                let _ = Command::new("umount").arg(target).output();
            }
        }
    }
    // NTFS (Windows) uchun
    for (prog, pre) in [("mount", vec!["-t","ntfs3","-o","rw"]), ("ntfs-3g", vec!["-o","rw,remove_hiberfile"])] {
        if let Ok(o) = Command::new(prog).args(&pre).arg(dev).arg(target).output() {
            if o.status.success() {
                // ntfs3 "dirty" tomni muvaffaqiyatli, lekin faqat-o'qishga mount qilishi mumkin
                if mount_is_rw(target) { return Ok(()); }
                let _ = Command::new("umount").arg(target).output();
            }
        }
    }
    Err(format!("не удалось смонтировать {dev} для записи (RW). Если это Windows — выключите «Быстрый запуск»/гибернацию или выполните win-boot-fix; том мог остаться «грязным»."))
}

/// Mount nuqtasi haqiqatan RW (yoziladigan) rejimdami? (/proc/mounts opsiyalarida "rw").
fn mount_is_rw(target: &Path) -> bool {
    let tp = target.to_string_lossy();
    if let Ok(m) = std::fs::read_to_string("/proc/mounts") {
        for l in m.lines() {
            let f: Vec<&str> = l.split(' ').collect();
            if f.len() >= 4 && f[1] == tp.as_ref() {
                return f[3].split(',').any(|o| o == "rw");
            }
        }
    }
    false
}

// ───────────────────────── GRUB tiklash (chroot) ─────────────────────────
/// Linux bootloader (GRUB) ni maqsad tizim ichiga CHROOT qilib qayta o'rnatadi.
/// Maqsad OS'ning O'Z grub binarini ishlatadi — har qanday distro uchun universal.
pub fn grub_repair(linux_dev: &str) -> Result<String, String> {
    if is_in_use(linux_dev) { return Err(format!("{linux_dev} смонтирован — сначала размонтируйте (защита живой системы)")); }
    let target = PathBuf::from("/mnt/rk-grub");
    mount_rw(linux_dev, &target)?;
    let root = crate::reset::find_linux_root(&target).unwrap_or_else(|| target.clone());
    log(&format!("Восстановление GRUB: dev={linux_dev} root={}", root.display()));

    // EFI muhitmi?
    let is_efi = Path::new("/sys/firmware/efi").exists();
    // ESP (EFI bo'limi) ni topamiz va root/boot/efi ga mount qilamiz
    let mut esp_mounted = false;
    if is_efi {
        if let Some(esp) = find_esp() {
            let efidir = root.join("boot/efi");
            let _ = std::fs::create_dir_all(&efidir);
            if Command::new("mount").arg(&esp).arg(&efidir).status().map(|s| s.success()).unwrap_or(false) {
                esp_mounted = true;
                log(&format!("ESP {esp} -> boot/efi"));
            }
        }
    }
    // bind-mountlar
    let binds = ["dev", "dev/pts", "proc", "sys", "run"];
    for b in binds {
        let src = format!("/{b}");
        let dst = root.join(b);
        let _ = std::fs::create_dir_all(&dst);
        let _ = Command::new("mount").args(["--bind", &src]).arg(&dst).status();
    }
    if is_efi {
        let dst = root.join("sys/firmware/efi/efivars");
        let _ = Command::new("mount").args(["--bind", "/sys/firmware/efi/efivars"]).arg(&dst).status();
    }

    // chroot ichida grub-mkconfig + grub-install (distro variantlarini sinaymiz)
    let disk = disk_of(linux_dev);
    let script = if is_efi {
        format!(
            "set -e; (grub-mkconfig -o /boot/grub/grub.cfg || grub2-mkconfig -o /boot/grub2/grub.cfg || update-grub) 2>&1; \
             (grub-install --target=x86_64-efi --efi-directory=/boot/efi --bootloader-id=GRUB --recheck || \
              grub2-install --target=x86_64-efi --efi-directory=/boot/efi --recheck) 2>&1")
    } else {
        format!(
            "set -e; (grub-mkconfig -o /boot/grub/grub.cfg || grub2-mkconfig -o /boot/grub2/grub.cfg || update-grub) 2>&1; \
             (grub-install --target=i386-pc --recheck {disk} || grub2-install --recheck {disk}) 2>&1")
    };
    let out = Command::new("chroot").arg(&root).args(["/bin/sh", "-c", &script]).output();

    // Tozalash (teskari tartibda)
    if is_efi {
        let _ = Command::new("umount").arg(root.join("sys/firmware/efi/efivars")).status();
    }
    for b in binds.iter().rev() {
        let _ = Command::new("umount").arg(root.join(b)).status();
    }
    if esp_mounted { let _ = Command::new("umount").arg(root.join("boot/efi")).status(); }
    let _ = Command::new("umount").arg(&target).output();
    let _ = std::fs::remove_dir(&target);

    match out {
        Ok(o) => {
            let text = format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
            if o.status.success() {
                Ok(format!("GRUB переустановлен ({}).\n{}", if is_efi {"EFI"} else {"BIOS"}, text.trim()))
            } else {
                Err(format!("ошибка GRUB (есть ли grub в целевой системе?):\n{}", text.trim()))
            }
        }
        Err(e) => Err(format!("ошибка chroot: {e}")),
    }
}

/// Maqsad Linux ichiga CHROOT qilib buyruq bajaradi (usta uchun to'liq kirish).
pub fn chroot_run(linux_dev: &str, cmd: &str) -> Result<String, String> {
    if is_in_use(linux_dev) { return Err(format!("{linux_dev} смонтирован — сначала размонтируйте (защита живой системы)")); }
    let target = PathBuf::from("/mnt/rk-chroot");
    mount_rw(linux_dev, &target)?;
    let root = crate::reset::find_linux_root(&target).unwrap_or_else(|| target.clone());
    let binds = ["dev", "dev/pts", "proc", "sys", "run"];
    for b in binds { let dst = root.join(b); let _ = std::fs::create_dir_all(&dst); let _ = Command::new("mount").args(["--bind", &format!("/{b}")]).arg(&dst).status(); }
    log(&format!("CHROOT {linux_dev}: {cmd}"));
    let out = Command::new("chroot").arg(&root).args(["/bin/sh", "-c", cmd]).output();
    for b in binds.iter().rev() { let _ = Command::new("umount").arg(root.join(b)).status(); }
    let _ = Command::new("umount").arg(&target).output();
    let _ = std::fs::remove_dir(&target);
    match out {
        Ok(o) => Ok(format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr)).trim().to_string()),
        Err(e) => Err(format!("chroot: {e}")),
    }
}

// ───────────────────────── Windows boot tuzatish ─────────────────────────
/// Windows yuklanmay qolganda: NTFS "dirty" bitini tozalaydi, hiberfil.sys ni olib
/// tashlaydi (fast startup), EFI bootmgfw holatini tekshiradi.
pub fn win_boot_fix(win_dev: &str) -> Result<String, String> {
    if is_in_use(win_dev) { return Err(format!("{win_dev} смонтирован — сначала размонтируйте")); }
    let mut report = String::new();
    // 1) NTFS dirty bit + jurnal (ntfsfix)
    match run_capture("ntfsfix", &["-d", win_dev]) {
        Ok(_) => report.push_str("• Бит «грязного» NTFS очищен (ntfsfix)\n"),
        Err(e) => report.push_str(&format!("• ntfsfix: {e}\n")),
    }
    // 2) hiberfile olib tashlash uchun RW mount qilib hiberfil.sys/pagefile bloklanmasin
    let target = PathBuf::from("/mnt/rk-winfix");
    if mount_rw(win_dev, &target).is_ok() {
        let root = find_windows_root(&target);
        let hib = root.join("hiberfil.sys");
        if hib.exists() {
            match std::fs::remove_file(&hib) {
                Ok(_) => report.push_str("• hiberfil.sys удалён (быстрый запуск отключён)\n"),
                Err(e) => report.push_str(&format!("• hiberfil.sys: {e}\n")),
            }
        } else {
            report.push_str("• hiberfil.sys отсутствует (быстрый запуск уже отключён)\n");
        }
        // bootmgfw mavjudmi?
        if root.join("Windows/System32/config/SYSTEM").exists() {
            report.push_str("• Системный реестр Windows (SYSTEM hive) на месте\n");
        }
        let _ = Command::new("umount").arg(&target).output();
        let _ = std::fs::remove_dir(&target);
    }
    // 3) EFI bootmgfw holati
    if let Some(esp) = find_esp() {
        let e = PathBuf::from("/mnt/rk-esp");
        let _ = std::fs::create_dir_all(&e);
        if Command::new("mount").arg(&esp).arg(&e).status().map(|s| s.success()).unwrap_or(false) {
            let bm = e.join("EFI/Microsoft/Boot/bootmgfw.efi");
            if bm.exists() { report.push_str("• EFI bootmgfw.efi присутствует (загрузчик Windows EFI на месте)\n"); }
            else { report.push_str("• ВНИМАНИЕ: EFI bootmgfw.efi не найден — загрузчика Windows EFI нет!\n"); }
            let _ = Command::new("umount").arg(&e).output();
            let _ = std::fs::remove_dir(&e);
        }
    }
    Ok(format!("Починка загрузки Windows:\n{}", report.trim_end()))
}

fn find_windows_root(mnt: &Path) -> PathBuf {
    for sub in ["", "Windows", "WINDOWS"] {
        let base = if sub.is_empty() { mnt.to_path_buf() } else { mnt.join(sub) };
        if base.join("Windows/System32").is_dir() || mnt.join("Windows/System32").is_dir() {
            return mnt.to_path_buf();
        }
    }
    mnt.to_path_buf()
}

/// EFI tizim bo'limini (ESP) topadi: vfat + /EFI papka.
fn find_esp() -> Option<String> {
    let o = Command::new("blkid").output().ok()?;
    for line in String::from_utf8_lossy(&o.stdout).lines() {
        if line.contains("TYPE=\"vfat\"") {
            if let Some(dev) = line.split(':').next() {
                // /EFI papkasi bormi tez tekshiramiz
                let t = PathBuf::from("/mnt/rk-esptest");
                let _ = std::fs::create_dir_all(&t);
                let ok = Command::new("mount").args(["-o", "ro"]).arg(dev).arg(&t).status().map(|s| s.success()).unwrap_or(false);
                let has_efi = t.join("EFI").is_dir();
                let _ = Command::new("umount").arg(&t).output();
                let _ = std::fs::remove_dir(&t);
                if ok && has_efi { return Some(dev.to_string()); }
            }
        }
    }
    None
}

/// Bo'lim qurilmasidan diskni oladi: /dev/sda1 → /dev/sda ; /dev/nvme0n1p2 → /dev/nvme0n1
fn disk_of(part: &str) -> String {
    if let Some(idx) = part.find("p") {
        if part.contains("nvme") || part.contains("mmcblk") {
            return part[..idx].to_string();
        }
    }
    part.trim_end_matches(|c: char| c.is_ascii_digit()).to_string()
}

// ───────────────────────── Fayl brauzer ( RO) ─────────────────────────
/// Bo'limni RO ochib, papka ichidagi fayllarni ro'yxatlaydi (usta ko'rishi uchun).
pub fn browse_ls(dev: &str, rel: &str) -> Result<String, String> {
    let target = PathBuf::from("/mnt/rk-browse");
    std::fs::create_dir_all(&target).ok();
    let fs = fstype_of(dev);
    let fs_opt = if fs == "ntfs" { "ntfs3" } else if fs.is_empty() { "auto" } else { &fs };
    let mut ok = false;
    for a in [vec!["-o","ro","-t",fs_opt], vec!["-o","ro"]] {
        if Command::new("mount").args(&a).arg(dev).arg(&target).status().map(|s| s.success()).unwrap_or(false) { ok = true; break; }
    }
    if !ok { return Err(format!("не удалось смонтировать {dev}")); }
    let base = crate::reset::find_linux_root(&target).unwrap_or_else(|| target.clone());
    let dir = base.join(rel.trim_start_matches('/'));
    let mut out = String::new();
    match std::fs::read_dir(&dir) {
        Ok(rd) => {
            let mut items: Vec<_> = rd.flatten().collect();
            items.sort_by_key(|e| e.file_name());
            for e in items {
                let md = e.metadata().ok();
                let is_dir = md.as_ref().map(|m| m.is_dir()).unwrap_or(false);
                let size = md.as_ref().map(|m| m.len()).unwrap_or(0);
                let name = e.file_name().to_string_lossy().to_string();
                if is_dir { out.push_str(&format!("[DIR]  {name}/\n")); }
                else { out.push_str(&format!("       {name}  ({})\n", crate::recover::human(size))); }
            }
        }
        Err(e) => { let _ = Command::new("umount").arg(&target).output(); return Err(format!("папка: {e}")); }
    }
    let _ = Command::new("umount").arg(&target).output();
    let _ = std::fs::remove_dir(&target);
    Ok(if out.is_empty() { "(пусто)".into() } else { out })
}

// ───────────────────────── SMART self-test ─────────────────────────
/// SMART qisqa self-test ishga tushiradi va holatni qaytaradi.
pub fn smart_selftest(disk: &str) -> Result<String, String> {
    let _ = run_capture("smartctl", &["-s", "on", disk]);
    let start = run_capture("smartctl", &["-t", "short", disk]).unwrap_or_default();
    let health = run_capture("smartctl", &["-H", disk]).unwrap_or_default();
    Ok(format!("{health}\n{start}\n(Короткий тест запущен — результат через 1–2 минуты: smartctl -a {disk})"))
}

// ───────────────────────── DATA RECOVERY ─────────────────────────
/// O'chirilgan fayllarni tiklaydi (photorec, avtomatik). Natija: nishon papkaga.
pub fn recover_deleted(dev: &str, outdir: &str) -> Result<String, String> {
    std::fs::create_dir_all(outdir).map_err(|e| format!("папка: {e}"))?;
    log(&format!("PHOTOREC: {dev} -> {outdir}"));
    // photorec batch: barcha fayl turlari, butun qurilma
    let o = Command::new("photorec")
        .args(["/d", &format!("{outdir}/recovered"), "/cmd", dev, "fileopt,everything,enable,search"])
        .output().map_err(|e| format!("photorec: {e} (установлен?)"))?;
    let text = format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
    let n = count_files(Path::new(outdir));
    Ok(format!("photorec завершён. Восстановлено файлов: ~{n} -> {outdir}\n{}", text.lines().rev().take(4).collect::<Vec<_>>().join("\n")))
}

fn count_files(dir: &Path) -> usize {
    let mut n = 0;
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            if e.path().is_dir() { n += count_files(&e.path()); } else { n += 1; }
        }
    }
    n
}

/// Yo'qolgan/buzilgan bo'lim jadvalini qidiradi (testdisk tahlili).
pub fn recover_partition(disk: &str) -> Result<String, String> {
    log(&format!("TESTDISK list: {disk}"));
    let o = Command::new("testdisk").args(["/list", disk]).output()
        .map_err(|e| format!("testdisk: {e} (установлен?)"))?;
    let text = format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
    Ok(format!("Найденные разделы/структура:\n{}\n(Для глубокого восстановления: testdisk {disk})", text.trim()))
}

/// Ishdan chiqayotgan diskni ddrescue bilan nusxalaydi (xato sektorlarni chetlab).
pub fn rescue_clone(src: &str, dst: &str) -> Result<String, String> {
    if is_in_use(dst) { return Err(format!("{dst} смонтирован")); }
    let mapf = format!("/tmp/ddrescue-{}.map", src.replace('/', "_"));
    log(&format!("DDRESCUE: {src} -> {dst} (map {mapf})"));
    // 1-bosqich: tez (xato joylarni o'tkazib), 2-bosqich: qayta urinish
    let _ = Command::new("ddrescue").args(["-f", "-n", src, dst, &mapf]).status();
    let o = Command::new("ddrescue").args(["-f", "-r3", src, dst, &mapf]).output()
        .map_err(|e| format!("ddrescue: {e} (установлен?)"))?;
    let _ = Command::new("sync").status(); // спасённые данные сбросить на приёмник
    let text = format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
    Ok(format!("ddrescue завершён: {src} -> {dst}\n{}", text.trim()))
}

// ───────────────────────── HARDWARE DIAGNOSTIKA ─────────────────────────
/// Harorat sensorlari (lm-sensors + /sys/class/thermal).
pub fn sensors() -> Result<String, String> {
    let mut out = String::new();
    if let Ok(o) = Command::new("sensors").output() {
        out.push_str(&String::from_utf8_lossy(&o.stdout));
    }
    // /sys/class/thermal zaxira
    if let Ok(rd) = std::fs::read_dir("/sys/class/thermal") {
        for e in rd.flatten() {
            let t = e.path().join("temp");
            if let Ok(v) = std::fs::read_to_string(&t) {
                if let Ok(mc) = v.trim().parse::<f64>() {
                    let zone = std::fs::read_to_string(e.path().join("type")).unwrap_or_default();
                    out.push_str(&format!("{}: {:.1}°C\n", zone.trim(), mc / 1000.0));
                }
            }
        }
    }
    if out.trim().is_empty() { Err("датчики не найдены (нет lm-sensors или /sys/thermal)".into()) }
    else { Ok(out.trim().to_string()) }
}

/// Disk o'qish tezligi (hdparm -t).
pub fn benchmark(disk: &str) -> Result<String, String> {
    log(&format!("HDPARM -t: {disk}"));
    let o = Command::new("hdparm").args(["-t", "--direct", disk]).output()
        .map_err(|e| format!("hdparm: {e} (установлен?)"))?;
    Ok(format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr)).trim().to_string())
}

/// To'liq apparat hisoboti (lshw/dmidecode/lspci/lsusb + /proc).
pub fn hw_report() -> Result<String, String> {
    let mut out = String::new();
    out.push_str(&crate::sysinfo::text());
    out.push_str("\n── Оборудование (lshw) ──\n");
    if let Ok(o) = Command::new("lshw").args(["-short"]).output() {
        out.push_str(&String::from_utf8_lossy(&o.stdout));
    }
    out.push_str("\n── Материнская плата/BIOS (dmidecode) ──\n");
    if let Ok(o) = Command::new("dmidecode").args(["-t", "system", "-t", "baseboard", "-t", "bios"]).output() {
        for l in String::from_utf8_lossy(&o.stdout).lines() {
            let t = l.trim();
            if t.starts_with("Manufacturer") || t.starts_with("Product") || t.starts_with("Version") || t.starts_with("Vendor") || t.starts_with("Release") {
                out.push_str(&format!("  {t}\n"));
            }
        }
    }
    out.push_str("\n── PCI ──\n");
    if let Ok(o) = Command::new("lspci").output() { out.push_str(&String::from_utf8_lossy(&o.stdout)); }
    out.push_str("\n── USB ──\n");
    if let Ok(o) = Command::new("lsusb").output() { out.push_str(&String::from_utf8_lossy(&o.stdout)); }
    Ok(out.trim().to_string())
}

/// NVMe disk salomatligi (nvme smart-log).
pub fn nvme_health(dev: &str) -> Result<String, String> {
    let o = Command::new("nvme").args(["smart-log", dev]).output()
        .map_err(|e| format!("nvme: {e} (установлен?)"))?;
    Ok(format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr)).trim().to_string())
}

// ───────────────────────── Shifrlash / LVM / RAID ─────────────────────────
/// LUKS bo'limini ochadi (parol stdin'dan). name: ochilgan mapper nomi.
pub fn luks_open(dev: &str, name: &str, passphrase: &str) -> Result<String, String> {
    use std::io::Write;
    if Command::new("cryptsetup").args(["isLuks", dev]).status().map(|s| !s.success()).unwrap_or(true) {
        return Err(format!("{dev} не является разделом LUKS"));
    }
    log(&format!("LUKS open: {dev} -> /dev/mapper/{name}"));
    let mut child = Command::new("cryptsetup").args(["open", dev, name])
        .stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped())
        .spawn().map_err(|e| format!("cryptsetup: {e}"))?;
    if let Some(mut si) = child.stdin.take() { let _ = si.write_all(passphrase.as_bytes()); let _ = si.write_all(b"\n"); }
    let o = child.wait_with_output().map_err(|e| format!("cryptsetup: {e}"))?;
    if o.status.success() { Ok(format!("LUKS открыт: /dev/mapper/{name}")) }
    else { Err(String::from_utf8_lossy(&o.stderr).trim().to_string()) }
}

/// LVM va RAID tuzilmasini skanlab ko'rsatadi.
pub fn lvm_raid_scan() -> Result<String, String> {
    let mut out = String::new();
    out.push_str("── LVM ──\n");
    for cmd in ["pvs", "vgs", "lvs"] {
        if let Ok(o) = Command::new(cmd).output() {
            out.push_str(&format!("$ {cmd}\n{}", String::from_utf8_lossy(&o.stdout)));
        }
    }
    out.push_str("\n── RAID (mdadm) ──\n");
    if let Ok(o) = Command::new("mdadm").args(["--detail", "--scan"]).output() {
        let s = String::from_utf8_lossy(&o.stdout);
        out.push_str(if s.trim().is_empty() { "(RAID-массив не найден)\n" } else { &s });
    }
    Ok(out.trim().to_string())
}

/// EFI boot yozuvlari (efibootmgr).
pub fn efi_list() -> Result<String, String> {
    if !Path::new("/sys/firmware/efi").exists() {
        return Err("Система не в режиме EFI (Legacy BIOS)".into());
    }
    let o = Command::new("efibootmgr").arg("-v").output()
        .map_err(|e| format!("efibootmgr: {e} (установлен?)"))?;
    Ok(format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr)).trim().to_string())
}

/// Fayllarni bo'limdan tashqi joyga nusxalaydi (rsync — tez, davom ettiriladigan).
pub fn copy_out_rsync(dev: &str, rel: &str, dest: &str) -> Result<String, String> {
    let target = PathBuf::from("/mnt/rk-cp");
    std::fs::create_dir_all(&target).ok();
    let fs = fstype_of(dev);
    let fs_opt = if fs == "ntfs" { "ntfs3" } else if fs.is_empty() { "auto" } else { &fs };
    let mut ok = false;
    for a in [vec!["-o","ro","-t",fs_opt], vec!["-o","ro"]] {
        if Command::new("mount").args(&a).arg(dev).arg(&target).status().map(|s| s.success()).unwrap_or(false) { ok=true; break; }
    }
    if !ok { return Err(format!("не удалось смонтировать {dev}")); }
    let base = crate::reset::find_linux_root(&target).unwrap_or_else(|| target.clone());
    let src = base.join(rel.trim_start_matches('/'));
    std::fs::create_dir_all(dest).ok();
    let o = Command::new("rsync").args(["-a", "--info=stats1"]).arg(&src).arg(dest).output();
    let _ = Command::new("umount").arg(&target).output();
    let _ = std::fs::remove_dir(&target);
    match o {
        Ok(out) => Ok(format!("Скопировано -> {dest}\n{}", String::from_utf8_lossy(&out.stdout).trim())),
        Err(e) => Err(format!("rsync: {e}")),
    }
}

// ═════════════════════ To'lqin 1: qo'shimcha disk / boot / data ═════════════════════

/// RO mount yordamchi (yangi funksiyalar uchun).
fn ro_mount_at(dev: &str, target: &Path) -> Result<(), String> {
    std::fs::create_dir_all(target).ok();
    let fs = fstype_of(dev);
    let fs_opt = if fs == "ntfs" { "ntfs3" } else if fs.is_empty() { "auto" } else { &fs };
    for a in [vec!["-o", "ro", "-t", fs_opt], vec!["-o", "ro"]] {
        if Command::new("mount").args(&a).arg(dev).arg(target).status().map(|s| s.success()).unwrap_or(false) { return Ok(()); }
    }
    if fs == "ntfs" && Command::new("mount.ntfs-3g").args(["-o", "ro"]).arg(dev).arg(target).status().map(|s| s.success()).unwrap_or(false) { return Ok(()); }
    Err(format!("не удалось смонтировать {dev}"))
}

/// Bo'limni /mnt/rk-<name> ga mount qiladi (ro yoki rw).
pub fn mount_part(dev: &str, rw: bool) -> Result<String, String> {
    if is_in_use(dev) { return Err(format!("{dev} уже смонтирован")); }
    let name = dev.rsplit('/').next().unwrap_or("part");
    let target = PathBuf::from(format!("/mnt/rk-{name}"));
    std::fs::create_dir_all(&target).ok();
    let fs = fstype_of(dev);
    let mode = if rw { "rw" } else { "ro" };
    let fs_opt = if fs == "ntfs" { "ntfs3" } else if fs.is_empty() { "auto" } else { &fs };
    let mut ok = false;
    for a in [vec!["-o", mode, "-t", fs_opt], vec!["-o", mode]] {
        if Command::new("mount").args(&a).arg(dev).arg(&target).status().map(|s| s.success()).unwrap_or(false) { ok = true; break; }
    }
    if !ok && fs == "ntfs" { ok = Command::new("mount.ntfs-3g").args(["-o", mode]).arg(dev).arg(&target).status().map(|s| s.success()).unwrap_or(false); }
    if ok { Ok(format!("{dev} ({fs}) смонтирован [{mode}] → {}", target.display())) } else { Err(format!("не удалось смонтировать {dev}")) }
}

/// Qurilmani / mount nuqtasini ajratadi.
pub fn unmount_part(dev: &str) -> Result<String, String> {
    let name = dev.rsplit('/').next().unwrap_or("part");
    let target = format!("/mnt/rk-{name}");
    let a = Command::new("umount").arg(dev).output().map(|o| o.status.success()).unwrap_or(false);
    let b = Command::new("umount").arg(&target).output().map(|o| o.status.success()).unwrap_or(false);
    if a || b { Ok(format!("{dev} размонтирован")) } else { Err(format!("не удалось размонтировать {dev} (занят?)")) }
}

/// Disk ishlatilishi (du, yuqori daraja).
pub fn disk_usage(dev: &str) -> Result<String, String> {
    let target = PathBuf::from("/mnt/rk-du");
    ro_mount_at(dev, &target)?;
    let base = crate::reset::find_linux_root(&target).unwrap_or_else(|| target.clone());
    let out = run_capture("du", &["-h", "--max-depth=1", "-x", base.to_str().unwrap_or("/mnt/rk-du")]);
    let _ = Command::new("umount").arg(&target).output();
    let _ = std::fs::remove_dir(&target);
    out.map(|s| { let mut v: Vec<&str> = s.lines().collect(); v.sort(); format!("Использование диска {dev}:\n{}", v.join("\n")) })
}

/// Image faylni qurilmaga tiklaydi (dd; .gz avtomatik ochiladi).
pub fn image_restore(img: &str, dev: &str) -> Result<String, String> {
    if is_in_use(dev) { return Err(format!("{dev} смонтирован — сначала размонтируйте")); }
    if !Path::new(img).exists() { return Err(format!("образ не найден: {img}")); }
    log(&format!("RESTORE: {img} -> {dev}"));
    let status = if img.ends_with(".gz") {
        // gzip -dc <img> | dd of=<dev> — ШЕЛЛСИЗ (process-pipe), yo'ldagi tirnoq xavfsiz
        use std::process::Stdio;
        match Command::new("gzip").args(["-dc", img]).stdout(Stdio::piped()).spawn() {
            Ok(mut gz) => {
                let pipe = gz.stdout.take();
                let st = pipe.and_then(|p| {
                    Command::new("dd").args([&format!("of={dev}"), "bs=4M", "conv=fsync"])
                        .stdin(Stdio::from(p)).status().ok()
                });
                let _ = gz.wait();
                st.ok_or(()).map_err(|_| std::io::Error::other("pipe"))
            }
            Err(e) => Err(e),
        }
    } else {
        Command::new("dd").args([&format!("if={img}"), &format!("of={dev}"), "bs=4M", "conv=fsync"]).status()
    };
    match status {
        Ok(s) if s.success() => { let _ = Command::new("sync").status(); Ok(format!("Образ восстановлен: {img} → {dev}")) }
        _ => Err("ошибка dd при восстановлении образа".into()),
    }
}

/// Bo'lim o'lchamini o'zgartiradi (parted resizepart).
pub fn part_resize(disk: &str, num: u32, size: &str) -> Result<String, String> {
    if is_in_use(disk) { return Err(format!("{disk} используется (смонтирован)")); }
    let r = run_capture("parted", &["-s", disk, "resizepart", &num.to_string(), size])?;
    let _ = Command::new("partprobe").arg(disk).status();
    Ok(format!("Раздел {} изменён до {size}\n{r}", part_path(disk, num)))
}

/// initramfs ni maqsad tizim ichida qayta yaratadi (distro vositasini aniqlaydi).
pub fn initramfs_rebuild(linux_dev: &str) -> Result<String, String> {
    if is_in_use(linux_dev) { return Err(format!("{linux_dev} смонтирован — сначала размонтируйте (защита живой системы)")); }
    let target = PathBuf::from("/mnt/rk-initrd");
    mount_rw(linux_dev, &target)?;
    let root = crate::reset::find_linux_root(&target).unwrap_or_else(|| target.clone());
    for b in ["dev", "proc", "sys", "run"] { let dst = root.join(b); let _ = std::fs::create_dir_all(&dst); let _ = Command::new("mount").args(["--bind", &format!("/{b}")]).arg(&dst).status(); }
    let script = "if command -v mkinitcpio >/dev/null 2>&1; then mkinitcpio -P; \
elif command -v dracut >/dev/null 2>&1; then dracut -f --regenerate-all 2>/dev/null || dracut -f; \
elif command -v update-initramfs >/dev/null 2>&1; then update-initramfs -u -k all; \
elif command -v genkernel >/dev/null 2>&1; then genkernel --install initramfs; \
elif command -v mkinitfs >/dev/null 2>&1; then mkinitfs; \
else echo 'НЕ НАЙДЕН инструмент initramfs'; exit 3; fi";
    let out = Command::new("chroot").arg(&root).args(["/bin/sh", "-c", script]).output();
    for b in ["dev", "proc", "sys", "run"] { let _ = Command::new("umount").arg(root.join(b)).status(); }
    let _ = Command::new("umount").arg(&target).output();
    match out {
        Ok(o) => { let s = format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
            if o.status.success() { Ok(format!("initramfs пересоздан.\n{s}")) } else { Err(format!("ошибка initramfs:\n{s}")) } }
        Err(e) => Err(format!("ошибка chroot: {e}")),
    }
}

/// /etc/fstab ni o'qiydi va yozuvlarini tekshiradi.
pub fn fstab_check(linux_dev: &str) -> Result<String, String> {
    let target = PathBuf::from("/mnt/rk-fstab");
    ro_mount_at(linux_dev, &target)?;
    let root = crate::reset::find_linux_root(&target).unwrap_or_else(|| target.clone());
    let txt = std::fs::read_to_string(root.join("etc/fstab")).unwrap_or_default();
    let mut out = String::from("── /etc/fstab ──\n");
    out.push_str(&txt);
    out.push_str("\n── проверка ──\n");
    for line in txt.lines() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') { continue; }
        let f: Vec<&str> = l.split_whitespace().collect();
        if f.len() < 2 { continue; }
        let (src, mp) = (f[0], f[1]);
        let exists = if let Some(u) = src.strip_prefix("UUID=") { Path::new(&format!("/dev/disk/by-uuid/{u}")).exists() }
            else if let Some(lb) = src.strip_prefix("LABEL=") { Path::new(&format!("/dev/disk/by-label/{lb}")).exists() }
            else if src.starts_with("/dev/") { Path::new(src).exists() } else { true };
        out.push_str(&format!("{} {src}  → {mp}\n", if exists { "OK " } else { "НЕТ" }));
    }
    let _ = Command::new("umount").arg(&target).output();
    Ok(out)
}

/// EFI yozuvini o'chiradi (efibootmgr -b <num> -B).
pub fn efi_delete(bootnum: &str) -> Result<String, String> {
    let n = bootnum.trim().trim_start_matches("Boot").trim_end_matches('*');
    if n.is_empty() || !n.chars().all(|c| c.is_ascii_hexdigit()) { return Err("неверный номер EFI (пример: 0003)".into()); }
    let r = run_capture("efibootmgr", &["-b", n, "-B"])?;
    Ok(format!("EFI запись {n} удалена\n{r}"))
}

/// Faylni ichki fayl-signaturalariga qarab tahlil qiladi (o'z binwalk'imiz — tashqi vositasiz).
/// Ko'milgan arxiv/rasm/bajariluvchi/kalit kabilarni topadi.
pub fn binwalk_scan(file: &str) -> Result<String, String> {
    use std::io::Read;
    if !Path::new(file).exists() { return Err(format!("файл не найден: {file}")); }
    let mut data = Vec::new();
    std::fs::File::open(file).map_err(|e| format!("чтение: {e}"))?
        .take(256 * 1024 * 1024).read_to_end(&mut data).map_err(|e| format!("чтение: {e}"))?;
    // (сигнатура, смещение совпадения внутри, название)
    let sigs: &[(&[u8], &str)] = &[
        (b"\x1f\x8b\x08", "gzip"), (b"PK\x03\x04", "ZIP/Office/JAR"), (b"PK\x05\x06", "ZIP (пустой)"),
        (b"\x7fELF", "ELF (Linux-бинарь)"), (b"\x89PNG\r\n", "PNG"), (b"\xff\xd8\xff", "JPEG"),
        (b"%PDF-", "PDF"), (b"7z\xbc\xaf\x27\x1c", "7-Zip"), (b"Rar!\x1a\x07", "RAR"),
        (b"BZh", "bzip2"), (b"\xfd7zXZ\x00", "xz"), (b"\x1f\x9d", "compress .Z"),
        (b"RIFF", "RIFF (wav/avi)"), (b"OggS", "Ogg"), (b"ID3", "MP3 (ID3)"),
        (b"\xca\xfe\xba\xbe", "Java class / Mach-O"), (b"\xd0\xcf\x11\xe0\xa1\xb1", "MS OLE (doc/xls)"),
        (b"SQLite format 3\x00", "SQLite БД"), (b"ustar", "TAR"),
        (b"-----BEGIN ", "PEM (ключ/сертификат)"), (b"ssh-rsa ", "SSH ключ"),
        (b"\x89HDF", "HDF"), (b"CD001", "ISO9660"), (b"hsqs", "SquashFS"),
        (b"\x27\x05\x19\x56", "U-Boot образ"), (b"\xd3\x12\xef\x8d", "Android sparse"),
    ];
    let mut hits = Vec::new();
    let n = data.len();
    let mut i = 0usize;
    while i < n && hits.len() < 400 {
        for (sig, name) in sigs {
            if data[i..].starts_with(sig) {
                hits.push(format!("0x{i:08X}  {name}"));
                break;
            }
        }
        i += 1;
    }
    let note = if n == 256 * 1024 * 1024 { "\n(просканировано первые 256 МБ)" } else { "" };
    if hits.is_empty() { Ok(format!("Сигнатуры не найдены в {file}{note}")) }
    else { Ok(format!("Найденные сигнатуры в {file} ({} шт.):\n{}{note}", hits.len(), hits.join("\n"))) }
}

/// Windows $Recycle.Bin tarkibini ko'rsatadi (ntfs RO).
pub fn recycle_list(dev: &str) -> Result<String, String> {
    let target = PathBuf::from("/mnt/rk-recycle");
    ro_mount_at(dev, &target)?;
    let mut out = String::new();
    let base = target.join("$Recycle.Bin");
    if let Ok(sids) = std::fs::read_dir(&base) {
        for sid in sids.flatten() {
            out.push_str(&format!("── {} ──\n", sid.file_name().to_string_lossy()));
            if let Ok(rd) = std::fs::read_dir(sid.path()) {
                for e in rd.flatten() {
                    let n = e.file_name().to_string_lossy().to_string();
                    let sz = e.metadata().map(|m| m.len()).unwrap_or(0);
                    out.push_str(&format!("   {n}  ({})\n", crate::recover::human(sz)));
                }
            }
        }
    }
    let _ = Command::new("umount").arg(&target).output();
    if out.is_empty() { Ok("(Корзина пуста или не найдена; попробуйте раздел Windows)".into()) } else { Ok(out) }
}

/// Interaktiv chroot shell uchun tayyorlaydi: (root yo'li, tozalash yo'llari).
pub fn chroot_prepare(dev: &str) -> Result<(String, Vec<String>), String> {
    if is_in_use(dev) { return Err(format!("{dev} смонтирован — сначала размонтируйте (защита живой системы)")); }
    let target = PathBuf::from("/mnt/rk-shell");
    mount_rw(dev, &target)?;
    let root = crate::reset::find_linux_root(&target).unwrap_or_else(|| target.clone());
    let mut cleanup = Vec::new();
    for b in ["dev", "proc", "sys", "run"] {
        let dst = root.join(b);
        let _ = std::fs::create_dir_all(&dst);
        let _ = Command::new("mount").args(["--bind", &format!("/{b}")]).arg(&dst).status();
        cleanup.push(dst.to_string_lossy().to_string());
    }
    cleanup.reverse();
    cleanup.push(target.to_string_lossy().to_string());
    Ok((root.to_string_lossy().to_string(), cleanup))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn disk_of_tolugri() {
        assert_eq!(disk_of("/dev/sda1"), "/dev/sda");
        assert_eq!(disk_of("/dev/sda12"), "/dev/sda");
        assert_eq!(disk_of("/dev/nvme0n1p2"), "/dev/nvme0n1");
        assert_eq!(disk_of("/dev/mmcblk0p1"), "/dev/mmcblk0");
    }
    #[test]
    fn part_path_tolugri() {
        assert_eq!(part_path("/dev/sda", 1), "/dev/sda1");
        assert_eq!(part_path("/dev/nvme0n1", 2), "/dev/nvme0n1p2");
    }
}
