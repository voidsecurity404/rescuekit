//! Xavfsizlik auditi (ruxsat etilgan mashinalarda): antivirus, YARA, rootkit,
//! SUID/world-writable, paket yaxlitligi, offline hash audit (John).

use std::path::{Path, PathBuf};
use std::process::Command;

fn ro_mount(dev: &str, tag: &str) -> Result<(PathBuf, PathBuf), String> {
    let name = dev.rsplit('/').next().unwrap_or("p");
    let target = PathBuf::from(format!("/mnt/rk-{tag}-{name}"));
    std::fs::create_dir_all(&target).ok();
    let fs = crate::protools::fstype_of(dev);
    let fs_opt = if fs == "ntfs" { "ntfs3" } else if fs.is_empty() { "auto" } else { &fs };
    let mut ok = false;
    for a in [vec!["-o", "ro", "-t", fs_opt], vec!["-o", "ro"]] {
        if Command::new("mount").args(&a).arg(dev).arg(&target).status().map(|s| s.success()).unwrap_or(false) { ok = true; break; }
    }
    if !ok && fs == "ntfs" { ok = Command::new("mount.ntfs-3g").args(["-o", "ro"]).arg(dev).arg(&target).status().map(|s| s.success()).unwrap_or(false); }
    if !ok { return Err(format!("не удалось смонтировать {dev}")); }
    let root = crate::reset::find_linux_root(&target).unwrap_or_else(|| target.clone());
    Ok((target, root))
}
fn umount(mp: &Path) { let _ = Command::new("umount").arg(mp).output(); let _ = std::fs::remove_dir(mp); }

/// ClamAV: razdelni rekursiv skanlaydi (faqat zararlangan fayllar). Offline baza.
pub fn clamscan(dev: &str) -> Result<String, String> {
    let (mp, root) = ro_mount(dev, "clam")?;
    // Baza: USB'dagi clamdb yoki tizim /var/lib/clamav
    let mut db = String::new();
    for cand in ["/media", "/run/media"] {
        if let Ok(rd) = std::fs::read_dir(cand) {
            for e in rd.flatten() {
                let p = e.path().join("clamdb");
                if p.is_dir() { db = p.to_string_lossy().to_string(); break; }
            }
        }
    }
    let mut args: Vec<String> = vec!["-r".into(), "-i".into(), "--no-summary".into()];
    if !db.is_empty() { args.push(format!("--database={db}")); }
    args.push(root.to_string_lossy().to_string());
    let a: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
    let out = Command::new("clamscan").args(&a).output();
    umount(&mp);
    match out {
        Ok(o) => { let s = format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
            Ok(format!("ClamAV скан {dev}:\n{}", if s.trim().is_empty() { "(угроз не найдено)".into() } else { s })) }
        Err(e) => Err(format!("clamscan: {e} (установлен? база clamdb на USB?)")),
    }
}

/// YARA: qoidalar fayli bo'yicha nishonni (fayl/papka) skanlaydi.
pub fn yara_scan(rules: &str, target: &str) -> Result<String, String> {
    if !Path::new(rules).exists() { return Err(format!("нет файла правил: {rules}")); }
    if !Path::new(target).exists() { return Err(format!("нет цели: {target}")); }
    let out = Command::new("yara").args(["-r", rules, target]).output()
        .map_err(|e| format!("yara: {e} (установлен?)"))?;
    let s = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    Ok(if s.trim().is_empty() { "(совпадений YARA не найдено)".into() } else { format!("YARA:\n{s}") })
}

/// Руткит-эвристика (o'z tekshiruvimiz — tashqi vositasiz, 100% offline).
/// ld.so.preload, UID0-учётки, известные артефакты, SUID в tmp/dev.
pub fn rootkit_check(dev: &str) -> Result<String, String> {
    let (mp, root) = ro_mount(dev, "rkt")?;
    let mut flags: Vec<String> = Vec::new();

    // 1) /etc/ld.so.preload — классический LD_PRELOAD руткит
    let pre = root.join("etc/ld.so.preload");
    if pre.exists() {
        let c = std::fs::read_to_string(&pre).unwrap_or_default();
        flags.push(format!("!! /etc/ld.so.preload присутствует:\n     {}", c.trim().replace('\n', "\n     ")));
    }
    // 2) Учётки с UID 0 кроме root
    if let Ok(pw) = std::fs::read_to_string(root.join("etc/passwd")) {
        for l in pw.lines() {
            let f: Vec<&str> = l.split(':').collect();
            if f.len() >= 3 && f[2] == "0" && f[0] != "root" {
                flags.push(format!("!! Учётная запись с UID 0: {}", f[0]));
            }
        }
    }
    // 3) Известные артефакты руткитов
    let known = ["dev/.hidden", "dev/ptyr", "dev/ttyop", "dev/hdx1", "dev/hdx2",
                 "usr/lib/.sshd", "lib/libproc.a", "usr/bin/.etc", "etc/rc.d/rsha",
                 "tmp/.font-unix/.cinik", "usr/include/file.h.tmp", "usr/share/.aPa"];
    for k in known {
        if root.join(k).exists() { flags.push(format!("!! Подозрительный путь: /{k}")); }
    }
    // 4) SUID-бинарники в /tmp, /var/tmp, /dev (руткиты любят их)
    for d in ["tmp", "var/tmp", "dev", "dev/shm"] {
        let p = root.join(d);
        if !p.is_dir() { continue; }
        if let Ok(o) = Command::new("find").arg(&p).args(["-xdev", "-type", "f", "-perm", "-4000"]).output() {
            for l in String::from_utf8_lossy(&o.stdout).lines().take(20) {
                flags.push(format!("!! SUID-файл в /{d}: {l}"));
            }
        }
    }
    umount(&mp);

    let verdict = if flags.is_empty() {
        "ЧИСТО — явных признаков руткита не обнаружено.".to_string()
    } else {
        format!("ОБНАРУЖЕНО {} признак(ов):\n{}", flags.len(), flags.join("\n"))
    };
    Ok(format!("Проверка на руткиты (эвристика, оффлайн) {dev}:\n{verdict}\n\n\
        (проверено: ld.so.preload, UID0-учётки, известные артефакты, SUID в tmp/dev)"))
}

/// SUID/SGID va world-writable fayllarni topadi (xavfli ruxsatlar auditi).
pub fn suid_audit(dev: &str) -> Result<String, String> {
    let (mp, root) = ro_mount(dev, "suid")?;
    let r = root.to_string_lossy().to_string();
    let suid = Command::new("sh").arg("-c")
        .arg(format!("find '{r}' -xdev -type f \\( -perm -4000 -o -perm -2000 \\) 2>/dev/null | head -300"))
        .output().map(|o| String::from_utf8_lossy(&o.stdout).into_owned()).unwrap_or_default();
    let ww = Command::new("sh").arg("-c")
        .arg(format!("find '{r}' -xdev -type f -perm -0002 2>/dev/null | head -200"))
        .output().map(|o| String::from_utf8_lossy(&o.stdout).into_owned()).unwrap_or_default();
    umount(&mp);
    Ok(format!("── SUID/SGID файлы ──\n{}\n\n── Доступные на запись всем ──\n{}",
        if suid.trim().is_empty() { "(нет)".into() } else { suid },
        if ww.trim().is_empty() { "(нет)".into() } else { ww }))
}

/// Paket yaxlitligini tekshiradi (chroot: distro paket menejeri).
pub fn integrity(dev: &str) -> Result<String, String> {
    let (root_str, cleanup) = crate::protools::chroot_prepare(dev)?;
    let script = "if command -v rpm >/dev/null 2>&1; then echo '[rpm -Va]'; rpm -Va 2>/dev/null | head -300; \
elif command -v debsums >/dev/null 2>&1; then echo '[debsums -c]'; debsums -c 2>/dev/null | head -300; \
elif command -v pacman >/dev/null 2>&1; then echo '[pacman -Qkk]'; pacman -Qkk 2>/dev/null | grep -v ' 0 missing' | head -300; \
else echo 'инструмент проверки целостности не найден'; fi";
    let out = Command::new("chroot").arg(&root_str).args(["/bin/sh", "-c", script]).output();
    for p in cleanup.iter() { let _ = Command::new("umount").arg(p).status(); }
    match out {
        Ok(o) => { let s = format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
            Ok(format!("Целостность пакетов {dev}:\n{}", if s.trim().is_empty() { "(изменений не найдено)".into() } else { s })) }
        Err(e) => Err(format!("chroot: {e}")),
    }
}

/// John the Ripper: hash faylni buzadi (offline audit) va natijani ko'rsatadi.
pub fn john_crack(hashfile: &str) -> Result<String, String> {
    if !Path::new(hashfile).exists() { return Err(format!("нет файла хешей: {hashfile}")); }
    let _ = Command::new("john").arg(hashfile).output();
    let show = Command::new("john").args(["--show", hashfile]).output()
        .map_err(|e| format!("john: {e} (установлен?)"))?;
    Ok(format!("John the Ripper (--show) {hashfile}:\n{}", String::from_utf8_lossy(&show.stdout)))
}
