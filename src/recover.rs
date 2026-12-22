//! Fayl recovery — "boshliq fayllarini USB ga saqlab ber".
//! Bloklangan/buzilgan tizimdan muhim papkalarni boshqa joyga (USB) ko'chiradi.
//! Asosiy mantiq (user-data topish, rekursiv nusxa) SOF — test qilinadi.

use std::path::{Path, PathBuf};

/// Ko'chirishga arzuydigan papka (foydalanuvchi ma'lumoti)
#[derive(Debug, Clone, PartialEq)]
pub struct UserData {
    pub label: String,   // ko'rsatiladigan nom
    pub rel: String,     // ildizga nisbatan yo'l
}

/// Mount qilingan ildizdan muhim foydalanuvchi papkalarini topadi
/// (Linux: /home/*, /root; Windows: Users/*).
pub fn find_user_data(root: &Path) -> Vec<UserData> {
    let mut out = Vec::new();

    // Linux uy papkalari
    let home = root.join("home");
    if home.is_dir() {
        if let Ok(rd) = std::fs::read_dir(&home) {
            for e in rd.flatten().filter(|e| e.path().is_dir()) {
                if let Ok(name) = e.file_name().into_string() {
                    out.push(UserData { label: format!("Пользователь Linux: {name}"), rel: format!("home/{name}") });
                }
            }
        }
    }
    if root.join("root").is_dir() {
        out.push(UserData { label: "Домашняя папка root (Linux)".into(), rel: "root".into() });
    }

    // Windows foydalanuvchilari
    let users = root.join("Users");
    if users.is_dir() {
        if let Ok(rd) = std::fs::read_dir(&users) {
            for e in rd.flatten().filter(|e| e.path().is_dir()) {
                if let Ok(name) = e.file_name().into_string() {
                    // tizim papkalarini chetlab o'tamiz
                    if matches!(name.as_str(), "Default" | "Default User" | "Public" | "All Users") {
                        continue;
                    }
                    out.push(UserData { label: format!("Пользователь Windows: {name}"), rel: format!("Users/{name}") });
                }
            }
        }
    }
    out
}

/// Papkani (yoki faylni) rekursiv ko'chiradi. Natija: (fayllar_soni, baytlar).
/// Simlinklarni ko'chirmaydi (xavfsizlik — tashqariga chiqib ketmasligi uchun).
pub fn copy_tree(src: &Path, dst: &Path) -> std::io::Result<(u64, u64)> {
    let mut files = 0u64;
    let mut bytes = 0u64;
    let meta = std::fs::symlink_metadata(src)?;

    if meta.file_type().is_symlink() {
        return Ok((0, 0)); // simlinkni o'tkazib yuboramiz
    }
    if meta.is_dir() {
        std::fs::create_dir_all(dst)?;
        for entry in std::fs::read_dir(src)? {
            let entry = entry?;
            let name = entry.file_name();
            let (f, b) = copy_tree(&entry.path(), &dst.join(&name))?;
            files += f;
            bytes += b;
        }
    } else if meta.is_file() {
        if let Some(parent) = dst.parent() {
            std::fs::create_dir_all(parent)?;
        }
        bytes += std::fs::copy(src, dst)?;
        files += 1;
    }
    Ok((files, bytes))
}

/// Yozilgan baytlarni odam o'qiydigan ko'rinishga
pub fn human(bytes: u64) -> String {
    const G: u64 = 1 << 30;
    const M: u64 = 1 << 20;
    const K: u64 = 1 << 10;
    if bytes >= G { format!("{:.1} GB", bytes as f64 / G as f64) }
    else if bytes >= M { format!("{:.1} MB", bytes as f64 / M as f64) }
    else if bytes >= K { format!("{:.1} KB", bytes as f64 / K as f64) }
    else { format!("{bytes} B") }
}

/// Ildizni topadi (btrfs `@` subvolume'ni ham hisobga olib) — recovery uchun
pub fn locate_root(mnt: &Path) -> PathBuf {
    for sub in ["@", "@root", "root"] {
        let base = mnt.join(sub);
        if base.join("home").is_dir() || base.join("Users").is_dir() {
            return base;
        }
    }
    mnt.to_path_buf()
}

// ───────────────── Integratsiya (mount + ko'chirish) ─────────────────
use std::process::Command;

/// Bo'limni RO mount qilib, ichidagi user-data papkalarini qaytaradi
pub fn list_user_data(dev: &str, fstype: &str, existing: &[String]) -> Vec<UserData> {
    for mp in existing {
        let root = locate_root(Path::new(mp));
        let ud = find_user_data(&root);
        if !ud.is_empty() { return ud; }
    }
    let (target, owned) = match ro_mount(dev, fstype) {
        Some(t) => t,
        None => return Vec::new(),
    };
    let root = locate_root(&target);
    let ud = find_user_data(&root);
    if owned { let _ = Command::new("umount").arg(&target).output(); let _ = std::fs::remove_dir(&target); }
    ud
}

/// Tanlangan user-data papkasini `dest` ga ko'chiradi (USB ga saqlash)
pub fn copy_user_data(dev: &str, fstype: &str, existing: &[String], rel: &str, dest: &Path)
    -> Result<(u64, u64), String>
{
    // Manba ildizini aniqlaymiz
    let (base, owned, target) = if let Some(mp) = existing.first() {
        (locate_root(Path::new(mp)), false, PathBuf::new())
    } else {
        let (t, _) = ro_mount(dev, fstype).ok_or("не удалось смонтировать")?;
        (locate_root(&t), true, t)
    };

    let src = base.join(rel);
    if !src.exists() {
        if owned { let _ = Command::new("umount").arg(&target).output(); }
        return Err(format!("источник не найден: {}", src.display()));
    }
    let name = Path::new(rel).file_name().map(|s| s.to_os_string()).unwrap_or_default();
    let final_dst = dest.join(name);
    let res = copy_tree(&src, &final_dst).map_err(|e| format!("ошибка копирования: {e}"));

    if owned { let _ = Command::new("umount").arg(&target).output(); let _ = std::fs::remove_dir(&target); }
    res
}

/// Bo'limni read-only mount qiladi. Natija: (yo'l, biz_mount_qildikmi).
fn ro_mount(dev: &str, fstype: &str) -> Option<(PathBuf, bool)> {
    let name = dev.trim_start_matches("/dev/").replace('/', "_");
    let target = PathBuf::from(format!("/mnt/rescuekit-cp-{name}"));
    let _ = std::fs::create_dir_all(&target);
    // Boshqa modullar bilan bir xil: ntfs→ntfs3, bo'sh→auto (hech qachon `-t ""` emas).
    let fs_opt = if fstype == "ntfs" { "ntfs3" } else if fstype.is_empty() { "auto" } else { fstype };
    for args in [vec!["-o","ro","-t",fs_opt], vec!["-o","ro"]] {
        if let Ok(o) = Command::new("mount").args(&args).arg(dev).arg(&target).output() {
            if o.status.success() { return Some((target, true)); }
        }
    }
    // NTFS uchun FUSE helperni to'g'ridan sinaymiz (busybox mount helperga bog'liq emas).
    if fstype == "ntfs" {
        if let Ok(o) = Command::new("mount.ntfs-3g").args(["-o","ro"]).arg(dev).arg(&target).output() {
            if o.status.success() { return Some((target, true)); }
        }
    }
    let _ = std::fs::remove_dir(&target);
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn tmp(name: &str) -> PathBuf {
        let d = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("target/test-tmp")
            .join(format!("rk-rec-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn linux_va_windows_userlar() {
        let root = tmp("ud");
        fs::create_dir_all(root.join("home/sarvar")).unwrap();
        fs::create_dir_all(root.join("home/boss")).unwrap();
        fs::create_dir_all(root.join("Users/Public")).unwrap(); // chetlab o'tiladi
        fs::create_dir_all(root.join("Users/John")).unwrap();
        let ud = find_user_data(&root);
        let labels: Vec<_> = ud.iter().map(|u| u.rel.as_str()).collect();
        assert!(labels.contains(&"home/sarvar"));
        assert!(labels.contains(&"home/boss"));
        assert!(labels.contains(&"Users/John"));
        assert!(!labels.iter().any(|r| r.contains("Public"))); // tizim chetlandi
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn rekursiv_nusxa() {
        let src = tmp("src");
        fs::create_dir_all(src.join("docs")).unwrap();
        fs::write(src.join("docs/a.txt"), b"salom").unwrap();      // 5 bayt
        fs::write(src.join("b.bin"), vec![0u8; 100]).unwrap();     // 100 bayt
        let dst = tmp("dst").join("out");
        let (files, bytes) = copy_tree(&src, &dst).unwrap();
        assert_eq!(files, 2);
        assert_eq!(bytes, 105);
        assert_eq!(fs::read_to_string(dst.join("docs/a.txt")).unwrap(), "salom");
        fs::remove_dir_all(src.parent().unwrap()).ok();
    }

    #[test]
    fn human_format() {
        assert_eq!(human(500), "500 B");
        assert_eq!(human(2048), "2.0 KB");
        assert_eq!(human(5 << 20), "5.0 MB");
    }
}
