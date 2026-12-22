//! Credential audit (ruxsat etilgan mashinalarda): Linux parol xeshlari,
//! Wi-Fi/SSH sirlari joylashuvi. Hammasi READ-ONLY.

use std::path::{Path, PathBuf};
use std::process::Command;

/// Bo'limni RO mount qiladi; (mount nuqtasi, OS ildizi) qaytaradi.
fn ro_mount(dev: &str) -> Result<(PathBuf, PathBuf), String> {
    let name = dev.rsplit('/').next().unwrap_or("p");
    let target = PathBuf::from(format!("/mnt/rk-sec-{name}"));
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

/// /etc/shadow dan parol xeshlarini chiqaradi (offline John audit uchun).
pub fn linux_hashes(dev: &str) -> Result<String, String> {
    let (mp, root) = ro_mount(dev)?;
    let shadow = std::fs::read_to_string(root.join("etc/shadow")).unwrap_or_default();
    umount(&mp);
    if shadow.is_empty() { return Err("/etc/shadow не найден или пуст (это Linux? нужен root?)".into()); }
    let mut out = String::from("Хеши паролей (/etc/shadow — для аудита John the Ripper):\n");
    for l in shadow.lines() {
        let f: Vec<&str> = l.split(':').collect();
        if f.len() >= 2 && !f[1].is_empty() && f[1] != "*" && !f[1].starts_with('!') {
            out.push_str(&format!("{}:{}\n", f[0], f[1]));
        }
    }
    Ok(out)
}

/// Bo'limdan Wi-Fi/SSH/браузер sirlari joylashuvini topadi (RO enum).
pub fn find_secrets(dev: &str) -> Result<String, String> {
    let (mp, root) = ro_mount(dev)?;
    let mut out = String::new();

    // Linux Wi-Fi (NetworkManager)
    let nm = root.join("etc/NetworkManager/system-connections");
    if nm.is_dir() {
        out.push_str("── Wi-Fi (NetworkManager) ──\n");
        if let Ok(rd) = std::fs::read_dir(&nm) {
            for e in rd.flatten() {
                let name = e.file_name().to_string_lossy().to_string();
                let c = std::fs::read_to_string(e.path()).unwrap_or_default();
                let ssid = c.lines().find(|l| l.trim_start().starts_with("ssid=")).map(|l| l.trim()).unwrap_or("");
                let psk = c.lines().find(|l| l.trim_start().starts_with("psk=")).map(|l| l.trim()).unwrap_or("psk=(нет/зашифрован)");
                out.push_str(&format!("  {name}  {ssid}  {psk}\n"));
            }
        }
    }
    let wpa = root.join("etc/wpa_supplicant/wpa_supplicant.conf");
    if wpa.exists() {
        out.push_str("── wpa_supplicant.conf ──\n");
        out.push_str(&std::fs::read_to_string(&wpa).unwrap_or_default());
        out.push('\n');
    }

    // SSH-ключи (Linux home + root)
    let mut ssh_hits = Vec::new();
    for base in ["home", "root"] {
        let hb = root.join(base);
        let dirs: Vec<PathBuf> = if base == "root" { vec![hb.clone()] }
            else { std::fs::read_dir(&hb).map(|rd| rd.flatten().map(|e| e.path()).collect()).unwrap_or_default() };
        for d in dirs {
            let ssh = d.join(".ssh");
            if ssh.is_dir() {
                if let Ok(rd) = std::fs::read_dir(&ssh) {
                    for e in rd.flatten() { ssh_hits.push(format!("  {}", e.path().display())); }
                }
            }
        }
    }
    if !ssh_hits.is_empty() { out.push_str("── SSH-ключи (Linux) ──\n"); out.push_str(&ssh_hits.join("\n")); out.push('\n'); }

    // Windows Wi-Fi профили (DPAPI) + SSH/браузеры
    let wlan = root.join("ProgramData/Microsoft/Wlansvc/Profiles/Interfaces");
    if wlan.is_dir() {
        out.push_str("── Wi-Fi Windows (профили, зашифрованы DPAPI) ──\n");
        for iface in std::fs::read_dir(&wlan).into_iter().flatten().flatten() {
            for e in std::fs::read_dir(iface.path()).into_iter().flatten().flatten() {
                out.push_str(&format!("  {}\n", e.path().display()));
            }
        }
    }
    let winusers = root.join("Users");
    if winusers.is_dir() {
        for u in std::fs::read_dir(&winusers).into_iter().flatten().flatten() {
            let ssh = u.path().join(".ssh");
            if ssh.is_dir() { out.push_str(&format!("  SSH: {}\n", ssh.display())); }
            let login = u.path().join("AppData/Local/Google/Chrome/User Data/Default/Login Data");
            if login.exists() { out.push_str(&format!("  Chrome (зашифр.): {}\n", login.display())); }
        }
    }

    umount(&mp);
    if out.is_empty() { Ok("(секреты не найдены на этом разделе)".into()) } else { Ok(out) }
}
