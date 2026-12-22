//! Parol reset moduli — Linux (/etc/shadow) uchun.
//! Asosiy mantiq SOF FUNKSIYA (mount'siz test qilinadi).
//! Yozish bosqichida "tirik tizim `/` ni hech qachon o'zgartirmaslik" himoyasi bor.

use std::path::Path;

/// /etc/passwd dan bitta foydalanuvchi
#[derive(Debug, Clone, PartialEq)]
pub struct User {
    pub name: String,
    pub uid: u32,
    pub shell: String,
}

/// /etc/passwd matnidan haqiqiy login foydalanuvchilarini ajratadi
/// (root va uid >= 1000, login shell'i borlar).
pub fn list_login_users(passwd: &str) -> Vec<User> {
    let mut out = Vec::new();
    for line in passwd.lines() {
        let f: Vec<&str> = line.split(':').collect();
        if f.len() < 7 {
            continue;
        }
        let name = f[0].to_string();
        let uid: u32 = f[2].parse().unwrap_or(u32::MAX);
        let shell = f[6].to_string();
        let real_shell = !shell.is_empty()
            && !shell.ends_with("nologin")
            && !shell.ends_with("/false");
        if (name == "root" || uid >= 1000) && real_shell {
            out.push(User { name, uid, shell });
        }
    }
    out
}

/// Berilgan foydalanuvchining /etc/shadow dagi parol maydonini bo'shatadi
/// (parolsiz login). Natija: (yangi_shadow, topildimi).
/// Bu SOF funksiya — hech narsa yozmaydi, faqat matnni qaytaradi.
pub fn clear_password(shadow: &str, user: &str) -> (String, bool) {
    let mut found = false;
    let mut out_lines = Vec::new();
    for line in shadow.lines() {
        let f: Vec<&str> = line.split(':').collect();
        if f.len() >= 2 && f[0] == user {
            found = true;
            let mut nf = f.clone();
            nf[1] = ""; // parol hash maydonini bo'shatamiz => parolsiz
            out_lines.push(nf.join(":"));
        } else {
            out_lines.push(line.to_string());
        }
    }
    // Oxirgi qator yangi-qator bilan tugashini saqlaymiz
    let mut result = out_lines.join("\n");
    if shadow.ends_with('\n') {
        result.push('\n');
    }
    (result, found)
}

/// Xavfsizlik: bu yo'l tirik (ishlayotgan) tizimnikimi?
/// `/` yoki `/etc` ni to'g'ridan-to'g'ri o'zgartirishni rad etamiz.
pub fn is_live_system(root: &Path) -> bool {
    let canon = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    canon == Path::new("/")
}

/// Yangi admin foydalanuvchi uchun passwd/shadow/group matnlarini quradi.
/// Parol bo'sh (keyin o'zi o'rnatadi), wheel+sudo guruhlariga qo'shiladi.
/// SOF funksiya. Natija: (passwd, shadow, group).
pub fn build_new_user(passwd: &str, shadow: &str, group: &str, name: &str)
    -> Result<(String, String, String), String>
{
    if passwd.lines().any(|l| l.split(':').next() == Some(name)) {
        return Err(format!("«{name}» уже существует"));
    }
    // Bo'sh UID/GID tanlaymiz (1000..60000 oralig'idagi eng kattasidan +1)
    let mut max_uid = 999u32;
    for l in passwd.lines() {
        let f: Vec<&str> = l.split(':').collect();
        if f.len() > 2 {
            if let Ok(u) = f[2].parse::<u32>() {
                if (1000..60000).contains(&u) && u > max_uid { max_uid = u; }
            }
        }
    }
    let uid = max_uid + 1;

    let mut new_passwd = passwd.trim_end().to_string();
    new_passwd.push('\n');
    new_passwd.push_str(&format!("{name}:x:{uid}:{uid}:RescueKit admin:/home/{name}:/bin/bash\n"));

    let mut new_shadow = shadow.trim_end().to_string();
    new_shadow.push('\n');
    new_shadow.push_str(&format!("{name}::19000:0:99999:7:::\n")); // parol bo'sh

    // group: primary guruh + wheel/sudo ga a'zo qilish
    let mut lines: Vec<String> = Vec::new();
    let mut has_primary = false;
    for l in group.lines() {
        let f: Vec<&str> = l.split(':').collect();
        if f.is_empty() { lines.push(l.to_string()); continue; }
        if f[0] == name { has_primary = true; }
        if (f[0] == "wheel" || f[0] == "sudo") && f.len() >= 4 {
            // a'zolar ro'yxatiga qo'shamiz
            let members = f[3];
            let mut mv: Vec<&str> = members.split(',').filter(|s| !s.is_empty()).collect();
            if !mv.contains(&name) { mv.push(name); }
            lines.push(format!("{}:{}:{}:{}", f[0], f[1], f[2], mv.join(",")));
        } else {
            lines.push(l.to_string());
        }
    }
    let mut new_group = lines.join("\n");
    new_group.push('\n');
    if !has_primary {
        new_group.push_str(&format!("{name}:x:{uid}:\n"));
    }

    Ok((new_passwd, new_shadow, new_group))
}

// ───────────────────────── Integratsiya (VM'da sinaladi) ─────────────────────────

use std::process::Command;

/// Yangi admin foydalanuvchini bo'limga yozadi (RW mount).
pub fn create_linux_user(dev: &str, user: &str) -> Result<String, String> {
    let name = dev.trim_start_matches("/dev/").replace('/', "_");
    let target = std::path::PathBuf::from(format!("/mnt/rescuekit-nu-{name}"));
    std::fs::create_dir_all(&target).map_err(|e| format!("папка: {e}"))?;
    if !mount_rw_any(dev, &target) {
        let _ = std::fs::remove_dir(&target);
        return Err("не удалось смонтировать для записи (RW)".into());
    }
    let res = (|| {
        if is_live_system(&target) {
            return Err("БЕЗОПАСНОСТЬ: живая система, отказано".to_string());
        }
        let root = find_linux_root(&target).ok_or("корень Linux (/etc/passwd) не найден")?;
        let etc = root.join("etc");
        let passwd = std::fs::read_to_string(etc.join("passwd")).map_err(|e| format!("passwd: {e}"))?;
        let shadow = std::fs::read_to_string(etc.join("shadow")).map_err(|e| format!("shadow: {e}"))?;
        let group = std::fs::read_to_string(etc.join("group")).unwrap_or_default();
        let (np, ns, ng) = build_new_user(&passwd, &shadow, &group, user)?;
        std::fs::write(etc.join("passwd"), np).map_err(|e| format!("запись passwd: {e}"))?;
        std::fs::write(etc.join("shadow"), ns).map_err(|e| format!("запись shadow: {e}"))?;
        std::fs::write(etc.join("group"), ng).map_err(|e| format!("запись group: {e}"))?;
        Ok(format!("админ «{user}» создан (без пароля, wheel/sudo). Войдите и задайте пароль."))
    })();
    let _ = Command::new("sync").status(); // изменения на диск до размонтирования
    let _ = Command::new("umount").arg(&target).output();
    let _ = std::fs::remove_dir(&target);
    res
}

fn mount_rw_any(dev: &str, target: &Path) -> bool {
    // Avval avto (-t siz), so'ng keng tarqalgan turlar — HAR QANDAY Linux fs
    let attempts: &[Vec<&str>] = &[
        vec!["-o","rw"],
        vec!["-o","rw","-t","ext4"],
        vec!["-o","rw","-t","btrfs"],
        vec!["-o","rw","-t","xfs"],
        vec!["-o","rw","-t","f2fs"],
        vec!["-o","rw","-t","ext3"],
        vec!["-o","rw","-t","ext2"],
    ];
    for a in attempts {
        if let Ok(o) = Command::new("mount").args(a).arg(dev).arg(target).output() {
            if o.status.success() { return true; }
        }
    }
    false
}

/// Papka Linux ildizimi? (etc/passwd VA etc/shadow bor)
fn is_linux_root(base: &Path) -> bool {
    base.join("etc/passwd").is_file() && base.join("etc/shadow").is_file()
}

/// Mount ichida Linux ildizini topadi — HAR QANDAY distro / subvolume layout.
/// 1) to'g'ridan va keng tarqalgan subvolume nomlari (@, root, @root, ...),
/// 2) topilmasa cheklangan rekursiv qidiruv (openSUSE `@/.snapshots/N/snapshot` kabi).
/// etc/passwd+etc/shadow bor papkani qaytaradi.
pub fn find_linux_root(mnt: &Path) -> Option<std::path::PathBuf> {
    // 1) Keng tarqalgan joylar (tez yo'l)
    let common = ["", "@", "root", "@root", "@rootfs", "ROOT", "ROOT/default",
                  "system", "@/.snapshots", "0", "1"];
    for c in common {
        let base = if c.is_empty() { mnt.to_path_buf() } else { mnt.join(c) };
        if is_linux_root(&base) { return Some(base); }
    }
    // 2) Cheklangan rekursiv qidiruv — ichki (root-ning o'zidagi) papkalarni kesib o'tamiz
    let skip = ["proc","sys","dev","run","tmp","mnt","media","home","var","usr",
                "bin","sbin","lib","lib64","lib32","boot","opt","srv","etc",
                "lost+found",".git","root"];
    let mut stack = vec![(mnt.to_path_buf(), 0u32)];
    let mut scanned = 0u32;
    while let Some((dir, depth)) = stack.pop() {
        if depth > 6 || scanned > 5000 { continue; }
        let rd = match std::fs::read_dir(&dir) { Ok(r) => r, Err(_) => continue };
        for e in rd.flatten() {
            if !e.file_type().map(|t| t.is_dir()).unwrap_or(false) { continue; }
            let ns = e.file_name().to_string_lossy().to_string();
            if skip.iter().any(|s| *s == ns) { continue; }
            scanned += 1;
            let p = e.path();
            if is_linux_root(&p) { return Some(p); }
            stack.push((p, depth + 1));
        }
    }
    None
}

/// Bitta Linux bo'limida parolni resetlaydi.
/// Qadamlar: RW mount → ildizni top → zaxira → parolni bo'shat → yoz → umount.
/// Xavfsizlik: tirik `/` bo'lsa rad etadi.
pub fn perform_linux_reset(dev: &str, user: &str) -> Result<String, String> {
    let name = dev.trim_start_matches("/dev/").replace('/', "_");
    let target = std::path::PathBuf::from(format!("/mnt/rescuekit-rw-{name}"));
    std::fs::create_dir_all(&target).map_err(|e| format!("папка: {e}"))?;

    // RW mount — avval avtomatik, keyin keng tarqalgan turlarni sinab ko'ramiz
    // (busybox mount avtomatik tanimasligi mumkin).
    let mut mounted = false;
    let mut last_err = String::new();
    let attempts: [&[&str]; 7] = [
        &["-o", "rw"],
        &["-o", "rw", "-t", "ext4"],
        &["-o", "rw", "-t", "btrfs"],
        &["-o", "rw", "-t", "xfs"],
        &["-o", "rw", "-t", "f2fs"],
        &["-o", "rw", "-t", "ext3"],
        &["-o", "rw", "-t", "ext2"],
    ];
    for a in attempts {
        let m = Command::new("mount")
            .args(a).arg(dev).arg(&target)
            .output()
            .map_err(|e| format!("mount не запустился: {e}"))?;
        if m.status.success() {
            mounted = true;
            break;
        }
        last_err = String::from_utf8_lossy(&m.stderr).trim().to_string();
    }
    if !mounted {
        let _ = std::fs::remove_dir(&target);
        return Err(format!("ошибка mount: {last_err}"));
    }

    let result = (|| {
        if is_live_system(&target) {
            return Err("БЕЗОПАСНОСТЬ: это живая система, отказано".into());
        }
        let root = find_linux_root(&target)
            .ok_or("на этом разделе не найден /etc/shadow")?;
        let shadow_path = root.join("etc/shadow");

        let content = std::fs::read_to_string(&shadow_path)
            .map_err(|e| format!("не удалось прочитать shadow: {e}"))?;
        let (new, found) = clear_password(&content, user);
        if !found {
            return Err(format!("пользователь «{user}» не найден"));
        }
        // Zaxira (bir marta)
        let backup = root.join("etc/shadow.rescuekit.bak");
        if !backup.exists() {
            let _ = std::fs::write(&backup, &content);
        }
        std::fs::write(&shadow_path, new).map_err(|e| format!("ошибка записи: {e}"))?;
        Ok(format!("пароль «{user}» сброшен (вход без пароля). Резерв: etc/shadow.rescuekit.bak"))
    })();

    // Har doim sync + umount (o'zgarish diskka tushsin, keshda qolmasin)
    let _ = Command::new("sync").status();
    let _ = Command::new("umount").arg(&target).output();
    let _ = std::fs::remove_dir(&target);
    result
}

/// Bo'limni read-only ochib, login foydalanuvchilar ro'yxatini qaytaradi (menyu uchun).
pub fn users_on(dev: &str, fstype: &str, existing: &[String]) -> Vec<User> {
    // Allaqachon mount bo'lsa — o'shandan o'qiymiz
    for mp in existing {
        if let Some(root) = find_linux_root(Path::new(mp)) {
            if let Ok(p) = std::fs::read_to_string(root.join("etc/passwd")) {
                return list_login_users(&p);
            }
        }
    }
    // Aks holda RO mount qilib o'qiymiz — fs turini ishonchli aniqlaymiz
    let name = dev.trim_start_matches("/dev/").replace('/', "_");
    let target = std::path::PathBuf::from(format!("/mnt/rescuekit-ro-{name}"));
    let _ = std::fs::create_dir_all(&target);
    let fs_opt = if fstype == "ntfs" { "ntfs3" } else { fstype };
    // Urinishlar: berilgan fs → avto (-t siz) → keng tarqalgan turlar
    let mut attempts: Vec<Vec<&str>> = Vec::new();
    if !fs_opt.is_empty() { attempts.push(vec!["-o", "ro", "-t", fs_opt]); }
    attempts.push(vec!["-o", "ro"]); // avtomatik aniqlash
    for t in ["btrfs", "ext4", "xfs", "f2fs", "ntfs3"] {
        if t != fs_opt { attempts.push(vec!["-o", "ro", "-t", t]); }
    }
    let mut ok = false;
    for a in &attempts {
        if let Ok(o) = Command::new("mount").args(a).arg(dev).arg(&target).output() {
            if o.status.success() { ok = true; break; }
        }
    }
    let mut users = Vec::new();
    if ok {
        if let Some(root) = find_linux_root(&target) {
            if let Ok(p) = std::fs::read_to_string(root.join("etc/passwd")) {
                users = list_login_users(&p);
            }
        }
        let _ = Command::new("umount").arg(&target).output();
        let _ = std::fs::remove_dir(&target);
    }
    users
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASSWD: &str = "\
root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
sarvar:x:1000:1000:Sarvar:/home/sarvar:/bin/bash
noshell:x:1001:1001::/home/noshell:/usr/sbin/nologin
";

    const SHADOW: &str = "\
root:$6$abc$hashroot:19000:0:99999:7:::
daemon:*:19000:0:99999:7:::
sarvar:$6$xyz$hashuser:19000:0:99999:7:::
";

    #[test]
    fn faqat_login_userlar() {
        let users = list_login_users(PASSWD);
        let names: Vec<_> = users.iter().map(|u| u.name.as_str()).collect();
        assert_eq!(names, vec!["root", "sarvar"]); // nologin'lar chiqarib tashlandi
    }

    #[test]
    fn parolni_bosatadi() {
        let (new, found) = clear_password(SHADOW, "sarvar");
        assert!(found);
        // sarvar qatorida 2-maydon bo'sh bo'lishi kerak
        let line = new.lines().find(|l| l.starts_with("sarvar:")).unwrap();
        assert_eq!(line, "sarvar::19000:0:99999:7:::");
        // root tegilmagan
        assert!(new.lines().any(|l| l.starts_with("root:$6$abc$hashroot:")));
        // oxiridagi \n saqlangan
        assert!(new.ends_with('\n'));
    }

    #[test]
    fn yoq_user_topilmaydi() {
        let (_, found) = clear_password(SHADOW, "yoq_bunday");
        assert!(!found);
    }

    #[test]
    fn yangi_user_quriladi() {
        let group = "root:x:0:\nwheel:x:10:existing\nsudo:x:27:\nother:x:50:\n";
        let (np, ns, ng) = build_new_user(PASSWD, SHADOW, group, "yangi").unwrap();
        // passwd da uid 1002 (eng katta 1001=noshell dan keyin)
        assert!(np.lines().any(|l| l.starts_with("yangi:x:1002:1002:")));
        // shadow da parol bo'sh
        assert!(ns.lines().any(|l| l == "yangi::19000:0:99999:7:::"));
        // wheel va sudo ga qo'shildi
        assert!(ng.lines().any(|l| l.starts_with("wheel:") && l.contains("yangi")));
        assert!(ng.lines().any(|l| l.starts_with("sudo:") && l.contains("yangi")));
        // birlamchi guruh yaratildi
        assert!(ng.lines().any(|l| l.starts_with("yangi:x:1002:")));
    }

    #[test]
    fn mavjud_user_rad() {
        assert!(build_new_user(PASSWD, SHADOW, "", "sarvar").is_err());
    }

    #[test]
    fn tirik_tizim_himoyasi() {
        assert!(is_live_system(Path::new("/")));
        assert!(!is_live_system(Path::new("/mnt/rescuekit-sda2")));
    }
}
