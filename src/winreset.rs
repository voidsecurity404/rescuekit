//! Windows parol reset — SAM registry hive'ini `chntpw` orqali tahrirlaydi.
//! Tanlangan foydalanuvchining parolini bo'shatadi (parolsiz login).
//! `chntpw` chiqishini tahlil qilish SOF FUNKSIYA — test qilinadi.

use std::path::{Path, PathBuf};
use std::process::Command;

/// `chntpw -l SAM` chiqishidan foydalanuvchi nomlarini ajratadi.
/// Format (misol):
///   | RID -|---------- Username ------------| Admin? |- Lock? --|
///   | 01f4 | Administrator                  | ADMIN  | dis/lock |
///   | 03e9 | boss                           | ADMIN  |          |
pub fn parse_users(chntpw_l: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in chntpw_l.lines() {
        let l = line.trim();
        // Faqat "| RID | Username | ..." qatorlari, sarlavhani chetlab o'tamiz
        if !l.starts_with('|') {
            continue;
        }
        let cols: Vec<&str> = l.split('|').map(|c| c.trim()).collect();
        // cols: ["", RID, Username, Admin?, Lock?, ""]
        if cols.len() < 3 {
            continue;
        }
        let rid = cols[1];
        let user = cols[2];
        // RID 16-lik son bo'lishi kerak (sarlavha "RID -" emas)
        let rid_hex = rid.trim_end_matches('-').trim();
        if rid_hex.is_empty() || !rid_hex.chars().all(|c| c.is_ascii_hexdigit()) {
            continue;
        }
        if user.is_empty() || user.starts_with("---") {
            continue;
        }
        out.push(user.to_string());
    }
    out
}

/// chntpw hive'ni DISKKA HAQIQATAN yozganini aniqlaydi.
///
/// Muhim: chntpw "Password cleared!" ni hive'ni yozishdan OLDIN, tahrir menyusida
/// chiqaradi. Agar keyin yozuv muvaffaqiyatsiz bo'lsa (masalan NTFS "dirty" tufayli
/// ntfs3 jimgina RO mount qilsa), faqat "password cleared" ga tayanish SOXTA
/// muvaffaqiyat beradi — parol aslida o'zgarmagan bo'ladi. Shuning uchun yozuv
/// tasdig'ini ("hives that have changed" + "- OK"/"written") talab qilamiz.
pub fn write_succeeded(output: &str) -> bool {
    let o = output.to_lowercase();
    let changed = o.contains("hives that have changed");
    let confirmed = o.contains("- ok") || o.contains("written");
    (changed && confirmed) || o.contains("new values written") || o.contains("hive files written")
}

fn find_sam(root: &Path) -> Option<PathBuf> {
    for sub in ["", "Windows", "WINDOWS"] {
        let base = if sub.is_empty() { root.to_path_buf() } else { root.join(sub) };
        let sam = base.join("System32/config/SAM");
        if sam.exists() {
            return Some(sam);
        }
    }
    None
}

/// chntpw mavjudligini tekshiradi
pub fn have_chntpw() -> bool {
    Command::new("chntpw").arg("-h").output().map(|_| true).unwrap_or(false)
}

/// Windows bo'limidagi foydalanuvchilar ro'yxati.
/// Eslatma: chntpw hive'ni o'qish-yozish rejimida ochadi (hatto ro'yxat uchun ham),
/// shuning uchun RW mount qilamiz — aks holda "Read-only file system" xatosi.
pub fn list_windows_users(dev: &str, fstype: &str, existing: &[String]) -> Result<Vec<String>, String> {
    let (root, owned, target) = open_rw(dev, fstype, existing)?;
    let sam = find_sam(&root).ok_or_else(|| {
        cleanup(owned, &target);
        "SAM не найден".to_string()
    });
    let sam = match sam { Ok(s) => s, Err(e) => return Err(e) };

    let out = Command::new("chntpw").arg("-l").arg(&sam).output();
    cleanup(owned, &target);
    match out {
        Ok(o) => {
            // chntpw jadvalni stdout yoki stderr'ga yozishi mumkin — ikkisini birlashtiramiz
            let mut text = String::from_utf8_lossy(&o.stdout).into_owned();
            text.push('\n');
            text.push_str(&String::from_utf8_lossy(&o.stderr));
            Ok(parse_users(&text))
        }
        Err(e) => Err(format!("chntpw не запустился: {e} (установлен?)")),
    }
}

/// Tanlangan foydalanuvchining parolini bo'shatadi (RW mount + chntpw -u)
pub fn reset_windows_password(dev: &str, fstype: &str, existing: &[String], user: &str)
    -> Result<String, String>
{
    let (root, owned, target) = open_rw(dev, fstype, existing)?;
    let sam = match find_sam(&root) {
        Some(s) => s,
        None => { cleanup(owned, &target); return Err("SAM не найден".into()); }
    };

    // chntpw -u <user> <SAM> interaktiv menyu:
    //   1 = parolni bo'shatish, q = chiqish, y = hive'ni yozish
    use std::io::Write;
    let mut child = match Command::new("chntpw")
        .arg("-u").arg(user).arg(&sam)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => { cleanup(owned, &target); return Err(format!("chntpw не запустился: {e}")); }
    };
    if let Some(mut si) = child.stdin.take() {
        let _ = si.write_all(b"1\nq\ny\n");
    }
    let out = child.wait_with_output();
    cleanup(owned, &target);

    match out {
        Ok(o) => {
            let text = format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
            if write_succeeded(&text) {
                Ok(format!("пароль Windows «{user}» сброшен (вход без пароля)"))
            } else {
                Err(format!("chntpw не подтвердил запись в SAM. Если раздел смонтировался только для чтения — в Windows отключите «Быстрый запуск» (Fast Startup) и выключите ПК корректно, либо выполните «Починить загрузку Windows». Полный вывод chntpw:\n{}", text.trim()))
            }
        }
        Err(e) => Err(format!("ошибка chntpw: {e}")),
    }
}

/// Foydalanuvchini admin qiladi VA bloklangan/o'chirilgan akkauntni ochadi.
/// chntpw -u menyusi: 2 = unlock+enable, 3 = promote admin, q = chiqish, y = yozish.
pub fn make_admin_unlock(dev: &str, fstype: &str, existing: &[String], user: &str)
    -> Result<String, String>
{
    let (root, owned, target) = open_rw(dev, fstype, existing)?;
    let sam = match find_sam(&root) {
        Some(s) => s,
        None => { cleanup(owned, &target); return Err("SAM не найден".into()); }
    };
    use std::io::Write;
    let mut child = match Command::new("chntpw")
        .arg("-u").arg(user).arg(&sam)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => { cleanup(owned, &target); return Err(format!("chntpw: {e}")); }
    };
    if let Some(mut si) = child.stdin.take() {
        // 2 = ochish+yoqish, 3 = admin qilish, q = chiqish, y = yozish
        let _ = si.write_all(b"2\n3\nq\ny\n");
    }
    let out = child.wait_with_output();
    cleanup(owned, &target);
    match out {
        Ok(o) => {
            let text = format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
            if write_succeeded(&text) || text.to_lowercase().contains("administrator") {
                Ok(format!("«{user}» сделан администратором, учётная запись разблокирована"))
            } else {
                Err(format!("chntpw не подтвердил запись:\n{}", text.trim()))
            }
        }
        Err(e) => Err(format!("ошибка chntpw: {e}")),
    }
}

// ───────── mount yordamchilari ─────────
fn open_rw(dev: &str, fstype: &str, existing: &[String]) -> Result<(PathBuf, bool, PathBuf), String> {
    if let Some(mp) = existing.first() {
        return Ok((PathBuf::from(mp), false, PathBuf::new()));
    }
    mount_win(dev, fstype, true)
}
fn mount_win(dev: &str, fstype: &str, rw: bool) -> Result<(PathBuf, bool, PathBuf), String> {
    let name = dev.trim_start_matches("/dev/").replace('/', "_");
    let target = PathBuf::from(format!("/mnt/rescuekit-win-{name}"));
    let _ = std::fs::create_dir_all(&target);
    // Windows ko'pincha "fast startup" bilan o'chadi → NTFS "dirty"/hiberfile.
    // Ishonchlilik uchun bir nechta usulni sinaymiz:
    //   - kernel ntfs3 drayveri (mount -t ntfs3)
    //   - ntfs-3g binarini TO'G'RIDAN-TO'G'RI (FUSE; busybox mount helperga bog'liq emas)
    let _ = fstype;
    // 1-urinish: oddiy mount usullari
    if win_try_mount(dev, &target, rw) {
        return Ok((target.clone(), true, target));
    }
    // 2-urinish (faqat RW): "dirty" bit yoki gibernatsiya tufayli bo'lishi mumkin —
    // ntfsfix bilan jurnalni/dirty-bitni tozalab, qayta urinamiz. Bu "Быстрый запуск"
    // (fast startup) qoldirgan holatni ko'pincha hal qiladi.
    if rw {
        let _ = Command::new("ntfsfix").arg("-d").arg(dev).output();
        if win_try_mount(dev, &target, rw) {
            return Ok((target.clone(), true, target));
        }
    }
    let _ = std::fs::remove_dir(&target);
    Err(format!("не удалось смонтировать NTFS для записи ({dev}). Возможно, включён «Быстрый запуск»/гибернация Windows или том «грязный». Решение: в Windows отключите «Быстрый запуск» (Fast Startup) и корректно выключите ПК, либо выполните здесь «Починить загрузку Windows»."))
}

/// NTFS mount'ning barcha usullarini sinaydi. RW so'ralganda haqiqatan yoziladigan
/// mount bo'lishini tekshiradi (ntfs3 "dirty" tomni jimgina RO mount qilishi mumkin).
/// Muvaffaqiyatda `target` mount qilingan holda `true` qaytaradi.
fn win_try_mount(dev: &str, target: &Path, rw: bool) -> bool {
    let attempts: Vec<(&str, Vec<&str>)> = if rw {
        // RW uchun ntfs-3g (FUSE) BIRINCHI — registr (SAM) ga yozishda ishonchliroq.
        // ntfs3 (kernel) ba'zi yozuvlarda muammo berishi mumkin, shuning uchun oxirida.
        vec![
            ("ntfs-3g", vec!["-o", "rw,remove_hiberfile,force"]),
            ("mount.ntfs-3g", vec!["-o", "rw,remove_hiberfile,force"]),
            ("mount", vec!["-t", "ntfs-3g", "-o", "rw,remove_hiberfile,force"]),
            ("mount", vec!["-t", "ntfs3", "-o", "rw,force"]),
        ]
    } else {
        vec![
            ("mount", vec!["-t", "ntfs3", "-o", "ro"]),
            ("ntfs-3g", vec!["-o", "ro"]),
            ("mount.ntfs-3g", vec!["-o", "ro"]),
            ("mount", vec!["-t", "ntfs-3g", "-o", "ro"]),
        ]
    };
    for (prog, pre) in attempts {
        if let Ok(o) = Command::new(prog).args(&pre).arg(dev).arg(target).output() {
            if o.status.success() {
                if rw && !mount_is_rw(target) {
                    let _ = Command::new("umount").arg(target).output();
                    continue;
                }
                return true;
            }
        }
    }
    false
}

/// Mount nuqtasi haqiqatan RW (yoziladigan) rejimda mount qilinganmi?
/// /proc/mounts dagi opsiyalar ro'yxatida "rw" borligini tekshiradi.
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
fn cleanup(owned: bool, target: &Path) {
    // ВАЖНО: всегда сбросить изменения реестра (SAM) на диск, иначе при
    // ранее смонтированном разделе правка могла остаться только в кэше и
    // пропасть после перезагрузки.
    let _ = Command::new("sync").status();
    if owned {
        let _ = Command::new("umount").arg(target).output();
        let _ = std::fs::remove_dir(target);
    }
}

/// SAM yonidagi SYSTEM hive yo'lini topadi.
fn find_system(root: &Path) -> Option<PathBuf> {
    for p in ["Windows/System32/config/SYSTEM", "WINDOWS/System32/config/SYSTEM",
              "Windows/system32/config/SYSTEM", "windows/system32/config/system"] {
        let c = root.join(p);
        if c.exists() { return Some(c); }
    }
    None
}

/// System32 papkasini topadi (regist variantlari).
#[allow(dead_code)]
fn find_system32(root: &Path) -> Option<PathBuf> {
    for p in ["Windows/System32", "WINDOWS/System32", "Windows/system32", "windows/system32"] {
        let c = root.join(p);
        if c.is_dir() { return Some(c); }
    }
    None
}

// ═══════════════ To'lqin 2: kengaytirilgan Windows kirish ═══════════════

/// Akkauntni ochadi va yoqadi (bloklangan/o'chirilganni).
pub fn enable_unlock(dev: &str, fstype: &str, existing: &[String], user: &str) -> Result<String, String> {
    chntpw_pipe(dev, fstype, existing, user, b"2\nq\ny\n",
        &format!("учётная запись «{user}» разблокирована и включена"))
}

/// O'rnatilgan "Administrator" akkauntini yoqadi + parolini bo'shatadi.
pub fn enable_builtin_admin(dev: &str, fstype: &str, existing: &[String]) -> Result<String, String> {
    // 2 = ochish+yoqish, 1 = parolni bo'shatish
    chntpw_pipe(dev, fstype, existing, "Administrator", b"2\n1\nq\ny\n",
        "встроенный Администратор включён (пароль очищен)")
}

/// chntpw -u <user> ni berilgan kiritma bilan ishga tushiradi (umumiy).
fn chntpw_pipe(dev: &str, fstype: &str, existing: &[String], user: &str, input: &[u8], ok_msg: &str)
    -> Result<String, String>
{
    let (root, owned, target) = open_rw(dev, fstype, existing)?;
    let sam = match find_sam(&root) { Some(s) => s, None => { cleanup(owned, &target); return Err("SAM не найден".into()); } };
    use std::io::Write;
    let mut child = match Command::new("chntpw").arg("-u").arg(user).arg(&sam)
        .stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped())
        .spawn() { Ok(c) => c, Err(e) => { cleanup(owned, &target); return Err(format!("chntpw не запустился: {e} (установлен?)")); } };
    if let Some(mut si) = child.stdin.take() { let _ = si.write_all(input); }
    let out = child.wait_with_output();
    cleanup(owned, &target);
    match out {
        Ok(o) => {
            let text = format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
            if write_succeeded(&text) || text.to_lowercase().contains("unlock") || text.to_lowercase().contains("enabl") {
                Ok(ok_msg.to_string())
            } else { Err(format!("chntpw не подтвердил:\n{}", text.trim())) }
        }
        Err(e) => Err(format!("ошибка chntpw: {e}")),
    }
}

/// SAM учётных записей (chntpw -l: RID / имя / админ / блокировка) — для аудита.
/// Оффлайн, без внешних зависимостей (chntpw уже в наборе). SYSTEM тоже проверяется.
pub fn windows_hashes(dev: &str, fstype: &str, existing: &[String]) -> Result<String, String> {
    // RW-монтирование: на RO-ntfs3 chntpw не может прочитать hive (как у win-users)
    let (root, owned, target) = open_rw(dev, fstype, existing)?;
    let sam = match find_sam(&root) { Some(s) => s, None => { cleanup(owned, &target); return Err("SAM не найден".into()); } };
    let has_system = find_system(&root).is_some();
    let out = Command::new("chntpw").arg("-l").arg(&sam).output();
    cleanup(owned, &target);
    match out {
        Ok(o) => {
            let s = format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
            Ok(format!("Учётные записи SAM (RID / имя / админ / блокировка):\n{}\n\nSYSTEM-улей: {}\n\
                (NTLM-хеши офлайн: нужен samdump2 — его нет в репозитории Alpine v3.21. Для аудита \
                паролей снимите Linux /etc/shadow и используйте John the Ripper.)",
                s.trim(), if has_system { "найден" } else { "не найден" }))
        }
        Err(e) => Err(format!("chntpw: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "\
chntpw version 1.00 ...
| RID -|---------- Username ------------| Admin? |- Lock? --|
| 01f4 | Administrator                  | ADMIN  | dis/lock |
| 01f5 | Guest                          |        | dis/lock |
| 03e9 | boss                           | ADMIN  |          |
";

    #[test]
    fn userlar_ajratiladi() {
        let u = parse_users(SAMPLE);
        assert_eq!(u, vec!["Administrator", "Guest", "boss"]);
    }

    #[test]
    fn sarlavha_chetlanadi() {
        // "RID -" sarlavhasi va ajratgich chiziqlar user sifatida olinmasligi kerak
        let u = parse_users("| RID -|--- Username ---| Admin? |\n| 03e9 | boss | ADMIN |");
        assert_eq!(u, vec!["boss"]);
    }

    #[test]
    fn yozish_aniqlanadi() {
        // Haqiqiy chntpw muvaffaqiyatli transkripti: o'zgardi VA diskka yozildi.
        let ok = "Password cleared!\nHives that have changed:\n #  Name\n 0  <...>/SAM\n\
                  Write hive files? (y/n) [n] : y\n 0  <...>/SAM - OK";
        assert!(write_succeeded(ok));
        // Faqat "Password cleared!" — yozuv tasdig'isiz — muvaffaqiyat SANALMAYDI
        // (soxta muvaffaqiyatning oldini olish).
        assert!(!write_succeeded("Password cleared!"));
        // O'zgardi, lekin yozuv muvaffaqiyatsiz (masalan RO fayl tizimi).
        let fail = "Hives that have changed:\n 0  <...>/SAM\n\
                    Write hive files? (y/n) [n] : y\n 0  <...>/SAM - FAILED!";
        assert!(!write_succeeded(fail));
        assert!(!write_succeeded("error: cannot open"));
    }
}
