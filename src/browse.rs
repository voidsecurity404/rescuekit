//! Интерактивный файловый браузер: монтирует раздел (RO), позволяет ходить
//! по каталогам целевой ОС и копировать выбранное на флешку (раздел RKLOGS).

use std::path::{Path, PathBuf};
use std::process::Command;

pub struct Entry {
    pub name: String,
    pub is_dir: bool,
    pub size: u64,
}

/// Монтирует раздел только для чтения; возвращает (точка монтирования, корень ОС).
/// Если раздел уже смонтирован (напр. автомонтирование при загрузке) — используем
/// существующую точку, а не падаем с «уже смонтирован».
pub fn open(dev: &str) -> Result<(PathBuf, PathBuf), String> {
    // уже смонтирован где-то? — читаем прямо оттуда (не монтируем повторно)
    if let Some((mp, _rw)) = existing_mount(dev) {
        if !mp.is_empty() {
            let target = PathBuf::from(mp);
            let root = crate::reset::find_linux_root(&target).unwrap_or_else(|| target.clone());
            return Ok((target, root));
        }
    }
    let name = dev.rsplit('/').next().unwrap_or("p");
    let target = PathBuf::from(format!("/mnt/rk-br-{name}"));
    std::fs::create_dir_all(&target).ok();
    let fs = crate::protools::fstype_of(dev);
    let fs_opt = if fs == "ntfs" { "ntfs3" } else if fs.is_empty() { "auto" } else { &fs };
    let mut ok = false;
    for a in [vec!["-o", "ro", "-t", fs_opt], vec!["-o", "ro"]] {
        if Command::new("mount").args(&a).arg(dev).arg(&target).status().map(|s| s.success()).unwrap_or(false) { ok = true; break; }
    }
    if !ok && fs == "ntfs" {
        ok = Command::new("mount.ntfs-3g").args(["-o", "ro"]).arg(dev).arg(&target).status().map(|s| s.success()).unwrap_or(false);
    }
    if !ok { return Err(format!("не удалось смонтировать {dev}")); }
    let root = crate::reset::find_linux_root(&target).unwrap_or_else(|| target.clone());
    Ok((target, root))
}

/// Размонтирует ТОЛЬКО то, что монтировали мы сами (/mnt/rk-br-*). Чужую
/// (уже существовавшую) точку монтирования не трогаем.
pub fn close(mp: &Path) {
    if mp.to_string_lossy().starts_with("/mnt/rk-br-") {
        let _ = Command::new("umount").arg(mp).output();
        let _ = std::fs::remove_dir(mp);
    }
}

/// Содержимое каталога: сначала папки (по алфавиту), затем файлы.
pub fn list(dir: &Path) -> Vec<Entry> {
    let mut dirs: Vec<Entry> = Vec::new();
    let mut files: Vec<Entry> = Vec::new();
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            let md = e.metadata().ok();
            let is_dir = md.as_ref().map(|m| m.is_dir()).unwrap_or(false);
            let size = md.as_ref().map(|m| m.len()).unwrap_or(0);
            let name = e.file_name().to_string_lossy().to_string();
            let ent = Entry { name, is_dir, size };
            if is_dir { dirs.push(ent); } else { files.push(ent); }
        }
    }
    dirs.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    files.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    dirs.extend(files);
    dirs
}

/// Свободное место назначения (человекочитаемо). Портативно (busybox df тоже).
pub fn free_space(dir: &Path) -> String {
    match Command::new("df").arg("-h").arg(dir).output() {
        Ok(o) => {
            let s = String::from_utf8_lossy(&o.stdout);
            // строка данных: Filesystem Size Used Avail Use% Mounted
            s.lines().nth(1).and_then(|l| l.split_whitespace().nth(3)).unwrap_or("").to_string()
        }
        Err(_) => String::new(),
    }
}

// ───────────────────────── Авто-поиск флешки ─────────────────────────

/// Один раздел-кандидат для сохранения (куда копировать).
pub struct FlashTarget {
    pub dev: String,       // /dev/sdb1
    pub label: String,     // метка (RKLOGS, USB, …) или ""
    pub fstype: String,    // vfat / exfat / ntfs / ext4 …
    pub size: String,      // человекочитаемо
    pub removable: bool,   // /sys/.../removable == 1 (USB/карта)
    pub mountpoint: String // уже смонтировано здесь (иначе "")
}

impl FlashTarget {
    /// Готовая строка для меню выбора.
    pub fn display(&self) -> String {
        let tag = if self.removable { "USB" } else { "диск" };
        let lbl = if self.label.is_empty() { "без метки".to_string() } else { self.label.clone() };
        let mnt = if self.mountpoint.is_empty() { String::new() } else { format!(" · {}", self.mountpoint) };
        format!("{}  [{tag}] {lbl} · {} · {}{mnt}", self.dev, self.fstype, self.size)
    }
}

fn blkid_label(dev: &str) -> String {
    crate::protools::blkid_tag(dev, "LABEL")
}

/// Где устройство уже смонтировано (и rw ли), из /proc/mounts.
fn existing_mount(dev: &str) -> Option<(String, bool)> {
    let real = std::fs::canonicalize(dev).map(|p| p.to_string_lossy().to_string()).unwrap_or_else(|_| dev.to_string());
    let mounts = std::fs::read_to_string("/proc/mounts").ok()?;
    for l in mounts.lines() {
        let mut f = l.split_whitespace();
        let (src, mp, _fs, opts) = (f.next()?, f.next()?, f.next()?, f.next().unwrap_or(""));
        let src_real = std::fs::canonicalize(src).map(|p| p.to_string_lossy().to_string()).unwrap_or_else(|_| src.to_string());
        if src == dev || src_real == real {
            let rw = opts.split(',').any(|o| o == "rw");
            // octal-escape в /proc/mounts: \040 = пробел и т.п.
            return Some((unescape_mount(mp), rw));
        }
    }
    None
}

fn unescape_mount(s: &str) -> String {
    let mut out = String::new();
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' && i + 3 < b.len() && b[i+1..i+4].iter().all(|c| (b'0'..=b'7').contains(c)) {
            let v = (b[i+1]-b'0')*64 + (b[i+2]-b'0')*8 + (b[i+3]-b'0');
            out.push(v as char); i += 4;
        } else { out.push(b[i] as char); i += 1; }
    }
    out
}

/// Находит все разделы, пригодные для записи: сначала съёмные (USB/карты).
/// Пропускает незаформатированные, swap и раздел, с которого загрузились только для чтения.
pub fn detect_flash_targets() -> Vec<FlashTarget> {
    let mut out: Vec<FlashTarget> = Vec::new();
    let rd = match std::fs::read_dir("/sys/block") { Ok(r) => r, Err(_) => return out };
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        if name.starts_with("loop") || name.starts_with("ram") || name.starts_with("zram")
            || name.starts_with("sr") || name.starts_with("dm-") || name.starts_with("md") { continue; }
        let base = e.path();
        let removable = std::fs::read_to_string(base.join("removable")).map(|s| s.trim() == "1").unwrap_or(false);
        // разделы = подкаталоги с файлом `partition`
        let mut parts: Vec<String> = Vec::new();
        if let Ok(prd) = std::fs::read_dir(&base) {
            for pe in prd.flatten() {
                let pn = pe.file_name().to_string_lossy().to_string();
                if pn.starts_with(&name) && pe.path().join("partition").exists() { parts.push(pn); }
            }
        }
        parts.sort();
        // устройства: разделы, иначе — само устройство (напр. флешка без таблицы)
        let devs: Vec<(String, std::path::PathBuf)> = if parts.is_empty() {
            vec![(format!("/dev/{name}"), base.clone())]
        } else {
            parts.iter().map(|p| (format!("/dev/{p}"), base.join(p))).collect()
        };
        for (dev, sysp) in devs {
            let fstype = crate::protools::fstype_of(&dev);
            if fstype.is_empty() || fstype == "swap" || fstype == "crypto_LUKS"
                || fstype == "linux_raid_member" || fstype == "LVM2_member"
                || fstype == "iso9660" || fstype == "squashfs" { continue; }
            let size = std::fs::read_to_string(sysp.join("size")).ok()
                .and_then(|s| s.trim().parse::<u64>().ok())
                .map(|sec| crate::recover::human(sec * 512)).unwrap_or_default();
            let (mountpoint, _rw) = existing_mount(&dev).map(|(m, r)| (m, r)).unwrap_or_default();
            let label = blkid_label(&dev);
            out.push(FlashTarget { dev, label, fstype, size, removable, mountpoint });
        }
    }
    // съёмные — выше; раздел RKLOGS — в самый верх
    out.sort_by(|a, b| {
        let rk = |t: &FlashTarget| t.label.eq_ignore_ascii_case("RKLOGS");
        rk(b).cmp(&rk(a)).then(b.removable.cmp(&a.removable)).then(a.dev.cmp(&b.dev))
    });
    out
}

/// Монтирует выбранную флешку (rw) и создаёт в ней папку `folder`.
/// Если устройство уже смонтировано для чтения-записи — используем его точку.
pub fn mount_target(t: &FlashTarget, folder: &str) -> Result<PathBuf, String> {
    // уже смонтировано rw?
    if let Some((mp, rw)) = existing_mount(&t.dev) {
        if rw && !mp.is_empty() {
            let dest = PathBuf::from(&mp).join(folder);
            std::fs::create_dir_all(&dest).map_err(|e| format!("создание папки на {mp}: {e}"))?;
            return Ok(dest);
        }
        // смонтировано только для чтения (загрузочный носитель) — перемонтируем rw если это флешка-данные
        if !rw && !mp.is_empty() {
            let _ = Command::new("mount").args(["-o", "remount,rw"]).arg(&mp).status();
            if let Some((mp2, true)) = existing_mount(&t.dev) {
                let dest = PathBuf::from(&mp2).join(folder);
                std::fs::create_dir_all(&dest).map_err(|e| format!("создание папки: {e}"))?;
                return Ok(dest);
            }
            return Err(format!("{} смонтирован только для чтения ({mp})", t.dev));
        }
    }
    let mp = PathBuf::from("/mnt/rk-dest");
    std::fs::create_dir_all(&mp).ok();
    let _ = Command::new("umount").arg(&mp).output(); // на всякий случай
    let fs_opt = if t.fstype == "ntfs" { "ntfs3" } else if t.fstype.is_empty() { "auto" } else { &t.fstype };
    let mut ok = false;
    for a in [vec!["-t", fs_opt], vec![]] {
        if Command::new("mount").args(&a).arg(&t.dev).arg(&mp).status().map(|s| s.success()).unwrap_or(false) { ok = true; break; }
    }
    if !ok && t.fstype == "ntfs" {
        ok = Command::new("mount.ntfs-3g").arg(&t.dev).arg(&mp).status().map(|s| s.success()).unwrap_or(false);
    }
    if !ok { return Err(format!("не удалось смонтировать {} ({})", t.dev, t.fstype)); }
    let dest = mp.join(folder);
    std::fs::create_dir_all(&dest).map_err(|e| format!("создание папки: {e}"))?;
    Ok(dest)
}

/// Монтирует приёмник по пути устройства (fstype определяется автоматически).
pub fn mount_dev(dev: &str, folder: &str) -> Result<PathBuf, String> {
    let fstype = crate::protools::fstype_of(dev);
    let mountpoint = existing_mount(dev).map(|(m, _)| m).unwrap_or_default();
    let t = FlashTarget { dev: dev.to_string(), label: String::new(), fstype, size: String::new(), removable: false, mountpoint };
    mount_target(&t, folder)
}

// ───────────────────────── Просмотр файла ─────────────────────────

/// Читает файл для просмотра. Возвращает (строки, бинарный?). Большие файлы обрезаются.
pub fn read_file_preview(path: &Path) -> (Vec<String>, bool) {
    use std::io::Read;
    const CAP: usize = 512 * 1024;
    let buf: Vec<u8>;
    let f = std::fs::File::open(path);
    let mut truncated = false;
    match f {
        Ok(mut fh) => {
            let mut chunk = vec![0u8; CAP];
            match fh.read(&mut chunk) {
                Ok(n) => { chunk.truncate(n); buf = chunk; }
                Err(e) => return (vec![format!("Ошибка чтения: {e}")], false),
            }
            // был ли файл больше прочитанного?
            if let Ok(md) = fh.metadata() { if md.len() as usize > buf.len() { truncated = true; } }
        }
        Err(e) => return (vec![format!("Не удалось открыть: {e}")], false),
    }
    let binary = buf.iter().take(8000).any(|&b| b == 0);
    let mut lines: Vec<String> = if binary {
        hexdump(&buf)
    } else {
        String::from_utf8_lossy(&buf).replace('\t', "    ").lines().map(|l| l.to_string()).collect()
    };
    if truncated { lines.push(String::new()); lines.push(format!("… файл обрезан до {} ", crate::recover::human(CAP as u64))); }
    if lines.is_empty() { lines.push("(пусто)".into()); }
    (lines, binary)
}

fn hexdump(buf: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    for (i, chunk) in buf.chunks(16).enumerate().take(4096) {
        let off = i * 16;
        let mut hex = String::new();
        let mut asc = String::new();
        for (j, b) in chunk.iter().enumerate() {
            hex.push_str(&format!("{b:02x} "));
            if j == 7 { hex.push(' '); }
            asc.push(if b.is_ascii_graphic() || *b == b' ' { *b as char } else { '.' });
        }
        out.push(format!("{off:08x}  {hex:<50}|{asc}|"));
    }
    out
}

/// Копирует выбранные элементы (относительные пути от `root`) в `dest`.
/// Возвращает (кол-во файлов, байт).
pub fn copy_marked(root: &Path, rels: &[String], dest: &Path) -> Result<(usize, u64), String> {
    let mut files = 0usize;
    let mut bytes = 0u64;
    for rel in rels {
        let src = root.join(rel.trim_start_matches('/'));
        let name = Path::new(rel).file_name().map(|n| n.to_os_string()).unwrap_or_else(|| rel.into());
        let dst = dest.join(name);
        let md = std::fs::symlink_metadata(&src).map_err(|e| format!("{}: {e}", src.display()))?;
        if md.is_dir() {
            let (f, b) = crate::recover::copy_tree(&src, &dst).map_err(|e| format!("{}: {e}", src.display()))?;
            files += f as usize; bytes += b;
        } else if md.is_file() {
            if let Some(p) = dst.parent() { std::fs::create_dir_all(p).ok(); }
            std::fs::copy(&src, &dst).map_err(|e| format!("{}: {e}", src.display()))?;
            files += 1; bytes += md.len();
        }
    }
    Ok((files, bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn list_and_copy() {
        let base = std::env::temp_dir().join(format!("rkbr{}", std::process::id()));
        let root = base.join("root");
        let dest = base.join("dest");
        std::fs::create_dir_all(root.join("docs")).unwrap();
        std::fs::write(root.join("docs/a.txt"), b"hello").unwrap();     // 5 байт
        std::fs::write(root.join("b.bin"), vec![0u8; 50]).unwrap();     // 50 байт
        std::fs::create_dir_all(&dest).unwrap();
        // list: папки раньше файлов
        let entries = list(&root);
        assert!(entries[0].is_dir && entries[0].name == "docs");
        assert!(entries.iter().any(|e| e.name == "b.bin" && !e.is_dir));
        // copy_marked: каталог + файл
        let (f, b) = copy_marked(&root, &["docs".to_string(), "b.bin".to_string()], &dest).unwrap();
        assert_eq!(f, 2);
        assert_eq!(b, 55);
        assert!(dest.join("docs/a.txt").exists());
        assert!(dest.join("b.bin").exists());
        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn preview_text_and_binary() {
        let dir = std::env::temp_dir().join(format!("rkpv{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let tf = dir.join("t.txt");
        std::fs::write(&tf, b"line1\nline2\n").unwrap();
        let (lines, binary) = read_file_preview(&tf);
        assert!(!binary);
        assert_eq!(lines[0], "line1");
        assert_eq!(lines[1], "line2");
        // двоичный: содержит NUL
        let bf = dir.join("b.bin");
        std::fs::write(&bf, [0x00u8, 0x41, 0xff, 0x7f]).unwrap();
        let (hl, bin) = read_file_preview(&bf);
        assert!(bin);
        assert!(hl[0].contains("00000000"));  // смещение
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn busybox_blkid_parse() {
        // busybox blkid печатает всю строку — должны вынуть TYPE и LABEL
        let line = "/dev/sdb: LABEL=\"RKLOGS\" UUID=\"6AF8-AF37\" TYPE=\"vfat\"";
        assert_eq!(crate::protools::parse_blkid_tag(line, "TYPE"), "vfat");
        assert_eq!(crate::protools::parse_blkid_tag(line, "LABEL"), "RKLOGS");
        assert_eq!(crate::protools::parse_blkid_tag(line, "PARTUUID"), "");
    }

    #[test]
    fn mount_octal_unescape() {
        // /proc/mounts кодирует пробел как \040
        assert_eq!(unescape_mount("/mnt/my\\040usb"), "/mnt/my usb");
        assert_eq!(unescape_mount("/mnt/rk-dest"), "/mnt/rk-dest");
    }
}
