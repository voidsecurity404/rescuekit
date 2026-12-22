//! OS aniqlash "miyasi" — blok qurilmalarni skanlab, har bir bo'limda
//! qanday operatsion tizim borligini topadi (Windows / Linux / dual-boot).

use serde::Deserialize;
use std::path::{Path, PathBuf};
use std::process::Command;

/// `lsblk -J` chiqishini o'qish uchun
#[derive(Debug, Deserialize)]
struct LsblkOutput {
    blockdevices: Vec<LsblkDevice>,
}

#[derive(Debug, Deserialize, Clone)]
struct LsblkDevice {
    #[allow(dead_code)] // serde deserializatsiyasi uchun kerak, keyin o'qilmaydi
    name: String,
    path: Option<String>,
    #[serde(default)]
    fstype: Option<String>,
    #[serde(default)]
    size: Option<String>,
    #[serde(rename = "type", default)]
    dtype: Option<String>,
    #[serde(default)]
    label: Option<String>,
    #[serde(default)]
    mountpoint: Option<String>,
    #[serde(default)]
    mountpoints: Vec<Option<String>>, // btrfs bir nechta joyga mount bo'lishi mumkin
    #[serde(default)]
    children: Vec<LsblkDevice>,
}

/// Topilgan operatsion tizim turi
#[derive(Debug, Clone, PartialEq)]
pub enum OsKind {
    Windows { version_hint: String },
    Linux { distro: String },
    EfiBoot { entries: Vec<String> },
    Data,     // OS emas, oddiy ma'lumot bo'limi
    Unknown,
}

/// Bitta bo'lim haqida to'liq ma'lumot
#[derive(Debug, Clone)]
pub struct Partition {
    pub path: String,          // masalan /dev/sda2
    pub fstype: Option<String>,
    pub size: String,
    pub label: Option<String>,
    pub os: OsKind,
    #[allow(dead_code)] // kelajakda "biz mount qilgan joy"ni kuzatish uchun ajratilgan maydon
    pub mounted_at: Option<PathBuf>,    // biz mount qilgan vaqtinchalik joy
    pub existing_mounts: Vec<String>,   // allaqachon mount qilingan joylar
}

/// Butun skanlash natijasi
#[derive(Debug)]
pub struct Scan {
    pub partitions: Vec<Partition>,
}

impl Scan {
    pub fn is_dual_boot(&self) -> bool {
        let win = self.partitions.iter().any(|p| matches!(p.os, OsKind::Windows { .. }));
        let lin = self.partitions.iter().any(|p| matches!(p.os, OsKind::Linux { .. }));
        win && lin
    }
}

/// Barcha diskdagi bo'limlarni skanlab, har birini mount qilib tekshiradi.
/// Eslatma: mount uchun root huquqi kerak (live muhitda doim bor).
pub fn scan() -> std::io::Result<Scan> {
    let mut partitions = Vec::new();

    // Avval to'liq lsblk -J (util-linux). Busybox'da JSON bo'lmaydi/xato bo'ladi —
    // u holda pastdagi zaxira usulga o'tamiz (xato bo'lsa ham to'xtamaymiz).
    if let Ok(out) = Command::new("lsblk")
        .args(["-J", "-o", "NAME,PATH,FSTYPE,SIZE,TYPE,MOUNTPOINT,MOUNTPOINTS,LABEL"])
        .output()
    {
        if let Ok(parsed) = serde_json::from_slice::<LsblkOutput>(&out.stdout) {
            for dev in &parsed.blockdevices {
                collect_partitions(dev, &mut partitions);
            }
        }
    }

    // lsblk bo'sh/ishlamasa — /sys/class/block + blkid zaxira usuli
    if partitions.is_empty() {
        partitions = scan_fallback();
    }
    Ok(Scan { partitions })
}

/// lsblk'siz skan: /sys/class/block + busybox blkid.
/// Live ISO (busybox) va offline muhit uchun ishonchli.
fn scan_fallback() -> Vec<Partition> {
    let mut out = Vec::new();
    let rd = match std::fs::read_dir("/sys/class/block") {
        Ok(r) => r,
        Err(_) => return out,
    };
    let mut names: Vec<String> = rd
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .collect();
    names.sort();

    for name in names {
        // Faqat bo'limlar (partition faylidan)
        if !std::path::Path::new(&format!("/sys/class/block/{name}/partition")).exists() {
            continue;
        }
        let path = format!("/dev/{name}");
        // O'lcham: size (512-baytli bloklar)
        let size = std::fs::read_to_string(format!("/sys/class/block/{name}/size"))
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .map(|blocks| human_size(blocks * 512))
            .unwrap_or_else(|| "?".into());
        // fstype/label: blkid
        let (fstype, label) = blkid_info(&path);

        // Mavjud mount joylari (/proc/mounts)
        let mounts = mounts_of(&path);

        let mut p = Partition {
            path: path.clone(),
            fstype,
            size,
            label,
            os: OsKind::Unknown,
            mounted_at: None,
            existing_mounts: Vec::new(),
        };
        p.os = identify(&p, &mounts);
        p.existing_mounts = mounts;
        out.push(p);
    }
    out
}

/// busybox `blkid /dev/xxx` → (fstype, label)
fn blkid_info(dev: &str) -> (Option<String>, Option<String>) {
    let out = match Command::new("blkid").arg(dev).output() {
        Ok(o) => String::from_utf8_lossy(&o.stdout).into_owned(),
        Err(_) => return (None, None),
    };
    let grab = |key: &str| -> Option<String> {
        let pat = format!("{key}=\"");
        let i = out.find(&pat)? + pat.len();
        let rest = &out[i..];
        let j = rest.find('"')?;
        Some(rest[..j].to_string())
    };
    (grab("TYPE"), grab("LABEL"))
}

/// /proc/mounts dan qurilma mount qilingan joylar
fn mounts_of(dev: &str) -> Vec<String> {
    let mut v = Vec::new();
    if let Ok(content) = std::fs::read_to_string("/proc/mounts") {
        for line in content.lines() {
            let mut it = line.split_whitespace();
            if let (Some(d), Some(mp)) = (it.next(), it.next()) {
                if d == dev {
                    v.push(mp.to_string());
                }
            }
        }
    }
    v
}

/// Baytlarni GiB/MiB ko'rinishiga
fn human_size(bytes: u64) -> String {
    const G: u64 = 1 << 30;
    const M: u64 = 1 << 20;
    if bytes >= G { format!("{:.1}G", bytes as f64 / G as f64) }
    else if bytes >= M { format!("{:.0}M", bytes as f64 / M as f64) }
    else { format!("{bytes}B") }
}

/// lsblk daraxtini aylanib, faqat haqiqiy bo'limlarni (part) yig'adi
fn collect_partitions(dev: &LsblkDevice, out: &mut Vec<Partition>) {
    let is_part = dev.dtype.as_deref() == Some("part");
    if is_part {
        if let Some(path) = &dev.path {
            let mut p = Partition {
                path: path.clone(),
                fstype: dev.fstype.clone(),
                size: dev.size.clone().unwrap_or_else(|| "?".into()),
                label: dev.label.clone(),
                os: OsKind::Unknown,
                mounted_at: None,
                existing_mounts: Vec::new(),
            };
            // Bo'lim allaqachon qayerlarga mount qilingan? (btrfs bir nechta bo'lishi mumkin)
            let mut mounts: Vec<String> = dev
                .mountpoints
                .iter()
                .flatten()
                .cloned()
                .filter(|m| !m.is_empty())
                .collect();
            if mounts.is_empty() {
                if let Some(m) = dev.mountpoint.clone().filter(|m| !m.is_empty()) {
                    mounts.push(m);
                }
            }
            p.os = identify(&p, &mounts);
            p.existing_mounts = mounts;
            out.push(p);
        }
    }
    for child in &dev.children {
        collect_partitions(child, out);
    }
}

/// Bo'limda qanday OS borligini aniqlaydi.
/// `existing` — bo'lim allaqachon mount qilingan joylar (bo'lsa).
fn identify(part: &Partition, existing: &[String]) -> OsKind {
    let fs = part.fstype.as_deref().unwrap_or("");
    // Mount qilib bo'lmaydigan / ma'nosiz turlarni tezda chetlab o'tamiz
    if matches!(fs, "" | "swap" | "crypto_LUKS" | "LVM2_member") {
        if fs == "crypto_LUKS" {
            return OsKind::Data; // shifrlangan — ochilmaguncha ko'rinmaydi
        }
        return OsKind::Unknown;
    }

    // 1) Allaqachon mount qilingan bo'lsa — har bir joyni tekshiramiz, umount QILMAYMIZ.
    //    btrfs bir bo'limni /var, /home, / ga mount qilishi mumkin — OS aynan /@ da.
    if !existing.is_empty() {
        let mut best = OsKind::Data;
        for mp in existing {
            match classify_rootfs(Path::new(mp)) {
                k @ (OsKind::Windows { .. } | OsKind::Linux { .. }) => return k, // topildi
                OsKind::EfiBoot { .. } if matches!(best, OsKind::Data) => {
                    best = classify_rootfs(Path::new(mp));
                }
                _ => {}
            }
        }
        return best;
    }

    // 2) Aks holda — o'zimiz vaqtinchalik read-only mount qilamiz
    let mnt = match ro_mount(&part.path, fs) {
        Some(m) => m,
        None => return fallback_by_label(part),
    };
    let base = mnt.as_path();
    let kind = classify_rootfs(base);

    let _ = Command::new("umount").arg(base).output(); // stderr yutiladi
    let _ = std::fs::remove_dir(base);
    kind
}

/// Mount qilingan papka daraxtiga qarab OS turini aniqlaydi.
/// Sof funksiya — test qilsa bo'ladi. btrfs subvolume'larni ham tekshiradi
/// (CachyOS/Fedora `@`, `@root` kabi ildiz subvolume'larda OS yotadi).
pub fn classify_rootfs(base: &Path) -> OsKind {
    // HAR QANDAY Windows (7/8/10/11/Server) va HAR QANDAY Linux distro/layout.
    // 1) Keng tarqalgan joylar (to'g'ridan + ildiz subvolume nomlari)
    let candidates = ["", "@", "root", "@root", "@rootfs", "ROOT", "ROOT/default",
                      "system", "@/.snapshots", "0", "1"];
    for sub in candidates {
        let root = if sub.is_empty() { base.to_path_buf() } else { base.join(sub) };
        if !root.is_dir() { continue; }
        if let Some(k) = os_at(&root) { return k; }
    }

    // 2) Cheklangan rekursiv qidiruv (openSUSE `@/.snapshots/N/snapshot` kabi)
    let skip = ["proc","sys","dev","run","tmp","mnt","media","home","var","usr",
                "bin","sbin","lib","lib64","lib32","opt","srv","lost+found",
                "System32","etc","Users","ProgramData"];
    let mut stack = vec![(base.to_path_buf(), 0u32)];
    let mut scanned = 0u32;
    while let Some((dir, depth)) = stack.pop() {
        if depth > 5 || scanned > 4000 { continue; }
        let rd = match std::fs::read_dir(&dir) { Ok(r) => r, Err(_) => continue };
        for e in rd.flatten() {
            if !e.file_type().map(|t| t.is_dir()).unwrap_or(false) { continue; }
            let ns = e.file_name().to_string_lossy().to_string();
            if skip.iter().any(|s| s.eq_ignore_ascii_case(&ns)) { continue; }
            scanned += 1;
            let p = e.path();
            if let Some(k) = os_at(&p) { return k; }
            stack.push((p, depth + 1));
        }
    }

    // OS topilmadi — EFI yoki oddiy ma'lumotmi?
    if base.join("EFI").is_dir() || base.join("efi").is_dir() {
        OsKind::EfiBoot { entries: efi_entries(base) }
    } else {
        OsKind::Data
    }
}

/// Shu papka ildizmi? Windows (SAM) yoki Linux (shadow/os-release) bo'lsa turini qaytaradi.
fn os_at(root: &Path) -> Option<OsKind> {
    // Windows: SAM hive (NTFS case-insensitive, lekin ba'zi drayverlar case-sensitive)
    for w in ["Windows/System32/config/SAM", "WINDOWS/System32/config/SAM",
              "Windows/system32/config/SAM", "windows/system32/config/sam"] {
        if root.join(w).exists() {
            return Some(OsKind::Windows { version_hint: windows_hint(root) });
        }
    }
    // Linux: shadow yoki os-release
    if root.join("etc/shadow").is_file() || root.join("etc/os-release").is_file() {
        return Some(OsKind::Linux { distro: linux_distro(root) });
    }
    None
}

/// Mount ishlamasa — label/fstype bo'yicha taxmin
fn fallback_by_label(part: &Partition) -> OsKind {
    let label = part.label.as_deref().unwrap_or("").to_lowercase();
    if label.contains("windows") {
        return OsKind::Windows { version_hint: "неизвестно".into() };
    }
    if part.fstype.as_deref() == Some("ntfs") {
        return OsKind::Data; // ko'pincha Windows ma'lumot bo'limi
    }
    OsKind::Unknown
}

/// `/mnt/rescuekit-<name>` ichiga read-only mount qiladi
fn ro_mount(dev: &str, fs: &str) -> Option<PathBuf> {
    let name = dev.trim_start_matches("/dev/").replace('/', "_");
    let target = PathBuf::from(format!("/mnt/rescuekit-{name}"));
    let _ = std::fs::create_dir_all(&target);

    // Urinishlar ketma-ketligi: (program, argumentlar). HAR QANDAY fs uchun.
    let mut attempts: Vec<(&str, Vec<&str>)> = Vec::new();
    if fs == "ntfs" {
        // NTFS: ntfs3 (kernel) yoki ntfs-3g (FUSE) — har qanday Windows
        attempts.push(("mount", vec!["-o", "ro", "-t", "ntfs3"]));
        attempts.push(("ntfs-3g", vec!["-o", "ro"]));
        attempts.push(("mount", vec!["-o", "ro", "-t", "ntfs-3g"]));
    } else if !fs.is_empty() {
        attempts.push(("mount", vec!["-o", "ro", "-t", fs]));
    }
    // Avtomatik aniqlash (-t siz) — barcha holatlar uchun zaxira
    attempts.push(("mount", vec!["-o", "ro"]));
    // Keng tarqalgan Linux turlari (blkid noto'g'ri/bo'sh bo'lsa)
    for t in ["ext4", "btrfs", "xfs", "f2fs"] {
        if t != fs { attempts.push(("mount", vec!["-o", "ro", "-t", t])); }
    }

    for (prog, args) in &attempts {
        if let Ok(o) = Command::new(prog).args(args).arg(dev).arg(&target).output() {
            if o.status.success() { return Some(target); }
        }
    }
    let _ = std::fs::remove_dir(&target);
    None
}

fn windows_hint(base: &Path) -> String {
    // ProgramFiles papkalaridan taxminiy versiya
    if base.join("Program Files/WindowsApps").exists() {
        "Windows 10/11".into()
    } else if base.join("Windows/Boot").exists() {
        "Windows (7+)".into()
    } else {
        "Windows".into()
    }
}

fn linux_distro(base: &Path) -> String {
    let os_release = base.join("etc/os-release");
    if let Ok(content) = std::fs::read_to_string(&os_release) {
        for line in content.lines() {
            if let Some(val) = line.strip_prefix("PRETTY_NAME=") {
                return val.trim_matches('"').to_string();
            }
        }
    }
    "Linux".into()
}

fn efi_entries(base: &Path) -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(rd) = std::fs::read_dir(base.join("EFI")) {
        for e in rd.flatten() {
            if let Ok(name) = e.file_name().into_string() {
                out.push(name);
            }
        }
    }
    out
}


#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    /// vaqtinchalik soxta root papkasi yaratadi
    fn tmp(name: &str) -> PathBuf {
        let d = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("target/test-tmp")
            .join(format!("rk-test-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn windows_aniqlanadi() {
        let root = tmp("win");
        fs::create_dir_all(root.join("Windows/System32/config")).unwrap();
        fs::write(root.join("Windows/System32/config/SAM"), b"fake").unwrap();
        fs::create_dir_all(root.join("Windows/Boot")).unwrap();
        assert!(matches!(classify_rootfs(&root), OsKind::Windows { .. }));
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn linux_distro_oqiladi() {
        let root = tmp("lin");
        fs::create_dir_all(root.join("etc")).unwrap();
        fs::write(root.join("etc/shadow"), b"root:*:0:0").unwrap();
        fs::write(root.join("etc/os-release"), "PRETTY_NAME=\"CachyOS Linux\"\n").unwrap();
        match classify_rootfs(&root) {
            OsKind::Linux { distro } => assert_eq!(distro, "CachyOS Linux"),
            other => panic!("Linux kutilgandi, keldi: {other:?}"),
        }
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn btrfs_subvolume_ichidagi_linux() {
        // CachyOS kabi: OS ildizi `@` subvolume ichida
        let root = tmp("btrfs");
        fs::create_dir_all(root.join("@/etc")).unwrap();
        fs::write(root.join("@/etc/shadow"), b"root:*:0:0").unwrap();
        fs::write(root.join("@/etc/os-release"), "PRETTY_NAME=\"CachyOS Linux\"\n").unwrap();
        fs::create_dir_all(root.join("@home")).unwrap();
        match classify_rootfs(&root) {
            OsKind::Linux { distro } => assert_eq!(distro, "CachyOS Linux"),
            other => panic!("Linux(@) kutilgandi, keldi: {other:?}"),
        }
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn fedora_root_subvolume() {
        // Fedora/RHEL: OS ildizi `root` subvolume ichida
        let root = tmp("fedora");
        fs::create_dir_all(root.join("root/etc")).unwrap();
        fs::write(root.join("root/etc/shadow"), b"root:*:0:0").unwrap();
        fs::write(root.join("root/etc/os-release"), "PRETTY_NAME=\"Fedora Linux 41\"\n").unwrap();
        match classify_rootfs(&root) {
            OsKind::Linux { distro } => assert_eq!(distro, "Fedora Linux 41"),
            other => panic!("Fedora Linux kutilgandi, keldi: {other:?}"),
        }
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn opensuse_snapshot_subvolume() {
        // openSUSE: ildiz `@/.snapshots/N/snapshot` ichida — rekursiv topilishi kerak
        let root = tmp("suse");
        let snap = root.join("@/.snapshots/1/snapshot");
        fs::create_dir_all(snap.join("etc")).unwrap();
        fs::write(snap.join("etc/shadow"), b"root:*:0:0").unwrap();
        fs::write(snap.join("etc/os-release"), "PRETTY_NAME=\"openSUSE Tumbleweed\"\n").unwrap();
        match classify_rootfs(&root) {
            OsKind::Linux { distro } => assert_eq!(distro, "openSUSE Tumbleweed"),
            other => panic!("openSUSE kutilgandi, keldi: {other:?}"),
        }
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn windows_7_sam_topiladi() {
        // Eski Windows ham (WindowsApps yo'q) — SAM asosiy belgi
        let root = tmp("win7");
        fs::create_dir_all(root.join("Windows/System32/config")).unwrap();
        fs::write(root.join("Windows/System32/config/SAM"), b"regf").unwrap();
        fs::create_dir_all(root.join("Windows/Boot")).unwrap();
        match classify_rootfs(&root) {
            OsKind::Windows { .. } => {}
            other => panic!("Windows kutilgandi, keldi: {other:?}"),
        }
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn efi_bolimi_aniqlanadi() {
        let root = tmp("efi");
        fs::create_dir_all(root.join("EFI/Microsoft")).unwrap();
        fs::create_dir_all(root.join("EFI/BOOT")).unwrap();
        match classify_rootfs(&root) {
            OsKind::EfiBoot { entries } => assert!(entries.iter().any(|e| e == "Microsoft")),
            other => panic!("EFI kutilgandi, keldi: {other:?}"),
        }
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn bosh_bolim_data() {
        let root = tmp("data");
        fs::write(root.join("film.mkv"), b"x").unwrap();
        assert_eq!(classify_rootfs(&root), OsKind::Data);
        fs::remove_dir_all(&root).ok();
    }
}

/// Butun disklar ro'yxati (/sys/block): (yo'l, o'lcham, model). Bo'limlar emas.
pub fn list_disks() -> Vec<(String, String, String)> {
    let mut out = Vec::new();
    if let Ok(rd) = std::fs::read_dir("/sys/block") {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            // virtual/loop/ram/zram chetlab
            if name.starts_with("loop") || name.starts_with("ram") || name.starts_with("zram")
                || name.starts_with("sr") || name.starts_with("dm-") || name.starts_with("md") {
                continue;
            }
            let p = e.path();
            // o'lcham (512-bayt sektorlar)
            let size = std::fs::read_to_string(p.join("size")).ok()
                .and_then(|s| s.trim().parse::<u64>().ok())
                .map(|sec| human_size(sec * 512)).unwrap_or_default();
            let model = std::fs::read_to_string(p.join("device/model")).unwrap_or_default().trim().to_string();
            out.push((format!("/dev/{name}"), size, model));
        }
    }
    out.sort();
    out
}

