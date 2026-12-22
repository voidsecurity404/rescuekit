//! Oddiy fayl-logger. Loglar live USB'dagi RKLOGS bo'limiga (doimiy) yoziladi;
//! bo'lmasa /root ga (RAM — poweroff'da yo'qoladi, lekin serial'da ko'rinadi).
//! Maqsad: foydalanuvchi o'z mashinasida test qilgach, loglarni qayta o'qish.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::sync::{Mutex, OnceLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

static SINK: Mutex<Option<File>> = Mutex::new(None);
static START: OnceLock<Instant> = OnceLock::new();

/// Logni ishga tushiradi: log faylini ochadi va panic-hook o'rnatadi.
pub fn init(tag: &str) {
    START.get_or_init(Instant::now);
    let path = choose_path();
    if let Ok(f) = OpenOptions::new().create(true).append(true).open(&path) {
        // lock().unwrap() o'rniga — mutex «poisoned» bo'lsa ham panic bermaymiz.
        if let Ok(mut g) = SINK.lock() { *g = Some(f); }
    }
    // Panic bo'lsa ham yozib qolamiz (GUI qulashi, index out-of-bounds, ...)
    let prev = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        line(&format!("!!! PANIC: {info}"));
        prev(info);
    }));
    let epoch = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    line(&format!(
        "================ RescueKit [{tag}] запущен (pid {}, epoch {epoch}) -> {path} ================",
        std::process::id()
    ));
}

/// Bitta log satri (vaqt belgisi bilan). Fayl + stderr (serial).
pub fn line(s: &str) {
    let t = START.get().map(|s0| s0.elapsed().as_millis()).unwrap_or(0);
    let msg = format!("[+{:>3}.{:03}s] {}\n", t / 1000, t % 1000, s);
    if let Ok(mut g) = SINK.lock() {
        if let Some(f) = g.as_mut() {
            let _ = f.write_all(msg.as_bytes());
            let _ = f.flush();
        }
    }
    let _ = std::io::stderr().write_all(msg.as_bytes());
}

/// `/mnt/rklogs` HAQIQATAN block-qurilmaga mount qilinganmi? (tmpfs false-positive'dan qochish)
fn is_mounted(path: &str) -> bool {
    if let Ok(m) = std::fs::read_to_string("/proc/mounts") {
        return m.lines().any(|l| l.split(' ').nth(1) == Some(path));
    }
    false
}

fn usable() -> bool {
    is_mounted("/mnt/rklogs") && std::fs::write("/mnt/rklogs/.rkwrite", b"ok").is_ok()
}

/// Log faylining joyi: RKLOGS bo'limi (HAQIQATAN mount), aks holda /root (RAM).
fn choose_path() -> String {
    use std::process::{Command, Stdio};
    let _ = std::fs::create_dir_all("/mnt/rklogs");
    // 0) Boot skripti allaqachon HAQIQATAN mount qilganmi
    if usable() {
        return "/mnt/rklogs/rescuekit.log".to_string();
    }
    // 1) O'zimiz mount qilamiz — yorliq bo'yicha qurilma, vfat (boot skripti retry qiladi)
    if let Some(d) = rklogs_device() {
        for pre in [vec!["-t", "vfat"], vec![]] {
            let _ = Command::new("mount").args(&pre).arg(&d).arg("/mnt/rklogs")
                .stdout(Stdio::null()).stderr(Stdio::null()).status();
            if usable() {
                return "/mnt/rklogs/rescuekit.log".to_string();
            }
        }
    }
    // 2) Zaxira: /root (RAM — poweroff'da yo'qoladi, lekin serial/stderr'da ko'rinadi)
    "/root/rescuekit.log".to_string()
}

/// RKLOGS yorlig'li bo'lim qurilmasini topadi: findfs → blkid -L → by-label symlink.
fn rklogs_device() -> Option<String> {
    use std::process::Command;
    // findfs LABEL=RKLOGS (util-linux)
    if let Ok(o) = Command::new("findfs").arg("LABEL=RKLOGS").output() {
        if o.status.success() {
            let s = String::from_utf8_lossy(&o.stdout).trim().to_string();
            if !s.is_empty() { return Some(s); }
        }
    }
    // blkid -L RKLOGS
    if let Ok(o) = Command::new("blkid").args(["-L", "RKLOGS"]).output() {
        if o.status.success() {
            let s = String::from_utf8_lossy(&o.stdout).trim().to_string();
            if !s.is_empty() { return Some(s); }
        }
    }
    // /dev/disk/by-label/RKLOGS symlink
    if let Ok(d) = std::fs::canonicalize("/dev/disk/by-label/RKLOGS") {
        return Some(d.to_string_lossy().to_string());
    }
    None
}
