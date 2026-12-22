//! Bo'limni (yoki butun diskni) image faylga zaxiralash — dd orqali.
//! Buzilgan disk yoki parolli tizimdan to'liq nusxa olish uchun.

use std::path::Path;
use std::process::Command;

/// Zaxira fayl nomini quradi: <dest>/<dev-nomi>-YYYYMMDD.img
pub fn image_name(dev: &str, dest: &Path) -> std::path::PathBuf {
    let base = dev.trim_start_matches("/dev/").replace('/', "_");
    dest.join(format!("{base}.img"))
}

/// Qurilma o'lchamini baytlarda qaytaradi (/sys/class/block ... /size * 512)
pub fn device_size_bytes(dev: &str) -> Option<u64> {
    let name = dev.trim_start_matches("/dev/");
    let p = format!("/sys/class/block/{name}/size");
    std::fs::read_to_string(p).ok()?.trim().parse::<u64>().ok().map(|s| s * 512)
}

pub fn human(bytes: u64) -> String {
    const G: u64 = 1 << 30; const M: u64 = 1 << 20;
    if bytes >= G { format!("{:.1} GB", bytes as f64 / G as f64) }
    else { format!("{:.1} MB", bytes as f64 / M as f64) }
}

/// dd bilan zaxira oladi. status=progress serial'ga chiqadi.
pub fn backup_to_image(dev: &str, dest: &Path) -> Result<String, String> {
    if !dest.is_dir() {
        return Err(format!("путь не является папкой: {}", dest.display()));
    }
    let out = image_name(dev, dest);
    let status = Command::new("dd")
        .arg(format!("if={dev}"))
        .arg(format!("of={}", out.display()))
        .arg("bs=4M")
        .arg("conv=noerror,sync")   // buzilgan sektorlarni o'tkazib yuboradi
        .status()
        .map_err(|e| format!("dd ishlamadi: {e}"))?;
    if status.success() {
        let _ = Command::new("sync").status(); // образ полностью сбросить на носитель
        let sz = std::fs::metadata(&out).map(|m| m.len()).unwrap_or(0);
        Ok(format!("Zaxira: {} ({}). Можно извлечь носитель.", out.display(), human(sz)))
    } else {
        Err("dd завершился с ошибкой".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn image_nomi() {
        let p = image_name("/dev/sda2", Path::new("/mnt/usb"));
        assert_eq!(p, Path::new("/mnt/usb/sda2.img"));
    }
    #[test]
    fn human_format() {
        assert_eq!(human(2u64 << 30), "2.0 GB");
    }
}
