//! Tizim / hardware ma'lumoti — CPU, RAM, disklar, firmware.
//! Hammasi READ-ONLY. Parsing qismlari sof funksiya (test qilinadi).

use std::process::Command;

/// /proc/meminfo dan jami va bo'sh xotira (KiB)
#[derive(Debug, PartialEq)]
pub struct Mem {
    pub total_kb: u64,
    pub available_kb: u64,
}

pub fn parse_meminfo(s: &str) -> Mem {
    let mut total = 0;
    let mut avail = 0;
    for line in s.lines() {
        if let Some(v) = line.strip_prefix("MemTotal:") {
            total = v.trim().split_whitespace().next().and_then(|n| n.parse().ok()).unwrap_or(0);
        } else if let Some(v) = line.strip_prefix("MemAvailable:") {
            avail = v.trim().split_whitespace().next().and_then(|n| n.parse().ok()).unwrap_or(0);
        }
    }
    Mem { total_kb: total, available_kb: avail }
}

/// /proc/cpuinfo dan protsessor nomi va yadrolar soni
pub fn parse_cpuinfo(s: &str) -> (String, usize) {
    let mut model = String::new();
    let mut count = 0;
    for line in s.lines() {
        if line.starts_with("processor") {
            count += 1;
        } else if model.is_empty() {
            if let Some(v) = line.strip_prefix("model name") {
                model = v.trim().trim_start_matches(':').trim().to_string();
            }
        }
    }
    if model.is_empty() { model = "неизвестно".into(); }
    (model, count)
}

fn read(path: &str) -> String {
    std::fs::read_to_string(path).unwrap_or_default()
}

fn gb(kb: u64) -> String {
    format!("{:.1} GB", kb as f64 / 1048576.0)
}

/// Matnli hisobot (GUI va konsol uchun)
pub fn text() -> String {
    use std::fmt::Write;
    let mut o = String::new();
    let (cpu, cores) = parse_cpuinfo(&read("/proc/cpuinfo"));
    let _ = writeln!(o, "CPU     : {cpu}");
    let _ = writeln!(o, "          {cores} логических ядер");
    let mem = parse_meminfo(&read("/proc/meminfo"));
    let _ = writeln!(o, "RAM     : {} всего, {} свободно", gb(mem.total_kb), gb(mem.available_kb));
    if let Ok(out) = Command::new("dmidecode").args(["-s", "system-product-name"]).output() {
        let s = String::from_utf8_lossy(&out.stdout);
        let s = s.trim();
        if !s.is_empty() && !s.contains("Permission") {
            let _ = writeln!(o, "Model   : {s}");
        }
    }
    let fw = if std::path::Path::new("/sys/firmware/efi").exists() { "UEFI" } else { "BIOS/Legacy" };
    let _ = writeln!(o, "Firmware: {fw}");
    let _ = writeln!(o, "\nДиски:");
    if let Ok(out) = Command::new("lsblk").args(["-d", "-o", "NAME,SIZE,MODEL,TRAN"]).output() {
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            let _ = writeln!(o, "  {line}");
        }
    }
    o
}

/// To'liq hisobot (konsol)
pub fn report() {
    println!("\n    СВЕДЕНИЯ О СИСТЕМЕ\n");
    for line in text().lines() { println!("  {line}"); }
    println!();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn meminfo_parse() {
        let s = "MemTotal:       16384000 kB\nMemFree: 100 kB\nMemAvailable:    8192000 kB\n";
        let m = parse_meminfo(s);
        assert_eq!(m.total_kb, 16384000);
        assert_eq!(m.available_kb, 8192000);
    }

    #[test]
    fn cpuinfo_parse() {
        let s = "processor\t: 0\nmodel name\t: Intel Core i7\nprocessor\t: 1\nmodel name\t: Intel Core i7\n";
        let (model, count) = parse_cpuinfo(s);
        assert_eq!(model, "Intel Core i7");
        assert_eq!(count, 2);
    }

    #[test]
    fn cpuinfo_bosh() {
        let (model, count) = parse_cpuinfo("");
        assert_eq!(model, "неизвестно");
        assert_eq!(count, 0);
    }
}
