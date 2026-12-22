//! Disk salomatligi (SMART) va bo'limlar xaritasi. READ-ONLY.

use std::process::Command;

#[derive(Debug, PartialEq)]
pub enum Health {
    Ok,
    Failing,
    Unknown,
}

/// `smartctl -H` chiqishidan salomatlikni aniqlaydi
pub fn parse_health(out: &str) -> Health {
    let o = out.to_uppercase();
    // Xavfli holatni BIRINCHI tekshiramiz (FAILED/FAILING), keyin aniq "sog'lom" belgilari.
    // Oldin "OK" substringi juda keng edi (tasodifiy matnni "sog'lom" deb olardi).
    if o.contains("FAIL") {
        Health::Failing
    } else if o.contains("PASSED")
        || o.contains("SMART HEALTH STATUS: OK")   // SCSI/SAS disklar
        || o.contains("RESULT: OK")
    {
        Health::Ok
    } else {
        Health::Unknown
    }
}

/// Fizik disklar ro'yxati (lsblk)
fn physical_disks() -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(o) = Command::new("lsblk").args(["-dn", "-o", "NAME,TYPE"]).output() {
        for line in String::from_utf8_lossy(&o.stdout).lines() {
            let mut it = line.split_whitespace();
            if let (Some(name), Some(ty)) = (it.next(), it.next()) {
                if ty == "disk" {
                    out.push(format!("/dev/{name}"));
                }
            }
        }
    }
    out
}

pub fn text() -> String {
    use std::fmt::Write;
    let mut o = String::new();
    for dev in physical_disks() {
        let _ = write!(o, "{dev:<14} ");
        match Command::new("smartctl").args(["-H", &dev]).output() {
            Ok(out) => match parse_health(&String::from_utf8_lossy(&out.stdout)) {
                Health::Ok => { let _ = writeln!(o, "OK  исправен (SMART: PASSED)"); }
                Health::Failing => { let _ = writeln!(o, "!!  ОПАСНО! диск выходит из строя"); }
                Health::Unknown => { let _ = writeln!(o, "?   SMART недоступен (виртуальный диск?)"); }
            },
            Err(_) => { let _ = writeln!(o, "?   smartctl отсутствует"); }
        }
    }
    let _ = writeln!(o, "\nКарта разделов:");
    if let Ok(out) = Command::new("lsblk").args(["-o", "NAME,SIZE,FSTYPE,LABEL,MOUNTPOINTS"]).output() {
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            let _ = writeln!(o, "  {line}");
        }
    }
    o
}

pub fn report() {
    println!("\n    ЗДОРОВЬЕ ДИСКА\n");
    for line in text().lines() { println!("  {line}"); }
    println!();
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn health_parse() {
        assert_eq!(parse_health("SMART overall-health self-assessment test result: PASSED"), Health::Ok);
        assert_eq!(parse_health("SMART Health Status: FAILED!"), Health::Failing);
        assert_eq!(parse_health("something else"), Health::Unknown);
    }
}
