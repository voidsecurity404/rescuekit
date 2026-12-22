//! Himoya tekshiruvi — "himoya darsi".
//! Shifrlangan bo'limlar (LUKS/BitLocker), Secure Boot va TPM holatini aniqlaydi.
//! Hammasi READ-ONLY — hech narsani o'zgartirmaydi.

use crate::detect::Scan;
use std::path::Path;

#[derive(Debug, PartialEq)]
pub enum Encryption {
    Luks,       // Linux to'liq disk shifri
    BitLocker,  // Windows to'liq disk shifri
    None,       // shifrlanmagan — recovery mumkin
}

/// Bo'lim fstype'iga qarab shifrlashni aniqlaydi
pub fn encryption_of(fstype: Option<&str>) -> Encryption {
    match fstype.unwrap_or("") {
        "crypto_LUKS" => Encryption::Luks,
        "BitLocker" => Encryption::BitLocker,
        _ => Encryption::None,
    }
}

/// Tizim darajasidagi himoya holati
#[derive(Debug)]
pub struct SystemGuard {
    pub secure_boot: Option<bool>, // None = aniqlanmadi (ehtimol BIOS/Legacy)
    pub tpm_present: bool,
    pub efi: bool,
}

pub fn system_guard() -> SystemGuard {
    SystemGuard {
        secure_boot: secure_boot_state(),
        tpm_present: Path::new("/sys/class/tpm/tpm0").exists(),
        efi: Path::new("/sys/firmware/efi").exists(),
    }
}

/// Secure Boot holati — efivars dagi SecureBoot o'zgaruvchisining oxirgi baytidan
fn secure_boot_state() -> Option<bool> {
    let dir = Path::new("/sys/firmware/efi/efivars");
    if !dir.exists() {
        return None; // EFI emas
    }
    let entries = std::fs::read_dir(dir).ok()?;
    for e in entries.flatten() {
        let name = e.file_name();
        let name = name.to_string_lossy();
        if name.starts_with("SecureBoot-") {
            // format: 4 bayt atribut + 1 bayt qiymat (0/1)
            if let Ok(data) = std::fs::read(e.path()) {
                return data.last().map(|&b| b == 1);
            }
        }
    }
    None
}

pub fn text(scan: &Scan) -> String {
    use std::fmt::Write;
    let mut o = String::new();
    let _ = writeln!(o, "Шифрование разделов:");
    let mut any_encrypted = false;
    for p in &scan.partitions {
        let (icon, t, recover) = match encryption_of(p.fstype.as_deref()) {
            Encryption::Luks => { any_encrypted = true; ("*", "LUKS (шифр Linux)", "без пароля НЕ ОТКРЫТЬ") }
            Encryption::BitLocker => { any_encrypted = true; ("*", "BitLocker (шифр Windows)", "без ключа НЕ ОТКРЫТЬ") }
            Encryption::None => ("-", "не зашифрован", "восстановление возможно"),
        };
        let _ = writeln!(o, " {icon} {:<14} {:<26} → {recover}", p.path, t);
    }
    let g = system_guard();
    let _ = writeln!(o, "\nЗащита системы:");
    let _ = writeln!(o, " • Firmware    : {}", if g.efi { "UEFI" } else { "BIOS/Legacy" });
    let _ = writeln!(o, " • Secure Boot : {}", match g.secure_boot {
        Some(true) => "ВКЛ ", Some(false) => "ВЫКЛ  (возможна внешняя загрузка)", None => "не определено",
    });
    let _ = writeln!(o, " • Чип TPM     : {}", if g.tpm_present { "есть" } else { "нет" });
    let _ = writeln!(o, "\nВывод:");
    if any_encrypted {
        let _ = writeln!(o, "   Есть зашифрованный раздел — без ключа не войти. Хорошая защита.");
    } else {
        let _ = writeln!(o, "   Шифрования нет — вход лёгкий. Защита: включите BitLocker/LUKS.");
    }
    o
}

/// Menyu uchun to'liq hisobot chop etadi
pub fn report(scan: &Scan) {
    println!("\n   ПРОВЕРКА ЗАЩИТЫ\n");
    for line in text(scan).lines() { println!("  {line}"); }
    println!();
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn shifr_turlari() {
        assert_eq!(encryption_of(Some("crypto_LUKS")), Encryption::Luks);
        assert_eq!(encryption_of(Some("BitLocker")), Encryption::BitLocker);
        assert_eq!(encryption_of(Some("ntfs")), Encryption::None);
        assert_eq!(encryption_of(None), Encryption::None);
    }
}
