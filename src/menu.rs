//! RescueKit menyusi — "pichoqning dastasi".
//! Raqamli menyu: live-konsolda ishonchli, har bir "tig'"ga shu yerdan o'tiladi.

use crate::detect::{self, OsKind, Scan};
use std::io::{self, Write};

/// Menyuni boshqaradigan asosiy sikl
pub fn run() {
    let mut scan = detect::scan().unwrap_or(Scan { partitions: vec![] });

    loop {
        print_header(&scan);
        print_actions();
        match prompt("  Выбор") {
            Some(c) => match c.trim() {
                "1" => scan = rescan(),
                "2" => action_files(&scan),
                "3" => action_win_reset(&scan),
                "4" => action_linux_reset(&scan),
                "5" => action_protection(&scan),
                "6" => crate::sysinfo::report(),
                "7" => crate::disk::report(),
                "8" => crate::net::report(),
                "9" => action_win_admin(&scan),
                "10" => action_linux_newuser(&scan),
                "11" => action_backup(&scan),
                "0" | "q" | "exit" => {
                    println!("\n  Пока! \n");
                    break;
                }
                "" => {}
                other => println!("\n    Неизвестный пункт: {other}\n"),
            },
            None => break, // EOF
        }
    }
}

fn print_header(scan: &Scan) {
    println!("\n  ╔══════════════════════════════════════════╗");
    println!("  ║          RescueKit  v0.1               ║");
    println!("  ╚══════════════════════════════════════════╝");
    if scan.partitions.is_empty() {
        println!("  (разделы не найдены — запустите от root)");
        return;
    }
    println!("  Найденные разделы:");
    for (i, p) in scan.partitions.iter().enumerate() {
        let (icon, label) = describe(&p.os);
        println!("   [{i}] {icon} {:<14} {:>9}  {}", p.path, p.size, label);
    }
    if scan.is_dual_boot() {
        println!("    двойная загрузка (Windows + Linux)");
    }
}

fn print_actions() {
    println!("\n  Действия:");
    println!("   ── Пароль / вход ──");
    println!("   3)  Сброс пароля Windows");
    println!("   4)  Сброс пароля Linux");
    println!("   9)  Windows: сделать админом / разблокировать");
    println!("  10)  Linux: создать нового админа");
    println!("   ── Данные / файлы ──");
    println!("   2)  Копировать файлы на USB");
    println!("  11)   Создать образ раздела");
    println!("   ── Проверка ──");
    println!("   5)  Защита (BitLocker / LUKS / Secure Boot)");
    println!("   6)   Сведения о системе / оборудовании");
    println!("   7)  Здоровье диска (SMART)");
    println!("   8)  Сеть (IP / интернет)");
    println!("   ── Прочее ──");
    println!("   1)  Пересканировать");
    println!("   0) Выход");
}

fn rescan() -> Scan {
    println!("\n   Пересканирование…");
    detect::scan().unwrap_or(Scan { partitions: vec![] })
}

// --- Amal stublari (keyingi qadamda to'ldiriladi) ---

fn action_files(scan: &Scan) {
    use crate::recover;
    let targets: Vec<_> = scan.partitions.iter()
        .filter(|p| matches!(p.os, OsKind::Windows{..} | OsKind::Linux{..}))
        .collect();
    if targets.is_empty() {
        println!("\n  Раздел ОС не найден.");
        return;
    }
    // Qaysi bo'limdan?
    let part = if targets.len() == 1 { targets[0] } else {
        println!("\n  Из какого раздела копировать файлы?");
        for (i, p) in targets.iter().enumerate() {
            println!("   [{i}] {}  {}", p.path, describe(&p.os).1);
        }
        match prompt("  Номер").and_then(|s| s.trim().parse::<usize>().ok()) {
            Some(i) if i < targets.len() => targets[i],
            _ => { println!("  Отмена."); return; }
        }
    };

    let fs = part.fstype.as_deref().unwrap_or("");
    let ud = recover::list_user_data(&part.path, fs, &part.existing_mounts);
    if ud.is_empty() {
        println!("\n    Папки пользователей не найдены (нужен root?).");
        return;
    }
    println!("\n  Найденные папки:");
    for (i, u) in ud.iter().enumerate() {
        println!("   [{i}] {}  ({})", u.label, u.rel);
    }
    let pick = match prompt("  Какую папку копировать? (номер)")
        .and_then(|s| s.trim().parse::<usize>().ok())
    {
        Some(i) if i < ud.len() => &ud[i],
        _ => { println!("  Отмена."); return; }
    };

    let dest = match prompt("  Куда сохранить? (например /mnt/usb)") {
        Some(d) if !d.trim().is_empty() => std::path::PathBuf::from(d.trim()),
        _ => { println!("  Отмена."); return; }
    };

    println!("\n   Копирование: {} → {}", pick.rel, dest.display());
    match recover::copy_user_data(&part.path, fs, &part.existing_mounts, &pick.rel, &dest) {
        Ok((f, b)) => println!("   файлов {f}, скопировано {}.", recover::human(b)),
        Err(e) => println!("   {e}"),
    }
}

fn action_win_reset(scan: &Scan) {
    use crate::winreset;
    let wins: Vec<_> = scan.partitions.iter()
        .filter(|p| matches!(p.os, OsKind::Windows { .. }))
        .collect();
    if wins.is_empty() {
        println!("\n  Раздел Windows не найден.");
        return;
    }
    if !winreset::have_chntpw() {
        println!("\n    'chntpw' не найден. Он нужен для правки SAM.");
        println!("     (есть в нашем ISO; на хосте: sudo pacman -S chntpw)");
        return;
    }

    let part = if wins.len() == 1 { wins[0] } else {
        println!("\n  Какой раздел Windows?");
        for (i, p) in wins.iter().enumerate() {
            println!("   [{i}] {}  {}", p.path, describe(&p.os).1);
        }
        match prompt("  Номер").and_then(|s| s.trim().parse::<usize>().ok()) {
            Some(i) if i < wins.len() => wins[i],
            _ => { println!("  Отмена."); return; }
        }
    };

    let fs = part.fstype.as_deref().unwrap_or("ntfs");
    let users = match winreset::list_windows_users(&part.path, fs, &part.existing_mounts) {
        Ok(u) => u,
        Err(e) => { println!("\n   {e}"); return; }
    };
    if users.is_empty() {
        println!("\n  Пользователи не найдены.");
        return;
    }
    println!("\n  Пользователи Windows:");
    for (i, u) in users.iter().enumerate() {
        println!("   [{i}] {u}");
    }
    let user = match prompt("  Чей пароль сбросить? (номер)")
        .and_then(|s| s.trim().parse::<usize>().ok())
    {
        Some(i) if i < users.len() => users[i].clone(),
        _ => { println!("  Отмена."); return; }
    };

    println!("\n    Пароль Windows «{user}» будет СБРОШЕН.");
    match prompt("  Продолжить? (да/нет)") {
        Some(a) if matches!(a.trim(), "да" | "д" | "yes" | "y") => {}
        _ => { println!("  Отмена."); return; }
    }
    match winreset::reset_windows_password(&part.path, fs, &part.existing_mounts, &user) {
        Ok(m) => println!("\n   {m}"),
        Err(e) => println!("\n   {e}"),
    }
}

fn action_linux_reset(scan: &Scan) {
    use crate::reset;
    let lins: Vec<_> = scan.partitions.iter()
        .filter(|p| matches!(p.os, OsKind::Linux { .. }))
        .collect();
    if lins.is_empty() {
        println!("\n  Раздел Linux не найден.");
        return;
    }

    // Bo'limni tanlash (bitta bo'lsa — o'zi)
    let part = if lins.len() == 1 {
        lins[0]
    } else {
        println!("\n  Какой раздел Linux?");
        for (i, p) in lins.iter().enumerate() {
            println!("   [{i}] {}  {}", p.path, describe(&p.os).1);
        }
        match prompt("  Номер").and_then(|s| s.trim().parse::<usize>().ok()) {
            Some(i) if i < lins.len() => lins[i],
            _ => { println!("  Отменено."); return; }
        }
    };

    // Foydalanuvchilarni o'qish
    let fs = part.fstype.as_deref().unwrap_or("");
    let users = reset::users_on(&part.path, fs, &part.existing_mounts);
    if users.is_empty() {
        println!("\n    Не удалось прочитать пользователей (нужен root или раздел зашифрован?).");
        return;
    }
    println!("\n  Пользователи:");
    for (i, u) in users.iter().enumerate() {
        println!("   [{i}] {:<16} (uid {})", u.name, u.uid);
    }
    let user = match prompt("  Чей пароль сбросить? (номер)")
        .and_then(|s| s.trim().parse::<usize>().ok())
    {
        Some(i) if i < users.len() => users[i].name.clone(),
        _ => { println!("  Отменено."); return; }
    };

    // Tasdiqlash
    println!("\n    Пароль «{user}» ({}) будет СБРОШЕН — вход без пароля.", part.path);
    match prompt("  Продолжить? (да/нет)") {
        Some(a) if matches!(a.trim(), "да" | "д" | "yes" | "y") => {}
        _ => { println!("  Отменено."); return; }
    }

    match reset::perform_linux_reset(&part.path, &user) {
        Ok(msg) => println!("\n   {msg}"),
        Err(e) => println!("\n   {e}"),
    }
}

fn action_protection(scan: &Scan) {
    crate::protect::report(scan);
}

// --- Yordamchilar ---

fn action_win_admin(scan: &Scan) {
    use crate::winreset;
    let wins: Vec<_> = scan.partitions.iter().filter(|p| matches!(p.os, OsKind::Windows{..})).collect();
    if wins.is_empty() { println!("\n  Раздел Windows не найден."); return; }
    if !winreset::have_chntpw() { println!("\n    chntpw отсутствует."); return; }
    let part = wins[0];
    let fs = part.fstype.as_deref().unwrap_or("ntfs");
    let users = match winreset::list_windows_users(&part.path, fs, &part.existing_mounts) {
        Ok(u) => u, Err(e) => { println!("\n   {e}"); return; }
    };
    if users.is_empty() { println!("\n  Пользователи не найдены."); return; }
    println!("\n  Пользователи Windows:");
    for (i, u) in users.iter().enumerate() { println!("   [{i}] {u}"); }
    let user = match prompt("  Кого сделать админом? (номер)").and_then(|s| s.trim().parse::<usize>().ok()) {
        Some(i) if i < users.len() => users[i].clone(), _ => { println!("  Отмена."); return; }
    };
    match winreset::make_admin_unlock(&part.path, fs, &part.existing_mounts, &user) {
        Ok(m) => println!("\n   {m}"), Err(e) => println!("\n   {e}"),
    }
}

fn action_linux_newuser(scan: &Scan) {
    use crate::reset;
    let lins: Vec<_> = scan.partitions.iter().filter(|p| matches!(p.os, OsKind::Linux{..})).collect();
    if lins.is_empty() { println!("\n  Раздел Linux не найден."); return; }
    let part = lins[0];
    let name = match prompt("  Имя нового админ-пользователя") {
        Some(n) if !n.trim().is_empty() => n.trim().to_string(), _ => { println!("  Отмена."); return; }
    };
    match reset::create_linux_user(&part.path, &name) {
        Ok(m) => println!("\n   {m}"), Err(e) => println!("\n   {e}"),
    }
}

fn action_backup(scan: &Scan) {
    use crate::backup;
    if scan.partitions.is_empty() { println!("\n  Разделов нет."); return; }
    println!("\n  Какой раздел сохранить в образ?");
    for (i, p) in scan.partitions.iter().enumerate() {
        let sz = backup::device_size_bytes(&p.path).map(backup::human).unwrap_or_else(|| p.size.clone());
        println!("   [{i}] {}  {sz}  {}", p.path, describe(&p.os).1);
    }
    let part = match prompt("  Номер").and_then(|s| s.trim().parse::<usize>().ok()) {
        Some(i) if i < scan.partitions.len() => &scan.partitions[i], _ => { println!("  Отмена."); return; }
    };
    let dest = match prompt("  Куда? (папка USB, например /mnt/usb)") {
        Some(d) if !d.trim().is_empty() => std::path::PathBuf::from(d.trim()), _ => { println!("  Отмена."); return; }
    };
    if let Some(sz) = backup::device_size_bytes(&part.path) {
        println!("\n    {} ({}) → образ. Может занять много времени.", part.path, backup::human(sz));
    }
    match prompt("  Продолжить? (да/нет)") {
        Some(a) if matches!(a.trim(), "да"|"д"|"yes"|"y") => {}, _ => { println!("  Отмена."); return; }
    }
    println!("\n   Создание образа…");
    match backup::backup_to_image(&part.path, &dest) {
        Ok(m) => println!("\n   {m}"), Err(e) => println!("\n   {e}"),
    }
}

pub fn describe(os: &OsKind) -> (&'static str, String) {
    match os {
        OsKind::Windows { version_hint } => ("", format!("Windows ({version_hint})")),
        OsKind::Linux { distro } => ("", format!("Linux ({distro})")),
        OsKind::EfiBoot { entries } => ("", format!("EFI boot ({})", entries.join(", "))),
        OsKind::Data => ("", "Раздел данных".into()),
        OsKind::Unknown => ("", "Неизвестно".into()),
    }
}

/// Foydalanuvchidan bitta satr so'raydi. EOF bo'lsa None.
fn prompt(label: &str) -> Option<String> {
    print!("\n{label}> ");
    io::stdout().flush().ok();
    let mut line = String::new();
    match io::stdin().read_line(&mut line) {
        Ok(0) => None,
        Ok(_) => Some(line),
        Err(_) => None,
    }
}
