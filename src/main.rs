//! RescueKit — bootable recovery "Shvetsariya pichog'i"
//! Modullar: detect (OS tanish), menu (interaktiv dasta)

mod audit;
mod backup;
mod browse;
mod detect;
mod disk;
mod forensics;
mod menu;
mod net;
mod protect;
mod protools;
mod recover;
mod reset;
mod secrets;
mod rklog;
mod sysinfo;
mod tui;
mod util;
mod winreset;

use detect::OsKind;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(|s| s.as_str()).unwrap_or("menu");
    rklog::init(cmd);
    rklog::line(&format!("argv: {:?}  root={}", &args[1..], is_root()));

    if !is_root() {
        eprintln!("    не root — монтирование ограничено. Запустите: sudo rescuekit\n");
        rklog::line("ВНИМАНИЕ: не root — монтирование может быть ограничено");
    }

    // `rescuekit scan` — bir martalik hisobot (skript/test uchun)
    // `rescuekit`      — interaktiv menyu
    match args.get(1).map(|s| s.as_str()) {
        Some("scan") => scan_report(),
        // Asosiy interfeys — klaviaturali TUI (framebuffer kerak emas)
        Some("gui") | Some("tui") => std::process::exit(tui::run()),
        // Skriptli reset (VM test / avtomatlashtirish uchun):
        //   rescuekit reset-linux /dev/sdb1 username
        Some("reset-linux") => {
            let dev = args.get(2).map(|s| s.as_str()).unwrap_or("");
            let user = args.get(3).map(|s| s.as_str()).unwrap_or("");
            if dev.is_empty() || user.is_empty() {
                eprintln!("использование: rescuekit reset-linux <dev> <user>");
                std::process::exit(2);
            }
            match reset::perform_linux_reset(dev, user) {
                Ok(m) => println!("OK: {m}"),
                Err(e) => { eprintln!("ОШИБКА: {e}"); std::process::exit(1); }
            }
        }
        // Skriptli fayl ko'chirish: rescuekit copy-out /dev/sdb1 ext4 home/sarvar /mnt/usb
        Some("copy-out") => {
            let dev = args.get(2).map(|s| s.as_str()).unwrap_or("");
            let fs = args.get(3).map(|s| s.as_str()).unwrap_or("ext4");
            let rel = args.get(4).map(|s| s.as_str()).unwrap_or("");
            let dest = args.get(5).map(|s| s.as_str()).unwrap_or("");
            if dev.is_empty() || rel.is_empty() || dest.is_empty() {
                eprintln!("использование: rescuekit copy-out <dev> <fstype> <rel> <dest>");
                std::process::exit(2);
            }
            match recover::copy_user_data(dev, fs, &[], rel, std::path::Path::new(dest)) {
                Ok((f, b)) => println!("OK: файлов {f}, скопировано {}", recover::human(b)),
                Err(e) => { eprintln!("ОШИБКА: {e}"); std::process::exit(1); }
            }
        }
        // Windows: userlar ro'yxati / parol reset (VM test uchun)
        Some("win-users") => {
            let dev = args.get(2).map(|s| s.as_str()).unwrap_or("");
            let fs = args.get(3).map(|s| s.as_str()).unwrap_or("ntfs");
            match winreset::list_windows_users(dev, fs, &[]) {
                Ok(us) => for u in us { println!("{u}"); },
                Err(e) => { eprintln!("ОШИБКА: {e}"); std::process::exit(1); }
            }
        }
        Some("win-reset") => {
            let dev = args.get(2).map(|s| s.as_str()).unwrap_or("");
            let fs = args.get(3).map(|s| s.as_str()).unwrap_or("ntfs");
            let user = args.get(4).map(|s| s.as_str()).unwrap_or("");
            if dev.is_empty() || user.is_empty() {
                eprintln!("использование: rescuekit win-reset <dev> <fstype> <user>");
                std::process::exit(2);
            }
            match winreset::reset_windows_password(dev, fs, &[], user) {
                Ok(m) => println!("OK: {m}"),
                Err(e) => { eprintln!("ОШИБКА: {e}"); std::process::exit(1); }
            }
        }
        // Windows admin qilish + ochish (VM test)
        Some("win-admin") => {
            let dev = args.get(2).map(|s| s.as_str()).unwrap_or("");
            let fs = args.get(3).map(|s| s.as_str()).unwrap_or("ntfs");
            let user = args.get(4).map(|s| s.as_str()).unwrap_or("");
            match winreset::make_admin_unlock(dev, fs, &[], user) {
                Ok(m) => println!("OK: {m}"),
                Err(e) => { eprintln!("ОШИБКА: {e}"); std::process::exit(1); }
            }
        }
        // Linux yangi admin user (VM test)
        Some("linux-newuser") => {
            let dev = args.get(2).map(|s| s.as_str()).unwrap_or("");
            let user = args.get(3).map(|s| s.as_str()).unwrap_or("");
            match reset::create_linux_user(dev, user) {
                Ok(m) => println!("OK: {m}"),
                Err(e) => { eprintln!("ОШИБКА: {e}"); std::process::exit(1); }
            }
        }
        // ───── Professional usta vositalari (CLI) ─────
        Some("clone") => pro(protools::clone(argv2(&args), argv3(&args))),
        Some("wipe") => pro(protools::wipe(argv2(&args), args.get(3).map(|s| s.as_str()).unwrap_or("zero"))),
        Some("fscheck") => pro(protools::fscheck(argv2(&args))),
        Some("badblocks") => pro(protools::badblocks(argv2(&args))),
        Some("format") => pro(protools::format(argv2(&args), argv3(&args), args.get(4).map(|s| s.as_str()).unwrap_or(""))),
        Some("partlist") => pro(protools::part_list(argv2(&args))),
        Some("partdel") => pro(protools::part_delete(argv2(&args), args.get(3).and_then(|s| s.parse().ok()).unwrap_or(0))),
        Some("partadd") => pro(protools::part_create(argv2(&args), args.get(3).map(|s| s.as_str()).unwrap_or(""))),
        Some("grubfix") => pro(protools::grub_repair(argv2(&args))),
        Some("chroot-run") => pro(protools::chroot_run(argv2(&args), &args.get(3..).unwrap_or(&[]).join(" "))),
        Some("winboot") => pro(protools::win_boot_fix(argv2(&args))),
        Some("browse") => pro(protools::browse_ls(argv2(&args), args.get(3).map(|s| s.as_str()).unwrap_or("/"))),
        Some("smarttest") => pro(protools::smart_selftest(argv2(&args))),
        // ───── Batch 2: recovery + diagnostika + shifr/LVM/RAID/EFI ─────
        Some("recover-deleted") => pro(protools::recover_deleted(argv2(&args), args.get(3).map(|s| s.as_str()).unwrap_or("/mnt/out"))),
        Some("recover-partition") => pro(protools::recover_partition(argv2(&args))),
        Some("rescue-clone") => pro(protools::rescue_clone(argv2(&args), argv3(&args))),
        Some("sensors") => pro(protools::sensors()),
        Some("benchmark") => pro(protools::benchmark(argv2(&args))),
        Some("hwreport") => pro(protools::hw_report()),
        Some("nvme-health") => pro(protools::nvme_health(argv2(&args))),
        Some("luks-open") => {
            // parol: 4-argument yoki stdin
            let pass = args.get(4).cloned().unwrap_or_else(|| {
                let mut s = String::new(); let _ = std::io::stdin().read_line(&mut s); s.trim_end().to_string()
            });
            pro(protools::luks_open(argv2(&args), argv3(&args), &pass));
        }
        Some("lvm-scan") => pro(protools::lvm_raid_scan()),
        Some("efi-list") => pro(protools::efi_list()),
        Some("copy-rsync") => pro(protools::copy_out_rsync(argv2(&args), argv3(&args), args.get(4).map(|s| s.as_str()).unwrap_or("/mnt/out"))),
        // ───── To'lqin 1: qo'shimcha disk/boot/data (CLI) ─────
        Some("mount") => pro(protools::mount_part(argv2(&args), args.get(3).map(|s| s.as_str()) == Some("rw"))),
        Some("unmount") => pro(protools::unmount_part(argv2(&args))),
        Some("du") => pro(protools::disk_usage(argv2(&args))),
        Some("img-restore") => pro(protools::image_restore(argv2(&args), argv3(&args))),
        Some("part-resize") => pro(protools::part_resize(argv2(&args), args.get(3).and_then(|s| s.parse().ok()).unwrap_or(0), args.get(4).map(|s| s.as_str()).unwrap_or(""))),
        Some("initramfs") => pro(protools::initramfs_rebuild(argv2(&args))),
        Some("fstab") => pro(protools::fstab_check(argv2(&args))),
        Some("efi-del") => pro(protools::efi_delete(argv2(&args))),
        Some("binwalk") => pro(protools::binwalk_scan(argv2(&args))),
        Some("recycle") => pro(protools::recycle_list(argv2(&args))),
        // ───── To'lqin 2: kengaytirilgan kirish / credential audit (CLI) ─────
        Some("win-enable") => pro(winreset::enable_unlock(argv2(&args), argv3(&args), &[], args.get(4).map(|s| s.as_str()).unwrap_or(""))),
        Some("win-builtin") => pro(winreset::enable_builtin_admin(argv2(&args), argv3(&args), &[])),
        Some("win-hashes") => pro(winreset::windows_hashes(argv2(&args), argv3(&args), &[])),
        Some("lin-hashes") => pro(secrets::linux_hashes(argv2(&args))),
        Some("find-secrets") => pro(secrets::find_secrets(argv2(&args))),
        // ───── To'lqin 3: форензика (CLI) ─────
        Some("hash") => pro(forensics::hash_file(argv2(&args))),
        Some("fstrings") => pro(forensics::strings_of(argv2(&args))),
        Some("hexview") => pro(forensics::hexview(argv2(&args))),
        Some("timeline") => pro(forensics::timeline(argv2(&args))),
        Some("linlogs") => pro(forensics::linux_logs(argv2(&args))),
        Some("winevt") => pro(forensics::windows_events(argv2(&args))),
        Some("autoruns") => pro(forensics::autoruns(argv2(&args))),
        Some("history") => pro(forensics::history(argv2(&args))),
        Some("winreg") => pro(forensics::registry_view(argv2(&args))),
        // ───── To'lqin 4: аудит (CLI) ─────
        Some("clamscan") => pro(audit::clamscan(argv2(&args))),
        Some("yara") => pro(audit::yara_scan(argv2(&args), argv3(&args))),
        Some("rootkit") => pro(audit::rootkit_check(argv2(&args))),
        Some("suid") => pro(audit::suid_audit(argv2(&args))),
        Some("integrity") => pro(audit::integrity(argv2(&args))),
        Some("john") => pro(audit::john_crack(argv2(&args))),
        // ───── To'lqin 5: утилиты (CLI) ─────
        Some("extract") => pro(util::extract(argv2(&args))),
        Some("compress") => pro(util::compress(argv2(&args), argv3(&args))),
        Some("encrypt") => pro(util::gpg_encrypt(argv2(&args), argv3(&args))),
        Some("decrypt") => pro(util::gpg_decrypt(argv2(&args), argv3(&args))),
        Some("encode") => pro(util::encode(&args.get(2..).unwrap_or(&[]).join(" "))),
        Some("decode") => pro(util::decode(argv2(&args))),
        Some("genpass") => pro(util::genpass(args.get(2).and_then(|s| s.parse().ok()).unwrap_or(20))),
        Some("full-report") => { println!("{}", util::full_report()); }
        Some("sysinfo") => sysinfo::report(),
        Some("disk") => disk::report(),
        Some("net") => net::report(),
        Some("protect") => {
            let scan = detect::scan().unwrap_or(detect::Scan { partitions: vec![] });
            protect::report(&scan);
        }
        // Bo'limni image'ga zaxiralash:  rescuekit backup /dev/sdc /mnt/out
        Some("backup") => {
            let dev = args.get(2).map(|s| s.as_str()).unwrap_or("");
            let dest = args.get(3).map(|s| s.as_str()).unwrap_or("");
            match backup::backup_to_image(dev, std::path::Path::new(dest)) {
                Ok(m) => println!("OK: {m}"),
                Err(e) => { eprintln!("ОШИБКА: {e}"); std::process::exit(1); }
            }
        }
        // Foydalanuvchilar ro'yxati:  rescuekit users /dev/sdb1 ext4
        Some("users") => {
            let dev = args.get(2).map(|s| s.as_str()).unwrap_or("");
            let fs = args.get(3).map(|s| s.as_str()).unwrap_or("ext4");
            for u in reset::users_on(dev, fs, &[]) {
                println!("{}:{}:{}", u.name, u.uid, u.shell);
            }
        }
        // Avtomatik topilgan fleshkalar (proводник «куда сохранить» ro'yxati):
        //   rescuekit fsdetect
        Some("fsdetect") => {
            let t = browse::detect_flash_targets();
            println!("FSDETECT count={}", t.len());
            for x in &t {
                println!("{}\t{}\t{}\t{}\tremovable={}\tmount={}",
                    x.dev, if x.label.is_empty() {"-"} else {&x.label}, x.fstype, x.size, x.removable,
                    if x.mountpoint.is_empty() {"-"} else {&x.mountpoint});
            }
        }
        // Проводник orqali nusxa (interfeyssiz, VM test uchun):
        //   rescuekit fscopy <manba_dev> <nishon_dev> <rel1> [rel2 ...]
        Some("fscopy") => {
            let src = args.get(2).map(|s| s.as_str()).unwrap_or("");
            let dst = args.get(3).map(|s| s.as_str()).unwrap_or("");
            let rels: Vec<String> = args.iter().skip(4).cloned().collect();
            if src.is_empty() || dst.is_empty() || rels.is_empty() {
                eprintln!("использование: rescuekit fscopy <src_dev> <dst_dev> <путь...>");
                std::process::exit(2);
            }
            let (mp, root) = match browse::open(src) {
                Ok(v) => v, Err(e) => { eprintln!("ОШИБКА open: {e}"); std::process::exit(1); }
            };
            let dest = match browse::mount_dev(dst, "RESCUED") {
                Ok(d) => d, Err(e) => { browse::close(&mp); eprintln!("ОШИБКА mount: {e}"); std::process::exit(1); }
            };
            match browse::copy_marked(&root, &rels, &dest) {
                Ok((f, b)) => println!("FSCOPY_OK files={f} bytes={b} dest={}", dest.display()),
                Err(e) => { eprintln!("ОШИБКА copy: {e}"); std::process::exit(1); }
            }
            browse::close(&mp);
        }
        _ => std::process::exit(tui::run()),
    }
}

/// Bir martalik skan hisoboti
fn scan_report() {
    println!("\n   RescueKit — сканер системы\n");
    let scan = match detect::scan() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("   Ошибка сканирования: {e}");
            std::process::exit(1);
        }
    };
    if scan.partitions.is_empty() {
        println!("  Разделы не найдены.");
        return;
    }
    for p in &scan.partitions {
        let (icon, label) = menu::describe(&p.os);
        println!("  {icon}  {:<12} {:>10}  {}", p.path, p.size, label);
        if let Some(fs) = &p.fstype {
            println!("       fs: {fs}{}", p.label.as_deref().map(|l| format!("  label: {l}")).unwrap_or_default());
        }
    }
    println!();
    if scan.is_dual_boot() {
        println!("   Обнаружен DUAL-BOOT: Windows и Linux на одном диске.");
    }
    let os_count = scan.partitions.iter()
        .filter(|p| matches!(p.os, OsKind::Windows{..} | OsKind::Linux{..}))
        .count();
    println!("  Всего найдено ОС: {os_count}.\n");
}

/// Professional vosita natijasini chop etadi (CLI/test uchun)
fn pro(r: Result<String, String>) {
    match r {
        Ok(m) => { println!("OK: {m}"); rklog::line(&format!("CLI OK: {}", m.lines().next().unwrap_or(""))); }
        Err(e) => { eprintln!("ОШИБКА: {e}"); rklog::line(&format!("CLI ОШИБКА: {}", e.lines().next().unwrap_or(""))); std::process::exit(1); }
    }
}
fn argv2(a: &[String]) -> &str { a.get(2).map(|s| s.as_str()).unwrap_or("") }
fn argv3(a: &[String]) -> &str { a.get(3).map(|s| s.as_str()).unwrap_or("") }

fn is_root() -> bool {
    unsafe { libc_geteuid() == 0 }
}

unsafe extern "C" {
    #[link_name = "geteuid"]
    fn libc_geteuid() -> u32;
}
