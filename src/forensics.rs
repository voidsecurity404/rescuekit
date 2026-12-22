//! Форензика / IR (ruxsat etilgan mashinalarda, READ-ONLY):
//! хеши, строки, hex, таймлиния, журналы, автозапуск, история, реестр.

use std::path::{Path, PathBuf};
use std::process::Command;

fn ro_mount(dev: &str, tag: &str) -> Result<(PathBuf, PathBuf), String> {
    let name = dev.rsplit('/').next().unwrap_or("p");
    let target = PathBuf::from(format!("/mnt/rk-{tag}-{name}"));
    std::fs::create_dir_all(&target).ok();
    let fs = crate::protools::fstype_of(dev);
    let fs_opt = if fs == "ntfs" { "ntfs3" } else if fs.is_empty() { "auto" } else { &fs };
    let mut ok = false;
    for a in [vec!["-o", "ro", "-t", fs_opt], vec!["-o", "ro"]] {
        if Command::new("mount").args(&a).arg(dev).arg(&target).status().map(|s| s.success()).unwrap_or(false) { ok = true; break; }
    }
    if !ok && fs == "ntfs" { ok = Command::new("mount.ntfs-3g").args(["-o", "ro"]).arg(dev).arg(&target).status().map(|s| s.success()).unwrap_or(false); }
    if !ok { return Err(format!("не удалось смонтировать {dev}")); }
    let root = crate::reset::find_linux_root(&target).unwrap_or_else(|| target.clone());
    Ok((target, root))
}
fn umount(mp: &Path) { let _ = Command::new("umount").arg(mp).output(); let _ = std::fs::remove_dir(mp); }

fn tail(c: &str, n: usize) -> String {
    let v: Vec<&str> = c.lines().collect();
    let start = v.len().saturating_sub(n);
    v[start..].join("\n")
}
fn head_lines(c: &str, n: usize) -> String {
    c.lines().take(n).collect::<Vec<_>>().join("\n")
}

// ───────── Файловые (путь задаёт пользователь) ─────────
pub fn hash_file(path: &str) -> Result<String, String> {
    let md = std::fs::metadata(path).map_err(|_| format!("нет файла: {path}"))?;
    if md.is_dir() {
        let o = Command::new("find").args([path, "-type", "f", "-exec", "sha256sum", "{}", "+"])
            .output().map_err(|e| format!("find: {e}"))?;
        Ok(format!("SHA-256 файлов в {path}:\n{}", head_lines(&String::from_utf8_lossy(&o.stdout), 500)))
    } else {
        let mut s = String::new();
        for (algo, prog) in [("MD5", "md5sum"), ("SHA1", "sha1sum"), ("SHA256", "sha256sum")] {
            if let Ok(o) = Command::new(prog).arg(path).output() {
                if o.status.success() { s.push_str(&format!("{algo:<7}: {}\n", String::from_utf8_lossy(&o.stdout).split_whitespace().next().unwrap_or(""))); }
            }
        }
        if s.is_empty() { Err("нет md5sum/sha256sum".into()) } else { Ok(format!("Хеши {path}:\n{s}")) }
    }
}

pub fn strings_of(path: &str) -> Result<String, String> {
    if !Path::new(path).exists() { return Err(format!("нет файла: {path}")); }
    let o = Command::new("strings").arg(path).output().map_err(|e| format!("strings: {e} (установлен?)"))?;
    let s = head_lines(&String::from_utf8_lossy(&o.stdout), 3000);
    if s.is_empty() { Ok("(нет печатаемых строк)".into()) } else { Ok(s) }
}

pub fn hexview(path: &str) -> Result<String, String> {
    if !Path::new(path).exists() { return Err(format!("нет файла: {path}")); }
    // hexdump (util-linux) ni, bo'lmasa xxd ni — shellsiz
    let raw = match Command::new("hexdump").args(["-C", path]).output() {
        Ok(o) if o.status.success() && !o.stdout.is_empty() => String::from_utf8_lossy(&o.stdout).into_owned(),
        _ => match Command::new("xxd").arg(path).output() {
            Ok(o) => String::from_utf8_lossy(&o.stdout).into_owned(),
            Err(e) => return Err(format!("hexdump/xxd: {e}")),
        },
    };
    Ok(head_lines(&raw, 800))
}

// ───────── Разделовые (mount ro) ─────────
pub fn timeline(dev: &str) -> Result<String, String> {
    let (mp, root) = ro_mount(dev, "tl")?;
    let o = Command::new("sh").arg("-c")
        .arg(format!("find '{}' -xdev -type f -printf '%TY-%Tm-%Td %TH:%TM  %p\\n' 2>/dev/null | sort -r | head -500", root.display()))
        .output();
    umount(&mp);
    match o {
        Ok(o) => { let s = String::from_utf8_lossy(&o.stdout).into_owned();
            if s.is_empty() { Err("пусто (нужен root / sleuthkit?)".into()) } else { Ok(format!("Таймлиния (последние изменённые, до 500):\n{s}")) } }
        Err(e) => Err(format!("find: {e}")),
    }
}

pub fn linux_logs(dev: &str) -> Result<String, String> {
    let (mp, root) = ro_mount(dev, "log")?;
    let mut out = String::new();
    for name in ["auth.log", "secure", "syslog", "messages", "pacman.log", "dpkg.log", "boot.log"] {
        let p = root.join("var/log").join(name);
        if p.exists() { let c = std::fs::read_to_string(&p).unwrap_or_default();
            out.push_str(&format!("── /var/log/{name} (последние 60) ──\n{}\n\n", tail(&c, 60))); }
    }
    let jd = root.join("var/log/journal");
    if jd.is_dir() { out.push_str("── systemd journal (бинарный; journalctl --directory) ──\n");
        for e in std::fs::read_dir(&jd).into_iter().flatten().flatten() { out.push_str(&format!("  {}\n", e.path().display())); } }
    umount(&mp);
    if out.is_empty() { Err("логи не найдены (это Linux? нужен root?)".into()) } else { Ok(out) }
}

pub fn windows_events(dev: &str) -> Result<String, String> {
    let (mp, root) = ro_mount(dev, "evt")?;
    let mut out = String::from("Журналы событий Windows (.evtx/.evt — скопируйте для анализа):\n");
    let mut found = false;
    for dir in ["Windows/System32/winevt/Logs", "WINDOWS/System32/winevt/Logs", "WINDOWS/system32/config"] {
        let d = root.join(dir);
        if let Ok(rd) = std::fs::read_dir(&d) {
            for e in rd.flatten() { let n = e.file_name().to_string_lossy().to_string();
                if n.ends_with(".evtx") || n.ends_with(".evt") || n.ends_with(".Evt") {
                    found = true; let sz = e.metadata().map(|m| m.len()).unwrap_or(0);
                    out.push_str(&format!("  {n}  ({})\n", crate::recover::human(sz))); } }
        }
    }
    umount(&mp);
    if found { Ok(out) } else { Err("журналы событий не найдены (это Windows?)".into()) }
}

/// Запускает hivexsh: `cd <node>` + команду (lsval — значения, ls — подключи).
fn hivex_run(hive: &Path, key: &str, cmd: &str) -> Result<String, String> {
    use std::io::Write;
    use std::process::Stdio;
    let node = key.replace('/', "\\");
    let mut ch = Command::new("hivexsh").arg(hive)
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null())
        .spawn().map_err(|e| format!("hivexsh: {e} (установлен?)"))?;
    if let Some(mut si) = ch.stdin.take() {
        let _ = writeln!(si, "cd {node}");
        let _ = writeln!(si, "{cmd}");
        let _ = writeln!(si, "quit");
    }
    let o = ch.wait_with_output().map_err(|e| e.to_string())?;
    let s = String::from_utf8_lossy(&o.stdout).into_owned();
    if s.trim().is_empty() { Err("пусто".into()) } else { Ok(s) }
}
/// Значения узла реестра (lsval).
fn reglookup_key(hive: &Path, key: &str) -> Result<String, String> { hivex_run(hive, key, "lsval") }
/// Подключи узла реестра (ls).
fn reglookup_subkeys(hive: &Path, key: &str) -> Result<String, String> { hivex_run(hive, key, "ls") }

fn ls_dir(root: &Path, rel: &str, out: &mut String) {
    let d = root.join(rel);
    if d.is_dir() {
        out.push_str(&format!("[{rel}]\n"));
        for e in std::fs::read_dir(&d).into_iter().flatten().flatten() { out.push_str(&format!("  {}\n", e.file_name().to_string_lossy())); }
    }
}

pub fn autoruns(dev: &str) -> Result<String, String> {
    let (mp, root) = ro_mount(dev, "auto")?;
    let mut out = String::new();
    let is_linux = root.join("etc/os-release").exists() || root.join("etc/shadow").exists();
    if is_linux {
        out.push_str("── Linux: автозапуск/персистентность ──\n");
        for p in ["etc/crontab", "etc/rc.local"] {
            let f = root.join(p);
            if f.exists() { out.push_str(&format!("[{p}]\n{}\n", std::fs::read_to_string(&f).unwrap_or_default())); }
        }
        for d in ["etc/cron.d", "etc/cron.daily", "etc/cron.hourly", "var/spool/cron", "var/spool/cron/crontabs",
                  "etc/profile.d", "etc/systemd/system/multi-user.target.wants", "etc/systemd/system/default.target.wants"] {
            ls_dir(&root, d, &mut out);
        }
    } else {
        out.push_str("── Windows: автозапуск/персистентность ──\n");
        ls_dir(&root, "ProgramData/Microsoft/Windows/Start Menu/Programs/StartUp", &mut out);
        if let Ok(users) = std::fs::read_dir(root.join("Users")) {
            for u in users.flatten() {
                let su = u.path().join("AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup");
                if su.is_dir() { out.push_str(&format!("[{}/Startup]\n", u.file_name().to_string_lossy()));
                    for e in std::fs::read_dir(&su).into_iter().flatten().flatten() { out.push_str(&format!("  {}\n", e.file_name().to_string_lossy())); } }
            }
        }
        ls_dir(&root, "Windows/System32/Tasks", &mut out);
        let sw = root.join("Windows/System32/config/SOFTWARE");
        if sw.exists() {
            for (lbl, key) in [("Run", "/Microsoft/Windows/CurrentVersion/Run"), ("RunOnce", "/Microsoft/Windows/CurrentVersion/RunOnce")] {
                if let Ok(r) = reglookup_key(&sw, key) { out.push_str(&format!("[Реестр {lbl}]\n{}\n", tail(&r, 40))); }
            }
        }
    }
    umount(&mp);
    if out.trim().is_empty() { Err("автозапуск не найден".into()) } else { Ok(out) }
}

pub fn history(dev: &str) -> Result<String, String> {
    let (mp, root) = ro_mount(dev, "hist")?;
    let mut out = String::new();
    for base in ["root", "home"] {
        let hb = root.join(base);
        let dirs: Vec<PathBuf> = if base == "root" { vec![hb.clone()] }
            else { std::fs::read_dir(&hb).map(|rd| rd.flatten().map(|e| e.path()).collect()).unwrap_or_default() };
        for d in dirs {
            for hf in [".bash_history", ".zsh_history", ".history", ".python_history"] {
                let f = d.join(hf);
                if f.exists() { let c = std::fs::read_to_string(&f).unwrap_or_default();
                    out.push_str(&format!("── {}/{hf} ──\n{}\n\n", d.file_name().map(|x| x.to_string_lossy().to_string()).unwrap_or_default(), tail(&c, 40))); }
            }
        }
    }
    let sys = root.join("Windows/System32/config/SYSTEM");
    if sys.exists() {
        if let Ok(r) = reglookup_subkeys(&sys, "/ControlSet001/Enum/USBSTOR") {
            out.push_str(&format!("── USB-история (USBSTOR, подключённые устройства) ──\n{}\n", tail(&r, 80)));
        }
    }
    umount(&mp);
    if out.trim().is_empty() { Err("история не найдена".into()) } else { Ok(out) }
}

pub fn registry_view(dev: &str) -> Result<String, String> {
    let (mp, root) = ro_mount(dev, "reg")?;
    let mut out = String::new();
    let sw = root.join("Windows/System32/config/SOFTWARE");
    if sw.exists() {
        for (lbl, key) in [("Версия Windows", "/Microsoft/Windows NT/CurrentVersion"),
                           ("Run", "/Microsoft/Windows/CurrentVersion/Run")] {
            if let Ok(r) = reglookup_key(&sw, key) { out.push_str(&format!("── {lbl} ──\n{}\n", tail(&r, 40))); }
        }
        if let Ok(r) = reglookup_subkeys(&sw, "/Microsoft/Windows/CurrentVersion/Uninstall") {
            out.push_str(&format!("── Установленные программы (Uninstall) ──\n{}\n", tail(&r, 60)));
        }
    }
    umount(&mp);
    if out.trim().is_empty() { Err("реестр не прочитан (нет reglookup или не Windows)".into()) } else { Ok(out) }
}
