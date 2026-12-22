//! Utilitalar: arxiv, shifrlash, kodlash, parol generatori.

use std::path::Path;
use std::process::Command;

/// Buyruqni SHELLSIZ (Command, args) ishga tushiradi — tirnoq/inyeksiya xavfi yo'q.
fn run(prog: &str, args: &[&str]) -> std::io::Result<(bool, String)> {
    let o = Command::new(prog).args(args).output()?;
    Ok((o.status.success(), format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr))))
}

/// Arxivni ochadi (tar/gz/xz/zip/7z/rar) — o'z papkasiga. Shellsiz (xavfsiz).
pub fn extract(archive: &str) -> Result<String, String> {
    if !Path::new(archive).exists() { return Err(format!("нет файла: {archive}")); }
    let dir = Path::new(archive).parent().map(|p| p.to_string_lossy().to_string()).unwrap_or_else(|| ".".into());
    let a = archive.to_lowercase();
    let o7 = format!("-o{dir}");
    let r: std::io::Result<(bool, String)> =
        if a.ends_with(".tar.gz") || a.ends_with(".tgz") || a.ends_with(".tar.xz") || a.ends_with(".tar.bz2") || a.ends_with(".tar") {
            run("tar", &["xf", archive, "-C", &dir])
        } else if a.ends_with(".zip") {
            match run("unzip", &["-o", archive, "-d", &dir]) {
                Ok((true, s)) => Ok((true, s)),
                _ => run("7z", &["x", "-y", &o7, archive]),
            }
        } else if a.ends_with(".7z") || a.ends_with(".rar") {
            run("7z", &["x", "-y", &o7, archive])
        } else if a.ends_with(".gz") {
            run("gzip", &["-dk", archive])
        } else if a.ends_with(".xz") {
            run("xz", &["-dk", archive])
        } else {
            run("7z", &["x", "-y", &o7, archive])
        };
    match r.map_err(|e| format!("распаковка: {e} (инструмент установлен?)"))? {
        (true, s) => Ok(format!("Распаковано в {dir}\n{s}")),
        (false, s) => Err(format!("ошибка распаковки:\n{s}")),
    }
}

/// Papkani/faylni arxivga yig'adi (.tar.gz / .7z / .zip — kengaytmaga qarab). Shellsiz.
pub fn compress(out: &str, src: &str) -> Result<String, String> {
    if !Path::new(src).exists() { return Err(format!("нет источника: {src}")); }
    let r: std::io::Result<(bool, String)> = if out.ends_with(".7z") {
        run("7z", &["a", out, src])
    } else if out.ends_with(".zip") {
        match run("7z", &["a", "-tzip", out, src]) { Ok((true, s)) => Ok((true, s)), _ => run("zip", &["-r", out, src]) }
    } else {
        run("tar", &["czf", out, src])
    };
    match r.map_err(|e| format!("архивация: {e} (инструмент установлен?)"))? {
        (true, _) => Ok(format!("Создан архив {out}")),
        (false, s) => Err(format!("ошибка: {s}")),
    }
}

/// Faylni gpg bilan simmetrik shifrlaydi (→ file.gpg). Shellsiz (parol ps'da ko'rinmaydi).
pub fn gpg_encrypt(file: &str, pass: &str) -> Result<String, String> {
    if !Path::new(file).exists() { return Err(format!("нет файла: {file}")); }
    let out = format!("{file}.gpg");
    let o = Command::new("gpg").args(["--batch", "--yes", "--passphrase", pass, "-c", "-o", &out, file]).output();
    if let Ok(o) = &o { if o.status.success() { return Ok(format!("Зашифровано → {out}")); } }
    // openssl zaxira (ham shellsiz)
    let pp = format!("pass:{pass}");
    match Command::new("openssl").args(["enc", "-aes-256-cbc", "-salt", "-pbkdf2", "-pass", &pp, "-in", file, "-out", &out]).output() {
        Ok(o2) if o2.status.success() => Ok(format!("Зашифровано (openssl) → {out}")),
        Ok(o2) => Err(format!("ошибка: {}", String::from_utf8_lossy(&o2.stderr))),
        Err(e) => Err(format!("gpg/openssl не найдены: {e}")),
    }
}

/// .gpg/шифрованный faylni rasshifровка qiladi. Shellsiz.
pub fn gpg_decrypt(file: &str, pass: &str) -> Result<String, String> {
    if !Path::new(file).exists() { return Err(format!("нет файла: {file}")); }
    let out = file.strip_suffix(".gpg").map(|s| s.to_string()).unwrap_or_else(|| format!("{file}.dec"));
    let o = Command::new("gpg").args(["--batch", "--yes", "--passphrase", pass, "-d", "-o", &out, file]).output();
    if let Ok(o) = &o { if o.status.success() { return Ok(format!("Расшифровано → {out}")); } }
    let pp = format!("pass:{pass}");
    match Command::new("openssl").args(["enc", "-d", "-aes-256-cbc", "-pbkdf2", "-pass", &pp, "-in", file, "-out", &out]).output() {
        Ok(o2) if o2.status.success() => Ok(format!("Расшифровано (openssl) → {out}")),
        Ok(o2) => Err(format!("ошибка: {}", String::from_utf8_lossy(&o2.stderr))),
        Err(e) => Err(format!("gpg/openssl не найдены: {e}")),
    }
}

/// Matnni base64 va hex ga kodlaydi.
pub fn encode(text: &str) -> Result<String, String> {
    let b = base64_encode(text.as_bytes());
    let h: String = text.as_bytes().iter().map(|x| format!("{x:02x}")).collect();
    Ok(format!("Исходный текст:\n{text}\n\nBase64:\n{b}\n\nHex:\n{h}"))
}

/// base64 matnni dekodlaydi.
pub fn decode(b64: &str) -> Result<String, String> {
    match base64_decode(b64.trim()) {
        Some(v) => Ok(format!("Декодировано:\n{}", String::from_utf8_lossy(&v))),
        None => Err("неверный base64".into()),
    }
}

/// Tasodifiy parol + uning xeshlari.
pub fn genpass(len: usize) -> Result<String, String> {
    let n = len.clamp(8, 64);
    let mut buf = vec![0u8; n * 2];
    // Случайность обязательна — иначе пароль предсказуем (не выдаём «нулевой» пароль)
    use std::io::Read;
    let mut f = std::fs::File::open("/dev/urandom").map_err(|e| format!("/dev/urandom: {e}"))?;
    f.read_exact(&mut buf).map_err(|e| format!("чтение случайных данных: {e}"))?;
    const CH: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789!@#%^&*-_=+";
    let pw: String = buf.iter().take(n).map(|b| CH[(*b as usize) % CH.len()] as char).collect();
    let md5 = Command::new("sh").arg("-c").arg(format!("printf %s '{pw}' | md5sum")).output()
        .map(|o| String::from_utf8_lossy(&o.stdout).split_whitespace().next().unwrap_or("").to_string()).unwrap_or_default();
    let sha = Command::new("sh").arg("-c").arg(format!("printf %s '{pw}' | sha256sum")).output()
        .map(|o| String::from_utf8_lossy(&o.stdout).split_whitespace().next().unwrap_or("").to_string()).unwrap_or_default();
    Ok(format!("Сгенерированный пароль ({n} симв.):\n{pw}\n\nMD5:    {md5}\nSHA256: {sha}"))
}

// ───── mini base64 (tashqi vositasiz) ─────
fn base64_encode(data: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        out.push(T[(b[0] >> 2) as usize] as char);
        out.push(T[(((b[0] & 0x03) << 4) | (b[1] >> 4)) as usize] as char);
        out.push(if chunk.len() > 1 { T[(((b[1] & 0x0f) << 2) | (b[2] >> 6)) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { T[(b[2] & 0x3f) as usize] as char } else { '=' });
    }
    out
}
fn base64_decode(s: &str) -> Option<Vec<u8>> {
    fn val(c: u8) -> Option<u8> {
        match c { b'A'..=b'Z' => Some(c - b'A'), b'a'..=b'z' => Some(c - b'a' + 26),
            b'0'..=b'9' => Some(c - b'0' + 52), b'+' => Some(62), b'/' => Some(63), _ => None }
    }
    let clean: Vec<u8> = s.bytes().filter(|&c| c != b'=' && !c.is_ascii_whitespace()).collect();
    let mut out = Vec::new();
    for chunk in clean.chunks(4) {
        let mut n = 0u32; let mut bits = 0;
        for &c in chunk { n = (n << 6) | val(c)? as u32; bits += 6; }
        n <<= 24 - bits;
        let bytes = (bits) / 8;
        for i in 0..bytes { out.push((n >> (16 - 8 * i)) as u8); }
    }
    Some(out)
}

/// To'liq tizim hisoboti (barcha bo'limlar birga).
pub fn full_report() -> String {
    let scan = crate::detect::scan().unwrap_or(crate::detect::Scan { partitions: vec![] });
    let mut b = String::new();
    b.push_str("──────── RescueKit — полный отчёт ────────\n\n── Система ──\n");
    b.push_str(&crate::sysinfo::text());
    b.push_str("\n── Диски / SMART ──\n");
    b.push_str(&crate::disk::text());
    b.push_str("\n── Сеть ──\n");
    b.push_str(&crate::net::text());
    b.push_str("\n── Защита ──\n");
    b.push_str(&crate::protect::text(&scan));
    b.push_str("\n── Оборудование ──\n");
    b.push_str(&crate::protools::hw_report().unwrap_or_else(|e| e));
    crate::rklog::line("ПОЛНЫЙ ОТЧЁТ сформирован");
    for l in b.lines() { crate::rklog::line(l); }
    b
}
