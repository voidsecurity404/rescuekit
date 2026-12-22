//! Tarmoq — interfeyslar/IP ko'rsatish, DHCP yoqish, internet tekshirish.

use std::process::Command;

/// `ip -o -4 addr` chiqishidan (interfeys, IP) juftliklarini ajratadi
pub fn parse_addrs(out: &str) -> Vec<(String, String)> {
    let mut v = Vec::new();
    for line in out.lines() {
        // format: "2: eth0    inet 10.0.2.15/24 ..."
        let f: Vec<&str> = line.split_whitespace().collect();
        if let Some(pos) = f.iter().position(|&x| x == "inet") {
            if let (Some(iface), Some(ip)) = (f.get(1), f.get(pos + 1)) {
                let ip = ip.split('/').next().unwrap_or(ip);
                if *iface != "lo" {
                    v.push((iface.to_string(), ip.to_string()));
                }
            }
        }
    }
    v
}

fn addrs() -> Vec<(String, String)> {
    Command::new("ip").args(["-o", "-4", "addr"]).output()
        .map(|o| parse_addrs(&String::from_utf8_lossy(&o.stdout)))
        .unwrap_or_default()
}

/// ПАССИВНЫЙ просмотр сети: ничего не поднимает, не шлёт DHCP и не пингует
/// (для оффлайн-форензики — не раскрывать себя в сети).
pub fn text() -> String {
    use std::fmt::Write;
    let mut o = String::new();

    let _ = writeln!(o, "Интерфейсы:");
    if let Ok(out) = Command::new("ip").args(["-o", "link"]).output() {
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            if let Some(iface) = line.split(':').nth(1).map(|s| s.trim()) {
                if iface == "lo" || iface.is_empty() { continue; }
                let state = if line.contains("state UP") { "UP" }
                    else if line.contains("state DOWN") { "DOWN" } else { "?" };
                let _ = writeln!(o, "  {iface:<12} {state}");
            }
        }
    }

    let a = addrs();
    let _ = writeln!(o, "\nIP-адреса:");
    if a.is_empty() {
        let _ = writeln!(o, "  (нет — это нормально для оффлайн-режима)");
    } else {
        for (iface, ip) in &a { let _ = writeln!(o, "  {iface:<12} {ip}"); }
    }

    if let Ok(out) = Command::new("ip").args(["route"]).output() {
        let s = String::from_utf8_lossy(&out.stdout);
        if !s.trim().is_empty() { let _ = writeln!(o, "\nМаршруты:\n{}", s.trim()); }
    }
    if let Ok(dns) = std::fs::read_to_string("/etc/resolv.conf") {
        let ns: Vec<&str> = dns.lines().filter(|l| l.trim_start().starts_with("nameserver")).collect();
        if !ns.is_empty() { let _ = writeln!(o, "\nDNS:\n  {}", ns.join("\n  ")); }
    }
    let _ = writeln!(o, "\n(пассивный просмотр — сеть не поднимается, DHCP/пинг не выполняются)");
    o
}

pub fn report() {
    println!("\n    СЕТЬ\n");
    for line in text().lines() { println!("  {line}"); }
    println!();
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn addr_parse() {
        let s = "1: lo    inet 127.0.0.1/8 scope host lo\n2: eth0    inet 10.0.2.15/24 brd 10.0.2.255 scope global eth0\n";
        let a = parse_addrs(s);
        assert_eq!(a, vec![("eth0".to_string(), "10.0.2.15".to_string())]); // lo chiqarildi
    }
}
