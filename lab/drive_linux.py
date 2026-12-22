#!/usr/bin/env python3
"""Alpine VM'ni serial konsol orqali boshqarib, RescueKit Linux reset'ini test qiladi."""
import socket, sys, time, re

SOCK = "/tmp/claude-1000/-home-sar1k/6e355fdb-c180-40d3-9666-aefa66af8dc6/scratchpad/rk-linux.sock"
LOG = []

def connect(retries=60):
    for _ in range(retries):
        try:
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.connect(SOCK)
            s.setblocking(False)
            return s
        except OSError:
            time.sleep(1)
    print("socket ulanmadi"); sys.exit(1)

def expect(s, pattern, timeout=120):
    """pattern (regex) chiqguncha o'qiydi."""
    buf = ""
    end = time.time() + timeout
    rx = re.compile(pattern)
    while time.time() < end:
        try:
            data = s.recv(4096)
            if data:
                txt = data.decode("utf-8", "replace")
                buf += txt
                sys.stdout.write(txt); sys.stdout.flush()
                LOG.append(txt)
                if rx.search(buf):
                    return buf
        except BlockingIOError:
            time.sleep(0.2)
        except OSError:
            time.sleep(0.5)
    print(f"\n[!] TIMEOUT kutilgan: {pattern!r}\n")
    return None

def send(s, line):
    s.sendall((line + "\n").encode())
    time.sleep(0.3)

def run(s, cmd, timeout=60, marker=None):
    """Buyruqni yuborib, '### DONE ###' markerigacha kutadi."""
    m = marker or "RK_DONE_%d" % int(time.time()*1000)
    send(s, f"{cmd}; echo {m}:$?")
    return expect(s, m + r":\d+", timeout)

def main():
    s = connect()
    # Enter bosib prompt chaqiramiz
    send(s, "")
    # Login (Alpine live: root, parolsiz)
    out = expect(s, r"login:", timeout=180)
    if out:
        send(s, "root")
    # Shell prompt
    expect(s, r"[#\$] ?$|localhost:~#|:~#", timeout=60)
    send(s, "")
    expect(s, r"#", timeout=20)

    # 0) Diagnostika: qurilmalar va modullar
    run(s, "cat /proc/partitions", timeout=15)
    # 1) Tarmoq (NAT) — binarni host'dan olish uchun
    run(s, "ip link set eth0 up; udhcpc -i eth0 -q -n", timeout=40)
    # 2) apk repolarini sozlab, ext4 vositasini o'rnatamiz
    run(s, "echo 'https://dl-cdn.alpinelinux.org/alpine/v3.21/main' > /etc/apk/repositories", timeout=15)
    run(s, "apk update 2>&1 | tail -1", timeout=90)
    run(s, "apk add e2fsprogs 2>&1 | tail -2; which mkfs.ext4", timeout=120)
    run(s, "modprobe ext4 2>&1; modprobe jbd2 2>&1; echo modloaded", timeout=20)
    # 3) Qurbon diskni (/dev/sda) ext4 qilib, soxta Linux yasaymiz
    run(s, "mkfs.ext4 -F -q /dev/sda && echo MKFS_OK", timeout=60)
    run(s, "mkdir -p /mnt/v && mount -t ext4 /dev/sda /mnt/v && mkdir -p /mnt/v/etc && echo MOUNT_OK", timeout=20)
    run(s, "printf 'root:x:0:0:root:/root:/bin/sh\\nsarvar:x:1000:1000:Boss:/home/sarvar:/bin/sh\\n' > /mnt/v/etc/passwd", timeout=15)
    # sarvar'ning boshida HAQIQIY hash bor (parolli)
    run(s, "printf 'root:*:19000:0:99999:7:::\\nsarvar:\\$6\\$SALT\\$OLDHASHvalue123:19000:0:99999:7:::\\n' > /mnt/v/etc/shadow", timeout=15)
    run(s, "echo '--- RESETDAN OLDIN ---'; cat /mnt/v/etc/shadow", timeout=15)
    run(s, "umount /mnt/v", timeout=15)
    # 4) RescueKit binarini host'dan olamiz (NAT gateway = 10.0.2.2)
    run(s, "wget -q -O /tmp/rescuekit http://10.0.2.2:8099/rescuekit && chmod +x /tmp/rescuekit && echo GOT", timeout=60)
    # 5) ASOSIY TEST: parolni reset qilamiz
    run(s, "/tmp/rescuekit reset-linux /dev/sda sarvar", timeout=30)
    # 6) Tekshirish: sarvar hash maydoni bo'sh bo'lishi kerak
    run(s, "mount /dev/sda /mnt/v; echo '--- RESETDAN KEYIN ---'; cat /mnt/v/etc/shadow", timeout=20)
    run(s, "grep -q '^sarvar::' /mnt/v/etc/shadow && echo 'NATIJA: PAROL OCHILDI (PASS)' || echo 'NATIJA: XATO (FAIL)'", timeout=15)
    run(s, "echo '--- zaxira bormi ---'; ls -l /mnt/v/etc/shadow.rescuekit.bak", timeout=15)
    run(s, "umount /mnt/v; poweroff", timeout=10)
    time.sleep(3)

if __name__ == "__main__":
    try:
        main()
    finally:
        open("/tmp/claude-1000/-home-sar1k/6e355fdb-c180-40d3-9666-aefa66af8dc6/scratchpad/linux-test.log","w").write("".join(LOG))
