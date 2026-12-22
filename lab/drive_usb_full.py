#!/usr/bin/env python3
"""Fleshkadan (raw USB) yuklangan RescueKit'ning HAMMA funksiyasini sinaydi.
Disklar: sda=USB(boot), sdb=Windows, sdc=Linux qurbon."""
import socket, sys, time, re
SOCK="/home/sar1k/rescuekit-lab/rk-usb.sock"; LOG=[]; RESULTS=[]
def connect(r=180):
    for _ in range(r):
        try:
            s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM); s.connect(SOCK); s.setblocking(False); return s
        except OSError: time.sleep(1)
    sys.exit(1)
def expect(s,p,t=120):
    b="";e=time.time()+t;rx=re.compile(p)
    while time.time()<e:
        try:
            d=s.recv(4096)
            if d:
                x=d.decode("utf-8","replace");b+=x;sys.stdout.write(x);sys.stdout.flush();LOG.append(x)
                if rx.search(b):return b
        except BlockingIOError:time.sleep(0.2)
        except OSError:time.sleep(0.5)
    print(f"\n[!] TIMEOUT: {p!r}\n");return None
def send(s,l):s.sendall((l+"\n").encode());time.sleep(0.3)
def run(s,c,t=60):
    m="D_%d"%int(time.time()*1000);send(s,f"{c}; echo {m}:$?");return expect(s,m+r":\d+",t)

def main():
    s=connect()
    send(s,"")
    # Boot + apkovl local.d (apk add) tugashini kutamiz
    if expect(s,r"login:",t=300): send(s,"root")
    # profile avtomatik menyuni ochadi — undan chiqamiz (0)
    expect(s,r"Amallar:|RescueKit",t=120)
    send(s,"0")
    expect(s,r"#",t=30); send(s,""); expect(s,r"#",20)

    # ISO'ning O'Z sozlamasi (local.d) tugashini kutamiz — modloop+modullar+vositalar
    run(s,"echo 'Sozlama kutilmoqda...'; for i in $(seq 1 60); do [ -f /run/rk-ready ] && break; sleep 2; done; [ -f /run/rk-ready ] && echo SETUP_DONE || echo SETUP_TIMEOUT",140)
    run(s,"command -v chntpw mkfs.ext4 ntfs-3g; grep -cE 'ntfs3|fuse' /proc/filesystems; ip -o -4 addr | grep -v ' lo ' | head -1; echo CHECK",30)
    run(s,"which rescuekit; RK=/usr/local/bin/rescuekit; echo RK=$RK",15)

    # ====== Linux qurbonni tayyorlaymiz (sdc) ======
    run(s,"mkfs.ext4 -F -q /dev/sdc && mkdir -p /mnt/v && mount /dev/sdc /mnt/v && mkdir -p /mnt/v/etc /mnt/v/home/boss && echo PREP",60)
    run(s,"printf 'root:x:0:0:root:/root:/bin/sh\\nboss:x:1000:1000:Boss:/home/boss:/bin/sh\\n' > /mnt/v/etc/passwd",15)
    run(s,"printf 'root:*:19000:0:99999:7:::\\nboss:\\$6\\$S\\$OLDHASH:19000:0:99999:7:::\\n' > /mnt/v/etc/shadow",15)
    run(s,"printf 'root:x:0:\\nwheel:x:10:\\nsudo:x:27:\\n' > /mnt/v/etc/group",15)
    run(s,"echo 'MUHIM HUJJAT' > /mnt/v/home/boss/hujjat.txt; umount /mnt/v; echo READY",15)

    def test(num, name, cmd, expect_pat, t=60):
        print(f"\n\n########## TEST {num}: {name} ##########")
        out = run(s, cmd, t) or ""
        ok = re.search(expect_pat, out) is not None
        RESULTS.append((num, name, ok))
        print(f"\n>>> TEST {num} {name}: {'PASS' if ok else 'FAIL'}")

    # ====== HAMMA FUNKSIYA ======
    test(1,"OS tanish (scan)","$RK scan", r"Windows|Linux")
    test(2,"Tizim ma'lumoti","$RK sysinfo", r"CPU|RAM")
    test(3,"Disk salomatligi","$RK disk", r"SALOMATLIGI|SMART|bo'lim")
    test(4,"Tarmoq","$RK net", r"TARMOQ|IP|eth0|Internet")
    test(5,"Himoya tekshiruvi","$RK protect", r"HIMOYA|shifr|Secure")
    test(6,"Windows userlar","$RK win-users /dev/sdb4 ntfs", r"boss|Administrator", 40)
    test(7,"Windows parol reset","$RK win-reset /dev/sdb4 ntfs boss", r"OK:.*o'chirildi", 60)
    test(8,"Windows admin qilish","$RK win-admin /dev/sdb4 ntfs boss", r"OK:", 60)
    test(9,"Linux parol reset","$RK reset-linux /dev/sdc boss", r"OK:.*o'chirildi", 40)
    test(10,"Linux yangi admin user","$RK linux-newuser /dev/sdc hacker", r"OK:.*yaratildi", 40)
    test(11,"Fayl recovery (USB ga)","mkdir -p /mnt/out; $RK copy-out /dev/sdc ext4 home/boss /mnt/out && ls /mnt/out/boss", r"hujjat.txt|OK:", 40)
    # Backup: kichik EFI bo'limini (sda2) sinaymiz — RAM to'lmasligi uchun
    test(12,"Bo'limni backup (image)","$RK backup /dev/sda2 /mnt/out && ls -la /mnt/out/sda2.img", r"OK:.*Zaxira", 60)

    # Tekshiruv: reset/newuser haqiqatan yozilganmi
    run(s,"mount /dev/sdc /mnt/v; echo '--- shadow ---'; grep '^boss:' /mnt/v/etc/shadow; echo '--- yangi user ---'; grep '^hacker:' /mnt/v/etc/passwd; grep 'hacker' /mnt/v/etc/group; umount /mnt/v",30)

    print("\n\n==================== XULOSA ====================")
    for num,name,ok in RESULTS:
        print(f"  TEST {num:>2}  {'✅ PASS' if ok else '❌ FAIL'}  {name}")
    npass=sum(1 for _,_,ok in RESULTS if ok)
    print(f"\n  JAMI: {npass}/{len(RESULTS)} PASS")
    send(s,"poweroff"); time.sleep(3)

if __name__=="__main__":
    try:main()
    finally:
        open("/home/sar1k/rescuekit-lab/usb-full.log","w").write("".join(LOG))
        with open("/home/sar1k/rescuekit-lab/usb-results.txt","w") as f:
            for num,name,ok in RESULTS: f.write(f"TEST {num} {'PASS' if ok else 'FAIL'} {name}\n")
