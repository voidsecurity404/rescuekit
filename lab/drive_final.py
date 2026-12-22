#!/usr/bin/env python3
"""Yakuniy: Windows boss parolini RescueKit bilan ochish (ishonchli)."""
import socket, sys, time, re
SOCK="/home/sar1k/rescuekit-lab/rk-win.sock"; LOG=[]
def connect(r=90):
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
    return None
def send(s,l):s.sendall((l+"\n").encode());time.sleep(0.3)
def run(s,c,t=60):
    m="D_%d"%int(time.time()*1000);send(s,f"{c}; echo {m}:$?");return expect(s,m+r":\d+",t)
def main():
    s=connect();send(s,"")
    if expect(s,r"login:",200):send(s,"root")
    expect(s,r"#",60);send(s,"");expect(s,r"#",20)
    run(s,"ip link set eth0 up; udhcpc -i eth0 -q -n",40)
    run(s,"printf 'https://dl-cdn.alpinelinux.org/alpine/v3.21/main\\nhttps://dl-cdn.alpinelinux.org/alpine/v3.21/community\\n' > /etc/apk/repositories",15)
    run(s,"apk update 2>&1 | tail -1",90)
    # chntpw ishonchli o'rnatilsin (community) + ntfs vositalari
    run(s,"apk add chntpw ntfs-3g fuse3 2>&1 | tail -1; command -v chntpw || apk add chntpw 2>&1 | tail -1; command -v chntpw && echo CHNTPW_OK",150)
    run(s,"modprobe fuse 2>&1; modprobe ntfs3 2>&1; echo mods",15)
    run(s,"wget -q -O /tmp/rescuekit http://10.0.2.2:8099/rescuekit && chmod +x /tmp/rescuekit && echo GOT",60)
    run(s,"echo '=== FOYDALANUVCHILAR (sda4) ==='; /tmp/rescuekit win-users /dev/sda4 ntfs; echo EXIT=$?",40)
    run(s,"echo '=== RESET boss ==='; /tmp/rescuekit win-reset /dev/sda4 ntfs boss; echo EXIT=$?",60)
    run(s,"echo '=== TEKSHIRUV (hive butunmi) ==='; /tmp/rescuekit win-users /dev/sda4 ntfs && echo VERIFY_OK",40)
    run(s,"poweroff",10);time.sleep(3)
if __name__=="__main__":
    try:main()
    finally:open("/home/sar1k/rescuekit-lab/final.log","w").write("".join(LOG))
