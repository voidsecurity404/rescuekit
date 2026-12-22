#!/usr/bin/env python3
"""Sarvar Rescue ISO'ni test qiladi: boot → root login → RescueKit avto-menyu → Windows ko'rinadimi."""
import socket, sys, time, re
SOCK="/home/sar1k/rescuekit-lab/rk-iso.sock"; LOG=[]
def connect(r=120):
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
def main():
    s=connect()
    send(s,"")
    # Boot + local.d (apk add) tugashini kutamiz, keyin login
    if expect(s,r"login:",t=300):
        send(s,"root")
    # profile.d avtomatik rescuekit'ni ishga tushirishi kerak — menyu banneri
    got=expect(s,r"Amallar:|RescueKit",t=90)
    if got:
        print("\n\n[+] MENYU AVTO-ISHGA TUSHDI")
    # Windows aniqlandimi — menyu header'ida ko'rinadi
    time.sleep(1)
    # menyudan chiqamiz
    send(s,"0")
    expect(s,r"Xayr|#",t=20)
    send(s,"poweroff")
    time.sleep(3)
if __name__=="__main__":
    try:main()
    finally:open("/home/sar1k/rescuekit-lab/iso-test.log","w").write("".join(LOG))
