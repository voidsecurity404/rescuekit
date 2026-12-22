# syntax=docker/dockerfile:1
# ─────────────────────────────────────────────────────────────────────────────
# RescueKit — universal ISO builder.
# Natija: rescuekit.iso. Windows / macOS / Linux'da Docker orqali BIR XIL yasaladi.
# Yagona talab — Docker (yoki Podman). Build vaqtida internet kerak (Alpine ISO +
# offline paketlar yuklab olinadi), natija esa to'liq offline ishlaydigan ISO.
#
# Qo'lda:
#   docker build -f build/Dockerfile --target artifact \
#     --output type=local,dest=out .
#   → out/rescuekit.iso
# Yoki qulay: ./build.sh (Linux/macOS) · .\build.ps1 (Windows)
# ─────────────────────────────────────────────────────────────────────────────
ARG ALPINE_VERSION=3.21

# ═══ Bosqich A: rescuekit binar ═══════════════════════════════════════════════
# edition 2024 → Rust >= 1.85 kerak (alpine:3.21 cargo'si 1.83, yetmaydi).
# rust:alpine — eng yangi barqaror Rust, musl: natija alpine:3.21 ISO'da ishlaydi.
FROM rust:alpine AS rustbuild
RUN apk add --no-cache musl-dev gcc
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
# --locked: Cargo.lock aynan bo'yicha (qayta-tiklanadigan). Testlar ham shu yerda.
RUN cargo build --release --locked \
 && cargo test --release --locked

# ═══ Bosqich B: ISO yig'ish (runtime bilan bir xil Alpine 3.21) ═══════════════
FROM alpine:${ALPINE_VERSION} AS builder

# Qotirilgan Alpine bazaviy ISO (versiya + SHA256 — qayta-tiklanadigan build).
ARG ALPINE_BRANCH=v3.21
ARG ALPINE_ISO=alpine-virt-3.21.10-x86_64.iso
ARG ALPINE_ISO_SHA256=9b9b28535526b1972eb1e961a36203db3c011855801b93538ad721ee28a3123f

# main + community, aynan shu versiya repolaridan (offline paketlar ISO bilan mos).
RUN printf '%s\n%s\n' \
      "https://dl-cdn.alpinelinux.org/alpine/${ALPINE_BRANCH}/main" \
      "https://dl-cdn.alpinelinux.org/alpine/${ALPINE_BRANCH}/community" \
      > /etc/apk/repositories \
 && apk update \
 && apk add --no-cache xorriso tar gzip curl apk-tools coreutils

WORKDIR /build

# 1) Alpine bazaviy ISO — qotirilgan versiya, SHA256 majburiy tekshiruv.
RUN curl -fsSL -o base.iso \
      "https://dl-cdn.alpinelinux.org/alpine/${ALPINE_BRANCH}/releases/x86_64/${ALPINE_ISO}" \
 && echo "${ALPINE_ISO_SHA256}  base.iso" | sha256sum -c -

# 2) Offline paket repozitoriysi (/rkapks) — ro'yxat + barcha bog'liqliklar.
COPY build/packages.txt /build/packages.txt
RUN mkdir -p /build/rkapks/x86_64 \
 && apk fetch --no-cache --recursive -o /build/rkapks/x86_64 \
      $(grep -vE '^[[:space:]]*#|^[[:space:]]*$' packages.txt) \
 && apk index -o /build/rkapks/x86_64/APKINDEX.tar.gz /build/rkapks/x86_64/*.apk \
 && echo "rkapks: $(ls /build/rkapks/x86_64/*.apk | wc -l) paket"

# 3) rescuekit binar (Bosqich A'dan).
COPY --from=rustbuild /src/target/release/rescuekit /build/rescuekit.bin

# 4) overlay + apkovl (binar overlay ichiga qo'yiladi, keyin tar).
COPY lab/overlay /build/overlay
RUN install -Dm755 /build/rescuekit.bin /build/overlay/usr/local/bin/rescuekit \
 && ( cd /build/overlay && tar -czf /build/localhost.apkovl.tar.gz etc usr )

# 5) boot konfiguratsiyalari (yagona manba — repo'dagi isocfg).
COPY lab/isocfg/grub.cfg lab/isocfg/syslinux.cfg /build/cfg/

# 6) ISO remaster — bazaviy ISO + apkovl + offline repo + boot cfg.
RUN xorriso -indev base.iso -outdev /build/rescuekit.iso \
      -boot_image any replay -volid RESCUEKIT \
      -map /build/localhost.apkovl.tar.gz /localhost.apkovl.tar.gz \
      -map /build/rkapks /rkapks \
      -map /build/cfg/syslinux.cfg /boot/syslinux/syslinux.cfg \
      -map /build/cfg/grub.cfg /boot/grub/grub.cfg -end \
 && echo "ISO tayyor: $(du -h /build/rescuekit.iso | cut -f1)"

# ═══ Artefakt eksport bosqichi (faqat ISO chiqadi) ═══
FROM scratch AS artifact
COPY --from=builder /build/rescuekit.iso /rescuekit.iso
