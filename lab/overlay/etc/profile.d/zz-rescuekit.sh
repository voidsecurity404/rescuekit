# RescueKit — avto-ishga tushirish (login shell).
# Kirill shrifti, local.d tayyorligini kutish va TUI'ni qayta-ochiladigan halqada
# ishga tushirish shu YAGONA qadoqlanadigan joyda (etc/) bajariladi (rk-gui kerak emas).
#
# tty1 va serial (ttyS*) — avtomatik TUI (inittab bularga autologin beradi).
# tty2 — ataylab oddiy root-shell qoldiriladi (debug/qochish yo'li).
case "$(tty 2>/dev/null)" in
    /dev/tty1|/dev/ttyS*) rk_auto=1 ;;
    *) rk_auto= ;;
esac

if [ -z "$RK_STARTED" ] && [ -n "$rk_auto" ] && [ -t 0 ] && [ -x /usr/local/bin/rescuekit ]; then
    export RK_STARTED=1

    # Kirill shrifti — faqat haqiqiy Linux konsolda (tty1); serialda o'tkazib yuboriladi.
    # Aks holda butun rus interfeysi ▯▯▯ bo'lib ko'rinadi. Har xil BIOS/framebuffer uchun:
    # UTF-8 rejimi + shriftni bir necha manbadan va bir necha bor urinib yuklaymiz.
    rk_setfont() {
        case "$(tty 2>/dev/null)" in
            /dev/tty[0-9]*) : ;;
            *) return 0 ;;   # serial/boshqa — shrift kerak emas
        esac
        export TERM=linux
        /usr/local/bin/kbd_mode -u 2>/dev/null || kbd_mode -u 2>/dev/null || true
        printf '\033%%G' 2>/dev/null || true   # konsolni UTF-8 ga o'tkazish
        for fp in /usr/share/consolefonts/rk-cyr.psf \
                  /usr/share/consolefonts/ter-v16n.psf.gz \
                  /usr/share/consolefonts/UniCyr_8x16.psf \
                  /usr/share/consolefonts/cyr-sun16.psfu.gz; do
            [ -f "$fp" ] || continue
            if /usr/local/bin/setfont "$fp" 2>/dev/null || setfont "$fp" 2>/dev/null; then
                return 0
            fi
        done
        return 1
    }
    rk_setfont   # birinchi urinish (framebuffer hali ko'tarilmagan bo'lishi mumkin)

    # Sozlash (local.d) tugashini kutamiz — vositalar/mount tayyor bo'lsin (60s gача).
    i=0
    while [ "$i" -lt 60 ] && [ ! -f /run/rk-ready ]; do i=$((i+1)); sleep 1; done

    # Framebuffer/modullar endi tayyor — shriftni qayta qo'yamiz (idempotent).
    rk_setfont

    # TUI — chiqib ketsa qayta ochiladi (rescue vositasi doim ekranda).
    # Lekin foydalanuvchi 'q'/Esc bilan atayin chiqsa (kod 10) — qayta ochmaymiz,
    # oddiy root-shell beramiz. Shunda "q bilan chiqish" haqiqatan ishlaydi.
    while true; do
        /usr/local/bin/rescuekit 2>/tmp/tui.log
        rc=$?
        [ -d /mnt/rklogs ] && cp /tmp/tui.log /mnt/rklogs/tui-stderr.log 2>/dev/null
        if [ "$rc" = 10 ]; then
            echo
            echo "RescueKit yopildi. Buyruq qatoridasiz."
            echo "Menyuga qaytish: rescuekit    |    O'chirish: poweroff"
            echo
            break
        fi
        sleep 1
    done
fi
