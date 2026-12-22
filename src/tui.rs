//! Полноэкранный двухпанельный TUI, управление клавиатурой.
//! Работает в консоли при ЛЮБОМ разрешении — фреймбуфер/GPU не нужны.
//! Только зависимость `libc` (режим termios raw + ANSI). Полностью на русском.
//!
//! Слева — категории, справа — действия/содержимое. Навигация стрелками:
//! ↑/↓ — выбор, →/Enter — выбрать, ←/Esc — назад, / — поиск, q — выход.

use crate::{audit, browse, detect, disk, forensics, net, protect, protools, recover, reset, secrets, sysinfo, util, winreset};
use std::path::PathBuf;
use std::io::Write;

// ───────────────────────── Клавиатура / терминал ─────────────────────────
struct TermGuard { orig: libc::termios }
impl TermGuard {
    fn enter() -> TermGuard {
        let mut orig: libc::termios = unsafe { std::mem::zeroed() };
        unsafe {
            libc::tcgetattr(0, &mut orig);
            let mut raw = orig;
            raw.c_lflag &= !(libc::ICANON | libc::ECHO);
            raw.c_cc[libc::VMIN] = 1;
            raw.c_cc[libc::VTIME] = 0;
            libc::tcsetattr(0, libc::TCSANOW, &raw);
        }
        let mut out = std::io::stdout();
        let _ = out.write_all(b"\x1b[?1049h\x1b[?25l");
        let _ = out.flush();
        TermGuard { orig }
    }
}
impl Drop for TermGuard {
    fn drop(&mut self) {
        let mut out = std::io::stdout();
        let _ = out.write_all(b"\x1b[?25h\x1b[?1049l");
        let _ = out.flush();
        unsafe { libc::tcsetattr(0, libc::TCSANOW, &self.orig); }
    }
}

/// Временно выходит из TUI, запускает интерактивную программу на терминале, затем возвращается.
fn run_console(guard: &TermGuard, argv: &[String]) {
    if argv.is_empty() { return; }
    let mut out = std::io::stdout();
    let _ = out.write_all(b"\x1b[?25h\x1b[?1049l"); // показать курсор, покинуть альт-экран
    let _ = out.flush();
    unsafe { libc::tcsetattr(0, libc::TCSANOW, &guard.orig); } // обычный режим
    println!("\n\x1b[1m── Консоль: {} ──\x1b[0m (Ctrl-D/exit — возврат)\n", argv.join(" "));
    let _ = std::process::Command::new(&argv[0]).args(&argv[1..]).status();
    println!("\n\x1b[2m── Готово. Нажмите Enter для возврата в RescueKit ──\x1b[0m");
    let mut s = String::new();
    let _ = std::io::stdin().read_line(&mut s);
    unsafe {
        let mut raw = guard.orig;
        raw.c_lflag &= !(libc::ICANON | libc::ECHO);
        raw.c_cc[libc::VMIN] = 1; raw.c_cc[libc::VTIME] = 0;
        libc::tcsetattr(0, libc::TCSANOW, &raw);
    }
    let _ = out.write_all(b"\x1b[?1049h\x1b[?25l"); // снова альт-экран, скрыть курсор
    let _ = out.flush();
}

#[derive(PartialEq)]
enum Key { Up, Down, Left, Right, Enter, Esc, Backspace, Home, End, PgUp, PgDn, Char(char), Eof, Other }

/// Готов ли ввод в течение `ms` мс. Для разбора ESC-последовательностей нужен
/// запас: на медленной VM/последовательной консоли байты `[A` приходят не мгновенно.
fn input_ready_ms(ms: i32) -> bool {
    let mut pfd = libc::pollfd { fd: 0, events: libc::POLLIN, revents: 0 };
    unsafe { libc::poll(&mut pfd, 1, ms) > 0 && (pfd.revents & libc::POLLIN) != 0 }
}

/// Один байт с ожиданием до `ms` мс; None — байт не пришёл (значит это одиночный Esc).
fn read_byte_timeout(ms: i32) -> Option<u8> {
    if !input_ready_ms(ms) { return None; }
    let mut c = [0u8; 1];
    if unsafe { libc::read(0, c.as_mut_ptr() as *mut libc::c_void, 1) } <= 0 { return None; }
    Some(c[0])
}

fn read_key() -> Key {
    let mut b = [0u8; 1];
    let n = unsafe { libc::read(0, b.as_mut_ptr() as *mut libc::c_void, 1) };
    if n <= 0 { return Key::Eof; }
    match b[0] {
        0x1b => {
            // ESC-delay: ждём продолжение до 60 мс; нет байта — это чистый Esc.
            let s = match read_byte_timeout(60) { Some(x) => x, None => return Key::Esc };
            if s == b'[' || s == b'O' {
                // Читаем до финального байта (0x40..0x7E), копим параметры (цифры, ';').
                let mut params: Vec<u8> = Vec::new();
                let mut fin = 0u8;
                for _ in 0..8 {
                    match read_byte_timeout(60) {
                        Some(c) if (0x40..=0x7e).contains(&c) => { fin = c; break; }
                        Some(c) => params.push(c),
                        None => break,
                    }
                }
                return match fin {
                    b'A' => Key::Up, b'B' => Key::Down, b'C' => Key::Right, b'D' => Key::Left,
                    b'H' => Key::Home, b'F' => Key::End,
                    b'~' => match params.first() {
                        Some(b'1') | Some(b'7') => Key::Home,
                        Some(b'4') | Some(b'8') => Key::End,
                        Some(b'5') => Key::PgUp,
                        Some(b'6') => Key::PgDn,
                        _ => Key::Other,
                    },
                    _ => Key::Other,
                };
            }
            Key::Esc
        }
        b'\r' | b'\n' => Key::Enter,
        0x7f | 0x08 => Key::Backspace,
        c if c < 0x80 => Key::Char(c as char),
        c => {
            // UTF-8 многобайтовый символ (кириллица и т.п.)
            let more = if c >= 0xF0 { 3 } else if c >= 0xE0 { 2 } else if c >= 0xC0 { 1 } else { 0 };
            let mut bytes = vec![c];
            for _ in 0..more {
                let mut x = [0u8; 1];
                if unsafe { libc::read(0, x.as_mut_ptr() as *mut libc::c_void, 1) } <= 0 { break; }
                bytes.push(x[0]);
            }
            match std::str::from_utf8(&bytes) {
                Ok(s) => s.chars().next().map(Key::Char).unwrap_or(Key::Other),
                Err(_) => Key::Other,
            }
        }
    }
}

fn term_size() -> (u16, u16) {
    let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
    unsafe { libc::ioctl(1, libc::TIOCGWINSZ, &mut ws); }
    let w = if ws.ws_col == 0 { 80 } else { ws.ws_col };
    let h = if ws.ws_row == 0 { 24 } else { ws.ws_row };
    (w, h)
}

// ───────────────────────── ANSI ─────────────────────────
const RST: &str = "\x1b[0m";
const BOLD: &str = "\x1b[1m";
const DIM: &str = "\x1b[2m";
const REV: &str = "\x1b[7m";
const RED: &str = "\x1b[91m";
const GRN: &str = "\x1b[92m";
const YEL: &str = "\x1b[93m";
const CYN: &str = "\x1b[96m";
const ACC: &str = "\x1b[38;5;39m";   // акцент (голубой)
const ACCBG: &str = "\x1b[48;5;24m\x1b[97m"; // фон выделения

/// Видимая длина (число символов).
fn vlen(s: &str) -> usize { s.chars().count() }

/// Обрезает строку до `max` колонок (по символам), добавляя … при обрезке.
fn fit(s: &str, max: usize) -> String {
    let n = vlen(s);
    if n <= max { return s.to_string(); }
    if max <= 1 { return s.chars().take(max).collect(); }
    let mut t: String = s.chars().take(max - 1).collect();
    t.push('…');
    t
}

/// Дополняет пробелами справа до ширины `w` (по видимой длине).
fn padr(s: &str, w: usize) -> String {
    let t = fit(s, w);
    let n = vlen(&t);
    let mut out = t;
    if n < w { out.push_str(&" ".repeat(w - n)); }
    out
}

/// Перенос текста по словам на ширину `n`.
fn wrap(s: &str, n: usize) -> Vec<String> {
    let mut out = Vec::new();
    for line in s.lines() {
        if vlen(line) <= n { out.push(line.to_string()); continue; }
        let mut cur = String::new();
        for word in line.split(' ') {
            if !cur.is_empty() && vlen(&cur) + vlen(word) + 1 > n { out.push(std::mem::take(&mut cur)); }
            if !cur.is_empty() { cur.push(' '); }
            if vlen(word) > n {
                for ch in word.chars() {
                    if vlen(&cur) >= n { out.push(std::mem::take(&mut cur)); }
                    cur.push(ch);
                }
            } else { cur.push_str(word); }
        }
        out.push(cur);
    }
    out
}

// ───────────────────────── Каталог действий ─────────────────────────
#[derive(Clone, Copy, PartialEq)]
enum Target { None, Part, Disk, LinUser, WinUser }

struct Cat { id: &'static str, title: &'static str }
fn categories() -> Vec<Cat> {
    vec![
        Cat { id: "cat_quick",    title: "* Быстрый старт" },
        Cat { id: "cat_parol",    title: "Пароли и доступ" },
        Cat { id: "cat_disk",     title: "Диск и разделы" },
        Cat { id: "cat_boot",     title: "Загрузка" },
        Cat { id: "cat_recovery", title: "Данные" },
        Cat { id: "cat_forensics", title: "Форензика" },
        Cat { id: "cat_audit",    title: "Аудит" },
        Cat { id: "cat_diag",     title: "Диагностика" },
        Cat { id: "cat_sys",      title: "Система" },
        Cat { id: "cat_util",     title: "Утилиты" },
        Cat { id: "cat_exit",     title: "Выход" },
    ]
}

struct Act { id: &'static str, label: &'static str, sub: &'static str, target: Target, danger: bool }
fn actions_of(cat: &str) -> Vec<Act> {
    let a = |id, label, sub, target, danger| Act { id, label, sub, target, danger };
    match cat {
        "cat_quick" => vec![
            a("q_winreset", "Забыл пароль Windows",   "сброс пароля учётки",     Target::WinUser, false),
            a("q_linreset", "Забыл пароль Linux",      "сброс пароля учётки",     Target::LinUser, false),
            a("q_fsbrowse", "Спасти мои файлы на USB", "проводник → флешка",      Target::Part, false),
            a("q_protect",  "Проверить защиту ПК",     "шифр / Secure Boot / TPM", Target::None, false),
            a("q_hwreport", "Диагностика компьютера",  "железо / диски",          Target::None, false),
            a("q_savelogs", "Сохранить журнал на USB", "для разбора проблем",     Target::None, false),
        ],
        "cat_parol" => vec![
            a("linreset",   "Сброс пароля Linux",       "очистка /etc/shadow",   Target::LinUser, false),
            a("winreset",   "Сброс пароля Windows",     "через SAM (chntpw)",    Target::WinUser, false),
            a("winadmin",   "Windows: сделать админом", "админ + разблокировка", Target::WinUser, false),
            a("winenable",  "Windows: вкл/разблок.",    "включить учётку",       Target::WinUser, false),
            a("winbuiltin", "Windows: вкл Администратора","встроенный RID 500",  Target::Part, false),
            a("winhashes",  "Windows: учётки SAM",      "chntpw -l (аудит)"  , Target::Part, false),
            a("linnewuser", "Linux: новый админ",       "sudo-пользователь",     Target::LinUser, false),
            a("linhashes",  "Linux: хеши (аудит)",      "/etc/shadow → John",    Target::LinUser, false),
            a("findsecrets","Поиск секретов",           "Wi-Fi / SSH / браузеры", Target::Part, false),
        ],
        "cat_disk" => vec![
            a("smart",      "Здоровье диска",       "состояние SMART",            Target::Disk, false),
            a("smarttest",  "Самотест SMART",       "короткий тест",              Target::Disk, false),
            a("nvme",       "Здоровье NVMe",        "SMART-лог NVMe",             Target::Disk, false),
            a("partlist",   "Таблица разделов",     "sfdisk / lsblk",             Target::Disk, false),
            a("du",         "Использование диска",  "du по разделу",              Target::Part, false),
            a("mount",      "Монтировать (ro)",     "в /mnt/rk-…",                Target::Part, false),
            a("mountrw",    "Монтировать (rw)",     "запись в /mnt/rk-…",         Target::Part, false),
            a("unmount",    "Размонтировать",       "отключить раздел",           Target::Part, false),
            a("luks",       "Открыть LUKS",         "ввод пароля",                Target::Part, false),
            a("format",     "Форматировать",        "ext4/ntfs/vfat/btrfs/xfs",   Target::Part, true),
            a("fscheck",    "Проверить ФС",         "fsck / ntfsfix / btrfs",     Target::Part, true),
            a("badblocks",  "Поиск бэд-блоков",     "только чтение",              Target::Part, false),
            a("wipe",       "Безопасная очистка",   "ВНИМАНИЕ: всё будет стёрто",  Target::Part, true),
            a("benchmark",  "Тест скорости",        "чтение hdparm",              Target::Disk, false),
            a("partadd",    "Создать раздел",       "sfdisk (append/DOS)",        Target::Disk, true),
            a("partdel",    "Удалить раздел",       "по номеру",                  Target::Disk, true),
            a("resize",     "Изменить размер",      "parted resizepart",          Target::Disk, true),
            a("clone",      "Клонировать диск",     "dd: источник → приёмник",    Target::Disk, true),
            a("image",      "Создать образ",        "раздел → файл .img",         Target::Part, false),
            a("imgrestore", "Восстановить образ",   "файл → устройство",          Target::Disk, true),
        ],
        "cat_boot" => vec![
            a("grubfix",    "Восстановить GRUB",            "chroot в систему",   Target::Part, true),
            a("winboot",    "Починить загрузку Windows",    "ntfsfix+hiberfile",  Target::Part, true),
            a("initramfs",  "Пересоздать initramfs",        "mkinitcpio/dracut",  Target::Part, true),
            a("fstabfix",   "Проверить /etc/fstab",         "UUID/разделы",       Target::Part, false),
            a("chrootsh",   "Войти в систему (chroot)",     "интерактивный shell", Target::Part, false),
            a("efilist",    "Записи EFI",                   "efibootmgr",         Target::None, false),
            a("efidel",     "Удалить запись EFI",           "по номеру",          Target::None, true),
        ],
        "cat_recovery" => vec![
            a("fsbrowse",  "Проводник (→/Enter войти)","ходить по папкам, копировать на USB", Target::Part, false),
            a("copyfiles", "Копировать папки на USB","авто-поиск флешки",      Target::Part, false),
            a("carve",     "Carving удалённых",      "photorec → папка",       Target::Disk, false),
            a("recpart",   "Восстановить раздел",    "анализ testdisk",        Target::Disk, false),
            a("rescueclone","Спасти сбойный диск",   "ddrescue → приёмник",    Target::Disk, true),
            a("recycle",   "Корзина Windows",        "$Recycle.Bin",           Target::Part, false),
            a("binwalk",   "Анализ файла (binwalk)", "сигнатуры/извлечение",   Target::None, false),
            a("lvm",       "Сканировать LVM / RAID", "pvs / vgs / mdadm",      Target::None, false),
        ],
        "cat_forensics" => vec![
            a("hash",      "Хеш файла/папки",     "md5 / sha1 / sha256",    Target::None, false),
            a("fstrings",  "Строки из файла",     "strings",                Target::None, false),
            a("hexview",   "Hex-просмотр файла",  "hexdump -C",             Target::None, false),
            a("timeline",  "Таймлиния файлов",    "по времени изменения",   Target::Part, false),
            a("linlogs",   "Журналы Linux",       "/var/log",               Target::Part, false),
            a("winevt",    "Журналы Windows",     ".evtx / .evt",           Target::Part, false),
            a("autoruns",  "Автозапуск",          "cron/systemd/Run"      , Target::Part, false),
            a("fhistory",  "История команд/USB",  "*_history / USBSTOR",    Target::Part, false),
            a("winreg",    "Реестр Windows",      "hivex сводка"    ,       Target::Part, false),
        ],
        "cat_audit" => vec![
            a("clamscan",  "Антивирус ClamAV",   "скан раздела (offline БД)", Target::Part, false),
            a("yara",      "YARA-правила",        "скан по правилам",         Target::None, false),
            a("rootkit",   "Поиск руткитов",      "эвристика",               Target::Part, false),
            a("suid",      "SUID / world-writable","опасные права",           Target::Part, false),
            a("integrity", "Целостность пакетов", "rpm/debsums/pacman",       Target::Part, false),
            a("john",      "Аудит хешей (John)",  "взлом слабых паролей",     Target::None, false),
        ],
        "cat_diag" => vec![
            a("hwreport",  "Отчёт об оборудовании",  "lshw / dmidecode / pci", Target::None, false),
            a("sensors",   "Датчики температуры",    "lm-sensors / thermal",   Target::None, false),
            a("net",       "Сеть",                   "IP / интернет",          Target::None, false),
            a("protect",   "Проверка защиты",        "LUKS / BitLocker / TPM", Target::None, false),
        ],
        "cat_sys" => vec![
            a("sysinfo",   "Сведения о системе",     "CPU / RAM / диск",       Target::None, false),
            a("diskinfo",  "Список дисков",          "SMART кратко",           Target::None, false),
            a("fullreport","Полный отчёт",           "всё → RKLOGS",           Target::None, false),
            a("savelogs",  "Сохранить журнал на USB","диагностика → флешка",   Target::None, false),
        ],
        "cat_util" => vec![
            a("editor",    "Текстовый редактор",  "nano / vi",              Target::None, false),
            a("extract",   "Распаковать архив",   "tar/zip/7z/gz/xz",       Target::None, false),
            a("compress",  "Создать архив",       "tar.gz / 7z / zip",      Target::None, false),
            a("encrypt",   "Зашифровать файл",    "gpg / openssl",          Target::None, false),
            a("decrypt",   "Расшифровать файл",   "gpg / openssl",          Target::None, false),
            a("encode",    "Кодировать (b64/hex)","текст → base64/hex",     Target::None, false),
            a("decode",    "Декодировать base64", "base64 → текст",         Target::None, false),
            a("genpass",   "Генератор паролей",   "случайный + хеши",       Target::None, false),
        ],
        "cat_exit" => vec![
            a("shell",     "Выйти в консоль",     "командная строка",       Target::None, false),
            a("reboot",    "Перезагрузка",        "reboot",                 Target::None, true),
            a("poweroff",  "Выключение",          "poweroff",               Target::None, true),
        ],
        _ => vec![],
    }
}

/// Контекстная справка по действию (клавиша 'o').
fn help_for(aid: &str) -> &'static str {
    let aid = aid.strip_prefix("q_").unwrap_or(aid);
    match aid {
        "savelogs" => "Сохраняет журналы RescueKit (диагностику) на USB-флешку: находит флешку автоматически и копирует логи в папку rescuekit-logs. Пригодится, чтобы показать специалисту, если что-то не сработало.",
        "linreset" => "Сброс пароля Linux: очищает пароль выбранного пользователя в /etc/shadow — вход станет без пароля. Создаётся резерв shadow.rescuekit.bak. Работает с любым дистрибутивом (ext4/btrfs/xfs/f2fs).",
        "winreset" => "Сброс пароля Windows: очищает пароль учётной записи через реестр SAM (chntpw). Работает на всех версиях: XP / 7 / 8 / 10 / 11 / Server.",
        "winadmin" => "Делает выбранного пользователя Windows администратором и разблокирует/включает его учётную запись.",
        "winenable" => "Включает и разблокирует заблокированную или отключённую учётную запись Windows.",
        "winbuiltin" => "Включает встроенного 'Администратора' (обычно отключён по умолчанию) и очищает его пароль.",
        "linnewuser" => "Создаёт нового пользователя Linux с правами sudo/wheel (без пароля). Войдите и задайте пароль.",
        "linhashes" => "Читает хеши паролей из /etc/shadow для офлайн-аудита программой John the Ripper.",
        "winhashes" => "Показывает учётные записи из SAM (RID, админ, блокировка). Полноценный дамп NTLM офлайн недоступен.",
        "findsecrets" => "Ищет сохранённые Wi-Fi пароли (NetworkManager), SSH-ключи и пути к паролям браузеров.",
        "smart" => "Показывает здоровье диска по данным SMART.",
        "smarttest" => "Запускает короткий самотест SMART.",
        "nvme" => "Показывает SMART-журнал здоровья для NVMe-диска.",
        "partlist" => "Показывает таблицу разделов диска.",
        "du" => "Показывает, сколько места занимают папки верхнего уровня раздела.",
        "mount" => "Монтирует раздел только для чтения в /mnt/rk-… (безопасно).",
        "mountrw" => "Монтирует раздел для записи — будьте осторожны.",
        "unmount" => "Отключает (размонтирует) раздел.",
        "luks" => "Открывает зашифрованный LUKS-раздел по паролю.",
        "format" => "ВНИМАНИЕ: форматирует раздел — все данные стираются. Нужно выбрать файловую систему.",
        "fscheck" => "Проверяет и восстанавливает файловую систему (fsck / ntfsfix / btrfs / xfs).",
        "badblocks" => "Ищет повреждённые секторы (только чтение, безопасно).",
        "wipe" => "ВНИМАНИЕ: безопасно затирает весь раздел нулями — данные восстановить нельзя.",
        "benchmark" => "Измеряет скорость чтения диска (hdparm).",
        "partadd" => "Создаёт новый раздел (sfdisk).",
        "partdel" => "Удаляет раздел по номеру.",
        "resize" => "Изменяет размер раздела (parted).",
        "clone" => "Клонирует весь диск/раздел на другой (dd). Приёмник полностью перезаписывается!",
        "image" => "Создаёт образ раздела в файл (.img) — резервная копия.",
        "imgrestore" => "Восстанавливает устройство из файла-образа. Устройство перезаписывается.",
        "grubfix" => "Восстанавливает загрузчик GRUB: chroot в целевую систему и переустановка (универсально для всех дистрибутивов).",
        "winboot" => "Чинит загрузку Windows: ntfsfix, удаление hiberfil.sys (отключает быстрый запуск), проверка EFI-загрузчика.",
        "initramfs" => "Пересоздаёт initramfs в целевой системе (mkinitcpio/dracut/update-initramfs) — после смены ядра или сбоя.",
        "fstabfix" => "Показывает /etc/fstab и проверяет, существуют ли указанные UUID/разделы.",
        "chrootsh" => "Входит в целевую систему (chroot) — открывает её командную строку, можно выполнять команды внутри неё.",
        "efilist" => "Показывает записи загрузчика EFI (efibootmgr).",
        "efidel" => "Удаляет запись EFI по номеру.",
        "fsbrowse" => "Проводник: монтирует раздел (только чтение) и даёт ходить по папкам целевой ОС.\n\nКлавиши:\n  [↑] / [↓] — выбор строки\n  [→] или [Enter] — войти в папку / открыть файл на просмотр\n  [←] — на уровень выше (в корне — выход)\n  [Пробел] — поставить/снять отметку (x) на файле ИЛИ папке\n  [A] — отметить/снять ВСЁ в текущей папке\n  [C] — записать все отмеченные на флешку\n  [Esc] или [Q] — выход\n\nПросмотр файла: [↑]/[↓], [PgUp]/[PgDn], [Home]/[End]; [←] или [Esc] — назад. Двоичные файлы показываются в hex.\n\nСохранение: нажмите [C] — флешка находится АВТОМАТИЧЕСКИ (все USB/разделы). Выберите нужную стрелками [↑↓] и нажмите [Enter] — файлы лягут в папку RESCUED. Указывать путь вручную не нужно.",
        "browse" => "Быстрый список файлов раздела (один уровень).",
        "copyfiles" => "Открывает проводник: отметьте папки/файлы (Space) и нажмите c — флешка находится автоматически, копирование в папку RESCUED.",
        "carve" => "Восстанавливает удалённые файлы по сигнатурам (photorec) в указанную папку.",
        "recpart" => "Анализирует потерянные разделы (testdisk).",
        "rescueclone" => "Клонирует сбойный диск, пропуская ошибки чтения (ddrescue).",
        "recycle" => "Показывает содержимое Корзины Windows ($Recycle.Bin).",
        "binwalk" => "Ищет вложенные файлы/сигнатуры внутри файла (архивы, образы, ключи и т.п.).",
        "lvm" => "Сканирует тома LVM и массивы RAID.",
        "hash" => "Считает хеши файла или папки (MD5/SHA1/SHA256).",
        "fstrings" => "Извлекает печатаемые строки из файла.",
        "hexview" => "Показывает файл в шестнадцатеричном виде (hex).",
        "timeline" => "Строит временную шкалу файлов раздела (по времени изменения).",
        "linlogs" => "Показывает системные журналы Linux (/var/log).",
        "winevt" => "Находит журналы событий Windows (.evtx) для анализа.",
        "autoruns" => "Показывает автозапуск/персистентность: cron, systemd, автозагрузку Windows, ключи Run.",
        "fhistory" => "Показывает историю команд (bash/zsh) и историю подключений USB.",
        "winreg" => "Сводка реестра Windows (версия, автозапуск, установленные программы) через hivex.",
        "clamscan" => "Антивирус ClamAV: сканирует раздел на вредоносное ПО (офлайн-база сигнатур).",
        "yara" => "Сканирует цель по правилам YARA.",
        "rootkit" => "Эвристическая проверка на руткиты: ld.so.preload, лишние UID-0 учётки, известные артефакты, SUID в tmp/dev.",
        "suid" => "Находит SUID/SGID и доступные всем на запись файлы — опасные права.",
        "integrity" => "Проверяет целостность установленных пакетов (rpm/debsums/pacman) внутри целевой ОС.",
        "john" => "John the Ripper: офлайн-подбор слабых паролей из файла хешей.",
        "hwreport" => "Полный отчёт об оборудовании (lshw/dmidecode/pci/usb).",
        "sensors" => "Показывает температуры (датчики).",
        "net" => "Пассивно показывает сеть (интерфейсы/IP/маршруты/DNS). Ничего не включает.",
        "protect" => "Проверяет защиту: LUKS/BitLocker-шифрование, Secure Boot, TPM.",
        "sysinfo" => "Сведения о системе: CPU, RAM, прошивка, диски.",
        "diskinfo" => "Список дисков и краткий SMART.",
        "fullreport" => "Собирает полный отчёт (система+диски+сеть+защита+оборудование) и пишет в журнал RKLOGS.",
        "editor" => "Текстовый редактор файла (nano/vi).",
        "extract" => "Распаковывает архив (tar/zip/7z/gz/xz) в его папку.",
        "compress" => "Создаёт архив из файла/папки (tar.gz / 7z / zip).",
        "encrypt" => "Шифрует файл паролем (gpg/openssl).",
        "decrypt" => "Расшифровывает файл.",
        "encode" => "Кодирует текст в base64 и hex.",
        "decode" => "Декодирует base64.",
        "genpass" => "Генерирует случайный надёжный пароль и его хеши.",
        "shell" => "Выходит в командную строку (временно покидает программу).",
        "reboot" => "Перезагружает компьютер.",
        "poweroff" => "Выключает компьютер.",
        _ => "Описание для этого действия пока недоступно.",
    }
}

fn cat_help(cat: &str) -> &'static str {
    match cat {
        "cat_quick" => "Быстрый старт: самые частые задачи одним выбором. Забыли пароль, спасти файлы, проверить защиту, диагностика, сохранить журнал на флешку. Если не уверены — начните отсюда.",
        "cat_parol" => "Пароли и доступ: сброс/разблокировка паролей Windows и Linux, встроенный Администратор, аудит хешей, поиск секретов.",
        "cat_disk" => "Диск и разделы: здоровье, монтирование, форматирование, клонирование, образы, разделы, LUKS.",
        "cat_boot" => "Восстановление загрузки: GRUB, загрузка Windows, initramfs, fstab, chroot, EFI.",
        "cat_recovery" => "Данные: проводник с копированием на флешку, восстановление удалённых/разделов, Корзина, LVM/RAID.",
        "cat_forensics" => "Форензика: хеши, строки, hex, таймлиния, журналы, автозапуск, история, реестр.",
        "cat_audit" => "Аудит: антивирус, YARA, руткиты, опасные права, целостность пакетов, подбор паролей.",
        "cat_diag" => "Диагностика: оборудование, датчики, сеть, защита (шифрование/Secure Boot/TPM).",
        "cat_sys" => "Система: сведения о ПК, список дисков, полный отчёт.",
        "cat_util" => "Утилиты: редактор, архивы, шифрование, base64, генератор паролей.",
        "cat_exit" => "Выход: командная строка, перезагрузка, выключение.",
        _ => "Выберите категорию и нажмите Enter.",
    }
}

fn target_of(aid: &str) -> Target {
    for c in categories() {
        for a in actions_of(c.id) { if a.id == aid { return a.target; } }
    }
    Target::Part
}

/// Индекс категории, которой принадлежит действие (для подсветки сайдбара).
fn cat_index_of_action(aid: &str) -> Option<usize> {
    for (i, c) in categories().iter().enumerate() {
        if actions_of(c.id).iter().any(|a| a.id == aid) { return Some(i); }
    }
    None
}

// ───────────────────────── Выполняемые операции ─────────────────────────
#[derive(Clone)]
enum Exec {
    Format(String, String), Fscheck(String), Wipe(String),
    Grubfix(String), Winboot(String), Benchmark(String), SmartTest(String), RecPart(String),
    LinReset(String, String), WinReset(String, String), WinAdmin(String, String), LinNewUser(String, String),
    CopyFiles(String, String, Vec<String>, String, String),
    // То'лқин 1
    Clone(String, String), RescueClone(String, String), ImgRestore(String, String), Image(String, String),
    InitramFS(String), PartAdd(String), PartDel(String, u32), PartResize(String, u32, String),
    EfiDel(String), Carve(String, String),
    // То'лқин 2
    WinEnable(String, String), WinBuiltin(String),
    // То'лқин 4
    ClamScan(String), Yara(String, String), Rootkit(String), Suid(String), Integrity(String), John(String),
    // Выход
    Reboot, Poweroff,
}

fn running_label(ex: &Exec) -> &'static str {
    match ex {
        Exec::Format(..)   => "Форматирование…",
        Exec::Fscheck(..)  => "Проверка файловой системы…",
        Exec::Wipe(..)     => "Очистка (может занять много времени)…",
        Exec::Grubfix(..)  => "Установка GRUB…",
        Exec::Winboot(..)  => "Починка загрузки Windows…",
        Exec::Benchmark(..)=> "Измерение скорости…",
        Exec::SmartTest(..)=> "Запуск теста SMART…",
        Exec::RecPart(..)  => "Поиск разделов…",
        Exec::CopyFiles(..)=> "Копирование файлов…",
        Exec::Clone(..)    => "Клонирование (dd)…",
        Exec::RescueClone(..) => "Спасение диска (ddrescue)…",
        Exec::ImgRestore(..)  => "Восстановление образа…",
        Exec::Image(..)    => "Создание образа…",
        Exec::InitramFS(..)=> "Пересоздание initramfs…",
        Exec::PartAdd(..) | Exec::PartDel(..) | Exec::PartResize(..) => "Изменение разделов…",
        Exec::EfiDel(..)   => "Удаление записи EFI…",
        Exec::Carve(..)    => "Carving удалённых файлов…",
        Exec::WinEnable(..) | Exec::WinBuiltin(..) => "Изменение учётной записи…",
        Exec::ClamScan(..) => "Сканирование ClamAV…",
        Exec::Yara(..)     => "YARA-сканирование…",
        Exec::Rootkit(..)  => "Поиск руткитов…",
        Exec::Suid(..)     => "Поиск опасных прав…",
        Exec::Integrity(..)=> "Проверка целостности…",
        Exec::John(..)     => "Аудит хешей (John)…",
        Exec::Reboot       => "Перезагрузка…",
        Exec::Poweroff     => "Выключение…",
        Exec::LinReset(..) | Exec::WinReset(..) | Exec::WinAdmin(..) | Exec::LinNewUser(..) => "Выполнение…",
    }
}

fn execute(ex: Exec) -> (bool, String) {
    let hint = next_step_hint(&ex);
    let r = match ex {
        Exec::Format(d, fs) => protools::format(&d, &fs, ""),
        Exec::Fscheck(d)    => protools::fscheck(&d),
        Exec::Wipe(d)       => protools::wipe(&d, "zero"),
        Exec::Grubfix(d)    => protools::grub_repair(&d),
        Exec::Winboot(d)    => protools::win_boot_fix(&d),
        Exec::Benchmark(d)  => protools::benchmark(&d),
        Exec::SmartTest(d)  => protools::smart_selftest(&d),
        Exec::RecPart(d)    => protools::recover_partition(&d),
        Exec::LinReset(d, u)   => reset::perform_linux_reset(&d, &u),
        Exec::WinReset(d, u)   => { let fs = protools::fstype_of(&d); winreset::reset_windows_password(&d, &fs, &[], &u) }
        Exec::WinAdmin(d, u)   => { let fs = protools::fstype_of(&d); winreset::make_admin_unlock(&d, &fs, &[], &u) }
        Exec::LinNewUser(d, u) => reset::create_linux_user(&d, &u),
        Exec::CopyFiles(d, fs, mounts, rel, dest) => {
            recover::copy_user_data(&d, &fs, &mounts, &rel, std::path::Path::new(&dest))
                .map(|(f, b)| {
                    let _ = std::process::Command::new("sync").status(); // сбросить на USB
                    format!("Скопировано: {f} файлов, {}. Можно извлечь USB.", recover::human(b))
                })
        }
        Exec::Clone(s, d)        => protools::clone(&s, &d),
        Exec::RescueClone(s, d)  => protools::rescue_clone(&s, &d),
        Exec::ImgRestore(img, d) => protools::image_restore(&img, &d),
        Exec::Image(d, dest)     => crate::backup::backup_to_image(&d, std::path::Path::new(&dest)),
        Exec::InitramFS(d)       => protools::initramfs_rebuild(&d),
        Exec::PartAdd(disk)      => protools::part_create(&disk, ""),
        Exec::PartDel(disk, n)   => protools::part_delete(&disk, n),
        Exec::PartResize(disk, n, sz) => protools::part_resize(&disk, n, &sz),
        Exec::EfiDel(n)          => protools::efi_delete(&n),
        Exec::Carve(d, out)      => protools::recover_deleted(&d, &out),
        Exec::WinEnable(d, u)    => { let fs = protools::fstype_of(&d); winreset::enable_unlock(&d, &fs, &[], &u) }
        Exec::WinBuiltin(d)      => { let fs = protools::fstype_of(&d); winreset::enable_builtin_admin(&d, &fs, &[]) }
        Exec::ClamScan(d)        => audit::clamscan(&d),
        Exec::Yara(r, t)         => audit::yara_scan(&r, &t),
        Exec::Rootkit(d)         => audit::rootkit_check(&d),
        Exec::Suid(d)            => audit::suid_audit(&d),
        Exec::Integrity(d)       => audit::integrity(&d),
        Exec::John(h)            => audit::john_crack(&h),
        Exec::Reboot             => { let _ = std::process::Command::new("sync").status(); std::process::Command::new("reboot").status().map(|_| "Перезагрузка…".to_string()).map_err(|e| format!("reboot: {e}")) }
        Exec::Poweroff           => { let _ = std::process::Command::new("sync").status(); std::process::Command::new("poweroff").status().map(|_| "Выключение…".to_string()).map_err(|e| format!("poweroff: {e}")) }
    };
    match r {
        Ok(m) if !hint.is_empty() => (true, format!("{m}\n\n→ {hint}")),
        Ok(m) => (true, m),
        Err(e) => (false, e),
    }
}

/// Подсказка «что делать дальше» после успешной операции — для удобства.
fn next_step_hint(ex: &Exec) -> &'static str {
    match ex {
        Exec::WinReset(..) => "Готово. Выключите ПК, извлеките USB и загрузитесь в Windows — пароль пустой (просто нажмите Enter).",
        Exec::LinReset(..) => "Готово. Перезагрузитесь в свою систему и войдите без пароля, затем задайте новый: passwd.",
        Exec::WinAdmin(..) | Exec::WinEnable(..) | Exec::WinBuiltin(..) => "Готово. Перезагрузитесь в Windows — учётная запись включена/с правами админа.",
        Exec::LinNewUser(..) => "Готово. Перезагрузитесь и войдите под новым пользователем, затем смените пароль: passwd.",
        Exec::CopyFiles(..) => "Файлы на флешке. Безопасно извлеките USB перед тем, как вынуть.",
        Exec::Image(..) | Exec::Clone(..) | Exec::RescueClone(..) => "Готово. Проверьте размер образа/копии на приёмнике.",
        Exec::Grubfix(..) | Exec::Winboot(..) | Exec::InitramFS(..) => "Готово. Перезагрузитесь и проверьте загрузку. USB можно извлечь.",
        _ => "",
    }
}

// ───────────────────────── Состояния ─────────────────────────
#[derive(Clone, Copy, PartialEq)]
enum InputKind { NewUser, Dest, ImgRestore, ImageDest, LuksPass, PartDel, PartResize, EfiDel, Carve, Binwalk,
    Hash, Strings, Hexview, Yara, John,
    Editor, Extract, Compress, Encrypt, Decrypt, Encode, Decode }

/// Режим проводника: навигация, просмотр файла или выбор флешки-приёмника.
enum BrowseMode {
    Nav,
    View { name: String, lines: Vec<String>, scroll: usize, binary: bool },
    Flash { targets: Vec<browse::FlashTarget>, fsel: usize },
}

enum State {
    Main,
    Cat(String),
    PickTarget { action: String, target: Target },
    PickTarget2 { action: String, src: String }, // приёмник для clone/rescueclone
    PickFs { dev: String },
    PickUser { action: String, dev: String, users: Vec<String> },
    #[allow(dead_code)] // eski oqim; endi copyfiles ham проводникни ochadi (fsbrowse)
    PickFolder { dev: String, fs: String, mounts: Vec<String>, folders: Vec<(String, String)> },
    Input { kind: InputKind, prompt: String, buf: String, ctx: Vec<String> },
    Console { argv: Vec<String>, cleanup: Vec<String> },
    Browse { dev: String, mp: PathBuf, root: PathBuf, rel: String, entries: Vec<browse::Entry>, marked: Vec<String>, msg: String, mode: BrowseMode },
    Confirm { title: String, msg: String, exec: Exec },
    Running(String),
    Info { title: String, body: String, scroll: usize },
    Result(bool, String),
}

struct Item { id: String, label: String, sub: String, danger: bool }
fn it(id: &str, label: &str, sub: &str, danger: bool) -> Item {
    Item { id: id.into(), label: label.into(), sub: sub.into(), danger }
}

/// Элементы ПРАВОЙ панели (содержимое) для текущего состояния.
fn items_for(state: &State, scan: &detect::Scan, disks: &[(String, String, String)]) -> Vec<Item> {
    match state {
        State::Main => Vec::new(), // справа — сводка, не список
        State::Cat(cat) => actions_of(cat).iter()
            .map(|a| it(&format!("act_{}", a.id), a.label, a.sub, a.danger)).collect(),
        State::PickTarget { target, .. } => {
            if matches!(target, Target::Disk) {
                disks.iter().map(|(path, size, model)|
                    it(&format!("dev:{path}"), &format!("{path}   {size}"), model, false)).collect()
            } else {
                scan.partitions.iter().map(|p| {
                    let (tag, l) = os_label(&p.os);
                    it(&format!("dev:{}", p.path),
                       &format!("{}   {}", p.path, p.size),
                       &format!("{tag} {l}{}", p.fstype.as_deref().map(|f| format!("  [{f}]")).unwrap_or_default()),
                       false)
                }).collect()
            }
        }
        State::PickTarget2 { .. } => {
            disks.iter().map(|(path, size, model)|
                it(&format!("dev:{path}"), &format!("{path}   {size}"), model, false)).collect()
        }
        State::PickFs { .. } => {
            [("ext4","Linux ext4"),("vfat","FAT32 / vfat"),("ntfs","Windows NTFS"),("btrfs","btrfs"),("xfs","xfs")]
                .iter().map(|(id, l)| it(&format!("fs:{id}"), l, "", false)).collect()
        }
        State::PickUser { users, .. } => users.iter().map(|u| it(&format!("user:{u}"), u, "", false)).collect(),
        State::PickFolder { folders, .. } => folders.iter()
            .map(|(label, rel)| it(&format!("fold:{rel}"), label, rel, false)).collect(),
        State::Confirm { .. } => vec![
            it("confirm_yes", "Да, продолжить", "", false),
            it("confirm_no",  "Отмена", "", true),
        ],
        State::Result(..) | State::Info { .. } => vec![it("ok", "ОК", "", false)],
        State::Input { .. } | State::Running(_) | State::Console { .. } | State::Browse { .. } => vec![],
    }
}

fn os_label(os: &detect::OsKind) -> (&'static str, String) {
    use detect::OsKind::*;
    match os {
        Windows { version_hint } => ("[WIN]", format!("Windows ({version_hint})")),
        Linux { distro }         => ("[LNX]", format!("Linux ({distro})")),
        EfiBoot { .. }           => ("[EFI]", "загрузчик EFI".into()),
        Data                     => ("[ДАН]", "раздел данных".into()),
        Unknown                  => ("[ ? ]", "неизвестно".into()),
    }
}

/// Какая категория активна (для подсветки сайдбара) и хлебные крошки.
fn active_cat(state: &State, main_sel: usize) -> usize {
    match state {
        State::Main => main_sel,
        State::Cat(cat) => categories().iter().position(|c| c.id == *cat).unwrap_or(0),
        State::PickTarget { action, .. } => cat_index_of_action(action).unwrap_or(0),
        State::PickTarget2 { action, .. } => cat_index_of_action(action).unwrap_or(0),
        State::PickUser { action, .. } => cat_index_of_action(action).unwrap_or(0),
        State::PickFs { .. } => cat_pos("cat_disk"),      // формат → Диск
        State::PickFolder { .. } => cat_pos("cat_recovery"),
        State::Browse { .. } => cat_pos("cat_recovery"),
        _ => main_sel,
    }
}

/// Индекс категории по её id (устойчиво к изменению порядка категорий).
fn cat_pos(id: &str) -> usize {
    categories().iter().position(|c| c.id == id).unwrap_or(0)
}

fn breadcrumb(state: &State) -> String {
    let catname = |c: &str| categories().into_iter().find(|x| x.id == c).map(|x| x.title.to_string()).unwrap_or_default();
    match state {
        State::Main => "Главное меню".into(),
        State::Cat(cat) => catname(cat),
        State::PickTarget { target, .. } => match target {
            Target::Disk => "Выберите диск".into(),
            Target::WinUser => "Раздел Windows".into(),
            Target::LinUser => "Раздел Linux".into(),
            _ => "Выберите раздел".into(),
        },
        State::PickTarget2 { .. } => "Выберите приёмник (диск)".into(),
        State::Console { .. } => "Консоль".into(),
        State::PickFs { .. } => "Файловая система".into(),
        State::PickUser { .. } => "Пользователь".into(),
        State::PickFolder { .. } => "Папка".into(),
        State::Input { prompt, .. } => prompt.clone(),
        State::Browse { .. } => "Проводник (обзор → копирование)".into(),
        State::Confirm { .. } => "Подтверждение".into(),
        State::Running(_) => "Выполнение".into(),
        State::Info { title, .. } => title.clone(),
        State::Result(ok, _) => if *ok { "Готово".into() } else { "Ошибка".into() },
    }
}

fn footer(state: &State) -> &'static str {
    match state {
        State::Main => " [↑↓] выбор · [Enter] открыть · [O] справка · [Q] выход ",
        State::Input { .. } => " печатайте текст · [Enter] подтвердить · [Esc] отмена ",
        State::Browse { mode: BrowseMode::View { .. }, .. } => " [↑↓]/[PgUp][PgDn] прокрутка · [←]/[Esc] назад ",
        State::Browse { mode: BrowseMode::Flash { .. }, .. } => " [↑↓] выбор флешки · [Enter] записать сюда · [Esc] отмена ",
        State::Browse { .. } => " [↑↓] выбор · [→] открыть · [←] назад · [Пробел] отметить · [A] всё · [C] на флешку · [Q] выход ",
        State::Running(_) => " подождите… ",
        State::Info { .. } => " [↑↓] прокрутка · [Enter]/[Esc] назад ",
        State::Confirm { .. } | State::Result(..) => " [↑↓] выбор · [Enter] подтвердить · [Esc] назад ",
        State::Cat(_) => " [↑↓] выбор · [Enter] открыть · [O] справка · [/] поиск · [Esc] назад ",
        _ => " [↑↓] выбор · [Enter] выбрать · [Esc] назад ",
    }
}

// ───────────────────────── Отрисовка ─────────────────────────
fn header_info(scan: &detect::Scan, disks: &[(String, String, String)]) -> String {
    let os = scan.partitions.iter()
        .find(|p| matches!(p.os, detect::OsKind::Linux{..} | detect::OsKind::Windows{..}))
        .map(|p| { let (t, l) = os_label(&p.os); format!("{t} {l}") })
        .unwrap_or_else(|| "ОС не найдена".into());
    format!("{os} · {} диск(ов)", disks.len())
}

/// Строит одну строку правой панели (содержимое).
fn content_lines(state: &State, scan: &detect::Scan, disks: &[(String, String, String)],
                 items: &[Item], sel: usize, query: &str, cw: usize, rows: usize) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    match state {
        State::Main => {
            out.push(format!("{BOLD}Добро пожаловать{RST}"));
            out.push(String::new());
            out.push(format!("{DIM}Выберите категорию слева и нажмите Enter. Новичкам — «* Быстрый старт».{RST}"));
            out.push(String::new());
            out.push(format!("{ACC}Обнаружено:{RST}"));
            if scan.partitions.is_empty() {
                out.push(format!("  {DIM}разделы не найдены (нужен root){RST}"));
            } else {
                for p in scan.partitions.iter().take(rows.saturating_sub(6)) {
                    let (t, l) = os_label(&p.os);
                    out.push(format!("  {} {}  {}", padr(&p.path, 16), padr(&p.size, 8), fit(&format!("{t} {l}"), cw.saturating_sub(28))));
                }
            }
            out.push(String::new());
            out.push(format!("{DIM}Дисков: {}{RST}", disks.len()));
        }
        State::Running(label) => {
            out.push(String::new());
            out.push(String::new());
            for l in wrap(label, cw.saturating_sub(2)) { out.push(format!("  {YEL}{BOLD}{l}{RST}")); }
            out.push(String::new());
            out.push(format!("  {DIM}Операция выполняется в фоне — интерфейс не завис.{RST}"));
        }
        State::Input { buf, kind, .. } => {
            out.push(String::new());
            let shown = if matches!(kind, InputKind::LuksPass) { "*".repeat(buf.chars().count()) } else { buf.clone() };
            out.push(format!("  > {}{REV} {RST}", fit(&shown, cw.saturating_sub(5))));
        }
        State::Confirm { title, msg, .. } => {
            out.push(String::new());
            for l in wrap(title, cw.saturating_sub(2)) { out.push(format!("  {BOLD}{l}{RST}")); }
            out.push(String::new());
            for l in wrap(msg, cw.saturating_sub(2)) { out.push(format!("  {RED}{l}{RST}")); }
            out.push(String::new());
            push_items(&mut out, items, sel, cw);
        }
        State::Result(ok, body) => {
            let col = if *ok { GRN } else { RED };
            out.push(format!("{col}{BOLD}{}{RST}", if *ok { "Успешно" } else { "Ошибка" }));
            out.push(String::new());
            for l in wrap(body, cw.saturating_sub(2)) { out.push(format!("  {l}")); }
            out.push(String::new());
            push_items(&mut out, items, sel, cw);
        }
        State::Info { body, scroll, .. } => {
            let lines: Vec<String> = body.lines().flat_map(|l| {
                let f = wrap(l, cw.saturating_sub(1));
                if f.is_empty() { vec![String::new()] } else { f }
            }).collect();
            let start = (*scroll).min(lines.len().saturating_sub(1));
            for l in lines.iter().skip(start).take(rows.saturating_sub(1)) { out.push(l.clone()); }
            if start + rows.saturating_sub(1) < lines.len() { out.push(format!("{DIM}↓ ещё… (↑/↓){RST}")); }
        }
        State::Browse { rel, entries, marked, msg, mode, .. } => {
            match mode {
                BrowseMode::View { name, lines, scroll, binary } => {
                    let kind = if *binary { "двоичный (hex)" } else { "текст" };
                    out.push(format!("{BOLD}Файл:{RST} {} {DIM}({kind}){RST}", fit(name, cw.saturating_sub(18))));
                    out.push(format!("{DIM}{}{RST}", "─".repeat(cw.saturating_sub(1))));
                    let avail = rows.saturating_sub(2).max(1);
                    let start = (*scroll).min(lines.len().saturating_sub(1));
                    for l in lines.iter().skip(start).take(avail) { out.push(fit(l, cw.saturating_sub(1))); }
                    if start + avail < lines.len() {
                        out.push(format!("{DIM}↓ ещё {} строк (PgDn){RST}", lines.len() - (start + avail)));
                    }
                }
                BrowseMode::Flash { targets, fsel } => {
                    out.push(format!("{BOLD}Куда записать отмеченное ({} шт.)?{RST}", marked.len()));
                    if !msg.is_empty() { out.push(format!("{RED}{}{RST}", fit(msg, cw.saturating_sub(1)))); }
                    out.push(format!("{ACC}[↑↓]{RST} выбрать флешку   {ACC}[Enter]{RST} записать сюда   {ACC}[Esc]{RST} отмена"));
                    out.push(format!("{DIM}Папка RESCUED на флешке создаётся автоматически.{RST}"));
                    out.push(String::new());
                    if targets.is_empty() {
                        out.push(format!("{RED}Флешка не найдена.{RST} Вставьте USB и нажмите [Esc], затем [C] снова."));
                    } else {
                        let avail = rows.saturating_sub(5).max(1);
                        let start = if *fsel >= avail { *fsel + 1 - avail } else { 0 };
                        for (i, t) in targets.iter().enumerate().skip(start).take(avail) {
                            let line = t.display();
                            if i == *fsel { out.push(format!("{ACCBG} > {}{RST}", padr(&strip_for_pad(&line), cw.saturating_sub(3)))); }
                            else { out.push(format!("   {line}")); }
                        }
                    }
                }
                BrowseMode::Nav => {
                    out.push(format!("{BOLD}Папка:{RST} /{}    {DIM}(отмечено: {}){RST}", fit(rel, cw.saturating_sub(24)), marked.len()));
                    if !msg.is_empty() { out.push(format!("{GRN}{}{RST}", fit(msg, cw.saturating_sub(1)))); }
                    out.push(format!("{ACC}[↑↓]{RST} выбор  {ACC}[→]{RST} открыть  {ACC}[←]{RST} назад  {ACC}[Пробел]{RST} отметить (x)"));
                    out.push(format!("{ACC}[A]{RST} отметить всё   {ACC}[C]{RST} копировать отмеченное на флешку   {ACC}[Q]{RST} выход"));
                    out.push(String::new());
                    let at_root = rel.is_empty();
                    let mut rowsv: Vec<String> = Vec::new();
                    if !at_root { rowsv.push("    ..  (на уровень выше)".into()); }
                    for e in entries {
                        let full = if rel.is_empty() { e.name.clone() } else { format!("{rel}/{}", e.name) };
                        let mk = if marked.contains(&full) { "x" } else { " " };
                        let tag = if e.is_dir { "> " } else { "  " };
                        let sz = if e.is_dir { String::new() } else { format!("  {}", recover::human(e.size)) };
                        rowsv.push(format!("[{mk}] {tag}{}{}", fit(&e.name, cw.saturating_sub(20)), sz));
                    }
                    let avail = rows.saturating_sub(5).max(1);
                    let start = if sel >= avail { sel + 1 - avail } else { 0 };
                    for (i, t) in rowsv.iter().enumerate().skip(start).take(avail) {
                        if i == sel { out.push(format!("{ACCBG} > {}{RST}", padr(&strip_for_pad(t), cw.saturating_sub(3)))); }
                        else { out.push(format!("   {t}")); }
                    }
                    if start + avail < rowsv.len() { out.push(format!("{DIM}↓ ещё…{RST}")); }
                }
            }
        }
        _ => {
            // Списки (действия / выбор). Фильтр по запросу — только в списке действий категории.
            let use_q = matches!(state, State::Cat(_)) && !query.is_empty();
            if use_q { out.push(format!("{CYN}/{query}{RST}")); }
            let filtered: Vec<&Item> = items.iter()
                .filter(|i| !use_q || i.label.to_lowercase().contains(&query.to_lowercase()))
                .collect();
            if filtered.is_empty() {
                out.push(format!("  {DIM}(ничего не найдено){RST}"));
            } else {
                let avail = rows.saturating_sub(if query.is_empty() {0} else {1}).max(1);
                let start = if sel >= avail { sel + 1 - avail } else { 0 };
                for (i, item) in filtered.iter().enumerate().skip(start).take(avail) {
                    push_one(&mut out, item, i == sel, cw);
                }
                if start + avail < filtered.len() { out.push(format!("  {DIM}↓ ещё…{RST}")); }
            }
        }
    }
    out
}

fn push_items(out: &mut Vec<String>, items: &[Item], sel: usize, cw: usize) {
    for (i, item) in items.iter().enumerate() { push_one(out, item, i == sel, cw); }
}
fn push_one(out: &mut Vec<String>, item: &Item, selected: bool, cw: usize) {
    let col = if item.danger { RED } else { "" };
    let lw = cw.saturating_sub(2);
    let label = fit(&item.label, lw.min(28));
    let line = if item.sub.is_empty() {
        format!("{}", label)
    } else {
        let sub = fit(&item.sub, lw.saturating_sub(vlen(&label) + 3));
        format!("{}   {DIM}{}{RST}", label, sub)
    };
    if selected {
        out.push(format!("{ACCBG} > {col}{}{RST}", padr(&strip_for_pad(&line), cw.saturating_sub(3))));
    } else {
        out.push(format!("   {col}{}{RST}", line));
    }
}
// для выделенной строки убираем внутренние ANSI (фон единый), оставляем текст
fn strip_for_pad(s: &str) -> String {
    // грубо удаляем ESC-последовательности
    let mut out = String::new();
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' { while let Some(&n) = chars.peek() { chars.next(); if n == 'm' { break; } } }
        else { out.push(c); }
    }
    out
}

fn render(out: &mut String, state: &State, scan: &detect::Scan, disks: &[(String, String, String)],
          items: &[Item], sel: usize, main_sel: usize, query: &str, w: u16, h: u16) {
    let w = w as usize; let h = h as usize;
    out.clear();
    out.push_str("\x1b[2J\x1b[H");

    // Узкий терминал → одноколоночный режим
    if w < 56 {
        render_narrow(out, state, scan, disks, items, sel, query, w, h);
        return;
    }

    let sw = (w / 4).clamp(16, 26);     // ширина сайдбара
    let cw = w.saturating_sub(sw + 7);  // ширина контента (│ _ sw _ │ _ cw _ │)
    // Строки: верх рамки + тело + СТРОКА-ПОДСКАЗКА (видимая) + низ рамки.
    // Подсказка на отдельной строке ВНУТРИ рамки — не теряется при overscan монитора.
    let body_h = h.saturating_sub(3);

    // Верхняя рамка с заголовком и инфо об ОС
    let title = " RescueKit ";
    let info = format!(" {} ", header_info(scan, disks));
    let fill = w.saturating_sub(2 + vlen(title) + vlen(&info)).max(0);
    out.push_str(&format!("{ACC}┌{BOLD}{title}{RST}{ACC}{}{}{ACC}┐{RST}\r\n",
        "─".repeat(fill), fit(&info, w)));

    // Левая панель (категории) и правая (контент)
    let cats = categories();
    let acat = active_cat(state, main_sel);
    let on_main = matches!(state, State::Main);
    let content = content_lines(state, scan, disks, items, sel, query, cw, body_h.saturating_sub(1));

    // строка-крошки сверху контента
    let crumb = breadcrumb(state);

    // сдвиг сайдбара, чтобы активная категория была видна на коротких консолях
    let cat_off = if acat >= body_h { acat + 1 - body_h } else { 0 };
    for row in 0..body_h {
        // левая ячейка
        let idx = row + cat_off;
        let left = if idx < cats.len() {
            let c = &cats[idx];
            let marker = if idx == acat { ">" } else { " " };
            let txt = format!("{marker} {}", c.title);
            if idx == acat && on_main {
                format!("{ACCBG}{}{RST}", padr(&txt, sw))
            } else if idx == acat {
                format!("{ACC}{}{RST}", padr(&txt, sw))
            } else {
                format!("{}", padr(&txt, sw))
            }
        } else {
            " ".repeat(sw)
        };
        // правая ячейка: первая строка — крошки, далее контент
        let right_raw = if row == 0 {
            format!("{BOLD}{CYN}{}{RST}", fit(&crumb, cw))
        } else {
            content.get(row - 1).cloned().unwrap_or_default()
        };
        // печатаем right_raw (с цветами) с добором пробелов по видимой длине
        let pad_extra = cw.saturating_sub(vlen(&strip_for_pad(&right_raw)));
        let right_colored = format!("{}{}", right_raw, " ".repeat(pad_extra));
        out.push_str(&format!("{ACC}│{RST} {} {ACC}│{RST} {} {ACC}│{RST}\r\n", left, right_colored));
    }

    // Строка-подсказка (ЯРКАЯ, отдельная строка внутри рамки — всегда видна).
    let f = footer(state);
    let inner = w.saturating_sub(4);
    out.push_str(&format!("{ACC}│{RST} {BOLD}{YEL}{}{RST} {ACC}│{RST}\r\n", padr(f.trim(), inner)));

    // Нижняя рамка (простая).
    out.push_str(&format!("{ACC}└{}┘{RST}", "─".repeat(w.saturating_sub(2))));
}

/// Одноколоночный режим для узких терминалов.
fn render_narrow(out: &mut String, state: &State, scan: &detect::Scan, disks: &[(String, String, String)],
                 items: &[Item], sel: usize, query: &str, w: usize, h: usize) {
    let iw = w.saturating_sub(2);
    out.push_str(&format!("{ACCBG}{}{RST}\r\n", padr(" RescueKit", w)));
    out.push_str(&format!(" {BOLD}{}{RST}\r\n", fit(&breadcrumb(state), iw)));
    out.push_str(&format!(" {DIM}{}{RST}\r\n", "─".repeat(iw)));
    if let State::Main = state {
        for (i, c) in categories().iter().enumerate() {
            let m = if i == sel { format!("{ACCBG} > {}{RST}", padr(c.title, iw.saturating_sub(3))) }
                    else { format!("   {}", c.title) };
            out.push_str(&format!("{m}\r\n"));
        }
    } else {
        for l in content_lines(state, scan, disks, items, sel, query, iw, h.saturating_sub(5)) {
            out.push_str(&format!(" {l}\r\n"));
        }
    }
    out.push_str(&format!(" {BOLD}{YEL}{}{RST}", fit(footer(state).trim(), iw)));
}

// ───────────────────────── Главный цикл ─────────────────────────
/// Код возврата: 10 = пользователь вышел в консоль (обёртка в профиле
/// прекращает перезапуск TUI и даёт shell). 0 — обычное завершение.
pub const QUIT_TO_SHELL: i32 = 10;

pub fn run() -> i32 {
    if unsafe { libc::isatty(0) } == 0 || unsafe { libc::isatty(1) } == 0 {
        crate::rklog::line("TUI: не TTY — запуск текстового меню");
        crate::menu::run();
        return 0;
    }
    let _guard = TermGuard::enter();
    crate::rklog::line("TUI: запуск (двухпанельный, termios raw)");

    let mut scan = detect::scan().unwrap_or(detect::Scan { partitions: vec![] });
    let disks = detect::list_disks();
    crate::rklog::line(&format!("TUI: {} разделов, {} дисков", scan.partitions.len(), disks.len()));

    let mut state = State::Main;
    let mut sel: usize = 0;       // выбор в правой панели / списке
    let mut main_sel: usize = 0;  // выбор категории (сайдбар, запоминается)
    let mut query = String::new();
    let mut searching = false;
    let mut pending: Option<Exec> = None;
    // Фоновая задача: (канал результата, время старта, базовая подпись). Длинные
    // операции выполняются в отдельном потоке, интерфейс не «зависает».
    let mut job: Option<(std::sync::mpsc::Receiver<(bool, String)>, std::time::Instant, String)> = None;
    let mut spin: usize = 0;
    let mut buf = String::with_capacity(16384);
    let mut out = std::io::stdout();
    let mut was_confirm = false;

    let quit_code = loop {
        let (w, h) = term_size();
        let items = items_for(&state, &scan, &disks);
        // отфильтрованная длина для ограничения sel
        let flen = if matches!(state, State::Cat(_)) && !query.is_empty() {
            items.iter().filter(|i| i.label.to_lowercase().contains(&query.to_lowercase())).count()
        } else { items.len() };
        if flen > 0 && sel >= flen { sel = flen - 1; }

        // Безопасность: при входе в подтверждение по умолчанию выделена «Отмена»
        let is_confirm = matches!(state, State::Confirm { .. });
        if is_confirm && !was_confirm { sel = flen.saturating_sub(1); }
        was_confirm = is_confirm;

        // Интерактивная консоль (chroot shell и т.п.): выйти из TUI, запустить, вернуться
        if let State::Console { argv, cleanup } = &state {
            let argv = argv.clone();
            let cleanup = cleanup.clone();
            run_console(&_guard, &argv);
            for p in cleanup.iter() { let _ = std::process::Command::new("umount").arg(p).status(); }
            state = State::Main; sel = 0;
            continue;
        }

        render(&mut buf, &state, &scan, &disks, &items, sel, main_sel, &query, w, h);
        let _ = out.write_all(buf.as_bytes());
        let _ = out.flush();

        if let State::Running(_) = &state {
            // Защита: Running без задачи (не должно случаться) — не зацикливаться.
            if pending.is_none() && job.is_none() {
                state = State::Result(false, "внутренняя ошибка: нет задачи".into()); sel = 0;
                continue;
            }
            // Запустить операцию в фоне (reboot/poweroff — синхронно, машина гаснет).
            if let Some(ex) = pending.take() {
                crate::rklog::line(&format!("TUI: выполнение {}", running_label(&ex)));
                if matches!(ex, Exec::Reboot | Exec::Poweroff) {
                    let (ok, msg) = execute(ex);
                    state = State::Result(ok, msg); sel = 0;
                    continue;
                }
                let base = running_label(&ex).to_string();
                let (tx, rx) = std::sync::mpsc::channel();
                std::thread::spawn(move || { let _ = tx.send(execute(ex)); });
                job = Some((rx, std::time::Instant::now(), base));
            }
            // Опрос результата + живая анимация (без «зависания» экрана).
            if let Some((rx, start, base)) = job.take() {
                match rx.try_recv() {
                    Ok((ok, msg)) => {
                        crate::rklog::line(&format!("TUI: результат ok={ok}"));
                        while read_byte_timeout(0).is_some() {} // сбросить клавиши, нажатые во время операции
                        state = State::Result(ok, msg); sel = 0;
                    }
                    Err(std::sync::mpsc::TryRecvError::Empty) => {
                        const FR: [char; 4] = ['|','/','-','\\']; // ASCII — виден на любом шрифте консоли
                        spin = (spin + 1) % FR.len();
                        let secs = start.elapsed().as_secs();
                        state = State::Running(format!(
                            "{base}   {}   {secs} с   (идёт работа — не выключайте ПК и не вынимайте USB)",
                            FR[spin]));
                        job = Some((rx, start, base));
                        input_ready_ms(180); // пауза ~0,18 с для анимации
                    }
                    Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                        while read_byte_timeout(0).is_some() {}
                        state = State::Result(false, "внутренняя ошибка: рабочий поток прерван".into());
                        sel = 0;
                    }
                }
            }
            continue;
        }

        let key = read_key();

        // Режим ввода текста
        if let State::Input { .. } = &state {
            handle_input_key(key, &mut state, &mut sel);
            continue;
        }

        // Режим поиска (набор запроса в категории)
        if searching {
            match key {
                Key::Enter | Key::Esc => { searching = false; }
                Key::Backspace => { query.pop(); sel = 0; }
                Key::Char(c) if !c.is_control() => { query.push(c); sel = 0; }
                _ => {}
            }
            continue;
        }

        // Просмотр текста — прокрутка
        if let State::Info { scroll, .. } = &mut state {
            match key {
                Key::Up => { if *scroll > 0 { *scroll -= 1; } }
                Key::Down => { *scroll += 1; }
                Key::Enter | Key::Esc | Key::Left | Key::Backspace
                | Key::Char('q') | Key::Char('Q') => { state = State::Main; sel = 0; }
                Key::Eof => { break QUIT_TO_SHELL; }
                _ => {}
            }
            continue;
        }

        // Файловый браузер
        if matches!(state, State::Browse { .. }) {
            browse_key(&mut state, &mut sel, key, h);
            continue;
        }

        match key {
            Key::Eof => { break QUIT_TO_SHELL; }
            Key::Char('o') | Key::Char('O') => {
                if matches!(state, State::Main) {
                    state = State::Info { title: "Справка по категории".into(), body: cat_help(categories()[main_sel].id).into(), scroll: 0 };
                    sel = 0;
                } else if matches!(state, State::Cat(_)) {
                    let id = if !query.is_empty() {
                        items.iter().filter(|i| i.label.to_lowercase().contains(&query.to_lowercase())).nth(sel).map(|i| i.id.clone())
                    } else { items.get(sel).map(|i| i.id.clone()) };
                    if let Some(aid) = id.as_deref().and_then(|i| i.strip_prefix("act_")) {
                        state = State::Info { title: "Как это работает (справка)".into(), body: help_for(aid).into(), scroll: 0 };
                        sel = 0;
                    }
                }
            }
            Key::Char('/') if matches!(state, State::Cat(_)) => { searching = true; query.clear(); sel = 0; }
            Key::Up => {
                if matches!(state, State::Main) { if main_sel > 0 { main_sel -= 1; } }
                else if sel > 0 { sel -= 1; }
            }
            Key::Down => {
                if matches!(state, State::Main) { if main_sel + 1 < categories().len() { main_sel += 1; } }
                else if sel + 1 < flen { sel += 1; }
            }
            Key::Char(c) if c.is_ascii_digit() && c != '0' && !matches!(state, State::Main) => {
                let idx = (c as u8 - b'1') as usize;
                if idx < flen { sel = idx; activate_sel(&mut state, &mut scan, &mut sel, &mut pending, &items, &query); }
            }
            Key::Enter | Key::Right => {
                if matches!(state, State::Main) {
                    let cat = categories()[main_sel].id.to_string();
                    state = State::Cat(cat); sel = 0; query.clear();
                } else {
                    activate_sel(&mut state, &mut scan, &mut sel, &mut pending, &items, &query);
                }
            }
            Key::Char('q') | Key::Char('Q') => {
                if matches!(state, State::Main) { break QUIT_TO_SHELL; } else { go_back(&mut state, &mut sel, &mut query, &mut main_sel); }
            }
            Key::Esc | Key::Left | Key::Backspace => {
                if matches!(state, State::Main) { break QUIT_TO_SHELL; } else { go_back(&mut state, &mut sel, &mut query, &mut main_sel); }
            }
            _ => {}
        }
    };
    crate::rklog::line(&format!("TUI: выход (код {quit_code})"));
    quit_code
}

/// Активирует выбранный элемент правой панели (с учётом фильтра).
fn activate_sel(state: &mut State, scan: &mut detect::Scan, sel: &mut usize,
                pending: &mut Option<Exec>, items: &[Item], query: &str) {
    // отобразить sel фильтрованного списка на реальный id
    let id: Option<String> = if matches!(state, State::Cat(_)) && !query.is_empty() {
        items.iter().filter(|i| i.label.to_lowercase().contains(&query.to_lowercase()))
            .nth(*sel).map(|i| i.id.clone())
    } else {
        items.get(*sel).map(|i| i.id.clone())
    };
    if let Some(id) = id { activate(&id, state, scan, sel, pending); }
}

fn handle_input_key(key: Key, state: &mut State, sel: &mut usize) {
    let State::Input { kind, buf, ctx, .. } = state else { return; };
    match key {
        Key::Enter => {
            let val = buf.trim().to_string();
            if val.is_empty() { *state = State::Main; *sel = 0; return; }
            let kind = *kind;
            let ctx = ctx.clone();
            let dev = ctx.first().cloned().unwrap_or_default();
            *state = match kind {
                InputKind::NewUser => State::Confirm {
                    title: format!("Создать нового админа «{val}»?"),
                    msg: "Без пароля, с правами sudo/wheel.".into(),
                    exec: Exec::LinNewUser(dev, val),
                },
                InputKind::Dest => {
                    let fs = ctx.get(1).cloned().unwrap_or_default();
                    let rel = ctx.get(2).cloned().unwrap_or_default();
                    let mounts: Vec<String> = ctx.iter().skip(3).cloned().collect();
                    State::Confirm {
                        title: format!("Скопировать «{rel}» в «{val}»?"),
                        msg: "Файлы будут скопированы на указанный путь.".into(),
                        exec: Exec::CopyFiles(dev, fs, mounts, rel, val),
                    }
                }
                InputKind::ImgRestore => State::Confirm {
                    title: format!("Восстановить {val} → {dev}?"),
                    msg: "ВНИМАНИЕ: устройство будет полностью перезаписано!".into(),
                    exec: Exec::ImgRestore(val, dev),
                },
                InputKind::ImageDest => State::Confirm {
                    title: format!("Создать образ {dev} → {val}?"),
                    msg: "Чтение устройства в файл (может быть большим).".into(),
                    exec: Exec::Image(dev, val),
                },
                InputKind::LuksPass => {
                    let name = format!("rk-{}", dev.rsplit('/').next().unwrap_or("luks"));
                    res_or_err(protools::luks_open(&dev, &name, &val))
                }
                InputKind::PartDel => match val.parse::<u32>() {
                    Ok(n) => State::Confirm { title: format!("Удалить раздел {}?", protools::part_path(&dev, n)), msg: "Раздел будет удалён из таблицы.".into(), exec: Exec::PartDel(dev, n) },
                    Err(_) => State::Result(false, "Введите номер раздела (число)".into()),
                },
                InputKind::PartResize => {
                    let mut p = val.split_whitespace();
                    match (p.next().and_then(|s| s.parse::<u32>().ok()), p.next()) {
                        (Some(n), Some(sz)) => State::Confirm { title: format!("Изменить {} до {sz}?", protools::part_path(&dev, n)), msg: "parted resizepart.".into(), exec: Exec::PartResize(dev, n, sz.to_string()) },
                        _ => State::Result(false, "Формат: <номер> <размер>, напр.: 2 50GB".into()),
                    }
                }
                InputKind::EfiDel => State::Confirm { title: format!("Удалить запись EFI {val}?"), msg: "efibootmgr -B".into(), exec: Exec::EfiDel(val) },
                InputKind::Carve => State::Confirm { title: format!("Carving {dev} → {val}?"), msg: "photorec восстановит удалённые файлы в папку.".into(), exec: Exec::Carve(dev, val) },
                InputKind::Binwalk => info_or_err(protools::binwalk_scan(&val)),
                InputKind::Hash    => info_or_err(forensics::hash_file(&val)),
                InputKind::Strings => info_or_err(forensics::strings_of(&val)),
                InputKind::Hexview => info_or_err(forensics::hexview(&val)),
                InputKind::Yara => {
                    let mut p = val.splitn(2, ' ');
                    match (p.next(), p.next()) {
                        (Some(r), Some(t)) if !t.trim().is_empty() => State::Confirm { title: "Запустить YARA?".into(), msg: format!("правила: {r}, цель: {}", t.trim()), exec: Exec::Yara(r.to_string(), t.trim().to_string()) },
                        _ => State::Result(false, "Формат: <правила> <цель>".into()),
                    }
                }
                InputKind::John => State::Confirm { title: "Запустить John the Ripper?".into(), msg: format!("файл хешей: {val}"), exec: Exec::John(val) },
                InputKind::Editor => State::Console { argv: vec!["sh".into(), "-c".into(), "nano \"$1\" 2>/dev/null || vi \"$1\"".into(), "sh".into(), val], cleanup: vec![] },
                InputKind::Extract => res_or_err(util::extract(&val)),
                InputKind::Compress => { let mut p = val.splitn(2, ' ');
                    match (p.next(), p.next()) { (Some(o), Some(s)) if !s.trim().is_empty() => res_or_err(util::compress(o, s.trim())), _ => State::Result(false, "Формат: <архив> <источник>".into()) } }
                InputKind::Encrypt => { let mut p = val.splitn(2, ' ');
                    match (p.next(), p.next()) { (Some(f), Some(pw)) if !pw.trim().is_empty() => res_or_err(util::gpg_encrypt(f, pw.trim())), _ => State::Result(false, "Формат: <файл> <пароль>".into()) } }
                InputKind::Decrypt => { let mut p = val.splitn(2, ' ');
                    match (p.next(), p.next()) { (Some(f), Some(pw)) if !pw.trim().is_empty() => res_or_err(util::gpg_decrypt(f, pw.trim())), _ => State::Result(false, "Формат: <файл.gpg> <пароль>".into()) } }
                InputKind::Encode => info_or_err(util::encode(&val)),
                InputKind::Decode => info_or_err(util::decode(&val)),
            };
            *sel = 0;
        }
        Key::Esc => { *state = State::Main; *sel = 0; }
        Key::Backspace => { buf.pop(); }
        Key::Char(c) if !c.is_control() => { buf.push(c); }
        _ => {}
    }
}

fn go_back(state: &mut State, sel: &mut usize, query: &mut String, main_sel: &mut usize) {
    let next = match &*state {
        State::Main => None,
        State::Cat(_) => Some(State::Main),
        s => {
            // из пикеров/диалогов — обратно в категорию
            let idx = active_cat(s, *main_sel);
            *main_sel = idx;
            Some(State::Cat(categories()[idx].id.to_string()))
        }
    };
    if let Some(n) = next { *state = n; }
    *sel = 0; query.clear();
}

fn activate(id: &str, state: &mut State, scan: &mut detect::Scan, sel: &mut usize, pending: &mut Option<Exec>) {
    *sel = 0;
    match id {
        "ok" | "confirm_no" => { *state = State::Main; }
        "confirm_yes" => {
            if let State::Confirm { exec, .. } = state {
                let ex = exec.clone();
                *state = State::Running(running_label(&ex).to_string());
                *pending = Some(ex);
            }
        }
        _ if id.starts_with("act_") => { start_action(&id[4..], state, scan); }
        _ if id.starts_with("dev:") => {
            let dev = id[4..].to_string();
            match state {
                State::PickTarget { action, .. } => { let action = action.clone(); target_chosen(&action, dev, state, scan); }
                State::PickTarget2 { action, src } => {
                    let (action, src) = (action.clone(), src.clone());
                    if src == dev {
                        *state = State::Result(false, "Источник и приёмник совпадают".into());
                    } else {
                        let (verb, exec) = if action == "rescueclone" {
                            ("Спасти", Exec::RescueClone(src.clone(), dev.clone()))
                        } else {
                            ("Клонировать", Exec::Clone(src.clone(), dev.clone()))
                        };
                        *state = State::Confirm {
                            title: format!("{verb}: {src} → {dev}?"),
                            msg: "ВНИМАНИЕ: приёмник будет полностью перезаписан!".into(),
                            exec,
                        };
                    }
                }
                _ => {}
            }
        }
        _ if id.starts_with("fs:") => {
            let fs = id[3..].to_string();
            if let State::PickFs { dev } = state {
                let dev = dev.clone();
                *state = State::Confirm {
                    title: format!("Форматировать {dev} в {fs}?"),
                    msg: "ВНИМАНИЕ: все данные на разделе будут удалены!".into(),
                    exec: Exec::Format(dev, fs),
                };
            }
        }
        _ if id.starts_with("user:") => {
            let user = id[5..].to_string();
            if let State::PickUser { action, dev, .. } = state {
                let (action, dev) = (action.clone(), dev.clone());
                let (title, msg, exec) = match action.as_str() {
                    "winreset" => (format!("Сбросить пароль Windows для «{user}»?"), "Работает для ЛОКАЛЬНОЙ учётки. Если это аккаунт Microsoft (вход по email) — сброс не поможет. Резерв сохраняется.".into(), Exec::WinReset(dev, user)),
                    "winadmin" => (format!("Сделать «{user}» администратором?"), "Учётная запись будет разблокирована.".into(), Exec::WinAdmin(dev, user)),
                    "winenable" => (format!("Включить/разблокировать «{user}»?"), "Учётная запись Windows будет включена.".into(), Exec::WinEnable(dev, user)),
                    _ => (format!("Сбросить пароль Linux для «{user}»?"), "Резерв: shadow.rescuekit.bak".into(), Exec::LinReset(dev, user)),
                };
                *state = State::Confirm { title, msg, exec };
            }
        }
        _ if id.starts_with("fold:") => {
            let rel = id[5..].to_string();
            if let State::PickFolder { dev, fs, mounts, .. } = state {
                let (dev, fs, mounts) = (dev.clone(), fs.clone(), mounts.clone());
                let mut ctx = vec![dev, fs, rel];
                ctx.extend(mounts);
                *state = State::Input { kind: InputKind::Dest, prompt: "Куда сохранить? (напр. /mnt/usb)".into(), buf: String::new(), ctx };
            }
        }
        _ => {}
    }
}

fn start_action(aid: &str, state: &mut State, scan: &detect::Scan) {
    // «Tez boshlash» tugmalari (q_<real>) — haqiqiy amalga yo'naltiramiz.
    let aid = aid.strip_prefix("q_").unwrap_or(aid);
    match aid {
        "efilist"  => { *state = info_or_err(protools::efi_list()); return; }
        "savelogs" => { *state = info_or_err(save_logs_to_usb()); return; }
        "lvm"      => { *state = info_or_err(protools::lvm_raid_scan()); return; }
        "hwreport" => { *state = info_or_err(protools::hw_report()); return; }
        "sensors"  => { *state = info_or_err(protools::sensors()); return; }
        "net"      => { *state = State::Info { title: "Сеть".into(), body: net::text(), scroll: 0 }; return; }
        "protect"  => { *state = State::Info { title: "Защита".into(), body: protect::text(scan), scroll: 0 }; return; }
        "sysinfo"  => { *state = State::Info { title: "Система".into(), body: sysinfo::text(), scroll: 0 }; return; }
        "diskinfo" => { *state = State::Info { title: "Диски".into(), body: disk::text(), scroll: 0 }; return; }
        "efidel"   => { *state = State::Input { kind: InputKind::EfiDel, prompt: "Номер записи EFI (напр. 0003)".into(), buf: String::new(), ctx: vec![] }; return; }
        "binwalk"  => { *state = State::Input { kind: InputKind::Binwalk, prompt: "Путь к файлу для анализа".into(), buf: String::new(), ctx: vec![] }; return; }
        "hash"     => { *state = State::Input { kind: InputKind::Hash, prompt: "Путь к файлу/папке".into(), buf: String::new(), ctx: vec![] }; return; }
        "fstrings" => { *state = State::Input { kind: InputKind::Strings, prompt: "Путь к файлу (strings)".into(), buf: String::new(), ctx: vec![] }; return; }
        "hexview"  => { *state = State::Input { kind: InputKind::Hexview, prompt: "Путь к файлу (hex)".into(), buf: String::new(), ctx: vec![] }; return; }
        "yara"     => { *state = State::Input { kind: InputKind::Yara, prompt: "<правила> <цель> (через пробел)".into(), buf: String::new(), ctx: vec![] }; return; }
        "john"     => { *state = State::Input { kind: InputKind::John, prompt: "Путь к файлу хешей".into(), buf: String::new(), ctx: vec![] }; return; }
        // То'лқин 5
        "fullreport" => { *state = State::Info { title: "Полный отчёт".into(), body: util::full_report(), scroll: 0 }; return; }
        "genpass"  => { *state = info_or_err(util::genpass(20)); return; }
        "editor"   => { *state = State::Input { kind: InputKind::Editor, prompt: "Путь к файлу для редактирования".into(), buf: String::new(), ctx: vec![] }; return; }
        "extract"  => { *state = State::Input { kind: InputKind::Extract, prompt: "Путь к архиву".into(), buf: String::new(), ctx: vec![] }; return; }
        "compress" => { *state = State::Input { kind: InputKind::Compress, prompt: "<архив> <источник>".into(), buf: String::new(), ctx: vec![] }; return; }
        "encrypt"  => { *state = State::Input { kind: InputKind::Encrypt, prompt: "<файл> <пароль>".into(), buf: String::new(), ctx: vec![] }; return; }
        "decrypt"  => { *state = State::Input { kind: InputKind::Decrypt, prompt: "<файл.gpg> <пароль>".into(), buf: String::new(), ctx: vec![] }; return; }
        "encode"   => { *state = State::Input { kind: InputKind::Encode, prompt: "Текст для кодирования".into(), buf: String::new(), ctx: vec![] }; return; }
        "decode"   => { *state = State::Input { kind: InputKind::Decode, prompt: "Base64 для декодирования".into(), buf: String::new(), ctx: vec![] }; return; }
        // Выход
        "shell"    => { *state = State::Console { argv: vec!["/bin/sh".into()], cleanup: vec![] }; return; }
        "reboot"   => { *state = State::Confirm { title: "Перезагрузить компьютер?".into(), msg: "Все несохранённые действия завершатся.".into(), exec: Exec::Reboot }; return; }
        "poweroff" => { *state = State::Confirm { title: "Выключить компьютер?".into(), msg: "Извлеките носитель после выключения.".into(), exec: Exec::Poweroff }; return; }
        _ => {}
    }
    // QULAYLIK: agar bo'lim bitta bo'lsa — tanlashni so'ramay, to'g'ridan davom etamiz.
    let tgt = target_of(aid);
    if matches!(tgt, Target::Part | Target::WinUser | Target::LinUser)
        && scan.partitions.len() == 1 {
        let dev = scan.partitions[0].path.clone();
        target_chosen(aid, dev, state, scan);
        return;
    }
    *state = State::PickTarget { action: aid.to_string(), target: tgt };
}

fn target_chosen(action: &str, dev: String, state: &mut State, _scan: &detect::Scan) {
    match action {
        "format"  => *state = State::PickFs { dev },
        "fscheck" => *state = State::Confirm { title: format!("Проверить/починить {dev}?"), msg: "Файловая система будет восстановлена.".into(), exec: Exec::Fscheck(dev) },
        "badblocks" => *state = info_or_err(protools::badblocks(&dev)),
        "wipe"    => *state = State::Confirm { title: format!("ПОЛНОСТЬЮ очистить {dev}?"), msg: "ВНИМАНИЕ: все данные будут стёрты без возможности возврата!".into(), exec: Exec::Wipe(dev) },
        "grubfix" => *state = State::Confirm { title: format!("Установить GRUB на {dev}?"), msg: "Будет выполнен chroot в целевую систему.".into(), exec: Exec::Grubfix(dev) },
        "winboot" => *state = State::Confirm { title: format!("Починить загрузку Windows на {dev}?"), msg: "ntfsfix + hiberfile + EFI".into(), exec: Exec::Winboot(dev) },
        "smart"   => *state = info_or_err(smart_summary(&dev)),
        "smarttest" => *state = State::Confirm { title: format!("Запустить тест SMART на {dev}?"), msg: "Будет запущен короткий самотест.".into(), exec: Exec::SmartTest(dev) },
        "partlist" => *state = info_or_err(protools::part_list(&dev)),
        "benchmark" => *state = State::Confirm { title: format!("Тест скорости {dev}?"), msg: "Будет измерена скорость чтения.".into(), exec: Exec::Benchmark(dev) },
        "recpart" => *state = State::Confirm { title: format!("Анализ восстановления разделов {dev}?"), msg: "Сканирование testdisk.".into(), exec: Exec::RecPart(dev) },
        "browse"  => *state = open_browser(&dev),
        "fsbrowse" => *state = open_browser(&dev),
        // То'лқин 1
        "nvme"     => *state = info_or_err(protools::nvme_health(&dev)),
        "du"       => *state = info_or_err(protools::disk_usage(&dev)),
        "fstabfix" => *state = info_or_err(protools::fstab_check(&dev)),
        "recycle"  => *state = info_or_err(protools::recycle_list(&dev)),
        "mount"    => *state = res_or_err(protools::mount_part(&dev, false)),
        "mountrw"  => *state = res_or_err(protools::mount_part(&dev, true)),
        "unmount"  => *state = res_or_err(protools::unmount_part(&dev)),
        "luks"     => *state = State::Input { kind: InputKind::LuksPass, prompt: format!("Пароль LUKS для {dev}"), buf: String::new(), ctx: vec![dev] },
        "image"    => *state = State::Input { kind: InputKind::ImageDest, prompt: "Куда сохранить образ (напр. /mnt/usb/disk.img)".into(), buf: String::new(), ctx: vec![dev] },
        "imgrestore" => *state = State::Input { kind: InputKind::ImgRestore, prompt: "Путь к образу (.img или .img.gz)".into(), buf: String::new(), ctx: vec![dev] },
        "carve"    => *state = State::Input { kind: InputKind::Carve, prompt: "Папка для восстановленных файлов (напр. /mnt/usb/carve)".into(), buf: String::new(), ctx: vec![dev] },
        "partadd"  => *state = State::Confirm { title: format!("Создать раздел на {dev}?"), msg: "sfdisk: append в таблицу или новая DOS-таблица.".into(), exec: Exec::PartAdd(dev) },
        "partdel"  => *state = State::Input { kind: InputKind::PartDel, prompt: format!("Номер раздела для удаления на {dev}"), buf: String::new(), ctx: vec![dev] },
        "resize"   => *state = State::Input { kind: InputKind::PartResize, prompt: format!("Раздел и размер на {dev} (напр. 2 50GB)"), buf: String::new(), ctx: vec![dev] },
        "initramfs"=> *state = State::Confirm { title: format!("Пересоздать initramfs на {dev}?"), msg: "chroot в целевую систему (mkinitcpio/dracut/…).".into(), exec: Exec::InitramFS(dev) },
        "clone"    => *state = State::PickTarget2 { action: "clone".into(), src: dev },
        "rescueclone" => *state = State::PickTarget2 { action: "rescueclone".into(), src: dev },
        "chrootsh" => match protools::chroot_prepare(&dev) {
            Ok((root, cleanup)) => *state = State::Console { argv: vec!["chroot".into(), root, "/bin/sh".into()], cleanup },
            Err(e) => *state = State::Result(false, e),
        },
        "linnewuser" => { *state = State::Input { kind: InputKind::NewUser, prompt: "Имя нового админ-пользователя".into(), buf: String::new(), ctx: vec![dev] }; }
        // «Копировать папки на USB» теперь открывает тот же проводник с авто-поиском
        // флешки (ручной ввод пути больше не нужен).
        "copyfiles" => *state = open_browser(&dev),
        "linreset" => {
            let fs = protools::fstype_of(&dev);
            let users: Vec<String> = reset::users_on(&dev, &fs, &[]).into_iter().map(|u| u.name).collect();
            if users.is_empty() { *state = State::Result(false, format!("На {dev} не найдено пользователей (это Linux?)."));
            } else { *state = State::PickUser { action: action.to_string(), dev, users }; }
        }
        "winreset" | "winadmin" | "winenable" => {
            let fs = protools::fstype_of(&dev);
            match winreset::list_windows_users(&dev, &fs, &[]) {
                Ok(users) if !users.is_empty() => *state = State::PickUser { action: action.to_string(), dev, users },
                Ok(_) => *state = State::Result(false, "Пользователи Windows не найдены.".into()),
                Err(e) => *state = State::Result(false, format!("Не удалось прочитать Windows: {e}")),
            }
        }
        // То'лқин 2
        "winbuiltin" => *state = State::Confirm { title: format!("Включить встроенного Администратора на {dev}?"), msg: "Аккаунт Administrator будет включён, пароль очищен.".into(), exec: Exec::WinBuiltin(dev) },
        "winhashes"  => *state = info_or_err(winreset::windows_hashes(&dev, &protools::fstype_of(&dev), &[])),
        "linhashes"  => *state = info_or_err(secrets::linux_hashes(&dev)),
        "findsecrets"=> *state = info_or_err(secrets::find_secrets(&dev)),
        // То'лқин 3 — форензика (bo'lim)
        "timeline"   => *state = info_or_err(forensics::timeline(&dev)),
        "linlogs"    => *state = info_or_err(forensics::linux_logs(&dev)),
        "winevt"     => *state = info_or_err(forensics::windows_events(&dev)),
        "autoruns"   => *state = info_or_err(forensics::autoruns(&dev)),
        "fhistory"   => *state = info_or_err(forensics::history(&dev)),
        "winreg"     => *state = info_or_err(forensics::registry_view(&dev)),
        // То'лқин 4 — аудит (bo'lim)
        "clamscan"   => *state = State::Confirm { title: format!("Запустить ClamAV на {dev}?"), msg: "Рекурсивный скан (может быть долгим).".into(), exec: Exec::ClamScan(dev) },
        "rootkit"    => *state = State::Confirm { title: format!("Проверить {dev} на руткиты?"), msg: "chkrootkit -r".into(), exec: Exec::Rootkit(dev) },
        "suid"       => *state = State::Confirm { title: format!("Аудит прав на {dev}?"), msg: "Поиск SUID/SGID и world-writable.".into(), exec: Exec::Suid(dev) },
        "integrity"  => *state = State::Confirm { title: format!("Проверить целостность пакетов {dev}?"), msg: "chroot: rpm/debsums/pacman.".into(), exec: Exec::Integrity(dev) },
        _ => *state = State::Main,
    }
}

#[allow(dead_code)]
fn part_fs_mounts(scan: &detect::Scan, dev: &str) -> (String, Vec<String>) {
    if let Some(p) = scan.partitions.iter().find(|p| p.path == dev) {
        (p.fstype.clone().unwrap_or_default(), p.existing_mounts.clone())
    } else { (protools::fstype_of(dev), vec![]) }
}

fn smart_summary(dev: &str) -> Result<String, String> {
    match std::process::Command::new("smartctl").args(["-a", dev]).output() {
        Ok(o) if !o.stdout.is_empty() => Ok(String::from_utf8_lossy(&o.stdout).into_owned()),
        _ => Ok(disk::text()),
    }
}

fn info_or_err(r: Result<String, String>) -> State {
    match r {
        Ok(m) => State::Info { title: "Результат".into(), body: m, scroll: 0 },
        Err(e) => State::Result(false, e),
    }
}

fn res_or_err(r: Result<String, String>) -> State {
    match r { Ok(m) => State::Result(true, m), Err(e) => State::Result(false, e) }
}

fn parent_rel(rel: &str) -> String {
    match rel.rfind('/') { Some(i) => rel[..i].to_string(), None => String::new() }
}

/// Полный относительный путь выбранной записи (с учётом строки «.. наверх»).
fn full_rel(rel: &str, name: &str) -> String {
    if rel.is_empty() { name.to_string() } else { format!("{rel}/{name}") }
}

/// Обработка клавиш проводника — навигация, просмотр файла, выбор флешки.
fn browse_key(state: &mut State, sel: &mut usize, key: Key, h: u16) {
    let State::Browse { dev, mp, root, rel, entries, marked, msg, mode } = state else { return };

    // ── Режим просмотра файла ──
    if let BrowseMode::View { lines, scroll, .. } = mode {
        let page = (h as usize).saturating_sub(7).max(1);
        match key {
            Key::Up => { if *scroll > 0 { *scroll -= 1; } }
            Key::Down => { if *scroll + 1 < lines.len() { *scroll += 1; } }
            Key::PgUp => { *scroll = scroll.saturating_sub(page); }
            Key::PgDn => { *scroll = (*scroll + page).min(lines.len().saturating_sub(1)); }
            Key::Home => { *scroll = 0; }
            Key::End => { *scroll = lines.len().saturating_sub(1); }
            Key::Esc | Key::Left | Key::Backspace
            | Key::Char('q') | Key::Char('Q') => { *mode = BrowseMode::Nav; }
            _ => {}
        }
        return;
    }

    // ── Режим выбора флешки-приёмника ──
    if let BrowseMode::Flash { targets, fsel } = mode {
        match key {
            Key::Up => { if *fsel > 0 { *fsel -= 1; } }
            Key::Down => { if *fsel + 1 < targets.len() { *fsel += 1; } }
            Key::Esc | Key::Left | Key::Char('q') | Key::Char('Q') => {
                msg.clear(); *mode = BrowseMode::Nav;
            }
            Key::Enter | Key::Right => {
                if let Some(t) = targets.get(*fsel) {
                    match browse::mount_target(t, "RESCUED") {
                        Ok(dest) => match browse::copy_marked(root, marked, &dest) {
                            Ok((f, b)) => {
                                // ВАЖНО: сбросить кэш на флешку, чтобы данные не потерялись
                                // при извлечении USB без размонтирования.
                                let _ = std::process::Command::new("sync").status();
                                let free = browse::free_space(&dest);
                                *msg = format!("Скопировано {f} файлов ({}) → {}:/RESCUED · свободно {free}. Можно извлечь USB.",
                                    recover::human(b), t.dev);
                                marked.clear(); *mode = BrowseMode::Nav;
                            }
                            Err(e) => { *msg = format!("Ошибка копирования: {e}"); }
                        },
                        Err(e) => { *msg = format!("Ошибка монтирования: {e}"); }
                    }
                }
            }
            _ => {}
        }
        return;
    }

    // ── Режим навигации ──
    let offset = if rel.is_empty() { 0 } else { 1 }; // строка «.. наверх»
    let total = entries.len() + offset;
    // индекс записи под курсором (None = строка «наверх»)
    let cur_entry = |s: usize| -> Option<usize> {
        if offset == 1 && s == 0 { None } else { Some(s - offset) }
    };
    // Только стрелки: ↑↓ выбор, → войти/открыть, ← назад. Без буквенного управления.
    match key {
        Key::Up => { if *sel > 0 { *sel -= 1; } }
        Key::Down => { if *sel + 1 < total { *sel += 1; } }
        Key::Home => { *sel = 0; }
        Key::End => { *sel = total.saturating_sub(1); }
        Key::PgUp => { *sel = sel.saturating_sub((h as usize).saturating_sub(9).max(1)); }
        Key::PgDn => { *sel = (*sel + (h as usize).saturating_sub(9).max(1)).min(total.saturating_sub(1)); }
        // Space — отметить/снять (файл ИЛИ папка), курсор вниз
        Key::Char(' ') => {
            if let Some(idx) = cur_entry(*sel) {
                if let Some(e) = entries.get(idx) {
                    let full = full_rel(rel, &e.name);
                    if let Some(p) = marked.iter().position(|x| x == &full) { marked.remove(p); } else { marked.push(full); }
                    if *sel + 1 < total { *sel += 1; }
                    msg.clear();
                }
            }
        }
        // → или Enter — войти в папку или открыть файл на просмотр
        Key::Right | Key::Enter => {
            match cur_entry(*sel) {
                None => { *rel = parent_rel(rel); *entries = browse::list(&root.join(&*rel)); *sel = 0; msg.clear(); }
                Some(idx) => if let Some(e) = entries.get(idx) {
                    if e.is_dir {
                        *rel = full_rel(rel, &e.name);
                        *entries = browse::list(&root.join(&*rel)); *sel = 0; msg.clear();
                    } else {
                        let p = root.join(full_rel(rel, &e.name));
                        let (lines, binary) = browse::read_file_preview(&p);
                        *mode = BrowseMode::View { name: e.name.clone(), lines, scroll: 0, binary };
                    }
                }
            }
        }
        // ← / Backspace — на уровень выше (в корне — выход)
        Key::Left | Key::Backspace => {
            if rel.is_empty() { browse::close(mp); *state = State::Main; *sel = 0; return; }
            *rel = parent_rel(rel); *entries = browse::list(&root.join(&*rel)); *sel = 0; msg.clear();
        }
        // a — отметить/снять всё в текущей папке
        Key::Char('a') | Key::Char('A') => {
            let all: Vec<String> = entries.iter().map(|e| full_rel(rel, &e.name)).collect();
            if all.is_empty() {
                *msg = "В этой папке нечего отмечать.".into();
                return;
            }
            let already = all.iter().all(|f| marked.contains(f));
            if already {
                marked.retain(|m| !all.contains(m));
                *msg = "Снята отметка со всех в этой папке.".into();
            } else {
                for f in all { if !marked.contains(&f) { marked.push(f); } }
                *msg = format!("Отмечено всё в папке. Всего отмечено: {}", marked.len());
            }
        }
        // c — перейти к выбору флешки и копированию отмеченного
        Key::Char('c') | Key::Char('C') => {
            if marked.is_empty() {
                *msg = "Ничего не отмечено. Нажмите Space (пробел) на файле/папке, затем c — копировать.".into();
            } else {
                // Не предлагаем сам читаемый раздел как приёмник.
                let src = std::fs::canonicalize(&*dev).map(|p| p.to_string_lossy().to_string()).unwrap_or_else(|_| dev.clone());
                let mut targets = browse::detect_flash_targets();
                targets.retain(|t| {
                    let d = std::fs::canonicalize(&t.dev).map(|p| p.to_string_lossy().to_string()).unwrap_or_else(|_| t.dev.clone());
                    d != src && t.dev != *dev
                });
                msg.clear();
                *mode = BrowseMode::Flash { targets, fsel: 0 };
            }
        }
        // Esc или q — выход из проводника
        Key::Esc | Key::Char('q') | Key::Char('Q') | Key::Eof => {
            browse::close(mp); *state = State::Main; *sel = 0;
        }
        _ => {}
    }
}

/// Открывает файловый браузер для раздела.
fn open_browser(dev: &str) -> State {
    match browse::open(dev) {
        Ok((mp, root)) => {
            let entries = browse::list(&root);
            State::Browse { dev: dev.to_string(), mp, root, rel: String::new(), entries, marked: Vec::new(), msg: String::new(), mode: BrowseMode::Nav }
        }
        Err(e) => State::Result(false, e),
    }
}

/// Журналы RescueKit (диагностика) на USB-флешку — для разбора проблем.
/// Находит флешку автоматически (первая съёмная), копирует все логи в папку.
fn save_logs_to_usb() -> Result<String, String> {
    // Собираем журналы заранее — один раз.
    let srcs: Vec<&std::path::Path> = ["/root/rescuekit.log", "/mnt/rklogs/rescuekit.log",
        "/mnt/rklogs/boot.log", "/mnt/rklogs/tui-stderr.log", "/tmp/tui.log",
        "/tmp/apk-install.log", "/tmp/fetch.log"]
        .iter().map(std::path::Path::new).filter(|p| p.exists()).collect();
    if srcs.is_empty() {
        return Err("журналы не найдены (возможно, система только что загрузилась).".into());
    }

    let targets = browse::detect_flash_targets();
    if targets.is_empty() {
        return Err("USB-накопитель не найден. Вставьте флешку и повторите.".into());
    }
    // Съёмные — первыми; загрузочный носитель RescueKit (iso9660) пропускаем — он только для чтения.
    let mut order: Vec<&browse::FlashTarget> = targets.iter().filter(|t| t.removable).collect();
    order.extend(targets.iter().filter(|t| !t.removable));
    order.retain(|t| t.fstype != "iso9660");
    if order.is_empty() {
        return Err("подходящая флешка не найдена (загрузочный диск пропущен).".into());
    }

    // Пробуем каждую подходящую флешку, пока одна не примет запись.
    let mut last_err = String::new();
    for t in order {
        let dest = match browse::mount_target(t, "rescuekit-logs") {
            Ok(d) => d,
            Err(e) => { last_err = e; continue; }
        };
        let mut copied: Vec<String> = Vec::new();
        for src in &srcs {
            if let Some(name) = src.file_name() {
                if std::fs::copy(src, dest.join(name)).is_ok() {
                    copied.push(src.to_string_lossy().into_owned());
                }
            }
        }
        if copied.is_empty() {
            last_err = format!("{}: не удалось записать (только чтение?)", t.dev);
            continue;
        }
        let _ = std::process::Command::new("sync").status(); // сбросить на флешку до извлечения
        return Ok(format!("Журналы сохранены на {} → {}\nФайлов: {}\n{}\n\nМожно безопасно извлечь USB.",
            t.dev, dest.display(), copied.len(), copied.join("\n")));
    }
    Err(format!("не удалось записать журналы на флешку. {last_err}"))
}
