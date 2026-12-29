# <span class="translation-source-anchor" id="linux-log-analysis-syslog-journalctl-auditd"></span>Аналіз журналів Linux (syslog, journalctl, auditd)

{{#include ../../banners/hacktricks-training.md}}

Використовуйте цей розділ для аналізу журналів системи та автентифікації Linux, скопійованих журналів systemd, записів аудиту, історії команд і історії подій USB. Для отримання даних із запущеного хоста, аналізу пам’яті, файлової системи та пошуку руткітів скористайтеся розділом [Комп’ютерна криміналістика Linux](linux-forensics.md#initial-information-gathering).

## <span class="translation-source-anchor" id="system-and-authentication-log-files"></span>Файли журналів системи та автентифікації

Системи Linux відстежують дії користувачів і системні події за допомогою різноманітних файлів журналів. Ці журнали мають вирішальне значення для виявлення несанкціонованого доступу, зараження шкідливим програмним забезпеченням та інших інцидентів безпеки.<sup>[[1]](#references)</sup> До ключових файлів журналів належать:

- **/var/log/syslog** (Debian) або **/var/log/messages** (RedHat): фіксують загальносистемні повідомлення та дії.
- **/var/log/auth.log** (Debian) або **/var/log/secure** (RedHat): реєструють успішні й невдалі спроби автентифікації та входу в систему.
  - Використовуйте `grep -iE "session opened for|accepted password|new session|not in sudoers" /var/log/auth.log`, щоб відфільтрувати відповідні події автентифікації.
- **/var/log/boot.log**: містить повідомлення про запуск системи.
- **/var/log/maillog** або **/var/log/mail.log**: реєструють роботу поштового сервера та допомагають відстежувати пов’язані з електронною поштою служби.
- **/var/log/kern.log**: зберігає повідомлення ядра, зокрема помилки та попередження.
- **/var/log/dmesg**: містить повідомлення драйверів пристроїв.
- **/var/log/faillog**: реєструє невдалі спроби входу в систему, що допомагає розслідувати порушення безпеки.
- **/var/log/cron**: реєструє виконання завдань cron.
- **/var/log/daemon.log**: відстежує роботу фонових служб.
- **/var/log/btmp**: фіксує невдалі спроби входу в систему.
- **/var/log/httpd/**: містить журнали помилок і доступу Apache HTTPD.
- **/var/log/mysqld.log** або **/var/log/mysql.log**: реєструють роботу бази даних MySQL.
- **/var/log/xferlog**: реєструє передавання файлів через FTP.
- **/var/log/**: завжди перевіряйте, чи немає тут неочікуваних журналів.

> [!TIP]
> Під час вторгнення або інциденту зі шкідливим програмним забезпеченням системні журнали Linux і підсистеми аудиту можуть бути вимкнені або видалені. Оскільки журнали в системах Linux зазвичай містять одні з найцінніших відомостей про зловмисну діяльність, зловмисники регулярно їх видаляють. Тому під час перевірки наявних файлів журналів важливо звертати увагу на пропуски або порушення хронологічного порядку записів, які можуть свідчити про видалення чи підроблення.

## <span class="translation-source-anchor" id="systemd-journal-triage-journalctl"></span>Первинний аналіз журналу systemd (`journalctl`)

На сучасних хостах Linux **журнал systemd** зазвичай є найціннішим джерелом відомостей про **запуск служб**, **події автентифікації**, **операції з пакетами** і **повідомлення ядра та простору користувача**. Під час реагування в реальному часі спробуйте зберегти і **постійний** журнал (`/var/log/journal/`), і **журнал часу виконання** (`/run/log/journal/`), оскільки сліди короткочасної активності зловмисника можуть бути лише в останньому.<sup>[[2]](#references)</sup>

```bash
# List available boots and pivot around the suspicious one
journalctl --list-boots
journalctl -b -1

# Review a mounted image or copied journal directory offline
journalctl --directory /mnt/image/var/log/journal --list-boots
journalctl --directory /mnt/image/var/log/journal -b -1

# Inspect a single journal file and check integrity/corruption
journalctl --file system.journal --header
journalctl --file system.journal --verify

# High-signal filters
journalctl -u ssh.service
journalctl _SYSTEMD_UNIT=cron.service
journalctl _UID=0
journalctl _EXE=/usr/sbin/useradd
```

Корисні для первинного аналізу поля журналу: `_SYSTEMD_UNIT`, `_EXE`, `_COMM`, `_CMDLINE`, `_UID`, `_GID`, `_PID`, `_BOOT_ID` і `MESSAGE`. Якщо journald налаштовано без постійного сховища, очікуйте знайти лише нещодавні дані в `/run/log/journal/`.

### <span class="translation-source-anchor" id="filtering-json-export-and-journal-size"></span>Фільтрування, експорт у JSON і розмір журналу

`journalctl` зчитує структуровані записи з `systemd-journald` і підтримує фільтрування за завантаженням, пріоритетом, модулем, UID і відносним часом. Поєднуйте ці фільтри з виведенням у JSON, коли потрібно зберегти докази або порівняти їх; саме фільтрування не доводить, що журнали не піддавалися втручанню.<sup>[[4]](#references)[[5]](#references)</sup>

```bash
journalctl --list-boots                                #Enumerate boot IDs with timestamps
journalctl -b -1 -p err -o short-iso                   #Previous boot only, severity >= err
journalctl -u nginx.service --since="2025-06-01 01:00" --until="2025-06-01 02:00"
journalctl -u ssh.service -f | grep "Failed password"  #Live brute-force monitoring
journalctl _UID=0 --output=json-pretty --since "1 hour ago"
journalctl --disk-usage                               #Quickly show journal size
sudo journalctl --vacuum-size=1G --vacuum-time=7days   #Trim only after taking evidence
journalctl --no-pager --since="2025-06-01" --until="2025-06-10" > system_logs_2025-06-01_to_06-10.log
```

Додайте `--grep 'Invalid user' --case-sensitive` або `-k` (лише повідомлення ядра), якщо потрібні точніші фільтри; також пам’ятайте, що селектори `_PID`, `_SYSTEMD_UNIT`, `_HOSTNAME` і `_TRANSPORT` можна комбінувати для цільового пошуку.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="audit-framework-triage-auditd"></span>Первинний аналіз засобів аудиту (`auditd`)

Якщо `auditd` увімкнено, використовуйте його насамперед, коли потрібна **атрибуція процесів** для змін файлів, виконання команд, активності входу або встановлення пакетів.<sup>[[3]](#references)</sup>

```bash
# Fast summaries
aureport --start today --summary -i
aureport --start today --login --failed -i
aureport --start today --executable -i

# Search raw events
ausearch --start today -m EXECVE -i
ausearch --start today -ua 1000 -m USER_CMD,EXECVE -i
ausearch --start today -m SERVICE_START,SERVICE_STOP -i

# Software installation/update events (especially useful on RHEL-like systems)
ausearch -m SOFTWARE_UPDATE -i
```

Якщо правила розгорнуто з ключами, починайте пошук із них, а не з необроблених журналів:

```bash
ausearch --start this-week -k <rule_key> --raw | aureport --file --summary -i
ausearch --start this-week -k <rule_key> --raw | aureport --user --summary -i
```

## <span class="translation-source-anchor" id="user-and-application-history"></span>Історія користувачів і програм

**Linux веде історію команд для кожного користувача**, яка зберігається в таких файлах:

- \~/.bash_history
- \~/.zsh_history
- \~/.zsh_sessions/\*
- \~/.python_history
- \~/.\*\_історія

Крім того, команда `last -Faiwx` показує список входів користувачів у систему. Перевірте його на наявність невідомих або неочікуваних входів.

Перевірте файли, які можуть надавати додаткові привілеї:

- Перевірте `/etc/sudoers` на наявність неочікуваних привілеїв користувачів, які могли бути надані.
- Перевірте `/etc/sudoers.d/` на наявність неочікуваних привілеїв користувачів, які могли бути надані.
- Перегляньте `/etc/groups`, щоб виявити незвичне членство в групах або дозволи.
- Перегляньте `/etc/passwd`, щоб виявити незвичне членство в групах або дозволи.

Деякі програми також створюють власні журнали:

- **SSH**: Перевірте _\~/.ssh/authorized_keys_ і _\~/.ssh/known_hosts_ на наявність несанкціонованих віддалених підключень.
- **Стільниця GNOME**: Перевірте _\~/.recently-used.xbel_ на наявність списку файлів, до яких нещодавно зверталися через програми GNOME.
- **Firefox/Chrome**: Перевірте історію браузера та завантаження в _\~/.mozilla/firefox_ або _\~/.config/google-chrome_ на наявність підозрілої активності.
- **VIM**: Перегляньте _\~/.viminfo_ , щоб дізнатися про використання, зокрема про шляхи до відкритих файлів та історію пошуку.
- **OpenOffice**: Перевірте, до яких документів нещодавно зверталися — це може вказувати на скомпрометовані файли.
- **FTP/SFTP**: Перегляньте журнали в _\~/.ftp_history_ або _\~/.sftp_history_ на наявність несанкціонованих передавань файлів.
- **MySQL**: Перевірте _\~/.mysql_history_ на наявність виконаних запитів MySQL, які можуть свідчити про несанкціоновану активність у базах даних.
- **Less**: Проаналізуйте _\~/.lesshst_ — історію використання, зокрема переглянуті файли та виконані команди.
- **Git**: Перевірте _\~/.gitconfig_ і _.git/logs_ проєктів на наявність змін у репозиторіях.

## <span class="translation-source-anchor" id="usb-event-history-usbrip"></span>Історія подій USB (`usbrip`)

[**usbrip**](https://github.com/snovvcrash/usbrip) — це невелика програма, написана винятково на Python 3, яка аналізує файли журналів Linux (`/var/log/syslog*` або `/var/log/messages*`, залежно від дистрибутива) і створює таблиці історії подій USB.

Цікаво **знати всі USB-пристрої, які використовувалися** ; ще корисніше мати список дозволених USB-пристроїв, щоб виявляти «порушення» (використання USB-пристроїв, яких немає в цьому списку).

### <span class="translation-source-anchor" id="installation"></span>Встановлення

```bash
pip3 install usbrip
usbrip ids download #Download USB ID database
```

### <span class="translation-source-anchor" id="examples"></span>Приклади

```bash
usbrip events history #Get USB history of your curent linux machine
usbrip events history --pid 0002 --vid 0e0f --user kali #Search by pid OR vid OR user
#Search for vid and/or pid
usbrip ids download #Downlaod database
usbrip ids search --pid 0002 --vid 0e0f #Search for pid AND vid
```

Більше прикладів та інформації — на GitHub: [https://github.com/snovvcrash/usbrip](https://github.com/snovvcrash/usbrip)

## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [Пояснення журналів Linux](https://www.plesk.com/blog/featured/linux-logs-explained/)
- [2] [Криміналістичний аналіз журналів Linux](https://stuxnet999.github.io/dfir/linux-journal-forensics/)
- [3] [Red Hat Enterprise Linux 9 — аудит системи](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/security_hardening/auditing-the-system_security-hardening)
- [4] [Як використовувати команду journalctl для перегляду журналів Linux](https://www.hostinger.com/tutorials/journalctl-command)
- [5] [journalctl(1) — сторінка посібника Linux](https://man7.org/linux/man-pages/man1/journalctl.1.html)

{{#include ../../banners/hacktricks-training.md}}
