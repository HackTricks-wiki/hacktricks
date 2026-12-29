# <span class="translation-source-anchor" id="linux-log-analysis-syslog-journalctl-auditd"></span>Analiza logów systemu Linux (syslog, journalctl, auditd)

{{#include ../../banners/hacktricks-training.md}}

Ten rozdział dotyczy logów systemowych i uwierzytelniania w systemie Linux, skopiowanych dzienników systemd, rekordów audytu, historii poleceń oraz historii zdarzeń USB. W przypadku pozyskiwania danych z działającego hosta, analizy pamięci i systemu plików oraz wyszukiwania rootkitów skorzystaj z [Informatyki śledczej w systemie Linux](linux-forensics.md#initial-information-gathering).

## <span class="translation-source-anchor" id="system-and-authentication-log-files"></span>Pliki dzienników systemowych i uwierzytelniania

Systemy Linux rejestrują aktywność użytkowników i zdarzenia systemowe w różnych plikach dzienników. Dzienniki te mają kluczowe znaczenie przy wykrywaniu nieautoryzowanego dostępu, infekcji złośliwym oprogramowaniem i innych incydentów bezpieczeństwa.<sup>[[1]](#references)</sup> Najważniejsze pliki dzienników:

- **/var/log/syslog** (Debian) lub **/var/log/messages** (RedHat): zapisują komunikaty i działania dotyczące całego systemu.
- **/var/log/auth.log** (Debian) lub **/var/log/secure** (RedHat): rejestrują próby uwierzytelnienia oraz udane i nieudane logowania.
  - Użyj `grep -iE "session opened for|accepted password|new session|not in sudoers" /var/log/auth.log`, aby odfiltrować istotne zdarzenia uwierzytelniania.
- **/var/log/boot.log**: zawiera komunikaty uruchamiania systemu.
- **/var/log/maillog** lub **/var/log/mail.log**: rejestrują aktywność serwera pocztowego, co ułatwia śledzenie usług związanych z pocztą e-mail.
- **/var/log/kern.log**: przechowuje komunikaty jądra, w tym błędy i ostrzeżenia.
- **/var/log/dmesg**: zawiera komunikaty sterowników urządzeń.
- **/var/log/faillog**: rejestruje nieudane próby logowania, pomagając w badaniu naruszeń bezpieczeństwa.
- **/var/log/cron**: rejestruje wykonania zadań cron.
- **/var/log/daemon.log**: śledzi aktywność usług działających w tle.
- **/var/log/btmp**: dokumentuje nieudane próby logowania.
- **/var/log/httpd/**: zawiera dzienniki błędów i dostępu serwera Apache HTTPD.
- **/var/log/mysqld.log** lub **/var/log/mysql.log**: rejestrują aktywność bazy danych MySQL.
- **/var/log/xferlog**: rejestruje transfery plików FTP.
- **/var/log/**: zawsze sprawdzaj, czy nie ma tu nieoczekiwanych dzienników.

> [!TIP]
> Podczas incydentu włamania lub infekcji złośliwym oprogramowaniem dzienniki systemu Linux i podsystemy audytu mogą być wyłączone lub usunięte. Ponieważ dzienniki systemów Linux zawierają zazwyczaj jedne z najbardziej przydatnych informacji o złośliwej aktywności, intruzi rutynowo je usuwają. Dlatego podczas analizy dostępnych plików dzienników należy szukać luk lub wpisów w niewłaściwej kolejności, które mogą wskazywać na usunięcie danych lub manipulację.

## <span class="translation-source-anchor" id="systemd-journal-triage-journalctl"></span>Wstępna analiza dziennika systemd (`journalctl`)

We współczesnych hostach z systemem Linux **dziennik systemd** jest zwykle najcenniejszym źródłem informacji o **uruchamianiu usług**, **zdarzeniach uwierzytelniania**, **operacjach na pakietach** oraz **komunikatach jądra i przestrzeni użytkownika**. Podczas reagowania na incydent na żywo spróbuj zachować zarówno **trwały** dziennik (`/var/log/journal/`), jak i **ulotny** dziennik (`/run/log/journal/`), ponieważ krótkotrwała aktywność atakującego może być widoczna tylko w tym drugim.<sup>[[2]](#references)</sup>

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

Przydatne pola dziennika podczas wstępnej analizy obejmują `_SYSTEMD_UNIT`, `_EXE`, `_COMM`, `_CMDLINE`, `_UID`, `_GID`, `_PID`, `_BOOT_ID` i `MESSAGE`. Jeśli journald skonfigurowano bez trwałego przechowywania danych, spodziewaj się tylko najnowszych danych w `/run/log/journal/`.

### <span class="translation-source-anchor" id="filtering-json-export-and-journal-size"></span>Filtrowanie, eksport do JSON i rozmiar dziennika

`journalctl` odczytuje ustrukturyzowane wpisy z `systemd-journald` i umożliwia filtrowanie według rozruchu, priorytetu, jednostki, UID oraz czasu względnego. Połącz te filtry z wyjściem w formacie JSON, gdy chcesz zachować lub porównać dowody; samo filtrowanie nie dowodzi, że dzienniki nie zostały zmanipulowane.<sup>[[4]](#references)[[5]](#references)</sup>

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

Dodaj `--grep 'Invalid user' --case-sensitive` lub `-k` (tylko komunikaty jądra), gdy potrzebujesz dokładniejszego filtrowania. Pamiętaj też, że selektory `_PID`, `_SYSTEMD_UNIT`, `_HOSTNAME` i `_TRANSPORT` można łączyć, aby precyzyjnie wyszukiwać zdarzenia.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="audit-framework-triage-auditd"></span>Wstępna analiza z użyciem frameworka audytowego (`auditd`)

Jeśli `auditd` jest włączony, używaj go przede wszystkim wtedy, gdy potrzebujesz **powiązać zdarzenie z procesem** w przypadku zmian plików, wykonywania poleceń, aktywności logowania lub instalacji pakietów.<sup>[[3]](#references)</sup>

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

Jeśli reguły wdrożono z kluczami, zacznij od nich, zamiast przeszukiwać surowe dzienniki:

```bash
ausearch --start this-week -k <rule_key> --raw | aureport --file --summary -i
ausearch --start this-week -k <rule_key> --raw | aureport --user --summary -i
```

## <span class="translation-source-anchor" id="user-and-application-history"></span>Historia użytkowników i aplikacji

**Linux przechowuje historię poleceń każdego użytkownika** w plikach:

- \~/.bash_history
- \~/.zsh_history
- \~/.zsh_sessions/\*
- \~/.python_history
- \~/.\*\_historia

Ponadto polecenie `last -Faiwx` wyświetla listę logowań użytkowników. Sprawdź, czy nie ma na niej nieznanych lub nieoczekiwanych logowań.

Sprawdź pliki, które mogą nadawać dodatkowe uprawnienia:

- Przejrzyj `/etc/sudoers` pod kątem nieoczekiwanych uprawnień przyznanych użytkownikom.
- Przejrzyj `/etc/sudoers.d/` pod kątem nieoczekiwanych uprawnień przyznanych użytkownikom.
- Sprawdź `/etc/groups`, aby wykryć nietypową przynależność do grup lub uprawnienia.
- Sprawdź `/etc/passwd`, aby wykryć nietypową przynależność do grup lub uprawnienia.

Niektóre aplikacje generują również własne dzienniki:

- **SSH**: Sprawdź _\~/.ssh/authorized_keys_ i _\~/.ssh/known_hosts_ pod kątem nieautoryzowanych połączeń zdalnych.
- **Środowisko graficzne GNOME**: Sprawdź _\~/.recently-used.xbel_ pod kątem plików otwieranych ostatnio za pomocą aplikacji GNOME.
- **Firefox/Chrome**: Sprawdź historię przeglądania i pobierania w _\~/.mozilla/firefox_ lub _\~/.config/google-chrome_ pod kątem podejrzanej aktywności.
- **VIM**: Przejrzyj _\~/.viminfo_ , aby poznać szczegóły użycia, takie jak ścieżki otwieranych plików i historia wyszukiwania.
- **Open Office**: Sprawdź, czy ostatnio uzyskiwano dostęp do dokumentów, co może wskazywać na naruszenie bezpieczeństwa plików.
- **FTP/SFTP**: Przejrzyj dzienniki w _\~/.ftp_history_ lub _\~/.sftp_history_ w poszukiwaniu potencjalnie nieautoryzowanych transferów plików.
- **MySQL**: Sprawdź _\~/.mysql_history_ pod kątem wykonanych zapytań MySQL, które mogą ujawnić nieautoryzowaną aktywność w bazie danych.
- **Less**: Przeanalizuj _\~/.lesshst_ , aby poznać historię użycia, w tym wyświetlane pliki i wykonane polecenia.
- **Git**: Sprawdź _\~/.gitconfig_ i _.git/logs_ projektu pod kątem zmian w repozytoriach.

## <span class="translation-source-anchor" id="usb-event-history-usbrip"></span>Historia zdarzeń USB (`usbrip`)

[**usbrip**](https://github.com/snovvcrash/usbrip) to niewielkie oprogramowanie napisane w czystym Pythonie 3, które analizuje pliki dzienników Linuksa (`/var/log/syslog*` lub `/var/log/messages*`, w zależności od dystrybucji), aby utworzyć tabele historii zdarzeń USB.

Warto **wiedzieć, jakie urządzenia USB były używane** . Jeszcze bardziej przydatna będzie autoryzowana lista urządzeń USB, dzięki której można wykrywać „zdarzenia naruszenia zasad” (użycie urządzeń USB spoza tej listy).

### <span class="translation-source-anchor" id="installation"></span>Instalacja

```bash
pip3 install usbrip
usbrip ids download #Download USB ID database
```

### <span class="translation-source-anchor" id="examples"></span>Przykłady

```bash
usbrip events history #Get USB history of your curent linux machine
usbrip events history --pid 0002 --vid 0e0f --user kali #Search by pid OR vid OR user
#Search for vid and/or pid
usbrip ids download #Downlaod database
usbrip ids search --pid 0002 --vid 0e0f #Search for pid AND vid
```

Więcej przykładów i informacji znajdziesz w repozytorium GitHub: [https://github.com/snovvcrash/usbrip](https://github.com/snovvcrash/usbrip)

## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Omówienie dzienników Linuksa](https://www.plesk.com/blog/featured/linux-logs-explained/)
- [2] [Analiza kryminalistyczna dzienników systemowych Linuksa](https://stuxnet999.github.io/dfir/linux-journal-forensics/)
- [3] [Red Hat Enterprise Linux 9 — audyt systemu](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/security_hardening/auditing-the-system_security-hardening)
- [4] [Jak używać polecenia journalctl do wyświetlania dzienników Linuksa](https://www.hostinger.com/tutorials/journalctl-command)
- [5] [journalctl(1) — strona podręcznika Linuksa](https://man7.org/linux/man-pages/man1/journalctl.1.html)

{{#include ../../banners/hacktricks-training.md}}
