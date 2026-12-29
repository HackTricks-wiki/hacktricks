# <span class="translation-source-anchor" id="linux-log-analysis-syslog-journalctl-auditd"></span>Linux-logontleding (syslog, journalctl, auditd)

{{#include ../../banners/hacktricks-training.md}}

Gebruik hierdie hoofstuk vir Linux-stelsel- en stawingslogboeke, gekopieerde systemd-joernale, ouditrekords, opdraggeskiedenisse en USB-gebeurtenisgeskiedenis. Vir verkryging van data vanaf ’n lopende gasheer, geheue, lêerstelselbewyse en soektog na rootkits, gebruik [Linux-forensika](linux-forensics.md#initial-information-gathering).

## <span class="translation-source-anchor" id="system-and-authentication-log-files"></span>Stelsel- en stawingsloglêers

Linux-stelsels hou gebruikersaktiwiteite en stelselgebeurtenisse deur verskeie loglêers dop. Hierdie logboeke is uiters belangrik om ongemagtigde toegang, wanware-infeksies en ander sekuriteitsvoorvalle te identifiseer.<sup>[[1]](#references)</sup> Belangrike loglêers sluit in:

- **/var/log/syslog** (Debian) of **/var/log/messages** (RedHat): Teken stelselwye boodskappe en aktiwiteite aan.
- **/var/log/auth.log** (Debian) of **/var/log/secure** (RedHat): Teken stawingspogings en suksesvolle en mislukte aanmeldings aan.
  - Gebruik `grep -iE "session opened for|accepted password|new session|not in sudoers" /var/log/auth.log` om relevante stawingsgebeurtenisse te filter.
- **/var/log/boot.log**: Bevat stelselopstartboodskappe.
- **/var/log/maillog** of **/var/log/mail.log**: Teken e-posbedieneraktiwiteite aan en is nuttig om e-posverwante dienste na te spoor.
- **/var/log/kern.log**: Stoor kernboodskappe, insluitend foute en waarskuwings.
- **/var/log/dmesg**: Bevat boodskappe van toestelbestuurders.
- **/var/log/faillog**: Teken mislukte aanmeldingspogings aan en help met ondersoeke na sekuriteitsbreuke.
- **/var/log/cron**: Teken die uitvoering van cron-take aan.
- **/var/log/daemon.log**: Hou agtergronddiensaktiwiteite dop.
- **/var/log/btmp**: Dokumenteer mislukte aanmeldingspogings.
- **/var/log/httpd/**: Bevat Apache HTTPD-fout- en toeganglogboeke.
- **/var/log/mysqld.log** of **/var/log/mysql.log**: Teken MySQL-databasisaktiwiteite aan.
- **/var/log/xferlog**: Teken FTP-lêeroordragte aan.
- **/var/log/**: Kyk altyd hier vir onverwagte logboeke.

> [!TIP]
> Linux-stelsellogboeke en ouditsubstelsels kan tydens ’n indringing of wanwarevoorval gedeaktiveer of uitgevee word. Omdat logboeke op Linux-stelsels oor die algemeen van die nuttigste inligting oor kwaadwillige aktiwiteite bevat, vee indringers dit gereeld uit. Wanneer beskikbare loglêers dus ondersoek word, is dit belangrik om na leemtes of inskrywings wat buite volgorde is te soek; dit kan op uitvee of peuterwerk dui.

## <span class="translation-source-anchor" id="systemd-journal-triage-journalctl"></span>Triage van die systemd-joernaal (`journalctl`)

Op moderne Linux-gashere is die **systemd-joernaal** gewoonlik die waardevolste bron vir **diensuitvoering**, **stawingsgebeurtenisse**, **pakketbewerkings** en **kern-/gebruikersruimteboodskappe**. Tydens aktiewe reaksie, probeer om beide die **volgehoue** joernaal (`/var/log/journal/`) en die **looptyd** -joernaal (`/run/log/journal/`) te bewaar, omdat kortstondige aanvalleraktiwiteit dalk net in laasgenoemde voorkom.<sup>[[2]](#references)</sup>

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

Nuttige joernaalvelde vir aanvanklike ondersoek sluit `_SYSTEMD_UNIT`, `_EXE`, `_COMM`, `_CMDLINE`, `_UID`, `_GID`, `_PID`, `_BOOT_ID` en `MESSAGE` in. As journald sonder volgehoue berging opgestel is, verwag slegs onlangse data onder `/run/log/journal/`.

### <span class="translation-source-anchor" id="filtering-json-export-and-journal-size"></span>Filtrering, JSON-uitvoer en joernaalgrootte

`journalctl` lees gestruktureerde inskrywings van `systemd-journald` en ondersteun filtrering volgens selflaai, prioriteit, eenheid, UID en relatiewe tyd. Kombineer daardie filters met JSON-uitvoer wanneer jy bewyse moet bewaar of vergelyk; filtrering alleen bewys nie dat daar nie met logs gepeuter is nie.<sup>[[4]](#references)[[5]](#references)</sup>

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

Voeg `--grep 'Invalid user' --case-sensitive` of `-k` (slegs kernboodskappe) by wanneer jy strenger filters nodig het, en onthou dat die `_PID`-, `_SYSTEMD_UNIT`-, `_HOSTNAME`- en `_TRANSPORT`-selektors gekombineer kan word vir geteikende soektogte.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="audit-framework-triage-auditd"></span>Ondersoek van die ouditraamwerk (`auditd`)

As `auditd` geaktiveer is, verkies dit wanneer jy **proses-toeskrywing** vir lêerveranderinge, opdraguitvoering, aanmeldaktiwiteit of pakketinstallasie nodig het.<sup>[[3]](#references)</sup>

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

Wanneer reëls met sleutels ontplooi is, begin jou ondersoek daarvandaan eerder as om in rou logs te soek:

```bash
ausearch --start this-week -k <rule_key> --raw | aureport --file --summary -i
ausearch --start this-week -k <rule_key> --raw | aureport --user --summary -i
```

## <span class="translation-source-anchor" id="user-and-application-history"></span>Gebruikers- en toepassingsgeskiedenis

**Linux hou ’n opdraggeskiedenis vir elke gebruiker by**, wat gestoor word in:

- \~/.bash_history
- \~/.zsh_history
- \~/.zsh_sessions/\*
- \~/.python_history
- \~/.\*\_geskiedenis

Daarbenewens verskaf die opdrag `last -Faiwx` ’n lys van gebruikersaanmeldings. Gaan dit na vir onbekende of onverwagte aanmeldings.

Gaan lêers na wat ekstra voorregte kan verleen:

- Gaan `/etc/sudoers` na vir onverwagte gebruikersvoorregte wat moontlik toegeken is.
- Gaan `/etc/sudoers.d/` na vir onverwagte gebruikersvoorregte wat moontlik toegeken is.
- Ondersoek `/etc/groups` om enige ongewone groeplidmaatskappe of toestemmings te identifiseer.
- Ondersoek `/etc/passwd` om enige ongewone groeplidmaatskappe of toestemmings te identifiseer.

Sommige toepassings genereer ook hul eie logs:

- **SSH**: Ondersoek _\~/.ssh/authorized_keys_ en _\~/.ssh/known_hosts_ vir ongemagtigde afstandverbindings.
- **Gnome Desktop**: Gaan _\~/.recently-used.xbel_ na vir lêers wat onlangs deur Gnome-toepassings gebruik is.
- **Firefox/Chrome**: Gaan die blaaiergeskiedenis en aflaaie in _\~/.mozilla/firefox_ of _\~/.config/google-chrome_ na vir verdagte aktiwiteite.
- **VIM**: Gaan _\~/.viminfo_ na vir gebruiksbesonderhede, soos die paaie van lêers wat besoek is en soekgeskiedenis.
- **Open Office**: Kyk vir onlangse toegang tot dokumente wat moontlik op gekompromitteerde lêers dui.
- **FTP/SFTP**: Gaan die logs in _\~/.ftp_history_ of _\~/.sftp_history_ na vir lêeroordragte wat moontlik ongemagtig was.
- **MySQL**: Ondersoek _\~/.mysql_history_ vir uitgevoerde MySQL-navrae, wat moontlik ongemagtigde databasisaktiwiteite aan die lig bring.
- **Less**: Ontleed _\~/.lesshst_ vir gebruiksgeskiedenis, insluitend lêers wat bekyk is en opdragte wat uitgevoer is.
- **Git**: Ondersoek _\~/.gitconfig_ en projek se _.git/logs_ vir veranderinge aan bewaarplekke.

## <span class="translation-source-anchor" id="usb-event-history-usbrip"></span>USB-gebeurtenisgeskiedenis (`usbrip`)

[**usbrip**](https://github.com/snovvcrash/usbrip) is ’n klein stuk sagteware wat in suiwer Python 3 geskryf is. Dit ontleed Linux-loglêers (`/var/log/syslog*` of `/var/log/messages*`, afhangend van die verspreiding) om tabelle van USB-gebeurtenisgeskiedenis saam te stel.

Dit is nuttig om **te weet watter USB-toestelle al gebruik is** , en dit is selfs nuttiger as jy ’n gemagtigde lys van USB-toestelle het om “oortredingsgebeurtenisse” te identifiseer (die gebruik van USB-toestelle wat nie op daardie lys is nie).

### <span class="translation-source-anchor" id="installation"></span>Installasie

```bash
pip3 install usbrip
usbrip ids download #Download USB ID database
```

### <span class="translation-source-anchor" id="examples"></span>Voorbeelde

```bash
usbrip events history #Get USB history of your curent linux machine
usbrip events history --pid 0002 --vid 0e0f --user kali #Search by pid OR vid OR user
#Search for vid and/or pid
usbrip ids download #Downlaod database
usbrip ids search --pid 0002 --vid 0e0f #Search for pid AND vid
```

Meer voorbeelde en inligting op GitHub: [https://github.com/snovvcrash/usbrip](https://github.com/snovvcrash/usbrip)

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [Linux-logboeke verduidelik](https://www.plesk.com/blog/featured/linux-logs-explained/)
- [2] [Forensiese ontleding van Linux-joernale](https://stuxnet999.github.io/dfir/linux-journal-forensics/)
- [3] [Red Hat Enterprise Linux 9 - Oudit van die stelsel](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/security_hardening/auditing-the-system_security-hardening)
- [4] [Hoe om die journalctl-opdrag te gebruik om Linux-logboeke te bekyk](https://www.hostinger.com/tutorials/journalctl-command)
- [5] [journalctl(1) — Linux-handleidingbladsy](https://man7.org/linux/man-pages/man1/journalctl.1.html)

{{#include ../../banners/hacktricks-training.md}}
