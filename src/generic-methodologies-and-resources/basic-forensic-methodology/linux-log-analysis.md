# <span class="translation-source-anchor" id="linux-log-analysis-syslog-journalctl-auditd"></span>Uchambuzi wa Kumbukumbu za Linux (syslog, journalctl, auditd)

{{#include ../../banners/hacktricks-training.md}}

Tumia sura hii kwa kumbukumbu za mfumo na uthibitishaji za Linux, majarida ya systemd yaliyonakiliwa, rekodi za ukaguzi, historia za amri na historia ya matukio ya USB. Kwa ukusanyaji wa data kutoka kwa seva pangishi inayotumika, kumbukumbu, ushahidi wa mfumo wa faili na utafutaji wa rootkit, tumia [Uchunguzi wa Kiforensiki wa Linux](linux-forensics.md#initial-information-gathering).

## <span class="translation-source-anchor" id="system-and-authentication-log-files"></span>Faili za kumbukumbu za mfumo na uthibitishaji

Mifumo ya Linux hufuatilia shughuli za watumiaji na matukio ya mfumo kupitia faili mbalimbali za kumbukumbu. Kumbukumbu hizi ni muhimu sana katika kutambua ufikiaji usioidhinishwa, maambukizi ya programu hasidi na matukio mengine ya usalama.<sup>[[1]](#references)</sup> Faili muhimu za kumbukumbu ni pamoja na:

- **/var/log/syslog** (Debian) au **/var/log/messages** (RedHat): Hurekodi ujumbe na shughuli za mfumo mzima.
- **/var/log/auth.log** (Debian) au **/var/log/secure** (RedHat): Hurekodi majaribio ya uthibitishaji na kuingia kwa mafanikio au kushindwa.
  - Tumia `grep -iE "session opened for|accepted password|new session|not in sudoers" /var/log/auth.log` kuchuja matukio muhimu ya uthibitishaji.
- **/var/log/boot.log**: Ina ujumbe wa kuwasha mfumo.
- **/var/log/maillog** au **/var/log/mail.log**: Hurekodi shughuli za seva ya barua pepe, zikiwa muhimu kufuatilia huduma zinazohusiana na barua pepe.
- **/var/log/kern.log**: Huhifadhi ujumbe wa kernel, ikiwemo hitilafu na maonyo.
- **/var/log/dmesg**: Huhifadhi ujumbe wa viendeshi vya vifaa.
- **/var/log/faillog**: Hurekodi majaribio ya kuingia yaliyoshindwa, na kusaidia katika uchunguzi wa ukiukaji wa usalama.
- **/var/log/cron**: Hurekodi utekelezaji wa kazi za cron.
- **/var/log/daemon.log**: Hufuatilia shughuli za huduma zinazoendeshwa chinichini.
- **/var/log/btmp**: Hurekodi majaribio ya kuingia yaliyoshindwa.
- **/var/log/httpd/**: Ina kumbukumbu za hitilafu na ufikiaji za Apache HTTPD.
- **/var/log/mysqld.log** au **/var/log/mysql.log**: Hurekodi shughuli za hifadhidata ya MySQL.
- **/var/log/xferlog**: Hurekodi uhamishaji wa faili kupitia FTP.
- **/var/log/**: Kagua hapa kila wakati ili kuona kumbukumbu zisizotarajiwa.

> [!TIP]
> Kumbukumbu za mfumo wa Linux na mifumo midogo ya ukaguzi huenda ikazimwa au kufutwa wakati wa uvamizi au tukio la programu hasidi. Kwa kuwa kumbukumbu za mifumo ya Linux kwa ujumla huwa na baadhi ya taarifa muhimu zaidi kuhusu shughuli hasidi, wavamizi huzifuta mara kwa mara. Kwa hiyo, unapochunguza faili za kumbukumbu zilizopo, ni muhimu kutafuta mapengo au maingizo yasiyofuatana kwa mpangilio ambayo yanaweza kuashiria kuwa kumbukumbu zimefutwa au kuchezewa.

## <span class="translation-source-anchor" id="systemd-journal-triage-journalctl"></span>Uchunguzi wa awali wa jarida la Systemd (`journalctl`)

Kwenye seva pangishi za kisasa za Linux, **jarida la systemd** kwa kawaida ndilo chanzo chenye thamani kubwa zaidi cha **utekelezaji wa huduma**, **matukio ya uthibitishaji**, **shughuli za vifurushi** na **ujumbe wa kernel/nafasi ya mtumiaji**. Wakati wa kukabiliana na tukio moja kwa moja, jaribu kuhifadhi jarida la **kudumu** (`/var/log/journal/`) pamoja na jarida la **muda wa utekelezaji** (`/run/log/journal/`), kwa sababu shughuli za mshambulizi zinazodumu kwa muda mfupi zinaweza kuwepo kwenye jarida la pili pekee.<sup>[[2]](#references)</sup>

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

Sehemu muhimu za jarida kwa uchunguzi wa awali ni pamoja na `_SYSTEMD_UNIT`, `_EXE`, `_COMM`, `_CMDLINE`, `_UID`, `_GID`, `_PID`, `_BOOT_ID`, na `MESSAGE`. Ikiwa journald ilisanidiwa bila hifadhi ya kudumu, tarajia kupata data ya hivi karibuni pekee chini ya `/run/log/journal/`.

### <span class="translation-source-anchor" id="filtering-json-export-and-journal-size"></span>Kuchuja, kuhamisha data katika JSON, na ukubwa wa jarida

`journalctl` husoma maingizo yaliyopangwa kutoka kwa `systemd-journald` na huruhusu kuchuja kwa kuwasha mfumo, kipaumbele, kitengo, UID na muda wa kiasi. Changanya vichujio hivyo na matokeo ya JSON unapohitaji kuhifadhi au kulinganisha ushahidi; kuchuja pekee hakuthibitishi kuwa kumbukumbu hazikubadilishwa.<sup>[[4]](#references)[[5]](#references)</sup>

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

Ongeza `--grep 'Invalid user' --case-sensitive` au `-k` (ujumbe wa kernel pekee) unapohitaji vichujio mahususi zaidi, na kumbuka kuwa viteuzi vya `_PID`, `_SYSTEMD_UNIT`, `_HOSTNAME`, na `_TRANSPORT` vinaweza kuunganishwa kwa ajili ya utafutaji lengwa.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="audit-framework-triage-auditd"></span>Uchunguzi wa awali wa mfumo wa ukaguzi (`auditd`)

Ikiwa `auditd` imewashwa, ipendelee unapohitaji **kuhusisha shughuli na mchakato** kwa mabadiliko ya faili, utekelezaji wa amri, shughuli za kuingia, au usakinishaji wa vifurushi.<sup>[[3]](#references)</sup>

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

Ikiwa sheria ziliwekwa zikiwa na funguo, anza kuzichunguza badala ya kutafuta katika kumbukumbu ghafi:

```bash
ausearch --start this-week -k <rule_key> --raw | aureport --file --summary -i
ausearch --start this-week -k <rule_key> --raw | aureport --user --summary -i
```

## <span class="translation-source-anchor" id="user-and-application-history"></span>Historia ya mtumiaji na programu

**Linux huhifadhi historia ya amri kwa kila mtumiaji**, katika:

- \~/.bash_history
- \~/.zsh_history
- \~/.zsh_sessions/\*
- \~/.python_history
- \~/.\*\_historia

Aidha, amri ya `last -Faiwx` hutoa orodha ya walioingia kwenye mfumo. Ichunguze ili kubaini kuingia kusikojulikana au kusikotarajiwa.

Kagua faili zinazoweza kutoa haki za ziada:

- Kagua `/etc/sudoers` ili kubaini haki zisizotarajiwa ambazo huenda zimetolewa kwa watumiaji.
- Kagua `/etc/sudoers.d/` ili kubaini haki zisizotarajiwa ambazo huenda zimetolewa kwa watumiaji.
- Chunguza `/etc/groups` ili kubaini uanachama wa vikundi au ruhusa zozote zisizo za kawaida.
- Chunguza `/etc/passwd` ili kubaini uanachama wa vikundi au ruhusa zozote zisizo za kawaida.

Baadhi ya programu pia hutengeneza kumbukumbu zake:

- **SSH**: Chunguza _\~/.ssh/authorized_keys_ na _\~/.ssh/known_hosts_ ili kubaini miunganisho ya mbali isiyoidhinishwa.
- **Gnome Desktop**: Kagua _\~/.recently-used.xbel_ ili kuona faili zilizofikiwa hivi karibuni kupitia programu za Gnome.
- **Firefox/Chrome**: Kagua historia ya kivinjari na vipakuliwa katika _\~/.mozilla/firefox_ au _\~/.config/google-chrome_ ili kubaini shughuli za kutiliwa shaka.
- **VIM**: Kagua _\~/.viminfo_ ili kuona maelezo ya matumizi, kama vile njia za faili zilizofikiwa na historia ya utafutaji.
- **Open Office**: Kagua ufikiaji wa hivi karibuni wa hati ambao unaweza kuashiria faili zilizoathiriwa.
- **FTP/SFTP**: Kagua kumbukumbu katika _\~/.ftp_history_ au _\~/.sftp_history_ ili kutambua uhamishaji wa faili ambao huenda haujaidhinishwa.
- **MySQL**: Chunguza _\~/.mysql_history_ ili kuona hoja za MySQL zilizotekelezwa, ambazo zinaweza kufichua shughuli za hifadhidata zisizoidhinishwa.
- **Less**: Changanua _\~/.lesshst_ ili kuona historia ya matumizi, ikijumuisha faili zilizotazamwa na amri zilizotekelezwa.
- **Git**: Chunguza _\~/.gitconfig_ na _.git/logs_ za mradi ili kubaini mabadiliko kwenye hazina.

## <span class="translation-source-anchor" id="usb-event-history-usbrip"></span>Historia ya matukio ya USB (`usbrip`)

[**usbrip**](https://github.com/snovvcrash/usbrip) ni programu ndogo iliyoandikwa kwa Python 3 pekee, ambayo huchanganua faili za kumbukumbu za Linux (`/var/log/syslog*` au `/var/log/messages*`, kutegemea distro) ili kuunda majedwali ya historia ya matukio ya USB.

Inafaa **kujua USB zote zilizotumika** , na itakuwa na manufaa zaidi ikiwa una orodha ya USB zilizoidhinishwa ili kutambua "matukio ya ukiukaji" (matumizi ya USB ambazo hazimo kwenye orodha hiyo).

### <span class="translation-source-anchor" id="installation"></span>Usakinishaji

```bash
pip3 install usbrip
usbrip ids download #Download USB ID database
```

### <span class="translation-source-anchor" id="examples"></span>Mifano

```bash
usbrip events history #Get USB history of your curent linux machine
usbrip events history --pid 0002 --vid 0e0f --user kali #Search by pid OR vid OR user
#Search for vid and/or pid
usbrip ids download #Downlaod database
usbrip ids search --pid 0002 --vid 0e0f #Search for pid AND vid
```

Mifano na maelezo zaidi yanapatikana kwenye GitHub: [https://github.com/snovvcrash/usbrip](https://github.com/snovvcrash/usbrip)

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Kufafanua Kumbukumbu za Linux](https://www.plesk.com/blog/featured/linux-logs-explained/)
- [2] [Uchambuzi wa Kiuchunguzi wa Majarida ya Linux](https://stuxnet999.github.io/dfir/linux-journal-forensics/)
- [3] [Red Hat Enterprise Linux 9 - Kukagua mfumo](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/security_hardening/auditing-the-system_security-hardening)
- [4] [Jinsi ya kutumia amri ya journalctl kutazama kumbukumbu za Linux](https://www.hostinger.com/tutorials/journalctl-command)
- [5] [journalctl(1) — ukurasa wa mwongozo wa Linux](https://man7.org/linux/man-pages/man1/journalctl.1.html)

{{#include ../../banners/hacktricks-training.md}}
