# Linux Forensics

{{#include ../../banners/hacktricks-training.md}}

## प्रारंभिक जानकारी एकत्र करना

### मूलभूत जानकारी

सबसे पहले, यह सुझाव दिया जाता है कि आपके पास **USB** में कुछ **ज्ञात और भरोसेमंद binaries और libraries** हों (आप केवल ubuntu प्राप्त करके _/bin_, _/sbin_, _/lib,_ और _/lib64_ फ़ोल्डरों को कॉपी कर सकते हैं), फिर USB को mount करें और उन binaries का उपयोग करने के लिए env variables को संशोधित करें:
```bash
export PATH=/mnt/usb/bin:/mnt/usb/sbin
export LD_LIBRARY_PATH=/mnt/usb/lib:/mnt/usb/lib64
```
एक बार जब आप system को अच्छे और ज्ञात binaries का उपयोग करने के लिए configure कर लेते हैं, तो आप **कुछ basic information extract करना** शुरू कर सकते हैं:
```bash
date #Date and time (Clock may be skewed, Might be at a different timezone)
uname -a #OS info
ifconfig -a || ip a #Network interfaces (promiscuous mode?)
ps -ef #Running processes
netstat -anp #Proccess and ports
lsof -V #Open files
netstat -rn; route #Routing table
df; mount #Free space and mounted devices
free #Meam and swap space
w #Who is connected
last -Faiwx #Logins
lsmod #What is loaded
cat /etc/passwd #Unexpected data?
cat /etc/shadow #Unexpected data?
find /directory -type f -mtime -1 -print #Find modified files during the last minute in the directory
```
#### संदिग्ध जानकारी

बुनियादी जानकारी प्राप्त करते समय आपको अजीब चीज़ों की जाँच करनी चाहिए, जैसे:

- **Root processes** आमतौर पर कम PIDS के साथ चलते हैं, इसलिए यदि आपको बड़े PID वाला कोई root process मिले, तो आपको संदेह हो सकता है
- `/etc/passwd` के अंदर बिना shell वाले users के **registered logins** की जाँच करें
- बिना shell वाले users के लिए `/etc/shadow` के अंदर **password hashes** की जाँच करें

### Memory Dump

चल रहे system की memory प्राप्त करने के लिए [**LiME**](https://github.com/504ensicsLabs/LiME) का उपयोग करने की सलाह दी जाती है।\
इसे **compile** करने के लिए आपको वही **kernel** उपयोग करना होगा, जिसका उपयोग victim machine कर रही है।

> [!TIP]
> याद रखें कि आप victim machine में **LiME या कोई अन्य चीज़ install नहीं कर सकते**, क्योंकि इससे उसमें कई बदलाव हो जाएंगे

इसलिए, यदि आपके पास Ubuntu का identical version है, तो आप `apt-get install lime-forensics-dkms` का उपयोग कर सकते हैं।\
अन्य मामलों में, आपको github से [**LiME**](https://github.com/504ensicsLabs/LiME) download करना होगा और इसे सही kernel headers के साथ compile करना होगा। victim machine के **exact kernel headers प्राप्त करने** के लिए, आप केवल `/lib/modules/<kernel version>` directory को अपनी machine पर **copy** कर सकते हैं, और फिर उनका उपयोग करके LiME को **compile** कर सकते हैं:
```bash
make -C /lib/modules/<kernel version>/build M=$PWD
sudo insmod lime.ko "path=/home/sansforensics/Desktop/mem_dump.bin format=lime"
```
LiME 3 **formats** का समर्थन करता है:

- Raw (हर segment को एक साथ जोड़ा जाता है)
- Padded (Raw के समान, लेकिन दाहिने bits में zeroes के साथ)
- Lime (metadata वाला recommended format

LiME का उपयोग dump को system पर store करने के बजाय **network के माध्यम से भेजने** के लिए भी किया जा सकता है, जैसे: `path=tcp:4444`

### Disk Imaging

#### Shutting down

सबसे पहले, आपको **system को shut down करना** होगा। यह हमेशा संभव नहीं होता, क्योंकि कभी-कभी system एक production server हो सकता है, जिसे company shut down करने का खर्च वहन नहीं कर सकती।\
System को shut down करने के **2 तरीके** हैं: एक **normal shutdown** और दूसरा **"plug the plug" shutdown**। पहला तरीका **processes को सामान्य रूप से terminate होने** और **filesystem को synchronize होने** देगा, लेकिन इससे संभावित **malware** को **evidence नष्ट करने** का अवसर भी मिल सकता है। "Pull the plug" तरीका **कुछ information loss** का कारण बन सकता है (बहुत अधिक information lost नहीं होगी, क्योंकि हमने memory की image पहले ही ले ली है), और **malware को इसके बारे में कुछ भी करने का कोई अवसर नहीं मिलेगा**। इसलिए, यदि आपको **संदेह** है कि कोई **malware** मौजूद हो सकता है, तो system पर केवल **`sync`** **command** execute करें और फिर plug निकाल दें।

#### Taking an image of the disk

यह ध्यान रखना महत्वपूर्ण है कि **अपने computer को case से संबंधित किसी भी चीज़ से connect करने से पहले**, आपको सुनिश्चित करना होगा कि उसे किसी भी information को modify होने से रोकने के लिए **read only के रूप में mount किया जाएगा**।
```bash
#Create a raw copy of the disk
dd if=<subject device> of=<image file> bs=512

#Raw copy with hashes along the way (more secure as it checks hashes while it's copying the data)
dcfldd if=<subject device> of=<image file> bs=512 hash=<algorithm> hashwindow=<chunk size> hashlog=<hash file>
dcfldd if=/dev/sdc of=/media/usb/pc.image hash=sha256 hashwindow=1M hashlog=/media/usb/pc.hashes
```
### Disk Image का pre-analysis

किसी disk image की imaging जिसमें कोई और data नहीं है।
```bash
#Find out if it's a disk image using "file" command
file disk.img
disk.img: Linux rev 1.0 ext4 filesystem data, UUID=59e7a736-9c90-4fab-ae35-1d6a28e5de27 (extents) (64bit) (large files) (huge files)

#Check which type of disk image it's
img_stat -t evidence.img
raw
#You can list supported types with
img_stat -i list
Supported image format types:
raw (Single or split raw file (dd))
aff (Advanced Forensic Format)
afd (AFF Multiple File)
afm (AFF with external metadata)
afflib (All AFFLIB image formats (including beta ones))
ewf (Expert Witness Format (EnCase))

#Data of the image
fsstat -i raw -f ext4 disk.img
FILE SYSTEM INFORMATION
--------------------------------------------
File System Type: Ext4
Volume Name:
Volume ID: 162850f203fd75afab4f1e4736a7e776

Last Written at: 2020-02-06 06:22:48 (UTC)
Last Checked at: 2020-02-06 06:15:09 (UTC)

Last Mounted at: 2020-02-06 06:15:18 (UTC)
Unmounted properly
Last mounted on: /mnt/disk0

Source OS: Linux
[...]

#ls inside the image
fls -i raw -f ext4 disk.img
d/d 11: lost+found
d/d 12: Documents
d/d 8193:       folder1
d/d 8194:       folder2
V/V 65537:      $OrphanFiles

#ls inside folder
fls -i raw -f ext4 disk.img 12
r/r 16: secret.txt

#cat file inside image
icat -i raw -f ext4 disk.img 16
ThisisTheMasterSecret
```
## ज्ञात Malware के लिए खोज

### संशोधित System Files

Linux system components की integrity सुनिश्चित करने के लिए tools प्रदान करता है, जो संभावित रूप से problematic files का पता लगाने के लिए महत्वपूर्ण हैं।<sup>[[1]](#references)</sup>

- **RedHat-based systems**: व्यापक जांच के लिए `rpm -Va` का उपयोग करें।
- **Debian-based systems**: प्रारंभिक verification के लिए `dpkg --verify` का उपयोग करें, इसके बाद किसी भी समस्या की पहचान करने के लिए `debsums | grep -v "OK$"` चलाएं (`apt-get install debsums` से `debsums` install करने के बाद)।

### Malware/Rootkit Detectors

Malware खोजने में उपयोगी tools के बारे में जानने के लिए निम्नलिखित page पढ़ें:


{{#ref}}
malware-analysis.md
{{#endref}}

## installed programs के लिए खोज

Debian और RedHat systems पर installed programs को प्रभावी ढंग से खोजने के लिए, common directories में manual checks के साथ system logs और databases का उपयोग करने पर विचार करें।<sup>[[1]](#references)</sup>

- Debian के लिए, package installations के विवरण प्राप्त करने हेतु _**`/var/lib/dpkg/status`**_ और _**`/var/log/dpkg.log`**_ की जांच करें, तथा specific information को filter करने के लिए `grep` का उपयोग करें।
- RedHat users installed packages की सूची बनाने के लिए RPM database को `rpm -qa --root=/mntpath/var/lib/rpm` से query कर सकते हैं।

इन package managers के माध्यम से manually या बाहर install किए गए software का पता लगाने के लिए _**`/usr/local`**_, _**`/opt`**_, _**`/usr/sbin`**_, _**`/usr/bin`**_, _**`/bin`**_, और _**`/sbin`**_ जैसी directories को explore करें। Directory listings को system-specific commands के साथ मिलाकर उन executables की पहचान करें जो known packages से associated नहीं हैं, जिससे सभी installed programs की आपकी खोज और बेहतर हो सके।
```bash
# Debian package and log details
cat /var/lib/dpkg/status | grep -E "Package:|Status:"
cat /var/log/dpkg.log | grep installed
# RedHat RPM database query
rpm -qa --root=/mntpath/var/lib/rpm
# Listing directories for manual installations
ls /usr/sbin /usr/bin /bin /sbin
# Identifying non-package executables (Debian)
find /sbin/ -exec dpkg -S {} \; | grep "no path found"
# Identifying non-package executables (RedHat)
find /sbin/ –exec rpm -qf {} \; | grep "is not"
# Find exacuable files
find / -type f -executable | grep <something>
```
## हटाई गई चल रही Binaries को Recover करना

कल्पना करें कि कोई process `/tmp/exec` से execute किया गया और फिर उसे delete कर दिया गया। इसे extract करना संभव है.
```bash
cd /proc/3746/ #PID with the exec file deleted
head -1 maps #Get address of the file. It was 08048000-08049000
dd if=mem bs=1 skip=08048000 count=1000 of=/tmp/exec2 #Recorver it
```
## SQLite और FTS5 के साथ Syscall Trace Triage

जब कोई process अभी भी चल रहा हो या lab में उसे फिर से execute किया जा सकता हो, तब **`strace`** kernel modules या full EDR telemetry की आवश्यकता के बिना तेज़ behavioral trace प्रदान कर सकता है। बड़े traces के लिए raw log को सीधे पढ़ने या उसे LLM में paste करने से बचें: इसे **SQLite** database में store करें और केवल अपने लिए आवश्यक minimal subset को query करें।<sup>[[7]](#references)[[8]](#references)[[9]](#references)</sup>

> [!WARNING]
> `strace` attach करने से process timing बदल सकती है और race conditions या अन्य fragile bugs प्रभावित हो सकते हैं। जब संभव हो, तो copy/lab system पर reproduce करना बेहतर है।

### Capture

नए process के लिए:
```bash
strace -ff -ttt -yy -s 4096 -o /tmp/trace.log <command>
```
एक चल रही process के लिए:
```bash
strace -ff -ttt -yy -s 4096 -o /tmp/trace.log -p <PID>
```
उपयोगी विकल्प:

- `-ff`: forks/threads का अनुसरण करें और प्रत्येक process के output को अलग रखें
- `-ttt`: आसान timeline correlation के लिए epoch timestamps
- `-yy`: जहां संभव हो, file descriptors को backing paths/sockets में resolve करें
- `-s 4096`: लंबे path और buffer arguments को truncate होने से बचाएं

### Normalize

एक व्यावहारिक schema में प्रत्येक syscall और प्रत्येक argument के लिए एक row होती है:
```sql
CREATE TABLE syscalls (
id        INTEGER PRIMARY KEY,
pid       INTEGER NOT NULL,
timestamp REAL    NOT NULL,
name      TEXT    NOT NULL,
ret_val   INTEGER,
errno     TEXT
);

CREATE TABLE syscall_args (
id         INTEGER PRIMARY KEY,
syscall_id INTEGER NOT NULL REFERENCES syscalls(id),
position   INTEGER NOT NULL,
raw        TEXT    NOT NULL,
type       INTEGER NOT NULL
);
```
यह heterogeneous syscall lines को एक single wide table में flatten करने की कोशिश से बचाता है और triage के दौरान joins को predictable बनाए रखता है।

### FTS5 के साथ text-heavy arguments को index करें

बड़े traces पर `LIKE "%...%"` के साथ naive path hunting बहुत slow हो जाती है। arguments के text के लिए एक FTS5 index बनाएं और इसके बजाय उसमें search करें:
```sql
CREATE VIRTUAL TABLE syscall_args_fts
USING fts5(raw, content='syscall_args', content_rowid='id');

INSERT INTO syscall_args_fts(rowid, raw)
SELECT id, raw FROM syscall_args;
```
उदाहरण: हर पंक्ति को स्कैन किए बिना `/tmp` के अंतर्गत फ़ाइल गतिविधि recover करें:
```sql
SELECT s.timestamp, s.pid, s.name, a.position, a.raw
FROM syscall_args_fts f
JOIN syscall_args a ON a.id = f.rowid
JOIN syscalls s ON s.id = a.syscall_id
WHERE syscall_args_fts MATCH 'tmp'
AND s.name IN ('openat', 'stat', 'lstat', 'rename', 'unlink', 'execve')
ORDER BY s.timestamp;
```
### High-signal investigations

- **PATH hijacking / fake sudo**: `~/.local/bin/` के अंतर्गत writes और `chmod`/`rename` activity खोजें, फिर इसे `sudo` जैसे privileged-looking names के बाद के `execve` से correlate करें।
- **TOCTOU on temporary files**: check/use gaps की पहचान करने के लिए समान `/tmp/...` path पर `stat`, `access`, `openat`, `rename`, `unlink`, `link`, `symlink`, और `execve` के across pivot करें।
- **Crash root cause**: किसी file के `mmap` को उसी inode/path पर किसी अन्य process द्वारा किए गए writes या truncation के साथ correlate करें, फिर `SIGBUS` के लिए signal/exit sequence का निरीक्षण करें।
- **Network destination recovery**: peer IPs और ports निकालने के लिए `connect`, `sendto`, `sendmsg`, `recvfrom`, और socket-related arguments को filter करें।

### LLM-assisted trace analysis

यदि आप LLM की सहायता लेना चाहते हैं, तो एक **read-only** SQLite handle expose करें और उसे full schema दें। Database को narrow helper functions के पीछे wrap करने के बजाय उसे raw SQL issue करने दें। Joins, temporal correlation, और FTS lookups के लिए यह आमतौर पर बेहतर काम करता है।

Practical rules:

- Database को read-only रखें, उदाहरण के लिए `sqlite3 'file:trace.db?mode=ro'` के साथ।
- Model को valid `JOIN` और `FTS5 MATCH` queries के examples दें।
- Raw multi-GB `strace` logs को prompt में paste **न करें**।
- Focused questions पूछें, जैसे:
- "इस program द्वारा लिखी गई persistent files की सूची दें।"
- "क्या इसने user-controlled PATH directories में executables बनाए या replace किए?"
- "समझाएं कि यह trace SIGBUS पर क्यों समाप्त होता है।"

## Autostart locations का निरीक्षण करें

### Scheduled Tasks
```bash
cat /var/spool/cron/crontabs/*  \
/var/spool/cron/atjobs \
/var/spool/anacron \
/etc/cron* \
/etc/at* \
/etc/anacrontab \
/etc/incron.d/* \
/var/spool/incron/* \

#MacOS
ls -l /usr/lib/cron/tabs/ /Library/LaunchAgents/ /Library/LaunchDaemons/ ~/Library/LaunchAgents/
```
#### Hunt: 0anacron और suspicious stubs के माध्यम से Cron/Anacron abuse
Attackers अक्सर periodic execution सुनिश्चित करने के लिए प्रत्येक /etc/cron.*/ directory के अंतर्गत मौजूद 0anacron stub को edit करते हैं।<sup>[[4]](#references)</sup>
```bash
# List 0anacron files and their timestamps/sizes
for d in /etc/cron.*; do [ -f "$d/0anacron" ] && stat -c '%n %y %s' "$d/0anacron"; done

# Look for obvious execution of shells or downloaders embedded in cron stubs
grep -R --line-number -E 'curl|wget|/bin/sh|python|bash -c' /etc/cron.*/* 2>/dev/null
```
#### Hunt: SSH hardening rollback और backdoor shells
sshd_config और system account shells में बदलाव access बनाए रखने के लिए post-exploitation में आम हैं।<sup>[[4]](#references)</sup>
```bash
# Root login enablement (flag "yes" or lax values)
grep -E '^\s*PermitRootLogin' /etc/ssh/sshd_config

# System accounts with interactive shells (e.g., games → /bin/sh)
awk -F: '($7 ~ /bin\/(sh|bash|zsh)/ && $1 ~ /^(games|lp|sync|shutdown|halt|mail|operator)$/) {print}' /etc/passwd
```
#### Hunt: Cloud C2 markers (Dropbox/Cloudflare Tunnel)
- Dropbox API beacons आमतौर पर HTTPS पर api.dropboxapi.com या content.dropboxapi.com का उपयोग करते हैं, जिसमें Authorization: Bearer tokens होते हैं।
- servers से होने वाले unexpected Dropbox egress के लिए proxy/Zeek/NetFlow में Hunt करें।
- Cloudflare Tunnel (`cloudflared`) outbound 443 पर backup C2 प्रदान करता है।<sup>[[4]](#references)</sup>
```bash
ps aux | grep -E '[c]loudflared|trycloudflare'
systemctl list-units | grep -i cloudflared
```
### Services

वे paths जहाँ malware को service के रूप में install किया जा सकता है:

- **/etc/inittab**: rc.sysinit जैसी initialization scripts को call करता है और आगे startup scripts को निर्देशित करता है।
- **/etc/rc.d/** और **/etc/rc.boot/**: service startup के लिए scripts रखते हैं; इनमें से बाद वाला पुराने Linux versions में पाया जाता है।
- **/etc/init.d/**: Debian जैसे कुछ Linux versions में startup scripts रखने के लिए उपयोग किया जाता है।
- Linux variant के आधार पर Services को **/etc/inetd.conf** या **/etc/xinetd/** के माध्यम से भी activate किया जा सकता है।
- **/etc/systemd/system**: system और service manager scripts के लिए directory।
- **/etc/systemd/system/multi-user.target.wants/**: उन Services के links रखती है जिन्हें multi-user runlevel में start किया जाना चाहिए।
- **/usr/local/etc/rc.d/**: custom या third-party Services के लिए।
- **\~/.config/autostart/**: user-specific automatic startup applications के लिए, जो user-targeted malware के लिए छिपने की जगह हो सकती है।
- **/lib/systemd/system/**: installed packages द्वारा प्रदान की गई system-wide default unit files।

#### Hunt: systemd timers और transient units

Systemd persistence केवल `.service` files तक सीमित नहीं है। `.timer` units, user-level units और runtime पर बनाए गए **transient units** की जांच करें।
```bash
# Enumerate timers and inspect referenced services
systemctl list-timers --all
systemctl cat <name>.timer
systemctl cat <name>.service

# Search common system and user paths
find /etc/systemd/system /run/systemd/system /usr/lib/systemd/system -maxdepth 3 \( -name '*.service' -o -name '*.timer' \) -ls
find /home -path '*/.config/systemd/user/*' -type f \( -name '*.service' -o -name '*.timer' \) -ls

# Transient units created via systemd-run often land here
find /run/systemd/transient -maxdepth 2 -type f -ls 2>/dev/null

# Pull execution history for a suspicious unit
journalctl -u <name>.service
journalctl _SYSTEMD_UNIT=<name>.service
```
Transient units को आसानी से नज़रअंदाज़ किया जा सकता है क्योंकि `/run/systemd/transient/` **non-persistent** है। यदि आप live image collect कर रहे हैं, तो shutdown से पहले इसे प्राप्त कर लें।

### Kernel Modules

Linux kernel modules, जिन्हें अक्सर malware द्वारा rootkit components के रूप में उपयोग किया जाता है, system boot के समय load होते हैं। इन modules से संबंधित महत्वपूर्ण directories और files में शामिल हैं:

- **/lib/modules/$(uname -r)**: चल रहे kernel version के modules रखता है।
- **/etc/modprobe.d**: module loading को नियंत्रित करने वाली configuration files रखता है।
- **/etc/modprobe** और **/etc/modprobe.conf**: global module settings के लिए files।

### Other Autostart Locations

Linux user login के बाद programs को automatically execute करने के लिए विभिन्न files का उपयोग करता है, जिनमें malware मौजूद हो सकता है:

- **/etc/profile.d/**\*, **/etc/profile**, और **/etc/bash.bashrc**: किसी भी user login पर execute होते हैं।
- **\~/.bashrc**, **\~/.bash_profile**, **\~/.profile**, और **\~/.config/autostart**: user-specific files हैं, जो उनके login पर run होती हैं।
- **/etc/rc.local**: सभी system services के start होने के बाद run होता है और multiuser environment में transition के अंत को चिह्नित करता है।

## Logs की जांच करें

Linux systems विभिन्न log files के माध्यम से user activities और system events को track करते हैं। ये logs unauthorized access, malware infections और अन्य security incidents की पहचान करने में महत्वपूर्ण होते हैं।<sup>[[2]](#references)</sup> मुख्य log files में शामिल हैं:

- **/var/log/syslog** (Debian) या **/var/log/messages** (RedHat): system-wide messages और activities capture करते हैं।
- **/var/log/auth.log** (Debian) या **/var/log/secure** (RedHat): authentication attempts तथा successful और failed logins record करते हैं।
- Relevant authentication events को filter करने के लिए `grep -iE "session opened for|accepted password|new session|not in sudoers" /var/log/auth.log` का उपयोग करें।
- **/var/log/boot.log**: system startup messages रखता है।
- **/var/log/maillog** या **/var/log/mail.log**: email server activities log करता है और email-related services को track करने में उपयोगी है।
- **/var/log/kern.log**: kernel messages store करता है, जिनमें errors और warnings शामिल हैं।
- **/var/log/dmesg**: device driver messages रखता है।
- **/var/log/faillog**: failed login attempts record करता है और security breach investigations में सहायता करता है।
- **/var/log/cron**: cron job executions log करता है।
- **/var/log/daemon.log**: background service activities track करता है।
- **/var/log/btmp**: failed login attempts document करता है।
- **/var/log/httpd/**: Apache HTTPD error और access logs रखता है।
- **/var/log/mysqld.log** या **/var/log/mysql.log**: MySQL database activities log करता है।
- **/var/log/xferlog**: FTP file transfers record करता है।
- **/var/log/**: यहाँ unexpected logs की हमेशा जांच करें।

> [!TIP]
> Linux system logs और audit subsystems को intrusion या malware incident के दौरान disable या delete किया जा सकता है। चूँकि Linux systems पर logs में आम तौर पर malicious activities से संबंधित सबसे उपयोगी information होती है, intruders उन्हें नियमित रूप से delete करते हैं। इसलिए उपलब्ध log files की जांच करते समय gaps या out-of-order entries पर ध्यान देना महत्वपूर्ण है, जो deletion या tampering का संकेत हो सकते हैं।

### Journald triage (`journalctl`)

आधुनिक Linux hosts पर **systemd journal**, **service execution**, **auth events**, **package operations**, और **kernel/user-space messages** के लिए आम तौर पर सबसे अधिक उपयोगी source होता है। Live response के दौरान **persistent** journal (`/var/log/journal/`) और **runtime** journal (`/run/log/journal/`) दोनों को preserve करने का प्रयास करें, क्योंकि attacker की short-lived activity केवल बाद वाले में मौजूद हो सकती है।<sup>[[5]](#references)</sup>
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
Triage के लिए उपयोगी journal fields में `_SYSTEMD_UNIT`, `_EXE`, `_COMM`, `_CMDLINE`, `_UID`, `_GID`, `_PID`, `_BOOT_ID` और `MESSAGE` शामिल हैं। यदि journald को persistent storage के बिना configure किया गया था, तो `/run/log/journal/` के अंतर्गत केवल हाल का data मिलने की अपेक्षा करें।

### Audit framework triage (`auditd`)

यदि `auditd` enabled है, तो file changes, command execution, login activity या package installation के लिए **process attribution** की आवश्यकता होने पर इसे प्राथमिकता दें।<sup>[[6]](#references)</sup>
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
जब rules को keys के साथ deploy किया गया हो, तो raw logs पर grepping करने के बजाय उनसे pivot करें:
```bash
ausearch --start this-week -k <rule_key> --raw | aureport --file --summary -i
ausearch --start this-week -k <rule_key> --raw | aureport --user --summary -i
```
**Linux प्रत्येक user के लिए command history बनाए रखता है**, जिसे इन स्थानों पर संग्रहीत किया जाता है:

- \~/.bash_history
- \~/.zsh_history
- \~/.zsh_sessions/\*
- \~/.python_history
- \~/.\*\_history

इसके अलावा, `last -Faiwx` command user logins की सूची प्रदान करती है। अज्ञात या अप्रत्याशित logins के लिए इसकी जाँच करें।

ऐसी files की जाँच करें जो extra privileges प्रदान कर सकती हैं:

- अनपेक्षित user privileges के लिए `/etc/sudoers` की समीक्षा करें, जो प्रदान किए गए हो सकते हैं।
- अनपेक्षित user privileges के लिए `/etc/sudoers.d/` की समीक्षा करें, जो प्रदान किए गए हो सकते हैं।
- किसी असामान्य group membership या permissions की पहचान करने के लिए `/etc/groups` की जाँच करें।
- किसी असामान्य group membership या permissions की पहचान करने के लिए `/etc/passwd` की जाँच करें।

कुछ apps अपने स्वयं के logs भी generate करते हैं:

- **SSH**: unauthorized remote connections के लिए _\~/.ssh/authorized_keys_ और _\~/.ssh/known_hosts_ की जाँच करें।
- **Gnome Desktop**: Gnome applications के माध्यम से हाल ही में access की गई files के लिए _\~/.recently-used.xbel_ देखें।
- **Firefox/Chrome**: suspicious activities के लिए _\~/.mozilla/firefox_ या _\~/.config/google-chrome_ में browser history और downloads की जाँच करें।
- **VIM**: usage details, जैसे access किए गए file paths और search history, के लिए _\~/.viminfo_ की समीक्षा करें।
- **Open Office**: हाल ही में किए गए document access की जाँच करें, जो compromised files का संकेत दे सकते हैं।
- **FTP/SFTP**: unauthorized हो सकने वाले file transfers के लिए _\~/.ftp_history_ या _\~/.sftp_history_ में logs की समीक्षा करें।
- **MySQL**: executed MySQL queries के लिए _\~/.mysql_history_ की जाँच करें, जो unauthorized database activities का खुलासा कर सकती हैं।
- **Less**: usage history, जिसमें देखी गई files और executed commands शामिल हैं, के लिए _\~/.lesshst_ का विश्लेषण करें।
- **Git**: repositories में हुए changes के लिए _\~/.gitconfig_ और project _.git/logs_ की जाँच करें।

### USB Logs

[**usbrip**](https://github.com/snovvcrash/usbrip) pure Python 3 में लिखा गया एक छोटा software है, जो USB event history tables बनाने के लिए Linux log files (`/var/log/syslog*` या distro के आधार पर `/var/log/messages*`) को parse करता है।

यह **जानना उपयोगी है कि कौन-कौन से USBs का उपयोग किया गया है**, और यदि आपके पास USBs की एक authorized list हो, तो यह और भी उपयोगी होगा, ताकि "violation events" (ऐसे USBs का उपयोग जो उस list में शामिल नहीं हैं) का पता लगाया जा सके।

### Installation
```bash
pip3 install usbrip
usbrip ids download #Download USB ID database
```
### उदाहरण
```bash
usbrip events history #Get USB history of your curent linux machine
usbrip events history --pid 0002 --vid 0e0f --user kali #Search by pid OR vid OR user
#Search for vid and/or pid
usbrip ids download #Downlaod database
usbrip ids search --pid 0002 --vid 0e0f #Search for pid AND vid
```
github में अधिक examples और info: [https://github.com/snovvcrash/usbrip](https://github.com/snovvcrash/usbrip)

## User Accounts और Logon Activities की समीक्षा करें

ज्ञात unauthorized events के निकट समय में बनाए गए या उपयोग किए गए असामान्य नामों या accounts के लिए _**/etc/passwd**_, _**/etc/shadow**_ और **security logs** की जाँच करें। साथ ही, संभावित sudo brute-force attacks की भी जाँच करें।\
इसके अलावा, users को दिए गए unexpected privileges के लिए _**/etc/sudoers**_ और _**/etc/groups**_ जैसी files की जाँच करें।\
अंत में, ऐसे accounts खोजें जिनके **no passwords** हों या **easily guessed** passwords हों।<sup>[[1]](#references)</sup>

## File System की जाँच करें

### Malware Investigation में File System Structures का विश्लेषण

Malware incidents की जाँच करते समय, file system की structure information का एक महत्वपूर्ण source होती है, जो events के sequence और malware के content—दोनों को उजागर करती है। हालाँकि, malware authors इस analysis में बाधा डालने के लिए techniques विकसित कर रहे हैं, जैसे file timestamps को modify करना या data storage के लिए file system से बचना।<sup>[[1]](#references)</sup>

इन anti-forensic methods का counter करने के लिए, यह आवश्यक है:

- **Autopsy** जैसे tools का उपयोग करके event timelines को visualize करने या detailed timeline data के लिए **Sleuth Kit's** `mactime` का उपयोग करके **thorough timeline analysis करें**।
- System के $PATH में मौजूद **unexpected scripts** की जाँच करें, जिनमें attackers द्वारा उपयोग की जाने वाली shell या PHP scripts शामिल हो सकती हैं।
- **`/dev` में atypical files की जाँच करें**, क्योंकि इसमें सामान्यतः special files होती हैं, लेकिन यहाँ malware-related files भी हो सकती हैं।
- ".. " (dot dot space) या "..^G" (dot dot control-G) जैसे नामों वाली **hidden files या directories खोजें**, जो malicious content को छिपा सकती हैं।
- Command का उपयोग करके **setuid root files की पहचान करें**: `find / -user root -perm -04000 -print` यह elevated permissions वाली files को खोजता है, जिनका attackers द्वारा दुरुपयोग किया जा सकता है।
- Mass file deletions का पता लगाने के लिए inode tables में **deletion timestamps की समीक्षा करें**, जो rootkits या trojans की मौजूदगी का संकेत दे सकते हैं।
- एक malicious file की पहचान करने के बाद पास की **consecutive inodes की जाँच करें**, क्योंकि उन्हें एक साथ रखा गया हो सकता है।
- **Common binary directories** (_/bin_, _/sbin_) में recently modified files की जाँच करें, क्योंकि इन्हें malware द्वारा बदला गया हो सकता है।
````bash
# List recent files in a directory:
ls -laR --sort=time /bin```

# Sort files in a directory by inode:
ls -lai /bin | sort -n```
````
> [!TIP]
> ध्यान दें कि एक **attacker** **time** को **modify** करके **files appear** को **legitimate** बना सकता है, लेकिन वह **inode** को **modify** नहीं कर सकता। यदि आपको पता चलता है कि कोई **file** यह संकेत देती है कि उसे उसी **time** पर बनाया और **modify** किया गया था जिस **time** पर उसी folder की बाकी files बनाई और **modify** की गई थीं, लेकिन उसका **inode** **unexpectedly bigger** है, तो उस file के **timestamps** **modified** किए गए थे।

### Inode-केंद्रित त्वरित triage

यदि आपको anti-forensics का संदेह है, तो ये inode-केंद्रित checks शुरुआत में ही चलाएँ:
```bash
# Filesystem inode pressure (possible inode exhaustion DoS)
df -i

# Identify all names that point to one inode
find / -xdev -inum <inode_number> 2>/dev/null

# Find deleted files still open by running processes
lsof +L1
lsof | grep '(deleted)'
```
जब कोई संदिग्ध inode किसी EXT filesystem image/device पर हो, तो inode metadata का सीधे निरीक्षण करें:
```bash
sudo debugfs -R "stat <inode_number>" /dev/sdX
```
उपयोगी fields:
- **Links**: यदि `0` है, तो वर्तमान में कोई भी directory entry inode को reference नहीं करती।
- **dtime**: inode के unlink होने पर सेट किया गया deletion timestamp।
- **ctime/mtime**: metadata/content में हुए बदलावों को incident timeline के साथ correlate करने में सहायता करता है।

### Capabilities, xattrs, और preload-based userland rootkits

Modern Linux persistence अक्सर स्पष्ट `setuid` binaries से बचती है और इसके बजाय **file capabilities**, **extended attributes**, तथा dynamic loader का दुरुपयोग करती है।
```bash
# Enumerate file capabilities (think cap_setuid, cap_sys_admin, cap_dac_override)
getcap -r / 2>/dev/null

# Inspect extended attributes on suspicious binaries and libraries
getfattr -d -m - /path/to/suspicious/file 2>/dev/null

# Global preload hook affecting every dynamically linked binary
cat /etc/ld.so.preload 2>/dev/null
stat /etc/ld.so.preload 2>/dev/null

# If a suspicious library is referenced, inspect its metadata and links
ls -lah /lib /lib64 /usr/lib /usr/lib64 /usr/local/lib 2>/dev/null | grep -E '\\.so(\\.|$)'
ldd /bin/ls
```
**writable** paths जैसे `/tmp`, `/dev/shm`, `/var/tmp`, या `/usr/local/lib` के अंतर्गत मौजूद असामान्य स्थानों से reference की गई libraries पर विशेष ध्यान दें। सामान्य package ownership से बाहर capability-bearing binaries की भी जांच करें और उन्हें package verification परिणामों (`rpm -Va`, `dpkg --verify`, `debsums`) के साथ correlate करें।

## अलग-अलग filesystem versions की files की तुलना करें

### Filesystem Version Comparison Summary

Filesystem versions की तुलना करने और changes को pinpoint करने के लिए, हम simplified `git diff` commands का उपयोग करते हैं:<sup>[[3]](#references)</sup>

- **नई files खोजने के लिए**, दो directories की तुलना करें:
```bash
git diff --no-index --diff-filter=A path/to/old_version/ path/to/new_version/
```
- **संशोधित सामग्री के लिए**, विशिष्ट पंक्तियों को अनदेखा करते हुए परिवर्तनों की सूची दें:
```bash
git diff --no-index --diff-filter=M path/to/old_version/ path/to/new_version/ | grep -E "^\+" | grep -v "Installed-Time"
```
- **हटाई गई फ़ाइलों का पता लगाने के लिए**:
```bash
git diff --no-index --diff-filter=D path/to/old_version/ path/to/new_version/
```
- **Filter options** (`--diff-filter`) specific changes, जैसे added (`A`), deleted (`D`), या modified (`M`) files तक सीमित करने में मदद करते हैं।
- `A`: Added files
- `C`: Copied files
- `D`: Deleted files
- `M`: Modified files
- `R`: Renamed files
- `T`: Type changes (जैसे, file से symlink)
- `U`: Unmerged files
- `X`: Unknown files
- `B`: Broken files

## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [Linux Systems के लिए Malware Forensics Field Guide: Digital Forensics Field Guides – Chapter 3](https://cdn.ttgtmedia.com/rms/security/Malware%20Forensics%20Field%20Guide%20for%20Linux%20Systems_Ch3.pdf)
- [2] [Linux Logs की व्याख्या](https://www.plesk.com/blog/featured/linux-logs-explained/)
- [3] [git diff Documentation – --diff-filter option](https://git-scm.com/docs/git-diff#Documentation/git-diff.txt---diff-filterACDMRTUXB82308203)
- [4] [Red Canary – persistence के लिए Patching: DripDropper Linux malware cloud में कैसे आगे बढ़ता है](https://redcanary.com/blog/threat-intelligence/dripdropper-linux-malware/)
- [5] [Linux Journals का Forensic Analysis](https://stuxnet999.github.io/dfir/linux-journal-forensics/)
- [6] [Red Hat Enterprise Linux 9 - system का Auditing](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/security_hardening/auditing-the-system_security-hardening)
- [7] [Pike को hi कहें!](https://www.synacktiv.com/en/publications/say-hi-to-pike.html)
- [8] [strace](https://strace.io/)
- [9] [SQLite FTS5 Extension](https://www.sqlite.org/fts5.html)

{{#include ../../banners/hacktricks-training.md}}
