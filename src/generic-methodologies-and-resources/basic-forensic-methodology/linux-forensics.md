# <span class="translation-source-anchor" id="linux-forensics"></span>Linux फॉरेंसिक्स

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="initial-information-gathering"></span>प्रारंभिक जानकारी एकत्र करना

### <span class="translation-source-anchor" id="मूलभूत-जानकारी"></span><span class="translation-source-anchor" id="basic-information"></span>बुनियादी जानकारी

सबसे पहले, ऐसा **USB** साथ रखने की सलाह दी जाती है जिस पर **भरोसेमंद binaries और libraries हों** (आप Ubuntu लेकर उसके _/bin_, _/sbin_, _/lib,_ और _/lib64_ फ़ोल्डर कॉपी कर सकते हैं)। फिर USB को mount करें और उन binaries का उपयोग करने के लिए environment variables बदलें:

```bash
export PATH=/mnt/usb/bin:/mnt/usb/sbin
export LD_LIBRARY_PATH=/mnt/usb/lib:/mnt/usb/lib64
```

जब आप सिस्टम को अच्छे और ज्ञात binaries का उपयोग करने के लिए कॉन्फ़िगर कर लें, तो आप **कुछ बुनियादी जानकारी निकालना** शुरू कर सकते हैं:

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

#### <span class="translation-source-anchor" id="suspicious-information"></span>संदिग्ध जानकारी

बुनियादी जानकारी जुटाते समय आपको इन जैसी असामान्य चीज़ों की जाँच करनी चाहिए:

- **Root प्रक्रियाएँ** आम तौर पर कम PID के साथ चलती हैं, इसलिए अगर आपको बड़े PID वाली कोई root प्रक्रिया मिले, तो आपको उस पर संदेह हो सकता है
- `/etc/passwd` के अंदर **बिना shell वाले उपयोगकर्ताओं के दर्ज लॉगिन** जाँचें
- `/etc/shadow` के अंदर बिना shell वाले उपयोगकर्ताओं के **पासवर्ड हैश** जाँचें

### <span class="translation-source-anchor" id="memory-dump"></span>मेमोरी डंप

चल रहे सिस्टम की मेमोरी प्राप्त करने के लिए, [**LiME**](https://github.com/504ensicsLabs/LiME) का उपयोग करने की सलाह दी जाती है।\
इसे **कंपाइल** करने के लिए, आपको वही **kernel** इस्तेमाल करना होगा जो पीड़ित मशीन इस्तेमाल कर रही है।

> [!TIP]
> याद रखें कि आप पीड़ित मशीन पर **LiME या कोई अन्य चीज़ इंस्टॉल नहीं कर सकते**, क्योंकि इससे उसमें कई बदलाव हो जाएँगे

इसलिए, अगर आपके पास Ubuntu का समान संस्करण है, तो आप `apt-get install lime-forensics-dkms` का उपयोग कर सकते हैं\
अन्य मामलों में, आपको github से [**LiME**](https://github.com/504ensicsLabs/LiME) डाउनलोड करके उसे सही kernel headers के साथ कंपाइल करना होगा। पीड़ित मशीन के **सटीक kernel headers प्राप्त करने** के लिए, आप बस `/lib/modules/<kernel version>` **डायरेक्टरी को कॉपी करके** अपनी मशीन पर ला सकते हैं और फिर उनका उपयोग करके LiME को **कंपाइल** कर सकते हैं:

```bash
make -C /lib/modules/<kernel version>/build M=$PWD
sudo insmod lime.ko "path=/home/sansforensics/Desktop/mem_dump.bin format=lime"
```

LiME 3 **फ़ॉर्मैट** का समर्थन करता है:

- Raw (सभी सेगमेंट एक साथ जोड़े जाते हैं)
- Padded (Raw जैसा, लेकिन दाईं ओर के बिट शून्यों से भरे होते हैं)
- Lime (मेटाडेटा वाला अनुशंसित फ़ॉर्मैट

LiME का उपयोग डंप को सिस्टम पर संग्रहीत करने के बजाय **नेटवर्क के माध्यम से भेजने** के लिए भी किया जा सकता है, उदाहरण के लिए: `path=tcp:4444`

### <span class="translation-source-anchor" id="disk-imaging"></span>डिस्क की इमेज बनाना

#### <span class="translation-source-anchor" id="shutting-down"></span>सिस्टम बंद करना

सबसे पहले, आपको **सिस्टम बंद करना** होगा। यह हमेशा संभव नहीं होता, क्योंकि कभी-कभी सिस्टम ऐसा प्रोडक्शन सर्वर होता है जिसे बंद करना कंपनी के लिए संभव नहीं होता।\
सिस्टम बंद करने के **2 तरीके** हैं: **सामान्य ढंग से बंद करना** और **"प्लग खींचकर बंद करना"**। पहले तरीके में **प्रोसेस सामान्य रूप से समाप्त हो सकते हैं** और **फ़ाइलसिस्टम** को **सिंक्रनाइज़ किया जा सकता है**, लेकिन इससे संभावित **मैलवेयर** को **साक्ष्य नष्ट करने** का अवसर भी मिलता है। "प्लग खींचने" के तरीके से **कुछ जानकारी खो सकती है** (अधिक जानकारी नहीं खोएगी, क्योंकि हमने पहले ही मेमोरी की इमेज ले ली है) और **मैलवेयर को कोई अवसर नहीं मिलेगा** कि वह इसके बारे में कुछ कर सके। इसलिए, यदि आपको **संदेह** है कि **मैलवेयर** हो सकता है, तो सिस्टम पर बस **`sync`** **कमांड** चलाएँ और प्लग खींच दें।

#### <span class="translation-source-anchor" id="taking-an-image-of-the-disk"></span>डिस्क की इमेज लेना

यह ध्यान रखना महत्वपूर्ण है कि **अपने कंप्यूटर को इस मामले से संबंधित किसी भी चीज़ से जोड़ने से पहले**, आपको यह सुनिश्चित करना होगा कि वह **केवल पढ़ने के लिए माउंट हो** ताकि किसी भी जानकारी में बदलाव न हो।

```bash
#Create a raw copy of the disk
dd if=<subject device> of=<image file> bs=512

#Raw copy with hashes along the way (more secure as it checks hashes while it's copying the data)
dcfldd if=<subject device> of=<image file> bs=512 hash=<algorithm> hashwindow=<chunk size> hashlog=<hash file>
dcfldd if=/dev/sdc of=/media/usb/pc.image hash=sha256 hashwindow=1M hashlog=/media/usb/pc.hashes
```

### <span class="translation-source-anchor" id="disk-image-का-pre-analysis"></span><span class="translation-source-anchor" id="disk-image-pre-analysis"></span>डिस्क इमेज का पूर्व-विश्लेषण

बिना किसी अतिरिक्त डेटा के डिस्क इमेज की इमेजिंग करना।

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

## <span class="translation-source-anchor" id="जञात-malware-के-लिए-खोज"></span><span class="translation-source-anchor" id="search-for-known-malware"></span>ज्ञात मैलवेयर की खोज करें

### <span class="translation-source-anchor" id="संशोधित-system-files"></span><span class="translation-source-anchor" id="modified-system-files"></span>संशोधित सिस्टम फ़ाइलें

Linux सिस्टम घटकों की अखंडता सुनिश्चित करने के लिए टूल प्रदान करता है, जो संभावित रूप से समस्याग्रस्त फ़ाइलों की पहचान करने में महत्वपूर्ण हैं।<sup>[[1]](#references)</sup>

- **RedHat-आधारित सिस्टम**: व्यापक जाँच के लिए `rpm -Va` का उपयोग करें।
- **Debian-आधारित सिस्टम**: शुरुआती सत्यापन के लिए `dpkg --verify` का उपयोग करें, फिर किसी भी समस्या की पहचान करने के लिए `debsums | grep -v "OK$"` का उपयोग करें (इससे पहले `debsums` को `apt-get install debsums` से इंस्टॉल करें)।

### <span class="translation-source-anchor" id="malwarerootkit-detectors"></span>मैलवेयर/रूटकिट डिटेक्टर

मैलवेयर खोजने में उपयोगी टूल के बारे में जानने के लिए निम्नलिखित पृष्ठ पढ़ें:


{{#ref}}
malware-analysis.md
{{#endref}}

## <span class="translation-source-anchor" id="installed-programs-के-लिए-खोज"></span><span class="translation-source-anchor" id="search-installed-programs"></span>इंस्टॉल किए गए प्रोग्राम खोजें

Debian और RedHat, दोनों सिस्टम पर इंस्टॉल किए गए प्रोग्राम प्रभावी ढंग से खोजने के लिए, सामान्य डायरेक्टरी में मैन्युअल जाँच के साथ सिस्टम लॉग और डेटाबेस का उपयोग करने पर विचार करें।<sup>[[1]](#references)</sup>

- Debian पर, पैकेज इंस्टॉलेशन के बारे में विवरण प्राप्त करने के लिए _**`/var/lib/dpkg/status`**_ और _**`/var/log/dpkg.log`**_ जाँचें, और विशिष्ट जानकारी छाँटने के लिए `grep` का उपयोग करें।
- RedHat उपयोगकर्ता इंस्टॉल किए गए पैकेजों की सूची पाने के लिए `rpm -qa --root=/mntpath/var/lib/rpm` से RPM डेटाबेस की क्वेरी कर सकते हैं।

मैन्युअल रूप से या इन पैकेज मैनेजरों के बाहर इंस्टॉल किए गए सॉफ़्टवेयर का पता लगाने के लिए _**`/usr/local`**_, _**`/opt`**_, _**`/usr/sbin`**_, _**`/usr/bin`**_, _**`/bin`**_, और _**`/sbin`**_ जैसी डायरेक्टरी देखें। ज्ञात पैकेजों से संबद्ध न होने वाली एक्ज़ीक्यूटेबल फ़ाइलों की पहचान करने के लिए डायरेक्टरी की सूची को सिस्टम-विशिष्ट कमांड के साथ मिलाएँ। इससे सभी इंस्टॉल किए गए प्रोग्राम खोजने में मदद मिलेगी।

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

## <span class="translation-source-anchor" id="हटाई-गई-चल-रही-binaries-को-recover-करना"></span><span class="translation-source-anchor" id="recover-deleted-running-binaries"></span>हटाई गई चल रही बाइनरी फ़ाइलें पुनर्प्राप्त करें

मान लें कि कोई प्रोसेस /tmp/exec से चलाया गया था और फिर वह फ़ाइल हटा दी गई। उस बाइनरी फ़ाइल को निकालना संभव है।

```bash
cd /proc/3746/ #PID with the exec file deleted
head -1 maps #Get address of the file. It was 08048000-08049000
dd if=mem bs=1 skip=08048000 count=1000 of=/tmp/exec2 #Recorver it
```

## <span class="translation-source-anchor" id="sqlite-और-fts5-के-साथ-syscall-trace-triage"></span><span class="translation-source-anchor" id="syscall-trace-triage-with-sqlite-and-fts5"></span>SQLite और FTS5 के साथ Syscall Trace की प्राथमिक जाँच

जब कोई process अभी चल रहा हो या उसे लैब में दोबारा चलाया जा सके, तो **`strace`** kernel modules या पूर्ण EDR telemetry की आवश्यकता के बिना उसके व्यवहार का त्वरित trace दे सकता है। बड़े traces के लिए, raw log को सीधे पढ़ने या उसे किसी LLM में पेस्ट करने से बचें: उसे **SQLite** database में रखें और केवल आवश्यक न्यूनतम हिस्से को query करें।<sup>[[7]](#references)[[8]](#references)[[9]](#references)</sup>

> [!WARNING]
> `strace` को attach करने से process की timing बदल जाती है और इससे race conditions या अन्य संवेदनशील bugs प्रभावित हो सकते हैं। जहाँ संभव हो, किसी कॉपी या लैब सिस्टम पर इसे दोहराना बेहतर है।

### <span class="translation-source-anchor" id="capture"></span>कैप्चर करना

नए process के लिए:

```bash
strace -ff -ttt -yy -s 4096 -o /tmp/trace.log <command>
```

किसी सक्रिय प्रोसेस के लिए:

```bash
strace -ff -ttt -yy -s 4096 -o /tmp/trace.log -p <PID>
```

उपयोगी विकल्प:

- `-ff`: forks/threads का अनुसरण करें और प्रत्येक process का output अलग रखें
- `-ttt`: timeline का सहसंबंध आसानी से करने के लिए epoch timestamps का उपयोग करें
- `-yy`: जहाँ संभव हो, file descriptors को उनके संबंधित paths/sockets से मिलाएँ
- `-s 4096`: लंबे path और buffer arguments को कटने से बचाएँ

### <span class="translation-source-anchor" id="normalize"></span>डेटा को एक समान प्रारूप में लाएँ

एक व्यावहारिक schema में प्रत्येक syscall के लिए एक row और प्रत्येक argument के लिए एक row होती है:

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

इससे अलग-अलग तरह की syscall पंक्तियों को एक ही चौड़ी तालिका में समेटने की कोशिश नहीं करनी पड़ती और triage के दौरान joins का व्यवहार पूर्वानुमेय रहता है।

### <span class="translation-source-anchor" id="fts5-के-साथ-text-heavy-arguments-को-index-करें"></span><span class="translation-source-anchor" id="index-text-heavy-arguments-with-fts5"></span>अधिक पाठ वाले arguments को FTS5 से index करें

बड़े traces में `LIKE "%...%"` से path खोजना बहुत धीमा हो जाता है। इसके बजाय argument text के लिए FTS5 index बनाएँ और उसी में खोजें:

```sql
CREATE VIRTUAL TABLE syscall_args_fts
USING fts5(raw, content='syscall_args', content_rowid='id');

INSERT INTO syscall_args_fts(rowid, raw)
SELECT id, raw FROM syscall_args;
```

उदाहरण: हर पंक्ति को स्कैन किए बिना `/tmp` के अंतर्गत फ़ाइल गतिविधि का पता लगाएँ:

```sql
SELECT s.timestamp, s.pid, s.name, a.position, a.raw
FROM syscall_args_fts f
JOIN syscall_args a ON a.id = f.rowid
JOIN syscalls s ON s.id = a.syscall_id
WHERE syscall_args_fts MATCH 'tmp'
  AND s.name IN ('openat', 'stat', 'lstat', 'rename', 'unlink', 'execve')
ORDER BY s.timestamp;
```

### <span class="translation-source-anchor" id="high-signal-investigations"></span>उच्च-संकेत वाली जाँचें

- **PATH hijacking / नकली sudo**: लिखने की कार्रवाइयों और `chmod`/`rename` के तहत गतिविधि `~/.local/bin/`, फिर बाद की घटनाओं से मिलान करें `execve` विशेषाधिकार-प्राप्त दिखने वाले नामों के, जैसे `sudo`.
- **अस्थायी फ़ाइलों पर TOCTOU**: उसी पर पिवट करें `/tmp/...` पथ के आर-पार `stat`, `access`, `openat`, `rename`, `unlink`, `link`, `symlink`, और `execve` जाँच और उपयोग के बीच की खामियों की पहचान करने के लिए।
- **क्रैश का मूल कारण**: सहसंबंध स्थापित करें `mmap` किसी फ़ाइल के दूसरे process द्वारा उसी inode/path पर किए गए writes या truncation से मिलान करें, फिर इसके लिए signal/exit क्रम की जाँच करें `SIGBUS`.
- **नेटवर्क गंतव्य की पुनर्प्राप्ति**: फ़िल्टर करें `connect`, `sendto`, `sendmsg`, `recvfrom`, और peer IPs तथा ports निकालने के लिए socket-संबंधी arguments।

### <span class="translation-source-anchor" id="llm-assisted-trace-analysis"></span>LLM की सहायता से trace विश्लेषण

यदि आप चाहते हैं कि LLM सहायता करे, तो उसे **read-only** SQLite handle उपलब्ध कराएँ और पूरा schema दें। डेटाबेस को सीमित helper functions के पीछे रखने के बजाय, उसे सीधे SQL queries चलाने दें। यह आमतौर पर joins, समय-आधारित सहसंबंध और FTS lookups के लिए बेहतर काम करता है।

व्यावहारिक नियम:

- डेटाबेस को read-only रखें, उदाहरण के लिए इसके साथ `sqlite3 'file:trace.db?mode=ro'`.
- मॉडल को वैध उदाहरण दें `JOIN` और `FTS5 MATCH` क्वेरीज़।
- कच्चे multi-GB को पेस्ट **न करें** `strace` लॉग को प्रॉम्प्ट में डालें।
- लक्षित प्रश्न पूछें, जैसे:
  - "इस प्रोग्राम द्वारा लिखी गई स्थायी फ़ाइलों की सूची दें।"
  - "क्या इसने उपयोगकर्ता-नियंत्रित PATH डायरेक्टरियों में executable फ़ाइलें बनाई या बदलीं?"
  - "समझाएँ कि यह ट्रेस SIGBUS पर क्यों समाप्त होता है।"

## <span class="translation-source-anchor" id="autostart-locations-का-निरीकषण-करें"></span><span class="translation-source-anchor" id="inspect-autostart-locations"></span>अपने-आप शुरू होने वाले स्थानों की जाँच करें

### <span class="translation-source-anchor" id="scheduled-tasks"></span>निर्धारित कार्य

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

#### <span class="translation-source-anchor" id="hunt-0anacron-और-suspicious-stubs-के-माधयम-से-cronanacron-abuse"></span><span class="translation-source-anchor" id="hunt-cronanacron-abuse-via-0anacron-and-suspicious-stubs"></span>जाँच: 0anacron और संदिग्ध स्टब के ज़रिए Cron/Anacron का दुरुपयोग
हमलावर नियमित अंतराल पर अपने कोड का निष्पादन सुनिश्चित करने के लिए अक्सर प्रत्येक /etc/cron.*/ डायरेक्टरी में मौजूद 0anacron स्टब को बदल देते हैं।<sup>[[4]](#references)</sup>

```bash
# List 0anacron files and their timestamps/sizes
for d in /etc/cron.*; do [ -f "$d/0anacron" ] && stat -c '%n %y %s' "$d/0anacron"; done

# Look for obvious execution of shells or downloaders embedded in cron stubs
grep -R --line-number -E 'curl|wget|/bin/sh|python|bash -c' /etc/cron.*/* 2>/dev/null
```

#### <span class="translation-source-anchor" id="hunt-ssh-hardening-rollback-और-backdoor-shells"></span><span class="translation-source-anchor" id="hunt-ssh-hardening-rollback-and-backdoor-shells"></span>तलाश: SSH हार्डनिंग का रोलबैक और बैकडोर शेल
पहुँच बनाए रखने के लिए एक्सप्लॉइटेशन के बाद sshd_config और सिस्टम खातों के शेल में बदलाव करना आम है।<sup>[[4]](#references)</sup>

```bash
# Root login enablement (flag "yes" or lax values)
grep -E '^\s*PermitRootLogin' /etc/ssh/sshd_config

# System accounts with interactive shells (e.g., games → /bin/sh)
awk -F: '($7 ~ /bin\/(sh|bash|zsh)/ && $1 ~ /^(games|lp|sync|shutdown|halt|mail|operator)$/) {print}' /etc/passwd
```

#### <span class="translation-source-anchor" id="hunt-cloud-c2-markers-dropboxcloudflare-tunnel"></span>खोज: क्लाउड C2 संकेतक (Dropbox/Cloudflare Tunnel)
- Dropbox API beacons आम तौर पर HTTPS पर api.dropboxapi.com या content.dropboxapi.com का उपयोग करते हैं, साथ में Authorization: Bearer tokens होते हैं।
  - servers से अप्रत्याशित Dropbox egress के लिए proxy/Zeek/NetFlow में खोजें।
- Cloudflare Tunnel (`cloudflared`) outbound 443 पर बैकअप C2 प्रदान करता है।<sup>[[4]](#references)</sup>

```bash
ps aux | grep -E '[c]loudflared|trycloudflare'
systemctl list-units | grep -i cloudflared
```

### <span class="translation-source-anchor" id="services"></span>सेवाएँ

वे पथ जहाँ मैलवेयर को सेवा के रूप में स्थापित किया जा सकता है:

- **/etc/inittab**: rc.sysinit जैसी आरंभीकरण स्क्रिप्टों को चलाता है, जो आगे स्टार्टअप स्क्रिप्टों को चलाती हैं।
- **/etc/rc.d/** और **/etc/rc.boot/**: इनमें सेवाएँ शुरू करने की स्क्रिप्टें होती हैं; दूसरा पथ Linux के पुराने संस्करणों में मिलता है।
- **/etc/init.d/**: Debian जैसे Linux के कुछ संस्करणों में स्टार्टअप स्क्रिप्टें रखने के लिए उपयोग किया जाता है।
- Linux के संस्करण के आधार पर सेवाएँ **/etc/inetd.conf** या **/etc/xinetd/** के माध्यम से भी सक्रिय की जा सकती हैं।
- **/etc/systemd/system**: सिस्टम और सेवा प्रबंधक की स्क्रिप्टों के लिए एक डायरेक्टरी।
- **/etc/systemd/system/multi-user.target.wants/**: इसमें उन सेवाओं के लिंक होते हैं जिन्हें multi-user runlevel में शुरू किया जाना चाहिए।
- **/usr/local/etc/rc.d/**: कस्टम या तृतीय-पक्ष सेवाओं के लिए।
- **\~/.config/autostart/**: उपयोगकर्ता-विशिष्ट अनुप्रयोगों को स्वचालित रूप से शुरू करने के लिए; यह उपयोगकर्ता को निशाना बनाने वाले मैलवेयर के छिपने की जगह हो सकती है।
- **/lib/systemd/system/**: इंस्टॉल किए गए पैकेजों द्वारा प्रदान की जाने वाली सिस्टम-व्यापी डिफ़ॉल्ट unit फ़ाइलें।

#### <span class="translation-source-anchor" id="hunt-systemd-timers-और-transient-units"></span><span class="translation-source-anchor" id="hunt-systemd-timers-and-transient-units"></span>खोज: systemd टाइमर और transient units

Systemd के माध्यम से persistence केवल `.service` फ़ाइलों तक सीमित नहीं है। `.timer` units, उपयोगकर्ता-स्तर की units और रनटाइम पर बनाई गई **transient units** की जाँच करें।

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

क्षणिक units आसानी से नज़र से छूट सकती हैं क्योंकि `/run/systemd/transient/` **गैर-स्थायी** है। यदि आप चालू सिस्टम की image एकत्र कर रहे हैं, तो shutdown से पहले उसे प्राप्त कर लें।

### Kernel Modules

Linux kernel modules का उपयोग अक्सर malware द्वारा rootkit components के रूप में किया जाता है। ये system boot पर लोड होते हैं। इन modules के लिए महत्वपूर्ण directories और files में शामिल हैं:

- **/lib/modules/$(uname -r)**: चालू kernel version के modules रखता है।
- **/etc/modprobe.d**: Module loading को नियंत्रित करने वाली configuration files रखता है।
- **/etc/modprobe** और **/etc/modprobe.conf**: वैश्विक module settings की files।

### <span class="translation-source-anchor" id="other-autostart-locations"></span>अन्य Autostart स्थान

Linux, user login पर programs को अपने आप चलाने के लिए विभिन्न files का उपयोग करता है। इनमें malware मौजूद हो सकता है:

- **/etc/profile.d/**\*, **/etc/profile**, और **/etc/bash.bashrc**: किसी भी user के login पर चलती हैं।
- **\~/.bashrc**, **\~/.bash_profile**, **\~/.profile**, और **\~/.config/autostart**: User-विशिष्ट files, जो उनके login पर चलती हैं।
- **/etc/rc.local**: सभी system services शुरू होने के बाद चलता है और multiuser environment में संक्रमण के अंत को चिह्नित करता है।

## <span class="translation-source-anchor" id="logs-की-जांच-करें"></span><span class="translation-source-anchor" id="examine-logs"></span>Logs की जाँच करें

Linux systems विभिन्न log files के माध्यम से user activities और system events का रिकॉर्ड रखते हैं। अनधिकृत पहुँच, malware infections और अन्य security incidents की पहचान के लिए ये logs अत्यंत महत्वपूर्ण हैं।<sup>[[2]](#references)</sup> प्रमुख log files में शामिल हैं:

- **/var/log/syslog** (Debian) या **/var/log/messages** (RedHat): पूरे system के messages और activities दर्ज करते हैं।
- **/var/log/auth.log** (Debian) या **/var/log/secure** (RedHat): Authentication प्रयासों तथा सफल और असफल logins को दर्ज करते हैं।
  - प्रासंगिक authentication events को filter करने के लिए `grep -iE "session opened for|accepted password|new session|not in sudoers" /var/log/auth.log` का उपयोग करें।
- **/var/log/boot.log**: System startup messages रखता है।
- **/var/log/maillog** या **/var/log/mail.log**: Email server की activities दर्ज करते हैं; email-संबंधी services को track करने में उपयोगी हैं।
- **/var/log/kern.log**: Errors और warnings सहित kernel messages संग्रहीत करता है।
- **/var/log/dmesg**: Device driver messages रखता है।
- **/var/log/faillog**: असफल login प्रयास दर्ज करता है, जिससे security breach की जाँच में सहायता मिलती है।
- **/var/log/cron**: Cron jobs के निष्पादन दर्ज करता है।
- **/var/log/daemon.log**: Background services की activities को track करता है।
- **/var/log/btmp**: असफल login प्रयासों का रिकॉर्ड रखता है।
- **/var/log/httpd/**: Apache HTTPD के error और access logs रखता है।
- **/var/log/mysqld.log** या **/var/log/mysql.log**: MySQL database की activities दर्ज करते हैं।
- **/var/log/xferlog**: FTP file transfers दर्ज करता है।
- **/var/log/**: यहाँ अनपेक्षित logs की जाँच हमेशा करें।

> [!TIP]
> घुसपैठ या malware incident के दौरान Linux system logs और audit subsystems को अक्षम किया जा सकता है या हटाया जा सकता है। चूँकि Linux systems के logs में आम तौर पर दुर्भावनापूर्ण गतिविधियों के बारे में कुछ सबसे उपयोगी जानकारी होती है, इसलिए घुसपैठिए नियमित रूप से उन्हें हटा देते हैं। इसलिए, उपलब्ध log files की जाँच करते समय ऐसी रिक्तियों या क्रम से बाहर entries पर ध्यान देना महत्वपूर्ण है, जो हटाए जाने या छेड़छाड़ का संकेत हो सकती हैं।

### <span class="translation-source-anchor" id="journald-triage-journalctl"></span>Journald की प्रारंभिक जाँच (`journalctl`)

आधुनिक Linux hosts पर, **systemd journal** आम तौर पर **service execution**, **auth events**, **package operations**, और **kernel/user-space messages** के लिए सबसे मूल्यवान स्रोत होता है। चालू सिस्टम पर incident response के दौरान, **persistent** journal (`/var/log/journal/`) और **runtime** journal (`/run/log/journal/`), दोनों को सुरक्षित रखने का प्रयास करें, क्योंकि हमलावर की अल्पकालिक गतिविधि केवल बाद वाले में मौजूद हो सकती है।<sup>[[5]](#references)</sup>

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

ट्रायेज के लिए उपयोगी journal फ़ील्ड में `_SYSTEMD_UNIT`, `_EXE`, `_COMM`, `_CMDLINE`, `_UID`, `_GID`, `_PID`, `_BOOT_ID`, और `MESSAGE` शामिल हैं। यदि journald को persistent storage के बिना कॉन्फ़िगर किया गया था, तो `/run/log/journal/` के अंतर्गत केवल हाल का डेटा मिलने की अपेक्षा करें।

### <span class="translation-source-anchor" id="audit-framework-triage-auditd"></span>Audit फ़्रेमवर्क ट्रायेज (`auditd`)

यदि `auditd` सक्षम है, तो फ़ाइल में बदलाव, कमांड निष्पादन, लॉगिन गतिविधि या पैकेज इंस्टॉलेशन के लिए **प्रक्रिया की पहचान** करते समय इसे प्राथमिकता दें।<sup>[[6]](#references)</sup>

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

जब नियम keys के साथ deploy किए गए हों, तो raw logs में grep करने के बजाय उन्हीं के आधार पर pivot करें:

```bash
ausearch --start this-week -k <rule_key> --raw | aureport --file --summary -i
ausearch --start this-week -k <rule_key> --raw | aureport --user --summary -i
```

**Linux प्रत्येक उपयोगकर्ता के लिए कमांड का इतिहास रखता है**, जो यहाँ संग्रहीत होता है:

- \~/.bash_history
- \~/.zsh_history
- \~/.zsh_sessions/\*
- \~/.python_history
- \~/.\*\_history

इसके अलावा, `last -Faiwx` कमांड उपयोगकर्ता लॉगिन की सूची देता है। अज्ञात या अप्रत्याशित लॉगिन के लिए इसकी जाँच करें।

उन फ़ाइलों की जाँच करें जो अतिरिक्त विशेषाधिकार दे सकती हैं:

- अनपेक्षित रूप से दिए गए उपयोगकर्ता विशेषाधिकारों के लिए `/etc/sudoers` की समीक्षा करें।
- अनपेक्षित रूप से दिए गए उपयोगकर्ता विशेषाधिकारों के लिए `/etc/sudoers.d/` की समीक्षा करें।
- किसी असामान्य समूह सदस्यता या अनुमति की पहचान करने के लिए `/etc/groups` की जाँच करें।
- किसी असामान्य समूह सदस्यता या अनुमति की पहचान करने के लिए `/etc/passwd` की जाँच करें।

कुछ ऐप अपने लॉग भी बनाते हैं:

- **SSH**: अनधिकृत रिमोट कनेक्शन के लिए _\~/.ssh/authorized_keys_ और _\~/.ssh/known_hosts_ की जाँच करें।
- **Gnome Desktop**: Gnome एप्लिकेशन के माध्यम से हाल में एक्सेस की गई फ़ाइलों के लिए _\~/.recently-used.xbel_ देखें।
- **Firefox/Chrome**: संदिग्ध गतिविधियों के लिए _\~/.mozilla/firefox_ या _\~/.config/google-chrome_ में ब्राउज़र इतिहास और डाउनलोड की जाँच करें।
- **VIM**: एक्सेस की गई फ़ाइलों के पथ और खोज इतिहास जैसे उपयोग विवरण के लिए _\~/.viminfo_ की समीक्षा करें।
- **Open Office**: हाल में दस्तावेज़ों को एक्सेस किए जाने की जाँच करें, जो फ़ाइलों के साथ समझौता होने का संकेत दे सकता है।
- **FTP/SFTP**: संभावित अनधिकृत फ़ाइल ट्रांसफ़र के लिए _\~/.ftp_history_ या _\~/.sftp_history_ में लॉग की समीक्षा करें।
- **MySQL**: चलाई गई MySQL क्वेरी के लिए _\~/.mysql_history_ की जाँच करें, जो संभावित रूप से अनधिकृत डेटाबेस गतिविधियों को उजागर कर सकती हैं।
- **Less**: देखी गई फ़ाइलों और चलाई गई कमांड सहित उपयोग इतिहास के लिए _\~/.lesshst_ का विश्लेषण करें।
- **Git**: रिपॉज़िटरी में हुए बदलावों के लिए _\~/.gitconfig_ और प्रोजेक्ट के _.git/logs_ की जाँच करें।

### <span class="translation-source-anchor" id="usb-logs"></span>USB लॉग

[**usbrip**](https://github.com/snovvcrash/usbrip) शुद्ध Python 3 में लिखा एक छोटा सॉफ़्टवेयर है, जो USB इवेंट इतिहास की तालिकाएँ बनाने के लिए Linux लॉग फ़ाइलों (`/var/log/syslog*` या डिस्ट्रो के आधार पर `/var/log/messages*`) को पार्स करता है।

**इस्तेमाल किए गए सभी USB उपकरणों की जानकारी होना** उपयोगी है। यदि आपके पास अधिकृत USB उपकरणों की सूची है, तो यह “उल्लंघन की घटनाओं” (उस सूची में शामिल न होने वाले USB उपकरणों का उपयोग) का पता लगाने में और भी उपयोगी होगा।

### <span class="translation-source-anchor" id="installation"></span>इंस्टॉलेशन

```bash
pip3 install usbrip
usbrip ids download #Download USB ID database
```

### <span class="translation-source-anchor" id="examples"></span>उदाहरण

```bash
usbrip events history #Get USB history of your curent linux machine
usbrip events history --pid 0002 --vid 0e0f --user kali #Search by pid OR vid OR user
#Search for vid and/or pid
usbrip ids download #Downlaod database
usbrip ids search --pid 0002 --vid 0e0f #Search for pid AND vid
```

अधिक उदाहरण और जानकारी GitHub पर उपलब्ध हैं: [https://github.com/snovvcrash/usbrip](https://github.com/snovvcrash/usbrip)

## <span class="translation-source-anchor" id="user-accounts-और-logon-activities-की-समीकषा-करें"></span><span class="translation-source-anchor" id="review-user-accounts-and-logon-activities"></span>उपयोगकर्ता खातों और लॉगिन गतिविधियों की समीक्षा करें

असामान्य नामों या ऐसे खातों की पहचान करने के लिए _**/etc/passwd**_, _**/etc/shadow**_ और **सुरक्षा लॉग** की जाँच करें, जो ज्ञात अनधिकृत घटनाओं के आसपास बनाए गए हों या उपयोग किए गए हों। साथ ही, संभावित sudo brute-force हमलों की जाँच करें।\
इसके अलावा, उपयोगकर्ताओं को दिए गए अप्रत्याशित विशेषाधिकारों के लिए _**/etc/sudoers**_ और _**/etc/groups**_ जैसी फ़ाइलों की जाँच करें।\
अंत में, ऐसे खातों की तलाश करें जिनमें **पासवर्ड न हों** या जिनके पासवर्ड **आसानी से अनुमान लगाए जा सकें**।<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="file-system-की-जाँच-करें"></span><span class="translation-source-anchor" id="examine-file-system"></span>फ़ाइल सिस्टम की जाँच करें

### <span class="translation-source-anchor" id="malware-investigation-में-file-system-structures-का-विशलेषण"></span><span class="translation-source-anchor" id="analyzing-file-system-structures-in-malware-investigation"></span>मैलवेयर जाँच में फ़ाइल सिस्टम संरचनाओं का विश्लेषण

मैलवेयर की घटनाओं की जाँच करते समय, फ़ाइल सिस्टम की संरचना जानकारी का एक महत्वपूर्ण स्रोत होती है, जो घटनाओं का क्रम और मैलवेयर की सामग्री, दोनों उजागर करती है। हालाँकि, मैलवेयर के लेखक इस विश्लेषण को बाधित करने की तकनीकें विकसित कर रहे हैं, जैसे फ़ाइल टाइमस्टैम्प बदलना या डेटा संग्रहित करने के लिए फ़ाइल सिस्टम का उपयोग न करना।<sup>[[1]](#references)</sup>

इन एंटी-फ़ॉरेंसिक तरीकों का मुकाबला करने के लिए, यह आवश्यक है कि आप:

- **समयरेखा का गहन विश्लेषण करें**: घटनाओं की समयरेखा देखने के लिए **Autopsy** या विस्तृत समयरेखा डेटा के लिए **Sleuth Kit's** `mactime` जैसे टूल इस्तेमाल करें।
- **अप्रत्याशित स्क्रिप्टों की जाँच करें**: सिस्टम के $PATH में ऐसी स्क्रिप्टें हो सकती हैं, जिनमें हमलावरों द्वारा इस्तेमाल की गई shell या PHP स्क्रिप्टें शामिल हों।
- **असामान्य फ़ाइलों के लिए `/dev` की जाँच करें**: इसमें परंपरागत रूप से विशेष फ़ाइलें होती हैं, लेकिन मैलवेयर से संबंधित फ़ाइलें भी हो सकती हैं।
- **छिपी हुई फ़ाइलें या डायरेक्टरियाँ खोजें**: इनके नाम ".. " (डॉट डॉट स्पेस) या "..^G" (डॉट डॉट कंट्रोल-G) जैसे हो सकते हैं, जो दुर्भावनापूर्ण सामग्री छिपा सकते हैं।
- **setuid root फ़ाइलों की पहचान करें**: यह कमांड इस्तेमाल करें: `find / -user root -perm -04000 -print` यह उन्नत अनुमतियों वाली फ़ाइलें ढूँढता है, जिनका हमलावर दुरुपयोग कर सकते हैं।
- **फ़ाइलें हटाए जाने के टाइमस्टैम्प की समीक्षा करें**: inode तालिकाओं में बड़ी संख्या में फ़ाइलें एक साथ हटाए जाने के संकेत देखें, जो rootkits या trojans की मौजूदगी का संकेत हो सकते हैं।
- **लगातार क्रम में आने वाले inode की जाँच करें**: किसी दुर्भावनापूर्ण फ़ाइल की पहचान के बाद उसके आसपास के inode जाँचें, क्योंकि संबंधित फ़ाइलें साथ रखी गई हो सकती हैं।
- **सामान्य बाइनरी डायरेक्टरियों की जाँच करें**: हाल में बदली गई फ़ाइलों के लिए (_/bin_, _/sbin_) जाँचें, क्योंकि मैलवेयर ने उन्हें बदला हो सकता है।

````bash
# List recent files in a directory:
ls -laR --sort=time /bin```

# Sort files in a directory by inode:
ls -lai /bin | sort -n```
````

> [!TIP]
> ध्यान दें कि एक **हमलावर** **समय** **बदल** सकता है ताकि **फ़ाइलें** **वैध दिखाई दें**, लेकिन वह **inode** **नहीं बदल सकता**। यदि आपको पता चले कि किसी **फ़ाइल** के अनुसार वह उसी फ़ोल्डर की बाकी फ़ाइलों के **समान समय** पर बनाई और संशोधित की गई थी, लेकिन उसका **inode** **अप्रत्याशित रूप से बड़ा** है, तो **उस फ़ाइल के टाइमस्टैम्प बदले गए थे**।

### <span class="translation-source-anchor" id="inode-केंदरित-तवरित-triage"></span><span class="translation-source-anchor" id="inode-focused-quick-triage"></span>Inode-केंद्रित त्वरित जाँच

यदि आपको anti-forensics का संदेह है, तो शुरुआती चरण में inode-केंद्रित ये जाँचें करें:

```bash
# Filesystem inode pressure (possible inode exhaustion DoS)
df -i

# Identify all names that point to one inode
find / -xdev -inum <inode_number> 2>/dev/null

# Find deleted files still open by running processes
lsof +L1
lsof | grep '(deleted)'
```

जब कोई संदिग्ध inode किसी EXT filesystem image/device पर हो, तो inode metadata की सीधे जाँच करें:

```bash
sudo debugfs -R "stat <inode_number>" /dev/sdX
```

उपयोगी फ़ील्ड:
- **लिंक**: यदि `0`, तो वर्तमान में कोई directory entry inode को संदर्भित नहीं करती।
- **dtime**: inode का लिंक हटाए जाने पर दर्ज किया गया deletion timestamp।
- **ctime/mtime**: metadata और content में हुए बदलावों को incident timeline से जोड़ने में मदद करते हैं।

### <span class="translation-source-anchor" id="capabilities-xattrs-और-preload-based-userland-rootkits"></span><span class="translation-source-anchor" id="capabilities-xattrs-and-preload-based-userland-rootkits"></span>क्षमताएँ, xattrs, और preload-आधारित userland rootkits

आधुनिक Linux persistence अक्सर स्पष्ट `setuid` binaries से बचती है और इसके बजाय **फ़ाइल क्षमताओं**, **विस्तारित attributes**, और dynamic loader का दुरुपयोग करती है।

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

**लिखे जा सकने वाले** पथों से संदर्भित लाइब्रेरी पर विशेष ध्यान दें, जैसे `/tmp`, `/dev/shm`, `/var/tmp`, या `/usr/local/lib` के अंतर्गत असामान्य स्थान। सामान्य पैकेज स्वामित्व से बाहर के capability वाले binaries की भी जाँच करें और उन्हें पैकेज सत्यापन के परिणामों (`rpm -Va`, `dpkg --verify`, `debsums`) से मिलाकर देखें।

## <span class="translation-source-anchor" id="अलग-अलग-filesystem-versions-की-files-की-तुलना-करें"></span><span class="translation-source-anchor" id="compare-files-of-different-filesystem-versions"></span>फ़ाइलसिस्टम के विभिन्न संस्करणों की फ़ाइलों की तुलना करें

### <span class="translation-source-anchor" id="filesystem-version-comparison-summary"></span>फ़ाइलसिस्टम संस्करणों की तुलना का सारांश

फ़ाइलसिस्टम संस्करणों की तुलना करने और बदलावों का सटीक पता लगाने के लिए, हम सरल `git diff` कमांड का उपयोग करते हैं:<sup>[[3]](#references)</sup>

- **नई फ़ाइलें खोजने के लिए**, दो डायरेक्टरी की तुलना करें:

```bash
git diff --no-index --diff-filter=A path/to/old_version/ path/to/new_version/
```

- **संशोधित सामग्री के लिए**, विशिष्ट पंक्तियों को नज़रअंदाज़ करते हुए परिवर्तनों की सूची बनाएं:

```bash
git diff --no-index --diff-filter=M path/to/old_version/ path/to/new_version/ | grep -E "^\+" | grep -v "Installed-Time"
```

- **हटाई गई फ़ाइलों का पता लगाने के लिए**:

```bash
git diff --no-index --diff-filter=D path/to/old_version/ path/to/new_version/
```

- **फ़िल्टर विकल्प** (`--diff-filter`) बदलावों को विशिष्ट प्रकारों तक सीमित करने में मदद करते हैं, जैसे जोड़ी गई (`A`), हटाई गई (`D`), या संशोधित (`M`) फ़ाइलें।
  - `A`: जोड़ी गई फ़ाइलें
  - `C`: कॉपी की गई फ़ाइलें
  - `D`: हटाई गई फ़ाइलें
  - `M`: संशोधित फ़ाइलें
  - `R`: नाम बदली गई फ़ाइलें
  - `T`: प्रकार में बदलाव (उदाहरण के लिए, फ़ाइल से symlink)
  - `U`: मर्ज न की गई फ़ाइलें
  - `X`: अज्ञात फ़ाइलें
  - `B`: क्षतिग्रस्त फ़ाइलें

## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [Linux सिस्टम के लिए मैलवेयर फ़ोरेंसिक्स फ़ील्ड गाइड: डिजिटल फ़ोरेंसिक्स फ़ील्ड गाइड – अध्याय 3](https://cdn.ttgtmedia.com/rms/security/Malware%20Forensics%20Field%20Guide%20for%20Linux%20Systems_Ch3.pdf)
- [2] [Linux लॉग की व्याख्या](https://www.plesk.com/blog/featured/linux-logs-explained/)
- [3] [git diff दस्तावेज़ीकरण – --diff-filter विकल्प](https://git-scm.com/docs/git-diff#Documentation/git-diff.txt---diff-filterACDMRTUXB82308203)
- [4] [Red Canary – बने रहने के लिए पैचिंग: DripDropper Linux मैलवेयर क्लाउड में कैसे फैलता है](https://redcanary.com/blog/threat-intelligence/dripdropper-linux-malware/)
- [5] [Linux जर्नल का फ़ोरेंसिक विश्लेषण](https://stuxnet999.github.io/dfir/linux-journal-forensics/)
- [6] [Red Hat Enterprise Linux 9 - सिस्टम का ऑडिट करना](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/security_hardening/auditing-the-system_security-hardening)
- [7] [Pike को नमस्ते कहें!](https://www.synacktiv.com/en/publications/say-hi-to-pike.html)
- [8] [strace](https://strace.io/)
- [9] [SQLite FTS5 एक्सटेंशन](https://www.sqlite.org/fts5.html)

{{#include ../../banners/hacktricks-training.md}}
