# <span class="translation-source-anchor" id="linux-forensics"></span>Linux फॉरेंसिक्स

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="choose-by-evidence-or-task"></span>साक्ष्य या कार्य के आधार पर चुनें

| साक्ष्य या कार्य | यहाँ से शुरू करें |
| --- | --- |
| चलता हुआ Linux होस्ट | [प्रारंभिक जानकारी जुटाना](#initial-information-gathering) |
| अप्रत्याशित BPF प्रोग्राम या मैप | [eBPF टेलीमेट्री और रूटकिट की खोज](#ebpf-telemetry-and-rootkit-hunting) |
| सिस्टम या प्रमाणीकरण लॉग फ़ाइलें | [Linux लॉग विश्लेषण](linux-log-analysis.md#system-and-authentication-log-files) |
| Systemd जर्नल, लाइव या कॉपी किए गए | [जर्नल का संरक्षण और ऑफ़लाइन निरीक्षण](linux-log-analysis.md#systemd-journal-triage-journalctl) |
| ऑडिट रिकॉर्ड | [auditd एट्रिब्यूशन और कुंजी-आधारित खोजें](linux-log-analysis.md#audit-framework-triage-auditd) |
| प्रोसेस syscall ट्रेस | [strace, SQLite और FTS5 ट्रायेज](#syscall-trace-triage-with-sqlite-and-fts5) |
| डिस्क इमेज | [डिस्क इमेज का पूर्व-विश्लेषण](#disk-image-pre-analysis) |

## <span class="translation-source-anchor" id="initial-information-gathering"></span>प्रारंभिक जानकारी जुटाना

### <span class="translation-source-anchor" id="basic-information"></span>मूल जानकारी

सबसे पहले, यह सलाह दी जाती है कि आपके पास कुछ **USB** हो, जिसमें **विश्वसनीय और ज्ञात बाइनरी तथा लाइब्रेरी मौजूद हों** (आप Ubuntu लेकर _/bin_, _/sbin_, _/lib,_ और _/lib64_ फ़ोल्डर कॉपी कर सकते हैं), फिर USB माउंट करें, और उन बाइनरी का उपयोग करने के लिए env वेरिएबल में बदलाव करें:

```bash
export PATH=/mnt/usb/bin:/mnt/usb/sbin
export LD_LIBRARY_PATH=/mnt/usb/lib:/mnt/usb/lib64
```

सिस्टम को विश्वसनीय और ज्ञात बाइनरी का उपयोग करने के लिए कॉन्फ़िगर करने के बाद, आप **कुछ बुनियादी जानकारी निकालना** शुरू कर सकते हैं:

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

बुनियादी जानकारी प्राप्त करते समय, आपको इन जैसी असामान्य चीज़ों की जाँच करनी चाहिए:

- **रूट प्रक्रियाएँ** आमतौर पर कम PID के साथ चलती हैं, इसलिए यदि आपको कोई रूट प्रक्रिया बड़ी PID के साथ मिले, तो आपको संदेह हो सकता है कि
- बिना शेल वाले उपयोगकर्ताओं के `/etc/passwd` में **पंजीकृत लॉगिन** जाँचें
- बिना शेल वाले उपयोगकर्ताओं के लिए `/etc/shadow` में **पासवर्ड हैश** जाँचें

### <span class="translation-source-anchor" id="memory-dump"></span>मेमोरी डंप

चल रहे सिस्टम की मेमोरी प्राप्त करने के लिए, [**LiME**](https://github.com/504ensicsLabs/LiME) का उपयोग करने की सलाह दी जाती है।\
इसे **कंपाइल** करने के लिए, आपको उसी **कर्नेल** का उपयोग करना होगा जिसका उपयोग पीड़ित मशीन कर रही है।

> [!TIP]
> याद रखें कि आप पीड़ित मशीन पर **LiME या कोई दूसरी चीज़ इंस्टॉल नहीं कर सकते** , क्योंकि इससे उसमें कई बदलाव होंगे

इसलिए, यदि आपके पास Ubuntu का बिल्कुल समान संस्करण है, तो आप `apt-get install lime-forensics-dkms` का उपयोग कर सकते हैं\
अन्य मामलों में, आपको github से [**LiME**](https://github.com/504ensicsLabs/LiME) डाउनलोड करके सही कर्नेल हेडर के साथ कंपाइल करना होगा। पीड़ित मशीन के **बिल्कुल सटीक कर्नेल हेडर प्राप्त करने** के लिए, आप बस `/lib/modules/<kernel version>` डायरेक्टरी को अपनी मशीन पर **कॉपी** कर सकते हैं, और फिर उनका उपयोग करके LiME को **कंपाइल** कर सकते हैं:

```bash
make -C /lib/modules/<kernel version>/build M=$PWD
sudo insmod lime.ko "path=/home/sansforensics/Desktop/mem_dump.bin format=lime"
```

LiME 3 **फ़ॉर्मैट** का समर्थन करता है:

- Raw (हर सेगमेंट को जोड़कर)
- Padded (Raw जैसा ही, लेकिन सही बिट्स में शून्यों के साथ)
- Lime (मेटाडेटा वाला अनुशंसित फ़ॉर्मैट

LiME का उपयोग सिस्टम पर डंप सहेजने के बजाय **नेटवर्क के ज़रिए डंप भेजने** के लिए भी किया जा सकता है, उदाहरण के लिए: `path=tcp:4444`

अधिग्रहित सिस्टम-मेमोरी इमेज का विश्लेषण करने के लिए, [Volatility OS के प्रतीकों और प्रोफ़ाइलों](memory-dump-analysis/volatility-cheatsheet.md#os-profiles) के साथ आगे बढ़ें।

### <span class="translation-source-anchor" id="disk-imaging"></span>डिस्क इमेजिंग

#### <span class="translation-source-anchor" id="shutting-down"></span>बंद करना

सबसे पहले, आपको **सिस्टम बंद करना** होगा। यह हमेशा संभव नहीं होता, क्योंकि कभी-कभी सिस्टम एक प्रोडक्शन सर्वर होता है, जिसे कंपनी बंद करने का जोखिम नहीं उठा सकती।\
सिस्टम बंद करने के **2 तरीके** हैं: **सामान्य तरीके से बंद करना** और **"प्लग निकालकर" बंद करना**। पहले तरीके से **प्रक्रियाएँ सामान्य रूप से समाप्त** हो सकेंगी और **फ़ाइल सिस्टम** **सिंक** हो सकेगा, लेकिन इससे संभावित **मैलवेयर** को **सबूत नष्ट करने** का मौका भी मिलेगा। "प्लग निकालने" के तरीके से **कुछ जानकारी खो सकती है** (ज़्यादा जानकारी नहीं खोएगी, क्योंकि हमने पहले ही मेमोरी की इमेज ले ली है) और **मैलवेयर को** इसके बारे में कुछ करने का कोई मौका नहीं मिलेगा। इसलिए, यदि आपको **संदेह** है कि **मैलवेयर** हो सकता है, तो सिस्टम पर **`sync`** **कमांड** चलाएँ और प्लग निकाल दें।

#### <span class="translation-source-anchor" id="taking-an-image-of-the-disk"></span>डिस्क की इमेज लेना

यह ध्यान रखना महत्वपूर्ण है कि **अपने कंप्यूटर को केस से संबंधित किसी भी चीज़ से जोड़ने से पहले**, आपको यह सुनिश्चित करना होगा कि इसे **केवल पढ़ने के लिए माउंट** किया जाएगा, ताकि किसी भी जानकारी में बदलाव न हो।

```bash
#Create a raw copy of the disk
dd if=<subject device> of=<image file> bs=512

#Raw copy with hashes along the way (more secure as it checks hashes while it's copying the data)
dcfldd if=<subject device> of=<image file> bs=512 hash=<algorithm> hashwindow=<chunk size> hashlog=<hash file>
dcfldd if=/dev/sdc of=/media/usb/pc.image hash=sha256 hashwindow=1M hashlog=/media/usb/pc.hashes
```

### <span class="translation-source-anchor" id="disk-image-pre-analysis"></span>डिस्क इमेज का पूर्व-विश्लेषण

बिना किसी अतिरिक्त डेटा के डिस्क इमेज बनाना।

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

## <span class="translation-source-anchor" id="search-for-known-malware"></span>ज्ञात मैलवेयर खोजें

### <span class="translation-source-anchor" id="modified-system-files"></span>संशोधित सिस्टम फ़ाइलें

Linux सिस्टम के घटकों की अखंडता सुनिश्चित करने के लिए टूल प्रदान करता है, जो संभावित रूप से समस्याग्रस्त फ़ाइलों का पता लगाने के लिए महत्वपूर्ण हैं।<sup>[[1]](#references)</sup>

- **RedHat-आधारित सिस्टम**: व्यापक जाँच के लिए `rpm -Va` का उपयोग करें।
- **Debian-आधारित सिस्टम**: शुरुआती सत्यापन के लिए `dpkg --verify` का उपयोग करें, फिर समस्याओं की पहचान के लिए `debsums | grep -v "OK$"` चलाएँ (`apt-get install debsums` से `debsums` इंस्टॉल करने के बाद)।

### <span class="translation-source-anchor" id="ebpf-telemetry-and-rootkit-hunting"></span>eBPF टेलीमेट्री और रूटकिट की खोज

रूटकिट पर किए गए शोध में TripleCross जैसे eBPF-आधारित इम्प्लांट और BPFDoor के वेरिएंट जैसे BPF-आधारित बैकडोर, दोनों सामने आए हैं। अनपेक्षित BPF प्रोग्राम, अटैचमेंट या मैप को समझौते का सबूत नहीं, बल्कि जाँच के सुराग मानें।<sup>[[8]](#references)[[9]](#references)</sup> अधिकृत सिस्टम का बेसलाइन तैयार करने के लिए `bpftool` या `eBPFmon` का उपयोग करें: `bpftool` प्रोग्राम और मैप की सूची बना सकता है, प्रोग्राम निर्देशों को डंप कर सकता है और समर्थित सुविधाओं की जानकारी ले सकता है, जबकि eBPFmon यह जानकारी TUI में दिखाता है।<sup>[[7]](#references)[[10]](#references)[[11]](#references)</sup>

```bash
#Enumerate all eBPF programs, attach points, owning PIDs and map IDs
sudo bpftool prog

#Inspect suspicious bytecode + helper calls (replace 835 with the target program id)
sudo bpftool prog dump xlated id 835 | less

#List and dump program maps to reveal covert sockets/credentials (replace 104 accordingly)
sudo bpftool map show id 104
sudo bpftool map dump id 104 | hexdump -C

#Verify kernel feature support before loading/patching custom probes
sudo bpftool feature probe | less

#TUI wrapper that tracks program/map diffs in real time (wraps bpftool perf/net output)
sudo ebpfmon
```

`bpftool` के आउटपुट का अपेक्षित NIC/cgroup अटैचमेंट से मिलान करें; किसी अनधिकृत PID के स्वामित्व वाला अचानक दिखा `xdp` या `kprobe` प्रोग्राम जाँच का सुराग है, इंजेक्ट किए गए पेलोड का निर्णायक सबूत नहीं।<sup>[[10]](#references)[[11]](#references)</sup>

### <span class="translation-source-anchor" id="malwarerootkit-detectors"></span>मैलवेयर/रूटकिट डिटेक्टर

मैलवेयर ढूँढ़ने में उपयोगी टूल के बारे में जानने के लिए यह पृष्ठ पढ़ें:


{{#ref}}
malware-analysis.md
{{#endref}}

## <span class="translation-source-anchor" id="search-installed-programs"></span>इंस्टॉल किए गए प्रोग्राम खोजें

Debian और RedHat, दोनों सिस्टम पर इंस्टॉल किए गए प्रोग्राम प्रभावी ढंग से खोजने के लिए, सामान्य डायरेक्टरी में मैन्युअल जाँच के साथ सिस्टम लॉग और डेटाबेस का उपयोग करें।<sup>[[1]](#references)</sup>

- Debian में, पैकेज इंस्टॉलेशन का विवरण पाने के लिए _**`/var/lib/dpkg/status`**_ और _**`/var/log/dpkg.log`**_ देखें ; विशिष्ट जानकारी फ़िल्टर करने के लिए `grep` का उपयोग करें।
- RedHat उपयोगकर्ता इंस्टॉल किए गए पैकेजों की सूची पाने के लिए `rpm -qa --root=/mntpath/var/lib/rpm` से RPM डेटाबेस में खोज कर सकते हैं।

मैन्युअल रूप से या इन पैकेज मैनेजरों के अलावा किसी अन्य तरीके से इंस्टॉल किए गए सॉफ़्टवेयर का पता लगाने के लिए _**`/usr/local`**_, _**`/opt`**_, _**`/usr/sbin`**_ जैसी डायरेक्टरियाँ देखें, _**`/usr/bin`**_, _**`/bin`**_, और _**`/sbin`**_। सभी इंस्टॉल किए गए प्रोग्राम खोजने के लिए, डायरेक्टरी की सूचियों को सिस्टम-विशिष्ट कमांड के साथ मिलाकर देखें, ताकि ऐसे एक्ज़ीक्यूटेबल की पहचान हो सके जो ज्ञात पैकेजों से जुड़े नहीं हैं।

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

## <span class="translation-source-anchor" id="recover-deleted-running-binaries"></span>हटाए गए चालू बाइनरी पुनर्प्राप्त करें

ऐसी किसी प्रक्रिया की कल्पना करें जिसे /tmp/exec से चलाया गया और फिर हटा दिया गया। इसे निकालना संभव है

```bash
cd /proc/3746/ #PID with the exec file deleted
head -1 maps #Get address of the file. It was 08048000-08049000
dd if=mem bs=1 skip=08048000 count=1000 of=/tmp/exec2 #Recorver it
```

## <span class="translation-source-anchor" id="syscall-trace-triage-with-sqlite-and-fts5"></span>SQLite और FTS5 से सिस्टम कॉल ट्रेस की छँटाई

जब कोई प्रक्रिया अभी चल रही हो या उसे लैब में दोबारा चलाया जा सकता हो, तो **`strace`** कर्नेल मॉड्यूल या पूरे EDR टेलीमेट्री की आवश्यकता के बिना तेज़ व्यवहारगत ट्रेस दे सकता है। बड़े ट्रेस के लिए, सीधे रॉ लॉग पढ़ने या उसे किसी LLM में चिपकाने से बचें: उसे **SQLite** डेटाबेस में रखें और केवल वही न्यूनतम हिस्सा क्वेरी करें जिसकी आपको ज़रूरत है।<sup>[[4]](#references)[[5]](#references)[[6]](#references)</sup>

> [!WARNING]
> `strace` से अटैच करने पर प्रक्रिया का समय-क्रम बदल जाता है और रेस कंडीशन या अन्य नाज़ुक बग प्रभावित हो सकते हैं। जहाँ संभव हो, किसी कॉपी/लैब सिस्टम पर पुनरुत्पादन को प्राथमिकता दें।

### <span class="translation-source-anchor" id="capture"></span>कैप्चर करें

नई प्रक्रिया के लिए:

```bash
strace -ff -ttt -yy -s 4096 -o /tmp/trace.log <command>
```

चल रही प्रक्रिया के लिए:

```bash
strace -ff -ttt -yy -s 4096 -o /tmp/trace.log -p <PID>
```

उपयोगी विकल्प:

- `-ff`: फ़ोर्क/थ्रेड का अनुसरण करें और हर प्रक्रिया के लिए अलग आउटपुट रखें
- `-ttt`: टाइमलाइन का आसानी से मिलान करने के लिए epoch टाइमस्टैम्प
- `-yy`: जहाँ संभव हो, फ़ाइल डिस्क्रिप्टर को उनके बैकिंग पाथ/सॉकेट में बदलें
- `-s 4096`: लंबे पाथ और बफ़र आर्ग्युमेंट को कटने से बचाएँ

### <span class="translation-source-anchor" id="normalize"></span>सामान्यीकृत करें

एक व्यावहारिक स्कीमा में हर सिस्टम कॉल के लिए एक पंक्ति और हर आर्ग्युमेंट के लिए एक पंक्ति होती है:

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

इससे अलग-अलग प्रकार की सिस्टम कॉल पंक्तियों को एक ही चौड़ी तालिका में समेटने की कोशिश नहीं करनी पड़ती और छँटाई के दौरान जॉइन अनुमानित रहते हैं।

### <span class="translation-source-anchor" id="index-text-heavy-arguments-with-fts5"></span>टेक्स्ट-प्रधान आर्ग्युमेंट को FTS5 से अनुक्रमित करें

बड़े ट्रेस में `LIKE "%...%"` से साधारण पाथ ढूँढ़ना बहुत धीमा हो जाता है। आर्ग्युमेंट टेक्स्ट के लिए FTS5 इंडेक्स बनाएँ और इसके बजाय उसमें खोजें:

```sql
CREATE VIRTUAL TABLE syscall_args_fts
USING fts5(raw, content='syscall_args', content_rowid='id');

INSERT INTO syscall_args_fts(rowid, raw)
SELECT id, raw FROM syscall_args;
```

उदाहरण: हर पंक्ति को स्कैन किए बिना `/tmp` के अंतर्गत फ़ाइल गतिविधि वापस पाएँ:

```sql
SELECT s.timestamp, s.pid, s.name, a.position, a.raw
FROM syscall_args_fts f
JOIN syscall_args a ON a.id = f.rowid
JOIN syscalls s ON s.id = a.syscall_id
WHERE syscall_args_fts MATCH 'tmp'
  AND s.name IN ('openat', 'stat', 'lstat', 'rename', 'unlink', 'execve')
ORDER BY s.timestamp;
```

### <span class="translation-source-anchor" id="high-signal-investigations"></span>अधिक संकेत देने वाली जाँचें

- **PATH हाइजैकिंग / नकली sudo**: `~/.local/bin/` के अंतर्गत लिखने और `chmod`/`rename` गतिविधि खोजें, फिर बाद में विशेषाधिकार-प्राप्त जैसे दिखने वाले नामों, उदाहरण के लिए `sudo`, के `execve` से उसका मिलान करें।
- **अस्थायी फ़ाइलों पर TOCTOU**: एक ही `/tmp/...` पाथ पर `stat`, `access`, `openat`, `rename`, `unlink`, `link`, `symlink`, और `execve` के बीच मिलान करके जाँच/उपयोग के अंतराल पहचानें।
- **क्रैश का मूल कारण**: किसी फ़ाइल के `mmap` का उसी inode/path को किसी दूसरी प्रक्रिया द्वारा लिखने या छोटा करने से मिलान करें, फिर `SIGBUS` के लिए सिग्नल/निकास क्रम की जाँच करें।
- **नेटवर्क गंतव्य की पुनर्प्राप्ति**: सहकर्मी IP और पोर्ट निकालने के लिए `connect`, `sendto`, `sendmsg`, `recvfrom` और सॉकेट-संबंधित आर्ग्युमेंट फ़िल्टर करें।

### <span class="translation-source-anchor" id="llm-assisted-trace-analysis"></span>LLM-सहायता प्राप्त ट्रेस विश्लेषण

अगर आप किसी LLM से सहायता लेना चाहते हैं, तो उसे **केवल-पठन** SQLite हैंडल और पूरा स्कीमा दें। डेटाबेस को सीमित हेल्पर फ़ंक्शनों के पीछे रखने के बजाय उसे सीधे SQL चलाने दें। जॉइन, समय-संबंधी सहसंबंध और FTS लुकअप के लिए यह आम तौर पर बेहतर काम करता है।

व्यावहारिक नियम:

- डेटाबेस को केवल-पठन मोड में रखें, उदाहरण के लिए `sqlite3 'file:trace.db?mode=ro'` के साथ।
- मॉडल को मान्य `JOIN` और `FTS5 MATCH` क्वेरी के उदाहरण दें।
- प्रॉम्प्ट में कई GB के कच्चे `strace` लॉग **न** चिपकाएँ।
- ऐसे केंद्रित प्रश्न पूछें:
  - "इस प्रोग्राम ने कौन-सी स्थायी फ़ाइलें लिखीं?"
  - "क्या इसने उपयोगकर्ता-नियंत्रित PATH निर्देशिकाओं में एक्ज़ीक्यूटेबल बनाए या बदले?"
  - "समझाएँ कि यह ट्रेस SIGBUS पर क्यों समाप्त होता है।"

## <span class="translation-source-anchor" id="inspect-autostart-locations"></span>ऑटोस्टार्ट स्थानों की जाँच करें

### <span class="translation-source-anchor" id="scheduled-tasks"></span>शेड्यूल किए गए कार्य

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

#### <span class="translation-source-anchor" id="hunt-cronanacron-abuse-via-0anacron-and-suspicious-stubs"></span>खोजें: 0anacron और संदिग्ध स्टब के ज़रिए Cron/Anacron का दुरुपयोग
हमलावर अक्सर समय-समय पर निष्पादन सुनिश्चित करने के लिए हर /etc/cron.*/ निर्देशिका में मौजूद 0anacron स्टब को संपादित करते हैं।<sup>[[3]](#references)</sup>

```bash
# List 0anacron files and their timestamps/sizes
for d in /etc/cron.*; do [ -f "$d/0anacron" ] && stat -c '%n %y %s' "$d/0anacron"; done

# Look for obvious execution of shells or downloaders embedded in cron stubs
grep -R --line-number -E 'curl|wget|/bin/sh|python|bash -c' /etc/cron.*/* 2>/dev/null
```

#### <span class="translation-source-anchor" id="hunt-ssh-hardening-rollback-and-backdoor-shells"></span>खोजें: SSH को सख्त बनाने वाले कॉन्फ़िगरेशन को वापस पलटना और बैकडोर शेल
पहुँच बनाए रखने के लिए, सिस्टम में घुसपैठ के बाद sshd_config और सिस्टम अकाउंट के शेल में बदलाव करना आम बात है।<sup>[[3]](#references)</sup>

```bash
# Root login enablement (flag "yes" or lax values)
grep -E '^\s*PermitRootLogin' /etc/ssh/sshd_config

# System accounts with interactive shells (e.g., games → /bin/sh)
awk -F: '($7 ~ /bin\/(sh|bash|zsh)/ && $1 ~ /^(games|lp|sync|shutdown|halt|mail|operator)$/) {print}' /etc/passwd
```

#### <span class="translation-source-anchor" id="hunt-cloud-c2-markers-dropboxcloudflare-tunnel"></span>खोजें: क्लाउड C2 संकेतक (Dropbox/Cloudflare Tunnel)
- Dropbox API बीकन आम तौर पर HTTPS पर Authorization: Bearer टोकन के साथ api.dropboxapi.com या content.dropboxapi.com का उपयोग करते हैं।
  - प्रॉक्सी/Zeek/NetFlow में सर्वरों से Dropbox की अप्रत्याशित आउटबाउंड ट्रैफ़िक खोजें।
- Cloudflare Tunnel (`cloudflared`) आउटबाउंड 443 पर बैकअप C2 उपलब्ध कराता है।<sup>[[3]](#references)</sup>

```bash
ps aux | grep -E '[c]loudflared|trycloudflare'
systemctl list-units | grep -i cloudflared
```

### <span class="translation-source-anchor" id="services"></span>सेवाएँ

वे पाथ जहाँ मैलवेयर को सेवा के रूप में इंस्टॉल किया जा सकता है:

- **/etc/inittab**: rc.sysinit जैसी इनिशियलाइज़ेशन स्क्रिप्ट को कॉल करता है, जो आगे स्टार्टअप स्क्रिप्ट तक निर्देशित करती हैं।
- **/etc/rc.d/** और **/etc/rc.boot/**: सेवा स्टार्टअप के लिए स्क्रिप्ट रखती हैं; दूसरी निर्देशिका Linux के पुराने संस्करणों में मिलती है।
- **/etc/init.d/**: Debian जैसे कुछ Linux संस्करणों में स्टार्टअप स्क्रिप्ट रखने के लिए उपयोग की जाती है।
- Linux के संस्करण के आधार पर, सेवाएँ **/etc/inetd.conf** या **/etc/xinetd/** के ज़रिए भी सक्रिय की जा सकती हैं।
- **/etc/systemd/system**: सिस्टम और सेवा प्रबंधक की स्क्रिप्ट के लिए एक निर्देशिका।
- **/etc/systemd/system/multi-user.target.wants/**: इसमें उन सेवाओं के लिंक होते हैं जिन्हें मल्टी-यूज़र रनलेवल में शुरू किया जाना चाहिए।
- **/usr/local/etc/rc.d/**: कस्टम या तृतीय-पक्ष सेवाओं के लिए।
- **\~/.config/autostart/**: उपयोगकर्ता-विशिष्ट ऐप्लिकेशन के स्वचालित स्टार्टअप के लिए; यह उपयोगकर्ताओं को निशाना बनाने वाले मैलवेयर के छिपने की जगह हो सकती है।
- **/lib/systemd/system/**: इंस्टॉल किए गए पैकेजों द्वारा दी गई, पूरे सिस्टम पर लागू होने वाली डिफ़ॉल्ट यूनिट फ़ाइलें।

#### <span class="translation-source-anchor" id="hunt-systemd-timers-and-transient-units"></span>जाँच करें: systemd टाइमर और ट्रांज़िएंट यूनिट

systemd में स्थायित्व केवल `.service` फ़ाइलों तक सीमित नहीं है। `.timer` यूनिट, उपयोगकर्ता-स्तर की यूनिट और रनटाइम पर बनाई गई **ट्रांज़िएंट यूनिट** की जाँच करें।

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

ट्रांज़िएंट यूनिट आसानी से छूट सकती हैं, क्योंकि `/run/systemd/transient/` **स्थायी नहीं** होती। यदि आप लाइव इमेज एकत्र कर रहे हैं, तो शटडाउन से पहले इसे कॉपी कर लें।

### <span class="translation-source-anchor" id="kernel-modules"></span>कर्नेल मॉड्यूल

Linux कर्नेल मॉड्यूल, जिन्हें मैलवेयर अक्सर रूटकिट घटकों के रूप में इस्तेमाल करता है, सिस्टम बूट होने पर लोड किए जाते हैं। इन मॉड्यूल के लिए महत्वपूर्ण निर्देशिकाएँ और फ़ाइलें हैं:

- **/lib/modules/$(uname -r)**: चल रहे कर्नेल संस्करण के मॉड्यूल रखती है।
- **/etc/modprobe.d**: मॉड्यूल लोडिंग को नियंत्रित करने वाली कॉन्फ़िगरेशन फ़ाइलें रखती है।
- **/etc/modprobe** और **/etc/modprobe.conf**: मॉड्यूल की वैश्विक सेटिंग के लिए फ़ाइलें।

### <span class="translation-source-anchor" id="other-autostart-locations"></span>अन्य ऑटोस्टार्ट स्थान

Linux उपयोगकर्ता के लॉगिन करते ही प्रोग्राम अपने-आप चलाने के लिए विभिन्न फ़ाइलों का उपयोग करता है; इनमें मैलवेयर छिपा हो सकता है:

- **/etc/profile.d/**\*, **/etc/profile** और **/etc/bash.bashrc**: किसी भी उपयोगकर्ता के लॉगिन पर चलती हैं।
- **\~/.bashrc**, **\~/.bash_profile**, **\~/.profile** और **\~/.config/autostart**: उपयोगकर्ता-विशिष्ट फ़ाइलें, जो उनके लॉगिन पर चलती हैं।
- **/etc/rc.local**: सभी सिस्टम सेवाएँ शुरू होने के बाद चलती है और मल्टीयूज़र परिवेश में संक्रमण के अंत को चिह्नित करती है।

## <span class="translation-source-anchor" id="examine-logs"></span>लॉग की जाँच करें

सिस्टम और प्रमाणीकरण लॉग, journald, auditd, कमांड और ऐप्लिकेशन इतिहास तथा USB इवेंट इतिहास के लिए [Linux लॉग विश्लेषण](linux-log-analysis.md#system-and-authentication-log-files) देखें।

## <span class="translation-source-anchor" id="review-user-accounts-and-logon-activities"></span>उपयोगकर्ता खातों और लॉगिन गतिविधियों की समीक्षा करें

असामान्य नामों या खातों के लिए _**/etc/passwd**_, _**/etc/shadow**_ और **सुरक्षा लॉग** की जाँच करें, जिन्हें ज्ञात अनधिकृत घटनाओं के आस-पास बनाया गया हो या इस्तेमाल किया गया हो। इसके अलावा, संभावित sudo ब्रूट-फ़ोर्स हमलों की जाँच करें।\
साथ ही, उपयोगकर्ताओं को दिए गए अप्रत्याशित विशेषाधिकारों के लिए _**/etc/sudoers**_ और _**/etc/groups**_ जैसी फ़ाइलें जाँचें।\
अंत में, ऐसे खातों की तलाश करें जिनमें **पासवर्ड न हों** या जिनके पासवर्ड **आसानी से अनुमान लगाए जा सकें**।<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="examine-file-system"></span>फ़ाइल सिस्टम की जाँच करें

### <span class="translation-source-anchor" id="analyzing-file-system-structures-in-malware-investigation"></span>मैलवेयर की जाँच में फ़ाइल सिस्टम संरचनाओं का विश्लेषण

मैलवेयर की घटनाओं की जाँच करते समय, फ़ाइल सिस्टम की संरचना जानकारी का एक अहम स्रोत होती है, जो घटनाओं के क्रम और मैलवेयर की सामग्री—दोनों को उजागर करती है। हालाँकि, मैलवेयर के लेखक इस विश्लेषण में बाधा डालने की तकनीकें विकसित कर रहे हैं, जैसे फ़ाइल टाइमस्टैम्प बदलना या डेटा संग्रहीत करने के लिए फ़ाइल सिस्टम का इस्तेमाल न करना।<sup>[[1]](#references)</sup>

इन फॉरेंसिक-जाँच विरोधी तरीकों का मुकाबला करने के लिए, यह ज़रूरी है कि आप:

- घटनाओं की टाइमलाइन को विज़ुअलाइज़ करने के लिए **Autopsy** या विस्तृत टाइमलाइन डेटा के लिए **Sleuth Kit के** `mactime` जैसे टूल का इस्तेमाल करके **टाइमलाइन का गहन विश्लेषण करें**।
- सिस्टम के $PATH में मौजूद **अप्रत्याशित स्क्रिप्टों की जाँच करें** , जिनमें हमलावरों द्वारा इस्तेमाल की जाने वाली शेल या PHP स्क्रिप्ट शामिल हो सकती हैं।
- **असामान्य फ़ाइलों के लिए `/dev` की जाँच करें**, क्योंकि इसमें आमतौर पर विशेष फ़ाइलें होती हैं, लेकिन इसमें मैलवेयर-संबंधित फ़ाइलें भी हो सकती हैं।
- ".. " (डॉट डॉट स्पेस) या "..^G" (डॉट डॉट कंट्रोल-G) जैसे नामों वाली **छिपी हुई फ़ाइलें या डायरेक्टरी खोजें** , जिनमें दुर्भावनापूर्ण सामग्री छिपाई जा सकती है।
- यह कमांड इस्तेमाल करके **setuid root फ़ाइलों की पहचान करें** : `find / -user root -perm -04000 -print` यह बढ़े हुए विशेषाधिकारों वाली फ़ाइलें ढूँढता है, जिनका हमलावर दुरुपयोग कर सकते हैं।
- बड़े पैमाने पर फ़ाइलें हटाए जाने का पता लगाने के लिए inode तालिकाओं में **हटाने के टाइमस्टैम्प की समीक्षा करें** ; यह रूटकिट या ट्रोजन की मौजूदगी का संकेत हो सकता है।
- किसी दुर्भावनापूर्ण फ़ाइल की पहचान के बाद उसके पास मौजूद **लगातार क्रम वाले inode की जाँच करें** , क्योंकि उन्हें साथ में रखा गया हो सकता है।
- हाल ही में बदली गई फ़ाइलों के लिए **सामान्य बाइनरी डायरेक्टरियों** (_/bin_, _/sbin_) की जाँच करें, क्योंकि मैलवेयर ने उनमें बदलाव किया हो सकता है।

````bash
# List recent files in a directory:
ls -laR --sort=time /bin```

# Sort files in a directory by inode:
ls -lai /bin | sort -n```
````

> [!TIP]
> ध्यान दें कि कोई **हमलावर** **समय** को **बदलकर** **फ़ाइलों को ऐसा दिखा** सकता है कि वे **वैध** लगें, लेकिन वह **inode** को **नहीं** बदल सकता। अगर आपको पता चले कि कोई **फ़ाइल** बताती है कि उसे उसी फ़ोल्डर की बाकी फ़ाइलों के **उसी समय** बनाया और संशोधित किया गया था, लेकिन उसका **inode** **अप्रत्याशित रूप से बड़ा** है, तो उस **फ़ाइल के टाइमस्टैम्प बदले गए थे**।

### <span class="translation-source-anchor" id="inode-focused-quick-triage"></span>inode पर केंद्रित त्वरित प्रारंभिक जाँच

अगर आपको फॉरेंसिक-जाँच विरोधी गतिविधि का संदेह है, तो शुरुआत में ही inode पर केंद्रित ये जाँचें करें:

```bash
# Filesystem inode pressure (possible inode exhaustion DoS)
df -i

# Identify all names that point to one inode
find / -xdev -inum <inode_number> 2>/dev/null

# Find deleted files still open by running processes
lsof +L1
lsof | grep '(deleted)'
```

जब कोई संदिग्ध inode EXT फ़ाइल सिस्टम इमेज/डिवाइस पर हो, तो inode के मेटाडेटा की सीधे जाँच करें:

```bash
sudo debugfs -R "stat <inode_number>" /dev/sdX
```

उपयोगी फ़ील्ड:
- **लिंक**: अगर `0` है, तो फिलहाल कोई डायरेक्टरी एंट्री उस inode का संदर्भ नहीं देती।
- **dtime**: inode का लिंक हटाए जाने पर सेट किया गया हटाने का टाइमस्टैम्प।
- **ctime/mtime**: मेटाडेटा/सामग्री में बदलावों को घटना की समयरेखा से जोड़ने में मदद करता है।

### <span class="translation-source-anchor" id="capabilities-xattrs-and-preload-based-userland-rootkits"></span>क्षमताएँ, xattrs और प्रीलोड-आधारित यूज़रस्पेस रूटकिट

आधुनिक Linux में पर्सिस्टेंस अक्सर स्पष्ट `setuid` बाइनरी से बचता है और इसके बजाय **फ़ाइल क्षमताओं**, **विस्तारित एट्रिब्यूट** और डायनेमिक लोडर का दुरुपयोग करता है।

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

**लिखने योग्य** पथों से संदर्भित लाइब्रेरी पर विशेष ध्यान दें, जैसे `/tmp`, `/dev/shm`, `/var/tmp` या `/usr/local/lib` के अंतर्गत असामान्य स्थान। सामान्य पैकेज स्वामित्व से बाहर की क्षमता-युक्त बाइनरी भी जाँचें और उन्हें पैकेज सत्यापन के नतीजों (`rpm -Va`, `dpkg --verify`, `debsums`) से जोड़कर देखें।

## <span class="translation-source-anchor" id="compare-files-of-different-filesystem-versions"></span>अलग-अलग फ़ाइलसिस्टम संस्करणों की तुलना करें

### <span class="translation-source-anchor" id="filesystem-version-comparison-summary"></span>फ़ाइलसिस्टम संस्करणों की तुलना का सारांश

फ़ाइलसिस्टम संस्करणों की तुलना करने और बदलावों का पता लगाने के लिए, हम सरलीकृत `git diff` कमांड का उपयोग करते हैं:<sup>[[2]](#references)</sup>

- **नई फ़ाइलें खोजने के लिए**, दो डायरेक्टरी की तुलना करें:

```bash
git diff --no-index --diff-filter=A path/to/old_version/ path/to/new_version/
```

- **संशोधित सामग्री के लिए**, कुछ विशिष्ट पंक्तियों को अनदेखा करते हुए बदलावों की सूची बनाएँ:

```bash
git diff --no-index --diff-filter=M path/to/old_version/ path/to/new_version/ | grep -E "^\+" | grep -v "Installed-Time"
```

- **हटाई गई फ़ाइलों का पता लगाने के लिए**:

```bash
git diff --no-index --diff-filter=D path/to/old_version/ path/to/new_version/
```

- **फ़िल्टर विकल्प** (`--diff-filter`) जोड़ी गई (`A`), हटाई गई (`D`) या संशोधित (`M`) फ़ाइलों जैसे विशिष्ट बदलावों तक सीमित करने में मदद करते हैं।
  - `A`: जोड़ी गई फ़ाइलें
  - `C`: कॉपी की गई फ़ाइलें
  - `D`: हटाई गई फ़ाइलें
  - `M`: संशोधित फ़ाइलें
  - `R`: नाम बदली गई फ़ाइलें
  - `T`: प्रकार में बदलाव (जैसे, फ़ाइल से सिमलिंक)
  - `U`: मर्ज न की गई फ़ाइलें
  - `X`: अज्ञात फ़ाइलें
  - `B`: टूटी हुई फ़ाइलें

## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [Linux सिस्टम के लिए मैलवेयर फॉरेंसिक्स फ़ील्ड गाइड: डिजिटल फॉरेंसिक्स फ़ील्ड गाइड – अध्याय 3](https://cdn.ttgtmedia.com/rms/security/Malware%20Forensics%20Field%20Guide%20for%20Linux%20Systems_Ch3.pdf)
- [2] [git diff Documentation – --diff-filter option](https://git-scm.com/docs/git-diff#Documentation/git-diff.txt---diff-filterACDMRTUXB82308203)
- [3] [Red Canary – स्थायित्व के लिए पैचिंग: DripDropper Linux मैलवेयर क्लाउड में कैसे फैलता है](https://redcanary.com/blog/threat-intelligence/dripdropper-linux-malware/)
- [4] [पाइक को नमस्ते कहें!](https://www.synacktiv.com/en/publications/say-hi-to-pike.html)
- [5] [strace](https://strace.io/)
- [6] [SQLite FTS5 एक्सटेंशन](https://www.sqlite.org/fts5.html)
- [7] [eBPFmon: eBPF एप्लिकेशन को एक्सप्लोर करने और उनसे इंटरैक्ट करने का एक नया टूल](https://redcanary.com/blog/linux-security/ebpfmon/)
- [8] [h3xduck/TripleCross](https://github.com/h3xduck/TripleCross)
- [9] [Rapid7 Labs: टेलीकॉम नेटवर्क में BPFdoor](https://www.rapid7.com/blog/post/tr-bpfdoor-telecom-networks-sleeper-cells-threat-research-report/)
- [10] [BPF दस्तावेज़ीकरण — Linux Kernel दस्तावेज़ीकरण](https://docs.kernel.org/bpf/)
- [11] [libbpf/bpftool](https://github.com/libbpf/bpftool)

{{#include ../../banners/hacktricks-training.md}}
