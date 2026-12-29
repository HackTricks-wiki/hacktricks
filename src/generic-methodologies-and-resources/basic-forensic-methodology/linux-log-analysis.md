# <span class="translation-source-anchor" id="linux-log-analysis-syslog-journalctl-auditd"></span>Linux लॉग विश्लेषण (syslog, journalctl, auditd)

{{#include ../../banners/hacktricks-training.md}}

Linux सिस्टम और प्रमाणीकरण लॉग, कॉपी की गई systemd जर्नल, ऑडिट रिकॉर्ड, कमांड इतिहास और USB इवेंट इतिहास के लिए इस अध्याय का उपयोग करें। लाइव होस्ट से डेटा प्राप्त करने, मेमोरी, फ़ाइल सिस्टम साक्ष्य और रूटकिट की तलाश के लिए [Linux फॉरेंसिक्स](linux-forensics.md#initial-information-gathering) का उपयोग करें।

## <span class="translation-source-anchor" id="system-and-authentication-log-files"></span>सिस्टम और प्रमाणीकरण लॉग फ़ाइलें

Linux सिस्टम विभिन्न लॉग फ़ाइलों के माध्यम से उपयोगकर्ता गतिविधियों और सिस्टम इवेंट का रिकॉर्ड रखते हैं। अनधिकृत पहुँच, मैलवेयर संक्रमण और अन्य सुरक्षा घटनाओं की पहचान के लिए ये लॉग बेहद महत्वपूर्ण हैं।<sup>[[1]](#references)</sup> मुख्य लॉग फ़ाइलें:

- **/var/log/syslog** (Debian) या **/var/log/messages** (RedHat): पूरे सिस्टम के संदेशों और गतिविधियों को दर्ज करती हैं।
- **/var/log/auth.log** (Debian) या **/var/log/secure** (RedHat): सफल और विफल लॉगिन सहित प्रमाणीकरण प्रयासों को दर्ज करती हैं।
  - प्रासंगिक प्रमाणीकरण इवेंट फ़िल्टर करने के लिए `grep -iE "session opened for|accepted password|new session|not in sudoers" /var/log/auth.log` का उपयोग करें।
- **/var/log/boot.log**: सिस्टम स्टार्टअप संदेश शामिल करती है।
- **/var/log/maillog** या **/var/log/mail.log**: ईमेल सर्वर की गतिविधियाँ दर्ज करती हैं, जो ईमेल-संबंधित सेवाओं पर नज़र रखने के लिए उपयोगी हैं।
- **/var/log/kern.log**: त्रुटियों और चेतावनियों सहित कर्नेल संदेश संग्रहीत करती है।
- **/var/log/dmesg**: डिवाइस ड्राइवर के संदेश रखती है।
- **/var/log/faillog**: विफल लॉगिन प्रयास दर्ज करती है, जिससे सुरक्षा उल्लंघनों की जाँच में मदद मिलती है।
- **/var/log/cron**: cron जॉब के निष्पादन दर्ज करती है।
- **/var/log/daemon.log**: बैकग्राउंड सेवाओं की गतिविधियों पर नज़र रखती है।
- **/var/log/btmp**: विफल लॉगिन प्रयासों का रिकॉर्ड रखती है।
- **/var/log/httpd/**: Apache HTTPD की त्रुटि और एक्सेस लॉग शामिल करती है।
- **/var/log/mysqld.log** या **/var/log/mysql.log**: MySQL डेटाबेस की गतिविधियाँ दर्ज करती हैं।
- **/var/log/xferlog**: FTP फ़ाइल ट्रांसफ़र दर्ज करती है।
- **/var/log/**: यहाँ अप्रत्याशित लॉग की जाँच हमेशा करें।

> [!TIP]
> घुसपैठ या मैलवेयर की घटना के दौरान Linux सिस्टम लॉग और ऑडिट सबसिस्टम अक्षम या हटाए जा सकते हैं। चूँकि Linux सिस्टम के लॉग में आम तौर पर दुर्भावनापूर्ण गतिविधियों से जुड़ी कुछ सबसे उपयोगी जानकारी होती है, इसलिए घुसपैठिए अक्सर उन्हें मिटा देते हैं। इसलिए, उपलब्ध लॉग फ़ाइलों की जाँच करते समय, उन अंतरालों या क्रम से बाहर की प्रविष्टियों पर ध्यान देना ज़रूरी है जो मिटाए जाने या छेड़छाड़ का संकेत हो सकती हैं।

## <span class="translation-source-anchor" id="systemd-journal-triage-journalctl"></span>Systemd जर्नल की प्राथमिक जाँच (`journalctl`)

आधुनिक Linux होस्ट पर, **systemd जर्नल** आमतौर पर **सेवा निष्पादन**, **प्रमाणीकरण इवेंट**, **पैकेज संचालन** और **कर्नेल/यूज़र-स्पेस संदेशों** के लिए सबसे मूल्यवान स्रोत होता है। लाइव प्रतिक्रिया के दौरान, **स्थायी** जर्नल (`/var/log/journal/`) और **रनटाइम** जर्नल (`/run/log/journal/`)—दोनों को सुरक्षित रखने का प्रयास करें, क्योंकि हमलावर की अल्पकालिक गतिविधि केवल बाद वाले में मौजूद हो सकती है।<sup>[[2]](#references)</sup>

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

ट्रायेज के लिए उपयोगी जर्नल फ़ील्ड में `_SYSTEMD_UNIT`, `_EXE`, `_COMM`, `_CMDLINE`, `_UID`, `_GID`, `_PID`, `_BOOT_ID`, और `MESSAGE` शामिल हैं। यदि journald को स्थायी स्टोरेज के बिना कॉन्फ़िगर किया गया था, तो `/run/log/journal/` में केवल हाल का डेटा मिलने की अपेक्षा करें।

### <span class="translation-source-anchor" id="filtering-json-export-and-journal-size"></span>फ़िल्टरिंग, JSON निर्यात और जर्नल का आकार

`journalctl`, `systemd-journald` से संरचित प्रविष्टियाँ पढ़ता है और बूट, प्राथमिकता, यूनिट, UID तथा सापेक्ष समय के आधार पर फ़िल्टर करने की सुविधा देता है। जब आपको साक्ष्य सुरक्षित रखना या उनकी तुलना करनी हो, तो इन फ़िल्टरों को JSON आउटपुट के साथ मिलाएँ; केवल फ़िल्टर करने से यह साबित नहीं होता कि लॉग के साथ छेड़छाड़ नहीं हुई है।<sup>[[4]](#references)[[5]](#references)</sup>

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

अधिक सटीक फ़िल्टर के लिए `--grep 'Invalid user' --case-sensitive` या `-k` (केवल कर्नेल संदेश) जोड़ें। साथ ही, याद रखें कि लक्षित खोजों के लिए `_PID`, `_SYSTEMD_UNIT`, `_HOSTNAME`, और `_TRANSPORT` चयनकर्ताओं को एक साथ इस्तेमाल किया जा सकता है।<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="audit-framework-triage-auditd"></span>ऑडिट फ़्रेमवर्क ट्रायेज (`auditd`)

यदि `auditd` सक्षम है, तो फ़ाइल में बदलाव, कमांड निष्पादन, लॉगिन गतिविधि या पैकेज इंस्टॉलेशन के लिए **प्रक्रिया का स्रोत निर्धारित** करना हो, तो इसे प्राथमिकता दें।<sup>[[3]](#references)</sup>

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

यदि नियम कुंजियों के साथ लागू किए गए थे, तो कच्चे लॉग में खोजने के बजाय उन्हीं से जाँच आगे बढ़ाएँ:

```bash
ausearch --start this-week -k <rule_key> --raw | aureport --file --summary -i
ausearch --start this-week -k <rule_key> --raw | aureport --user --summary -i
```

## <span class="translation-source-anchor" id="user-and-application-history"></span>उपयोगकर्ता और एप्लिकेशन इतिहास

**Linux प्रत्येक उपयोगकर्ता के लिए कमांड इतिहास रखता है**, जो यहाँ संग्रहीत होता है:

- \~/.bash_history
- \~/.zsh_history
- \~/.zsh_sessions/\*
- \~/.python_history
- \~/.\*\_इतिहास

इसके अलावा, `last -Faiwx` कमांड उपयोगकर्ता लॉगिन की सूची देता है। इसमें अज्ञात या अप्रत्याशित लॉगिन की जाँच करें।

उन फ़ाइलों की जाँच करें जो अतिरिक्त विशेषाधिकार दे सकती हैं:

- `/etc/sudoers` की समीक्षा करें और देखें कि क्या किसी उपयोगकर्ता को अप्रत्याशित विशेषाधिकार दिए गए हैं।
- `/etc/sudoers.d/` की समीक्षा करें और देखें कि क्या किसी उपयोगकर्ता को अप्रत्याशित विशेषाधिकार दिए गए हैं।
- किसी भी असामान्य समूह सदस्यता या अनुमतियों की पहचान करने के लिए `/etc/groups` की जाँच करें।
- किसी भी असामान्य समूह सदस्यता या अनुमतियों की पहचान करने के लिए `/etc/passwd` की जाँच करें।

कुछ ऐप्स अपने स्वयं के लॉग भी बनाते हैं:

- **SSH**: अनधिकृत दूरस्थ कनेक्शनों के लिए _\~/.ssh/authorized_keys_ और _\~/.ssh/known_hosts_ की जाँच करें।
- **Gnome Desktop**: Gnome अनुप्रयोगों के ज़रिए हाल ही में ऐक्सेस की गई फ़ाइलों के लिए _\~/.recently-used.xbel_ देखें।
- **Firefox/Chrome**: संदिग्ध गतिविधियों के लिए _\~/.mozilla/firefox_ या _\~/.config/google-chrome_ में ब्राउज़र इतिहास और डाउनलोड की जाँच करें।
- **VIM**: उपयोग का विवरण देखने के लिए _\~/.viminfo_ की समीक्षा करें, जैसे ऐक्सेस किए गए फ़ाइल पथ और खोज इतिहास।
- **Open Office**: हाल ही में दस्तावेज़ों तक पहुँच की जाँच करें, जो फ़ाइलों के साथ छेड़छाड़ का संकेत दे सकती है।
- **FTP/SFTP**: ऐसे फ़ाइल हस्तांतरणों के लिए _\~/.ftp_history_ या _\~/.sftp_history_ के लॉग की समीक्षा करें, जो अनधिकृत हो सकते हैं।
- **MySQL**: निष्पादित MySQL क्वेरीज़ के लिए _\~/.mysql_history_ की जाँच करें; इससे अनधिकृत डेटाबेस गतिविधियों का पता चल सकता है।
- **Less**: देखी गई फ़ाइलों और निष्पादित कमांड सहित उपयोग इतिहास के लिए _\~/.lesshst_ का विश्लेषण करें।
- **Git**: रिपॉज़िटरी में बदलावों के लिए _\~/.gitconfig_ और प्रोजेक्ट की _.git/logs_ की जाँच करें।

## <span class="translation-source-anchor" id="usb-event-history-usbrip"></span>USB घटना इतिहास (`usbrip`)

[**usbrip**](https://github.com/snovvcrash/usbrip) शुद्ध Python 3 में लिखा गया एक छोटा सॉफ़्टवेयर है, जो USB घटना इतिहास की तालिकाएँ बनाने के लिए Linux लॉग फ़ाइलों (`/var/log/syslog*` या `/var/log/messages*`, डिस्ट्रो के अनुसार) को पार्स करता है।

यह जानना दिलचस्प है कि **किन-किन USB का उपयोग किया गया है** , और यदि आपके पास USB की एक अधिकृत सूची है, तो "उल्लंघन की घटनाओं" (ऐसे USB का उपयोग जो उस सूची में शामिल नहीं हैं) का पता लगाना और भी उपयोगी होगा।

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

GitHub पर और उदाहरण तथा जानकारी: [https://github.com/snovvcrash/usbrip](https://github.com/snovvcrash/usbrip)

## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [Linux लॉग की व्याख्या](https://www.plesk.com/blog/featured/linux-logs-explained/)
- [2] [Linux जर्नल का फॉरेंसिक विश्लेषण](https://stuxnet999.github.io/dfir/linux-journal-forensics/)
- [3] [Red Hat Enterprise Linux 9 - सिस्टम का ऑडिट करना](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/security_hardening/auditing-the-system_security-hardening)
- [4] [Linux लॉग देखने के लिए journalctl कमांड का उपयोग कैसे करें](https://www.hostinger.com/tutorials/journalctl-command)
- [5] [journalctl(1) — Linux मैनुअल पृष्ठ](https://man7.org/linux/man-pages/man1/journalctl.1.html)

{{#include ../../banners/hacktricks-training.md}}
