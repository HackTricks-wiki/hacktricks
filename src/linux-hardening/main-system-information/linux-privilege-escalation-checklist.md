# <span class="translation-source-anchor" id="linux-privilege-escalation-checklist"></span>Linux विशेषाधिकार वृद्धि जाँचसूची

{{#include ../../banners/hacktricks-training.md}}

# <span class="translation-source-anchor" id="checklist---linux-privilege-escalation"></span>जाँचसूची - Linux विशेषाधिकार वृद्धि



### <span class="translation-source-anchor" id="best-tool-to-look-for-linux-local-privilege-escalation-vectors-linpeas"></span>**Linux में स्थानीय विशेषाधिकार वृद्धि के रास्ते खोजने के लिए सबसे अच्छा टूल:** [**LinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/linPEAS)

### <span class="translation-source-anchor" id="system-information"></span>[सिस्टम जानकारी](../linux-basics/linux-privilege-escalation/index.html#system-information)

- [ ] **ऑपरेटिंग सिस्टम की जानकारी** प्राप्त करें
- [ ] [**PATH**](../linux-basics/linux-privilege-escalation/index.html#path) जाँचें, क्या कोई **लिखने योग्य फ़ोल्डर** है?
- [ ] [**पर्यावरण चर**](../linux-basics/linux-privilege-escalation/index.html#env-info) जाँचें, क्या उनमें कोई संवेदनशील जानकारी है?
- [ ] [**कर्नेल एक्सप्लॉइट**](../linux-basics/linux-privilege-escalation/index.html#kernel-exploits) खोजने के लिए **स्क्रिप्ट का उपयोग करें** (DirtyCow?)
- [ ] कर्नेल PoC चलाने से पहले, केवल `uname -r` ही नहीं, बल्कि इसकी **वास्तविक पूर्वापेक्षाएँ** भी जाँचें: आर्किटेक्चर, आवश्यक `CONFIG_*` विकल्प/मॉड्यूल, नेमस्पेस बनाने की सुविधा और सक्रिय सुरक्षा उपाय। उदाहरण के लिए, `unshare -Urn true` से जाँचें कि यूज़र/नेटवर्क नेमस्पेस उपलब्ध हैं या नहीं; आधुनिक netfilter एक्सप्लॉइट के लिए `CONFIG_USER_NS`, अनप्रिविलेज्ड यूज़र नेमस्पेस और `CONFIG_NF_TABLES` आवश्यक हो सकते हैं।<sup>[[3]](#references)</sup>
- [ ] **जाँचें** कि क्या [**sudo का संस्करण** असुरक्षित है](../linux-basics/linux-privilege-escalation/index.html#sudo-version)
- [ ] [**Dmesg** हस्ताक्षर सत्यापन विफल हुआ](../linux-basics/linux-privilege-escalation/index.html#dmesg-signature-verification-failed)
- [ ] [**कर्नेल मॉड्यूल और मॉड्यूल लोड करने की गलत कॉन्फ़िगरेशन**](kernel-modules-and-modprobe.md#kernel-module-and-module-loading-misconfigurations) की समीक्षा करें: `insmod`, `modinfo`, `lsmod`, `dmesg`, हस्ताक्षर प्रवर्तन और `modules_disabled`।
- [ ] [**kernel.modprobe / modprobe_path के दुरुपयोग के रास्ते**](kernel-modules-and-modprobe.md#kernelmodprobe--modprobe_path-abuse-checks) जाँचें, यदि हेल्पर पथ में बदलाव किया जा सकता हो या उसे ट्रिगर किया जा सकता हो।
- [ ] [**लिखने योग्य /lib/modules पथ**](kernel-modules-and-modprobe.md#writable-libmodules-review) जाँचें, जिनमें लिखने योग्य `.ko*` फ़ाइलें और `modules.*` मेटाडेटा शामिल हैं।
- [ ] सिस्टम की अतिरिक्त गणना करें ([तारीख, सिस्टम आँकड़े, CPU की जानकारी, प्रिंटर](../linux-basics/linux-privilege-escalation/index.html#more-system-enumeration))
- [ ] [अन्य सुरक्षा उपायों की सूची बनाएँ](../linux-basics/linux-privilege-escalation/index.html#enumerate-possible-defenses)

### <span class="translation-source-anchor" id="drives"></span>[ड्राइव](../linux-basics/linux-privilege-escalation/index.html#drives)

- [ ] **माउंट की गई** ड्राइवों की सूची बनाएँ
- [ ] **क्या कोई अनमाउंट की गई ड्राइव है?**
- [ ] **क्या fstab में कोई क्रेडेंशियल है?**

### <span class="translation-source-anchor" id="installed-software"></span>[**इंस्टॉल किया गया सॉफ़्टवेयर**](../linux-basics/linux-privilege-escalation/index.html#installed-software)

- [ ] **जाँचें कि**[ **उपयोगी सॉफ़्टवेयर**](../linux-basics/linux-privilege-escalation/index.html#useful-software) **इंस्टॉल है** या नहीं
- [ ] **जाँचें कि** [**कमज़ोर सॉफ़्टवेयर**](../linux-basics/linux-privilege-escalation/index.html#vulnerable-software-installed) **इंस्टॉल है या नहीं**
- [ ] Debian/Ubuntu पर जाँचें कि **needrestart इंटरप्रेटर स्कैनिंग** इंस्टॉल/सक्षम है या नहीं: `dpkg-query -W needrestart 2>/dev/null; grep -R interpscan /etc/needrestart 2>/dev/null`. कमज़ोर बिल्ड ने हमलावर-नियंत्रित `PYTHONPATH`/`RUBYLIB` का दोबारा उपयोग करके, `/proc/<pid>/exe` के साथ रेस करके, या APT अथवा `unattended-upgrades` द्वारा needrestart को रूट के रूप में चलाए जाने पर हमलावर-नियंत्रित Perl पथों को स्कैन करके विशेषाधिकार सीमा पार की।<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="processes"></span>[प्रक्रियाएँ](../linux-basics/linux-privilege-escalation/index.html#processes)

- [ ] क्या कोई **अज्ञात सॉफ़्टवेयर चल रहा है**?
- [ ] क्या कोई सॉफ़्टवेयर **ज़रूरत से ज़्यादा विशेषाधिकारों के साथ चल रहा है**?
- [ ] **चल रही प्रक्रियाओं के एक्सप्लॉइट** खोजें (खासकर चल रहे संस्करण के लिए)।
- [ ] क्या आप किसी चल रही प्रक्रिया की **बाइनरी में बदलाव** कर सकते हैं?
- [ ] **प्रक्रियाओं की निगरानी** करें और जाँचें कि कोई दिलचस्प प्रक्रिया बार-बार चलती है या नहीं।
- [ ] क्या आप कुछ दिलचस्प **प्रोसेस मेमोरी** (जहाँ पासवर्ड सहेजे जा सकते हैं) **पढ़** सकते हैं?

### <span class="translation-source-anchor" id="scheduledcron-jobs"></span>[शेड्यूल किए गए/क्रॉन जॉब?](../linux-basics/linux-privilege-escalation/index.html#scheduled-jobs)

- [ ] क्या कोई क्रॉन [**PATH** ](../linux-basics/linux-privilege-escalation/index.html#cron-path)में बदलाव कर रहा है और क्या आप उसमें **लिख** सकते हैं?
- [ ] क्या किसी क्रॉन जॉब में [**वाइल्डकार्ड** ](../linux-basics/linux-privilege-escalation/index.html#cron-using-a-script-with-a-wildcard-wildcard-injection)है?
- [ ] क्या कोई [**बदली जा सकने वाली स्क्रिप्ट** ](../linux-basics/linux-privilege-escalation/index.html#cron-script-overwriting-and-symlink) **चलाई** जा रही है या **बदले जा सकने वाले फ़ोल्डर** में है?
- [ ] क्या आपने पता लगाया है कि कोई **स्क्रिप्ट** [**बहुत बार** **चलाई** ](../linux-basics/linux-privilege-escalation/index.html#frequent-cron-jobs) जा सकती है या चलाई जा रही है? (हर 1, 2 या 5 मिनट में)

### <span class="translation-source-anchor" id="services"></span>[सेवाएँ](../linux-basics/linux-privilege-escalation/index.html#services)

- [ ] क्या कोई **लिखने योग्य .service** फ़ाइल है?
- [ ] क्या किसी **सेवा** द्वारा चलाई जाने वाली कोई **लिखने योग्य बाइनरी** है?
- [ ] क्या रूट यूनिट द्वारा संदर्भित कोई लिखने योग्य **हेल्पर, कॉन्फ़िगरेशन या एनवायरनमेंट फ़ाइल** है (`ExecStartPre=`, `ExecStartPost=`, `EnvironmentFile=`)? मर्ज की गई यूनिट का निरीक्षण `systemctl cat <unit>` से करें और [सेवा/सॉकेट फ़ाइल के दुरुपयोग](../interesting-files-permissions/write-to-root.md) की जाँच करें।
- [ ] क्या माँग पर चलने वाला विशेषाधिकार-युक्त वर्कफ़्लो किसी हेल्पर को कम विशेषाधिकार वाले, लिखने योग्य डायरेक्टरी के अंतर्गत चलाता है? हेल्पर और उसकी पैरेंट डायरेक्टरी, दोनों में [उपयोगकर्ता द्वारा बदले जा सकने वाले पथों का रूट के रूप में निष्पादन](../interesting-files-permissions/write-to-root.md#root-executing-user-writable-scriptsbinaries) जाँचें; अल्पकालिक हेल्पर केवल वर्कफ़्लो चलते समय दिखाई दे सकते हैं।
- [ ] क्या systemd PATH में कोई **लिखने योग्य फ़ोल्डर** है?
- [ ] क्या `/etc/systemd/system/<unit>.d/*.conf` में कोई **लिखने योग्य systemd यूनिट ड्रॉप-इन** है जो `ExecStart`/`User` को ओवरराइड कर सकता है?<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="timers"></span>[टाइमर](../linux-basics/linux-privilege-escalation/index.html#timers)

- [ ] क्या कोई **लिखने योग्य टाइमर** है?

### <span class="translation-source-anchor" id="sockets"></span>[सॉकेट](../linux-basics/linux-privilege-escalation/index.html#sockets)

- [ ] क्या कोई **लिखने योग्य .socket** फ़ाइल है?
- [ ] क्या आप किसी भी **सॉकेट से संचार** कर सकते हैं?
- [ ] दिलचस्प जानकारी वाले **HTTP सॉकेट** ?
- [ ] क्या आप [**कंटेनर-रनटाइम या नोड-एजेंट API**](../containers-namespaces/container-security/runtime-api-and-daemon-exposure.md), जैसे `docker.sock`, `containerd.sock`, `crio.sock`, तक पहुँच सकते हैं, `podman.sock`, `buildkitd.sock` या किसी kubelet एंडपॉइंट तक? जब इसका सामान्य CLI उपलब्ध न हो, तब भी रॉ HTTP/gRPC API को आज़माएँ।

### [D-Bus](../linux-basics/linux-privilege-escalation/index.html#d-bus)

- [ ] क्या आप किसी भी D-Bus से **संचार** कर सकते हैं?

### <span class="translation-source-anchor" id="network"></span>[नेटवर्क](../linux-basics/linux-privilege-escalation/index.html#network)

- [ ] यह जानने के लिए नेटवर्क की गणना करें कि आप कहाँ हैं
- [ ] मशीन के अंदर शेल मिलने से पहले जिन **खुले पोर्ट तक आपकी पहुँच नहीं थी** , क्या अब उन तक पहुँच सकते हैं?
- [ ] क्या आप `tcpdump` का उपयोग करके **ट्रैफ़िक सूँघ** सकते हैं?

### <span class="translation-source-anchor" id="users"></span>[उपयोगकर्ता](../linux-basics/linux-privilege-escalation/index.html#users)

- [ ] सामान्य उपयोगकर्ताओं/समूहों की **गणना**
- [ ] क्या आपके पास **बहुत बड़ा UID** है? क्या **मशीन** **असुरक्षित** है?
- [ ] क्या आप अपने किसी समूह के कारण [**विशेषाधिकार बढ़ा**](../user-information/interesting-groups-linux-pe/index.html) सकते हैं?
- [ ] **क्लिपबोर्ड** का डेटा?
- [ ] पासवर्ड नीति?
- [ ] पहले खोजे गए हर **ज्ञात पासवर्ड** को **आज़माकर** प्रत्येक संभावित **उपयोगकर्ता** के रूप में **लॉगिन करें**। बिना पासवर्ड के भी लॉगिन करने की कोशिश करें।

### <span class="translation-source-anchor" id="writable-path"></span>[लिखने योग्य PATH](../linux-basics/linux-privilege-escalation/index.html#writable-path-abuses)

- [ ] यदि आपको PATH के किसी फ़ोल्डर पर **लिखने की अनुमति** है, तो आप विशेषाधिकार बढ़ा सकते हैं

### <span class="translation-source-anchor" id="sudo-and-suid-commands"></span>[SUDO और SUID कमांड](../linux-basics/linux-privilege-escalation/index.html#sudo-and-suid)

- [ ] क्या आप **sudo के साथ कोई भी कमांड** चला सकते हैं? क्या आप इसका उपयोग रूट के रूप में कुछ भी पढ़ने, लिखने या निष्पादित करने के लिए कर सकते हैं? ([**GTFOBins**](https://gtfobins.github.io))
- [ ] यदि `sudo -l` में `sudoedit` की अनुमति है, तो संवेदनशील संस्करणों (`sudo -V` < 1.9.12p2) में मनमानी फ़ाइलों को संपादित करने के लिए `SUDO_EDITOR`/`VISUAL`/`EDITOR` के ज़रिए **sudoedit आर्ग्युमेंट इंजेक्शन** (CVE-2023-22809) की जाँच करें। उदाहरण: `SUDO_EDITOR="vim -- /etc/sudoers" sudoedit /etc/hosts`.<sup>[[1]](#references)</sup>
- [ ] क्या कोई **शोषण योग्य SUID बाइनरी** है? ([**GTFOBins**](https://gtfobins.github.io))
- [ ] क्या [**sudo** कमांड **पथ** द्वारा **सीमित** हैं? क्या आप **इन प्रतिबंधों को दरकिनार** कर सकते हैं](../linux-basics/linux-privilege-escalation/index.html#sudo-execution-bypassing-paths)?
- [ ] क्या [**बिना पथ बताए Sudo/SUID बाइनरी**](../linux-basics/linux-privilege-escalation/index.html#sudo-command-suid-binary-without-command-path) है?
- [ ] [**पथ निर्दिष्ट करने वाली SUID बाइनरी**](../linux-basics/linux-privilege-escalation/index.html#suid-binary-with-command-path)? इससे बच निकलें
- [ ] [**LD_PRELOAD की भेद्यता**](../interesting-files-permissions/suid-shared-library-and-linker-abuse.md#ld_preload-ld_library_path-and-suid)
- [ ] क्या [**SUID बाइनरी में .so लाइब्रेरी मौजूद नहीं है**](../interesting-files-permissions/suid-shared-library-and-linker-abuse.md#missing-shared-object-injection) और वह लिखने योग्य फ़ोल्डर से आती है?
- [ ] क्या [**SUID RPATH/RUNPATH या लिखने योग्य लाइब्रेरी पथ**](../interesting-files-permissions/suid-shared-library-and-linker-abuse.md#rpath-and-runpath) है?
- [ ] क्या [**SUDO टोकन उपलब्ध**](../linux-basics/linux-privilege-escalation/index.html#reusing-sudo-tokens) हैं? [**क्या आप SUDO टोकन बना सकते हैं**](../linux-basics/linux-privilege-escalation/index.html#var-run-sudo-ts-less-than-username-greater-than)?
- [ ] क्या आप [**sudoers फ़ाइलें पढ़ या संशोधित**](../linux-basics/linux-privilege-escalation/index.html#etc-sudoers-etc-sudoers-d) सकते हैं?
- [ ] क्या आप [**/etc/ld.so.conf.d/ में बदलाव**](../interesting-files-permissions/suid-shared-library-and-linker-abuse.md#linker-configuration) कर सकते हैं?
- [ ] [**OpenBSD DOAS**](../linux-basics/linux-privilege-escalation/index.html#doas) कमांड

### <span class="translation-source-anchor" id="capabilities"></span>[क्षमताएँ](../linux-basics/linux-privilege-escalation/index.html#capabilities)

- [ ] क्या किसी बाइनरी में कोई **अप्रत्याशित क्षमता** है?

### <span class="translation-source-anchor" id="acls"></span>[ACL](../linux-basics/linux-privilege-escalation/index.html#acls)

- [ ] क्या किसी फ़ाइल में कोई **अप्रत्याशित ACL** है?

### <span class="translation-source-anchor" id="open-shell-sessions"></span>[खुले शेल सत्र](../linux-basics/linux-privilege-escalation/index.html#open-shell-sessions)

- [ ] **स्क्रीन**
- [ ] **tmux**

### [SSH](../linux-basics/linux-privilege-escalation/index.html#ssh)

- [ ] **Debian** [**OpenSSL का अनुमान योग्य PRNG - CVE-2008-0166**](../linux-basics/linux-privilege-escalation/index.html#debian-openssl-predictable-prng-cve-2008-0166)
- [ ] [**SSH की दिलचस्प कॉन्फ़िगरेशन वैल्यू**](../linux-basics/linux-privilege-escalation/index.html#ssh-interesting-configuration-values)

### <span class="translation-source-anchor" id="interesting-files"></span>[दिलचस्प फ़ाइलें](../linux-basics/linux-privilege-escalation/index.html#interesting-files)

- [ ] **प्रोफ़ाइल फ़ाइलें** - संवेदनशील डेटा पढ़ें? विशेषाधिकार बढ़ाने के लिए लिखें?
- [ ] **passwd/shadow फ़ाइलें** - संवेदनशील डेटा पढ़ें? विशेषाधिकार बढ़ाने के लिए लिखें?
- [ ] संवेदनशील डेटा के लिए **आम तौर पर दिलचस्प फ़ोल्डर जाँचें**
- [ ] **असामान्य स्थानों की/आपके स्वामित्व वाली फ़ाइलें,** जिन तक आपकी पहुँच हो या जिनकी निष्पादन योग्य फ़ाइलों में बदलाव कर सकें
- [ ] पिछले कुछ मिनटों में **संशोधित**
- [ ] **SQLite DB फ़ाइलें**
- [ ] **छिपी हुई फ़ाइलें**
- [ ] **PATH में स्क्रिप्ट/बाइनरी**
- [ ] **वेब फ़ाइलें** (पासवर्ड?)
- [ ] **बैकअप**?
- [ ] **पासवर्ड वाली ज्ञात फ़ाइलें**: **Linpeas** और **LaZagne** का इस्तेमाल करें
- [ ] **सामान्य खोज**

### <span class="translation-source-anchor" id="writable-files"></span>[**लिखने योग्य फ़ाइलें**](../linux-basics/linux-privilege-escalation/index.html#writable-files)

- [ ] मनमाने कमांड चलाने के लिए **Python लाइब्रेरी में बदलाव** करें?
- [ ] क्या आप **लॉग फ़ाइलों में बदलाव** कर सकते हैं? **Logtotten** एक्सप्लॉइट
- [ ] क्या आप **/etc/sysconfig/network-scripts/ में बदलाव** कर सकते हैं? CentOS/Red Hat एक्सप्लॉइट
- [ ] क्या आप [**ini, int.d, systemd या rc.d फ़ाइलों में लिख**](../linux-basics/linux-privilege-escalation/index.html#init-init-d-systemd-and-rc-d) सकते हैं?

### <span class="translation-source-anchor" id="other-tricks"></span>[**अन्य तरकीबें**](../linux-basics/linux-privilege-escalation/index.html#other-tricks)

- [ ] क्या आप [**विशेषाधिकार बढ़ाने के लिए NFS का दुरुपयोग**](../linux-basics/linux-privilege-escalation/index.html#nfs-privilege-escalation) कर सकते हैं?
- [ ] क्या आपको [**प्रतिबंधित शेल से बाहर निकलने**](../linux-basics/linux-privilege-escalation/index.html#escaping-from-restricted-shells) की ज़रूरत है?



## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [Sudo सलाह: sudoedit से मनमानी फ़ाइल संपादित करना](https://www.sudo.ws/security/advisories/sudoedit_any/)
- [2] [Oracle Linux दस्तावेज़: systemd ड्रॉप-इन कॉन्फ़िगरेशन](https://docs.oracle.com/en/operating-systems/oracle-linux/8/systemd/ModifyingsystemdConfigurationFiles.html)
- [3] [Notselwyn: CVE-2024-1086 शोषण की आवश्यकताएँ और अनुसंधान](https://github.com/Notselwyn/CVE-2024-1086)
- [4] [Qualys सुरक्षा सलाह: needrestart में LPE](https://www.qualys.com/2024/11/19/needrestart/needrestart.txt)
{{#include ../../banners/hacktricks-training.md}}
