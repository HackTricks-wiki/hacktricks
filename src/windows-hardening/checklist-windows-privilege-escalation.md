# <span class="translation-source-anchor" id="checklist---local-windows-privilege-escalation"></span>चेकलिस्ट - विंडोज़ पर स्थानीय विशेषाधिकार वृद्धि

{{#include ../banners/hacktricks-training.md}}

### <span class="translation-source-anchor" id="best-tool-to-look-for-windows-local-privilege-escalation-vectors-winpeas"></span>**विंडोज़ पर स्थानीय विशेषाधिकार-वृद्धि के संभावित रास्ते खोजने का सबसे अच्छा टूल:** [**WinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)

### <span class="translation-source-anchor" id="system-info"></span>[सिस्टम की जानकारी](windows-local-privilege-escalation/index.html#system-info)

- [ ] [**सिस्टम की जानकारी**](windows-local-privilege-escalation/index.html#system-info) प्राप्त करें
- [ ] **कर्नेल** के [**एक्सप्लॉइट खोजने के लिए स्क्रिप्ट**](windows-local-privilege-escalation/index.html#version-exploits) खोजें
- [ ] कर्नेल के **एक्सप्लॉइट** खोजने के लिए **Google पर खोजें**
- [ ] कर्नेल के **एक्सप्लॉइट** खोजने के लिए **searchsploit से खोजें**
- [ ] [**पर्यावरण वेरिएबल**](windows-local-privilege-escalation/index.html#environment) में कोई दिलचस्प जानकारी?
- [ ] [**PowerShell इतिहास**](windows-local-privilege-escalation/index.html#powershell-history) में पासवर्ड?
- [ ] [**इंटरनेट सेटिंग्स**](windows-local-privilege-escalation/index.html#internet-settings) में कोई दिलचस्प जानकारी?
- [ ] [**ड्राइव**](windows-local-privilege-escalation/index.html#drives)?
- [ ] [**WSUS एक्सप्लॉइट**](windows-local-privilege-escalation/index.html#wsus)?
- [ ] [**तृतीय-पक्ष एजेंट के ऑटो-अपडेटर / IPC का दुरुपयोग**](windows-local-privilege-escalation/abusing-auto-updaters-and-ipc.md)
- [ ] [**AlwaysInstallElevated**](windows-local-privilege-escalation/index.html#alwaysinstallelevated)?

### <span class="translation-source-anchor" id="loggingav-enumeration"></span>[लॉगिंग/एंटीवायरस की जानकारी जुटाना](windows-local-privilege-escalation/index.html#enumeration)

- [ ] [**ऑडिट** ](windows-local-privilege-escalation/index.html#audit-settings)और [**WEF** ](windows-local-privilege-escalation/index.html#wef)सेटिंग्स जाँचें
- [ ] [**LAPS**](windows-local-privilege-escalation/index.html#laps) जाँचें
- [ ] जाँचें कि [**WDigest** ](windows-local-privilege-escalation/index.html#wdigest)सक्रिय है या नहीं
- [ ] [**LSA सुरक्षा**](windows-local-privilege-escalation/index.html#lsa-protection)?
- [ ] [**क्रेडेंशियल गार्ड**](windows-local-privilege-escalation/index.html#credentials-guard)[?](windows-local-privilege-escalation/index.html#cached-credentials)
- [ ] [**कैश किए गए क्रेडेंशियल**](windows-local-privilege-escalation/index.html#cached-credentials)?
- [ ] जाँचें कि कोई [**एंटीवायरस**](https://github.com/carlospolop/hacktricks/blob/master/windows-hardening/windows-av-bypass/README.md) है या नहीं
- [ ] [**AppLocker नीति**](https://github.com/carlospolop/hacktricks/blob/master/windows-hardening/authentication-credentials-uac-and-efs/README.md#applocker-policy)?
- [ ] [**UAC**](https://github.com/carlospolop/hacktricks/blob/master/windows-hardening/authentication-credentials-uac-and-efs/uac-user-account-control/README.md)
- [ ] [**एडमिन सुरक्षा / UIAccess साइलेंट एलिवेशन**](windows-local-privilege-escalation/uiaccess-admin-protection-bypass.md)?<sup>[[1]](#references)</sup>
- [ ] [**सिक्योर डेस्कटॉप एक्सेसिबिलिटी रजिस्ट्री प्रोपेगेशन (RegPwn)**](windows-local-privilege-escalation/secure-desktop-accessibility-registry-propagation-regpwn.md)?<sup>[[2]](#references)</sup>
- [ ] [**उपयोगकर्ता विशेषाधिकार**](windows-local-privilege-escalation/index.html#users-and-groups)
- [ ] जाँचें [**वर्तमान** उपयोगकर्ता के **विशेषाधिकार**](windows-local-privilege-escalation/index.html#users-and-groups)
- [ ] क्या आप [**किसी विशेषाधिकार-प्राप्त समूह के सदस्य**](windows-local-privilege-escalation/index.html#privileged-groups) हैं?
- [ ] जाँचें कि ये [विशेषाधिकार वर्तमान टोकन में मौजूद हैं](windows-local-privilege-escalation/access-tokens.md), भले ही वे **अक्षम** दिखाए गए हों: **SeImpersonatePrivilege, SeAssignPrimaryPrivilege, SeTcbPrivilege, SeBackupPrivilege, SeRestorePrivilege, SeCreateTokenPrivilege, SeLoadDriverPrivilege, SeTakeOwnershipPrivilege, SeDebugPrivilege**. अक्षम विशेषाधिकार को तभी सक्षम किया जा सकता है, जब वह पहले से ही टोकन में मौजूद हो।<sup>[[3]](#references)[[4]](#references)</sup>
- [ ] वॉल्यूम रखरखाव अधिकार के रूप में [**SeManageVolumePrivilege**](windows-local-privilege-escalation/semanagevolume-perform-volume-maintenance-tasks.md) जाँचें। यह अपने आप में रॉ-वॉल्यूम पढ़ने की पहुँच स्थापित नहीं करता; डिस्क या वॉल्यूम खोलने के लिए अलग पहुँच आवश्यकताएँ भी होती हैं।<sup>[[5]](#references)[[6]](#references)</sup>
- [ ] [**उपयोगकर्ता सत्र**](windows-local-privilege-escalation/index.html#logged-users-sessions)?
- [ ] [**उपयोगकर्ताओं के होम फ़ोल्डर**](windows-local-privilege-escalation/index.html#home-folders) जाँचें (पहुँच?)
- [ ] [**पासवर्ड नीति**](windows-local-privilege-escalation/index.html#password-policy) जाँचें
- [ ] क्या [**क्लिपबोर्ड के अंदर**](windows-local-privilege-escalation/index.html#get-the-content-of-the-clipboard) है?

### <span class="translation-source-anchor" id="network"></span>[नेटवर्क](windows-local-privilege-escalation/index.html#network)

- [ ] **वर्तमान** [**नेटवर्क** की **जानकारी**](windows-local-privilege-escalation/index.html#network) जाँचें
- [ ] बाहर से प्रतिबंधित **छिपी हुई स्थानीय सेवाएँ** जाँचें

### <span class="translation-source-anchor" id="running-processes"></span>[चल रही प्रक्रियाएँ](windows-local-privilege-escalation/index.html#running-processes)

- [ ] प्रक्रियाओं के बाइनरी की [**फ़ाइल और फ़ोल्डर अनुमतियाँ**](windows-local-privilege-escalation/index.html#file-and-folder-permissions)
- [ ] [**मेमोरी से पासवर्ड निकालना**](windows-local-privilege-escalation/index.html#memory-password-mining)
- [ ] [**असुरक्षित GUI ऐप्स**](windows-local-privilege-escalation/index.html#insecure-gui-apps)
- [ ] `ProcDump.exe` के ज़रिए **दिलचस्प प्रक्रियाओं** से क्रेडेंशियल चुराएँ? (firefox, chrome, आदि ...)

### <span class="translation-source-anchor" id="services"></span>[सेवाएँ](windows-local-privilege-escalation/index.html#services)

- [ ] [क्या आप **किसी भी सेवा को संशोधित** कर सकते हैं?](windows-local-privilege-escalation/index.html#permissions)
- [ ] [क्या आप किसी भी **सेवा** द्वारा **निष्पादित** **बाइनरी** को **संशोधित** कर सकते हैं?](windows-local-privilege-escalation/index.html#modify-service-binary-path)
- [ ] [क्या आप किसी भी **सेवा** की **रजिस्ट्री** को **संशोधित** कर सकते हैं?](windows-local-privilege-escalation/index.html#services-registry-modify-permissions)
- [ ] [क्या आप किसी भी **बिना उद्धरण वाले सेवा** बाइनरी **पथ** का लाभ उठा सकते हैं?](windows-local-privilege-escalation/index.html#unquoted-service-paths)
- [ ] [सेवा ट्रिगर: विशेषाधिकार-प्राप्त सेवाओं की गणना करें और उन्हें ट्रिगर करें](windows-local-privilege-escalation/service-triggers.md)

### <span class="translation-source-anchor" id="applications"></span>[**एप्लिकेशन**](windows-local-privilege-escalation/index.html#applications)

- [ ] इंस्टॉल किए गए एप्लिकेशन पर [**लिखने की अनुमतियाँ**](windows-local-privilege-escalation/index.html#write-permissions) **हैं**
- [ ] [**स्टार्टअप एप्लिकेशन**](windows-local-privilege-escalation/index.html#run-at-startup)
- [ ] **असुरक्षित** [**ड्राइवर**](windows-local-privilege-escalation/index.html#drivers)

### <span class="translation-source-anchor" id="dll-hijacking"></span>[DLL हाइजैकिंग](windows-local-privilege-escalation/index.html#path-dll-hijacking)

- [ ] क्या आप PATH के किसी फ़ोल्डर में **लिख सकते हैं**?
- [ ] क्या कोई ज्ञात सेवा बाइनरी है जो **किसी गैर-मौजूद DLL को लोड करने का प्रयास करती है**?
- [ ] क्या आप किसी **बाइनरी फ़ोल्डर** में **लिख सकते हैं** ?

### <span class="translation-source-anchor" id="network-1"></span>[नेटवर्क](windows-local-privilege-escalation/index.html#network)

- [ ] नेटवर्क की गणना करें (शेयर, इंटरफ़ेस, रूट, पड़ोसी, ...)
- [ ] लोकलहोस्ट (127.0.0.1) पर सुन रही नेटवर्क सेवाओं पर विशेष ध्यान दें

### <span class="translation-source-anchor" id="windows-credentials"></span>[Windows क्रेडेंशियल](windows-local-privilege-escalation/index.html#windows-credentials)

- [ ] [**Winlogon** ](windows-local-privilege-escalation/index.html#winlogon-credentials)क्रेडेंशियल
- [ ] क्या [**Windows Vault**](windows-local-privilege-escalation/index.html#credentials-manager-windows-vault) के ऐसे क्रेडेंशियल हैं जिनका आप उपयोग कर सकते हैं?
- [ ] क्या कोई दिलचस्प [**DPAPI क्रेडेंशियल**](windows-local-privilege-escalation/index.html#dpapi) हैं?
- [ ] सहेजे गए [**वाई-फ़ाई नेटवर्क**](windows-local-privilege-escalation/index.html#wifi) के पासवर्ड?
- [ ] [**सहेजे गए RDP कनेक्शन**](windows-local-privilege-escalation/index.html#saved-rdp-connections) में कोई दिलचस्प जानकारी?
- [ ] [**हाल ही में चलाए गए कमांड**](windows-local-privilege-escalation/index.html#recently-run-commands) में पासवर्ड?
- [ ] [**रिमोट डेस्कटॉप क्रेडेंशियल मैनेजर**](windows-local-privilege-escalation/index.html#remote-desktop-credential-manager) के पासवर्ड?
- [ ] क्या [**AppCmd.exe** मौजूद है](windows-local-privilege-escalation/index.html#appcmd-exe)? क्रेडेंशियल?
- [ ] [**SCClient.exe**](windows-local-privilege-escalation/index.html#scclient-sccm)? DLL साइड लोडिंग?

### <span class="translation-source-anchor" id="files-and-registry-credentials"></span>[फ़ाइलें और रजिस्ट्री (प्रमाण-पत्र)](windows-local-privilege-escalation/index.html#files-and-registry-credentials)

- [ ] **Putty:** [**प्रमाण-पत्र**](windows-local-privilege-escalation/index.html#putty-creds) **और** [**SSH होस्ट कुंजियाँ**](windows-local-privilege-escalation/index.html#putty-ssh-host-keys)
- [ ] [**रजिस्ट्री में SSH कुंजियाँ**](windows-local-privilege-escalation/index.html#ssh-keys-in-registry)?
- [ ] [**अनअटेंडेड फ़ाइलों**](windows-local-privilege-escalation/index.html#unattended-files) में पासवर्ड?
- [ ] कोई [**SAM और SYSTEM**](windows-local-privilege-escalation/index.html#sam-and-system-backups) बैकअप?
- [ ] यदि रॉ-वॉल्यूम के पठनीय हैंडल की अनुमति स्वतंत्र रूप से प्राप्त है, तो `SAM`, `SYSTEM`, DPAPI सामग्री और `MachineKeys` के संभावित खुलासे का आकलन करें; केवल **SeManageVolumePrivilege** के आधार पर इस पहुँच का अनुमान न लगाएँ।<sup>[[5]](#references)</sup>
- [ ] [**क्लाउड प्रमाण-पत्र**](windows-local-privilege-escalation/index.html#cloud-credentials)?
- [ ] [**McAfee SiteList.xml**](windows-local-privilege-escalation/index.html#mcafee-sitelist.xml) फ़ाइल?
- [ ] [**कैश किया गया GPP पासवर्ड**](windows-local-privilege-escalation/index.html#cached-gpp-pasword)?
- [ ] [**IIS वेब कॉन्फ़िग फ़ाइल**](windows-local-privilege-escalation/index.html#iis-web-config) में पासवर्ड?
- [ ] [**वेब** **लॉग**](windows-local-privilege-escalation/index.html#logs) में कोई दिलचस्प जानकारी?
- [ ] क्या आप उपयोगकर्ता से [**प्रमाण-पत्र माँगना**](windows-local-privilege-escalation/index.html#ask-for-credentials) चाहते हैं?
- [ ] दिलचस्प [**रीसायकल बिन के अंदर की फ़ाइलें**](windows-local-privilege-escalation/index.html#credentials-in-the-recyclebin)?
- [ ] अन्य [**क्रेडेंशियल रखने वाली रजिस्ट्री**](windows-local-privilege-escalation/index.html#inside-the-registry)?
- [ ] [**ब्राउज़र डेटा**](windows-local-privilege-escalation/index.html#browsers-history) (डेटाबेस, इतिहास, बुकमार्क, ...) में?
- [ ] फ़ाइलों और रजिस्ट्री में [**सामान्य पासवर्ड खोज**](windows-local-privilege-escalation/index.html#generic-password-search-in-files-and-registry)
- [ ] पासवर्ड स्वचालित रूप से खोजने के लिए [**टूल**](windows-local-privilege-escalation/index.html#tools-that-search-for-passwords)

### <span class="translation-source-anchor" id="leaked-handlers"></span>[लीक हुए हैंडल](windows-local-privilege-escalation/index.html#leaked-handlers)

- [ ] क्या आपके पास व्यवस्थापक द्वारा चलाए जा रहे किसी प्रोसेस के हैंडल तक पहुँच है?

### <span class="translation-source-anchor" id="pipe-client-impersonation"></span>[पाइप क्लाइंट प्रतिरूपण](windows-local-privilege-escalation/index.html#named-pipe-client-impersonation)

- [ ] जाँचें कि क्या आप इसका दुरुपयोग कर सकते हैं



## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [प्रोजेक्ट ज़ीरो - UI एक्सेस का दुरुपयोग करके एडमिनिस्ट्रेटर प्रोटेक्शन को बायपास करना](https://projectzero.google/2026/02/windows-administrator-protection.html)
- [2] [MDSec - RIP RegPwn](https://www.mdsec.co.uk/2026/03/rip-regpwn/)
- [3] [Microsoft - विशेषाधिकार](https://learn.microsoft.com/en-us/windows/win32/secauthz/privileges)
- [4] [Microsoft - टोकन में विशेषाधिकार बदलना](https://learn.microsoft.com/en-us/windows/win32/secbp/changing-privileges-in-a-token)
- [5] [Microsoft - CreateFile भौतिक डिस्क और वॉल्यूम](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createfilea#physical-disks-and-volumes)
- [6] [Microsoft - फ़ाइल सिस्टम में विशेषाधिकारों का प्रबंधन](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/privileges)
{{#include ../banners/hacktricks-training.md}}
