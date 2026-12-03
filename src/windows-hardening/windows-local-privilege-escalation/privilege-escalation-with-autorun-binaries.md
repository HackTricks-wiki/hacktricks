# <span class="translation-source-anchor" id="privilege-escalation-with-autoruns"></span>Autoruns के साथ विशेषाधिकार वृद्धि

{{#include ../../banners/hacktricks-training.md}}



## WMIC

**Wmic** का उपयोग **स्टार्टअप** पर प्रोग्राम चलाने के लिए किया जा सकता है। यह देखने के लिए कि स्टार्टअप पर चलने के लिए कौन-से बाइनरी निर्धारित हैं, यह कमांड चलाएँ:

```bash
wmic startup get caption,command 2>nul & ^
Get-CimInstance Win32_StartupCommand | select Name, command, Location, User | fl
```

## <span class="translation-source-anchor" id="scheduled-tasks"></span>शेड्यूल किए गए कार्य

**टास्क** को **निश्चित आवृत्ति** पर चलने के लिए शेड्यूल किया जा सकता है। यह देखने के लिए कि कौन-से बाइनरी चलने के लिए शेड्यूल किए गए हैं, निम्न कमांड चलाएँ:

```bash
schtasks /query /fo TABLE /nh | findstr /v /i "disable deshab"
schtasks /query /fo LIST 2>nul | findstr TaskName
schtasks /query /fo LIST /v > schtasks.txt; cat schtasks.txt | grep "SYSTEM\|Task To Run" | grep -B 1 SYSTEM
Get-ScheduledTask | where {$_.TaskPath -notlike "\Microsoft*"} | ft TaskName,TaskPath,State

#Requires an elevated caller to register a task as SYSTEM
#You can also write that content on a bat file that is being executed by a scheduled task
schtasks /Create /RU "SYSTEM" /SC ONLOGON /TN "SchedPE" /TR "cmd /c net localgroup administrators user /add"
```

`/sc ONLOGON /rl HIGHEST` से बनाया गया टास्क अपने पंजीकृत प्रिंसिपल के लिए **उपलब्ध** सर्वोच्च रन लेवल का अनुरोध करता है; यह स्विच अकेले उस प्रिंसिपल को नहीं बदलता और न ही UAC को बायपास करता है। कम विशेषाधिकार वाली प्रक्रिया सर्वोच्च रन-लेवल वाला टास्क पंजीकृत नहीं कर सकती या टास्क की पहचान के रूप में SYSTEM नहीं चुन सकती। ऊपर दिए गए उदाहरण को पहले से ही उन्नत विशेषाधिकार वाले कॉलर की कार्रवाई मानें, न कि किसी सामान्य उपयोगकर्ता से SYSTEM तक पहुँचने का रास्ता।<sup>[[8]](#references)</sup>

SYSTEM के रूप में चलने वाला सक्षम टास्क जाँच के योग्य है, भले ही उसकी टास्क परिभाषा और कार्रवाई वाली फ़ाइल सुरक्षित हों। [मांग पर टास्क चलाने के लिए टास्क पर निष्पादन की अनुमति आवश्यक है](https://learn.microsoft.com/en-us/windows/win32/taskschd/security-contexts-for-running-tasks)। यदि कम विशेषाधिकार वाले उपयोगकर्ता के पास यह अनुमति है, तो सटीक कार्रवाई की जाँच करें—खासकर उन PowerShell स्क्रिप्ट की, जो Active Directory ACL में बदलाव करती हैं या खाता-सुरक्षा सेटिंग रीसेट करती हैं। टास्क की `AllowDemandStart` सेटिंग जाँचें और स्क्रिप्ट के इनपुट व प्रभावों की पुष्टि करें; किसी निश्चित टास्क को शुरू करने की अनुमति मात्र से मनमाना कोड चलाने की अनुमति नहीं मिलती।

## <span class="translation-source-anchor" id="folders"></span>फ़ोल्डर

**Startup फ़ोल्डरों में मौजूद सभी बाइनरी स्टार्टअप पर चलाए जाएँगे**। सामान्य Startup फ़ोल्डर आगे सूचीबद्ध हैं, लेकिन Startup फ़ोल्डर का स्थान रजिस्ट्री में निर्दिष्ट होता है। [यह जानने के लिए यहाँ पढ़ें।](privilege-escalation-with-autorun-binaries.md#startup-path)

```bash
dir /b "C:\Documents and Settings\All Users\Start Menu\Programs\Startup" 2>nul
dir /b "C:\Documents and Settings\%username%\Start Menu\Programs\Startup" 2>nul
dir /b "%programdata%\Microsoft\Windows\Start Menu\Programs\Startup" 2>nul
dir /b "%appdata%\Microsoft\Windows\Start Menu\Programs\Startup" 2>nul
Get-ChildItem "C:\Users\All Users\Start Menu\Programs\Startup"
Get-ChildItem "C:\Users\$env:USERNAME\Start Menu\Programs\Startup"
```

अधिक विशेषाधिकार वाले उपयोगकर्ता की Startup प्रविष्टि ऐसी सुरक्षित स्क्रिप्ट चला सकती है जो बार-बार किसी अन्य उपयोगकर्ता द्वारा लिखे जा सकने वाले डायरेक्टरी से फ़ाइलें खोलती है। उस डायरेक्टरी को विशेषाधिकार-वृद्धि का रास्ता मानने से पहले, प्रविष्टि की **वास्तविक लॉगऑन पहचान**, स्क्रिप्ट की इनपुट डायरेक्टरी और ACL, तथा सटीक कार्रवाई की समीक्षा करें। विशेष रूप से, [`hh.exe` कंपाइल की गई HTML Help (`.chm`) फ़ाइलें खोलता है](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/htmlhelp/about-the-html-help-executable-program); कोई स्क्रिप्ट यदि कॉलर द्वारा दी गई फ़ाइलें उसे सौंपती है, तो फ़ाइलनाम या शुरुआती बाइट जाँचने पर भी वह सामग्री-विश्वास की सीमा पार करती है। [HTML Help नीतियाँ निष्पादन योग्य शॉर्टकट को प्रतिबंधित कर सकती हैं](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/htmlhelp/system-policies-for-shortcut-and-winhelp-commands), इसलिए स्थापित नीति और पहुँच योग्य सामग्री के व्यवहार की पुष्टि करें। सिर्फ़ `.chm` एक्सटेंशन या मैजिक बाइट्स से यह साबित नहीं होता कि अधिक विशेषाधिकार वाला कोड निष्पादित होगा। गणना के दौरान अविश्वसनीय फ़ाइल खोले बिना ऑटोरन, प्रक्रिया की कमांड लाइन और पथ की अनुमतियों की जाँच करें।

यही सामग्री-विश्वास सीमा तब भी लागू होती है, जब अधिक विशेषाधिकार वाला व्यक्ति ऐसे दस्तावेज़ीकरण फ़ोल्डर से `.chm` को **मैन्युअल रूप से खोलता है** जिसे कोई अन्य उपयोगकर्ता बदल सकता है। सटीक फ़ाइल और पैरेंट डायरेक्टरी पर लिखने की अनुमतियों, वास्तविक व्यूअर पहचान और खोलने की घटना, तथा प्रभावी HTML Help नीति की पुष्टि करें। लिखने योग्य फ़ोल्डर या दस्तावेज़ीकरण की समीक्षा करने का अनुरोध इस बात को साबित नहीं करता कि अधिक विशेषाधिकार वाली पहचान ने हमलावर-नियंत्रित सामग्री खोली थी।

> **जानकारी के लिए**: आर्काइव निकालने से जुड़ी *पाथ ट्रैवर्सल* की कमजोरियों (जैसे WinRAR 7.13 से पहले के संस्करणों में इस्तेमाल की गई कमजोरी – CVE-2025-8088) का लाभ उठाकर **डिकंप्रेशन के दौरान सीधे इन Startup फ़ोल्डरों में पेलोड डाले जा सकते हैं**, जिससे अगली बार उपयोगकर्ता के लॉग ऑन करने पर कोड निष्पादित हो जाता है। इस तकनीक के गहन विश्लेषण के लिए देखें:


{{#ref}}
../../generic-hacking/archive-extraction-path-traversal.md
{{#endref}}



## <span class="translation-source-anchor" id="registry"></span>रजिस्ट्री

> [!TIP]
> [यहाँ से नोट](https://answers.microsoft.com/en-us/windows/forum/all/delete-registry-key/d425ae37-9dcc-4867-b49c-723dcd15147f): **Wow6432Node** रजिस्ट्री प्रविष्टि बताती है कि आप Windows के 64-बिट संस्करण का उपयोग कर रहे हैं। ऑपरेटिंग सिस्टम इस कुंजी का उपयोग 64-बिट Windows संस्करणों पर चलने वाले 32-बिट अनुप्रयोगों के लिए HKEY_LOCAL_MACHINE\SOFTWARE का अलग दृश्य दिखाने हेतु करता है।

### <span class="translation-source-anchor" id="runs"></span>Run

**आम तौर पर ज्ञात** AutoRun रजिस्ट्री:

- `HKLM\Software\Microsoft\Windows\CurrentVersion\Run`
- `HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce`
- `HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run`
- `HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce`
- `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`
- `HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce`
- `HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run`
- `HKCU\Software\Wow6432Npde\Microsoft\Windows\CurrentVersion\RunOnce`
- `HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\Run`
- `HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\Runonce`
- `HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\RunonceEx`

**Run** और **RunOnce** नाम से जानी जाने वाली रजिस्ट्री कुंजियाँ हर बार उपयोगकर्ता के सिस्टम में लॉग इन करने पर प्रोग्रामों को स्वचालित रूप से चलाने के लिए बनाई गई हैं। कुंजी के डेटा मान के रूप में असाइन की गई कमांड लाइन की लंबाई 260 वर्णों या उससे कम होनी चाहिए।<sup>[[2]](#references)</sup>

**सर्विस चलाना** (बूट के दौरान सर्विसों के स्वचालित स्टार्टअप को नियंत्रित कर सकता है):

- `HKLM\Software\Microsoft\Windows\CurrentVersion\RunServicesOnce`
- `HKCU\Software\Microsoft\Windows\CurrentVersion\RunServicesOnce`
- `HKLM\Software\Microsoft\Windows\CurrentVersion\RunServices`
- `HKCU\Software\Microsoft\Windows\CurrentVersion\RunServices`
- `HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServicesOnce`
- `HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServicesOnce`
- `HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServices`
- `HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServices`

**RunOnceEx:**

- `HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\RunOnceEx`
- `HKEY_LOCAL_MACHINE\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnceEx`

Windows Vista और इसके बाद के संस्करणों में, **Run** और **RunOnce** रजिस्ट्री कुंजियाँ स्वचालित रूप से नहीं बनाई जाती हैं। इन कुंजियों की प्रविष्टियाँ या तो सीधे प्रोग्राम शुरू कर सकती हैं या उन्हें निर्भरताओं के रूप में निर्दिष्ट कर सकती हैं। उदाहरण के लिए, लॉग ऑन करते समय DLL फ़ाइल लोड करने के लिए, "Depend" कुंजी के साथ **RunOnceEx** रजिस्ट्री कुंजी का उपयोग किया जा सकता है। सिस्टम स्टार्ट-अप के दौरान "C:\temp\evil.dll" निष्पादित करने के लिए रजिस्ट्री प्रविष्टि जोड़कर इसका प्रदर्शन किया गया है:<sup>[[2]](#references)</sup>

```
reg add HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnceEx\\0001\\Depend /v 1 /d "C:\\temp\\evil.dll"
```

> [!TIP]
> **एक्सप्लॉइट 1**: यदि आप **HKLM** के अंतर्गत उल्लिखित किसी भी रजिस्ट्री कुंजी में लिख सकते हैं, तो किसी अन्य उपयोगकर्ता के लॉग इन करने पर आप विशेषाधिकार बढ़ा सकते हैं।

> [!TIP]
> **एक्सप्लॉइट 2**: यदि आप **HKLM** के अंतर्गत किसी भी रजिस्ट्री कुंजी में निर्दिष्ट बाइनरी को ओवरराइट कर सकते हैं, तो किसी अन्य उपयोगकर्ता के लॉग इन करने पर उस बाइनरी में बैकडोर डालकर विशेषाधिकार बढ़ा सकते हैं।

```bash
#CMD
reg query HKLM\Software\Microsoft\Windows\CurrentVersion\Run
reg query HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce
reg query HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run
reg query HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce
reg query HKCU\Software\Microsoft\Windows\CurrentVersion\Run
reg query HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce
reg query HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run
reg query HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce
reg query HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\Run
reg query HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\RunOnce
reg query HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\RunE

reg query HKLM\Software\Microsoft\Windows\CurrentVersion\RunServicesOnce
reg query HKCU\Software\Microsoft\Windows\CurrentVersion\RunServicesOnce
reg query HKLM\Software\Microsoft\Windows\CurrentVersion\RunServices
reg query HKCU\Software\Microsoft\Windows\CurrentVersion\RunServices
reg query HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServicesOnce
reg query HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServicesOnce
reg query HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServices
reg query HKCU\Software\Wow5432Node\Microsoft\Windows\CurrentVersion\RunServices

reg query HKLM\Software\Microsoft\Windows\RunOnceEx
reg query HKLM\Software\Wow6432Node\Microsoft\Windows\RunOnceEx
reg query HKCU\Software\Microsoft\Windows\RunOnceEx
reg query HKCU\Software\Wow6432Node\Microsoft\Windows\RunOnceEx

#PowerShell
Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows\CurrentVersion\Run'
Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce'
Get-ItemProperty -Path 'Registry::HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run'
Get-ItemProperty -Path 'Registry::HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce'
Get-ItemProperty -Path 'Registry::HKCU\Software\Microsoft\Windows\CurrentVersion\Run'
Get-ItemProperty -Path 'Registry::HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce'
Get-ItemProperty -Path 'Registry::HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run'
Get-ItemProperty -Path 'Registry::HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce'
Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\Run'
Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\RunOnce'
Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\RunE'

Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows\CurrentVersion\RunServicesOnce'
Get-ItemProperty -Path 'Registry::HKCU\Software\Microsoft\Windows\CurrentVersion\RunServicesOnce'
Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows\CurrentVersion\RunServices'
Get-ItemProperty -Path 'Registry::HKCU\Software\Microsoft\Windows\CurrentVersion\RunServices'
Get-ItemProperty -Path 'Registry::HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServicesOnce'
Get-ItemProperty -Path 'Registry::HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServicesOnce'
Get-ItemProperty -Path 'Registry::HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServices'
Get-ItemProperty -Path 'Registry::HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServices'

Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows\RunOnceEx'
Get-ItemProperty -Path 'Registry::HKLM\Software\Wow6432Node\Microsoft\Windows\RunOnceEx'
Get-ItemProperty -Path 'Registry::HKCU\Software\Microsoft\Windows\RunOnceEx'
Get-ItemProperty -Path 'Registry::HKCU\Software\Wow6432Node\Microsoft\Windows\RunOnceEx'
```

### <span class="translation-source-anchor" id="startup-path"></span>स्टार्टअप पाथ

- `HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders`
- `HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders`
- `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders`
- `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders`

**Startup** फ़ोल्डर में रखे शॉर्टकट उपयोगकर्ता के लॉग ऑन करने या सिस्टम रीबूट होने पर सर्विसों या अनुप्रयोगों को स्वचालित रूप से लॉन्च करेंगे। **Startup** फ़ोल्डर का स्थान **Local Machine** और **Current User**—दोनों के दायरों के लिए रजिस्ट्री में निर्धारित होता है। इसका अर्थ है कि इन निर्दिष्ट **Startup** स्थानों में जोड़ा गया कोई भी शॉर्टकट यह सुनिश्चित करेगा कि लिंक की गई सर्विस या प्रोग्राम लॉग ऑन या रीबूट प्रक्रिया के बाद शुरू हो जाए, जिससे प्रोग्रामों को स्वचालित रूप से चलाने के लिए शेड्यूल करना आसान हो जाता है।<sup>[[1]](#references)[[2]](#references)</sup>

> [!TIP]
> यदि आप **HKLM** के अंतर्गत किसी भी \[User] Shell Folder को ओवरराइट कर सकते हैं, तो आप उसका पाथ अपने नियंत्रण वाले फ़ोल्डर पर सेट कर सकते हैं और उसमें ऐसा बैकडोर रख सकते हैं जो उपयोगकर्ता के सिस्टम में लॉग इन करते ही निष्पादित होकर विशेषाधिकार बढ़ा देगा।

```bash
reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders" /v "Common Startup"
reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders" /v "Common Startup"
reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders" /v "Common Startup"
reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders" /v "Common Startup"

Get-ItemProperty -Path 'Registry::HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders' -Name "Common Startup"
Get-ItemProperty -Path 'Registry::HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders' -Name "Common Startup"
Get-ItemProperty -Path 'Registry::HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders' -Name "Common Startup"
Get-ItemProperty -Path 'Registry::HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders' -Name "Common Startup"
```

### UserInitMprLogonScript

- `HKCU\Environment\UserInitMprLogonScript`

यह प्रति-उपयोगकर्ता रजिस्ट्री मान ऐसी स्क्रिप्ट या कमांड की ओर संकेत कर सकता है, जो उस उपयोगकर्ता के लॉग इन करने पर निष्पादित होती है। यह मुख्यतः **स्थायित्व** का एक प्रिमिटिव है, क्योंकि यह केवल प्रभावित उपयोगकर्ता के संदर्भ में चलता है, लेकिन पोस्ट-एक्सप्लॉइटेशन और ऑटोरन समीक्षाओं के दौरान इसकी जाँच करना फिर भी उचित है।<sup>[[3]](#references)[[6]](#references)[[7]](#references)</sup>

> [!TIP]
> यदि आप वर्तमान उपयोगकर्ता के लिए यह मान लिख सकते हैं, तो व्यवस्थापक अधिकारों की आवश्यकता के बिना अगले इंटरैक्टिव लॉगऑन पर निष्पादन फिर से ट्रिगर कर सकते हैं। यदि आप इसे किसी अन्य उपयोगकर्ता हाइव के लिए लिख सकते हैं, तो उस उपयोगकर्ता के लॉगऑन करने पर आपको कोड निष्पादन मिल सकता है।

```bash
reg query "HKCU\Environment" /v "UserInitMprLogonScript"
reg add "HKCU\Environment" /v "UserInitMprLogonScript" /t REG_SZ /d "C:\Users\Public\logon.bat" /f
reg delete "HKCU\Environment" /v "UserInitMprLogonScript" /f

Get-ItemProperty -Path 'Registry::HKCU\Environment' -Name "UserInitMprLogonScript"
Set-ItemProperty -Path 'Registry::HKCU\Environment' -Name "UserInitMprLogonScript" -Value 'C:\Users\Public\logon.bat'
Remove-ItemProperty -Path 'Registry::HKCU\Environment' -Name "UserInitMprLogonScript"
```

Notes:

- `.bat`, `.cmd`, `.ps1` या अन्य लॉन्चर फ़ाइलों के पूर्ण पथ इस्तेमाल करें, जो लक्ष्य उपयोगकर्ता के लिए पहले से पढ़ने योग्य हों।
- यह लॉगऑफ़/रीबूट के बाद भी तब तक बना रहता है, जब तक कि मान हटा न दिया जाए।
- `HKLM\...\Run` के विपरीत, यह अपने आप **विशेषाधिकार-वृद्धि** नहीं देता; यह उपयोगकर्ता-स्तर का स्थायित्व है।

### <span class="translation-source-anchor" id="winlogon-keys"></span>Winlogon कुंजियाँ

`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon`

आमतौर पर, **Userinit** कुंजी का मान **userinit.exe** होता है। हालाँकि, यदि इस कुंजी में बदलाव किया जाता है, तो निर्दिष्ट निष्पादन योग्य फ़ाइल भी उपयोगकर्ता के लॉगऑन पर **Winlogon** द्वारा लॉन्च की जाएगी। इसी तरह, **Shell** कुंजी का उद्देश्य **explorer.exe** की ओर संकेत करना है, जो Windows का डिफ़ॉल्ट शेल है।<sup>[[1]](#references)</sup>

```bash
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v "Userinit"
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v "Shell"
Get-ItemProperty -Path 'Registry::HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -Name "Userinit"
Get-ItemProperty -Path 'Registry::HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -Name "Shell"
```

> [!TIP]
> यदि आप रजिस्ट्री मान या बाइनरी को ओवरराइट कर सकते हैं, तो आप विशेषाधिकार बढ़ा पाएँगे।

### <span class="translation-source-anchor" id="policy-settings"></span>नीति सेटिंग्स

- `HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer`
- `HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer`

**Run** कुंजी जाँचें।

```bash
reg query "HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer" /v "Run"
reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer" /v "Run"
Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer' -Name "Run"
Get-ItemProperty -Path 'Registry::HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer' -Name "Run"
```

### AlternateShell

### <span class="translation-source-anchor" id="changing-the-safe-mode-command-prompt"></span>सेफ़ मोड कमांड प्रॉम्प्ट बदलना

Windows रजिस्ट्री में `HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot` के अंतर्गत, **`AlternateShell`** नाम का एक मान होता है, जो डिफ़ॉल्ट रूप से `cmd.exe` पर सेट होता है। इसका मतलब है कि स्टार्टअप के दौरान "कमांड प्रॉम्प्ट के साथ सेफ़ मोड" चुनने पर (F8 दबाकर), `cmd.exe` का उपयोग किया जाता है। लेकिन, आप अपने कंप्यूटर को F8 दबाए बिना और इसे मैन्युअल रूप से चुने बिना इस मोड में अपने आप शुरू होने के लिए सेट कर सकते हैं।

"कमांड प्रॉम्प्ट के साथ सेफ़ मोड" में अपने आप शुरू होने का बूट विकल्प बनाने के चरण:<sup>[[5]](#references)</sup>

1. केवल-पढ़ने, सिस्टम और छिपे हुए फ़्लैग हटाने के लिए `boot.ini` फ़ाइल की विशेषताएँ बदलें: `attrib c:\boot.ini -r -s -h`
2. संपादन के लिए `boot.ini` खोलें।
3. इस तरह की एक पंक्ति डालें: `multi(0)disk(0)rdisk(0)partition(1)\WINDOWS="Microsoft Windows XP Professional" /fastdetect /SAFEBOOT:MINIMAL(ALTERNATESHELL)`
4. `boot.ini` में बदलाव सहेजें।
5. फ़ाइल की मूल विशेषताएँ फिर से लागू करें: `attrib c:\boot.ini +r +s +h`

- **एक्सप्लॉइट 1:** **AlternateShell** रजिस्ट्री कुंजी बदलने से कस्टम कमांड शेल सेटअप किया जा सकता है, जिसका उपयोग संभावित रूप से अनधिकृत पहुँच के लिए किया जा सकता है।
- **एक्सप्लॉइट 2 (PATH लिखने की अनुमतियाँ):** सिस्टम के **PATH** वेरिएबल के किसी भी हिस्से में लिखने की अनुमति होने पर, खासकर `C:\Windows\system32` से पहले, आप अपनी कस्टम `cmd.exe` चला सकते हैं। यदि सिस्टम सेफ़ मोड में शुरू होता है, तो यह बैकडोर हो सकता है।
- **एक्सप्लॉइट 3 (PATH और boot.ini लिखने की अनुमतियाँ):** `boot.ini` में लिखने की अनुमति से सेफ़ मोड में अपने-आप स्टार्टअप सक्षम हो सकता है, जिससे अगले रीबूट पर अनधिकृत पहुँच आसान हो जाती है।

मौजूदा **AlternateShell** सेटिंग जाँचने के लिए, इन कमांड का उपयोग करें:

```bash
reg query HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot /v AlternateShell
Get-ItemProperty -Path 'Registry::HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\SafeBoot' -Name 'AlternateShell'
```

### <span class="translation-source-anchor" id="installed-component"></span>इंस्टॉल किया गया घटक

Active Setup Windows का एक फ़ीचर है, जो **डेस्कटॉप वातावरण पूरी तरह लोड होने से पहले शुरू होता है**। यह कुछ कमांड के निष्पादन को प्राथमिकता देता है, जिन्हें उपयोगकर्ता का लॉगऑन आगे बढ़ने से पहले पूरा होना आवश्यक है। यह प्रक्रिया अन्य स्टार्टअप प्रविष्टियों, जैसे Run या RunOnce रजिस्ट्री अनुभागों की प्रविष्टियों, के शुरू होने से भी पहले होती है।

Active Setup को निम्नलिखित रजिस्ट्री कुंजियों के माध्यम से प्रबंधित किया जाता है:

- `HKLM\SOFTWARE\Microsoft\Active Setup\Installed Components`
- `HKLM\SOFTWARE\Wow6432Node\Microsoft\Active Setup\Installed Components`
- `HKCU\SOFTWARE\Microsoft\Active Setup\Installed Components`
- `HKCU\SOFTWARE\Wow6432Node\Microsoft\Active Setup\Installed Components`

इन कुंजियों के अंतर्गत कई सबकीज़ होती हैं, जिनमें से हर एक किसी विशिष्ट घटक से संबंधित होती है। विशेष रूप से ध्यान देने योग्य कुंजी मानों में शामिल हैं:

- **IsInstalled:**
  - `0` का अर्थ है कि घटक का कमांड निष्पादित नहीं होगा।
  - `1` का अर्थ है कि कमांड हर उपयोगकर्ता के लिए एक बार निष्पादित होगा। यदि `IsInstalled` मान मौजूद न हो, तो यही डिफ़ॉल्ट व्यवहार होता है।
- **StubPath:** Active Setup द्वारा निष्पादित किए जाने वाले कमांड को परिभाषित करता है। यह कोई भी मान्य कमांड लाइन हो सकती है, जैसे `notepad` लॉन्च करना।

**सुरक्षा संबंधी जानकारी:**

- किसी ऐसी कुंजी में बदलाव करने या लिखने से, जहाँ **`IsInstalled`** का मान `"1"` हो और कोई विशिष्ट **`StubPath`** सेट हो, अनधिकृत कमांड निष्पादन हो सकता है और संभवतः विशेषाधिकार बढ़ाए जा सकते हैं।
- पर्याप्त अनुमतियाँ होने पर, किसी भी **`StubPath`** मान में संदर्भित बाइनरी फ़ाइल को बदलकर भी विशेषाधिकार बढ़ाए जा सकते हैं।

Active Setup घटकों में **`StubPath`** कॉन्फ़िगरेशन की जाँच के लिए इन कमांड का उपयोग किया जा सकता है:

```bash
reg query "HKLM\SOFTWARE\Microsoft\Active Setup\Installed Components" /s /v StubPath
reg query "HKCU\SOFTWARE\Microsoft\Active Setup\Installed Components" /s /v StubPath
reg query "HKLM\SOFTWARE\Wow6432Node\Microsoft\Active Setup\Installed Components" /s /v StubPath
reg query "HKCU\SOFTWARE\Wow6432Node\Microsoft\Active Setup\Installed Components" /s /v StubPath
```

### <span class="translation-source-anchor" id="browser-helper-objects"></span>ब्राउज़र हेल्पर ऑब्जेक्ट्स

### <span class="translation-source-anchor" id="overview-of-browser-helper-objects-bhos"></span>ब्राउज़र हेल्पर ऑब्जेक्ट्स (BHO) का अवलोकन

ब्राउज़र हेल्पर ऑब्जेक्ट्स (BHO) DLL मॉड्यूल होते हैं, जो Microsoft Internet Explorer में अतिरिक्त सुविधाएँ जोड़ते हैं। ये हर बार शुरू होने पर Internet Explorer और Windows Explorer में लोड होते हैं। हालाँकि, **NoExplorer** कुंजी को 1 पर सेट करके उनका निष्पादन रोका जा सकता है, जिससे वे Windows Explorer के इंस्टेंस के साथ लोड नहीं होंगे।<sup>[[1]](#references)</sup>

BHO, Internet Explorer 11 के ज़रिए Windows 10 के साथ संगत हैं, लेकिन Microsoft Edge में समर्थित नहीं हैं। Microsoft Edge, Windows के नए संस्करणों में डिफ़ॉल्ट ब्राउज़र है।

किसी सिस्टम पर पंजीकृत BHO देखने के लिए, आप निम्नलिखित रजिस्ट्री कुंजियों की जाँच कर सकते हैं:

- `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects`
- `HKLM\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects`

प्रत्येक BHO को रजिस्ट्री में उसके **CLSID** से दर्शाया जाता है, जो एक विशिष्ट पहचानकर्ता के रूप में काम करता है। प्रत्येक CLSID के बारे में विस्तृत जानकारी `HKLM\SOFTWARE\Classes\CLSID\{<CLSID>}` के अंतर्गत मिल सकती है।

रजिस्ट्री में BHO की क्वेरी करने के लिए, इन कमांड का उपयोग किया जा सकता है:

```bash
reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects" /s
reg query "HKLM\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects" /s
```

### <span class="translation-source-anchor" id="internet-explorer-extensions"></span>Internet Explorer एक्सटेंशन

- `HKLM\Software\Microsoft\Internet Explorer\Extensions`
- `HKLM\Software\Wow6432Node\Microsoft\Internet Explorer\Extensions`

ध्यान दें कि प्रत्येक DLL के लिए रजिस्ट्री में एक नई प्रविष्टि होगी और उसे **CLSID** से दर्शाया जाएगा। CLSID की जानकारी `HKLM\SOFTWARE\Classes\CLSID\{<CLSID>}` में मिल सकती है।

### <span class="translation-source-anchor" id="font-drivers"></span>फ़ॉन्ट ड्राइवर

- `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Font Drivers`
- `HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Font Drivers`

```bash
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Font Drivers"
reg query "HKLM\SOFTWARE\Wow6432Node\Microsoft\Windows NT\CurrentVersion\Font Drivers"
Get-ItemProperty -Path 'Registry::HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Font Drivers'
Get-ItemProperty -Path 'Registry::HKLM\SOFTWARE\Wow6432Node\Microsoft\Windows NT\CurrentVersion\Font Drivers'
```

### <span class="translation-source-anchor" id="open-command"></span>ओपन कमांड

- `HKLM\SOFTWARE\Classes\htmlfile\shell\open\command`
- `HKLM\SOFTWARE\Wow6432Node\Classes\htmlfile\shell\open\command`

```bash
reg query "HKLM\SOFTWARE\Classes\htmlfile\shell\open\command" /v ""
reg query "HKLM\SOFTWARE\Wow6432Node\Classes\htmlfile\shell\open\command" /v ""
Get-ItemProperty -Path 'Registry::HKLM\SOFTWARE\Classes\htmlfile\shell\open\command' -Name ""
Get-ItemProperty -Path 'Registry::HKLM\SOFTWARE\Wow6432Node\Classes\htmlfile\shell\open\command' -Name ""
```

### <span class="translation-source-anchor" id="context-menu-com-handlers"></span>कॉन्टेक्स्ट मेनू COM हैंडलर

Explorer के कॉन्टेक्स्ट मेनू हैंडलर शेल एक्सटेंशन होते हैं, जो `HKLM\SOFTWARE\Classes\Directory\shellex\ContextMenuHandlers` और `HKLM\SOFTWARE\Classes\Folder\shellex\ContextMenuHandlers` जैसी कुंजियों के अंतर्गत पंजीकृत होते हैं। किसी हैंडलर का डिफ़ॉल्ट मान, या कभी-कभी उसकी कुंजी का नाम, एक CLSID होता है। उस CLSID को `HKLM\SOFTWARE\Classes\CLSID\{CLSID}\InprocServer32` तक फ़ॉलो करें; इसका डिफ़ॉल्ट मान उस DLL का नाम बताता है जिसे हैंडलर के चालू होने पर लोड किया जाता है।

```powershell
reg query "HKLM\SOFTWARE\Classes\Directory\shellex\ContextMenuHandlers" /s
reg query "HKLM\SOFTWARE\Classes\CLSID\{CLSID}\InprocServer32" /ve
Get-Acl 'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Classes\CLSID\{CLSID}\InprocServer32' |
  Select-Object -ExpandProperty Access
```

32-बिट और 64-बिट, दोनों रजिस्ट्री व्यू जाँचें। `HKCR` प्रति-उपयोगकर्ता और मशीन-व्यापी क्लास पंजीकरणों को मर्ज करता है, इसलिए सत्यापित करें कि कोई प्रक्रिया किस अंतर्निहित कुंजी को हल करेगी। कम-विशेषाधिकार वाला ऐसा पहचानकर्ता, जो मशीन-व्यापी `InprocServer32` मान बदल सकता है, किसी अधिक विशेषाधिकार प्राप्त प्रक्रिया को दूसरी DLL की ओर मोड़ सकता है; लेकिन विशेषाधिकार वृद्धि के लिए उस प्रक्रिया का हैंडलर को चालू करना आवश्यक है। लिखने योग्य DLL पथ से भी ऐसा ही जोखिम पैदा हो सकता है, भले ही रजिस्ट्री मान स्वयं सुरक्षित हो।

### <span class="translation-source-anchor" id="image-file-execution-options"></span>इमेज फ़ाइल एक्ज़ीक्यूशन विकल्प

```
HKLM\Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options
HKLM\Software\Microsoft\Wow6432Node\Windows NT\CurrentVersion\Image File Execution Options
```

## SysInternals

ध्यान दें कि वे सभी स्थान जहाँ आप ऑटोरन्स ढूँढ़ सकते हैं, [ **winpeas.exe**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS/winPEASexe) द्वारा **पहले ही खोजे जा चुके हैं**। हालाँकि, ऑटो-एक्ज़ीक्यूट होने वाली फ़ाइलों की **अधिक व्यापक सूची के लिए** , आप systinternals से [autoruns ](https://docs.microsoft.com/en-us/sysinternals/downloads/autoruns)का उपयोग कर सकते हैं:

```
autorunsc.exe -m -nobanner -a * -ct /accepteula
```

## <span class="translation-source-anchor" id="more"></span>और जानकारी

**रजिस्ट्री जैसी और ऑटोरन्स जानकारी यहाँ पाएँ** [**https://www.microsoftpressstore.com/articles/article.aspx?p=2762082\&seqNum=2**](https://www.microsoftpressstore.com/articles/article.aspx?p=2762082&seqNum=2)<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [मैलवेयर की सामान्य पर्सिस्टेंस तकनीकें](https://resources.infosecinstitute.com/common-malware-persistence-mechanisms/#gref)
- [2] [MITRE ATT&CK T1547.001 – बूट या लॉगऑन पर ऑटोस्टार्ट निष्पादन: रजिस्ट्री रन कुंजियाँ / स्टार्टअप फ़ोल्डर](https://attack.mitre.org/techniques/T1547/001/)
- [3] [MITRE ATT&CK T1037.001 – बूट या लॉगऑन इनिशियलाइज़ेशन स्क्रिप्ट: लॉगऑन स्क्रिप्ट (Windows)](https://attack.mitre.org/techniques/T1037/001/)
- [4] [Autoruns – ऑटोस्टार्ट श्रेणियाँ (Windows Sysinternals Tools, 2nd Edition से समस्या निवारण)](https://www.microsoftpressstore.com/articles/article.aspx?p=2762082&seqNum=2)
- [5] [मैं वैकल्पिक शेल शुरू करने वाला बूट विकल्प कैसे जोड़ सकता हूँ?](https://www.itprotoday.com/cloud-computing/how-can-i-add-boot-option-starts-alternate-shell)
- [6] [Metasploit समापन 04/03/2026](https://www.rapid7.com/blog/post/pt-metasploit-wrap-up-04-03-2026)
- [7] [Metasploit पुल अनुरोध #21032 – windows/persistence/userinit_mpr_logon_script](https://github.com/rapid7/metasploit-framework/pull/21032)
- [8] [Microsoft Learn – कार्यों के लिए सुरक्षा संदर्भ](https://learn.microsoft.com/en-us/windows/win32/taskschd/security-contexts-for-running-tasks)

{{#include ../../banners/hacktricks-training.md}}
