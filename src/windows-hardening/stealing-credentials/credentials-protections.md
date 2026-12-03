# <span class="translation-source-anchor" id="windows-credentials-protections"></span>Windows क्रेडेंशियल सुरक्षा

{{#include ../../banners/hacktricks-training.md}}

## WDigest

Windows XP के साथ पेश किया गया [WDigest](<https://technet.microsoft.com/pt-pt/library/cc778868(v=ws.10).aspx?f=255&MSPPError=-2147217396>) प्रोटोकॉल, HTTP प्रोटोकॉल के ज़रिए प्रमाणीकरण के लिए बनाया गया है और **Windows XP से Windows 8.0 तक तथा Windows Server 2003 से Windows Server 2012 तक डिफ़ॉल्ट रूप से सक्षम** है। इस डिफ़ॉल्ट सेटिंग के कारण **LSASS (Local Security Authority Subsystem Service) में पासवर्ड सादे टेक्स्ट में संग्रहीत होते हैं**। हमलावर Mimikatz का उपयोग करके ये क्रेडेंशियल **निकाल सकता है**। इसके लिए यह चलाएँ:<sup>[[8]](#references)</sup>

```bash
sekurlsa::wdigest
```

इस सुविधा को **बंद या चालू करने** के लिए, _**UseLogonCredential**_ और _**Negotiate**_ रजिस्ट्री कुंजियों को ... के भीतर _**HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\SecurityProviders\WDigest**_ को "1" पर सेट करना होगा। यदि ये कुंजियाँ **मौजूद नहीं हैं या "0" पर सेट हैं**, तो WDigest **अक्षम** है:

```bash
reg query HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest /v UseLogonCredential
```

## <span class="translation-source-anchor" id="lsa-protection-pp--ppl-protected-processes"></span>LSA सुरक्षा (PP और PPL-सुरक्षित प्रक्रियाएँ)

**Protected Process (PP)** और **Protected Process Light (PPL)** , **Windows कर्नेल-स्तर की सुरक्षा व्यवस्थाएँ** हैं, जिन्हें **LSASS** जैसी संवेदनशील प्रक्रियाओं तक अनधिकृत पहुँच रोकने के लिए बनाया गया है। **Windows Vista** में पेश किया गया **PP मॉडल** मूल रूप से **DRM** लागू करने के लिए बनाया गया था और केवल **विशेष मीडिया प्रमाणपत्र** से हस्ताक्षरित बाइनरी को सुरक्षित रखने की अनुमति देता था। **PP** के रूप में चिह्नित प्रक्रिया तक केवल वे दूसरी प्रक्रियाएँ पहुँच सकती हैं जो **स्वयं भी PP हों** और जिनका **सुरक्षा स्तर समान या अधिक हो**; तब भी, विशेष रूप से अनुमति न दिए जाने पर, पहुँच के अधिकार **सीमित ही होते हैं**।

**PPL**, जिसे **Windows 8.1** में पेश किया गया, PP का अधिक लचीला संस्करण है। यह **ज़्यादा व्यापक उपयोग के मामलों** (जैसे LSASS, Defender) को सक्षम करता है और **"सुरक्षा स्तर"** प्रस्तुत करता है, जो **डिजिटल हस्ताक्षर के EKU (Enhanced Key Usage) फ़ील्ड** पर आधारित होते हैं। सुरक्षा स्तर `EPROCESS.Protection` फ़ील्ड में संग्रहीत होता है, जो `PS_PROTECTION` संरचना है और इसमें शामिल हैं:
- **Type** (`Protected` या `ProtectedLight`)
- **Signer** (जैसे `WinTcb`, `Lsa`, `Antimalware`, आदि)

यह संरचना एक बाइट में पैक होती है और निर्धारित करती है कि **कौन किस तक पहुँच सकता है**:
- **उच्चतर साइनर मान वाले, निम्नतर मान वालों तक पहुँच सकते हैं**
- **PPL, PP तक पहुँच नहीं सकते**
- **असुरक्षित प्रक्रियाएँ किसी भी PPL/PP तक नहीं पहुँच सकतीं**
  
### <span class="translation-source-anchor" id="what-you-need-to-know-from-an-offensive-perspective"></span>आक्रामक सुरक्षा के नज़रिए से आपको क्या जानना चाहिए

- जब **LSASS, PPL के रूप में चलता है**, तो सामान्य व्यवस्थापक संदर्भ से `OpenProcess(PROCESS_VM_READ | QUERY_INFORMATION)` का उपयोग करके उसे खोलने के प्रयास **`0x5 (Access Denied)` के साथ विफल होते हैं**, भले ही `SeDebugPrivilege` सक्षम हो।
- आप **LSASS का सुरक्षा स्तर जाँच** Process Hacker जैसे टूल से या प्रोग्राम के ज़रिए `EPROCESS.Protection` मान पढ़कर कर सकते हैं।
- आमतौर पर LSASS में `PsProtectedSignerLsa-Light` (`0x41`) होगा, जिसे **केवल उच्च-स्तरीय साइनर से हस्ताक्षरित प्रक्रियाएँ** ही ऐक्सेस कर सकती हैं, जैसे `WinTcb` (`0x61` या `0x62`)।
- PPL **केवल यूज़र-लैंड तक सीमित प्रतिबंध** है; **कर्नेल-स्तर का कोड इसे पूरी तरह बायपास कर सकता है**।
- LSASS का PPL होना **क्रेडेंशियल डंपिंग को नहीं रोकता, यदि आप कर्नेल शेलकोड चला सकते हैं** या **उचित ऐक्सेस वाली उच्च-विशेषाधिकार प्राप्त प्रक्रिया का लाभ उठा सकते हैं**।
- **PPL सेट करने या हटाने** के लिए रीबूट या **Secure Boot/UEFI सेटिंग्स** की ज़रूरत होती है; ये रजिस्ट्री परिवर्तन वापस लेने के बाद भी PPL सेटिंग को बनाए रख सकती हैं।
  
### <span class="translation-source-anchor" id="create-a-ppl-process-at-launch-documented-api"></span>प्रारंभ के समय PPL प्रक्रिया बनाएँ (दस्तावेज़ीकृत API)

Windows, एक्सटेंडेड स्टार्टअप एट्रिब्यूट सूची का उपयोग करके चाइल्ड प्रक्रिया बनाते समय उसके लिए Protected Process Light स्तर का अनुरोध करने का दस्तावेज़ीकृत तरीका उपलब्ध कराता है। इससे हस्ताक्षर की आवश्यकताएँ बायपास नहीं होतीं—लक्षित इमेज पर अनुरोधित साइनर वर्ग के लिए हस्ताक्षर होना चाहिए।

C/C++ में न्यूनतम प्रक्रिया:

```c
// Request a PPL protection level for the child process at creation time
// Requires Windows 8.1+ and a properly signed image for the selected level
#include <windows.h>

int wmain(int argc, wchar_t **argv) {
    STARTUPINFOEXW si = {0};
    PROCESS_INFORMATION pi = {0};
    si.StartupInfo.cb = sizeof(si);

    SIZE_T attrSize = 0;
    InitializeProcThreadAttributeList(NULL, 1, 0, &attrSize);
    si.lpAttributeList = (PPROC_THREAD_ATTRIBUTE_LIST)HeapAlloc(GetProcessHeap(), 0, attrSize);
    if (!si.lpAttributeList) return 1;

    if (!InitializeProcThreadAttributeList(si.lpAttributeList, 1, 0, &attrSize)) return 1;

    DWORD level = PROTECTION_LEVEL_ANTIMALWARE_LIGHT; // or WINDOWS_LIGHT/LSA_LIGHT/WINTCB_LIGHT
    if (!UpdateProcThreadAttribute(
            si.lpAttributeList, 0,
            PROC_THREAD_ATTRIBUTE_PROTECTION_LEVEL,
            &level, sizeof(level), NULL, NULL)) {
        return 1;
    }

    DWORD flags = EXTENDED_STARTUPINFO_PRESENT;
    if (!CreateProcessW(L"C\\Windows\\System32\\notepad.exe", NULL, NULL, NULL, FALSE,
                        flags, NULL, NULL, &si.StartupInfo, &pi)) {
        // If the image isn't signed appropriately for the requested level,
        // CreateProcess will fail with ERROR_INVALID_IMAGE_HASH (577).
        return 1;
    }

    // cleanup
    DeleteProcThreadAttributeList(si.lpAttributeList);
    HeapFree(GetProcessHeap(), 0, si.lpAttributeList);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return 0;
}
```

टिप्पणियाँ और सीमाएँ:
- `STARTUPINFOEX` को `InitializeProcThreadAttributeList` और `UpdateProcThreadAttribute(PROC_THREAD_ATTRIBUTE_PROTECTION_LEVEL, ...)` के साथ इस्तेमाल करें, फिर `CreateProcess*` को `EXTENDED_STARTUPINFO_PRESENT` पास करें।<sup>[[2]](#references)[[3]](#references)[[4]](#references)</sup>
- सुरक्षा `DWORD` को `PROTECTION_LEVEL_WINTCB_LIGHT`, `PROTECTION_LEVEL_WINDOWS`, `PROTECTION_LEVEL_WINDOWS_LIGHT`, `PROTECTION_LEVEL_ANTIMALWARE_LIGHT` या `PROTECTION_LEVEL_LSA_LIGHT` जैसे स्थिरांकों पर सेट किया जा सकता है।
- चाइल्ड प्रक्रिया केवल तभी PPL के रूप में शुरू होती है, जब उसकी इमेज पर उस साइनर वर्ग के लिए हस्ताक्षर हों; अन्यथा प्रक्रिया निर्माण विफल हो जाता है, आमतौर पर `ERROR_INVALID_IMAGE_HASH (577)` / `STATUS_INVALID_IMAGE_HASH (0xC0000428)` के साथ।
- यह बायपास नहीं है—यह उपयुक्त रूप से हस्ताक्षरित इमेज के लिए बनाया गया समर्थित API है। टूल को अधिक सुरक्षित बनाने या PPL-सुरक्षित कॉन्फ़िगरेशन की पुष्टि करने के लिए उपयोगी।

न्यूनतम लोडर का उपयोग करके CLI का उदाहरण:<sup>[[1]](#references)</sup>
- Antimalware साइनर: `CreateProcessAsPPL.exe 3 C:\Tools\agent.exe --svc`
- LSA-light साइनर: `CreateProcessAsPPL.exe 4 C:\Windows\System32\notepad.exe`

**PPL सुरक्षा को बायपास करने के विकल्प:**

यदि आप PPL के बावजूद LSASS डंप करना चाहते हैं, तो आपके पास 3 मुख्य विकल्प हैं:
1. **हस्ताक्षरित कर्नेल ड्राइवर (उदाहरण के लिए, Mimikatz + mimidrv.sys) का उपयोग करके** **LSASS का सुरक्षा फ़्लैग हटाएँ**:

![Mimikatz mimidrv ड्राइवर का आउटपुट, जिसमें क्रेडेंशियल सुरक्षा के साथ अंतःक्रिया दिखाई गई है](../../images/mimidrv.png)

2. कस्टम कर्नेल कोड चलाने और सुरक्षा निष्क्रिय करने के लिए **अपना असुरक्षित ड्राइवर लाएँ (BYOVD)**। **PPLKiller**, **gdrv-loader** या **kdmapper** जैसे टूल से यह संभव हो जाता है।
3. किसी अन्य प्रक्रिया (उदाहरण के लिए, AV प्रक्रिया) से **मौजूदा LSASS हैंडल चुराएँ** , जिसके पास वह खुला हो, फिर उसे अपनी प्रक्रिया में **डुप्लिकेट** करें। यही `pypykatz live lsa --method handledup` तकनीक का आधार है।
4. **किसी विशेषाधिकार-प्राप्त प्रक्रिया का दुरुपयोग करें** , जो आपको उसके एड्रेस स्पेस में या किसी अन्य विशेषाधिकार-प्राप्त प्रक्रिया के भीतर मनमाना कोड लोड करने देगी और इस तरह PPL प्रतिबंधों को प्रभावी रूप से बायपास करेगी। इसका उदाहरण [bypassing-lsa-protection-in-userland](https://blog.scrt.ch/2021/04/22/bypassing-lsa-protection-in-userland/) या [https://github.com/itm4n/PPLdump](https://github.com/itm4n/PPLdump) में देखें।

**LSASS के लिए LSA सुरक्षा (PPL/PP) की मौजूदा स्थिति जाँचें**:

```bash
reg query HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\LSA /v RunAsPPL
```

**`mimikatz privilege::debug sekurlsa::logonpasswords`** चलाने पर, इस सुरक्षा के कारण संभवतः `0x00000005` त्रुटि कोड के साथ विफलता होगी।

- इस जाँच के बारे में अधिक जानकारी के लिए [https://itm4n.github.io/lsass-runasppl/](https://itm4n.github.io/lsass-runasppl/)<sup>[[5]](#references)</sup>


## <span class="translation-source-anchor" id="credential-guard"></span>क्रेडेंशियल गार्ड

**क्रेडेंशियल गार्ड**, जो केवल **Windows 10 (Enterprise और Education संस्करणों)** में उपलब्ध एक सुविधा है, **वर्चुअल सिक्योर मोड (VSM)** और **वर्चुअलाइज़ेशन-आधारित सुरक्षा (VBS)** का उपयोग करके मशीन क्रेडेंशियल की सुरक्षा बढ़ाता है। यह CPU वर्चुअलाइज़ेशन एक्सटेंशन का उपयोग करके मुख्य ऑपरेटिंग सिस्टम की पहुँच से दूर, एक सुरक्षित मेमोरी क्षेत्र में प्रमुख प्रक्रियाओं को अलग रखता है। यह पृथक्करण सुनिश्चित करता है कि कर्नेल भी VSM की मेमोरी तक नहीं पहुँच सकता, जिससे क्रेडेंशियल **पास-द-हैश** जैसे हमलों से प्रभावी रूप से सुरक्षित रहते हैं। **लोकल सिक्योरिटी अथॉरिटी (LSA)** इस सुरक्षित परिवेश में एक ट्रस्टलेट के रूप में काम करती है, जबकि मुख्य OS में **LSASS** प्रक्रिया केवल VSM की LSA के साथ संचार करती है।

डिफ़ॉल्ट रूप से, **क्रेडेंशियल गार्ड** सक्रिय नहीं होता और इसे संगठन में मैन्युअल रूप से सक्रिय करना आवश्यक है। **Mimikatz** जैसे टूल से सुरक्षा बढ़ाने के लिए यह महत्वपूर्ण है, क्योंकि ये टूल क्रेडेंशियल निकालने में बाधित होते हैं। हालाँकि, लॉगिन प्रयासों के दौरान स्पष्ट पाठ में क्रेडेंशियल कैप्चर करने के लिए कस्टम **सिक्योरिटी सपोर्ट प्रोवाइडर (SSP)** जोड़कर अब भी कमज़ोरियों का फायदा उठाया जा सकता है।

_**LsaCfgFlags**_ रजिस्ट्री कुंजी की जाँच करके **क्रेडेंशियल गार्ड** की सक्रियता की स्थिति सत्यापित की जा सकती है, जो _**HKLM\System\CurrentControlSet\Control\LSA**_ के अंतर्गत है। "**1**" का मान **UEFI लॉक** के साथ सक्रियता दर्शाता है, "**2**" बिना लॉक के सक्रियता दर्शाता है, और "**0**" का अर्थ है कि यह सक्षम नहीं है। यह रजिस्ट्री जाँच एक मज़बूत संकेतक है, लेकिन क्रेडेंशियल गार्ड सक्षम करने का एकमात्र चरण नहीं है। इस सुविधा को सक्षम करने के लिए विस्तृत मार्गदर्शन और PowerShell स्क्रिप्ट ऑनलाइन उपलब्ध हैं।

```bash
reg query HKLM\System\CurrentControlSet\Control\LSA /v LsaCfgFlags
```

Windows 10 में **क्रेडेंशियल गार्ड** सक्षम करने और **Windows 11 Enterprise और Education (संस्करण 22H2)** के संगत सिस्टमों में इसे अपने-आप सक्रिय करने के बारे में पूरी जानकारी और निर्देशों के लिए, [Microsoft का दस्तावेज़](https://docs.microsoft.com/en-us/windows/security/identity-protection/credential-guard/credential-guard-manage) देखें।<sup>[[9]](#references)</sup>

क्रेडेंशियल कैप्चर करने के लिए कस्टम SSP लागू करने के बारे में अधिक जानकारी [इस गाइड](../active-directory-methodology/custom-ssp.md) में दी गई है।

## <span class="translation-source-anchor" id="rdp-restrictedadmin-mode"></span>RDP RestrictedAdmin मोड

**Windows 8.1 और Windows Server 2012 R2** में _**RDP के लिए Restricted Admin मोड**_ सहित कई नई सुरक्षा सुविधाएँ प्रस्तुत की गईं। यह मोड [**पास-द-हैश**](https://blog.ahasayen.com/pass-the-hash/) हमलों से जुड़े जोखिमों को कम करके सुरक्षा बढ़ाने के लिए बनाया गया था।

परंपरागत रूप से, RDP के ज़रिए किसी दूरस्थ कंप्यूटर से कनेक्ट करते समय, आपके क्रेडेंशियल लक्ष्य मशीन पर संग्रहीत होते हैं। इससे सुरक्षा का बड़ा जोखिम पैदा होता है, विशेषकर तब जब अधिक विशेषाधिकार वाले खातों का उपयोग किया जाता है। हालाँकि, _**Restricted Admin मोड**_ की शुरुआत के बाद यह जोखिम काफ़ी कम हो जाता है।

**mstsc.exe /RestrictedAdmin** कमांड का उपयोग करके RDP कनेक्शन शुरू करने पर, दूरस्थ कंप्यूटर से प्रमाणीकरण आपके क्रेडेंशियल वहाँ संग्रहीत किए बिना किया जाता है। यह तरीका सुनिश्चित करता है कि मैलवेयर संक्रमण होने पर या किसी दुर्भावनापूर्ण उपयोगकर्ता द्वारा रिमोट सर्वर तक पहुँच प्राप्त करने पर, आपके क्रेडेंशियल्स से छेड़छाड़ नहीं होगी, क्योंकि वे सर्वर पर संग्रहीत नहीं होते।

यह ध्यान रखना महत्वपूर्ण है कि **प्रतिबंधित एडमिन मोड** में, RDP सत्र से नेटवर्क संसाधनों तक पहुँचने के प्रयासों में आपके व्यक्तिगत क्रेडेंशियल्स का उपयोग नहीं होगा; इसके बजाय, **मशीन की पहचान** का उपयोग किया जाएगा।

यह सुविधा रिमोट डेस्कटॉप कनेक्शनों को सुरक्षित करने और सुरक्षा उल्लंघन की स्थिति में संवेदनशील जानकारी को उजागर होने से बचाने की दिशा में एक महत्वपूर्ण कदम है।

![क्रेडेंशियल निकालने के संदर्भ में Windows RAM मेमोरी का आरेख](../../images/RAM.png)

अधिक विस्तृत जानकारी के लिए [इस स्रोत](https://blog.ahasayen.com/restricted-admin-mode-for-rdp/) पर जाएँ।<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="cached-credentials"></span>कैश किए गए क्रेडेंशियल्स

Windows **डोमेन क्रेडेंशियल्स** को **लोकल सिक्योरिटी अथॉरिटी (LSA)** के माध्यम से सुरक्षित रखता है, जो **Kerberos** और **NTLM** जैसे सुरक्षा प्रोटोकॉल के साथ लॉगऑन प्रक्रियाओं का समर्थन करता है। Windows की एक प्रमुख विशेषता **पिछले दस डोमेन लॉगिन** को कैश करने की क्षमता है, ताकि उपयोगकर्ता अपने कंप्यूटर तक पहुँच सकें, भले ही **डोमेन नियंत्रक ऑफ़लाइन** हो—यह उन लैपटॉप उपयोगकर्ताओं के लिए विशेष रूप से उपयोगी है जो अक्सर अपनी कंपनी के नेटवर्क से दूर रहते हैं।

कैश किए गए लॉगिन की संख्या को एक विशिष्ट **रजिस्ट्री कुंजी या समूह नीति** के माध्यम से समायोजित किया जा सकता है। इस सेटिंग को देखने या बदलने के लिए निम्नलिखित कमांड का उपयोग किया जाता है:

```bash
reg query "HKEY_LOCAL_MACHINE\SOFTWARE\MICROSOFT\WINDOWS NT\CURRENTVERSION\WINLOGON" /v CACHEDLOGONSCOUNT
```

इन कैश किए गए क्रेडेंशियल्स तक पहुँच सख्ती से नियंत्रित होती है; इन्हें देखने के लिए आवश्यक अनुमतियाँ केवल **SYSTEM** खाते के पास होती हैं। इस जानकारी तक पहुँचने के इच्छुक प्रशासकों को SYSTEM उपयोगकर्ता के विशेषाधिकारों के साथ ऐसा करना होगा। क्रेडेंशियल्स यहाँ संग्रहीत होते हैं: `HKEY_LOCAL_MACHINE\SECURITY\Cache`

इन कैश किए गए क्रेडेंशियल्स को निकालने के लिए **Mimikatz** का उपयोग `lsadump::cache` कमांड के साथ किया जा सकता है।

अधिक जानकारी के लिए, मूल [स्रोत](http://juggernaut.wikidot.com/cached-credentials) में व्यापक विवरण दिया गया है।<sup>[[7]](#references)</sup>

## <span class="translation-source-anchor" id="protected-users"></span>संरक्षित उपयोगकर्ता

**संरक्षित उपयोगकर्ता समूह** की सदस्यता उपयोगकर्ताओं के लिए कई सुरक्षा सुधार प्रदान करती है, जिससे क्रेडेंशियल चोरी और दुरुपयोग के विरुद्ध उच्च स्तर की सुरक्षा सुनिश्चित होती है:

- **क्रेडेंशियल प्रतिनिधिकरण (CredSSP)**: भले ही **डिफ़ॉल्ट क्रेडेंशियल्स के प्रतिनिधिकरण की अनुमति दें** वाली समूह नीति सेटिंग सक्षम हो, संरक्षित उपयोगकर्ताओं के सादा-पाठ क्रेडेंशियल्स कैश नहीं किए जाएँगे।
- **Windows Digest**: **Windows 8.1 और Windows Server 2012 R2** से शुरू होकर, Windows Digest की स्थिति कुछ भी हो, सिस्टम संरक्षित उपयोगकर्ताओं के सादा-पाठ क्रेडेंशियल्स कैश नहीं करेगा।
- **NTLM**: सिस्टम संरक्षित उपयोगकर्ताओं के सादा-पाठ क्रेडेंशियल्स या NT वन-वे फ़ंक्शन (NTOWF) कैश नहीं करेगा।
- **Kerberos**: संरक्षित उपयोगकर्ताओं के लिए, Kerberos प्रमाणीकरण **DES** या **RC4 कुंजियाँ** नहीं बनाएगा और न ही प्रारंभिक टिकट-ग्रांटिंग टिकट (TGT) प्राप्त करने के बाद सादा-पाठ क्रेडेंशियल्स या दीर्घकालिक कुंजियाँ कैश करेगा।
- **ऑफ़लाइन साइन-इन**: साइन-इन या अनलॉक करने पर संरक्षित उपयोगकर्ताओं के लिए कैश किया गया सत्यापनकर्ता नहीं बनाया जाएगा, यानी इन खातों के लिए ऑफ़लाइन साइन-इन समर्थित नहीं है।

ये सुरक्षा उपाय उसी क्षण सक्रिय हो जाते हैं जब **संरक्षित उपयोगकर्ता समूह** का कोई सदस्य डिवाइस में साइन इन करता है। इससे यह सुनिश्चित होता है कि क्रेडेंशियल्स से छेड़छाड़ के विभिन्न तरीकों से बचाव के लिए महत्वपूर्ण सुरक्षा उपाय लागू हों।

अधिक विस्तृत जानकारी के लिए आधिकारिक [दस्तावेज़](https://docs.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/protected-users-security-group) देखें।<sup>[[10]](#references)</sup>

**तालिका, स्रोत:** [**दस्तावेज़**](https://docs.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/appendix-c--protected-accounts-and-groups-in-active-directory).<sup>[[11]](#references)</sup>

| Windows Server 2003 का प्रारंभिक रिलीज़ (RTM) | विंडोज़ सर्वर 2003 SP1+ | <p>Windows सर्वर 2012,<br>Windows सर्वर 2008 R2,<br>Windows सर्वर 2008</p> | विंडोज़ सर्वर 2016          |
| ----------------------- | ------------------------ | ----------------------------------------------------------------------------- | ---------------------------- |
| खाता ऑपरेटर       | खाता ऑपरेटर        | खाता ऑपरेटर                                                             | खाता ऑपरेटर            |
| व्यवस्थापक           | व्यवस्थापक            | व्यवस्थापक                                                                 | व्यवस्थापक                |
| व्यवस्थापक          | व्यवस्थापक           | व्यवस्थापक                                                                | व्यवस्थापक               |
| बैकअप ऑपरेटर        | बैकअप ऑपरेटर         | बैकअप ऑपरेटर                                                              | बैकअप ऑपरेटर             |
| प्रमाणपत्र प्रकाशक         |                          |                                                                               |                              |
| डोमेन व्यवस्थापक           | डोमेन व्यवस्थापक            | डोमेन व्यवस्थापक                                                                 | डोमेन व्यवस्थापक                |
| डोमेन नियंत्रक      | डोमेन नियंत्रक       | डोमेन नियंत्रक                                                            | डोमेन नियंत्रक           |
| एंटरप्राइज़ व्यवस्थापक       | एंटरप्राइज़ व्यवस्थापक        | एंटरप्राइज़ व्यवस्थापक                                                             | एंटरप्राइज़ व्यवस्थापक            |
|                         |                          |                                                                               | एंटरप्राइज़ कुंजी व्यवस्थापक        |
|                         |                          |                                                                               | कुंजी व्यवस्थापक                   |
| Krbtgt                  | Krbtgt                   | Krbtgt                                                                        | Krbtgt                       |
| प्रिंट ऑपरेटर         | प्रिंट ऑपरेटर          | प्रिंट ऑपरेटर                                                               | प्रिंट ऑपरेटर              |
|                         |                          | केवल-पढ़ने योग्य डोमेन नियंत्रक                                                  | केवल-पढ़ने योग्य डोमेन नियंत्रक |
| प्रतिकृति करने वाला              | प्रतिकृति करने वाला               | प्रतिकृति करने वाला                                                                    | प्रतिकृति करने वाला                   |
| स्कीमा व्यवस्थापक           | स्कीमा एडमिन्स            | स्कीमा एडमिन्स                                                                 | स्कीमा एडमिन्स                |
| सर्वर ऑपरेटर        | सर्वर ऑपरेटर         | सर्वर ऑपरेटर                                                              | सर्वर ऑपरेटर             |

## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [CreateProcessAsPPL – न्यूनतम PPL प्रक्रिया लॉन्चर](https://github.com/2x7EQ13/CreateProcessAsPPL)
- [2] [STARTUPINFOEX संरचना (Win32 API)](https://learn.microsoft.com/en-us/windows/win32/api/winbase/ns-winbase-startupinfoexw)
- [3] [InitializeProcThreadAttributeList (Win32 API)](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-initializeprocthreadattributelist)
- [4] [UpdateProcThreadAttribute (Win32 API)](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-updateprocthreadattribute)
- [5] [LSASS RunAsPPL – पृष्ठभूमि और आंतरिक कार्यप्रणाली](https://itm4n.github.io/lsass-runasppl/)
- [6] [RDP के लिए प्रतिबंधित एडमिन मोड](https://blog.ahasayen.com/restricted-admin-mode-for-rdp/)
- [7] [कैश किए गए क्रेडेंशियल - Juggernaut AppSec Wiki](http://juggernaut.wikidot.com/cached-credentials)
- [8] [WDigest प्रमाणीकरण (Microsoft TechNet)](<https://technet.microsoft.com/pt-pt/library/cc778868(v=ws.10).aspx?f=255&MSPPError=-2147217396>)
- [9] [Windows Defender Credential Guard प्रबंधित करें (Microsoft Learn)](https://docs.microsoft.com/en-us/windows/security/identity-protection/credential-guard/credential-guard-manage)
- [10] [Protected Users सुरक्षा समूह (Microsoft Learn)](https://docs.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/protected-users-security-group)
- [11] [परिशिष्ट C: Active Directory में संरक्षित खाते और समूह (Microsoft Learn)](https://docs.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/appendix-c--protected-accounts-and-groups-in-active-directory)

{{#include ../../banners/hacktricks-training.md}}
