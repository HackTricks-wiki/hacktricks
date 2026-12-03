# <span class="translation-source-anchor" id="windows-service-triggers-enumeration-and-abuse"></span>Windows सेवा ट्रिगर: गणना और दुरुपयोग

{{#include ../../banners/hacktricks-training.md}}

Windows सेवा ट्रिगर, Service Control Manager (SCM) को किसी शर्त के पूरा होने पर सेवा शुरू/बंद करने देते हैं (जैसे, IP पता उपलब्ध हो जाना, नामित पाइप कनेक्शन का प्रयास किया जाना, ETW इवेंट प्रकाशित होना)। लक्ष्य सेवा पर आपके पास SERVICE_START अधिकार न होने पर भी, उसके ट्रिगर को सक्रिय करके आप उसे शुरू कर सकते हैं।<sup>[[1]](#references)</sup>

यह पृष्ठ हमलावरों के लिए उपयोगी गणना और आम ट्रिगर सक्रिय करने के आसान तरीकों पर केंद्रित है।

> सुझाव: किसी अंतर्निहित विशेषाधिकार-प्राप्त सेवा (जैसे, RemoteRegistry, WebClient/WebDAV, EFS) को शुरू करने से नए RPC/नामित-पाइप लिसनर सामने आ सकते हैं और आगे की दुरुपयोग शृंखलाओं का रास्ता खुल सकता है।

## <span class="translation-source-anchor" id="enumerating-service-triggers"></span>सेवा ट्रिगर की गणना

- sc.exe (स्थानीय)
  - किसी सेवा के ट्रिगर सूचीबद्ध करें: `sc.exe qtriggerinfo <ServiceName>`
- रजिस्ट्री (स्थानीय)
  - ट्रिगर यहाँ मौजूद होते हैं: `HKLM\SYSTEM\CurrentControlSet\Services\<ServiceName>\TriggerInfo`
  - पुनरावर्ती रूप से डंप करें: `reg query HKLM\SYSTEM\CurrentControlSet\Services\<ServiceName>\TriggerInfo /s`
- Win32 API (स्थानीय)
  - SERVICE_TRIGGER_INFO प्राप्त करने के लिए SERVICE_CONFIG_TRIGGER_INFO (8) के साथ QueryServiceConfig2 को कॉल करें।
    - दस्तावेज़: QueryServiceConfig2[W/A] और SERVICE_TRIGGER/SERVICE_TRIGGER_SPECIFIC_DATA<sup>[[2]](#references)</sup>
- MS‑SCMR पर RPC (रिमोट)
  - MS‑SCMR का उपयोग करके ट्रिगर जानकारी प्राप्त करने के लिए SCM से दूरस्थ रूप से पूछताछ की जा सकती है। TrustedSec का Titanis यह सुविधा देता है: `Scm.exe qtriggers`.
  - Impacket, msrpc MS-SCMR में संरचनाएँ परिभाषित करता है; उनका उपयोग करके आप दूरस्थ पूछताछ लागू कर सकते हैं।<sup>[[1]](#references)[[3]](#references)[[4]](#references)</sup>
- PowerShell (थोक गणना)
  - `TriggerInfo` कुंजी दिखाने वाली हर सेवा को तुरंत सूचीबद्ध करें:
    ```powershell
    Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' |
      Where-Object { Test-Path "$($_.PSPath)\TriggerInfo" } |
      ForEach-Object { sc.exe qtriggerinfo $_.PSChildName }
    ```
- PowerShell (प्रोग्रामेटिक)
  - James Forshaw का `NtObjectManager` मॉड्यूल, `sc.exe` के आउटपुट को स्क्रैप किए बिना ट्रिगर मेटाडेटा को पार्स करने के लिए `Get-Win32ServiceTrigger` उपलब्ध कराता है।

## <span class="translation-source-anchor" id="high-value-trigger-types-and-how-to-activate-them"></span>उच्च-मूल्य वाले ट्रिगर प्रकार और उन्हें सक्रिय करने के तरीके

### <span class="translation-source-anchor" id="network-endpoint-triggers"></span>नेटवर्क एंडपॉइंट ट्रिगर

जब कोई क्लाइंट IPC एंडपॉइंट से संपर्क करने का प्रयास करता है, तो ये सेवा शुरू कर देते हैं। कम विशेषाधिकार वाले उपयोगकर्ताओं के लिए ये उपयोगी हैं, क्योंकि आपके क्लाइंट के वास्तव में कनेक्ट होने से पहले SCM सेवा को अपने आप शुरू कर देगा।<sup>[[1]](#references)</sup>

- नामित पाइप ट्रिगर
  - व्यवहार: क्लाइंट कनेक्शन का प्रयास \\.\pipe\<PipeName> SCM को सेवा शुरू करने के लिए प्रेरित करता है, ताकि वह सुनना शुरू कर सके।
  - सक्रियण (PowerShell):
    ```powershell
    $pipe = new-object System.IO.Pipes.NamedPipeClientStream('.', 'PipeNameFromTrigger', [System.IO.Pipes.PipeDirection]::InOut)
    try { $pipe.Connect(1000) } catch {}
    $pipe.Dispose()
    ```
  - आंतरिक जानकारी: नामित-पाइप ट्रिगर के पीछे `npsvctrig.sys` होता है—यह एक फ़ाइलसिस्टम मिनिफ़िल्टर है, जो पंजीकृत ट्रिगर पाइप नामों को खोलने के प्रयासों पर नज़र रखता है। इसीलिए पाइप पर खोलने का प्रयास सेवा को शुरू कर सकता है, इससे पहले कि सेवा ने स्वयं पाइप बनाया हो या उस पर सुनना शुरू किया हो।<sup>[[5]](#references)</sup>
  - यह भी देखें: शुरू होने के बाद दुरुपयोग के लिए नामित पाइप क्लाइंट प्रतिरूपण।

- RPC एंडपॉइंट ट्रिगर (Endpoint Mapper)
  - व्यवहार: किसी सेवा से जुड़े इंटरफ़ेस UUID के लिए Endpoint Mapper (EPM, TCP/135) से क्वेरी करने पर SCM सेवा को शुरू करता है, ताकि वह अपना एंडपॉइंट पंजीकृत कर सके।
  - सक्रियण (Impacket):
    ```bash
    # Queries local EPM; replace UUID with the service interface GUID
    python3 rpcdump.py @127.0.0.1 -uuid <INTERFACE-UUID>
    ```

### <span class="translation-source-anchor" id="custom-etw-triggers"></span>कस्टम (ETW) ट्रिगर

कोई सेवा किसी ETW प्रोवाइडर/इवेंट से जुड़ा ट्रिगर पंजीकृत कर सकती है। यदि कोई अतिरिक्त फ़िल्टर (कीवर्ड/स्तर/बाइनरी/स्ट्रिंग) कॉन्फ़िगर न हों, तो उस प्रोवाइडर का कोई भी इवेंट सेवा शुरू कर देगा।<sup>[[1]](#references)</sup>

- उदाहरण (WebClient/WebDAV): प्रोवाइडर {22B6D684-FA63-4578-87C9-EFFCBE6643C7}<sup>[[6]](#references)</sup>
  - ट्रिगर की सूची देखें: `sc.exe qtriggerinfo webclient`
  - पुष्टि करें कि प्रोवाइडर पंजीकृत है: `logman query providers | findstr /I 22b6d684-fa63-4578-87c9-effcbe6643c7`
  - मेल खाते इवेंट भेजने के लिए आम तौर पर ऐसे कोड की ज़रूरत होती है जो उस प्रोवाइडर में लॉग करे; यदि कोई फ़िल्टर नहीं हैं, तो कोई भी इवेंट पर्याप्त है।
  - प्रोवाइडर को सक्रिय करने के लिए C का न्यूनतम रूप (जब कोई अतिरिक्त ETW फ़िल्टर कॉन्फ़िगर न हों):
    ```c
    GUID g = {0x22B6D684,0xFA63,0x4578,{0x87,0xC9,0xEF,0xFC,0xBE,0x66,0x43,0xC7}};
    REGHANDLE h; EVENT_DESCRIPTOR d;
    EventRegister(&g, NULL, NULL, &h);
    EventDescCreate(&d, 1, 0, 0, 4, 0, 0, 0);
    EventWrite(h, &d, 0, NULL);
    EventUnregister(h);
    ```

### <span class="translation-source-anchor" id="group-policy-triggers"></span>समूह नीति ट्रिगर

उपप्रकार: मशीन/उपयोगकर्ता। डोमेन से जुड़े उन होस्ट पर जहाँ संबंधित नीति मौजूद हो, ट्रिगर बूट के समय चलता है। केवल `gpupdate` चलाने से बदलाव के बिना ट्रिगर नहीं होगा, लेकिन:<sup>[[1]](#references)</sup>

- सक्रियण: `gpupdate /force`
  - यदि संबंधित नीति प्रकार मौजूद है, तो इससे ट्रिगर विश्वसनीय रूप से सक्रिय होता है और सेवा शुरू हो जाती है।

### <span class="translation-source-anchor" id="ip-address-available"></span>IP पता उपलब्ध

पहला IP पता मिलने पर (या आख़िरी पता खोने पर) सक्रिय होता है। अक्सर बूट के समय सक्रिय होता है।<sup>[[1]](#references)</sup>

- सक्रियण: दोबारा सक्रिय करने के लिए कनेक्टिविटी को चालू-बंद करें, उदाहरण के लिए:
  ```cmd
  netsh interface set interface name="Ethernet" admin=disabled
  netsh interface set interface name="Ethernet" admin=enabled
  ```

### <span class="translation-source-anchor" id="device-interface-arrival"></span>डिवाइस इंटरफ़ेस का आना

मेल खाते डिवाइस इंटरफ़ेस के आने पर सेवा शुरू करता है। यदि कोई डेटा आइटम निर्दिष्ट न हो, तो ट्रिगर उपप्रकार GUID से मेल खाने वाला कोई भी डिवाइस इसे सक्रिय कर देगा। बूट के समय और हॉट-प्लग होने पर इसकी जाँच की जाती है।<sup>[[1]](#references)</sup>

- सक्रियण: ट्रिगर उपप्रकार में निर्दिष्ट क्लास/हार्डवेयर आईडी से मेल खाने वाला कोई उपकरण (भौतिक या वर्चुअल) जोड़ें/लगाएँ।

### <span class="translation-source-anchor" id="domain-join-state"></span>डोमेन जॉइन स्थिति

MSDN की भ्रामक शब्दावली के बावजूद, यह बूट के समय डोमेन स्थिति का मूल्यांकन करता है:<sup>[[1]](#references)</sup>
- DOMAIN_JOIN_GUID → डोमेन से जुड़ा होने पर सेवा शुरू करें
- DOMAIN_LEAVE_GUID → सेवा केवल तभी शुरू करें जब डोमेन से जुड़ा हुआ न हो

### <span class="translation-source-anchor" id="system-state-change--wnf-undocumented"></span>सिस्टम स्थिति परिवर्तन – WNF (अदस्तावेज़ित)

कुछ सेवाएँ अदस्तावेज़ित WNF-आधारित ट्रिगर (SERVICE_TRIGGER_TYPE 0x7) इस्तेमाल करती हैं। सक्रियण के लिए संबंधित WNF स्थिति प्रकाशित करना आवश्यक है; विशिष्टताएँ स्थिति के नाम पर निर्भर करती हैं। पृष्ठभूमि जानकारी: Windows Notification Facility के आंतरिक कार्य।

### <span class="translation-source-anchor" id="aggregate-service-triggers-undocumented"></span>एकत्रित सेवा ट्रिगर (अदस्तावेज़ित)

Windows 11 में कुछ सेवाओं (जैसे, CDPSvc) के लिए यह देखा गया है। एकत्रित कॉन्फ़िगरेशन यहाँ संग्रहीत होता है:

- HKLM\SYSTEM\CurrentControlSet\Control\ServiceAggregatedEvents

किसी सेवा का Trigger मान एक GUID होता है; उस GUID वाली सबकी उस एकत्रित इवेंट को परिभाषित करती है। किसी भी घटक इवेंट को ट्रिगर करने से सेवा शुरू हो जाती है।<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="firewall-port-event-quirks-and-dos-risk"></span>फ़ायरवॉल पोर्ट इवेंट (विषमताएँ और DoS जोखिम)

देखा गया है कि किसी खास पोर्ट/प्रोटोकॉल तक सीमित ट्रिगर, केवल निर्दिष्ट पोर्ट में बदलाव पर नहीं, बल्कि फ़ायरवॉल के किसी भी नियम में बदलाव (अक्षम करना/हटाना/जोड़ना) होने पर शुरू हो जाता है। इससे भी बुरा यह है कि प्रोटोकॉल के बिना पोर्ट कॉन्फ़िगर करने से रीबूट के दौरान BFE स्टार्टअप दूषित हो सकता है, जिससे कई सेवाएँ विफल हो सकती हैं और फ़ायरवॉल प्रबंधन बाधित हो सकता है। अत्यधिक सावधानी बरतें।<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="practical-workflow"></span>व्यावहारिक कार्यप्रवाह

1) दिलचस्प सेवाओं (RemoteRegistry, WebClient, EFS, …) पर ट्रिगर की सूची बनाएँ:
- `sc.exe qtriggerinfo <Service>`
- `reg query HKLM\SYSTEM\CurrentControlSet\Services\<Service>\TriggerInfo /s`

2) यदि Network Endpoint ट्रिगर मौजूद हो:
- Named pipe → \\.\pipe\<PipeName> को क्लाइंट के रूप में खोलने का प्रयास करें
- RPC endpoint → इंटरफ़ेस UUID के लिए Endpoint Mapper लुकअप करें

3) यदि ETW ट्रिगर मौजूद हो:
- `sc.exe qtriggerinfo` से प्रदाता और फ़िल्टर जाँचें; यदि कोई फ़िल्टर नहीं है, तो उस प्रदाता का कोई भी इवेंट सेवा शुरू कर देगा

4) Group Policy/IP/Device/Domain ट्रिगर के लिए:
- पर्यावरणीय उपाय आज़माएँ: `gpupdate /force`, NIC को टॉगल करें, डिवाइस को हॉट-प्लग करें, आदि।

## <span class="translation-source-anchor" id="related"></span>संबंधित

- Named Pipe ट्रिगर के ज़रिए कोई विशेषाधिकार-प्राप्त सेवा शुरू करने के बाद, आप उसका प्रतिरूपण कर सकते हैं:

{{#ref}}
named-pipe-client-impersonation.md
{{#endref}}

## <span class="translation-source-anchor" id="quick-command-recap"></span>कमांड का त्वरित पुनरावलोकन

- ट्रिगर सूचीबद्ध करें (स्थानीय): `sc.exe qtriggerinfo <Service>`
- रजिस्ट्री दृश्य: `reg query HKLM\SYSTEM\CurrentControlSet\Services\<Service>\TriggerInfo /s`
- Win32 API: `QueryServiceConfig2(..., SERVICE_CONFIG_TRIGGER_INFO, ...)`
- RPC रिमोट (Titanis): `Scm.exe qtriggers`
- ETW प्रोवाइडर जाँच (WebClient): `logman query providers | findstr /I 22b6d684-fa63-4578-87c9-effcbe6643c7`

## <span class="translation-source-anchor" id="gotchas--operator-notes"></span>ध्यान देने योग्य बातें / ऑपरेटर के नोट्स

- पहले `sc.exe qc <Service>` से सेवा का स्टार्ट टाइप जाँचें। यदि यह `DISABLED` है, तो ट्रिगर सक्रिय करना पर्याप्त नहीं है; आपको पहले कॉन्फ़िगरेशन बदलने का तरीका ढूँढ़ना होगा।
- ट्रिगर से शुरू हुई सेवाएँ निष्क्रिय होने पर फिर रुक सकती हैं। यदि आपकी अगली कार्रवाई अल्पकालिक लिसनर (RPC/named pipe/WebDAV) पर निर्भर है, तो उसे तुरंत ट्रिगर करें और उपयोग करें।
- `sc.exe qtriggerinfo` हर गैर-दस्तावेज़ीकृत ट्रिगर प्रकार को पूरी तरह नहीं समझता। नए Windows बिल्ड में एग्रीगेट ट्रिगर के लिए, `HKLM\SYSTEM\CurrentControlSet\Control\ServiceAggregatedEvents` में बैकिंग GUID और घटक इवेंट की पुष्टि करें।

## <span class="translation-source-anchor" id="detection-and-hardening-notes"></span>पहचान और सुरक्षा-सुदृढ़ीकरण संबंधी नोट्स

- सभी सेवाओं के TriggerInfo का आधारभूत रिकॉर्ड रखें और ऑडिट करें। एग्रीगेट ट्रिगर के लिए HKLM\SYSTEM\CurrentControlSet\Control\ServiceAggregatedEvents की भी समीक्षा करें।
- विशेषाधिकार-प्राप्त सेवा UUID के लिए संदिग्ध EPM लुकअप और सेवा शुरू होने से पहले किए गए named-pipe कनेक्शन प्रयासों की निगरानी करें।
- सेवा ट्रिगर में बदलाव करने वालों को सीमित करें; ट्रिगर में बदलाव के बाद होने वाली अप्रत्याशित BFE विफलताओं को संदिग्ध मानें।

## <span class="translation-source-anchor" id="references"></span>संदर्भ
- [1] [Windows सेवा को ट्रिगर करने के एक से अधिक तरीके हैं (TrustedSec)](https://trustedsec.com/blog/theres-more-than-one-way-to-trigger-a-windows-service)
- [2] [QueryServiceConfig2 फ़ंक्शन (Win32 API)](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-queryserviceconfig2a)
- [3] [MS-SCMR: सेवा नियंत्रण प्रबंधक रिमोट प्रोटोकॉल – QueryServiceConfig2](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-scmr/705b624a-13de-43cc-b8a2-99573da3635f)
- [4] [TrustedSec Titanis (SCM ट्रिगर गणना)](https://github.com/trustedsec/Titanis)
- [5] [npsvctrig.sys का रिवर्स इंजीनियरिंग - Named Pipe सेवा ट्रिगर (Inbits)](https://inbits-sec.com/posts/npsvctrig-notes/)
- [6] [प्रोग्राम के ज़रिए WebClient सेवा शुरू करना (Tyranid)](https://www.tiraniddo.dev/2015/03/starting-webclient-service.html)

{{#include ../../banners/hacktricks-training.md}}
