# <span class="translation-source-anchor" id="telephony-tapsrv-arbitrary-dword-write-to-rce-tapi-server-mode"></span>टेलीफ़ोनी tapsrv मनमाना DWORD लिखकर RCE (TAPI सर्वर मोड)

{{#include ../../banners/hacktricks-training.md}}

जब Windows Telephony सेवा (TapiSrv, `tapisrv.dll`) को **TAPI सर्वर** के रूप में कॉन्फ़िगर किया जाता है, तो यह प्रमाणित SMB क्लाइंटों के लिए **`\pipe\tapsrv` नामित पाइप पर `tapsrv` MSRPC इंटरफ़ेस** उपलब्ध कराती है। असिंक्रोनस इवेंट डिलीवरी में CVE-2026-20931 हमलावर को कथित mailslot हैंडल को **`NETWORK SERVICE` द्वारा लिखी जा सकने वाली पहले से मौजूद फ़ाइल में नियंत्रित 4-बाइट लेखन** में बदलने देता है। प्रकाशित चेन Telephony व्यवस्थापक सूची को ओवरराइट करती है, फिर केवल व्यवस्थापक के लिए उपलब्ध DLL लोड तक पहुँचती है और `NETWORK SERVICE` के रूप में कोड चलाती है।<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="attack-surface"></span>हमले की सतह

- **दूरस्थ एक्सपोज़र केवल सक्षम होने पर**: `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Telephony\Server\DisableSharing` को साझाकरण की अनुमति देनी चाहिए (या इसे `TapiMgmt.msc` / `tcmsetup /c <server>` के ज़रिए कॉन्फ़िगर किया जाना चाहिए)। डिफ़ॉल्ट रूप से `tapsrv` केवल स्थानीय रूप से उपलब्ध है।
- इंटरफ़ेस: **SMB नामित पाइप** पर MS-TRP (`tapsrv`), इसलिए हमलावर के पास मान्य SMB प्रमाणीकरण होना आवश्यक है।
- सेवा खाता: `NETWORK SERVICE` (मैन्युअल रूप से शुरू होने वाली, मांग पर)।<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="primitive-mailslot-path-confusion--arbitrary-dword-write"></span>प्रिमिटिव: Mailslot पथ भ्रम → मनमाना DWORD लेखन
- `ClientAttach(pszDomainUser, pszMachine, ...)` असिंक्रोनस इवेंट डिलीवरी आरंभ करता है। पुल मोड में सेवा यह करती है:
  ```c
  CreateFileW(pszDomainUser, GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
  ```
  यह सत्यापित किए बिना कि `pszDomainUser` mailslot पथ (`\\*\MAILSLOT\...`) है। `NETWORK SERVICE` द्वारा लिखे जा सकने वाला कोई भी **मौजूदा फ़ाइल सिस्टम पथ** स्वीकार किया जाता है।
- हर असिंक्रोनस इवेंट लेखन, खुले हैंडल में एकल **`DWORD` = `InitContext`** (बाद के `Initialize` अनुरोध में हमलावर द्वारा नियंत्रित) संग्रहित करता है, जिससे **क्या लिखें/कहाँ लिखें (4 बाइट)** संभव होता है।<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="forcing-deterministic-writes"></span>निर्धारक लेखन बाध्य करना
1. **लक्ष्य फ़ाइल खोलें**: `pszDomainUser = <existing writable path>` के साथ `ClientAttach` (उदा., `C:\Windows\TAPI\tsec.ini`)।
2. लिखे जाने वाले हर `DWORD` के लिए, `ClientRequest` के विरुद्ध यह RPC क्रम चलाएँ:
   - `Initialize` (`Req_Func 47`): `InitContext = <4-byte value>` सेट करें और `pszModuleName = DIALER.EXE` (या प्रति-उपयोगकर्ता प्राथमिकता सूची में कोई अन्य शीर्ष प्रविष्टि) सेट करें।
   - `LRegisterRequestRecipient` (`Req_Func 61`): `dwRequestMode = LINEREQUESTMODE_MAKECALL`, `bEnable = 1` (लाइन ऐप पंजीकृत करता है और सर्वोच्च-प्राथमिकता वाले प्राप्तकर्ता की पुनर्गणना करता है)।
   - `TRequestMakeCall` (`Req_Func 121`): `NotifyHighestPriorityRequestRecipient` को बाध्य करता है, जिससे असिंक्रोनस इवेंट बनता है।
   - `GetAsyncEvents` (`Req_Func 0`): लेखन को कतार से निकालता/पूरा करता है।
   - `LRegisterRequestRecipient` को फिर से `bEnable = 0` (पंजीकरण रद्द) के साथ।
   - लाइन ऐप को बंद करने के लिए `Shutdown` (`Req_Func 86`)।
- प्राथमिकता नियंत्रण: “सर्वोच्च प्राथमिकता” वाला प्राप्तकर्ता, `pszModuleName` की तुलना `HKCU\Software\Microsoft\Windows\CurrentVersion\Telephony\HandoffPriorities\RequestMakeCall` से करके चुना जाता है (क्लाइंट का रूप धारण करते हुए पढ़ा जाता है)। ज़रूरत पड़ने पर, `LSetAppPriority` (`Req_Func 69`) के ज़रिए अपने मॉड्यूल का नाम जोड़ें।
- फ़ाइल का **पहले से मौजूद होना आवश्यक है** , क्योंकि `OPEN_EXISTING` का उपयोग किया जाता है। `NETWORK SERVICE` द्वारा लिखी जा सकने वाली आम फ़ाइलें: `C:\Windows\System32\catroot2\dberr.txt`, `C:\Windows\ServiceProfiles\NetworkService\AppData\Local\Temp\MpCmdRun.log`, `...\MpSigStub.log`।<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="from-dword-write-to-rce-inside-tapisrv"></span>DWORD लेखन से TapiSrv के भीतर RCE तक
1. **खुद को टेलीफ़ोनी “एडमिन” अधिकार दें**: `C:\Windows\TAPI\tsec.ini` को लक्ष्य बनाएं और ऊपर बताए गए 4-बाइट लेखन का उपयोग करके `[TapiAdministrators]\r\n<DOMAIN\\user>=1` जोड़ें। एक **नया** सत्र (`ClientAttach`) शुरू करें, ताकि सेवा INI को फिर से पढ़े और आपके खाते के लिए `ptClient->dwFlags |= 9` सेट करे।
2. **केवल एडमिन के लिए DLL लोड**: `GetUIDllName` को `dwObjectType = TUISPIDLL_OBJECT_PROVIDERID` के साथ भेजें और `dwProviderFilenameOffset` के ज़रिए पथ दें। एडमिन के लिए, सेवा `LoadLibrary(path)` चलाती है, फिर `TSPI_providerUIIdentify` एक्सपोर्ट को कॉल करती है:
   - असली Windows SMB शेयर के UNC पथों के साथ काम करता है; कुछ हमलावर SMB सर्वर `ERROR_SMB_GUEST_LOGON_BLOCKED` के कारण विफल हो जाते हैं।
   - विकल्प: उसी 4-बाइट लेखन प्रिमिटिव का उपयोग करके धीरे-धीरे एक स्थानीय DLL लिखें, फिर उसे लोड करें।
3. **पेलोड**: एक्सपोर्ट `NETWORK SERVICE` के अंतर्गत चलता है। एक न्यूनतम DLL `cmd.exe /c whoami /all > C:\Windows\Temp\poc.txt` चला सकता है और गैर-शून्य मान (जैसे, `0x1337`) लौटा सकता है, ताकि सेवा DLL को अनलोड कर दे और निष्पादन की पुष्टि हो जाए।<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="hardening--detection-notes"></span>सुरक्षा सुदृढ़ीकरण / पहचान संबंधी टिप्पणियाँ
- CVE-2026-20931 के लिए Microsoft सुरक्षा अपडेट इंस्टॉल करें। इसके अलावा, जब तक आवश्यक न हो, TAPI सर्वर मोड बंद रखें और `\pipe\tapsrv` तक रिमोट पहुँच रोकें।
- क्लाइंट द्वारा दिए गए पथ खोलने से पहले mailslot नेमस्पेस का सत्यापन (`\\*\MAILSLOT\`) लागू करें।
- `C:\Windows\TAPI\tsec.ini` की ACL को सुरक्षित करें और उसमें होने वाले बदलावों पर नज़र रखें; गैर-डिफ़ॉल्ट पथ लोड करने वाली `GetUIDllName` कॉल पर अलर्ट दें।<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [लाइन पर कौन है? Windows Telephony Service में RCE का शोषण (CVE-2026-20931)](https://swarm.ptsecurity.com/whos-on-the-line-exploiting-rce-in-windows-telephony-service/)
- [2] [Microsoft सुरक्षा प्रतिक्रिया केंद्र — CVE-2026-20931](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-20931)

{{#include ../../banners/hacktricks-training.md}}
