# <span class="translation-source-anchor" id="access-tokens"></span>एक्सेस टोकन

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="access-tokens-1"></span>एक्सेस टोकन

हर प्रक्रिया के पास एक **प्राथमिक एक्सेस टोकन** होता है, जो उसका सुरक्षा संदर्भ निर्धारित करता है। थ्रेड सामान्यतः उसी टोकन का उपयोग करता है, लेकिन अस्थायी रूप से उसके पास एक **प्रतिरूपण टोकन** भी हो सकता है। टोकन में उपयोगकर्ता SID, समूह SID, विशेषाधिकार, अखंडता संबंधी जानकारी और लॉगऑन सत्र के लिए एक लॉगऑन SID होता है। प्रक्रियाएँ आमतौर पर पैरेंट के प्राथमिक टोकन का संदर्भ विरासत में प्राप्त करती हैं; उन्हें उसकी सामग्री की स्वतंत्र प्रति नहीं मिलती।<sup>[[4]](#references)</sup>

आप यह जानकारी `whoami /all` चलाकर देख सकते हैं

```
whoami /all

USER INFORMATION
----------------

User Name             SID
===================== ============================================
desktop-rgfrdxl\cpolo S-1-5-21-3359511372-53430657-2078432294-1001


GROUP INFORMATION
-----------------

Group Name                                                    Type             SID                                                                                                           Attributes
============================================================= ================ ============================================================================================================= ==================================================
Mandatory Label\Medium Mandatory Level                        Label            S-1-16-8192
Everyone                                                      Well-known group S-1-1-0                                                                                                       Mandatory group, Enabled by default, Enabled group
NT AUTHORITY\Local account and member of Administrators group Well-known group S-1-5-114                                                                                                     Group used for deny only
BUILTIN\Administrators                                        Alias            S-1-5-32-544                                                                                                  Group used for deny only
BUILTIN\Users                                                 Alias            S-1-5-32-545                                                                                                  Mandatory group, Enabled by default, Enabled group
BUILTIN\Performance Log Users                                 Alias            S-1-5-32-559                                                                                                  Mandatory group, Enabled by default, Enabled group
NT AUTHORITY\INTERACTIVE                                      Well-known group S-1-5-4                                                                                                       Mandatory group, Enabled by default, Enabled group
CONSOLE LOGON                                                 Well-known group S-1-2-1                                                                                                       Mandatory group, Enabled by default, Enabled group
NT AUTHORITY\Authenticated Users                              Well-known group S-1-5-11                                                                                                      Mandatory group, Enabled by default, Enabled group
NT AUTHORITY\This Organization                                Well-known group S-1-5-15                                                                                                      Mandatory group, Enabled by default, Enabled group
MicrosoftAccount\cpolop@outlook.com                           User             S-1-11-96-3623454863-58364-18864-2661722203-1597581903-3158937479-2778085403-3651782251-2842230462-2314292098 Mandatory group, Enabled by default, Enabled group
NT AUTHORITY\Local account                                    Well-known group S-1-5-113                                                                                                     Mandatory group, Enabled by default, Enabled group
LOCAL                                                         Well-known group S-1-2-0                                                                                                       Mandatory group, Enabled by default, Enabled group
NT AUTHORITY\Cloud Account Authentication                     Well-known group S-1-5-64-36                                                                                                   Mandatory group, Enabled by default, Enabled group


PRIVILEGES INFORMATION
----------------------

Privilege Name                Description                          State
============================= ==================================== ========
SeShutdownPrivilege           Shut down the system                 Disabled
SeChangeNotifyPrivilege       Bypass traverse checking             Enabled
SeUndockPrivilege             Remove computer from docking station Disabled
SeIncreaseWorkingSetPrivilege Increase a process working set       Disabled
SeTimeZonePrivilege           Change the time zone                 Disabled
```

या Sysinternals के _Process Explorer_ का उपयोग करके (प्रक्रिया चुनें और "Security" टैब खोलें):

![एक्सेस टोकन - एक्सेस टोकन: या Sysinternals के Process Explorer का उपयोग करके (प्रक्रिया चुनें और "Security" टैब खोलें)](<../../images/image (772).png>)

### <span class="translation-source-anchor" id="local-administrator"></span>स्थानीय व्यवस्थापक

जब किसी व्यवस्थापक पर **UAC Admin Approval Mode** लागू होता है, तो इंटरैक्टिव लॉगऑन एक पूर्ण व्यवस्थापक टोकन और एक फ़िल्टर किया हुआ टोकन बनाता है। डिफ़ॉल्ट रूप से Explorer और सामान्य चाइल्ड प्रक्रियाएँ फ़िल्टर किए हुए टोकन का उपयोग करती हैं। **व्यवस्थापक के रूप में चलाएँ** जैसे उन्नयन अनुरोध पर UAC प्रोग्राम को पूर्ण टोकन के साथ शुरू करता है। बिल्ट-इन Administrator खाते के लिए और Admin Approval Mode बंद होने पर सटीक व्यवहार अलग होता है।<sup>[[5]](#references)</sup>

बायपास तकनीकों और नीति के विवरण के लिए समर्पित [**UAC पृष्ठ**](../authentication-credentials-uac-and-efs/uac-user-account-control.md) पढ़ें।

व्यवहार में, इसका अर्थ है कि **बिना उन्नयन वाला व्यवस्थापक शेल आमतौर पर फ़िल्टर किए हुए टोकन के साथ चलता है**। इसीलिए `whoami /groups` अक्सर दिखाता है कि प्रक्रिया का उन्नयन होने तक **`BUILTIN\Administrators` केवल `Deny only`** है। आंतरिक रूप से, Windows एक **लिंक किया हुआ उन्नत टोकन** (`TokenLinkedToken`) रखता है और `TokenElevationType` जैसे फ़ील्ड से स्थिति को ट्रैक करता है।

### <span class="translation-source-anchor" id="credentials-user-impersonation"></span>क्रेडेंशियल उपयोगकर्ता प्रतिरूपण

यदि आपके पास **किसी अन्य उपयोगकर्ता के मान्य क्रेडेंशियल** हैं, तो आप उन क्रेडेंशियल के साथ एक **नया लॉगऑन सत्र** **बना** सकते हैं:

```
runas /user:domain\username cmd.exe
```

**एक्सेस टोकन** में **LSASS** के भीतर लॉगऑन सत्रों का **संदर्भ** भी होता है; यह तब उपयोगी है जब प्रक्रिया को नेटवर्क के कुछ ऑब्जेक्ट तक पहुँचने की आवश्यकता हो।\
आप ऐसा प्रोसेस शुरू कर सकते हैं जो **नेटवर्क सेवाओं तक पहुँचने के लिए अलग क्रेडेंशियल का उपयोग करता है** , इसके लिए:

```
runas /user:domain\username /netonly cmd.exe
```

यह तब उपयोगी है जब आपके पास नेटवर्क के ऑब्जेक्ट तक पहुँचने के लिए उपयोगी क्रेडेंशियल हों, लेकिन वे क्रेडेंशियल मौजूदा होस्ट पर मान्य न हों, क्योंकि उनका उपयोग केवल नेटवर्क में किया जाएगा (मौजूदा होस्ट पर आपके वर्तमान उपयोगकर्ता के विशेषाधिकार उपयोग किए जाएँगे)।

#### <span class="translation-source-anchor" id="runas-netonly-details"></span>`runas /netonly` का विवरण

`runas /netonly` (और `make_token` जैसे C2 सहायक) एक **`LOGON32_LOGON_NEW_CREDENTIALS`** टोकन बनाते हैं। लेटरल मूवमेंट के दौरान इसे समझना बहुत उपयोगी है, क्योंकि:<sup>[[3]](#references)</sup>

- **स्थानीय रूप से**, नई प्रक्रिया में **वही स्थानीय पहचान**, समूह, इंटेग्रिटी स्तर और वर्तमान टोकन जैसे अधिकांश एक्सेस निर्णय बने रहते हैं।
- **दूरस्थ रूप से**, बाहर की ओर होने वाले प्रमाणीकरण में SMB / WinRM / LDAP / HTTP / Kerberos / NTLM के लिए **दिए गए क्रेडेंशियल** इस्तेमाल किए जा सकते हैं।
- इसलिए, `whoami` में अब भी **मूल स्थानीय उपयोगकर्ता** दिख सकता है, जबकि नेटवर्क एक्सेस **वैकल्पिक खाते** के रूप में होता है।

जब क्रेडेंशियल डोमेन या किसी अन्य होस्ट में मान्य हों, लेकिन उपयोगकर्ता मौजूदा मशीन पर स्थानीय रूप से लॉग इन **नहीं कर सकता या उसे ऐसा नहीं करना चाहिए** , तब यह एक बेहतरीन विकल्प है।

### <span class="translation-source-anchor" id="types-of-tokens"></span>टोकन के प्रकार

दो प्रकार के टोकन उपलब्ध हैं:<sup>[[4]](#references)[[6]](#references)</sup>

- **प्राइमरी टोकन**: किसी प्रक्रिया के सुरक्षा संदर्भ को दर्शाता है। आम तौर पर, चाइल्ड प्रक्रिया को अपने पैरेंट का प्राइमरी टोकन विरासत में मिलता है, जबकि स्पष्ट टोकन इस्तेमाल करने वाले प्रक्रिया-निर्माण API की अपनी टोकन-एक्सेस और कॉलर-विशेषाधिकार संबंधी आवश्यकताएँ होती हैं।
- **इम्पर्सोनेशन टोकन**: सर्वर थ्रेड को एक्सेस जाँच के लिए अस्थायी रूप से क्लाइंट का सुरक्षा संदर्भ इस्तेमाल करने देता है। इसके चार स्तर हैं:
  - **अनाम**: सर्वर को किसी अज्ञात उपयोगकर्ता जैसी पहुँच देता है।
  - **पहचान**: सर्वर को क्लाइंट की पहचान सत्यापित करने देता है, लेकिन ऑब्जेक्ट तक पहुँच के लिए उसका उपयोग नहीं करने देता।
  - **इम्पर्सोनेशन**: सर्वर को क्लाइंट की पहचान के अंतर्गत काम करने देता है।
  - **डेलिगेशन**: प्रमाणीकरण तंत्र और खाते का कॉन्फ़िगरेशन डेलिगेशन का समर्थन करते हों, तो सर्वर को दूरस्थ सिस्टम पर क्लाइंट का इम्पर्सोनेशन करने देता है।

#### <span class="translation-source-anchor" id="triage-a-captured-token-before-using-it"></span>कैप्चर किए गए टोकन का उपयोग करने से पहले उसका प्राथमिक मूल्यांकन करें

केवल उपयोगकर्ता नाम के आधार पर टोकन न चुनें। एक ही खाते के कई टोकन हो सकते हैं, जिनमें लॉगऑन सत्र, सेवा SID, विशेषाधिकार, इंटेग्रिटी स्तर, प्रतिबंध और नेटवर्क क्रेडेंशियल अलग-अलग हों।<sup>[[9]](#references)</sup> कम-से-कम **`TokenType`** की जाँच करें, **`TokenImpersonationLevel`**, **`TokenElevationType`**, **`TokenLinkedToken`**, **`TokenIntegrityLevel`**, **`TokenSessionId`**, **`TokenIsRestricted`** / **`TokenHasRestrictions`**, और **`TokenStatistics.AuthenticationId`** की जाँच `GetTokenInformation` से करें।<sup>[[7]](#references)</sup>

प्रतिबंधित टोकन में केवल-अस्वीकार SID, हटाए गए विशेषाधिकार और प्रतिबंधित SID हो सकते हैं। जब प्रतिबंधित SID मौजूद हों, तो Windows सक्षम SID के साथ एक और प्रतिबंधित SID के साथ दूसरी एक्सेस जाँच करता है; **दोनों जाँचों में पहुँच की अनुमति मिलनी चाहिए**। इसलिए, आउटपुट में आकर्षक उपयोगकर्ता SID या सक्षम समूह दिखना अपने आप में यह साबित नहीं करता कि टोकन लक्ष्य ऑब्जेक्ट तक पहुँच सकता है।<sup>[[8]](#references)</sup>

दस्तावेज़ में बताए गए टोकन और प्रक्रिया-निर्माण संबंधी आवश्यकताओं के लिए इस निर्णय-प्रवाह का उपयोग करें:<sup>[[6]](#references)[[9]](#references)[[10]](#references)</sup>

1. किसी **प्राइमरी टोकन** को `CreateProcessWithTokenW` या `CreateProcessAsUserW` में देने से पहले, उसके हैंडल को `TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY` की आवश्यकता होती है।
2. किसी **इम्पर्सोनेशन टोकन** को `DuplicateTokenEx(..., SecurityImpersonation, TokenPrimary, ...)` से बदलें। पहचान-स्तर के टोकन पहचान संबंधी डेटा दिखा सकते हैं, लेकिन उस क्लाइंट के रूप में एक्सेस जाँच नहीं कर सकते।
3. `CreateProcessWithTokenW` के लिए `SeImpersonatePrivilege` आवश्यक है और यह चाइल्ड प्रक्रिया को कॉलर के सत्र में शुरू करता है। इसके बजाय `CreateProcessAsUserW` टोकन के सत्र का उपयोग करता है, लेकिन इसके लिए आम तौर पर `SeIncreaseQuotaPrivilege` और कभी-कभी `SeAssignPrimaryTokenPrivilege` की आवश्यकता होती है। यदि क्रेडेंशियल उपलब्ध हैं और ये विशेषाधिकार मौजूद नहीं हैं, तो दस्तावेज़ में दिया गया विकल्प `CreateProcessWithLogonW` है।

#### <span class="translation-source-anchor" id="hunt-token-handles-not-only-process-owners"></span>केवल प्रक्रिया के स्वामियों को नहीं, टोकन हैंडल खोजें

हर प्रक्रिया का प्राथमिक टोकन खोलने से सेवाओं और ब्रोकर प्रक्रियाओं के भीतर **साधारण हैंडल के रूप में रखे गए प्रतिरूपण टोकन** छूट सकते हैं। हैंडल-टेबल का पुनः उपयोग योग्य तरीका यह है: सिस्टम हैंडल की गणना करें, टोकन ऑब्जेक्ट फ़िल्टर करें, `PROCESS_DUP_HANDLE` के साथ हर स्वामी को खोलें, उम्मीदवार हैंडल को वर्तमान प्रक्रिया में डुप्लिकेट करें, फिर ऊपर दिए गए फ़ील्ड पूछें। पुष्टि करें कि डुप्लिकेट किए गए हैंडल में `TOKEN_QUERY` और `TOKEN_DUPLICATE` शामिल हैं; टोकन हैंडल दिखने का यह अर्थ नहीं कि उसे उपयोग योग्य प्राथमिक टोकन में डुप्लिकेट किया जा सकता है। संरक्षित प्रक्रियाएँ और प्रक्रिया DACL अब भी स्वामी-प्रक्रिया के हैंडल को रोक सकते हैं।<sup>[[11]](#references)[[12]](#references)</sup>

`SharpToken` प्रक्रिया-प्राथमिक-टोकन और रखे गए टोकन-हैंडल—दोनों की गणना स्वचालित करता है। `list_token` हर उपयोगकर्ता नाम के लिए एक पसंदीदा उम्मीदवार रखता है, जबकि `list_all_token` हर उम्मीदवार दिखाता है। PID देने पर गणना एक ही स्वामी प्रक्रिया तक सीमित रहती है।<sup>[[12]](#references)</sup>

```cmd
SharpToken.exe list_token
SharpToken.exe list_all_token
SharpToken.exe list_all_token 1234
SharpToken.exe execute "DOMAIN\User" "cmd /c whoami /all"
```

मैन्युअल निरीक्षण और पहुँच जाँच के लिए, **TokenUniverse** प्रक्रिया/थ्रेड टोकन खोल सकता है, मौजूदा टोकन हैंडल खोज सकता है, प्रतिबंधों और लॉगऑन सत्रों का निरीक्षण कर सकता है, टोकन डुप्लिकेट कर सकता है और प्रक्रिया बनाने के कई तरीकों को परख सकता है।<sup>[[13]](#references)</sup> अंतर्निहित क्रॉस-प्रोसेस हैंडल प्रिमिटिव के लिए देखें:

{{#ref}}
leaked-handle-exploitation.md
{{#endref}}

### <span class="translation-source-anchor" id="hunt-live-thread-impersonation-tokens"></span>सक्रिय थ्रेड प्रतिरूपण टोकन खोजें

सेवा का थ्रेड अस्थायी रूप से किसी क्लाइंट का प्रतिरूपण कर सकता है, भले ही उसका **प्रक्रिया प्राथमिक टोकन** सेवा खाते का हो; इसलिए प्रक्रिया-स्वामी की स्कैनिंग में क्लाइंट का संदर्भ छूट सकता है।<sup>[[4]](#references)</sup> TokenUniverse सुलभ प्रक्रिया/थ्रेड टोकन की सूची दिखा सकता है; उम्मीदवार थ्रेड खोजने के लिए System Informer में किसी प्रक्रिया का **थ्रेड्स** टैब और उसका **प्रतिरूपण** कॉलम देखें।<sup>[[13]](#references)[[14]](#references)</sup>

लक्षित API जाँच के लिए, `TH32CS_SNAPTHREAD` स्नैपशॉट लें, `THREADENTRY32.th32OwnerProcessID` को सेवा PID के अनुसार फ़िल्टर करें, फिर हर सुलभ थ्रेड के लिए `OpenThread(THREAD_QUERY_INFORMATION, FALSE, tid)` और `OpenThreadToken(thread, TOKEN_QUERY | TOKEN_DUPLICATE, TRUE, &token)` कॉल करें।<sup>[[15]](#references)[[16]](#references)</sup> `TRUE` टोकन खोलने की पहुँच जाँच में कॉलर का **प्रक्रिया** संदर्भ इस्तेमाल करवाता है; यह तब मायने रखता है जब स्कैनर स्वयं पहचान स्तर पर प्रतिरूपण कर रहा हो।<sup>[[17]](#references)</sup> टोकन का उपयोगकर्ता, प्रकार, प्रतिरूपण स्तर और लॉगऑन ID पूछें, फिर ऊपर बताए गए डुप्लिकेशन/प्रक्रिया-निर्माण क्रम को आज़माएँ।<sup>[[7]](#references)</sup> गणना और खोलने के बीच थ्रेड प्रतिरूपण करना बंद कर सकता है; टोकन का न होना, अनाम टोकन, संरक्षित थ्रेड, थ्रेड DACL और टोकन DACL संग्रह को रोक सकते हैं।<sup>[[16]](#references)[[17]](#references)</sup> सेवा के रखे हुए टोकन हैंडल स्कैन करने से अलग, यह **वर्तमान में असाइन किए गए थ्रेड टोकन** की जाँच करता है।

मौजूदा थ्रेड स्कैन करने के बजाय किसी विशेषाधिकार-प्राप्त क्लाइंट से आपकी पाइप पर कनेक्ट करवाकर थ्रेड टोकन प्राप्त करने वाले हमले के तरीके के लिए, [नामित-पाइप क्लाइंट प्रतिरूपण](named-pipe-client-impersonation.md) देखें।

#### <span class="translation-source-anchor" id="impersonate-tokens"></span>टोकन का प्रतिरूपण

यदि आपके पास पर्याप्त विशेषाधिकार हैं, तो metasploit के _**incognito**_ मॉड्यूल का उपयोग करके आप आसानी से दूसरे **टोकन** की **सूची देख** और उनका **प्रतिरूपण** कर सकते हैं। यह **ऐसे काम करने के लिए उपयोगी हो सकता है, मानो आप दूसरे उपयोगकर्ता हों**। इस तकनीक से आप **विशेषाधिकार बढ़ा** भी सकते हैं।

काम करते समय कुछ व्यावहारिक बातें आसानी से भूल जाती हैं:<sup>[[1]](#references)</sup>

- **`CreateProcessWithTokenW`** के लिए कॉलर में **`SeImpersonatePrivilege`** आवश्यक है और नई प्रक्रिया **कॉलर के सत्र** में चलेगी।
- **`CreateProcessAsUserW`** तब एक संभावित वैकल्पिक तरीका है, जब `CreateProcessWithTokenW` केवल `1314` त्रुटि के साथ विफल हो, बशर्ते कॉलर उसकी विशेषाधिकार आवश्यकताएँ पूरी करता हो। जब चाइल्ड प्रक्रिया को **टोकन द्वारा संदर्भित सत्र** में चलना हो, तब भी यही सही विकल्प है।<sup>[[9]](#references)[[10]](#references)</sup>
- **`LogonUser(LOGON32_LOGON_NETWORK)`** एक **प्रतिरूपण टोकन** लौटाता है। प्रक्रिया बनाने से पहले इसे **`DuplicateTokenEx(..., TokenPrimary, ...)`** से कन्वर्ट करें। कन्वर्ज़न के बाद भी, परिणामी प्रक्रिया उस नेटवर्क लॉगऑन का उपयोग करके प्रमाणित रिमोट शेयर या प्रिंटर एक्सेस नहीं कर सकती: इस लॉगऑन प्रकार में क्रेडेंशियल कैश नहीं होते। जब आपके पास क्रेडेंशियल हों और आगे नेटवर्क एक्सेस चाहिए, तो इंटरैक्टिव या नेटवर्क-क्लियरटेक्स्ट लॉगऑन का उपयोग करें; इसे `LOGON32_LOGON_NEW_CREDENTIALS` (`runas /netonly`) के साथ भ्रमित न करें, जो आउटबाउंड क्रेडेंशियल देते हुए स्थानीय पहचान बनाए रखता है।<sup>[[18]](#references)</sup>
- हर प्रतिरूपण टोकन समान रूप से उपयोगी नहीं होता: **`SecurityIdentification`** आपको उपयोगकर्ता की जाँच करने देता है, लेकिन **उसके रूप में कार्य करने नहीं** देता। यदि किसी कोएर्शन प्रिमिटिव या पाइप/RPC क्लाइंट से आपको केवल पहचान-स्तर का टोकन मिलता है, तो **`TokenImpersonationLevel`** जाँचें और ऐसे प्रिमिटिव पर जाएँ जो **`SecurityImpersonation`** या उससे बेहतर स्तर देता हो।

#### <span class="translation-source-anchor" id="token-theft-without-touching-lsass"></span>LSASS को छुए बिना टोकन चुराना

यदि आपके पास पहले से **सेवा** या **SYSTEM** संदर्भ है और **कोई विशेषाधिकार प्राप्त उपयोगकर्ता लॉग इन है**, तो उस उपयोगकर्ता का टोकन चुराना या डुप्लिकेट करना अक्सर **LSASS** डंप करने से ज़्यादा शांत तरीका होता है। कई वास्तविक घुसपैठों में यह इतना करने के लिए पर्याप्त है:<sup>[[2]](#references)</sup>

- उस उपयोगकर्ता के रूप में स्थानीय कार्रवाइयाँ चलाना
- उस उपयोगकर्ता के रूप में रिमोट संसाधनों तक पहुँचना
- पहले पुनः उपयोग योग्य क्रेडेंशियल निकाले बिना AD ऑपरेशन करना

विशेषाधिकार प्राप्त संदर्भ से **सेशन/उपयोगकर्ता टोकन हाइजैकिंग** के उदाहरणों के लिए [**WTS Impersonator**](../stealing-credentials/wts-impersonator.md) देखें। याद रखें कि **`WTSQueryUserToken`** जैसे API **अत्यधिक विश्वसनीय सेवाओं** के लिए हैं और आम तौर पर इनके लिए **`LocalSystem` + `SeTcbPrivilege`** आवश्यक होते हैं, इसलिए ये मुख्य रूप से तभी उपयोगी हैं जब आपके पास पहले से सेवा-स्तर का संदर्भ हो। पहले **SYSTEM** प्राप्त करने के विशेषाधिकार-विशिष्ट तरीकों के लिए नीचे दिए गए पृष्ठ देखें।

### <span class="translation-source-anchor" id="token-privileges"></span>टोकन विशेषाधिकार

जानें कि **विशेषाधिकार बढ़ाने के लिए किन टोकन विशेषाधिकारों का दुरुपयोग किया जा सकता है:**


{{#ref}}
privilege-escalation-abusing-tokens.md
{{#endref}}

[**सभी संभावित टोकन विशेषाधिकारों और कुछ परिभाषाओं के लिए इस बाहरी पृष्ठ**](https://github.com/gtworek/Priv2Admin) पर जाएँ।



## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [एक्सेस टोकन को समझना और उनका दुरुपयोग करना — भाग II](https://medium.com/@seemant.bisht24/understanding-and-abusing-access-tokens-part-ii-b9069f432962)
- [2] [LSASS को छुए बिना Active Directory से समझौता करने के लिए Windows टोकन का दुरुपयोग](https://sensepost.com/blog/2022/abusing-windows-tokens-to-compromise-active-directory-without-touching-lsass/)
- [3] [Cobalt Strike के "make_token" कमांड को समझना](https://www.fox-it.com/nl-en/demystifying-cobalt-strike-s-make_token-command/)
- [4] [एक्सेस टोकन - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/secauthz/access-tokens)
- [5] [उपयोगकर्ता खाता नियंत्रण कैसे काम करता है - Microsoft Learn](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/how-it-works)
- [6] [प्रतिरूपण स्तर - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/secauthz/impersonation-levels)
- [7] [TOKEN_INFORMATION_CLASS एन्यूमरेशन - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ne-winnt-token_information_class)
- [8] [प्रतिबंधित टोकन - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/secauthz/restricted-tokens)
- [9] [CreateProcessWithTokenW फ़ंक्शन - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-createprocesswithtokenw)
- [10] [CreateProcessAsUserW फ़ंक्शन - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-createprocessasuserw)
- [11] [DuplicateHandle फ़ंक्शन - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/handleapi/nf-handleapi-duplicatehandle)
- [12] [BeichenDream/SharpToken](https://github.com/BeichenDream/SharpToken)
- [13] [diversenok/TokenUniverse](https://github.com/diversenok/TokenUniverse)
- [14] [System Informer थ्रेड-टोकन सुविधा अनुरोध](https://github.com/winsiderss/systeminformer/issues/1275)
- [15] [थ्रेड सूची को ट्रैवर्स करना - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/toolhelp/traversing-the-thread-list)
- [16] [NtOpenThreadToken - Microsoft Learn](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntopenthreadtoken)
- [17] [OpenThreadToken - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-openthreadtoken)
- [18] [LogonUserA - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-logonusera)
{{#include ../../banners/hacktricks-training.md}}
