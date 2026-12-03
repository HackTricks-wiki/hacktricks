# <span class="translation-source-anchor" id="reversing-tools--basic-methods"></span>रिवर्सिंग टूल और बुनियादी तरीके

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="imgui-based-reversing-tools"></span>ImGui-आधारित रिवर्सिंग टूल

Software:

- रिवर्सकिट: [https://github.com/zer0condition/ReverseKit](https://github.com/zer0condition/ReverseKit)

## <span class="translation-source-anchor" id="windbg-user-mode-automation"></span>WinDbg यूज़र-मोड ऑटोमेशन

{{#ref}}
windbg-automation.md
{{#endref}}

## <span class="translation-source-anchor" id="office-document-macro-analysis"></span>Office दस्तावेज़ मैक्रो विश्लेषण

संदिग्ध Office दस्तावेज़ों के लिए, [VBA मैक्रो जंक कोड और छिपे हुए UserForm नियंत्रणों](../../generic-methodologies-and-resources/basic-forensic-methodology/specific-software-file-type-tricks/office-file-analysis.md#vba-macro-analysis-junk-code-and-userforms) का निरीक्षण करें।

## <span class="translation-source-anchor" id="windows-exception-driven-control-flow"></span>Windows अपवाद-प्रेरित नियंत्रण प्रवाह

{{#ref}}
../windows-exception-driven-control-flow.md
{{#endref}}

## <span class="translation-source-anchor" id="windows-kernel-debugging"></span>Windows कर्नेल डिबगिंग

{{#ref}}
windows-kernel-debugging-kernelflirt.md
{{#endref}}

## <span class="translation-source-anchor" id="wasm-decompiler--wat-compiler"></span>Wasm डीकंपाइलर / Wat कंपाइलर

Online:

- wasm (बाइनरी) से wat (सादा पाठ) में **डीकंपाइल** करने के लिए [https://webassembly.github.io/wabt/demo/wasm2wat/index.html](https://webassembly.github.io/wabt/demo/wasm2wat/index.html) का उपयोग करें
- wat से wasm में **कंपाइल** करने के लिए [https://webassembly.github.io/wabt/demo/wat2wasm/](https://webassembly.github.io/wabt/demo/wat2wasm/) का उपयोग करें
- डीकंपाइलेशन के लिए आप [web-wasmdec](https://wwwg.github.io/web-wasmdec/) भी आज़मा सकते हैं।

Software:

- [https://www.pnfsoftware.com/jeb/demo](https://www.pnfsoftware.com/jeb/demo)
- [https://github.com/wwwg/wasmdec](https://github.com/wwwg/wasmdec)

## <span class="translation-source-anchor" id="nodejs--v8-cached-bytecode"></span>Node.js / V8 कैश्ड बाइटकोड

{{#ref}}
nodejs-v8-cached-bytecode.md
{{#endref}}

## <span class="translation-source-anchor" id="virtualized-payloads-and-custom-vms"></span>वर्चुअलाइज़्ड पेलोड और कस्टम VM

{{#ref}}
../../windows-hardening/virtualized-payload-execution.md
{{#endref}}

## <span class="translation-source-anchor" id="net-decompiler"></span>.NET डीकंपाइलर

### [dotPeek](https://www.jetbrains.com/decompiler/)

dotPeek एक डीकंपाइलर है जो **कई फ़ॉर्मैट को डीकंपाइल और जाँचता है**, जिनमें **लाइब्रेरी** (.dll), **Windows मेटाडेटा फ़ाइलें** (.winmd) और **एक्ज़िक्यूटेबल** (.exe) शामिल हैं। डीकंपाइल करने के बाद, असेंबली को Visual Studio प्रोजेक्ट (.csproj) के रूप में सहेजा जा सकता है।

इसका लाभ यह है कि यदि खोए हुए सोर्स कोड को किसी पुराने असेंबली से पुनर्स्थापित करना हो, तो इससे समय बच सकता है। इसके अलावा, dotPeek डीकंपाइल किए गए कोड में आसानी से नेविगेट करने की सुविधा देता है, जिससे यह **Xamarin एल्गोरिदम विश्लेषण के लिए एक बेहतरीन टूल** बन जाता है।

### [.NET Reflector](https://www.red-gate.com/products/reflector/)

एक व्यापक ऐड-इन मॉडल और API के साथ, जो आपकी सटीक ज़रूरतों के अनुसार टूल का विस्तार करता है, .NET Reflector समय बचाता है और विकास को सरल बनाता है। आइए, इस टूल द्वारा दी जाने वाली रिवर्स इंजीनियरिंग सेवाओं की विस्तृत शृंखला पर नज़र डालें:

- यह जानकारी देता है कि किसी लाइब्रेरी या कंपोनेंट में डेटा किस तरह प्रवाहित होता है
- .NET भाषाओं और फ़्रेमवर्क के कार्यान्वयन तथा उपयोग की जानकारी देता है
- उपयोग किए गए API और तकनीकों का अधिक लाभ उठाने के लिए, बिना दस्तावेज़ीकृत और अप्रकट कार्यक्षमता खोजता है।
- निर्भरताएँ और अलग-अलग असेंबली खोजता है
- आपके कोड, तृतीय-पक्ष घटकों और लाइब्रेरी में त्रुटियों का सटीक स्थान पता लगाता है।
- आपके द्वारा उपयोग किए जाने वाले सभी .NET कोड के स्रोत में डीबग करता है।

### <span class="translation-source-anchor" id="ilspy--dnspy"></span>[ILSpy](https://github.com/icsharpcode/ILSpy) और [dnSpy](https://github.com/dnSpy/dnSpy/releases)

[Visual Studio Code के लिए ILSpy प्लगइन](https://github.com/icsharpcode/ilspy-vscode): आप इसे किसी भी OS पर इस्तेमाल कर सकते हैं (आप इसे सीधे VSCode से इंस्टॉल कर सकते हैं, git डाउनलोड करने की ज़रूरत नहीं है। **Extensions** पर क्लिक करें और **ILSpy खोजें**)।\
अगर आपको फिर से **डिकम्पाइल**, **संशोधित** और **रीकम्पाइल** करना है, तो आप [**dnSpy**](https://github.com/dnSpy/dnSpy/releases) या इसके सक्रिय रूप से अनुरक्षित फ़ोर्क का उपयोग कर सकते हैं, [**dnSpyEx**](https://github.com/dnSpyEx/dnSpy/releases)। (फ़ंक्शन के भीतर कुछ बदलने के लिए **राइट-क्लिक करें -> Modify Method** )।

### <span class="translation-source-anchor" id="execution-free-managed-inspection-with-rea"></span>REA के साथ निष्पादन के बिना प्रबंधित निरीक्षण

**REA** असेंबली लोड किए बिना PE/CLI मेटाडेटा और CIL का निरीक्षण कर सकता है। आर्टिफ़ैक्ट की पहचान से शुरुआत करें, फिर सदस्यों और घोषित नेटिव सीमाओं का निरीक्षण करें; डिकम्पाइलर का उपयोग करने या प्रोग्राम चलाने से पहले संदिग्ध कॉल की समीक्षा करते समय यह उपयोगी है।<sup>[[16]](#references)[[17]](#references)</sup>

```bash
rea inspect-managed-artifact /absolute/path/Assembly.dll --json
rea inspect-managed-members /absolute/path/Assembly.dll --json
rea inspect-managed-native-boundaries /absolute/path/Assembly.dll --json
```

संस्करणों के अंतर की तुलना के लिए, `compare_managed_members` मेटाडेटा टोकन को बिल्ड के बीच स्थिर मानने के बजाय कच्ची CIL/सिग्नेचर पहचान और डिकोड किए गए निर्देशों के फ़िंगरप्रिंट का उपयोग करता है। P/Invoke घोषणा इस बात का प्रमाण नहीं है कि नेटिव कोड चला था; उस सीमा की जाँच के लिए `verify_managed_native_boundaries` को मेल खाते नेटिव एक्सपोर्ट या फ़ंक्शन Evidence की ज़रूरत होती है। परिणाम के साथ आर्टिफ़ैक्ट डाइजेस्ट, MVID और अनसुलझी मैपिंग सुरक्षित रखें।<sup>[[17]](#references)</sup>

### <span class="translation-source-anchor" id="dnspy-logging"></span>DNSpy लॉगिंग

**DNSpy से किसी फ़ाइल में कुछ जानकारी लॉग करवाने** के लिए, आप इस स्निपेट का उपयोग कर सकते हैं:

```cs
using System.IO;
path = "C:\\inetpub\\temp\\MyTest2.txt";
File.AppendAllText(path, "Password: " + password + "\n");
```

### <span class="translation-source-anchor" id="dnspy-debugging"></span>DNSpy डीबगिंग

DNSpy का उपयोग करके कोड डीबग करने के लिए आपको यह करना होगा:

सबसे पहले, **डीबगिंग** से संबंधित **असेंबली एट्रिब्यूट** बदलें:

![DNSpy लॉगिंग - DNSpy डीबगिंग: सबसे पहले, डीबगिंग से संबंधित असेंबली एट्रिब्यूट बदलें](<../../images/image (973).png>)

From:

```aspnet
[assembly: Debuggable(DebuggableAttribute.DebuggingModes.IgnoreSymbolStoreSequencePoints)]
```

To:

```
[assembly: Debuggable(DebuggableAttribute.DebuggingModes.Default |
DebuggableAttribute.DebuggingModes.DisableOptimizations |
DebuggableAttribute.DebuggingModes.IgnoreSymbolStoreSequencePoints |
DebuggableAttribute.DebuggingModes.EnableEditAndContinue)]
```

और **कम्पाइल** पर क्लिक करें:

![DNSpy लॉगिंग - DNSpy डीबगिंग: और कम्पाइल पर क्लिक करें](<../../images/image (314) (1).png>)

फिर _**File >> Save module...**_ के ज़रिए नई फ़ाइल सेव करें:

![DNSpy लॉगिंग - DNSpy डीबगिंग: फिर File Save module के ज़रिए नई फ़ाइल सेव करें](<../../images/image (602).png>)

यह ज़रूरी है, क्योंकि अगर आप ऐसा नहीं करते हैं, तो **रनटाइम** पर कोड में कई **ऑप्टिमाइज़ेशन** लागू होंगे और संभव है कि डीबगिंग के दौरान **ब्रेकपॉइंट कभी हिट न हो** या कुछ **वेरिएबल मौजूद न हों**।

फिर, अगर आपका .NET एप्लिकेशन **IIS** द्वारा **चलाया** जा रहा है, तो आप इसे इस तरह **रीस्टार्ट** कर सकते हैं:

```
iisreset /noforce
```

फिर डीबगिंग शुरू करने के लिए, सभी खुली फ़ाइलें बंद करें और **Debug Tab** में **Attach to Process...** चुनें:

![DNSpy लॉगिंग - DNSpy डिबगिंग: फिर, डिबगिंग शुरू करने के लिए आपको सभी खुली हुई फ़ाइलें बंद करनी चाहिए और Debug टैब में Attach to Process चुनना चाहिए](<../../images/image (318).png>)

फिर **w3wp.exe** चुनकर **IIS सर्वर** से अटैच करें और **attach** पर क्लिक करें:

![DNSpy लॉगिंग - DNSpy डिबगिंग: फिर IIS सर्वर से अटैच करने के लिए w3wp.exe चुनें और attach पर क्लिक करें](<../../images/image (113).png>)

अब जब हम प्रक्रिया को डिबग कर रहे हैं, तो इसे रोकने और सभी मॉड्यूल लोड करने का समय है। पहले _Debug >> Break All_ पर क्लिक करें, फिर _**Debug >> Windows >> Modules**_ पर क्लिक करें:

![DNSpy लॉगिंग - DNSpy डिबगिंग: अब जब हम प्रक्रिया को डिबग कर रहे हैं, तो इसे रोकने और सभी मॉड्यूल लोड करने का समय है। पहले Debug Break All पर क्लिक करें, फिर Debug Windows Modules पर क्लिक करें](<../../images/image (132).png>)

![DNSpy लॉगिंग - DNSpy डिबगिंग: अब जब हम प्रक्रिया को डिबग कर रहे हैं, तो इसे रोकने और सभी मॉड्यूल लोड करने का समय है। पहले Debug Break All पर क्लिक करें, फिर Debug Windows Modules पर क्लिक करें](<../../images/image (834).png>)

**Modules** में किसी भी मॉड्यूल पर क्लिक करें और **Open All Modules** चुनें:

![DNSpy लॉगिंग - DNSpy डिबगिंग: Modules में किसी भी मॉड्यूल पर क्लिक करें और Open All Modules चुनें](<../../images/image (922).png>)

**Assembly Explorer** में किसी भी मॉड्यूल पर राइट-क्लिक करें और **Sort Assemblies** पर क्लिक करें:

![DNSpy लॉगिंग - DNSpy डिबगिंग: Assembly Explorer में किसी भी मॉड्यूल पर राइट-क्लिक करें और Sort Assemblies पर क्लिक करें](<../../images/image (339).png>)

## <span class="translation-source-anchor" id="java-decompiler"></span>Java डीकंपाइलर

[https://github.com/skylot/jadx](https://github.com/skylot/jadx)\
[https://github.com/java-decompiler/jd-gui/releases](https://github.com/java-decompiler/jd-gui/releases)

## <span class="translation-source-anchor" id="debugging-dlls"></span>DLLs को डिबग करना

### <span class="translation-source-anchor" id="using-ida"></span>IDA का उपयोग

- **rundll32 लोड करें** (64-बिट C:\Windows\System32\rundll32.exe में और 32-बिट C:\Windows\SysWOW64\rundll32.exe में)
- **Windbg** डिबगर चुनें
- "**लाइब्रेरी लोड/अनलोड होने पर निलंबित करें**" चुनें

![DLLs को डिबग करना - IDA का उपयोग: " लाइब्रेरी लोड/अनलोड होने पर निलंबित करें " चुनें](<../../images/image (868).png>)

- एक्ज़ीक्यूशन के **पैरामीटर** कॉन्फ़िगर करें; **DLL का पाथ** और वह फ़ंक्शन दर्ज करें जिसे आप कॉल करना चाहते हैं:

![DLLs को डिबग करना - IDA का उपयोग: एक्ज़ीक्यूशन के पैरामीटर कॉन्फ़िगर करें; DLL का पाथ और वह फ़ंक्शन दर्ज करें जिसे आप कॉल करना चाहते हैं](<../../images/image (704).png>)

फिर, डिबगिंग शुरू करने पर **हर DLL लोड होने पर एक्ज़ीक्यूशन रुक जाएगा**; इसलिए, जब rundll32 आपकी DLL लोड करेगा, तो एक्ज़ीक्यूशन रुक जाएगा।

यह तरीका मॉड्यूल-लोड इवेंट पर रुकता है, लेकिन लोड की गई DLL के एंट्री पॉइंट तक पहुँचना नीचे दिए गए x64dbg वर्कफ़्लो की तुलना में कम सीधा है।

### <span class="translation-source-anchor" id="using-x64dbgx32dbg"></span>x64dbg/x32dbg का उपयोग

- **rundll32 लोड करें** (64-बिट C:\Windows\System32\rundll32.exe में और 32-बिट C:\Windows\SysWOW64\rundll32.exe में)
- **कमांड लाइन बदलें** ( _File --> Change Command Line_ ) और DLL का पाथ तथा वह फ़ंक्शन सेट करें जिसे आप कॉल करना चाहते हैं, उदाहरण के लिए: "C:\Windows\SysWOW64\rundll32.exe" "Z:\shared\Cybercamp\rev2\\\14.ridii_2.dll",DLLMain
- _Options --> Settings_ बदलें और "**DLL Entry**" चुनें।
- फिर **एक्ज़ीक्यूशन शुरू करें**; डीबगर हर DLL main पर रुकेगा। किसी बिंदु पर आप **अपनी DLL के DLL Entry पर रुकेंगे**। वहाँ से, बस उन जगहों को खोजें जहाँ आप ब्रेकपॉइंट लगाना चाहते हैं।

ध्यान दें कि जब win64dbg में किसी भी कारण से एक्ज़ीक्यूशन रुक जाता है, तो आप **win64dbg विंडो के सबसे ऊपर** देख सकते हैं कि आप **किस कोड में हैं** :

![IDA का उपयोग — x64dbg/x32dbg का उपयोग: ध्यान दें कि जब win64dbg में किसी भी कारण से एक्ज़ीक्यूशन रुक जाता है, तो आप win64dbg विंडो के सबसे ऊपर देख सकते हैं कि आप किस कोड में हैं](<../../images/image (842).png>)

यह संकेतक पुष्टि करता है कि एक्ज़ीक्यूशन उस DLL के अंदर रुका है जिसे आप डीबग करना चाहते हैं।

## <span class="translation-source-anchor" id="gui-apps--videogames"></span>GUI ऐप्स / वीडियो गेम

[**Cheat Engine**](https://www.cheatengine.org/downloads.php) एक उपयोगी प्रोग्राम है, जिससे चल रहे गेम की मेमोरी में महत्वपूर्ण मान कहाँ सहेजे गए हैं, यह पता लगाया जा सकता है और उन्हें बदला जा सकता है। अधिक जानकारी:


{{#ref}}
cheat-engine.md
{{#endref}}

[**PiNCE**](https://github.com/korcankaraokcu/PINCE) GNU Project Debugger (GDB) के लिए एक फ्रंट-एंड/रिवर्स इंजीनियरिंग टूल है, जो गेम पर केंद्रित है। हालाँकि, इसका उपयोग रिवर्स इंजीनियरिंग से जुड़ी किसी भी चीज़ के लिए किया जा सकता है।

[**Decompiler Explorer**](https://dogbolt.org/) कई डीकंपाइलरों के लिए एक वेब फ्रंट-एंड है। यह वेब सेवा आपको छोटे एक्ज़ीक्यूटेबल पर अलग-अलग डीकंपाइलरों के आउटपुट की तुलना करने देती है।

### <span class="translation-source-anchor" id="godot-pck-decryption-and-project-recovery"></span>Godot PCK डिक्रिप्शन और प्रोजेक्ट रिकवरी

वितरित Godot गेम के लिए, उसका PCK किसी स्टैंडअलोन `.pck` फ़ाइल में, एक्ज़ीक्यूटेबल पैक के साथ जोड़ी गई या उसमें एम्बेड की गई फ़ाइल में, या APK की `assets` डायरेक्टरी में खोजें। [gore](https://github.com/figurophobia/gore) पैक की जाँच और उसे एक्सट्रैक्ट कर सकता है, जबकि स्क्रिप्ट और संसाधनों के पूर्ण पुनर्निर्माण के लिए GDRE Tools की आवश्यकता होती है (`gore setup` इसे इंस्टॉल करता है, या `--gdre` का उपयोग करें)। इस वर्कफ़्लो में यह टूल Godot 4.x PCK फ़ॉर्मैट v2–v4 का समर्थन करता है; यह v1 हेडर का पता लगा सकता है, लेकिन v1 के लिए दी गई कुंजी आवश्यक है।<sup>[[25]](#references)</sup>

स्वचालित कुंजी रिकवरी के लिए एन्क्रिप्टेड फ़ाइल टेबल आवश्यक है; अगर केवल फ़ाइल की सामग्री एन्क्रिप्टेड है, तो इसके बजाय कोई ज्ञात कुंजी दें। रिकवरी विफल होने से यह साबित नहीं होता कि पैक अनएन्क्रिप्टेड है।<sup>[[28]](#references)</sup>

कुंजी की खोज **नहीं** AES-256 कीस्पेस पर हमला है। एन्क्रिप्टेड फ़ाइल टेबल में उसके प्लेनटेक्स्ट का MD5, प्लेनटेक्स्ट की लंबाई, IV और AES-256-CFB सिफरटेक्स्ट मौजूद होते हैं।<sup>[[27]](#references)</sup> `gore` गेम के एक्ज़ीक्यूटेबल या आस-पास की फ़ाइलों में 32-बाइट विंडो को संभावित कुंजियों के रूप में जाँचता है। यह डिक्रिप्ट किए गए पाथ की संभावित लंबाई और प्रीफ़िक्स के आधार पर उम्मीदवारों को छाँटता है, फिर पूरी टेबल को डिक्रिप्ट करके और उसका MD5 जाँचकर बाइनरी-स्कैन से मिले नतीजों की पुष्टि करता है।<sup>[[26]](#references)[[28]](#references)</sup> यह पहले आरंभिक PE/ELF डेटा सेक्शन खोजता है और फिर पूरी फ़ाइल को स्कैन करता है; `--scan` अन्य संभावित फ़ाइलें भी जोड़ता है।<sup>[[28]](#references)</sup>

अगर कोई एम्बेडेड कुंजी नहीं मिलती, तो अंतर्निर्मित पासवर्डों की एक छोटी सूची आज़माई जाती है; `--wordlist` अन्य उम्मीदवार देता है। हर पासवर्ड को इंजन के पासवर्ड-व्युत्पन्न कुंजी निरूपण, शून्य से पैड किए गए लिटरल या 64-हेक्स-अक्षर वाली कुंजी के रूप में आज़माया जाता है। बाइनरी-स्कैन से मिले नतीजों के विपरीत, इस कार्यान्वयन में वर्डलिस्ट से मिले नतीजे केवल पाथ-संरचना फ़िल्टर से पास होते हैं। पैक खोलकर और निकाली गई एसेट्स को मान्य करके उनकी पुष्टि करें।<sup>[[26]](#references)[[28]](#references)</sup>

गेम आर्टिफ़ैक्ट स्थानीय रूप से उपलब्ध होने पर, विश्लेषण के लिए आवश्यक चरण चुनें। `recover` एक खुल सकने वाला प्रोजेक्ट फिर से बनाने के लिए GDRE चलाता है, जबकि `extract` केवल कच्ची फ़ाइलों को अनपैक करता है। `key` किसी अन्य टूल के साथ उपयोग के लिए संभावित कुंजी प्रिंट करता है।<sup>[[25]](#references)[[28]](#references)</sup>

```bash
gore info game.exe
gore key game.pck --scan game.exe
gore extract game.pck -o ./raw
gore setup
gore recover game.exe -o ./game_project
```

## <span class="translation-source-anchor" id="evidence-backed-native-investigation-with-rea"></span>REA के साथ साक्ष्य-समर्थित नेटिव जाँच

**REA** CLI और MCP के ज़रिए Hopper, Ghidra और IDA का विश्लेषण उपलब्ध कराता है। इसके लिए Node.js 22.x (कम-से-कम 22.19), 24.x (कम-से-कम 24.11), या 26+ के साथ npm आवश्यक है। पहले कोई मौजूदा नेटिव प्रोवाइडर कॉन्फ़िगर करें; `rea providers --json` देखें और जब एक से अधिक प्रोवाइडर लक्ष्य का समर्थन करते हों, तो स्पष्ट रूप से किसी एक को चुनें। नीचे `0x1000` की जगह इन्वेंटरी में मौजूद कोई देखा गया फ़ंक्शन नाम या पता इस्तेमाल करें।<sup>[[16]](#references)[[18]](#references)</sup>

```bash
npm install --global rea-agents
rea providers --json
rea inspect /absolute/path/to/program --provider ghidra --json
rea search /absolute/path/to/program "search" --provider ghidra --json
rea trace /absolute/path/to/program "search" --provider ghidra --json
rea xrefs /absolute/path/to/program 0x1000 --provider ghidra --json
rea function /absolute/path/to/program 0x1000 --provider ghidra --json
```

किसी फ़ीचर स्ट्रिंग या सिंबल से शुरुआत करें, रेफ़रेंस और कॉलर का पता लगाएँ, फिर `rea decompile` से चुने गए फ़ंक्शन की जानकारी और स्यूडोकोड देखें। REA सेशन को चुने गए प्रोवाइडर से जोड़ता है; विफलता के बाद उसे चुपचाप बदलता नहीं है। बार-बार किए जाने वाले क्वेरी के लिए, `--snapshot PATH` केवल मेल खाते आर्टिफ़ैक्ट बाइट्स, प्रोवाइडर, सेटिंग्स, ऑपरेशन और पैरामीटर का दोबारा उपयोग करता है; स्नैपशॉट एक लोकल कैश है, सहेजा हुआ प्रोवाइडर डेटाबेस नहीं। लौटाए गए Evidence और स्पष्ट रूप से अज्ञात बातों को जस का तस रखें; अनुमानित पाथ या डीकंपाइलर टेक्स्ट को मूल सोर्स न मानें।<sup>[[16]](#references)[[18]](#references)</sup>

नेटिव ऐड-ऑन तक पहुँचने वाले JavaScript/Electron एंट्री पॉइंट के लिए, [Electron डेस्कटॉप ऐप](../../desktop-application-security/electron-desktop-apps/#static-asar-to-native-boundary-tracing-with-rea) देखें।

## <span class="translation-source-anchor" id="scripted-ida-and-ghidra-analysis-with-a-local-tcp-bridge"></span>लोकल TCP ब्रिज के साथ IDA और Ghidra का स्क्रिप्टेड विश्लेषण

[IDA-Ghidra-bridge](https://github.com/oscarsantanaarias/IDA-Ghidra-bridge) किसी **पहले से खुले** IDA डेटाबेस या Ghidra CodeBrowser प्रोग्राम के भीतर चलता है और अलग स्क्रिप्ट को उस विश्लेषण डेटाबेस से क्वेरी करने तथा उसमें बदलाव करने देता है। IDA के Python CLI से `ID_Server.py` चलाएँ (`import ID_Server`), या Ghidra के Script Manager से `Ghidra_Server.py` चलाएँ। IDA `127.0.0.1` से, पोर्ट `5073` से शुरू करके जुड़ता है और ऊँचे पोर्ट स्कैन करता है। मौजूदा Ghidra स्क्रिप्ट पोर्ट `5093` से शुरू होती है और `5102` तक के दस पोर्ट आज़माती है; इसका Java सॉकेट वाइल्डकार्ड पते से जुड़ता है, केवल लूपबैक से नहीं। कनेक्ट करने से पहले इंस्टेंस द्वारा दिखाया गया पोर्ट जाँच लें। हेडलेस एनालाइज़र से अलग, यह ब्रिज उसी GUI इंस्टेंस में वर्तमान में खुले प्रोग्राम पर काम करता है।<sup>[[21]](#references)[[22]](#references)[[23]](#references)[[24]](#references)</sup>

हर कनेक्शन पर **न्यूलाइन से समाप्त होने वाला एक कमांड** भेजें और न्यूलाइन से समाप्त होने वाला जवाब पढ़ें। आमतौर पर परिणाम JSON होता है। उदाहरण के लिए, इनपुट पाथ से संबंधित इंपोर्ट किए गए API को खोजने के बाद, `IMPORTXREF` उसके कॉल साइट खोजता है; फिर `DECOMP_XREF` चुने गए पते के कॉलरों को बैच में डीकंपाइल करता है। `FUNC` किसी फ़ंक्शन की जाँच करता है, जबकि `PCODE` डीकंपाइलर का मध्यवर्ती निरूपण लौटाता है। सक्रिय डेटाबेस का पता इस्तेमाल करें, किसी अलग रीबेस किए गए बाइनरी से कॉपी किया गया पता नहीं। नीचे दिए गए उदाहरण में IDA का डिफ़ॉल्ट पोर्ट इस्तेमाल हुआ है; Ghidra के लिए उसकी स्क्रिप्ट द्वारा दिखाया गया पोर्ट इस्तेमाल करें।<sup>[[21]](#references)[[22]](#references)[[23]](#references)</sup>

```python
import socket

with socket.create_connection(("127.0.0.1", 5073)) as sock:
    sock.sendall(b"IMPORTXREF memcpy\n")
    print(sock.makefile("r", encoding="utf-8").readline())
```

इसी चैनल से **विश्लेषण डेटाबेस में बदलाव** भी किया जा सकता है: `RENAME_FUNC`, `RETYPE`, `SETCONV`, `DEFSTRUCT`/`SETFIELD`, `MAKEFUNC` और `PATCH` नामों, प्रकारों, स्ट्रक्चर परिभाषाओं, फ़ंक्शन सीमाओं या सहेजे गए बाइट्स को बदलते हैं। `PATCH` डेटाबेस में बदलाव है, **लाइव प्रोसेस में पैच का** साक्ष्य नहीं। किसी भी लिसनर के दस्तावेज़ में प्रमाणीकरण का उल्लेख नहीं है। IDA केवल लूपबैक पर सुनता है, लेकिन Ghidra नेटवर्क इंटरफ़ेस के ज़रिए पहुँच योग्य हो सकता है; Ghidra लिसनर का उपयोग करते समय उसकी पहुँच सीमित रखें। `QUIT` किसी भी लिसनर को रोकता है, और IDA `ida_bridge_stop()` भी उपलब्ध कराता है।<sup>[[21]](#references)[[22]](#references)[[23]](#references)[[24]](#references)</sup>

## <span class="translation-source-anchor" id="arm--mips"></span>ARM और MIPS


{{#ref}}
https://github.com/nongiach/arm_now
{{#endref}}

## <span class="translation-source-anchor" id="shellcodes"></span>शेलकोड

### <span class="translation-source-anchor" id="debugging-a-shellcode-with-blobrunner"></span>blobrunner के साथ शेलकोड को डीबग करना

[**BlobRunner**](https://github.com/OALabs/BlobRunner) **शेलकोड** को आवंटित करता है, उसका **मेमोरी पता** प्रिंट करता है और निष्पादन को रोक देता है।\
IDA या x64dbg जैसे डिबगर को अटैच करें, प्रिंट किए गए पते पर ब्रेकपॉइंट सेट करें और शेलकोड को डीबग करने के लिए निष्पादन फिर से शुरू करें।

रिलीज़ के GitHub पेज पर संकलित रिलीज़ वाली ज़िप फ़ाइलें उपलब्ध हैं: [https://github.com/OALabs/BlobRunner/releases/tag/v0.0.5](https://github.com/OALabs/BlobRunner/releases/tag/v0.0.5)\
आपको अगले लिंक पर Blobrunner का थोड़ा संशोधित संस्करण मिल सकता है। इसे संकलित करने के लिए, बस **Visual Studio Code में C/C++ प्रोजेक्ट बनाएँ, कोड कॉपी करके पेस्ट करें और उसे बिल्ड करें**।


{{#ref}}
blobrunner.md
{{#endref}}

### <span class="translation-source-anchor" id="debugging-a-shellcode-with-jmp2it"></span>jmp2it के साथ शेलकोड को डीबग करना

[**jmp2it**](https://github.com/adamkramer/jmp2it/releases/tag/v1.4), BlobRunner जैसा ही है। यह शेलकोड को आवंटित करता है और अनंत लूप में प्रवेश करता है। डिबगर अटैच करें, **2–5 सेकंड** तक निष्पादन फिर से शुरू करें, उस लूप के भीतर रोकें और फिर अगले कॉल तक स्टेप करें, जो निष्पादन को आवंटित शेलकोड में स्थानांतरित करता है।

![आवंटित शेलकोड को कॉल करने से ठीक पहले, jmp2it के अनंत लूप में डिबगर रुका हुआ है](<../../images/image (509).png>)

आप [रिलीज़ पेज पर jmp2it का संकलित संस्करण](https://github.com/adamkramer/jmp2it/releases/) डाउनलोड कर सकते हैं।

### <span class="translation-source-anchor" id="debugging-shellcode-using-cutter"></span>Cutter का उपयोग करके शेलकोड को डीबग करना

[**Cutter**](https://github.com/rizinorg/cutter/releases/tag/v1.12.0), radare का GUI है। Cutter का उपयोग करके आप शेलकोड का अनुकरण कर सकते हैं और उसका गतिशील रूप से निरीक्षण कर सकते हैं।

ध्यान दें कि Cutter में "फ़ाइल खोलें" और "शेलकोड खोलें" विकल्प हैं। मेरे मामले में, जब मैंने शेलकोड को फ़ाइल के रूप में खोला, तो उसने उसे सही ढंग से डीकंपाइल किया, लेकिन जब मैंने उसे शेलकोड के रूप में खोला, तो ऐसा नहीं हुआ:

![एक ही बाइट्स को फ़ाइल या शेलकोड के रूप में खोलने पर Cutter में अलग-अलग विश्लेषण परिणाम दिखाई दे रहे हैं](<../../images/image (562).png>)

जिस स्थान पर आप अनुकरण शुरू करना चाहते हैं, वहाँ bp सेट करें; ऐसा लगता है कि Cutter वहीं से अपने आप अनुकरण शुरू कर देगा:

![Cutter में अनुकरण शुरू करने से पहले, इच्छित शेलकोड एंट्री पर ब्रेकपॉइंट सेट करना](<../../images/image (589).png>)

![Cutter एम्युलेटर चुने गए शेलकोड ब्रेकपॉइंट पर रुका हुआ है](<../../images/image (387).png>)

उदाहरण के लिए, आप स्टैक को हेक्स डंप के भीतर देख सकते हैं:

![Cutter के हेक्स डंप में अनुकरण किए गए शेलकोड स्टैक को देखना](<../../images/image (186).png>)

### <span class="translation-source-anchor" id="deobfuscating-shellcode-and-getting-executed-functions"></span>शेलकोड को डिऑब्फ़स्केट करना और निष्पादित किए गए फ़ंक्शन प्राप्त करना

आपको [**scdbg**](http://sandsprite.com/blogs/index.php?uid=7&pid=152) आज़माना चाहिए।\
यह आपको बताएगा कि शेलकोड **किन फ़ंक्शनों** का उपयोग कर रहा है और क्या वह मेमोरी में खुद को **डिकोड** कर रहा है।

```bash
scdbg.exe -f shellcode # Get info
scdbg.exe -f shellcode -r #show analysis report at end of run
scdbg.exe -f shellcode -i -r #enable interactive hooks (file and network) and show analysis report at end of run
scdbg.exe -f shellcode -d #Dump decoded shellcode
scdbg.exe -f shellcode /findsc #Find offset where starts
scdbg.exe -f shellcode /foff 0x0000004D #Start the executing in that offset
```

scDbg में एक ग्राफ़िकल लॉन्चर भी है, जहाँ आप मनचाहे विकल्प चुनकर शेलकोड निष्पादित कर सकते हैं

![शेलकोड इम्यूलेशन और ट्रेसिंग विकल्प चुनने के लिए scDbg का ग्राफ़िकल लॉन्चर](<../../images/image (258).png>)

**डंप बनाएँ** विकल्प मेमोरी में शेलकोड को गतिशील रूप से बदले जाने पर अंतिम शेलकोड का डंप बनाएगा (डिकोड किए गए शेलकोड को डाउनलोड करने के लिए उपयोगी)। **शुरुआती ऑफ़सेट** किसी खास ऑफ़सेट से शेलकोड शुरू करने के लिए उपयोगी हो सकता है। **डिबग शेल** विकल्प scDbg टर्मिनल का उपयोग करके शेलकोड को डिबग करने के लिए उपयोगी है (हालाँकि, मुझे लगता है कि इस काम के लिए पहले बताए गए विकल्पों में से कोई भी बेहतर है, क्योंकि उनसे आप Ida या x64dbg का उपयोग कर पाएँगे)।

### <span class="translation-source-anchor" id="disassembling-using-cyberchef"></span>CyberChef का उपयोग करके डिसअसेंबल करना

अपनी शेलकोड फ़ाइल को इनपुट के रूप में अपलोड करें और उसे डीकंपाइल करने के लिए निम्नलिखित रेसिपी का उपयोग करें: [https://gchq.github.io/CyberChef/#recipe=To_Hex('Space',0)Disassemble_x86('32','Full%20x86%20architecture',16,0,true,true)](<https://gchq.github.io/CyberChef/index.html#recipe=To_Hex('Space',0)Disassemble_x86('32','Full%20x86%20architecture',16,0,true,true)>)

## <span class="translation-source-anchor" id="mba-obfuscation-deobfuscation"></span>MBA ऑब्फ़स्केशन को डी-ऑब्फ़स्केट करना

**मिश्रित बूलियन-अंकगणित (MBA)** ऑब्फ़स्केशन `x + y` जैसी सरल अभिव्यक्तियों को ऐसे फ़ॉर्मूलों के पीछे छिपाता है जिनमें अंकगणितीय (`+`, `-`, `*`) और बिटवाइज़ ऑपरेटर (`&`, `|`, `^`, `~`, शिफ़्ट) मिले होते हैं। ध्यान देने वाली बात यह है कि ये सर्वसमिकाएँ आम तौर पर केवल **निश्चित-चौड़ाई वाली मॉड्यूलर अंकगणित** के तहत ही सही होती हैं, इसलिए कैरी और ओवरफ़्लो मायने रखते हैं:

```c
(x ^ y) + 2 * (x & y) == x + y
```

इस तरह की अभिव्यक्ति को सामान्य बीजगणितीय टूल से सरल करने पर आसानी से गलत नतीजा मिल सकता है, क्योंकि बिट-चौड़ाई के अर्थ की अनदेखी हो जाती है।<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="practical-workflow"></span>व्यावहारिक कार्यप्रवाह

1. लिफ़्ट किए गए कोड/IR/डिकंपाइलर आउटपुट से **मूल बिट-चौड़ाई** (`8/16/32/64` बिट) बनाए रखें।
2. सरल करने की कोशिश से पहले **अभिव्यक्ति का वर्गीकरण** करें:
   - **रैखिक**: बिटवाइज़ परमाणुओं के भारित योग
   - **अर्ध-रैखिक**: रैखिक पदों के साथ स्थिर मास्क, जैसे `x & 0xFF`
   - **बहुपद**: गुणनफल मौजूद हों
   - **मिश्रित**: गुणनफल और बिटवाइज़ लॉजिक एक-दूसरे में गुंथे हों, अक्सर बार-बार आने वाली उप-अभिव्यक्तियों के साथ
3. हर संभावित रूपांतरण को रैंडम टेस्टिंग या SMT प्रूफ़ से **सत्यापित करें**। अगर समतुल्यता साबित नहीं की जा सकती, तो अनुमान लगाने के बजाय मूल अभिव्यक्ति रखें।

### <span class="translation-source-anchor" id="bypass-flattened-control-flow-with-a-narrow-execution-slice"></span>सीमित एक्ज़ीक्यूशन स्लाइस से फ़्लैटन किए गए कंट्रोल फ़्लो को बायपास करें

पूरा कंट्रोल-फ़्लो ग्राफ़ पुनः प्राप्त करना अक्सर ज़रूरी नहीं होता। कंट्रोल-फ़्लो फ़्लैटनिंग, अपारदर्शी प्रेडिकेट, बड़े डिस्पैचर या MBA-प्रधान कोड के मामले में, एन्क्रिप्ट किए गए ब्लॉब और आउटपुट बफ़र के संदर्भों का अनुसरण करके उस सबसे छोटी रूटीन तक पहुँचें जो उन्हें रूपांतरित करती है। फिर केवल उस डेटा-फ़्लो स्लाइस को दोबारा बनाएँ या उसे स्वतंत्र रूप से निष्पादित करें; अगर संबंधित स्थिति को सीधे प्रारंभ किया जा सकता है, तो डिस्पैचर आवश्यक समाधान का हिस्सा नहीं है।<sup>[[7]](#references)</sup>

एक व्यावहारिक कार्यप्रवाह यह है:<sup>[[7]](#references)</sup>

1. एक्ज़ीक्यूटेबल और डेटा सेक्शन, रिलोकशन तथा क्रॉस-रेफ़रेंस की सूची बनाएँ। बाइट क्रम और एलिमेंट की चौड़ाई बनाए रखते हुए `.rodata` से संभावित टेबल डंप करें।
2. उस आख़िरी रूटीन की पहचान करें जो प्लेनटेक्स्ट या आउटपुट बफ़र में लिखता है। उसके इनपुट, संदर्भित टेबल, इम्पोर्ट किए गए कॉल और आवश्यक ग्लोबल स्टेट दर्ज करें।
3. केवल उन्हीं ऑपरेशनों को फ़िक्स्ड-विथ Python मॉडल में उतारें। यदि उस हिस्से के लिए अब भी बहुत अधिक स्टेट की ज़रूरत हो, तो पूरे प्रोग्राम का अनुकरण करने के बजाय Unicorn, QEMU या डीबगर में रूटीन चलाएँ और अप्रासंगिक इम्पोर्ट को हुक करें।
4. पुष्टि करें कि एक्स्ट्रैक्टर वास्तव में दिए गए बाइनरी से अपना आउटपुट निकालता है: चुपचाप इस्तेमाल होने वाले फ़ॉलबैक हटाएँ, उसमें एम्बेड किए गए उत्तर खोजें, और बदली हुई स्ट्रिंग, कुंजियों, आइडेंटिफ़ायर, लेआउट तथा ऑब्फ़स्केशन सीड वाले अनदेखे बिल्ड पर इसे चलाएँ।

पहले चरण में उपयोगी कमांड हैं:<sup>[[7]](#references)</sup>

```bash
readelf -SW target
objdump -s -j .rodata target > rodata.txt
objdump -d target | rg 'adrp|add|ldr|str'
```

#### <span class="translation-source-anchor" id="detect-mba-expressions-that-are-disguised-constants"></span>स्थिरांक के रूप में छिपे MBA एक्सप्रेशन पहचानें

इनपुट पर निर्भर दिखने वाला बाइट एक्सप्रेशन इनपुट को पूरी तरह निरस्त कर सकता है। इसकी टेबल निकालने के बाद, पूरे 8-बिट डोमेन पर एक्सप्रेशन का मूल्यांकन करें; आउटपुट का सिंगलटन सेट सिद्ध करता है कि आसपास की स्टेट मशीन को रिकवर किए बिना वह बाइट स्थिरांक है।<sup>[[7]](#references)</sup>

```python
def mba(a, b, c, d, e, x):
    return ((((a | (~x & 0xff)) & c) +
             ((x | b) & d)) ^ e) & 0xff

decoded = bytearray()
for row in zip(A, B, C, D, E):
    outputs = {mba(*row, x) for x in range(256)}
    if len(outputs) != 1:
        raise ValueError("expression depends on x")
    decoded.append(outputs.pop())
print(decoded)
```

आख़िरी मास्क बनाए रखें, क्योंकि मूल जोड़ में बाइट-चौड़ाई के अनुसार रैपअराउंड होता है। अधिक चौड़े डोमेन के लिए, SMT सॉल्वर से पूछें कि क्या समान चौड़ाई वाले दो सांकेतिक इनपुट के लिए `f(x1) != f(x2)` संतुष्ट किया जा सकता है: `unsat` अपरिवर्तनीयता सिद्ध करता है, जबकि `sat` एक प्रतिउदाहरण देता है और इसका अर्थ है कि इनपुट को हटाया नहीं जा सकता।<sup>[[7]](#references)</sup>

#### <span class="translation-source-anchor" id="recognize-environment-bound-decoding"></span>एनवायरनमेंट-बाउंड डिकोडिंग पहचानें

एंटी-एनालिसिस जाँचों के लिए ब्रांच करना या क्रैश होना ज़रूरी नहीं है। कोई डिकोडर सेंसर के परिणाम को की-बिट, ओपेक-प्रीडिकेट स्थिरांक या फ़्लैटन किए गए डिस्पैचर स्टेट में मिला सकता है, सामान्य रूप से चलता रह सकता है और एम्युलेटर में विश्वसनीय दिखने वाला, लेकिन ग़लत प्लेनटेक्स्ट दे सकता है। इसलिए, केवल दिखाई देने वाली विफलता वाली ब्रांचों को पैच करना पर्याप्त नहीं है; एनवायरनमेंट प्रोब से डिकोडर स्टेट तक डेटा निर्भरता ट्रेस करें, असली डिवाइस और एम्युलेटर पर उसी हिस्से की तुलना करें, और जाँचें कि हर सेंसर परिणाम को ज़बरन लागू करने से अंतिम बफ़र कैसे बदलता है।<sup>[[7]](#references)</sup>

### CoBRA

[**CoBRA**](https://github.com/trailofbits/CoBRA) मैलवेयर विश्लेषण और संरक्षित बाइनरी को रिवर्स करने के लिए एक व्यावहारिक MBA सिंप्लिफ़ायर है। यह एक्सप्रेशन का वर्गीकरण करता है और हर चीज़ पर एक ही सामान्य री-राइट पास लागू करने के बजाय उसे विशेषीकृत पाइपलाइन से गुज़ारता है।<sup>[[2]](#references)</sup>

त्वरित उपयोग:

```bash
# Recover arithmetic from a logic-heavy MBA
cobra-cli --mba "(x&y)+(x|y)"
# x + y

# Preserve fixed-width wraparound semantics
cobra-cli --mba "(x&0xFF)+(x&0xFF00)" --bitwidth 16
# x

# Ask CoBRA to prove the rewrite with Z3
cobra-cli --mba "(a^b)+(a&b)+(a&b)" --verify
```

उपयोगी मामले:

- **लीनियर MBA**: CoBRA बूलियन इनपुट पर एक्सप्रेशन का मूल्यांकन करता है, एक सिग्नेचर निकालता है, और पैटर्न मैचिंग, ANF कन्वर्ज़न तथा कोएफ़िशिएंट इंटरपोलेशन जैसे कई रिकवरी तरीकों को आज़माता है।
- **सेमीलाइनियर MBA**: कॉन्स्टेंट-मास्क किए गए एटम को बिट-पार्टिशन वाली रिकंस्ट्रक्शन से फिर बनाया जाता है, ताकि मास्क किए गए क्षेत्र सही रहें।
- **पॉलीनॉमियल/मिक्स्ड MBA**: प्रोडक्ट को कोर में विघटित किया जाता है और बाहरी संबंध को सरल बनाने से पहले दोहराए गए सब-एक्सप्रेशन को टेम्परेरी में उठाया जा सकता है।

मिक्स्ड आइडेंटिटी का उदाहरण, जिसे रिकवर करने की कोशिश करना अक्सर उपयोगी होता है:

```c
(x & y) * (x | y) + (x & ~y) * (~x & y)
```

यह घटकर इतना रह सकता है:

```c
x * y
```

### <span class="translation-source-anchor" id="reversing-notes"></span>रिवर्सिंग नोट्स

- सटीक गणना को अलग करने के बाद, CoBRA को **लिफ़्ट किए गए IR एक्सप्रेशन** या डीकम्पाइलर आउटपुट पर चलाना बेहतर है।
- जब अभिव्यक्ति मास्क्ड अंकगणित या संकीर्ण रजिस्टरों से आई हो, तो स्पष्ट रूप से `--bitwidth` का उपयोग करें।
- यदि आपको अधिक मज़बूत प्रमाण चरण चाहिए, तो यहाँ स्थानीय Z3 नोट्स देखें:


{{#ref}}
satisfiability-modulo-theories-smt-z3.md
{{#endref}}

- CoBRA, **LLVM पास प्लगइन** (`libCobraPass.so`) के रूप में भी उपलब्ध है। यह तब उपयोगी है जब आप बाद के विश्लेषण पास चलाने से पहले MBA-प्रधान LLVM IR को सामान्यीकृत करना चाहते हैं।
- जिन मिश्रित-डोमेन अवशेषों में कैरी संवेदनशील हो और जिनका समर्थन उपलब्ध न हो, उन्हें मूल अभिव्यक्ति बनाए रखने और कैरी पथ पर मैन्युअल रूप से विचार करने का संकेत मानना चाहिए।

## <span class="translation-source-anchor" id="recovering-xor-state-control-flow-flattening"></span>XOR-स्थिति नियंत्रण-प्रवाह फ़्लैटनिंग को पुनर्प्राप्त करना

OLLVM-शैली का फ़्लैटनर वर्तमान बेसिक-ब्लॉक स्थिति को दो 64-बिट रजिस्टरों में रख सकता है और डिस्पैचर पर XOR का उपयोग करके उसे पुनर्निर्मित कर सकता है। हर मूल ब्लॉक अपनी अगली स्थिति के लिए रजिस्टरों की जोड़ी लिखता है और डिस्पैचर पर वापस छलाँग लगाता है। कोई सशर्त ब्लॉक CPU फ़्लैग के अनुसार जोड़ी के एक आधे हिस्से को बदलने के लिए `CMOVcc` का उपयोग कर सकता है, इसलिए केवल दिखाई देने वाले ब्रांच निर्देशों को देखने से दोनों संभावित उत्तराधिकारी छूट जाते हैं। अप्रत्यक्ष-जंप डिस्पैचर के विपरीत, इस संरचना में हर जगह सीधे बैक-एज हो सकते हैं।<sup>[[19]](#references)[[20]](#references)</sup>

ग्राफ़ को पुनर्प्राप्त करने के लिए, डिस्पैचर तुलना वृक्ष और दोनों स्थिति रजिस्टरों की पहचान करें, हर तुलना किए गए XOR स्थिति को उसके लक्ष्य ब्लॉक से मैप करें, फिर प्रत्येक मूल ब्लॉक में रजिस्टरों की जोड़ी को लिखने वाले पहुँचते हुए लेखनों का पता लगाएँ। सशर्त लेखनों के लिए, फ़्लैग सेट करने वाला निर्देश और `CMOVcc` के दोनों परिणाम शामिल करें। हर ब्लॉक के डिस्पैचर निकास को उसके निर्धारित सीधे उत्तराधिकारी या सशर्त ब्रांच से बदलें; बाइनरी में पैच किए बिना डिस्पैचर फिर पहुँच से बाहर हो जाएगा। यह पूर्ण-CFG दृष्टिकोण है; यदि केवल एक डिकोडर महत्वपूर्ण है, तो ऊपर दिया गया [संकीर्ण निष्पादन-स्लाइस वर्कफ़्लो](#bypass-flattened-control-flow-with-a-narrow-execution-slice) तेज़ हो सकता है।<sup>[[19]](#references)[[20]](#references)</sup>

[DispatchThis](https://github.com/YungBinary/DispatchThis) Binary Ninja में इस संरचना को स्वचालित करता है। `plugins/DispatchThis` को Binary Ninja की उपयोगकर्ता प्लगइन डायरेक्टरी में कॉपी करें और फिर से शुरू करें। प्रभावित फ़ंक्शन में, **Function Settings** खोलें और `OLLVM_XOR_64` चुनें; यदि विश्लेषण शुरू न हो, तो **Analysis → Reanalyze All Functions** का उपयोग करें। यह मोड फ़ाइल के बाइट्स के बजाय MLIL नियंत्रण-प्रवाह किनारों को फिर से लिखता है, और इसे Z3 या अप्रत्यक्ष-जंप रिज़ॉल्वर की आवश्यकता नहीं होती। इसे Binary Ninja 5.3.9757+ पर आज़माया गया है; यह हर ब्लॉक के मृत स्थिति-लेखनों को नहीं हटाता, इसलिए उन्हें शेष सक्रिय संक्रमण न समझें।<sup>[[19]](#references)</sup>

## [Movfuscator](https://github.com/xoreaxeaxeax/movfuscator)

यह ऑबफ़स्केटर प्रोग्राम ऑपरेशनों को `mov`-आधारित निर्देश अनुक्रमों से बदलता है और नियंत्रण-प्रवाह बदलने के लिए सिग्नल/अपवाद हैंडलिंग का उपयोग करता है। विवरण के लिए:

- [https://www.youtube.com/watch?v=2VF_wPkiBJY](https://www.youtube.com/watch?v=2VF_wPkiBJY)
- [https://github.com/xoreaxeaxeax/movfuscator/blob/master/slides/domas_2015_the_movfuscator.pdf](https://github.com/xoreaxeaxeax/movfuscator/blob/master/slides/domas_2015_the_movfuscator.pdf)

समर्थित बाइनरी के लिए, [demovfuscator](https://github.com/kirschju/demovfuscator) परिणाम को डीऑबफ़स्केट कर सकता है। इसकी कई निर्भरताएँ हैं।

```
apt-get install libcapstone-dev
apt-get install libz3-dev
```

और [keystone इंस्टॉल करें](https://github.com/keystone-engine/keystone/blob/master/docs/COMPILE-NIX.md) (`apt-get install cmake; mkdir build; cd build; ../make-share.sh; make install`)

यदि आप **CTF खेल रहे हैं, तो फ़्लैग ढूँढ़ने का यह उपाय** बहुत उपयोगी हो सकता है: [https://dustri.org/b/defeating-the-recons-movfuscator-crackme.html](https://dustri.org/b/defeating-the-recons-movfuscator-crackme.html)

## Rust

**एंट्री पॉइंट** खोजने के लिए, फ़ंक्शनों में `::main` खोजें, जैसे:

![फ़ंक्शन नामों में डबल-कोलन main खोजकर Ghidra में Rust एंट्री पॉइंट ढूँढ़ना](<../../images/image (1080).png>)

इस मामले में बाइनरी का नाम authenticator था, इसलिए यह स्पष्ट है कि यही दिलचस्प main फ़ंक्शन है।\
कॉल किए जा रहे **फ़ंक्शनों** के **नाम** जानने के बाद, उनके **इनपुट** और **आउटपुट** के बारे में जानने के लिए उन्हें **इंटरनेट** पर खोजें।

### <span class="translation-source-anchor" id="recovering-rust-strings-from-elf-firmware"></span>ELF फ़र्मवेयर से Rust स्ट्रिंग्स पुनर्प्राप्त करना

**Rust ELF** बाइनरी में, कई स्थिर स्ट्रिंग्स को C-शैली के NUL-टर्मिनेटेड पॉइंटर के रूप में संदर्भित नहीं किया जाता। एक आम `rustc` लेआउट में **`.data.rel.ro`** के अंदर **पॉइंटर/लंबाई टपल** होता है, जो **`.rodata`** में संग्रहीत वास्तविक स्ट्रिंग ब्लॉब की ओर संकेत करता है:

```text
[8-byte little-endian pointer][8-byte little-endian length]
```

इसका अर्थ है कि `strings` या Ghidra का डिफ़ॉल्ट विश्लेषण आस-पास की स्ट्रिंग्स को मिला सकता है या क्रॉस-रेफ़रेंस पूरी तरह से चूक सकता है।<sup>[[3]](#references)</sup>

त्वरित कार्यप्रवाह:

```bash
readelf -S <bin>
objdump -h <bin>
```

1. **`.rodata`** का वर्चुअल पता और आकार प्राप्त करें।
2. **`.data.rel.ro`** को एक-एक वर्ड करके सूचीबद्ध करें।
3. `.rodata` पता-सीमा के भीतर आने वाले किसी भी मान को संभावित स्ट्रिंग पॉइंटर मानें।
4. अगले वर्ड को संभावित लंबाई मानें।
5. उचितता जाँच लागू करें (उदाहरण के लिए, **4** से **100** बाइट तक की लंबाइयाँ रखें)।
6. `0x00` तक स्कैन करने के बजाय, `.rodata` से ठीक `length` बाइट पढ़ें।

न्यूनतम एक्स्ट्रैक्टर लॉजिक:

```python
for off in range(0, len(data_rel_ro), 8):
    ptr = u64(data_rel_ro[off:off+8])
    length = u64(data_rel_ro[off+8:off+16])
    if rodata_start <= ptr < rodata_end and 4 <= length <= 100:
        start = ptr - rodata_start
        print(rodata[start:start+length])
```

फ़र्मवेयर रिवर्सिंग में यह विशेष रूप से उपयोगी है, क्योंकि पुनर्प्राप्त Rust स्ट्रिंग्स अक्सर **HTTP रूट, RPC नाम, लॉग संदेश, assertions, फ़ाइल नाम, कॉन्फ़िगरेशन कुंजियाँ, कमांड हैंडलर और प्रमाणीकरण-संबंधी लॉजिक** उजागर करती हैं।

यदि Ghidra ये स्ट्रिंग्स नहीं ढूँढ़ पाता, तो ऐसा कस्टम स्क्रिप्ट/प्लगइन चलाएँ जो इसी हीयूरिस्टिक को लागू करे और संदर्भित `.rodata` ऑफ़सेट पर स्ट्रिंग डेटा बनाए। Pen Test Partners के प्रकाशित `rust-strings` और `RustStrings.py` टूल, इस विचार को अन्य **वर्ड आकारों, एंडियननेस और सेक्शन लेआउट** के अनुसार ढालने के लिए अच्छे संदर्भ हैं।<sup>[[4]](#references)</sup><sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="delphi"></span>**डेल्फ़ी**

Delphi से कंपाइल की गई बाइनरी के लिए, आप [https://github.com/crypto2011/IDR](https://github.com/crypto2011/IDR) का उपयोग कर सकते हैं।

यदि आपको Delphi बाइनरी को रिवर्स करना हो, तो मैं IDA प्लगइन [https://github.com/Coldzer0/IDA-For-Delphi](https://github.com/Coldzer0/IDA-For-Delphi) का उपयोग करने की सलाह दूँगा।

Python प्लगइन लोड करने के लिए IDA में **Alt+F7** दबाएँ, फिर प्लगइन फ़ाइल चुनें।

यह प्लगइन बाइनरी चलाएगा और डिबगिंग शुरू होते ही फ़ंक्शन नामों को गतिशील रूप से हल करेगा। डिबगिंग शुरू करने के बाद Start बटन (हरा वाला या f9) फिर से दबाएँ और वास्तविक कोड की शुरुआत में एक ब्रेकपॉइंट आ जाएगा।

यदि आप ग्राफ़िकल एप्लिकेशन में कोई बटन दबाते हैं, तो डीबगर उस बटन द्वारा 호출 किए गए फ़ंक्शन पर रुक सकता है।

## Golang

सामान्य Go बाइनरी के लिए, [IDAGolangHelper](https://github.com/sibears/IDAGolangHelper) रनटाइम संरचनाएँ पुनर्प्राप्त कर सकता है और IDA में फ़ंक्शन के नाम बेहतर बना सकता है। इसका Python प्लगइन लोड करने के लिए **Alt+F7** दबाएँ।

यदि आपको किसी Golang बाइनरी को रिवर्स करना हो, तो मेरा सुझाव है कि आप IDA प्लगइन [https://github.com/sibears/IDAGolangHelper](https://github.com/sibears/IDAGolangHelper) का उपयोग करें।

IDA में Python प्लगइन लोड करने के लिए **Alt+F7** दबाएँ, फिर प्लगइन फ़ाइल चुनें।

इससे फ़ंक्शनों के नाम हल हो जाएँगे।

### <span class="translation-source-anchor" id="recover-metadata-without-the-symbol-table"></span>सिंबल टेबल के बिना मेटाडेटा पुनर्प्राप्त करें

स्ट्रिप की गई Go एक्ज़ीक्यूटेबल को भी प्रोग्राम काउंटरों को फ़ंक्शनों से मैप करने के लिए रनटाइम मेटाडेटा की आवश्यकता होती है। [GoReSym](https://github.com/mandiant/GoReSym), Go रनटाइम से लिए गए कोड का उपयोग करके `pclntab` और `moduledata` जैसी संरचनाओं का पता लगाता है और उनका पार्स करता है। इससे पारंपरिक सिंबल टेबल पर निर्भर हुए बिना फ़ंक्शन की सीमाएँ, नाम, स्रोत पथ, प्रकार और बिल्ड विवरण पुनर्प्राप्त किए जा सकते हैं।<sup>[[9]](#references)[[13]](#references)</sup>

```bash
GoReSym.exe -t -d -p /path/to/sample.exe > goresym.json
```

ऑबफ़स्केटर इन संरचनाओं को उपयोग योग्य रखते हुए पुनर्प्राप्त नामों को बदल सकता है। उदाहरण के लिए, Garble आइडेंटिफ़ायर और पैकेज पथों का हैश बनाता है और बिल्ड, मॉड्यूल तथा डीबग जानकारी हटा देता है।<sup>[[12]](#references)</sup> ऑबफ़स्केट किए गए पैकेज टोकन को उस पैकेज के फ़ंक्शनों में एकसमान रहना चाहिए। बार-बार आने वाले टोकन के आधार पर फ़ंक्शनों को समूहित करें, उसके कॉल किए गए फ़ंक्शनों, स्ट्रिंगों और API से किसी एक पैकेज का अनुमान लगाएँ, फिर उस पैकेज का लेबल पूरे समूह पर लागू करें।<sup>[[13]](#references)</sup>

### <span class="translation-source-anchor" id="recover-garble-names-with-goresolver"></span>GoResolver से Garble के नाम पुनर्प्राप्त करें

[GoResolver](https://github.com/volexity/GoResolver) रनटाइम-सिंबल निष्कर्षण को स्वच्छ संदर्भ जनरेशन और कंट्रोल-फ़्लो-ग्राफ़ (CFG) मिलान के साथ जोड़ता है। यह क्रम अपनाएँ:<sup>[[10]](#references)[[13]](#references)</sup>

1. **कंपाइलर संस्करण पहचानें।** पहले `BuildInfo` और एम्बेड किए गए संस्करण स्ट्रिंग आज़माएँ। यदि ऑबफ़स्केटर ने इन्हें हटा दिया है, तो बंडल किए गए Go रनटाइम के हिस्सों की तुलना संस्करण-विशिष्ट संदर्भ रनटाइम से करें। Volexity के परीक्षणों में, रनटाइम का लगभग `2%` हिस्सा प्रमुख Go संस्करणों में अंतर करने के लिए पर्याप्त था। इसे अनुभवजन्य अनुकूलन मानें, सार्वभौमिक सीमा नहीं।<sup>[[13]](#references)</sup>
2. **मिलान के लिए संदर्भ बनाएँ।** पहचाने गए Go संस्करण, लक्ष्य आर्किटेक्चर और संभावित लाइब्रेरी के लिए स्वच्छ बाइनरी जनरेट करें। टूलचेन का मिलान करने से कंपाइलर द्वारा जनरेट किए गए CFG में अंतर कम होता है।<sup>[[10]](#references)[[13]](#references)</sup>
3. **फ़ंक्शनों की तुलना करें।** GoGrapher फ़ंक्शन CFG का मिलान करता है और `0.0` से `1.0` तक सामान्यीकृत स्कोर देता है। इसके बेसिक-ब्लॉक मिलान का आधार समान निर्देशों की भारित तुलना है। उच्च-विश्वास वाले मिलान रैंडमाइज़ किए गए फ़ंक्शनों को उनके स्वच्छ कार्यान्वयन से मैप करते हैं। कमज़ोर मिलान भी किसी पैकेज या मॉड्यूल की पहचान कर सकते हैं।<sup>[[8]](#references)[[11]](#references)[[13]](#references)</sup>
4. **सत्यापित करें और आयात करें।** प्रस्तावित नामों की पुष्टि कॉल संबंधों, कॉन्स्टेंट, स्ट्रिंगों और साइड इफ़ेक्ट से करें, फिर IDA या Ghidra के लिए GoResolver प्लगइन से JSON रिपोर्ट आयात करें।<sup>[[10]](#references)[[13]](#references)</sup>

टूलचेन इंस्टॉल करें और संयुक्त एक्सट्रैक्टर तथा ग्राफ़ मैचर चलाएँ:<sup>[[10]](#references)</sup>

```bash
python3 -m venv goresolver-env
source goresolver-env/bin/activate
pip install goresolver

# Automatic Go-version detection and reference selection
goresolver resolve -o report.json /path/to/sample.exe

# Override the version/libraries and confidence threshold when known
goresolver resolve -v go1.23.4 -l os/exec net/http \
  -t 0.9 -o report.json /path/to/sample.exe
```

महत्वपूर्ण मैच के लिए डिफ़ॉल्ट थ्रेशोल्ड `0.9` है। `--extract` और `--graph` स्विच किसी भी चरण को अलग से चलाने देते हैं, जबकि डिफ़ॉल्ट रूप से दोनों चलते हैं, क्योंकि पुनर्प्राप्त रनटाइम मेटाडेटा और CFG साक्ष्य एक-दूसरे के पूरक हैं।<sup>[[10]](#references)</sup> CFG स्कोर अनुमान-आधारित हैं: इनलाइनिंग, बिल्ड फ़्लैग, आर्किटेक्चर और लाइब्रेरी संस्करणों के अंतर ग्राफ़ की संरचना बदल सकते हैं, इसलिए कम-विश्वास वाले नाम थोपने के बजाय अनसुलझे फ़ंक्शन को वैसे ही रखें।<sup>[[13]](#references)</sup>

### <span class="translation-source-anchor" id="recovering-the-go-string-table"></span>Go स्ट्रिंग टेबल पुनर्प्राप्त करना

Go बाइनरी में हर लिंक किए गए पैकेज के स्ट्रिंग बाइट एक ही सन्निहित टेबल में होते हैं। इन प्रविष्टियों का अंत NUL से चिह्नित नहीं होता, और रनटाइम संरचनाएँ टेबल का आधार या आकार उजागर नहीं करतीं। हालाँकि, कंपाइलर सभी ऑपरेटिंग सिस्टम और आर्किटेक्चर में पहले लंबाई के अनुसार और फिर वर्णक्रमानुसार प्रविष्टियाँ व्यवस्थित करता है। इसलिए, एक प्रविष्टि मिलने के बाद विश्लेषक आस-पास की प्रविष्टियों को क्रमशः देख सकता है और स्ट्रिंग कोड से जोड़ने के लिए डेटा क्रॉस-रेफ़रेंस का उपयोग कर सकता है।<sup>[[15]](#references)</sup>

[GoStringExtractor](https://github.com/volexity/GoStringExtractor) IDA Pro और Ghidra में इस कार्यप्रवाह को स्वचालित करता है। पहले ऑटो-विश्लेषण पूरा होने दें, क्योंकि प्लगइन डेटा-सेगमेंट क्रॉस-रेफ़रेंस पर निर्भर करता है। इसका डिफ़ॉल्ट एंकर रनटाइम स्ट्रिंग `entersyscall` है; इसके बाद यह किसी भी दिशा में स्कैन कर सकता है, पुनर्प्राप्त स्ट्रिंग को डेटाबेस में परिभाषित कर सकता है और स्ट्रिंगों को संदर्भित करने वाले फ़ंक्शन की JSON मैपिंग निर्यात कर सकता है।<sup>[[14]](#references)</sup>

लिंक की गई लाइब्रेरी के अनावश्यक परिणामों से एप्लिकेशन या मैलवेयर कोड को अलग करने के लिए, रिपोर्ट को संदर्भित करने वाले फ़ंक्शन के पैकेज के अनुसार फ़िल्टर करें। यह तकनीक Garble के `-literals` रूपांतरण जैसे ऑबफ़स्केशन से नष्ट हुए लिटरल पुनर्प्राप्त नहीं कर सकती। फिर भी यह उन रनटाइम स्ट्रिंगों को व्यवस्थित कर सकती है जो ऑबफ़स्केटेड नहीं हुई हैं।<sup>[[14]](#references)[[15]](#references)</sup>

### <span class="translation-source-anchor" id="recovering-go-runtime-types"></span>Go रनटाइम प्रकार पुनर्प्राप्त करना

Go में कचरा संग्रह जैसी सुविधाओं द्वारा उपयोग की जाने वाली रनटाइम प्रकार जानकारी शामिल होती है। जब बिल्ड जानकारी हटाई गई हो या डिसअसेंबलर इस मेटाडेटा को पार्स न करे, तो निर्देश मनमाने डेटा पतों को लोड करते हुए दिख सकते हैं और लक्षित क्षेत्र का प्रकार निर्धारित नहीं होता। मेटाडेटा पुनर्प्राप्त करने से वे पते पढ़ने योग्य प्रकार संदर्भों में बदल जाते हैं और पैकेज की क्षमताओं को समझना आसान हो जाता है।<sup>[[15]](#references)</sup>

[GoResolver](https://github.com/volexity/GoResolver) प्रतीक निकाल सकता है और रनटाइम प्रकारों को पार्स करके JSON रिपोर्ट बना सकता है। वर्तमान CLI में `resolve` सबकमांड का उपयोग होता है:<sup>[[10]](#references)</sup>

```bash
pip install goresolver
goresolver resolve -x -y -o report.json sample_bin.exe
```

`-y`/`--types` विकल्प प्रकार पार्सिंग सक्षम करता है। पुनर्प्राप्त प्रकारों को परिभाषित करने और विश्लेषण डेटाबेस में उनके संदर्भ लागू करने के लिए, रिपोर्ट को GoResolver के IDA Pro या Ghidra प्लगइन से इंपोर्ट करें। इस सुविधा के साथ पेश किए गए रिपोर्ट फ़ॉर्मैट में, `-y` को छोड़ने पर RTTI पता और पुनर्प्राप्त-प्रकार सदस्य null रहते हैं।<sup>[[10]](#references)[[15]](#references)</sup>

GoResolver x86, AMD64, ARM और ARM64 के लिए PE, ELF और Mach-O सैंपल का समर्थन करता है, इसलिए यही कार्यप्रवाह Windows, Linux और macOS की Go बाइनरी पर लागू होता है।<sup>[[10]](#references)</sup>

## <span class="translation-source-anchor" id="compiled-python"></span>कंपाइल की गई Python

इस पृष्ठ पर आप जान सकते हैं कि ELF/EXE में कंपाइल की गई Python बाइनरी से Python कोड कैसे प्राप्त करें:


{{#ref}}
../../generic-methodologies-and-resources/basic-forensic-methodology/specific-software-file-type-tricks/.pyc.md
{{#endref}}

## <span class="translation-source-anchor" id="gba---game-boy-advance"></span>GBA - गेम बॉय एडवांस

अगर आपको किसी GBA गेम का **बाइनरी** मिलता है, तो आप उसे **एमुलेट** और **डिबग** करने के लिए अलग-अलग टूल इस्तेमाल कर सकते हैं:

- [**no$gba**](https://problemkaputt.de/gba.htm) (_डिबग संस्करण डाउनलोड करें_) - इसमें इंटरफ़ेस वाला डिबगर शामिल है
- [**mgba** ](https://mgba.io)- इसमें CLI डिबगर शामिल है
- [**gba-ghidra-loader**](https://github.com/pudii/gba-ghidra-loader) - Ghidra प्लगइन
- [**GhidraGBA**](https://github.com/SiD3W4y/GhidraGBA) - Ghidra प्लगइन

[**no$gba**](https://problemkaputt.de/gba.htm) में, _**Options --> Emulation Setup --> Controls**_ पर जाकर आप देख सकते हैं कि Game Boy Advance के **बटन** कैसे दबाएँ

![Game Boy Advance के बटन मैपिंग दिखाता no$gba कंट्रोल कॉन्फ़िगरेशन](<../../images/image (581).png>)

दबाने पर, हर **कुंजी का एक मान होता है** जिससे उसकी पहचान होती है:

```
A = 1
B = 2
SELECT = 4
START = 8
RIGHT = 16
LEFT = 32
UP = 64
DOWN = 128
R = 256
L = 256
```

इसलिए, इस तरह के प्रोग्राम में दिलचस्प बात यह होगी कि **प्रोग्राम उपयोगकर्ता के इनपुट को कैसे संभालता है**। पते **0x4000130** पर आपको आमतौर पर मिलने वाला फ़ंक्शन **KEYINPUT** मिलेगा।

![0x4000130 पते पर KEYINPUT का संदर्भ देते GBA बाइनरी का Ghidra दृश्य](<../../images/image (447).png>)

पिछली छवि में आप देख सकते हैं कि फ़ंक्शन को **FUN_080015a8** से कॉल किया गया है (पते: _0x080015fa_ और _0x080017ac_)।

उस फ़ंक्शन में, कुछ शुरुआती कार्रवाइयों के बाद (जिनका कोई महत्व नहीं है):

```c
void FUN_080015a8(void)

{
  ushort uVar1;
  undefined4 uVar2;
  undefined4 uVar3;
  ushort uVar4;
  int iVar5;
  ushort *puVar6;
  undefined *local_2c;

  DISPCNT = 0x1140;
  FUN_08000a74();
  FUN_08000ce4(1);
  DISPCNT = 0x404;
  FUN_08000dd0(&DAT_02009584,0x6000000,&DAT_030000dc);
  FUN_08000354(&DAT_030000dc,0x3c);
  uVar4 = DAT_030004d8;
```

यह कोड मिलता है:

```c
  do {
    DAT_030004da = uVar4; //This is the last key pressed
    DAT_030004d8 = KEYINPUT | 0xfc00;
    puVar6 = &DAT_0200b03c;
    uVar4 = DAT_030004d8;
    do {
      uVar2 = DAT_030004dc;
      uVar1 = *puVar6;
      if ((uVar1 & DAT_030004da & ~uVar4) != 0) {
```

आखिरी if यह जाँचता है कि **`uVar4`** **पिछली कुंजियों** में है और मौजूदा कुंजी नहीं है; इसे बटन छोड़ना भी कहते हैं (मौजूदा कुंजी **`uVar1`** में संग्रहीत है)।

```c
        if (uVar1 == 4) {
          DAT_030000d4 = 0;
          uVar3 = FUN_08001c24(DAT_030004dc);
          FUN_08001868(uVar2,0,uVar3);
          DAT_05000000 = 0x1483;
          FUN_08001844(&DAT_0200ba18);
          FUN_08001844(&DAT_0200ba20,&DAT_0200ba40);
          DAT_030000d8 = 0;
          uVar4 = DAT_030004d8;
        }
        else {
          if (uVar1 == 8) {
            if (DAT_030000d8 == 0xf3) {
              DISPCNT = 0x404;
              FUN_08000dd0(&DAT_02008aac,0x6000000,&DAT_030000dc);
              FUN_08000354(&DAT_030000dc,0x3c);
              uVar4 = DAT_030004d8;
            }
          }
          else {
            if (DAT_030000d4 < 8) {
              DAT_030000d4 = DAT_030000d4 + 1;
              FUN_08000864();
              if (uVar1 == 0x10) {
                DAT_030000d8 = DAT_030000d8 + 0x3a;
```

पिछले कोड में आप देख सकते हैं कि हम **uVar1** (जहाँ **दबाए गए बटन का मान** होता है) की तुलना कुछ मानों से कर रहे हैं:

- सबसे पहले, इसकी तुलना **मान 4** (**SELECT** बटन) से की जाती है: चुनौती में यह बटन स्क्रीन साफ़ करता है
- फिर मान की तुलना **8** (**START** बटन) से की जाती है; इस चुनौती में, इस पथ से जाँचा जाता है कि दर्ज किया गया कोड मान्य है या नहीं।
  - इस मामले में, वेरिएबल **`DAT_030000d8`** की तुलना 0xf3 से की जाती है और यदि मान समान हो, तो कुछ कोड निष्पादित होता है।
- अन्य सभी मामलों में, एक काउंटर (`DAT_030000d4`) की जाँच करके उसे बढ़ाया जाता है।\
 जब तक काउंटर 8 से कम है, दबाई गई कुंजियों के मान `DAT_030000d8` में जोड़े जाते हैं।

इसलिए, इस चुनौती में, बटनों के मान जानकर आपको **8 से कम लंबाई वाला ऐसा संयोजन दबाना था, जिसके मानों का योग 0xf3 हो।**

**इस ट्यूटोरियल का संदर्भ:** [Nostalgia चुनौती का संग्रहीत समाधान](https://web.archive.org/web/20220328215728/https://exp.codes/Nostalgia/)।<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="game-boy"></span>गेम बॉय


{{#ref}}
https://www.youtube.com/watch?v=VVbRe7wr3G4
{{#endref}}

## <span class="translation-source-anchor" id="courses"></span>पाठ्यक्रम

- [https://github.com/0xZ0F/Z0FCourse_ReverseEngineering](https://github.com/0xZ0F/Z0FCourse_ReverseEngineering)
- [https://github.com/malrev/ABD](https://github.com/malrev/ABD) (बाइनरी डीऑबफ़स्केशन)

## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [CoBRA के साथ MBA ऑबफ़स्केशन को सरल बनाना](https://blog.trailofbits.com/2026/04/03/simplifying-mba-obfuscation-with-cobra/)
- [2] [Trail of Bits CoBRA रिपॉज़िटरी](https://github.com/trailofbits/CoBRA)
- [3] [Rust स्ट्रिंग्स को डिकोड करना - Pen Test Partners](https://www.pentestpartners.com/security-blog/decoding-rust-strings/)
- [4] [pentestpartners/रिवर्स-इंजीनियरिंग - rust-strings](https://github.com/pentestpartners/reverse-engineering/blob/main/rust-strings)
- [5] [pentestpartners/reverse-engineering - RustStrings.py](https://github.com/pentestpartners/reverse-engineering/blob/main/RustStrings.py)
- [6] [Nostalgia - GBA रिवर्सिंग ट्यूटोरियल (संग्रहीत)](https://web.archive.org/web/20220328215728/https://exp.codes/Nostalgia/)
- [7] [AI-सहायता प्राप्त रिवर्स इंजीनियरिंग को विफल करना, या कम-से-कम कोशिश करना](http://blog.quarkslab.com/defeating-ai-assisted-reverse-engineering-or-at-least-trying-to.html)
- [8] [बेसिक ब्लॉक मिलान पर आधारित कंट्रोल फ़्लो ग्राफ़ की तुलना का एक दृष्टिकोण](https://www.ijcse.com/docs/INDJCSE20-11-03-237.pdf)
- [9] [Mandiant GoReSym](https://github.com/mandiant/GoReSym)
- [10] [Volexity GoResolver रिपॉज़िटरी](https://github.com/volexity/GoResolver)
- [11] [Volexity GoGrapher](https://github.com/volexity/GoGrapher)
- [12] [Garble ऑबफ़स्केशन तंत्र](https://github.com/burrowers/garble#mechanism)
- [13] [GoResolver: कंट्रोल-फ़्लो ग्राफ़ समानता का उपयोग करके Golang बाइनरी को स्वचालित रूप से डीऑबफ़स्केट करना](https://volexity.com/blog/2025/04/01/goresolver-using-control-flow-graph-similarity-to-deobfuscate-golang-binaries-automatically)
- [14] [Volexity GoStringExtractor रिपॉज़िटरी](https://github.com/volexity/GoStringExtractor)
- [15] [Go Get 'Em: Volexity Golang टूलिंग के अपडेट](https://www.volexity.com/blog/2025/08/11/go-get-em-updates-to-volexity-golang-tooling/)
- [16] [REA: किसी भी चीज़ को रिवर्स इंजीनियर करें](https://github.com/morluto/rea)
- [17] [REA प्रबंधित-कोड विश्लेषण](https://github.com/morluto/rea/blob/main/docs/managed-code-analysis.md)
- [18] [REA CLI और साक्ष्य मार्गदर्शिका](https://github.com/morluto/rea/blob/main/docs/cli.md)
- [19] [DispatchThis: Binary Ninja कंट्रोल-फ़्लो अनफ़्लैटनिंग वर्कफ़्लो](https://github.com/YungBinary/DispatchThis)
- [20] [eSentire: PaperCut MF ज़ीरो-डे घुसपैठ, Java लोडर, वेब शेल और AdaptixC2](https://esentire.com/blog/papercut-mf-zero-day-intrusion-java-loader-web-shell-and-adaptixc2-via-cve-2026-82078-and-cve-2026-81578)
- [21] [IDA-Ghidra-bridge रीडमी](https://github.com/oscarsantanaarias/IDA-Ghidra-bridge)
- [22] [IDA ब्रिज सर्वर कार्यान्वयन](https://github.com/oscarsantanaarias/IDA-Ghidra-bridge/blob/main/ID_Server.py)
- [23] [Ghidra ब्रिज सर्वर कार्यान्वयन](https://github.com/oscarsantanaarias/IDA-Ghidra-bridge/blob/main/Ghidra_Server.py)
- [24] [Oracle - InetSocketAddress(int) वाइल्डकार्ड पते से बाइंड करता है](https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/net/InetSocketAddress.html)
- [25] [gore: Godot रिवर्स इंजीनियरिंग टूलकिट](https://github.com/figurophobia/gore)
- [26] [gore कुंजी-पुनर्प्राप्ति कार्यान्वयन](https://github.com/figurophobia/gore/blob/master/src/keyfind.rs)
- [27] [gore एन्क्रिप्टेड-ब्लॉब फ़ॉर्मैट](https://github.com/figurophobia/gore/blob/master/src/crypto.rs)
- [28] [gore कमांड और पुनर्प्राप्ति कार्यान्वयन](https://github.com/figurophobia/gore/blob/master/src/main.rs)

{{#include ../../banners/hacktricks-training.md}}
