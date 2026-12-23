# <span class="translation-source-anchor" id="windows-artifacts"></span>Windows आर्टिफ़ैक्ट्स

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="choose-by-evidence-type"></span>साक्ष्य के प्रकार के अनुसार चुनें

EVTX फ़ाइलों और इवेंट-ID की व्याख्या के लिए, [Windows इवेंट लॉग विश्लेषण](windows-event-logs.md#log-locations-and-viewers) का उपयोग करें। अन्य Windows साक्ष्यों के लिए, नीचे दिए गए आर्टिफ़ैक्ट परिवारों में से चुनें।

| साक्ष्य या कार्य | यहाँ से शुरू करें |
| --- | --- |
| सूचनाएँ, टाइमलाइन, Recall या Notepad की स्थिति | [एप्लिकेशन गतिविधि आर्टिफ़ैक्ट](#generic-windows-artifacts) |
| हटाई गई फ़ाइलें, शैडो कॉपी या Office रिकवरी | [फ़ाइल बैकअप](#file-backups) |
| हाल के दस्तावेज़ और Jump Lists | [Shell आइटम](#shell-items) |
| हटाए जा सकने वाले डिवाइसों का इतिहास | [USB आर्टिफ़ैक्ट और SetupAPI](#use-of-windows-usbs) |
| मेल स्टोर और अटैचमेंट | [ईमेल आर्टिफ़ैक्ट](#emails) |
| थंबनेल डेटाबेस | [छवि थंबनेल](#image-thumbnails) |
| Registry हाइव विश्लेषण | [हाइव के स्थान, टूल और टाइमस्टैम्प](#windows-registry-information) |
| निष्पादन और एप्लिकेशन इन्वेंटरी | [निष्पादित प्रोग्राम](#programs-executed) |

## <span class="translation-source-anchor" id="generic-windows-artifacts"></span>सामान्य Windows आर्टिफ़ैक्ट्स

### <span class="translation-source-anchor" id="windows-10-notifications"></span>Windows 10 सूचनाएँ

प्रति-उपयोगकर्ता सूचना डेटाबेस `%LOCALAPPDATA%\Microsoft\Windows\Notifications` में होता है (उदाहरण के लिए, `C:\Users\<username>\AppData\Local\Microsoft\Windows\Notifications`)। Windows 10 के शुरुआती रिलीज़ में `appdb.dat` का उपयोग होता था; Anniversary Update (1607) में `wpndatabase.db` आया। SQLite डेटाबेस में सूचना पेलोड और समय-संबंधी फ़ील्ड वाली `Notification` तालिका शामिल है, हालाँकि डेटा का अवधारण और उपलब्धता रिलीज़ तथा सफ़ाई नीति के अनुसार अलग-अलग होती है।<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="timeline"></span>टाइमलाइन

Windows Timeline गतिविधि-इतिहास की एक सुविधा है, जिसमें समर्थित ऐप्लिकेशन, दस्तावेज़ों और उपयोगकर्ता की अन्य गतिविधियों के रिकॉर्ड हो सकते हैं; इसका दायरा ऐप्लिकेशन और Windows संस्करण पर निर्भर करता है।<sup>[[4]](#references)</sup>

डेटाबेस यहाँ स्थित है: `\Users\<username>\AppData\Local\ConnectedDevicesPlatform\<id>\ActivitiesCache.db`। इसे SQLite से खोला जा सकता है या [**WxTCmd**](https://github.com/EricZimmerman/WxTCmd) से पार्स किया जा सकता है; इसके आउटपुट की समीक्षा [**Timeline Explorer**](https://ericzimmerman.github.io/#!index.md) से की जा सकती है।<sup>[[4]](#references)[[5]](#references)</sup>

### <span class="translation-source-anchor" id="windows-recall-snapshots-copilot-pcs"></span>Windows Recall स्नैपशॉट (Copilot+ PC)

समर्थित Windows 11 Copilot+ PC पर Recall वैकल्पिक है। मौजूदा बिल्ड में स्नैपशॉट और उनका इंडेक्स, Windows Hello और VBS एन्क्लेव से जुड़ी कुंजियों द्वारा एन्क्रिप्ट किए जाते हैं। स्टोर की ऑफ़लाइन कॉपी को सादा-पाठ SQLite डेटाबेस न समझें; 2024 के प्रीव्यू और जारी डिज़ाइन में डेटा तक पहुँचने की अलग-अलग विशेषताएँ हैं।<sup>[[60]](#references)</sup>

**चालू, सक्षम Recall सत्र** के लिए, उसी उपयोगकर्ता की `AIXHost.exe` रेंडरिंग प्रक्रिया पहुँच का एक अलग माध्यम है। TotalRecall Reloaded का प्रूफ़ ऑफ़ कॉन्सेप्ट उस प्रक्रिया में DLL इंजेक्ट करता है और उसके Recall COM इंटरफ़ेस को कॉल करता है। पूरा इतिहास निकालने के लिए अब भी उपयोगकर्ता को Windows Hello से प्रमाणित होना आवश्यक है; यह ऑफ़लाइन डिक्रिप्शन या Hello को बायपास करना नहीं है। शोधकर्ता ने Windows 11 ARM64 पर इस टूल का दस्तावेज़ीकरण किया था, इसलिए इस पर निर्भर रहने से पहले लक्षित बिल्ड के साथ इसकी संगतता जाँच लें।<sup>[[61]](#references)[[60]](#references)</sup>

```powershell
totalrecall.exe --preauth  # Most recent capture and settings; no Hello prompt
totalrecall.exe --wait     # Wait for the user to open Recall and authenticate
```

`--preauth` Hello के बिना नवीनतम कैप्चर का बड़ा रेंडर माँगने के लिए `GetRecentCaptureThumbnail` का उपयोग करता है। प्राधिकरण के बाद, `--wait` स्क्रीनशॉट, OCR टेक्स्ट और प्रति-कैप्चर मेटाडेटा निकाल सकता है, जिसमें ऐप्लिकेशन और विंडो का संदर्भ शामिल है। आउटपुट टाइमस्टैम्प वाले `extraction_*` डायरेक्टरी में लिखा जाता है। ये प्रूफ़ ऑफ़ कॉन्सेप्ट से मिले बिल्ड-निर्भर निष्कर्ष हैं, इस बात की गारंटी नहीं कि Recall सक्षम है या हर स्क्रीन कैप्चर की गई थी।<sup>[[61]](#references)</sup>

### <span class="translation-source-anchor" id="windows-11-notepad-session-state-unsaved-text"></span>Windows 11 Notepad सत्र स्थिति (सहेजा नहीं गया टेक्स्ट)

टैब/सत्र पुनर्स्थापन सक्षम वाले Windows 11 बिल्ड में, पैकेज्ड Notepad प्रति-उपयोगकर्ता स्थिति `%LOCALAPPDATA%\Packages\Microsoft.WindowsNotepad_8wekyb3d8bbwe\LocalState\` में रखता है। `TabState\{GUID}.bin` में किसी ऐसे टैब का टेक्स्ट हो सकता है जिसे सहेजा नहीं गया है, या फ़ाइल-आधारित टैब में किए गए ऐसे संपादन हो सकते हैं जिन्हें सहेजा नहीं गया है—भले ही वह टेक्स्ट सहेजी गई फ़ाइल में मौजूद न हो। `WindowState` खुले टैब का क्रम और सक्रिय टैब बताता है। इससे स्टेट फ़ाइलें एक्सेस मिलने के बाद स्क्रैचपैड नोट्स, स्क्रिप्ट और गलती से पेस्ट हुए रहस्यों का एक उपयोगी स्रोत बन जाती हैं; यह पुराने [Notepad मेमोरी-डंप निष्कर्षण](../memory-dump-analysis/volatility-cheatsheet.md#get-notepad-text) जैसा नहीं है।<sup>[[62]](#references)</sup>

Notepad खोलने, बंद करने या संपादित करने से पहले **पूरी** `TabState` और `WindowState` डायरेक्टरी कॉपी करें: उन कार्रवाइयों से सहेजे न गए संपादन खंड डिस्क पर लिखे जा सकते हैं या हटाए जा सकते हैं।<sup>[[62]](#references)</sup> फिर कॉपी को ऑफ़लाइन [WindowsNotepadParser](https://github.com/ogmini/Notepad-State-Library) से पार्स करें, जो टैब/विंडो स्टेट के लिए CSV लिखता है और, इसके गैर-मिनिमल बिल्ड में, संपादन खंडों के विज़ुअलाइज़ेशन भी बनाता है।<sup>[[63]](#references)</sup> रिकवर की गई टैब सामग्री और संपादन खंडों—दोनों की जाँच करें: मौजूदा टैब भले ही हानिरहित दिखे, लेकिन हटाया गया टेक्स्ट बाद वाले में बना रह सकता है।<sup>[[62]](#references)</sup>

```powershell
WindowsNotepadParser.exe -t D:\evidence\TabState -w D:\evidence\WindowState -o D:\results
```

अनुपस्थिति की व्याख्या करने से पहले Notepad **ऐप संस्करण और सेटिंग्स** जाँचें: सत्र-स्थिति संग्रहण अक्षम हो सकता है।<sup>[[62]](#references)</sup> Markdown-स्वरूपित टैब में, वर्तमान सामग्री पहले के प्रत्येक कीस्ट्रोक पर बने असहेजे अंशों के बिना संग्रहीत होती है, इसलिए संपादन फिर से चलाना उपलब्ध नहीं है।<sup>[[65]](#references)</sup> Notepad 11.2508.38.0 पर किए गए शोध में यह भी पाया गया कि सहेजी गई फ़ाइल वाले टैब अब पहले के `file_content`, हैश और अंतिम-लेखन फ़ील्ड उजागर नहीं करते; यह न मानें कि हर बिल्ड पूरी सहेजी गई फ़ाइल को बरकरार रखता है।<sup>[[64]](#references)</sup>

### <span class="translation-source-anchor" id="ads-alternate-data-streams"></span>ADS (वैकल्पिक डेटा स्ट्रीम)

स्थानीय ट्रस्ट सीमा के बाहर से डाउनलोड की गई फ़ाइलों में **`Zone.Identifier` वैकल्पिक डेटा स्ट्रीम** हो सकती है, जो ज़ोन की जानकारी दर्ज करती है और इसमें URL जैसे स्रोत मेटाडेटा शामिल हो सकते हैं। इसकी मौजूदगी और फ़ील्ड, फ़ाइल बनाने वाले प्रोग्राम और सिस्टम नीति पर निर्भर करते हैं।<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="file-backups"></span>**फ़ाइल बैकअप**

### <span class="translation-source-anchor" id="recycle-bin"></span>रीसायकल बिन

Vista और उसके बाद के संस्करणों में, **रीसायकल बिन** ड्राइव के रूट में मौजूद **`$Recycle.bin`** फ़ोल्डर में मिलता है (उदाहरण के लिए, `C:\$Recycle.bin`)।\
इस फ़ोल्डर में कोई फ़ाइल हटाने पर 2 विशिष्ट फ़ाइलें बनती हैं:

- `$I{id}`: फ़ाइल की जानकारी, जिसमें हटाने का समय और मूल पथ शामिल हैं
- `$R{id}`: फ़ाइल की सामग्री

![फ़ाइल बैकअप - रीसायकल बिन: $R{id}: फ़ाइल की सामग्री](<../../../images/image (1029).png>)

इन फ़ाइलों की मदद से, मूल पथ और हटाने का समय निकालने के लिए [**Rifiuti2**](https://github.com/abelcheung/rifiuti2) का उपयोग किया जा सकता है (लक्षित Windows रिलीज़ के लिए उपयुक्त संस्करण इस्तेमाल करें)।<sup>[[7]](#references)</sup>

```
.\rifiuti-vista.exe C:\Users\student\Desktop\Recycle
```

![फ़ाइल बैकअप - रीसायकल बिन: rifiuti-vista.exe C: Users student Desktop Recycle](<../../../images/image (495) (1) (1) (1).png>)

### <span class="translation-source-anchor" id="volume-shadow-copies"></span>वॉल्यूम शैडो कॉपीज़

वॉल्यूम शैडो कॉपी सर्विस (VSS), फ़ाइलें उपयोग में होने पर भी वॉल्यूम की किसी निश्चित समय की शैडो कॉपी बना सकती है; शैडो कॉपी फॉरेंसिक इमेज का विकल्प नहीं है।<sup>[[8]](#references)</sup>

कॉपी का मेटाडेटा आम तौर पर वॉल्यूम के रूट पर मौजूद `\System Volume Information` से जुड़ा होता है; इसके पहचानकर्ता सिस्टम के अनुसार अलग-अलग होते हैं:

![रीसायकल बिन - वॉल्यूम शैडो कॉपीज़: ये बैकअप आम तौर पर फ़ाइल सिस्टम के रूट से System Volume Information में होते हैं और इनके नाम UID से बने होते हैं, जैसा कि...](<../../../images/image (94).png>)

उपयुक्त फॉरेंसिक माउंटर से इमेज माउंट करने के बाद, [**ShadowCopyView**](https://www.nirsoft.net/utils/shadow_copy_view.html) उपलब्ध VSS स्नैपशॉट की सूची बना सकता है और उनमें फ़ाइलें देख या कॉपी कर सकता है।<sup>[[9]](#references)</sup>

![रीसायकल बिन - वॉल्यूम शैडो कॉपीज़: ArsenalImageMounter से फॉरेंसिक इमेज माउंट करने पर, ShadowCopyView टूल का इस्तेमाल शैडो कॉपी की जाँच करने और यहाँ तक कि फ़ाइलें निकालने के लिए किया जा सकता है...](<../../../images/image (576).png>)

VSS रजिस्ट्री राइटर कॉन्फ़िगरेशन में `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\BackupRestore` शामिल है, जो बैकअप से बाहर रखी जाने वाली फ़ाइलें और कुंजियाँ निर्दिष्ट कर सकता है:<sup>[[10]](#references)[[11]](#references)</sup>

![रीसायकल बिन - वॉल्यूम शैडो कॉपियाँ: HKEY LOCAL MACHINE SYSTEM CurrentControlSet Control BackupRestore रजिस्ट्री प्रविष्टि में उन फ़ाइलों और कुंजियों की सूची होती है जिनका बैकअप नहीं लेना है](<../../../images/image (254).png>)

`HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\VSS` कुंजी में VSS सेवा कॉन्फ़िगरेशन भी शामिल है।<sup>[[8]](#references)</sup>

### <span class="translation-source-anchor" id="office-autosaved-files"></span>Office द्वारा स्वतः सहेजी गई फ़ाइलें

AutoRecover के स्थान Office एप्लिकेशन, संस्करण और कॉन्फ़िगरेशन के अनुसार अलग-अलग होते हैं। Word के लिए, Microsoft `%APPDATA%\Microsoft\Word` को डिफ़ॉल्ट स्थान के रूप में बताता है; सक्रिय पथ जानने के लिए एप्लिकेशन सेटिंग देखें।<sup>[[12]](#references)</sup>

## <span class="translation-source-anchor" id="shell-items"></span>शेल आइटम

शेल आइटम ऐसा आइटम होता है जिसमें किसी अन्य फ़ाइल तक पहुँचने का तरीका बताने वाली जानकारी होती है।

### <span class="translation-source-anchor" id="recent-documents-lnk"></span>हाल के दस्तावेज़ (LNK)

Windows आम तौर पर तब हाल के आइटम के शॉर्टकट बनाता है, जब कोई उपयोगकर्ता किसी आइटम को खोलता है या अन्यथा उस तक पहुँचता है:

- Win7-Win10: `%APPDATA%\Microsoft\Windows\Recent\`
- ऑफिस: `%APPDATA%\Microsoft\Office\Recent\`

फ़ोल्डर तक पहुँचने पर उस फ़ोल्डर और उससे संबंधित पैरेंट फ़ोल्डरों के लिए भी लिंक बन सकते हैं।

इन लिंक फ़ाइलों में लक्ष्य का प्रकार, लक्ष्य के MAC समय, वॉल्यूम की जानकारी और लक्ष्य का पथ शामिल हो सकते हैं। यह मेटाडेटा हटाए गए लक्ष्य की पहचान करने में मदद कर सकता है, लेकिन यह आर्टिफ़ैक्ट अपने आप में इस बात का प्रमाण नहीं है कि किसी विशिष्ट उपयोगकर्ता ने लक्ष्य खोला था।<sup>[[13]](#references)[[14]](#references)</sup>

LNK के अपने फ़ाइलसिस्टम टाइमस्टैम्प और उसमें एम्बेड किए गए लक्ष्य के टाइमस्टैम्प अलग-अलग होते हैं। अन्य पुष्टिकारक आर्टिफ़ैक्ट के बिना, लिंक बनने को पहली बार उपयोग किए जाने या लिंक में संशोधन को आखिरी बार उपयोग किए जाने के रूप में न समझें; फ़ॉर्मैट में लक्ष्य के टाइमस्टैम्प, लिंक फ़ाइल के टाइमस्टैम्प से अलग संग्रहित होते हैं।<sup>[[13]](#references)[[14]](#references)</sup>

मौजूदा [**LinkParser**](http://4discovery.com/our-tools/) लिंक को ऐतिहासिक विकल्प के रूप में रखा गया है, लेकिन समीक्षा के दौरान इसका दस्तावेज़ उपलब्ध नहीं था। दस्तावेज़ित कमांड-लाइन पार्सर के लिए [**LECmd**](https://github.com/EricZimmerman/LECmd) का उपयोग करें।<sup>[[15]](#references)</sup>

ये टूल आम तौर पर टाइमस्टैम्प के दो सेट दिखाते हैं:

- **लक्ष्य के टाइमस्टैम्प:**
  1. फ़ाइल संशोधित करने की तारीख
  2. फ़ाइल तक पहुँचने की तारीख
  3. फ़ाइल बनाने की तारीख
- **लिंक फ़ाइल के टाइमस्टैम्प:**
  1. लिंक संशोधित करने की तारीख
  2. लिंक तक पहुँचने की तारीख
  3. LinkCreationDate.

पहला सेट लक्ष्य को संदर्भित करता है; दूसरा सेट स्वयं LNK फ़ाइल को। दोनों की व्याख्या पार्सर के दस्तावेज़ों और फ़ाइल सिस्टम के संदर्भ में करें।<sup>[[14]](#references)[[15]](#references)</sup>

आप Windows CLI टूल चलाकर वही जानकारी प्राप्त कर सकते हैं: [**LECmd.exe**](https://github.com/EricZimmerman/LECmd)।<sup>[[15]](#references)</sup>

```
LECmd.exe -d C:\Users\student\Desktop\LNKs --csv C:\Users\student\Desktop\LNKs
```

इस मामले में, जानकारी CSV फ़ाइल में सहेजी जाएगी।

### <span class="translation-source-anchor" id="jumplists"></span>जंप लिस्ट

जंप लिस्ट प्रति-ऐप्लिकेशन हाल के या किसी विशिष्ट कार्य से जुड़े आइटम की सूचियाँ होती हैं, और ये स्वचालित या कस्टम हो सकती हैं।<sup>[[13]](#references)</sup>

स्वचालित जंप लिस्ट `C:\Users\{username}\AppData\Roaming\Microsoft\Windows\Recent\AutomaticDestinations\` में संग्रहित होती हैं और इनके नाम `{id}.automaticDestinations-ms` जैसे होते हैं, जहाँ ID ऐप्लिकेशन की पहचान करता है।

कस्टम जंप लिस्ट `C:\Users\{username}\AppData\Roaming\Microsoft\Windows\Recent\CustomDestinations\` में संग्रहित होती हैं; ऐप्लिकेशन तय करता है कि वह कौन-सी कार्य या आइटम प्रविष्टियाँ बनाएगा।

फ़ाइल सिस्टम द्वारा दर्ज किए गए निर्माण और संशोधन समय जंप लिस्ट फ़ाइल के बारे में बताते हैं, न कि सूची में दिए गए प्रत्येक लक्ष्य के पहली और आख़िरी बार एक्सेस होने के बारे में। पार्स की गई प्रविष्टियों का मिलान फ़ाइल के टाइमस्टैम्प और अन्य आर्टिफ़ैक्ट से करें।<sup>[[13]](#references)</sup>

आप [**JumplistExplorer**](https://ericzimmerman.github.io/#!index.md) का उपयोग करके जंप लिस्ट देख सकते हैं।<sup>[[5]](#references)</sup>

![हाल के दस्तावेज़ (LNK) - जंप लिस्ट: आप JumplistExplorer का उपयोग करके जंप लिस्ट देख सकते हैं](<../../../images/image (168).png>)

(_ध्यान दें कि JumplistExplorer द्वारा दिए गए टाइमस्टैम्प स्वयं जंप लिस्ट फ़ाइल से संबंधित हैं_)

### <span class="translation-source-anchor" id="shellbags"></span>शेलबैग्स

[**शेलबैग्स क्या हैं, यह जानने के लिए इस लिंक पर जाएँ।**](interesting-windows-registry-keys.md#shellbags)

## <span class="translation-source-anchor" id="use-of-windows-usbs"></span>Windows में USB का उपयोग

रिमूवेबल मीडिया से फ़ाइलों को एक्सेस करने पर बनाए गए आर्टिफ़ैक्ट से कभी-कभी USB के उपयोग की पुष्टि की जा सकती है, जिनमें शामिल हैं:

- Windows का हाल के फ़ोल्डर
- Microsoft Office का हाल के फ़ोल्डर
- जंप लिस्ट

[**USBDetective**](https://usbdetective.com) जैसे टूल इन आर्टिफ़ैक्ट का USB डिवाइस रिकॉर्ड से मिलान करते हैं, लेकिन आर्टिफ़ैक्ट की उपलब्धता Windows के संस्करण और ऐप्लिकेशन पर निर्भर करती है।<sup>[[18]](#references)</sup>

Windows XP और Windows 7 के MTP वर्कफ़्लो के लिए दर्ज परीक्षणों में, कुछ LNK मूल पथ के बजाय `WPDNSE` फ़ोल्डर की ओर संकेत करते थे।<sup>[[16]](#references)</sup>

![शेलबैग्स - Windows में USB का उपयोग: ध्यान दें कि कुछ LNK फ़ाइलें मूल पथ के बजाय WPDNSE फ़ोल्डर की ओर संकेत करती हैं](<../../../images/image (218).png>)

उस अध्ययन में `%LOCALAPPDATA%\Temp\WPDNSE\{FolderGUID}` के अंतर्गत प्रतियाँ देखी गईं; परीक्षणों में अस्थायी सामग्री रीस्टार्ट के बाद मौजूद नहीं रही, और GUID का मिलान शेलबैग डेटा से किया जा सकता था। इसे सार्वभौमिक नियम के बजाय OS, डिवाइस और ऐप्लिकेशन पर निर्भर व्यवहार मानें।<sup>[[16]](#references)</sup>

### <span class="translation-source-anchor" id="registry-information"></span>रजिस्ट्री की जानकारी

[यह जानने के लिए यह पेज देखें](interesting-windows-registry-keys.md#usb-information) कि USB से जुड़े डिवाइसों के बारे में कौन-सी रजिस्ट्री कुंजियों में दिलचस्प जानकारी है।

### setupapi

Vista और इसके बाद के संस्करणों में, डिवाइस इंस्टॉलेशन गतिविधि के लिए `C:\Windows\inf\setupapi.dev.log` देखें। सेक्शन हेडर में `Section start` के टाइमस्टैम्प होते हैं; ये सेटअप प्रोसेसिंग का दस्तावेज़ रखते हैं और इन्हें सटीक भौतिक कनेक्शन समय मानने के बजाय, कनेक्शन के अन्य साक्ष्यों के साथ मिलाकर देखना चाहिए।<sup>[[17]](#references)</sup>

![रजिस्ट्री जानकारी - setupapi: USB कनेक्शन कब हुआ, इससे जुड़े टाइमस्टैम्प पाने के लिए C: Windows inf setupapi.dev.log फ़ाइल देखें (Section start खोजें)](<../../../images/image (477) (2) (2) (2) (2) (2) (2) (2) (3) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (10) (14) (2).png>)

### <span class="translation-source-anchor" id="usb-detective"></span>USB डिटेक्टिव

[**USBDetective**](https://usbdetective.com) का उपयोग किसी इमेज से जुड़े USB डिवाइसों के बारे में जानकारी पाने के लिए किया जा सकता है।<sup>[[18]](#references)</sup>

![setupapi - USB Detective: USBDetective का उपयोग किसी इमेज से जुड़े USB डिवाइसों के बारे में जानकारी पाने के लिए किया जा सकता है](<../../../images/image (452).png>)

### <span class="translation-source-anchor" id="plug-and-play-cleanup"></span>प्लग एंड प्ले क्लीनअप

`Plug and Play Cleanup` नाम का शेड्यूल किया गया टास्क पुराने ड्राइवर संस्करणों को हटाता है। Adam Harrison द्वारा दस्तावेज़ीकृत Windows 10 टास्क परिभाषा उन ड्राइवरों को भी लक्षित करती है जो 30 दिनों से निष्क्रिय हैं, इसलिए हटाए जा सकने वाले डिवाइसों के ड्राइवर संबंधी साक्ष्य साफ़ हो सकते हैं; इस व्यवहार का सामान्यीकरण करने से पहले स्थानीय टास्क परिभाषा और Windows बिल्ड की पुष्टि करें।<sup>[[1]](#references)</sup>

यह टास्क इस पथ पर स्थित है: `C:\Windows\System32\Tasks\Microsoft\Windows\Plug and Play\Plug and Play Cleanup`.

![Windows Plug and Play Cleanup शेड्यूल किए गए टास्क की XML परिभाषा](https://2.bp.blogspot.com/-wqYubtuR_W8/W19bV5S9XyI/AAAAAAAANhU/OHsBDEvjqmg9ayzdNwJ4y2DKZnhCdwSMgCLcBGAs/s1600/xml.png)

**टास्क के मुख्य घटक और सेटिंग:**

- **pnpclean.dll**: यह DLL वास्तविक सफ़ाई प्रक्रिया के लिए ज़िम्मेदार है।
- **UseUnifiedSchedulingEngine**: इसे `TRUE` पर सेट किया गया है, जो सामान्य टास्क शेड्यूलिंग इंजन के उपयोग को दर्शाता है।
- **रखरखाव सेटिंग्स**:
  - **Period ('P1M')**: टास्क शेड्यूलर को नियमित Automatic maintenance के दौरान हर महीने सफ़ाई टास्क शुरू करने का निर्देश देता है।
  - **Deadline ('P2M')**: टास्क शेड्यूलर को निर्देश देता है कि यदि टास्क लगातार दो महीने विफल हो, तो उसे आपातकालीन Automatic maintenance के दौरान चलाया जाए।

यह कॉन्फ़िगरेशन नियमित रखरखाव शेड्यूल करता है और लगातार विफलताओं के बाद फिर से प्रयास करता है; सटीक XML और व्यवहार संस्करण पर निर्भर करते हैं।<sup>[[1]](#references)</sup>

**अधिक जानकारी के लिए देखें:** [**https://blog.1234n6.com/2018/07/windows-plug-and-play-cleanup.html**](https://blog.1234n6.com/2018/07/windows-plug-and-play-cleanup.html).<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="emails"></span>ईमेल

ईमेल में **दो दिलचस्प हिस्से होते हैं: हेडर और ईमेल की सामग्री**। **हेडर** में आपको इस तरह की जानकारी मिल सकती है:

- ईमेल किसने **भेजे** (ईमेल पता, IP, वे मेल सर्वर जिन्होंने ईमेल को आगे भेजा)
- **कब** ईमेल भेजा गया था

इसके अलावा, `References` और `In-Reply-To` हेडर में संदेश आईडी हो सकती हैं, जिनका उपयोग जवाबों को किसी वार्तालाप से जोड़ने के लिए किया जाता है।<sup>[[59]](#references)</sup>

![प्लग एंड प्ले क्लीनअप - ईमेल: ईमेल कब भेजा गया था](<../../../images/image (593).png>)

### <span class="translation-source-anchor" id="windows-mail-app"></span>Windows Mail ऐप

यह एप्लिकेशन ईमेल सामग्री को सहायक टेक्स्ट या HTML फ़ाइलों में, `\Users\<username>\AppData\Local\Comms\Unistore\data\3\` जैसे पथों के अंतर्गत सहेजता है; सटीक क्रमांकित फ़ोल्डर और फ़ाइल लेआउट आर्टिफ़ैक्ट के अनुसार अलग-अलग हो सकता है।<sup>[[58]](#references)</sup>

ईमेल का **मेटाडेटा** और **संपर्क** **ESE डेटाबेस** में मिल सकते हैं`\Users\<username>\AppData\Local\Comms\UnistoreDB\store.vol`।<sup>[[58]](#references)</sup>

`store.vol` Extensible Storage Engine (ESE) फ़ॉर्मैट का उपयोग करता है। कॉपी पर काम करें और [ESEDatabaseView](https://www.nirsoft.net/utils/ese_database_view.html) जैसे ESE पार्सर का उपयोग करें; यदि किसी टूल को `.edb` प्रत्यय की आवश्यकता हो, तो केवल कॉपी का नाम बदलें, और `Message` तालिका पर भरोसा करने से पहले तालिका स्कीमा की पुष्टि करें।<sup>[[19]](#references)[[58]](#references)</sup>

### Microsoft Outlook

Outlook MAPI प्रॉपर्टी की जाँच करते समय, प्रमुख प्रॉपर्टी में ये शामिल हैं:

- `PidTagClientSubmitTime`: वह UTC समय जब क्लाइंट ने संदेश सबमिट किया था।
- `PidTagConversationIndex`: बातचीत के थ्रेड में संदेश की सापेक्ष स्थिति।
- `PidTagEntryId`: संदेश ऑब्जेक्ट का पहचानकर्ता।
- `PidTagMessageFlags`: स्थिति फ़्लैग, जैसे सबमिट किया गया, पढ़ा गया, अपठित, या अटैचमेंट वाला।
- `PidTagLastVerbExecuted`: संदेश के लिए रिकॉर्ड किया गया आख़िरी ऑपरेशन, जैसे खोलना, जवाब देना या फ़ॉरवर्ड करना।<sup>[[20]](#references)[[21]](#references)[[22]](#references)[[23]](#references)[[24]](#references)</sup>

Outlook डेटा-फ़ाइलों के स्थान संस्करण और खाते के प्रकार के अनुसार अलग-अलग होते हैं। Microsoft PST/OST फ़ाइलों के ये सामान्य स्थान बताता है:

- `%USERPROFILE%\Local Settings\Application Data\Microsoft\Outlook` (विंडोज़ XP)
- `%USERPROFILE%\AppData\Local\Microsoft\Outlook`

रजिस्ट्री पथ `HKEY_CURRENT_USER\Software\Microsoft\Windows NT\CurrentVersion\Windows Messaging Subsystem\Profiles\Outlook` Outlook प्रोफ़ाइल और उससे संबंधित डेटा-फ़ाइल कॉन्फ़िगरेशन की पहचान कर सकता है।

PST फ़ाइलों में संदेश, संपर्क, कैलेंडर डेटा और Outlook की अन्य चीज़ें हो सकती हैं। आप [**Kernel PST Viewer**](https://www.nucleustechnologies.com/es/visor-de-pst.html) से किसी कॉपी का निरीक्षण कर सकते हैं।<sup>[[25]](#references)[[50]](#references)</sup>

![Windows Mail ऐप - Microsoft Outlook: आप Kernel PST Viewer टूल का उपयोग करके PST फ़ाइल खोल सकते हैं](<../../../images/image (498).png>)

### <span class="translation-source-anchor" id="microsoft-outlook-ost-files"></span>Microsoft Outlook OST फ़ाइलें

**OST फ़ाइल** , Exchange या Microsoft 365 खातों का स्थानीय कैश होती है; Cached Exchange Mode POP या IMAP खातों पर लागू नहीं होता। ऑफ़लाइन अवधि कॉन्फ़िगर की जा सकती है और अक्सर डिफ़ॉल्ट रूप से 12 महीने होती है, जबकि PST/OST आकार सीमाएँ अलग से कॉन्फ़िगर की जाती हैं। OST फ़ाइल देखने के लिए, [**Kernel OST viewer**](https://www.nucleustechnologies.com/ost-viewer.html) का उपयोग किया जा सकता है।<sup>[[26]](#references)[[27]](#references)[[28]](#references)[[51]](#references)</sup>

### <span class="translation-source-anchor" id="retrieving-attachments"></span>अटैचमेंट पुनर्प्राप्त करना

खोए हुए अटैचमेंट शायद यहाँ से पुनर्प्राप्त किए जा सकते हैं:

- पुराने Outlook/IE कॉन्फ़िगरेशन के लिए: `%LOCALAPPDATA%\Temporary Internet Files\Content.Outlook`
- नए Outlook/IE11 कॉन्फ़िगरेशन के लिए: `%LOCALAPPDATA%\Microsoft\Windows\INetCache\Content.Outlook`।<sup>[[48]](#references)</sup>

### <span class="translation-source-anchor" id="thunderbird-mbox-files"></span>Thunderbird MBOX फ़ाइलें

**Thunderbird** प्रोफ़ाइल डेटा को `%APPDATA%\Thunderbird\Profiles` में संग्रहीत करता है; मेल फ़ोल्डर आमतौर पर खाते के अनुसार `Mail` या `ImapMail` डायरेक्टरी के भीतर बिना एक्सटेंशन वाली mbox फ़ाइलों का उपयोग करते हैं।<sup>[[29]](#references)[[30]](#references)</sup>

## <span class="translation-source-anchor" id="image-thumbnails"></span>छवियों के थंबनेल

- **Windows XP**: थंबनेल पूर्वावलोकन आमतौर पर हर फ़ोल्डर की `thumbs.db` फ़ाइलों में संग्रहीत होते थे।
- **नेटवर्क फ़ोल्डर**: संबंधित थंबनेल व्यवहार सक्षम होने पर UNC फ़ोल्डर के लिए `thumbs.db` फ़ाइल अब भी बनाई जा सकती है; यह न मानें कि Windows का हर संस्करण या नीति ऐसी फ़ाइल बनाती है।
- **Windows Vista और नए संस्करण**: सिस्टम थंबनेल कैश `%USERPROFILE%\AppData\Local\Microsoft\Windows\Explorer` में केंद्रीकृत होता है, जहाँ **thumbcache_xxx.db** जैसी फ़ाइलें होती हैं। [**Thumbsviewer**](https://thumbsviewer.github.io), पुराने `Thumbs.db` को पढ़ सकता है, जबकि [**ThumbCache Viewer**](https://thumbcacheviewer.github.io) आधुनिक थंबनेल-कैश डेटाबेस को पढ़ सकता है।<sup>[[31]](#references)[[32]](#references)[[33]](#references)</sup>

## <span class="translation-source-anchor" id="windows-registry-information"></span>Windows रजिस्ट्री की जानकारी

सिस्टम और उपयोगकर्ता कॉन्फ़िगरेशन डेटा संग्रहीत करने वाली Windows रजिस्ट्री, इन स्थानों की हाइव फ़ाइलों में होती है:

- विभिन्न `HKEY_LOCAL_MACHINE` सबकीज़ को आधार देने वाली मशीन हाइव के लिए `%WINDIR%\System32\Config`।
- उपयोगकर्ता की `HKEY_CURRENT_USER` हाइव के लिए `%USERPROFILE%\NTUSER.DAT`।
- कुछ पुराने Windows इंस्टॉलेशन में `%WINDIR%\System32\Config\RegBack\` में प्रतियाँ होती हैं; Windows 10 संस्करण 1803 और उसके बाद के संस्करण इस डायरेक्टरी को अपने आप नहीं भरते, जब तक कि आवधिक बैकअप सक्षम न हो।<sup>[[34]](#references)[[35]](#references)</sup>
- आधुनिक Windows में प्रति-उपयोगकर्ता शेल और क्लास-पंजीकरण डेटा भी आम तौर पर `%LOCALAPPDATA%\Microsoft\Windows\UsrClass.dat` में संग्रहीत होता है।<sup>[[34]](#references)[[49]](#references)</sup>

### <span class="translation-source-anchor" id="tools"></span>टूल

कुछ टूल रजिस्ट्री हाइव का विश्लेषण करने के लिए उपयोगी हैं; किसी आउटपुट पर भरोसा करने से पहले पुष्टि करें कि प्रत्येक टूल किन हाइव फ़ॉर्मैट और संस्करणों का समर्थन करता है:

- **Registry Editor**: यह Windows में इंस्टॉल होता है। यह वर्तमान सत्र की Windows रजिस्ट्री में नेविगेट करने के लिए एक GUI है।
- [**Registry Explorer**](https://ericzimmerman.github.io/#!index.md): यह आपको रजिस्ट्री फ़ाइल लोड करने और GUI के ज़रिए उसमें नेविगेट करने देता है। इसमें दिलचस्प जानकारी वाली कुंजियों को दर्शाने वाले बुकमार्क भी हैं।
- [**RegRipper**](https://github.com/keydet89/RegRipper3.0): इसमें भी एक GUI है, जो लोड की गई रजिस्ट्री में नेविगेट करने देता है; साथ ही, इसमें ऐसे प्लगइन हैं जो लोड की गई रजिस्ट्री में दिलचस्प जानकारी को दर्शाते हैं।
- [**Windows Registry Recovery**](https://www.mitec.cz/wrr.html): एक अन्य GUI एप्लिकेशन, जो लोड की गई रजिस्ट्री हाइव से जानकारी निकाल सकता है।<sup>[[5]](#references)[[36]](#references)[[37]](#references)</sup>

### <span class="translation-source-anchor" id="recovering-deleted-element"></span>हटाए गए तत्व को पुनर्प्राप्त करना

हटाए गए हाइव सेल तब तक बने रह सकते हैं, जब तक उनकी जगह का पुनः उपयोग न हो जाए; लेकिन पुनर्प्राप्ति हाइव की स्थिति और पार्सर पर निर्भर करती है। पुनर्प्राप्त हटाई गई कुंजियों को ऐसे साक्ष्य के रूप में लें जिनकी पुष्टि आवश्यक है, न कि गारंटीकृत रिकॉर्ड के रूप में।

### <span class="translation-source-anchor" id="last-write-time"></span>अंतिम लेखन समय

रजिस्ट्री कुंजियों में अंतिम-लेखन का टाइमस्टैम्प होता है; Windows इसे कुंजी या उसकी किसी भी मान-प्रविष्टि के लिए उपलब्ध कराता है, इसलिए किसी मान का अपना स्वतंत्र संशोधन टाइमस्टैम्प होना आवश्यक नहीं है।<sup>[[52]](#references)</sup>

### SAM

**SAM** हाइव में स्थानीय उपयोगकर्ता और समूह खातों का डेटा होता है, जिसमें सिस्टम की बूट-की सामग्री से सुरक्षित पासवर्ड हैश भी शामिल हैं।<sup>[[38]](#references)[[39]](#references)</sup>

`SAM\Domains\Account\Users` में आप खाता पहचानकर्ता और लॉगऑन तथा नीति से जुड़े कुछ फ़ील्ड प्राप्त कर सकते हैं। ऑफ़लाइन हैश निकालने के लिए संबंधित बूट-की सामग्री पुनर्प्राप्त करने हेतु `SYSTEM` हाइव की भी आवश्यकता होती है।<sup>[[38]](#references)[[39]](#references)</sup>

### <span class="translation-source-anchor" id="interesting-entries-in-the-windows-registry"></span>Windows रजिस्ट्री में दिलचस्प प्रविष्टियाँ


{{#ref}}
interesting-windows-registry-keys.md
{{#endref}}

## <span class="translation-source-anchor" id="programs-executed"></span>चलाए गए प्रोग्राम

### <span class="translation-source-anchor" id="basic-windows-processes"></span>Windows की बुनियादी प्रक्रियाएँ

सामान्य Windows प्रक्रियाओं पर एक मौजूदा [पोस्ट](https://jonahacks.medium.com/investigating-common-windows-processes-18dee5f97c1d) अतिरिक्त पठन-सामग्री के रूप में उपलब्ध है; प्रक्रियाओं के व्यवहार से जुड़े किसी भी दावे की पुष्टि वर्तमान Windows दस्तावेज़ों और स्थानीय साक्ष्यों से करें।<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="windows-recent-apps"></span>Windows के हालिया ऐप्स

Windows 10 के उन संस्करणों में जहाँ यह उपलब्ध है, `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Search\RecentApps` में प्रति-ऐप्लिकेशन सबकीज़ होती हैं, जिनमें अंतिम बार उपयोग किए जाने का समय और लॉन्च की संख्या जैसे फ़ील्ड शामिल होते हैं; बाद के रिलीज़ में यह आर्टिफ़ैक्ट हटा दिया गया था, इसलिए लक्षित बिल्ड की पुष्टि करें।<sup>[[47]](#references)</sup>

### <span class="translation-source-anchor" id="bam-background-activity-moderator"></span>BAM (पृष्ठभूमि गतिविधि मॉडरेटर)

जिन सिस्टमों में पृष्ठभूमि गतिविधि मॉडरेटर उपलब्ध है, उनमें `SYSTEM\CurrentControlSet\Services\bam\UserSettings\{SID}` या नया `...\bam\State\UserSettings\{SID}` पथ देखें। मान उपयोगकर्ता SID के अनुसार व्यवस्थित होते हैं और इनमें ट्रैक किए गए एक्ज़ीक्यूटेबल पथ तथा FILETIME-जैसा निष्पादन डेटा हो सकता है; यह आर्टिफ़ैक्ट संस्करण पर निर्भर करता है और इसकी पुष्टि अन्य साक्ष्यों से की जानी चाहिए।<sup>[[46]](#references)</sup>

### <span class="translation-source-anchor" id="windows-prefetch"></span>Windows प्रीफ़ेच

प्रीफ़ेचिंग संसाधनों और लॉन्च मेटाडेटा को कैश करता है, ताकि प्रोग्राम अधिक तेज़ी से शुरू हो सकें।

प्रीफ़ेच फ़ाइलें `.pf` फ़ाइलों के रूप में `C:\Windows\Prefetch` में संग्रहीत होती हैं; फ़ॉर्मैट, अवधारण और फ़ाइलों की संख्या की सीमाएँ Windows संस्करण के अनुसार बदलती हैं। Microsoft के दस्तावेज़ों के अनुसार, Windows 8 और उसके बाद के संस्करणों में अंतिम आठ निष्पादन समय और अधिकतम 1024 फ़ाइलें रखी जाती हैं; इसलिए पुराने, निश्चित सीमाओं वाले सारांशों को सार्वभौमिक नहीं मानना चाहिए।<sup>[[13]](#references)</sup>

फ़ाइलनाम में आमतौर पर `{program_name}-{hash}.pf` का उपयोग होता है; हैश निष्पादन संदर्भ, जैसे पथ और तर्कों, से प्राप्त होता है। Windows 10 और उसके बाद के संस्करणों में फ़ाइल संपीड़ित हो सकती है। फ़ाइल की मौजूदगी निष्पादन का उपयोगी साक्ष्य है, लेकिन अपने आप में यह प्रमाण नहीं है कि उपयोगकर्ता ने उसे चलाया था; इसकी पुष्टि अन्य आर्टिफ़ैक्ट से की जानी चाहिए।<sup>[[13]](#references)</sup>

इन फ़ाइलों की जाँच के लिए आप [**PECmd.exe**](https://github.com/EricZimmerman/PECmd) का उपयोग कर सकते हैं; इसके दस्तावेज़ों में लागू Windows 10 प्रीफ़ेच फ़ाइलों के लिए डायरेक्टरी पार्सिंग, CSV/HTML आउटपुट और डीकंप्रेशन समर्थन का उल्लेख है।<sup>[[40]](#references)</sup>

```bash
.\PECmd.exe -d C:\Users\student\Desktop\Prefetch --html "C:\Users\student\Desktop\out_folder"
```

![BAM (पृष्ठभूमि गतिविधि मॉडरेटर) - Windows प्रीफ़ेच: PECmd.exe -d C: Users student Desktop Prefetch --html "C: Users student Desktop out folder"](<../../../images/image (315).png>)

### <span class="translation-source-anchor" id="superprefetch"></span>सुपरप्रीफ़ेच

**Superfetch/SysMain** , लोडिंग को बेहतर बनाने के लिए उपयोग के पुराने पैटर्न का इस्तेमाल करके Prefetch का पूरक है। जिन सिस्टमों में ये फ़ाइलें बनती हैं, वहाँ इसकी डेटाबेस फ़ाइलें आम तौर पर `C:\Windows\Prefetch\Ag*.db` के रूप में मिलती हैं; फ़ॉर्मैट और उपलब्धता Windows के संस्करण पर निर्भर करते हैं।<sup>[[41]](#references)</sup>

इन डेटाबेस में एप्लिकेशन के नाम, उपयोग की संख्या, एक्सेस की गई फ़ाइलें या वॉल्यूम, पाथ और समय-अवधियाँ हो सकती हैं, लेकिन इन्हें निष्पादन का सटीक लॉग नहीं मानना चाहिए।<sup>[[41]](#references)</sup>

मौजूदा [**CrowdResponse**](https://www.crowdstrike.com/resources/community-tools/crowdresponse/) लिंक को संभावित पार्सर के रूप में बरकरार रखा गया है; उपयोग से पहले टूल के दस्तावेज़ देखकर इसकी मौजूदा उपलब्धता और समर्थित आउटपुट की पुष्टि करें।

### SRUM

**सिस्टम रिसोर्स यूसेज मॉनिटर** (SRUM), एप्लिकेशन और उपयोगकर्ताओं द्वारा संसाधनों के उपयोग का रिकॉर्ड रखता है। इसे Windows 8 में पेश किया गया था और यह डेटा ESE डेटाबेस `C:\Windows\System32\sru\SRUDB.dat` में संग्रहीत करता है।<sup>[[13]](#references)</sup>

यह निम्नलिखित जानकारी देता है:

- AppID और पाथ
- रिकॉर्ड से संबद्ध उपयोगकर्ता/SID
- भेजे गए बाइट
- प्राप्त बाइट
- नेटवर्क इंटरफ़ेस
- कनेक्शन की अवधि
- प्रक्रिया की अवधि

डेटा संग्रह की आवृत्ति और प्रतिधारण, कार्यान्वयन पर निर्भर करते हैं; यह न मानें कि हर रिकॉर्ड ठीक 60 मिनट के निष्पादन अंतराल को दर्शाता है।<sup>[[13]](#references)</sup>

आप मौजूदा टूल संस्करण में दस्तावेज़ीकृत विकल्पों का उपयोग करके [**srum_dump**](https://github.com/MarkBaggett/srum-dump) से डेटा निकाल और उसकी समीक्षा कर सकते हैं।<sup>[[42]](#references)</sup>

```bash
.\srum_dump.exe -i C:\Users\student\Desktop\SRUDB.dat -o C:\Users\student\Desktop\srum --NO_CONFIRM
```

### AppCompatCache (ShimCache)

**AppCompatCache**, जिसे **ShimCache** के नाम से भी जाना जाता है, Windows के एप्लिकेशन-संगतता ढाँचे का हिस्सा है और संगतता संबंधी निर्णयों के लिए फ़ाइल का मेटाडेटा रिकॉर्ड करता है। हाइव का पाथ, रिकॉर्ड फ़ॉर्मैट, संग्रहित डेटा की क्षमता और फ़ील्ड Windows के संस्करण के अनुसार बदलते हैं; आधुनिक Windows में, केवल ShimCache से यह साबित नहीं किया जा सकता कि किसी उपयोगकर्ता ने कोई फ़ाइल चलाई थी। संबंधित `SYSTEM` हाइव को [**AppCompatCacheParser** टूल](https://github.com/EricZimmerman/AppCompatCacheParser) से पार्स करें और इसके आउटपुट की पुष्टि निष्पादन से जुड़े अन्य आर्टिफ़ैक्ट से करें।<sup>[[13]](#references)[[43]](#references)</sup>

![SRUM - AppCompatCache (ShimCache): संग्रहीत जानकारी को पार्स करने के लिए, AppCompatCacheParser टूल के उपयोग की अनुशंसा की जाती है](<../../../images/image (75).png>)

### Amcache

**Amcache.hve** फ़ाइल एक रजिस्ट्री हाइव है, जिसमें Windows द्वारा देखे गए एप्लिकेशन और फ़ाइलों की सूची रखी जाती है। यह आम तौर पर `C:\Windows\AppCompat\Programs\Amcache.hve` पर मिलती है।

इसमें संबद्ध और असंबद्ध फ़ाइल प्रविष्टियाँ, पाथ और SHA1 मान हो सकते हैं, लेकिन इसकी मौजूदगी केवल इन्वेंटरी का साक्ष्य है और अपने आप में यह साबित नहीं करती कि कोई प्रक्रिया चली थी।<sup>[[13]](#references)[[44]](#references)</sup>

**Amcache.hve** को निकालने और उसका विश्लेषण करने के लिए, [**AmcacheParser**](https://github.com/EricZimmerman/AmcacheParser) टूल का उपयोग करें। यह कमांड हाइव को पार्स करके CSV आउटपुट लिखता है।<sup>[[44]](#references)</sup>

उदाहरण के लिए:

```bash
AmcacheParser.exe -f C:\Users\genericUser\Desktop\Amcache.hve --csv C:\Users\genericUser\Desktop\outputFolder
```

बनाई गई CSV फ़ाइलों में, `Amcache_Unassociated file entries` उन फ़ाइलों की जाँच में उपयोगी हो सकती है जो किसी पहचाने गए प्रोग्राम से संबद्ध नहीं हैं।<sup>[[44]](#references)</sup>

### RecentFileCache

Windows 7 सिस्टम पर, `C:\Windows\AppCompat\Programs\RecentFileCache.bcf` में हाल ही में देखी गई बाइनरी फ़ाइलों के बारे में जानकारी हो सकती है; इसकी उपलब्धता और अर्थ संस्करण पर निर्भर करते हैं।

फ़ाइल को पार्स करने के लिए आप [**RecentFileCacheParser**](https://github.com/EricZimmerman/RecentFileCacheParser) का उपयोग कर सकते हैं।<sup>[[45]](#references)</sup>

### <span class="translation-source-anchor" id="scheduled-tasks"></span>शेड्यूल किए गए कार्य

आधुनिक कार्यों के लिए शेड्यूल किए गए कार्यों के साक्ष्य `C:\Windows\System32\Tasks` में और पुराने कार्यों के लिए `C:\Windows\Tasks` में `.job` फ़ाइलों के रूप में मिल सकते हैं; OS के अनुसार उपयुक्त कार्य-परिभाषा फ़ॉर्मैट की जाँच करें।<sup>[[56]](#references)[[57]](#references)</sup>

### <span class="translation-source-anchor" id="services"></span>सेवाएँ

Service Control Manager का डेटाबेस `SYSTEM\CurrentControlSet\Services` के अंतर्गत होता है (ऑफ़लाइन SYSTEM हाइव के लिए, संबंधित control-set कुंजी की जाँच करें); इसमें निष्पादन योग्य फ़ाइलों के पथ और स्टार्ट प्रकार जैसी सेवा और ड्राइवर कॉन्फ़िगरेशन शामिल होती हैं।<sup>[[55]](#references)</sup>

### **Windows Store**

इंस्टॉल किए गए Windows Store ऐप्लिकेशन `\ProgramData\Microsoft\Windows\AppRepository\` के अंतर्गत दर्ज हो सकते हैं, जिसमें **`StateRepository-Machine.srd`** डेटाबेस भी शामिल है। स्कीमा और पथ Windows के रिलीज़ के अनुसार अलग-अलग होते हैं।<sup>[[54]](#references)</sup>

डेटाबेस में ऐप्लिकेशन पहचानकर्ता, पैकेज नंबर और प्रदर्शन नाम हो सकते हैं। केवल पहचानकर्ताओं में अंतराल होना इस बात का प्रमाण नहीं है कि कोई ऐप्लिकेशन अनइंस्टॉल किया गया था; पैकेज और रजिस्ट्री की स्थिति से इसकी पुष्टि करें।

पैकेज पंजीकरण `HKLM\Software\Microsoft\Windows\CurrentVersion\Appx\AppxAllUserStore\Applications\` के अंतर्गत भी दिखाई दे सकते हैं। Microsoft हटाए गए प्रावधानित ऐप्स के लिए संस्करण-विशिष्ट `Deprovisioned` सबकी का दस्तावेज़ देता है; यह न मानें कि हर बिल्ड में `Deleted` सबकी मौजूद होती है।<sup>[[53]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [Windows प्लग एंड प्ले क्लीनअप](https://blog.1234n6.com/2018/07/windows-plug-and-play-cleanup.html)
- [2] [jonahacks.medium.com - सामान्य Windows प्रक्रियाओं की जाँच](https://jonahacks.medium.com/investigating-common-windows-processes-18dee5f97c1d)
- [3] [Windows 10 नोटिफ़िकेशन का डिजिटल फॉरेंसिक दृष्टिकोण](https://iconline.ipleiria.pt/server/api/core/bitstreams/833e160a-e382-46b4-82ad-fb2c8c995d62/content)
- [4] [WxTCmd](https://github.com/EricZimmerman/WxTCmd)
- [5] [Eric Zimmerman के फॉरेंसिक टूल](https://ericzimmerman.github.io/#!index.md)
- [6] [Zone.Identifier और Alternate Data Streams](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fscc/6e3f7352-d11c-4d76-8c39-2516a9df36e8)
- [7] [Rifiuti2](https://github.com/abelcheung/rifiuti2)
- [8] [वॉल्यूम शैडो कॉपी सेवा](https://learn.microsoft.com/en-us/windows-server/storage/file-server/volume-shadow-copy-service)
- [9] [ShadowCopyView](https://www.nirsoft.net/utils/shadow_copy_view.html)
- [10] [VSS के अंतर्गत रजिस्ट्री का बैकअप और पुनर्स्थापना संचालन](https://learn.microsoft.com/en-us/windows/win32/vss/registry-backup-and-restore-operations-under-vss)
- [11] [बैकअप और पुनर्स्थापना के लिए रजिस्ट्री कुंजियाँ](https://learn.microsoft.com/en-us/windows/win32/backup/registry-keys-for-backup-and-restore)
- [12] [AutoRecover स्थान पर Word की प्रदर्शन समस्या](https://learn.microsoft.com/en-us/previous-versions/troubleshoot/microsoft-365/microsoft-365-apps/word/performance-issue-on-autorecover-location)
- [13] [घटना प्रतिक्रिया मार्गदर्शिका](https://cdn-dynmedia-1.microsoft.com/is/content/microsoftcorp/microsoft/final/en-us/microsoft-brand/documents/IR-Guidebook-Final.pdf)
- [14] [MS-SHLLINK: शेल लिंक बाइनरी फ़ाइल फ़ॉर्मैट](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-shllink/c3376b21-0931-45e4-b2fc-a48ac0e60d15)
- [15] [LECmd](https://github.com/EricZimmerman/LECmd)
- [16] [USB MTP फ़ॉरेंसिक्स: डेटा निष्कासन के अवशेषों की पहचान](https://studylib.net/doc/8690663/usb-devices-and-media-transfer-protocol)
- [17] [SetupAPI डिवाइस स्थापना लॉग प्रविष्टियाँ](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/setupapi-device-installation-log-entries)
- [18] [USB Detective](https://usbdetective.com)
- [19] [ESEDatabaseView](https://www.nirsoft.net/utils/ese_database_view.html)
- [20] [PidTagClientSubmitTime](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxprops/ca98145f-7f87-42b4-b0ef-124c6c6f8d83)
- [21] [PidTagConversationIndex](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxprops/57f8de0f-5f53-423a-8947-7943dd959997)
- [22] [EntryID और संबंधित प्रकार](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxcdata/57e8bcbf-11d0-40fe-8833-5558bb9c0c89)
- [23] [PidTagMessageFlags](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxcmsg/a0c52fe2-3014-43a7-942d-f43f6f91c366)
- [24] [PidTagLastVerbExecuted](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxomsg/87a8b6b8-59a4-4859-9dcd-8b0f36e3d729?redirectedfrom=MSDN)
- [25] [Outlook डेटा फ़ाइलें ढूँढें और स्थानांतरित करें](https://support.microsoft.com/en-us/outlook/find-and-transfer-outlook-data-files-from-one-computer-to-another)
- [26] [कैश्ड Exchange मोड चालू करें](https://support.microsoft.com/en-us/outlook/turn-on-cached-exchange-mode)
- [27] [केवल कुछ आइटम सिंक्रनाइज़ किए जाते हैं](https://learn.microsoft.com/en-us/troubleshoot/outlook/user-interface/only-subset-items-synchronized)
- [28] [Outlook डेटा फ़ाइलों के लिए आकार सीमाएँ कॉन्फ़िगर करें](https://learn.microsoft.com/en-us/microsoft-365-apps/outlook/data-files/configure-size-limit-outlook-data-files)
- [29] [प्रोफ़ाइलें - Thunderbird उपयोगकर्ता डेटा कहाँ संग्रहीत करता है](https://support.mozilla.org/bm/kb/profiles-where-thunderbird-stores-user-data)
- [30] [Thunderbird खाता सेटिंग और mbox निर्देशिकाएँ](https://support.mozilla.org/en-US/kb/dangerous-directories-Thunderbird-account-settings)
- [31] [IThumbnailCache इंटरफ़ेस](https://learn.microsoft.com/en-us/windows/win32/api/thumbcache/nn-thumbcache-ithumbnailcache)
- [32] [थंब्स व्यूअर](https://thumbsviewer.github.io)
- [33] [थंबकैश व्यूअर](https://thumbcacheviewer.github.io)
- [34] [रजिस्ट्री हाइव्स](https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-hives)
- [35] [RegBack में बैकअप न की गई सिस्टम रजिस्ट्री](https://learn.microsoft.com/en-gb/troubleshoot/windows-client/installing-updates-features-roles/system-registry-no-backed-up-regback-folder)
- [36] [RegRipper 3.0](https://github.com/keydet89/RegRipper3.0)
- [37] [Windows रजिस्ट्री रिकवरी](https://www.mitec.cz/wrr.html)
- [38] [रजिस्ट्री को दूरस्थ रूप से संपादित करें](https://learn.microsoft.com/en-us/troubleshoot/windows-server/system-management-components/remotely-edit-the-registry)
- [39] [पासवर्ड का तकनीकी अवलोकन](https://learn.microsoft.com/en-us/windows-server/security/kerberos/passwords-technical-overview)
- [40] [PECmd](https://github.com/EricZimmerman/PECmd)
- [41] [Superfetch के साक्ष्य](https://kb.binalyze.com/air/features/acquisition/supported-evidence/windows-collections-detail/superfetch)
- [42] [srum-dump](https://github.com/MarkBaggett/srum-dump)
- [43] [AppCompatCacheParser](https://github.com/EricZimmerman/AppCompatCacheParser)
- [44] [AmcacheParser](https://github.com/EricZimmerman/AmcacheParser)
- [45] [RecentFileCacheParser](https://github.com/EricZimmerman/RecentFileCacheParser)
- [46] [पृष्ठभूमि गतिविधि मॉडरेटर](https://winreg-kb.readthedocs.io/en/latest/sources/system-keys/Background-activity-moderator.html)
- [47] [रजिस्ट्री - RecentApps](https://artefacts.help/windows_registry_recentapps.html)
- [48] [Outlook Desktop में Quick Print द्वारा PDF अटैचमेंट प्रिंट करना बंद हो जाता है](https://support.microsoft.com/en-gb/office/quick-print-stops-printing-pdf-attachments-in-outlook-desktop-512fdeb0-6a88-4e6c-9285-cf957290aad2)
- [49] [Windows रजिस्ट्री फ़ाइलें](https://winreg-kb.readthedocs.io/en/latest/sources/windows-registry/Files.html)
- [50] [Kernel PST व्यूअर](https://www.nucleustechnologies.com/es/visor-de-pst.html)
- [51] [Kernel OST व्यूअर](https://www.nucleustechnologies.com/ost-viewer.html)
- [52] [RegQueryInfoKeyA](https://learn.microsoft.com/en-us/windows/win32/api/winreg/nf-winreg-regqueryinfokeya)
- [53] [अपडेट के दौरान हटाए गए ऐप्स को वापस आने से रोकें](https://learn.microsoft.com/en-us/windows/application-management/remove-provisioned-apps-during-update)
- [54] [NIST CFTT: FTK और Registry Viewer के परीक्षण के नतीजे](https://www.dhs.gov/sites/default/files/publications/test_results_nist_windows_registry_forensic_tool_ftk_7.0.0.163_registry_viewer_2.0.0.7_april_2019.pdf)
- [55] [इंस्टॉल की गई सेवाओं का डेटाबेस](https://learn.microsoft.com/en-us/windows/win32/services/database-of-installed-services)
- [56] [कार्य](https://learn.microsoft.com/en-us/windows/win32/taskschd/tasks)
- [57] [Task Scheduler सेवा उपलब्ध नहीं है त्रुटि के कारण शेड्यूल किए गए कार्य विफल होते हैं](https://learn.microsoft.com/en-us/troubleshoot/windows-client/system-management-components/task-schedular-service-is-not-available)
- [58] [Windows Mail डेटाबेस में नेविगेट करना](https://eprints.whiterose.ac.uk/133161/1/Navigating_the_Windows_Mail_database_accepted.pdf)
- [59] [RFC 5322: इंटरनेट संदेश प्रारूप](https://datatracker.ietf.org/doc/html/rfc5322#section-3.6.4)
- [60] [Windows क्लाइंट के लिए Recall प्रबंधित करें](https://learn.microsoft.com/en-us/windows/client-management/manage-recall)
- [61] [TotalRecall Reloaded](https://github.com/xaitax/TotalRecall)
- [62] [क्या Windows Notepad की वह विंडो सचमुच खाली है?](https://dfir.pubpub.org/pub/wmhy8t6v/release/4)
- [63] [Notepad State Library और WindowsNotepadParser](https://github.com/ogmini/Notepad-State-Library)
- [64] [Windows के आर्टिफ़ैक्ट्स की पड़ताल: Notepad फ़ाइलें](https://u0041.co/posts/articals/exploring-windows-artifacts-notepad-files/)
- [65] [Windows Notepad में Markdown समर्थन](https://ogmini.github.io/2025/06/28/Windows-Notepad-Markdown-Support.html)
{{#include ../../../banners/hacktricks-training.md}}
