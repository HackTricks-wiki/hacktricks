# <span class="translation-source-anchor" id="macos-apple-scripts"></span>macOS Apple स्क्रिप्ट्स

{{#include ../../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="apple-scripts"></span>Apple स्क्रिप्ट्स

AppleScript एक स्वचालन भाषा है, जो स्क्रिप्ट योग्य ऐप्लिकेशन को Apple Events भेज सकती है। ज़रूरी अनुमतियाँ मिलने पर, मैलवेयर किसी स्क्रिप्ट योग्य ब्राउज़र टैब में JavaScript डाल सकता है या अनुमति संवाद पर क्लिक करने के लिए System Events/Accessibility का उपयोग कर सकता है। Apple Events और Accessibility अलग-अलग TCC सेवाएँ हैं और आम तौर पर इनके लिए उपयोगकर्ता की अलग-अलग मंज़ूरियाँ आवश्यक होती हैं।<sup>[[3]](#references)</sup>

```applescript
tell window 1 of process "SecurityAgent"
     click button "Always Allow" of group 1
end tell
```

`abbeycode/AppleScripts` रिपॉज़िटरी में स्वचालन के उदाहरण हैं।<sup>[[7]](#references)</sup>\
Apple स्क्रिप्ट्स का उपयोग करने वाले मैलवेयर के बारे में अधिक जानकारी [**यहाँ**](https://www.sentinelone.com/blog/how-offensive-actors-use-applescript-for-attacking-macos/) पाएँ।<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="automation--tcc-quirks"></span>स्वचालन / TCC की बारीकियाँ

Apple Events की मंज़ूरियाँ **दिशात्मक** होती हैं: संकेत **स्रोत प्रक्रिया -> लक्ष्य प्रक्रिया** की जोड़ी के लिए होता है। उपयोगकर्ता के **Allow** पर क्लिक करते ही, उसी स्रोत से उसी लक्ष्य को भेजे गए आगे के अनुरोध तब तक मंज़ूर होते हैं, जब तक प्रविष्टि रीसेट न कर दी जाए। परीक्षण के दौरान, `Terminal -> Finder` या `Terminal -> System Events` को एक बार मंज़ूरी देना बाद में बिना किसी और पॉप-अप के उस अनुमति का फिर से उपयोग करने के लिए पर्याप्त है।<sup>[[1]](#references)</sup>

```bash
# Remove previously granted Automation permissions from Terminal
tccutil reset AppleEvents com.apple.Terminal
```

यह विशेष रूप से तब प्रासंगिक है, जब **लक्ष्य** **Finder** हो, क्योंकि Finder के पास हमेशा **Full Disk Access** होता है, भले ही वह FDA UI में दिखाई न दे। इसलिए, कोई भी होस्ट जिसके पास पहले से Finder पर Automation की अनुमति है, TCC-सुरक्षित फ़ाइलों तक पहुँचने के लिए AppleScript/JXA प्रॉक्सी के रूप में इस्तेमाल किया जा सकता है।<sup>[[1]](#references)</sup> सामान्य Finder और System Events पेलोड पहले से ही [मुख्य TCC पृष्ठ](../README.md) और [Apple Events पृष्ठ](../macos-apple-events.md) पर दर्ज हैं।

### <span class="translation-source-anchor" id="modern-offensive-tradecraft"></span>आधुनिक आक्रामक तकनीकें

`/usr/bin/osascript` केवल सबसे स्पष्ट प्रवेश बिंदु है। AppleScript और JXA, **Mach-O बाइनरी** से **`NSAppleScript`** / **`OSAScript`** के ज़रिए भी चलाए जा सकते हैं, जो बच निकलने और पहले से उपयोगी TCC अनुमतियाँ रखने वाले होस्ट के भीतर सक्रिय रहने—दोनों के लिए उपयोगी है।<sup>[[2]](#references)</sup>

```bash
osascript -l JavaScript <<'EOF'
const app = Application.currentApplication();
app.includeStandardAdditions = true;
app.doShellScript("id > /tmp/jxa_id");
EOF
```

यदि आप ऐसा कस्टम हेल्पर बनाते हैं जो सीधे Apple Events भेजता है, तो उसे **वास्तविक ऐप पहचान** देने से परीक्षण और संचालन कहीं अधिक भरोसेमंद हो जाते हैं। व्यवहार में इसका अर्थ है `Info.plist` में `CFBundleIdentifier` और `NSAppleEventsUsageDescription` शामिल करना, बाइनरी पर हस्ताक्षर करना, और `com.apple.security.automation.apple-events` एंटाइटलमेंट देना। अन्यथा, Apple Events का संकेत अक्सर **पैरेंट होस्ट** (उदाहरण के लिए `Terminal`) के नाम से दिखता है, या `NSAppleScript` का निष्पादन अस्पष्ट `-1750` / `errOSASystemError` त्रुटियों के साथ विफल हो जाता है।<sup>[[2]](#references)</sup>

AppleScript को संकलित रूप में सहेजा जा सकता है और आम तौर पर `osadecompile` से उसका डीकंपाइल किया जा सकता है।

हालाँकि, इन स्क्रिप्ट्स को "Export..." विकल्प के ज़रिए **"केवल पढ़ने योग्य" रूप में निर्यात** भी किया जा सकता है:

<figure><img src="https://github.com/carlospolop/hacktricks/raw/master/images/image%20(556).png" alt=""><figcaption></figcaption></figure>

```
file mal.scpt
mal.scpt: AppleScript compiled
```

ऐसी स्थिति में `osadecompile` सामान्य स्रोत को पुनः प्राप्त करने से इनकार कर देता है, लेकिन बाइटकोड और Apple Event शब्दावली का फिर भी विश्लेषण किया जा सकता है।

SentinelOne का run-only शोध बताता है कि इस प्रतिबंध के बावजूद संरचना कैसे पुनः प्राप्त की जा सकती है।`applescript-disassembler` और `aevt_decompile` संकलित स्क्रिप्ट और Apple Event डेटा की जाँच करने में मदद करते हैं।<sup>[[4]](#references)[[5]](#references)[[6]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [संयोगवश और जानबूझकर macOS TCC उपयोगकर्ता गोपनीयता सुरक्षा को दरकिनार करना](https://www.sentinelone.com/labs/bypassing-macos-tcc-user-privacy-protections-by-accident-and-design/)
- [2] [macOS CLI टूल्स में AppleScript को काम में लाना: अलिखित हिस्से](https://steipete.me/posts/2025/applescript-cli-macos-complete-guide)
- [3] [आक्रामक कर्ता macOS पर हमले के लिए AppleScript का उपयोग कैसे करते हैं](https://www.sentinelone.com/blog/how-offensive-actors-use-applescript-for-attacking-macos/)
- [4] [FADE DEAD | केवल-चलाने योग्य दुर्भावनापूर्ण AppleScripts को रिवर्स करने के रोमांच](https://labs.sentinelone.com/fade-dead-adventures-in-reversing-malicious-run-only-applescripts/)
- [5] [Jinmo/applescript-disassembler](https://github.com/Jinmo/applescript-disassembler)
- [6] [SentineLabs/aevt_decompile](https://github.com/SentineLabs/aevt_decompile)
- [7] [abbeycode/AppleScripts के उदाहरण](https://github.com/abbeycode/AppleScripts)

{{#include ../../../../../banners/hacktricks-training.md}}
