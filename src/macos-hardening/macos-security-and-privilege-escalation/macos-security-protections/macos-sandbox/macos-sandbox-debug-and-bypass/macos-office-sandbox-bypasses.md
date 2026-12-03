# <span class="translation-source-anchor" id="macos-office-sandbox-bypasses"></span>macOS Office सैंडबॉक्स बायपास

{{#include ../../../../../banners/hacktricks-training.md}}

निम्नलिखित **ऐतिहासिक Microsoft Office for Mac सैंडबॉक्स एस्केप** हैं। ये दोबारा इस्तेमाल की जा सकने वाली ट्रस्ट-बाउंड्री संबंधी गलतियों का दस्तावेज़ हैं, लेकिन सटीक संस्करण और नीति को दोबारा जाँचे बिना यह नहीं मानना चाहिए कि पैच किए गए Office/macOS संयोजन असुरक्षित हैं।

### <span class="translation-source-anchor" id="word-sandbox-bypass-via-launchagents"></span>LaunchAgents के ज़रिए Word सैंडबॉक्स बायपास

प्रभावित एप्लिकेशन ने `com.apple.security.temporary-exception.sbpl` के ज़रिए एक कस्टम सैंडबॉक्स नियम इस्तेमाल किया। इससे ऐसे सामान्य फ़ाइलों की अनुमति थी जिनके बेसनेम की शुरुआत `~$` से होती थी: `(require-any (require-all (vnode-type REGULAR-FILE) (regex #"(^|/)~$[^/]+$")))`.<sup>[[1]](#references)</sup>

इसलिए, `~/Library/LaunchAgents/~$escape.plist` में LaunchAgent की `plist` **लिखकर** सैंडबॉक्स से बाहर निकलना आसान था।

यहाँ देखें: [**मूल रिपोर्ट**](https://www.mdsec.co.uk/2018/08/escaping-the-sandbox-microsoft-office-on-macos/)।<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="word-sandbox-bypass-via-login-items-and-zip"></span>Login Items और zip के ज़रिए Word सैंडबॉक्स बायपास

याद रखें कि पहले एस्केप के बाद से Word ऐसे मनमाने नाम वाली फ़ाइलें लिख सकता है जिनकी शुरुआत `~$` से होती है, हालाँकि पिछली भेद्यता के पैच के बाद `/Library/Application Scripts` या `/Library/LaunchAgents` में लिखना संभव नहीं था।

प्रभावित सैंडबॉक्स में **Login Item** बनाने की अनुमति थी, जो उपयोगकर्ता के लॉग इन करने पर लॉन्च होता है। प्रदर्शित तरीके के लिए स्वीकार्य रूप से हस्ताक्षरित/नोटराइज़ किया हुआ एप्लिकेशन आवश्यक था और मनमाने आर्ग्युमेंट देने की अनुमति नहीं थी, इसलिए रिवर्स-शेल आर्ग्युमेंट के साथ `bash` जोड़ना पर्याप्त नहीं था।<sup>[[2]](#references)</sup>

पिछले सैंडबॉक्स बायपास के बाद, Microsoft ने `~/Library/LaunchAgents` में फ़ाइलें लिखने का विकल्प बंद कर दिया। हालाँकि, यह पता चला कि अगर आप किसी **zip फ़ाइल को Login Item के रूप में रखते हैं** , तो `Archive Utility` उसे मौजूदा स्थान पर ही **अनज़िप** कर देती है। इसलिए, चूँकि `~/Library` में `LaunchAgents` फ़ोल्डर डिफ़ॉल्ट रूप से मौजूद नहीं होता, `LaunchAgents/~$escape.plist` में plist को **zip करना** और zip फ़ाइल को **`~/Library`** में **रखना** संभव था, ताकि उसे अनकंप्रेस करने पर वह पर्सिस्टेंस के निर्धारित स्थान तक पहुँच जाए।

यहाँ [**मूल रिपोर्ट**](https://objective-see.org/blog/blog_0x4B.html) देखें।<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="word-sandbox-bypass-via-login-items-and-zshenv"></span>Login Items और .zshenv के ज़रिए Word सैंडबॉक्स बायपास

(याद रखें कि पहले एस्केप के बाद से Word `~$` से शुरू होने वाले नाम की मनमानी फ़ाइलें लिख सकता है)।

हालाँकि, पिछली तकनीक की एक सीमा थी: अगर **`~/Library/LaunchAgents`** फ़ोल्डर पहले से मौजूद हो, क्योंकि किसी दूसरे सॉफ़्टवेयर ने उसे बनाया हो, तो यह काम नहीं करती। इसलिए इसके लिए Login Items की एक अलग श्रृंखला खोजी गई।

हमलावर पेलोड वाली **`.bash_profile`** और **`.zshenv`** फ़ाइलें बना सकता था और उन्हें आर्काइव कर सकता था, और ZIP को **पीड़ित** की होम डायरेक्टरी में **`~/~$escape.zip`** नाम से लिख सकता था।

फिर ZIP और **Terminal** को Login Items के रूप में जोड़ें। अगले लॉगिन पर Archive Utility डॉटफ़ाइलों को उपयोगकर्ता की होम डायरेक्टरी में निकाल देती है और Terminal का शेल लागू स्टार्टअप फ़ाइल (`.bash_profile`, प्रदर्शित Bash तरीके के लिए, या Zsh के लिए `.zshenv`) को चलाता है।<sup>[[3]](#references)</sup>

देखें: [**मूल रिपोर्ट यहाँ**](https://desi-jarvis.medium.com/office365-macos-sandbox-escape-fcce4fa4123c)।<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="word-sandbox-bypass-with-open-and-env-variables"></span>Open और env वेरिएबल के साथ Word सैंडबॉक्स बायपास

सैंडबॉक्स किए गए प्रोसेस अब भी **`open`** के ज़रिए एप्लिकेशन लॉन्च करने का अनुरोध कर सकते थे। लॉन्च किया गया एप्लिकेशन Word की हूबहू सैंडबॉक्स प्रोफ़ाइल विरासत में लेने के बजाय अपने सुरक्षा संदर्भ में चलता था।<sup>[[4]](#references)</sup>

प्रभावित `open` यूटिलिटी में एनवायरनमेंट वेरिएबल देने के लिए **`--env`** विकल्प था। एक्सप्लॉइट ने सैंडबॉक्स के भीतर `.zshenv` बनाई, `HOME` को उस डायरेक्टरी पर सेट किया और Terminal लॉन्च किया, ताकि Zsh उसे चला सके। रिपोर्ट की गई चेन ने गलत वर्तनी वाला निजी वेरिएबल `__OSINSTALL_ENVIROMENT` भी सेट किया था; ऐतिहासिक PoC को दोहराते समय उसी सटीक वर्तनी को बनाए रखें।<sup>[[4]](#references)</sup>

देखें [**मूल रिपोर्ट यहाँ**](https://perception-point.io/blog/technical-analysis-of-cve-2021-30864/)।<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="word-sandbox-bypass-with-open-and-stdin"></span>Open और stdin के ज़रिए Word Sandbox को बायपास करना

**`open`** यूटिलिटी **`--stdin`** पैरामीटर का भी समर्थन करती थी (और पिछले बायपास के बाद `--env` का इस्तेमाल करना अब संभव नहीं था)।

हालाँकि Apple का Python ऐप क्वारंटीन की गई स्क्रिप्ट फ़ाइल को अस्वीकार कर देता, लेकिन असुरक्षित वर्कफ़्लो उसी स्क्रिप्ट को मानक इनपुट के ज़रिए भेज सकता था, जिससे फ़ाइल-आधारित क्वारंटीन जाँच से बचा जा सकता था:<sup>[[5]](#references)</sup>

1. मनमाने Python कमांड वाली **`~$exploit.py`** फ़ाइल रखें।
2. `open --stdin='~$exploit.py' -a Python` चलाएँ। लॉन्च किया गया Python ऐप मानक इनपुट से दी गई स्क्रिप्ट प्राप्त करता है और असुरक्षित संस्करणों में, `launchd` के तहत बनने के कारण, Word के सैंडबॉक्स के बाहर चलता है।<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [सैंडबॉक्स से बाहर निकलना – macOS पर Microsoft Office](https://www.mdsec.co.uk/2018/08/escaping-the-sandbox-microsoft-office-on-macos/)
- [2] [macOS पर Office का नाटक](https://objective-see.org/blog/blog_0x4B.html)
- [3] [Office365 macOS सैंडबॉक्स से बाहर निकलना](https://desi-jarvis.medium.com/office365-macos-sandbox-escape-fcce4fa4123c)
- [4] [CVE-2021-30864 का तकनीकी विश्लेषण](https://perception-point.io/blog/technical-analysis-of-cve-2021-30864/)
- [5] [macOS ऐप सैंडबॉक्स से बाहर निकलने की भेद्यता का खुलासा: CVE-2022-26706 का गहन विश्लेषण - Microsoft Security Blog](https://www.microsoft.com/en-us/security/blog/2022/07/13/uncovering-a-macos-app-sandbox-escape-vulnerability-a-deep-dive-into-cve-2022-26706/)

{{#include ../../../../../banners/hacktricks-training.md}}
