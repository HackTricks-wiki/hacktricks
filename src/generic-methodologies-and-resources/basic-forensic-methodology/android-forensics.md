# <span class="translation-source-anchor" id="android-forensics"></span>Android फॉरेंसिक्स

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="locked-device"></span>लॉक किया गया डिवाइस

ऐसी अधिग्रहण विधियों को प्राथमिकता दें जो डिवाइस की स्थिति को बनाए रखें और हर कार्रवाई का दस्तावेज़ीकरण करें। यदि डिवाइस लॉक है, तो उपलब्ध विकल्प मॉडल, Android संस्करण, पैच स्तर और इस बात पर निर्भर करते हैं कि ज़ब्त किए जाने से पहले पहुँच कॉन्फ़िगर की गई थी या नहीं। NIST डिवाइस और जाँच के अधिकार के अनुसार विधि चुनने की अनुशंसा करता है।<sup>[[1]](#references)</sup>

- जाँचें कि USB डिबगिंग सक्षम थी या नहीं और अधिग्रहण वर्कस्टेशन पहले से अधिकृत है या नहीं। ADB पहुँच के लिए आमतौर पर उपयोगकर्ता को डिवाइस अनलॉक करके वर्कस्टेशन की RSA कुंजी की पुष्टि करनी होती है।<sup>[[3]](#references)</sup>
- विचार करें कि लागू कानूनी और प्रक्रियात्मक नियमों के तहत बायोमेट्रिक पहुँच अब भी उपलब्ध है या नहीं।
- स्क्रीन पर बचे अवशेषों से ग्राफ़िकल अनलॉक पैटर्न का पता लगाने में **स्मज अटैक** मदद कर सकता है, हालाँकि बाद में किए गए स्पर्श और सफ़ाई इसकी विश्वसनीयता घटाते हैं।<sup>[[2]](#references)</sup>
- जहाँ अधिकृत टूलिंग सटीक डिवाइस और सॉफ़्टवेयर बिल्ड का समर्थन करती है, वहाँ वह PIN, पासवर्ड या पैटर्न को रिकवर करने या ब्रूट फ़ोर्स करने का प्रयास कर सकती है। हार्डवेयर-आधारित क्रेडेंशियल सत्यापन, पुनः प्रयास में देरी और वाइप नीतियों के कारण यह पूरी तरह डिवाइस-विशिष्ट है; इसलिए iPhone की किसी तकनीक या नतीजे को इस बात का प्रमाण न मानें कि Android डिवाइस समर्थित है।<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="data-acquisition"></span>डेटा अधिग्रहण

पुराने डिवाइसों पर, लेगेसी [ADB बैकअप](../../mobile-pentesting/android-app-pentesting/adb-commands.md#legacy-adb-backup) से एक `.backup` फ़ाइल बन सकती है, जिसे Android Backup Extractor अनपैक कर सकता है:<sup>[[6]](#references)</sup>

```bash
java -jar abe.jar unpack file.backup file.tar
```

यह न मानें कि इससे हर ऐप का डेटा कैप्चर हो जाएगा। ADB इस कमांड को अप्रचलित बताता है, और Android 12 API स्तर 31 या उसके बाद को लक्षित करने वाले ऐप्स का डेटा शामिल नहीं करता, जब तक कि ऐप डिबग करने योग्य न हो।<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="root-or-physical-debug-access"></span>रूट या भौतिक डिबग पहुँच

लाइव डिवाइस पर रूट पहुँच होने पर, पहले पार्टिशनों और माउंट की सूची बनाएँ; नीचे दिए गए कमांड सीधे भौतिक JTAG अधिग्रहण पर लागू नहीं होते। सही ब्लॉक डिवाइस हार्डवेयर पर निर्भर करता है, इसलिए यह न मानें कि वह हमेशा `mmcblk0` ही होगा। केवल सत्यापित स्रोत की इमेज अलग स्टोरेज पर बनाएँ:<sup>[[1]](#references)</sup>

इसके बजाय, JTAG अधिग्रहण में डिवाइस के हार्डवेयर टेस्ट-एक्सेस इंटरफ़ेस और संगत अधिग्रहण उपकरणों का उपयोग करके सुलभ मेमोरी पढ़ी जाती है। पिनआउट, चिपसेट समर्थन, डिवाइस की स्थिति और अस्थिर व गैर-अस्थिर लक्ष्यों के बीच का अंतर डिवाइस-विशिष्ट हैं; हार्डवेयर पथ का दस्तावेज़ीकरण करें और उस मॉडल के लिए सत्यापित प्रक्रिया अपनाएँ।<sup>[[1]](#references)</sup>

```bash
cat /proc/partitions
df /data
dd if=/dev/block/<verified-device> of=/sdcard/device.img bs=4096
```

उदाहरण के लिए, यदि पार्टिशन की सूची से पुष्टि होती है कि `/dev/block/mmcblk0` पूरा फ़्लैश डिवाइस है और गंतव्य पर पर्याप्त जगह है, तो मूल अधिग्रहण कमांड इस प्रकार हो जाता है:<sup>[[1]](#references)</sup>

```bash
dd if=/dev/block/mmcblk0 of=/sdcard/blk0.img bs=4096
```

यहाँ, `df /data` से `/data` को उसके माउंट किए गए फ़ाइल सिस्टम से जोड़ने में मदद मिलती है; इसे इस बात का प्रमाण नहीं मानना चाहिए कि `mmcblk0` पूरे डिवाइस का सही स्रोत है या `4096` ही `dd` का एकमात्र मान्य ब्लॉक आकार है।

परिणाम का हैश बनाएँ और सटीक कमांड, डिवाइस पहचानकर्ताओं, समय और अधिग्रहण के दौरान किए गए किसी भी बदलाव को दर्ज करें।<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="memory"></span>मेमोरी

LiME Linux और कुछ Android डिवाइसों से भौतिक मेमोरी प्राप्त कर सकता है, लेकिन इसके कर्नेल मॉड्यूल को लक्ष्य कर्नेल के लिए बनाया जाना चाहिए और पर्याप्त विशेषाधिकारों के साथ लोड करना चाहिए। मॉड्यूल साइनिंग, कर्नेल लॉकडाउन और आधुनिक Android सुरक्षा-सुदृढ़ीकरण इसे लोड होने से रोक सकते हैं।<sup>[[5]](#references)</sup>

प्रोजेक्ट का Android वर्कफ़्लो ADB के ज़रिए मेल खाने वाले मॉड्यूल को पुश करता है, TCP पोर्ट फ़ॉरवर्ड करता है, रूट शेल से मॉड्यूल लोड करता है और परीक्षण होस्ट पर स्ट्रीम कैप्चर करता है:<sup>[[5]](#references)</sup>

```bash
adb push lime.ko /sdcard/lime.ko
adb forward tcp:4444 tcp:4444
adb shell
su
insmod /sdcard/lime.ko "path=tcp:4444 format=lime"
```

```bash
nc localhost 4444 > ram.lime
```

इसके बजाय LiME `path=/sdcard/ram.lime` के साथ डिवाइस स्टोरेज में लिख सकता है, लेकिन इससे डिवाइस के स्टोरेज में बदलाव होता है और पर्याप्त खाली जगह की आवश्यकता होती है। इस दुष्प्रभाव को दर्ज करें और प्राप्त इमेज का हैश निकालें।<sup>[[1]](#references)</sup><sup>[[5]](#references)</sup>

मेमोरी इमेज विश्लेषण और क्रैश डंप के शुरुआती बिंदुओं के लिए, पुस्तक का [मेमोरी डंप विश्लेषण](memory-dump-analysis/README.md#choose-by-evidence-or-task) देखें।

## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [NIST SP 800-101 Rev. 1 - मोबाइल डिवाइस फॉरेंसिक्स के लिए दिशानिर्देश](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-101r1.pdf)
- [2] [USENIX WOOT 2010 - स्मार्टफ़ोन टच स्क्रीन पर स्मज हमले](https://www.usenix.org/legacy/event/woot10/tech/full_papers/Aviv.pdf)
- [3] [Android डेवलपर - Android Debug Bridge](https://developer.android.com/tools/adb)
- [4] [Android Developers - Android 12 में ADB बैकअप प्रतिबंध](https://developer.android.com/about/versions/12/behavior-changes-12#adb-backup-restrictions)
- [5] [504ensicsLabs - Linux मेमोरी एक्सट्रैक्टर (LiME)](https://github.com/504ensicsLabs/LiME)
- [6] [Android बैकअप एक्सट्रैक्टर](https://sourceforge.net/projects/adbextractor/)

{{#include ../../banners/hacktricks-training.md}}
