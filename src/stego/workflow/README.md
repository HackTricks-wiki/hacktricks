# <span class="translation-source-anchor" id="stego-workflow"></span>स्टेगो वर्कफ़्लो

{{#include ../../banners/hacktricks-training.md}}

अधिकांश स्टेगो समस्याएँ बेतरतीब टूल आज़माने के बजाय व्यवस्थित छँटाई से तेज़ी से हल होती हैं।

## <span class="translation-source-anchor" id="core-flow"></span>मुख्य प्रक्रिया

### <span class="translation-source-anchor" id="quick-triage-checklist"></span>त्वरित प्रारंभिक जाँच सूची

लक्ष्य है दो सवालों के जवाब कुशलता से देना:

1. असल कंटेनर/फ़ॉर्मैट क्या है?
2. पेलोड मेटाडेटा, जोड़े गए बाइट्स, एम्बेड की गई फ़ाइलों या कंटेंट-स्तर के स्टेगो में है?

#### <span class="translation-source-anchor" id="1-identify-the-container"></span>1) कंटेनर की पहचान करें

```bash
file target
ls -lah target
```

अगर `file` और एक्सटेंशन में असहमति हो, तो प्रत्यय पर भरोसा करने के बजाय सिग्नेचर की जाँच करें। `file` भी अनुमानी है और गलत संरचित या पॉलीग्लॉट इनपुट से भ्रमित हो सकता है। उपयुक्त होने पर सामान्य फ़ॉर्मैट को कंटेनर मानें (उदाहरण के लिए, OOXML दस्तावेज़ ZIP पैकेज होते हैं)।<sup>[[2]](#references)</sup>

#### <span class="translation-source-anchor" id="2-look-for-metadata-and-obvious-strings"></span>2) मेटाडेटा और स्पष्ट स्ट्रिंग खोजें

```bash
exiftool target
strings -n 6 target | head
strings -n 6 target | tail
```

कई एन्कोडिंग आज़माएँ:

```bash
strings -e l -n 6 target | head
strings -e b -n 6 target | head
```

#### <span class="translation-source-anchor" id="3-check-for-appended-data--embedded-files"></span>3) जोड़ा गया डेटा / एम्बेड की गई फ़ाइलें जाँचें

```bash
binwalk target
binwalk -e target
```

अगर निष्कर्षण विफल हो जाए, लेकिन सिग्नेचर दिखें, तो `dd` से ऑफ़सेट को मैन्युअल रूप से कार्व करें और कार्व किए गए हिस्से पर `file` फिर से चलाएँ।

अगर शुरुआत किसी रिकवर की गई फ़ाइल के बजाय डिस्क इमेज से हो, तो संभावित फ़ाइलें रिकवर करने के लिए पहले [फॉरेंसिक फ़ाइल-कार्विंग और रिकवरी टूल](../../generic-methodologies-and-resources/basic-forensic-methodology/partitions-file-systems-carving/file-data-carving-recovery-tools.md) इस्तेमाल करें; फिर हर फ़ाइल पर यह वर्कफ़्लो जारी रखें।

#### <span class="translation-source-anchor" id="4-if-image"></span>4) अगर इमेज हो

- असामान्यताओं की जाँच करें: `magick identify -verbose file`
- अगर PNG/BMP हो, तो बिट-प्लेन/LSB की सूची बनाएँ: `zsteg -a file.png`
- PNG संरचना की पुष्टि करें: `pngcheck -v file.png`
- जब चैनल/प्लेन रूपांतरण से कंटेंट उजागर हो सकता हो, तो विज़ुअल फ़िल्टर (Stegsolve / StegoVeritas) इस्तेमाल करें

#### <span class="translation-source-anchor" id="5-if-audio"></span>5) अगर ऑडियो हो

- पहले स्पेक्ट्रोग्राम देखें (Sonic Visualiser)
- स्ट्रीम डिकोड/जाँचें: `ffmpeg -v info -i file -f null -`
- अगर ऑडियो व्यवस्थित टोन जैसा लगे, तो DTMF डिकोडिंग आज़माएँ

### <span class="translation-source-anchor" id="bread-and-butter-tools"></span>रोज़मर्रा के ज़रूरी टूल

ये अक्सर मिलने वाले कंटेनर-स्तरीय मामलों को पकड़ते हैं: मेटाडेटा पेलोड, अंत में जोड़े गए बाइट्स और एक्सटेंशन की आड़ में छिपी एम्बेडेड फ़ाइलें।<sup>[[1]](#references)[[3]](#references)</sup>

#### Binwalk

```bash
binwalk file
binwalk -e file
binwalk --dd '.*' file
```

रिपॉज़िटरी: https://github.com/ReFirmLabs/binwalk

#### Foremost

```bash
foremost -i file
```

प्रोजेक्ट रिपॉज़िटरी: `korczis/foremost`.<sup>[[4]](#references)</sup>

#### Exiftool / Exiv2

```bash
exiftool file
exiv2 file
```

#### file / strings

```bash
file file
strings -n 6 file
```

#### cmp

```bash
cmp original.jpg stego.jpg -b -l
```

### <span class="translation-source-anchor" id="containers-appended-data-and-polyglot-tricks"></span>कंटेनर, जोड़ा गया डेटा और पॉलीग्लॉट तरकीबें

स्टेगनोग्राफ़ी की कई चुनौतियों में किसी मान्य फ़ाइल के बाद अतिरिक्त बाइट्स होते हैं, या एक्सटेंशन की आड़ में छिपे एम्बेडेड आर्काइव होते हैं।

#### <span class="translation-source-anchor" id="appended-payloads"></span>अंत में जोड़े गए पेलोड

कई फ़ॉर्मैट पीछे के अतिरिक्त बाइट्स को अनदेखा कर देते हैं। किसी इमेज/ऑडियो कंटेनर के अंत में ZIP/PDF/स्क्रिप्ट जोड़ी जा सकती है।

त्वरित जाँच:

```bash
binwalk file
tail -c 200 file | xxd
```

अगर आपको ऑफ़सेट पता है, तो `dd` से डेटा निकालें:

```bash
dd if=file of=carved.bin bs=1 skip=<offset>
file carved.bin
```

#### <span class="translation-source-anchor" id="magic-bytes"></span>मैजिक बाइट्स

जब `file` उलझन में हो, तो `xxd` से मैजिक बाइट्स देखें और ज्ञात सिग्नेचर से तुलना करें:

```bash
xxd -g 1 -l 32 file
```

#### <span class="translation-source-anchor" id="zip-in-disguise"></span>भेष बदली हुई ZIP

भले ही एक्सटेंशन में zip न लिखा हो, फिर भी `7z` और `unzip` आज़माएँ:

```bash
7z l file
unzip -l file
```

### <span class="translation-source-anchor" id="near-stego-oddities"></span>स्टेगो से जुड़ी विचित्रताएँ

उन पैटर्नों के लिए त्वरित लिंक जो अक्सर स्टेगो के साथ दिखते हैं (बाइनरी से QR, ब्रेल आदि)।

#### <span class="translation-source-anchor" id="qr-codes-from-binary"></span>बाइनरी से QR कोड

अगर किसी ब्लॉब की लंबाई पूर्ण वर्ग है, तो उसमें किसी इमेज/QR के रॉ पिक्सेल हो सकते हैं।

```python
import math
math.isqrt(2500)  # 50
```

बाइनरी-से-इमेज सहायक:

- dCode बाइनरी-इमेज हेल्पर।<sup>[[5]](#references)</sup>

#### <span class="translation-source-anchor" id="braille"></span>ब्रेल

- Branah ब्रेल अनुवादक।<sup>[[6]](#references)</sup>

स्टेगनोग्राफ़ी उपयोगिताओं के व्यापक संग्रह और तकनीक-विशिष्ट संसाधनों के लिए, बंडल किए गए stego-toolkit और 0xRick की चुनी हुई सूची देखें।<sup>[[1]](#references)[[7]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [DominicBreuker/stego-toolkit - सबसे लोकप्रिय स्टेगनोग्राफ़ी टूल्स को एक साथ बंडल करने वाली Docker इमेज](https://github.com/DominicBreuker/stego-toolkit)
- [2] [Daston et al. — ECMA-376 ओपन पैकेजिंग कन्वेंशन्स](https://ecma-international.org/publications-and-standards/standards/ecma-376/)
- [3] [ReFirmLabs/binwalk](https://github.com/ReFirmLabs/binwalk)
- [4] [korczis/foremost](https://github.com/korczis/foremost)
- [5] [dCode — बाइनरी इमेज](https://www.dcode.fr/binary-image)
- [6] [Branah — ब्रेल अनुवादक](https://www.branah.com/braille-translator)
- [7] [0xRick - स्टेगनोग्राफ़ी संसाधन](https://0xrick.github.io/lists/stego/)

{{#include ../../banners/hacktricks-training.md}}
