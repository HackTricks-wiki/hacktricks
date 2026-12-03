# <span class="translation-source-anchor" id="zips-tricks"></span>ZIP की तरकीबें

{{#include ../../../banners/hacktricks-training.md}}

**कमांड-लाइन टूल** **ZIP फ़ाइलों** को प्रबंधित करने के लिए ज़रूरी हैं—इनसे ZIP फ़ाइलों की जाँच, मरम्मत और पासवर्ड क्रैक किए जा सकते हैं। कुछ प्रमुख उपयोगिताएँ ये हैं:<sup>[[1]](#references)</sup>

- **`unzip`**: यह बताता है कि ZIP फ़ाइल डीकंप्रेस क्यों नहीं हो पा रही है।
- **`zipdetails -v`**: ZIP फ़ाइल फ़ॉर्मैट के फ़ील्ड का विस्तृत विश्लेषण देता है।<sup>[[3]](#references)</sup>
- **`zipinfo`**: ZIP फ़ाइल की सामग्री को निकाले बिना सूचीबद्ध करता है।
- **`zip -F input.zip --out output.zip`** और **`zip -FF input.zip --out output.zip`**: दूषित ZIP फ़ाइलों की मरम्मत करने की कोशिश करते हैं।
- **[fcrackzip](https://github.com/hyc/fcrackzip)**: ZIP पासवर्ड पर डिक्शनरी और ब्रूट-फोर्स हमलों के लिए एक टूल; इसकी व्यवहार्यता पासवर्ड खोज-क्षेत्र पर निर्भर करती है।<sup>[[15]](#references)</sup>

[Zip फ़ाइल फ़ॉर्मैट विनिर्देश](https://pkware.cachefly.net/webdocs/casestudies/APPNOTE.TXT) ZIP फ़ाइलों की संरचना और मानकों का व्यापक विवरण देता है।<sup>[[4]](#references)</sup>

पारंपरिक पासवर्ड-सुरक्षित ZIP फ़ाइलों में आमतौर पर फ़ाइलनाम और फ़ाइल आकार दिखाई देते हैं, जबकि RAR और 7z में समर्थित हेडर-एन्क्रिप्शन मोड में ऐसा नहीं होता। ZipCrypto का ज्ञात-समतल-पाठ हमला **आंतरिक एन्क्रिप्शन कुंजियाँ** हासिल करता है, ज़रूरी नहीं कि मूल पासवर्ड भी मिले; ये कुंजियाँ उसी पासवर्ड से एन्क्रिप्ट की गई प्रविष्टियों को डिक्रिप्ट करने के लिए पर्याप्त हैं।<sup>[[13]](#references)</sup> इस हमले के लिए एन्क्रिप्शन से **पहले** स्ट्रीम के ज्ञात बाइट चाहिए: स्टोर किए गए सदस्य के लिए ये मूल फ़ाइल के बाइट होते हैं, लेकिन DEFLATE सदस्य के लिए ये संपीड़ित बाइट होते हैं, जिनके लिए संपीड़न के ठीक उसी आउटपुट को फिर से बनाना पड़ सकता है।<sup>[[13]](#references)[[14]](#references)</sup> व्यावहारिक प्रक्रिया के लिए [ज्ञात-समतल-पाठ ZIP हमला](../../../generic-hacking/brute-force.md#known-plaintext-zip-attack) देखें। क्रिप्टविश्लेषण की पृष्ठभूमि के लिए [शोधपत्र](https://math.ucr.edu/~mike/zipattacks.pdf) और [चरण-दर-चरण मार्गदर्शिका](https://www.hackthissite.org/articles/read/793) देखें।<sup>[[11]](#references)[[12]](#references)</sup> यह ZipCrypto हमला AES-एन्क्रिप्टेड ZIP प्रविष्टियों पर लागू नहीं होता।<sup>[[13]](#references)</sup>

---

## <span class="translation-source-anchor" id="anti-reversing-tricks-in-apks-using-manipulated-zip-headers"></span>हेरफेर किए गए ZIP हेडर का उपयोग करके APK में रिवर्सिंग-रोधी तरकीबें

आधुनिक Android मैलवेयर ड्रॉपर विकृत ZIP मेटाडेटा का उपयोग करके स्थिर विश्लेषण टूल (jadx/apktool/unzip) को विफल कर देते हैं, जबकि APK डिवाइस पर इंस्टॉल हो जाता है। सबसे आम तरकीबें हैं:<sup>[[2]](#references)</sup>

- ZIP General Purpose Bit Flag (GPBF) के बिट 0 को सेट करके नकली एन्क्रिप्शन
- पार्सर को भ्रमित करने के लिए बड़े/कस्टम Extra फ़ील्ड का दुरुपयोग
- असली फ़ाइलों को छिपाने के लिए फ़ाइल/डायरेक्टरी नामों में टकराव (जैसे, असली `classes.dex` के बगल में `classes.dex/` नाम की डायरेक्टरी)

### <span class="translation-source-anchor" id="1-fake-encryption-gpbf-bit-0-set-without-real-crypto"></span>1) असली क्रिप्टोग्राफ़ी के बिना नकली एन्क्रिप्शन (GPBF बिट 0 सेट)

Symptoms:
- `jadx-gui` इस तरह की त्रुटियों के साथ विफल होता है:
  
  ```
  java.util.zip.ZipException: invalid CEN header (encrypted entry)
  ```
- `unzip` मुख्य APK फ़ाइलों के लिए पासवर्ड माँगता है, जबकि मान्य APK में `classes*.dex`, `resources.arsc` या `AndroidManifest.xml` एन्क्रिप्टेड नहीं हो सकते:
  
  ```bash
  unzip sample.apk
  [sample.apk] classes3.dex password:
    skipping: classes3.dex                          incorrect password
    skipping: AndroidManifest.xml/res/vhpng-xhdpi/mxirm.png  incorrect password
    skipping: resources.arsc/res/domeo/eqmvo.xml            incorrect password
    skipping: classes2.dex                          incorrect password
  ```

zipdetails से पहचान:

```bash
zipdetails -v sample.apk | less
```

लोकल और सेंट्रल हेडर के General Purpose Bit Flag को देखें। मुख्य प्रविष्टियों में भी बिट 0 सेट (Encryption) होना एक स्पष्ट संकेत है:

```
Extract Zip Spec      2D '4.5'
General Purpose Flag  0A09
  [Bit 0]   1 'Encryption'
  [Bits 1-2] 1 'Maximum Compression'
  [Bit 3]   1 'Streamed'
  [Bit 11]  1 'Language Encoding'
```

अनुमान: अगर कोई APK डिवाइस पर इंस्टॉल और रन होता है, लेकिन टूल्स में उसकी मुख्य एंट्रियाँ "एन्क्रिप्टेड" दिखाई देती हैं, तो GPBF के साथ छेड़छाड़ की गई है।

दोनों Local File Headers (LFH) और Central Directory (CD) एंट्रियों में GPBF बिट 0 को साफ़ करके इसे ठीक करें। न्यूनतम बाइट-पैचर:

<details>
<summary>न्यूनतम GPBF बिट-क्लियर पैचर</summary>

```python
# gpbf_clear.py – clear encryption bit (bit 0) in ZIP local+central headers
import struct, sys

SIG_LFH = b"\x50\x4b\x03\x04"  # Local File Header
SIG_CDH = b"\x50\x4b\x01\x02"  # Central Directory Header

def patch_flags(buf: bytes, sig: bytes, flag_off: int):
    out = bytearray(buf)
    i = 0
    patched = 0
    while True:
        i = out.find(sig, i)
        if i == -1:
            break
        flags, = struct.unpack_from('<H', out, i + flag_off)
        if flags & 1:  # encryption bit set
            struct.pack_into('<H', out, i + flag_off, flags & 0xFFFE)
            patched += 1
        i += 4  # move past signature to continue search
    return bytes(out), patched

if __name__ == '__main__':
    inp, outp = sys.argv[1], sys.argv[2]
    data = open(inp, 'rb').read()
    data, p_lfh = patch_flags(data, SIG_LFH, 6)  # LFH flag at +6
    data, p_cdh = patch_flags(data, SIG_CDH, 8)  # CDH flag at +8
    open(outp, 'wb').write(data)
    print(f'Patched: LFH={p_lfh}, CDH={p_cdh}')
```

</details>

Usage:

```bash
python3 gpbf_clear.py obfuscated.apk normalized.apk
zipdetails -v normalized.apk | grep -A2 "General Purpose Flag"
```

केवल बिट 0 बदलना चाहिए: उदाहरण के लिए, `0A09` को `0A08` में बदलें, `0000` में नहीं। यह न्यूनतम पैचर कच्चे बाइट्स में हेडर सिग्नेचर खोजता है, इसलिए फ़ाइल डेटा के भीतर सिग्नेचर जैसे बाइट्स मिलने से गलत मिलान हो सकता है; एक कॉपी पर काम करें और आउटपुट का उपयोग करने से पहले परिणामी एंट्री सूची और हेडर की पुष्टि करें।<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="2-largecustom-extra-fields-to-break-parsers"></span>2) पार्सरों को बिगाड़ने वाले बड़े/कस्टम Extra फ़ील्ड

हमलावर डीकंपाइलरों को फँसाने के लिए हेडरों में बड़े आकार के Extra फ़ील्ड और असामान्य ID भर देते हैं। वास्तविक मामलों में आपको वहाँ एम्बेड किए गए कस्टम मार्कर (जैसे, `JADXBLOCK` जैसी स्ट्रिंग) दिख सकते हैं।

Inspection:

```bash
zipdetails -v sample.apk | sed -n '/Extra ID/,+4p' | head -n 50
```

देखे गए उदाहरण: अज्ञात ID जैसे `0xCAFE` ("Java Executable") या `0x414A` ("JA:") जिनमें बड़े पेलोड होते हैं।<sup>[[2]](#references)</sup>

DFIR अनुमानी नियम:
- जब मुख्य एंट्रियों (`classes*.dex`, `AndroidManifest.xml`, `resources.arsc`) में Extra फ़ील्ड असामान्य रूप से बड़े हों, तो अलर्ट करें।
- उन एंट्रियों में अज्ञात Extra ID को संदिग्ध मानें।

व्यावहारिक बचाव: आर्काइव को फिर से बनाने (जैसे, निकाली गई फ़ाइलों को दोबारा ZIP करने) से दुर्भावनापूर्ण Extra फ़ील्ड हट जाते हैं। अगर नकली एन्क्रिप्शन के कारण टूल फ़ाइलें निकालने से मना करें, तो पहले ऊपर बताए अनुसार GPBF बिट 0 साफ़ करें, फिर दोबारा पैकेज करें:

```bash
mkdir /tmp/apk
unzip -qq normalized.apk -d /tmp/apk
(cd /tmp/apk && zip -qr ../clean.apk .)
```

### <span class="translation-source-anchor" id="3-filedirectory-name-collisions-hiding-real-artifacts"></span>3) फ़ाइल/डायरेक्टरी नामों का टकराव (असली आर्टिफ़ैक्ट छिपाना)

किसी ZIP में फ़ाइल `X` और डायरेक्टरी `X/` दोनों हो सकते हैं। कुछ एक्सट्रैक्टर और डीकंपाइलर उलझ जाते हैं और डायरेक्टरी एंट्री से असली फ़ाइल को ढक या छिपा सकते हैं। ऐसा मुख्य APK नामों, जैसे `classes.dex`, से टकराने वाली एंट्रियों के साथ देखा गया है।

जाँच और सुरक्षित एक्सट्रैक्शन:

```bash
# List potential collisions (names that differ only by trailing slash)
zipinfo -1 sample.apk | awk '{n=$0; sub(/\/$/,"",n); print n}' | sort | uniq -d

# Extract while preserving the real files by renaming on conflict
unzip normalized.apk -d outdir
# When prompted:
# replace outdir/classes.dex? [y]es/[n]o/[A]ll/[N]one/[r]ename: r
# new name: unk_classes.dex
```

सुधार के बाद प्रोग्रामेटिक पहचान:

```python
from zipfile import ZipFile
from collections import defaultdict

with ZipFile('normalized.apk') as z:
    names = z.namelist()

collisions = defaultdict(list)
for n in names:
    base = n[:-1] if n.endswith('/') else n
    collisions[base].append(n)

for base, variants in collisions.items():
    if len(variants) > 1:
        print('COLLISION', base, '->', variants)
```

ब्लू-टीम पहचान के सुझाव:
- ऐसे APK को फ़्लैग करें जिनके लोकल हेडर में एन्क्रिप्शन चिह्नित हो (GPBF बिट 0 = 1), फिर भी वे इंस्टॉल/रन होते हों।
- मुख्य एंट्रियों में बड़े/अज्ञात Extra फ़ील्ड को फ़्लैग करें ( `JADXBLOCK` जैसे मार्कर खोजें)।
- पाथ-टकराव (`X` और `X/`) को खास तौर पर `AndroidManifest.xml`, `resources.arsc`, `classes*.dex` के लिए फ़्लैग करें।

---

## <span class="translation-source-anchor" id="other-malicious-zip-tricks-20242026"></span>अन्य दुर्भावनापूर्ण ZIP तरकीबें (2024–2026)

### <span class="translation-source-anchor" id="concatenated-central-directories-multi-eocd-evasion"></span>जोड़ी गई सेंट्रल डायरेक्टरी (मल्टी-EOCD से बच निकलना)

2024 के एक फ़िशिंग अभियान में, हमलावरों ने एक ही ब्लॉब भेजा, जो वास्तव में **आपस में जोड़ी गई दो ZIP फ़ाइलें** थीं। हर फ़ाइल का अपना End of Central Directory (EOCD) रिकॉर्ड और सेंट्रल डायरेक्टरी थी। अलग-अलग एक्सट्रैक्टर ने अलग-अलग डायरेक्टरी पार्स कीं (7-Zip ने पहली, जबकि WinRAR ने आखिरी पढ़ी), जिससे हमलावर ऐसे पेलोड छिपा सके जिन्हें केवल कुछ टूल दिखाते थे; जो स्कैनर केवल एक डायरेक्टरी की जाँच करते हैं, वे आर्काइव के दूसरे हिस्से को चूक सकते हैं।<sup>[[5]](#references)[[6]](#references)</sup>

**ट्रायेज कमांड**

```bash
# Count EOCD signatures
binwalk -R "PK\x05\x06" suspect.zip
# Show EOCD records and their central-directory offsets
zipdetails --scan -v suspect.zip | grep -ni -A2 "end central"
```

यदि एक से अधिक EOCD दिखाई दें या "पेलोड के बाद डेटा" की चेतावनियाँ मिलें, तो बूँद को विभाजित करके हर हिस्से की जाँच करें:

```bash
# Recover the second archive from its first local-file-header offset.
binwalk -R "PK\x03\x04" suspect.zip
# Adjust OFF to the second archive's local-header offset from that output.
OFF=123456
dd if=suspect.zip bs=1 skip="$OFF" of=tail.zip
7z l tail.zip   # list hidden content
```

### <span class="translation-source-anchor" id="quoted-overlap--overlapping-entry-bombs-non-recursive"></span>कोटेड-ओवरलैप / ओवरलैपिंग-एंट्री बम (नॉन-रिकर्सिव)

कोटेड-ओवरलैप ZIP बम एक छोटा **कर्नेल** (अत्यधिक संपीड़ित DEFLATE ब्लॉक) बनाते हैं और उसे ओवरलैपिंग एंट्रीज़ में फिर से इस्तेमाल करते हैं। फुल-ओवरलैप वैरिएंट कई सेंट्रल-डायरेक्टरी एंट्रीज़ को एक लोकल हेडर की ओर इंगित करते हैं, जबकि कोटेड-ओवरलैप वैरिएंट DEFLATE स्ट्रीम के भीतर लोकल हेडर उद्धृत करते हैं; प्रकाशित निर्माण बिना नेस्टेड आर्काइव के 28M:1 से अधिक अनुपात हासिल करता है।<sup>[[7]](#references)</sup>

**त्वरित पहचान (डुप्लिकेट LFH ऑफ़सेट)**

```python
# detect full-overlap variants by identical relative offsets
import struct, sys
buf=open(sys.argv[1],'rb').read()
off=0; seen=set()
while True:
    i = buf.find(b'PK\x01\x02', off)
    if i<0: break
    rel = struct.unpack_from('<I', buf, i+42)[0]
    if rel in seen:
        print('OVERLAP at offset', rel)
        break
    seen.add(rel); off = i+4
```

**हैंडलिंग**
- ड्राई-रन वॉक करें: `zipdetails -v file.zip | grep -n "Local Header Offset"` और संदर्भित लोकल-हेडर ऑफ़सेट तथा संपीड़ित-डेटा रेंज की तुलना करें; डुप्लिकेट ऑफ़सेट फुल-ओवरलैप वैरिएंट का संकेत देते हैं।<sup>[[7]](#references)[[8]](#references)</sup>
- एक्सट्रैक्शन से पहले पार्सर के ज़रिए स्वीकार्य कुल अनकंप्रेस्ड आकार और एंट्री की संख्या सीमित करें; `zipinfo -t file.zip` कुल मान बताता है, लेकिन सुरक्षा सीमा लागू नहीं करता।<sup>[[8]](#references)</sup>
- जब एक्सट्रैक्ट करना ज़रूरी हो, तो इसे CPU और डिस्क सीमाओं वाले cgroup/VM के भीतर करें (अनियंत्रित इन्फ्लेशन क्रैश से बचें)।<sup>[[8]](#references)</sup>

---

### <span class="translation-source-anchor" id="local-header-vs-central-directory-parser-confusion"></span>लोकल-हेडर बनाम सेंट्रल-डायरेक्टरी पार्सर की गड़बड़ी

हाल के डिफरेंशियल-पार्सर शोध से पता चला है कि आधुनिक टूलचेन में भी ZIP की अस्पष्टता का अब भी फ़ायदा उठाया जा सकता है। मुख्य विचार सरल है: कुछ सॉफ़्टवेयर **लोकल फ़ाइल हेडर (LFH)** पर भरोसा करते हैं, जबकि दूसरे **सेंट्रल डायरेक्टरी (CD)** पर; इसलिए एक आर्काइव अलग-अलग टूल को अलग फ़ाइलनाम, पाथ, टिप्पणियाँ, ऑफ़सेट या एंट्री सेट दिखा सकता है।<sup>[[9]](#references)</sup>

व्यावहारिक आक्रामक उपयोग:
- अपलोड फ़िल्टर, AV प्री-स्कैन या पैकेज वैलिडेटर को CD में एक सामान्य फ़ाइल दिखाएँ, जबकि एक्सट्रैक्टर किसी अलग LFH नाम/पाथ का पालन करे।
- डुप्लिकेट नामों, केवल एक संरचना में मौजूद एंट्रीज़, या अस्पष्ट Unicode पाथ मेटाडेटा (उदाहरण के लिए, Info-ZIP Unicode Path Extra Field `0x7075`) का दुरुपयोग करें, ताकि अलग-अलग पार्सर अलग-अलग ट्री बनाएँ।
- इसे पाथ ट्रैवर्सल के साथ मिलाकर, एक्सट्रैक्शन के दौरान "हानिरहित" दिखने वाले आर्काइव को फ़ाइल लिखने के साधन में बदलें। एक्सट्रैक्शन वाले पहलू के लिए, [आर्काइव एक्सट्रैक्शन पाथ ट्रैवर्सल](../../../generic-hacking/archive-extraction-path-traversal.md) देखें।

DFIR ट्रायेज:

```python
# compare Central Directory names against the referenced Local File Header names
import struct, sys
b = open(sys.argv[1], 'rb').read()
lfh = {}
i = 0
while (i := b.find(b'PK\x03\x04', i)) != -1:
    n, e = struct.unpack_from('<HH', b, i + 26)
    lfh[i] = b[i + 30:i + 30 + n].decode('utf-8', 'replace')
    i += 4
i = 0
while (i := b.find(b'PK\x01\x02', i)) != -1:
    n = struct.unpack_from('<H', b, i + 28)[0]
    off = struct.unpack_from('<I', b, i + 42)[0]
    cd = b[i + 46:i + 46 + n].decode('utf-8', 'replace')
    if off in lfh and cd != lfh[off]:
        print(f'NAME_MISMATCH off={off} cd={cd!r} lfh={lfh[off]!r}')
    i += 4
```

इसके साथ पूरक रूप से इस्तेमाल करें:

```bash
zipdetails -v suspect.zip | less
zipinfo -v suspect.zip | grep -E "file name|offset|comment"
```

Heuristics:
- सुरक्षा-संवेदनशील इनजेशन के लिए, ऐसे आर्काइव अस्वीकार करें या अलग रखें जिनके LFH/CD नाम मेल न खाते हों, फ़ाइलनाम डुप्लिकेट हों, एक से अधिक EOCD रिकॉर्ड हों, या अंतिम EOCD के बाद अतिरिक्त बाइट्स हों।<sup>[[9]](#references)[[10]](#references)</sup>
- यदि अलग-अलग टूल एक्सट्रैक्ट किए गए ट्री पर असहमत हों, तो असामान्य Unicode-पाथ एक्स्ट्रा फ़ील्ड या असंगत टिप्पणियों वाले ZIP को संदिग्ध मानें।<sup>[[4]](#references)[[9]](#references)</sup>
- यदि मूल बाइट्स को सुरक्षित रखने से अधिक महत्वपूर्ण विश्लेषण हो, तो सैंडबॉक्स में एक्सट्रैक्शन के बाद सख्त पार्सर से आर्काइव को दोबारा पैकेज करें और परिणामी फ़ाइल सूची की तुलना मूल मेटाडेटा से करें।

यह पैकेज इकोसिस्टम से आगे भी मायने रखता है: इसी अस्पष्टता वर्ग के ज़रिए मेल गेटवे, स्टैटिक स्कैनर और कस्टम इनजेशन पाइपलाइन से पेलोड छिपाए जा सकते हैं, जो आर्काइव को कोई दूसरा एक्सट्रैक्टर संभालने से पहले ZIP की सामग्री पर "नज़र डालते" हैं।<sup>[[9]](#references)</sup>

---





## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [CTF फोरेंसिक्स फील्ड गाइड (माइक का ब्लॉग, CTF श्रेणी)](https://michael-myers.github.io/blog/categories/ctf/)
- [2] [GodFather – भाग 1 – एक बहु-चरणीय ड्रॉपर (APK ZIP एंटी-रिवर्सिंग)](https://shindan.io/blog/godfather-part-1-a-multistage-dropper)
- [3] [zipdetails (IO::Compress स्क्रिप्ट)](https://metacpan.org/dist/IO-Compress/view/bin/zipdetails)
- [4] [ZIP फ़ाइल फ़ॉर्मेट विनिर्देश (PKWARE APPNOTE.TXT)](https://pkware.cachefly.net/webdocs/casestudies/APPNOTE.TXT)
- [5] [मैलवेयर को बिना पता चले छिपाने के लिए इस्तेमाल की गई ZIP आर्काइव की लचीली संरचना (Perception Point)](https://perception-point.io/news/flexible-structure-of-zip-archives-exploited-to-hide-malware-undetected/)
- [6] [हैकर्स ने नए ZIP फ़ाइल हमले में मैलवेयर छिपाया — संयोजित ZIP केंद्रीय निर्देशिकाएँ](https://www.tomshardware.com/tech-industry/cyber-security/hackers-bury-malware-in-new-zip-file-attack-combining-multiple-zips-into-one-bypasses-antivirus-protections)
- [7] [एक बेहतर ZIP बम (डेविड फ़िफ़ील्ड, USENIX WOOT 2019)](https://www.usenix.org/system/files/woot19-paper_fifield_0.pdf)
- [8] [ZIP बमों को समझना: ओवरलैपिंग/कोटेड-ओवरलैप कर्नेल निर्माण](https://ubos.tech/news/understanding-zip-bombs-construction-risks-and-mitigation-2/)
- [9] [मेरा ZIP आपका ZIP नहीं है: ZIP पार्सरों के बीच अर्थगत अंतर की पहचान और उनका दोहन (USENIX Security 2025)](https://www.usenix.org/conference/usenixsecurity25/presentation/you)
- [10] [Python पैकेज इंस्टॉलर पर ZIP पार्सर भ्रम हमलों को रोकना](https://blog.pypi.org/posts/2025-08-07-wheel-archive-confusion-attacks/)
- [11] [कम ज्ञात-सादा-पाठ के साथ ZIP हमले (माइकल स्टे, AccessData Corporation)](https://math.ucr.edu/~mike/zipattacks.pdf)
- [12] [Hack This Site: यथार्थवादी वेब मिशन, स्तर 15 (ज्ञात-सादा-पाठ ZIP हमला)](https://www.hackthissite.org/articles/read/793)
- [13] [bkcrack का उपयोग](https://github.com/kimci86/bkcrack/blob/master/readme.md)
- [14] [bkcrack ज्ञात-सादा-पाठ ट्यूटोरियल](https://github.com/kimci86/bkcrack/blob/master/example/tutorial.md)
- [15] [fcrackzip रिपॉज़िटरी](https://github.com/hyc/fcrackzip)
{{#include ../../../banners/hacktricks-training.md}}
