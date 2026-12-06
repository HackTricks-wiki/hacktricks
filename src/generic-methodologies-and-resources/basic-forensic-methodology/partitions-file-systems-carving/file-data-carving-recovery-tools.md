# <span class="translation-source-anchor" id="filedata-carving--recovery-tools"></span>फ़ाइल/डेटा कार्विंग और रिकवरी टूल

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="carving--recovery-tools"></span>कार्विंग और रिकवरी टूल

हमेशा मूल डिवाइस के बजाय **सत्यापित कॉपी** पर कार्विंग करें। केवल-पठन अधिग्रहण और हैशिंग वर्कफ़्लो के लिए [इमेज अधिग्रहण और माउंट](../image-acquisition-and-mount.md) देखें।

[https://github.com/Claudio-C/awesome-datarecovery](https://github.com/Claudio-C/awesome-datarecovery) में और टूल

### Autopsy

फ़ॉरेंसिक्स में इमेज से फ़ाइलें निकालने के लिए सबसे आम टूल [**Autopsy**](https://www.autopsy.com/download/) है। इसे डाउनलोड करें, इंस्टॉल करें और फ़ाइल को ingest करने दें ताकि "छिपी हुई" फ़ाइलें खोजी जा सकें। ध्यान दें कि Autopsy को डिस्क इमेज और अन्य प्रकार की इमेज के लिए बनाया गया है, साधारण फ़ाइलों के लिए नहीं।

### Binwalk <a href="#binwalk" id="binwalk"></a>

**Binwalk** बाइनरी फ़ाइलों का विश्लेषण करके उनमें एम्बेड की गई सामग्री खोजने का एक टूल है। **Binwalk v3** Rust में दोबारा लिखा गया संस्करण है, जिसमें स्वचालित निष्कर्षण (`-e`), ज्ञात और अज्ञात ऑब्जेक्ट की रॉ कार्विंग (`-c`), रिकर्सिव/Matryoshka स्कैनिंग (`-M`) और कॉन्फ़िगर करने योग्य वर्कर थ्रेड शामिल हैं। जब सभी बाहरी एक्सट्रैक्टर की आवश्यकता हो, तो प्रोजेक्ट अपने Docker बिल्ड की अनुशंसा करता है; `cargo install binwalk` Rust CLI इंस्टॉल करता है, लेकिन उन बाहरी निर्भरताओं को नहीं।<sup>[[11]](#references)</sup>

**उपयोगी v3 कमांड**:

```bash
cargo install binwalk                 # CLI only; install extractors separately
binwalk firmware.bin                  # Identify embedded content
binwalk -e firmware.bin               # Extract recognised objects
binwalk -c -d carved firmware.bin     # Carve known and unknown objects
binwalk -Me -d extracted firmware.bin # Extract and recursively scan results
binwalk -e -l results.json firmware.bin
```

पुराना v2 `--dd='.*'` तरीका v3 में `-c` के समकक्ष **नहीं** है; पुराने CTF/राइट-अप कमांड का पालन करते समय पहले `binwalk --version` जाँचें।<sup>[[11]](#references)</sup>

⚠️  **सुरक्षा नोट** – **2.1.2b से 2.3.3** तक के संस्करण **Path Traversal** भेद्यता (CVE-2022-4510) से प्रभावित हैं; एडवाइज़री में पैच किया गया कोई pip संस्करण सूचीबद्ध नहीं है। प्रभावित रिलीज़ से अविश्वसनीय नमूनों को निकालने से बचें, या टूल को कंटेनर/गैर-विशेषाधिकार प्राप्त UID के साथ अलग-थलग रखें।<sup>[[4]](#references)</sup>

### Foremost

छिपी हुई फ़ाइलें खोजने का एक और आम टूल **foremost** है। foremost की कॉन्फ़िगरेशन फ़ाइल `/etc/foremost.conf` में मिलेगी। यदि आप केवल कुछ विशेष फ़ाइलें खोजना चाहते हैं, तो उनके आगे से टिप्पणी हटाएँ। यदि आप किसी भी पंक्ति से टिप्पणी नहीं हटाते हैं, तो foremost अपने डिफ़ॉल्ट कॉन्फ़िगर किए गए फ़ाइल प्रकारों को खोजेगा।

```bash
sudo apt-get install foremost
foremost -v -i file.img -o output
# Discovered files will appear inside the folder "output"
```

### **Scalpel**

**Scalpel** एक और टूल है, जिसका इस्तेमाल **किसी फ़ाइल में एम्बेड की गई फ़ाइलें** खोजने और निकालने के लिए किया जा सकता है। इस मामले में, जिन फ़ाइल प्रकारों को आप निकालना चाहते हैं, उन्हें कॉन्फ़िगरेशन फ़ाइल (_/etc/scalpel/scalpel.conf_) में से uncomment करना होगा।

```bash
sudo apt-get install scalpel
scalpel file.img -o output
```

### <span class="translation-source-anchor" id="scalpel3-fragmented-carving"></span>Scalpel3 से खंडित डेटा की कार्विंग

जब मेटाडेटा-प्रथम रिकवरी और कंटिग्युअस कार्वर विभाजित फ़ाइलों को अधूरा छोड़ देते हैं, तो **Scalpel3** फ़ाइल/ब्लॉक वैलिडेटर का उपयोग करके समर्थित फ़ॉर्मैट को फिर से जोड़ सकता है। यह ऊपर दिए गए पुराने `scalpel` कमांड से अलग कोडबेस है। पहले कार्विंग के लिए इस्तेमाल किए गए **उसी ब्लॉक आकार** से इसका आवश्यक blockmap बनाएँ; ज्ञात होने पर `fsstat` से फ़ाइलसिस्टम क्लस्टर आकार लें, या पार्टिशन इमेज स्कैन करने से पहले उचित ठहराए जा सकने वाले मान का निर्धारण करें। केवल सत्यापित कॉपी पर चलाएँ और आउटपुट किसी अलग वॉल्यूम पर रखें।<sup>[[13]](#references)[[14]](#references)[[15]](#references)</sup>

```bash
git clone https://github.com/nolaforensix/scalpel3-release.git
cd scalpel3-release && ./init_scalpel3.sh && cd src
./crblockmap -q 4096 /evidence/partition.img /analysis/partition.blockmap
./scalpel3 -Y cpu -q 4096 -w -b -o /analysis/scalpel3 \
  /evidence/partition.img /analysis/partition.blockmap
```

`4096` की जगह चुना हुआ ब्लॉक आकार डालें। `-w` वैलिडेट किए गए उम्मीदवारों के साथ-साथ **PROMISING** उम्मीदवारों को भी रखता है, और `-b` blockvectors लिखता है, जिससे पुनर्निर्मित लेआउट की जाँच में मदद मिलती है। PROMISING में मौजूद फ़ाइल, या परिचित एक्सटेंशन वाली फ़ाइल, पूरी रिकवरी का प्रमाण नहीं है; इस्तेमाल से पहले सामग्री को वैलिडेट करें।<sup>[[13]](#references)[[14]](#references)</sup> डेटा कार्व करने से पहले हटाए गए पार्टिशन या खाली जगहों का पता लगाने के लिए, हटाए गए पार्टिशन या कार्विंग से पहले के खाली हिस्से खोजने के लिए, [सूचीबद्ध पार्टिशन के बाहर डेटा खोजना](./#finding-data-outside-listed-partitions) देखें।

### Bulk Extractor 2.x   

यह टूल Kali के साथ आता है, लेकिन आप इसे यहाँ पा सकते हैं: <https://github.com/simsong/bulk_extractor>

Bulk Extractor किसी साक्ष्य इमेज को स्कैन कर **pcap अंश**, **नेटवर्क कलाकृतियाँ (URLs, डोमेन, IP, MAC, ईमेल)** और कई अन्य ऑब्जेक्ट **एक साथ कई स्कैनर का उपयोग करके** निकाल सकता है।

v2.1.1 रिलीज़ में Autotools बिल्ड और सभी सन्निहित JPEG निकालने के लिए `-S jpeg_carve_mode=2` सेटिंग का दस्तावेज़ है।<sup>[[2]](#references)</sup>

```bash
# Build from source – v2.1.1 (April 2024) requires C++17
git clone --branch v2.1.1 --recurse-submodules https://github.com/simsong/bulk_extractor.git
cd bulk_extractor
./bootstrap.sh
./configure
make -j"$(nproc)"
sudo make install

# Scan an image and carve contiguous JPEGs
bulk_extractor -o out_folder -S jpeg_carve_mode=2 /evidence/disk.img
```

साथ में दिया गया `bulk_diff.py` दो bulk_extractor रन की तुलना करता है, जबकि `bulk_extractor_reader.py` रिपोर्ट और फ़ीचर फ़ाइलें पढ़ता है।<sup>[[3]](#references)</sup>

### PhotoRec

आप इसे यहाँ पा सकते हैं <https://www.cgsecurity.org/wiki/TestDisk_Download>

इसके GUI और CLI, दोनों संस्करण उपलब्ध हैं। आप वे **फ़ाइल प्रकार** चुन सकते हैं जिन्हें PhotoRec से खोजना चाहते हैं।

![हर स्कैनर चलाएँ, JPEG को आक्रामक रूप से निकालें और bodyfile बनाएँ - PhotoRec: इसके GUI और CLI, दोनों संस्करण उपलब्ध हैं। आप वे फ़ाइल प्रकार चुन सकते हैं जिन्हें PhotoRec से खोजना चाहते हैं](<../../../images/image (242).png>)

### <span class="translation-source-anchor" id="the-sleuth-kit-tsk_recover-metadata-first"></span>The Sleuth Kit `tsk_recover` (पहले मेटाडेटा)

कच्चे सिग्नेचर से फ़ाइलें निकालने से पहले, जब वॉल्यूम मेटाडेटा अभी पार्स किया जा सकता हो, तो फ़ाइल सिस्टम-जागरूक रिकवरी आज़माएँ। `tsk_recover` डिफ़ॉल्ट रूप से केवल अनअलोकेटेड फ़ाइलें निर्यात करता है; `-a` से अलोकेटेड फ़ाइलें चुनी जाती हैं और `-e` से दोनों निर्यात होती हैं। पूरी डिस्क की इमेज के लिए, `mmls` से मिले पार्टीशन का **स्टार्ट सेक्टर** `-o` को दें (इसे बाइट में न बदलें)। यदि इनपुट पहले से ही पार्टीशन इमेज है, तो `-o` छोड़ दें।<sup>[[12]](#references)</sup>

```bash
sudo apt install sleuthkit
mmls disk.img                         # Note the partition start sector, e.g. 2048
mkdir recovered-deleted recovered-all
tsk_recover -o 2048 disk.img recovered-deleted/
tsk_recover -e -o 2048 disk.img recovered-all/
```

यह चरण फ़ाइल सिस्टम से प्राप्त नाम और पाथ सुरक्षित रख सकता है, जिन्हें हेडर/फ़ूटर से फ़ाइल निकालने के तरीके सुरक्षित नहीं रख सकते; जिन प्रविष्टियों का मेटाडेटा अनुपलब्ध या अनुपयोगी हो, उनके लिए बाद में Foremost, Scalpel या PhotoRec चलाएँ।<sup>[[12]](#references)</sup>

### <span class="translation-source-anchor" id="ddrescue--ddrescueview-imaging-failing-drives"></span>ddrescue + ddrescueview (खराब होती ड्राइव की इमेजिंग)

जब कोई भौतिक ड्राइव अस्थिर हो, तो सर्वोत्तम तरीका है कि पहले उसकी **इमेज बनाएँ** और फ़ाइल निकालने वाले टूल केवल इमेज पर चलाएँ। `ddrescue` (GNU प्रोजेक्ट) का मुख्य उद्देश्य अपठनीय सेक्टरों का लॉग रखते हुए खराब डिस्क की विश्वसनीय रूप से कॉपी बनाना है।

```bash
sudo apt install gddrescue ddrescueview   # On Debian-based systems
# First pass – try to get as much data as possible without retries
sudo ddrescue -f -n /dev/sdX suspect.img suspect.log
# Second pass – aggressive, 3 retries on the remaining bad areas
sudo ddrescue -d -r3 /dev/sdX suspect.img suspect.log

# Visualise the status map (green=good, red=bad)
 ddrescueview suspect.log
```

**`--cluster-size`** विकल्प नियंत्रित करता है कि एक बार में कितने सेक्टर कॉपी किए जाएँ; धीमी ड्राइव के लिए छोटे मान मददगार हो सकते हैं।<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="extundelete--ext4magic-ext-34-undelete"></span>Extundelete / Ext4magic (EXT 3/4 से हटाई गई फ़ाइलें वापस पाना)

यदि स्रोत फ़ाइल सिस्टम Linux EXT-आधारित है, तो आप **पूरी फ़ाइल निकालने की प्रक्रिया के बिना** हाल ही में हटाई गई फ़ाइलें वापस पा सकते हैं; ये जर्नल-आधारित टूल अनमाउंट किए गए फ़ाइल सिस्टम या केवल-पढ़ने योग्य इमेज पर काम करते हैं।<sup>[[8]](#references)[[9]](#references)</sup>

```bash
# Attempt journal-based undelete (metadata must still be present)
extundelete disk.img --restore-all

# Multi-stage recovery from an ext4 image
ext4magic disk.img -M -d ./recovered
```

> **अनुकूलता संबंधी टिप्पणी** – ext4magic का विकास बंद हो चुका है; इसके प्रोजेक्ट पेज पर चेतावनी दी गई है कि मौजूदा फ़ाइल सिस्टम अब इसके साथ अनुकूल नहीं हैं।<sup>[[10]](#references)</sup>

> 🛈 यदि फ़ाइल सिस्टम को हटाने के बाद माउंट किया गया था, तो डेटा ब्लॉक शायद पहले ही दोबारा इस्तेमाल हो चुके हों – ऐसी स्थिति में सही तरीके से फ़ाइल निकालना (Foremost/Scalpel) अब भी ज़रूरी है।

### binvis

[कोड](https://code.google.com/archive/p/binvis/) और [वेब पेज टूल](https://binvis.io/#/) देखें।

#### <span class="translation-source-anchor" id="features-of-binvis"></span>BinVis की सुविधाएँ

- दृश्य और सक्रिय **संरचना दर्शक**
- अलग-अलग केंद्र-बिंदुओं के लिए कई प्लॉट
- नमूने के हिस्सों पर ध्यान केंद्रित करना
- PE या ELF एक्ज़िक्यूटेबल में, उदाहरण के लिए, **स्ट्रिंग्स और संसाधन देखना**
- फ़ाइलों पर क्रिप्टविश्लेषण के लिए **पैटर्न** प्राप्त करना
- पैकर या एन्कोडर एल्गोरिदम का **पता लगाना**
- पैटर्न के ज़रिए स्टेगनोग्राफ़ी की **पहचान करना**
- **दृश्य** बाइनरी-अंतर विश्लेषण

ब्लैक-बॉक्सिंग परिदृश्य में किसी अज्ञात लक्ष्य से परिचित होने के लिए BinVis एक बेहतरीन **शुरुआती बिंदु** है।

संदिग्ध फ़ाइल पुनर्प्राप्त करने के बाद, एम्बेड की गई फ़ाइलों या अंत में जोड़े गए बाइट्स को सामग्री-स्तर पर छिपाने से अलग पहचानने के लिए [स्टेगनोग्राफ़ी ट्रायाज वर्कफ़्लो](../../../stego/workflow/README.md#quick-triage-checklist) का पालन करें।

## <span class="translation-source-anchor" id="specific-data-carving-tools"></span>विशिष्ट डेटा कार्विंग टूल

### FindAES

उनकी की शेड्यूल खोजकर AES कुंजियों को ढूँढ़ता है। यह 128, 192 और 256 बिट की कुंजियाँ ढूँढ़ सकता है, जैसे TrueCrypt और BitLocker में इस्तेमाल होने वाली कुंजियाँ।

[यहाँ](https://sourceforge.net/projects/findaes/) से डाउनलोड करें।

### <span class="translation-source-anchor" id="yara-x-triaging-carved-artefacts"></span>YARA-X (कार्व की गई कलाकृतियों का ट्रायाज)

[YARA-X](https://github.com/VirusTotal/yara-x) YARA का Rust में लिखा गया नया संस्करण है, जिसे 2024 में पेश किया गया था; VirusTotal के अनुसार, कुछ रेगुलर-एक्सप्रेशन और जटिल लूप वाले नियम काफ़ी तेज़ी से चल सकते हैं।<sup>[[5]](#references)</sup> इसका CLI `yr` नाम से है, और `scan` कमांड रिकर्सिव स्कैन, थ्रेड की संख्या और मेटाडेटा आउटपुट का समर्थन करता है।<sup>[[6]](#references)</sup>

```bash
# Scan every carved object produced by bulk_extractor
yr scan --recursive --threads 8 --print-meta rules/index.yar out_folder/
```

## <span class="translation-source-anchor" id="complementary-tools"></span>पूरक टूल

टर्मिनल से छवियाँ देखने के लिए [**viu** ](https://github.com/atanunq/viu)का इस्तेमाल किया जा सकता है।  \
PDF को टेक्स्ट में बदलकर पढ़ने के लिए Linux कमांड-लाइन टूल **pdftotext** का इस्तेमाल किया जा सकता है।







## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [Autopsy 4.21 के रिलीज़ नोट्स](https://github.com/sleuthkit/autopsy/releases/tag/autopsy-4.21.0)
- [2] [bulk_extractor v2.1.1 की README](https://github.com/simsong/bulk_extractor/blob/v2.1.1/README.md)
- [3] [bulk_extractor Python टूल की README](https://raw.githubusercontent.com/simsong/bulk_extractor/v2.1.1/python/README.txt)
- [4] [binwalk में पाथ ट्रैवर्सल (CVE-2022-4510) - GitHub Advisory Database](https://github.com/advisories/GHSA-3cm8-v4mc-gppg)
- [5] [YARA खत्म, YARA-X अमर रहे - VirusTotal ब्लॉग](https://blog.virustotal.com/2024/05/yara-is-dead-long-live-yara-x.html)
- [6] [YARA-X CLI कमांड](https://virustotal.github.io/yara-x/docs/cli/commands/)
- [7] [GNU ddrescue मैनुअल](https://www.gnu.org/software/ddrescue/manual/ddrescue_manual.html)
- [8] [extundelete](https://extundelete.sourceforge.net/)
- [9] [ext4magic मैनुअल](https://ext4magic.sourceforge.net/manpage_en.html)
- [10] [ext4magic प्रोजेक्ट की स्थिति](https://sourceforge.net/projects/ext4magic/)
- [11] [Binwalk v3 README](https://github.com/ReFirmLabs/binwalk/blob/master/README.md)
- [12] [The Sleuth Kit: tsk_recover मैनुअल](https://sleuthkit.org/sleuthkit/man/tsk_recover.html)
- [13] [Scalpel3 README](https://github.com/nolaforensix/scalpel3-release/blob/main/README.md)
- [14] [Scalpel3 मैनुअल](https://github.com/nolaforensix/scalpel3-release/blob/main/man/scalpel3.1)
- [15] [Scalpel3 परीक्षण कार्यप्रवाह](https://github.com/nolaforensix/scalpel3-release/blob/main/src/TESTS/cmdline.test)
{{#include ../../../banners/hacktricks-training.md}}
