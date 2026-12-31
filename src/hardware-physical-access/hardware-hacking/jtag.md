# <span class="translation-source-anchor" id="jtag-and-swd"></span>JTAG और SWD

{{#include ../../banners/hacktricks-training.md}}


## <span class="translation-source-anchor" id="jtag-and-boundary-scan"></span>JTAG और बाउंड्री स्कैन

JTAG (IEEE 1149.1) किसी डिवाइस के I/O पिनों के चारों ओर लगाए गए सेल के माध्यम से बाउंड्री-स्कैन परीक्षण का समर्थन करता है। कई प्रोसेसर उसी Test Access Port (TAP) के माध्यम से विक्रेता-विशिष्ट डिबग फ़ंक्शन भी उपलब्ध कराते हैं; बाउंड्री स्कैन और CPU डिबगिंग, JTAG के संबंधित उपयोग हैं, समानार्थी नहीं।<sup>[[7]](#references)</sup>

JTAG मानक **बाउंड्री स्कैन करने के लिए विशिष्ट कमांड** परिभाषित करता है, जिनमें ये शामिल हैं:

- **BYPASS** एक-बिट बायपास रजिस्टर चुनता है, ताकि स्कैन चेन में मौजूद अन्य डिवाइसों तक न्यूनतम अतिरिक्त लागत के साथ पहुँचा जा सके।
- **SAMPLE/PRELOAD** सामान्य परिचालन के दौरान पिन मानों को कैप्चर करता है और किसी अन्य निर्देश से पहले बाउंड्री-स्कैन रजिस्टर में मान प्रीलोड कर सकता है।
- **EXTEST** पिन की स्थितियाँ सेट और पढ़ता है।

यह अन्य कमांडों का भी समर्थन कर सकता है, जैसे:

- डिवाइस की पहचान के लिए **IDCODE**
- डिवाइस के आंतरिक परीक्षण के लिए **INTEST**

JTAGulator जैसे टूल का इस्तेमाल करते समय आपको ये निर्देश मिल सकते हैं।

### <span class="translation-source-anchor" id="the-test-access-port"></span>Test Access Port

**Test Access Port (TAP)** , किसी घटक के JTAG परीक्षण लॉजिक तक पहुँच प्रदान करता है। चार सिग्नल आवश्यक हैं और `TRST` वैकल्पिक है:<sup>[[7]](#references)</sup>

- टेस्ट क्लॉक इनपुट (**TCK**) TCK वह **क्लॉक** है जो तय करती है कि TAP कंट्रोलर कितनी बार कोई एकल कार्रवाई करेगा (दूसरे शब्दों में, स्टेट मशीन में अगली स्थिति पर जाएगा)।
- टेस्ट मोड सिलेक्ट (**TMS**) इनपुट TMS, **परिमित अवस्था मशीन** को नियंत्रित करता है। क्लॉक के हर चक्र पर, डिवाइस का JTAG TAP कंट्रोलर TMS पिन पर वोल्टेज की जाँच करता है। यदि वोल्टेज एक निश्चित सीमा से कम है, तो सिग्नल को निम्न माना जाता है और 0 के रूप में समझा जाता है; जबकि यदि वोल्टेज एक निश्चित सीमा से अधिक है, तो सिग्नल को उच्च माना जाता है और 1 के रूप में समझा जाता है।
- टेस्ट डेटा इनपुट (**TDI**) चुने गए TAP रजिस्टर में सीरियल निर्देश या परीक्षण डेटा शिफ़्ट करता है। IEEE 1149.1, TAP के डेटा स्थानांतरण का व्यवहार परिभाषित करता है, जबकि विक्रेता वैकल्पिक निर्देश और डिबग रजिस्टर परिभाषित करते हैं।
- टेस्ट डेटा आउटपुट (**TDO**) TDO वह पिन है जो **चिप से डेटा बाहर भेजता है**।
- टेस्ट रीसेट (**TRST**) इनपुट वैकल्पिक TRST, परिमित अवस्था मशीन को **एक ज्ञात, सही स्थिति में** रीसेट करता है। इसके बजाय, यदि TMS को लगातार पाँच क्लॉक चक्रों तक 1 पर रखा जाए, तो यह रीसेट शुरू कर देता है—ठीक वैसे ही जैसे TRST पिन करता है; इसी कारण TRST वैकल्पिक है।

कभी-कभी आपको PCB पर उन पिनों के निशान मिल जाएँगे। दूसरी स्थितियों में आपको **उन्हें ढूँढ़ना** पड़ सकता है।

## <span class="translation-source-anchor" id="serial-wire-debug-swd"></span>सीरियल वायर डिबग (SWD)

SWD, Arm का दो-पिन वाला पैकेट-आधारित डिबग इंटरफ़ेस है।<sup>[[10]](#references)</sup>

यह इंटरफ़ेस डेटा के लिए द्विदिश **SWDIO** और क्लॉक के लिए **SWCLK** का उपयोग करता है। कई डिवाइस **सीरियल वायर/JTAG डिबग पोर्ट (SWJ-DP)** लागू करते हैं, जो साझा पिनों पर SWD और JTAG के बीच चयन की अनुमति देता है।<sup>[[10]](#references)</sup>

## <span class="translation-source-anchor" id="safer-pin-hunting-and-hardware-setup"></span>अधिक सुरक्षित पिन खोज और हार्डवेयर सेटअप

- मल्टीमीटर से पहले Vtref और GND की पहचान करें। कई अडैप्टरों को I/O वोल्टेज सेट करने के लिए Vtref की ज़रूरत होती है।
- लेवल शिफ्टिंग: पुश-पुल सिग्नल के लिए बनाए गए द्विदिश लेवल शिफ्टर को प्राथमिकता दें (JTAG लाइनें ओपन-ड्रेन नहीं होतीं)। JTAG के लिए ऑटो-डायरेक्शन I2C शिफ्टर से बचें।
- उपयोगी अडैप्टर: FT2232H/FT232H बोर्ड (जैसे, Tigard), CMSIS‑DAP, J‑Link, ST‑LINK (वेंडर-विशिष्ट), ESP‑USB‑JTAG (ESP32‑Sx पर)। कम-से-कम TCK, TMS, TDI, TDO, GND और Vtref कनेक्ट करें; वैकल्पिक रूप से TRST और SRST भी कनेक्ट करें।

अज्ञात हेडर के लिए, लक्ष्य डिवाइस को **बिजली दिए बिना** किसी ज्ञात ग्राउंड प्लेन से कंटिन्यूटी जाँचकर GND की पहचान करें। वोल्टेज मोड पर स्विच करके उसे बिजली देने के बाद, हर हाई पिन को Vtref न मानें: हाई डिजिटल इनपुट मीटर पर एक जैसे दिख सकते हैं। संभावित रेलों को पास के डिकपलिंग कैपेसिटर तक ट्रेस करें और ऑसिलोस्कोप पर उनके पावर-अप/पावर-डाउन वेवफ़ॉर्म की तुलना करें। कैपेसिटर जैसी धीमी वृद्धि या गिरावट सप्लाई/रेफ़रेंस नेट का संकेत है, लेकिन लेवल-शिफ्टेड प्रोब कनेक्ट करने से पहले वोल्टेज और वायरिंग की पुष्टि करें। PiFex पर, बाहरी कम-वोल्टेज लक्ष्य रेफ़रेंस को इसकी डिफ़ॉल्ट 3.3 V सेटिंग के बजाय `VCCA_IN` के ज़रिए चुना जा सकता है।<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="identifying-jtag-pins"></span>JTAG पिनों की पहचान

JTAG पोर्ट का पता लगाने का तेज़ और इसी काम के लिए बना—लेकिन अपेक्षाकृत महँगा—विकल्प **JTAGulator** है, जो UART पिनआउट की भी पहचान कर सकता है।<sup>[[8]](#references)</sup>

इसमें **24 चैनल** हैं, जिन्हें बोर्ड के टेस्ट पॉइंट से जोड़ा जा सकता है। यह **IDCODE** और **BYPASS** स्कैन का उपयोग करके पिनों के संभावित संयोजन जाँचता है और पहचाने गए JTAG सिग्नलों के अनुरूप चैनल बताता है।

JTAG पिनआउट की पहचान करने का एक सस्ता, लेकिन बहुत धीमा तरीका Arduino-संगत माइक्रोकंट्रोलर पर लोड किए गए [**JTAGenum**](https://github.com/cyphunk/JTAGenum/) का उपयोग करना है।

**JTAGenum** के साथ, पहले उन प्रोबिंग माइक्रोकंट्रोलर पिनों को तय करें जिनका उपयोग एन्यूमरेशन के लिए होगा। उसका पिनआउट देखें, फिर उन पिनों को लक्ष्य बोर्ड के संभावित टेस्ट पॉइंट से जोड़ें।<sup>[[9]](#references)</sup>

JTAG पिनों की पहचान करने का **तीसरा तरीका** किसी ज्ञात फ़ुटप्रिंट के लिए **PCB का निरीक्षण** करना है। कुछ बोर्डों पर **Tag-Connect** फ़ुटप्रिंट होता है, हालाँकि Tag-Connect एक कनेक्टर सिस्टम है जिसमें JTAG, SWD, UART या कोई अन्य इंटरफ़ेस हो सकता है—सिर्फ़ इससे यह साबित नहीं होता कि पिन JTAG के हैं। इसके बाद, कंपोनेंट की डेटाशीट और कंटिन्यूटी माप से वास्तविक सिग्नलों की पहचान की जा सकती है।<sup>[[11]](#references)</sup>

### JTAGenum

**JTAGenum** एक ऐसा टूल है जिसे Arduino-संगत MCU पर या प्रयोग के तौर पर Raspberry Pi पर लोड करके अज्ञात JTAG पिनआउट को ब्रूट-फ़ोर्स किया जा सकता है और इंस्ट्रक्शन रजिस्टरों की गणना की जा सकती है।<sup>[[3]](#references)</sup>

- Arduino: डिजिटल पिन D2–D11 को अधिकतम 10 संदिग्ध JTAG पैड/टेस्ट पॉइंट से और Arduino GND को लक्ष्य GND से जोड़ें। लक्ष्य को अलग से बिजली दें, जब तक आपको यक़ीन न हो कि रेल सुरक्षित है। 3.3 V लॉजिक (जैसे, Arduino Due) को प्राथमिकता दें या 1.8–3.3 V लक्ष्यों की जाँच करते समय लेवल शिफ्टर/सीरीज़ रेसिस्टर का उपयोग करें।
- Raspberry Pi: Pi बिल्ड में कम उपयोगी GPIO उपलब्ध होते हैं (इसलिए स्कैन धीमे होते हैं); मौजूदा पिन मैप और सीमाओं के लिए रेपो देखें।

फ़्लैश करने के बाद, 115200 baud पर सीरियल मॉनिटर खोलें और मदद के लिए `h` भेजें। सामान्य क्रम:

- `l` फ़ॉल्स पॉज़िटिव से बचने के लिए लूपबैक खोजें
- `r` ज़रूरत पड़ने पर आंतरिक पुल-अप टॉगल करें
- `s` TCK/TMS/TDI/TDO (और कभी-कभी TRST/SRST) के लिए स्कैन करें
- `y` अज्ञात ऑपकोड खोजने के लिए IR को ब्रूट-फोर्स करें
- `x` पिन की स्थितियों का बाउंड्री-स्कैन स्नैपशॉट

![JTAG - JTAGenum: x पिन की स्थितियों का बाउंड्री-स्कैन स्नैपशॉट](<../../images/image (939).png>)

![JTAG - JTAGenum: x पिन की स्थितियों का बाउंड्री-स्कैन स्नैपशॉट](<../../images/image (578).png>)

![JTAG - JTAGenum: x पिन की स्थितियों का बाउंड्री-स्कैन स्नैपशॉट](<../../images/image (774).png>)



यदि कोई मान्य TAP मिलता है, तो आपको `FOUND!` से शुरू होने वाली पंक्तियाँ दिखेंगी, जो खोजे गए पिन दर्शाती हैं।

#### <span class="translation-source-anchor" id="jtagenum-safety-tips"></span>JTAGenum के लिए सुरक्षा सुझाव

- हमेशा ग्राउंड साझा करें और अज्ञात पिनों को लक्ष्य Vtref से ऊपर कभी ड्राइव न करें। संदेह होने पर, संभावित पिनों पर 100–470 Ω के सीरीज़ रेज़िस्टर लगाएँ।
- यदि डिवाइस 4-वायर JTAG के बजाय SWD/SWJ का उपयोग करता है, तो JTAGenum शायद उसे पहचान न पाए; SWD टूल आज़माएँ या ऐसा अडैप्टर इस्तेमाल करें जो SWJ-DP को सपोर्ट करता हो।

### <span class="translation-source-anchor" id="gpio-pin-discovery-with-go-jtagenum"></span>go-jtagenum से GPIO पिनों की खोज

पावर्ड लक्ष्य पर, सत्यापित साझा ग्राउंड और संगत I/O वोल्टेज के साथ, `go-jtagenum` Raspberry Pi GPIO से संभावित JTAG सिग्नलों की गणना कर सकता है। `-pins` JSON में लेबल **GPIO नंबरों** से मैप होते हैं, भौतिक हेडर की स्थितियों से नहीं।<sup>[[5]](#references)</sup> SSD उदाहरण में, पहले IDCODE स्कैन ने बदलते मानों की अविश्वसनीय रूप से लंबी चेन भी दिखाई: केवल संभावित TDO लाइन का बदलना मान्य TAP का प्रमाण नहीं है। किसी संभावित परिणाम को BYPASS स्कैन से दोबारा जाँचें, जो TDI से एक-बिट बायपास रजिस्टर होते हुए TDO तक एक ज्ञात बिट पैटर्न शिफ्ट करता है।<sup>[[4]](#references)</sup>

```bash
PINS='{ "pin2": 2, "pin3": 3, "pin9": 9, "pin10": 10, "pin14": 14, "pin15": 15 }'
go-jtagenum -pins "$PINS" -command scan_idcode -delay-tck 50
go-jtagenum -pins "$PINS" -command scan_bypass -delay-tck 50
```

उस बोर्ड पर, BYPASS ने `TCK=10`, `TMS=14`, `TDI=9` और `TDO=15` की पुष्टि की; अतिरिक्त पिन केवल संभावित **nTRST** उम्मीदवार थे। यदि कोई संभावित पिन सभी शून्य या असंगत पैटर्न देता है, तो उसे सिग्नल निर्धारित करने से पहले संपर्क, लक्ष्य की पावर, पुल-अप और क्लॉक/रीसेट विलंब जाँचें।<sup>[[4]](#references)[[5]](#references)</sup> यह टूल पुनर्प्राप्त मैपिंग को फिर से जाँचने के लिए `-known-pins` को `test_bypass` के साथ भी स्वीकार करता है।<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="characterize-an-undocumented-tap-with-urjtag"></span>UrJTAG से अज्ञात TAP का विश्लेषण

खोजा गया पिनआउट, डीबगिंग के लिए आवश्यक इंस्ट्रक्शन-रजिस्टर (IR) ऑपकोड या डेटा-रजिस्टर (DR) की चौड़ाइयों की पहचान नहीं करता। Raspberry Pi GPIO केबल को सपोर्ट करने वाले UrJTAG बिल्ड के साथ, पुनर्प्राप्त मैपिंग सेट करें और `idcode`, `detect`, फिर `discover` चलाएँ। SSD उदाहरण में एक TAP, चार-बिट IR और अलग-अलग IR मानों के लिए DR की अलग-अलग चौड़ाइयाँ मिलीं। `-1` की DR लंबाई या “TDO 0 पर अटका हुआ” कोई उपयोगी रजिस्टर परिभाषा नहीं है; इसे कोई चौड़ाई देने के बजाय टाइमिंग, वायरिंग और चुने गए इंस्ट्रक्शन की जाँच करें।<sup>[[4]](#references)</sup>

```text
jtag> cable gpio tck=10 tdi=9 tms=14 tdo=15
jtag> idcode
jtag> detect
jtag> discover
```

यह TAP की प्रारंभिक जाँच है, CPU की स्वचालित पहचान नहीं: प्राप्त IDCODE की तुलना डिवाइस के दस्तावेज़ों और समर्थित OpenOCD लक्ष्यों से करें। UrJTAG का स्थानीय निर्माता डेटाबेस किसी अन्यथा मान्य ID को अज्ञात के रूप में दिखा सकता है।<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="first-contact-with-openocd-scan-and-idcode"></span>OpenOCD से पहला संपर्क (स्कैन और IDCODE)

JTAG/SWD के लिए OpenOCD ही वास्तविक OSS मानक है। समर्थित अडैप्टर से आप चेन स्कैन करके IDCODE पढ़ सकते हैं:<sup>[[1]](#references)</sup>

- J‑Link के साथ सामान्य उदाहरण:
```
openocd -f interface/jlink.cfg -c "transport select jtag; adapter speed 1000" \
  -c "init; scan_chain; shutdown"
```
- ESP32‑S3 का अंतर्निर्मित USB‑JTAG (बाहरी प्रोब की ज़रूरत नहीं):<sup>[[2]](#references)</sup>
```
openocd -f board/esp32s3-builtin.cfg -c "init; scan_chain; shutdown"
```
### <span class="translation-source-anchor" id="notes"></span>टिप्पणियाँ

- अगर IDCODE में "सभी 1/0" दिखें, तो वायरिंग, पावर, Vtref और यह जाँचें कि फ़्यूज़/ऑप्शन बाइट्स ने पोर्ट लॉक तो नहीं किया है।
- अज्ञात चेन को शुरू करते समय मैन्युअल TAP इंटरैक्शन के लिए OpenOCD के निम्न-स्तरीय `irscan`/`drscan` देखें।<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="bring-an-undocumented-target-into-openocd"></span>OpenOCD में बिना दस्तावेज़ वाले टार्गेट को जोड़ना

TAP ID और IR की लंबाई ज्ञात होने पर, OpenOCD की `cpu/`, `target/` और `board/` स्क्रिप्ट में **मेल खाने वाला CPU आर्किटेक्चर** ढूँढ़ें, फिर अडैप्टर और टार्गेट के लिए अलग-अलग कॉन्फ़िगरेशन बनाएँ।<sup>[[4]](#references)[[6]](#references)</sup> आगे दिया गया Pi GPIO मैपिंग और ARCv2 टार्गेट, SSD पर जाँचा गया उदाहरण है—यह कोई सार्वभौमिक JTAG कॉन्फ़िगरेशन नहीं है। इस डिवाइस के लिए चुना गया ARC टार्गेट और डिबग सेटिंग्स सफल रहे अनुमान थे; किसी अन्य बोर्ड पर टार्गेट की मापी गई ID, IR लंबाई, आर्किटेक्चर और GPIO नंबर इस्तेमाल करें।<sup>[[4]](#references)</sup>

```tcl
# raspberrypi-io.cfg
source [find interface/raspberrypi-native.cfg]
transport select jtag
adapter gpio tck -chip 0 10
adapter gpio tms -chip 0 14
adapter gpio tdi -chip 0 9
adapter gpio tdo -chip 0 15
adapter speed 100
```

```tcl
# target.cfg: ARCv2 example only
source [find cpu/arc/hs.tcl]
set _CHIPNAME arc-em
set _TARGETNAME $_CHIPNAME.cpu
jtag newtap $_CHIPNAME cpu -irlen 4 -ircapture 0x1 -expected-id 0x100434b1
target create $_TARGETNAME arcv2 -chain-position $_TARGETNAME
$_TARGETNAME configure -coreid 0
$_TARGETNAME configure -dbgbase 0
$_TARGETNAME configure -event reset-assert "arc_hs_reset $_TARGETNAME"
arc_hs_init_regs
$_TARGETNAME arc cache l2 auto 1
```

`openocd -f raspberrypi-io.cfg -f target.cfg` चलाएँ और मेमोरी पढ़ने से पहले पुष्टि करें कि TAP की जाँच सफल हो गई है। उदाहरण में पोर्ट `4444` पर Telnet और `3333` पर GDB सर्वर खोला गया; केवल IDCODE की पहचान हो जाना इस बात का प्रमाण नहीं है कि चुने गए CPU टार्गेट की जाँच या डिबगिंग की जा सकती है।<sup>[[4]](#references)</sup> जब अडैप्टर `adapter gpio` रीमैपिंग की अनुमति देता है, तो Raspberry Pi GPIO को ब्रेकआउट बोर्ड पर JTAG लेबल वाले पिनों से जोड़ना ज़रूरी नहीं है।<sup>[[4]](#references)[[6]](#references)</sup>

## <span class="translation-source-anchor" id="halting-the-cpu-and-dumping-memoryflash"></span>CPU रोकना और मेमोरी/फ़्लैश डंप करना

TAP की पहचान हो जाने और टार्गेट स्क्रिप्ट चुन लिए जाने पर, आप कोर को रोककर मेमोरी क्षेत्र या आंतरिक फ़्लैश डंप कर सकते हैं। उदाहरण (टार्गेट, बेस एड्रेस और आकार के अनुसार समायोजित करें):<sup>[[1]](#references)</sup>

- इनिट के बाद सामान्य टार्गेट:
```
openocd -f interface/jlink.cfg -f target/stm32f1x.cfg \
  -c "init; reset halt; mdw 0x08000000 4; dump_image flash.bin 0x08000000 0x00100000; shutdown"
```
- RISC‑V SoC (उपलब्ध होने पर SBA को प्राथमिकता दें):
```
openocd -f interface/ftdi/ft232h.cfg -f target/riscv.cfg \
  -c "init; riscv set_prefer_sba on; halt; dump_image sram.bin 0x80000000 0x20000; shutdown"
```
- ESP32‑S3, OpenOCD हेल्पर के ज़रिए प्रोग्राम करें या पढ़ें:<sup>[[2]](#references)</sup>
```
openocd -f board/esp32s3-builtin.cfg \
  -c "program_esp app.bin 0x10000 verify exit"
```

### <span class="translation-source-anchor" id="memory-dumping-tips"></span>मेमोरी डंप करने के सुझाव

- लंबे डंप से पहले मेमोरी की प्रारंभिक जाँच के लिए `mdw/mdh/mdb` इस्तेमाल करें।
- कई डिवाइस वाली चेन में, गैर-टार्गेट पर BYPASS सेट करें या ऐसी बोर्ड फ़ाइल इस्तेमाल करें जो सभी TAP परिभाषित करती हो।

अज्ञात मेमोरी मैप के लिए, SSD अनुसंधान में पहचाने जा सकने वाले कंट्रोलर स्ट्रिंग खोजने हेतु 1 MiB डंप की जाँच की गई, फिर `$pc`, डिसअसेंबली और रजिस्टर देखने के लिए OpenOCD के ज़रिए आर्किटेक्चर-सक्षम GDB इस्तेमाल किया गया। उन लाइव एड्रेस के आधार पर दूसरे क्षेत्र का डंप लिया गया, जिसकी जाँच ARC-सक्षम Ghidra बिल्ड में मेल खाते निर्देशों से की गई। केवल स्ट्रिंग्स से संभाव्यता की जाँच होती है; इससे यह साबित नहीं होता कि इमेज पूरी है या सही ढंग से मैप की गई है।<sup>[[4]](#references)</sup> व्यापक स्थिर-विश्लेषण के चरणों के लिए [फ़र्मवेयर विश्लेषण](../firmware-analysis/) देखें।

## <span class="translation-source-anchor" id="boundaryscan-tricks-extestsample"></span>बाउंड्री-स्कैन की तरकीबें (EXTEST/SAMPLE)

CPU का डिबग एक्सेस लॉक होने पर भी बाउंड्री-स्कैन उपलब्ध हो सकता है। UrJTAG/OpenOCD की मदद से आप:<sup>[[1]](#references)</sup>
- सिस्टम चलते समय पिन की अवस्थाओं का स्नैपशॉट लेने के लिए SAMPLE का उपयोग करें (बस गतिविधि का पता लगाएँ, पिन मैपिंग की पुष्टि करें)।
- पिन चलाने के लिए EXTEST का उपयोग करें (उदाहरण के लिए, यदि बोर्ड की वायरिंग अनुमति दे, तो MCU के ज़रिए बाहरी SPI फ़्लैश लाइनों को बिट-बैंग करके ऑफ़लाइन पढ़ें)।

FT2232x अडैप्टर के साथ UrJTAG का न्यूनतम कार्यप्रवाह:
```
jtag> cable ft2232 vid=0x0403 pid=0x6010 interface=1
jtag> frequency 100000
jtag> detect
jtag> bsdl path /path/to/bsdl/files
jtag> instruction EXTEST
jtag> shift ir
jtag> dr  <bit pattern for boundary register>
```
बाउंड्री रजिस्टर में बिटों का क्रम जानने के लिए आपको डिवाइस का BSDL चाहिए। ध्यान रखें कि कुछ विक्रेता उत्पादन के दौरान बाउंड्री-स्कैन सेल लॉक कर देते हैं।

## <span class="translation-source-anchor" id="modern-targets-and-notes"></span>आधुनिक लक्ष्य और टिप्पणियाँ

- ESP32‑S3/C3 में नेटिव USB‑JTAG ब्रिज शामिल है; OpenOCD किसी बाहरी प्रोब के बिना सीधे USB के ज़रिए काम कर सकता है। शुरुआती जाँच और डंप के लिए यह बेहद सुविधाजनक है।<sup>[[2]](#references)</sup>
- RISC‑V डिबग (v0.13+) को OpenOCD में व्यापक समर्थन प्राप्त है; जब कोर को सुरक्षित रूप से रोका न जा सके, तो मेमोरी एक्सेस के लिए SBA को प्राथमिकता दें।
- कई MCU में डिबग प्रमाणीकरण और लाइफ़साइकल अवस्थाएँ लागू होती हैं। अगर JTAG काम करता हुआ नहीं दिखता, जबकि पावर सही है, तो डिवाइस को फ़्यूज़ करके बंद अवस्था में रखा गया हो सकता है या इसके लिए प्रमाणीकृत प्रोब की आवश्यकता हो सकती है।

## <span class="translation-source-anchor" id="defenses-and-hardening-what-to-expect-on-real-devices"></span>सुरक्षा उपाय और मजबूती (असली डिवाइसों में क्या अपेक्षा करें)

- उत्पादन के दौरान JTAG/SWD को स्थायी रूप से अक्षम या लॉक करें (उदाहरण के लिए, STM32 RDP स्तर 2, PAD JTAG को अक्षम करने वाले ESP eFuses, NXP/Nordic APPROTECT/DPAP)।
- निर्माण के दौरान एक्सेस बनाए रखते हुए प्रमाणीकृत डिबग अनिवार्य करें (ARMv8.2‑A ADIv6 Debug Authentication, OEM-प्रबंधित चैलेंज-रिस्पॉन्स)।
- आसानी से पहुँचने वाले टेस्ट पैड न रखें; टेस्ट विया को छिपाएँ, TAP को अलग करने के लिए रेसिस्टर हटाएँ/लगाएँ, और कीइंग वाले कनेक्टर या पोगो-पिन फ़िक्स्चर का उपयोग करें।
- पावर-ऑन डिबग लॉक: सुरक्षित बूट लागू करने वाले शुरुआती ROM के पीछे TAP को नियंत्रित करें।

अन्य बोर्ड इंटरफ़ेस और सिग्नल-विश्लेषण कार्यों के लिए [हार्डवेयर हैकिंग का अवलोकन](README.md) देखें।

## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [OpenOCD उपयोगकर्ता मार्गदर्शिका – JTAG कमांड और कॉन्फ़िगरेशन](https://openocd.org/doc-release/html/JTAG-Commands.html)
- [2] [Espressif ESP32‑S3 JTAG डिबगिंग (USB‑JTAG, OpenOCD का उपयोग)](https://docs.espressif.com/projects/esp-idf/en/latest/esp32s3/api-guides/jtag-debugging/)
- [3] [JTAGenum – Arduino-आधारित JTAG पिनआउट स्कैनर](https://github.com/cyphunk/JTAGenum)
- [4] [VoidStar Security — Raspberry Pi से JTAG हैकिंग](https://voidstarsec.com/blog/jtag-pifex)
- [5] [gremwell/go-jtagenum — GPIO JTAG गणना](https://github.com/gremwell/go-jtagenum)
- [6] [OpenOCD उपयोगकर्ता मार्गदर्शिका — डिबग अडैप्टर कॉन्फ़िगरेशन](https://openocd.org/doc-release/html/Debug-Adapter-Configuration.html)
- [7] [IEEE 1149.1 कार्यसमूह — JTAG और बाउंड्री स्कैन](https://sagroups.ieee.org/1149/1/)
- [8] [JTAGulator दस्तावेज़ीकरण](https://github.com/grandideastudio/jtagulator/wiki)
- [9] [JTAGenum — Arduino JTAG पिन गणना](https://github.com/cyphunk/JTAGenum/)
- [10] [Arm — बहु-डिवाइस प्रणालियों के लिए कम-पिन वाले डिबग इंटरफ़ेस](https://developer.arm.com/-/media/Arm%20Developer%20Community/PDF/Low_Pin-Count_Debug_Interfaces_for_Multi-device_Systems.pdf)
- [11] [Tag-Connect — डिबग और प्रोग्रामिंग केबल फ़ुटप्रिंट](https://www.tag-connect.com/info/)

{{#include ../../banners/hacktricks-training.md}}
