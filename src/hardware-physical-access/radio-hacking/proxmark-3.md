# Proxmark 3

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="attacking-rfid-systems-with-proxmark3"></span>Proxmark3 से RFID सिस्टम पर हमला

सक्रिय रूप से अनुरक्षित RRG/Iceman Proxmark3 क्लाइंट और उससे मेल खाने वाला फ़र्मवेयर इंस्टॉल करें। फिर उसी बिल्ड के साथ कमांड सिंटैक्स की पुष्टि करें, क्योंकि नीचे दिखाए गए पुराने कमांड बदल चुके हो सकते हैं।<sup>[[1]](#references)[[5]](#references)</sup>

### <span class="translation-source-anchor" id="attacking-mifare-classic-1kb"></span>MIFARE Classic 1KB पर हमला

MIFARE Classic 1K में **16 सेक्टर** होते हैं, जिनमें से प्रत्येक में **4 ब्लॉक** होते हैं और हर ब्लॉक **16 बाइट** का होता है। निर्माता ब्लॉक 0 में UID/निर्माता डेटा होता है और असली NXP कार्डों में यह केवल पढ़ने योग्य होता है; विशेष क्लोन या “मैजिक” कार्डों में इसे दोबारा लिखना संभव हो सकता है।<sup>[[1]](#references)[[2]](#references)</sup>\
हर सेक्टर तक पहुँचने के लिए आपको **2 कुंजियाँ** (**A** और **B**) चाहिए, जो **हर सेक्टर के ब्लॉक 3** (सेक्टर ट्रेलर) में संग्रहीत होती हैं। सेक्टर ट्रेलर में **एक्सेस बिट्स** भी संग्रहीत होते हैं, जो 2 कुंजियों का उपयोग करके **हर ब्लॉक** पर **पढ़ने और लिखने** की अनुमतियाँ देते हैं।\
उदाहरण के लिए, 2 कुंजियाँ इस तरह उपयोगी हैं कि पहली कुंजी जानने पर पढ़ने और दूसरी जानने पर लिखने की अनुमति दी जा सकती है।

कई तरह के हमले किए जा सकते हैं

```bash
proxmark3> hf mf #List attacks

proxmark3> hf mf chk *1 ? t ./client/default_keys.dic #Keys bruteforce
proxmark3> hf mf fchk 1 t # Improved keys BF

proxmark3> hf mf rdbl 0 A FFFFFFFFFFFF # Read block 0 with the key
proxmark3> hf mf rdsc 0 A FFFFFFFFFFFF # Read sector 0 with the key

proxmark3> hf mf dump 1 # Dump the information of the card (using creds inside dumpkeys.bin)
proxmark3> hf mf restore # Copy data to a new card
proxmark3> hf mf eload hf-mf-B46F6F79-data # Simulate card using dump
proxmark3> hf mf sim *1 u 8c61b5b4 # Simulate card using memory

proxmark3> hf mf eset 01 000102030405060708090a0b0c0d0e0f # Write those bytes to block 1
proxmark3> hf mf eget 01 # Read block 1
proxmark3> hf mf wrbl 01 B FFFFFFFFFFFF 000102030405060708090a0b0c0d0e0f # Write to the card
```

Proxmark3 अन्य कार्रवाइयाँ भी कर सकता है, जैसे संवेदनशील डेटा खोजने की कोशिश में किसी **टैग-से-रीडर संचार** को **गुप्त रूप से सुनना**। इस कार्ड में, आप संचार को स्निफ़ करके इस्तेमाल की गई कुंजी की गणना कर सकते हैं, क्योंकि **इस्तेमाल की गई क्रिप्टोग्राफ़िक कार्रवाइयाँ कमज़ोर हैं** और प्लेनटेक्स्ट तथा सिफरटेक्स्ट ज्ञात होने पर उसकी गणना की जा सकती है (`mfkey64` टूल)।<sup>[[3]](#references)</sup>

#### <span class="translation-source-anchor" id="mifare-classic-quick-workflow-for-stored-value-abuse"></span>संग्रहीत मूल्य के दुरुपयोग के लिए MiFare Classic की त्वरित प्रक्रिया

कुंजी पुनर्प्राप्ति, बैलेंस में अंतर की जाँच, इंटेग्रिटी फ़ील्ड और UID क्लोनिंग के क्रम—जिसमें Proxmark3 क्लाइंट ट्रांसक्रिप्ट और मैजिक कार्ड की सीमाएँ भी शामिल हैं—के लिए [MiFare Classic में ऑफ़लाइन संग्रहीत-मूल्य से छेड़छाड़](pentesting-rfid.md#mifare-classic-offline-stored-value-tampering-broken-crypto1) देखें।

### <span class="translation-source-anchor" id="raw-commands"></span>रॉ कमांड

IoT सिस्टम कभी-कभी **बिना ब्रांड वाले या गैर-वाणिज्यिक टैग** इस्तेमाल करते हैं। इस स्थिति में, आप टैग को कस्टम **रॉ कमांड भेजने** के लिए Proxmark3 का इस्तेमाल कर सकते हैं।

```bash
proxmark3> hf search UID : 80 55 4b 6c ATQA : 00 04
SAK : 08 [2]
TYPE : NXP MIFARE CLASSIC 1k | Plus 2k SL1
  proprietary non iso14443-4 card found, RATS not supported
  No chinese magic backdoor command detected
  Prng detection: WEAK
  Valid ISO14443A Tag Found - Quitting Search
```

इस जानकारी के आधार पर आप कार्ड और उससे संचार करने के तरीके के बारे में जानकारी खोज सकते हैं। Proxmark3 इस तरह के रॉ कमांड भेज सकता है: `hf 14a raw -p -b 7 26`

### <span class="translation-source-anchor" id="scripts"></span>स्क्रिप्ट

Proxmark3 सॉफ़्टवेयर में पहले से **ऑटोमेशन स्क्रिप्टों** की एक सूची शामिल होती है, जिनका इस्तेमाल आप आसान कामों के लिए कर सकते हैं। पूरी सूची पाने के लिए `script list` कमांड चलाएँ। इसके बाद, स्क्रिप्ट के नाम के साथ `script run` कमांड चलाएँ:

```
proxmark3> script run mfkeys
```

आप **टैग रीडरों को फ़ज़** करने के लिए एक स्क्रिप्ट बना सकते हैं। **मान्य कार्ड** का डेटा कॉपी करके, बस एक **Lua स्क्रिप्ट** लिखें जो एक या अधिक यादृच्छिक **बाइट** को **यादृच्छिक बनाए** और जाँचें कि किसी भी पुनरावृत्ति में **रीडर क्रैश होता है या नहीं**।

## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [Proxmark3 विकी: HF MIFARE](https://github.com/RfidResearchGroup/proxmark3/wiki/HF-Mifare)
- [2] [Proxmark3 विकी: HF मैजिक कार्ड](https://github.com/RfidResearchGroup/proxmark3/wiki/HF-Magic-cards)
- [3] [MIFARE Classic Crypto1 पर NXP का वक्तव्य](https://www.mifare.net/en/products/chip-card-ics/mifare-classic/security-statement-on-crypto1-implementations/)
- [4] [KioSoft Stored Value में NFC कार्ड की भेद्यता का फायदा उठाना (SEC Consult)](https://sec-consult.com/vulnerability-lab/advisory/nfc-card-vulnerability-exploitation-leading-to-free-top-up-kiosoft-payment-solution/)
- [5] [RRG/Iceman Proxmark3 — Linux इंस्टॉलेशन](https://github.com/RfidResearchGroup/proxmark3/blob/master/doc/md/Installation_Instructions/Linux-Installation-Instructions.md)

{{#include ../../banners/hacktricks-training.md}}
