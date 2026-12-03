# <span class="translation-source-anchor" id="crypto-ctf-workflow"></span>क्रिप्टो CTF वर्कफ़्लो

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="triage-checklist"></span>प्रारंभिक जाँच सूची

1. पहचानें कि आपके पास क्या है: एन्कोडिंग, एन्क्रिप्शन, हैश, हस्ताक्षर या MAC।
2. निर्धारित करें कि क्या नियंत्रित है: प्लेनटेक्स्ट/सिफरटेक्स्ट, IV/नॉन्स, कुंजी, ओरैकल (पैडिंग/त्रुटि/समय), आंशिक जानकारी का रिसाव।
3. वर्गीकृत करें: सममित (AES/CTR/GCM), सार्वजनिक-कुंजी (RSA/ECC), हैश/MAC (SHA/MD5/HMAC), पारंपरिक (Vigenere/XOR)।
4. सबसे पहले सर्वाधिक संभावित जाँचें करें: परतें डिकोड करें, ज्ञात-प्लेनटेक्स्ट XOR, नॉन्स का दोबारा उपयोग, मोड का गलत इस्तेमाल, ओरैकल का व्यवहार।
5. केवल ज़रूरत पड़ने पर उन्नत तरीकों की ओर बढ़ें: लैटिस (LLL/Coppersmith), SMT/Z3, साइड-चैनल।

## <span class="translation-source-anchor" id="online-resources--utilities"></span>ऑनलाइन संसाधन और उपयोगिताएँ

ये तब उपयोगी हैं जब काम किसी चीज़ की पहचान करने और परतें हटाने का हो, या जब आपको किसी परिकल्पना की तुरंत पुष्टि चाहिए।

### <span class="translation-source-anchor" id="hash-lookups"></span>हैश खोज

- चैलेंज हैश के सिंथेटिक/सार्वजनिक होने पर उसे खोजें।
- क्रैकस्टेशन।<sup>[[1]](#references)</sup>
- MD5Decrypt.<sup>[[2]](#references)</sup>
- hashes.org खोज.<sup>[[3]](#references)</sup>
- ऑनलाइनहैशक्रैक।<sup>[[4]](#references)</sup>
- GPUHash.me.<sup>[[5]](#references)</sup>
- हैश टूलकिट।<sup>[[6]](#references)</sup>

वास्तविक पासवर्ड हैश या गोपनीय चैलेंज सामग्री को तृतीय-पक्ष खोज सेवाओं पर सबमिट न करें। यदि जानकारी उजागर होने, सेवा की शर्तों या प्रतियोगिता के नियमों को लेकर चिंता हो, तो ऑफ़लाइन वर्डलिस्ट/नियम-आधारित हमला करना बेहतर है।

### <span class="translation-source-anchor" id="identification-helpers"></span>पहचान में मददगार उपकरण

- CyberChef (Magic, डिकोडिंग और रूपांतरण)।<sup>[[7]](#references)</sup>
- dCode (साइफर/एन्कोडिंग का प्रयोग-स्थल)।<sup>[[8]](#references)</sup>
- Boxentriq (सब्स्टिट्यूशन सॉल्वर)।<sup>[[9]](#references)</sup>

### <span class="translation-source-anchor" id="practice-platforms--references"></span>अभ्यास प्लेटफ़ॉर्म / संदर्भ

- CryptoHack (क्रिप्टोग्राफ़ी की व्यावहारिक चुनौतियाँ)।<sup>[[10]](#references)</sup>
- Cryptopals (आधुनिक क्रिप्टोग्राफी की क्लासिक कमियाँ)।<sup>[[11]](#references)</sup>

### <span class="translation-source-anchor" id="automated-decoding"></span>स्वचालित डिकोडिंग

- Ciphey।<sup>[[12]](#references)</sup>
- python-codext (कई बेस/एन्कोडिंग आज़माता है)।<sup>[[13]](#references)</sup>

एसोटेरिक-भाषा के स्रोत और कस्टम इंटरप्रेटर स्थिति के लिए, [Crypto CTF Misc](../ctf-misc/) देखें।

## <span class="translation-source-anchor" id="encodings--classical-ciphers"></span>एन्कोडिंग और पारंपरिक सिफ़र

### <span class="translation-source-anchor" id="technique"></span>तकनीक

कई CTF क्रिप्टो कार्य स्तरित रूपांतरण होते हैं: बेस एन्कोडिंग + सरल प्रतिस्थापन + संपीड़न। लक्ष्य है परतों की पहचान करना और उन्हें सुरक्षित रूप से हटाना।

### <span class="translation-source-anchor" id="encodings-try-many-bases"></span>एन्कोडिंग: कई बेस आज़माएँ

यदि आपको स्तरित एन्कोडिंग का संदेह है (base64 → base32 → …), तो आज़माएँ:

- CyberChef "मैजिक"
- `codext` (python-codext): `codext <string>`

आम संकेत:

- Base64: `A-Za-z0-9+/=` (पैडिंग `=` आम है)
- Base32: `A-Z2-7=` (अक्सर बहुत सारी `=` पैडिंग)
- Ascii85/Base85: घने विराम-चिह्न; कभी-कभी `<~ ~>` में लिपटे होते हैं

### <span class="translation-source-anchor" id="substitution--monoalphabetic"></span>प्रतिस्थापन / एकवर्णी सिफ़र

- Boxentriq क्रिप्टोग्राम सॉल्वर।<sup>[[9]](#references)</sup>
- quipqiup।<sup>[[14]](#references)</sup>

#### <span class="translation-source-anchor" id="known-plaintext-recovery-of-substituted-base32-filenames"></span>प्रतिस्थापित Base32 फ़ाइलनामों की ज्ञात-plaintext पुनर्प्राप्ति

जब किसी अस्पष्ट फ़ाइलनाम में केवल `a-z2-7` हों, किसी निश्चित प्रत्यय को हटाने के बाद उसकी लंबाई लगभग `ceil(8 * byte_length / 5)` वर्ण हो, और एक ही plaintext अलग-अलग फ़ाइलों में समान आउटपुट दे, तो **बिना पैडिंग वाला Base32, जिसके बाद निश्चित प्रतीक-प्रतिस्थापन हो**, परखें। ये संकेत अपने-आप में प्रमाण नहीं हैं। अनुमानित फ़ाइलनाम और उनके सिफ़रटेक्स्ट इकट्ठा करें, केस जस का तस रखें, हर plaintext को Base32 में एन्कोड करें और प्रतीकों को स्थान-दर-स्थान संरेखित करें। plaintext के हर दोहराए गए प्रतीक को उसी ciphertext प्रतीक से मैप होना चाहिए, और उलटा मैपिंग भी अद्वितीय होना चाहिए। एक रैनसमवेयर मामले में, `ntuser.ini` और `NTUSER.DAT` ने ऐसे जोड़े दिए; इससे फ़ाइलनाम पुनर्प्राप्त हुए, **फ़ाइल की सामग्री या एन्क्रिप्शन कुंजियाँ नहीं**।<sup>[[28]](#references)</sup>

```python
import base64
pairs = [("ntuser.ini", "zsub5mdlekr37dx4"), ("NTUSER.DAT", "4s5l5tul5kr6kv5t")]
forward, inverse = {}, {}
for name, ciphertext in pairs:
    b32 = base64.b32encode(name.encode("ascii")).decode().lower().rstrip("=")
    assert len(b32) == len(ciphertext)
    for p, c in zip(b32, ciphertext):
        assert forward.get(p, c) == c and inverse.get(c, p) == p
        forward[p], inverse[c] = c, p
target = "4s5l5tul5kr6kv5t"  # Remove the fixed suffix first
b32 = "".join(inverse[c] for c in target)
clear = base64.b32decode(b32.upper() + "=" * (-len(b32) % 8))
assert "".join(forward[c] for c in b32) == target
print(clear.decode("ascii"))
```

यदि किसी लक्ष्य में ऐसे प्रतीक हों जिनकी मैपिंग नहीं है, तो ज्ञात युग्मों की संख्या बढ़ाएँ या केवल अप्रयुक्त Base32-प्रतीक मैपिंगों को क्रमचयित करें। पैडिंग को आठ-अक्षर की सीमा तक बहाल करें, अमान्य Base32 और गैर-मुद्रणीय डिकोड किए गए नामों को अस्वीकार करें, फिर बचे हुए उम्मीदवारों को दोबारा एन्कोड करके मूल सिफरटेक्स्ट के **पूरे** पाठ से तुलना करें। बार-बार आने वाले सिफरटेक्स्ट ब्लॉक अतिरिक्त अनुमान दे सकते हैं: ऊपर के उदाहरण में, `3gpng2wv` की मैपिंग वापस Base32 `gaydambq` पर हुई, जो पाँच ASCII शून्यों में डिकोड होता है। केवल मुद्रणीय उम्मीदवार होना किसी निष्कर्ष का विशिष्ट प्रमाण नहीं है।<sup>[[28]](#references)</sup>

### <span class="translation-source-anchor" id="caesar--rot--atbash"></span>सीज़र / ROT / अतबाश

- Nayuki का स्वचालित सीज़र-सिफर ब्रेकर।<sup>[[15]](#references)</sup>
- Rumkin का अतबाश टूल।<sup>[[16]](#references)</sup>

### <span class="translation-source-anchor" id="vigenère"></span>विजनेयर

- dCode का विजनेयर टूल।<sup>[[8]](#references)</sup>
- Guballa का विजनेयर सॉल्वर।<sup>[[17]](#references)</sup>

### <span class="translation-source-anchor" id="bacon-cipher"></span>बेकन सिफर

अक्सर 5 बिट या 5 अक्षरों के समूहों में दिखाई देता है:

```
00111 01101 01010 00000 ...
AABBB ABBAB ABABA AAAAA ...
```

### <span class="translation-source-anchor" id="morse"></span>मॉर्स

```
.... --- .-.. -.-. .- .-. .- -.-. --- .-.. .-
```

### <span class="translation-source-anchor" id="runes"></span>रून

रून अक्सर प्रतिस्थापन वर्णमालाएँ होते हैं; "futhark cipher" खोजें और मैपिंग तालिकाएँ आज़माएँ।

## <span class="translation-source-anchor" id="compression-in-challenges"></span>चुनौतियों में संपीड़न

### <span class="translation-source-anchor" id="technique-1"></span>तकनीक

संपीड़न अक्सर एक अतिरिक्त परत के रूप में दिखाई देता है (zlib/deflate/gzip/xz/zstd), और कभी-कभी कई परतों में भी। यदि आउटपुट लगभग पार्स हो जाता है, लेकिन कचरे जैसा दिखता है, तो संपीड़न का संदेह करें।

### <span class="translation-source-anchor" id="quick-identification"></span>त्वरित पहचान

- `file <blob>`
- मैजिक बाइट खोजें:
  - gzip: `1f 8b`
  - zlib: आम तौर पर `78 01`, `78 5e`, `78 9c`, या `78 da` (दूसरा बाइट संपीड़न फ़्लैग पर निर्भर करता है)
  - zip: `50 4b 03 04`
  - bzip2: `42 5a 68` (`BZh`)
  - xz: `fd 37 7a 58 5a 00`
  - zstd: `28 b5 2f fd`

### <span class="translation-source-anchor" id="raw-deflate"></span>रॉ DEFLATE

CyberChef में **रॉ Deflate/रॉ Inflate** है, जो अक्सर सबसे तेज़ विकल्प होता है, जब डेटा ब्लॉब संपीड़ित दिखता है, लेकिन `zlib` काम नहीं करता।

### <span class="translation-source-anchor" id="useful-cli"></span>उपयोगी CLI

```bash
python3 - blob.bin <<'PY'
import sys, zlib
data = open(sys.argv[1], 'rb').read()
for wbits in [zlib.MAX_WBITS, -zlib.MAX_WBITS]:
  try:
    print(zlib.decompress(data, wbits=wbits)[:200])
  except Exception:
    pass
PY
```

## <span class="translation-source-anchor" id="common-ctf-crypto-constructs"></span>CTF में क्रिप्टो के आम ढाँचे

### <span class="translation-source-anchor" id="technique-2"></span>तकनीक

ये अक्सर दिखाई देते हैं, क्योंकि ये डेवलपर की वास्तविक गलतियाँ हैं या आम लाइब्रेरी का गलत इस्तेमाल। आमतौर पर उद्देश्य इन्हें पहचानना और निष्कर्षण या पुनर्निर्माण की किसी ज्ञात प्रक्रिया को लागू करना होता है।

### Fernet

आम संकेत: Base64 की दो स्ट्रिंग (टोकन + कुंजी)।

- डिकोडर/नोट्स: Asecuritysite Fernet डिकोडर।<sup>[[18]](#references)</sup>
- Python में: `from cryptography.fernet import Fernet`

### <span class="translation-source-anchor" id="shamir-secret-sharing"></span>शमीर सीक्रेट शेयरिंग

अगर आपको कई शेयर दिखें और थ्रेशोल्ड `t` का उल्लेख हो, तो संभवतः यह Shamir है।

- ऑनलाइन पुनर्निर्माता (केवल गैर-संवेदनशील CTF शेयरों के लिए)।<sup>[[19]](#references)</sup>

### <span class="translation-source-anchor" id="openssl-salted-formats"></span>OpenSSL के सॉल्टेड फ़ॉर्मैट

CTF में कभी-कभी `openssl enc` का आउटपुट दिया जाता है (हेडर अक्सर `Salted__` से शुरू होता है)।

ब्रूट-फोर्स सहायक टूल:

- `bruteforce-salted-openssl`.<sup>[[20]](#references)</sup>
- `easy_BFopensslCTF`.<sup>[[21]](#references)</sup>

### <span class="translation-source-anchor" id="general-toolset"></span>सामान्य टूलसेट

- RsaCtfTool।<sup>[[22]](#references)</sup>
- featherduster।<sup>[[23]](#references)</sup>
- cryptovenom।<sup>[[24]](#references)</sup>

## <span class="translation-source-anchor" id="recommended-local-setup"></span>अनुशंसित स्थानीय सेटअप

व्यावहारिक CTF स्टैक:

- सममित क्रिप्टोग्राफ़िक प्रिमिटिव्स और तेज़ प्रोटोटाइपिंग के लिए Python और `pycryptodome`।<sup>[[25]](#references)</sup>
- मॉड्यूलर अंकगणित, CRT, लैटिस और RSA/ECC के काम के लिए SageMath।<sup>[[26]](#references)</sup>
- कंस्ट्रेंट-आधारित चुनौतियों के लिए Z3 (जब क्रिप्टो कंस्ट्रेंट्स में घट जाए)।<sup>[[27]](#references)</sup>

Python के सुझाए गए पैकेज:

```bash
pip install pycryptodome gmpy2 sympy pwntools z3-solver
```



## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [CrackStation](https://crackstation.net/)
- [2] [MD5Decrypt](https://md5decrypt.net/)
- [3] [hashes.org खोज](https://hashes.org/search.php)
- [4] [OnlineHashCrack](https://www.onlinehashcrack.com/)
- [5] [GPUHash.me](https://gpuhash.me/)
- [6] [Hash Toolkit](https://hashtoolkit.com/reverse-hash)
- [7] [GCHQ CyberChef](https://gchq.github.io/CyberChef/)
- [8] [dCode टूल](https://www.dcode.fr/tools-list)
- [9] [Boxentriq कोड-क्रैकिंग टूल](https://www.boxentriq.com/code-breaking)
- [10] [CryptoHack](https://cryptohack.org/)
- [11] [Cryptopals](https://cryptopals.com/)
- [12] [Ciphey](https://github.com/Ciphey/Ciphey)
- [13] [python-codext](https://github.com/dhondta/python-codext)
- [14] [quipqiup](https://quipqiup.com/)
- [15] [Nayuki - स्वचालित सीज़र सिफ़र क्रैकर](https://www.nayuki.io/page/automatic-caesar-cipher-breaker-javascript)
- [16] [Rumkin - Atbash सिफ़र](https://rumkin.com/tools/cipher/atbash/)
- [17] [Guballa Vigenère सॉल्वर](https://www.guballa.de/vigenere-solver)
- [18] [Asecuritysite - Fernet डिकोडर](https://asecuritysite.com/encryption/ferdecode)
- [19] [Shamir गुप्त-साझाकरण पुनर्निर्माता](https://christian.gen.co/secrets/)
- [20] [bruteforce-salted-openssl](https://github.com/glv2/bruteforce-salted-openssl)
- [21] [easy_BFopensslCTF](https://github.com/carlospolop/easy_BFopensslCTF)
- [22] [RsaCtfTool](https://github.com/RsaCtfTool/RsaCtfTool)
- [23] [featherduster](https://github.com/nccgroup/featherduster)
- [24] [cryptovenom](https://github.com/lockedbyte/cryptovenom)
- [25] [PyCryptodome दस्तावेज़](https://pycryptodome.readthedocs.io/en/latest/)
- [26] [SageMath](https://www.sagemath.org/)
- [27] [Z3](https://github.com/Z3Prover/z3)
- [28] [आई रिसर्च – एन्क्रिप्शन योजनाओं को आलस भरे तरीके से तोड़ना](https://labs.eye.security/breaking-encryption-schemes-the-lazy-way/)
{{#include ../../banners/hacktricks-training.md}}
