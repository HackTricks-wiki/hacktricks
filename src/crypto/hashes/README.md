# <span class="translation-source-anchor" id="hashes-macs--kdfs"></span>हैश, MAC और KDF

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="common-ctf-patterns"></span>CTF के आम पैटर्न

- "सिग्नेचर" वास्तव में `hash(secret || message)` है → लेंथ एक्सटेंशन।
- बिना सॉल्ट वाले पासवर्ड हैश → बार-बार तेज़ी से क्रैक करना और पहले से तैयार लुकअप हमले।
- हैश को MAC समझ लेना (hash != प्रमाणीकरण)।

## <span class="translation-source-anchor" id="chosen-input-md5-hash-searches"></span>चुने हुए इनपुट के MD5 हैश की खोज

ये Python उदाहरण दो अलग-अलग आउटपुट पैटर्न खोजते हैं: चुना हुआ MD5 प्रत्यय और ऐसा MD5 मान जो `0e` से शुरू हो और जिसके बाद केवल अंक हों। दूसरा पैटर्न तब प्रासंगिक होता है जब कोई एप्लिकेशन संख्यात्मक स्ट्रिंग की ढीली तुलना करता है; PHP-विशिष्ट व्यवहार और संस्करण संबंधी सावधानियों के लिए [PHP की ढीली तुलनाएँ](../../network-services-pentesting/pentesting-web/php-tricks-esp/README.md#loose-comparisons-and-type-juggling) देखें।

### <span class="translation-source-anchor" id="md5-hash-suffix-brute-force"></span>MD5 हैश प्रत्यय की ब्रूट-फोर्स खोज

```python
import hashlib

target = '2f2e2e' #/..
candidate = 0
while True:
    plaintext = str(candidate)
    hash = hashlib.md5(plaintext.encode('ascii')).hexdigest()
    if hash[-1*(len(target)):] == target: #End in target
        print('plaintext:"' + plaintext + '", md5:' + hash)
        break
    candidate = candidate + 1
```

### <span class="translation-source-anchor" id="md5-0e-hash-generation-for-loose-comparisons"></span>ढीली तुलनाओं के लिए MD5 0e हैश बनाना

```python
#From isHaacK
import hashlib
from multiprocessing import Process, Queue, cpu_count


def loose_comparison(queue, num):
	target = '0e'
	plaintext = f"a_prefix{str(num)}a_suffix"
	hash = hashlib.md5(plaintext.encode('ascii')).hexdigest()

	if hash[:len(target)] == target and not any(x in "abcdef" for x in hash[2:]):
		print('plaintext: ' + plaintext + ', md5: ' + hash)
		queue.put("done") # triggers program exit

def worker(queue, thread_i, threads):
	for num in range(thread_i, 100**50, threads):
		loose_comparison(queue, num)

def main():
	procs = []
	queue = Queue()
	threads = cpu_count() # 2

	for thread_i in range(threads):
		proc = Process(target=worker, args=(queue, thread_i, threads ))
		proc.daemon = True # kill all subprocess when main process exits.
		procs.append(proc)
		proc.start()

	while queue.empty(): # exits when a subprocess is done
		pass
	return 0

main()
```

## <span class="translation-source-anchor" id="hash-length-extension-attack"></span>हैश लेंथ एक्सटेंशन हमला

### <span class="translation-source-anchor" id="technique"></span>तकनीक

यदि सर्वर इस तरह का "सिग्नेचर" बनाता है, तो लेंथ-एक्सटेंशन हमला संभव हो सकता है:

`sig = HASH(secret || message)`

और MD5, SHA-1 या SHA-256 जैसे Merkle–Damgård हैश का उपयोग करता है।

यदि आपको पता है:

- `message`
- `sig`
- हैश फ़ंक्शन
- (या आप `len(secret)` को ब्रूट-फोर्स से पता लगा सकते हैं)

तो आप इसके लिए एक मान्य सिग्नेचर बना सकते हैं:

`message || padding || appended_data`

बिना सीक्रेट जाने।<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="important-limitation-hmac-is-not-affected"></span>महत्वपूर्ण सीमा: HMAC प्रभावित नहीं होता

लेंथ-एक्सटेंशन हमले `HASH(secret || message)` जैसी असुरक्षित प्रीफ़िक्स संरचनाओं पर लागू होते हैं। वे HMAC संरचना (उदाहरण के लिए, HMAC-SHA256) को उजागर नहीं करते, जो एक कुंजी को अलग-अलग इनर और आउटर हैश अनुप्रयोगों के साथ जोड़ती है।<sup>[[1]](#references)[[2]](#references)</sup>

वेब API में ऐसे सिग्नेचर खोजने और जाँचने के तरीके के लिए [अनुरोध और पैरामीटर सिग्नेचर](../../pentesting-web/web-api-pentesting.md#request-and-parameter-signatures) देखें।

### <span class="translation-source-anchor" id="tools"></span>टूल

- [`hash_extender`](https://github.com/iagox86/hash_extender)<sup>[[3]](#references)</sup>
- [`hashpumpy`](https://pypi.org/project/hashpumpy/), HashPump लेंथ-एक्सटेंशन टूल के लिए Python बाइंडिंग<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="good-explanation"></span>अच्छी व्याख्या

[हैश लंबाई विस्तार हमलों के बारे में वह सब कुछ जो आपको जानना चाहिए](https://www.skullsecurity.org/2012/everything-you-need-to-know-about-hash-length-extension-attacks)<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="ambiguous-tuple-hashing-and-macs"></span>अस्पष्ट टपल हैशिंग और MAC

### <span class="translation-source-anchor" id="boundary-confusion-attack"></span>सीमा-भ्रम हमला

इंक्रीमेंटल हैश API, कॉल की सीमाओं को प्रमाणित नहीं करते। `update(A); update(B)` और `update(A + B)` एक ही बाइट स्ट्रिंग का हैश बनाते हैं। इसलिए, कच्चे संयोजन का हैश बनाना या उस पर MAC करना किसी टपल को प्रमाणित नहीं करता। यदि पास-पास के फ़ील्ड की लंबाइयाँ अलग-अलग हो सकती हैं, तो हमलावर मूल हैश में टक्कर खोजे बिना बाइट्स को अलग-अलग टपल में बाँट सकता है:<sup>[[8]](#references)[[9]](#references)</sup>

```python
import hashlib

def raw_hash(parts):
    h = hashlib.sha256()
    for part in parts:
        h.update(part)
    return h.digest()

assert raw_hash([b"alice", b"admin"]) == raw_hash([b"aliceadmin", b""])
```

यह तब शोषण योग्य हो जाता है जब सत्यापनकर्ता मानता है कि डाइजेस्ट फ़ील्ड के अर्थ को बाँधता है, लेकिन हमलावर-नियंत्रित इनपुट किसी दूसरे पार्सर या प्रोटोकॉल चरण तक पहुँच सकता है, जो अन्य सीमाएँ निर्धारित करता है। कमिटमेंट के वैकल्पिक ओपनिंग संभव हो सकते हैं और Fiat-Shamir ट्रांसक्रिप्ट की व्याख्या अलग कथनों के रूप में की जा सकती है। HMAC, [हैश लंबाई विस्तार](#hash-length-extension-attack) को रोकता है, लेकिन `HMAC(K, A || B)` में फिर भी टपल-एन्कोडिंग की यह अस्पष्टता रहती है, क्योंकि दोनों टपल के संदेश बाइट्स एक जैसे होते हैं।<sup>[[8]](#references)[[9]](#references)</sup>

यह जाँचने के लिए इस ऑडिट कार्यप्रवाह का उपयोग करें कि क्या अस्पष्ट टपल एन्कोडिंग किसी सुरक्षा सीमा को पार करती है।<sup>[[8]](#references)[[9]](#references)</sup>

1. `HASH(A || B)`, `HMAC(K, A || B)` और दो या अधिक फ़ील्ड पर लगातार किए गए `update()`/`Write()` कॉल खोजें।
2. हमलावर-नियंत्रित या परिवर्तनीय लंबाई वाले हर फ़ील्ड को चिह्नित करें। पूरी संयोजित स्ट्रिंग को अपरिवर्तित रखते हुए हर सीमा के आर-पार बाइट्स को खिसकाकर देखें। खाली फ़ील्ड भी शामिल करें।
3. डिलिमिटर योजनाओं की जाँच करें कि क्या इनपुट में डिलिमिटर बाइट्स आ सकते हैं, एस्केपिंग में असहमति है, या लंबाई केवल कुछ फ़ील्ड के लिए एन्कोड की जाती है।
4. जाँचें कि प्रत्येक उपभोक्ता प्रमाणित बाइट्स को कैसे पार्स करता है। कोई वैकल्पिक विभाजन तभी मायने रखता है जब वह सुरक्षा निर्णय, प्रमाण कथन, रिकॉर्ड, लेन-देन या कमिटमेंट ओपनिंग को बदलता हो। निश्चित-चौड़ाई वाले फ़ील्ड या कैनॉनिकल, इंजेक्टिव सीरियलाइज़ेशन इस विशिष्ट हमले को रोकते हैं।
5. जाँचें कि क्या उसी एन्कोड किए गए डाइजेस्ट को किसी दूसरे प्रोटोकॉल संस्करण, संदेश प्रकार, राउंड या अनुप्रयोग में स्वीकार किया जाता है। कॉल करने वालों के उन्हें अलग रखने पर निर्भर रहने के बजाय, इन संदर्भों को स्पष्ट रूप से बाँधें।

### <span class="translation-source-anchor" id="sequencehash-and-sequencemac"></span>SequenceHash और SequenceMAC

SequenceHash, बाइट स्ट्रिंग के अनुक्रमों के लिए हैश-निरपेक्ष निर्माण है। हर `add()` ऑपरेशन परमाण्विक होता है: यह मान और 16 बाइट का निश्चित, लिटिल-एंडियन लंबाई प्रत्यय इनर हैश में जोड़ता है। खाली मान अलग-अलग ऑब्जेक्ट बने रहते हैं। आउटर हैश लंबाई-विस्तार योग्य इनर स्थिति को उजागर होने से रोकता है, जबकि वैकल्पिक कस्टमाइज़ेशन स्ट्रिंग डोमेन पृथक्करण प्रदान करती है। `add()` को अंतर्निहित हैश API के सामान्य राइट्स से न बदलें।<sup>[[8]](#references)[[9]](#references)</sup>

```python
import sequencehash

h = sequencehash.SequenceHash.new("sha256")
h.add(b"alice")
h.add(b"admin")
digest = h.result_with_customizer(b"example:v1:user-record")
```

कस्टमाइज़र को प्रोटोकॉल की परिभाषा के हिस्से के रूप में चुनें; इसमें अनुप्रयोग, प्रोटोकॉल संस्करण, संदेश प्रकार और राउंड को अलग पहचानने के लिए पर्याप्त जानकारी शामिल होनी चाहिए। SequenceHash के लिए अब भी सभी पक्षों का फ़ील्ड क्रम, बाइट एन्कोडिंग और कैनॉनिकल सीरियलाइज़ेशन पर सहमत होना ज़रूरी है, और यह छूटे हुए फ़ील्ड की रक्षा नहीं कर सकता। पोर्ट्स को C2SP के मध्यवर्ती और अंतिम टेस्ट वेक्टरों के विरुद्ध जाँचना चाहिए।<sup>[[8]](#references)[[11]](#references)</sup>

प्रमाणीकरण के लिए, SequenceMAC वही परमाण्विक एन्कोडिंग और अनुकूलन इंटरफ़ेस प्रदान करता है। इसके लिए कम-से-कम 32 बाइट की कुंजी आवश्यक है। HMAC की कुंजी के पूर्व-प्रसंस्करण के विपरीत, इसके हेडर कुंजी की सटीक लंबाई को प्रतिबद्ध करते हैं: लंबी कच्ची कुंजी उसकी प्रीहैश के बराबर नहीं होती, और शून्य बाइट जोड़ने से कुंजी बदल जाती है। यह अंतर तब मायने रखता है, जब घटक कुंजी के अलग-अलग निरूपण या लंबाई का मेटाडेटा स्वीकार करते हैं।<sup>[[8]](#references)[[9]](#references)</sup>

```python
key = b"\x00" * 32
mac = sequencehash.SequenceMAC.new(key, digestmod="sha256")
mac.add(header_bytes)
mac.add(body_bytes)
tag = mac.result_with_customizer(b"example:v1:request-mac")
```

Python API और इसके समकक्ष Go तथा Rust कार्यान्वयन संदर्भ के रूप में उपलब्ध हैं, लेकिन प्रोटोकॉल कार्यान्वयनों को इस सारांश से एन्कोडिंग दोबारा बनाने के बजाय अद्यतन C2SP विनिर्देश का पालन करना चाहिए।<sup>[[8]](#references)[[10]](#references)</sup>

## <span class="translation-source-anchor" id="password-hashing-and-cracking"></span>पासवर्ड हैशिंग और क्रैकिंग

### <span class="translation-source-anchor" id="first-questions4"></span>शुरुआती सवाल<sup>[[4]](#references)</sup>

- क्या इसमें **सॉल्ट** है? (`salt$hash` फ़ॉर्मैट देखें)
- क्या यह **तेज़ हैश** (MD5/SHA1/SHA256) है या **धीमा KDF** (bcrypt/scrypt/argon2/PBKDF2)?
- क्या आपके पास **फ़ॉर्मैट का संकेत** है (hashcat मोड / John फ़ॉर्मैट)?

### <span class="translation-source-anchor" id="practical-workflow56"></span>व्यावहारिक कार्यप्रवाह<sup>[[5]](#references)[[6]](#references)</sup>

1. हैश की पहचान करें:
   - `hashid <hash>`
   - `hashcat --example-hashes | rg -n "<pattern>"`
2. अगर सॉल्ट नहीं है और हैश आम है: क्रिप्टो कार्यप्रवाह वाले अनुभाग के ऑनलाइन डेटाबेस और पहचान टूल आज़माएँ।
3. अन्यथा, क्रैक करें:
   - `hashcat -m <mode> -a 0 hashes.txt wordlist.txt`
   - `john --wordlist=wordlist.txt --format=<fmt> hashes.txt`

### <span class="translation-source-anchor" id="common-mistakes-you-can-exploit"></span>आम गलतियाँ जिनका फ़ायदा उठाया जा सकता है

- एक ही पासवर्ड कई उपयोगकर्ताओं द्वारा इस्तेमाल किया गया → एक को क्रैक करें, फिर आगे बढ़ें।
- छोटे किए गए हैश / कस्टम ट्रांसफ़ॉर्म → सामान्यीकृत करें और फिर कोशिश करें।
- कमज़ोर KDF पैरामीटर (जैसे, PBKDF2 के कम iteration) → फिर भी क्रैक किए जा सकते हैं।

### <span class="translation-source-anchor" id="chosen-input-bcrypt-oracle-with-an-appended-secret"></span>जोड़कर लगाए गए गुप्त मान के साथ चुने गए इनपुट वाला bcrypt oracle

ऐसा callable helper, जो `bcrypt(user_input || secret)` लौटाता है, जोड़े गए गुप्त मान के बारे में जानकारी उजागर कर सकता है, अगर उसका bcrypt कार्यान्वयन 72 **बाइट** के बाद इनपुट को चुपचाप काट देता हो। UTF-8 में एन्कोड करने से पहले अक्षरों की संख्या पर लगाई गई सीमा, उस बाइट सीमा को लागू नहीं करती: बहु-बाइट अक्षर bcrypt इनपुट को भर सकते हैं और गुप्त मान के केवल छोटे-से उपसर्ग के लिए जगह छोड़ सकते हैं। इसके बाद चुने गए इनपुट और उनसे लौटाए गए हैश, प्रत्याशी प्रत्यय बाइटों की ऑफ़लाइन जाँच संभव बना सकते हैं। इसके लिए helper के इनपुट पर नियंत्रण, उसके सटीक ट्रांसफ़ॉर्म और एन्कोडिंग की जानकारी, और ऐसा कार्यान्वयन ज़रूरी है जो वास्तव में इनपुट काटता हो; केवल callable helper या bcrypt हैश से यह सिलसिला साबित नहीं होता। [pyca/bcrypt के दस्तावेज़ बताते हैं](https://github.com/pyca/bcrypt#maximum-password-length) कि मौजूदा `hashpw`, 72 बाइट से अधिक इनपुट पर त्रुटि देता है, जबकि पहले के व्यवहार में उन्हें चुपचाप काट दिया जाता था। अन्य wrapper लंबे इनपुट को पहले से हैश कर सकते हैं या अस्वीकार कर सकते हैं, इसलिए इनपुट काटे जाने की धारणा बनाने के बजाय इंस्टॉल किए गए कार्यान्वयन की जाँच करें।

किसी पुनर्प्राप्त रहस्य का किसी दूसरे खाते के विरुद्ध उपयोग करने के लिए इस बात का प्रमाण भी आवश्यक है कि उजागर हैश **उसी** रहस्य और रूपांतरण से बनाया गया था, साथ ही एक अलग क्रेडेंशियल या लॉगिन पथ भी। रूट के रूप में चलने वाले हैशिंग सहायक की समीक्षा ओरेकल के रूप में तभी की जानी चाहिए, जब कम विशेषाधिकार वाला उपयोगकर्ता प्रभावी नीति के तहत उसे चला सके; निष्क्रिय होस्ट गणना के लिए उसे कॉल करना या चुने हुए पासवर्ड भेजना आवश्यक नहीं है।

## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [SkullSecurity - हैश लंबाई-विस्तार हमलों के बारे में वह सब कुछ जो आपको जानना चाहिए](https://www.skullsecurity.org/2012/everything-you-need-to-know-about-hash-length-extension-attacks)
- [2] [NIST FIPS 198-1 - कीड-हैश संदेश प्रमाणीकरण कोड](https://csrc.nist.gov/pubs/fips/198-1/final)
- [3] [hash_extender](https://github.com/iagox86/hash_extender)
- [4] [OWASP पासवर्ड स्टोरेज चीट शीट](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
- [5] [Hashcat के उदाहरण हैश](https://hashcat.net/wiki/doku.php?id=example_hashes)
- [6] [John the Ripper के कमांड-लाइन विकल्प](https://www.openwall.com/john/doc/OPTIONS.shtml)
- [7] [PyPI: `hashpumpy` HashPump के लिए Python बाइंडिंग](https://pypi.org/project/hashpumpy/)
- [8] [C2SP - SequenceHash और SequenceMAC विनिर्देश](https://c2sp.org/sequencehash)
- [9] [Trail of Bits - SequenceHash: हम सभी के लिए मल्टीहैशिंग](https://blog.trailofbits.com/2026/10/02/sequencehash-multihashing-for-the-rest-of-us/)
- [10] [Trail of Bits - SequenceHash का Python कार्यान्वयन](https://github.com/trailofbits/sequencehash-py)
- [11] [C2SP CCTV - SequenceHash परीक्षण वेक्टर](https://github.com/C2SP/CCTV/tree/main/sequencehash)
