# <span class="translation-source-anchor" id="macos-thread-injection-via-task-port"></span>टास्क पोर्ट के ज़रिए macOS थ्रेड इंजेक्शन

{{#include ../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="code"></span>कोड

- [https://github.com/bazad/threadexec](https://github.com/bazad/threadexec)
- [https://gist.github.com/knightsc/bd6dfeccb02b77eb6409db5601dcef36](https://gist.github.com/knightsc/bd6dfeccb02b77eb6409db5601dcef36)

## <span class="translation-source-anchor" id="1-thread-hijacking"></span>1. थ्रेड हाइजैक करना

शुरुआत में, रिमोट टास्क से थ्रेड सूची प्राप्त करने के लिए टास्क पोर्ट पर `task_threads()` फ़ंक्शन को कॉल किया जाता है। हाइजैक करने के लिए एक थ्रेड चुना जाता है। यह तरीका पारंपरिक कोड-इंजेक्शन विधियों से अलग है, क्योंकि `thread_create_running()` को ब्लॉक करने वाले सुरक्षा उपाय के कारण नया रिमोट थ्रेड बनाना प्रतिबंधित है।<sup>[[1]](#references)</sup>

थ्रेड को नियंत्रित करने के लिए, `thread_suspend()` को कॉल करके उसका निष्पादन रोक दिया जाता है।<sup>[[1]](#references)</sup>

रिमोट थ्रेड पर केवल उसे **रोकने** और **शुरू करने** के साथ-साथ उसके रजिस्टर मानों को **पढ़ने**/**बदलने** की कार्रवाइयों की अनुमति है। रिमोट फ़ंक्शन कॉल शुरू करने के लिए, रजिस्टर `x0` से `x7` तक में **आर्ग्युमेंट** सेट किए जाते हैं, `pc` को लक्षित फ़ंक्शन पर सेट किया जाता है, और थ्रेड को फिर से शुरू किया जाता है। फ़ंक्शन से लौटने के बाद थ्रेड को क्रैश होने से बचाने के लिए, उसकी वापसी का पता लगाना आवश्यक है।<sup>[[1]](#references)</sup>

एक तरीका है, `thread_set_exception_ports()` का उपयोग करके रिमोट थ्रेड के लिए **एक्सेप्शन हैंडलर** रजिस्टर करना और फ़ंक्शन कॉल से पहले `lr` रजिस्टर को अमान्य पते पर सेट करना। इससे फ़ंक्शन का निष्पादन पूरा होने पर एक एक्सेप्शन ट्रिगर होता है और एक्सेप्शन पोर्ट पर संदेश भेजा जाता है, जिससे रिटर्न वैल्यू प्राप्त करने के लिए थ्रेड की स्थिति की जाँच की जा सकती है। वैकल्पिक रूप से, Ian Beer के *triple_fetch* एक्सप्लॉइट से अपनाए गए तरीके में, `lr` को अनंत लूप पर सेट किया जाता है; फिर थ्रेड के रजिस्टरों की लगातार निगरानी की जाती है, जब तक `pc` उस निर्देश की ओर संकेत न करे।<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="2-mach-ports-for-communication"></span>2. संचार के लिए Mach पोर्ट

अगले चरण में रिमोट थ्रेड के साथ संचार को सुगम बनाने के लिए Mach पोर्ट स्थापित किए जाते हैं। ये पोर्ट टास्कों के बीच मनमाने सेंड/रिसीव अधिकारों के हस्तांतरण में अहम भूमिका निभाते हैं।<sup>[[1]](#references)</sup>

दो-तरफ़ा संचार के लिए, दो Mach रिसीव अधिकार बनाए जाते हैं: एक स्थानीय टास्क में और दूसरा रिमोट टास्क में। इसके बाद, प्रत्येक पोर्ट का एक सेंड अधिकार दूसरे टास्क को हस्तांतरित किया जाता है, जिससे संदेशों का आदान-प्रदान संभव होता है।<sup>[[1]](#references)</sup>

स्थानीय पोर्ट की बात करें तो, रिसीव अधिकार स्थानीय टास्क के पास होता है। पोर्ट को `mach_port_allocate()` से बनाया जाता है। चुनौती इस पोर्ट का सेंड अधिकार रिमोट टास्क में स्थानांतरित करने की है।<sup>[[1]](#references)</sup>

एक तरीका है `thread_set_special_port()` का उपयोग करके स्थानीय पोर्ट का सेंड अधिकार रिमोट थ्रेड के `THREAD_KERNEL_PORT` में रखना। फिर रिमोट थ्रेड को सेंड अधिकार प्राप्त करने के लिए `mach_thread_self()` कॉल करने का निर्देश दिया जाता है।<sup>[[1]](#references)</sup>

रिमोट पोर्ट के लिए, प्रक्रिया मूलतः उलटी होती है। रिमोट थ्रेड को `mach_reply_port()` के ज़रिए Mach पोर्ट बनाने का निर्देश दिया जाता है (क्योंकि रिटर्न करने के तरीके के कारण `mach_port_allocate()` उपयुक्त नहीं है)। पोर्ट बन जाने पर, सेंड अधिकार स्थापित करने के लिए रिमोट थ्रेड में `mach_port_insert_right()` कॉल किया जाता है। फिर इस अधिकार को `thread_set_special_port()` का उपयोग करके कर्नेल में सुरक्षित रखा जाता है। स्थानीय टास्क में लौटकर, रिमोट टास्क में नए बनाए गए Mach पोर्ट का सेंड अधिकार प्राप्त करने के लिए रिमोट थ्रेड पर `thread_get_special_port()` का उपयोग किया जाता है।<sup>[[1]](#references)</sup>

इन चरणों को पूरा करने से Mach पोर्ट स्थापित हो जाते हैं और दो-तरफ़ा संचार की नींव तैयार होती है।<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="3-basic-memory-readwrite-primitives"></span>3. मेमोरी पढ़ने/लिखने की मूलभूत सुविधाएँ

इस अनुभाग में, बुनियादी मेमोरी पढ़ने/लिखने की सुविधाएँ स्थापित करने के लिए एक्ज़ीक्यूट प्रिमिटिव के उपयोग पर ध्यान दिया गया है। ये शुरुआती चरण रिमोट प्रक्रिया पर अधिक नियंत्रण पाने के लिए बेहद महत्वपूर्ण हैं, हालाँकि इस चरण के प्रिमिटिव बहुत अधिक काम नहीं आएँगे। जल्द ही, इन्हें और उन्नत संस्करणों में अपग्रेड किया जाएगा।<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="memory-reading-and-writing-using-the-execute-primitive"></span>एक्ज़िक्यूट प्रिमिटिव का उपयोग करके मेमोरी पढ़ना और लिखना

लक्ष्य विशिष्ट फ़ंक्शनों का उपयोग करके मेमोरी पढ़ना और लिखना है। **मेमोरी पढ़ने** के लिए:

```c
uint64_t read_func(uint64_t *address) {
    return *address;
}
```

**मेमोरी लिखने** के लिए:

```c
void write_func(uint64_t *address, uint64_t value) {
    *address = value;
}
```

ये फ़ंक्शन निम्नलिखित असेंबली के अनुरूप हैं:

```
_read_func:
    ldr x0, [x0]
    ret
_write_func:
    str x1, [x0]
    ret
```

### <span class="translation-source-anchor" id="identifying-suitable-functions"></span>उपयुक्त फ़ंक्शनों की पहचान करना

सामान्य लाइब्रेरीज़ की जाँच में इन ऑपरेशनों के लिए उपयुक्त विकल्प मिले:<sup>[[1]](#references)</sup>

1. **मेमोरी पढ़ना — `property_getName()`** (libobjc):

```c
const char *property_getName(objc_property_t prop) {
    return prop->name;
}
```

2. **मेमोरी लिखना — `_xpc_int64_set_value()`** (libxpc):

```c
__xpc_int64_set_value:
    str x1, [x0, #0x18]
    ret
```

किसी भी पते पर 64-बिट लिखने के लिए:

```c
_xpc_int64_set_value(address - 0x18, value);
```

इन प्रिमिटिव के स्थापित हो जाने के बाद, साझा मेमोरी बनाने का रास्ता खुलता है, जो रिमोट प्रक्रिया को नियंत्रित करने की दिशा में एक महत्वपूर्ण प्रगति है।<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="4-shared-memory-setup"></span>4. साझा मेमोरी सेटअप

उद्देश्य स्थानीय और रिमोट टास्क के बीच साझा मेमोरी स्थापित करना है, जिससे डेटा ट्रांसफ़र सरल हो और कई आर्ग्युमेंट वाले फ़ंक्शनों को कॉल करना संभव हो। इस तरीके में `libxpc` और इसके `OS_xpc_shmem` ऑब्जेक्ट प्रकार का उपयोग किया जाता है, जो Mach मेमोरी एंट्रीज़ पर आधारित है।<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="process-overview"></span>प्रक्रिया का अवलोकन

1. **मेमोरी आवंटन**
   * `mach_vm_allocate()` का उपयोग करके साझा करने के लिए मेमोरी आवंटित करें।  
   * आवंटित क्षेत्र के लिए `OS_xpc_shmem` ऑब्जेक्ट बनाने हेतु `xpc_shmem_create()` का उपयोग करें।
2. **रिमोट प्रक्रिया में साझा मेमोरी बनाना**
   * रिमोट प्रक्रिया में `OS_xpc_shmem` ऑब्जेक्ट के लिए मेमोरी आवंटित करें (`remote_malloc`)।  
   * स्थानीय टेम्पलेट ऑब्जेक्ट की कॉपी करें; ऑफ़सेट `0x18` पर एम्बेड किए गए Mach send right को ठीक करना अभी बाकी है।
3. **Mach मेमोरी एंट्री को ठीक करना**
   * `thread_set_special_port()` के साथ एक send right डालें और `0x18` फ़ील्ड को रिमोट एंट्री के नाम से ओवरराइट करें।
4. **अंतिम चरण**
   * रिमोट ऑब्जेक्ट को मान्य करें और `xpc_shmem_remote()` पर रिमोट कॉल करके उसे मैप करें।

## <span class="translation-source-anchor" id="5-achieving-full-control"></span>5. पूर्ण नियंत्रण प्राप्त करना

मनमाना कोड निष्पादन और साझा-मेमोरी बैक-चैनल उपलब्ध होने के बाद, लक्ष्य प्रक्रिया पर आपका प्रभावी रूप से पूरा नियंत्रण होता है:<sup>[[1]](#references)</sup>

* **मेमोरी में मनमाना पढ़ना/लिखना** — स्थानीय और साझा क्षेत्रों के बीच `memcpy()` का उपयोग करें।  
* **8 से अधिक आर्ग्युमेंट वाले फ़ंक्शन कॉल** — arm64 कॉलिंग कन्वेंशन के अनुसार अतिरिक्त आर्ग्युमेंट स्टैक पर रखें।  
* **Mach पोर्ट ट्रांसफ़र** — स्थापित पोर्ट के ज़रिए Mach संदेशों में अधिकार पास करें।  
* **फ़ाइल-डिस्क्रिप्टर ट्रांसफ़र** — fileports का उपयोग करें (*triple_fetch* देखें)।

आसानी से दोबारा इस्तेमाल के लिए यह सब [`threadexec`](https://github.com/bazad/threadexec) लाइब्रेरी में समाहित है।

---

## <span class="translation-source-anchor" id="6-apple-silicon-arm64e-nuances"></span>6. Apple Silicon (arm64e) की बारीकियाँ

Apple Silicon डिवाइसों (arm64e) पर **पॉइंटर ऑथेंटिकेशन कोड (PAC)** सभी रिटर्न एड्रेस और कई फ़ंक्शन पॉइंटर को सुरक्षित रखते हैं। थ्रेड-हाइजैकिंग की वे तकनीकें जो *मौजूदा कोड का पुनः उपयोग* करती हैं, काम करती रहती हैं, क्योंकि `lr`/`pc` में मौजूद मूल मानों पर पहले से ही मान्य PAC हस्ताक्षर होते हैं। समस्याएँ तब आती हैं, जब आप हमलावर के नियंत्रण वाली मेमोरी पर जंप करने की कोशिश करते हैं:

1. लक्ष्य के भीतर निष्पादन योग्य मेमोरी आवंटित करें (रिमोट `mach_vm_allocate` + `mprotect(PROT_EXEC)`)।
2. अपना पेलोड कॉपी करें।
3. *रिमोट* प्रक्रिया के भीतर पॉइंटर पर हस्ताक्षर करें:

```c
uint64_t ptr = (uint64_t)payload;
ptr = ptrauth_sign_unauthenticated((void*)ptr, ptrauth_key_asia, 0);
```

4. हाइजैक किए गए थ्रेड की स्थिति में `pc = ptr` सेट करें।

वैकल्पिक रूप से, मौजूदा गैजेट/फ़ंक्शन की चेन बनाकर PAC के अनुरूप रहें (पारंपरिक ROP)।

## <span class="translation-source-anchor" id="7-detection--hardening-with-endpointsecurity"></span>7. EndpointSecurity के ज़रिए पहचान और सुरक्षा मज़बूत करना

**EndpointSecurity (ES)** फ़्रेमवर्क कर्नेल इवेंट उपलब्ध कराता है, जिनकी मदद से डिफ़ेंडर थ्रेड-इंजेक्शन के प्रयासों पर नज़र रख सकते हैं या उन्हें रोक सकते हैं:

* `ES_EVENT_TYPE_AUTH_GET_TASK` – तब ट्रिगर होता है, जब कोई प्रक्रिया किसी अन्य टास्क के पोर्ट का अनुरोध करती है (जैसे, `task_for_pid()`)।
* `ES_EVENT_TYPE_NOTIFY_REMOTE_THREAD_CREATE` – जब भी किसी *अलग* टास्क में थ्रेड बनाया जाता है, यह इवेंट भेजा जाता है।<sup>[[3]](#references)</sup>
* `ES_EVENT_TYPE_NOTIFY_THREAD_SET_STATE` (macOS 14 Sonoma में जोड़ा गया) – मौजूदा थ्रेड के रजिस्टरों में बदलाव को दर्शाता है।

रिमोट-थ्रेड इवेंट प्रिंट करने वाला न्यूनतम Swift क्लाइंट:

```swift
import EndpointSecurity

let client = try! ESClient(subscriptions: [.notifyRemoteThreadCreate]) {
    (_, msg) in
    if let evt = msg.remoteThreadCreate {
        print("[ALERT] remote thread in pid \(evt.target.pid) by pid \(evt.thread.pid)")
    }
}
RunLoop.main.run()
```

**osquery** ≥ 5.8 से क्वेरी करना:

```sql
SELECT target_pid, source_pid, target_path
FROM es_process_events
WHERE event_type = 'REMOTE_THREAD_CREATE';
```

### <span class="translation-source-anchor" id="hardened-runtime-considerations"></span>हार्डन्ड रनटाइम संबंधी विचार

अपने एप्लिकेशन को `com.apple.security.get-task-allow` एंटाइटलमेंट के **बिना** वितरित करने से गैर-रूट हमलावर उसका टास्क पोर्ट प्राप्त नहीं कर पाते। सिस्टम इंटेग्रिटी प्रोटेक्शन (SIP) अब भी कई Apple बाइनरी तक पहुँच रोकता है, लेकिन तृतीय-पक्ष सॉफ़्टवेयर को स्पष्ट रूप से इससे बाहर निकलना होगा।

## <span class="translation-source-anchor" id="8-recent-public-tooling-2023-2025"></span>8. हालिया सार्वजनिक टूलिंग (2023-2025)

| टूल | वर्ष | टिप्पणियाँ |
|------|------|---------|
| [`task_vaccine`](https://github.com/rodionovd/task_vaccine) | 2023 | Ventura/Sonoma पर PAC-जागरूक थ्रेड हाइजैकिंग प्रदर्शित करने वाला कॉम्पैक्ट PoC<sup>[[2]](#references)</sup> |
| `remote_thread_es` | 2024 | कई EDR विक्रेताओं द्वारा `REMOTE_THREAD_CREATE` इवेंट दिखाने के लिए इस्तेमाल किया जाने वाला EndpointSecurity हेल्पर |

> इन प्रोजेक्ट के सोर्स कोड को पढ़ना macOS 13/14 में हुए API बदलावों को समझने और Intel ↔ Apple Silicon पर संगत बने रहने के लिए उपयोगी है।

## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [task_threads() से प्लेटफ़ॉर्म बाइनरी प्रतिबंधों को दरकिनार करना - bazad.github.io](https://bazad.github.io/2018/10/bypassing-platform-binary-task-threads/)
- [2] [rodionovd/task_vaccine - गिटहब](https://github.com/rodionovd/task_vaccine)
- [3] [ES_EVENT_TYPE_NOTIFY_REMOTE_THREAD_CREATE - Apple डेवलपर दस्तावेज़](https://developer.apple.com/documentation/endpointsecurity/es_event_type_notify_remote_thread_create)

{{#include ../../../../banners/hacktricks-training.md}}
