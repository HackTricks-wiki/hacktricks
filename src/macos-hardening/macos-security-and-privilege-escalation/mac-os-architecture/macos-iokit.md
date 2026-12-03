# macOS IOKit

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>मूल जानकारी

I/O Kit, XNU कर्नेल में एक ओपन-सोर्स, ऑब्जेक्ट-ओरिएंटेड **डिवाइस-ड्राइवर फ़्रेमवर्क** है, जो **डायनेमिक रूप से लोड होने वाले डिवाइस ड्राइवरों** को संभालता है। यह कर्नेल में चलते-चलते मॉड्यूलर कोड जोड़ने की सुविधा देता है और विविध हार्डवेयर का समर्थन करता है।

IOKit ड्राइवर मूलतः **कर्नेल से फ़ंक्शन एक्सपोर्ट** करते हैं। इन फ़ंक्शन के पैरामीटर के **प्रकार** **पहले से परिभाषित** होते हैं और उनकी पुष्टि की जाती है। इसके अलावा, XPC की तरह, IOKit भी **Mach संदेशों के ऊपर** मौजूद एक और परत है।

**IOKit XNU कर्नेल कोड** Apple द्वारा [https://github.com/apple-oss-distributions/xnu/tree/main/iokit](https://github.com/apple-oss-distributions/xnu/tree/main/iokit) में ओपन-सोर्स किया गया है। इसके अलावा, यूज़र स्पेस के IOKit घटक भी ओपन-सोर्स हैं [https://github.com/opensource-apple/IOKitUser](https://github.com/opensource-apple/IOKitUser)।

हालाँकि, **कोई भी IOKit ड्राइवर** ओपन-सोर्स नहीं है। फिर भी, कभी-कभी ड्राइवर की किसी रिलीज़ में ऐसे सिंबल शामिल हो सकते हैं जिनसे उसे डीबग करना आसान हो जाता है। [**यहाँ देखें कि फ़र्मवेयर से ड्राइवर एक्सटेंशन कैसे प्राप्त करें**](macos-kernel-extensions.md#download)**।**

यह **C++** में लिखा गया है। आप C++ के डिमैंगल किए हुए सिंबल इस तरह प्राप्त कर सकते हैं:

```bash
# Get demangled symbols
nm -C com.apple.driver.AppleJPEGDriver

# Demangled symbols from stdin
c++filt
__ZN16IOUserClient202222dispatchExternalMethodEjP31IOExternalMethodArgumentsOpaquePK28IOExternalMethodDispatch2022mP8OSObjectPv
IOUserClient2022::dispatchExternalMethod(unsigned int, IOExternalMethodArgumentsOpaque*, IOExternalMethodDispatch2022 const*, unsigned long, OSObject*, void*)
```

> [!CAUTION]
> IOKit के **एक्सपोज़ किए गए फ़ंक्शन** तब **अतिरिक्त सुरक्षा जाँच** कर सकते हैं, जब कोई क्लाइंट फ़ंक्शन को कॉल करने की कोशिश करता है। लेकिन ध्यान दें कि ऐप्स आमतौर पर **सैंडबॉक्स** के कारण उन IOKit फ़ंक्शन तक ही पहुँच सकते हैं जिनकी उन्हें **अनुमति** है।

## <span class="translation-source-anchor" id="drivers"></span>ड्राइवर

macOS में वे यहाँ स्थित हैं:

- **`/System/Library/Extensions`**
  - OS X ऑपरेटिंग सिस्टम में शामिल KEXT फ़ाइलें।
- **`/Library/Extensions`**
  - तृतीय-पक्ष सॉफ़्टवेयर द्वारा इंस्टॉल की गई KEXT फ़ाइलें।

iOS में वे यहाँ स्थित हैं:

- **`/System/Library/Extensions`**

```bash
#Use kextstat to print the loaded drivers
kextstat
Executing: /usr/bin/kmutil showloaded
No variant specified, falling back to release
Index Refs Address            Size       Wired      Name (Version) UUID <Linked Against>
    1  142 0                  0          0          com.apple.kpi.bsd (20.5.0) 52A1E876-863E-38E3-AC80-09BBAB13B752 <>
    2   11 0                  0          0          com.apple.kpi.dsep (20.5.0) 52A1E876-863E-38E3-AC80-09BBAB13B752 <>
    3  170 0                  0          0          com.apple.kpi.iokit (20.5.0) 52A1E876-863E-38E3-AC80-09BBAB13B752 <>
    4    0 0                  0          0          com.apple.kpi.kasan (20.5.0) 52A1E876-863E-38E3-AC80-09BBAB13B752 <>
    5  175 0                  0          0          com.apple.kpi.libkern (20.5.0) 52A1E876-863E-38E3-AC80-09BBAB13B752 <>
    6  154 0                  0          0          com.apple.kpi.mach (20.5.0) 52A1E876-863E-38E3-AC80-09BBAB13B752 <>
    7   88 0                  0          0          com.apple.kpi.private (20.5.0) 52A1E876-863E-38E3-AC80-09BBAB13B752 <>
    8  106 0                  0          0          com.apple.kpi.unsupported (20.5.0) 52A1E876-863E-38E3-AC80-09BBAB13B752 <>
    9    2 0xffffff8003317000 0xe000     0xe000     com.apple.kec.Libm (1) 6C1342CC-1D74-3D0F-BC43-97D5AD38200A <5>
   10   12 0xffffff8003544000 0x92000    0x92000    com.apple.kec.corecrypto (11.1) F5F1255F-6552-3CF4-A9DB-D60EFDEB4A9A <8 7 6 5 3 1>
```

नंबर 9 तक सूचीबद्ध ड्राइवर **पते 0 पर लोड** होते हैं। इसका मतलब है कि वे असली ड्राइवर नहीं, बल्कि **कर्नेल का हिस्सा हैं और उन्हें अनलोड नहीं किया जा सकता**।

विशिष्ट एक्सटेंशन खोजने के लिए आप इसका उपयोग कर सकते हैं:

```bash
kextfind -bundle-id com.apple.iokit.IOReportFamily #Search by full bundle-id
kextfind -bundle-id -substring IOR #Search by substring in bundle-id
```

कर्नेल एक्सटेंशन लोड और अनलोड करने के लिए यह करें:

```bash
kextload com.apple.iokit.IOReportFamily
kextunload com.apple.iokit.IOReportFamily
```

## IORegistry

**IORegistry** , macOS और iOS में IOKit फ़्रेमवर्क का एक अहम हिस्सा है। यह सिस्टम के हार्डवेयर कॉन्फ़िगरेशन और स्थिति को दर्शाने वाले डेटाबेस के रूप में काम करता है। यह **सिस्टम पर लोड हुए सभी हार्डवेयर और ड्राइवरों को दर्शाने वाली ऑब्जेक्टों का पदानुक्रमित संग्रह है** , साथ ही उनके आपसी संबंधों को भी दर्शाता है।

IORegistry को पाने के लिए **`ioreg`** CLI का इस्तेमाल करें और कंसोल से उसका निरीक्षण करें (iOS के लिए खास तौर पर उपयोगी)।

```bash
ioreg -l #List all
ioreg -w 0 #Not cut lines
ioreg -p <plane> #Check other plane
```

आप **`IORegistryExplorer`** को **Xcode के अतिरिक्त टूल्स** में से [**https://developer.apple.com/download/all/**](https://developer.apple.com/download/all/) डाउनलोड करके **macOS IORegistry** का **ग्राफ़िकल** इंटरफ़ेस के ज़रिए निरीक्षण कर सकते हैं।

<figure><img src="../../../images/image (1167).png" alt="" width="563"><figcaption></figcaption></figure>

IORegistryExplorer में, IORegistry की अलग-अलग ऑब्जेक्टों के बीच संबंधों को व्यवस्थित करने और दिखाने के लिए "प्लेन्स" का उपयोग किया जाता है। हर प्लेन किसी खास प्रकार के संबंध या सिस्टम के हार्डवेयर और ड्राइवर कॉन्फ़िगरेशन के किसी विशेष दृश्य को दर्शाता है। यहाँ कुछ सामान्य प्लेन दिए गए हैं, जिनका सामना आपको IORegistryExplorer में हो सकता है:

1. **IOService Plane**: यह सबसे सामान्य प्लेन है, जो ड्राइवरों और नब्स (ड्राइवरों के बीच संचार चैनल) का प्रतिनिधित्व करने वाले सर्विस ऑब्जेक्ट दिखाता है। यह इन ऑब्जेक्ट के बीच प्रदाता-क्लाइंट संबंधों को दर्शाता है।
2. **IODeviceTree Plane**: यह प्लेन सिस्टम से जुड़े उपकरणों के बीच भौतिक कनेक्शन दर्शाता है। इसका उपयोग अक्सर USB या PCI जैसी बसों से जुड़े उपकरणों के पदानुक्रम को दिखाने के लिए किया जाता है।
3. **IOPower Plane**: यह पावर प्रबंधन के संदर्भ में ऑब्जेक्ट और उनके संबंधों को दिखाता है। इससे पता चल सकता है कि कौन-से ऑब्जेक्ट दूसरों की पावर स्थिति को प्रभावित कर रहे हैं; यह पावर-संबंधी समस्याओं को डीबग करने में उपयोगी है।
4. **IOUSB Plane**: यह विशेष रूप से USB उपकरणों और उनके संबंधों पर केंद्रित है, और USB हब तथा उनसे जुड़े उपकरणों का पदानुक्रम दिखाता है।
5. **IOAudio Plane**: यह प्लेन सिस्टम के भीतर ऑडियो उपकरणों और उनके संबंधों को दर्शाता है।
6. ...

## <span class="translation-source-anchor" id="driver-comm-code-example"></span>ड्राइवर कम्युनिकेशन कोड का उदाहरण

निम्न कोड IOKit सर्विस `YourServiceNameHere` से कनेक्ट होता है और selector 0 को कॉल करता है:

- यह सर्विस प्राप्त करने के लिए पहले **`IOServiceMatching`** और **`IOServiceGetMatchingServices`** को कॉल करता है।
- इसके बाद **`IOServiceOpen`** को कॉल करके कनेक्शन स्थापित करता है।
- और अंत में, selector 0 बताते हुए **`IOConnectCallScalarMethod`** से एक फ़ंक्शन को कॉल करता है (selector वह संख्या है जो उस फ़ंक्शन को दी गई होती है जिसे आप कॉल करना चाहते हैं)।

<details>
<summary>ड्राइवर के selector को यूज़र-स्पेस से कॉल करने का उदाहरण</summary>

```objectivec
#import <Foundation/Foundation.h>
#import <IOKit/IOKitLib.h>

int main(int argc, const char * argv[]) {
    @autoreleasepool {
        // Get a reference to the service using its name
        CFMutableDictionaryRef matchingDict = IOServiceMatching("YourServiceNameHere");
        if (matchingDict == NULL) {
            NSLog(@"Failed to create matching dictionary");
            return -1;
        }

        // Obtain an iterator over all matching services
        io_iterator_t iter;
        kern_return_t kr = IOServiceGetMatchingServices(kIOMasterPortDefault, matchingDict, &iter);
        if (kr != KERN_SUCCESS) {
            NSLog(@"Failed to get matching services");
            return -1;
        }

        // Get a reference to the first service (assuming it exists)
        io_service_t service = IOIteratorNext(iter);
        if (!service) {
            NSLog(@"No matching service found");
            IOObjectRelease(iter);
            return -1;
        }

        // Open a connection to the service
        io_connect_t connect;
        kr = IOServiceOpen(service, mach_task_self(), 0, &connect);
        if (kr != KERN_SUCCESS) {
            NSLog(@"Failed to open service");
            IOObjectRelease(service);
            IOObjectRelease(iter);
            return -1;
        }

        // Call a method on the service
        // Assume the method has a selector of 0, and takes no arguments
        kr = IOConnectCallScalarMethod(connect, 0, NULL, 0, NULL, NULL);
        if (kr != KERN_SUCCESS) {
            NSLog(@"Failed to call method");
        }

        // Cleanup
        IOServiceClose(connect);
        IOObjectRelease(service);
        IOObjectRelease(iter);
    }
    return 0;
}
```

</details>

**अन्य** फ़ंक्शन भी हैं, जिनका उपयोग **`IOConnectCallScalarMethod`** के अलावा IOKit फ़ंक्शन कॉल करने के लिए किया जा सकता है, जैसे **`IOConnectCallMethod`**, **`IOConnectCallStructMethod`**...

## <span class="translation-source-anchor" id="reversing-driver-entrypoint"></span>ड्राइवर के एंट्रीपॉइंट को रिवर्स इंजीनियर करना

उदाहरण के लिए, आप इन्हें [**फ़र्मवेयर इमेज (ipsw)**](macos-kernel-extensions.md#download) से प्राप्त कर सकते हैं। फिर इसे अपने पसंदीदा डीकंपाइलर में लोड करें।

आप **`externalMethod`** फ़ंक्शन को डीकंपाइल करना शुरू कर सकते हैं, क्योंकि यही ड्राइवर फ़ंक्शन कॉल प्राप्त करेगा और सही फ़ंक्शन को कॉल करेगा:

<figure><img src="../../../images/image (1168).png" alt="" width="315"><figcaption></figcaption></figure>

<figure><img src="../../../images/image (1169).png" alt=""><figcaption></figcaption></figure>

उस भद्दे अनमैंगल किए गए कॉल का अर्थ है:

```cpp
IOUserClient2022::dispatchExternalMethod(unsigned int, IOExternalMethodArgumentsOpaque*, IOExternalMethodDispatch2022 const*, unsigned long, OSObject*, void*)
```

ध्यान दें कि पिछली परिभाषा में **`self`** पैरामीटर छूट गया है; सही परिभाषा यह होगी:

```cpp
IOUserClient2022::dispatchExternalMethod(self, unsigned int, IOExternalMethodArgumentsOpaque*, IOExternalMethodDispatch2022 const*, unsigned long, OSObject*, void*)
```

दरअसल, असली परिभाषा आपको यहाँ मिल सकती है: [https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/Kernel/IOUserClient.cpp#L6388](https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/Kernel/IOUserClient.cpp#L6388)

```cpp
IOUserClient2022::dispatchExternalMethod(uint32_t selector, IOExternalMethodArgumentsOpaque *arguments,
    const IOExternalMethodDispatch2022 dispatchArray[], size_t dispatchArrayCount,
    OSObject * target, void * reference)
```

इस जानकारी के साथ, Ctrl+Right → `Edit function signature` चुनकर ज्ञात प्रकार सेट करें:

<figure><img src="../../../images/image (1174).png" alt=""><figcaption></figcaption></figure>

डीकंपाइल किया गया नया कोड इस तरह दिखेगा:

<figure><img src="../../../images/image (1175).png" alt=""><figcaption></figcaption></figure>

अगले चरण के लिए, हमें **`IOExternalMethodDispatch2022`** struct परिभाषित करना होगा। यह [https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/IOKit/IOUserClient.h#L168-L176](https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/IOKit/IOUserClient.h#L168-L176) में ओपन सोर्स है; आप इसे परिभाषित कर सकते हैं:

<figure><img src="../../../images/image (1170).png" alt=""><figcaption></figcaption></figure>

अब, `(IOExternalMethodDispatch2022 *)&sIOExternalMethodArray` को देखते हुए, आपको बहुत-सा डेटा दिखाई देगा:

<figure><img src="../../../images/image (1176).png" alt="" width="563"><figcaption></figcaption></figure>

डेटा प्रकार को **`IOExternalMethodDispatch2022:`** में बदलें

<figure><img src="../../../images/image (1177).png" alt="" width="375"><figcaption></figcaption></figure>

बदलाव के बाद:

<figure><img src="../../../images/image (1179).png" alt="" width="563"><figcaption></figcaption></figure>

और अब जब हम वहाँ हैं, तो हमारे पास **7 तत्वों की एक सरणी** है (अंतिम डीकंपाइल किए गए कोड की जाँच करें); 7 तत्वों की सरणी बनाने के लिए क्लिक करें:

<figure><img src="../../../images/image (1180).png" alt="" width="563"><figcaption></figcaption></figure>

सरणी बनने के बाद, आप सभी निर्यात किए गए फ़ंक्शन देख सकते हैं:

<figure><img src="../../../images/image (1181).png" alt=""><figcaption></figcaption></figure>

> [!TIP]
> अगर आपको याद हो, यूज़र स्पेस से किसी **निर्यात किए गए** फ़ंक्शन को **कॉल** करने के लिए हमें फ़ंक्शन का नाम नहीं, बल्कि **सेलेक्टर नंबर** कॉल करना होता है। यहाँ आप देख सकते हैं कि सेलेक्टर **0** फ़ंक्शन **`initializeDecoder`** है, सेलेक्टर **1** **`startDecoder`** है, सेलेक्टर **2** **`initializeEncoder`** है...

## <span class="translation-source-anchor" id="recent-iokit-attack-surface-20232025"></span>हाल के IOKit आक्रमण सतह (2023–2025)

- **IOHIDFamily के ज़रिए कीस्ट्रोक कैप्चर** – CVE-2024-27799 (14.5) से पता चला कि उदार अनुमति वाला `IOHIDSystem` क्लाइंट सुरक्षित इनपुट चालू होने पर भी HID इवेंट हासिल कर सकता है; सुनिश्चित करें कि `externalMethod` हैंडलर केवल यूज़र-क्लाइंट प्रकार पर निर्भर रहने के बजाय एंटाइटलमेंट लागू करें।<sup>[[2]](#references)</sup>
- **IOGPUFamily मेमोरी करप्शन** – CVE-2024-44197 और CVE-2025-24257 ने सैंडबॉक्स किए गए ऐप्स से पहुँच योग्य OOB राइट्स को ठीक किया, जो GPU यूज़र क्लाइंट को गलत प्रारूप वाला परिवर्तनीय-लंबाई डेटा भेजते हैं; आम बग `IOConnectCallStructMethod` तर्कों के आसपास अपर्याप्त सीमाएँ तय करना है।<sup>[[1]](#references)</sup>
- **पुरानी कीस्ट्रोक निगरानी** – CVE-2023-42891 (14.2) ने पुष्टि की कि HID यूज़र क्लाइंट अब भी सैंडबॉक्स से बच निकलने का माध्यम हैं; कीबोर्ड/इवेंट क्यू उजागर करने वाले किसी भी ड्राइवर को फ़ज़ करें।<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="quick-triage--fuzzing-tips"></span>त्वरित ट्रायेज और फ़ज़िंग के सुझाव

- फ़ज़र के लिए शुरुआती इनपुट तैयार करने हेतु यूज़र-लैंड से किसी यूज़र क्लाइंट के सभी बाहरी मेथड सूचीबद्ध करें:

```bash
# list selectors for a service
python3 - <<'PY'
from ioreg import IORegistry
svc = 'IOHIDSystem'
reg = IORegistry()
obj = reg.get_service(svc)
for sel, name in obj.external_methods():
    print(f"{sel:02d} {name}")
PY
```

- रिवर्स इंजीनियरिंग के दौरान `IOExternalMethodDispatch2022` की गणनाओं पर ध्यान दें। हालिया CVE में एक आम बग पैटर्न है कि `structureInputSize`/`structureOutputSize` वास्तविक `copyin` लंबाई से मेल नहीं खाते, जिससे `IOConnectCallStructMethod` में हीप OOB होता है।
- सैंडबॉक्स से पहुँच अब भी एंटाइटलमेंट पर निर्भर करती है। किसी लक्ष्य पर समय लगाने से पहले जाँचें कि क्या किसी तृतीय-पक्ष ऐप से क्लाइंट को अनुमति है:

```bash
strings /System/Library/Extensions/IOHIDFamily.kext/Contents/MacOS/IOHIDFamily | \
  grep -E "^com\.apple\.(driver|private)"
```

- GPU/iomfb बग के लिए, `IOConnectCallMethod` के ज़रिए बड़े आकार की सरणियाँ पास करना अक्सर सीमाओं से जुड़ी गड़बड़ी ट्रिगर करने के लिए काफ़ी होता है। आकार की गड़बड़ी ट्रिगर करने के लिए न्यूनतम हार्नेस (सेलेक्टर X):

```c
uint8_t buf[0x1000];
size_t outSz = sizeof(buf);
IOConnectCallStructMethod(conn, X, buf, sizeof(buf), buf, &outSz);
```



## <span class="translation-source-anchor" id="driverkit--user-space-drivers"></span>DriverKit — यूज़र-स्पेस ड्राइवर

### <span class="translation-source-anchor" id="driverkit-basics"></span>DriverKit की मूल बातें

**DriverKit** कर्नेल एक्सटेंशन (kexts) का Apple द्वारा बनाया गया यूज़र-स्पेस विकल्प है, जिसे macOS 10.15 में पेश किया गया था। DriverKit बाइनरी (`.dext` बंडल) यूज़र-स्पेस प्रोसेस के रूप में चलती हैं, लेकिन विशेषाधिकार प्राप्त IOKit इंटरफ़ेस के माध्यम से सीधे कर्नेल से संचार करती हैं।<sup>[[4]](#references)</sup>

DriverKit एक्सटेंशन हार्डवेयर प्रबंधित करते हैं:
- **USB** कंट्रोलर और डिवाइस
- **Thunderbolt** / PCIe डिवाइस
- **HID** (कीबोर्ड, माउस, गेम कंट्रोलर)
- **ऑडियो** हार्डवेयर
- **नेटवर्किंग** इंटरफ़ेस
- **सीरियल** और **ब्लॉक स्टोरेज** डिवाइस

Kexts के विपरीत (जिनके लिए SIP-अक्षम बूट या नोटरीकरण आवश्यक था), DriverKit एक्सटेंशन `SystemExtensions.framework` के ज़रिए इंस्टॉल होते हैं और इनके लिए केवल **एक बार उपयोगकर्ता की स्वीकृति** आवश्यक होती है।<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="discovery--enumeration"></span>खोज और गणना

```bash
# List all installed system extensions (includes DriverKit)
systemextensionsctl list

# Find all DriverKit extension bundles
find / -name "*.dext" -type d 2>/dev/null

# Check a binary's DriverKit entitlements
codesign -d --entitlements - /path/to/binary.dext/binary 2>&1 | grep driverkit

# Common DriverKit entitlements:
# com.apple.developer.driverkit                    — Base DriverKit
# com.apple.developer.driverkit.transport.usb      — USB device access
# com.apple.developer.driverkit.transport.hid      — HID device access
# com.apple.developer.driverkit.transport.pci      — PCIe device access
# com.apple.developer.driverkit.transport.serial   — Serial port access
# com.apple.developer.driverkit.family.networking  — Network interface
# com.apple.developer.driverkit.family.audio       — Audio device
```

### <span class="translation-source-anchor" id="security-implications"></span>सुरक्षा संबंधी प्रभाव

> [!WARNING]
> DriverKit बाइनरी के पास **कर्नेल से सीधे संचार का चैनल** होता है। इस चैनल के ज़रिए विकृत संदेश भेजने से कर्नेल की कमज़ोरियाँ सक्रिय हो सकती हैं। हर ड्राइवर विशिष्ट user-client क्लास पंजीकृत करता है, और विकृत `IOConnectCallMethod` कॉल से कर्नेल मेमोरी करप्शन हो सकता है।

**हमले की सतह:**
1. **कर्नेल IOKit संदेश फ़ज़िंग** — हर DriverKit user-client ऐसे selectors उपलब्ध कराता है जिन्हें यूज़र स्पेस से कॉल किया जा सकता है। विकृत आर्ग्युमेंट कर्नेल में बग सक्रिय करते हैं।
2. **USB डिवाइस स्पूफ़िंग** — एक समझौता किया गया USB DriverKit बाइनरी दुर्भावनापूर्ण USB डिवाइस प्रोफ़ाइल प्रस्तुत कर सकता है (उदाहरण के लिए, HID इंजेक्शन के लिए कीबोर्ड का अनुकरण करना)।
3. **DMA हमले** — PCIe/Thunderbolt DriverKit एक्सटेंशन को भौतिक मेमोरी तक DMA पहुँच मिलने की संभावना होती है।
4. **स्थायित्व** — सिस्टम एक्सटेंशन के रूप में इंस्टॉल होने के बाद, DriverKit बाइनरी रीबूट और ऐप अपडेट के दौरान भी बनी रहती हैं।

### <span class="translation-source-anchor" id="driverkit-iokit-user-client-fuzzing"></span>DriverKit IOKit User-Client फ़ज़िंग

```bash
# Enumerate DriverKit user-client classes from entitlements
codesign -d --entitlements - /path/to/binary.dext/binary 2>&1 \
  | grep -A5 "com.apple.developer.driverkit.transport"

# List IOService matching for DriverKit drivers
ioreg -l | grep -i "UserClientClass" | sort -u

# Check if the driver's user-client is reachable from a sandboxed app
ioreg -c IOService -r -d 1 | grep -E '"IOClass"|"CFBundleIdentifier"' | head -40

# Minimal fuzzing harness for a DriverKit selector:
```

```c
#include <IOKit/IOKitLib.h>

io_connect_t conn;
// ... open connection to the DriverKit service ...

// Fuzz selector X with oversized struct input
uint8_t buf[0x2000];
memset(buf, 'A', sizeof(buf));
size_t outSz = sizeof(buf);
kern_return_t kr = IOConnectCallStructMethod(conn, X, buf, sizeof(buf), buf, &outSz);
// If the driver doesn't validate structureInputSize, this causes kernel OOB
```

### <span class="translation-source-anchor" id="driverkit-cves"></span>DriverKit CVE

| CVE | विवरण |
|---|---|
| CVE-2022-26766 | DriverKit USB स्टैक की कमज़ोरी — कर्नेल कोड निष्पादन |
| CVE-2021-30838 | ग्राफ़िक ड्राइवरों में IOKit user-client टाइप कन्फ़्यूज़न |
| CVE-2024-44197 | विकृत DriverKit आर्ग्युमेंट के ज़रिए IOGPUFamily में OOB राइट |

## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [Apple सुरक्षा अपडेट – macOS Sequoia 15.1 / Sonoma 14.7.1 (IOGPUFamily)](https://support.apple.com/en-us/121564)
- [2] [Rapid7 – IOHIDFamily CVE-2024-27799 का सारांश](https://www.rapid7.com/db/vulnerabilities/apple-osx-iohidfamily-cve-2024-27799/)
- [3] [Apple सुरक्षा अपडेट - macOS Sonoma 14.2 (CVE-2023-42891 IOKit)](https://support.apple.com/en-us/120879)
- [4] [Apple डेवलपर — DriverKit](https://developer.apple.com/documentation/driverkit)
- [5] [Apple डेवलपर — सिस्टम एक्सटेंशन](https://developer.apple.com/documentation/systemextensions)

{{#include ../../../banners/hacktricks-training.md}}
