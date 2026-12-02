# macOS IOKit

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>बुनियादी जानकारी

I/O Kit, XNU kernel में एक open-source, object-oriented **डिवाइस-ड्राइवर फ़्रेमवर्क** है, जो **डायनेमिक रूप से लोड होने वाले डिवाइस ड्राइवरों** को संभालता है। यह अलग-अलग हार्डवेयर को सपोर्ट करने के लिए चलते हुए kernel में मॉड्यूलर कोड जोड़ने की सुविधा देता है।

IOKit ड्राइवर मूलतः **kernel से फ़ंक्शन एक्सपोर्ट करते हैं**। इन फ़ंक्शन के पैरामीटर **टाइप** **पहले से निर्धारित** होते हैं और उनकी जाँच की जाती है। इसके अलावा, XPC की तरह IOKit भी **Mach messages के ऊपर** एक और परत है।

**IOKit का XNU kernel कोड** Apple ने [https://github.com/apple-oss-distributions/xnu/tree/main/iokit](https://github.com/apple-oss-distributions/xnu/tree/main/iokit) पर open-source किया है। इसके अलावा, user space के IOKit घटक भी [https://github.com/opensource-apple/IOKitUser](https://github.com/opensource-apple/IOKitUser) पर open-source हैं।

हालाँकि, **कोई भी IOKit ड्राइवर** open-source नहीं है। फिर भी, कभी-कभी किसी ड्राइवर की रिलीज़ में symbols शामिल होते हैं, जिनसे उसे debug करना आसान हो जाता है। [**यहाँ फ़र्मवेयर से ड्राइवर एक्सटेंशन प्राप्त करने का तरीका देखें**](macos-kernel-extensions.md#download)**।**

यह **C++** में लिखा गया है। आप इस तरह demangled C++ symbols प्राप्त कर सकते हैं:

```bash
# Get demangled symbols
nm -C com.apple.driver.AppleJPEGDriver

# Demangled symbols from stdin
c++filt
__ZN16IOUserClient202222dispatchExternalMethodEjP31IOExternalMethodArgumentsOpaquePK28IOExternalMethodDispatch2022mP8OSObjectPv
IOUserClient2022::dispatchExternalMethod(unsigned int, IOExternalMethodArgumentsOpaque*, IOExternalMethodDispatch2022 const*, unsigned long, OSObject*, void*)
```

> [!CAUTION]
> जब कोई क्लाइंट किसी फ़ंक्शन को कॉल करने की कोशिश करता है, तो IOKit के **उपलब्ध फ़ंक्शन** **अतिरिक्त सुरक्षा जाँच** कर सकते हैं। लेकिन ध्यान दें कि ऐप्स आम तौर पर **sandbox** के कारण इस बात में **सीमित** होते हैं कि वे IOKit के किन फ़ंक्शनों के साथ इंटरैक्ट कर सकते हैं।

## <span class="translation-source-anchor" id="drivers"></span>ड्राइवर

macOS में ये यहाँ स्थित हैं:

- **`/System/Library/Extensions`**
  - OS X ऑपरेटिंग सिस्टम में अंतर्निहित KEXT फ़ाइलें।
- **`/Library/Extensions`**
  - तृतीय-पक्ष सॉफ़्टवेयर द्वारा इंस्टॉल की गई KEXT फ़ाइलें।

iOS में ये यहाँ स्थित हैं:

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

संख्या 9 तक सूचीबद्ध ड्राइवर **पता 0 पर लोड किए गए हैं**। इसका मतलब है कि वे वास्तविक ड्राइवर नहीं हैं, बल्कि **kernel का हिस्सा हैं और उन्हें unload नहीं किया जा सकता**।

विशिष्ट extensions खोजने के लिए आप इसका उपयोग कर सकते हैं:

```bash
kextfind -bundle-id com.apple.iokit.IOReportFamily #Search by full bundle-id
kextfind -bundle-id -substring IOR #Search by substring in bundle-id
```

Kernel extensions को लोड और अनलोड करने के लिए यह करें:

```bash
kextload com.apple.iokit.IOReportFamily
kextunload com.apple.iokit.IOReportFamily
```

## IORegistry

**IORegistry**, macOS और iOS में IOKit framework का एक महत्वपूर्ण हिस्सा है। यह सिस्टम के हार्डवेयर कॉन्फ़िगरेशन और स्थिति को दर्शाने वाले डेटाबेस के रूप में काम करता है। यह सिस्टम पर लोड किए गए **सभी हार्डवेयर और ड्राइवरों को दर्शाने वाले ऑब्जेक्ट का पदानुक्रमित संग्रह** है और उनके आपसी संबंधों को भी दर्शाता है।

कंसोल से IORegistry का निरीक्षण करने के लिए आप cli **`ioreg`** का उपयोग कर सकते हैं (यह विशेष रूप से iOS के लिए उपयोगी है)।

```bash
ioreg -l #List all
ioreg -w 0 #Not cut lines
ioreg -p <plane> #Check other plane
```

आप डाउनलोड कर सकते हैं **`IORegistryExplorer`** से **Xcode Additional Tools** से [**https://developer.apple.com/download/all/**](https://developer.apple.com/download/all/) और **ग्राफ़िकल** इंटरफ़ेस के ज़रिए **macOS IORegistry** का निरीक्षण करें।

<figure><img src="../../../images/image (1167).png" alt="" width="563"><figcaption></figcaption></figure>

IORegistryExplorer में, IORegistry के विभिन्न ऑब्जेक्ट के बीच संबंधों को व्यवस्थित और प्रदर्शित करने के लिए "planes" का उपयोग किया जाता है। प्रत्येक plane किसी विशिष्ट प्रकार के संबंध या सिस्टम के हार्डवेयर और ड्राइवर कॉन्फ़िगरेशन का कोई विशेष दृश्य दर्शाता है। IORegistryExplorer में आपको इनमें से कुछ सामान्य planes मिल सकते हैं:

1. **IOService Plane**: यह सबसे सामान्य plane है। यह उन service objects को प्रदर्शित करता है जो ड्राइवर और nubs (ड्राइवरों के बीच संचार चैनल) का प्रतिनिधित्व करते हैं। यह इन ऑब्जेक्ट के बीच provider-client संबंध दिखाता है।
2. **IODeviceTree Plane**: यह plane डिवाइसों के बीच भौतिक कनेक्शन दर्शाता है, जैसे वे सिस्टम से जुड़े होते हैं। इसका उपयोग अक्सर USB या PCI जैसे बसों के माध्यम से जुड़े डिवाइसों की पदानुक्रमिक संरचना देखने के लिए किया जाता है।
3. **IOPower Plane**: यह power management के संदर्भ में ऑब्जेक्ट और उनके संबंध प्रदर्शित करता है। यह दिखा सकता है कि कौन-से ऑब्जेक्ट अन्य ऑब्जेक्ट की power state को प्रभावित कर रहे हैं, जो power-संबंधी समस्याओं की debugging में उपयोगी है।
4. **IOUSB Plane**: यह विशेष रूप से USB डिवाइसों और उनके संबंधों पर केंद्रित है तथा USB hubs और उनसे जुड़े डिवाइसों की पदानुक्रमिक संरचना दिखाता है।
5. **IOAudio Plane**: यह plane सिस्टम के भीतर audio डिवाइसों और उनके संबंधों का प्रतिनिधित्व करता है।
6. ...

## <span class="translation-source-anchor" id="driver-comm-code-example"></span>ड्राइवर संचार कोड का उदाहरण

निम्नलिखित कोड IOKit service से कनेक्ट करता है `YourServiceNameHere` और selector 0 को कॉल करता है:

- यह पहले **`IOServiceMatching`**और**`IOServiceGetMatchingServices`** सेवा प्राप्त करने के लिए।
- इसके बाद यह **`IOServiceOpen`** को कॉल करके एक कनेक्शन स्थापित करता है।
- और अंत में यह एक फ़ंक्शन को इसके साथ कॉल करता है: **`IOConnectCallScalarMethod`** जो selector 0 को दर्शाता है (selector वह संख्या है जो उस फ़ंक्शन को दी गई है जिसे आप कॉल करना चाहते हैं)।

<details>
<summary>ड्राइवर selector को user-space से कॉल करने का उदाहरण</summary>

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

**`IOConnectCallScalarMethod`** के अलावा IOKit functions को कॉल करने के लिए **अन्य** functions भी इस्तेमाल किए जा सकते हैं, जैसे **`IOConnectCallMethod`**, **`IOConnectCallStructMethod`**...

## <span class="translation-source-anchor" id="reversing-driver-entrypoint"></span>ड्राइवर के एंट्रीपॉइंट का रिवर्स इंजीनियरिंग

उदाहरण के लिए, आप इन्हें [**फर्मवेयर इमेज (ipsw)**](macos-kernel-extensions.md#download) से प्राप्त कर सकते हैं। फिर इसे अपने पसंदीदा decompiler में लोड करें।

आप **`externalMethod`** function को decompile करने से शुरुआत कर सकते हैं, क्योंकि यही वह driver function है जो कॉल प्राप्त करेगा और सही function को कॉल करेगा:

<figure><img src="../../../images/image (1168).png" alt="" width="315"><figcaption></figcaption></figure>

<figure><img src="../../../images/image (1169).png" alt=""><figcaption></figcaption></figure>

उस भद्दी कॉल के नाम को demangle करने पर उसका अर्थ है:

```cpp
IOUserClient2022::dispatchExternalMethod(unsigned int, IOExternalMethodArgumentsOpaque*, IOExternalMethodDispatch2022 const*, unsigned long, OSObject*, void*)
```

ध्यान दें कि पिछली परिभाषा में **`self`** पैरामीटर छूट गया है; सही परिभाषा यह होगी:

```cpp
IOUserClient2022::dispatchExternalMethod(self, unsigned int, IOExternalMethodArgumentsOpaque*, IOExternalMethodDispatch2022 const*, unsigned long, OSObject*, void*)
```

वास्तव में, वास्तविक परिभाषा यहाँ मिल सकती है: [https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/Kernel/IOUserClient.cpp#L6388](https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/Kernel/IOUserClient.cpp#L6388):

```cpp
IOUserClient2022::dispatchExternalMethod(uint32_t selector, IOExternalMethodArgumentsOpaque *arguments,
    const IOExternalMethodDispatch2022 dispatchArray[], size_t dispatchArrayCount,
    OSObject * target, void * reference)
```

इस जानकारी की मदद से आप Ctrl+Right -> `Edit function signature` को फिर से लिख सकते हैं और ज्ञात types सेट कर सकते हैं:

<figure><img src="../../../images/image (1174).png" alt=""><figcaption></figcaption></figure>

नया decompiled code इस तरह दिखेगा:

<figure><img src="../../../images/image (1175).png" alt=""><figcaption></figcaption></figure>

अगले चरण के लिए हमें **`IOExternalMethodDispatch2022`** struct को परिभाषित करना होगा। यह [https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/IOKit/IOUserClient.h#L168-L176](https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/IOKit/IOUserClient.h#L168-L176) में open source के रूप में उपलब्ध है; आप इसे परिभाषित कर सकते हैं:

<figure><img src="../../../images/image (1170).png" alt=""><figcaption></figcaption></figure>

अब `(IOExternalMethodDispatch2022 *)&sIOExternalMethodArray` को फॉलो करने पर आपको बहुत सारा डेटा दिखाई देगा:

<figure><img src="../../../images/image (1176).png" alt="" width="563"><figcaption></figcaption></figure>

Data Type को **`IOExternalMethodDispatch2022:`** में बदलें

<figure><img src="../../../images/image (1177).png" alt="" width="375"><figcaption></figcaption></figure>

बदलाव के बाद:

<figure><img src="../../../images/image (1179).png" alt="" width="563"><figcaption></figcaption></figure>

और चूँकि अब हमें पता है कि वहाँ **7 elements का array** है (अंतिम decompiled code देखें), इसलिए 7 elements का array बनाने के लिए क्लिक करें:

<figure><img src="../../../images/image (1180).png" alt="" width="563"><figcaption></figcaption></figure>

array बनने के बाद आप सभी exported functions देख सकते हैं:

<figure><img src="../../../images/image (1181).png" alt=""><figcaption></figcaption></figure>

> [!TIP]
> अगर आपको याद हो, तो user space से किसी **exported** function को **call** करने के लिए हमें function का नाम नहीं, बल्कि **selector number** इस्तेमाल करना होता है। यहाँ आप देख सकते हैं कि selector **0** का function **`initializeDecoder`** है, selector **1** का function **`startDecoder`** है, और selector **2** का function **`initializeEncoder`** है...

## <span class="translation-source-anchor" id="recent-iokit-attack-surface-20232025"></span>हालिया IOKit attack surface (2023–2025)

- **IOHIDFamily के ज़रिए keystroke capture** – CVE-2024-27799 (14.5) ने दिखाया कि permissive `IOHIDSystem` client, secure input चालू होने पर भी HID events प्राप्त कर सकता था; सुनिश्चित करें कि `externalMethod` handlers केवल user-client type पर निर्भर रहने के बजाय entitlements लागू करें।<sup>[[2]](#references)</sup>
- **IOGPUFamily memory corruption** – CVE-2024-44197 और CVE-2025-24257 ने उन OOB writes को ठीक किया जिन तक GPU user clients को malformed variable-length data भेजने वाले sandboxed apps पहुँच सकते थे; आम समस्या `IOConnectCallStructMethod` arguments के लिए अपर्याप्त bounds checking है।<sup>[[1]](#references)</sup>
- **पुरानी keystroke monitoring** – CVE-2023-42891 (14.2) ने पुष्टि की कि HID user clients अब भी sandbox-escape का रास्ता हैं; keyboard/event queues उपलब्ध कराने वाले किसी भी driver की fuzzing करें।<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="quick-triage--fuzzing-tips"></span>त्वरित triage और fuzzing के सुझाव

- fuzzer को शुरुआती input देने के लिए userland से किसी user client के सभी external methods की सूची बनाएँ:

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

- रिवर्स इंजीनियरिंग करते समय, `IOExternalMethodDispatch2022` की संख्या पर ध्यान दें। हाल के CVEs में एक आम बग पैटर्न यह है कि `structureInputSize`/`structureOutputSize` और वास्तविक `copyin` लंबाई में असंगति होती है, जिससे `IOConnectCallStructMethod` में heap OOB हो जाता है।
- Sandbox से पहुँच अब भी entitlements पर निर्भर करती है। किसी लक्ष्य पर समय लगाने से पहले जाँचें कि क्या किसी third‑party app से client को इसकी अनुमति है:

```bash
strings /System/Library/Extensions/IOHIDFamily.kext/Contents/MacOS/IOHIDFamily | \
  grep -E "^com\.apple\.(driver|private)"
```

- GPU/iomfb बग के मामले में, `IOConnectCallMethod` के ज़रिए बहुत बड़े arrays पास करना अक्सर गलत bounds जाँच को ट्रिगर करने के लिए पर्याप्त होता है। आकार को लेकर भ्रम ट्रिगर करने वाला न्यूनतम harness (selector X):

```c
uint8_t buf[0x1000];
size_t outSz = sizeof(buf);
IOConnectCallStructMethod(conn, X, buf, sizeof(buf), buf, &outSz);
```



## <span class="translation-source-anchor" id="driverkit--user-space-drivers"></span>DriverKit — यूज़र-स्पेस ड्राइवर

### <span class="translation-source-anchor" id="driverkit-basics"></span>DriverKit की बुनियादी बातें

**DriverKit** kernel extensions (kexts) का Apple द्वारा विकसित यूज़र-स्पेस विकल्प है, जिसे macOS 10.15 में पेश किया गया था। DriverKit बाइनरी (`.dext` बंडल) यूज़र-स्पेस प्रक्रियाओं के रूप में चलती हैं, लेकिन एक विशेषाधिकार-प्राप्त IOKit इंटरफ़ेस के ज़रिए सीधे kernel से संचार करती हैं।<sup>[[4]](#references)</sup>

DriverKit extensions हार्डवेयर का प्रबंधन करती हैं:
- **USB** नियंत्रक और डिवाइस
- **Thunderbolt** / PCIe डिवाइस
- **HID** (कीबोर्ड, माउस, गेम कंट्रोलर)
- **Audio** हार्डवेयर
- **Networking** इंटरफ़ेस
- **Serial** और **Block Storage** डिवाइस

kexts के विपरीत (जिनके लिए SIP अक्षम करके बूट करना या notarization आवश्यक था), DriverKit extensions को `SystemExtensions.framework` के ज़रिए इंस्टॉल किया जाता है और इनके लिए केवल **एक बार उपयोगकर्ता की स्वीकृति** आवश्यक होती है।<sup>[[5]](#references)</sup>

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

### <span class="translation-source-anchor" id="security-implications"></span>सुरक्षा संबंधी निहितार्थ

> [!WARNING]
> DriverKit बाइनरी के पास **कर्नेल से सीधे संवाद का चैनल** होता है। इस चैनल से विकृत संदेश भेजने पर कर्नेल की कमजोरियाँ सक्रिय हो सकती हैं। प्रत्येक ड्राइवर विशिष्ट user-client क्लास पंजीकृत करता है, और विकृत `IOConnectCallMethod` कॉल कर्नेल मेमोरी को दूषित कर सकती हैं।

**हमले की सतह:**
1. **कर्नेल IOKit संदेश फ़ज़िंग** — प्रत्येक DriverKit user-client ऐसे selectors उपलब्ध कराता है जिन्हें user space से कॉल किया जा सकता है। विकृत arguments कर्नेल बग सक्रिय कर सकते हैं।
2. **USB डिवाइस स्पूफ़िंग** — समझौता की गई USB DriverKit बाइनरी एक दुर्भावनापूर्ण USB डिवाइस प्रोफ़ाइल प्रस्तुत कर सकती है (उदाहरण के लिए, HID injection के लिए कीबोर्ड का अनुकरण कर सकती है)।
3. **DMA हमले** — PCIe/Thunderbolt DriverKit एक्सटेंशन को भौतिक मेमोरी तक DMA पहुँच मिल सकती है।
4. **स्थायित्व** — system extension के रूप में इंस्टॉल होने के बाद, DriverKit बाइनरी रीबूट और ऐप अपडेट के बाद भी बनी रहती हैं।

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
| CVE-2022-26766 | DriverKit USB स्टैक में कमजोरी — kernel में कोड निष्पादन |
| CVE-2021-30838 | ग्राफ़िक ड्राइवरों में IOKit user-client type confusion |
| CVE-2024-44197 | विकृत DriverKit arguments के ज़रिए IOGPUFamily में OOB write |

## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [Apple सुरक्षा अपडेट – macOS Sequoia 15.1 / Sonoma 14.7.1 (IOGPUFamily)](https://support.apple.com/en-us/121564)
- [2] [Rapid7 – IOHIDFamily CVE-2024-27799 का सारांश](https://www.rapid7.com/db/vulnerabilities/apple-osx-iohidfamily-cve-2024-27799/)
- [3] [Apple सुरक्षा अपडेट - macOS Sonoma 14.2 (CVE-2023-42891 IOKit)](https://support.apple.com/en-us/120879)
- [4] [Apple डेवलपर — DriverKit](https://developer.apple.com/documentation/driverkit)
- [5] [Apple डेवलपर — सिस्टम एक्सटेंशन](https://developer.apple.com/documentation/systemextensions)

{{#include ../../../banners/hacktricks-training.md}}
