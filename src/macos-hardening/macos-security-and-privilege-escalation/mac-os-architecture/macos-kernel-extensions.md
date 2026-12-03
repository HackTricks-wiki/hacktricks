# <span class="translation-source-anchor" id="macos-kernel-extensions--kernelcaches"></span>macOS कर्नेल एक्सटेंशन और कर्नेल कैश

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>मूल जानकारी

कर्नेल एक्सटेंशन (Kexts) **पैकेज** होते हैं, जिनका एक्सटेंशन **`.kext`** होता है और जो **सीधे macOS कर्नेल स्पेस में लोड** होते हैं। ये मुख्य ऑपरेटिंग सिस्टम को अतिरिक्त कार्यक्षमता प्रदान करते हैं।

### <span class="translation-source-anchor" id="deprecation-status--driverkit--system-extensions"></span>अप्रचलन की स्थिति और DriverKit / System Extensions  
**macOS Catalina (10.15)** से शुरू करते हुए, Apple ने अधिकांश पुराने KPI को *अप्रचलित* घोषित किया और **System Extensions और DriverKit** फ़्रेमवर्क पेश किए, जो **यूज़र स्पेस** में चलते हैं। **macOS Big Sur (11)** से ऑपरेटिंग सिस्टम उन तृतीय-पक्ष kext को *लोड करने से इनकार* करेगा जो अप्रचलित KPI पर निर्भर हैं—जब तक कि मशीन को **Reduced Security** मोड में बूट न किया गया हो। Apple Silicon पर kext सक्षम करने के लिए उपयोगकर्ता को ये अतिरिक्त कदम भी उठाने होंगे:

1. **Recovery** में रीबूट करें → *Startup Security Utility*.
2. **Reduced Security** चुनें और **“पहचाने गए डेवलपर के कर्नेल एक्सटेंशन को उपयोगकर्ता द्वारा प्रबंधित करने की अनुमति दें”** पर टिक करें।
3. रीबूट करें और **System Settings → Privacy & Security** से kext को मंज़ूरी दें।

DriverKit/System Extensions का उपयोग करके लिखे गए यूज़र-लैंड ड्राइवर **हमले की सतह को काफ़ी कम** करते हैं, क्योंकि क्रैश या मेमोरी करप्शन कर्नेल स्पेस के बजाय सैंडबॉक्स वाली प्रक्रिया तक सीमित रहते हैं।<sup>[[1]](#references)</sup>  

> 📝 macOS Sequoia (15) से Apple ने कई पुराने नेटवर्किंग और USB KPI पूरी तरह हटा दिए हैं—विक्रेताओं के लिए भविष्य के संस्करणों के साथ संगत रहने का एकमात्र समाधान System Extensions पर माइग्रेट करना है।

### <span class="translation-source-anchor" id="requirements"></span>आवश्यकताएँ

ज़ाहिर है, यह इतना शक्तिशाली है कि **कर्नेल एक्सटेंशन लोड करना जटिल** है। कर्नेल एक्सटेंशन को लोड करने के लिए इन **आवश्यकताओं** को पूरा करना होगा:

- **रिकवरी मोड में प्रवेश करते समय**, कर्नेल **एक्सटेंशन को लोड होने की अनुमति** दी जानी चाहिए:

<figure><img src="../../../images/image (327).png" alt=""><figcaption></figcaption></figure>

- कर्नेल एक्सटेंशन पर **कर्नेल कोड-साइनिंग प्रमाणपत्र से हस्ताक्षर** होना चाहिए, जिसे केवल **Apple प्रदान** कर सकता है। Apple कंपनी और इसकी आवश्यकता के कारणों की विस्तृत समीक्षा करेगा।
- कर्नेल एक्सटेंशन को **नोटराइज़** भी किया जाना चाहिए, ताकि Apple उसमें मैलवेयर की जाँच कर सके।
- इसके बाद, केवल **root** उपयोगकर्ता ही **कर्नेल एक्सटेंशन लोड** कर सकता है, और पैकेज के भीतर की फ़ाइलें **root के स्वामित्व में** होनी चाहिए।
- अपलोड प्रक्रिया के दौरान, पैकेज को **सुरक्षित, गैर-root स्थान** में तैयार किया जाना चाहिए: `/Library/StagedExtensions` (इसके लिए `com.apple.rootless.storage.KernelExtensionManagement` अनुदान आवश्यक है)।
- अंत में, इसे लोड करने का प्रयास करते समय, उपयोगकर्ता को [**पुष्टिकरण का अनुरोध मिलेगा**](https://developer.apple.com/library/archive/technotes/tn2459/_index.html) और, यदि वह स्वीकार कर लिया जाता है, तो इसे लोड करने के लिए कंप्यूटर को **रीस्टार्ट** करना होगा।

### <span class="translation-source-anchor" id="loading-process"></span>लोड करने की प्रक्रिया

Catalina में यह प्रक्रिया इस तरह थी: ध्यान देने योग्य बात यह है कि **सत्यापन** की प्रक्रिया **यूज़रलैंड** में होती है। हालाँकि, केवल **`com.apple.private.security.kext-management`** अनुदान वाले एप्लिकेशन ही **कर्नेल से एक्सटेंशन लोड करने का अनुरोध** कर सकते हैं: `kextcache`, `kextload`, `kextutil`, `kextd`, `syspolicyd`

1. **`kextutil`** CLI एक्सटेंशन लोड करने के लिए **सत्यापन** प्रक्रिया **शुरू करता है**
   - यह **`kextd`** से **Mach सेवा** का उपयोग करके बात करेगा।
2. **`kextd`** कई चीज़ों की जाँच करेगा, जैसे कि **हस्ताक्षर**
   - यह **`syspolicyd`** से यह **जाँचने** के लिए बात करेगा कि एक्सटेंशन को **लोड** किया जा सकता है या नहीं।
3. यदि एक्सटेंशन पहले लोड नहीं किया गया है, तो **`syspolicyd`** **उपयोगकर्ता** को **संकेत देगा**।
   - **`syspolicyd`** परिणाम **`kextd`** को बताएगा
4. अंततः **`kextd`** एक्सटेंशन को **लोड करने के लिए कर्नेल को निर्देश दे** सकेगा

यदि **`kextd`** उपलब्ध नहीं है, तो **`kextutil`** वही जाँच कर सकता है।

### <span class="translation-source-anchor" id="enumeration--management-loaded-kexts"></span>गणना और प्रबंधन (लोड किए गए kext)

`kextstat` ऐतिहासिक रूप से इस्तेमाल किया जाने वाला टूल था, लेकिन हाल के macOS संस्करणों में यह **अप्रचलित** है। आधुनिक इंटरफ़ेस **`kmutil`** है:

```bash
# List every extension currently linked in the kernel, sorted by load address
sudo kmutil showloaded --sort

# Show only third-party / auxiliary collections
sudo kmutil showloaded --collection aux

# Unload a specific bundle
sudo kmutil unload -b com.example.mykext
```

पुराना सिंटैक्स संदर्भ के लिए अब भी उपलब्ध है:

```bash
# (Deprecated) Get loaded kernel extensions
kextstat

# (Deprecated) Get dependencies of the kext number 22
kextstat | grep " 22 " | cut -c2-5,50- | cut -d '(' -f1
```

`kmutil inspect` का उपयोग **Kernel Collection (KC) की सामग्री डंप करने** या यह सत्यापित करने के लिए भी किया जा सकता है कि कोई kext सभी प्रतीक निर्भरताओं को हल करता है:

```bash
# List fileset entries contained in the boot KC
kmutil inspect -B /System/Library/KernelCollections/BootKernelExtensions.kc --show-fileset-entries

# Check undefined symbols of a 3rd party kext before loading
kmutil libraries -p /Library/Extensions/FancyUSB.kext --undef-symbols
```

## <span class="translation-source-anchor" id="kernelcache"></span>कर्नेलकैश

> [!CAUTION]
> हालाँकि कर्नेल एक्सटेंशन `/System/Library/Extensions/` में होने चाहिए, लेकिन इस फ़ोल्डर में जाने पर आपको कोई **बाइनरी नहीं मिलेगी**। ऐसा **कर्नेलकैश** के कारण है; किसी एक `.kext` को रिवर्स इंजीनियर करने के लिए आपको उसे प्राप्त करने का तरीका ढूँढ़ना होगा।

**कर्नेलकैश** , XNU कर्नेल का **पहले से संकलित और लिंक किया गया संस्करण** है, जिसमें आवश्यक डिवाइस **ड्राइवर** और **कर्नेल एक्सटेंशन** भी शामिल हैं। इसे **संपीड़ित** स्वरूप में संग्रहीत किया जाता है और बूट प्रक्रिया के दौरान मेमोरी में डिकंप्रेस किया जाता है। कर्नेलकैश, कर्नेल और महत्वपूर्ण ड्राइवरों का तुरंत चलने के लिए तैयार संस्करण उपलब्ध कराकर **तेज़ बूट समय** सुनिश्चित करता है। इससे उन घटकों को बूट के समय गतिशील रूप से लोड और लिंक करने में लगने वाला समय और संसाधन बचते हैं।

कर्नेलकैश के मुख्य लाभ हैं **लोड होने की गति** और सभी मॉड्यूल का पहले से लिंक होना (जिससे लोड होने में कोई बाधा नहीं आती)। सभी मॉड्यूल पहले से लिंक हो जाने के बाद KXLD को मेमोरी से हटाया जा सकता है, इसलिए **XNU नए KEXT लोड नहीं कर सकता।**

> [!TIP]
> यह [https://github.com/dhinakg/aeota](https://github.com/dhinakg/aeota) टूल Apple के AEA (Apple Encrypted Archive / AEA asset) कंटेनरों को डिक्रिप्ट करता है—एन्क्रिप्टेड कंटेनर फ़ॉर्मैट, जिसका उपयोग Apple OTA एसेट और कुछ IPSW घटकों के लिए करता है— और यह अंतर्निहित .dmg/एसेट आर्काइव बना सकता है, जिसे फिर दिए गए aastuff टूल से निकाला जा सकता है।


### <span class="translation-source-anchor" id="local-kerlnelcache"></span>स्थानीय कर्नेलकैश
  
iOS में यह **`/System/Library/Caches/com.apple.kernelcaches/kernelcache`** में स्थित होता है। macOS में इसे यहाँ ढूँढ़ सकते हैं: **`find / -name "kernelcache" 2>/dev/null`** \
मेरे मामले में macOS में यह यहाँ मिला:

- `/System/Volumes/Preboot/1BAEB4B5-180B-4C46-BD53-51152B7D92DA/boot/DAD35E7BC0CDA79634C20BD1BD80678DFB510B2AAD3D25C1228BB34BCD0A711529D3D571C93E29E1D0C1264750FA043F/System/Library/Caches/com.apple.kernelcaches/kernelcache`

यहाँ [**संस्करण 14 का प्रतीकों सहित कर्नेलकैश**](https://x.com/tihmstar/status/1295814618242318337?lang=en) भी ढूँढ़ें।

#### <span class="translation-source-anchor" id="img4--bvx2-lzfse-compressed"></span>IMG4 / BVX2 (LZFSE) संपीड़ित

IMG4 फ़ाइल फ़ॉर्मैट, Apple के iOS और macOS उपकरणों में फ़र्मवेयर घटकों (जैसे **कर्नेलकैश**) को सुरक्षित रूप से **संग्रहीत और सत्यापित** करने के लिए इस्तेमाल किया जाने वाला कंटेनर फ़ॉर्मैट है। IMG4 फ़ॉर्मैट में एक हेडर और कई टैग होते हैं, जो डेटा के अलग-अलग हिस्सों को समेटते हैं—जिनमें वास्तविक पेलोड (जैसे कर्नेल या बूटलोडर), एक हस्ताक्षर और मेनिफ़ेस्ट गुणों का एक सेट शामिल है। यह फ़ॉर्मैट क्रिप्टोग्राफ़िक सत्यापन का समर्थन करता है, जिससे डिवाइस फ़र्मवेयर घटक को निष्पादित करने से पहले उसकी प्रामाणिकता और अखंडता की पुष्टि कर सकता है।

आमतौर पर इसमें ये घटक होते हैं:

- **पेलोड (IM4P)**:
  - अक्सर संपीड़ित (LZFSE4, LZSS, …)
  - वैकल्पिक रूप से एन्क्रिप्टेड
- **मेनिफ़ेस्ट (IM4M)**:
  - इसमें हस्ताक्षर होता है
  - अतिरिक्त कुंजी/मान डिक्शनरी
- **रिस्टोर जानकारी (IM4R)**:
  - इसे APNonce के नाम से भी जाना जाता है
  - कुछ अपडेट को दोबारा चलाने से रोकता है
  - वैकल्पिक: आमतौर पर यह नहीं मिलता

Kernelcache को डीकंप्रेस करें:

```bash
# img4tool (https://github.com/tihmstar/img4tool)
img4tool -e kernelcache.release.iphone14 -o kernelcache.release.iphone14.e

# pyimg4 (https://github.com/m1stadev/PyIMG4)
pyimg4 im4p extract -i kernelcache.release.iphone14 -o kernelcache.release.iphone14.e

# imjtool (https://newandroidbook.com/tools/imjtool.html)
imjtool _img_name_ [extract]

# disarm (you can use it directly on the IMG4 file) - [https://newandroidbook.com/tools/disarm.html](https://newandroidbook.com/tools/disarm.html)
disarm -L kernelcache.release.v57 # From unzip ipsw

# disamer (extract specific parts, e.g. filesets) - [https://newandroidbook.com/tools/disarm.html](https://newandroidbook.com/tools/disarm.html)
disarm -e filesets kernelcache.release.d23 
```

#### <span class="translation-source-anchor" id="disarm-symbols-for-the-kernel"></span>कर्नेल के लिए Disarm प्रतीक

**`Disarm`** आपको मैचरों का उपयोग करके kernelcache के फ़ंक्शनों को सिम्बॉलिकेट करने देता है। ये मैचर केवल सरल पैटर्न नियम (टेक्स्ट पंक्तियाँ) होते हैं, जो disarm को बताते हैं कि बाइनरी के भीतर फ़ंक्शनों, तर्कों और panic/log स्ट्रिंग को कैसे पहचाना और अपने-आप सिम्बॉलिकेट किया जाए।

मूलतः, आप उस स्ट्रिंग का संकेत देते हैं जिसका उपयोग कोई फ़ंक्शन कर रहा है और disarm उसे ढूँढ़कर **सिम्बॉलिकेट कर देगा**।

आपको [https://newosxbook.com/tools/disarm.html](https://newosxbook.com/tools/disarm.html) के **`Matchers`** अनुभाग में कुछ `xnu.matchers` मिल सकते हैं। आप अपने मैचर भी बना सकते हैं।

```bash
# Go to /tmp/extracted where disarm extracted the filesets
disarm -e filesets kernelcache.release.d23 # Always extract to /tmp/extracted
cd /tmp/extracted
JMATCHERS=xnu.matchers disarm --analyze kernel.rebuilt  # Note that xnu.matchers is actually a file with the matchers
```

### <span class="translation-source-anchor" id="download"></span>डाउनलोड

**IPSW (iPhone/iPad सॉफ़्टवेयर)** Apple का फ़र्मवेयर पैकेज फ़ॉर्मैट है, जिसका उपयोग डिवाइस को रिस्टोर करने, अपडेट करने और फ़र्मवेयर के पूरे बंडल के लिए किया जाता है। अन्य चीज़ों के अलावा, इसमें **kernelcache** शामिल होता है।

- [**KernelDebugKit GitHub**](https://github.com/dortania/KdkSupportPkg/releases)

[https://github.com/dortania/KdkSupportPkg/releases](https://github.com/dortania/KdkSupportPkg/releases) में सभी कर्नेल डिबग किट मिल सकते हैं। इसे डाउनलोड करें, माउंट करें, [Suspicious Package](https://www.mothersruin.com/software/SuspiciousPackage/get.html) टूल से खोलें, **`.kext`** फ़ोल्डर तक पहुँचें और **इसे निकालें**।

इसे प्रतीकों के लिए यहाँ जाँचें:

```bash
nm -a ~/Downloads/Sandbox.kext/Contents/MacOS/Sandbox | wc -l
```

- [**theapplewiki.com**](https://theapplewiki.com/wiki/Firmware/Mac/14.x)**,** [**ipsw.me**](https://ipsw.me/)**,** [**theiphonewiki.com**](https://www.theiphonewiki.com/)

कभी-कभी Apple **kernelcache** को **symbols** के साथ जारी करता है। आप उन पृष्ठों के लिंक से कुछ ऐसे फ़र्मवेयर डाउनलोड कर सकते हैं जिनमें symbols हों। अन्य फ़ाइलों के साथ फ़र्मवेयर में **kernelcache** भी होगा।

kernel cache को **निकालने** के लिए आप यह कर सकते हैं:

```bash
# Install ipsw tool
brew install blacktop/tap/ipsw

# Extract only the kernelcache from the IPSW
ipsw extract --kernel /path/to/YourFirmware.ipsw -o out/

# You should get something like:
#   out/Firmware/kernelcache.release.iPhoneXX
#   or an IMG4 payload: out/Firmware/kernelcache.release.iPhoneXX.im4p

# If you get an IMG4 payload:
ipsw img4 im4p extract out/Firmware/kernelcache*.im4p -o kcache.raw
```

फ़ाइलें **निकालने** का एक और तरीका है: एक्सटेंशन को `.ipsw` से बदलकर `.zip` करें और उसे **अनज़िप** करें।

फ़र्मवेयर निकालने के बाद आपको इस तरह की फ़ाइल मिलेगी: **`kernelcache.release.iphone14`**। यह **IMG4** फ़ॉर्मैट में है; आप इससे उपयोगी जानकारी इस तरह निकाल सकते हैं:

[**pyimg4**](https://github.com/m1stadev/PyIMG4)**:**

```bash
pyimg4 im4p extract -i kernelcache.release.iphone14 -o kernelcache.release.iphone14.e
```

[**img4tool**](https://github.com/tihmstar/img4tool)**:**

```bash
img4tool -e kernelcache.release.iphone14 -o kernelcache.release.iphone14.e
```

```bash
pyimg4 im4p extract -i kernelcache.release.iphone14 -o kernelcache.release.iphone14.e
```

[**img4tool**](https://github.com/tihmstar/img4tool)**:**

```bash
img4tool -e kernelcache.release.iphone14 -o kernelcache.release.iphone14.e
```

### <span class="translation-source-anchor" id="inspecting-kernelcache"></span>kernelcache का निरीक्षण

जाँचें कि kernelcache में symbols हैं या नहीं:

```bash
nm -a kernelcache.release.iphone14.e | wc -l
```

इससे अब हम **सभी एक्सटेंशन निकाल** सकते हैं या **वह निकाल सकते हैं जिसमें आपकी रुचि है:**

```bash
# List all extensions
kextex -l kernelcache.release.iphone14.e
## Extract com.apple.security.sandbox
kextex -e com.apple.security.sandbox kernelcache.release.iphone14.e

# Extract all
kextex_all kernelcache.release.iphone14.e

# Check the extension for symbols
nm -a binaries/com.apple.security.sandbox | wc -l
```


## <span class="translation-source-anchor" id="recent-vulnerabilities--exploitation-techniques"></span>हाल की कमज़ोरियाँ और शोषण तकनीकें

| वर्ष | CVE | सारांश |
|------|-----|---------|
| 2024 | **CVE-2024-44243** | **`storagekitd`** में एक तार्किक खामी के कारण *root* हमलावर एक दुर्भावनापूर्ण फ़ाइल-सिस्टम बंडल पंजीकृत कर सकता था, जिससे अंततः एक **अहस्ताक्षरित kext** लोड होता था, जो **System Integrity Protection (SIP) को दरकिनार** कर स्थायी rootkit स्थापित करने की सुविधा देता था। macOS 14.2 / 15.2 में पैच किया गया। <sup>[[2]](#references)</sup>  |
| 2021 | **CVE-2021-30892** (*Shrootless*) | `com.apple.rootless.install` entitlement वाले इंस्टॉलेशन डेमन का दुरुपयोग करके मनमानी पोस्ट-इंस्टॉलेशन स्क्रिप्ट चलाई जा सकती थीं, SIP को निष्क्रिय किया जा सकता था और मनमाने kext लोड किए जा सकते थे। <sup>[[3]](#references)</sup> |

**रेड-टीमर्स के लिए मुख्य बातें**

1. **ऐसे entitlement वाले डेमन खोजें (`codesign -dvv /path/bin | grep entitlements`) जो Disk Arbitration, Installer या Kext Management के साथ इंटरैक्ट करते हैं।**  
2. **SIP को दरकिनार करने के दुरुपयोग से लगभग हमेशा kext लोड करने की क्षमता मिलती है → कर्नेल कोड निष्पादन**.

**रक्षा संबंधी सुझाव**

*SIP सक्षम रखें*, गैर-Apple बाइनरी से आने वाले `kmutil load`/`kmutil create -n aux` आह्वानों पर नज़र रखें और `/Library/Extensions` में किसी भी लेखन पर अलर्ट दें। Endpoint Security इवेंट `ES_EVENT_TYPE_NOTIFY_KEXTLOAD` लगभग रीयल-टाइम दृश्यता प्रदान करते हैं।

## <span class="translation-source-anchor" id="debugging-macos-kernel--kexts"></span>macOS कर्नेल और kexts की डीबगिंग

Apple का सुझाया गया वर्कफ़्लो है कि चल रहे बिल्ड से मेल खाने वाला **Kernel Debug Kit (KDK)** बनाया जाए और फिर **KDP (Kernel Debugging Protocol)** नेटवर्क सत्र के ज़रिए **LLDB** जोड़ा जाए।

### <span class="translation-source-anchor" id="one-shot-local-debug-of-a-panic"></span>पैनिक की एक बार की स्थानीय डीबगिंग

```bash
# Create a symbolication bundle for the latest panic
sudo kdpwrit dump latest.kcdata
kmutil analyze-panic latest.kcdata -o ~/panic_report.txt
```

### <span class="translation-source-anchor" id="live-remote-debugging-from-another-mac"></span>दूसरे Mac से लाइव रिमोट डीबगिंग

1. लक्ष्य मशीन के लिए सटीक **KDK** संस्करण डाउनलोड और इंस्टॉल करें।
2. लक्ष्य Mac और होस्ट Mac को **USB-C या Thunderbolt केबल** से जोड़ें।
3. **लक्ष्य** पर:

```bash
sudo nvram boot-args="debug=0x100 kdp_match_name=macbook-target"
reboot
```

4. **होस्ट** पर:

```bash
lldb
(lldb) kdp-remote "udp://macbook-target"
(lldb) bt  # get backtrace in kernel context
```

### <span class="translation-source-anchor" id="attaching-lldb-to-a-specific-loaded-kext"></span>किसी विशिष्ट लोड किए गए kext से LLDB जोड़ना

```bash
# Identify load address of the kext
ADDR=$(kmutil showloaded --bundle-identifier com.example.driver | awk '{print $4}')

# Attach
sudo lldb -n kernel_task -o "target modules load --file /Library/Extensions/Example.kext/Contents/MacOS/Example --slide $ADDR"
```

> ℹ️  KDP केवल **रीड-ओनली** इंटरफ़ेस उपलब्ध कराता है। डायनेमिक इंस्ट्रूमेंटेशन के लिए आपको डिस्क पर मौजूद बाइनरी को पैच करना होगा, **कर्नेल फ़ंक्शन हुकिंग** (जैसे `mach_override`) का उपयोग करना होगा या पूर्ण रीड/राइट के लिए ड्राइवर को **हाइपरवाइज़र** में स्थानांतरित करना होगा।

## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [macOS के लिए DriverKit सुरक्षा - Apple प्लेटफ़ॉर्म सुरक्षा गाइड](https://support.apple.com/guide/security/driverkit-security-seca48c92d43/web)
- [2] [CVE-2024-44243 का विश्लेषण: कर्नेल एक्सटेंशन के ज़रिए macOS System Integrity Protection को बायपास करना - Microsoft Security Blog](https://www.microsoft.com/en-us/security/blog/2025/01/13/analyzing-cve-2024-44243-a-macos-system-integrity-protection-bypass-through-kernel-extensions/)
- [3] [Microsoft ने macOS की नई भेद्यता Shrootless खोजी, जो System Integrity Protection को बायपास कर सकती है - Microsoft Security Blog](https://www.microsoft.com/en-us/security/blog/2021/10/28/microsoft-finds-new-macos-vulnerability-shrootless-that-could-bypass-system-integrity-protection/)

{{#include ../../../banners/hacktricks-training.md}}
