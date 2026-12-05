# <span class="translation-source-anchor" id="macos-apps---inspecting-debugging-and-fuzzing"></span>macOS ऐप्स - निरीक्षण, डिबगिंग और फ़ज़िंग

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="static-analysis"></span>स्थैतिक विश्लेषण

### <span class="translation-source-anchor" id="otool--objdump--nm"></span>otool और objdump और nm

```bash
otool -L /bin/ls #List dynamically linked libraries
otool -tv /bin/ps #Decompile application
```

```bash
objdump -m --dylibs-used /bin/ls #List dynamically linked libraries
objdump -m -h /bin/ls # Get headers information
objdump -m --syms /bin/ls # Check if the symbol table exists to get function names
objdump -m --full-contents /bin/ls # Dump every section
objdump -d /bin/ls # Dissasemble the binary
objdump --disassemble-symbols=_hello --x86-asm-syntax=intel toolsdemo #Disassemble a function using intel flavour
```

```bash
nm -m ./tccd # List of symbols
```

### <span class="translation-source-anchor" id="disarm-old-jtool2"></span>Disarm (पुराना jtool2)

आप [**यहाँ से disarm डाउनलोड कर सकते हैं**](https://newosxbook.com/tools/disarm.html)।

> [!TIP]
> ध्यान दें कि **`disarm`** संपीड़ित IM4P फ़ाइलों (जैसे `kernelcache`) के साथ भी काम कर सकता है और केवल आवश्यक हिस्से निकाल सकता है या बिना निकाले ही आवश्यक हिस्से का विश्लेषण भी कर सकता है।

```bash
export JCOLOR=1
ARCH=arm64e disarm -c -i -I --signature /path/bin # Get bin info and signature
ARCH=arm64e disarm -c -l /path/bin # Get binary sections
ARCH=arm64e disarm -c -L /path/bin # Get binary commands (dependencies included)
ARCH=arm64e disarm -c -S /path/bin # Get symbols (func names, strings...)
ARCH=arm64e disarm -c -d /path/bin # Get disasembled

disarm -e filesets kernelcache.release.d23 # Extract filesets from kernelcache
JDEBUG=1 disarm -e filesets kernelcache.release.d23 # Extract filesets from kernelcache with debug info
disarm -r "code signature" /bin/ps # Check code signature of a binary
disarm -e "code signature" /bin/ps # Extract code signature of a binary
```


### <span class="translation-source-anchor" id="codesign--ldid"></span>कोडसाइन / ldid

> [!TIP]
> **`Codesign`** **macOS** में मिलता है, जबकि **`ldid`** **iOS** में मिलता है

```bash
# Get signer
codesign -vv -d /bin/ls 2>&1 | grep -E "Authority|TeamIdentifier"

# Check if the app’s contents have been modified
codesign --verify --verbose /Applications/Safari.app

# Get entitlements from the binary
codesign -d --entitlements :- /System/Applications/Automator.app # Check the TCC perms

# Check if the signature is valid
spctl --assess --verbose /Applications/Safari.app

# Sign a binary
codesign -s <cert-name-keychain> toolsdemo

# Get signature info
ldid -h <binary>

# Get entitlements
ldid -e <binary>

# Change entilements
## /tmp/entl.xml is a XML file with the new entitlements to add
ldid -S/tmp/entl.xml <binary>
```

### <span class="translation-source-anchor" id="suspiciouspackage"></span>संदिग्ध पैकेज

[**SuspiciousPackage**](https://mothersruin.com/software/SuspiciousPackage/get.html) एक ऐसा टूल है जो **.pkg** फ़ाइलों (इंस्टॉलर) का निरीक्षण करने और इंस्टॉल करने से पहले यह देखने के लिए उपयोगी है कि उनके अंदर क्या है।\
इन इंस्टॉलर में `preinstall` और `postinstall` bash स्क्रिप्ट होती हैं, जिनका मैलवेयर लेखक आमतौर पर **मैलवेयर** को **सिस्टम में** **बनाए रखने** के लिए दुरुपयोग करते हैं।

### hdiutil

यह टूल Apple डिस्क इमेज (`.dmg`) फ़ाइलों को **माउंट** करता है, ताकि कुछ भी चलाने से पहले उनका निरीक्षण किया जा सके:

```bash
hdiutil attach ~/Downloads/Firefox\ 58.0.2.dmg
```

इसे `/Volumes` में माउंट किया जाएगा

### <span class="translation-source-anchor" id="packed-binaries"></span>पैक किए गए बाइनरी

- उच्च एंट्रॉपी की जाँच करें
- स्ट्रिंग्स की जाँच करें (यदि लगभग कोई समझने योग्य स्ट्रिंग नहीं है, तो फ़ाइल पैक की गई है)
- macOS के लिए UPX पैकर `__XHDR` नाम का सेक्शन बनाता है।

## <span class="translation-source-anchor" id="static-objective-c-analysis"></span>स्थैतिक Objective-C विश्लेषण

### <span class="translation-source-anchor" id="metadata"></span>मेटाडेटा

> [!CAUTION]
> ध्यान दें कि Objective-C में लिखे गए प्रोग्राम [Mach-O बाइनरी](../macos-files-folders-and-binaries/universal-binaries-and-mach-o-format.md) में **कंपाइल** किए **जाने पर** अपनी क्लास घोषणाओं को **बनाए रखते हैं**। ऐसी क्लास घोषणाओं में **शामिल होते हैं** इनके नाम और प्रकार:

- परिभाषित इंटरफ़ेस
- इंटरफ़ेस मेथड
- इंटरफ़ेस इंस्टेंस वेरिएबल
- परिभाषित प्रोटोकॉल

ध्यान दें कि बाइनरी को रिवर्स करना अधिक कठिन बनाने के लिए इन नामों को अस्पष्ट किया जा सकता है।

### <span class="translation-source-anchor" id="function-calling"></span>फ़ंक्शन कॉल करना

जब objective-C का उपयोग करने वाली बाइनरी में किसी फ़ंक्शन को कॉल किया जाता है, तो उस फ़ंक्शन को कॉल करने के बजाय कंपाइल किया गया कोड **`objc_msgSend`** को कॉल करेगा। यह अंतिम फ़ंक्शन को कॉल करेगा:

![मेटाडेटा - फ़ंक्शन कॉल करना: जब objective-C का उपयोग करने वाली बाइनरी में किसी फ़ंक्शन को कॉल किया जाता है, तो उस फ़ंक्शन को कॉल करने के बजाय कंपाइल किया गया कोड objc msgSend को कॉल करेगा। यह ... को कॉल करेगा](<../../../images/image (305).png>)

इस फ़ंक्शन के लिए अपेक्षित पैरामीटर हैं:

- पहला पैरामीटर (**self**) "एक ऐसा पॉइंटर है जो **उस क्लास के इंस्टेंस की ओर इंगित करता है जिसे संदेश प्राप्त करना है**"। या सरल शब्दों में, यह वह ऑब्जेक्ट है जिस पर मेथड लागू किया जा रहा है। यदि मेथड एक क्लास मेथड है, तो यह क्लास ऑब्जेक्ट (समग्र रूप में) का एक इंस्टेंस होगा, जबकि इंस्टेंस मेथड के लिए, self क्लास के इंस्टैंशिएट किए गए इंस्टेंस को एक ऑब्जेक्ट के रूप में इंगित करेगा।
- दूसरा पैरामीटर (**op**) "उस मेथड का selector है जो संदेश को संभालता है"। फिर से, सरल शब्दों में, यह बस **मेथड का नाम है।**
- बाकी पैरामीटर वे **मान हैं जिनकी मेथड को आवश्यकता होती है** (op)।

इस पेज पर देखें कि ARM64 में **`lldb` से यह जानकारी आसानी से कैसे प्राप्त करें** :


{{#ref}}
arm64-basic-assembly.md
{{#endref}}

x64:

| **आर्ग्युमेंट**      | **रजिस्टर**                                                    | **(के लिए) objc_msgSend**                                 |
| ----------------- | --------------------------------------------------------------- | ------------------------------------------------------ |
| **पहला आर्ग्युमेंट**  | **rdi**                                                         | **self: वह ऑब्जेक्ट जिस पर मेथड लागू किया जा रहा है** |
| **दूसरा आर्ग्युमेंट**  | **rsi**                                                         | **op: मेथड का नाम**                             |
| **तीसरा आर्ग्युमेंट**  | **rdx**                                                         | **विधि का पहला आर्ग्युमेंट**                         |
| **चौथा आर्ग्युमेंट**  | **आरसीएक्स**                                                         | **विधि का दूसरा आर्ग्युमेंट**                         |
| **पाँचवाँ आर्ग्युमेंट**  | **r8**                                                          | **विधि का तीसरा आर्ग्युमेंट**                         |
| **छठा आर्ग्युमेंट**  | **r9**                                                          | **विधि का चौथा आर्ग्युमेंट**                         |
| **सातवाँ और आगे के आर्ग्युमेंट** | <p><strong>rsp+</strong><br><strong>(स्टैक पर)</strong></p> | **विधि का पाँचवाँ और आगे का आर्ग्युमेंट**                        |

### <span class="translation-source-anchor" id="dump-objectivec-metadata"></span>Objective-C मेटाडेटा डंप करें

### <span class="translation-source-anchor" id="dynadump"></span>डाइनाडंप

[**Dynadump**](https://github.com/DerekSelander/dynadump) Objective-C बाइनरी की क्लास डंप करने का एक टूल है। GitHub पर dylib का उल्लेख है, लेकिन यह एक्ज़ीक्यूटेबल के साथ भी काम करता है।

```bash
./dynadump dump /path/to/bin
```

लेखन के समय, **यह अभी सबसे अच्छा काम करने वाला टूल है**।

#### <span class="translation-source-anchor" id="regular-tools"></span>सामान्य टूल

```bash
nm --dyldinfo-only /path/to/bin
otool -ov /path/to/bin
objdump --macho --objc-meta-data /path/to/bin
```

#### <span class="translation-source-anchor" id="class-dump"></span>क्लास-डंप

[**class-dump**](https://github.com/nygard/class-dump/) मूल टूल है, जो Objective-C फ़ॉर्मैट किए गए कोड में क्लास, कैटेगरी और प्रोटोकॉल के डिक्लेरेशन जनरेट करता है।

यह पुराना है और इसका रखरखाव नहीं किया जाता, इसलिए शायद यह ठीक से काम न करे।

#### <span class="translation-source-anchor" id="icdump"></span>आईसीडंप

[**iCDump**](https://github.com/romainthomas/iCDump) एक आधुनिक और क्रॉस-प्लैटफ़ॉर्म Objective-C क्लास डंप टूल है। मौजूदा टूल की तुलना में, iCDump Apple इकोसिस्टम से स्वतंत्र रूप से चल सकता है और इसमें Python बाइंडिंग उपलब्ध हैं।

```python
import icdump
metadata = icdump.objc.parse("/path/to/bin")

print(metadata.to_decl())
```

## <span class="translation-source-anchor" id="static-swift-analysis"></span>स्थिर Swift विश्लेषण

Swift बाइनरी में, Objective-C संगतता होने के कारण, कभी-कभी [class-dump](https://github.com/nygard/class-dump/) का उपयोग करके घोषणाएँ निकाली जा सकती हैं, लेकिन हमेशा नहीं।

**`jtool -l`** या **`otool -l`** कमांड लाइन से **`__swift5`** प्रीफ़िक्स से शुरू होने वाले कई सेक्शन ढूँढ़ना संभव है:

```bash
jtool2 -l /Applications/Stocks.app/Contents/MacOS/Stocks
LC 00: LC_SEGMENT_64              Mem: 0x000000000-0x100000000    __PAGEZERO
LC 01: LC_SEGMENT_64              Mem: 0x100000000-0x100028000    __TEXT
    [...]
    Mem: 0x100026630-0x100026d54        __TEXT.__swift5_typeref
    Mem: 0x100026d60-0x100027061        __TEXT.__swift5_reflstr
    Mem: 0x100027064-0x1000274cc        __TEXT.__swift5_fieldmd
    Mem: 0x1000274cc-0x100027608        __TEXT.__swift5_capture
    [...]
```

इन सेक्शनों में संग्रहीत [**जानकारी के बारे में अधिक जानकारी इस ब्लॉग पोस्ट में**](https://knight.sc/reverse%20engineering/2019/07/17/swift-metadata.html) मिल सकती है।<sup>[[5]](#references)</sup>

इसके अलावा, **Swift बाइनरी में प्रतीक हो सकते हैं** (उदाहरण के लिए, लाइब्रेरी को प्रतीक संग्रहीत करने होते हैं ताकि उनके फ़ंक्शन कॉल किए जा सकें)। **प्रतीकों में आमतौर पर फ़ंक्शन के नाम** और विशेषताओं की जानकारी भद्दे ढंग से होती है, इसलिए वे बहुत उपयोगी हैं और मूल नाम प्राप्त करने के लिए "**डीमैंगलर** " उपलब्ध हैं:

```bash
# Ghidra plugin
https://github.com/ghidraninja/ghidra_scripts/blob/master/swift_demangler.py

# Swift cli
swift demangle
```

## <span class="translation-source-anchor" id="dynamic-analysis"></span>डायनेमिक विश्लेषण

> [!WARNING]
> **SIP को डिफ़ॉल्ट डिबगिंग चरण के रूप में अक्षम न करें।** `com.apple.security.get-task-allow` वाले डेवलपमेंट बिल्ड को SIP सक्षम रहते हुए डिबग किया जा सकता है। LLDB आज़माने से पहले `codesign -d --entitlements :- /path/to/binary` से लक्ष्य की जाँच करें। केवल डीबगर एंटाइटलमेंट होने से SIP-संरक्षित लक्ष्यों तक पहुँच नहीं मिलती।<sup>[[15]](#references)</sup>
>
> हर्डन्ड रनटाइम वाला वितरित ऐप आमतौर पर `get-task-allow` को शामिल नहीं करता और अटैच होने से रोकता है। यदि संभव हो, तो डेवलपर द्वारा दिया गया डिबग बिल्ड इस्तेमाल करें; इस्तेमाल के बाद फेंक दी जाने वाली प्रति पर फिर से हस्ताक्षर करने से परीक्षण के तहत व्यवहार बदल सकता है। यदि किसी संरक्षित लक्ष्य के लिए SIP अक्षम करना आवश्यक हो, तो ऐसी मशीन के बजाय एक समर्पित परीक्षण मशीन या VM इस्तेमाल करें जिस पर आप निर्भर हों।<sup>[[16]](#references)</sup>
>
> अलग-थलग परीक्षण परिवेश में संरक्षित लक्ष्य के लिए पहले दिए गए मार्गदर्शन में ये विकल्प सूचीबद्ध थे:
>
> ध्यान दें कि बाइनरी डिबग करने के लिए, SIP को अक्षम करना (`csrutil disable` या `csrutil enable --without debug`) आवश्यक है, या बाइनरी को किसी अस्थायी फ़ोल्डर में कॉपी करके `codesign --remove-signature <binary-path>` के साथ हस्ताक्षर हटाएँ या बाइनरी की डिबगिंग की अनुमति दें ([इस स्क्रिप्ट](https://gist.github.com/carlospolop/a66b8d72bb8f43913c4b5ae45672578b) का उपयोग कर सकते हैं)
>
> यह SIP की सामान्य आवश्यकता नहीं है: डिबग बिल्ड को प्राथमिकता दें, और ध्यान रखें कि कॉपी करने या हस्ताक्षर बदलने से परीक्षण के तहत व्यवहार बदल सकता है।

> [!WARNING]
> ध्यान दें कि macOS पर `cloudconfigurationd` जैसे **सिस्टम बाइनरी को इंस्ट्रूमेंट** करने के लिए **SIP अक्षम होना चाहिए** (केवल हस्ताक्षर हटाने से काम नहीं चलेगा)।

### <span class="translation-source-anchor" id="apis"></span>API

macOS कुछ दिलचस्प API उपलब्ध कराता है जो प्रक्रियाओं के बारे में जानकारी देते हैं:

- `proc_info`: यह मुख्य API है, जो हर प्रक्रिया के बारे में बहुत-सी जानकारी देता है। अन्य प्रक्रियाओं की जानकारी पाने के लिए रूट होना ज़रूरी है, लेकिन विशेष एंटाइटलमेंट या mach पोर्ट की आवश्यकता नहीं होती।
- `libsysmon.dylib`: XPC फ़ंक्शन के ज़रिए प्रक्रिया की जानकारी उपलब्ध कराता है, लेकिन कॉल करने वालों के पास `com.apple.sysmond.client` एंटाइटलमेंट होना चाहिए।

### <span class="translation-source-anchor" id="stackshot--microstackshots"></span>Stackshot और microstackshots

**स्टैकशॉट लेना** एक ऐसी तकनीक है जिसका उपयोग प्रक्रियाओं की स्थिति कैप्चर करने के लिए किया जाता है, जिसमें चल रहे सभी थ्रेड के कॉल स्टैक शामिल होते हैं। यह विशेष रूप से डिबगिंग, प्रदर्शन विश्लेषण और किसी निश्चित समय पर सिस्टम के व्यवहार को समझने के लिए उपयोगी है। iOS और macOS पर, **`sample`** और **`spindump`** जैसे टूल सहित कई टूल और तरीकों से स्टैकशॉट लिया जा सकता है।

### <span class="translation-source-anchor" id="sysdiagnose"></span>सिस्टम निदान

यह टूल (`/usr/bini/ysdiagnose`) मूलतः आपके कंप्यूटर से बहुत सारी जानकारी इकट्ठा करता है और इसके लिए `ps`, `zprint` जैसी दर्जनों अलग-अलग कमांड चलाता है...

इसे **root** के रूप में चलाना आवश्यक है, और डेमॉन `/usr/libexec/sysdiagnosed` के पास `com.apple.system-task-ports` और `get-task-allow` जैसी बहुत दिलचस्प एंटाइटलमेंट्स हैं।

इसकी plist `/System/Library/LaunchDaemons/com.apple.sysdiagnose.plist` में स्थित है, जिसमें 3 MachServices घोषित हैं:

- `com.apple.sysdiagnose.CacheDelete`: /var/rmp में पुराने आर्काइव हटाता है
- `com.apple.sysdiagnose.kernel.ipc`: विशेष पोर्ट 23 (कर्नेल)
- `com.apple.sysdiagnose.service.xpc`: `Libsysdiagnose` Obj-C क्लास के माध्यम से यूज़र मोड इंटरफ़ेस। डिक्ट में तीन आर्ग्युमेंट पास किए जा सकते हैं (`compress`, `display`, `run`)

### <span class="translation-source-anchor" id="unified-logs"></span>यूनिफ़ाइड लॉग्स

macOS व्यापक लॉग बनाता है, जो किसी ऐप्लिकेशन के व्यवहार का विश्लेषण करते समय उपयोगी होते हैं।

कुछ लॉग फ़ील्ड में उपयोगकर्ता या डिवाइस की पहचान बताने वाली जानकारी छिपाने के लिए `<private>` टैग होता है। पुराने निर्देशों में कभी-कभी इन फ़ील्ड को दिखाने के लिए प्रमाणपत्र इंस्टॉल करने का उल्लेख होता है; मौजूदा डिबगिंग मार्गदर्शन में इसके बजाय `Enable-Private-Data` वाला स्पष्ट रूप से सीमित कॉन्फ़िगरेशन प्रोफ़ाइल या प्रति-ऐप्लिकेशन `OSLogPreferences` का उपयोग किया जाता है, और व्यवहार सबसिस्टम तथा macOS रिलीज़ के अनुसार अलग-अलग हो सकता है। पुराने प्रमाणपत्र/प्रोफ़ाइल संबंधी विवरण संदर्भों में रखे गए हैं। <sup>[[8]](#references)</sup><sup>[[9]](#references)</sup>

### <span class="translation-source-anchor" id="hopper"></span>हॉपर

#### <span class="translation-source-anchor" id="left-panel"></span>बायाँ पैनल

Hopper के बाएँ पैनल में बाइनरी के सिंबल (**Labels**), प्रोसीजर और फ़ंक्शन की सूची (**Proc**) तथा स्ट्रिंग्स (**Str**) देखी जा सकती हैं। ये सभी स्ट्रिंग्स नहीं हैं, बल्कि Mac-O फ़ाइल के विभिन्न हिस्सों में परिभाषित स्ट्रिंग्स हैं (जैसे _cstring या_ `objc_methname`)।

#### <span class="translation-source-anchor" id="middle-panel"></span>मध्य पैनल

मध्य पैनल में आप **डिसअसेंबल किया गया कोड** देख सकते हैं। और संबंधित आइकन पर क्लिक करके इसे **रॉ** डिसअसेंबली, **ग्राफ़**, **डिकम्पाइल्ड** और **बाइनरी** रूप में देख सकते हैं:

<figure><img src="../../../images/image (343).png" alt=""><figcaption></figcaption></figure>

किसी कोड ऑब्जेक्ट पर राइट-क्लिक करने से आप **उस ऑब्जेक्ट के संदर्भों को/से** देख सकते हैं या उसका नाम बदल सकते हैं (यह डिकम्पाइल्ड स्यूडोकोड में काम नहीं करता):

<figure><img src="../../../images/image (1117).png" alt=""><figcaption></figcaption></figure>

इसके अलावा, **नीचे मध्य वाले हिस्से में आप Python कमांड लिख सकते हैं**।

#### <span class="translation-source-anchor" id="right-panel"></span>दायाँ पैनल

दाएँ पैनल में आप उपयोगी जानकारी देख सकते हैं, जैसे **नेविगेशन इतिहास** (ताकि पता चले कि आप मौजूदा स्थिति तक कैसे पहुँचे), **कॉल ग्राफ़**, जहाँ आप उन सभी **फ़ंक्शनों को देख सकते हैं जो इस फ़ंक्शन को कॉल करते हैं** और उन सभी फ़ंक्शनों को भी जिन्हें **यह फ़ंक्शन कॉल करता है**, साथ ही **लोकल वेरिएबल्स** की जानकारी।

### dtrace

यह उपयोगकर्ताओं को अनुप्रयोगों तक अत्यंत **निम्न स्तर** पर पहुँच देता है और उपयोगकर्ताओं को **प्रोग्रामों** को **ट्रेस** करने तथा उनके निष्पादन प्रवाह को बदलने का तरीका भी प्रदान करता है। Dtrace **प्रोब** का उपयोग करता है, जिन्हें **कर्नेल में जगह-जगह रखा जाता है** , जैसे सिस्टम कॉल की शुरुआत और अंत में।

DTrace हर सिस्टम कॉल के लिए प्रोब बनाने हेतु **`dtrace_probe_create`** फ़ंक्शन का उपयोग करता है। ये प्रोब प्रत्येक सिस्टम कॉल के **प्रवेश और निकास बिंदु** पर सक्रिय किए जा सकते हैं। DTrace के साथ संवाद /dev/dtrace के माध्यम से होता है, जो केवल रूट उपयोगकर्ता के लिए उपलब्ध है।<sup>[[1]](#references)</sup>

> [!TIP]
> SIP सुरक्षा को पूरी तरह अक्षम किए बिना Dtrace सक्षम करने के लिए, आप रिकवरी मोड में यह चला सकते हैं: `csrutil enable --without dtrace`
>
> आप उन बाइनरी को **`dtrace`** या **`dtruss`** भी कर सकते हैं, जिन्हें **आपने कंपाइल किया है**।

dtrace के उपलब्ध प्रोब इस कमांड से प्राप्त किए जा सकते हैं:

```bash
dtrace -l | head
   ID   PROVIDER            MODULE                          FUNCTION NAME
    1     dtrace                                                     BEGIN
    2     dtrace                                                     END
    3     dtrace                                                     ERROR
   43    profile                                                     profile-97
   44    profile                                                     profile-199
```

प्रोब नाम के चार भाग होते हैं: प्रोवाइडर, मॉड्यूल, फ़ंक्शन और नाम (`fbt:mach_kernel:ptrace:entry`)। यदि आप नाम का कोई भाग निर्दिष्ट नहीं करते हैं, तो Dtrace उस भाग को वाइल्डकार्ड के रूप में लागू करेगा।

प्रोब सक्रिय करने और उनके सक्रिय होने पर की जाने वाली कार्रवाइयाँ निर्दिष्ट करने के लिए DTrace को कॉन्फ़िगर करने हेतु, हमें D भाषा का उपयोग करना होगा।

अधिक विस्तृत विवरण और और उदाहरण यहाँ मिल सकते हैं: [https://illumos.org/books/dtrace/chp-intro.html](https://illumos.org/books/dtrace/chp-intro.html)

#### <span class="translation-source-anchor" id="examples"></span>उदाहरण

`man -k dtrace` चलाकर **उपलब्ध DTrace स्क्रिप्ट** की सूची देखें। उदाहरण: `sudo dtruss -n binary`

- इनलाइन

```bash
#Count the number of syscalls of each running process
sudo dtrace -n 'syscall:::entry {@[execname] = count()}'
```

- स्क्रिप्ट

```bash
syscall:::entry
/pid == $1/
{
}

#Log every syscall of a PID
sudo dtrace -s script.d 1234
```

```bash
syscall::open:entry
{
    printf("%s(%s)", probefunc, copyinstr(arg0));
}
syscall::close:entry
{
        printf("%s(%d)\n", probefunc, arg0);
}

#Log files opened and closed by a process
sudo dtrace -s b.d -c "cat /etc/hosts"
```

```bash
syscall:::entry
{
        ;
}
syscall:::return
{
        printf("=%d\n", arg1);
}

#Log sys calls with values
sudo dtrace -s syscalls_info.d -c "cat /etc/hosts"
```

### dtruss

```bash
dtruss -c ls #Get syscalls of ls
dtruss -c -p 1000 #get syscalls of PID 1000
```

### kdebug

यह एक कर्नेल ट्रेसिंग सुविधा है। प्रलेखित कोड **`/usr/share/misc/trace.codes`** में मिल सकते हैं।

`latency`, `sc_usage`, `fs_usage` और `trace` जैसे टूल इसका आंतरिक रूप से उपयोग करते हैं।

`kdebug` के साथ इंटरफ़ेस करने के लिए `sysctl` का उपयोग `kern.kdebug` नेमस्पेस के ज़रिए किया जाता है। उपयोग किए जाने वाले MIB `sys/sysctl.h` में मिल सकते हैं और फ़ंक्शन `bsd/kern/kdebug.c` में लागू किए गए हैं।

कस्टम क्लाइंट के साथ kdebug से संवाद करने के सामान्य चरण ये हैं:

- KERN_KDSETREMOVE से मौजूदा सेटिंग हटाएँ
- KERN_KDSETBUF और KERN_KDSETUP से ट्रेस सेट करें
- बफ़र प्रविष्टियों की संख्या प्राप्त करने के लिए KERN_KDGETBUF का उपयोग करें
- KERN_KDPINDEX से अपने क्लाइंट को ट्रेस से बाहर निकालें
- KERN_KDENABLE के साथ ट्रेसिंग सक्षम करें
- KERN_KDREADTR को कॉल करके बफ़र पढ़ें
- हर थ्रेड को उसकी प्रक्रिया से मिलाने के लिए KERN_KDTHRMAP कॉल करें।

यह जानकारी प्राप्त करने के लिए Apple टूल **`trace`** या कस्टम टूल [kDebugView (kdv)](https://newosxbook.com/tools/kdv.html) का उपयोग किया जा सकता है।

**ध्यान दें कि Kdebug एक समय में केवल 1 ग्राहक के लिए उपलब्ध है।** इसलिए एक समय में k-debug-संचालित केवल एक टूल चलाया जा सकता है।

### ktrace

`ktrace_*` API, `libktrace.dylib` से आते हैं, जो `Kdebug` के API को रैप करते हैं। इसके बाद, कोई क्लाइंट `ktrace_session_create` और `ktrace_events_[single/class]` को कॉल करके विशिष्ट कोड पर कॉलबैक सेट कर सकता है और फिर `ktrace_start` से इसे शुरू कर सकता है।

आप इसे **SIP सक्रिय होने पर भी** इस्तेमाल कर सकते हैं

क्लाइंट के रूप में आप `ktrace` यूटिलिटी का उपयोग कर सकते हैं:

```bash
ktrace trace -s -S -t c -c ls | grep "ls("
```

या `tailspin`।

### kperf

इसका उपयोग कर्नेल स्तर पर प्रोफ़ाइलिंग करने के लिए किया जाता है और इसे `Kdebug` कॉलआउट का उपयोग करके बनाया गया है।

मूलतः, वैश्विक वेरिएबल `kernel_debug_active` की जाँच की जाती है और यदि यह सेट है, तो यह `Kdebug` कोड और कॉल करने वाले कर्नेल फ़्रेम के पते के साथ `kperf_kdebug_handler` को कॉल करता है। यदि `Kdebug` कोड चुने गए कोड से मेल खाता है, तो इसे बिटमैप के रूप में कॉन्फ़िगर की गई "क्रियाएँ" मिलती हैं (विकल्पों के लिए `osfmk/kperf/action.h` देखें)।

Kperf में एक sysctl MIB तालिका भी है: (रूट के रूप में) `sysctl kperf`। ये कोड `osfmk/kperf/kperfbsd.c` में मिल सकते हैं।

इसके अलावा, Kperf की कुछ कार्यक्षमता `kpc` में मौजूद है, जो मशीन के प्रदर्शन काउंटरों के बारे में जानकारी देता है।

### ProcessMonitor

[**ProcessMonitor**](https://objective-see.com/products/utilities.html#ProcessMonitor) एक बहुत उपयोगी टूल है, जिससे यह जाँचा जा सकता है कि कोई प्रक्रिया उससे संबंधित कौन-सी कार्रवाइयाँ कर रही है (उदाहरण के लिए, यह देखना कि कोई प्रक्रिया कौन-सी नई प्रक्रियाएँ बना रही है)।

### SpriteTree

[**SpriteTree**](https://themittenmac.com/tools/) एक टूल है जो प्रक्रियाओं के बीच संबंधों को प्रिंट करता है।\
आपको **`sudo eslogger fork exec rename create > cap.json`** जैसी कमांड से अपने Mac की निगरानी करनी होगी (इसे लॉन्च करने वाले टर्मिनल को FDA की आवश्यकता है)। फिर आप सभी संबंध देखने के लिए इस टूल में JSON लोड कर सकते हैं:

<figure><img src="../../../images/image (1182).png" alt="" width="375"><figcaption></figcaption></figure>

### FileMonitor

[**FileMonitor**](https://objective-see.com/products/utilities.html#FileMonitor) फ़ाइल की घटनाओं, जैसे बनना, संशोधित होना और हटाया जाना, की निगरानी करता है।

### Crescendo

[**Crescendo**](https://github.com/SuprHackerSteve/Crescendo) एक GUI टूल है, जिसका रूप-रंग Windows उपयोगकर्ताओं को Microsoft Sysinternal के _Procmon_ जैसा लग सकता है। इस टूल से विभिन्न प्रकार के इवेंट की रिकॉर्डिंग शुरू और बंद की जा सकती है, फ़ाइल, प्रक्रिया, नेटवर्क आदि जैसी श्रेणियों के आधार पर इन इवेंट को फ़िल्टर किया जा सकता है, और रिकॉर्ड किए गए इवेंट को json फ़ॉर्मैट में सहेजा जा सकता है।

### Apple Instruments

[**Apple Instruments**](https://developer.apple.com/library/archive/documentation/Performance/Conceptual/CellularBestPractices/Appendix/Appendix.html) Xcode के डेवलपर टूल का हिस्सा हैं—इनका उपयोग ऐप्लिकेशन के प्रदर्शन की निगरानी करने, मेमोरी लीक की पहचान करने और फ़ाइलसिस्टम गतिविधि को ट्रैक करने के लिए किया जाता है।

![Crescendo - Apple Instruments: Apple Instruments, Xcode के डेवलपर टूल का हिस्सा हैं—इनका उपयोग ऐप्लिकेशन के प्रदर्शन की निगरानी करने, मेमोरी लीक की पहचान करने और फ़ाइलसिस्टम गतिविधि को ट्रैक करने के लिए किया जाता है](<../../../images/image (1138).png>)

### fs_usage

प्रक्रियाओं द्वारा की गई गतिविधियों को फ़ॉलो करने की सुविधा:

```bash
fs_usage -w -f filesys ls #This tracks filesystem actions of proccess names containing ls
fs_usage -w -f network curl #This tracks network actions
```

### TaskExplorer

[**Taskexplorer**](https://objective-see.com/products/taskexplorer.html) बाइनरी द्वारा उपयोग की जाने वाली **लाइब्रेरी** देखने के लिए उपयोगी है, इसकी उपयोग की जा रही **फ़ाइलें** और **नेटवर्क** कनेक्शन भी।\
यह बाइनरी प्रक्रियाओं को **virustotal** के ज़रिए भी जाँचता है और बाइनरी के बारे में जानकारी दिखाता है।

## PT_DENY_ATTACH <a href="#page-title" id="page-title"></a>

[**इस ब्लॉग पोस्ट**](https://knight.sc/debugging/2019/06/03/debugging-apple-binaries-that-use-pt-deny-attach.html) में आपको इसका उदाहरण मिलेगा कि **चल रहे डेमॉन को डीबग** कैसे करें, जो डीबगिंग को रोकने के लिए **`PT_DENY_ATTACH`** का उपयोग करता था, भले ही SIP अक्षम हो।<sup>[[6]](#references)</sup>

`PT_DENY_ATTACH` Darwin-विशिष्ट `ptrace(2)` अनुरोध है, जिसका मान **31** (`0x1f`) है; अन्य तर्कों को अनदेखा किया जाता है। बाद में पैरेंट द्वारा ट्रेस किए जाने से इनकार करने के लिए कोई प्रक्रिया इसे बिना फ़ोर्क किए सीधे कॉल कर सकती है।<sup>[[10]](#references)[[12]](#references)</sup>

```c
#include <sys/ptrace.h>

if (ptrace(PT_DENY_ATTACH, 0, 0, 0) == -1) {
    /* A debugger may already be present. */
}
```

### <span class="translation-source-anchor" id="xnu-state-and-call-ordering"></span>XNU की स्थिति और कॉल का क्रम

नतीजा इस बात पर निर्भर करता है कि कौन-सा `ptrace` अनुरोध पहले XNU तक पहुँचता है:<sup>[[11]](#references)[[12]](#references)</sup>

- **LLDB पहले अटैच होता है:** `debugserver`, `PT_ATTACHEXC` का उपयोग करता है; XNU इसे `PT_ATTACH` में बदलता है, `KAUTH_PROCESS_CANTRACE` प्राधिकरण करता है और लक्ष्य पर `P_LTRACED` सेट करता है। इसके बाद `PT_DENY_ATTACH` को वह फ़्लैग दिखता है और यह लक्ष्य को `W_EXITCODE(ENOTSUP, 0)` के साथ समाप्त कर देता है; LLDB आम तौर पर इसे स्थिति **45** (`0x2d`) के रूप में दिखाता है।
- **लक्ष्य पहले इनकार करता है:** XNU `P_LNOATTACH` सेट करता है। बाद में किया गया अटैच, प्रोसेस-ट्रेसिंग प्राधिकरण द्वारा अस्वीकार कर दिया जाता है; अटैच के त्रुटि-पथ में `P_LNOATTACH` दिखने पर अटैच करने वाली प्रक्रिया को `SIGSEGV` भेजा जाता है, जिससे LLDB में `debugserver` का कनेक्शन टूटता हुआ दिखाई दे सकता है।

इन दोनों स्थितियों में अंतर करने के लिए, लॉन्च करने या अटैच करने से पहले `debugserver` लॉगिंग चालू करें और इसके `ptrace` अनुरोधों की जाँच करें:<sup>[[12]](#references)</sup>

```bash
export LLDB_DEBUGSERVER_LOG_FILE=./debugserver.log
lldb ./target                 # or: lldb -p <pid>
grep ptrace ./debugserver.log
```

### <span class="translation-source-anchor" id="arm64-static-identification-and-bypass"></span>ARM64 की स्थिर पहचान और बायपास

गैर-ऑबफ़स्केटेड ARM64 Mach-O के लिए, इम्पोर्ट किए गए `_ptrace` स्टब का पता लगाएँ और कॉल साइटों की जाँच करें। पहला पूर्णांक तर्क `w0` में पास किया जाता है, इसलिए इस क्रम से एंटी-डीबग अनुरोध सीधे सामने आ जाता है। यह इम्पोर्ट मौजूद न होना निर्णायक नहीं है, क्योंकि कोड `ptrace` को डायनामिक रूप से भी रिज़ॉल्व कर सकता है। आयातित `_sysctl` एंटी-डिबग जाँचों का संकेत भी दे सकता है, हालाँकि इसे भी रनटाइम पर हल किया जा सकता है।<sup>[[7]](#references)[[10]](#references)[[12]](#references)</sup>

```armasm
movz    w0, #0x1f            ; PT_DENY_ATTACH
bl      imp___stubs__ptrace
```

दिखाए गए नमूने में, इमीडिएट को `0x1f` से `0x0` में पैच करने से अनुरोध `PT_TRACE_ME` में बदल जाता है और प्रोग्राम LLDB के अंतर्गत आगे चल पाता है। यह **नमूने-विशिष्ट बायपास** है, कोई सामान्य नो-ऑप नहीं: अनुरोध बदलना है, कॉल छोड़नी है या सफल रिटर्न को बाध्य करना है—यह चुनने से पहले कॉलर की रिटर्न-वैल्यू जाँच और कंट्रोल फ़्लो देखें।<sup>[[10]](#references)[[12]](#references)</sup>

```armasm
movz    w0, #0x0             ; PT_TRACE_ME
bl      imp___stubs__ptrace
```

### lldb

**lldb** , **macOS** बाइनरी **डिबगिंग** के लिए **वास्तविक मानक टूल** है।

```bash
lldb ./malware.bin
lldb -p 1122
lldb -n malware.bin
lldb -n malware.bin --waitfor
```

lldb का उपयोग करते समय Intel फ़्लेवर सेट करने के लिए, अपने होम फ़ोल्डर में **`.lldbinit`** नाम की फ़ाइल बनाएँ और उसमें यह पंक्ति जोड़ें:

```bash
settings set target.x86-disassembly-flavor intel
```

> [!WARNING]
> lldb के भीतर, `process save-core` से किसी प्रोसेस का डंप लें

<table data-header-hidden>
<thead><tr><th width="225"></th><th></th></tr></thead>
<tbody>
<tr><td><strong>कमांड</strong></td><td><strong>विवरण</strong></td></tr>
<tr><td><strong><code>run (r)</code></strong></td><td>निष्पादन शुरू करें, जो ब्रेकपॉइंट आने या प्रक्रिया समाप्त होने तक जारी रहेगा।</td></tr>
<tr><td><strong><code>process launch --stop-at-entry</code></strong></td><td>निष्पादन शुरू करें और प्रवेश बिंदु पर रुकें।</td></tr>
<tr><td><strong><code>continue (c)</code></strong></td><td>डिबग की जा रही प्रक्रिया का निष्पादन जारी रखें।</td></tr>
<tr><td><strong><code>nexti (n / ni)</code></strong></td><td>अगला निर्देश निष्पादित करें। यह कमांड फ़ंक्शन कॉल को छोड़कर आगे बढ़ती है।</td></tr>
<tr><td><strong><code>stepi (s / si)</code></strong></td><td>अगला निर्देश निष्पादित करें। <code>nexti</code> कमांड के विपरीत, यह कमांड फ़ंक्शन कॉल के भीतर जाकर आगे बढ़ती है।</td></tr>
<tr><td><strong><code>finish (f)</code></strong></td><td>वर्तमान फ़ंक्शन (फ़्रेम) के शेष निर्देश निष्पादित करें, वापस लौटें और रुक जाएँ।</td></tr>
<tr><td><strong><code>control + c</code></strong></td><td>निष्पादन रोकें। यदि प्रक्रिया चलाई गई (<code>r</code>) या जारी रखी गई (<code>c</code>), तो इससे वह जहाँ भी वर्तमान में निष्पादित हो रही है, वहीं रुक जाएगी।</td></tr>
<tr><td><strong><code>breakpoint (b)</code></strong></td><td>
<p><code>b main</code> # main नाम वाले किसी भी फ़ंक्शन</p>
<p><code>b &lt;binname&gt;`main</code> # बाइनरी का मुख्य फ़ंक्शन</p>
<p><code>b set -n main --shlib &lt;lib_name&gt;</code> # निर्दिष्ट बाइनरी</p>
<p><code>breakpoint set -r '\[NSFileManager .*\]$'</code> # कोई भी NSFileManager मेथड</p>
<p><code>breakpoint set -r '\[NSFileManager contentsOfDirectoryAtPath:.*\]$'</code></p>
<p><code>break set -r . -s libobjc.A.dylib</code> # उस लाइब्रेरी के सभी फ़ंक्शनों में ब्रेक लगाएँ</p>
<p><code>b -a 0x0000000100004bd9</code></p>
<p><code>br l</code> # ब्रेकपॉइंट सूची</p>
<p><code>br e/dis &lt;num&gt;</code> # सक्षम/अक्षम ब्रेकपॉइंट</p>
<p><code>breakpoint delete &lt;num&gt;</code></p>
</td></tr>
<tr><td><strong><code>help</code></strong></td><td>
<p><code>help breakpoint</code> # ब्रेकपॉइंट कमांड के लिए सहायता प्राप्त करें</p>
<p><code>help memory write</code> # मेमोरी में लिखने के लिए सहायता प्राप्त करें</p>
</td></tr>
<tr><td><strong><code>reg</code></strong></td><td>
<p><code>reg read</code></p>
<p><code>reg read $rax</code></p>
<p><code>reg read $rax --format &lt;<a href="https://lldb.llvm.org/use/variable.html#type-format">format</a>&gt;</code></p>
<p><code>reg write $rip 0x100035cc0</code></p>
</td></tr>
<tr><td><strong><code>x/s &lt;register/memory address&gt;</code></strong></td><td>मेमोरी को नल-टर्मिनेटेड स्ट्रिंग के रूप में दिखाएँ।</td></tr>
<tr><td><strong><code>x/i &lt;register/memory address&gt;</code></strong></td><td>मेमोरी को असेंबली निर्देश के रूप में दिखाएँ।</td></tr>
<tr><td><strong><code>x/b &lt;register/memory address&gt;</code></strong></td><td>मेमोरी को बाइट के रूप में दिखाएँ।</td></tr>
<tr><td><strong><code>print object (po)</code></strong></td><td>
<p>यह पैरामीटर द्वारा संदर्भित ऑब्जेक्ट को प्रिंट करता है।</p>
<p><code>po $raw</code></p>
<p><code>{</code></p>
<p><code>dnsChanger = {</code></p>
<p><code>"affiliate" = "";</code></p>
<p><code>"blacklist_dns" = ();</code></p>
<p>अधिकांश Apple Objective-C API या मेथड ऑब्जेक्ट लौटाते हैं, इसलिए उन्हें “प्रिंट ऑब्जेक्ट” (<code>po</code>) कमांड से दिखाया जाना चाहिए। अगर <code>po</code> से अर्थपूर्ण आउटपुट न मिले, तो <code>x/b</code> का इस्तेमाल करें।</p>
</td></tr>
<tr><td><strong><code>memory</code></strong></td><td>
<code>memory read 0x000....</code><br>
<code>memory read $x0+0xf2a</code><br>
<code>memory write 0x100600000 -s 4 0x41414141</code> # उस पते पर AAAA लिखें<br>
<code>memory write -f s $rip+0x11f+7 "AAAA"</code> # पते पर AAAA लिखें
</td></tr>
<tr><td><strong><code>disassembly</code></strong></td><td>
<p><code>dis</code> # मौजूदा फ़ंक्शन को डिसअसेंबल करें</p>
<p><code>dis -n &lt;funcname&gt;</code> # किसी फ़ंक्शन को डिसअसेंबल करें</p>
<p><code>dis -n &lt;funcname&gt; -b &lt;basename&gt;</code> # किसी फ़ंक्शन<br>
<code>dis -c 6</code> # छह लाइनों को डिसअसेंबल करें<br>
<code>dis -c 0x100003764 -e 0x100003768</code> # एक पते से दूसरे पते तक डिसअसेंबल करें<br>
<code>dis -p -c 4</code> # मौजूदा पते से डिसअसेंबल करना शुरू करें</p>
</td></tr>
<tr><td><strong><code>parray</code></strong></td><td><code>parray 3 (char **)$x1</code> # <code>x1</code> रजिस्टर में तीन घटकों वाली ऐरे का निरीक्षण करें</td></tr>
<tr><td><strong><code>image dump sections</code></strong></td><td>मौजूदा प्रोसेस मेमोरी का मैप प्रिंट करें।</td></tr>
<tr><td><strong><code>image dump symtab &lt;library&gt;</code></strong></td><td><code>image dump symtab CoreNLP</code> # CoreNLP से हर प्रतीक का पता प्राप्त करें</td></tr>
</tbody>
</table>

> [!TIP]
> **`objc_sendMsg`** फ़ंक्शन को कॉल करने पर, **rsi** रजिस्टर में **मेथड का नाम** नल-टर्मिनेटेड (“C”) स्ट्रिंग के रूप में होता है। lldb के ज़रिए नाम प्रिंट करने के लिए:
>
> `(lldb) x/s $rsi: 0x1000f1576: "startMiningWithPort:password:coreCount:slowMemory:currency:"`
>
> `(lldb) print (char*)$rsi:`\
> `(char *) $1 = 0x00000001000f1576 "startMiningWithPort:password:coreCount:slowMemory:currency:"`
>
> `(lldb) reg read $rsi: rsi = 0x00000001000f1576 "startMiningWithPort:password:coreCount:slowMemory:currency:"`

### <span class="translation-source-anchor" id="anti-dynamic-analysis"></span>एंटी-डायनेमिक विश्लेषण

#### <span class="translation-source-anchor" id="vm-detection"></span>VM का पता लगाना

- कमांड **`sysctl hw.model`** आम तौर पर भौतिक हार्डवेयर पर Mac मॉडल पहचानकर्ता लौटाता है, जबकि VM में यह अलग मान लौटा सकता है।<sup>[[3]](#references)</sup>
- **`hw.logicalcpu`** और **`hw.physicalcpu`** के मानों में फेरबदल करके, कुछ मैलवेयर VM का पता लगाने की कोशिश करते हैं।<sup>[[4]](#references)</sup>
- अनपैक करने से पहले अगले चरण की जाँच के दौरान, कोई लोडर VM का पता लगाने के लिए `kern.hv_vmm_present` और `machdep.cpu.brand_string` को `sysctl` के माध्यम से भी पूछ सकता है। ये जाँचें नीचे बताई गई डिबगर-अटैचमेंट जाँच का विकल्प नहीं, बल्कि उसका पूरक हैं।<sup>[[20]](#references)</sup>
- कुछ मैलवेयर MAC पते (00:50:56) के आधार पर यह भी **पता लगा सकते हैं** कि मशीन **VMware** -आधारित है या नहीं।
- इस तरह के सरल कोड से यह भी पता लगाया जा सकता है कि **किसी प्रोसेस को डिबग किया जा रहा है या नहीं** :
  - `if(P_TRACED == (info.kp_proc.p_flag & P_TRACED)){ //process being debugged }`
- यह `ptrace` सिस्टम कॉल को `PT_DENY_ATTACH` फ़्लैग के साथ भी चला सकता है। इससे डिबगर को अटैच होने और ट्रेस करने से रोका जाता है। क्रम पर निर्भर XNU व्यवहार, `debugserver` लॉगिंग और ARM64 पैचिंग वर्कफ़्लो के लिए [PT_DENY_ATTACH अनुभाग](#page-title) देखें।<sup>[[7]](#references)[[12]](#references)</sup>
- यह **`ptrace`** सिस्टम कॉल को **`PT_DENY_ATTACH`** फ़्लैग के साथ भी चला सकता है। क्रम पर निर्भर XNU व्यवहार, `debugserver` लॉगिंग और ARM64 पैचिंग वर्कफ़्लो के लिए [PT_DENY_ATTACH अनुभाग](#page-title) देखें।<sup>[[7]](#references)[[12]](#references)</sup>
  - आप जाँच सकते हैं कि **`sysctl`** या **`ptrace`** फ़ंक्शन **आयात** किया जा रहा है या नहीं (हालाँकि मैलवेयर इसे डायनेमिक रूप से आयात कर सकता है)।
  - इस लेख में बताए अनुसार, “[एंटी-डिबग तकनीकों को विफल करना: macOS ptrace के वैरिएंट](https://alexomara.com/blog/defeating-anti-debug-techniques-macos-ptrace-variants/)” :<sup>[[7]](#references)</sup>\
    “_संदेश Process # exited with **status = 45 (0x0000002d)** आमतौर पर इस बात का स्पष्ट संकेत होता है कि डिबग लक्ष्य **PT_DENY_ATTACH** का उपयोग कर रहा है_”
#### <span class="translation-source-anchor" id="fork-process-handoff"></span>`fork()` प्रोसेस हैंडऑफ़

कोई प्रोसेस स्टार्टअप के आसपास `fork()` कॉल करके, पैरेंट को समाप्त करके ( `fork()` एक धनात्मक चाइल्ड PID लौटाता है) और संरक्षित लॉजिक को केवल चाइल्ड में जारी रखकर (`fork()`, `0` लौटाता है) उस डिबगर से बच सकता है जो मूल PID से जुड़ा रहता है। `fork` को `dlsym(RTLD_DEFAULT, "fork")` से हल करने पर सीधे `_fork` कॉल साइट भी हट जाती है, लेकिन यह केवल विश्लेषण-विरोधी बाधा है: सिंबल-नाम वाली स्ट्रिंग और डायनेमिक-रिज़ॉल्यूशन का डेटा फ़्लो Mach-O बाइनरी में अब भी दिखाई देते हैं।<sup>[[13]](#references)[[14]](#references)</sup>

arm64 पर, निश्चित पतों के बजाय डेटा प्रवाह का अनुसरण करके इस पैटर्न का पता लगाएँ: `dlsym` को दिए गए पहले दो तर्क `x0` और `x1` में पास किए जाते हैं, `RTLD_DEFAULT` `-2` के रूप में दिखाई दे सकता है (उदाहरण के लिए, `movn x0, #1`), और `adrp`/`add` की जोड़ी आम तौर पर `"fork"` स्ट्रिंग का पता बनाती है। `dlsym` स्टब पर `bl` के बाद, `x0` से लौटाए गए पॉइंटर का उसके null जाँच और संग्रहण से होते हुए बाद के अप्रत्यक्ष `blr` तक पता लगाएँ। फिर `w0` में `fork()` के परिणाम का अनुसरण करें: शून्य मान चाइल्ड कंटिन्यूएशन चुनता है, जबकि धनात्मक और `-1` मान पैरेंट/त्रुटि पथ चुनते हैं।<sup>[[13]](#references)[[14]](#references)</sup>

एक स्थिर बायपास में अप्रत्यक्ष कॉल को दबाना और मौजूदा परिणाम-जाँच को चाइल्ड पथ चुनने के लिए बाध्य करना शामिल है। उदाहरण के लिए, यदि कंपाइलर ने नीचे दिखाया गया क्रम बनाया है, तो `blr` और परिणाम के स्टोर को `nop` से पैच करें, शून्य का कृत्रिम परिणाम दें और तुलना/शाखा तर्क को बनाए रखें। इसके बाद एप्लिकेशन चाइल्ड बनाए बिना मूल PID के अंतर्गत चलता रहता है; निर्देश रजिस्टरों और शाखा लक्ष्यों को विश्लेषित बिल्ड के अनुसार समायोजित करना होगा।<sup>[[13]](#references)[[14]](#references)</sup>

```armasm
ldr  x8, [sp, #0x10]
nop                              ; patched blr x8
nop                              ; patched str w0, [sp, #0xc]
mov  w8, #0                      ; patched ldr w8, [sp, #0xc]
subs w8, w8, #0
cset w8, eq
tbnz w8, #0, child_continuation
```

## <span class="translation-source-anchor" id="core-dumps"></span>कोर डंप

कोर डंप तब बनाए जाते हैं, जब:

- `kern.coredump` sysctl का मान 1 पर सेट हो (डिफ़ॉल्ट रूप से)।
- यदि प्रक्रिया suid/sgid न हो या `kern.sugid_coredump` का मान 1 हो (डिफ़ॉल्ट मान 0 है)।
- `AS_CORE` सीमा इस कार्रवाई की अनुमति देती हो। `ulimit -c 0` चलाकर कोर डंप बनना रोका जा सकता है और `ulimit -c unlimited` से उन्हें फिर से सक्षम किया जा सकता है।

ऐसे मामलों में कोर डंप `kern.corefile` sysctl के अनुसार बनाए जाते हैं और आम तौर पर `/cores/core/.%P` में संग्रहीत होते हैं।

## <span class="translation-source-anchor" id="fuzzing"></span>फ़ज़िंग

### <span class="translation-source-anchor" id="reportcrash"></span>[क्रैश रिपोर्ट करें](https://ss64.com/osx/reportcrash.html)

ReportCrash **क्रैश होने वाली प्रक्रियाओं का विश्लेषण करता है और क्रैश रिपोर्ट डिस्क पर सहेजता है**। क्रैश रिपोर्ट में ऐसी जानकारी होती है जो किसी डेवलपर को क्रैश का कारण **समझने में मदद कर सकती है**।\
**प्रति-उपयोगकर्ता launchd संदर्भ में चलने वाले** एप्लिकेशन और अन्य प्रक्रियाओं के लिए, ReportCrash LaunchAgent के रूप में चलता है और उपयोगकर्ता की `~/Library/Logs/DiagnosticReports/` में क्रैश रिपोर्ट सहेजता है।\
डेमन, **सिस्टम launchd संदर्भ में चलने वाली** अन्य प्रक्रियाओं और अन्य विशेषाधिकार-प्राप्त प्रक्रियाओं के लिए, ReportCrash LaunchDaemon के रूप में चलता है और सिस्टम की `/Library/Logs/DiagnosticReports` में क्रैश रिपोर्ट सहेजता है।

यदि आपको चिंता है कि क्रैश रिपोर्टें **Apple को भेजी जा रही हैं** , तो आप उन्हें अक्षम कर सकते हैं। अन्यथा, क्रैश रिपोर्टें **यह पता लगाने में उपयोगी हो सकती हैं कि सर्वर कैसे क्रैश हुआ**।

```bash
#To disable crash reporting:
launchctl unload -w /System/Library/LaunchAgents/com.apple.ReportCrash.plist
sudo launchctl unload -w /System/Library/LaunchDaemons/com.apple.ReportCrash.Root.plist

#To re-enable crash reporting:
launchctl load -w /System/Library/LaunchAgents/com.apple.ReportCrash.plist
sudo launchctl load -w /System/Library/LaunchDaemons/com.apple.ReportCrash.Root.plist
```

### <span class="translation-source-anchor" id="sleep"></span>स्लीप

macOS पर फ़ज़िंग करते समय, Mac को स्लीप होने से रोकें:

- systemsetup -setsleep कभी नहीं
- pmset, सिस्टम सेटिंग्ज़
- [KeepingYouAwake](https://github.com/newmarcel/KeepingYouAwake)

#### <span class="translation-source-anchor" id="ssh-disconnect"></span>SSH डिस्कनेक्शन

यदि आप SSH कनेक्शन के ज़रिए फ़ज़िंग कर रहे हैं, तो यह सुनिश्चित करना ज़रूरी है कि सत्र समाप्त न हो जाए। इसलिए sshd_config फ़ाइल में ये बदलाव करें:

- TCPKeepAlive हाँ
- ClientAliveInterval 0
- ClientAliveCountMax 0

```bash
sudo launchctl unload /System/Library/LaunchDaemons/ssh.plist
sudo launchctl load -w /System/Library/LaunchDaemons/ssh.plist
```

### <span class="translation-source-anchor" id="internal-handlers"></span>आंतरिक हैंडलर

**यह जानने के लिए निम्नलिखित पेज देखें** कि यह कैसे पता लगाया जा सकता है कि **निर्दिष्ट स्कीम या प्रोटोकॉल को संभालने** के लिए कौन-सा ऐप ज़िम्मेदार है:


{{#ref}}
../macos-file-extension-apps.md
{{#endref}}

### <span class="translation-source-anchor" id="enumerating-network-processes"></span>नेटवर्क प्रक्रियाओं की गणना

नेटवर्क डेटा प्रबंधित करने वाली प्रक्रियाओं का पता लगाने के लिए यह उपयोगी है:

```bash
dtrace -n 'syscall::recv*:entry { printf("-> %s (pid=%d)", execname, pid); }' >> recv.log
#wait some time
sort -u recv.log > procs.txt
cat procs.txt
```

या `netstat` या `lsof` का उपयोग करें

### Libgmalloc

<figure><img src="../../../images/Pasted Graphic 14.png" alt=""><figcaption></figcaption></figure>

```bash
lldb -o "target create `which some-binary`" -o "settings set target.env-vars DYLD_INSERT_LIBRARIES=/usr/lib/libgmalloc.dylib" -o "run arg1 arg2" -o "bt" -o "reg read" -o "dis -s \$pc-32 -c 24 -m -F intel" -o "quit"
```

### <span class="translation-source-anchor" id="stateful-mach-ipc-fuzzing"></span>स्टेटफ़ुल Mach IPC फ़ज़िंग

विशेषाधिकार-प्राप्त डेमन द्वारा उपलब्ध कराई गई Mach सेवाएँ उपयोगी फ़ज़िंग लक्ष्य हैं, जब कोई गैर-विशेषाधिकार-प्राप्त या सैंडबॉक्स किया गया क्लाइंट send right प्राप्त कर सकता हो। डेमन की `MachServices` launchd प्रविष्टि से शुरुआत करें और संदेश ID को हैंडलर से जोड़ने के लिए [MIG विश्लेषण वर्कफ़्लो](../macos-proces-abuse/macos-ipc-inter-process-communication/macos-mig-mach-interface-generator.md) का उपयोग करें। बाइट्स में बदलाव करने से पहले, जब कोई सामान्य क्लाइंट सेवा का उपयोग करे, तब MIG सर्वर रूटीन पर ब्रेक लगाएँ और मान्य अनुरोध संदेशों को सीड इनपुट के रूप में सहेजें। ज़रूरी हेडर फ़ील्ड, संदेश आकार और डिस्क्रिप्टर लेआउट बनाए रखें, ताकि बदलाव डिस्पैच में तुरंत विफल होने के बजाय हैंडलर तक पहुँचें।<sup>[[17]](#references)</sup>

कई हैंडलर पहले की कॉल पर निर्भर करते हैं। हार्नेस से सेवा की स्थिति शुरू करवाएँ, फिर प्रत्येक फ़ज़ इनपुट को **ऑपरेशन और आर्ग्युमेंट के क्रम** के रूप में इस्तेमाल करें: सेटअप अनुरोध भेजें (जैसे open या create), लौटाए गए पहचानकर्ता सहेजें और बाद के अनुरोधों में उनका उपयोग करें। इससे कवरेज फ़ीडबैक बार-बार किसी अनआरंभिकृत ऑब्जेक्ट की जाँच पर अटकने के बजाय स्थिति के बदलावों को खोज सकता है।<sup>[[17]](#references)</sup>

क्लोज़्ड-सोर्स लक्ष्य के लिए, MIG डिस्पैच रूटीन को कॉल करने वाले इन-प्रोसेस हार्नेस को Jackalope/TinyInst से इंस्ट्रूमेंट किया जा सकता है। [CoreAudioFuzz हार्नेस](https://github.com/googleprojectzero/p0tools/tree/master/CoreAudioFuzz) एक ठोस कार्यान्वयन है, अन्य सेवाओं के लिए सीधे इस्तेमाल किया जा सकने वाला हार्नेस नहीं।<sup>[[17]](#references)[[18]](#references)[[19]](#references)</sup>

**हर क्रैश को वास्तविक IPC पथ से सत्यापित करें।** डायरेक्ट-डिस्पैच हार्नेस Mach संदेशों के कर्नेल सत्यापन को छोड़ देता है और गलत सकारात्मक परिणाम दे सकता है, खासकर जब वह अमान्य आउट-ऑफ़-लाइन (OOL) मेमोरी या पोर्ट डिस्क्रिप्टर देता हो। हार्नेस में मान्य OOL बैकिंग मेमोरी आवंटित करें, फिर मूल सेवा तक पहुँच वाले क्लाइंट से `mach_msg` के माध्यम से घटाए गए टेस्टकेस को दोबारा चलाएँ और पुष्टि करें कि डेमन अब भी क्रैश होता है।<sup>[[17]](#references)</sup>

### <span class="translation-source-anchor" id="fuzzers"></span>फ़ज़र

#### [AFL++](https://github.com/AFLplusplus/AFLplusplus)

CLI टूल के लिए काम करता है

#### [Litefuzz](https://github.com/sec-tools/litefuzz)

यह कई macOS GUI टूल के साथ “**बस काम करता है**”। कुछ एप्लिकेशन की अतिरिक्त ज़रूरतें होती हैं, जैसे कि विशिष्ट फ़ाइल नाम, कोई खास एक्सटेंशन, या उनकी सैंडबॉक्स कंटेनर से फ़ाइलें पढ़ना (`~/Library/Containers/com.apple.Safari/Data`)।

कुछ उदाहरण:

```bash
# iBooks
litefuzz -l -c "/System/Applications/Books.app/Contents/MacOS/Books FUZZ" -i files/epub -o crashes/ibooks -t /Users/test/Library/Containers/com.apple.iBooksX/Data/tmp -x 10 -n 100000 -ez

# -l : Local
# -c : cmdline with FUZZ word (if not stdin is used)
# -i : input directory or file
# -o : Dir to output crashes
# -t : Dir to output runtime fuzzing artifacts
# -x : Tmeout for the run (default is 1)
# -n : Num of fuzzing iterations (default is 1)
# -e : enable second round fuzzing where any crashes found are reused as inputs
# -z : enable malloc debug helpers

# Font Book
litefuzz -l -c "/System/Applications/Font Book.app/Contents/MacOS/Font Book FUZZ" -i input/fonts -o crashes/font-book -x 2 -n 500000 -ez

# smbutil (using pcap capture)
litefuzz -lk -c "smbutil view smb://localhost:4455" -a tcp://localhost:4455 -i input/mac-smb-resp -p -n 100000 -z

# screensharingd (using pcap capture)
litefuzz -s -a tcp://localhost:5900 -i input/screenshared-session --reportcrash screensharingd -p -n 100000
```

### <span class="translation-source-anchor" id="more-macos-fuzzing-information"></span>macOS फ़ज़िंग के बारे में अधिक जानकारी

- [https://www.youtube.com/watch?v=T5xfL9tEg44](https://www.youtube.com/watch?v=T5xfL9tEg44) <sup>[[2]](#references)</sup>
- [https://github.com/bnagy/slides/blob/master/OSXScale.pdf](https://github.com/bnagy/slides/blob/master/OSXScale.pdf)
- [https://github.com/bnagy/francis/tree/master/exploitaben](https://github.com/bnagy/francis/tree/master/exploitaben)
- [https://github.com/ant4g0nist/crashwrangler](https://github.com/ant4g0nist/crashwrangler)

## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [OS X घटना प्रतिक्रिया: स्क्रिप्टिंग और विश्लेषण](https://www.amazon.com/OS-Incident-Response-Scripting-Analysis-ebook/dp/B01FHOHHVS)
- [2] [Jeremy Brown - फ़ज़िंग का ग्रीष्मकाल: MacOS - DEF CON 29 AppSec Village](https://www.youtube.com/watch?v=T5xfL9tEg44)
- [3] [Mac मैलवेयर की कला, खंड I: विश्लेषण](https://taomm.org/)
- [4] [No Starch Press - Mac मैलवेयर की कला: दुर्भावनापूर्ण सॉफ़्टवेयर का विश्लेषण करने की मार्गदर्शिका](https://nostarch.com/art-mac-malware)
- [5] [knight.sc - इस ब्लॉग पोस्ट के इन अनुभागों में संग्रहीत जानकारी](https://knight.sc/reverse%20engineering/2019/07/17/swift-metadata.html)
- [6] [knight.sc - Pt Deny Attach का उपयोग करने वाले Apple बाइनरी को डीबग करना](https://knight.sc/debugging/2019/06/03/debugging-apple-binaries-that-use-pt-deny-attach.html)
- [7] [alexomara.com - एंटी-डीबग तकनीकों को निष्प्रभावी करना: macOS ptrace के प्रकार](https://alexomara.com/blog/defeating-anti-debug-techniques-macos-ptrace-variants)
- [8] [Apple Developer Forums - Xcode संरचित लॉग और `Enable-Private-Data`](https://developer.apple.com/forums/thread/738648)
- [9] [Super User - macOS एकीकृत लॉग में निजी डेटा दिखाना](https://superuser.com/questions/1532031/how-to-show-private-data-in-macos-unified-log)
- [10] [Apple XNU `ptrace.h` अनुरोध परिभाषाएँ](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/ptrace.h)
- [11] [Apple XNU में `mach_process.c` का `ptrace` कार्यान्वयन](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/mach_process.c)
- [12] [Reverse Society - ptrace की आंतरिक कार्यप्रणाली: यह डीबगर को जुड़ने से कैसे रोकता है](https://blog.reversesociety.co/blog/2024/anti-debugging-using-ptrace)
- [13] [tony-go/antidebug-examples - fork के उदाहरण](https://github.com/tony-go/antidebug-examples/tree/main/fork)
- [14] [Reverse Society - dlsym और fork का उपयोग करके एंटी-डीबगिंग तकनीक](https://blog.reversesociety.co/blog/2024/anti-debugging-detection-with-fork)
- [15] [Apple - डीबगिंग टूल एंटाइटलमेंट](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.security.cs.debugger)
- [16] [Apple Developer Forums - हार्डन्ड तृतीय-पक्ष ऐप को डीबग करना](https://developer.apple.com/forums/thread/776503)
- [17] [Project Zero - ध्वनि अवरोध को तोड़ना, भाग I: Mach Messages के साथ CoreAudio की फ़ज़िंग](https://projectzero.google/2025/05/breaking-sound-barrier-part-i-fuzzing.html)
- [18] [Project Zero - CoreAudioFuzz हार्नेस](https://github.com/googleprojectzero/p0tools/tree/master/CoreAudioFuzz)
- [19] [Project Zero - Jackalope फज़र](https://github.com/googleprojectzero/Jackalope)
- [20] [Kaspersky Securelist - MacSync macOS स्टीलर का नया संस्करण क्रिप्टो उत्साही लोगों और डेवलपर्स को निशाना बनाता है](https://securelist.com/macsync-new-version/121383/)

{{#include ../../../banners/hacktricks-training.md}}
