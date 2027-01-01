# <span class="translation-source-anchor" id="macos-memory-dumping"></span>macOS मेमोरी डंपिंग

{{#include ../../../banners/hacktricks-training.md}}

प्राप्त सिस्टम-मेमोरी इमेज या छोटे क्रैश डंप के लिए, [क्रॉस-प्लेटफ़ॉर्म मेमोरी-विश्लेषण इंडेक्स](../../../generic-methodologies-and-resources/basic-forensic-methodology/memory-dump-analysis/README.md#choose-by-evidence-or-task) का उपयोग करें। इस पेज पर macOS अधिग्रहण और प्रोसेस/हीप निरीक्षण की जानकारी एक साथ है।

## <span class="translation-source-anchor" id="memory-artifacts"></span>मेमोरी आर्टिफ़ैक्ट

### <span class="translation-source-anchor" id="swap-files"></span>स्वैप फ़ाइलें

`/private/var/vm/swapfile0` जैसी स्वैप फ़ाइलें, **भौतिक मेमोरी भर जाने पर कैश** का काम करती हैं। जब भौतिक मेमोरी में और जगह नहीं बचती, तो उसका डेटा स्वैप फ़ाइल में भेज दिया जाता है और ज़रूरत पड़ने पर वापस भौतिक मेमोरी में लाया जाता है। कई स्वैप फ़ाइलें मौजूद हो सकती हैं, जिनके नाम swapfile0, swapfile1 आदि हो सकते हैं।

### <span class="translation-source-anchor" id="hibernate-image"></span>हाइबरनेशन इमेज

`/private/var/vm/sleepimage` पर मौजूद फ़ाइल **हाइबरनेशन मोड** के दौरान अहम होती है। **OS X के हाइबरनेट होने पर मेमोरी का डेटा इस फ़ाइल में संग्रहीत किया जाता है**। कंप्यूटर के जागने पर सिस्टम इस फ़ाइल से मेमोरी डेटा वापस प्राप्त करता है, जिससे उपयोगकर्ता वहीं से काम जारी रख सकता है जहाँ उसने छोड़ा था।

आधुनिक macOS सिस्टम पर यह फ़ाइल आमतौर पर एन्क्रिप्टेड होती है, जिससे डेटा वापस पाना मुश्किल हो जाता है।

- sleepimage के लिए एन्क्रिप्शन चालू है या नहीं, यह जाँचने के लिए `sysctl vm.swapusage` कमांड चलाई जा सकती है। इससे पता चलेगा कि फ़ाइल एन्क्रिप्टेड है या नहीं।

### <span class="translation-source-anchor" id="memory-pressure-logs"></span>मेमोरी प्रेशर लॉग

macOS पर मेमोरी से जुड़ा एक अन्य आर्टिफ़ैक्ट **मेमोरी प्रेशर लॉग** है। इन लॉग में मेमोरी उपयोग और प्रेशर घटनाओं की जानकारी होती है और ये यह समझने में मदद कर सकते हैं कि सिस्टम ने समय के साथ मेमोरी का प्रबंधन कैसे किया। पुराने संस्करणों में संबंधित फ़ाइलें `/var/log` के अंतर्गत हो सकती हैं; मौजूदा संस्करण यूनिफ़ाइड लॉग और डायग्नोस्टिक रिपोर्ट के ज़रिए भी मेमोरी-प्रेशर की जानकारी उपलब्ध कराते हैं।

## <span class="translation-source-anchor" id="dumping-memory-with-osxpmem"></span>osxpmem से मेमोरी डंप करना

समर्थित पुराने macOS संस्करणों पर भौतिक मेमोरी डंप करने के लिए, आप [**osxpmem**](https://github.com/google/rekall/releases/download/v1.5.1/osxpmem-2.1.post4.zip) का उपयोग कर सकते हैं।

**ध्यान दें**: अब यह मुख्यतः **पुराना वर्कफ़्लो** है। `osxpmem` के लिए कर्नेल एक्सटेंशन लोड करना ज़रूरी है, [Rekall](https://github.com/google/rekall) प्रोजेक्ट संग्रहित कर दिया गया है, नवीनतम रिलीज़ **2017** की है और प्रकाशित बाइनरी **Intel Mac** के लिए है। मौजूदा macOS रिलीज़ पर, खासकर **Apple Silicon** पर, आधुनिक कर्नेल-एक्सटेंशन प्रतिबंधों, SIP और प्लेटफ़ॉर्म-साइनिंग आवश्यकताओं के कारण kext-आधारित पूरी RAM का अधिग्रहण आमतौर पर अवरुद्ध होता है। व्यवहार में, आधुनिक सिस्टम पर पूरी RAM की इमेज के बजाय अक्सर **प्रोसेस-सीमित डंप** ही किया जा सकेगा।

```bash
#Dump raw format
sudo osxpmem.app/osxpmem --format raw -o /tmp/dump_mem

#Dump aff4 format
sudo osxpmem.app/osxpmem -o /tmp/dump_mem.aff4
```

अगर आपको यह त्रुटि मिले: `osxpmem.app/MacPmem.kext failed to load - (libkern/kext) authentication failure (file ownership/permissions); check the system/kernel logs for errors or try kextutil(8)` तो इसे इस तरह ठीक कर सकते हैं:

```bash
sudo cp -r osxpmem.app/MacPmem.kext "/tmp/"
sudo kextutil "/tmp/MacPmem.kext"
#Allow the kext in "Security & Privacy --> General"
sudo osxpmem.app/osxpmem --format raw -o /tmp/dump_mem
```

**अन्य त्रुटियाँ** "Security & Privacy --> General" में **kext लोड करने की अनुमति देकर** ठीक की जा सकती हैं; बस इसे **अनुमति दें**।

ऐप्लिकेशन डाउनलोड करने, kext लोड करने और मेमोरी डंप करने के लिए आप इस **वन-लाइनर** का भी उपयोग कर सकते हैं:

```bash
sudo su
cd /tmp; wget https://github.com/google/rekall/releases/download/v1.5.1/osxpmem-2.1.post4.zip; unzip osxpmem-2.1.post4.zip; chown -R root:wheel osxpmem.app/MacPmem.kext; kextload osxpmem.app/MacPmem.kext; osxpmem.app/osxpmem --format raw -o /tmp/dump_mem
```

## <span class="translation-source-anchor" id="live-process-dumping-with-lldb"></span>LLDB से लाइव प्रोसेस का डंप बनाना

**macOS के हालिया संस्करणों** में, आमतौर पर सबसे व्यावहारिक तरीका पूरी भौतिक मेमोरी की इमेज बनाने की कोशिश करने के बजाय किसी **विशिष्ट प्रोसेस** की मेमोरी का डंप बनाना होता है।

LLDB लाइव टार्गेट से Mach-O कोर फ़ाइल सहेज सकता है:

```bash
sudo lldb --attach-pid <pid>
(lldb) process save-core /tmp/target.core
```

डिफ़ॉल्ट रूप से, आमतौर पर इससे **स्किनी कोर** बनता है। LLDB को प्रोसेस की पूरी मैप की गई मेमोरी शामिल करने के लिए बाध्य करें:

```bash
sudo lldb --attach-pid <pid>
(lldb) process save-core /tmp/target-full.core --style full
```

डंप बनाने से पहले काम आने वाले फ़ॉलो-अप कमांड:

```bash
# Show loaded images and main binary
(lldb) image list

# Inspect mapped regions and permissions
(lldb) memory region --all

# Dump only one interesting range
(lldb) memory read --force --outfile /tmp/region.bin --binary <start> <end>
```

आमतौर पर, इन चीज़ों को रिकवर करने के लिए इतना काफ़ी होता है:

- डिक्रिप्ट किए गए कॉन्फ़िगरेशन ब्लॉब
- मेमोरी में मौजूद टोकन, कुकी या क्रेडेंशियल
- प्लेनटेक्स्ट सीक्रेट, जो केवल आराम की स्थिति में सुरक्षित होते हैं
- अनपैकिंग / JIT / रनटाइम पैचिंग के बाद डिक्रिप्ट किए गए Mach-O पेज

अगर टार्गेट **हर्डन्ड रनटाइम** से सुरक्षित है, या `taskgated` अटैच करने से इनकार करता है, तो आमतौर पर आपको इनमें से कोई एक शर्त पूरी करनी होगी:

- टार्गेट में **`get-task-allow`** मौजूद हो
- आपके डिबगर पर सही **डिबगर एंटाइटलमेंट** के साथ हस्ताक्षर किए गए हों
- आप **रूट** हों और टार्गेट कोई ऐसा थर्ड-पार्टी प्रोसेस हो जो हर्डन्ड न हो

टास्क पोर्ट हासिल करने और उससे क्या किया जा सकता है, इस बारे में अधिक जानकारी:

{{#ref}}
../macos-proces-abuse/macos-ipc-inter-process-communication/macos-thread-injection-via-task-port.md
{{#endref}}

### <span class="translation-source-anchor" id="fast-pre-attach-checks"></span>अटैच करने से पहले की त्वरित जाँच

LLDB/Frida पर समय लगाने से पहले, जल्दी से जाँच लें कि क्या टार्गेट का **डंप बनाना वास्तव में संभव** है:

```bash
# Check entitlements that commonly decide whether an attach will work
codesign -d --entitlements - /Applications/Target.app 2>/dev/null | \
  egrep -A1 'get-task-allow|com.apple.security.cs.debugger'

# Quick view of hardened runtime / code-signing flags
codesign -dvvv /Applications/Target.app 2>&1 | egrep 'Runtime Version|flags='

# Inspect memory layout before deciding between a full core and a selective dump
vmmap <pid>
```

व्यावहारिक रूप से, इसका आमतौर पर मतलब है:

- **`get-task-allow`** के साथ शिप किया गया थर्ड-पार्टी ऐप अक्सर LLDB से सीधे डंप किया जा सकता है, और उससे बने डंप में TCC-सुरक्षित डेटा उजागर हो सकता है, जिसे ऐप पहले ही एक्सेस कर चुका है।<sup>[[1]](#references)</sup>
- **हर्डन्ड** टार्गेट, जिसमें `get-task-allow` न हो, आमतौर पर अटैच करने से इनकार करेगा—यहाँ तक कि `root` के रूप में भी—जब तक कि संबंधित डिबगर एंटाइटलमेंट / नीति-पथ पर आपका नियंत्रण न हो।
- बिना हर्डनिंग वाले थर्ड-पार्टी प्रोसेस में अब भी `lldb`, `vmmap`, Frida, या कस्टम `task_for_pid`/`vm_read` रीडर इस्तेमाल करना सबसे आसान है।

### <span class="translation-source-anchor" id="hunt-dumpable-nested-helpers"></span>डंप किए जा सकने वाले नेस्टेड हेल्पर खोजें

नोटराइज़ किए गए macOS ऐप्स पर हालिया शोध में मुख्य GUI बाइनरी के बजाय नेस्टेड हेल्पर्स में **`get-task-allow` मौजूद** मिलता रहा है। जब कोई टॉप-लेवल ऐप हर्डन्ड दिखे, तो हार मानने से पहले उसकी **XPC सेवाओं**, **लॉगिन आइटम**, **हेल्पर टूल** और बंडल किए गए CLI की सूची बनाएँ:

```bash
find /Applications/Target.app -type f -perm -111 -print0 | while IFS= read -r -d '' bin; do
  codesign -d --entitlements - "$bin" 2>/dev/null | grep -q 'get-task-allow' && echo "$bin"
done
```

`get-task-allow` वाला नेस्टेड एक्ज़ीक्यूटेबल अक्सर `lldb` से अटैच होने, कोर डंप करने या किसी कस्टम `task_for_pid` क्लाइंट से मेमोरी निकालने के लिए सबसे आसान जगह होता है, भले ही मुख्य ऐप बेहतर तरीके से सुरक्षित हो।

## <span class="translation-source-anchor" id="selective-dumps-with-frida-or-userland-readers"></span>Frida या यूज़रस्पेस रीडर से चुनिंदा डंप

जब पूरा कोर बहुत शोरगुल वाला हो, तो केवल **दिलचस्प पढ़ने योग्य रेंज** डंप करना अक्सर तेज़ होता है। Frida खास तौर पर उपयोगी है, क्योंकि प्रक्रिया से अटैच कर पाने के बाद यह **लक्षित निष्कर्षण** अच्छी तरह करता है।

उदाहरण के तौर पर तरीका:

1. पढ़ने/लिखने योग्य रेंज की गणना करें
2. मॉड्यूल, हीप, स्टैक या अनाम मेमोरी के आधार पर फ़िल्टर करें
3. केवल वे क्षेत्र डंप करें जिनमें संभावित स्ट्रिंग, कुंजियाँ, protobuf, plist/XML ब्लॉब या डिक्रिप्ट किया हुआ कोड/डेटा हो

सभी पढ़ने योग्य अनाम रेंज डंप करने का न्यूनतम Frida उदाहरण:

```javascript
Process.enumerateRanges({ protection: 'rw-', coalesce: true }).forEach(function (range) {
  try {
    if (range.file) return;
    var dump = range.base.readByteArray(range.size);
    var f = new File('/tmp/' + range.base + '.bin', 'wb');
    f.write(dump);
    f.close();
  } catch (e) {}
});
```

यह तब उपयोगी है जब आप विशाल कोर फ़ाइलों से बचना चाहते हों और केवल ये चीज़ें इकट्ठा करना चाहते हों:

- ऐप हीप के वे हिस्से जिनमें रहस्य मौजूद हों
- कस्टम पैकर या लोडर द्वारा बनाए गए अनाम क्षेत्र
- सुरक्षा बदलने के बाद JIT / अनपैक किए गए कोड पेज

जब आप डंप कर रहे हों और लक्ष्य **मेमोरी आवंटित / मुक्त** करता रहे, तो अस्थिर रेंज के लिए `readByteArray()` के बजाय Frida के **`readVolatile()`** प्रिमिटिव को प्राथमिकता दें। यह धीमा है, लेकिन पढ़ने के बीच में कोई पेज अपठनीय हो जाने पर लक्ष्य प्रक्रिया को बंद होने से बचाता है। बड़े अधिग्रहण के लिए, लक्ष्य के भीतर हज़ारों छोटी फ़ाइलें बनाने के बजाय `send(..., data)` से हिस्सों को स्ट्रीम करके कंट्रोलर की ओर संपीड़ित करना भी अधिक साफ़ तरीका हो सकता है।

[`readmem`](https://github.com/gdbinit/readmem) जैसे पुराने यूज़रस्पेस टूल भी मौजूद हैं, लेकिन वे मुख्यतः सीधे `task_for_pid`/`vm_read` शैली के डंपिंग के लिए **स्रोत संदर्भ** के रूप में उपयोगी हैं और आधुनिक Apple Silicon वर्कफ़्लो के लिए अच्छी तरह अनुरक्षित नहीं हैं।

## <span class="translation-source-anchor" id="heap--vm-snapshots-with-memgraph"></span>`.memgraph` के साथ हीप / VM स्नैपशॉट

अगर आपकी मुख्य रुचि **हीप ऑब्जेक्ट**, **आवंटन का स्रोत** या ऐसा स्नैपशॉट है जिसे दूसरी मशीन पर ले जाया जा सके, तो विशाल Mach-O कोर की तुलना में `.memgraph` अक्सर अधिक व्यावहारिक होता है। `leaks` टूलिंग लाइव प्रक्रिया से ऐसा स्नैपशॉट बना सकती है:<sup>[[2]](#references)</sup>

```bash
# Capture a memory graph from a live process
leaks <pid> -outputGraph /tmp/target.memgraph

# Include richer object content when you expect to inspect strings / heap data offline
leaks <pid> -outputGraph /tmp/target-full.memgraph -fullContent
```

फिर मानक Apple टूलिंग से ऑफ़लाइन इसकी जाँच करें:

```bash
vmmap /tmp/target.memgraph
heap /tmp/target.memgraph
stringdups /tmp/target-full.memgraph
malloc_history /tmp/target.memgraph 0xADDR
```

`stringdups` ही `-fullContent` कैप्चर रखने का मुख्य कारण है, क्योंकि मेमोरी की सामग्री बताने वाले लेबल न्यूनतम `.memgraph` में शामिल नहीं होते।

यह खास तौर पर तब उपयोगी है जब:

- आप पूरे कोर के बजाय **छोटा, साझा करने योग्य स्नैपशॉट** चाहते हों
- `MallocStackLogging` सक्षम किया गया हो और आप **आवंटन के बैकट्रेस** चाहते हों
- आपको पहले से **दिलचस्प हीप पता** मालूम हो और `malloc_history` की मदद से आगे जाँच करना चाहते हों
- यह तय करने से पहले कि पूरा dump लेना अतिरिक्त शोर के लायक है या नहीं, आपको VM/heap का एक त्वरित **विभाजन** चाहिए

### <span class="translation-source-anchor" id="differential-memgraph-triage"></span>डिफरेंशियल memgraph ट्रायेज

अगर आप नियंत्रित कर सकते हैं कि लक्ष्य कैसे शुरू होता है, तो लॉन्च से पहले **ऐतिहासिक आवंटन लॉगिंग** सक्षम करें, ताकि बाद के स्नैपशॉट उपयोगी alloc/free बैकट्रेस सुरक्षित रखें:

```bash
env MallocStackLoggingNoCompact=1 /path/to/TargetBinary
```

फिर दिलचस्प कार्रवाई के आसपास स्नैपशॉट लें और उन्हें ऑफ़लाइन तुलना करें:

```bash
# Baseline before login / decrypt / unpack
leaks <pid> -outputGraph /tmp/pre.memgraph -fullContent -fullStackHistory

# Snapshot after the sensitive action
leaks <pid> -outputGraph /tmp/post.memgraph -fullContent -fullStackHistory

# Show only new leaks introduced after the baseline
leaks /tmp/post.memgraph -diffFrom=/tmp/pre.memgraph

# Walk from roots to one candidate allocation, or filter the whole tree by class / VM type
leaks /tmp/post.memgraph -traceTree 0xADDR
leaks /tmp/post.memgraph -referenceTree='CFData[50k+]'

# Pivot into the preserved stack history at the interesting high-water mark
malloc_history /tmp/post.memgraph -callTree -highWaterMark
```

यह **प्रमाणीकरण के बाद बने ऑब्जेक्ट**, **बड़े `CFData` बफ़र**, या **अनाम VM क्षेत्र** अलग पहचानने का एक व्यावहारिक तरीका है, जो केवल डिक्रिप्शन, अनपैकिंग या गुप्त जानकारी प्राप्त करने के चरण के बाद दिखाई देते हैं।

## <span class="translation-source-anchor" id="swift-heavy-targets-swift-inspect"></span>Swift-प्रधान लक्ष्य: `swift-inspect`

जिन ऐप्लिकेशन में उच्च-मूल्य वाला डेटा **Swift रनटाइम ऑब्जेक्ट** के भीतर रखा जाता है, उनके लिए `swift-inspect`, LLDB या Frida का अच्छा पूरक हो सकता है। पहले सब कुछ डंप करने के बजाय, आप लाइव प्रोसेस से खास Swift रनटाइम संरचनाओं के बारे में पूछताछ कर सकते हैं:

```bash
# Usually available from the Xcode / Swift toolchain
swift-inspect dump-raw-metadata <pid-or-name>
swift-inspect dump-arrays <pid-or-name>
swift-inspect dump-concurrency <pid-or-name> # Darwin-only
```

यह इनकी पहचान करने में उपयोगी है:

- दिलचस्प डेटा को बफ़र करने वाले बड़े Swift ऐरे
- मेटाडेटा आवंटन, जो रनटाइम पर लोड हुए प्रकारों का पता देते हैं
- अधिक लक्षित डंप लेने से पहले Swift concurrency की स्थिति (`Task`, actor और thread के संबंध)

प्रोसेस का निरीक्षण कर पाने के बाद, ऑब्जेक्ट-स्तर के रनटाइम ट्रायेज के लिए [मेमोरी में ऑब्जेक्ट पर समर्पित पृष्ठ](../macos-apps-inspecting-debugging-and-fuzzing/objects-in-memory.md) देखें।

## <span class="translation-source-anchor" id="quick-triage-notes"></span>त्वरित ट्रायेज नोट्स

- `sysctl vm.swapusage` अब भी **swap उपयोग** और यह जाँचने का त्वरित तरीका है कि swap **एन्क्रिप्टेड** है या नहीं।
- `sleepimage` मुख्य रूप से **हाइबरनेट/सेफ़ स्लीप** के मामलों में प्रासंगिक है, लेकिन आधुनिक सिस्टम आम तौर पर इसकी सुरक्षा करते हैं; इसलिए इसे विश्वसनीय अधिग्रहण मार्ग के बजाय **जाँचने योग्य आर्टिफ़ैक्ट स्रोत** मानना चाहिए।
- हाल के macOS संस्करणों में **प्रोसेस-स्तर पर डंप लेना** , आम तौर पर **पूर्ण भौतिक मेमोरी इमेजिंग** की तुलना में अधिक व्यावहारिक है—जब तक कि आप बूट नीति, SIP की स्थिति और kext लोडिंग को नियंत्रित न करते हों।

## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [get-task-allow को अनुमति दें या नहीं: macOS सुरक्षा विश्लेषण](https://afine.com/to-allow-or-not-to-get-task-allow-that-is-the-question)
- [2] [leaks(1) मैन पेज](https://keith.github.io/xcode-man-pages/leaks.1.html)

{{#include ../../../banners/hacktricks-training.md}}
