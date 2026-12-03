# <span class="translation-source-anchor" id="macos-fs-tricks"></span>macOS FS की तरकीबें

{{#include ../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="posix-permissions-combinations"></span>POSIX अनुमतियों के संयोजन

**डायरेक्टरी** के लिए, तीन अनुमति बिट्स का अर्थ नियमित फ़ाइल की तुलना में कुछ अलग होता है। `chmod(1)` डायरेक्टरी पर लागू होने पर execute बिट को "**search**" कहता है:<sup>[[2]](#references)</sup>

> `0100` फ़ाइलों के लिए, मालिक को उन्हें चलाने की अनुमति देता है। डायरेक्टरी के लिए, मालिक को डायरेक्टरी में **खोजने** की अनुमति देता है।

- **पढ़ने** की अनुमति — आप डायरेक्टरी की प्रविष्टियों की **सूची बना** सकते हैं (नामों की सूची देख सकते हैं)।
- **लिखने** की अनुमति — आप डायरेक्टरी में प्रविष्टियों को **बना, नाम बदल और हटा** सकते हैं। ध्यान दें कि यह *रखने वाली* डायरेक्टरी का गुण है, फ़ाइल का नहीं: आप ऐसी फ़ाइल हटा सकते हैं जिसे आप पढ़ या लिख नहीं सकते, बशर्ते उसकी पैरेंट डायरेक्टरी में लिखने की अनुमति हो।
  - किसी **सबडायरेक्टरी** को हटाने के लिए उसका खाली होना ज़रूरी है, और उसे खाली करने के लिए उसके भीतर की हर चीज़ हटाने के पर्याप्त अधिकार चाहिए।
  - अगर डायरेक्टरी में **स्टिकी बिट** (`S_ISVTX`, जैसे `/tmp`) लगा हो, तो यह प्रतिबंधित होता है — POSIX के अनुसार, ऐसी स्थिति में कोई प्रक्रिया उसमें मौजूद फ़ाइलों को तभी हटा या उनका नाम बदल सकती है, जब वह उस फ़ाइल या डायरेक्टरी की मालिक हो, या उसके पास उपयुक्त विशेषाधिकार हों।<sup>[[1]](#references)</sup>
- **एक्ज़िक्यूट / सर्च** — आपको डायरेक्टरी में **आगे जाने की अनुमति** है। पाथनेम समाधान हर घटक को "उस डायरेक्टरी में ढूँढ़ता है जिसे उसका पिछला घटक निर्दिष्ट करता है", इसलिए **पाथ के किसी भी एक घटक पर खोजने के अधिकार खोने से उसके नीचे की हर चीज़ पाथ के ज़रिए पहुँच से बाहर हो जाती है**, भले ही आख़िरी फ़ाइल को हर कोई पढ़ सकता हो।<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="dangerous-combinations"></span>खतरनाक संयोजन

**रूट के स्वामित्व वाली फ़ाइल/फ़ोल्डर को कैसे ओवरराइट करें**, लेकिन:

- पाथ में किसी एक पैरेंट **डायरेक्टरी का मालिक** उपयोगकर्ता है
- पाथ में किसी एक पैरेंट **डायरेक्टरी का मालिक** ऐसा **उपयोगकर्ता समूह** है जिसके पास **लिखने की अनुमति** है
- उपयोगकर्ताओं के किसी **समूह** को **फ़ाइल** में **लिखने** की अनुमति है

पिछले संयोजनों में से किसी के साथ, हमलावर अपेक्षित पाथ पर कोई **सिमलिंक/हार्ड लिंक** **डालकर** विशेषाधिकार के साथ मनचाही जगह पर लिख सकता है।

### <span class="translation-source-anchor" id="folder-root-rx-special-case"></span>फ़ोल्डर रूट R+X का विशेष मामला

यह ऊपर दिए गए पाथनेम-समाधान नियम का सीधा परिणाम है। अगर किसी **डायरेक्टरी में केवल रूट को R+X की अनुमति** है, तो उसके अंदर की फ़ाइलें बाकी सभी के लिए *पाथ के ज़रिए* पहुँच से बाहर होती हैं — लेकिन **फ़ाइलों के अपने अनुमति बिट्स फिर भी उदार हो सकते हैं**। रास्ते में केवल डायरेक्टरी ही बाधा है।

इसलिए, कोई भी तरीका जिससे फ़ाइल को **उस डायरेक्टरी से बाहर** निकाला जा सके — जैसे कोई विशेषाधिकार प्राप्त प्रक्रिया, जो हमलावर द्वारा चुने गए पाथ को ऐसी जगह **ले जाए/नाम बदले/कॉपी करे** जहाँ तक आप *पहुँच* सकते हैं — मनचाही फ़ाइल पढ़ने की सुविधा दे सकता है, बिना फ़ाइल की अपनी अनुमतियों को कभी तोड़े:

```bash
# Reproduce the primitive locally
sudo mkdir -p /tmp/locked && sudo chmod 700 /tmp/locked
sudo sh -c 'echo secret > /tmp/locked/data.txt; chmod 644 /tmp/locked/data.txt'

ls -l /tmp/locked/data.txt   # Permission denied: cannot even stat through the directory
cat /tmp/locked/data.txt     # Permission denied

# The file itself is mode 644 - only the parent directory's search bit blocks you.
sudo ls -l /tmp/locked/
```

ऐसे विशेषाधिकार प्राप्त प्रोग्राम ढूँढ़ें जो फ़ाइलें इधर-उधर करते हैं (इंस्टॉलर, लॉग रोटेटर, क्रैश/डायग्नोस्टिक कलेक्टर, बैकअप और "एक्सपोर्ट" सुविधाएँ) और जो कम विशेषाधिकार वाले उपयोगकर्ता से स्रोत पाथ स्वीकार करते हैं।

## <span class="translation-source-anchor" id="symbolic-link--hard-link"></span>सिम्बॉलिक लिंक / हार्ड लिंक

### <span class="translation-source-anchor" id="permissive-filefolder"></span>अनुमतियाँ देने वाली फ़ाइल/फ़ोल्डर

अगर कोई विशेषाधिकार प्राप्त प्रक्रिया **फ़ाइल** में डेटा लिख रही है, जिसे **कम विशेषाधिकार वाला उपयोगकर्ता** **नियंत्रित** कर सकता हो, या जिसे कम विशेषाधिकार वाले उपयोगकर्ता ने **पहले से बनाया** हो। उपयोगकर्ता बस **इसे किसी दूसरी फ़ाइल की ओर इंगित कर सकता है**—किसी सिम्बॉलिक या हार्ड लिंक के ज़रिए—और विशेषाधिकार-प्राप्त प्रक्रिया उस फ़ाइल में लिख देगी।

अन्य अनुभागों में जाँचें कि हमलावर कहाँ **मनमाने स्थान पर लिखने की क्षमता का दुरुपयोग करके विशेषाधिकार बढ़ा सकता है**।

### <span class="translation-source-anchor" id="open-o_nofollow"></span>`O_NOFOLLOW` खोलें

[`open(2)`](https://keith.github.io/xcode-man-pages/open.2.html) के अनुसार: *"यदि मास्क में `O_NOFOLLOW` का उपयोग किया गया है और `open()` को दी गई लक्ष्य फ़ाइल एक सिम्बॉलिक लिंक है, तो `open()` विफल हो जाएगा।"* केवल **अंतिम** घटक की जाँच होती है — हर **मध्यवर्ती** घटक का निराकरण अब भी होता है और उसका अनुसरण किया जाता है। इसलिए `O_NOFOLLOW` से लेखन को "सुरक्षित" करने वाला डेवलपर अब भी लक्ष्य पथ की किसी भी **अभिभावक डायरेक्टरी** में सिम्बॉलिक लिंक रखकर किए गए हमले का शिकार हो सकता है।<sup>[[3]](#references)</sup>

उसी मैन पेज में वे फ़्लैग दर्ज हैं जो वास्तव में इस कमी को दूर करते हैं:<sup>[[3]](#references)</sup>

- **`O_NOFOLLOW_ANY`** — *"यदि ... `open()` को दिए गए पथ का कोई भी घटक सिम्बॉलिक लिंक है, तो `open()` विफल हो जाएगा।"*
- **`O_RESOLVE_BENEATH`** — *"यदि ... निर्दिष्ट पथ का निराकरण, fd से जुड़ी डायरेक्टरी के बाहर चला जाता है, तो `openat()` विफल हो जाएगा।"*

अन्यथा, पहले से सत्यापित डायरेक्टरी FD के सापेक्ष `openat()` का उपयोग करना, या `realpath()` के बाद दोबारा सत्यापन करना, पथ के बीच में सिम्बॉलिक लिंक बदलने से रोकने के बचे हुए उपाय हैं।

## .fileloc

**`.fileloc`** एक्सटेंशन वाली फ़ाइलें दूसरे एप्लिकेशन या बाइनरी की ओर संकेत कर सकती हैं, इसलिए उन्हें खोलने पर वही एप्लिकेशन/बाइनरी निष्पादित होगा।\
उदाहरण:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>URL</key>
    <string>file:///System/Applications/Calculator.app</string>
    <key>URLPrefix</key>
    <integer>0</integer>
</dict>
</plist>
```

## <span class="translation-source-anchor" id="file-descriptors"></span>फ़ाइल डिस्क्रिप्टर

### <span class="translation-source-anchor" id="leak-fd-no-o_cloexec"></span>FD लीक होना (`O_CLOEXEC` नहीं)

यदि `open` कॉल में `O_CLOEXEC` फ़्लैग नहीं है, तो फ़ाइल डिस्क्रिप्टर चाइल्ड प्रक्रिया को विरासत में मिलेगा। इसलिए, यदि कोई विशेषाधिकार-प्राप्त प्रक्रिया विशेषाधिकार-प्राप्त फ़ाइल खोलकर हमलावर के नियंत्रण वाली प्रक्रिया निष्पादित करती है, तो हमलावर को **विशेषाधिकार-प्राप्त फ़ाइल का FD विरासत में मिलेगा**।

इसका विख्यात उदाहरण **OS X 10.10 में `DYLD_PRINT_TO_FILE` LPE** है ([SektionEins](https://www.sektioneins.de/en/blog/15-07-07-dyld_print_to_file_lpe.html)):<sup>[[4]](#references)</sup>

- `dyld` ने `DYLD_PRINT_TO_FILE=/path` को **प्रतिबंधित (suid root) बाइनरी** में भी मान्यता दी, क्योंकि उस विशेष वेरिएबल का पार्स `processDyldEnvironmentVariable()` के बाहर किया गया था।
- इसने `open(loggingPath, O_WRONLY | O_CREAT | O_APPEND, 0644)` चलाया, इसलिए इसने **मनमाने पथ पर root के स्वामित्व वाली फ़ाइल बनाई**।
- FD को **कभी बंद नहीं किया गया और उसमें close-on-exec फ़्लैग भी नहीं था**, इसलिए suid बाइनरी की हर चाइल्ड प्रक्रिया को **root के स्वामित्व वाली फ़ाइल का लेखन-योग्य FD** विरासत में मिला।
- उदाहरण के लिए, `DYLD_PRINT_TO_FILE=/etc/target suid_binary` चलाने और फिर चाइल्ड प्रक्रिया में विरासत में मिले FD नंबर को पढ़ने से root के स्वामित्व वाली फ़ाइलों में मनमाने ढंग से लिखना संभव हुआ; `fcntl(fd, F_SETFL, 0)` ने `O_APPEND` को भी हटाकर जोड़ने के बजाय मौजूदा सामग्री को अधिलेखित करना संभव बनाया।

यही पैटर्न तब भी दिखाई देता है, जब कोई विशेषाधिकार-प्राप्त प्रक्रिया आपके नियंत्रण वाली किसी चीज़ को `exec` करने से **पहले** कोई फ़ाइल खोलती है (हेल्पर टूल, `$EDITOR` के ज़रिए शुरू किए गए `crontab`-शैली के संपादक, एनवायरनमेंट वेरिएबल से मिले पथ पर खोली गई लॉग/डीबग फ़ाइलें...)। विरासत में मिले FD की गणना इस तरह करें:

```bash
# From inside the child process
ls -l /dev/fd/
# or
lsof -p $$
```

`2` से ऊपर का कोई भी FD, जो ऐसी फ़ाइल की ओर संकेत करता है जिसे आप स्वयं नहीं खोल सकते, मनमाने ढंग से लिखने (या पढ़ने) का साधन है।

## <span class="translation-source-anchor" id="avoid-quarantine-xattrs-tricks"></span>क्वारंटीन xattr की तरकीबों से बचें

### <span class="translation-source-anchor" id="remove-it"></span>इसे हटाएँ

```bash
xattr -d com.apple.quarantine /path/to/file_or_app
```

### <span class="translation-source-anchor" id="uchg--uchange--uimmutable-flag"></span>uchg / uchange / uimmutable फ़्लैग

यदि किसी फ़ाइल/फ़ोल्डर में यह अपरिवर्तनीय एट्रिब्यूट है, तो उस पर xattr लगाना संभव नहीं होगा

```bash
echo asd > /tmp/asd
chflags uchg /tmp/asd # "chflags uchange /tmp/asd" or "chflags uimmutable /tmp/asd"
xattr -w com.apple.quarantine "" /tmp/asd
xattr: [Errno 1] Operation not permitted: '/tmp/asd'

ls -lO /tmp/asd
# check the "uchg" in the output
```

### <span class="translation-source-anchor" id="file-systems-without-xattr-support"></span>xattr समर्थन के बिना फ़ाइल सिस्टम

macOS द्वारा माउंट किए जा सकने वाले सभी फ़ाइल सिस्टम मूल रूप से **विस्तारित एट्रिब्यूट** संग्रहीत नहीं करते। HFS+ और APFS करते हैं; **FAT32, exFAT और (अधिकांश) NFS माउंट ऐसा नहीं करते** — macOS **AppleDouble** नाम की एक साइड फ़ाइल `._<filename>` लिखकर उनका अनुकरण करता है ([The Eclectic Light Company](https://eclecticlight.co/2018/01/12/which-file-systems-and-cloud-services-preserve-extended-attributes/))।<sup>[[5]](#references)</sup>

क्वारंटीन के लिए यह मायने रखता है, क्योंकि xattr तभी बना रहता है जब उसे उसी वॉल्यूम पर वास्तव में लिखा **और वापस पढ़ा** जा सके:

```bash
# Check whether a mount point round-trips xattrs at all
xattr -w com.apple.quarantine "0081;00000000;test;" /Volumes/SOMEUSB/file
xattr -p com.apple.quarantine /Volumes/SOMEUSB/file
ls -a /Volumes/SOMEUSB/          # look for the ._file AppleDouble companion
```

यदि बाद में वॉल्यूम को ऐसे पाथ से पढ़ा जाए जो `._` सहायक फ़ाइल को अनदेखा करता हो (या सहायक फ़ाइल हटा दी जाए), तो फ़ाइल **क्वारंटीन फ़्लैग के बिना** आती है — और क्वारंटीन से बाहर कोई `.app` App Sandbox से बाहर निकलने के लिए काफ़ी है, जैसा कि [macOS Sandbox Debug & Bypass](../macos-sandbox/macos-sandbox-debug-and-bypass/README.md#bypassing-quarantine-attribute) में बताया गया है।

### <span class="translation-source-anchor" id="writeextattr-acl-and-appledouble-quarantine-behavior"></span>writeextattr ACL और AppleDouble की क्वारंटीन संबंधी कार्यप्रणाली

`writeextattr` ACL उदाहरण, `com.apple.acl.text` AppleDouble तंत्र, और साइडकार बनाने तथा सत्यापित करने के चरणों के लिए, [AppleDouble/ACL क्वारंटीन बायपास का पुनरुत्पादन](macos-appledouble-acl-quarantine-bypass.md) देखें।

## <span class="translation-source-anchor" id="bypass-signature-checks"></span>सिग्नेचर जाँच को बायपास करना

### <span class="translation-source-anchor" id="bypass-platform-binaries-checks"></span>प्लेटफ़ॉर्म बाइनरी जाँच को बायपास करना

कुछ सुरक्षा जाँचें देखती हैं कि बाइनरी **प्लेटफ़ॉर्म बाइनरी** है या नहीं; उदाहरण के लिए, XPC सेवा से कनेक्ट करने की अनुमति देने के लिए। हालाँकि, https://jhftss.github.io/A-New-Era-of-macOS-Sandbox-Escapes/ के बायपास में दिखाए गए अनुसार, प्लेटफ़ॉर्म बाइनरी (जैसे /bin/ls) प्राप्त करके और en env का इस्तेमाल करते हुए dyld के ज़रिए एक्सप्लॉइट इंजेक्ट करके इस जाँच को बायपास करना संभव है वेरिएबल `DYLD_INSERT_LIBRARIES` के ज़रिए।<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="bypass-flags-cs_require_lv-and-cs_forced_lv"></span>`CS_REQUIRE_LV` और `CS_FORCED_LV` फ़्लैग को बायपास करना

चल रही बाइनरी के लिए इस तरह के कोड से जाँचों को बायपास करने हेतु अपने फ़्लैग बदलना संभव है:<sup>[[7]](#references)</sup>

```c
// Code from https://jhftss.github.io/A-New-Era-of-macOS-Sandbox-Escapes/
int pid = getpid();
NSString *exePath = NSProcessInfo.processInfo.arguments[0];

uint32_t status = SecTaskGetCodeSignStatus(SecTaskCreateFromSelf(0));
status |= 0x2000; // CS_REQUIRE_LV
csops(pid, 9, &status, 4); // CS_OPS_SET_STATUS

status = SecTaskGetCodeSignStatus(SecTaskCreateFromSelf(0));
NSLog(@"=====Inject successfully into %d(%@), csflags=0x%x", pid, exePath, status);
```



## <span class="translation-source-anchor" id="bypass-code-signatures"></span>कोड सिग्नेचर को बायपास करना

बंडल में फ़ाइल **`_CodeSignature/CodeResources`** होती है, जिसमें उस **बंडल** की हर **फ़ाइल** का **हैश** होता है। ध्यान दें कि CodeResources का हैश भी **एक्ज़ीक्यूटेबल में एम्बेड** होता है, इसलिए हम उसमें भी बदलाव नहीं कर सकते।

हालाँकि, कुछ फ़ाइलों के सिग्नेचर की जाँच नहीं की जाती; प्लिस्ट में इनमें omit कुंजी होती है, जैसे:

```xml
<dict>
...
	<key>rules</key>
	<dict>
...
		<key>^Resources/.*\.lproj/locversion.plist$</key>
		<dict>
			<key>omit</key>
			<true/>
			<key>weight</key>
			<real>1100</real>
		</dict>
...
	</dict>
	<key>rules2</key>
...
		<key>^(.*/index.html)?\.DS_Store$</key>
		<dict>
			<key>omit</key>
			<true/>
			<key>weight</key>
			<real>2000</real>
		</dict>
...
		<key>^PkgInfo$</key>
		<dict>
			<key>omit</key>
			<true/>
			<key>weight</key>
			<real>20</real>
		</dict>
...
		<key>^Resources/.*\.lproj/locversion.plist$</key>
		<dict>
			<key>omit</key>
			<true/>
			<key>weight</key>
			<real>1100</real>
		</dict>
...
</dict>
```

किसी संसाधन का सिग्नेचर CLI से इस तरह निकालना संभव है:

```bash
openssl dgst -binary -sha1 /System/Cryptexes/App/System/Applications/Safari.app/Contents/Resources/AppIcon.icns | openssl base64
```

## <span class="translation-source-anchor" id="mount-dmgs"></span>DMG माउंट करना

कोई उपयोगकर्ता मौजूदा फ़ोल्डरों के ऊपर भी अपनी बनाई हुई DMG माउंट कर सकता है। इस तरह कस्टम सामग्री वाला कस्टम DMG पैकेज बनाया जा सकता है:

```bash
# Create the volume
hdiutil create /private/tmp/tmp.dmg -size 2m -ov -volname CustomVolName -fs APFS 1>/dev/null
mkdir /private/tmp/mnt

# Mount it
hdiutil attach -mountpoint /private/tmp/mnt /private/tmp/tmp.dmg 1>/dev/null

# Add custom content to the volume
mkdir /private/tmp/mnt/custom_folder
echo "hello" > /private/tmp/mnt/custom_folder/custom_file

# Detach it
hdiutil detach /private/tmp/mnt 1>/dev/null

# Next time you mount it, it will have the custom content you wrote

# You can also create a dmg from an app using:
hdiutil create -srcfolder justsome.app justsome.dmg
```

आमतौर पर macOS डिस्क को माउंट करते समय `com.apple.DiskArbitrarion.diskarbitrariond` Mach सेवा से बात करता है (जो `/usr/libexec/diskarbitrationd` द्वारा प्रदान की जाती है)। यदि LaunchDaemons plist फ़ाइल में पैरामीटर `-d` जोड़कर इसे रीस्टार्ट किया जाए, तो यह लॉग `/var/log/diskarbitrationd.log` में संग्रहीत करेगा।\
हालाँकि, `hdik` और `hdiutil` जैसे टूल का उपयोग करके सीधे `com.apple.driver.DiskImages` kext से संवाद करना संभव है।

## <span class="translation-source-anchor" id="arbitrary-writes"></span>मनमाने ढंग से लिखना

### <span class="translation-source-anchor" id="periodic-sh-scripts"></span>आवधिक sh स्क्रिप्ट

यदि आपकी स्क्रिप्ट को **शेल स्क्रिप्ट** के रूप में इंटरप्रेट किया जा सकता है, तो आप **`/etc/periodic/daily/999.local`** शेल स्क्रिप्ट को ओवरराइट कर सकते हैं, जो हर दिन ट्रिगर होगी।

आप इस स्क्रिप्ट के निष्पादन को इस कमांड से **नकली** रूप से चला सकते हैं: **`sudo periodic daily`**

### <span class="translation-source-anchor" id="daemons"></span>डेमॉन

**LaunchDaemon** जैसा कि **`/Library/LaunchDaemons/xyz.hacktricks.privesc.plist`** मनमाने ढंग से लिखें, जिसमें मनमानी स्क्रिप्ट चलाने वाला plist हो, उदाहरण के लिए:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple Computer//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
    <dict>
        <key>Label</key>
        <string>com.sample.Load</string>
        <key>ProgramArguments</key>
        <array>
            <string>/Applications/Scripts/privesc.sh</string>
        </array>
        <key>RunAtLoad</key>
        <true/>
    </dict>
</plist>
```

स्क्रिप्ट `/Applications/Scripts/privesc.sh` बनाएँ, जिसमें वे **कमांड** हों जिन्हें आप root के रूप में चलाना चाहते हैं।

### <span class="translation-source-anchor" id="sudoers-file"></span>Sudoers फ़ाइल

यदि आपके पास **मनमाने ढंग से लिखने** की क्षमता है, तो आप फ़ोल्डर **`/etc/sudoers.d/`** के अंदर एक फ़ाइल बनाकर स्वयं को **sudo** विशेषाधिकार दे सकते हैं।

### <span class="translation-source-anchor" id="path-files"></span>PATH फ़ाइलें

फ़ाइल **`/etc/paths`** उन मुख्य स्थानों में से एक है जहाँ से PATH env वेरिएबल भरा जाता है। इसे ओवरराइट करने के लिए आपको root होना चाहिए, लेकिन यदि **विशेषाधिकार प्राप्त प्रक्रिया** की कोई स्क्रिप्ट **पूरा पाथ दिए बिना कोई कमांड** चला रही है, तो इस फ़ाइल में बदलाव करके आप उसे **हाइजैक** कर सकते हैं।

आप **`/etc/paths.d`** में फ़ाइलें लिखकर `PATH` env वेरिएबल में नए फ़ोल्डर भी जोड़ सकते हैं।

### cups-files.conf

इस तकनीक का इस्तेमाल [इस लेख](https://www.kandji.io/blog/macos-audit-story-part1) में किया गया था।<sup>[[8]](#references)</sup>

निम्न सामग्री वाली फ़ाइल `/etc/cups/cups-files.conf` बनाएँ:

```
ErrorLog /etc/sudoers.d/lpe
LogFilePerm 777
<some junk>
```

इससे अनुमतियों 777 वाली फ़ाइल `/etc/sudoers.d/lpe` बनेगी। अंत में जोड़ा गया अतिरिक्त कचरा त्रुटि लॉग बनाने के लिए है।

इसके बाद, विशेषाधिकार बढ़ाने के लिए आवश्यक कॉन्फ़िगरेशन `/etc/sudoers.d/lpe` में लिखें, जैसे `%staff ALL=(ALL) NOPASSWD:ALL`।

फिर, `/etc/cups/cups-files.conf` फ़ाइल को दोबारा संशोधित करके `LogFilePerm 700` निर्धारित करें, ताकि `cupsctl` चलाने पर नई sudoers फ़ाइल मान्य हो जाए।

### <span class="translation-source-anchor" id="sandbox-escape"></span>Sandbox से बच निकलना

FS में मनमाने ढंग से लिखकर macOS sandbox से बच निकलना संभव है। कुछ उदाहरणों के लिए [macOS ऑटो स्टार्ट](../../../../macos-auto-start-locations.md) पेज देखें, लेकिन एक आम तरीका है `~/Library/Preferences/com.apple.Terminal.plist` में Terminal की ऐसी preferences फ़ाइल लिखना जो स्टार्टअप पर कोई कमांड चलाए, और फिर उसे `open` से कॉल करना।

## <span class="translation-source-anchor" id="generate-writable-files-as-other-users"></span>अन्य उपयोगकर्ताओं के रूप में लिखने योग्य फ़ाइलें बनाना

विशेषाधिकार-वृद्धि का एक बहुत आम तरीका है **किसी विशेषाधिकार-प्राप्त प्रक्रिया से अपने लिए फ़ाइल बनवाना** ऐसी निर्देशिका में जिसे आप नियंत्रित करते हैं, और फिर उस फ़ाइल पर **लिखने की पहुँच** बनाए रखना। इसके लिए दो चीज़ें ज़रूरी हैं:

1. आपके स्वामित्व वाली कोई निर्देशिका (या ऐसी निर्देशिका जहाँ आप **विरासत में मिलने वाला ACL** सेट कर सकें), ताकि उसमें बनाई गई हर चीज़ को आपकी अनुमतियाँ विरासत में मिलें।
2. एक विशेषाधिकार-प्राप्त/`suid` प्रक्रिया, जिसे बताया जा सके कि फ़ाइल **कहाँ** बनानी है — आमतौर पर किसी डिबग/लॉगिंग पर्यावरण चर, कॉन्फ़िगरेशन फ़ाइल या हेल्पर के XPC API के ज़रिए।

**विरासत में मिलने वाला ACL** ही वह हिस्सा है जिसकी वजह से बनाई गई फ़ाइल किसी दूसरे उपयोगकर्ता के स्वामित्व में होने के बावजूद आपके लिए लिखने योग्य होती है। विरासत के `file_inherit` / `directory_inherit` फ़्लैग [`chmod(1)`](https://keith.github.io/xcode-man-pages/chmod.1.html) में दस्तावेज़ित हैं:<sup>[[2]](#references)</sup>

```bash
DIRNAME=/tmp/inherit_test
mkdir -p "$DIRNAME"

# file_inherit + directory_inherit => everything created inside is writable by me
chmod +a "$(whoami) allow read,write,append,execute,readattr,writeattr,readextattr,writeextattr,chown,delete,writesecurity,readsecurity,list,search,add_file,add_subdirectory,delete_child,file_inherit,directory_inherit" "$DIRNAME"

ls -lde "$DIRNAME"   # confirm the ACE is present
```

अब विशेषाधिकार-प्राप्त प्रक्रिया द्वारा `$DIRNAME` के भीतर बनाई गई कोई भी फ़ाइल **आपके लिए लिखने योग्य** है। यदि यह निर्देशिका ऐसी जगह भी है जहाँ बाद में फ़ाइलें **रूट के रूप में निष्पादित** की जाती हैं (`/etc/periodic/*`, `/etc/cron.d`, `/etc/sudoers.d`, कोई LaunchDaemon निर्देशिका...), तो इससे सीधे रूट विशेषाधिकार-वृद्धि हो सकती है। फ़ाइल मिल जाने के बाद उसमें क्या लिखना है, इसके लिए ऊपर दिए गए [Sudoers File](#sudoers-file) और [cups-files.conf](#cups-filesconf) अनुभाग देखें।

"पर्यावरण चर से रूट प्रक्रिया फ़ाइल बनाती है और FD लीक होकर आप तक पहुँचता है" वाली पूरी उदाहरण-श्रृंखला के लिए ऊपर [Leak FD (no `O_CLOEXEC`)](#leak-fd-no-o_cloexec) देखें।

## <span class="translation-source-anchor" id="posix-shared-memory"></span>POSIX साझा मेमोरी

**POSIX साझा मेमोरी** POSIX-अनुरूप ऑपरेटिंग सिस्टम में प्रक्रियाओं को एक साझा मेमोरी क्षेत्र तक पहुँचने देती है, जिससे अन्य अंतर-प्रक्रिया संचार विधियों की तुलना में तेज़ संचार संभव होता है। इसमें `shm_open()` से साझा मेमोरी ऑब्जेक्ट बनाना या खोलना, `ftruncate()` से उसका आकार तय करना, और `mmap()` का उपयोग करके उसे प्रक्रिया के एड्रेस स्पेस में मैप करना शामिल है। इसके बाद प्रक्रियाएँ इस मेमोरी क्षेत्र से सीधे पढ़ और इसमें लिख सकती हैं। समवर्ती पहुँच को नियंत्रित करने और डेटा खराब होने से बचाने के लिए अक्सर म्यूटेक्स या सेमाफ़ोर जैसे सिंक्रनाइज़ेशन तंत्रों का उपयोग किया जाता है। अंत में, प्रक्रियाएँ `munmap()` और `close()` से साझा मेमोरी को अनमैप और बंद करती हैं, और वैकल्पिक रूप से `shm_unlink()` से मेमोरी ऑब्जेक्ट हटाती हैं। यह प्रणाली उन परिवेशों में कुशल और तेज़ IPC के लिए विशेष रूप से प्रभावी है जहाँ कई प्रक्रियाओं को साझा डेटा तक तेज़ी से पहुँचने की आवश्यकता होती है।

<details>

<summary>प्रोड्यूसर कोड का उदाहरण</summary>

```c
// gcc producer.c -o producer -lrt
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>

int main() {
    const char *name = "/my_shared_memory";
    const int SIZE = 4096; // Size of the shared memory object

    // Create the shared memory object
    int shm_fd = shm_open(name, O_CREAT | O_RDWR, 0666);
    if (shm_fd == -1) {
        perror("shm_open");
        return EXIT_FAILURE;
    }

    // Configure the size of the shared memory object
    if (ftruncate(shm_fd, SIZE) == -1) {
        perror("ftruncate");
        return EXIT_FAILURE;
    }

    // Memory map the shared memory
    void *ptr = mmap(0, SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, shm_fd, 0);
    if (ptr == MAP_FAILED) {
        perror("mmap");
        return EXIT_FAILURE;
    }

    // Write to the shared memory
    sprintf(ptr, "Hello from Producer!");

    // Unmap and close, but do not unlink
    munmap(ptr, SIZE);
    close(shm_fd);

    return 0;
}
```

</details>

<details>

<summary>कंज़्यूमर कोड का उदाहरण</summary>

```c
// gcc consumer.c -o consumer -lrt
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>

int main() {
    const char *name = "/my_shared_memory";
    const int SIZE = 4096; // Size of the shared memory object

    // Open the shared memory object
    int shm_fd = shm_open(name, O_RDONLY, 0666);
    if (shm_fd == -1) {
        perror("shm_open");
        return EXIT_FAILURE;
    }

    // Memory map the shared memory
    void *ptr = mmap(0, SIZE, PROT_READ, MAP_SHARED, shm_fd, 0);
    if (ptr == MAP_FAILED) {
        perror("mmap");
        return EXIT_FAILURE;
    }

    // Read from the shared memory
    printf("Consumer received: %s\n", (char *)ptr);

    // Cleanup
    munmap(ptr, SIZE);
    close(shm_fd);
    shm_unlink(name); // Optionally unlink

    return 0;
}

```

</details>

## <span class="translation-source-anchor" id="macos-guarded-descriptors"></span>macOS गार्डेड डिस्क्रिप्टर

**macOS गार्डेड डिस्क्रिप्टर** macOS में उपयोगकर्ता अनुप्रयोगों में **फ़ाइल डिस्क्रिप्टर संचालन** की सुरक्षा और विश्वसनीयता बढ़ाने के लिए शुरू की गई एक सुरक्षा सुविधा है। ये गार्डेड डिस्क्रिप्टर फ़ाइल डिस्क्रिप्टरों से विशिष्ट प्रतिबंध या "गार्ड" जोड़ने का तरीका देते हैं, जिन्हें कर्नेल लागू करता है।

यह सुविधा विशेष रूप से **अनधिकृत फ़ाइल पहुँच** या **रेस कंडीशन** जैसी कुछ प्रकार की सुरक्षा कमज़ोरियों को रोकने में उपयोगी है। ऐसी कमज़ोरियाँ तब होती हैं, उदाहरण के लिए, जब कोई थ्रेड किसी फ़ाइल डिस्क्रिप्शन तक पहुँच बनाते हुए **एक अन्य कमज़ोर थ्रेड को उस तक पहुँच दे देता है** , या जब कोई फ़ाइल डिस्क्रिप्टर किसी कमज़ोर चाइल्ड प्रक्रिया को **विरासत में मिलता है**। इस कार्यक्षमता से जुड़े कुछ फ़ंक्शन हैं:

- `guarded_open_np`: गार्ड के साथ फ़ाइल डिस्क्रिप्टर खोलता है
- `guarded_close_np`: इसे बंद करता है
- `change_fdguard_np`: डिस्क्रिप्टर पर गार्ड फ़्लैग बदलें (गार्ड सुरक्षा हटाने सहित)

## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [POSIX.1-2024 — मूल परिभाषाएँ, अध्याय 4 (फ़ाइल एक्सेस अनुमतियाँ, डायरेक्टरी सुरक्षा, पाथनेम रिज़ॉल्यूशन)](https://pubs.opengroup.org/onlinepubs/9799919799/basedefs/V1_chap04.html)
- [2] [`chmod(1)` मैन पेज](https://keith.github.io/xcode-man-pages/chmod.1.html) (डायरेक्टरी खोज/निष्पादन बिट, ACL इनहेरिटेंस फ़्लैग)
- [3] [`open(2)` मैन पेज](https://keith.github.io/xcode-man-pages/open.2.html) (`O_NOFOLLOW`, `O_NOFOLLOW_ANY`, `O_RESOLVE_BENEATH`)
- [4] [SektionEins - OS X 10.10 DYLD_PRINT_TO_FILE स्थानीय विशेषाधिकार वृद्धि](https://www.sektioneins.de/en/blog/15-07-07-dyld_print_to_file_lpe.html) (close-on-exec के बिना लीक हुआ FD)
- [5] [The Eclectic Light Company - कौन-से फ़ाइल सिस्टम और क्लाउड सेवाएँ विस्तारित विशेषताएँ सुरक्षित रखती हैं?](https://eclecticlight.co/2018/01/12/which-file-systems-and-cloud-services-preserve-extended-attributes/)
- [7] [Mickey (Jhftss) - macOS सैंडबॉक्स से बच निकलने का नया युग](https://jhftss.github.io/A-New-Era-of-macOS-Sandbox-Escapes/)
- [8] [Kandji - Apple की कमज़ोरियों का पर्दाफ़ाश: diskarbitrationd और storagekitd ऑडिट की कहानी, भाग 1](https://www.kandji.io/blog/macos-audit-story-part1)

{{#include ../../../../banners/hacktricks-training.md}}
