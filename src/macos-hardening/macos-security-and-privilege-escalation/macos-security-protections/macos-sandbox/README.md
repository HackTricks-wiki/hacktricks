# <span class="translation-source-anchor" id="macos-sandbox"></span>macOS सैंडबॉक्स

{{#include ../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>मूल जानकारी

macOS सैंडबॉक्स (जिसे शुरुआत में Seatbelt कहा जाता था) सैंडबॉक्स के भीतर चल रहे **ऐप्लिकेशनों को** उन **अनुमत कार्रवाइयों तक सीमित करता है जो सैंडबॉक्स प्रोफ़ाइल में निर्दिष्ट हैं** और जिसके साथ ऐप चल रहा है। इससे यह सुनिश्चित करने में मदद मिलती है कि **ऐप्लिकेशन केवल अपेक्षित संसाधनों तक ही पहुँच बनाएगा**।

**एंटाइटलमेंट** **`com.apple.security.app-sandbox`** वाले किसी भी ऐप को सैंडबॉक्स के भीतर चलाया जाएगा। **Apple बाइनरी** आमतौर पर सैंडबॉक्स के भीतर चलाई जाती हैं, और **App Store के सभी ऐप्स के पास यह एंटाइटलमेंट होता है**। इसलिए कई ऐप्लिकेशन सैंडबॉक्स के भीतर चलाए जाएंगे।<sup>[[4]](#references)</sup>

किसी प्रोसेस के लिए क्या करना संभव है और क्या नहीं, इसे नियंत्रित करने के लिए, **सैंडबॉक्स लगभग हर उस ऑपरेशन पर हुक लगाता है** जिसे कोई प्रोसेस करने की कोशिश कर सकता है (अधिकांश सिस्टम कॉल सहित), **MACF** का उपयोग करके। हालाँकि, ऐप के **एंटाइटलमेंट** के **आधार पर** , सैंडबॉक्स प्रोसेस के प्रति अधिक उदार हो सकता है।

सैंडबॉक्स के कुछ महत्वपूर्ण घटक हैं:

- **कर्नेल एक्सटेंशन** `/System/Library/Extensions/Sandbox.kext`
- **निजी फ़्रेमवर्क** `/System/Library/PrivateFrameworks/AppSandbox.framework`
- यूज़रस्पेस में चलने वाला एक **डेमन** `/usr/libexec/sandboxd`
- **कंटेनर** `~/Library/Containers`

### <span class="translation-source-anchor" id="containers"></span>कंटेनर

सैंडबॉक्स किए गए हर ऐप्लिकेशन का अपना कंटेनर `~/Library/Containers/{CFBundleIdentifier}` में होगा:

```bash
ls -l ~/Library/Containers
total 0
drwx------@ 4 username  staff  128 May 23 20:20 com.apple.AMPArtworkAgent
drwx------@ 4 username  staff  128 May 23 20:13 com.apple.AMPDeviceDiscoveryAgent
drwx------@ 4 username  staff  128 Mar 24 18:03 com.apple.AVConference.Diagnostic
drwx------@ 4 username  staff  128 Mar 25 14:14 com.apple.Accessibility-Settings.extension
drwx------@ 4 username  staff  128 Mar 25 14:10 com.apple.ActionKit.BundledIntentHandler
[...]
```

हर बंडल आईडी फ़ोल्डर में आपको ऐप की **plist** और **डेटा डायरेक्टरी** मिलेगी, जिसकी संरचना होम फ़ोल्डर जैसी होती है:

```bash
cd /Users/username/Library/Containers/com.apple.Safari
ls -la
total 104
drwx------@   4 username  staff    128 Mar 24 18:08 .
drwx------  348 username  staff  11136 May 23 20:57 ..
-rw-r--r--    1 username  staff  50214 Mar 24 18:08 .com.apple.containermanagerd.metadata.plist
drwx------   13 username  staff    416 Mar 24 18:05 Data

ls -l Data
total 0
drwxr-xr-x@  8 username  staff   256 Mar 24 18:08 CloudKit
lrwxr-xr-x   1 username  staff    19 Mar 24 18:02 Desktop -> ../../../../Desktop
drwx------   2 username  staff    64 Mar 24 18:02 Documents
lrwxr-xr-x   1 username  staff    21 Mar 24 18:02 Downloads -> ../../../../Downloads
drwx------  35 username  staff  1120 Mar 24 18:08 Library
lrwxr-xr-x   1 username  staff    18 Mar 24 18:02 Movies -> ../../../../Movies
lrwxr-xr-x   1 username  staff    17 Mar 24 18:02 Music -> ../../../../Music
lrwxr-xr-x   1 username  staff    20 Mar 24 18:02 Pictures -> ../../../../Pictures
drwx------   2 username  staff    64 Mar 24 18:02 SystemData
drwx------   2 username  staff    64 Mar 24 18:02 tmp
```

> [!CAUTION]
> ध्यान दें कि सिमलिंक सैंडबॉक्स से "बाहर निकलने" और अन्य फ़ोल्डरों तक पहुँचने के लिए मौजूद हैं, फिर भी ऐप को उन तक पहुँचने की **अनुमति** चाहिए। ये अनुमतियाँ **`.plist`** के `RedirectablePaths` में होती हैं।

**`SandboxProfileData`** संकलित सैंडबॉक्स प्रोफ़ाइल का CFData है, जिसे B64 में एस्केप किया गया है।

```bash
# Get container config
## You need FDA to access the file, not even just root can read it
plutil -convert xml1 .com.apple.containermanagerd.metadata.plist -o -

# Binary sandbox profile
<key>SandboxProfileData</key>
<data>
AAAhAboBAAAAAAgAAABZAO4B5AHjBMkEQAUPBSsGPwsgASABHgEgASABHwEf...

# In this file you can find the entitlements:
<key>Entitlements</key>
	<dict>
		<key>com.apple.MobileAsset.PhishingImageClassifier2</key>
		<true/>
		<key>com.apple.accounts.appleaccount.fullaccess</key>
		<true/>
		<key>com.apple.appattest.spi</key>
		<true/>
		<key>keychain-access-groups</key>
		<array>
			<string>6N38VWS5BX.ru.keepcoder.Telegram</string>
			<string>6N38VWS5BX.ru.keepcoder.TelegramShare</string>
		</array>
[...]

# Some parameters
<key>Parameters</key>
	<dict>
		<key>_HOME</key>
		<string>/Users/username</string>
		<key>_UID</key>
		<string>501</string>
		<key>_USER</key>
		<string>username</string>
[...]

# The paths it can access
<key>RedirectablePaths</key>
	<array>
		<string>/Users/username/Downloads</string>
		<string>/Users/username/Documents</string>
		<string>/Users/username/Library/Calendars</string>
		<string>/Users/username/Desktop</string>
<key>RedirectedPaths</key>
	<array/>
[...]
```

> [!WARNING]
> सैंडबॉक्स किए गए ऐप्लिकेशन द्वारा बनाई या संशोधित की गई हर चीज़ को **क्वारंटीन एट्रिब्यूट** मिलता है। इससे सैंडबॉक्स से बाहर निकलने की कोशिश को रोका जा सकता है, क्योंकि अगर सैंडबॉक्स किया गया ऐप्लिकेशन **`open`** से किसी चीज़ को चलाने की कोशिश करता है, तो Gatekeeper सक्रिय हो जाता है।

## <span class="translation-source-anchor" id="sandbox-profiles"></span>सैंडबॉक्स प्रोफ़ाइलें

सैंडबॉक्स प्रोफ़ाइलें कॉन्फ़िगरेशन फ़ाइलें हैं, जो बताती हैं कि उस **सैंडबॉक्स** में क्या **अनुमत/निषिद्ध** होगा। यह **सैंडबॉक्स प्रोफ़ाइल भाषा (SBPL)** का उपयोग करती है, जो [**Scheme**](<https://en.wikipedia.org/wiki/Scheme_(programming_language)>) प्रोग्रामिंग भाषा पर आधारित है।

यहाँ एक उदाहरण दिया गया है:

```scheme
(version 1) ; First you get the version

(deny default) ; Then you should indicate the default action when no rule applies

(allow network*) ; You can use wildcards and allow everything

(allow file-read* ; You can specify where to apply the rule
    (subpath "/Users/username/")
    (literal "/tmp/afile")
    (regex #"^/private/etc/.*")
)

(allow mach-lookup
    (global-name "com.apple.analyticsd")
)
```

> [!TIP]
> इस [**शोध**](https://reverse.put.as/2011/09/14/apple-sandbox-guide-v1-0/) को देखें, **ताकि उन और कार्रवाइयों के बारे में जान सकें जिन्हें अनुमति दी जा सकती है या अस्वीकार किया जा सकता है।**<sup>[[5]](#references)</sup>
>
> ध्यान दें कि प्रोफ़ाइल के संकलित संस्करण में, ऑपरेशनों के नामों को ऐसी ऐरे में मौजूद प्रविष्टियों से बदल दिया जाता है जिसे dylib और kext जानते हैं। इससे संकलित संस्करण छोटा और पढ़ने में अधिक कठिन हो जाता है।

महत्वपूर्ण **सिस्टम सेवाएँ** भी अपने अलग कस्टम **सैंडबॉक्स** में चलती हैं, जैसे `mdnsresponder` सेवा। आप इन कस्टम **सैंडबॉक्स प्रोफ़ाइलों** को यहाँ देख सकते हैं:

- **`/usr/share/sandbox`**
- **`/System/Library/Sandbox/Profiles`**
- अन्य सैंडबॉक्स प्रोफ़ाइलें [https://github.com/s7ephen/OSX-Sandbox--Seatbelt--Profiles](https://github.com/s7ephen/OSX-Sandbox--Seatbelt--Profiles) में जाँची जा सकती हैं।
- iOS में प्लेटफ़ॉर्म प्रोफ़ाइल, बाइनरी के अंदर मौजूद सैंडबॉक्स `.kext` के भीतर `_platform_profile_data` में होती हैं।

**App Store** ऐप्स **प्रोफ़ाइल** **`/System/Library/Sandbox/Profiles/application.sb`** का उपयोग करते हैं। आप इस प्रोफ़ाइल में जाँच सकते हैं कि **`com.apple.security.network.server`** जैसी एंटाइटलमेंट किसी प्रक्रिया को नेटवर्क का उपयोग करने की अनुमति कैसे देती है।

इसके बाद, कुछ **Apple डेमन सेवाएँ** `/System/Library/Sandbox/Profiles/*.sb` या `/usr/share/sandbox/*.sb` में मौजूद अलग-अलग प्रोफ़ाइलों का उपयोग करती हैं। इन सैंडबॉक्स को मुख्य फ़ंक्शन में `sandbox_init_XXX` API को कॉल करके लागू किया जाता है।<sup>[[3]](#references)</sup>

**SIP** एक सैंडबॉक्स प्रोफ़ाइल है, जिसे `/System/Library/Sandbox/rootless.conf` में platform_profile कहा जाता है।

### <span class="translation-source-anchor" id="sandbox-profile-examples"></span>सैंडबॉक्स प्रोफ़ाइलों के उदाहरण

किसी एप्लिकेशन को **विशिष्ट सैंडबॉक्स प्रोफ़ाइल** के साथ शुरू करने के लिए, आप यह उपयोग कर सकते हैं:

```bash
sandbox-exec -f example.sb /Path/To/The/Application
sandbox-exec -n no-internet ping 8.8.8.8
```

{{#tabs}}
{{#tab name="touch"}}

```scheme:touch.sb
(version 1)
(deny default)
(allow file* (literal "/tmp/hacktricks.txt"))
```

```bash
# This will fail because default is denied, so it cannot execute touch
sandbox-exec -f touch.sb touch /tmp/hacktricks.txt
# Check logs
log show --style syslog --predicate 'eventMessage contains[c] "sandbox"' --last 30s
[...]
2023-05-26 13:42:44.136082+0200  localhost kernel[0]: (Sandbox) Sandbox: sandbox-exec(41398) deny(1) process-exec* /usr/bin/touch
2023-05-26 13:42:44.136100+0200  localhost kernel[0]: (Sandbox) Sandbox: sandbox-exec(41398) deny(1) file-read-metadata /usr/bin/touch
2023-05-26 13:42:44.136321+0200  localhost kernel[0]: (Sandbox) Sandbox: sandbox-exec(41398) deny(1) file-read-metadata /var
2023-05-26 13:42:52.701382+0200  localhost kernel[0]: (Sandbox) 5 duplicate reports for Sandbox: sandbox-exec(41398) deny(1) file-read-metadata /var
[...]
```

```scheme:touch2.sb
(version 1)
(deny default)
(allow file* (literal "/tmp/hacktricks.txt"))
(allow process* (literal "/usr/bin/touch"))
; This will also fail because:
; 2023-05-26 13:44:59.840002+0200  localhost kernel[0]: (Sandbox) Sandbox: touch(41575) deny(1) file-read-metadata /usr/bin/touch
; 2023-05-26 13:44:59.840016+0200  localhost kernel[0]: (Sandbox) Sandbox: touch(41575) deny(1) file-read-data /usr/bin/touch
; 2023-05-26 13:44:59.840028+0200  localhost kernel[0]: (Sandbox) Sandbox: touch(41575) deny(1) file-read-data /usr/bin
; 2023-05-26 13:44:59.840034+0200  localhost kernel[0]: (Sandbox) Sandbox: touch(41575) deny(1) file-read-metadata /usr/lib/dyld
; 2023-05-26 13:44:59.840050+0200  localhost kernel[0]: (Sandbox) Sandbox: touch(41575) deny(1) sysctl-read kern.bootargs
; 2023-05-26 13:44:59.840061+0200  localhost kernel[0]: (Sandbox) Sandbox: touch(41575) deny(1) file-read-data /
```

```scheme:touch3.sb
(version 1)
(deny default)
(allow file* (literal "/private/tmp/hacktricks.txt"))
(allow process* (literal "/usr/bin/touch"))
(allow file-read-data (literal "/"))
; This one will work
```

{{#endtab}}
{{#endtabs}}

> [!TIP]
> ध्यान दें कि **Apple द्वारा लिखे गए** **सॉफ़्टवेयर** , जो **Windows** पर चलता है, उसमें **एप्लिकेशन सैंडबॉक्सिंग** जैसी अतिरिक्त सुरक्षा सावधानियाँ नहीं होती हैं।

बायपास के उदाहरण:

- [https://lapcatsoftware.com/articles/sandbox-escape.html](https://lapcatsoftware.com/articles/sandbox-escape.html)<sup>[[6]](#references)</sup>
- [https://desi-jarvis.medium.com/office365-macos-sandbox-escape-fcce4fa4123c](https://desi-jarvis.medium.com/office365-macos-sandbox-escape-fcce4fa4123c) (वे सैंडबॉक्स के बाहर ऐसी फ़ाइलें लिख सकते हैं जिनके नाम `~$` से शुरू होते हैं)।<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="sandbox-tracing"></span>सैंडबॉक्स ट्रेसिंग

#### <span class="translation-source-anchor" id="via-profile"></span>प्रोफ़ाइल के ज़रिए

हर बार किसी कार्रवाई की जाँच किए जाने पर सैंडबॉक्स द्वारा की जाने वाली सभी जाँचों का पता लगाना संभव है। इसके लिए बस निम्नलिखित प्रोफ़ाइल बनाएँ:

```scheme:trace.sb
(version 1)
(trace /tmp/trace.out)
```

फिर उस प्रोफ़ाइल का उपयोग करके कोई कमांड चलाएँ:

```bash
sandbox-exec -f /tmp/trace.sb /bin/ls
```

`/tmp/trace.out` में आप हर बार कॉल किए जाने पर की गई प्रत्येक सैंडबॉक्स जाँच देख पाएँगे (इसलिए, बहुत सारी डुप्लिकेट प्रविष्टियाँ होंगी)।

**`-t`** पैरामीटर का उपयोग करके सैंडबॉक्स का ट्रेस लेना भी संभव है: `sandbox-exec -t /path/trace.out -p "(version 1)" /bin/ls`

#### <span class="translation-source-anchor" id="via-api"></span>API के ज़रिए

`libsystem_sandbox.dylib` द्वारा एक्सपोर्ट किया गया फ़ंक्शन `sandbox_set_trace_path` एक ट्रेस फ़ाइल का नाम निर्दिष्ट करने की अनुमति देता है, जिसमें सैंडबॉक्स जाँचें लिखी जाएँगी।\
ऐसा ही कुछ `sandbox_vtrace_enable()` को कॉल करके और फिर बफ़र से लॉग त्रुटि प्राप्त करने के लिए `sandbox_vtrace_report()` को कॉल करके भी किया जा सकता है।

### <span class="translation-source-anchor" id="sandbox-inspection"></span>सैंडबॉक्स निरीक्षण

`libsandbox.dylib` sandbox_inspect_pid नाम का एक फ़ंक्शन एक्सपोर्ट करता है, जो किसी प्रक्रिया की सैंडबॉक्स स्थिति की सूची देता है (एक्सटेंशन सहित)। हालाँकि, इस फ़ंक्शन का उपयोग केवल प्लेटफ़ॉर्म बाइनरी कर सकती हैं।

### <span class="translation-source-anchor" id="macos--ios-sandbox-profiles"></span>MacOS और iOS सैंडबॉक्स प्रोफ़ाइलें

MacOS सिस्टम सैंडबॉक्स प्रोफ़ाइलों को दो स्थानों पर रखता है: **/usr/share/sandbox/** और **/System/Library/Sandbox/Profiles**।

और यदि किसी तृतीय-पक्ष एप्लिकेशन में _**com.apple.security.app-sandbox**_ एंटाइटलमेंट हो, तो सिस्टम उस प्रक्रिया पर **/System/Library/Sandbox/Profiles/application.sb** प्रोफ़ाइल लागू करता है।

iOS में, डिफ़ॉल्ट प्रोफ़ाइल को **कंटेनर** कहा जाता है और हमारे पास इसका SBPL टेक्स्ट प्रतिनिधित्व नहीं है। मेमोरी में, यह सैंडबॉक्स हर अनुमति के लिए Allow/Deny बाइनरी ट्री के रूप में दर्शाया जाता है।

### <span class="translation-source-anchor" id="custom-sbpl-in-app-store-apps"></span>App Store ऐप्स में कस्टम SBPL

कंपनियों के लिए अपने ऐप्स को (डिफ़ॉल्ट प्रोफ़ाइल के बजाय) **कस्टम सैंडबॉक्स प्रोफ़ाइलों के साथ** चलाना संभव हो सकता है। इसके लिए उन्हें **`com.apple.security.temporary-exception.sbpl`** एंटाइटलमेंट का उपयोग करना होगा, जिसे Apple से अधिकृत करवाना आवश्यक है।

इस एंटाइटलमेंट की परिभाषा **`/System/Library/Sandbox/Profiles/application.sb:`** में देखी जा सकती है।

```scheme
(sandbox-array-entitlement
  "com.apple.security.temporary-exception.sbpl"
  (lambda (string)
    (let* ((port (open-input-string string)) (sbpl (read port)))
      (with-transparent-redirection (eval sbpl)))))
```

यह **इस एंटाइटलमेंट के बाद वाली स्ट्रिंग का मूल्यांकन** सैंडबॉक्स प्रोफ़ाइल के रूप में करेगा।

### <span class="translation-source-anchor" id="compiling--decompiling-a-sandbox-profile"></span>सैंडबॉक्स प्रोफ़ाइल को कंपाइल और डीकंपाइल करना

**`sandbox-exec`** टूल `libsandbox.dylib` से `sandbox_compile_*` फ़ंक्शनों का उपयोग करता है। निर्यात किए गए मुख्य फ़ंक्शन हैं: `sandbox_compile_file` (फ़ाइल पथ की अपेक्षा करता है, पैरामीटर `-f`), `sandbox_compile_string` (स्ट्रिंग की अपेक्षा करता है, पैरामीटर `-p`), `sandbox_compile_name` (कंटेनर के नाम की अपेक्षा करता है, पैरामीटर `-n`), `sandbox_compile_entitlements` (entitlements plist की अपेक्षा करता है)।

यह रिवर्स-इंजीनियर किया हुआ और [**टूल sandbox-exec का ओपन सोर्स संस्करण**](https://newosxbook.com/src.jl?tree=listings&file=/sandbox_exec.c) **`sandbox-exec`** को कंपाइल की गई सैंडबॉक्स प्रोफ़ाइल फ़ाइल में लिखने की सुविधा देता है।

इसके अलावा, किसी प्रक्रिया को कंटेनर के भीतर सीमित करने के लिए, वह `sandbox_spawnattrs_set[container/profilename]` को कॉल कर सकता है और कंटेनर या पहले से मौजूद प्रोफ़ाइल पास कर सकता है।

## <span class="translation-source-anchor" id="debug--bypass-sandbox"></span>सैंडबॉक्स को डीबग करना और बायपास करना

macOS में, iOS के विपरीत जहाँ प्रक्रियाओं को कर्नेल शुरुआत से ही सैंडबॉक्स में रखता है, **प्रक्रियाओं को स्वयं सैंडबॉक्स में शामिल होने का विकल्प चुनना होता है**। इसका अर्थ है कि macOS में कोई प्रक्रिया तब तक सैंडबॉक्स द्वारा प्रतिबंधित नहीं होती जब तक वह सक्रिय रूप से उसमें प्रवेश करने का निर्णय न ले; हालाँकि, App Store ऐप्स हमेशा सैंडबॉक्स में होते हैं।

यदि प्रक्रियाओं के पास `com.apple.security.app-sandbox` एंटाइटलमेंट हो, तो शुरू होने पर उन्हें यूज़रस्पेस से स्वचालित रूप से सैंडबॉक्स में रखा जाता है। इस प्रक्रिया की विस्तृत व्याख्या के लिए देखें:


{{#ref}}
macos-sandbox-debug-and-bypass/
{{#endref}}

## <span class="translation-source-anchor" id="sandbox-extensions"></span>**सैंडबॉक्स एक्सटेंशन**

एक्सटेंशन किसी ऑब्जेक्ट को अतिरिक्त विशेषाधिकार देते हैं और इन्हें निम्न में से किसी एक फ़ंक्शन को कॉल करके दिया जाता है:

- `sandbox_issue_extension`
- `sandbox_extension_issue_file[_with_new_type]`
- `sandbox_extension_issue_mach`
- `sandbox_extension_issue_iokit_user_client_class`
- `sandbox_extension_issue_iokit_registry_rentry_class`
- `sandbox_extension_issue_generic`
- `sandbox_extension_issue_posix_ipc`

एक्सटेंशन, प्रक्रिया की क्रेडेंशियल से उपलब्ध दूसरे MACF लेबल स्लॉट में संग्रहीत होते हैं। निम्नलिखित **`sbtool`** इस जानकारी तक पहुँच सकता है।

ध्यान दें कि एक्सटेंशन आमतौर पर अनुमति देने वाली प्रक्रियाओं द्वारा प्रदान किए जाते हैं। उदाहरण के लिए, जब कोई प्रक्रिया फ़ोटो तक पहुँचने की कोशिश करती है और XPC संदेश में उसे अनुमति मिलती है, तो `tccd` `com.apple.tcc.kTCCServicePhotos` का एक्सटेंशन टोकन प्रदान करेगा। इसके बाद, प्रक्रिया को एक्सटेंशन टोकन का उपयोग करना होगा, ताकि वह उसमें जुड़ जाए।\
ध्यान दें कि एक्सटेंशन टोकन लंबे हेक्साडेसिमल मान होते हैं, जो दी गई अनुमतियों को एन्कोड करते हैं। हालाँकि, उनमें स्वीकृत PID हार्डकोड नहीं होता, जिसका अर्थ है कि टोकन तक पहुँच रखने वाली कोई भी प्रक्रिया इसे **कई प्रक्रियाओं द्वारा उपयोग किया जा सकता है**।

ध्यान दें कि एक्सटेंशन का एंटाइटलमेंट से भी गहरा संबंध है, इसलिए कुछ एंटाइटलमेंट होने पर कुछ एक्सटेंशन अपने आप मिल सकते हैं।

### <span class="translation-source-anchor" id="check-pid-privileges"></span>**PID विशेषाधिकार जाँचें**

[**इसके अनुसार**](https://www.youtube.com/watch?v=mG715HcDgO8&t=3011s), **`sandbox_check`** फ़ंक्शन (यह एक `__mac_syscall` है), किसी PID में सैंडबॉक्स द्वारा **किसी ऑपरेशन की अनुमति है या नहीं** , यह जाँच सकते हैं, ऑडिट टोकन या विशिष्ट ID।<sup>[[8]](#references)</sup>

[**tool sbtool**](http://newosxbook.com/src.jl?tree=listings&file=sbtool.c) (इसे [यहाँ से संकलित](https://newosxbook.com/articles/hitsb.html) करें) यह जाँच सकता है कि कोई PID कुछ कार्रवाइयाँ कर सकता है या नहीं:

```bash
sbtool <pid> mach #Check mac-ports (got from launchd with an api)
sbtool <pid> file /tmp #Check file access
sbtool <pid> inspect #Gives you an explanation of the sandbox profile and extensions
sbtool <pid> all
```

### <span class="translation-source-anchor" id="unsuspend"></span>\[निलंबित]करना बंद करें

`sandbox_suspend` और `sandbox_unsuspend` फ़ंक्शनों का उपयोग करके `libsystem_sandbox.dylib` से सैंडबॉक्स को निलंबित और फिर से चालू करना भी संभव है।

ध्यान दें कि निलंबन फ़ंक्शन को कॉल करने के लिए, कॉलर को इसकी अनुमति देने हेतु कुछ एंटाइटलमेंट जाँचे जाते हैं, जैसे:

- com.apple.private.security.sandbox-manager
- com.apple.security.print
- com.apple.security.temporary-exception.audio-unit-host

## mac_syscall

यह सिस्टम कॉल (#381) पहले आर्ग्युमेंट के रूप में एक स्ट्रिंग लेता है, जो चलाए जाने वाले मॉड्यूल को दर्शाती है; फिर दूसरे आर्ग्युमेंट में एक कोड होता है, जो चलाए जाने वाले फ़ंक्शन को दर्शाता है। तीसरा आर्ग्युमेंट चलाए गए फ़ंक्शन पर निर्भर करेगा।<sup>[[2]](#references)</sup>

फ़ंक्शन `___sandbox_ms` कॉल, पहले आर्ग्युमेंट में `"Sandbox"` निर्दिष्ट करके `mac_syscall` को रैप करता है; ठीक इसी तरह `___sandbox_msp`, `mac_set_proc` (#387) का रैपर है। इसके बाद, `___sandbox_ms` द्वारा समर्थित कुछ कोड इस तालिका में मिल सकते हैं:

- **set_profile (#0)**: किसी प्रक्रिया पर संकलित या नामित प्रोफ़ाइल लागू करें।
- **platform_policy (#1)**: प्लेटफ़ॉर्म-विशिष्ट नीति जाँच लागू करें (macOS और iOS में अलग-अलग)।
- **check_sandbox (#2)**: किसी विशिष्ट सैंडबॉक्स कार्रवाई की मैन्युअल जाँच करें।
- **note (#3)**: सैंडबॉक्स में एक एनोटेशन जोड़ता है।
- **container (#4)**: सैंडबॉक्स में एक एनोटेशन संलग्न करें, आमतौर पर डीबगिंग या पहचान के लिए।
- **extension_issue (#5)**: किसी प्रक्रिया के लिए नया एक्सटेंशन बनाएँ।
- **extension_consume (#6)**: दिए गए एक्सटेंशन का उपयोग करें।
- **extension_release (#7)**: उपयोग किए गए एक्सटेंशन से जुड़ी मेमोरी मुक्त करें।
- **extension_update_file (#8)**: सैंडबॉक्स के भीतर मौजूदा फ़ाइल एक्सटेंशन के पैरामीटर संशोधित करें।
- **extension_twiddle (#9)**: मौजूदा फ़ाइल एक्सटेंशन को समायोजित या संशोधित करें (उदा., TextEdit, rtf, rtfd)।
- **suspend (#10)**: सैंडबॉक्स की सभी जाँचों को अस्थायी रूप से निलंबित करें (इसके लिए उपयुक्त एंटाइटलमेंट आवश्यक हैं)।
- **unsuspend (#11)**: पहले निलंबित की गई सभी सैंडबॉक्स जाँचों को फिर से शुरू करें।
- **passthrough_access (#12)**: सैंडबॉक्स जाँचों को दरकिनार करते हुए किसी संसाधन तक सीधी पासथ्रू पहुँच की अनुमति दें।
- **set_container_path (#13)**: (केवल iOS) किसी ऐप समूह या साइनिंग ID के लिए कंटेनर पथ सेट करें।
- **container_map (#14)**: (केवल iOS) `containermanagerd` से कंटेनर पथ प्राप्त करें।
- **sandbox_user_state_item_buffer_send (#15)**: (iOS 10+) सैंडबॉक्स में यूज़र मोड मेटाडेटा सेट करें।
- **inspect (#16)**: सैंडबॉक्स में चल रही प्रक्रिया के बारे में डीबग जानकारी दें।
- **dump (#18)**: (macOS 11) विश्लेषण के लिए सैंडबॉक्स की मौजूदा प्रोफ़ाइल डंप करें।
- **vtrace (#19)**: निगरानी या डीबगिंग के लिए सैंडबॉक्स ऑपरेशनों का ट्रेस करें।
- **builtin_profile_deactivate (#20)**: (macOS < 11) नामित प्रोफ़ाइलों को निष्क्रिय करें (जैसे, `pe_i_can_has_debugger`)।
- **check_bulk (#21)**: एक ही कॉल में कई `sandbox_check` ऑपरेशन करें।
- **reference_retain_by_audit_token (#28)**: सैंडबॉक्स जाँचों में उपयोग के लिए ऑडिट टोकन का संदर्भ बनाएँ।
- **reference_release (#29)**: पहले से बनाए गए ऑडिट टोकन संदर्भ को रिलीज़ करें।
- **rootless_allows_task_for_pid (#30)**: सत्यापित करें कि `task_for_pid` की अनुमति है या नहीं (`csr` जाँचों के समान)।
- **rootless_whitelist_push (#31)**: (macOS) सिस्टम इंटेग्रिटी प्रोटेक्शन (SIP) मेनिफ़ेस्ट फ़ाइल लागू करें।
- **rootless_whitelist_check (preflight) (#32)**: निष्पादन से पहले SIP मेनिफ़ेस्ट फ़ाइल की जाँच करें।
- **rootless_protected_volume (#33)**: (macOS) किसी डिस्क या पार्टीशन पर SIP सुरक्षा लागू करें।
- **rootless_mkdir_protected (#34)**: डायरेक्टरी बनाने की प्रक्रिया पर SIP/DataVault सुरक्षा लागू करें।

## Sandbox.kext

ध्यान दें कि iOS में, संशोधन से बचाने के लिए कर्नेल एक्सटेंशन में **सभी प्रोफ़ाइलें हार्डकोड की गई हैं** और वे `__TEXT.__const` सेगमेंट के अंदर हैं। कर्नेल एक्सटेंशन के कुछ दिलचस्प फ़ंक्शन ये हैं:

- **`hook_policy_init`**: यह `mpo_policy_init` को हुक करता है और `mac_policy_register` के बाद कॉल किया जाता है। यह सैंडबॉक्स के अधिकांश आरंभीकरण करता है। यह SIP को भी आरंभ करता है।
- **`hook_policy_initbsd`**: यह `security.mac.sandbox.sentinel`, `security.mac.sandbox.audio_active` और `security.mac.sandbox.debug_mode` को पंजीकृत करके sysctl इंटरफ़ेस सेट अप करता है (यदि `PE_i_can_has_debugger` के साथ बूट किया गया हो)।
- **`hook_policy_syscall`**: इसे `mac_syscall` द्वारा कॉल किया जाता है, जिसमें पहला आर्ग्युमेंट "Sandbox" होता है और दूसरा आर्ग्युमेंट ऑपरेशन दर्शाने वाला कोड होता है। अनुरोधित कोड के अनुसार चलाया जाने वाला कोड ढूँढ़ने के लिए switch का उपयोग किया जाता है।

### <span class="translation-source-anchor" id="macf-hooks"></span>MACF हुक

**`Sandbox.kext`** MACF के माध्यम से सौ से अधिक हुक का उपयोग करता है। अधिकांश हुक कुछ सामान्य स्थितियों की जाँच करते हैं, जिनमें कार्रवाई की अनुमति दी जा सकती है; अन्यथा, वे MACF से मिले **क्रेडेंशियल** , किए जाने वाले **ऑपरेशन** से संबंधित एक संख्या और आउटपुट के लिए **बफ़र** के साथ **`cred_sb_evalutate`** को कॉल करेंगे।<sup>[[1]](#references)</sup>

इसका एक अच्छा उदाहरण फ़ंक्शन **`_mpo_file_check_mmap`** है, जो **`mmap`** को हुक करता है और यह जाँचना शुरू करता है कि नई मेमोरी लिखने योग्य होगी या नहीं (और यदि नहीं, तो निष्पादन की अनुमति देता है), इसके बाद यह जाँचेगा कि क्या इसका उपयोग dyld साझा कैश के लिए हो रहा है; यदि हाँ, तो निष्पादन की अनुमति देगा। अंत में, आगे अनुमति जाँच करने के लिए यह **`sb_evaluate_internal`** (या इसके किसी रैपर) को कॉल करेगा।

इसके अलावा, सैंडबॉक्स द्वारा उपयोग किए जाने वाले सौ से अधिक हुकों में से तीन विशेष रूप से दिलचस्प हैं:

- `mpo_proc_check_for`: ज़रूरत पड़ने पर प्रोफ़ाइल लागू करता है, यदि वह पहले लागू नहीं की गई हो।
- `mpo_vnode_check_exec`: जब कोई प्रक्रिया संबंधित बाइनरी लोड करती है, तब इसे कॉल किया जाता है; इसके बाद प्रोफ़ाइल की जाँच की जाती है और SUID/SGID निष्पादनों पर रोक लगाने वाली जाँच भी होती है।
- `mpo_cred_label_update_execve`: लेबल असाइन किए जाने पर इसे कॉल किया जाता है। यह सबसे लंबा फ़ंक्शन है, क्योंकि इसे तब कॉल किया जाता है जब बाइनरी पूरी तरह लोड हो चुकी होती है, लेकिन अभी निष्पादित नहीं हुई होती। यह सैंडबॉक्स ऑब्जेक्ट बनाने, kauth क्रेडेंशियल से सैंडबॉक्स स्ट्रक्चर जोड़ने, mach पोर्ट्स तक पहुँच हटाने जैसी कार्रवाइयाँ करता है...

ध्यान दें कि **`_cred_sb_evalutate`** , **`sb_evaluate_internal`** का एक रैपर है और यह फ़ंक्शन दिए गए क्रेडेंशियल प्राप्त करता है, फिर **`eval`** फ़ंक्शन का उपयोग करके मूल्यांकन करता है, जो आमतौर पर **प्लेटफ़ॉर्म प्रोफ़ाइल** का मूल्यांकन करता है, जो डिफ़ॉल्ट रूप से सभी प्रक्रियाओं पर लागू होती है, और फिर **विशिष्ट प्रक्रिया प्रोफ़ाइल** का। ध्यान दें कि macOS में प्लेटफ़ॉर्म प्रोफ़ाइल **SIP** के मुख्य घटकों में से एक है।

## Sandboxd

Sandbox में एक उपयोगकर्ता डेमन भी है, जो XPC Mach सेवा `com.apple.sandboxd` उपलब्ध कराता है और विशेष पोर्ट 14 (`HOST_SEATBELT_PORT`) को बाइंड करता है, जिसका उपयोग कर्नेल एक्सटेंशन इससे संचार करने के लिए करता है। यह MIG का उपयोग करके कुछ फ़ंक्शन उपलब्ध कराता है।

## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [XNU — `security/mac_policy.h` (MACF हुक, जिन्हें Sandbox kext रजिस्टर करता है)](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_policy.h)
- [2] [XNU — `security/mac_base.c` (`__mac_syscall`, `__sandbox_ms` के पीछे का प्रवेश बिंदु)](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_base.c)
- [3] [`sandbox_init(3)` मैन पेज](https://keith.github.io/xcode-man-pages/sandbox_init.3.html)
- [4] [Apple डेवलपर — App Sandbox](https://developer.apple.com/documentation/security/app-sandbox)
- [5] [Apple सैंडबॉक्स मार्गदर्शिका v1.0](https://reverse.put.as/2011/09/14/apple-sandbox-guide-v1-0/)
- [6] [Mac sandbox से बच निकलना](https://lapcatsoftware.com/articles/sandbox-escape.html)
- [7] [Office365 MacOS Sandbox से बच निकलना](https://desi-jarvis.medium.com/office365-macos-sandbox-escape-fcce4fa4123c)
- [8] [HITBGSEC 2016 SG - Apple सैंडबॉक्स: दलदल में और गहराई तक - Jonathan Levin](https://www.youtube.com/watch?v=mG715HcDgO8&t=3011s)

{{#include ../../../../banners/hacktricks-training.md}}
