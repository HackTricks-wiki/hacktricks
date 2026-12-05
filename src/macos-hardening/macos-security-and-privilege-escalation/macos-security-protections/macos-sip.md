# macOS SIP

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>**बुनियादी जानकारी**

macOS में **सिस्टम इंटेग्रिटी प्रोटेक्शन (SIP)** एक ऐसा तंत्र है जिसे सबसे अधिक विशेषाधिकार प्राप्त उपयोगकर्ताओं को भी सिस्टम के अहम फ़ोल्डरों में अनधिकृत बदलाव करने से रोकने के लिए बनाया गया है। यह सुविधा सुरक्षित क्षेत्रों में फ़ाइलें जोड़ने, उनमें बदलाव करने या उन्हें हटाने जैसी कार्रवाइयों पर रोक लगाकर सिस्टम की अखंडता बनाए रखने में अहम भूमिका निभाती है। SIP द्वारा सुरक्षित किए गए मुख्य फ़ोल्डर हैं:

- **/System**
- **/bin**
- **/sbin**
- **/usr**

SIP के व्यवहार को नियंत्रित करने वाले नियम **`/System/Library/Sandbox/rootless.conf`** पर मौजूद कॉन्फ़िगरेशन फ़ाइल में तय किए गए हैं। इस फ़ाइल में, तारांकन चिह्न (\*) से शुरू होने वाले पथों को SIP के अन्यथा कड़े प्रतिबंधों के अपवाद के रूप में चिह्नित किया जाता है।

नीचे दिया गया उदाहरण देखें:

```javascript
/usr
* /usr/libexec/cups
* /usr/local
* /usr/share/man
```

इस अंश से पता चलता है कि SIP आम तौर पर **`/usr`** डायरेक्टरी को सुरक्षित रखता है, लेकिन कुछ खास उप-डायरेक्टरियों (`/usr/libexec/cups`, `/usr/local` और `/usr/share/man`) में बदलाव की अनुमति है, जैसा कि उनके पथों से पहले दिए गए तारांकन चिह्न (\*) से दर्शाया गया है।

यह जाँचने के लिए कि कोई डायरेक्टरी या फ़ाइल SIP द्वारा सुरक्षित है या नहीं, आप **`ls -lOd`** कमांड का इस्तेमाल करके **`restricted`** या **`sunlnk`** फ़्लैग की मौजूदगी जाँच सकते हैं। उदाहरण के लिए:

```bash
ls -lOd /usr/libexec/cups
drwxr-xr-x  11 root  wheel  sunlnk 352 May 13 00:29 /usr/libexec/cups
```

इस मामले में, **`sunlnk`** फ़्लैग बताता है कि `/usr/libexec/cups` डायरेक्टरी को स्वयं **हटाया नहीं जा सकता**, हालाँकि इसके भीतर फ़ाइलें बनाई, बदली या हटाई जा सकती हैं।

दूसरी ओर:

```bash
ls -lOd /usr/libexec
drwxr-xr-x  338 root  wheel  restricted 10816 May 13 00:29 /usr/libexec
```

यहाँ, **`restricted`** फ़्लैग बताता है कि `/usr/libexec` डायरेक्टरी SIP द्वारा सुरक्षित है। SIP-सुरक्षित डायरेक्टरी में फ़ाइलें बनाई, बदली या हटाई नहीं जा सकतीं।

इसके अलावा, यदि किसी फ़ाइल में विस्तारित **विशेषता** **`com.apple.rootless`** मौजूद है, तो वह फ़ाइल भी **SIP द्वारा सुरक्षित** होगी।

> [!TIP]
> ध्यान दें कि **Sandbox** हुक **`hook_vnode_check_setextattr`** विस्तारित विशेषता **`com.apple.rootless`.** को बदलने के किसी भी प्रयास को रोकता है।

**SIP रूट उपयोगकर्ताओं की अन्य कार्रवाइयों को भी सीमित करता है** , जैसे:

- अविश्वसनीय कर्नेल एक्सटेंशन लोड करना
- Apple द्वारा हस्ताक्षरित प्रक्रियाओं के टास्क-पोर्ट प्राप्त करना
- NVRAM वैरिएबल में बदलाव करना
- कर्नेल डिबगिंग की अनुमति देना

विकल्प nvram वैरिएबल में बिटफ़्लैग के रूप में रखे जाते हैं (Intel पर `csr-active-config` और ARM के लिए बूट किए गए Device Tree से `lp-sip0` पढ़ा जाता है)। आप फ़्लैग XNU के स्रोत कोड में `csr.sh` पर देख सकते हैं:

<figure><img src="../../../images/image (1192).png" alt=""><figcaption></figcaption></figure>

### <span class="translation-source-anchor" id="sip-status"></span>SIP की स्थिति

आप निम्न कमांड से जाँच सकते हैं कि आपके सिस्टम पर SIP सक्षम है या नहीं:

```bash
csrutil status
```

यदि आपको SIP अक्षम करना है, तो आपको अपने कंप्यूटर को रिकवरी मोड में रीस्टार्ट करना होगा (स्टार्टअप के दौरान Command+R दबाकर), फिर निम्न कमांड चलाएँ:

```bash
csrutil disable
```

यदि आप SIP को सक्षम रखते हुए डीबगिंग सुरक्षा हटाना चाहते हैं, तो यह कमांड चलाएँ:

```bash
csrutil enable --without debug
```

### <span class="translation-source-anchor" id="other-restrictions"></span>अन्य प्रतिबंध

- **बिना हस्ताक्षर वाले कर्नेल एक्सटेंशन** (kexts) को लोड होने से रोकता है, जिससे यह सुनिश्चित होता है कि केवल सत्यापित एक्सटेंशन ही सिस्टम कर्नेल के साथ इंटरैक्ट करें।
- **macOS सिस्टम प्रक्रियाओं की डीबगिंग रोकता है** , जिससे सिस्टम के मुख्य घटक अनधिकृत पहुँच और संशोधन से सुरक्षित रहते हैं।
- सिस्टम प्रक्रियाओं का निरीक्षण करने से dtrace जैसे **टूल रोकता है** , जिससे सिस्टम के संचालन की अखंडता और अधिक सुरक्षित रहती है।

[**इस वार्ता में SIP जानकारी के बारे में और जानें**](https://www.slideshare.net/i0n1c/syscan360-stefan-esser-os-x-el-capitan-sinking-the-ship)।<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="sip-related-entitlements"></span>**SIP से संबंधित एंटाइटलमेंट**

- `com.apple.rootless.xpc.bootstrap`: launchd को नियंत्रित करें
- `com.apple.rootless.install[.heritable]`: फ़ाइल सिस्टम तक पहुँच
- `com.apple.rootless.kext-management`: `kext_request`
- `com.apple.rootless.datavault.controller`: UF_DATAVAULT प्रबंधित करें
- `com.apple.rootless.xpc.bootstrap`: XPC सेटअप क्षमताएँ
- `com.apple.rootless.xpc.effective-root`: launchd XPC के ज़रिए रूट पहुँच
- `com.apple.rootless.restricted-block-devices`: रॉ ब्लॉक डिवाइस तक पहुँच
- `com.apple.rootless.internal.installer-equivalent`: फ़ाइल सिस्टम तक निर्बाध पहुँच
- `com.apple.rootless.restricted-nvram-variables[.heritable]`: NVRAM तक पूर्ण पहुँच
- `com.apple.rootless.storage.label`: संबंधित लेबल वाले com.apple.rootless xattr द्वारा प्रतिबंधित फ़ाइलों में बदलाव करें
- `com.apple.rootless.volume.VM.label`: वॉल्यूम पर VM स्वैप बनाए रखें

## <span class="translation-source-anchor" id="sip-bypasses"></span>SIP को बायपास करना

SIP को बायपास करने से हमलावर ये कर सकता है:

- **उपयोगकर्ता डेटा तक पहुँच**: सभी उपयोगकर्ता खातों से मेल, संदेश और Safari इतिहास जैसे संवेदनशील उपयोगकर्ता डेटा पढ़ना।
- **TCC को बायपास करना**: वेबकैम, माइक्रोफ़ोन और अन्य संसाधनों तक अनधिकृत पहुँच देने के लिए TCC (पारदर्शिता, सहमति और नियंत्रण) डेटाबेस में सीधे बदलाव करना।
- **स्थायित्व स्थापित करना**: SIP-संरक्षित स्थानों में मैलवेयर रखना, जिससे उसे हटाना कठिन हो जाता है, यहाँ तक कि रूट विशेषाधिकारों से भी। इसमें Malware Removal Tool (MRT) के साथ छेड़छाड़ की संभावना भी शामिल है।
- **कर्नेल एक्सटेंशन लोड करना**: हालाँकि अतिरिक्त सुरक्षा उपाय मौजूद हैं, SIP को बायपास करने से अहस्ताक्षरित कर्नेल एक्सटेंशन लोड करने की प्रक्रिया आसान हो जाती है।

### <span class="translation-source-anchor" id="installer-packages"></span>इंस्टॉलर पैकेज

**Apple के प्रमाणपत्र से हस्ताक्षरित इंस्टॉलर पैकेज** इसकी सुरक्षा को बायपास कर सकते हैं। इसका मतलब है कि मानक डेवलपरों द्वारा हस्ताक्षरित पैकेज भी अवरुद्ध कर दिए जाएँगे, यदि वे SIP-सुरक्षित निर्देशिकाओं में बदलाव करने का प्रयास करते हैं।

### <span class="translation-source-anchor" id="inexistent-sip-file"></span>SIP फ़ाइल का अस्तित्व न होना

एक संभावित खामी यह है कि यदि **`rootless.conf` में किसी फ़ाइल का उल्लेख हो, लेकिन वह अभी मौजूद न हो**, तो उसे बनाया जा सकता है। मैलवेयर इसका फायदा उठाकर सिस्टम पर **अपनी मौजूदगी बनाए रख सकता है**। उदाहरण के लिए, कोई दुर्भावनापूर्ण प्रोग्राम `/System/Library/LaunchDaemons` में .plist फ़ाइल बना सकता है, यदि उसका उल्लेख `rootless.conf` में हो लेकिन वह फ़ाइल मौजूद न हो।

### com.apple.rootless.install.heritable

> [!CAUTION]
> एंटाइटलमेंट **`com.apple.rootless.install.heritable`** SIP को बायपास करने की अनुमति देता है

#### [CVE-2019-8561](https://objective-see.org/blog/blog_0x42.html) <a href="#cve" id="cve"></a>

यह पता चला कि सिस्टम द्वारा कोड हस्ताक्षर सत्यापित किए जाने के बाद **इंस्टॉलर पैकेज को बदला जा सकता था** और फिर सिस्टम मूल पैकेज के बजाय दुर्भावनापूर्ण पैकेज इंस्टॉल कर देता। चूँकि ये कार्रवाइयाँ **`system_installd`** द्वारा की जाती थीं, इसलिए इससे SIP को बायपास करना संभव हो जाता।<sup>[[2]](#references)</sup>

#### [CVE-2020–9854](https://objective-see.org/blog/blog_0x4D.html) <a href="#cve-unauthd-chain" id="cve-unauthd-chain"></a>

यदि कोई पैकेज माउंट की गई इमेज या बाहरी ड्राइव से इंस्टॉल किया जाता, तो **इंस्टॉलर** बाइनरी **उस फ़ाइल सिस्टम** से **चलाता** (SIP-सुरक्षित स्थान के बजाय), जिससे **`system_installd`** कोई भी बाइनरी चला सकता था।<sup>[[3]](#references)</sup>

#### CVE-2021-30892 - Shrootless

[**इस ब्लॉग पोस्ट के शोधकर्ताओं**](https://www.microsoft.com/en-us/security/blog/2021/10/28/microsoft-finds-new-macos-vulnerability-shrootless-that-could-bypass-system-integrity-protection/) ने एक भेद्यता खोजी macOS के सिस्टम इंटीग्रिटी प्रोटेक्शन (SIP) तंत्र में, जिसे 'Shrootless' भेद्यता नाम दिया गया। यह भेद्यता **`system_installd`** डेमन पर केंद्रित है, जिसके पास **`com.apple.rootless.install.heritable`** एंटाइटलमेंट है। यह इसकी किसी भी चाइल्ड प्रक्रिया को SIP के फ़ाइल सिस्टम प्रतिबंधों को बायपास करने की अनुमति देता है।<sup>[[4]](#references)</sup>

**`system_installd`** डेमन उन पैकेजों को इंस्टॉल करेगा जिन पर **Apple** के हस्ताक्षर हैं।

शोधकर्ताओं ने पाया कि Apple-हस्ताक्षरित पैकेज (.pkg फ़ाइल) इंस्टॉल करते समय, **`system_installd`** पैकेज में शामिल किसी भी **इंस्टॉलेशन के बाद चलने वाली** स्क्रिप्ट को **चलाता** है। ये स्क्रिप्ट डिफ़ॉल्ट शेल **`zsh`** द्वारा निष्पादित की जाती हैं, जो मौजूद होने पर **`/etc/zshenv`** फ़ाइल के कमांड अपने आप **चलाता** है, गैर-इंटरैक्टिव मोड में भी। हमलावर इस व्यवहार का फायदा उठा सकते थे: दुर्भावनापूर्ण `/etc/zshenv` फ़ाइल बनाकर और **`system_installd` द्वारा `zsh` शुरू किए जाने** की प्रतीक्षा करके, वे डिवाइस पर मनमानी कार्रवाइयाँ कर सकते थे।<sup>[[4]](#references)</sup>

इसके अलावा, यह पता चला कि **`/etc/zshenv` का इस्तेमाल सामान्य हमले की तकनीक के रूप में किया जा सकता था**, केवल SIP को बायपास करने के लिए ही नहीं। हर उपयोगकर्ता प्रोफ़ाइल में `~/.zshenv` फ़ाइल होती है, जो `/etc/zshenv` की तरह ही काम करती है, लेकिन इसके लिए रूट अनुमतियों की आवश्यकता नहीं होती। इस फ़ाइल का इस्तेमाल स्थायित्व बनाए रखने के तरीके के रूप में किया जा सकता है, जिससे `zsh` शुरू होने पर हर बार यह सक्रिय हो जाए; या इसे विशेषाधिकार बढ़ाने के तरीके के रूप में इस्तेमाल किया जा सकता है। यदि कोई एडमिन उपयोगकर्ता `sudo -s` या `sudo <command>` का उपयोग करके रूट विशेषाधिकार प्राप्त करता है, तो `~/.zshenv` फ़ाइल सक्रिय हो जाएगी और प्रभावी रूप से रूट विशेषाधिकार मिल जाएँगे।<sup>[[4]](#references)</sup>

#### [**CVE-2022-22583**](https://perception-point.io/blog/technical-analysis-cve-2022-22583/)

[**CVE-2022-22583**](https://perception-point.io/blog/technical-analysis-cve-2022-22583/) में यह पता चला कि उसी **`system_installd`** प्रक्रिया का अब भी दुरुपयोग किया जा सकता था, क्योंकि यह **SIP द्वारा सुरक्षित, `/tmp` के भीतर एक अनियमित नाम वाले फ़ोल्डर में पोस्ट-इंस्टॉल स्क्रिप्ट रख रही थी**। बात यह है कि **`/tmp` स्वयं SIP द्वारा सुरक्षित नहीं है**, इसलिए उस पर एक **वर्चुअल इमेज** **माउंट** करना संभव था। फिर **इंस्टॉलर** उसमें **पोस्ट-इंस्टॉल स्क्रिप्ट** रखता, वर्चुअल इमेज को **अनमाउंट** करता, सभी **फ़ोल्डर** फिर से **बनाता** और निष्पादित करने के लिए **पोस्ट-इंस्टॉलेशन** स्क्रिप्ट में **जोड़ता** निष्पादित किया जाने वाला **पेलोड**।<sup>[[5]](#references)</sup>

#### <span class="translation-source-anchor" id="fsck_cs-utility"></span>[fsck_cs उपयोगिता](https://www.theregister.com/2016/03/30/apple_os_x_rootless/)

एक भेद्यता की पहचान की गई, जिसमें **`fsck_cs`** को एक महत्वपूर्ण फ़ाइल को दूषित करने के लिए गुमराह किया गया, क्योंकि यह **सिम्बॉलिक लिंक** का अनुसरण कर सकता था। विशेष रूप से, हमलावरों ने _`/dev/diskX`_ से फ़ाइल `/System/Library/Extensions/AppleKextExcludeList.kext/Contents/Info.plist` तक एक लिंक बनाया। _`/dev/diskX`_ पर **`fsck_cs`** चलाने से `Info.plist` दूषित हो गई। इस फ़ाइल की अखंडता ऑपरेटिंग सिस्टम के SIP (सिस्टम इंटीग्रिटी प्रोटेक्शन) के लिए महत्वपूर्ण है, जो कर्नेल एक्सटेंशन लोड होने को नियंत्रित करता है। दूषित होने के बाद, कर्नेल एक्सक्लूज़न प्रबंधित करने की SIP की क्षमता प्रभावित हो जाती है।<sup>[[6]](#references)</sup>

इस भेद्यता का फायदा उठाने के लिए कमांड हैं:

```bash
ln -s /System/Library/Extensions/AppleKextExcludeList.kext/Contents/Info.plist /dev/diskX
fsck_cs /dev/diskX 1>&-
touch /Library/Extensions/
reboot
```

इस भेद्यता के दोहन के गंभीर परिणाम हैं। `Info.plist` फ़ाइल, जो सामान्यतः कर्नेल एक्सटेंशन की अनुमतियाँ प्रबंधित करने के लिए ज़िम्मेदार होती है, अप्रभावी हो जाती है। इसमें कुछ एक्सटेंशन, जैसे `AppleHWAccess.kext`, को ब्लैकलिस्ट न कर पाना शामिल है। नतीजतन, SIP का नियंत्रण तंत्र निष्क्रिय होने पर यह एक्सटेंशन लोड किया जा सकता है, जिससे सिस्टम की RAM तक अनधिकृत पढ़ने और लिखने की पहुँच मिल जाती है।<sup>[[6]](#references)</sup>

#### <span class="translation-source-anchor" id="mount-over-sip-protected-folders"></span>[SIP-सुरक्षित फ़ोल्डरों पर माउंट करना](https://www.slideshare.net/i0n1c/syscan360-stefan-esser-os-x-el-capitan-sinking-the-ship)

सुरक्षा को दरकिनार करने के लिए **SIP-सुरक्षित फ़ोल्डरों पर एक नया फ़ाइल सिस्टम माउंट करना संभव था**।<sup>[[1]](#references)</sup>

```bash
mkdir evil
# Add contento to the folder
hdiutil create -srcfolder evil evil.dmg
hdiutil attach -mountpoint /System/Library/Snadbox/ evil.dmg
```

#### <span class="translation-source-anchor" id="upgrader-bypass-2016"></span>[अपग्रेडर को बायपास करना (2016)](https://objective-see.org/blog/blog_0x14.html)

OS को अपग्रेड करने के लिए सिस्टम को `Install macOS Sierra.app` के भीतर एम्बेडेड इंस्टॉलर डिस्क इमेज से बूट करने के लिए सेट किया जाता है, और इसके लिए `bless` उपयोगिता का इस्तेमाल होता है। इस्तेमाल की गई कमांड इस प्रकार है:<sup>[[7]](#references)</sup>

```bash
/usr/sbin/bless -setBoot -folder /Volumes/Macintosh HD/macOS Install Data -bootefi /Volumes/Macintosh HD/macOS Install Data/boot.efi -options config="\macOS Install Data\com.apple.Boot" -label macOS Installer
```

यदि कोई हमलावर बूट करने से पहले अपग्रेड इमेज (`InstallESD.dmg`) में बदलाव कर दे, तो इस प्रक्रिया की सुरक्षा से समझौता किया जा सकता है। इस रणनीति में डायनेमिक लोडर (dyld) को उसके दुर्भावनापूर्ण संस्करण (`libBaseIA.dylib`) से बदलना शामिल है। इस प्रतिस्थापन के कारण इंस्टॉलर शुरू होने पर हमलावर का कोड निष्पादित होता है।<sup>[[7]](#references)</sup>

हमलावर का कोड अपग्रेड प्रक्रिया के दौरान नियंत्रण हासिल कर लेता है और इंस्टॉलर पर सिस्टम के भरोसे का दुरुपयोग करता है। हमला मेथड स्विज़लिंग के ज़रिए `InstallESD.dmg` इमेज में बदलाव करके आगे बढ़ता है, विशेष रूप से `extractBootBits` मेथड को निशाना बनाते हुए। इससे डिस्क इमेज के उपयोग से पहले दुर्भावनापूर्ण कोड डालना संभव हो जाता है।<sup>[[7]](#references)</sup>

इसके अलावा, `InstallESD.dmg` के भीतर एक `BaseSystem.dmg` होता है, जो अपग्रेड कोड के रूट फ़ाइल सिस्टम के रूप में काम करता है। इसमें एक डायनेमिक लाइब्रेरी डालने से दुर्भावनापूर्ण कोड ऐसी प्रक्रिया के भीतर काम कर सकता है जो OS-स्तर की फ़ाइलों में बदलाव करने में सक्षम है, जिससे सिस्टम के जोखिम में पड़ने की आशंका काफ़ी बढ़ जाती है।<sup>[[7]](#references)</sup>

#### [systemmigrationd (2023)](https://www.youtube.com/watch?v=zxZesAN-TEk)

[**DEF CON 31**](https://www.youtube.com/watch?v=zxZesAN-TEk) की इस वार्ता में दिखाया गया है कि **`systemmigrationd`** (जो SIP को बायपास कर सकता है) एक **bash** और एक **perl** स्क्रिप्ट चलाता है, जिनका **`BASH_ENV`** और **`PERL5OPT`** एनवायरनमेंट वेरिएबल के ज़रिए दुरुपयोग किया जा सकता है।<sup>[[8]](#references)</sup>

#### CVE-2023-42860 <a href="#cve-a-detailed-look" id="cve-a-detailed-look"></a>

जैसा कि [**इस ब्लॉग पोस्ट में बताया गया है**](https://blog.kandji.io/apple-mitigates-vulnerabilities-installer-scripts), `InstallAssistant.pkg` पैकेज की `postinstall` स्क्रिप्ट यह चला रही थी:<sup>[[9]](#references)</sup>

```bash
/usr/bin/chflags -h norestricted "${SHARED_SUPPORT_PATH}/SharedSupport.dmg"
```

और `${SHARED_SUPPORT_PATH}/SharedSupport.dmg` में एक सिमलिंक बनाना संभव था, जिससे उपयोगकर्ता **किसी भी फ़ाइल पर लगे प्रतिबंध हटा सकता था और SIP सुरक्षा को बायपास कर सकता था**।<sup>[[9]](#references)</sup>

### **com.apple.rootless.install**

> [!CAUTION]
> एंटाइटलमेंट **`com.apple.rootless.install`** SIP को बायपास करने की अनुमति देता है

एंटाइटलमेंट `com.apple.rootless.install` को macOS पर सिस्टम इंटीग्रिटी प्रोटेक्शन (SIP) को बायपास करने में सक्षम माना जाता है। इसका विशेष रूप से [**CVE-2022-26712**](https://jhftss.github.io/CVE-2022-26712-The-POC-For-SIP-Bypass-Is-Even-Tweetable/) के संदर्भ में उल्लेख किया गया था।<sup>[[10]](#references)</sup>

इस विशेष मामले में, `/System/Library/PrivateFrameworks/ShoveService.framework/Versions/A/XPCServices/SystemShoveService.xpc` पर स्थित सिस्टम XPC सेवा के पास यह एंटाइटलमेंट है। इससे संबंधित प्रक्रिया SIP की पाबंदियों को दरकिनार कर सकती है। इसके अलावा, इस सेवा में एक ऐसा मेथड भी है जो किसी भी सुरक्षा उपाय को लागू किए बिना फ़ाइलों को स्थानांतरित करने की अनुमति देता है।<sup>[[10]](#references)</sup>

## <span class="translation-source-anchor" id="sealed-system-snapshots"></span>सील किए गए सिस्टम स्नैपशॉट

सील किए गए सिस्टम स्नैपशॉट, Apple द्वारा **macOS Big Sur (macOS 11)** में उसके **सिस्टम इंटीग्रिटी प्रोटेक्शन (SIP)** तंत्र के हिस्से के रूप में शुरू की गई सुविधा है, जो सुरक्षा और सिस्टम स्थिरता की एक अतिरिक्त परत प्रदान करती है। ये मूलतः सिस्टम वॉल्यूम के केवल-पढ़ने योग्य संस्करण होते हैं।

इसका अधिक विस्तृत विवरण:

1. **अपरिवर्तनीय सिस्टम**: सील किए गए सिस्टम स्नैपशॉट macOS सिस्टम वॉल्यूम को "अपरिवर्तनीय" बना देते हैं, यानी इसमें बदलाव नहीं किया जा सकता। इससे सिस्टम में ऐसे अनधिकृत या आकस्मिक बदलाव रुकते हैं जो सुरक्षा या सिस्टम स्थिरता को नुकसान पहुँचा सकते हैं।
2. **सिस्टम सॉफ़्टवेयर अपडेट**: macOS अपडेट या अपग्रेड इंस्टॉल करने पर macOS एक नया सिस्टम स्नैपशॉट बनाता है। इसके बाद macOS स्टार्टअप वॉल्यूम इस नए स्नैपशॉट पर स्विच करने के लिए **APFS (Apple File System)** का उपयोग करता है। अपडेट लागू करने की पूरी प्रक्रिया अधिक सुरक्षित और विश्वसनीय हो जाती है, क्योंकि अपडेट के दौरान कुछ गड़बड़ होने पर सिस्टम हमेशा पिछले स्नैपशॉट पर लौट सकता है।
3. **डेटा पृथक्करण**: macOS Catalina में शुरू की गई डेटा और सिस्टम वॉल्यूम को अलग रखने की अवधारणा के साथ, सील्ड सिस्टम स्नैपशॉट सुविधा सुनिश्चित करती है कि आपका सारा डेटा और सेटिंग एक अलग "**डेटा**" वॉल्यूम पर संग्रहित हों। यह पृथक्करण आपके डेटा को सिस्टम से स्वतंत्र रखता है, जिससे सिस्टम अपडेट की प्रक्रिया सरल होती है और सिस्टम की सुरक्षा बढ़ती है।

ध्यान रखें कि इन स्नैपशॉट का प्रबंधन macOS अपने-आप करता है और APFS की स्पेस शेयरिंग क्षमताओं के कारण ये आपकी डिस्क पर अतिरिक्त जगह नहीं लेते। यह भी ध्यान रखना ज़रूरी है कि ये स्नैपशॉट **Time Machine स्नैपशॉट** से अलग हैं, जो पूरे सिस्टम के ऐसे बैकअप हैं जिन्हें उपयोगकर्ता एक्सेस कर सकते हैं।

### <span class="translation-source-anchor" id="check-snapshots"></span>स्नैपशॉट जाँचें

**`diskutil apfs list`** कमांड **APFS वॉल्यूम के विवरण** और उनका लेआउट सूचीबद्ध करती है:

<pre><code>+-- Container disk3 966B902E-EDBA-4775-B743-CF97A0556A13
|   ====================================================
|   APFS Container Reference:     disk3
|   Size (Capacity Ceiling):      494384795648 B (494.4 GB)
|   Capacity In Use By Volumes:   219214536704 B (219.2 GB) (44.3% used)
|   Capacity Not Allocated:       275170258944 B (275.2 GB) (55.7% free)
|   |
|   +-< Physical Store disk0s2 86D4B7EC-6FA5-4042-93A7-D3766A222EBE
|   |   -----------------------------------------------------------
|   |   APFS Physical Store Disk:   disk0s2
|   |   Size:                       494384795648 B (494.4 GB)
|   |
|   +-> Volume disk3s1 7A27E734-880F-4D91-A703-FB55861D49B7
|   |   ---------------------------------------------------
<strong>|   |   APFS Volume Disk (Role):   disk3s1 (System)
</strong>|   |   Name:                      Macintosh HD (Case-insensitive)
<strong>|   |   Mount Point:               /System/Volumes/Update/mnt1
</strong>|   |   Capacity Consumed:         12819210240 B (12.8 GB)
|   |   Sealed:                    Broken
|   |   FileVault:                 Yes (Unlocked)
|   |   Encrypted:                 No
|   |   |
|   |   Snapshot:                  FAA23E0C-791C-43FF-B0E7-0E1C0810AC61
|   |   Snapshot Disk:             disk3s1s1
<strong>|   |   Snapshot Mount Point:      /
</strong><strong>|   |   Snapshot Sealed:           Yes
</strong>[...]
+-> Volume disk3s5 281959B7-07A1-4940-BDDF-6419360F3327
    |   ---------------------------------------------------
    |   APFS Volume Disk (Role):   disk3s5 (Data)
    |   Name:                      Macintosh HD - Data (Case-insensitive)
<strong>    |   Mount Point:               /System/Volumes/Data
</strong><strong>    |   Capacity Consumed:         412071784448 B (412.1 GB)
</strong>    |   Sealed:                    No
    |   FileVault:                 Yes (Unlocked)
</code></pre>

पिछले आउटपुट में देखा जा सकता है कि **उपयोगकर्ता द्वारा एक्सेस किए जा सकने वाले स्थान** `/System/Volumes/Data` के अंतर्गत माउंट किए गए हैं।

इसके अलावा, **macOS सिस्टम वॉल्यूम स्नैपशॉट** `/` पर माउंट किया गया है और यह **सील किया हुआ** है (OS द्वारा क्रिप्टोग्राफ़िक रूप से हस्ताक्षरित)। इसलिए, यदि SIP को बायपास करके इसमें बदलाव किया जाता है, तो **OS फिर बूट नहीं होगा**।

इसे चलाकर यह **सत्यापित करना भी संभव है कि सील सक्षम है** :

```bash
csrutil authenticated-root status
Authenticated Root status: enabled
```

इसके अलावा, स्नैपशॉट डिस्क को **केवल-पढ़ने के लिए** भी माउंट किया गया है:

```bash
mount
/dev/disk3s1s1 on / (apfs, sealed, local, read-only, journaled)
```

## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [SyScan360 - Stefan Esser - OS X El Capitan में S\H/IP का पतन](https://www.slideshare.net/i0n1c/syscan360-stefan-esser-os-x-el-capitan-sinking-the-ship)
- [2] [CVE-2019-8561 - Objective-See ब्लॉग](https://objective-see.org/blog/blog_0x42.html)
- [3] [CVE-2020–9854: "Unauthd" (तीन) लॉजिक बग्स ftw! - Objective-See ब्लॉग](https://objective-see.org/blog/blog_0x4D.html)
- [4] [Microsoft को macOS की नई भेद्यता Shrootless मिली, जो System Integrity Protection को बायपास कर सकती है](https://www.microsoft.com/en-us/security/blog/2021/10/28/microsoft-finds-new-macos-vulnerability-shrootless-that-could-bypass-system-integrity-protection/)
- [5] [तकनीकी विश्लेषण: CVE-2022-22583 - Perception Point](https://perception-point.io/blog/technical-analysis-cve-2022-22583/)
- [6] [Apple की निष्फल रूटलेस सुरक्षा को एक ट्वीट में समा जाने वाले कोड ने तोड़ा - The Register](https://www.theregister.com/2016/03/30/apple_os_x_rootless/)
- [7] [\[0day\] Apple के System Integrity Protection को बायपास करना - Objective-See ब्लॉग](https://objective-see.org/blog/blog_0x14.html)
- [8] [DEF CON 31 - माइग्रेन होना - MacOS पर अनोखा SIP बायपास - या, Pearse, Bohra](https://www.youtube.com/watch?v=zxZesAN-TEk)
- [9] [Apple ने इंस्टॉलर स्क्रिप्ट की भेद्यताओं को कम किया - Kandji ब्लॉग](https://blog.kandji.io/apple-mitigates-vulnerabilities-installer-scripts)
- [10] [CVE-2022-26712: SIP-बायपास का POC ट्वीट में भी समा सकता है](https://jhftss.github.io/CVE-2022-26712-The-POC-For-SIP-Bypass-Is-Even-Tweetable/)

{{#include ../../../banners/hacktricks-training.md}}
