# <span class="translation-source-anchor" id="macos-dangerous-entitlements--tcc-perms"></span>macOS के खतरनाक एंटाइटलमेंट और TCC अनुमतियाँ

{{#include ../../../banners/hacktricks-training.md}}

एंटाइटलमेंट उन क्षमताओं और सुरक्षा अपवादों की घोषणा करते हैं जिन्हें ऑपरेटिंग सिस्टम हस्ताक्षरित कोड को प्रदान करता है। नीचे दी गई प्रविष्टियाँ उन पर केंद्रित हैं जो आक्रामक समीक्षा के दौरान विशेष रूप से उपयोगी हैं।<sup>[[13]](#references)</sup>

> [!WARNING]
> **`com.apple.*` केवल Apple का नेमस्पेस नहीं है।** macOS पर, सार्वजनिक App Sandbox और Hardened Runtime एंटाइटलमेंट—जिनमें `com.apple.security.get-task-allow` भी शामिल है—का दावा प्रोविज़निंग प्रोफ़ाइल के बिना किया जा सकता है। प्रतिबंधित एंटाइटलमेंट के लिए प्रोफ़ाइल की एंटाइटलमेंट अनुमति-सूची से प्राधिकरण आवश्यक है। एंटरप्राइज़ साइनिंग अपने-आप मनमाने प्रतिबंधित एंटाइटलमेंट को अधिकृत नहीं करती। हस्ताक्षर में दावा किए गए एंटाइटलमेंट और प्रोविज़निंग द्वारा अधिकृत एंटाइटलमेंट के बीच अंतर करें।<sup>[[15]](#references)</sup>

प्रोफ़ाइल की जाँच के लिए, [AMFI प्रोविज़निंग प्रोफ़ाइल](macos-amfi-applemobilefileintegrity.md#provisioning-profiles) देखें।

## <span class="translation-source-anchor" id="high"></span>उच्च

### `com.apple.rootless.install.heritable`

एंटाइटलमेंट **`com.apple.rootless.install.heritable`** किसी प्रक्रिया को **SIP को दरकिनार करने** की अनुमति देता है। अधिक जानकारी के लिए [यहाँ देखें](macos-sip.md#com.apple.rootless.install.heritable)।

### **`com.apple.rootless.install`**

एंटाइटलमेंट **`com.apple.rootless.install`** किसी प्रक्रिया को **SIP को दरकिनार करने** की अनुमति देता है। अधिक जानकारी के लिए [यहाँ देखें](macos-sip.md#com.apple.rootless.install)।

### <span class="translation-source-anchor" id="comapplesystem-task-ports-previously-called-task_for_pid-allow"></span>**`com.apple.system-task-ports` (जिसे पहले `task_for_pid-allow` कहा जाता था)**

यह एंटाइटलमेंट किसी प्रक्रिया को कर्नेल को छोड़कर किसी भी प्रक्रिया का **टास्क पोर्ट प्राप्त करने** की अनुमति देता है। अधिक जानकारी के लिए [**यहाँ देखें**](../macos-proces-abuse/macos-ipc-inter-process-communication/index.html)।

### `com.apple.security.get-task-allow`

यह **लक्ष्य-पक्ष की डिबगिंग ऑप्ट-इन** है। यह अधिकृत डिबगर को प्रक्रिया का टास्क पोर्ट प्राप्त करने देता है, भले ही Hardened Runtime अन्यथा अटैच होने से रोकता हो। सफल अटैचमेंट से लक्ष्य के सुरक्षा संदर्भ में मेमोरी तक पहुँच और कोड इंजेक्शन संभव होते हैं। कॉलर का प्राधिकरण और सैंडबॉक्स प्रतिबंध अब भी मायने रखते हैं; यह एंटाइटलमेंट हर प्रक्रिया को बिना शर्त अनुमति नहीं देता।<sup>[[16]](#references)</sup>

[डिबग किए जा सकने वाली प्रक्रिया की खोज और टास्क-पोर्ट इंजेक्शन](macos-code-signing-weaknesses-and-sandbox-escapes.md#debuggable-processes-get-task-allow) तथा [Mach IPC](../macos-proces-abuse/macos-ipc-inter-process-communication/) देखें।

### `com.apple.security.cs.debugger`

यह **डिबगर-पक्ष का एंटाइटलमेंट** है, हर प्रक्रिया को डिबग करने की अनुमति नहीं। यह `task_for_pid()` को उन योग्य लक्ष्यों के लिए अनुमति देता है, जैसे बिना हस्ताक्षर वाला कोड और `get-task-allow` वाले तृतीय-पक्ष ऐप। Apple गैर-root डिबगर के लिए Developer Tools प्राधिकरण संकेत और 10 घंटे के प्राधिकरण सत्र का दस्तावेज़ देता है।<sup>[[3]](#references)</sup>

अनुसंधान में बिना Hardened Runtime वाले लक्ष्यों से अटैचमेंट और परीक्षण किए गए कॉन्फ़िगरेशन में `get-task-allow` वाले लक्ष्यों से बिना संकेत के अटैचमेंट भी प्रदर्शित किया गया है। **`get-task-allow` का न होना SIP सुरक्षा का संकेत नहीं है**: विफलता का निदान करते समय Hardened Runtime, SIP और डिबगर प्राधिकरण के बीच अंतर करें।<sup>[[16]](#references)</sup>

### `com.apple.security.cs.disable-library-validation`

यह एंटाइटलमेंट किसी एप्लिकेशन को **मुख्य एक्ज़ीक्यूटेबल की तरह Apple या उसी Team ID से हस्ताक्षरित होने की आवश्यकता के बिना फ़्रेमवर्क, प्लग-इन या लाइब्रेरी लोड करने** की अनुमति देता है, इसलिए हमलावर मनमाने ढंग से लाइब्रेरी लोड करके उसमें कोड इंजेक्ट कर सकता है। अधिक जानकारी के लिए [**यहाँ देखें**](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_disable-library-validation)।<sup>[[4]](#references)</sup>

### `com.apple.private.security.clear-library-validation`

यह एंटाइटलमेंट **`com.apple.security.cs.disable-library-validation`** से बहुत मिलता-जुलता है, लेकिन लाइब्रेरी सत्यापन को **सीधे अक्षम** करने के **बजाय** , यह प्रक्रिया को रनटाइम पर इसे अक्षम करने के लिए **`csops` सिस्टम कॉल करने** की अनुमति देता है।

एंटाइटलमेंट का नाम XNU में उसे उपयोग करने वाले `csops` ऑपरेशन के पास हार्डकोड किया गया है:<sup>[[1]](#references)</sup>

```c
/* bsd/sys/codesign.h */
#define CLEAR_LV_ENTITLEMENT "com.apple.private.security.clear-library-validation"
...
#define CS_OPS_CLEAR_LV     15  /* clear the library validation flag */
```

`CS_OPS_CLEAR_LV` (`bsd/kern/kern_proc.c`) के लिए कर्नेल हैंडलर ठीक-ठीक दिखाता है कि यह क्षमता कितनी सीमित है:<sup>[[2]](#references)</sup>

```c
case CS_OPS_CLEAR_LV: {
#if !defined(XNU_TARGET_OS_OSX)
        // We only support dropping library validation on macOS
        error = ENOTSUP;
#else
        if (forself == 1 && IOTaskHasEntitlement(proc_task(pt), CLEAR_LV_ENTITLEMENT)) {
                proc_lock(pt);
                if (!(proc_getcsflags(pt) & CS_INSTALLER) && (pt->p_subsystem_root_path == NULL)) {
                        proc_csflags_clear(pt, CS_REQUIRE_LV | CS_FORCED_LV);
                        error = 0;
```

इसलिए, यह ऑपरेशन:

- **केवल macOS पर** काम करता है (अन्य सभी प्लेटफ़ॉर्म पर `ENOTSUP`)।
- केवल **अपने ऊपर** काम करता है (`forself == 1`) — इससे आप किसी दूसरी प्रक्रिया का लाइब्रेरी सत्यापन नहीं हटा सकते।
- इसके लिए ज़रूरी है कि प्रक्रिया के पास वास्तव में **एंटाइटलमेंट हो**; और यदि प्रक्रिया पर `CS_INSTALLER` फ़्लैग लगा हो या वह सबसिस्टम के रूट पाथ के अंतर्गत चल रही हो, तो यह मना कर देता है।
- यह प्रक्रिया के कोड-साइनिंग फ़्लैग से **`CS_REQUIRE_LV | CS_FORCED_LV`** हटाता है।

XNU की टिप्पणी इसके इच्छित उपयोग को समझाती है, और यह भी बताती है कि हमलावर की नज़र से यह दिलचस्प क्यों है:

> इस विकल्प का उपयोग चल रही प्रक्रिया से लाइब्रेरी सत्यापन हटाने के लिए किया जाता है। इसका उपयोग प्लग-इन आर्किटेक्चर में तब होता है, जब किसी प्रोग्राम को अविश्वसनीय लाइब्रेरी लोड करनी होती है। [...] प्रक्रिया द्वारा अविश्वसनीय लाइब्रेरी लोड कर लेने के बाद, आगे लाइब्रेरी सत्यापन पर निर्भर रहना प्रभावी नहीं होगा।

दूसरे शब्दों में, **इस एंटाइटलमेंट वाली कोई भी बाइनरी dylib-injection का लक्ष्य है**: `CS_REQUIRE_LV` हटने के बाद इसके अंदर कोड चलाएँ (या इसे अपना प्लग-इन लोड करने के लिए राज़ी करें), और आपको वे सभी काम करने का अधिकार मिल जाएगा जिनकी अनुमति होस्ट प्रक्रिया को है।

### `com.apple.security.cs.allow-dyld-environment-variables`

यह Hardened Runtime अपवाद `dyld` को `DYLD_*` पर्यावरण वेरिएबल पढ़ने देता है। यह **लाइब्रेरी सत्यापन को अक्षम नहीं करता**: अपेक्षित हस्ताक्षर पहचान के बिना लाइब्रेरी इंजेक्ट करने के लिए लाइब्रेरी सत्यापन को अक्षम करना भी आवश्यक है। इसे अकेले मनमानी लाइब्रेरी इंजेक्शन के साधन के रूप में नहीं, बल्कि `com.apple.security.cs.disable-library-validation` के साथ मिलाकर देखें।<sup>[[5]](#references)</sup>

[संयुक्त एंटाइटलमेंट इंजेक्शन वर्कफ़्लो](macos-code-signing-weaknesses-and-sandbox-escapes.md#no-library-validation--dyld-environment) और [DYLD इंजेक्शन प्रतिबंध](../macos-proces-abuse/macos-library-injection/#dyld_insert_libraries) देखें।

### <span class="translation-source-anchor" id="comappleprivatetccmanager-or-comapplerootlessstoragetcc"></span>`com.apple.private.tcc.manager` या `com.apple.rootless.storage`।`TCC`

[**इस ब्लॉग के अनुसार**](https://objective-see.org/blog/blog_0x4C.html) **और** [**इस ब्लॉग के अनुसार**](https://wojciechregula.blog/post/play-the-music-and-bypass-tcc-aka-cve-2020-29621/), ये एंटाइटलमेंट किसी प्रक्रिया को **संशोधित** करने देते हैं **TCC** डेटाबेस को।<sup>[[6]](#references)[[7]](#references)</sup>

### <span class="translation-source-anchor" id="authorization-rights-systeminstallapple-software-and-systeminstallapple-softwarestandard-user"></span>Authorization अधिकार **`system.install.apple-software`** और **`system.install.apple-software.standard-user`**

ये Authorization Services अधिकार Apple द्वारा उपलब्ध कराए गए सॉफ़्टवेयर की स्थापना को नियंत्रित करते हैं। इन्हें प्राप्त करने का एंटाइटलमेंट रखने वाली प्रक्रिया सामान्य प्राधिकरण प्रक्रिया को दरकिनार कर सकती है, जो **विशेषाधिकार बढ़ाने** में मददगार हो सकता है।<sup>[[14]](#references)</sup>

### `com.apple.private.security.kext-management`

**कर्नेल से कर्नेल एक्सटेंशन लोड करवाने** के लिए आवश्यक एंटाइटलमेंट।

### **`com.apple.private.icloud-account-access`**

एंटाइटलमेंट **`com.apple.private.icloud-account-access`** **`com.apple.iCloudHelper`** XPC सेवा के साथ संचार करना संभव बनाता है, जो **iCloud टोकन उपलब्ध कराती है**।

**iMovie** और **Garageband** के पास यह एंटाइटलमेंट था।

उस एंटाइटलमेंट से **iCloud टोकन प्राप्त करने** के एक्सप्लॉइट के बारे में अधिक **जानकारी** के लिए यह वार्ता देखें: [**#OBTS v5.0: "आपके Mac पर जो होता है, क्या वह Apple के iCloud पर ही रहता है?!" - Wojciech Regula**](https://www.youtube.com/watch?v=_6e2LhmxVc0)<sup>[[8]](#references)</sup>

### `com.apple.private.tcc.manager.check-by-audit-token`

TODO: मुझे नहीं पता कि इससे क्या किया जा सकता है

### `com.apple.private.apfs.revert-to-snapshot`

TODO: [**इस रिपोर्ट**](https://jhftss.github.io/The-Nightmare-of-Apple-OTA-Update/) में बताया गया है कि रीबूट के बाद SSV-संरक्षित सामग्री को अपडेट करने के लिए इस एंटाइटलमेंट का उपयोग किया जा सकता है। अगर आपको पता है कि यह कैसे किया जाता है, तो कृपया PR भेजें!<sup>[[9]](#references)</sup>

### `com.apple.private.apfs.create-sealed-snapshot`

TODO: [**इसी रिपोर्ट**](https://jhftss.github.io/The-Nightmare-of-Apple-OTA-Update/) में बताया गया है कि रीबूट के बाद SSV-संरक्षित सामग्री को अपडेट करने के लिए सीलबंद स्नैपशॉट बनाया जा सकता है। अगर आपको पता है कि यह कैसे किया जाता है, तो कृपया PR भेजें!<sup>[[9]](#references)</sup>

### `keychain-access-groups`

यह एंटाइटलमेंट सूची उन **कीचेन** समूहों की जानकारी देती है जिन तक ऐप की पहुँच है:

```xml
<key>keychain-access-groups</key>
<array>
        <string>ichat</string>
        <string>apple</string>
        <string>appleaccount</string>
        <string>InternetAccounts</string>
        <string>IMCore</string>
</array>
```

### **`kTCCServiceSystemPolicyAllFiles`**

**पूर्ण डिस्क पहुँच** की अनुमति देता है, जो TCC की सबसे उच्च स्तर की अनुमतियों में से एक है।

### **`kTCCServiceAppleEvents`**

ऐप को उन अन्य ऐप्लिकेशन को इवेंट भेजने देता है जिनका आमतौर पर **कामों को स्वचालित करने** के लिए उपयोग किया जाता है। दूसरे ऐप्स को नियंत्रित करके, यह उन्हें दी गई अनुमतियों का दुरुपयोग कर सकता है।

जैसे, उनसे उपयोगकर्ता का पासवर्ड पूछवाना:

```bash
osascript -e 'tell app "App Store" to activate' -e 'tell app "App Store" to activate' -e 'tell app "App Store" to display dialog "App Store requires your password to continue." & return & return default answer "" with icon 1 with hidden answer with title "App Store Alert"'
```

या उनसे **मनमाने कार्य** करवाना।

### **`kTCCServiceEndpointSecurityClient`**

अन्य अनुमतियों के साथ-साथ, यह **उपयोगकर्ता के TCC डेटाबेस में लिखने** की अनुमति देता है।

### **`kTCCServiceSystemPolicySysAdminFiles`**

यह किसी उपयोगकर्ता की **बदलने** की अनुमति देता है **`NFSHomeDirectory`** विशेषता, जिससे उसके होम फ़ोल्डर का पथ बदल जाता है और इसलिए **TCC को दरकिनार** करना संभव हो जाता है।

### **`kTCCServiceSystemPolicyAppBundles`**

ऐप बंडल (app.app के अंदर) की फ़ाइलों को संशोधित करने की अनुमति देता है, जो **डिफ़ॉल्ट रूप से निषिद्ध है**।

<figure><img src="../../../images/image (31).png" alt=""><figcaption></figcaption></figure>

यह जाँचना संभव है कि किसके पास यह पहुँच है: _सिस्टम सेटिंग्ज़_ > _गोपनीयता और सुरक्षा_ > _ऐप प्रबंधन।_

### `kTCCServiceAccessibility`

यह प्रक्रिया **macOS की पहुँच-सुविधाओं का दुरुपयोग** कर सकेगी, यानी उदाहरण के लिए यह कीस्ट्रोक दबा सकेगी। इसलिए यह Finder जैसे किसी ऐप को नियंत्रित करने की अनुमति माँग सकती है और इस अनुमति वाले डायलॉग को स्वीकृत कर सकती है।

## <span class="translation-source-anchor" id="trustcachecdhash-related-entitlements"></span>Trustcache/CDhash से संबंधित एंटाइटलमेंट

कुछ एंटाइटलमेंट ऐसे हैं जिनका उपयोग Trustcache/CDhash सुरक्षा को दरकिनार करने के लिए किया जा सकता है। ये सुरक्षा Apple बाइनरी के पुराने संस्करणों को चलने से रोकती हैं।

## <span class="translation-source-anchor" id="medium"></span>मध्यम

### `com.apple.security.cs.allow-jit`

यह एंटाइटलमेंट किसी प्रक्रिया को **ऐसी मेमोरी बनाने की अनुमति देता है जिसे लिखा और निष्पादित किया जा सकता है** , इसके लिए सिस्टम फ़ंक्शन `mmap()` को `MAP_JIT` फ़्लैग दिया जाता है। अधिक जानकारी के लिए [**यह देखें**](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-jit)।<sup>[[10]](#references)</sup>

### `com.apple.security.cs.allow-unsigned-executable-memory`

यह एंटाइटलमेंट **C कोड को अधिलेखित या पैच करने**, लंबे समय से अप्रचलित **`NSCreateObjectFileImageFromMemory`** का उपयोग करने (जो मूलतः असुरक्षित है), या **DVDPlayback** फ़्रेमवर्क का उपयोग करने की अनुमति देता है। अधिक जानकारी के लिए [**यह देखें**](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-unsigned-executable-memory)।<sup>[[11]](#references)</sup>

> [!CAUTION]
> इस एंटाइटलमेंट को शामिल करने से आपका ऐप, मेमोरी-सुरक्षित न होने वाली प्रोग्रामिंग भाषाओं के सामान्य जोखिमों के प्रति खुला हो जाता है। ध्यान से विचार करें कि क्या आपके ऐप को इस अपवाद की आवश्यकता है।

### `com.apple.security.cs.disable-executable-page-protection`

यह एंटाइटलमेंट निष्पादन योग्य मेमोरी के कोड-साइनिंग सुरक्षा उपायों को निष्क्रिय करता है, जिससे ऐप की निष्पादन योग्य फ़ाइलों को डिस्क पर **सामान्य रूप से जबरन बंद किए बिना** बदला जा सकता है। इसमें `allow-unsigned-executable-memory` भी शामिल है, लेकिन यह **लाइब्रेरी सत्यापन को निष्क्रिय नहीं करता**। निष्पादन योग्य कोड में बदलाव और किसी बाहरी dylib को लोड करने की जाँच अलग-अलग करें।<sup>[[12]](#references)</sup>

> [!CAUTION]
> निष्पादन योग्य मेमोरी सुरक्षा अक्षम करने वाला एंटाइटलमेंट एक अत्यंत व्यापक एंटाइटलमेंट है, जो आपके ऐप से एक मूलभूत सुरक्षा हटाकर हमलावर के लिए बिना पकड़े आपके ऐप का निष्पादन योग्य कोड फिर से लिखना संभव बनाता है। यदि संभव हो, तो अधिक सीमित एंटाइटलमेंट चुनें।

### `com.apple.security.cs.allow-relative-library-loads`

TODO

### `com.apple.private.nullfs_allow`

यह एंटाइटलमेंट nullfs फ़ाइल सिस्टम माउंट करने की अनुमति देता है (जो डिफ़ॉल्ट रूप से प्रतिबंधित है)। टूल: [**mount_nullfs**](https://github.com/JamaicanMoose/mount_nullfs/tree/master)।

### `kTCCServiceAll`

इस ब्लॉग पोस्ट के अनुसार, यह TCC अनुमति आमतौर पर इस रूप में मिलती है:

```
[Key] com.apple.private.tcc.allow-prompting
	[Value]
		[Array]
			[String] kTCCServiceAll
```

प्रक्रिया को **सभी TCC अनुमतियों के लिए अनुरोध करने** की अनुमति देता है।

### **`kTCCServicePostEvent`**

`CGEventPost()` के ज़रिए सिस्टम-व्यापी **कृत्रिम कीबोर्ड और माउस इवेंट डालने** की अनुमति देता है। इस अनुमति वाली प्रक्रिया किसी भी ऐप में कीस्ट्रोक, माउस क्लिक और स्क्रॉल इवेंट का अनुकरण कर सकती है—यानी डेस्कटॉप का **दूरस्थ नियंत्रण** संभव बनाती है।

यह `kTCCServiceAccessibility` या `kTCCServiceListenEvent` के साथ मिलकर विशेष रूप से खतरनाक है, क्योंकि इससे इनपुट पढ़ना और डालना, दोनों संभव होते हैं।

```objc
// Inject a keystroke (Enter key)
CGEventRef keyDown = CGEventCreateKeyboardEvent(NULL, kVK_Return, true);
CGEventPost(kCGSessionEventTap, keyDown);
```

### **`kTCCServiceListenEvent`**

सिस्टम-व्यापी **सभी कीबोर्ड और माउस इवेंट को बीच में पकड़ने** (इनपुट मॉनिटरिंग/कीलॉगिंग) की अनुमति देता है। कोई प्रक्रिया `CGEventTap` पंजीकृत करके किसी भी ऐप में टाइप किए गए हर कीस्ट्रोक को पकड़ सकती है, जिसमें पासवर्ड, क्रेडिट कार्ड नंबर और निजी संदेश शामिल हैं।

विस्तृत शोषण तकनीकों के लिए देखें:

{{#ref}}
macos-input-monitoring-screen-capture-accessibility.md
{{#endref}}

### **`kTCCServiceScreenCapture`**

**डिस्प्ले बफ़र पढ़ने**—यानी किसी भी ऐप के स्क्रीनशॉट लेने और स्क्रीन वीडियो रिकॉर्ड करने—की अनुमति देता है, जिसमें सुरक्षित टेक्स्ट फ़ील्ड भी शामिल हैं। OCR के साथ मिलकर, यह स्क्रीन से पासवर्ड और संवेदनशील डेटा अपने-आप निकाल सकता है।

> [!WARNING]
> macOS Sonoma से शुरू करते हुए, स्क्रीन कैप्चर होने पर मेनू बार में एक स्थायी संकेतक दिखाई देता है। पुराने संस्करणों में, स्क्रीन रिकॉर्डिंग पूरी तरह से बिना किसी संकेत के हो सकती है।

### **`kTCCServiceCamera`**

बिल्ट-इन कैमरे या कनेक्ट किए गए USB कैमरों से **फ़ोटो और वीडियो कैप्चर करने** की अनुमति देता है। कैमरा अनुमति वाले बाइनरी में कोड इंजेक्शन करके बिना किसी संकेत के दृश्य निगरानी की जा सकती है।

### **`kTCCServiceMicrophone`**

सभी इनपुट डिवाइस से **ऑडियो रिकॉर्ड करने** की अनुमति देता है। माइक्रोफ़ोन की पहुँच वाले बैकग्राउंड डेमन बिना किसी दिखाई देने वाली ऐप विंडो के लगातार आसपास की आवाज़ की निगरानी कर सकते हैं।

### **`kTCCServiceLocation`**

Wi-Fi त्रिकोणीकरण या Bluetooth बीकन के ज़रिए डिवाइस की **भौतिक स्थिति** जानने की अनुमति देता है। लगातार निगरानी से घर/काम के पते, यात्रा के पैटर्न और रोज़मर्रा की दिनचर्या का पता चल सकता है।

### **`kTCCServiceAddressBook`** / **`kTCCServiceCalendar`** / **`kTCCServicePhotos`**

**Contacts** (नाम, ईमेल, फ़ोन — स्पीयर-फ़िशिंग के लिए उपयोगी), **Calendar** (मीटिंग का समय-सारणी, उपस्थित लोगों की सूची), और **Photos** (निजी तस्वीरें, स्क्रीनशॉट जिनमें क्रेडेंशियल हो सकते हैं, स्थान का मेटाडेटा) तक पहुँच।

TCC अनुमतियों के ज़रिए क्रेडेंशियल चोरी की पूरी शोषण तकनीकों के लिए, देखें:

{{#ref}}
macos-tcc/macos-tcc-credential-and-data-theft.md
{{#endref}}

## <span class="translation-source-anchor" id="sandbox--code-signing-entitlements"></span>सैंडबॉक्स और कोड-साइनिंग एंटाइटलमेंट

### `com.apple.security.temporary-exception.mach-lookup.global-name`

**सैंडबॉक्स के अस्थायी अपवाद** सिस्टम-व्यापी Mach/XPC सेवाओं से संचार की अनुमति देकर App Sandbox को कमज़ोर करते हैं, जिन्हें सैंडबॉक्स सामान्यतः रोकता है। यह **सैंडबॉक्स से बाहर निकलने का प्राथमिक तरीका** है — समझौता किए गए सैंडबॉक्स्ड ऐप mach-lookup अपवादों का उपयोग करके विशेषाधिकार-प्राप्त डेमन तक पहुँच सकते हैं और उनके XPC इंटरफ़ेस का दुरुपयोग कर सकते हैं।

```bash
# Find apps with mach-lookup exceptions
find /Applications -name "*.app" -exec sh -c '
  binary="$1/Contents/MacOS/$(defaults read "$1/Contents/Info.plist" CFBundleExecutable 2>/dev/null)"
  [ -f "$binary" ] && codesign -d --entitlements - "$binary" 2>&1 | grep -q "mach-lookup" && echo "$(basename "$1")"
' _ {} \; 2>/dev/null
```

विस्तृत शोषण-श्रृंखला के लिए: सैंडबॉक्स्ड ऐप → mach-lookup अपवाद → असुरक्षित डेमन → सैंडबॉक्स से बाहर निकलना, देखें:

{{#ref}}
macos-code-signing-weaknesses-and-sandbox-escapes.md
{{#endref}}

### `com.apple.developer.driverkit`

यह Apple-अनुमोदित एंटाइटलमेंट किसी एक्सटेंशन को **यूज़र-स्पेस ड्राइवर के रूप में चलने** की अनुमति देता है; यह कर्नेल या हार्डवेयर तक पहुँच की कोई व्यापक अनुमति नहीं है।<sup>[[17]](#references)</sup>

किसी खास हार्डवेयर तक पहुँच का निष्कर्ष निकालने से पहले अलग-अलग USB और PCI ट्रांसपोर्ट एंटाइटलमेंट और उनके डिवाइस-मिलान शब्दकोशों की जाँच करें।<sup>[[18]](#references)[[19]](#references)</sup>

हमले की सतह की समीक्षा के लिए **ड्राइवर** और उसके **क्लाइंट ऐप** में अंतर करें। `com.apple.developer.driverkit.userclient-access` उन ड्राइवरों की सूची देता है जिनसे कोई क्लाइंट जुड़ सकता है। `com.apple.developer.driverkit.allow-any-userclient-access` वाला ड्राइवर किसी भी ऐप को यूज़र क्लाइंट के रूप में जुड़ने की अनुमति देता है। केवल पहुँच संभव होना शोषण का प्रमाण नहीं है: ड्राइवर के यूज़र-क्लाइंट कार्यान्वयन में उपलब्ध सिलेक्टरों और स्केलर की संख्या, संरचना के आकार तथा कॉलबैक के सत्यापन की जाँच करें। `IOConnectCallMethod` किसी DriverKit यूज़र-स्पेस ड्राइवर तक पहुँच सकता है, इसलिए उसकी मौजूदगी से यह साबित नहीं होता कि कोई कॉल कर्नेल कोड को लक्षित करती है।<sup>[[20]](#references)</sup>

```bash
# Find DriverKit binaries
find / -name "*.dext" -type d 2>/dev/null
systemextensionsctl list
```

विस्तृत IOKit/DriverKit शोषण के लिए, देखें:

{{#ref}}
../mac-os-architecture/macos-iokit.md
{{#endref}}



## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [XNU — `bsd/sys/codesign.h` (`CS_OPS_*` ऑपरेशन और `CLEAR_LV_ENTITLEMENT`)](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/codesign.h)
- [2] [XNU — `bsd/kern/kern_proc.c` (`csops` / `CS_OPS_CLEAR_LV` हैंडलर)](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/kern_proc.c)
- [3] [Apple Developer — डीबगिंग टूल एंटाइटलमेंट (`com.apple.security.cs.debugger`)](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_debugger)
- [4] [Apple Developer — लाइब्रेरी वैलिडेशन अक्षम करने का एंटाइटलमेंट](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_disable-library-validation)
- [5] [Apple Developer — DYLD एनवायरनमेंट वैरिएबल की अनुमति देने का एंटाइटलमेंट](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables)
- [6] [Objective-See — CVE-2020-9934: TCC को बायपास करना](https://objective-see.org/blog/blog_0x4C.html)
- [7] [Wojciech Reguła — संगीत चलाएँ और TCC को बायपास करें, उर्फ़ CVE-2020-29621](https://wojciechregula.blog/post/play-the-music-and-bypass-tcc-aka-cve-2020-29621/)
- [8] [#OBTS v5.0: "आपके Mac पर जो होता है, क्या वह Apple के iCloud पर ही रहता है?!" - Wojciech Regula (YouTube)](https://www.youtube.com/watch?v=_6e2LhmxVc0)
- [9] [Apple के OTA अपडेट का दुःस्वप्न: हस्ताक्षर सत्यापन को बायपास करना और कर्नेल पर कब्ज़ा करना](https://jhftss.github.io/The-Nightmare-of-Apple-OTA-Update/)
- [10] [Apple Developer — JIT-कंपाइल किए गए कोड के निष्पादन की अनुमति देने का एंटाइटलमेंट (`com.apple.security.cs.allow-jit`)](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-jit)
- [11] [Apple Developer — अहस्ताक्षरित निष्पादन योग्य मेमोरी की अनुमति देने का एंटाइटलमेंट](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-unsigned-executable-memory)
- [12] [Apple Developer — निष्पादन योग्य मेमोरी सुरक्षा अक्षम करने का एंटाइटलमेंट](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_disable-executable-page-protection)
- [13] [Apple डेवलपर — एंटाइटलमेंट्स](https://developer.apple.com/documentation/bundleresources/entitlements)
- [14] [Apple डेवलपर संग्रह — प्राधिकरण सेवाएँ प्रोग्रामिंग गाइड](https://developer.apple.com/library/archive/documentation/Security/Conceptual/authorization_concepts/01introduction/introduction.html)
- [15] [Apple Developer — TN3125: कोड साइनिंग के अंदर: प्रोविज़निंग प्रोफ़ाइल](https://developer.apple.com/documentation/technotes/tn3125-inside-code-signing-provisioning-profiles)
- [16] [AFINE — get-task-allow को अनुमति दें या नहीं: macOS सुरक्षा विश्लेषण](https://afine.com/to-allow-or-not-to-get-task-allow-that-is-the-question)
- [17] [Apple Developer — DriverKit एंटाइटलमेंट](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.driverkit)
- [18] [Apple Developer — DriverKit USB ट्रांसपोर्ट एंटाइटलमेंट](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.driverkit.transport.usb)
- [19] [Apple Developer — DriverKit PCI ट्रांसपोर्ट एंटाइटलमेंट](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.driverkit.transport.pci)
- [20] [Apple Developer — DriverKit एक्सटेंशन और क्लाइंट ऐप के बीच संचार](https://developer.apple.com/documentation/driverkit/communicating-between-a-driverkit-extension-and-a-client-app)
{{#include ../../../banners/hacktricks-training.md}}
