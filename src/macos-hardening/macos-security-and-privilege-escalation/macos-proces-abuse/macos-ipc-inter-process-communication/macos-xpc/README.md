# macOS XPC

{{#include ../../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>मूल जानकारी

XPC macOS और iOS पर **प्रक्रियाओं के बीच संचार** के लिए एक फ़्रेमवर्क है। यह **प्रक्रियाओं के बीच सुरक्षित, अतुल्यकालिक कॉल** करने के तंत्र प्रदान करता है। XPC **विशेषाधिकार-पृथक अनुप्रयोगों** का समर्थन करता है, जिनमें प्रत्येक **घटक** **केवल आवश्यक अनुमतियों** के साथ चलता है, जिससे किसी प्रभावित प्रक्रिया से होने वाली संभावित क्षति सीमित हो जाती है।<sup>[[1]](#references)</sup>

XPC इंटर-प्रोसेस कम्युनिकेशन (IPC) के एक रूप का उपयोग करता है। यह समान सिस्टम पर चल रहे अलग-अलग प्रोग्रामों के बीच डेटा भेजने और प्राप्त करने के तरीकों का समूह है।

XPC के मुख्य लाभों में शामिल हैं:

1. **सुरक्षा**: काम को अलग-अलग प्रक्रियाओं में बाँटकर, प्रत्येक प्रक्रिया को केवल आवश्यक अनुमतियाँ दी जा सकती हैं। इसका अर्थ है कि यदि कोई प्रक्रिया प्रभावित भी हो जाए, तो भी उससे नुकसान पहुँचाने की क्षमता सीमित रहती है।
2. **स्थिरता**: XPC क्रैश को उस घटक तक सीमित रखने में मदद करता है जहाँ वे होते हैं। यदि कोई प्रक्रिया क्रैश हो जाए, तो सिस्टम के बाकी हिस्से को प्रभावित किए बिना उसे फिर से शुरू किया जा सकता है।
3. **प्रदर्शन**: XPC आसानी से समवर्ती कार्य करने की सुविधा देता है, क्योंकि अलग-अलग कार्यों को अलग-अलग प्रक्रियाओं में एक साथ चलाया जा सकता है।

इसका मुख्य **नुकसान** यह है कि **किसी अनुप्रयोग को कई प्रक्रियाओं में बाँटने** और उन्हें XPC के ज़रिए संवाद कराने से अतिरिक्त भार बढ़ता है। आधुनिक सिस्टम पर सुरक्षा और स्थिरता के लाभों की तुलना में यह अतिरिक्त भार आम तौर पर कम होता है।<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="application-specific-xpc-services"></span>अनुप्रयोग-विशिष्ट XPC सेवाएँ

किसी अनुप्रयोग के XPC घटक **उसी अनुप्रयोग के भीतर** होते हैं। उदाहरण के लिए, Safari में आप उन्हें **`/Applications/Safari.app/Contents/XPCServices`** में पा सकते हैं। उनका एक्सटेंशन **`.xpc`** होता है (जैसे **`com.apple.Safari.SandboxBroker.xpc`**) और वे **बंडल भी होते हैं**, जिनके भीतर मुख्य बाइनरी और एक `Info.plist` होती है। उदाहरण के लिए: `/Applications/Safari.app/Contents/XPCServices/com.apple.Safari.SandboxBroker.xpc/Contents/MacOS/com.apple.Safari.SandboxBroker` और `/Applications/Safari.app/Contents/XPCServices/com.apple.Safari.SandboxBroker.xpc/Contents/Info.plist`।<sup>[[2]](#references)</sup>

एक **XPC घटक के एंटाइटलमेंट और विशेषाधिकार** अन्य XPC घटकों या मुख्य अनुप्रयोग बाइनरी से अलग हो सकते हैं। एक अपवाद वह XPC सेवा है जिसमें **`JoinExistingSession`** को उसकी **Info.plist** फ़ाइल में `true` पर सेट किया गया हो। इस स्थिति में, XPC सेवा उसे कॉल करने वाले अनुप्रयोग के **समान सुरक्षा सत्र में शामिल हो जाती है**।<sup>[[4]](#references)</sup>

XPC सेवाएँ ज़रूरत पड़ने पर **launchd** द्वारा **शुरू** की जाती हैं और सिस्टम संसाधनों को खाली करने के लिए उनके कार्य **पूरे** होने पर उन्हें **बंद** किया जा सकता है। **अनुप्रयोग-विशिष्ट XPC घटकों का उपयोग केवल वही अनुप्रयोग कर सकता है जिसमें वे मौजूद हैं**, जिससे संभावित कमज़ोरियों के उजागर होने का जोखिम कम हो जाता है।<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="system-wide-xpc-services"></span>सिस्टम-व्यापी XPC सेवाएँ

अनुप्रयोग-विशिष्ट सेवाओं के विपरीत, सिस्टम-व्यापी XPC सेवाएँ केवल उस अनुप्रयोग तक सीमित नहीं होतीं जिसमें वे मौजूद हैं। launchd डोमेन और सेवा की अपनी प्राधिकरण जाँचों के आधार पर, कई उपयोगकर्ताओं के क्लाइंट उन तक पहुँच सकते हैं। इन launchd-प्रबंधित Mach सेवाओं को **plist** फ़ाइलों में परिभाषित करना आवश्यक है, जो **`/System/Library/LaunchDaemons`**, **`/Library/LaunchDaemons`**, **`/System/Library/LaunchAgents`** जैसी निर्देशिकाओं में स्थित हों, या **`/Library/LaunchAgents`** में।<sup>[[2]](#references)[[3]](#references)</sup>

इन plist फ़ाइलों में **`MachServices`** कुंजी होती है, जिसमें सेवा का नाम होता है, और **`Program`** कुंजी होती है, जिसमें बाइनरी का पथ होता है:

```xml
cat /Library/LaunchDaemons/com.jamf.management.daemon.plist

<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Program</key>
	<string>/Library/Application Support/JAMF/Jamf.app/Contents/MacOS/JamfDaemon.app/Contents/MacOS/JamfDaemon</string>
	<key>AbandonProcessGroup</key>
	<true/>
	<key>KeepAlive</key>
	<true/>
	<key>Label</key>
	<string>com.jamf.management.daemon</string>
	<key>MachServices</key>
	<dict>
		<key>com.jamf.management.daemon.aad</key>
		<true/>
		<key>com.jamf.management.daemon.agent</key>
		<true/>
		<key>com.jamf.management.daemon.binary</key>
		<true/>
		<key>com.jamf.management.daemon.selfservice</key>
		<true/>
		<key>com.jamf.management.daemon.service</key>
		<true/>
	</dict>
	<key>RunAtLoad</key>
	<true/>
</dict>
</plist>
```

**`LaunchDaemons`** में सेवाएँ आम तौर पर root के रूप में चलती हैं। इसलिए, यदि कोई अप्राधिकृत प्रक्रिया इन सेवाओं में से किसी एक द्वारा उजागर की गई असुरक्षित विधि तक पहुँच सकती है, तो वह विशेषाधिकार बढ़ाने में सक्षम हो सकती है।

## <span class="translation-source-anchor" id="xpc-objects"></span>XPC ऑब्जेक्ट्स

- **`xpc_object_t`**

XPC अनुरोध और उत्तर पेलोड आम तौर पर डिक्शनरी ऑब्जेक्ट होते हैं, जो सीरियलाइज़ेशन और डीसीरियलाइज़ेशन को सरल बनाते हैं। `libxpc.dylib` में प्राप्त डेटा का अपेक्षित प्रकार सत्यापित करने के लिए आवश्यक डेटा प्रकार भी घोषित किए गए हैं। C API में प्रत्येक ऑब्जेक्ट एक `xpc_object_t` होता है (और उसका प्रकार `xpc_get_type(object)` का उपयोग करके जाँचा जा सकता है)।<sup>[[2]](#references)</sup>\
इसके अलावा, ऑब्जेक्ट का स्ट्रिंग निरूपण पाने के लिए `xpc_copy_description(object)` फ़ंक्शन का उपयोग किया जा सकता है, जो डीबगिंग के लिए उपयोगी हो सकता है।\
इन ऑब्जेक्ट्स में कॉल करने के लिए कुछ मेथड भी होते हैं, जैसे `xpc_<object>_copy`, `xpc_<object>_equal`, `xpc_<object>_hash`, `xpc_<object>_serialize`, `xpc_<object>_deserialize`...

`xpc_object_t` ऑब्जेक्ट `xpc_<objectType>_create` फ़ंक्शन को कॉल करके बनाए जाते हैं, जो आंतरिक रूप से `_xpc_base_create(Class, Size)` को कॉल करता है और ऑब्जेक्ट की क्लास (इनमें से कोई एक `XPC_TYPE_*`) तथा आकार बताता है। मेटाडेटा के लिए अतिरिक्त 40 बाइट जोड़े जाते हैं, इसलिए ऑब्जेक्ट डेटा 40 बाइट के ऑफ़सेट पर शुरू होता है।\
इसलिए, `xpc_<objectType>_t` एक तरह से `xpc_object_t` का सबक्लास है, जो `os_object_t*` का सबक्लास होगा।

> [!WARNING]
> ध्यान दें कि कुंजी का प्रकार और वास्तविक मान पाने या सेट करने के लिए `xpc_dictionary_[get/set]_<objectType>` का उपयोग डेवलपर को ही करना चाहिए।

- **`xpc_pipe`**

**`xpc_pipe`** एक FIFO पाइप है जिसका उपयोग प्रक्रियाएँ संचार करने के लिए कर सकती हैं (इस संचार में Mach संदेशों का उपयोग होता है)।\
`xpc_pipe_create()` को कॉल करके XPC सर्वर बनाना संभव है, या किसी विशिष्ट Mach पोर्ट का उपयोग करके बनाने के लिए `xpc_pipe_create_from_port()` को कॉल किया जा सकता है। फिर, संदेश प्राप्त करने के लिए `xpc_pipe_receive` और `xpc_pipe_try_receive` को कॉल किया जा सकता है।

ध्यान दें कि **`xpc_pipe`** ऑब्जेक्ट एक **`xpc_object_t`** है, जिसकी स्ट्रक्चर में उपयोग किए गए दो Mach पोर्ट और नाम (यदि कोई हो) की जानकारी होती है। उदाहरण के लिए, डेमन `secinitd` अपनी plist `/System/Library/LaunchDaemons/com.apple.secinitd.plist` में `com.apple.secinitd` नाम वाली पाइप को कॉन्फ़िगर करता है।

**`xpc_pipe`** का एक उदाहरण **`launchd`** द्वारा बनाई गई **बूटस्ट्रैप पाइप** है, जिससे Mach पोर्ट साझा करना संभव होता है।

- **`NSXPC*`**

ये उच्च-स्तरीय Objective-C ऑब्जेक्ट हैं, जो XPC कनेक्शनों का अमूर्तन करते हैं।\
इसके अलावा, पिछले ऑब्जेक्ट्स की तुलना में DTrace से इन ऑब्जेक्ट्स को डीबग करना आसान है।

- **`GCD Queues`**

XPC संदेश भेजने के लिए GCD का उपयोग करता है। इसके अलावा, यह कुछ डिस्पैच क्यू भी बनाता है, जैसे `xpc.transactionq`, `xpc.io`, `xpc-events.add-listenerq`, `xpc.service-instance`...

## <span class="translation-source-anchor" id="xpc-services"></span>XPC सेवाएँ

ये **`.xpc`** एक्सटेंशन वाले बंडल हैं, जो अन्य प्रोजेक्ट्स के **`XPCServices`** फ़ोल्डर के भीतर स्थित होते हैं; और उनके `Info.plist` में `CFBundlePackageType` को **`XPC!`** पर सेट किया जाता है।\
इस फ़ाइल में अन्य कॉन्फ़िगरेशन कुंजियाँ भी हैं, जैसे `ServiceType`, जिसका मान Application, User या System हो सकता है; `_SandboxProfile`, जो सैंडबॉक्स परिभाषित कर सकती है; और `_AllowedClients`, जो सेवा से संपर्क करने के लिए आवश्यक एंटाइटलमेंट या पहचान बता सकती है। ये और अन्य विकल्प सेवा लॉन्च होने पर उसे कॉन्फ़िगर करते हैं।<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="starting-a-service"></span>सेवा शुरू करना

ऐप `xpc_connection_create_mach_service` का उपयोग करके XPC सेवा से **कनेक्ट** करने का प्रयास करता है; फिर launchd डेमन का पता लगाता है और **`xpcproxy`** शुरू करता है। **`xpcproxy`** कॉन्फ़िगर किए गए प्रतिबंध लागू करता है और दिए गए फ़ाइल डिस्क्रिप्टर तथा Mach पोर्ट के साथ सेवा शुरू करता है।<sup>[[3]](#references)</sup>

XPC सेवा की खोज तेज़ करने के लिए कैश का उपयोग किया जाता है।

`xpcproxy` की कार्रवाइयों का पता लगाया जा सकता है:

```bash
supraudit S -C -o /tmp/output /dev/auditpipe
```

XPC लाइब्रेरी `kdebug` का उपयोग करके `xpc_ktrace_pid0` और `xpc_ktrace_pid1` को कॉल करके कार्रवाइयाँ लॉग करती है। इसके द्वारा उपयोग किए जाने वाले कोड अनडॉक्यूमेंटेड हैं, इसलिए उन्हें `/usr/share/misc/trace.codes` में जोड़ना पड़ता है। इनका प्रीफ़िक्स `0x29` है; उदाहरण के लिए, `0x29000004` का अर्थ `XPC_serializer_pack` है।\
`xpcproxy` यूटिलिटी `0x22` प्रीफ़िक्स का उपयोग करती है, उदाहरण के लिए: `0x2200001c: xpcproxy:will_do_preexec`।

## <span class="translation-source-anchor" id="auditing-application-type-xpc-helpers"></span>Application-प्रकार के XPC हेल्पर का ऑडिट करना

फ़्रेमवर्क द्वारा दिए गए हेल्पर का ऑडिट शुरू करने के लिए `XPCService.ServiceType` का `Application` मान उपयोगी है: बंडलों की सूची बनाएँ, चल रही सेवाओं को चुनें और हेल्पर के पहचानकर्ता तथा एंटाइटलमेंट की जाँच करें। `/System/Library/Frameworks` और `/System/Library/PrivateFrameworks`—दोनों में खोजें; macOS के अलग-अलग रिलीज़ में सटीक सूची बदलती रहती है।<sup>[[7]](#references)</sup>

```bash
find /System/Library/Frameworks /System/Library/PrivateFrameworks \
  -type d -name '*.xpc' -print0 2>/dev/null |
while IFS= read -r -d '' bundle; do
    plist="$bundle/Contents/Info.plist"
    [ "$(plutil -extract XPCService.ServiceType raw -o - "$plist" 2>/dev/null)" = Application ] || continue

    exe=$(plutil -extract CFBundleExecutable raw -o - "$plist" 2>/dev/null) || continue
    bin="$bundle/Contents/MacOS/$exe"
    ps -axo comm= | awk -v b="$bin" '{sub(/^[[:space:]]+/, ""); if ($0==b) found=1} END {exit !found}' || continue

    printf '\n%s\n  id: %s\n' "$bundle" \
      "$(plutil -extract CFBundleIdentifier raw -o - "$plist" 2>/dev/null)"
    codesign -d --entitlements :- "$bundle" 2>&1
done
```

### <span class="translation-source-anchor" id="triage-the-listener-and-recover-a-minimal-protocol"></span>लिसनर की जाँच करें और न्यूनतम प्रोटोकॉल निकालें

हेल्पर में `-[<delegate> listener:shouldAcceptNewConnection:]` खोजें। यदि कोड का कोई पथ `exportedInterface` और `exportedObject` सेट करता है, कनेक्शन फिर से शुरू करता है और पीयर के ऑडिट टोकन, कोड आवश्यकता या एंटाइटलमेंट की जाँच किए बिना `YES`/`1` लौटाता है, तो RPC इंटरफ़ेस ऐसे किसी भी क्लाइंट के लिए खुल जाता है जो सेवा का पता लगा सकता है। इससे केवल **पहुँच-योग्यता** साबित होती है: प्रभाव के लिए अब भी ऐसा एक्सपोर्ट किया गया मेथड होना ज़रूरी है जो पर्याप्त प्रति-क्लाइंट/प्रति-मेथड प्राधिकरण के बिना विशेषाधिकार प्राप्त कार्रवाई करे या हमलावर-नियंत्रित इनपुट को असुरक्षित ढंग से प्रोसेस करे।<sup>[[7]](#references)</sup>

परीक्षण के लिए केवल आवश्यक selectors निकालें। Objective-C selector मेटाडेटा आर्ग्युमेंट की संख्या बताता है; डिकम्पाइलर में आर्ग्युमेंट का उपयोग आम तौर पर उनके प्रकार स्पष्ट करता है (उदाहरण के लिए, `-[EKEvent setStartDate:]` और `setEndDate:` को दिए गए मान `NSDate *` होते हैं), जबकि मेथड के अंत में अप्रत्यक्ष invocation से reply-block के पैरामीटर पता चलते हैं। `NSXPCInterface` के लिए आंशिक स्थानीय प्रोटोकॉल पर्याप्त है; पूरे निजी प्रोटोकॉल को फिर से बनाना आवश्यक नहीं है।<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="connect-with-the-reconstructed-interface"></span>पुनर्निर्मित इंटरफ़ेस से कनेक्ट करें

Application XPC सेवा के लिए, आवश्यक निजी क्लास परिभाषित करने वाला कोई भी फ़्रेमवर्क लोड करें, `initWithServiceName:` से कनेक्शन बनाएँ, पुनर्निर्मित रिमोट इंटरफ़ेस असाइन करें, त्रुटि/रुकावट/अमान्यकरण हैंडलर इंस्टॉल करें और उसके बाद ही उसे फिर से शुरू करें। असिंक्रोनस जवाबों के लिए रन लूप चालू रखें। सैंडबॉक्स सीमा का परीक्षण करते समय क्लाइंट को सैंडबॉक्स किए गए ऐप के भीतर फिर से चलाएँ—स्टैंडअलोन क्लाइंट का सफल होना सैंडबॉक्स से बाहर निकलने का प्रमाण नहीं है।<sup>[[7]](#references)</sup>

<details>
<summary>न्यूनतम Objective-C क्लाइंट</summary>

```objectivec
@protocol RecoveredProtocol
- (void)createEventIntentWithStartDate:(NSDate *)start
                               endDate:(NSDate *)end
                             withReply:(void (^)(id object, id error))reply;
@end

[[NSBundle bundleWithPath:@"/System/Library/PrivateFrameworks/AppPredictionFoundation.framework"] load];
NSXPCConnection *c = [[NSXPCConnection alloc]
    initWithServiceName:@"com.apple.proactive.AppPredictionIntentsHelperService"];
c.remoteObjectInterface = [NSXPCInterface interfaceWithProtocol:@protocol(RecoveredProtocol)];
c.interruptionHandler = ^{ NSLog(@"interrupted"); };
c.invalidationHandler = ^{ NSLog(@"invalidated"); };
[c resume];
id proxy = [c remoteObjectProxyWithErrorHandler:^(NSError *e) { NSLog(@"%@", e); }];
[proxy createEventIntentWithStartDate:[NSDate date]
                              endDate:[NSDate dateWithTimeIntervalSinceNow:3600]
                            withReply:^(id obj, id err) { NSLog(@"%@ %@", obj, err); }];
[[NSRunLoop currentRunLoop] run];
```

`clang -fblocks -framework Foundation -o xpc_client xpc_client.m` से संकलित करें।<sup>[[7]](#references)</sup>

</details>

### <span class="translation-source-anchor" id="use-secure-coding-failures-as-type-oracles"></span>टाइप ऑरेकल के रूप में सुरक्षित-कोडिंग विफलताओं का उपयोग करें

`NSCocoaErrorDomain` की त्रुटि, जैसे कोड `4101`, उपयोगी सीरियलाइज़ेशन अपवाद को छिपा सकती है। सेवा के नाम के लिए macOS यूनिफ़ाइड लॉग/Console खोजें: अपवाद अनपेक्षित क्लास और उस selector argument के लिए अनुमत क्लास—दोनों की पहचान करता है। जवाब के लिए, **क्लाइंट-साइड** इंटरफ़ेस allowlist को `setClasses:forSelector:argumentIndex:ofReply:` के साथ विस्तृत करें; `ofReply:YES` होने पर, इंडेक्स `0` का अर्थ जवाब ब्लॉक का पहला पैरामीटर है, न कि मेथड का पहला पैरामीटर।<sup>[[7]](#references)</sup>

इंटरफ़ेस को कनेक्शन को असाइन करने और `[c resume]` कॉल करने से पहले कॉन्फ़िगर करें:<sup>[[7]](#references)</sup>

```objectivec
NSXPCInterface *iface = [NSXPCInterface interfaceWithProtocol:@protocol(RecoveredProtocol)];
NSMutableSet *classes = [NSMutableSet setWithArray:@[
    NSDate.class, NSString.class, NSNumber.class,
    NSDictionary.class, NSArray.class, NSData.class
]];
Class intentClass = NSClassFromString(@"INIntent");
if (intentClass) [classes addObject:intentClass];
[iface setClasses:classes
      forSelector:@selector(createEventIntentWithStartDate:endDate:withReply:)
    argumentIndex:0
          ofReply:YES];
c.remoteObjectInterface = iface;
```

इसका उलटा मामला भी उपयोगी है: यदि सर्वर किसी Foundation इनपुट को अस्वीकार करता है और लॉग में एक ही अनुमत निजी क्लास दर्ज करता है, तो लॉग अपेक्षित वायर टाइप और उसके फ़्रेमवर्क का पता देता है। उस फ़्रेमवर्क को लोड करें, सामान्य `id` टाइप को और स्पष्ट करने के लिए क्लास के मेथड/प्रॉपर्टी देखें, और निजी ऑब्जेक्ट को गतिशील रूप से बनाएँ। `NSInvocation` के आर्ग्युमेंट इंडेक्स `2` से शुरू होते हैं, क्योंकि इंडेक्स `0` और `1` छिपे हुए `self` और `_cmd` आर्ग्युमेंट हैं।<sup>[[7]](#references)</sup>

<details>
<summary>NSInvocation के साथ निजी आर्ग्युमेंट बनाएँ</summary>

```objectivec
Class cls = NSClassFromString(@"LNStaticDeferredLocalizedString");
id allocated = [cls alloc];
SEL initializer = NSSelectorFromString(@"initWithKey:table:bundleURL:");
NSMethodSignature *signature = [allocated methodSignatureForSelector:initializer];
NSInvocation *invocation = [NSInvocation invocationWithMethodSignature:signature];
[invocation setTarget:allocated];
[invocation setSelector:initializer];

NSString *key = @"KEY";
NSString *table = @"Localizable";
NSURL *bundleURL = NSBundle.mainBundle.bundleURL;
[invocation setArgument:&key atIndex:2];
[invocation setArgument:&table atIndex:3];
[invocation setArgument:&bundleURL atIndex:4];
[invocation invoke];

__unsafe_unretained id privateObject = nil;
[invocation getReturnValue:&privateObject];
```

</details>

launchd के साथ पंजीकृत, सिस्टम-व्यापी Mach सेवाओं के लिए संबंधित वर्कफ़्लो देखने हेतु:

{{#ref}}
../../macos-xpc-mach-services-abuse.md
{{#endref}}

## <span class="translation-source-anchor" id="xpc-event-messages"></span>XPC इवेंट संदेश

ऐप्लिकेशन अलग-अलग इवेंट **संदेशों** की **सदस्यता** ले सकते हैं, जिससे ऐसी घटनाएँ होने पर उन्हें **माँग पर शुरू** किया जा सकता है। इन सेवाओं का **सेटअप** l**aunchd plist फ़ाइलों** में किया जाता है, जो **पिछली फ़ाइलों वाली समान डायरेक्टरी में** स्थित होती हैं और इनमें एक अतिरिक्त **`LaunchEvent`** कुंजी होती है।

### <span class="translation-source-anchor" id="xpc-connecting-process-check"></span>XPC कनेक्टिंग प्रोसेस की जाँच

जब कोई प्रोसेस XPC कनेक्शन के ज़रिए किसी मेथड को कॉल करने की कोशिश करती है, तो **XPC सेवा को जाँचना चाहिए कि क्या उस प्रोसेस को कनेक्ट करने की अनुमति है**। सत्यापन के कुछ सामान्य तरीके और उनकी कमियाँ यहाँ दी गई हैं:


{{#ref}}
macos-xpc-connecting-process-check/
{{#endref}}

## <span class="translation-source-anchor" id="xpc-authorization"></span>XPC प्राधिकरण

Apple ऐप्स को **प्राधिकरण अधिकार और कॉलर उन्हें कैसे प्राप्त करें, यह कॉन्फ़िगर करने** की भी अनुमति देता है, ताकि आवश्यक अधिकारों वाली प्रोसेस को XPC सेवा द्वारा उपलब्ध कराई गई **मेथड कॉल करने की अनुमति** मिल सके:


{{#ref}}
macos-xpc-authorization.md
{{#endref}}

## <span class="translation-source-anchor" id="xpc-sniffer"></span>XPC स्निफ़र

XPC संदेशों को स्निफ़ करने के लिए, आप **xpcspy** का उपयोग कर सकते हैं, जो **Frida** का इस्तेमाल करता है।<sup>[[5]](#references)</sup>

```bash
# Install
pip3 install xpcspy
pip3 install xpcspy --no-deps # To not make xpcspy install Frida 15 and downgrade your Frida installation

# Start sniffing
xpcspy -U -r -W <bundle-id>
## Using filters (i: for input, o: for output)
xpcspy -U <prog-name> -t 'i:com.apple.*' -t 'o:com.apple.*' -r
```

एक अन्य संभावित टूल **XPoCe2** है।<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="xpc-communication-c-code-example"></span>XPC कम्युनिकेशन का C कोड उदाहरण

{{#tabs}}
{{#tab name="xpc_server.c"}}

```c
// gcc xpc_server.c -o xpc_server

#include <xpc/xpc.h>

static void handle_event(xpc_object_t event) {
    if (xpc_get_type(event) == XPC_TYPE_DICTIONARY) {
        // Print received message
        const char* received_message = xpc_dictionary_get_string(event, "message");
        printf("Received message: %s\n", received_message);

        // Create a response dictionary
        xpc_object_t response = xpc_dictionary_create(NULL, NULL, 0);
        xpc_dictionary_set_string(response, "received", "received");

        // Send response
        xpc_connection_t remote = xpc_dictionary_get_remote_connection(event);
        xpc_connection_send_message(remote, response);

        // Clean up
        xpc_release(response);
    }
}

static void handle_connection(xpc_connection_t connection) {
    xpc_connection_set_event_handler(connection, ^(xpc_object_t event) {
        handle_event(event);
    });
    xpc_connection_resume(connection);
}

int main(int argc, const char *argv[]) {
    xpc_connection_t service = xpc_connection_create_mach_service("xyz.hacktricks.service",
                                                                   dispatch_get_main_queue(),
                                                                   XPC_CONNECTION_MACH_SERVICE_LISTENER);
    if (!service) {
        fprintf(stderr, "Failed to create service.\n");
        exit(EXIT_FAILURE);
    }

    xpc_connection_set_event_handler(service, ^(xpc_object_t event) {
        xpc_type_t type = xpc_get_type(event);
        if (type == XPC_TYPE_CONNECTION) {
            handle_connection(event);
        }
    });

    xpc_connection_resume(service);
    dispatch_main();

    return 0;
}
```

{{#endtab}}

{{#tab name="xpc_client.c"}}

```c
// gcc xpc_client.c -o xpc_client

#include <xpc/xpc.h>

int main(int argc, const char *argv[]) {
    xpc_connection_t connection = xpc_connection_create_mach_service("xyz.hacktricks.service", NULL, XPC_CONNECTION_MACH_SERVICE_PRIVILEGED);

    xpc_connection_set_event_handler(connection, ^(xpc_object_t event) {
        if (xpc_get_type(event) == XPC_TYPE_DICTIONARY) {
            // Print received message
            const char* received_message = xpc_dictionary_get_string(event, "received");
            printf("Received message: %s\n", received_message);
        }
    });

    xpc_connection_resume(connection);

    xpc_object_t message = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_string(message, "message", "Hello, Server!");

    xpc_connection_send_message(connection, message);

    dispatch_main();

    return 0;
}
```

{{#endtab}}

{{#tab name="xyz.hacktricks.service.plist"}}

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd"> <plist version="1.0">
<dict>
<key>Label</key>
<string>xyz.hacktricks.service</string>
<key>MachServices</key>
    <dict>
        <key>xyz.hacktricks.service</key>
        <true/>
    </dict>
<key>Program</key>
    <string>/tmp/xpc_server</string>
    <key>ProgramArguments</key>
    <array>
        <string>/tmp/xpc_server</string>
    </array>
</dict>
</plist>
```

{{#endtab}}
{{#endtabs}}

```bash
# Compile the server & client
gcc xpc_server.c -o xpc_server
gcc xpc_client.c -o xpc_client

# Save the server in its configured location
cp xpc_server /tmp

# Load daemon
sudo cp xyz.hacktricks.service.plist /Library/LaunchDaemons
sudo launchctl load /Library/LaunchDaemons/xyz.hacktricks.service.plist

# Call client
./xpc_client

# Clean
sudo launchctl unload /Library/LaunchDaemons/xyz.hacktricks.service.plist
sudo rm /Library/LaunchDaemons/xyz.hacktricks.service.plist /tmp/xpc_server
```

## <span class="translation-source-anchor" id="xpc-communication-objective-c-code-example"></span>XPC कम्युनिकेशन का Objective-C कोड उदाहरण

{{#tabs}}
{{#tab name="oc_xpc_server.m"}}

```objectivec
// gcc -framework Foundation oc_xpc_server.m -o oc_xpc_server
#include <Foundation/Foundation.h>

@protocol MyXPCProtocol
- (void)sayHello:(NSString *)some_string withReply:(void (^)(NSString *))reply;
@end

@interface MyXPCObject : NSObject <MyXPCProtocol>
@end


@implementation MyXPCObject
- (void)sayHello:(NSString *)some_string withReply:(void (^)(NSString *))reply {
    NSLog(@"Received message: %@", some_string);
    NSString *response = @"Received";
    reply(response);
}
@end

@interface MyDelegate : NSObject <NSXPCListenerDelegate>
@end


@implementation MyDelegate

- (BOOL)listener:(NSXPCListener *)listener shouldAcceptNewConnection:(NSXPCConnection *)newConnection {
    newConnection.exportedInterface = [NSXPCInterface interfaceWithProtocol:@protocol(MyXPCProtocol)];

    MyXPCObject *my_object = [MyXPCObject new];

    newConnection.exportedObject = my_object;

    [newConnection resume];
    return YES;
}
@end

int main(void) {

    NSXPCListener *listener = [[NSXPCListener alloc] initWithMachServiceName:@"xyz.hacktricks.svcoc"];

    id <NSXPCListenerDelegate> delegate = [MyDelegate new];
    listener.delegate = delegate;
    [listener resume];

    sleep(10); // Fake something is done and then it ends
}
```

{{#endtab}}

{{#tab name="oc_xpc_client.m"}}

```objectivec
// gcc -framework Foundation oc_xpc_client.m -o oc_xpc_client
#include <Foundation/Foundation.h>

@protocol MyXPCProtocol
- (void)sayHello:(NSString *)some_string withReply:(void (^)(NSString *))reply;
@end

int main(void) {
    NSXPCConnection *connection = [[NSXPCConnection alloc] initWithMachServiceName:@"xyz.hacktricks.svcoc" options:NSXPCConnectionPrivileged];
    connection.remoteObjectInterface = [NSXPCInterface interfaceWithProtocol:@protocol(MyXPCProtocol)];
    [connection resume];

    [[connection remoteObjectProxy] sayHello:@"Hello, Server!" withReply:^(NSString *response) {
        NSLog(@"Received response: %@", response);
    }];

    [[NSRunLoop currentRunLoop] run];

    return 0;
}
```

{{#endtab}}

{{#tab name="xyz.hacktricks.svcoc.plist"}}

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd"> <plist version="1.0">
<dict>
<key>Label</key>
<string>xyz.hacktricks.svcoc</string>
<key>MachServices</key>
    <dict>
        <key>xyz.hacktricks.svcoc</key>
        <true/>
    </dict>
<key>Program</key>
    <string>/tmp/oc_xpc_server</string>
    <key>ProgramArguments</key>
    <array>
        <string>/tmp/oc_xpc_server</string>
    </array>
</dict>
</plist>
```

{{#endtab}}
{{#endtabs}}

```bash
# Compile the server & client
gcc -framework Foundation oc_xpc_server.m -o oc_xpc_server
gcc -framework Foundation oc_xpc_client.m -o oc_xpc_client

# Save server on it's location
cp oc_xpc_server /tmp

# Load daemon
sudo cp xyz.hacktricks.svcoc.plist /Library/LaunchDaemons
sudo launchctl load /Library/LaunchDaemons/xyz.hacktricks.svcoc.plist

# Call client
./oc_xpc_client

# Clean
sudo launchctl unload /Library/LaunchDaemons/xyz.hacktricks.svcoc.plist
sudo rm /Library/LaunchDaemons/xyz.hacktricks.svcoc.plist /tmp/oc_xpc_server
```

## <span class="translation-source-anchor" id="client-inside-a-dylib"></span>Dylib के अंदर क्लाइंट

```objectivec
// gcc -dynamiclib -framework Foundation oc_xpc_client.m -o oc_xpc_client.dylib
// gcc injection example:
// DYLD_INSERT_LIBRARIES=oc_xpc_client.dylib /path/to/vuln/bin

#import <Foundation/Foundation.h>

@protocol MyXPCProtocol
- (void)sayHello:(NSString *)some_string withReply:(void (^)(NSString *))reply;
@end

__attribute__((constructor))
static void customConstructor(int argc, const char **argv)
{
        NSString*  _serviceName = @"xyz.hacktricks.svcoc";

        NSXPCConnection* _agentConnection = [[NSXPCConnection alloc] initWithMachServiceName:_serviceName options:4096];

        [_agentConnection setRemoteObjectInterface:[NSXPCInterface interfaceWithProtocol:@protocol(MyXPCProtocol)]];

        [_agentConnection resume];

        [[_agentConnection remoteObjectProxyWithErrorHandler:^(NSError* error) {
            (void)error;
            NSLog(@"Connection Failure");
        }] sayHello:@"Hello, Server!" withReply:^(NSString *response) {
            NSLog(@"Received response: %@", response);
    }    ];
        NSLog(@"Done!");

    return;
}
```

## <span class="translation-source-anchor" id="remote-xpc"></span>रिमोट XPC

`RemoteXPC.framework` (`libxpc` से) द्वारा प्रदान की जाने वाली कार्यक्षमता विभिन्न होस्ट के बीच XPC संचार की अनुमति देती है।\
रिमोट XPC का समर्थन करने वाली सेवाओं की plist में `UsesRemoteXPC` कुंजी होती है, जैसा कि `/System/Library/LaunchDaemons/com.apple.SubmitDiagInfo.plist` के मामले में है। हालाँकि सेवा `launchd` के साथ पंजीकृत है, लेकिन यह कार्यक्षमता `UserEventAgent` और इसके `com.apple.remoted.plugin` तथा `com.apple.remoteservicediscovery.events.plugin` प्लगइन्स प्रदान करते हैं।

इसके अलावा, `RemoteServiceDiscovery.framework`, `com.apple.remoted.plugin` से जानकारी प्राप्त करता है और `get_device`, `get_unique_device` तथा `connect` जैसे फ़ंक्शन उपलब्ध कराता है।

`connect` द्वारा सेवा का सॉकेट फ़ाइल डिस्क्रिप्टर लौटाए जाने के बाद, `remote_xpc_connection_*` क्लास का उपयोग करना संभव है।

`/usr/libexec/remotectl` CLI का उपयोग करके ऐसे कमांड चलाकर रिमोट सेवाओं की जानकारी प्राप्त की जा सकती है:

```bash
/usr/libexec/remotectl list # Get bridge devices
/usr/libexec/remotectl show ...# Get device properties and services
/usr/libexec/remotectl dumpstate # Like dump without indicating a service
/usr/libexec/remotectl [netcat|relay] ... # Expose a service in a port
...
```

bridgeOS और होस्ट के बीच संचार एक समर्पित IPv6 इंटरफ़ेस के ज़रिए होता है। `MultiverseSupport.framework` ऐसे सॉकेट स्थापित करता है जिनके फ़ाइल डिस्क्रिप्टर संचार के लिए उपयोग किए जाते हैं।\
इन संचारों को `netstat`, `nettop` या ओपन-सोर्स विकल्प `netbottom` का उपयोग करके देखा जा सकता है।

## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [Apple डेवलपर — XPC](https://developer.apple.com/documentation/xpc)
- [2] [Apple डेवलपर आर्काइव — XPC सेवाएँ बनाना](https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/CreatingXPCServices.html)
- [3] [Apple डेवलपर — `xpc_connection_create_mach_service`](https://developer.apple.com/documentation/xpc/xpc_connection_create_mach_service(_:_:_:))
- [4] [Apple डेवलपर — `JoinExistingSession`](https://developer.apple.com/documentation/bundleresources/information_property_list/xpcservice/joinexistingsession)
- [5] [hot3eed/xpcspy](https://github.com/hot3eed/xpcspy)
- [6] [NewOSXBook — XPoCe2](https://newosxbook.com/tools/XPoCe2.html)
- [7] [Reverse Society - macOS XPC हेल्पर्स पर हमला: प्रोटोकॉल रिवर्स इंजीनियरिंग](https://blog.reversesociety.co/blog/2025/how-to-attack-macos-application-xpc-helpers)

{{#include ../../../../../banners/hacktricks-training.md}}
