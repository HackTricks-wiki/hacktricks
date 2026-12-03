# <span class="translation-source-anchor" id="macos-network-services--protocols"></span>macOS नेटवर्क सेवाएँ और प्रोटोकॉल

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="remote-access-services"></span>दूरस्थ पहुँच सेवाएँ

ये macOS सिस्टम तक दूरस्थ पहुँच के लिए सामान्य सेवाएँ हैं।<sup>[[11]](#references)</sup>\
आप इन सेवाओं को `System Settings` --> `Sharing`<sup>[[1]](#references)</sup> में सक्षम/अक्षम कर सकते हैं।

- **VNC**, जिसे “स्क्रीन शेयरिंग” के नाम से जाना जाता है (tcp:5900)
- **SSH**, जिसे “रिमोट लॉगिन” कहा जाता है (tcp:22)
- **Apple Remote Desktop** (ARD), या “रिमोट मैनेजमेंट” (tcp:3283, tcp:5900)
- **AppleEvent**, जिसे “रिमोट Apple इवेंट” के नाम से जाना जाता है (tcp:3031)

जाँचें कि इनमें से कोई सेवा इस कमांड से सक्षम है या नहीं:

```bash
rmMgmt=$(netstat -na | grep LISTEN | grep tcp46 | grep "*.3283" | wc -l);
scrShrng=$(netstat -na | grep LISTEN | egrep 'tcp4|tcp6' | grep "*.5900" | wc -l);
flShrng=$(netstat -na | grep LISTEN | egrep 'tcp4|tcp6' | egrep "\\*.88|\\*.445|\\*.548" | wc -l);
rLgn=$(netstat -na | grep LISTEN | egrep 'tcp4|tcp6' | grep "*.22" | wc -l);
rAE=$(netstat -na | grep LISTEN | egrep 'tcp4|tcp6' | grep "*.3031" | wc -l);
bmM=$(netstat -na | grep LISTEN | egrep 'tcp4|tcp6' | grep "*.4488" | wc -l);
printf "\nThe following services are OFF if '0', or ON otherwise:\nScreen Sharing: %s\nFile Sharing: %s\nRemote Login: %s\nRemote Mgmt: %s\nRemote Apple Events: %s\nBack to My Mac: %s\n\n" "$scrShrng" "$flShrng" "$rLgn" "$rmMgmt" "$rAE" "$bmM";
```

### <span class="translation-source-anchor" id="enumerating-sharing-configuration-locally"></span>स्थानीय स्तर पर शेयरिंग कॉन्फ़िगरेशन की गणना

जब आपके पास Mac पर पहले से स्थानीय कोड निष्पादन की सुविधा हो, तो केवल सुन रहे सॉकेट्स नहीं, बल्कि **कॉन्फ़िगर की गई स्थिति की जाँच करें**। `systemsetup` और `launchctl` आमतौर पर बताते हैं कि सेवा प्रशासनिक रूप से सक्षम है या नहीं, जबकि `kickstart` और `system_profiler` ARD/शेयरिंग की प्रभावी कॉन्फ़िगरेशन की पुष्टि करने में मदद करते हैं:

```bash
system_profiler SPSharingDataType
sudo /usr/sbin/systemsetup -getremotelogin
sudo /usr/sbin/systemsetup -getremoteappleevents
sudo /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/Resources/kickstart -status
sudo launchctl print-disabled system | egrep 'com.apple.screensharing|com.apple.AEServer|ssh'
```

### <span class="translation-source-anchor" id="pentesting-ard"></span>ARD की पेनटेस्टिंग

Apple Remote Desktop (ARD), [वर्चुअल नेटवर्क कंप्यूटिंग (VNC)](https://en.wikipedia.org/wiki/Virtual_Network_Computing) का macOS के लिए अनुकूलित उन्नत संस्करण है, जो अतिरिक्त सुविधाएँ प्रदान करता है। ARD की एक उल्लेखनीय कमज़ोरी कंट्रोल स्क्रीन पासवर्ड के लिए इसकी प्रमाणीकरण विधि है, जो पासवर्ड के केवल पहले 8 अक्षरों का उपयोग करती है, जिससे यह Hydra जैसे टूल या [ब्रूट फ़ोर्स हमलों](https://thudinh.blogspot.com/2017/09/brute-forcing-passwords-with-thc-hydra.html) और [GoRedShell](https://github.com/ahhh/GoRedShell/) के प्रति असुरक्षित हो जाता है, क्योंकि डिफ़ॉल्ट रूप से प्रयासों की दर पर कोई सीमा नहीं होती।<sup>[[2]](#references)</sup>

कमज़ोर इंस्टेंस की पहचान **nmap** की `vnc-info` स्क्रिप्ट से की जा सकती है। `VNC Authentication (2)` का समर्थन करने वाली सेवाएँ 8-अक्षरों तक पासवर्ड सीमित होने के कारण विशेष रूप से ब्रूट फ़ोर्स हमलों के प्रति असुरक्षित होती हैं।

विशेषाधिकार वृद्धि, GUI पहुँच या उपयोगकर्ता निगरानी जैसे विभिन्न प्रशासनिक कार्यों के लिए ARD सक्षम करने हेतु, यह कमांड चलाएँ:

```bash
sudo /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/Resources/kickstart -activate -configure -allowAccessFor -allUsers -privs -all -clientopts -setmenuextra -menuextra yes
```

ARD नियंत्रण के कई स्तर प्रदान करता है, जिनमें निरीक्षण, साझा नियंत्रण और पूर्ण नियंत्रण शामिल हैं। उपयोगकर्ता का पासवर्ड बदलने के बाद भी सत्र जारी रहते हैं। यह सीधे Unix कमांड भेजने की सुविधा देता है, जिन्हें प्रशासनिक उपयोगकर्ताओं के लिए root के रूप में निष्पादित किया जाता है। कार्य शेड्यूलिंग और Remote Spotlight खोज इसकी उल्लेखनीय सुविधाएँ हैं, जो कई मशीनों पर संवेदनशील फ़ाइलों की दूरस्थ और कम प्रभाव वाली खोज को संभव बनाती हैं।

ऑपरेटर के नज़रिए से, **Monterey 12.1+ ने प्रबंधित फ़्लीट में रिमोट-सक्षमता के वर्कफ़्लो बदल दिए**। अगर आप पहले से ही पीड़ित के MDM को नियंत्रित करते हैं, तो नए सिस्टम पर रिमोट डेस्कटॉप कार्यक्षमता सक्रिय करने के लिए Apple का `EnableRemoteDesktop` कमांड अक्सर सबसे सीधा तरीका होता है। अगर होस्ट पर आपकी पहले से पहुँच है, तो कमांड लाइन से ARD विशेषाधिकारों की जाँच या पुनःकॉन्फ़िगर करने के लिए `kickstart` अब भी उपयोगी है।

#### <span class="translation-source-anchor" id="apple-screen-sharing-rfb-003889--security-type-36-pre-auth-file-copy-abuse"></span>Apple स्क्रीन शेयरिंग (RFB 003.889 / सुरक्षा प्रकार 36) में प्रमाणीकरण-पूर्व फ़ाइल-कॉपी का दुरुपयोग

हाल के `screensharingd` शोध से पता चला है कि Apple स्क्रीन शेयरिंग हमेशा केवल पारंपरिक VNC प्रमाणीकरण नहीं होता: नए बिल्ड **RFB `003.889`** का उपयोग करते हैं और **सुरक्षा प्रकार `36`** की घोषणा करते हैं, जहाँ पहले प्रमाणीकरण **SRP** करता है और **ChaCha20-Poly1305** केवल `ccsrp_server_verify_session` के सफल होने के बाद ही स्थापित होता है। सार्वजनिक विवरण में बताया गया है कि बग को **macOS Tahoe 26.6** (**27 जुलाई, 2026**) में ठीक कर दिया गया है।<sup>[[8]](#references)</sup><sup>[[9]](#references)</sup>

याद रखने लायक एक उपयोगी पैटर्न है **पुरानी स्थिति के कारण पार्सर बायपास**: 4-बाइट लंबाई सफलतापूर्वक पढ़े जाने के बाद, हर बड़ी लंबाई/त्रुटि वाली शाखा को एक नई त्रुटि लौटानी चाहिए। प्रभावित बिल्ड में, बिग-एंडियन SRP फ़्रेम की लंबाई **`>= 32768`** होने पर अस्वीकृति वाला पथ पिछले `NetBufferRead` की सफलता (`0`) का फिर से उपयोग करता है, इसलिए कॉलर सत्र को प्रमाणित चिह्नित कर देता है, जबकि न तो पासवर्ड का प्रमाण दिया गया और न ही ट्रांसपोर्ट क्रिप्टो इंस्टॉल हुआ। क्योंकि अपठित बाइट साझा सॉकेट बफ़र में बने रहते हैं, हमलावर **एक ही TCP बर्स्ट में विकृत SRP डेटा और प्रमाणीकरण के बाद के RFB संदेशों को पाइपलाइन** करके उन्हें **सादे-पाठ वाले प्रमाणित ट्रैफ़िक** के रूप में पार्स करवा सकता है।<sup>[[8]](#references)</sup>

बायपास के बाद, Apple का मालिकाना **फ़ाइल-कॉपी** संदेश **`0x22`** , **रूट के रूप में फ़ाइल पढ़ने/लिखने की क्षमता** बन जाता है, क्योंकि `screensharingd` रूट के रूप में चलता है:<sup>[[8]](#references)</sup>

```text
[u8 0x22][u8 sub][be32 L]
[be16 ver][be16 kind][be32 sid][be32 arg]
[L-12 bytes payload]
```

- `kind=1` / `StartFileSend`: मनमानी फ़ाइल पढ़ना
- `kind=2` / `StartFileReceive`: मनमानी फ़ाइल लिखना
- अलग-अलग `sid` मानों से एक ही कनेक्शन में कई लेन-देन पाइपलाइन किए जा सकते हैं
- `kind=101` (`NewItem`) में, सामान्य फ़ाइल के लिए बाइट `14` / `arg[0]` को `0x01` पर सेट करें, पेलोड ऑफ़सेट `+42` को बिग-एंडियन में फ़ाइल के **गैर-शून्य** आकार पर सेट करें, और पेलोड ऑफ़सेट `+0x5a` को इच्छित Unix मोड पर सेट करें (crontab के लिए `0600`)

लिखने योग्य पथों पर लिखने के बाद काम आने वाले दिलचस्प विकल्पों में **`/etc/sudoers.d/`**, **`/etc/zshenv`**, **`/Library/LaunchDaemons/`**, और **`/var/root/.ssh/authorized_keys`** शामिल हैं। **SIP प्रमाणीकरण बायपास या रूट के रूप में फ़ाइल पढ़ने को नहीं रोकता**, लेकिन यह **`/var/at`** जैसे कुछ लक्षित स्थानों पर लिखने से रोकता है, इसलिए cron-आधारित निष्पादन केवल SIP अक्षम होने पर ही काम करता है। SIP डिफ़ॉल्ट रूप से सक्षम वाले होस्ट पर, तत्काल कोड निष्पादन के बजाय **"विशेषाधिकार-प्राप्त प्रोग्रामों द्वारा अपने-आप उपयोग की जाने वाली फ़ाइलों में रूट के रूप में लिखना"** सोचें।<sup>[[8]](#references)</sup>

इसी शोध से जुड़ी SRP की एक और समस्या: सर्वरों को (RFC 5054 के अनुसार) **`A mod N != 0`** की पुष्टि करनी चाहिए, सिर्फ़ `A > 0` की नहीं। **`A = N`** स्वीकार करने से साझा रहस्य शून्य हो सकता है और पासवर्ड सत्यापन कमज़ोर पड़ सकता है।<sup>[[8]](#references)</sup><sup>[[10]](#references)</sup>

**पता लगाने के तरीके**

- सुरक्षा प्रकार `36` वाले सत्र, जिनमें SRP के पहले फ़्रेम की लंबाई **`>= 32768`** हो
- ऐसे सत्र जो SRP प्रमाण सफल होने/साइफ़र इंस्टॉल होने से पहले ही सादे-पाठ वाले **`0x22`** फ़ाइल-कॉपी ट्रैफ़िक को प्रोसेस करना शुरू कर दें
- **TCP/5900** पर बार-बार थोड़े समय के लिए किए गए पुनः प्रयास, साथ ही एक ही बर्स्ट में फ़ाइल-कॉपी के कई `sid` मान
- Screen Sharing के संपर्क में आने के बाद अप्रत्याशित रूप से **`/etc/zshenv`**, **`/etc/sudoers.d/*`**, **`/Library/LaunchDaemons/*.plist`**, या **`/var/root/.ssh/authorized_keys`** का बनना, Screen Sharing के संपर्क में आने के बाद

### <span class="translation-source-anchor" id="pentesting-remote-apple-events-rae--eppc"></span>रिमोट Apple Events (RAE / EPPC) की पैठ-परीक्षा

Apple आधुनिक सिस्टम सेटिंग्ज़ में इस सुविधा को **रिमोट एप्लिकेशन स्क्रिप्टिंग** कहता है। अंदरूनी तौर पर, यह `com.apple.AEServer` सेवा के ज़रिए **TCP/3031** पर **EPPC** के माध्यम से **Apple Event Manager** को रिमोट रूप से उपलब्ध कराता है। Palo Alto Unit 42 ने इसे व्यावहारिक **macOS में पार्श्व गति** के साधन के रूप में फिर से रेखांकित किया, क्योंकि वैध क्रेडेंशियल और सक्षम RAE सेवा होने पर ऑपरेटर रिमोट Mac पर स्क्रिप्ट किए जा सकने वाले ऐप्लिकेशन चला सकता है।<sup>[[6]](#references)</sup>

उपयोगी जाँचें:

```bash
sudo /usr/sbin/systemsetup -getremoteappleevents
sudo launchctl print-disabled system | grep AEServer
lsof -nP -iTCP:3031 -sTCP:LISTEN
```

यदि आपके पास पहले से ही लक्ष्य सिस्टम पर एडमिन/रूट की पहुँच है और आप इसे सक्षम करना चाहते हैं:

```bash
sudo /usr/sbin/systemsetup -setremoteappleevents on
```

किसी अन्य Mac से बुनियादी कनेक्टिविटी जाँच:

```bash
osascript -e 'tell application "Finder" of machine "eppc://user:pass@192.0.2.10" to get name of startup disk'
```

व्यवहार में, दुरुपयोग का मामला केवल Finder तक सीमित नहीं है। आवश्यक Apple इवेंट स्वीकार करने वाला कोई भी **स्क्रिप्ट योग्य एप्लिकेशन** रिमोट अटैक सरफेस बन जाता है, जिससे आंतरिक macOS नेटवर्क पर क्रेडेंशियल चोरी के बाद RAE विशेष रूप से दिलचस्प हो जाता है।

#### <span class="translation-source-anchor" id="recent-screen-sharing--ard-vulnerabilities-2023-2025"></span>हाल की स्क्रीन शेयरिंग / ARD की कमज़ोरियाँ (2023-2025)

| वर्ष | CVE | घटक | प्रभाव | इसमें ठीक किया गया |
|------|-----|-----------|--------|----------|
|2023|CVE-2023-42940|स्क्रीन शेयरिंग|सेशन को गलत तरीके से रेंडर किए जाने के कारण *गलत* डेस्कटॉप या विंडो प्रसारित हो सकती थी, जिससे संवेदनशील जानकारी उजागर हो सकती थी|macOS Sonoma 14.2.1 (दिसंबर 2023) <sup>[[3]](#references)</sup>|
|2024|CVE-2024-44248|स्क्रीन शेयरिंग सर्वर|स्टेट-मैनेजमेंट की समस्या के कारण, स्क्रीन शेयरिंग की पहुँच वाला उपयोगकर्ता **किसी अन्य उपयोगकर्ता की स्क्रीन** देख सकता था|macOS Ventura 13.7.2 / Sonoma 14.7.2 / Sequoia 15.1 (अक्टूबर-दिसंबर 2024) <sup>[[7]](#references)</sup>|

**सुरक्षा मज़बूत करने के सुझाव**

* जब सख़्त आवश्यकता न हो, तो *स्क्रीन शेयरिंग*/*रिमोट मैनेजमेंट* बंद रखें।
* macOS को पूरी तरह अपडेट रखें (Apple आम तौर पर पिछले तीन प्रमुख रिलीज़ के लिए सुरक्षा सुधार जारी करता है)।
* संभव हो तो **मज़बूत पासवर्ड** का उपयोग करें *और* *“VNC व्यूअर पासवर्ड से स्क्रीन नियंत्रित कर सकते हैं”* विकल्प को **अक्षम** रखें।
* TCP 5900/3283 को इंटरनेट पर उजागर करने के बजाय, सेवा को VPN के पीछे रखें।
* `ARDAgent` को स्थानीय सबनेट तक सीमित करने के लिए एप्लिकेशन फ़ायरवॉल नियम जोड़ें:

  ```bash
  sudo /usr/libexec/ApplicationFirewall/socketfilterfw --add /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/MacOS/ARDAgent
  sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setblockapp /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/MacOS/ARDAgent on
  ```

---

## <span class="translation-source-anchor" id="bonjour-protocol"></span>Bonjour प्रोटोकॉल

Bonjour, Apple द्वारा डिज़ाइन की गई एक तकनीक, **एक ही नेटवर्क पर मौजूद डिवाइसों को एक-दूसरे द्वारा उपलब्ध कराई गई सेवाओं का पता लगाने देती है**। इसे Rendezvous, **Zero Configuration** या Zeroconf के नाम से भी जाना जाता है। यह किसी डिवाइस को TCP/IP नेटवर्क से जुड़ने, **अपने-आप IP पता चुनने** और अपनी सेवाओं को नेटवर्क के अन्य डिवाइसों तक प्रसारित करने में सक्षम बनाती है।

Bonjour द्वारा उपलब्ध कराई जाने वाली Zero Configuration Networking यह सुनिश्चित करती है कि डिवाइस ये काम कर सकें:

- DHCP सर्वर न होने पर भी **अपने-आप IP पता प्राप्त करना**।
- DNS सर्वर की आवश्यकता के बिना **नाम को पते में बदलना**।
- नेटवर्क पर उपलब्ध **सेवाओं का पता लगाना**।

Bonjour का उपयोग करने वाले डिवाइस अपने लिए **169.254/16 रेंज से IP पता** चुनते हैं और नेटवर्क पर उसकी विशिष्टता की पुष्टि करते हैं। Mac इस सबनेट के लिए रूटिंग टेबल में एक प्रविष्टि बनाए रखते हैं, जिसे `netstat -rn | grep 169` से सत्यापित किया जा सकता है।

DNS के लिए Bonjour **Multicast DNS (mDNS) प्रोटोकॉल** का उपयोग करता है। mDNS **5353/UDP पोर्ट** पर काम करता है और **मानक DNS क्वेरी** का उपयोग करते हुए उन्हें **मल्टीकास्ट पते 224.0.0.251** पर भेजता है। इस तरीके से यह सुनिश्चित होता है कि नेटवर्क पर सुन रहे सभी डिवाइस क्वेरी प्राप्त कर सकें और उनका जवाब दे सकें, जिससे उनके रिकॉर्ड अपडेट हो सकें।

नेटवर्क से जुड़ने पर, हर डिवाइस अपने लिए एक नाम चुनता है, जिसका अंत आमतौर पर **.local** से होता है। यह नाम होस्टनेम से लिया जा सकता है या बेतरतीब ढंग से बनाया जा सकता है।

नेटवर्क में सेवा खोजने की सुविधा **DNS Service Discovery (DNS-SD)** से मिलती है। DNS SRV रिकॉर्ड के प्रारूप का लाभ उठाते हुए, DNS-SD कई सेवाओं की सूची दिखाने के लिए **DNS PTR रिकॉर्ड** का उपयोग करता है। किसी खास सेवा की खोज करने वाला क्लाइंट `<Service>.<Domain>` के लिए PTR रिकॉर्ड का अनुरोध करता है। यदि कई होस्टों पर सेवा उपलब्ध हो, तो जवाब में उसे `<Instance>.<Service>.<Domain>` के प्रारूप में PTR रिकॉर्ड की सूची मिलती है।

`dns-sd` यूटिलिटी का उपयोग **नेटवर्क सेवाओं का पता लगाने और उनका विज्ञापन करने** के लिए किया जा सकता है। इसके उपयोग के कुछ उदाहरण यहां दिए गए हैं:

### <span class="translation-source-anchor" id="searching-for-ssh-services"></span>SSH सेवाएं खोजना

नेटवर्क पर SSH सेवाएं खोजने के लिए, यह कमांड इस्तेमाल की जाती है:

```bash
dns-sd -B _ssh._tcp
```

यह कमांड \_ssh.\_tcp सेवाओं की खोज शुरू करती है और टाइमस्टैम्प, फ़्लैग, इंटरफ़ेस, डोमेन, सेवा का प्रकार और इंस्टेंस का नाम जैसी जानकारी दिखाती है।

### <span class="translation-source-anchor" id="advertising-an-http-service"></span>HTTP सेवा का विज्ञापन करना

HTTP सेवा का विज्ञापन करने के लिए, आप यह इस्तेमाल कर सकते हैं:

```bash
dns-sd -R "Index" _http._tcp . 80 path=/index.html
```

यह कमांड पोर्ट 80 पर "Index" नाम की HTTP सेवा को `/index.html` पथ के साथ रजिस्टर करती है।

इसके बाद, नेटवर्क पर HTTP सेवाएं खोजने के लिए:

```bash
dns-sd -B _http._tcp
```

जब कोई सेवा शुरू होती है, तो वह अपनी मौजूदगी को मल्टीकास्ट करके सबनेट के सभी डिवाइसों को अपनी उपलब्धता की सूचना देती है। इन सेवाओं में रुचि रखने वाले डिवाइसों को अनुरोध भेजने की जरूरत नहीं होती; वे बस इन सूचनाओं को सुनते हैं।

ज़्यादा उपयोगकर्ता-अनुकूल इंटरफ़ेस के लिए, Apple App Store पर उपलब्ध **Discovery - DNS-SD Browser** ऐप आपके स्थानीय नेटवर्क पर उपलब्ध सेवाओं को दृश्य रूप में दिखा सकता है।

वैकल्पिक रूप से, `python-zeroconf` लाइब्रेरी का उपयोग करके सेवाओं को ब्राउज़ और खोजने के लिए कस्टम स्क्रिप्ट लिखी जा सकती हैं। [**python-zeroconf**](https://github.com/jstasiak/python-zeroconf) स्क्रिप्ट `_http._tcp.local.` सेवाओं के लिए सेवा ब्राउज़र बनाने और जोड़ी या हटाई गई सेवाओं को प्रिंट करने का उदाहरण देती है:

```python
from zeroconf import ServiceBrowser, Zeroconf

class MyListener:

    def remove_service(self, zeroconf, type, name):
        print("Service %s removed" % (name,))

    def add_service(self, zeroconf, type, name):
        info = zeroconf.get_service_info(type, name)
        print("Service %s added, service info: %s" % (name, info))

zeroconf = Zeroconf()
listener = MyListener()
browser = ServiceBrowser(zeroconf, "_http._tcp.local.", listener)
try:
    input("Press enter to exit...\n\n")
finally:
    zeroconf.close()
```

### <span class="translation-source-anchor" id="macos-specific-bonjour-hunting"></span>macOS-विशिष्ट Bonjour खोज

macOS नेटवर्क पर, लक्ष्य को सीधे छुए बिना **दूरस्थ प्रशासन इंटरफ़ेस** ढूँढ़ने का Bonjour अक्सर सबसे आसान तरीका होता है। Apple Remote Desktop स्वयं Bonjour के ज़रिए क्लाइंट खोज सकता है, इसलिए वही खोज डेटा किसी हमलावर के लिए भी उपयोगी होता है।

```bash
# Enumerate every advertised service type first
dns-sd -B _services._dns-sd._udp local

# Then look for common macOS admin surfaces
dns-sd -B _rfb._tcp local      # Screen Sharing / VNC
dns-sd -B _ssh._tcp local      # Remote Login
dns-sd -B _eppc._tcp local     # Remote Apple Events / EPPC

# Resolve a specific instance to hostname, port and TXT data
dns-sd -L "<Instance>" _rfb._tcp local
dns-sd -L "<Instance>" _eppc._tcp local
```

व्यापक **mDNS स्पूफिंग, प्रतिरूपण और सबनेट-पार खोज** तकनीकों के लिए, समर्पित पृष्ठ देखें:

{{#ref}}
../../network-services-pentesting/5353-udp-multicast-dns-mdns.md
{{#endref}}

### <span class="translation-source-anchor" id="enumerating-bonjour-over-the-network"></span>नेटवर्क पर Bonjour की गणना करना

* **Nmap NSE** – किसी एक होस्ट द्वारा विज्ञापित सेवाओं की खोज करें:

  ```bash
  nmap -sU -p 5353 --script=dns-service-discovery <target>
  ```

  `dns-service-discovery` स्क्रिप्ट `_services._dns-sd._udp.local` क्वेरी भेजती है और फिर प्रत्येक विज्ञापित सेवा प्रकार की गणना करती है। 

* **mdns_recon** – एक Python टूल, जो यूनिकास्ट क्वेरी का जवाब देने वाले *गलत तरीके से कॉन्फ़िगर किए गए* mDNS रिस्पॉन्डर खोजने के लिए पूरी रेंज स्कैन करता है (सबनेट/WAN के पार पहुँच योग्य डिवाइस खोजने में उपयोगी):

  ```bash
  git clone https://github.com/chadillac/mdns_recon && cd mdns_recon
  python3 mdns_recon.py -r 192.0.2.0/24 -s _ssh._tcp.local
  ```

  इससे स्थानीय लिंक से बाहर Bonjour के ज़रिए SSH उपलब्ध कराने वाले होस्ट मिलेंगे। 

### <span class="translation-source-anchor" id="security-considerations--recent-vulnerabilities-2024-2025"></span>सुरक्षा संबंधी विचार और हाल की कमजोरियाँ (2024-2025)

| वर्ष | CVE | गंभीरता | समस्या | पैच किया गया संस्करण |
|------|-----|----------|-------|------------|
|2024|CVE-2024-44183|मध्यम|*mDNSResponder* में एक लॉजिक त्रुटि के कारण एक विशेष रूप से तैयार पैकेट से **सेवा-अस्वीकरण** हो सकता था|macOS Ventura 13.7 / Sonoma 14.7 / Sequoia 15.0 (सितंबर 2024) <sup>[[4]](#references)</sup>|
|2025|CVE-2025-31222|उच्च|*mDNSResponder* में शुद्धता संबंधी एक समस्या का दुरुपयोग करके **स्थानीय विशेषाधिकार वृद्धि** की जा सकती थी|macOS Ventura 13.7.6 / Sonoma 14.7.6 / Sequoia 15.5 (मई 2025) <sup>[[5]](#references)</sup>|

**जोखिम कम करने के लिए मार्गदर्शन**

1. UDP 5353 को *लिंक-लोकल* दायरे तक सीमित रखें – वायरलेस कंट्रोलर, राउटर और होस्ट-आधारित फ़ायरवॉल पर इसे ब्लॉक करें या इसकी दर सीमित करें।
2. जिन सिस्टमों को सेवा खोज की आवश्यकता नहीं है, उन पर Bonjour को पूरी तरह अक्षम करें:

   ```bash
   sudo launchctl unload -w /System/Library/LaunchDaemons/com.apple.mDNSResponder.plist
   ```
3. ऐसे वातावरणों में जहाँ Bonjour का आंतरिक रूप से उपयोग आवश्यक है, लेकिन उसे कभी भी नेटवर्क सीमाओं के पार नहीं जाना चाहिए, *AirPlay Receiver* प्रोफ़ाइल प्रतिबंधों (MDM) या mDNS प्रॉक्सी का उपयोग करें।
4. **System Integrity Protection (SIP)** सक्षम करें और macOS को अद्यतन रखें – ऊपर बताई गई दोनों कमजोरियों के लिए पैच जल्दी जारी किए गए थे, लेकिन पूर्ण सुरक्षा के लिए SIP का सक्षम होना आवश्यक था।

### <span class="translation-source-anchor" id="disabling-bonjour"></span>Bonjour को अक्षम करना

यदि सुरक्षा संबंधी चिंताएँ हैं या Bonjour को अक्षम करने के अन्य कारण हैं, तो इसे निम्न कमांड का उपयोग करके बंद किया जा सकता है:

```bash
sudo launchctl unload -w /System/Library/LaunchDaemons/com.apple.mDNSResponder.plist
```

## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [मैक हैकर की पुस्तिका](https://www.amazon.com/-/es/Charlie-Miller-ebook-dp-B004U7MUMU/dp/B004U7MUMU/ref=mt_other?_encoding=UTF8&me=&qid=)
- [2] [LockBoxx - macOS रेड टीमिंग 206: ARD (Apple रिमोट डेस्कटॉप प्रोटोकॉल)](https://lockboxx.blogspot.com/2019/07/macos-red-teaming-206-ard-apple-remote.html)
- [3] [NVD – CVE-2023-42940](https://nvd.nist.gov/vuln/detail/CVE-2023-42940)
- [4] [NVD – CVE-2024-44183](https://nvd.nist.gov/vuln/detail/CVE-2024-44183)
- [5] [NVD – CVE-2025-31222](https://nvd.nist.gov/vuln/detail/CVE-2025-31222)
- [6] [Palo Alto Unit 42 - macOS पर लेटरल मूवमेंट: अनूठी और लोकप्रिय तकनीकें तथा वास्तविक घटनाओं के उदाहरण](https://unit42.paloaltonetworks.com/unique-popular-techniques-lateral-movement-macos/)
- [7] [Apple सहायता - macOS Sonoma 14.7.2 की सुरक्षा सामग्री के बारे में](https://support.apple.com/en-us/121840)
- [8] [Apple Screen Sharing में प्रमाणीकरण-पूर्व RCE](https://warez.sl0p.foo/apple-screensharing-rce/)
- [9] [Apple सहायता - macOS Tahoe 26.6 की सुरक्षा सामग्री के बारे में](https://support.apple.com/en-us/128067)
- [10] [RFC 5054 - TLS प्रमाणीकरण के लिए Secure Remote Password (SRP) प्रोटोकॉल का उपयोग](https://www.rfc-editor.org/rfc/rfc5054)
- [11] [मैक मैलवेयर की कला, खंड I: विश्लेषण - Patrick Wardle](https://taomm.org/)

{{#include ../../banners/hacktricks-training.md}}
