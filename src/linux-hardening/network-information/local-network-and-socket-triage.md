# <span class="translation-source-anchor" id="local-network-and-socket-triage"></span>स्थानीय नेटवर्क और सॉकेट की जाँच

{{#include ../../banners/hacktricks-training.md}}

Linux होस्ट पर शेल मिलने के बाद, नेटवर्क के सबसे उपयोगी लक्ष्य अक्सर बाहरी रूप से उजागर नहीं होते। केवल लूपबैक पर उपलब्ध सेवाएँ, veth नेटवर्क, Unix सॉकेट, अस्थायी लिसनर, पैकेट कैप्चर और स्थानीय फ़ायरवॉल नियम क्रेडेंशियल या केवल-स्थानीय अटैक सरफ़ेस उजागर कर सकते हैं।

यह पृष्ठ सामान्य रिमोट नेटवर्क पेंटेस्टिंग के बजाय स्थानीय पोस्ट-एक्सप्लॉइटेशन की व्यावहारिक तकनीकों पर केंद्रित है। संबंधित वर्कफ़्लो के लिए [नेटवर्क जानकारी](./) देखें।

## <span class="translation-source-anchor" id="loopback-and-local-service-enumeration"></span>लूपबैक और स्थानीय सेवाओं की गणना

शुरुआत में लिसन कर रही सेवाओं, उनके बाइंड पतों और अनुमति मिलने पर स्वामी प्रोसेस की पहचान करें।<sup>[[1]](#references)[[2]](#references)</sup>

```bash
ss -lntup
ss -lnx
ip addr
ip route
```

महत्वपूर्ण पैटर्न:

- `127.0.0.1:<port>` या `[::1]:<port>`: डिफ़ॉल्ट रूप से केवल होस्ट से पहुँच योग्य।<sup>[[3]](#references)[[4]](#references)</sup>
- `0.0.0.0:<port>`: फ़िल्टर न होने पर सभी IPv4 इंटरफ़ेस पर पहुँच योग्य।<sup>[[3]](#references)</sup>
- `10.0.0.0/8`, `172.16.0.0/12` या `192.168.0.0/16`, `veth*`, `docker*`, `br-*`, `cni*` पर: संभवतः कंटेनर या स्थानीय लैब नेटवर्क।<sup>[[23]](#references)[[24]](#references)</sup>
- `/run`, `/var/run`, `/tmp` या एप्लिकेशन डायरेक्टरी के अंतर्गत Unix सॉकेट: स्थानीय IPC अटैक सरफ़ेस।<sup>[[5]](#references)</sup>

ऐतिहासिक [snapd सॉकेट पार्सिंग समस्या, CVE-2019-7304](https://ubuntu.com/security/vulnerabilities/snap-socket-parsing) के लिए, चल रहे डेमन, उसके स्थानीय API सॉकेट और इंस्टॉल किए गए पैकेज या snap के रिविज़न की जाँच उस वितरण के फ़िक्स से करें। बग snapd में पीयर के सॉकेट पते के सत्यापन में था, `snap-confine` में नहीं; set-user-ID `snap-confine` फ़ाइल या केवल अपस्ट्रीम वर्ज़न स्ट्रिंग से जोखिम साबित नहीं होता। Ubuntu ने रिलीज़-विशिष्ट पैकेज वर्ज़न के तहत फ़िक्स जारी किए थे, और snapd वितरण पैकेज से स्वतंत्र रूप से snap से रीफ़्रेश हुआ हो सकता है। विशेषाधिकार-युक्त API सीमा का आकलन करने से पहले वास्तविक चल रहे बिल्ड और स्थानीय सॉकेट तक पहुँच की पुष्टि करें। निष्क्रिय गणना में मनगढ़ंत सॉकेट अनुरोध भेजना या snap इंस्टॉल करना शामिल नहीं होना चाहिए।

[`socat` के साथ `EXEC`](https://man7.org/linux/man-pages/man1/socat.1.html) के ज़रिए शुरू किया गया लूपबैक लिसनर स्थानीय क्लाइंट के इनपुट को किसी अलग प्रोग्राम तक पहुँचा सकता है। रूट-स्वामित्व वाली कस्टम सेवा को प्रिविलेज-एस्केलेशन का सुराग मानने से पहले, लिसनर के कमांड, एक्ज़ीक्यूटेबल पथ, प्रभावी चाइल्ड पहचान, स्थानीय पहुँच और प्रमाणीकरण का मिलान करें। मेमोरी-सेफ़्टी दोष या असुरक्षित इनपुट-से-कमांड पथ के लिए विशिष्ट बाइनरी और बिल्ड से प्रमाण आवश्यक है; केवल पोर्ट नंबर, `socat` प्रोसेस या रूट स्वामी होना इसे साबित नहीं करता। निष्क्रिय गणना में सेवा को इनपुट भेजने के बजाय प्रोसेस, सॉकेट और फ़ाइल मेटाडेटा तक ही रुकना चाहिए।

स्थानीय Salt मास्टर TCP 4505 और 4506 पर लिसन कर सकता है, जिसमें लूपबैक या कंटेनर द्वारा प्रकाशित होस्ट पोर्ट भी शामिल हैं। [Salt के 3000.2 रिलीज़ नोट्स](https://docs.saltproject.io/en/latest/topics/releases/3000.2.html) बिना प्रमाणीकरण के मेथड तक पहुँचने वाली एक खामी का वर्णन करते हैं, CVE-2020-11651, जिसे अपस्ट्रीम 2019.2.4 और 3000.2 में ठीक किया गया। इसे एस्केलेशन का सुराग मानने से पहले, लिसनर का वास्तविक `salt-master` प्रोसेस, पहुँच योग्य इंटरफ़ेस, इंस्टॉल किया गया पैकेज और विक्रेता के पैच, तथा उसकी प्रभावी कंटेनर या होस्ट पहचान से मिलान करें; केवल पोर्ट या अपस्ट्रीम वर्ज़न प्रमाण नहीं है। यदि मास्टर किसी कंटेनर में चलता है, तो होस्ट-रूट प्रभाव एक अलग सीमा है: पुष्टि करें कि उपयोग योग्य होस्ट रनटाइम API सॉकेट उस कंटेनर में माउंट किया गया है और वहाँ से पहुँच योग्य है। जोखिम का निर्धारण करने के लिए निष्क्रिय गणना में Salt अनुरोध सर्वर से क्वेरी करना या कंटेनर बनाना शामिल नहीं होना चाहिए। [Salt का पोर्ट दस्तावेज़ीकरण](https://docs.saltproject.io/salt/install-guide/en/latest/topics/before-you-start/check-network-ports.html) और [रनटाइम API ट्राइएज](../containers-namespaces/container-security/runtime-api-and-daemon-exposure.md) देखें।

हल्के प्रोब से स्थानीय पोर्ट मैप करें।<sup>[[6]](#references)[[7]](#references)</sup>

```bash
for p in 80 443 8000 8080 8081 9000 5000; do
  timeout 1 bash -c "echo >/dev/tcp/127.0.0.1/$p" 2>/dev/null && echo "open: $p"
done
```

उपलब्ध होने पर स्थानीय स्तर पर `nmap` का उपयोग करें।<sup>[[8]](#references)[[9]](#references)[[10]](#references)</sup>

```bash
nmap -sT -Pn -p- 127.0.0.1
nmap -sT -Pn --open 127.0.0.1
```

## <span class="translation-source-anchor" id="socket-activated-services-and-inherited-network-access"></span>सॉकेट-सक्रिय सेवाएँ और विरासत में मिली नेटवर्क पहुँच

systemd के स्वामित्व वाला लिसनर पहले कनेक्शन पर वर्तमान में निष्क्रिय सेवा शुरू कर सकता है। किसी एंडपॉइंट को सिर्फ इसलिए न छोड़ें कि उसका डेमॉन `ps` में मौजूद नहीं है।<sup>[[29]](#references)</sup>

सॉकेट पतों को उन यूनिटों से जोड़ें जिन्हें वे सक्रिय करते हैं। `--all` में निष्क्रिय सॉकेट यूनिटें भी शामिल होती हैं, इसलिए सूची का मिलान `ActiveState` और सक्रिय लिसनरों से करें। उपयोगकर्ता-मैनेजर कमांड केवल वर्तमान उपयोगकर्ता के मैनेजर को कवर करता है, सभी उपयोगकर्ताओं के सॉकेटों को नहीं।<sup>[[30]](#references)[[1]](#references)</sup>

```bash
ss -lntup
ss -lnxp
systemctl list-sockets --all --no-pager
systemctl --user list-sockets --all --no-pager
systemctl show app.socket -p ActiveState -p Listen -p Accept -p Triggers
systemctl cat app.socket
```

`app.socket` की जगह खोजी गई यूनिट रखें और उसके `ACTIVATES`/`Triggers` लक्ष्य का अनुसरण करें। `Accept=yes` के साथ, `app.service` मान लेने के बजाय मेल खाता `app@.service` टेम्पलेट और कोई भी सक्रिय इंस्टेंस देखें।<sup>[[29]](#references)</sup> दोनों यूनिट फ़ाइलें और ड्रॉप-इन `cat` से पढ़ें, फिर लोड की गई प्रॉपर्टियों की तुलना `show` से करें: मैनेजर को री-लोड किए बिना संपादित की गई फ़ाइलें, लोड किए गए कॉन्फ़िगरेशन से अलग हो सकती हैं।<sup>[[30]](#references)</sup>

```bash
systemctl cat app.service
systemctl show app.service -p User -p Group -p ExecStart -p MainPID
systemctl show app.service -p PrivateNetwork -p NetworkNamespacePath -p RestrictAddressFamilies
systemctl show app.service app.socket -p Id -p IPAddressAllow -p IPAddressDeny -p Slice
```

गलत सीमा पर लागू किए गए नियंत्रण खोजें:

- सेवा पर **`PrivateNetwork=yes`:** सक्रियण सॉकेट आम तौर पर होस्ट के नेटवर्क नेमस्पेस से आते हैं और पृथक सेवा के लिए उपयोग योग्य बने रहते हैं। सेवा के निजी लूपबैक के बजाय सॉकेट के नेमस्पेस से परीक्षण करें; जाँचें कि क्या सॉकेट यूनिट स्वयं कोई दूसरा नेमस्पेस चुनती है।<sup>[[29]](#references)[[31]](#references)</sup>
- सेवा पर **`RestrictAddressFamilies=AF_UNIX`:** इससे विरासत में मिला TCP सॉकेट प्रतिबंधित नहीं होता। यह सॉकेट बनाने को सीमित करता है, सॉकेट-सक्रियण डिस्क्रिप्टर के उपयोग को नहीं।<sup>[[31]](#references)[[34]](#references)</sup>
- केवल सेवा पर **`IPAddressDeny=any`:** इसकी IP पहुँच सूची सॉकेट सक्रियण के ज़रिए मिले डिस्क्रिप्टरों को फ़िल्टर नहीं करती। यह निष्कर्ष निकालने से पहले कि एंडपॉइंट अवरुद्ध है, सॉकेट यूनिट की अपनी अनुमति/अस्वीकृति सूचियाँ और उसकी पैरेंट स्लाइस देखें। ये IP फ़िल्टर Unix सॉकेटों पर लागू नहीं होते।<sup>[[32]](#references)</sup>

HTTP लिसनर की पहचान करने के बाद, यूनिटों या फ़ायरवॉल नियमों में बदलाव किए बिना फ़ुटहोल्ड खाते के रूप में उसकी पहुँच जाँचें। अनुरोध सेवा को सक्रिय कर सकता है।<sup>[[29]](#references)</sup> इस प्रत्यक्ष परीक्षण के लिए प्रॉक्सी का उपयोग बंद करें और इसकी अवधि सीमित रखें।<sup>[[14]](#references)</sup>

```bash
curl --noproxy '*' --max-time 3 -i http://127.0.0.1:8080/
```

प्रतिक्रिया पहुँच की पुष्टि करती है, विशेषाधिकार-युक्त API कार्रवाइयाँ करने की अनुमति की नहीं। उचित होने पर [Unix सॉकेट के साथ इंटरैक्शन](#unix-socket-interaction-and-command-injection) या [सॉकेट कमांड इंजेक्शन](socket-command-injection.md) जारी रखें। [लिखने योग्य सेवा/सॉकेट यूनिटें](../interesting-files-permissions/write-to-root.md#service--socket-files) विशेषाधिकार बढ़ाने का एक अलग रास्ता हैं।

Ubuntu 24.04 LTS जनरेट की गई लिसनर कॉन्फ़िगरेशन का एक व्यावहारिक उदाहरण है: इसका SSH सॉकेट जनरेटर, SSH डेमॉन कॉन्फ़िगरेशन से पोर्ट/पता सेटिंग निकालता है। केवल डेमॉन की कॉन्फ़िगरेशन फ़ाइल पर निर्भर रहने के बजाय सॉकेट ड्रॉप-इन और लोड किए गए लिसनर देखें।<sup>[[33]](#references)</sup>

## <span class="translation-source-anchor" id="hidden-veth-and-container-subnets"></span>छिपे हुए veth और कंटेनर सबनेट

कंटेनरीकृत या लैब परिवेशों में सेवाएँ अक्सर केवल ब्रिज या veth सबनेट पर उपलब्ध होती हैं। सेवा को पहुँच से बाहर मानने से पहले इंटरफ़ेस और रूट की सूची बनाएँ।<sup>[[2]](#references)</sup>

```bash
ip -br addr
ip route
ip neigh
```

संभावित स्थानीय सबनेट खोजें।<sup>[[2]](#references)</sup>

```bash
ip -o -4 addr show | awk '{print $2, $4}'
```

खोजे गए सबनेट की सावधानी से जाँच करें।<sup>[[8]](#references)[[9]](#references)[[10]](#references)</sup>

```bash
nmap -sT -Pn --open 172.17.0.0/24
nmap -sT -Pn -p 80,443,8000,8080,9000 172.17.0.0/24
```

यह तकनीक तब उपयोगी है जब कोई वेब पैनल, डिबग एंडपॉइंट या सहायक सेवा बाहरी स्कैन से छिपी हो, लेकिन समझौता किए गए होस्ट या कंटेनर नेटवर्क से पहुँच योग्य हो।

## <span class="translation-source-anchor" id="notebook-service-tokens-across-user-boundaries"></span>उपयोगकर्ता सीमाओं के पार नोटबुक सेवा टोकन

लूपबैक नोटबुक सेवा अपने प्रोसेस आउटपुट में मुद्रित स्टार्टअप टोकन से प्रमाणीकरण कर सकती है। यदि उस आउटपुट को ऐसी लॉग फ़ाइल में रीडायरेक्ट किया जाता है जिसे कोई अन्य स्थानीय खाता पढ़ सकता है, तो टोकन उपयोगकर्ता सीमा पार कर सकता है और नोटबुक सर्वर के खाते में कोड निष्पादन की अनुमति दे सकता है। लॉग पथ को विशेषाधिकार-वृद्धि का सुराग मानने से पहले सुनने वाले प्रोसेस के स्वामी, लॉग का गंतव्य और अनुमतियाँ, मौजूदा टोकन कॉन्फ़िगरेशन तथा नोटबुक के पहुँच नियंत्रणों का मिलान करें। निष्क्रिय गणना के दौरान लॉग मेटाडेटा सूचीबद्ध करें; टोकन प्रिंट न करें और केवल होस्ट का वर्गीकरण करने के लिए सेवा से कनेक्ट न करें।

Jupyter Lab सेवा अपना टोकन केवल स्टार्टअप लॉग में ही नहीं, बल्कि पढ़ने योग्य systemd `ExecStart` या चल रही कमांड लाइन (`ps auxww`) में भी उजागर कर सकती है। बताए गए उदाहरण में, `User=analyst` और `--ServerApp.token` ने `127.0.0.1:8888` पर सुनने वाले लिसनर के पीछे मौजूद क्रेडेंशियल और खाते—दोनों की पहचान की। होस्ट तक पहुँच होने पर, टोकन और `ssh -L 8888:127.0.0.1:8888 user@host` ने उस सेवा उपयोगकर्ता के रूप में Jupyter Lab के टर्मिनल तक पहुँच दी। यूनिट का प्रभावी उपयोगकर्ता, प्रोसेस आर्ग्युमेंट, लिसनर और टोकन की वैधता—इन सबकी एक साथ जाँच करें; केवल लूपबैक बाइंडिंग, प्राधिकरण की सीमा नहीं होती।<sup>[[28]](#references)</sup>

## <span class="translation-source-anchor" id="local-pivot-with-socat-or-ssh"></span>socat या SSH से स्थानीय पिवट

यदि कोई सेवा लूपबैक से बँधी है, तो सेवा में बदलाव करने के बजाय उसे अनुमत चैनल के ज़रिए उपलब्ध कराएँ।

SSH से केवल-स्थानीय HTTP सेवा को फ़ॉरवर्ड करें।<sup>[[11]](#references)</sup>

```bash
ssh -L 8080:127.0.0.1:8080 user@target
```

जब आपके पास पहले से शेल एक्सेस हो, तो `socat` से स्थानीय पोर्ट का ब्रिज बनाएँ।<sup>[[12]](#references)</sup>

```bash
socat TCP-LISTEN:18080,fork,reuseaddr TCP:127.0.0.1:8080
```

स्थानीय परीक्षण के लिए Unix सॉकेट को TCP पर फ़ॉरवर्ड करें।<sup>[[5]](#references)[[12]](#references)</sup>

```bash
socat TCP-LISTEN:18081,fork,reuseaddr UNIX-CONNECT:/run/app/app.sock
```

यह अपने आप में किसी चीज़ का शोषण नहीं करता। इससे केवल-स्थानीय सतह आपके टूलिंग से पहुँचने योग्य हो जाती है, ताकि आप उससे सामान्य सेवा की तरह इंटरैक्ट कर सकें।

## <span class="translation-source-anchor" id="banner-grabbing-and-simple-protocols"></span>बैनर ग्रैबिंग और सरल प्रोटोकॉल

हर सेवा HTTP नहीं होती। कई स्थानीय सेवाएँ बैनर या एक-पंक्ति प्रोटोकॉल के ज़रिए पर्याप्त जानकारी उजागर करती हैं।

बुनियादी जाँच।<sup>[[13]](#references)</sup>

```bash
nc -nv 127.0.0.1 9000
printf 'help\n' | nc -nv 127.0.0.1 9000
printf 'version\n' | nc -nv 127.0.0.1 9000
```

ब्राउज़र के बिना HTTP जाँच।<sup>[[13]](#references)[[14]](#references)</sup>

```bash
printf 'GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n' | nc -nv 127.0.0.1 8080
curl -i http://127.0.0.1:8080/
```

TLS के लिए।<sup>[[14]](#references)[[15]](#references)</sup>

```bash
openssl s_client -connect 127.0.0.1:8443 -servername localhost
curl -k -i https://127.0.0.1:8443/
```

लक्ष्य प्रोटोकॉल, प्रमाणीकरण योजना, संस्करण और यह पहचानना है कि सेवा स्थानीय क्लाइंट पर भरोसा करती है या नहीं।

aiohttp लिसनर के लिए, उसके संस्करण के साथ-साथ स्टैटिक-रूट कॉन्फ़िगरेशन की भी समीक्षा करें। CVE-2024-23334, 3.9.2 से पुराने aiohttp संस्करणों को प्रभावित करता है, जब स्टैटिक रूट में `follow_symlinks=True` सक्षम हो: उस रूट पर अनुरोधों से स्टैटिक रूट के बाहर की फ़ाइलें पढ़ी जा सकती हैं। यदि सेवा root के रूप में चलती है, तो यह root द्वारा पढ़ी जा सकने वाली फ़ाइलें उजागर कर सकती है—बशर्ते उस रूट तक पहुँचा जा सके। केवल वर्ज़न बैनर या लूपबैक बाइंड से असुरक्षित कॉन्फ़िगरेशन या फ़ाइल तक पहुँच की पुष्टि नहीं होती।<sup>[[27]](#references)</sup>

## <span class="translation-source-anchor" id="capturing-loopback-traffic"></span>लूपबैक ट्रैफ़िक कैप्चर करना

स्थानीय ट्रैफ़िक से हेडर, बियरर टोकन, बेसिक ऑथ क्रेडेंशियल या ऐप्लिकेशन-विशिष्ट सीक्रेट उजागर हो सकते हैं।<sup>[[17]](#references)[[25]](#references)</sup> कैप्चर केवल अधिकृत वातावरण में करें।

लूपबैक HTTP ट्रैफ़िक कैप्चर करें।<sup>[[16]](#references)</sup>

```bash
sudo tcpdump -i lo -A -s0 'tcp port 80 or tcp port 8080'
```

किसी खास स्थानीय सेवा को कैप्चर करें।<sup>[[16]](#references)</sup>

```bash
sudo tcpdump -i lo -w /tmp/loopback.pcap 'tcp port 8080'
```

कैप्चर किए गए या लॉग किए गए हेडर से बेसिक ऑथ डिकोड करें।<sup>[[17]](#references)[[18]](#references)</sup>

```bash
printf '%s' 'dXNlcjpwYXNz' | base64 -d
```

टेक्स्ट कैप्चर में खोजने लायक उपयोगी स्ट्रिंग:

```bash
grep -Ei 'Authorization:|Cookie:|Bearer|Basic|token|api[_-]?key|password' /tmp/capture.txt
```

## <span class="translation-source-anchor" id="tls-key-logging"></span>TLS कुंजी लॉगिंग

अगर लैब में आप क्लाइंट प्रोसेस के वातावरण को नियंत्रित कर सकते हैं, तो `SSLKEYLOGFILE` की मदद से TLS सेशन को Wireshark या संगत टूल में डिक्रिप्ट किया जा सकता है।<sup>[[19]](#references)[[20]](#references)</sup> TLS पर हमला किए बिना स्थानीय HTTPS ट्रैफ़िक समझने के लिए यह उपयोगी है।

कुंजी लॉगिंग चालू करके क्लाइंट चलाएँ।<sup>[[19]](#references)[[20]](#references)</sup>

```bash
export SSLKEYLOGFILE=/tmp/sslkeys.log
curl -k https://127.0.0.1:8443/
ls -l /tmp/sslkeys.log
```

उसी समय ट्रैफ़िक कैप्चर करें।<sup>[[16]](#references)</sup>

```bash
sudo tcpdump -i lo -w /tmp/tls.pcap 'tcp port 8443'
```

फिर `/tmp/tls.pcap` और `/tmp/sslkeys.log` को Wireshark में लोड करें। यह तभी काम करता है, जब क्लाइंट लाइब्रेरी NSS-शैली की कुंजी लॉगिंग का समर्थन करती हो और कनेक्शन बनने से पहले आप वातावरण सेट कर सकें।<sup>[[20]](#references)[[21]](#references)</sup>

## <span class="translation-source-anchor" id="unix-socket-interaction-and-command-injection"></span>Unix सॉकेट इंटरैक्शन और कमांड इंजेक्शन

Unix सॉकेट स्थानीय IPC एंडपॉइंट होते हैं।<sup>[[5]](#references)</sup> वे HTTP API, कस्टम प्रोटोकॉल या असुरक्षित कमांड हैंडलर उपलब्ध करा सकते हैं।<sup>[[12]](#references)[[14]](#references)</sup>

ग्रुप को लिखने की अनुमति वाला रूट-स्वामित्व वाला सॉकेट एक प्राधिकरण सीमा है, अपने-आप में कोई भेद्यता नहीं। जोखिम निर्धारित करने से पहले, मौजूदा खाते के साथ उसके ग्रुप और मोड की तुलना करें, सुनने वाली प्रोसेस की पहचान करें और जाँचें कि वह क्लाइंट से क्या स्वीकार करती है। खास तौर पर, सबमिट किए गए PHP को चलाने वाली विशेषाधिकार-प्राप्त सेवा दूसरी सीमा पार कर सकती है, अगर वह कॉलर द्वारा चुने गए `php.ini` पथ पर भी भरोसा करती हो या कॉलर को `disable_functions` अथवा `open_basedir` बदलने देती हो; प्रभावी कॉन्फ़िगरेशन और सेवा के सत्यापन पथ की जाँच करें। [PHP कॉन्फ़िगरेशन गाइड](../../network-services-pentesting/pentesting-web/php-tricks-esp/php-useful-functions-disable_functions-open_basedir-bypass/README.md) में इन डायरेक्टिव के बारे में बताया गया है। केवल सॉकेट मेटाडेटा से कोड निष्पादन की पुष्टि नहीं होती।

सॉकेट खोजें।<sup>[[1]](#references)[[5]](#references)</sup>

```bash
ss -lnx
find /run /var/run /tmp -type s -ls 2>/dev/null
```

Unix सॉकेट पर HTTP के साथ इंटरैक्ट करें।<sup>[[14]](#references)</sup>

```bash
curl --unix-socket /run/app/app.sock http://localhost/
curl --unix-socket /run/app/app.sock -i http://localhost/admin
```

रॉ सॉकेट के साथ इंटरैक्ट करें।<sup>[[12]](#references)[[13]](#references)</sup>

```bash
printf 'status\n' | socat - UNIX-CONNECT:/run/app/app.sock
printf 'help\n' | nc -U /run/app/app.sock
```

अगर उपयोगकर्ता-नियंत्रित सॉकेट इनपुट शेल या विशेषाधिकार-प्राप्त हेल्पर को दिया जाता है, तो इससे कमांड इंजेक्शन हो सकता है।<sup>[[26]](#references)</sup> केंद्रित उदाहरण के लिए [सॉकेट कमांड इंजेक्शन](socket-command-injection.md) देखें।

## <span class="translation-source-anchor" id="nftables-review-and-authorized-rule-changes"></span>nftables की समीक्षा और अधिकृत नियम परिवर्तन

स्थानीय फ़ायरवॉल नियम यह समझा सकते हैं कि कोई सेवा स्थानीय रूप से दिखाई देती है, लेकिन दूरस्थ रूप से अवरुद्ध क्यों है, या कोई उच्च पोर्ट एक इंटरफ़ेस से पहुँच से बाहर क्यों दिखता है।<sup>[[22]](#references)</sup>

नियमों की समीक्षा करें।<sup>[[22]](#references)</sup>

```bash
sudo nft list ruleset
sudo nft list tables
sudo nft list chains
```

लक्ष्य पोर्ट को प्रभावित करने वाले ड्रॉप नियम खोजें।<sup>[[22]](#references)</sup>

```bash
sudo nft list ruleset | grep -Ei 'drop|reject|dport|tcp|udp'
```

अधिकृत लैब में, हैंडल के आधार पर किसी विशिष्ट अवरोधक नियम को हटाएँ।<sup>[[22]](#references)</sup>

```bash
sudo nft -a list chain inet filter input
sudo nft delete rule inet filter input handle <handle>
```

पूरी टेबल खाली करने के बजाय सटीक हैंडल को हटाना बेहतर है। तरीका यह है कि व्यवहार का कारण बनने वाले सटीक फ़िल्टर की पहचान करें और केवल उसी नियम को बदलें।<sup>[[22]](#references)</sup>

## <span class="translation-source-anchor" id="quick-workflow"></span>त्वरित कार्यप्रवाह

```bash
ss -lntup
ss -lnx
ip -br addr
ip route
nmap -sT -Pn --open 127.0.0.1
find /run /var/run /tmp -type s -ls 2>/dev/null
sudo nft list ruleset 2>/dev/null | head -n 80
```

उन सेवाओं को प्राथमिकता दें जो केवल स्थानीय रूप से उपलब्ध हों, अधिक विशेषाधिकार प्राप्त उपयोगकर्ता के रूप में चलती हों, एडमिन/डीबग फ़ंक्शन उजागर करती हों, या लूपबैक/कंटेनर-नेटवर्क क्लाइंट पर भरोसा करती हों।



## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [ss(8) — Linux मैनुअल पृष्ठ](https://man7.org/linux/man-pages/man8/ss.8.html)
- [2] [ip(8) — Linux मैनुअल पृष्ठ](https://man7.org/linux/man-pages/man8/ip.8.html)
- [3] [ip(7) — Linux मैनुअल पृष्ठ](https://man7.org/linux/man-pages/man7/ip.7.html)
- [4] [RFC 4291: IP संस्करण 6 की एड्रेसिंग आर्किटेक्चर](https://www.rfc-editor.org/info/rfc4291/)
- [5] [unix(7) — Linux मैनुअल पृष्ठ](https://man7.org/linux/man-pages/man7/unix.7.html)
- [6] [रीडायरेक्शन (Bash संदर्भ मैनुअल)](https://www.gnu.org/s/bash/manual/html_node/Redirections.html)
- [7] [timeout आह्वान (GNU Coreutils)](https://www.gnu.org/s/coreutils/timeout)
- [8] [पोर्ट स्कैनिंग तकनीकें (Nmap संदर्भ मार्गदर्शिका)](https://nmap.org/book/man-port-scanning-techniques.html)
- [9] [होस्ट डिस्कवरी (Nmap संदर्भ मार्गदर्शिका)](https://nmap.org/book/man-host-discovery.html)
- [10] [पोर्ट विनिर्देशन और स्कैन क्रम (Nmap संदर्भ मार्गदर्शिका)](https://nmap.org/book/man-port-specification.html)
- [11] [ssh(1) — Linux मैनुअल पृष्ठ](https://man7.org/linux/man-pages/man1/ssh.1.html)
- [12] [socat(1) — Linux मैनुअल पृष्ठ](https://www.man7.org/linux/man-pages/man1/socat.1.html)
- [13] [nc(1) — OpenBSD मैनुअल पृष्ठ](https://man.openbsd.org/nc.1)
- [14] [curl command line tool manual](https://curl.se/docs/manpage.html?category=23)
- [15] [openssl-s_client — OpenSSL दस्तावेज़](https://docs.openssl.org/3.0/man1/openssl-s_client/)
- [16] [tcpdump(8) — Linux मैनुअल पृष्ठ](https://man7.org/linux/man-pages/man8/tcpdump.8.html)
- [17] [RFC 7617: 'Basic' HTTP प्रमाणीकरण योजना](https://www.rfc-editor.org/rfc/rfc7617.html)
- [18] [base64 आह्वान (GNU Coreutils)](https://www.gnu.org/software/coreutils/manual/html_node/base64-invocation.html)
- [19] [openssl-env — OpenSSL दस्तावेज़](https://docs.openssl.org/master/man7/openssl-env/)
- [20] [TLS — Wireshark विकी](https://wiki.wireshark.org/tls)
- [21] [Wireshark उपयोगकर्ता मार्गदर्शिका](https://www.wireshark.org/docs/wsug_html/)
- [22] [nftables मैनुअल](https://netfilter.org/projects/nftables/manpage.html)
- [23] [निजी इंटरनेट के लिए पता आवंटन (RFC 1918)](https://www.rfc-editor.org/rfc/rfc1918.html)
- [24] [ip-link(8) — Linux मैनुअल पेज](https://man7.org/linux/man-pages/man8/ip-link.8.html)
- [25] [OAuth 2.0 प्राधिकरण फ़्रेमवर्क: बेयरर टोकन का उपयोग (RFC 6750)](https://www.rfc-editor.org/rfc/rfc6750.html)
- [26] [CWE-78: OS कमांड में उपयोग किए गए विशेष तत्वों का अनुचित निष्प्रभावीकरण](https://cwe.mitre.org/data/definitions/78.html)
- [27] [aiohttp अनुरक्षक की सलाह: follow_symlinks के साथ स्थिर रूट ट्रैवर्सल](https://github.com/aio-libs/aiohttp/security/advisories/GHSA-5h86-8mv2-jq9f)
- [28] [HTB: DevHub — systemd और प्रक्रिया तर्कों के माध्यम से Jupyter टोकन उजागर](https://0xdf.gitlab.io/2026/10/10/htb-devhub.html)
- [29] [systemd.socket — सॉकेट यूनिट कॉन्फ़िगरेशन](https://www.freedesktop.org/software/systemd/man/latest/systemd.socket.html)
- [30] [systemctl — यूनिट, सॉकेट और लोड किए गए गुणों का निरीक्षण](https://www.freedesktop.org/software/systemd/man/latest/systemctl.html)
- [31] [systemd.exec — नेटवर्क नेमस्पेस और एड्रेस-फ़ैमिली प्रतिबंध](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html)
- [32] [systemd.resource-control — सॉकेट और सेवा IP एक्सेस सूचियाँ](https://www.freedesktop.org/software/systemd/man/latest/systemd.resource-control.html)
- [33] [Ubuntu: SSHd अब सॉकेट-आधारित सक्रियण का उपयोग करता है](https://discourse.ubuntu.com/t/sshd-now-uses-socket-based-activation-ubuntu-22-10-and-later/30189)
- [34] [Linux Audit: RestrictAddressFamilies सेटिंग](https://linux-audit.com/systemd/settings/units/restrictaddressfamilies/)
{{#include ../../banners/hacktricks-training.md}}
