# <span class="translation-source-anchor" id="pcap-inspection"></span>Pcap का निरीक्षण

{{#include ../../../banners/hacktricks-training.md}}

> [!TIP]
> **PCAP** और **PCAPNG** अलग-अलग कैप्चर फ़ॉर्मैट हैं; **PCAPNG, PCAP का एक लचीला और विस्तार योग्य उत्तराधिकारी है**, लेकिन अलग-अलग टूल में इसका समर्थन अलग-अलग होता है। यदि कोई टूल PCAPNG नहीं पढ़ सकता, तो इसे Wireshark या किसी अन्य संगत टूल से PCAP में बदलें।<sup>[[1]](#references)[[15]](#references)</sup>

## <span class="translation-source-anchor" id="online-tools-for-pcaps"></span>pcap के लिए ऑनलाइन टूल

- यदि आपके pcap का हेडर **क्षतिग्रस्त** है, तो इसे ठीक करने के लिए **मरम्मत** करने का प्रयास करें: [http://f00l.de/hacking/**pcapfix.php**](http://f00l.de/hacking/pcapfix.php)।<sup>[[2]](#references)</sup>
- [**PacketTotal**](https://packettotal.com) में pcap के अंदर **मैलवेयर** खोजें और **जानकारी** निकालें।<sup>[[16]](#references)</sup>
- [**www.virustotal.com**](https://www.virustotal.com) का उपयोग करके **दुर्भावनापूर्ण गतिविधि** खोजें और [**www.hybrid-analysis.com**](https://www.hybrid-analysis.com)।<sup>[[3]](#references)[[4]](#references)</sup>
- **ब्राउज़र से सीधे pcap का पूरा विश्लेषण करें** [**https://apackets.com/**](https://apackets.com/)।<sup>[[5]](#references)</sup>
- **ब्राउज़र से स्थानीय पार्सिंग के साथ पूरा pcap/PCAPNG विश्लेषण** [**https://pcapdecoder.com/**](https://pcapdecoder.com/online-pcap-analyzer/) में।

## <span class="translation-source-anchor" id="extract-information"></span>जानकारी निकालें

आँकड़े, फ़ाइलें आदि निकालने के लिए निम्नलिखित टूल उपयोगी हैं।

### Wireshark

> [!TIP]
> **यदि आप PCAP का विश्लेषण करने जा रहे हैं, तो आपको मूल रूप से Wireshark का उपयोग करना आना चाहिए**

Wireshark की कुछ तरकीबें यहाँ मिलेंगी:


{{#ref}}
wireshark-tricks.md
{{#endref}}

### [**https://apackets.com/**](https://apackets.com/)

ब्राउज़र से pcap का विश्लेषण।<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="xplico-framework"></span>Xplico फ़्रेमवर्क

[**Xplico**](https://github.com/xplico/xplico) एक यूनिक्स-जैसा नेटवर्क फ़ॉरेंसिक्स टूल है, जो PCAP फ़ाइलों को डिकोड करता है और POP/IMAP/SMTP से ईमेल, HTTP सामग्री, SIP VoIP कॉल, FTP डेटा और TFTP डेटा निकाल सकता है।<sup>[[6]](#references)</sup>

**इंस्टॉल करें**

```bash
sudo bash -c 'echo "deb http://repo.xplico.org/ $(lsb_release -s -c) main" /etc/apt/sources.list'
sudo apt-key adv --keyserver keyserver.ubuntu.com --recv-keys 791C25CE
sudo apt-get update
sudo apt-get install xplico
```

**चलाएँ**

```
/etc/init.d/apache2 restart
/etc/init.d/xplico start
```

_**127.0.0.1:9876**_ पर _**xplico:xplico**_ क्रेडेंशियल से पहुँचें

फिर **नया केस** बनाएँ, उस केस के अंदर **नया सत्र** बनाएँ और **pcap फ़ाइल अपलोड** करें।

### NetworkMiner

Xplico की तरह, [**NetworkMiner**](https://www.netresec.com/?page=NetworkMiner) फ़ाइलें, चित्र, ईमेल और पासवर्ड जैसी सामग्री निकालने के लिए PCAP ट्रैफ़िक का विश्लेषण करता है और होस्ट की जानकारी एकत्र करता है; इसका मुफ़्त संस्करण मुख्य रूप से Windows के लिए है।<sup>[[7]](#references)</sup>

### NetWitness Investigator

आप [**NetWitness Investigator यहाँ से डाउनलोड कर सकते हैं**](https://www.rsa.com/en-us/contact-us/netwitness-investigator-freeware) **(यह Windows में काम करता है)**।\
विक्रेता इस मुफ़्त सॉफ़्टवेयर को दुर्भावनापूर्ण गतिविधियों की प्रारंभिक जाँच के लिए एक इंटरैक्टिव नेटवर्क-सत्र विश्लेषण टूल के रूप में वर्णित करता है और फ़िलहाल संपर्क फ़ॉर्म के ज़रिए इसका उपयोग उपलब्ध कराता है।<sup>[[8]](#references)</sup>

### [BruteShark](https://github.com/odedshimon/BruteShark)

BruteShark के प्रलेखित मॉड्यूल HTTP, FTP, Telnet, IMAP और SMTP से क्रेडेंशियल पार्स कर सकते हैं; Hashcat के लिए Kerberos, NTLM, CRAM-MD5 और HTTP-Digest प्रमाणीकरण हैश निर्यात कर सकते हैं; नेटवर्क नोड और उपयोगकर्ताओं का मानचित्र बना सकते हैं; DNS क्वेरी निकाल सकते हैं; TCP/UDP सत्रों का पुनर्निर्माण कर सकते हैं; और फ़ाइलें निकाल सकते हैं।<sup>[[9]](#references)</sup>

### Capinfos

Wireshark का `capinfos` डिफ़ॉल्ट रूप से कैप्चर फ़ाइल की विस्तृत रिपोर्ट प्रिंट करता है।<sup>[[10]](#references)</sup>

```
capinfos capture.pcap
```

### Ngrep

`ngrep` रेगुलर एक्सप्रेशन के साथ पैकेट पेलोड खोजता है और BPF फ़िल्टर स्वीकार करता है; `-I` pcap-संगत कैप्चर फ़ाइल पढ़ता है।<sup>[[11]](#references)</sup> उदाहरण में इन सुविधाओं को मिलाकर चुने हुए ट्रैफ़िक में HTTP अनुरोध खोजा गया है।

```bash
ngrep -I packets.pcap "^GET" "port 80 and tcp and host 192.168 and dst host 192.168 and src host 192.168"
```

### <span class="translation-source-anchor" id="carving"></span>कार्विंग

pcap से फ़ाइलें और जानकारी निकालने के लिए आम कार्विंग तकनीकों का उपयोग करना उपयोगी हो सकता है:


{{#ref}}
../partitions-file-systems-carving/file-data-carving-recovery-tools.md
{{#endref}}

### <span class="translation-source-anchor" id="capturing-credentials"></span>क्रेडेंशियल कैप्चर करना

आप किसी संग्रहीत PCAP फ़ाइल या लाइव इंटरफ़ेस से क्रेडेंशियल पार्स करने के लिए [PCredz](https://github.com/lgandx/PCredz) का उपयोग कर सकते हैं।<sup>[[12]](#references)</sup>

## <span class="translation-source-anchor" id="check-exploitsmalware"></span>एक्सप्लॉइट/मैलवेयर की जाँच करें

### Suricata

**इंस्टॉल और सेटअप करें**

```
apt-get install suricata
apt-get install oinkmaster
echo "url = http://rules.emergingthreats.net/open/suricata/emerging.rules.tar.gz" >> /etc/oinkmaster.conf
oinkmaster -C /etc/oinkmaster.conf -o /etc/suricata/rules
```

**pcap की जाँच करें**

Suricata का `-r` विकल्प PCAP को ऑफ़लाइन मोड में फिर से चलाता है; इस उदाहरण में, `-k none` चेकसम जाँच अक्षम करता है, `-v` लॉगिंग बढ़ाता है, और `-l` लॉग डायरेक्टरी चुनता है।<sup>[[13]](#references)</sup>

```
suricata -r packets.pcap -c /etc/suricata/suricata.yaml -k none -v -l log
```

लाइव-इंटरफ़ेस सेटअप, इनलाइन IPS कॉन्फ़िगरेशन और सिग्नेचर सिंटैक्स के लिए, [Suricata इंस्टॉलेशन और नियम](../../../linux-hardening/network-information/iptables-and-suricata.md#suricata) देखें। ऑफ़लाइन PCAP वर्कफ़्लो ऊपर यथावत है।

### YaraPcap

[**YaraPCAP**](https://github.com/kevthehermit/YaraPcap) PCAP फ़ाइलों से HTTP स्ट्रीम संसाधित करता है, वैकल्पिक रूप से gzip स्ट्रीम को डीकंप्रेस करता है, निकाली गई फ़ाइलों को YARA से स्कैन करता है, `report.txt` लिखता है और मेल खाने वाली फ़ाइलों को किसी डायरेक्टरी में सहेज सकता है।<sup>[[14]](#references)</sup>

### <span class="translation-source-anchor" id="malware-analysis"></span>मैलवेयर विश्लेषण

देखें कि क्या आपको किसी ज्ञात मैलवेयर का फ़िंगरप्रिंट मिल सकता है:


{{#ref}}
../malware-analysis.md
{{#endref}}

## Zeek

PCAP के बजाय संरचित लॉग के लिए, [Zeek और RITA कनेक्शन विश्लेषण](../network-log-analysis.md#connection-durations-counts-and-beacons) और [DNS लॉग विश्लेषण](../network-log-analysis.md#dns-queries-record-types-and-domains) का उपयोग करें।

## <span class="translation-source-anchor" id="other-pcap-analysis-tricks"></span>pcap विश्लेषण की अन्य तरकीबें

**अनएन्क्रिप्टेड DNSCat डेटा-चोरी** वाले कैप्चर के लिए [DNSCat क्वेरी डिकोडिंग और स्ट्रीम रिकवरी](dnscat-exfiltration.md) देखें। DNSCat टनल सेटअप एक अलग कार्य है।

{{#ref}}
wifi-pcap-analysis.md
{{#endref}}


{{#ref}}
usb-keystrokes.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [Wireshark उपयोगकर्ता मार्गदर्शिका: कैप्चर फ़ाइलें खोलें](https://www.wireshark.org/docs/wsug_html_chunked/ChIOOpenSection.html)
- [2] [pcapfix - ऑनलाइन pcap / pcapng मरम्मत सेवा](https://f00l.de/hacking/pcapfix.php)
- [3] [VirusTotal API v3 का अवलोकन](https://docs.virustotal.com/reference/overview)
- [4] [हाइब्रिड विश्लेषण](https://www.hybrid-analysis.com/)
- [5] [A-Packets PCAP विश्लेषक](https://apackets.com/)
- [6] [Xplico - परिचय](https://www.xplico.org/about)
- [7] [NetworkMiner](https://www.netresec.com/?page=NetworkMiner)
- [8] [NetWitness Investigator निःशुल्क सॉफ़्टवेयर](https://www.netwitness.com/contact-us/netwitness-investigator-freeware/)
- [9] [BruteShark रिपॉज़िटरी](https://github.com/odedshimon/BruteShark)
- [10] [Wireshark `capinfos` मैनुअल](https://www.wireshark.org/docs/man-pages/capinfos.html)
- [11] [ngrep दस्तावेज़](https://ngrep.sourceforge.net/usage.html)
- [12] [PCredz रिपॉज़िटरी](https://github.com/lgandx/PCredz)
- [13] [Suricata कमांड-लाइन विकल्प](https://docs.suricata.io/en/latest/command-line-options.html)
- [14] [YaraPcap रिपॉज़िटरी](https://github.com/kevthehermit/YaraPcap)
- [15] [Wireshark `editcap` दस्तावेज़](https://www.wireshark.org/docs/wsug_html_chunked/AppToolseditcap.html)
- [16] [PacketTotal Upload API की घोषणा](https://medium.com/packettotal/the-packettotal-upload-api-26f48e53f0ee)

{{#include ../../../banners/hacktricks-training.md}}
