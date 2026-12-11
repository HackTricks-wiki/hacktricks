# <span class="translation-source-anchor" id="pcap-inspection"></span>Pcap का निरीक्षण

{{#include ../../../banners/hacktricks-training.md}}

> [!TIP]
> **PCAP** और **PCAPNG** अलग-अलग कैप्चर फ़ॉर्मैट हैं; **PCAPNG, PCAP का एक लचीला और विस्तार योग्य उत्तराधिकारी है**, लेकिन अलग-अलग टूल में इसका समर्थन अलग-अलग होता है। यदि कोई टूल PCAPNG नहीं पढ़ सकता, तो Wireshark या किसी अन्य संगत टूल से उसे PCAP में बदलें।<sup>[[1]](#references)[[18]](#references)</sup>

## <span class="translation-source-anchor" id="online-tools-for-pcaps"></span>pcap के लिए ऑनलाइन टूल

- यदि आपके pcap का हेडर **क्षतिग्रस्त** है, तो इसे ठीक करने के लिए **मरम्मत** करने का प्रयास करें: [http://f00l.de/hacking/**pcapfix.php**](http://f00l.de/hacking/pcapfix.php)।<sup>[[2]](#references)</sup>
- [**PacketTotal**](https://packettotal.com) में pcap के भीतर **जानकारी** निकालें और **मैलवेयर** खोजें।<sup>[[19]](#references)</sup>
- [**www.virustotal.com**](https://www.virustotal.com) का उपयोग करके **दुर्भावनापूर्ण गतिविधि** खोजें और [**www.hybrid-analysis.com**](https://www.hybrid-analysis.com)।<sup>[[3]](#references)[[4]](#references)</sup>
- **ब्राउज़र से सीधे pcap का पूरा विश्लेषण करें** [**https://apackets.com/**](https://apackets.com/)।<sup>[[5]](#references)</sup>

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

### YaraPcap

[**YaraPCAP**](https://github.com/kevthehermit/YaraPcap) PCAP फ़ाइलों से HTTP स्ट्रीम संसाधित करता है, वैकल्पिक रूप से gzip स्ट्रीम को डीकंप्रेस करता है, निकाली गई फ़ाइलों को YARA से स्कैन करता है, `report.txt` लिखता है और मेल खाने वाली फ़ाइलों को किसी डायरेक्टरी में सहेज सकता है।<sup>[[14]](#references)</sup>

### <span class="translation-source-anchor" id="malware-analysis"></span>मैलवेयर विश्लेषण

देखें कि क्या आपको किसी ज्ञात मैलवेयर का फ़िंगरप्रिंट मिल सकता है:


{{#ref}}
../malware-analysis.md
{{#endref}}

## Zeek

> [Zeek](https://docs.zeek.org/en/master/about.html) एक निष्क्रिय, ओपन-सोर्स नेटवर्क ट्रैफ़िक विश्लेषक है, जिसका उपयोग नेटवर्क सुरक्षा मॉनिटर (NSM) के रूप में और व्यापक ट्रैफ़िक विश्लेषण के लिए किया जाता है, जिसमें प्रदर्शन मापन और समस्या निवारण शामिल हैं।<sup>[[15]](#references)</sup>

Zeek PCAP फ़ाइलों के बजाय संरचित लॉग बनाता है, इसलिए उन लॉग की जाँच के लिए `zeek-cut` जैसे लॉग-विश्लेषण टूल का उपयोग करें।<sup>[[15]](#references)[[16]](#references)</sup>

### <span class="translation-source-anchor" id="connections-info"></span>कनेक्शन की जानकारी

नीचे दिए गए उदाहरण TSV लॉग से नामित फ़ील्ड चुनने के लिए `zeek-cut` का उपयोग करते हैं, फिर कनेक्शनों की रैंकिंग और गिनती के लिए मानक Unix टूल का; लंबे कनेक्शन, बीकनिंग और DNS टनलिंग के विश्लेषण के लिए RITA, Zeek लॉग भी ग्रहण कर सकता है।<sup>[[16]](#references)[[17]](#references)</sup>

```bash
#Get info about longest connections (add "grep udp" to see only udp traffic)
#The longest connection might be of malware (constant reverse shell?)
cat conn.log | zeek-cut id.orig_h id.orig_p id.resp_h id.resp_p proto service duration | sort -nrk 7 | head -n 10

10.55.100.100   49778   65.52.108.225   443     tcp     -       86222.365445
10.55.100.107   56099   111.221.29.113  443     tcp     -       86220.126151
10.55.100.110   60168   40.77.229.82    443     tcp     -       86160.119664


#Improve the metrics by summing up the total duration time for connections that have the same destination IP and Port.
cat conn.log | zeek-cut id.orig_h id.resp_h id.resp_p proto duration | awk 'BEGIN{ FS="\t" } { arr[$1 FS $2 FS $3 FS $4] += $5 } END{ for (key in arr) printf "%s%s%s\n", key, FS, arr[key] }' | sort -nrk 5 | head -n 10

10.55.100.100   65.52.108.225   443     tcp     86222.4
10.55.100.107   111.221.29.113  443     tcp     86220.1
10.55.100.110   40.77.229.82    443     tcp     86160.1

#Get the number of connections summed up per each line
cat conn.log | zeek-cut id.orig_h id.resp_h duration | awk 'BEGIN{ FS="\t" } { arr[$1 FS $2] += $3; count[$1 FS $2] += 1 } END{ for (key in arr) printf "%s%s%s%s%s\n", key, FS, count[key], FS, arr[key] }' | sort -nrk 4 | head -n 10

10.55.100.100   65.52.108.225   1       86222.4
10.55.100.107   111.221.29.113  1       86220.1
10.55.100.110   40.77.229.82    134       86160.1

#Check if any IP is connecting to 1.1.1.1
cat conn.log | zeek-cut id.orig_h id.resp_h id.resp_p proto service | grep '1.1.1.1' | sort | uniq -c

#Get number of connections per source IP, dest IP and dest Port
cat conn.log | zeek-cut id.orig_h id.resp_h id.resp_p proto | awk 'BEGIN{ FS="\t" } { arr[$1 FS $2 FS $3 FS $4] += 1 } END{ for (key in arr) printf "%s%s%s\n", key, FS, arr[key] }' | sort -nrk 5 | head -n 10


# RITA
#Something similar can be done with the tool rita
rita show-long-connections -H --limit 10 zeek_logs

+---------------+----------------+--------------------------+----------------+
|   SOURCE IP   | DESTINATION IP | DSTPORT:PROTOCOL:SERVICE |    DURATION    |
+---------------+----------------+--------------------------+----------------+
| 10.55.100.100 | 65.52.108.225  | 443:tcp:-                | 23h57m2.3655s  |
| 10.55.100.107 | 111.221.29.113 | 443:tcp:-                | 23h57m0.1262s  |
| 10.55.100.110 | 40.77.229.82   | 443:tcp:-                | 23h56m0.1197s  |

#Get connections info from rita
rita show-beacons zeek_logs | head -n 10
Score,Source IP,Destination IP,Connections,Avg Bytes,Intvl Range,Size Range,Top Intvl,Top Size,Top Intvl Count,Top Size Count,Intvl Skew,Size Skew,Intvl Dispersion,Size Dispersion
1,192.168.88.2,165.227.88.15,108858,197,860,182,1,89,53341,108319,0,0,0,0
1,10.55.100.111,165.227.216.194,20054,92,29,52,1,52,7774,20053,0,0,0,0
0.838,10.55.200.10,205.251.194.64,210,69,29398,4,300,70,109,205,0,0,0,0
```

### <span class="translation-source-anchor" id="dns-info"></span>DNS की जानकारी

```bash
#Get info about each DNS request performed
cat dns.log | zeek-cut -c id.orig_h query qtype_name answers

#Get the number of times each domain was requested and get the top 10
cat dns.log | zeek-cut query | sort | uniq | rev | cut -d '.' -f 1-2 | rev | sort | uniq -c | sort -nr | head -n 10

#Get all the IPs
cat dns.log | zeek-cut id.orig_h query | grep 'example\.com' | cut -f 1 | sort | uniq -c

#Sort the most common DNS record request (should be A)
cat dns.log | zeek-cut qtype_name | sort | uniq -c | sort -nr

#See top DNS domain requested with rita
rita show-exploded-dns -H --limit 10 zeek_logs
```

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
- [15] [Zeek क्या है?](https://docs.zeek.org/en/master/about/what.html)
- [16] [Zeek लॉग ट्यूटोरियल](https://docs.zeek.org/en/master/tutorial/logs.html)
- [17] [RITA रिपॉज़िटरी](https://github.com/activecm/rita)
- [18] [Wireshark `editcap` दस्तावेज़](https://www.wireshark.org/docs/wsug_html_chunked/AppToolseditcap.html)
- [19] [PacketTotal Upload API की घोषणा](https://medium.com/packettotal/the-packettotal-upload-api-26f48e53f0ee)

{{#include ../../../banners/hacktricks-training.md}}
