# <span class="translation-source-anchor" id="iptables-firewall-and-suricata-idsips"></span>Iptables फ़ायरवॉल और Suricata IDS/IPS

{{#include ../../banners/hacktricks-training.md}}

Linux पैकेट फ़िल्टरिंग और इनलाइन निरीक्षण के लिए, नीचे दिए गए iptables और Suricata अनुभागों का उपयोग करें। होस्ट की पहुँच-योग्यता के लिए, पहले [फ़ायरवॉल और आउटबाउंड ट्रैफ़िक की जाँच](traffic-capture-and-firewall-egress.md#identify-firewall-layers) करें; सहेजे गए कैप्चर के लिए, [ऑफ़लाइन Suricata PCAP निरीक्षण](../../generic-methodologies-and-resources/basic-forensic-methodology/pcap-inspection/README.md#suricata) का उपयोग करें।

## Iptables

### <span class="translation-source-anchor" id="chains"></span>चेन

iptables में, हर चेन पैकेट से मेल खाने वाले नियमों की क्रमवार सूची होती है। डिफ़ॉल्ट `filter` तालिका में अंतर्निहित `INPUT`, `FORWARD` और `OUTPUT` चेन होती हैं; कर्नेल कॉन्फ़िगरेशन और लोड किए गए मॉड्यूल के आधार पर `nat` जैसी अन्य तालिकाएँ भी उपलब्ध हो सकती हैं।<sup>[[1]](#references)</sup>

- **इनपुट चेन**: आने वाले कनेक्शनों के व्यवहार को प्रबंधित करने के लिए उपयोग की जाती है।
- **फ़ॉरवर्ड चेन**: उन आने वाले कनेक्शनों को संभालने के लिए उपयोग की जाती है जो स्थानीय सिस्टम के लिए नहीं होते। यह उन डिवाइसों के लिए सामान्य है जो राउटर के रूप में काम करते हैं, जहाँ प्राप्त डेटा को किसी अन्य गंतव्य तक अग्रेषित किया जाना होता है। यह चेन मुख्य रूप से तब प्रासंगिक होती है जब सिस्टम रूटिंग, NAT या इसी तरह की गतिविधियों में शामिल हो।
- **आउटपुट चेन**: बाहर जाने वाले कनेक्शनों को नियंत्रित करने के लिए समर्पित है।

ये चेन नेटवर्क ट्रैफ़िक का व्यवस्थित प्रसंस्करण सुनिश्चित करती हैं, जिससे सिस्टम में आने वाले, उसके भीतर से गुजरने वाले और उससे बाहर जाने वाले डेटा के प्रवाह को नियंत्रित करने वाले विस्तृत नियम तय किए जा सकते हैं।

स्ट्रिंग-मिलान वाले उदाहरण मानक `string` मैच का उपयोग करते हैं; जब तक `--icase` न दिया जाए, मिलान केस-संवेदी होता है, और `--algo` BM या KMP खोज रणनीति चुनता है।<sup>[[2]](#references)</sup>

```bash
# Delete all rules
iptables -F

# List all rules
iptables -L
iptables -S

# Block IP addresses & ports
iptables -I INPUT -s ip1,ip2,ip3 -j DROP
iptables -I INPUT -p tcp --dport 443 -j DROP
iptables -I INPUT -s ip1,ip2 -p tcp --dport 443 -j DROP

# String based drop
## Strings are case sensitive (pretty easy to bypass if you want to check an SQLi for example)
iptables -I INPUT -p tcp --dport <port_listening> -m string --algo bm --string '<payload>' -j DROP
iptables -I OUTPUT -p tcp --sport <port_listening> -m string --algo bm --string 'CTF{' -j DROP
## You can also check for the hex, base64 and double base64 of the expected CTF flag chars

# Drop every input port except some
iptables -P INPUT DROP # Default to drop
iptables -I INPUT -p tcp --dport 8000 -j ACCEPT
iptables -I INPUT -p tcp --dport 443 -j ACCEPT


# Persist Iptables
## Debian/Ubuntu:
apt-get install iptables-persistent
iptables-save > /etc/iptables/rules.v4
ip6tables-save > /etc/iptables/rules.v6
iptables-restore < /etc/iptables/rules.v4
##RHEL/CentOS:
iptables-save > /etc/sysconfig/iptables
ip6tables-save > /etc/sysconfig/ip6tables
iptables-restore < /etc/sysconfig/iptables
```

### <span class="translation-source-anchor" id="loopback-connection-state-and-default-policies"></span>लूपबैक, कनेक्शन स्थिति और डिफ़ॉल्ट नीतियाँ

```bash
#Delete curent rules and chains
iptables --flush
iptables --delete-chain

#allow loopback
iptables -A INPUT -i lo -j ACCEPT
iptables -A OUTPUT -o lo -j ACCEPT

#drop ICMP
iptables -A INPUT -p icmp -m icmp --icmp-type any -j DROP
iptables -A OUTPUT -p icmp -j DROP

#allow established connections
iptables -A INPUT -m state --state RELATED,ESTABLISHED -j ACCEPT

#allow ssh, http, https, dns
iptables -A INPUT -s 10.10.10.10/24 -p tcp -m tcp --dport 22 -j ACCEPT
iptables -A INPUT -p tcp -m state --state NEW -m tcp --dport 80 -j ACCEPT
iptables -A INPUT -p tcp -m state --state NEW -m tcp --dport 443 -j ACCEPT
iptables -A INPUT -p udp -m udp --sport 53 -j ACCEPT
iptables -A INPUT -p tcp -m tcp --sport 53 -j ACCEPT
iptables -A OUTPUT -p udp -m udp --dport 53 -j ACCEPT
iptables -A OUTPUT -p tcp -m tcp --dport 53 -j ACCEPT

#default policies
iptables -P INPUT DROP
iptables -P FORWARD ACCEPT
iptables -P OUTPUT ACCEPT
```

## Suricata

### <span class="translation-source-anchor" id="install--config"></span>इंस्टॉल और कॉन्फ़िगरेशन

नीचे दिए गए पैकेज कमांड वितरण और रिलीज़ के अनुसार अलग-अलग होते हैं; आधिकारिक इंस्टॉलेशन गाइड में Ubuntu PPA, Debian बैकपोर्ट, RPM पैकेज और systemd सेवा प्रबंधन का विवरण है।<sup>[[3]](#references)</sup>

```bash
# Package installation details vary by distribution and release; see References.
# Ubuntu
add-apt-repository ppa:oisf/suricata-stable
apt-get update
apt-get install suricata

# Debian
echo "deb http://http.debian.net/debian buster-backports main" > \
    /etc/apt/sources.list.d/backports.list
apt-get update
apt-get install suricata -t buster-backports

# CentOS
yum install epel-release
yum install suricata

# Get rules
suricata-update update-sources
suricata-update list-sources #List sources of the rules
suricata-update enable-source et/open #Add et/open rulesets
suricata-update
## To use the dowloaded rules update the following line in /etc/suricata/suricata.yaml
default-rule-path: /var/lib/suricata/rules
rule-files:
  - suricata.rules

# Run
## Add rules in /etc/suricata/rules/suricata.rules
systemctl start suricata
suricata -c /etc/suricata/suricata.yaml -i eth0


# Reload rules
suricatasc -c ruleset-reload-nonblocking

# Validate suricata config
suricata -T -c /etc/suricata/suricata.yaml -v

# Configure Suricata as an IPS
## Config drop to generate alerts
## Search for the following lines in /etc/suricata/suricata.yaml and remove comments:
- drop:
    alerts: yes
    flows: all

## Forward all packages to the queue where suricata can act as IPS
iptables -I INPUT -j NFQUEUE
iptables -I OUTPUT -j NFQUEUE

## Start suricata in IPS mode
suricata -c /etc/suricata/suricata.yaml  -q 0
### or modify the service config file as:
systemctl edit suricata.service

[Service]
ExecStart=
ExecStart=/usr/bin/suricata -c /etc/suricata/suricata.yaml --pidfile /run/suricata.pid -q 0 -vvv
Type=simple

systemctl daemon-reload
```

`suricata-update` का क्रम नियम स्रोतों को प्राप्त करने, सूचीबद्ध करने, सक्षम करने और लोड करने के लिए Suricata के दस्तावेज़ीकृत कार्यप्रवाह का अनुसरण करता है।<sup>[[4]](#references)</sup> ऊपर दिया गया `suricatasc` कमांड Unix सॉकेट के माध्यम से नियमों को पुनः लोड करने का दस्तावेज़ीकृत, गैर-अवरोधक तरीका है।<sup>[[8]](#references)</sup> NFQUEUE नियम स्थानीय इनपुट/आउटपुट ट्रैफ़िक को Suricata तक भेजते हैं, जबकि `-q 0` इनलाइन प्रसंस्करण के लिए क्यू 0 चुनता है।<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="rules-definitions"></span>नियमों की परिभाषाएँ

Suricata के नियम/सिग्नेचर के तीन भाग होते हैं।<sup>[[5]](#references)</sup>

- **क्रिया** बताती है कि सिग्नेचर से मेल होने पर क्या होता है।
- **हेडर** प्रोटोकॉल, IP पते, पोर्ट और दिशा चुनता है।
- **नियम विकल्प** मिलान से जुड़ी विशिष्ट जानकारी तय करते हैं।

```bash
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"HTTP GET Request Containing Rule in URI"; flow:established,to_server; http.method; content:"GET"; http.uri; content:"rule"; fast_pattern; classtype:bad-unknown; sid:123; rev:1;)
```

#### <span class="translation-source-anchor" id="valid-actions-are"></span>**मान्य कार्रवाइयाँ हैं**

- alert - अलर्ट जनरेट करना
- pass - पैकेट की आगे की जाँच रोकना
- **drop** - पैकेट छोड़ना और अलर्ट जनरेट करना
- **reject** - मिलान करने वाले पैकेट के प्रेषक को RST/ICMP unreachable त्रुटि भेजना।
- rejectsrc - ठीक _reject_ की तरह
- rejectdst - मिलान करने वाले पैकेट के प्राप्तकर्ता को RST/ICMP त्रुटि पैकेट भेजना।
- rejectboth - बातचीत के दोनों पक्षों को RST/ICMP त्रुटि पैकेट भेजना।

#### <span class="translation-source-anchor" id="protocols"></span>**प्रोटोकॉल**

- tcp (tcp ट्रैफ़िक के लिए)
- udp
- icmp
- ip (ip का अर्थ है ‘सभी’ या ‘कोई भी’)
- _लेयर 7 प्रोटोकॉल_: http, ftp, tls, smb, dns, ssh और अन्य।<sup>[[5]](#references)</sup>

#### <span class="translation-source-anchor" id="source-and-destination-addresses"></span>स्रोत और गंतव्य पते

Suricata IP रेंज, निषेध और समूहित पता सूचियों का समर्थन करता है।<sup>[[5]](#references)</sup>

| उदाहरण                       | अर्थ                                  |
| ----------------------------- | ---------------------------------------- |
| ! 1.1.1.1                     | 1.1.1.1 को छोड़कर सभी IP पते             |
| !\[1.1.1.1, 1.1.1.2]          | 1.1.1.1 और 1.1.1.2 को छोड़कर सभी IP पते |
| $HOME_NET                     | yaml में HOME_NET की आपकी सेटिंग         |
| \[$EXTERNAL\_NET, !$HOME_NET] | EXTERNAL_NET और HOME_NET नहीं            |
| \[10.0.0.0/24, !10.0.0.5]     | 10.0.0.0/24, लेकिन 10.0.0.5 को छोड़कर          |

#### <span class="translation-source-anchor" id="source-and-destination-ports"></span>स्रोत और गंतव्य पोर्ट

Suricata पोर्ट रेंज, निषेध और पोर्टों की सूचियों का समर्थन करता है।<sup>[[5]](#references)</sup>

| उदाहरण         | अर्थ                                |
| --------------- | -------------------------------------- |
| कोई भी             | कोई भी पता                            |
| \[80, 81, 82]   | पोर्ट 80, 81 और 82                     |
| \[80: 82]       | 80 से 82 तक की रेंज                  |
| \[1024: ]       | 1024 से उच्चतम पोर्ट नंबर तक |
| !80             | 80 को छोड़कर हर पोर्ट                      |
| \[80:100,!99]   | 80 से 100 तक की रेंज, लेकिन 99 को छोड़कर |
| \[1:80,!\[2,4]] | 1-80 तक की रेंज, लेकिन पोर्ट 2 और 4 को छोड़कर  |

#### <span class="translation-source-anchor" id="direction"></span>दिशा

Suricata नियमों में मूल्यांकित किए जा रहे संचार की दिशा निर्दिष्ट की जा सकती है।<sup>[[5]](#references)</sup>

```
source -> destination
source <> destination  (both directions)
```

#### <span class="translation-source-anchor" id="keywords"></span>कीवर्ड

नीचे दिए गए उदाहरण Suricata के नियम कीवर्ड का उपयोग करते हैं, जिनमें मेटाडेटा, IP, ICMP, पेलोड और एप्लिकेशन-लेयर विकल्प शामिल हैं; आधिकारिक नियम दस्तावेज़ में इन श्रेणियों और उनके सिंटैक्स की सूची दी गई है।<sup>[[6]](#references)[[9]](#references)</sup>

```bash
# Meta Keywords
msg: "description"; #Set a description to the rule
sid:123 #Set a unique ID to the rule
rev:1 #Rule revision number
config classification: not-suspicious,Not Suspicious Traffic,3 #Classify
reference: url, www.info.com #Reference
priority:1; #Set a priority
metadata: key value, key value; #Extra metadata

# Filter by geolocation
geoip: src,RU;

# ICMP type & Code
itype:<10;
icode:0

# Filter by string
content: "something"
content: |61 61 61| #Hex: AAA
content: "http|3A|//" #Mix string and hex
content: "abc"; nocase; #Case insensitive
reject tcp any any -> any any (msg: "php-rce"; content: "eval"; nocase; metadata: tag php-rce; sid:101; rev: 1;)

# Replaces string
## Content and replace string must have the same length
## The replace modifier is IPS-only and operates on individual packets
content:"abc"; replace: "def"
alert tcp any any -> any any (msg: "flag replace"; content: "CTF{a6st"; replace: "CTF{u798"; nocase; sid:100; rev: 1;)
## The replace works in both input and output packets
## But it only modifies the first match

# Filter by regex
pcre:"/<regex>/opts"
pcre:"/NICK .*USA.*[0-9]{3,}/i"
drop tcp any any -> any any (msg:"regex"; pcre:"/CTF\{[\w]{3}/i"; sid:10001;)

# Other examples
## Drop by port
drop tcp any any -> any 8000 (msg:"8000 port"; sid:1000;)
```

## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [iptables(8) — Linux मैनुअल पृष्ठ](https://man7.org/linux/man-pages/man8/iptables.8.html)
- [2] [iptables-extensions(8) — Linux मैनुअल पृष्ठ](https://man7.org/linux/man-pages/man8/iptables-extensions.8.html)
- [3] [3. इंस्टॉलेशन — Suricata 7.0.14 दस्तावेज़](https://docs.suricata.io/en/suricata-7.0.14/install.html)
- [4] [9.1. Suricata-Update के साथ नियम प्रबंधन — Suricata 8.0.1 दस्तावेज़](https://docs.suricata.io/en/suricata-8.0.1/rule-management/suricata-update.html)
- [5] [8.1. नियमों का प्रारूप — Suricata 8.0.3 दस्तावेज़](https://docs.suricata.io/en/suricata-8.0.3/rules/intro.html)
- [6] [8.7. पेलोड कीवर्ड — Suricata 8.0.3 दस्तावेज़](https://docs.suricata.io/en/suricata-8.0.3/rules/payload-keywords.html)
- [7] [15. Linux के लिए IPS/inline सेट अप करना — Suricata 7.0.15 दस्तावेज़](https://docs.suricata.io/en/suricata-7.0.15/setting-up-ipsinline-for-linux.html)
- [8] [9.3. नियम पुनः लोड — Suricata 7.0.14 दस्तावेज़](https://docs.suricata.io/en/suricata-7.0.14/rule-management/rule-reload.html)
- [9] [8. Suricata नियम — Suricata 8.0.3 दस्तावेज़](https://docs.suricata.io/en/suricata-8.0.3/rules/index.html)

{{#include ../../banners/hacktricks-training.md}}
