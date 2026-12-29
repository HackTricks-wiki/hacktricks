# <span class="translation-source-anchor" id="iptables-firewall-and-suricata-idsips"></span>Ngome ya iptables na IDS/IPS ya Suricata

{{#include ../../banners/hacktricks-training.md}}

Kwa uchujaji wa pakiti za Linux na ukaguzi wa ndani ya mtiririko, tumia sehemu za iptables na Suricata hapa chini. Ili kuhakikisha seva pangishi inafikika, anza na [uchunguzi wa ngome na trafiki inayotoka](traffic-capture-and-firewall-egress.md#identify-firewall-layers); kwa kunasa trafiki iliyohifadhiwa, tumia [ukaguzi wa PCAP ya Suricata nje ya mtandao](../../generic-methodologies-and-resources/basic-forensic-methodology/pcap-inspection/README.md#suricata).

## Iptables

### <span class="translation-source-anchor" id="chains"></span>Minyororo

Katika iptables, kila mnyororo ni orodha ya sheria zinazolingana na pakiti, zinazotekelezwa kwa mfuatano. Jedwali chaguomsingi la `filter` lina minyororo iliyojengewa ndani ya `INPUT`, `FORWARD` na `OUTPUT`; majedwali mengine, kama vile `nat`, yanaweza kupatikana kulingana na usanidi wa kernel na moduli zilizopakiwa.<sup>[[1]](#references)</sup>

- **Mnyororo wa ingizo**: Hutumika kudhibiti tabia ya miunganisho inayoingia.
- **Mnyororo wa usambazaji**: Hutumika kushughulikia miunganisho inayoingia ambayo haielekezwi kwenye mfumo wa ndani. Hili ni jambo la kawaida kwa vifaa vinavyofanya kazi kama vipanga njia, ambapo data iliyopokelewa inakusudiwa kusambazwa kwenye lengwa lingine. Mnyororo huu ni muhimu hasa pale mfumo unapohusika katika uelekezaji, NAT au shughuli zinazofanana.
- **Mnyororo wa matokeo**: Huweka kanuni za miunganisho inayotoka.

Minyororo hii huhakikisha trafiki ya mtandao inachakatwa kwa utaratibu, na kuruhusu kubainishwa kwa sheria za kina zinazosimamia mtiririko wa data kuingia, kupitia na kutoka kwenye mfumo.

Mifano ya ulinganishaji wa mifuatano hutumia ulinganishaji wa kawaida wa `string`; ulinganishaji hutofautisha herufi kubwa na ndogo isipokuwa `--icase` itumike, na `--algo` huchagua mkakati wa utafutaji wa BM au KMP.<sup>[[2]](#references)</sup>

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

### <span class="translation-source-anchor" id="loopback-connection-state-and-default-policies"></span>Loopback, hali ya muunganisho na sera chaguomsingi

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

### <span class="translation-source-anchor" id="install--config"></span>Usakinishaji na usanidi

Amri za vifurushi hapa chini hutegemea usambazaji na toleo; mwongozo rasmi wa usakinishaji unaeleza PPA ya Ubuntu, backports za Debian, vifurushi vya RPM na usimamizi wa huduma za systemd.<sup>[[3]](#references)</sup>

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

Mfuatano wa `suricata-update` hufuata mtiririko wa kazi ulioandikwa wa Suricata wa kupata, kuorodhesha na kuwezesha, na kupakia vyanzo vya sheria.<sup>[[4]](#references)</sup> Amri ya `suricatasc` iliyo hapo juu ni mbinu iliyoandikwa ya kupakia upya sheria kupitia soketi ya Unix bila kuzuia shughuli nyingine.<sup>[[8]](#references)</sup> Sheria za NFQUEUE hutuma trafiki ya ingizo/tokeo ya ndani kwa Suricata, huku `-q 0` ikichagua foleni ya 0 kwa uchakataji wa ndani ya mtiririko.<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="rules-definitions"></span>Ufafanuzi wa sheria

Sheria/sahihi ya Suricata ina sehemu tatu.<sup>[[5]](#references)</sup>

- **Kitendo** hubainisha kinachotokea sahihi inapolingana.
- **Kichwa** huchagua itifaki, anwani za IP, milango na mwelekeo.
- **Chaguo za kanuni** hufafanua maelezo mahususi ya ulinganifu.

```bash
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"HTTP GET Request Containing Rule in URI"; flow:established,to_server; http.method; content:"GET"; http.uri; content:"rule"; fast_pattern; classtype:bad-unknown; sid:123; rev:1;)
```

#### <span class="translation-source-anchor" id="valid-actions-are"></span>**Vitendo halali ni**

- alert - toa arifa
- pass - simamisha ukaguzi zaidi wa pakiti
- **drop** - tupa pakiti na utoe arifa
- **reject** - tuma hitilafu ya RST/ICMP unreachable kwa mtumaji wa pakiti inayolingana.
- rejectsrc - sawa tu na _reject_
- rejectdst - tuma pakiti ya hitilafu ya RST/ICMP kwa mpokeaji wa pakiti inayolingana.
- rejectboth - tuma pakiti za hitilafu za RST/ICMP kwa pande zote mbili za mawasiliano.

#### <span class="translation-source-anchor" id="protocols"></span>**Itifaki**

- tcp (kwa trafiki ya tcp)
- udp
- icmp
- ip (ip inamaanisha ‘zote’ au ‘yoyote’)
- _itifaki za layer7_: http, ftp, tls, smb, dns, ssh na nyinginezo.<sup>[[5]](#references)</sup>

#### <span class="translation-source-anchor" id="source-and-destination-addresses"></span>Anwani za Chanzo na Lengwa

Suricata hutumia safu za anwani za IP, ukanushaji na orodha za anwani zilizowekwa katika makundi.<sup>[[5]](#references)</sup>

| Mfano                       | Maana                                  |
| ----------------------------- | ---------------------------------------- |
| ! 1.1.1.1                     | Kila anwani ya IP isipokuwa 1.1.1.1             |
| !\[1.1.1.1, 1.1.1.2]          | Kila anwani ya IP isipokuwa 1.1.1.1 na 1.1.1.2 |
| $HOME_NET                     | Mipangilio yako ya HOME_NET katika yaml         |
| \[$EXTERNAL\_NET, !$HOME_NET] | EXTERNAL_NET na si HOME_NET            |
| \[10.0.0.0/24, !10.0.0.5]     | 10.0.0.0/24 isipokuwa 10.0.0.5          |

#### <span class="translation-source-anchor" id="source-and-destination-ports"></span>Lango za Chanzo na Lengwa

Suricata hutumia masafa ya lango, ukanushaji na orodha za lango.<sup>[[5]](#references)</sup>

| Mfano         | Maana                                |
| --------------- | -------------------------------------- |
| yoyote             | anwani yoyote                            |
| \[80, 81, 82]   | lango 80, 81 na 82                     |
| \[80: 82]       | Masafa kutoka 80 hadi 82                  |
| \[1024: ]       | Kuanzia 1024 hadi nambari ya juu zaidi ya lango |
| !80             | Kila lango isipokuwa 80                      |
| \[80:100,!99]   | Masafa kutoka 80 hadi 100, lakini 99 haijajumuishwa |
| \[1:80,!\[2,4]] | Masafa kutoka 1–80, isipokuwa lango 2 na 4  |

#### <span class="translation-source-anchor" id="direction"></span>Mwelekeo

Sheria za Suricata zinaweza kubainisha mwelekeo wa mawasiliano unaotathminiwa.<sup>[[5]](#references)</sup>

```
source -> destination
source <> destination  (both directions)
```

#### <span class="translation-source-anchor" id="keywords"></span>Maneno muhimu

Mifano iliyo hapa chini hutumia maneno muhimu ya sheria za Suricata, yakiwemo metadata, IP, ICMP, data ya mzigo na chaguo za safu ya programu; nyaraka rasmi za sheria zinaorodhesha makundi haya na sintaksia yake.<sup>[[6]](#references)[[9]](#references)</sup>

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

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [iptables(8) — ukurasa wa mwongozo wa Linux](https://man7.org/linux/man-pages/man8/iptables.8.html)
- [2] [iptables-extensions(8) — ukurasa wa mwongozo wa Linux](https://man7.org/linux/man-pages/man8/iptables-extensions.8.html)
- [3] [3. Usakinishaji — nyaraka za Suricata 7.0.14](https://docs.suricata.io/en/suricata-7.0.14/install.html)
- [4] [9.1. Usimamizi wa Sheria kwa Suricata-Update — nyaraka za Suricata 8.0.1](https://docs.suricata.io/en/suricata-8.0.1/rule-management/suricata-update.html)
- [5] [8.1. Umbizo la Sheria — nyaraka za Suricata 8.0.3](https://docs.suricata.io/en/suricata-8.0.3/rules/intro.html)
- [6] [8.7. Maneno Muhimu ya Payload — Nyaraka za Suricata 8.0.3](https://docs.suricata.io/en/suricata-8.0.3/rules/payload-keywords.html)
- [7] [15. Kusanidi IPS/inline kwa Linux — Nyaraka za Suricata 7.0.15](https://docs.suricata.io/en/suricata-7.0.15/setting-up-ipsinline-for-linux.html)
- [8] [9.3. Upakiaji Upya wa Kanuni — Nyaraka za Suricata 7.0.14](https://docs.suricata.io/en/suricata-7.0.14/rule-management/rule-reload.html)
- [9] [8. Kanuni za Suricata — Nyaraka za Suricata 8.0.3](https://docs.suricata.io/en/suricata-8.0.3/rules/index.html)

{{#include ../../banners/hacktricks-training.md}}
