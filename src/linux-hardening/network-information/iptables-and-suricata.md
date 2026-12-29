# <span class="translation-source-anchor" id="iptables-firewall-and-suricata-idsips"></span>Iptables zaštitni zid i Suricata IDS/IPS

{{#include ../../banners/hacktricks-training.md}}

Za filtriranje Linux paketa i inspekciju u liniji koristite odeljke o iptables-u i Suricati u nastavku. Za proveru dostupnosti hosta počnite od [analize zaštitnog zida i izlaznog saobraćaja](traffic-capture-and-firewall-egress.md#identify-firewall-layers); za sačuvane snimke, koristite [vanmrežnu inspekciju Suricata PCAP snimaka](../../generic-methodologies-and-resources/basic-forensic-methodology/pcap-inspection/README.md#suricata).

## Iptables

### <span class="translation-source-anchor" id="chains"></span>Lanci

U iptables-u je svaki lanac sekvencijalna lista pravila za uparivanje paketa. Podrazumevana tabela `filter` ima ugrađene lance `INPUT`, `FORWARD` i `OUTPUT`; druge tabele, poput `nat`, mogu biti dostupne u zavisnosti od konfiguracije jezgra i učitanih modula.<sup>[[1]](#references)</sup>

- **Ulazni lanac**: Koristi se za upravljanje ponašanjem dolaznih veza.
- **Lanac za prosleđivanje**: Koristi se za obradu dolaznih veza koje nisu namenjene lokalnom sistemu. To je uobičajeno za uređaje koji služe kao ruteri, gde su primljeni podaci namenjeni prosleđivanju na drugo odredište. Ovaj lanac je važan prvenstveno kada je sistem uključen u rutiranje, NAT ili slične aktivnosti.
- **Izlazni lanac**: Namenjen je regulisanju odlaznih veza.

Ovi lanci obezbeđuju uređenu obradu mrežnog saobraćaja i omogućavaju definisanje detaljnih pravila koja upravljaju protokom podataka u sistem, kroz njega i iz njega.

Primeri za podudaranje nizova koriste standardno podudaranje `string`; podudaranje razlikuje velika i mala slova osim ako nije navedeno `--icase`, a `--algo` bira strategiju pretrage BM ili KMP.<sup>[[2]](#references)</sup>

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

### <span class="translation-source-anchor" id="loopback-connection-state-and-default-policies"></span>Loopback, stanje veze i podrazumevane smernice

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

### <span class="translation-source-anchor" id="install--config"></span>Instalacija i konfiguracija

Naredbe za pakete u nastavku zavise od distribucije i izdanja; zvanični vodič za instalaciju opisuje Ubuntu PPA, Debian backports, RPM pakete i upravljanje uslugama systemd.<sup>[[3]](#references)</sup>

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

Niz naredbi `suricata-update` prati dokumentovani postupak Suricate za preuzimanje, prikazivanje, omogućavanje, i učitavanje izvora pravila.<sup>[[4]](#references)</sup> Naredba `suricatasc` iznad je dokumentovani način ponovnog učitavanja pravila preko Unix utičnice bez blokiranja.<sup>[[8]](#references)</sup> Pravila NFQUEUE prosleđuju lokalni ulazni/izlazni saobraćaj Suricati, dok `-q 0` bira red 0 za obradu u liniji.<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="rules-definitions"></span>Definicije pravila

Suricata pravilo/potpis ima tri dela.<sup>[[5]](#references)</sup>

- **Radnja** određuje šta se dešava kada se potpis podudari.
- **Zaglavlje** bira protokol, IP adrese, portove i smer.
- **Opcije pravila** definišu detalje specifične za podudaranje.

```bash
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"HTTP GET Request Containing Rule in URI"; flow:established,to_server; http.method; content:"GET"; http.uri; content:"rule"; fast_pattern; classtype:bad-unknown; sid:123; rev:1;)
```

#### <span class="translation-source-anchor" id="valid-actions-are"></span>**Važeće akcije su**

- alert - generiše upozorenje
- pass - prekida dalju proveru paketa
- **drop** - odbacuje paket i generiše upozorenje
- **reject** - šalje pošiljaocu paketa koji se podudara grešku RST/ICMP „unreachable“.
- rejectsrc - isto što i _reject_
- rejectdst - šalje primaocu paketa koji se podudara paket sa greškom RST/ICMP.
- rejectboth - šalje pakete sa greškom RST/ICMP obema stranama komunikacije.

#### <span class="translation-source-anchor" id="protocols"></span>**Protokoli**

- tcp (za TCP saobraćaj)
- udp
- icmp
- ip (ip znači „sve“ ili „bilo koje“)
- _protokoli sloja 7_: http, ftp, tls, smb, dns, ssh i drugi.<sup>[[5]](#references)</sup>

#### <span class="translation-source-anchor" id="source-and-destination-addresses"></span>Izvorne i odredišne adrese

Suricata podržava IP opsege, negaciju i grupisane liste adresa.<sup>[[5]](#references)</sup>

| Primer                       | Značenje                                  |
| ----------------------------- | ---------------------------------------- |
| ! 1.1.1.1                     | Sve IP adrese osim 1.1.1.1             |
| !\[1.1.1.1, 1.1.1.2]          | Sve IP adrese osim 1.1.1.1 i 1.1.1.2 |
| $HOME_NET                     | Vaša vrednost za HOME_NET u yaml-u         |
| \[$EXTERNAL\_NET, !$HOME_NET] | EXTERNAL_NET, a ne HOME_NET            |
| \[10.0.0.0/24, !10.0.0.5]     | 10.0.0.0/24, osim 10.0.0.5          |

#### <span class="translation-source-anchor" id="source-and-destination-ports"></span>Izvorni i odredišni portovi

Suricata podržava opsege portova, negaciju i liste portova.<sup>[[5]](#references)</sup>

| Primer         | Značenje                                |
| --------------- | -------------------------------------- |
| bilo koji             | bilo koja adresa                            |
| \[80, 81, 82]   | portovi 80, 81 i 82                     |
| \[80: 82]       | Opseg od 80 do 82                  |
| \[1024: ]       | Od 1024 do najvećeg broja porta |
| !80             | Svi portovi osim 80                      |
| \[80:100,!99]   | Opseg od 80 do 100, osim porta 99 |
| \[1:80,!\[2,4]] | Opseg od 1 do 80, osim portova 2 i 4  |

#### <span class="translation-source-anchor" id="direction"></span>Smer

Pravila Suricate mogu da navedu smer komunikacije koji se procenjuje.<sup>[[5]](#references)</sup>

```
source -> destination
source <> destination  (both directions)
```

#### <span class="translation-source-anchor" id="keywords"></span>Ključne reči

Primeri u nastavku koriste ključne reči pravila Suricate, uključujući metapodatke, IP, ICMP, sadržaj paketa i opcije na aplikacionom sloju; zvanična dokumentacija za pravila opisuje ove grupe i njihovu sintaksu.<sup>[[6]](#references)[[9]](#references)</sup>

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

## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [iptables(8) — stranica priručnika za Linux](https://man7.org/linux/man-pages/man8/iptables.8.html)
- [2] [iptables-extensions(8) — stranica priručnika za Linux](https://man7.org/linux/man-pages/man8/iptables-extensions.8.html)
- [3] [3. Instalacija — dokumentacija za Suricata 7.0.14](https://docs.suricata.io/en/suricata-7.0.14/install.html)
- [4] [9.1. Upravljanje pravilima pomoću Suricata-Update — dokumentacija za Suricata 8.0.1](https://docs.suricata.io/en/suricata-8.0.1/rule-management/suricata-update.html)
- [5] [8.1. Format pravila — dokumentacija za Suricata 8.0.3](https://docs.suricata.io/en/suricata-8.0.3/rules/intro.html)
- [6] [8.7. Ključne reči za sadržaj paketa — Suricata 8.0.3 dokumentacija](https://docs.suricata.io/en/suricata-8.0.3/rules/payload-keywords.html)
- [7] [15. Podešavanje IPS-a/inline režima za Linux — Suricata 7.0.15 dokumentacija](https://docs.suricata.io/en/suricata-7.0.15/setting-up-ipsinline-for-linux.html)
- [8] [9.3. Ponovno učitavanje pravila — Suricata 7.0.14 dokumentacija](https://docs.suricata.io/en/suricata-7.0.14/rule-management/rule-reload.html)
- [9] [8. Pravila Suricate — Suricata 8.0.3 dokumentacija](https://docs.suricata.io/en/suricata-8.0.3/rules/index.html)

{{#include ../../banners/hacktricks-training.md}}
