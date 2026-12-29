# <span class="translation-source-anchor" id="iptables-firewall-and-suricata-idsips"></span>Zapora iptables oraz IDS/IPS Suricata

{{#include ../../banners/hacktricks-training.md}}

Do filtrowania pakietów w systemie Linux i inspekcji inline użyj poniższych sekcji dotyczących iptables i Suricaty. W przypadku problemów z dostępnością hosta zacznij od [analizy zapory i ruchu wychodzącego](traffic-capture-and-firewall-egress.md#identify-firewall-layers); w przypadku zapisanych przechwyceń użyj [offline’owej analizy PCAP w Suricacie](../../generic-methodologies-and-resources/basic-forensic-methodology/pcap-inspection/README.md#suricata).

## Iptables

### <span class="translation-source-anchor" id="chains"></span>Łańcuchy

W iptables każdy łańcuch to uporządkowana lista reguł dopasowujących pakiety. Domyślna tabela `filter` zawiera wbudowane łańcuchy `INPUT`, `FORWARD` i `OUTPUT`; inne tabele, takie jak `nat`, mogą być dostępne w zależności od konfiguracji jądra i załadowanych modułów.<sup>[[1]](#references)</sup>

- **Łańcuch wejściowy**: służy do zarządzania zachowaniem połączeń przychodzących.
- **Łańcuch przekazywania**: służy do obsługi połączeń przychodzących, które nie są przeznaczone dla systemu lokalnego. Jest to typowe dla urządzeń działających jako routery, w których odebrane dane są przekazywane do innego miejsca docelowego. Ten łańcuch ma znaczenie głównie wtedy, gdy system uczestniczy w routingu, translacji NAT lub podobnych działaniach.
- **Łańcuch wyjściowy**: służy do regulowania połączeń wychodzących.

Łańcuchy te zapewniają uporządkowane przetwarzanie ruchu sieciowego i umożliwiają określanie szczegółowych reguł kontrolujących przepływ danych do systemu, przez niego i z niego.

Przykłady dopasowywania ciągów znaków korzystają ze standardowego dopasowania `string`; dopasowanie rozróżnia wielkość liter, chyba że podano `--icase`, a `--algo` wybiera strategię wyszukiwania BM lub KMP.<sup>[[2]](#references)</sup>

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

### <span class="translation-source-anchor" id="loopback-connection-state-and-default-policies"></span>Interfejs loopback, stan połączenia i domyślne zasady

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

### <span class="translation-source-anchor" id="install--config"></span>Instalacja i konfiguracja

Poniższe polecenia instalacji pakietów zależą od dystrybucji i jej wydania; oficjalny przewodnik instalacji opisuje PPA dla Ubuntu, backporty Debiana, pakiety RPM oraz zarządzanie usługami systemd.<sup>[[3]](#references)</sup>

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

Sekwencja `suricata-update` jest zgodna z udokumentowanym przepływem pracy Suricaty: pobieraniem, wyświetlaniem, włączaniem i ładowaniem źródeł reguł.<sup>[[4]](#references)</sup> Polecenie `suricatasc` użyte powyżej to udokumentowana, nieblokująca metoda ponownego wczytywania reguł przez gniazdo Unix.<sup>[[8]](#references)</sup> Reguły NFQUEUE przekazują lokalny ruch wejściowy i wyjściowy do Suricaty, a `-q 0` wybiera kolejkę 0 do przetwarzania inline.<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="rules-definitions"></span>Definicje reguł

Reguła/podpis Suricaty składa się z trzech części.<sup>[[5]](#references)</sup>

- **Akcja** określa, co się stanie, gdy podpis zostanie dopasowany.
- **Nagłówek** określa protokół, adresy IP, porty i kierunek.
- **Opcje reguły** określają szczegóły dotyczące dopasowania.

```bash
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"HTTP GET Request Containing Rule in URI"; flow:established,to_server; http.method; content:"GET"; http.uri; content:"rule"; fast_pattern; classtype:bad-unknown; sid:123; rev:1;)
```

#### <span class="translation-source-anchor" id="valid-actions-are"></span>**Prawidłowe akcje:**

- alert — wygeneruj alert
- pass — zakończ dalszą inspekcję pakietu
- **drop** — odrzuć pakiet i wygeneruj alert
- **reject** — wyślij nadawcy pasującego pakietu błąd RST/ICMP informujący o nieosiągalności.
- rejectsrc — tak samo jak samo _reject_
- rejectdst — wyślij odbiorcy pasującego pakietu pakiet błędu RST/ICMP.
- rejectboth — wyślij pakiety błędu RST/ICMP do obu stron komunikacji.

#### <span class="translation-source-anchor" id="protocols"></span>**Protokoły**

- tcp (dla ruchu TCP)
- udp
- icmp
- ip (ip oznacza „wszystkie” lub „dowolne”)
- _protokoły warstwy 7_: http, ftp, tls, smb, dns, ssh i inne.<sup>[[5]](#references)</sup>

#### <span class="translation-source-anchor" id="source-and-destination-addresses"></span>Adresy źródłowe i docelowe

Suricata obsługuje zakresy adresów IP, negację i grupowane listy adresów.<sup>[[5]](#references)</sup>

| Przykład                       | Znaczenie                                  |
| ----------------------------- | ---------------------------------------- |
| ! 1.1.1.1                     | Wszystkie adresy IP z wyjątkiem 1.1.1.1             |
| !\[1.1.1.1, 1.1.1.2]          | Wszystkie adresy IP z wyjątkiem 1.1.1.1 i 1.1.1.2 |
| $HOME_NET                     | Twoje ustawienie HOME_NET w pliku yaml         |
| \[$EXTERNAL\_NET, !$HOME_NET] | EXTERNAL_NET i nie HOME_NET            |
| \[10.0.0.0/24, !10.0.0.5]     | 10.0.0.0/24 z wyjątkiem 10.0.0.5          |

#### <span class="translation-source-anchor" id="source-and-destination-ports"></span>Porty źródłowe i docelowe

Suricata obsługuje zakresy portów, negację i listy portów.<sup>[[5]](#references)</sup>

| Przykład         | Znaczenie                                |
| --------------- | -------------------------------------- |
| dowolny             | dowolny adres                            |
| \[80, 81, 82]   | porty 80, 81 i 82                     |
| \[80: 82]       | Zakres od 80 do 82                  |
| \[1024: ]       | Od 1024 do najwyższego numeru portu |
| !80             | Wszystkie porty oprócz 80                      |
| \[80:100,!99]   | Zakres od 80 do 100 z wyłączeniem 99 |
| \[1:80,!\[2,4]] | Zakres od 1 do 80 z wyjątkiem portów 2 i 4  |

#### <span class="translation-source-anchor" id="direction"></span>Kierunek

Reguły Suricaty mogą określać kierunek komunikacji poddawanej ocenie.<sup>[[5]](#references)</sup>

```
source -> destination
source <> destination  (both directions)
```

#### <span class="translation-source-anchor" id="keywords"></span>Słowa kluczowe

Poniższe przykłady wykorzystują słowa kluczowe reguł Suricaty, w tym opcje metadanych, IP, ICMP, ładunku i warstwy aplikacji; oficjalna dokumentacja reguł opisuje te grupy oraz ich składnię.<sup>[[6]](#references)[[9]](#references)</sup>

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

## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [iptables(8) — strona podręcznika systemu Linux](https://man7.org/linux/man-pages/man8/iptables.8.html)
- [2] [iptables-extensions(8) — strona podręcznika systemu Linux](https://man7.org/linux/man-pages/man8/iptables-extensions.8.html)
- [3] [3. Instalacja — dokumentacja Suricaty 7.0.14](https://docs.suricata.io/en/suricata-7.0.14/install.html)
- [4] [9.1. Zarządzanie regułami za pomocą Suricata-Update — dokumentacja Suricaty 8.0.1](https://docs.suricata.io/en/suricata-8.0.1/rule-management/suricata-update.html)
- [5] [8.1. Format reguł — dokumentacja Suricaty 8.0.3](https://docs.suricata.io/en/suricata-8.0.3/rules/intro.html)
- [6] [8.7. Słowa kluczowe ładunku — dokumentacja Suricata 8.0.3](https://docs.suricata.io/en/suricata-8.0.3/rules/payload-keywords.html)
- [7] [15. Konfiguracja IPS/inline dla systemu Linux — dokumentacja Suricata 7.0.15](https://docs.suricata.io/en/suricata-7.0.15/setting-up-ipsinline-for-linux.html)
- [8] [9.3. Ponowne ładowanie reguł — dokumentacja Suricata 7.0.14](https://docs.suricata.io/en/suricata-7.0.14/rule-management/rule-reload.html)
- [9] [8. Reguły Suricata — dokumentacja Suricata 8.0.3](https://docs.suricata.io/en/suricata-8.0.3/rules/index.html)

{{#include ../../banners/hacktricks-training.md}}
