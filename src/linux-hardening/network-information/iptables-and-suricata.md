# <span class="translation-source-anchor" id="iptables-firewall-and-suricata-idsips"></span>Iptables-Firewall und Suricata-IDS/IPS

{{#include ../../banners/hacktricks-training.md}}

Verwenden Sie für die Paketfilterung unter Linux und die Inline-Inspektion die folgenden Abschnitte zu iptables und Suricata. Zur Prüfung der Erreichbarkeit eines Hosts beginnen Sie mit [Firewall- und Egress-Triage](traffic-capture-and-firewall-egress.md#identify-firewall-layers); für gespeicherte Mitschnitte verwenden Sie die [Offline-Inspektion von Suricata-PCAPs](../../generic-methodologies-and-resources/basic-forensic-methodology/pcap-inspection/README.md#suricata).

## Iptables

### <span class="translation-source-anchor" id="chains"></span>Ketten

In iptables ist jede Kette eine sequenzielle Liste von Regeln, die Pakete abgleichen. Die standardmäßige Tabelle `filter` verfügt über die integrierten Ketten `INPUT`, `FORWARD` und `OUTPUT`; je nach Kernelkonfiguration und geladenen Modulen können weitere Tabellen wie `nat` verfügbar sein.<sup>[[1]](#references)</sup>

- **Input-Kette**: Dient zur Steuerung eingehender Verbindungen.
- **Forward-Kette**: Dient zur Verarbeitung eingehender Verbindungen, die nicht für das lokale System bestimmt sind. Dies ist typisch für Geräte, die als Router fungieren und empfangene Daten an ein anderes Ziel weiterleiten. Diese Kette ist vor allem relevant, wenn das System Routing, NAT oder ähnliche Aufgaben übernimmt.
- **Output-Kette**: Dient zur Steuerung ausgehender Verbindungen.

Diese Ketten sorgen für die geordnete Verarbeitung des Netzwerkverkehrs und ermöglichen detaillierte Regeln für den Datenfluss in ein System, durch ein System und aus einem System heraus.

Die Beispiele für den Zeichenfolgenabgleich verwenden den standardmäßigen Abgleich `string`. Der Abgleich unterscheidet standardmäßig zwischen Groß- und Kleinschreibung, sofern nicht `--icase` angegeben ist. Mit `--algo` wird die Suchstrategie BM oder KMP ausgewählt.<sup>[[2]](#references)</sup>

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

### <span class="translation-source-anchor" id="loopback-connection-state-and-default-policies"></span>Loopback, Verbindungsstatus und Standardrichtlinien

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

### <span class="translation-source-anchor" id="install--config"></span>Installation und Konfiguration

Die unten aufgeführten Paketbefehle sind distributions- und versionsabhängig. Die offizielle Installationsanleitung beschreibt das Ubuntu-PPA, Debian-Backports, RPM-Pakete und die Verwaltung des systemd-Dienstes.<sup>[[3]](#references)</sup>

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

Die Abfolge mit `suricata-update` folgt dem dokumentierten Workflow von Suricata zum Abrufen, Auflisten und Aktivieren von Regelquellen sowie zum Laden der Regelquellen.<sup>[[4]](#references)</sup> Der Befehl `suricatasc` oben ist eine dokumentierte Methode zum nicht blockierenden Neuladen von Regeln über einen Unix-Socket.<sup>[[8]](#references)</sup> Die NFQUEUE-Regeln leiten lokalen eingehenden und ausgehenden Datenverkehr an Suricata weiter, wobei `-q 0` für die Inline-Verarbeitung die Warteschlange 0 auswählt.<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="rules-definitions"></span>Regeldefinitionen

Eine Suricata-Regel bzw. -Signatur besteht aus drei Teilen.<sup>[[5]](#references)</sup>

- Die **Aktion** legt fest, was geschieht, wenn die Signatur zutrifft.
- Der **Header** legt Protokoll, IP-Adressen, Ports und Richtung fest.
- Die **Regeloptionen** legen die detailspezifischen Übereinstimmungen fest.

```bash
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"HTTP GET Request Containing Rule in URI"; flow:established,to_server; http.method; content:"GET"; http.uri; content:"rule"; fast_pattern; classtype:bad-unknown; sid:123; rev:1;)
```

#### <span class="translation-source-anchor" id="valid-actions-are"></span>**Gültige Aktionen sind**

- alert – einen Alarm auslösen
- pass – die weitere Prüfung des Pakets beenden
- **drop** – Paket verwerfen und Alarm auslösen
- **reject** – dem Absender des passenden Pakets einen RST-/ICMP-Fehler „nicht erreichbar“ senden.
- rejectsrc – dasselbe wie _reject_
- rejectdst – dem Empfänger des passenden Pakets ein RST-/ICMP-Fehlerpaket senden.
- rejectboth – beiden Seiten der Verbindung RST-/ICMP-Fehlerpakete senden.

#### <span class="translation-source-anchor" id="protocols"></span>**Protokolle**

- tcp (für TCP-Datenverkehr)
- udp
- icmp
- ip (ip steht für „alle“ oder „beliebige“)
- _Protokolle der Anwendungsschicht_: http, ftp, tls, smb, dns, ssh und weitere.<sup>[[5]](#references)</sup>

#### <span class="translation-source-anchor" id="source-and-destination-addresses"></span>Quell- und Zieladressen

Suricata unterstützt IP-Bereiche, Negationen und gruppierte Adresslisten.<sup>[[5]](#references)</sup>

| Beispiel                       | Bedeutung                                  |
| ----------------------------- | ---------------------------------------- |
| ! 1.1.1.1                     | Alle IP-Adressen außer 1.1.1.1             |
| !\[1.1.1.1, 1.1.1.2]          | Alle IP-Adressen außer 1.1.1.1 und 1.1.1.2 |
| $HOME_NET                     | Ihre HOME_NET-Einstellung in yaml         |
| \[$EXTERNAL\_NET, !$HOME_NET] | EXTERNAL_NET und nicht HOME_NET            |
| \[10.0.0.0/24, !10.0.0.5]     | 10.0.0.0/24 außer 10.0.0.5          |

#### <span class="translation-source-anchor" id="source-and-destination-ports"></span>Quell- und Zielports

Suricata unterstützt Portbereiche, Negation und Portlisten.<sup>[[5]](#references)</sup>

| Beispiel         | Bedeutung                                |
| --------------- | -------------------------------------- |
| beliebig             | beliebige Adresse                            |
| \[80, 81, 82]   | Port 80, 81 und 82                     |
| \[80: 82]       | Bereich von 80 bis 82                  |
| \[1024: ]       | Von 1024 bis zur höchsten Portnummer |
| !80             | Alle Ports außer 80                      |
| \[80:100,!99]   | Bereich von 80 bis 100, außer 99 |
| \[1:80,!\[2,4]] | Bereich von 1–80, außer den Ports 2 und 4  |

#### <span class="translation-source-anchor" id="direction"></span>Richtung

Suricata-Regeln können die Kommunikationsrichtung angeben, die ausgewertet wird.<sup>[[5]](#references)</sup>

```
source -> destination
source <> destination  (both directions)
```

#### <span class="translation-source-anchor" id="keywords"></span>Schlüsselwörter

Die folgenden Beispiele verwenden Suricatas Regel-Schlüsselwörter, darunter Metadaten, IP-, ICMP-, Payload- und Optionen der Anwendungsschicht; die offizielle Regeldokumentation führt diese Familien und ihre Syntax auf.<sup>[[6]](#references)[[9]](#references)</sup>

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

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [iptables(8) — Linux-Handbuchseite](https://man7.org/linux/man-pages/man8/iptables.8.html)
- [2] [iptables-extensions(8) — Linux-Handbuchseite](https://man7.org/linux/man-pages/man8/iptables-extensions.8.html)
- [3] [3. Installation — Suricata 7.0.14-Dokumentation](https://docs.suricata.io/en/suricata-7.0.14/install.html)
- [4] [9.1. Regelverwaltung mit Suricata-Update — Suricata 8.0.1-Dokumentation](https://docs.suricata.io/en/suricata-8.0.1/rule-management/suricata-update.html)
- [5] [8.1. Regelformat — Suricata 8.0.3-Dokumentation](https://docs.suricata.io/en/suricata-8.0.3/rules/intro.html)
- [6] [8.7. Payload-Schlüsselwörter — Suricata 8.0.3-Dokumentation](https://docs.suricata.io/en/suricata-8.0.3/rules/payload-keywords.html)
- [7] [15. IPS/Inline für Linux einrichten — Suricata 7.0.15-Dokumentation](https://docs.suricata.io/en/suricata-7.0.15/setting-up-ipsinline-for-linux.html)
- [8] [9.3. Regel-Neuladungen — Suricata 7.0.14-Dokumentation](https://docs.suricata.io/en/suricata-7.0.14/rule-management/rule-reload.html)
- [9] [8. Suricata-Regeln — Suricata 8.0.3-Dokumentation](https://docs.suricata.io/en/suricata-8.0.3/rules/index.html)

{{#include ../../banners/hacktricks-training.md}}
