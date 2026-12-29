# <span class="translation-source-anchor" id="iptables-firewall-and-suricata-idsips"></span>Firewall iptables e IDS/IPS Suricata

{{#include ../../banners/hacktricks-training.md}}

Per il filtraggio dei pacchetti Linux e l'ispezione inline, consulta le sezioni seguenti su iptables e Suricata. Per verificare la raggiungibilità dell'host, inizia con [l'analisi del firewall e del traffico in uscita](traffic-capture-and-firewall-egress.md#identify-firewall-layers); per le acquisizioni salvate, usa [l'ispezione offline dei PCAP con Suricata](../../generic-methodologies-and-resources/basic-forensic-methodology/pcap-inspection/README.md#suricata).

## Iptables

### <span class="translation-source-anchor" id="chains"></span>Catene

In iptables, ogni catena è un elenco sequenziale di regole che corrispondono ai pacchetti. La tabella predefinita `filter` include le catene integrate `INPUT`, `FORWARD` e `OUTPUT`; altre tabelle, come `nat`, potrebbero essere disponibili a seconda della configurazione del kernel e dei moduli caricati.<sup>[[1]](#references)</sup>

- **Catena di input**: utilizzata per gestire il comportamento delle connessioni in entrata.
- **Catena di inoltro**: utilizzata per gestire le connessioni in entrata non destinate al sistema locale. È tipica dei dispositivi che fungono da router, nei quali i dati ricevuti devono essere inoltrati a un'altra destinazione. Questa catena è rilevante soprattutto quando il sistema è coinvolto in attività di routing, NAT o simili.
- **Catena di output**: dedicata alla regolazione delle connessioni in uscita.

Queste catene assicurano l'elaborazione ordinata del traffico di rete e consentono di specificare regole dettagliate che disciplinano il flusso dei dati in entrata, attraverso e in uscita dal sistema.

Gli esempi di corrispondenza delle stringhe usano la corrispondenza standard `string`; la corrispondenza distingue tra maiuscole e minuscole, a meno che non venga specificato `--icase`, mentre `--algo` seleziona la strategia di ricerca BM o KMP.<sup>[[2]](#references)</sup>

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

### <span class="translation-source-anchor" id="loopback-connection-state-and-default-policies"></span>Loopback, stato delle connessioni e criteri predefiniti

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

### <span class="translation-source-anchor" id="install--config"></span>Installazione e configurazione

I comandi per i pacchetti riportati di seguito variano in base alla distribuzione e alla versione; la guida ufficiale all'installazione documenta il PPA di Ubuntu, i backport di Debian, i pacchetti RPM e la gestione del servizio systemd.<sup>[[3]](#references)</sup>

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

La sequenza `suricata-update` segue il flusso di lavoro documentato di Suricata per recuperare, elencare e abilitare le origini delle regole, e caricarle.<sup>[[4]](#references)</sup> Il comando `suricatasc` riportato sopra è un metodo documentato non bloccante per ricaricare le regole tramite socket Unix.<sup>[[8]](#references)</sup> Le regole NFQUEUE inviano a Suricata il traffico locale in entrata e in uscita, mentre `-q 0` seleziona la coda 0 per l'elaborazione inline.<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="rules-definitions"></span>Definizione delle regole

Una regola/firma Suricata è composta da tre parti.<sup>[[5]](#references)</sup>

- L'**azione** specifica cosa accade quando la firma corrisponde.
- L’**header** seleziona il protocollo, gli indirizzi IP, le porte e la direzione.
- Le **opzioni della regola** definiscono i dettagli specifici della corrispondenza.

```bash
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"HTTP GET Request Containing Rule in URI"; flow:established,to_server; http.method; content:"GET"; http.uri; content:"rule"; fast_pattern; classtype:bad-unknown; sid:123; rev:1;)
```

#### <span class="translation-source-anchor" id="valid-actions-are"></span>**Le azioni valide sono**

- alert - genera un avviso
- pass - interrompe ulteriori ispezioni del pacchetto
- **drop** - scarta il pacchetto e genera un avviso
- **reject** - invia un errore RST/ICMP irraggiungibile al mittente del pacchetto corrispondente.
- rejectsrc - come _reject_
- rejectdst - invia un pacchetto di errore RST/ICMP al destinatario del pacchetto corrispondente.
- rejectboth - invia pacchetti di errore RST/ICMP a entrambe le parti della comunicazione.

#### <span class="translation-source-anchor" id="protocols"></span>**Protocolli**

- tcp (per il traffico TCP)
- udp
- icmp
- ip (ip significa «tutti» o «qualsiasi»)
- _protocolli di livello 7_: http, ftp, tls, smb, dns, ssh e altri.<sup>[[5]](#references)</sup>

#### <span class="translation-source-anchor" id="source-and-destination-addresses"></span>Indirizzi di origine e di destinazione

Suricata supporta intervalli di indirizzi IP, negazioni ed elenchi di indirizzi raggruppati.<sup>[[5]](#references)</sup>

| Esempio                       | Significato                                  |
| ----------------------------- | ---------------------------------------- |
| ! 1.1.1.1                     | Tutti gli indirizzi IP tranne 1.1.1.1             |
| !\[1.1.1.1, 1.1.1.2]          | Tutti gli indirizzi IP tranne 1.1.1.1 e 1.1.1.2 |
| $HOME_NET                     | La configurazione di HOME_NET nel file yaml         |
| \[$EXTERNAL\_NET, !$HOME_NET] | EXTERNAL_NET e non HOME_NET            |
| \[10.0.0.0/24, !10.0.0.5]     | 10.0.0.0/24 ad eccezione di 10.0.0.5          |

#### <span class="translation-source-anchor" id="source-and-destination-ports"></span>Porte di origine e destinazione

Suricata supporta intervalli di porte, negazioni ed elenchi di porte.<sup>[[5]](#references)</sup>

| Esempio         | Significato                                |
| --------------- | -------------------------------------- |
| qualsiasi             | qualsiasi indirizzo                            |
| \[80, 81, 82]   | porte 80, 81 e 82                     |
| \[80: 82]       | Intervallo da 80 a 82                  |
| \[1024: ]       | Da 1024 fino al numero di porta massimo |
| !80             | Tutte le porte tranne la 80                      |
| \[80:100,!99]   | Intervallo da 80 a 100, esclusa la 99 |
| \[1:80,!\[2,4]] | Intervallo da 1 a 80, escluse le porte 2 e 4  |

#### <span class="translation-source-anchor" id="direction"></span>Direzione

Le regole di Suricata possono specificare la direzione della comunicazione da esaminare.<sup>[[5]](#references)</sup>

```
source -> destination
source <> destination  (both directions)
```

#### <span class="translation-source-anchor" id="keywords"></span>Parole chiave

Gli esempi seguenti utilizzano le parole chiave delle regole di Suricata, tra cui opzioni per metadati, IP, ICMP, payload e livello applicativo; la documentazione ufficiale delle regole descrive queste categorie e la relativa sintassi.<sup>[[6]](#references)[[9]](#references)</sup>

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

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [iptables(8) — pagina del manuale di Linux](https://man7.org/linux/man-pages/man8/iptables.8.html)
- [2] [iptables-extensions(8) — pagina del manuale di Linux](https://man7.org/linux/man-pages/man8/iptables-extensions.8.html)
- [3] [3. Installazione — documentazione di Suricata 7.0.14](https://docs.suricata.io/en/suricata-7.0.14/install.html)
- [4] [9.1. Gestione delle regole con Suricata-Update — documentazione di Suricata 8.0.1](https://docs.suricata.io/en/suricata-8.0.1/rule-management/suricata-update.html)
- [5] [8.1. Formato delle regole — documentazione di Suricata 8.0.3](https://docs.suricata.io/en/suricata-8.0.3/rules/intro.html)
- [6] [8.7. Parole chiave del payload — Documentazione di Suricata 8.0.3](https://docs.suricata.io/en/suricata-8.0.3/rules/payload-keywords.html)
- [7] [15. Configurazione di IPS/inline per Linux — Documentazione di Suricata 7.0.15](https://docs.suricata.io/en/suricata-7.0.15/setting-up-ipsinline-for-linux.html)
- [8] [9.3. Ricaricamento delle regole — Documentazione di Suricata 7.0.14](https://docs.suricata.io/en/suricata-7.0.14/rule-management/rule-reload.html)
- [9] [8. Regole di Suricata — Documentazione di Suricata 8.0.3](https://docs.suricata.io/en/suricata-8.0.3/rules/index.html)

{{#include ../../banners/hacktricks-training.md}}
