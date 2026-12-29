# <span class="translation-source-anchor" id="iptables-firewall-and-suricata-idsips"></span>Iptables Güvenlik Duvarı ve Suricata IDS/IPS

{{#include ../../banners/hacktricks-training.md}}

Linux paket filtreleme ve satır içi inceleme için aşağıdaki iptables ve Suricata bölümlerini kullanın. Ana makineye erişilebilirlik için önce [güvenlik duvarı ve dışa giden trafik incelemesi](traffic-capture-and-firewall-egress.md#identify-firewall-layers) bölümüne bakın; kayıtlı yakalamalar için [çevrimdışı Suricata PCAP incelemesini](../../generic-methodologies-and-resources/basic-forensic-methodology/pcap-inspection/README.md#suricata) kullanın.

## Iptables

### <span class="translation-source-anchor" id="chains"></span>Zincirler

iptables'ta her zincir, paketlerle eşleşen kuralların sıralı bir listesidir. Varsayılan `filter` tablosunda yerleşik `INPUT`, `FORWARD` ve `OUTPUT` zincirleri bulunur; `nat` gibi diğer tablolar, çekirdek yapılandırmasına ve yüklenen modüllere bağlı olarak kullanılabilir.<sup>[[1]](#references)</sup>

- **Girdi Zinciri**: Gelen bağlantıların davranışını yönetmek için kullanılır.
- **Yönlendirme Zinciri**: Yerel sisteme ulaşması amaçlanmayan gelen bağlantıları işlemek için kullanılır. Bu, alınan verilerin başka bir hedefe iletilmesi gereken yönlendirici işlevi gören cihazlarda yaygındır. Bu zincir, öncelikle sistem yönlendirme, NAT veya benzeri işlemlerde yer aldığında önem taşır.
- **Çıktı Zinciri**: Giden bağlantıların düzenlenmesine ayrılmıştır.

Bu zincirler, ağ trafiğinin düzenli biçimde işlenmesini sağlar ve verilerin bir sisteme girişini, sistem içindeki akışını ve sistemden çıkışını yöneten ayrıntılı kuralların belirlenmesine olanak tanır.

Dize eşleştirme örneklerinde standart `string` eşleşmesi kullanılır; `--icase` belirtilmediği sürece eşleştirme büyük/küçük harfe duyarlıdır ve `--algo`, BM veya KMP arama stratejisini seçer.<sup>[[2]](#references)</sup>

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

### <span class="translation-source-anchor" id="loopback-connection-state-and-default-policies"></span>Loopback, bağlantı durumu ve varsayılan ilkeler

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

### <span class="translation-source-anchor" id="install--config"></span>Kurulum ve Yapılandırma

Aşağıdaki paket komutları dağıtıma ve sürüme özeldir; resmi kurulum kılavuzunda Ubuntu PPA, Debian backports, RPM paketleri ve systemd hizmet yönetimi açıklanır.<sup>[[3]](#references)</sup>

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

`suricata-update` dizisi, Suricata'nın kural kaynaklarını alma, listeleme, etkinleştirme ve yüklemeye yönelik belgelenmiş iş akışını izler.<sup>[[4]](#references)</sup> Yukarıdaki `suricatasc` komutu, Unix soketi üzerinden kuralların engellemeyen biçimde yeniden yüklenmesi için belgelenmiş bir yöntemdir.<sup>[[8]](#references)</sup> NFQUEUE kuralları, yerel giriş/çıkış trafiğini Suricata'ya gönderir; `-q 0` ise satır içi işleme için 0 numaralı kuyruğu seçer.<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="rules-definitions"></span>Kural Tanımları

Bir Suricata kuralı/imzası üç bölümden oluşur.<sup>[[5]](#references)</sup>

- **eylem** , imza eşleştiğinde ne olacağını belirtir.
- **Üstbilgi** protokolü, IP adreslerini, bağlantı noktalarını ve yönü belirtir.
- **Kural seçenekleri** eşleşmeye özgü ayrıntıları tanımlar.

```bash
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"HTTP GET Request Containing Rule in URI"; flow:established,to_server; http.method; content:"GET"; http.uri; content:"rule"; fast_pattern; classtype:bad-unknown; sid:123; rev:1;)
```

#### <span class="translation-source-anchor" id="valid-actions-are"></span>**Geçerli eylemler**

- alert - uyarı oluştur
- pass - paketin daha fazla incelenmesini durdur
- **drop** - paketi düşür ve uyarı oluştur
- **reject** - eşleşen paketin göndericisine RST/ICMP erişilemez hatası gönder.
- rejectsrc - yalnızca _reject_ ile aynı
- rejectdst - eşleşen paketin alıcısına RST/ICMP hata paketi gönder.
- rejectboth - iletişimin her iki tarafına da RST/ICMP hata paketleri gönder.

#### <span class="translation-source-anchor" id="protocols"></span>**Protokoller**

- tcp (TCP trafiği için)
- udp
- icmp
- ip (ip, “tümü” veya “herhangi biri” anlamına gelir)
- _7. katman protokolleri_: http, ftp, tls, smb, dns, ssh ve diğerleri.<sup>[[5]](#references)</sup>

#### <span class="translation-source-anchor" id="source-and-destination-addresses"></span>Kaynak ve Hedef Adresleri

Suricata; IP aralıklarını, olumsuzlamayı ve gruplandırılmış adres listelerini destekler.<sup>[[5]](#references)</sup>

| Örnek                       | Anlamı                                  |
| ----------------------------- | ---------------------------------------- |
| ! 1.1.1.1                     | 1.1.1.1 hariç tüm IP adresleri             |
| !\[1.1.1.1, 1.1.1.2]          | 1.1.1.1 ve 1.1.1.2 hariç tüm IP adresleri |
| $HOME_NET                     | yaml dosyasındaki HOME_NET ayarınız         |
| \[$EXTERNAL\_NET, !$HOME_NET] | EXTERNAL_NET ve HOME_NET değil            |
| \[10.0.0.0/24, !10.0.0.5]     | 10.0.0.0/24; 10.0.0.5 hariç          |

#### <span class="translation-source-anchor" id="source-and-destination-ports"></span>Kaynak ve Hedef Bağlantı Noktaları

Suricata bağlantı noktası aralıklarını, olumsuzlamayı ve bağlantı noktası listelerini destekler.<sup>[[5]](#references)</sup>

| Örnek         | Anlamı                                |
| --------------- | -------------------------------------- |
| herhangi biri             | herhangi bir adres                            |
| \[80, 81, 82]   | 80, 81 ve 82 numaralı bağlantı noktaları                     |
| \[80: 82]       | 80'den 82'ye kadar aralık                  |
| \[1024: ]       | 1024'ten en yüksek bağlantı noktası numarasına kadar |
| !80             | 80 dışındaki tüm bağlantı noktaları                      |
| \[80:100,!99]   | 80'den 100'e kadar aralık; 99 hariç |
| \[1:80,!\[2,4]] | 1-80 aralığı; 2 ve 4 numaralı bağlantı noktaları hariç  |

#### <span class="translation-source-anchor" id="direction"></span>Yön

Suricata kuralları, değerlendirilen iletişimin yönünü belirtebilir.<sup>[[5]](#references)</sup>

```
source -> destination
source <> destination  (both directions)
```

#### <span class="translation-source-anchor" id="keywords"></span>Anahtar Sözcükler

Aşağıdaki örneklerde Suricata'nın kural anahtar sözcükleri kullanılır. Bunlar arasında meta veriler, IP, ICMP, yük ve uygulama katmanı seçenekleri bulunur; resmî kural belgelerinde bu aileler ve söz dizimleri listelenir.<sup>[[6]](#references)[[9]](#references)</sup>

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

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [iptables(8) — Linux kılavuz sayfası](https://man7.org/linux/man-pages/man8/iptables.8.html)
- [2] [iptables-extensions(8) — Linux kılavuz sayfası](https://man7.org/linux/man-pages/man8/iptables-extensions.8.html)
- [3] [3. Kurulum — Suricata 7.0.14 belgeleri](https://docs.suricata.io/en/suricata-7.0.14/install.html)
- [4] [9.1. Suricata-Update ile Kural Yönetimi — Suricata 8.0.1 belgeleri](https://docs.suricata.io/en/suricata-8.0.1/rule-management/suricata-update.html)
- [5] [8.1. Kural Biçimi — Suricata 8.0.3 belgeleri](https://docs.suricata.io/en/suricata-8.0.3/rules/intro.html)
- [6] [8.7. Yük Anahtar Sözcükleri — Suricata 8.0.3 belgeleri](https://docs.suricata.io/en/suricata-8.0.3/rules/payload-keywords.html)
- [7] [15. Linux için IPS/inline kurulumu — Suricata 7.0.15 belgeleri](https://docs.suricata.io/en/suricata-7.0.15/setting-up-ipsinline-for-linux.html)
- [8] [9.3. Kural Yeniden Yüklemeleri — Suricata 7.0.14 belgeleri](https://docs.suricata.io/en/suricata-7.0.14/rule-management/rule-reload.html)
- [9] [8. Suricata Kuralları — Suricata 8.0.3 belgeleri](https://docs.suricata.io/en/suricata-8.0.3/rules/index.html)

{{#include ../../banners/hacktricks-training.md}}
