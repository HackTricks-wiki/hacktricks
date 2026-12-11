# <span class="translation-source-anchor" id="pcap-inspection"></span>Преглед PCAP-а

{{#include ../../../banners/hacktricks-training.md}}

> [!TIP]
> **PCAP** и **PCAPNG** су различити формати за снимање саобраћаја; **PCAPNG је флексибилан, проширив наследник формата PCAP**, али подршка варира међу алатима. Ако неки алат не може да чита PCAPNG, конвертујте га у PCAP помоћу Wireshark-а или другог компатибилног алата.<sup>[[1]](#references)[[18]](#references)</sup>

## <span class="translation-source-anchor" id="online-tools-for-pcaps"></span>Онлајн алати за pcap датотеке

- Ако је заглавље вашег pcap-а **оштећено**, покушајте да га **поправите** помоћу: [http://f00l.de/hacking/**pcapfix.php**](http://f00l.de/hacking/pcapfix.php).<sup>[[2]](#references)</sup>
- Издвојте **информације** и потражите **злонамерни софтвер** у pcap датотеци помоћу алата [**PacketTotal**](https://packettotal.com).<sup>[[19]](#references)</sup>
- Потражите **злонамерне активности** помоћу сајта [**www.virustotal.com**](https://www.virustotal.com) и [**www.hybrid-analysis.com**](https://www.hybrid-analysis.com).<sup>[[3]](#references)[[4]](#references)</sup>
- **Потпуна анализа pcap датотеке из прегледача у** [**https://apackets.com/**](https://apackets.com/).<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="extract-information"></span>Издвајање информација

Следећи алати су корисни за издвајање статистичких података, датотека итд.

### Wireshark

> [!TIP]
> **Ако намеравате да анализирате PCAP, у суштини морате знати како да користите Wireshark**

Неке савете за Wireshark можете пронаћи овде:


{{#ref}}
wireshark-tricks.md
{{#endref}}

### [**https://apackets.com/**](https://apackets.com/)

Анализа pcap датотека из прегледача.<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="xplico-framework"></span>Оквир Xplico

[**Xplico**](https://github.com/xplico/xplico) је алат за мрежну форензику за Unix-у сличне системе који декодира PCAP датотеке и може да издваја е-пошту преко POP/IMAP/SMTP протокола, HTTP садржај, SIP VoIP позиве, FTP податке и TFTP податке.<sup>[[6]](#references)</sup>

**Инсталирајте**

```bash
sudo bash -c 'echo "deb http://repo.xplico.org/ $(lsb_release -s -c) main" /etc/apt/sources.list'
sudo apt-key adv --keyserver keyserver.ubuntu.com --recv-keys 791C25CE
sudo apt-get update
sudo apt-get install xplico
```

**Покрените**

```
/etc/init.d/apache2 restart
/etc/init.d/xplico start
```

Приступите адреси _**127.0.0.1:9876**_ користећи акредитиве _**xplico:xplico**_

Затим направите **нови случај**, у њему направите **нову сесију** и **отпремите pcap** датотеку.

### NetworkMiner

Попут алата Xplico, [**NetworkMiner**](https://www.netresec.com/?page=NetworkMiner) анализира PCAP саобраћај да би издвојио артефакте као што су датотеке, слике, е-пошта и лозинке, а обједињује и информације о хостовима; његово бесплатно издање је намењено првенствено за Windows.<sup>[[7]](#references)</sup>

### NetWitness Investigator

Можете преузети [**NetWitness Investigator одавде**](https://www.rsa.com/en-us/contact-us/netwitness-investigator-freeware) **(ради у Windows-у)**.\
Произвођач описује бесплатни софтвер као интерактивни алат за анализу мрежних сесија, намењен почетној процени злонамерних активности, а тренутно нуди приступ путем контакт-формулара.<sup>[[8]](#references)</sup>

### [BruteShark](https://github.com/odedshimon/BruteShark)

Документовани модули алата BruteShark могу да издвоје акредитиве из протокола HTTP, FTP, Telnet, IMAP и SMTP, извезу хешеве за аутентификацију Kerberos, NTLM, CRAM-MD5 и HTTP-Digest ради употребе у алату Hashcat, мапирају мрежне чворове и кориснике, издвоје DNS упите, поново саставе TCP/UDP сесије и издвоје датотеке.<sup>[[9]](#references)</sup>

### Capinfos

Wireshark-ов `capinfos` подразумевано исписује опширан извештај о датотеци са снимљеним саобраћајем.<sup>[[10]](#references)</sup>

```
capinfos capture.pcap
```

### Ngrep

`ngrep` претражује садржај пакета помоћу регуларних израза и прихвата BPF филтере; `-I` чита датотеку са снимљеним саобраћајем компатибилну са pcap форматом.<sup>[[11]](#references)</sup> Пример комбинује ове функције да би претражио HTTP захтев у одабраном саобраћају.

```bash
ngrep -I packets.pcap "^GET" "port 80 and tcp and host 192.168 and dst host 192.168 and src host 192.168"
```

### <span class="translation-source-anchor" id="carving"></span>Издвајање датотека

Употреба уобичајених техника издвајања може бити корисна за издвајање датотека и информација из pcap датотеке:


{{#ref}}
../partitions-file-systems-carving/file-data-carving-recovery-tools.md
{{#endref}}

### <span class="translation-source-anchor" id="capturing-credentials"></span>Hvatanje akreditiva

Помоћу алата [PCredz](https://github.com/lgandx/PCredz) можете да издвојите акредитиве из сачуване PCAP датотеке или са активног мрежног интерфејса.<sup>[[12]](#references)</sup>

## <span class="translation-source-anchor" id="check-exploitsmalware"></span>Провера експлоита и злонамерног софтвера

### Suricata

**Инсталација и подешавање**

```
apt-get install suricata
apt-get install oinkmaster
echo "url = http://rules.emergingthreats.net/open/suricata/emerging.rules.tar.gz" >> /etc/oinkmaster.conf
oinkmaster -C /etc/oinkmaster.conf -o /etc/suricata/rules
```

**Провера pcap датотеке**

Опција `-r` у алату Suricata поново пушта PCAP датотеку у офлајн режиму; у овом примеру, `-k none` искључује проверу контролних сума, `-v` повећава детаљност евидентирања, а `-l` бира директоријум за евиденцију.<sup>[[13]](#references)</sup>

```
suricata -r packets.pcap -c /etc/suricata/suricata.yaml -k none -v -l log
```

### YaraPcap

[**YaraPCAP**](https://github.com/kevthehermit/YaraPcap) обрађује HTTP токове из PCAP датотека, по избору декомпресује gzip токове, скенира издвојене датотеке помоћу YARA алата, уписује резултате у `report.txt` и може да сачува подударне датотеке у директоријум.<sup>[[14]](#references)</sup>

### <span class="translation-source-anchor" id="malware-analysis"></span>Analiza zlonamernog softvera

Проверите да ли можете да пронађете неки показатељ познатог злонамерног софтвера:


{{#ref}}
../malware-analysis.md
{{#endref}}

## Zeek

> [Zeek](https://docs.zeek.org/en/master/about.html) је пасивни анализатор мрежног саобраћаја отвореног кода, који се користи као систем за праћење мрежне безбедности (NSM) и за ширу анализу саобраћаја, укључујући мерење перформанси и решавање проблема.<sup>[[15]](#references)</sup>

Zeek генерише структуриране евиденције уместо PCAP датотека, па за њихов преглед користите алате за анализу евиденција, као што је `zeek-cut`.<sup>[[15]](#references)[[16]](#references)</sup>

### <span class="translation-source-anchor" id="connections-info"></span>Informacije o vezama

Primeri u nastavku koriste `zeek-cut` za izbor imenovanih polja iz TSV zapisa, a zatim standardne Unix alate za rangiranje i prebrojavanje veza; RITA takođe može da obrađuje Zeek zapise radi analize dugotrajnih veza, beaconinga i DNS tunelovanja.<sup>[[16]](#references)[[17]](#references)</sup>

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

### <span class="translation-source-anchor" id="dns-info"></span>Informacije o DNS-u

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

## <span class="translation-source-anchor" id="other-pcap-analysis-tricks"></span>Ostali trikovi za analizu pcap datoteka

Za snimak koji sadrži **nešifrovanu DNSCat eksfiltraciju**, pogledajte [dekodiranje DNSCat upita i oporavak toka](dnscat-exfiltration.md). Podešavanje DNSCat tunela zaseban je zadatak.

{{#ref}}
wifi-pcap-analysis.md
{{#endref}}


{{#ref}}
usb-keystrokes.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [Vodič za korisnike Wiresharka: otvaranje datoteka sa snimcima](https://www.wireshark.org/docs/wsug_html_chunked/ChIOOpenSection.html)
- [2] [pcapfix – onlajn servis za popravku pcap / pcapng datoteka](https://f00l.de/hacking/pcapfix.php)
- [3] [Pregled VirusTotal API-ja v3](https://docs.virustotal.com/reference/overview)
- [4] [Hibridna analiza](https://www.hybrid-analysis.com/)
- [5] [A-Packets PCAP analizator](https://apackets.com/)
- [6] [Xplico – o programu](https://www.xplico.org/about)
- [7] [NetworkMiner](https://www.netresec.com/?page=NetworkMiner)
- [8] [Besplatni NetWitness Investigator](https://www.netwitness.com/contact-us/netwitness-investigator-freeware/)
- [9] [BruteShark repozitorijum](https://github.com/odedshimon/BruteShark)
- [10] [Wireshark priručnik za `capinfos`](https://www.wireshark.org/docs/man-pages/capinfos.html)
- [11] [Dokumentacija za ngrep](https://ngrep.sourceforge.net/usage.html)
- [12] [PCredz repozitorijum](https://github.com/lgandx/PCredz)
- [13] [Opcije komandne linije za Suricata](https://docs.suricata.io/en/latest/command-line-options.html)
- [14] [YaraPcap repozitorijum](https://github.com/kevthehermit/YaraPcap)
- [15] [Šta je Zeek?](https://docs.zeek.org/en/master/about/what.html)
- [16] [Uputstvo za Zeek zapise](https://docs.zeek.org/en/master/tutorial/logs.html)
- [17] [RITA repozitorijum](https://github.com/activecm/rita)
- [18] [Dokumentacija za Wireshark `editcap`](https://www.wireshark.org/docs/wsug_html_chunked/AppToolseditcap.html)
- [19] [Objava o PacketTotal Upload API-ju](https://medium.com/packettotal/the-packettotal-upload-api-26f48e53f0ee)

{{#include ../../../banners/hacktricks-training.md}}
