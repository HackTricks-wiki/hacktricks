# <span class="translation-source-anchor" id="pcap-inspection"></span>Преглед PCAP-а

{{#include ../../../banners/hacktricks-training.md}}

> [!TIP]
> **PCAP** и **PCAPNG** су различити формати за снимање саобраћаја; **PCAPNG је флексибилан, проширив наследник формата PCAP**, али подршка варира међу алатима. Ако алатка не може да чита PCAPNG, конвертујте га у PCAP помоћу Wiresharka или другог компатибилног алата.<sup>[[1]](#references)[[15]](#references)</sup>

## <span class="translation-source-anchor" id="online-tools-for-pcaps"></span>Онлајн алати за pcap датотеке

- Ако је заглавље вашег pcap-а **оштећено**, покушајте да га **поправите** помоћу: [http://f00l.de/hacking/**pcapfix.php**](http://f00l.de/hacking/pcapfix.php).<sup>[[2]](#references)</sup>
- Издвојте **информације** и потражите **малвер** унутар pcap датотеке у [**PacketTotal**](https://packettotal.com).<sup>[[16]](#references)</sup>
- Потражите **злонамерне активности** помоћу сајта [**www.virustotal.com**](https://www.virustotal.com) и [**www.hybrid-analysis.com**](https://www.hybrid-analysis.com).<sup>[[3]](#references)[[4]](#references)</sup>
- **Потпуна анализа pcap датотеке из прегледача у** [**https://apackets.com/**](https://apackets.com/).<sup>[[5]](#references)</sup>
- **Potpuna pcap/PCAPNG analiza iz pregledača uz lokalno parsiranje** u [**https://pcapdecoder.com/**](https://pcapdecoder.com/online-pcap-analyzer/).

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

Za podešavanje interfejsa uživo, konfiguraciju ugrađenog IPS-a i sintaksu potpisa pogledajte [Instalacija i pravila za Suricatu](../../../linux-hardening/network-information/iptables-and-suricata.md#suricata). Postupak za rad sa PCAP datotekama van mreže naveden iznad ostaje ovde.

### YaraPcap

[**YaraPCAP**](https://github.com/kevthehermit/YaraPcap) обрађује HTTP токове из PCAP датотека, по избору декомпресује gzip токове, скенира издвојене датотеке помоћу YARA алата, уписује резултате у `report.txt` и може да сачува подударне датотеке у директоријум.<sup>[[14]](#references)</sup>

### <span class="translation-source-anchor" id="malware-analysis"></span>Analiza zlonamernog softvera

Проверите да ли можете да пронађете неки показатељ познатог злонамерног софтвера:


{{#ref}}
../malware-analysis.md
{{#endref}}

## Zeek

Za strukturirane dnevnike umesto PCAP-a koristite [Zeek i RITA analizu konekcija](../network-log-analysis.md#connection-durations-counts-and-beacons) i [analizu DNS dnevnika](../network-log-analysis.md#dns-queries-record-types-and-domains).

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
- [15] [Wireshark `editcap` документација](https://www.wireshark.org/docs/wsug_html_chunked/AppToolseditcap.html)
- [16] [Најава PacketTotal Upload API-ја](https://medium.com/packettotal/the-packettotal-upload-api-26f48e53f0ee)

{{#include ../../../banners/hacktricks-training.md}}
