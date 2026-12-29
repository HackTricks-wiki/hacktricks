# <span class="translation-source-anchor" id="pcap-inspection"></span>Pcap-inspeksie

{{#include ../../../banners/hacktricks-training.md}}

> [!TIP]
> **PCAP** en **PCAPNG** is afsonderlike opnameformate; **PCAPNG is ’n buigsame, uitbreidbare opvolger van PCAP**, maar ondersteuning wissel tussen nutsprogramme. As ’n hulpmiddel nie PCAPNG kan lees nie, skakel dit met Wireshark of ’n ander versoenbare hulpmiddel na PCAP om.<sup>[[1]](#references)[[15]](#references)</sup>

## <span class="translation-source-anchor" id="online-tools-for-pcaps"></span>Aanlynnutsprogramme vir pcaps

- As die opskrif van jou pcap **beskadig** is, moet jy probeer om dit met **reg te maak**: [http://f00l.de/hacking/**pcapfix.php**](http://f00l.de/hacking/pcapfix.php).<sup>[[2]](#references)</sup>
- Onttrek **inligting** en soek na **w wanware** in ’n pcap in [**PacketTotal**](https://packettotal.com).<sup>[[16]](#references)</sup>
- Soek vir **kwaadwillige aktiwiteit** met [**www.virustotal.com**](https://www.virustotal.com) en [**www.hybrid-analysis.com**](https://www.hybrid-analysis.com).<sup>[[3]](#references)[[4]](#references)</sup>
- **Volledige pcap-ontleding vanuit die blaaier in** [**https://apackets.com/**](https://apackets.com/).<sup>[[5]](#references)</sup>
- **Volledige pcap/PCAPNG-ontleding vanuit die blaaier met plaaslike ontleding** in [**https://pcapdecoder.com/**](https://pcapdecoder.com/online-pcap-analyzer/).

## <span class="translation-source-anchor" id="extract-information"></span>Onttrek inligting

Die volgende nutsprogramme is nuttig om statistieke, lêers, ensovoorts te onttrek.

### Wireshark

> [!TIP]
> **As jy ’n PCAP gaan ontleed, moet jy basies weet hoe om Wireshark te gebruik**

Jy kan ’n paar Wireshark-wenke vind by:


{{#ref}}
wireshark-tricks.md
{{#endref}}

### [**https://apackets.com/**](https://apackets.com/)

Pcap-ontleding vanuit die blaaier.<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="xplico-framework"></span>Xplico-raamwerk

[**Xplico**](https://github.com/xplico/xplico) is ’n netwerkforensiese hulpmiddel vir Unix-agtige stelsels wat PCAP-lêers dekodeer en e-posse via POP/IMAP/SMTP, HTTP-inhoud, SIP-VoIP-oproepe, FTP-data en TFTP-data kan onttrek.<sup>[[6]](#references)</sup>

**Installeer**

```bash
sudo bash -c 'echo "deb http://repo.xplico.org/ $(lsb_release -s -c) main" /etc/apt/sources.list'
sudo apt-key adv --keyserver keyserver.ubuntu.com --recv-keys 791C25CE
sudo apt-get update
sudo apt-get install xplico
```

**Begin**

```
/etc/init.d/apache2 restart
/etc/init.d/xplico start
```

Kry toegang tot _**127.0.0.1:9876**_ met die aanmeldbesonderhede _**xplico:xplico**_

Skep dan ’n **nuwe saak**, skep ’n **nuwe sessie** binne die saak en **laai die pcap-lêer op** .

### NetworkMiner

Soos Xplico ontleed [**NetworkMiner**](https://www.netresec.com/?page=NetworkMiner) PCAP-verkeer om artefakte soos lêers, beelde, e-posse en wagwoorde te onttrek, en dit versamel gasheerinligting; die gratis uitgawe is hoofsaaklik vir Windows.<sup>[[7]](#references)</sup>

### NetWitness Investigator

Jy kan [**NetWitness Investigator hier aflaai**](https://www.rsa.com/en-us/contact-us/netwitness-investigator-freeware) **(Dit werk in Windows)**.\
Die verskaffer beskryf die gratisware as ’n interaktiewe hulpmiddel vir netwerk-sessie-ontleding om kwaadwillige aktiwiteite te ondersoek, en bied tans toegang deur middel van ’n kontakvorm.<sup>[[8]](#references)</sup>

### [BruteShark](https://github.com/odedshimon/BruteShark)

BruteShark se gedokumenteerde modules kan aanmeldbesonderhede uit HTTP, FTP, Telnet, IMAP en SMTP ontleed, Kerberos-, NTLM-, CRAM-MD5- en HTTP-Digest-verifikasie-hashes vir Hashcat uitvoer, netwerknodusse en gebruikers karteer, DNS-navrae onttrek, TCP/UDP-sessies herbou en lêers uitsny.<sup>[[9]](#references)</sup>

### Capinfos

Wireshark se `capinfos` druk by verstek ’n lang verslag vir ’n vaslegginglêer uit.<sup>[[10]](#references)</sup>

```
capinfos capture.pcap
```

### Ngrep

`ngrep` soek deur pakketinladinge met behulp van reëlmatige uitdrukkings en aanvaar BPF-filters; `-I` lees ’n pcap-versoenbare vaslegginglêer.<sup>[[11]](#references)</sup> Die voorbeeld kombineer hierdie funksies om in geselekteerde verkeer na ’n HTTP-versoek te soek.

```bash
ngrep -I packets.pcap "^GET" "port 80 and tcp and host 192.168 and dst host 192.168 and src host 192.168"
```

### <span class="translation-source-anchor" id="carving"></span>Lêeruitsnyding

Die gebruik van algemene uitsnytegnieke kan nuttig wees om lêers en inligting uit die pcap te onttrek:


{{#ref}}
../partitions-file-systems-carving/file-data-carving-recovery-tools.md
{{#endref}}

### <span class="translation-source-anchor" id="capturing-credentials"></span>Vaslegging van aanmeldbesonderhede

Jy kan [PCredz](https://github.com/lgandx/PCredz) gebruik om aanmeldbesonderhede uit ’n gestoorde PCAP-lêer of ’n lewendige koppelvlak te ontleed.<sup>[[12]](#references)</sup>

## <span class="translation-source-anchor" id="check-exploitsmalware"></span>Kyk na uitbuitings/wanware

### Suricata

**Installeer en stel op**

```
apt-get install suricata
apt-get install oinkmaster
echo "url = http://rules.emergingthreats.net/open/suricata/emerging.rules.tar.gz" >> /etc/oinkmaster.conf
oinkmaster -C /etc/oinkmaster.conf -o /etc/suricata/rules
```

**Kontroleer pcap**

Suricata se `-r`-opsie speel ’n PCAP in vanlynmodus af; in hierdie voorbeeld skakel `-k none` kontrolesomme-kontroles af, verhoog `-v` die aantekeningvlak, en kies `-l` die loggids.<sup>[[13]](#references)</sup>

```
suricata -r packets.pcap -c /etc/suricata/suricata.yaml -k none -v -l log
```

Vir opstelling van die lewendige koppelvlak, inline IPS-konfigurasie en handtekeningsintaksis, sien [Suricata-installasie en -reëls](../../../linux-hardening/network-information/iptables-and-suricata.md#suricata). Die bogenoemde vanlyn PCAP-werkvloei bly hier.

### YaraPcap

[**YaraPCAP**](https://github.com/kevthehermit/YaraPcap) verwerk HTTP-strome uit PCAP-lêers, dekomprimeer opsioneel gzip-strome, skandeer onttrekte lêers met YARA, skryf `report.txt` en kan ooreenstemmende lêers in ’n gids stoor.<sup>[[14]](#references)</sup>

### <span class="translation-source-anchor" id="malware-analysis"></span>Wanware-analise

Kyk of jy enige vingerafdruk van ’n bekende wanware kan vind:


{{#ref}}
../malware-analysis.md
{{#endref}}

## Zeek

Vir gestruktureerde logs eerder as ’n PCAP, gebruik [Zeek- en RITA-verbindingsanalise](../network-log-analysis.md#connection-durations-counts-and-beacons) en [DNS-loganalise](../network-log-analysis.md#dns-queries-record-types-and-domains).

## <span class="translation-source-anchor" id="other-pcap-analysis-tricks"></span>Ander truuks vir pcap-ontleding

Vir ’n vaslegging wat **ongeënkripteerde DNSCat-uitfiltrering** bevat, sien [DNSCat-navraagdekodering en stroomherstel](dnscat-exfiltration.md). Die opstelling van die DNSCat-tonnel is ’n afsonderlike taak.

{{#ref}}
wifi-pcap-analysis.md
{{#endref}}


{{#ref}}
usb-keystrokes.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [Wireshark-gebruikersgids: Maak vaslegginglêers oop](https://www.wireshark.org/docs/wsug_html_chunked/ChIOOpenSection.html)
- [2] [pcapfix - aanlyn pcap / pcapng-hersteldiens](https://f00l.de/hacking/pcapfix.php)
- [3] [Oorsig van VirusTotal API v3](https://docs.virustotal.com/reference/overview)
- [4] [Hibriede ontleding](https://www.hybrid-analysis.com/)
- [5] [A-Packets PCAP-ontleder](https://apackets.com/)
- [6] [Xplico - Oor](https://www.xplico.org/about)
- [7] [NetworkMiner](https://www.netresec.com/?page=NetworkMiner)
- [8] [NetWitness Investigator-vrystelware](https://www.netwitness.com/contact-us/netwitness-investigator-freeware/)
- [9] [BruteShark-bewaarplek](https://github.com/odedshimon/BruteShark)
- [10] [Wireshark `capinfos`-handleiding](https://www.wireshark.org/docs/man-pages/capinfos.html)
- [11] [ngrep-dokumentasie](https://ngrep.sourceforge.net/usage.html)
- [12] [PCredz-bewaarplek](https://github.com/lgandx/PCredz)
- [13] [Suricata-opdragreëlopsies](https://docs.suricata.io/en/latest/command-line-options.html)
- [14] [YaraPcap-bewaarplek](https://github.com/kevthehermit/YaraPcap)
- [15] [Wireshark `editcap`-dokumentasie](https://www.wireshark.org/docs/wsug_html_chunked/AppToolseditcap.html)
- [16] [Aankondiging van PacketTotal se Upload API](https://medium.com/packettotal/the-packettotal-upload-api-26f48e53f0ee)

{{#include ../../../banners/hacktricks-training.md}}
