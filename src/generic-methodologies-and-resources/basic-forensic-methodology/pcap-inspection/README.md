# <span class="translation-source-anchor" id="pcap-inspection"></span>Ukaguzi wa Pcap

{{#include ../../../banners/hacktricks-training.md}}

> [!TIP]
> **PCAP** na **PCAPNG** ni miundo tofauti ya kunasa trafiki; **PCAPNG ni mrithi wa PCAP unaoweza kunyumbulika na kupanuliwa**, lakini usaidizi hutofautiana kati ya zana. Ikiwa zana haiwezi kusoma PCAPNG, ibadilishe kuwa PCAP ukitumia Wireshark au zana nyingine inayooana.<sup>[[1]](#references)[[15]](#references)</sup>

## <span class="translation-source-anchor" id="online-tools-for-pcaps"></span>Zana za mtandaoni za pcaps

- Ikiwa kichwa cha pcap yako **kimeharibika** unapaswa kujaribu **kukirekebisha** ukitumia: [http://f00l.de/hacking/**pcapfix.php**](http://f00l.de/hacking/pcapfix.php).<sup>[[2]](#references)</sup>
- Toa **taarifa** na utafute **programu hasidi** ndani ya pcap katika [**PacketTotal**](https://packettotal.com).<sup>[[16]](#references)</sup>
- Tafuta **shughuli hasidi** ukitumia [**www.virustotal.com**](https://www.virustotal.com) na [**www.hybrid-analysis.com**](https://www.hybrid-analysis.com).<sup>[[3]](#references)[[4]](#references)</sup>
- **Uchambuzi kamili wa pcap kupitia kivinjari katika** [**https://apackets.com/**](https://apackets.com/).<sup>[[5]](#references)</sup>
- **Uchambuzi kamili wa pcap/PCAPNG kutoka kwenye kivinjari kwa uchanganuzi wa ndani** katika [**https://pcapdecoder.com/**](https://pcapdecoder.com/online-pcap-analyzer/).

## <span class="translation-source-anchor" id="extract-information"></span>Toa Maelezo

Zana zifuatazo zinafaa kwa kutoa takwimu, faili, n.k.

### Wireshark

> [!TIP]
> **Ikiwa utachambua PCAP, kimsingi lazima ujue jinsi ya kutumia Wireshark**

Unaweza kupata vidokezo vya Wireshark katika:


{{#ref}}
wireshark-tricks.md
{{#endref}}

### [**https://apackets.com/**](https://apackets.com/)

Uchambuzi wa pcap kupitia kivinjari.<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="xplico-framework"></span>Mfumo wa Xplico

[**Xplico**](https://github.com/xplico/xplico) ni zana ya uchunguzi wa mitandao ya Unix inayofafanua faili za PCAP na inaweza kutoa barua pepe kupitia POP/IMAP/SMTP, maudhui ya HTTP, simu za SIP VoIP, data ya FTP na data ya TFTP.<sup>[[6]](#references)</sup>

**Sakinisha**

```bash
sudo bash -c 'echo "deb http://repo.xplico.org/ $(lsb_release -s -c) main" /etc/apt/sources.list'
sudo apt-key adv --keyserver keyserver.ubuntu.com --recv-keys 791C25CE
sudo apt-get update
sudo apt-get install xplico
```

**Endesha**

```
/etc/init.d/apache2 restart
/etc/init.d/xplico start
```

Fikia _**127.0.0.1:9876**_ ukitumia kitambulisho cha kuingia _**xplico:xplico**_

Kisha unda **kesi mpya**, unda **kipindi kipya** ndani ya kesi hiyo na **pakia** faili ya pcap.

### NetworkMiner

Kama Xplico, [**NetworkMiner**](https://www.netresec.com/?page=NetworkMiner) huchanganua trafiki ya PCAP ili kutoa vipengee kama vile faili, picha, barua pepe na nywila, na hujumuisha maelezo ya seva pangishi; toleo lake lisilolipishwa limekusudiwa hasa kwa Windows.<sup>[[7]](#references)</sup>

### NetWitness Investigator

Unaweza kupakua [**NetWitness Investigator kutoka hapa**](https://www.rsa.com/en-us/contact-us/netwitness-investigator-freeware) **(Inafanya kazi kwenye Windows)**.\
Mtoa huduma anaeleza programu hii isiyolipishwa kuwa zana shirikishi ya kuchanganua vipindi vya mtandao kwa ajili ya kuchunguza shughuli hasidi, na kwa sasa anaelekeza watumiaji kuomba ufikiaji kupitia fomu ya mawasiliano.<sup>[[8]](#references)</sup>

### [BruteShark](https://github.com/odedshimon/BruteShark)

Moduli za BruteShark zilizoandikwa zinaweza kuchanganua na kutoa vitambulisho kutoka HTTP, FTP, Telnet, IMAP, na SMTP; kuhamisha heshi za uthibitishaji za Kerberos, NTLM, CRAM-MD5, na HTTP-Digest kwa Hashcat; kuonyesha ramani ya nodi na watumiaji wa mtandao; kutoa hoja za DNS; kujenga upya vipindi vya TCP/UDP; na kuchonga faili.<sup>[[9]](#references)</sup>

### Capinfos

`capinfos` ya Wireshark huchapisha ripoti ndefu ya faili ya kunasa trafiki kwa chaguomsingi.<sup>[[10]](#references)</sup>

```
capinfos capture.pcap
```

### Ngrep

`ngrep` hutafuta ndani ya mizigo ya pakiti kwa kutumia misemo ya kawaida na hupokea vichujio vya BPF; `-I` husoma faili ya kunasa trafiki inayooana na pcap.<sup>[[11]](#references)</sup> Mfano huu unachanganya vipengele hivyo kutafuta ombi la HTTP ndani ya trafiki iliyochaguliwa.

```bash
ngrep -I packets.pcap "^GET" "port 80 and tcp and host 192.168 and dst host 192.168 and src host 192.168"
```

### <span class="translation-source-anchor" id="carving"></span>Uchongaji

Kutumia mbinu za kawaida za kuchonga kunaweza kusaidia kutoa faili na taarifa kutoka kwenye pcap:


{{#ref}}
../partitions-file-systems-carving/file-data-carving-recovery-tools.md
{{#endref}}

### <span class="translation-source-anchor" id="capturing-credentials"></span>Kunasa vitambulisho vya kuingia

Unaweza kutumia [PCredz](https://github.com/lgandx/PCredz) kuchanganua na kutoa vitambulisho kutoka kwenye faili ya PCAP iliyohifadhiwa au kiolesura kinachotumika moja kwa moja.<sup>[[12]](#references)</sup>

## <span class="translation-source-anchor" id="check-exploitsmalware"></span>Kagua Matumizi Mabaya/Virusi

### Suricata

**Sakinisha na usanidi**

```
apt-get install suricata
apt-get install oinkmaster
echo "url = http://rules.emergingthreats.net/open/suricata/emerging.rules.tar.gz" >> /etc/oinkmaster.conf
oinkmaster -C /etc/oinkmaster.conf -o /etc/suricata/rules
```

**Kagua pcap**

Chaguo la `-r` la Suricata hucheza upya PCAP katika hali ya nje ya mtandao; katika mfano huu, `-k none` huzima ukaguzi wa jumla ya hundi, `-v` huongeza kiwango cha kumbukumbu, na `-l` huchagua saraka ya kumbukumbu.<sup>[[13]](#references)</sup>

```
suricata -r packets.pcap -c /etc/suricata/suricata.yaml -k none -v -l log
```

Kwa usanidi wa kiolesura cha moja kwa moja, usanidi wa IPS ndani ya mstari, na sintaksia ya sahihi, angalia [Usakinishaji wa Suricata na kanuni](../../../linux-hardening/network-information/iptables-and-suricata.md#suricata). Mchakato wa PCAP ya nje ya mtandao ulio hapo juu unabaki hapa.

### YaraPcap

[**YaraPCAP**](https://github.com/kevthehermit/YaraPcap) huchakata mitiririko ya HTTP kutoka faili za PCAP, inaweza kufungua mitiririko ya gzip, huchanganua faili zilizotolewa kwa YARA, huandika `report.txt`, na inaweza kuhifadhi faili zinazolingana kwenye saraka.<sup>[[14]](#references)</sup>

### <span class="translation-source-anchor" id="malware-analysis"></span>Uchambuzi wa Programu Hasidi

Angalia kama unaweza kupata alama yoyote ya programu hasidi inayojulikana:


{{#ref}}
../malware-analysis.md
{{#endref}}

## Zeek

Kwa kumbukumbu zilizopangwa badala ya PCAP, tumia [uchanganuzi wa miunganisho wa Zeek na RITA](../network-log-analysis.md#connection-durations-counts-and-beacons) na [uchanganuzi wa kumbukumbu za DNS](../network-log-analysis.md#dns-queries-record-types-and-domains).

## <span class="translation-source-anchor" id="other-pcap-analysis-tricks"></span>Mbinu nyingine za uchanganuzi wa pcap

Kwa faili ya kunasa trafiki iliyo na **uchujaji wa data kupitia DNSCat isiyosimbwa**, tazama [Uchanganuzi wa maswali ya DNSCat na urejeshaji wa mtiririko](dnscat-exfiltration.md). Kuweka handaki la DNSCat ni kazi tofauti.

{{#ref}}
wifi-pcap-analysis.md
{{#endref}}


{{#ref}}
usb-keystrokes.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Mwongozo wa mtumiaji wa Wireshark: Kufungua faili za kunasa trafiki](https://www.wireshark.org/docs/wsug_html_chunked/ChIOOpenSection.html)
- [2] [pcapfix - huduma ya mtandaoni ya kurekebisha pcap / pcapng](https://f00l.de/hacking/pcapfix.php)
- [3] [Muhtasari wa VirusTotal API v3](https://docs.virustotal.com/reference/overview)
- [4] [Uchanganuzi Mseto](https://www.hybrid-analysis.com/)
- [5] [Kichanganuzi cha PCAP cha A-Packets](https://apackets.com/)
- [6] [Xplico - Kuhusu](https://www.xplico.org/about)
- [7] [NetworkMiner](https://www.netresec.com/?page=NetworkMiner)
- [8] [NetWitness Investigator, programu huria](https://www.netwitness.com/contact-us/netwitness-investigator-freeware/)
- [9] [Hifadhi ya BruteShark](https://github.com/odedshimon/BruteShark)
- [10] [Kitabu cha mwongozo cha Wireshark `capinfos`](https://www.wireshark.org/docs/man-pages/capinfos.html)
- [11] [Nyaraka za ngrep](https://ngrep.sourceforge.net/usage.html)
- [12] [Hifadhi ya PCredz](https://github.com/lgandx/PCredz)
- [13] [Chaguo za mstari wa amri za Suricata](https://docs.suricata.io/en/latest/command-line-options.html)
- [14] [Hifadhi ya YaraPcap](https://github.com/kevthehermit/YaraPcap)
- [15] [Hati za Wireshark `editcap`](https://www.wireshark.org/docs/wsug_html_chunked/AppToolseditcap.html)
- [16] [Tangazo la API ya Upakiaji ya PacketTotal](https://medium.com/packettotal/the-packettotal-upload-api-26f48e53f0ee)

{{#include ../../../banners/hacktricks-training.md}}
