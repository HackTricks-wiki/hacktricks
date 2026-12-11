# <span class="translation-source-anchor" id="pcap-inspection"></span>Ukaguzi wa Pcap

{{#include ../../../banners/hacktricks-training.md}}

> [!TIP]
> **PCAP** na **PCAPNG** ni miundo tofauti ya kunasa trafiki; **PCAPNG ni mrithi wa PCAP unaoweza kunyumbulika na kupanuliwa**, lakini usaidizi hutofautiana kati ya zana. Ikiwa zana haiwezi kusoma PCAPNG, ibadilishe kuwa PCAP ukitumia Wireshark au zana nyingine inayooana.<sup>[[1]](#references)[[18]](#references)</sup>

## <span class="translation-source-anchor" id="online-tools-for-pcaps"></span>Zana za mtandaoni za pcaps

- Ikiwa kichwa cha pcap yako **kimeharibika** unapaswa kujaribu **kukirekebisha** ukitumia: [http://f00l.de/hacking/**pcapfix.php**](http://f00l.de/hacking/pcapfix.php).<sup>[[2]](#references)</sup>
- Toa **maelezo** na utafute **programu hasidi** ndani ya pcap katika [**PacketTotal**](https://packettotal.com).<sup>[[19]](#references)</sup>
- Tafuta **shughuli hasidi** ukitumia [**www.virustotal.com**](https://www.virustotal.com) na [**www.hybrid-analysis.com**](https://www.hybrid-analysis.com).<sup>[[3]](#references)[[4]](#references)</sup>
- **Uchambuzi kamili wa pcap kupitia kivinjari katika** [**https://apackets.com/**](https://apackets.com/).<sup>[[5]](#references)</sup>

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

### YaraPcap

[**YaraPCAP**](https://github.com/kevthehermit/YaraPcap) huchakata mitiririko ya HTTP kutoka faili za PCAP, inaweza kufungua mitiririko ya gzip, huchanganua faili zilizotolewa kwa YARA, huandika `report.txt`, na inaweza kuhifadhi faili zinazolingana kwenye saraka.<sup>[[14]](#references)</sup>

### <span class="translation-source-anchor" id="malware-analysis"></span>Uchambuzi wa Programu Hasidi

Angalia kama unaweza kupata alama yoyote ya programu hasidi inayojulikana:


{{#ref}}
../malware-analysis.md
{{#endref}}

## Zeek

> [Zeek](https://docs.zeek.org/en/master/about.html) ni kichanganuzi tulivu cha trafiki ya mtandao chenye msimbo huria, kinachotumika kama Kifuatiliaji cha Usalama wa Mtandao (NSM) na kwa uchanganuzi mpana zaidi wa trafiki, ikiwemo kupima utendaji na kutatua matatizo.<sup>[[15]](#references)</sup>

Zeek hutengeneza kumbukumbu zenye muundo badala ya faili za PCAP, kwa hiyo tumia zana za kuchanganua kumbukumbu kama `zeek-cut` ili kukagua kumbukumbu hizo.<sup>[[15]](#references)[[16]](#references)</sup>

### <span class="translation-source-anchor" id="connections-info"></span>Taarifa za miunganisho

Mifano iliyo hapa chini hutumia `zeek-cut` kuchagua sehemu zenye majina kutoka kwenye kumbukumbu za TSV, kisha hutumia zana za kawaida za Unix kupanga na kuhesabu miunganisho; RITA pia inaweza kuingiza kumbukumbu za Zeek kwa uchanganuzi wa miunganisho mirefu, mawasiliano ya mara kwa mara na uchujaji wa DNS kupitia handaki.<sup>[[16]](#references)[[17]](#references)</sup>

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

### <span class="translation-source-anchor" id="dns-info"></span>Taarifa za DNS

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
- [4] [Hybrid Analysis](https://www.hybrid-analysis.com/)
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
- [15] [Zeek ni nini?](https://docs.zeek.org/en/master/about/what.html)
- [16] [Mafunzo ya kumbukumbu za Zeek](https://docs.zeek.org/en/master/tutorial/logs.html)
- [17] [Hifadhi ya RITA](https://github.com/activecm/rita)
- [18] [Nyaraka za Wireshark `editcap`](https://www.wireshark.org/docs/wsug_html_chunked/AppToolseditcap.html)
- [19] [Tangazo la API ya upakiaji ya PacketTotal](https://medium.com/packettotal/the-packettotal-upload-api-26f48e53f0ee)

{{#include ../../../banners/hacktricks-training.md}}
