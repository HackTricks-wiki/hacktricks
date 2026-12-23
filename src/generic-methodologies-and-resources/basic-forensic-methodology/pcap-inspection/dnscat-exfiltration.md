# <span class="translation-source-anchor" id="dnscat-pcap-analysis"></span>DNSCat-pcap-ontleding

{{#include ../../../banners/hacktricks-training.md}}

As jy ’n PCAP het met data wat **deur DNSCat uitgehaal is** (sonder enkripsie), kan jy moontlik die uitgehaalde inhoud herwin.

Vir die afsonderlike taak om ’n DNSCat2-beheer-en-beveltonnel op te stel, sien [DNS-tonneling met DNSCat2](../../../generic-hacking/tunneling-and-port-forwarding.md#dnscat2). Die onderstaande dekodering is van toepassing op vasgelegde, ongeënkripteerde verkeer.

## <span class="translation-source-anchor" id="decode-unencrypted-client-queries"></span>Dekodeer ongeënkripteerde kliëntnavrae

Die [BSidesSF 2017-skrywe](https://github.com/jrmdev/ctf-writeups/tree/master/bsidessf-2017/dnscap) het ’n PNG herwin deur navraagetikette te dekodeer, protokolmetadata oor te slaan en heruitsendings te verwyder. Die vergelyking van aangrensende loonvragte was ’n kortpad wat spesifiek vir hierdie opname was, nie algemene stroomhermontering nie.<sup>[[2]](#references)</sup>

Vir ’n **ongeënkripteerde `MSG`-pakket (`message_type = 0x01`)** is die eerste 9 gedekodeerde grepe `packet_id` (2), `message_type` (1), `session_id` (2), `seq` (2) en `ack` (2), met alle veelgreepvelde in netwerkgrepevolgorde. Slegs grepe ná hierdie kopskrif is stroomdata. Moenie hierdie uitleg op `SYN`, `FIN` of geënkripteerde liggame toepas nie.<sup>[[1]](#references)[[4]](#references)</sup>

Isoleer eers een kliënt se verkeer met die [Wireshark-filterwerkvloei](wireshark-tricks.md#filters), en stel dan die opnamepad en tonneldomein hieronder in. Die Python 3-voorbeeld lewer ’n tabgeskeide **brokkie-inventaris** uit, hou binêre loonvragte as heksadesimale waardes en kies navrae met `DNS.qr == 0` eerder as om die rigting af te lei uit die afwesigheid van antwoordrekords.<sup>[[1]](#references)[[5]](#references)</sup>

<details>
<summary>Python 3: ondersoek ongeënkripteerde MSG-brokkies sonder om heruitsendings weg te gooi</summary>

```python
from scapy.all import DNS, DNSQR, PcapReader
import struct

suffix = b".jz-n-bs.local"  # Lowercase domain, leading dot, no trailing dot
print("frame\tsession\tseq\tack\tpayload_hex")
with PcapReader("ch21.pcap") as packets:
    for frame, p in enumerate(packets, 1):
        if DNS not in p or p[DNS].qr != 0 or DNSQR not in p:
            continue
        name = p[DNSQR].qname.rstrip(b".").lower()
        if not name.endswith(suffix):
            continue
        encoded = name[:-len(suffix)].replace(b".", b"")
        try:
            data = bytes.fromhex(encoded.decode("ascii"))
        except (UnicodeError, ValueError):
            continue
        if len(data) < 9 or data[2] != 0x01:
            continue
        packet_id, kind, session, seq, ack = struct.unpack(">HBHHH", data[:9])
        print(f"{frame}\t{session:04x}\t{seq}\t{ack}\t{data[9:].hex()}")
```

</details>

Hierdie voorbeeld neem volledige DNS-boodskappe en die `<encoded-data>.<domain>`-navraagvorm aan. Navrae in direkte modus kan eerder `dnscat.<encoded-data>` gebruik. Onttrekking van slegs navrae herwin nie data van bediener na kliënt uit DNS-antwoorde nie; die omraming daarvan hang van die rekordtipe af.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="reassemble-before-carving"></span>Hermonteer voordat jy data uithaal

Identiese loonvragte kan op verskillende stroomafsetpunte geldig wees, dus kan duplikaatverwydering op grond van inhoud alleen ’n herwonne lêer beskadig.<sup>[[6]](#references)</sup> Gebruik eerder die protokol se sessie- en volgordenommervelde:<sup>[[1]](#references)[[8]](#references)</sup>

- Hou elke eindpunt/domein, sessieduur en rigting apart. Gebruik die `SYN`-uitruiling om die aanvanklike volgordenommers en sessie-opsies te bepaal.
- Plaas loonvraggrepe by hul volgorde-afsetpunte. Verhoog die verwagte volgordenommer met die loonvraglengte, modulo 65536. Hanteer oorvloei eerder as om alle 16-bis-waardes numeries te sorteer, en merk ontbrekende reekse aan pleks daarvan om oor gapings saam te voeg.
- Vergelyk oorvleuelende greepvarte om heruitsendings te identifiseer. Behou identiese inhoud by verskillende afsetpunte. Die ewekansige `packet_id` is om DNS-kasberging te vermy, nie vir stroomordening of duplikaatverwydering nie.
- Gebruik die teenoorgestelde rigting se `ack` om na te gaan watter grepe bevestig is. Onderskei gapings in die opname van grepe wat as afgelewer bevestig is.

Wanneer die kliënt se `SYN` `OPT_COMMAND` (`0x20`) bevat, bevat die hermonteerde stroomdata opdragpakkette: ’n 4-greep big-endian-lengte (sonder die lengteveld), ’n 2-greep `packed_id`, ’n 2-greep `command_id`, gevolg deur opdragspesifieke velde. Een opdrag kan oor verskeie `MSG`-pakkette strek. ’n `COMMAND_DOWNLOAD`-antwoord (`0x0003`) dra lêergrepe ná hierdie opdragskopskrif; ontleed dus die opdraglengte ná stroomhermontering eerder as om nog ’n vaste kopskrif van elke DNS-pakket af te stroop.<sup>[[7]](#references)</sup>

Vir rou konsole-strome of ander ingebedde artefakte, pas [lêerontginning](../partitions-file-systems-carving/file-data-carving-recovery-tools.md) eers toe nadat jy die stroom gerekonstrueer het. Die BSidesSF-voorbeeld het ’n PNG-handtekening ná bykomende toepassingsmetadata bevat, nie onmiddellik ná elke DNSCat-kopskrif nie.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="text-oriented-decoder"></span>Teksgerigte dekodeerder

Die [DNScat-Decoder](https://github.com/josemlwdf/DNScat-Decoder)-bewaarplek verskaf ’n Python 3-hulpmiddel wat leesbare teks uit DNS-navraagnname vir ’n gespesifiseerde domein onttrek. Dit slaan brokkies oor wat nie UTF-8-dekodering slaag nie, filter nie-drukbare karakters uit en verwyder duplikate op grond van teksinhoud, dus **is dit nie ’n verlieslose dekodeerder vir binêre lêers of ’n stroomdekodeerder wat volgordebewus is nie**.<sup>[[3]](#references)</sup>

```bash
python3 dnscat_decoder.py sample.pcap bad_domain
```



## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [dnscat2-protokoldokumentasie](https://github.com/iagox86/dnscat2/blob/master/doc/protocol.md)
- [2] [DNSCat2-pcap-forensiese ontleding – BSidesSF 2017 CTF](https://github.com/jrmdev/ctf-writeups/tree/master/bsidessf-2017/dnscap)
- [3] [DNScat-dekodeerder](https://github.com/josemlwdf/DNScat-Decoder)
- [4] [dnscat2-pakketontleder en -serialiseerder](https://github.com/iagox86/dnscat2/blob/master/server/controller/packet.rb)
- [5] [Scapy DNS-laagverwysing](https://scapy.readthedocs.io/en/latest/api/scapy.layers.dns.html)
- [6] [BSidesSF CTF – DNSCap-stap-vir-stap-gids](https://blog.xpnsec.com/bsidessf-dnscap/)
- [7] [dnscat2-opdragprotokol](https://github.com/iagox86/dnscat2/blob/master/doc/command_protocol.md)
- [8] [dnscat2-sessiehantering en volgorde-omslag](https://github.com/iagox86/dnscat2/blob/master/server/controller/session.rb)
{{#include ../../../banners/hacktricks-training.md}}
