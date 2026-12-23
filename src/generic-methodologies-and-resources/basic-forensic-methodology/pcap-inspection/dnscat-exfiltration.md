# <span class="translation-source-anchor" id="dnscat-pcap-analysis"></span>DNSCat analiza PCAP-a

{{#include ../../../banners/hacktricks-training.md}}

Ako imate PCAP sa podacima koji se **iznose putem DNSCat-a** (bez šifrovanja), možda ćete moći da povratite izneseni sadržaj.

Za zaseban zadatak uspostavljanja DNSCat2 komandno-kontrolnog tunela pogledajte [DNS tunelovanje pomoću DNSCat2](../../../generic-hacking/tunneling-and-port-forwarding.md#dnscat2). Dekodiranje u nastavku odnosi se na snimljeni, nešifrovani saobraćaj.

## <span class="translation-source-anchor" id="decode-unencrypted-client-queries"></span>Dekodiranje nešifrovanih klijentskih upita

U [izveštaju sa BSidesSF 2017](https://github.com/jrmdev/ctf-writeups/tree/master/bsidessf-2017/dnscap) PNG je rekonstruisan dekodiranjem oznaka upita, preskakanjem metapodataka protokola i uklanjanjem retransmisija. Poređenje susednih korisnih podataka bilo je prečica specifična za to hvatanje saobraćaja, a ne opšta rekonstrukcija toka.<sup>[[2]](#references)</sup>

Za **nešifrovani paket `MSG` (`message_type = 0x01`)**, prvih 9 dekodiranih bajtova čine `packet_id` (2), `message_type` (1), `session_id` (2), `seq` (2) i `ack` (2); sva višebajtna polja su u mrežnom redosledu bajtova. Samo bajtovi posle ovog zaglavlja predstavljaju podatke toka. Nemojte primenjivati ovaj raspored na `SYN`, `FIN` niti na šifrovana tela.<sup>[[1]](#references)[[4]](#references)</sup>

Najpre izdvojite saobraćaj jednog klijenta koristeći [postupak filtriranja u Wiresharku](wireshark-tricks.md#filters), a zatim ispod navedite putanju do snimka i domen tunela. Primer za Python 3 daje **inventar segmenata** razdvojen tabulatorima, čuva binarne korisne podatke u heksadecimalnom obliku i bira upite pomoću `DNS.qr == 0`, umesto da zaključuje o smeru na osnovu odsustva zapisa odgovora.<sup>[[1]](#references)[[5]](#references)</sup>

<details>
<summary>Python 3: pregled nešifrovanih MSG segmenata bez odbacivanja retransmisija</summary>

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

Ovaj primer pretpostavlja potpune DNS poruke i oblik upita `<encoded-data>.<domain>`. Upiti u direktnom režimu mogu umesto toga da koriste `dnscat.<encoded-data>`. Izdvajanje samo upita ne vraća podatke od servera ka klijentu iz DNS odgovora, čije uokviravanje zavisi od tipa zapisa.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="reassemble-before-carving"></span>Ponovo sastavite tok pre izdvajanja

Identični korisni podaci mogu biti ispravni na različitim pomerajima u toku, pa deduplikacija zasnovana samo na sadržaju može oštetiti rekonstruisanu datoteku.<sup>[[6]](#references)</sup> Umesto toga koristite polja sesije i sekvence protokola:<sup>[[1]](#references)[[8]](#references)</sup>

- Držite svaki par krajnjih tačaka/domen, trajanje sesije i smer odvojeno. Koristite razmenu `SYN` da utvrdite početne brojeve sekvence i opcije sesije.
- Postavite bajtove korisnih podataka na njihove pomeraje u sekvenci. Uvećajte očekivanu sekvencu za dužinu korisnih podataka, modulo 65536. Uzmite u obzir kružno prelivanje, umesto da numerički sortirate sve 16-bitne vrednosti, i označite nedostajuće opsege umesto da spajate podatke preko praznina.
- Uporedite preklapajuće opsege bajtova da biste prepoznali retransmisije. Sačuvajte jednak sadržaj na različitim pomerajima. Slučajni `packet_id` služi za izbegavanje DNS keširanja, a ne za redosled toka ili deduplikaciju.
- Koristite `ack` iz suprotnog smera da proverite koji su bajtovi potvrđeni. Razlikujte praznine u snimku od bajtova za koje je potvrđeno da su isporučeni.

Kada klijentov `SYN` sadrži `OPT_COMMAND` (`0x20`), ponovo sastavljeni podaci toka sadrže komandne pakete: 4-bajtno big-endian polje dužine (bez samog polja dužine), 2-bajtni `packed_id`, 2-bajtni `command_id`, a zatim polja specifična za komandu. Jedna komanda može da se proteže kroz više `MSG` paketa. Odgovor `COMMAND_DOWNLOAD` (`0x0003`) sadrži bajtove datoteke nakon ovog zaglavlja komande, zato parsirajte dužinu komande nakon ponovnog sastavljanja toka, umesto da iz svakog DNS paketa uklanjate još jedno fiksno zaglavlje.<sup>[[7]](#references)</sup>

Za sirove konzolne tokove ili druge ugrađene artefakte, primenite [izdvajanje datoteka](../partitions-file-systems-carving/file-data-carving-recovery-tools.md) tek nakon rekonstrukcije toka. U uzorku sa BSidesSF-a, PNG potpis se nalazio iza dodatnih metapodataka aplikacije, a ne neposredno iza svakog DNSCat zaglavlja.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="text-oriented-decoder"></span>Dekoder usmeren na tekst

Repozitorijum [DNScat-Decoder](https://github.com/josemlwdf/DNScat-Decoder) nudi pomoćni alat za Python 3 koji izdvaja čitljiv tekst iz naziva DNS upita za navedeni domen. Preskače blokove koji ne mogu da se dekodiraju kao UTF-8, filtrira neštampajuće znakove i uklanja duplikate na osnovu tekstualnog sadržaja, pa **nije dekoder binarnih datoteka ili tokova koji čuva sve podatke i vodi računa o redosledu**.<sup>[[3]](#references)</sup>

```bash
python3 dnscat_decoder.py sample.pcap bad_domain
```



## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [dokumentacija protokola dnscat2](https://github.com/iagox86/dnscat2/blob/master/doc/protocol.md)
- [2] [forenzički izveštaj o PCAP-u DNSCat2 – CTF BSidesSF 2017.](https://github.com/jrmdev/ctf-writeups/tree/master/bsidessf-2017/dnscap)
- [3] [DNScat-Decoder](https://github.com/josemlwdf/DNScat-Decoder)
- [4] [parser i serijalizator paketa dnscat2](https://github.com/iagox86/dnscat2/blob/master/server/controller/packet.rb)
- [5] [referenca za DNS sloj u Scapy-ju](https://scapy.readthedocs.io/en/latest/api/scapy.layers.dns.html)
- [6] [BSidesSF CTF – vodič kroz DNSCap](https://blog.xpnsec.com/bsidessf-dnscap/)
- [7] [komandni protokol dnscat2](https://github.com/iagox86/dnscat2/blob/master/doc/command_protocol.md)
- [8] [upravljanje sesijama i kružno prebacivanje brojeva sekvence u dnscat2](https://github.com/iagox86/dnscat2/blob/master/server/controller/session.rb)
{{#include ../../../banners/hacktricks-training.md}}
