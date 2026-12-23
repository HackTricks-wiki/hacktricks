# <span class="translation-source-anchor" id="dnscat-pcap-analysis"></span>Uchambuzi wa PCAP ya DNSCat

{{#include ../../../banners/hacktricks-training.md}}

Ikiwa una PCAP yenye data **iliyotolewa kwa njia fiche kwa kutumia DNSCat** (bila kutumia usimbaji fiche), huenda ukaweza kurejesha maudhui yaliyotolewa.

Kwa kazi tofauti ya kusanidi handaki la amri na udhibiti la DNSCat2, angalia [Uwekaji handaki wa DNS kwa kutumia DNSCat2](../../../generic-hacking/tunneling-and-port-forwarding.md#dnscat2). Udecodi ulio hapa chini unatumika kwa trafiki iliyorekodiwa ambayo haijasimbwa fiche.

## <span class="translation-source-anchor" id="decode-unencrypted-client-queries"></span>Tambua hoja za mteja ambazo hazijasimbwa

[Maelezo ya BSidesSF 2017](https://github.com/jrmdev/ctf-writeups/tree/master/bsidessf-2017/dnscap) yalirejesha PNG kwa kusimbua lebo za hoja, kuruka metadata ya itifaki na kuondoa utumaji upya. Ulinganishaji wake wa payloadi zilizo karibu ulikuwa njia ya mkato mahususi kwa kunasa huku, si uunganishaji wa jumla wa mtiririko.<sup>[[2]](#references)</sup>

Kwa pakiti ya **`MSG` ambayo haijasimbwa (`message_type = 0x01`)**, baiti 9 za kwanza zilizosimbuliwa ni `packet_id` (2), `message_type` (1), `session_id` (2), `seq` (2) na `ack` (2), huku sehemu zote za baiti nyingi zikiwa katika mpangilio wa baiti wa mtandao. Ni baiti zilizo baada ya kichwa hiki pekee ndizo data ya mtiririko. Usitumie mpangilio huu kwa `SYN`, `FIN` au miili iliyosimbwa.<sup>[[1]](#references)[[4]](#references)</sup>

Kwanza tenga trafiki ya mteja mmoja kwa kutumia [utaratibu wa kuchuja wa Wireshark](wireshark-tricks.md#filters), kisha weka njia ya kunasa na kikoa cha handaki hapa chini. Mfano wa Python 3 hutoa **orodha ya vipande** iliyotenganishwa kwa vichupo, huhifadhi payloadi za mfumo wa jozi katika umbo la heksadesimali na kuchagua hoja kwa `DNS.qr == 0` badala ya kukisia mwelekeo kutokana na kutokuwepo kwa rekodi za majibu.<sup>[[1]](#references)[[5]](#references)</sup>

<details>
<summary>Python 3: kagua vipande vya MSG ambavyo havijasimbwa bila kutupa utumaji upya</summary>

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

Mfano huu unachukulia kuwa ujumbe kamili wa DNS na umbo la hoja la `<encoded-data>.<domain>`. Hoja za modi ya moja kwa moja zinaweza kutumia `dnscat.<encoded-data>` badala yake. Uchimbaji wa hoja pekee haurudishi data kutoka seva kwenda kwa mteja iliyo katika majibu ya DNS, kwa kuwa uundaji wa fremu hutegemea aina ya rekodi.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="reassemble-before-carving"></span>Unganisha upya kabla ya kuchimbua faili

Payloadi zinazofanana zinaweza kuwa halali katika nafasi tofauti za mtiririko, kwa hiyo kuondoa nakala zinazofanana kwa kutegemea maudhui pekee kunaweza kuharibu faili iliyorejeshwa.<sup>[[6]](#references)</sup> Badala yake tumia sehemu za kipindi na mfuatano za itifaki:<sup>[[1]](#references)[[8]](#references)</sup>

- Weka kila ncha/kikoa, muda wa kipindi na mwelekeo tofauti. Tumia mabadilishano ya `SYN` kutambua nambari za awali za mfuatano na chaguo za kipindi.
- Weka baiti za payloadi kwenye nafasi zake za mfuatano. Ongeza urefu wa payloadi kwenye mfuatano unaotarajiwa, kwa kutumia moduli ya 65536. Zingatia kufurika badala ya kupanga thamani zote za biti 16 kwa namba, na weka alama kwenye sehemu zinazokosekana badala ya kuunganisha data katika mipasuko.
- Linganisha safu za baiti zinazopishana ili kutambua utumaji upya. Hifadhi maudhui yanayofanana katika nafasi tofauti. `packet_id` inayowekwa kwa nasibu hutumika kuzuia akiba ya DNS, si kupanga mtiririko au kuondoa nakala.
- Tumia `ack` ya mwelekeo tofauti kukagua ni baiti zipi zilizokubaliwa. Tofautisha mianya ya kunasa na baiti zilizothibitishwa kuwa zimewasilishwa.

Wakati `SYN` ya mteja ina `OPT_COMMAND` (`0x20`), data ya mtiririko iliyounganishwa upya huwa na pakiti za amri: urefu wa baiti 4, big-endian (bila kujumuisha sehemu ya urefu), `packed_id` ya baiti 2, `command_id` ya baiti 2, kisha sehemu mahususi za amri. Amri moja inaweza kuenea katika pakiti kadhaa za `MSG`. Jibu la `COMMAND_DOWNLOAD` (`0x0003`) huwa na baiti za faili baada ya kichwa hiki cha amri, kwa hiyo changanua urefu wa amri baada ya kuunganisha upya mtiririko badala ya kuondoa kichwa kingine kisichobadilika kutoka kwa kila pakiti ya DNS.<sup>[[7]](#references)</sup>

Kwa mitiririko ghafi ya kiweko au vizalia vingine vilivyopachikwa, tumia [uchimbuaji wa faili](../partitions-file-systems-carving/file-data-carving-recovery-tools.md) baada tu ya kuunda upya mtiririko. Sampuli ya BSidesSF ilikuwa na saini ya PNG baada ya metadata ya ziada ya programu, si mara tu baada ya kila kichwa cha DNSCat.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="text-oriented-decoder"></span>Kisimbuaji kinacholenga maandishi

Hifadhi ya [DNScat-Decoder](https://github.com/josemlwdf/DNScat-Decoder) ina kisaidizi cha Python 3 kinachotoa maandishi yanayosomeka kutoka kwenye majina ya hoja za DNS kwa kikoa maalum. Hupuuza vipande ambavyo havifaulu kusimbuliwa kwa UTF-8, huchuja herufi zisizoweza kuchapishwa na kuondoa nakala zinazofanana kulingana na maudhui ya maandishi, kwa hivyo **si dekoda ya mtiririko isiyopoteza taarifa ya faili za binary au inayozingatia mfuatano**.<sup>[[3]](#references)</sup>

```bash
python3 dnscat_decoder.py sample.pcap bad_domain
```



## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Hati za itifaki ya dnscat2](https://github.com/iagox86/dnscat2/blob/master/doc/protocol.md)
- [2] [Makala ya uchunguzi wa PCAP ya DNSCat2 – CTF ya BSidesSF 2017](https://github.com/jrmdev/ctf-writeups/tree/master/bsidessf-2017/dnscap)
- [3] [DNScat-Decoder](https://github.com/josemlwdf/DNScat-Decoder)
- [4] [Kichanganuzi na kisimbaji cha pakiti za dnscat2](https://github.com/iagox86/dnscat2/blob/master/server/controller/packet.rb)
- [5] [Marejeleo ya safu ya DNS ya Scapy](https://scapy.readthedocs.io/en/latest/api/scapy.layers.dns.html)
- [6] [CTF ya BSidesSF – Mwongozo wa DNSCap](https://blog.xpnsec.com/bsidessf-dnscap/)
- [7] [Itifaki ya amri ya dnscat2](https://github.com/iagox86/dnscat2/blob/master/doc/command_protocol.md)
- [8] [Ushughulikiaji wa vipindi vya dnscat2 na mzunguko wa nambari za mfuatano](https://github.com/iagox86/dnscat2/blob/master/server/controller/session.rb)
{{#include ../../../banners/hacktricks-training.md}}
