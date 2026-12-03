# <span class="translation-source-anchor" id="zips-tricks"></span>ZIP-truuks

{{#include ../../../banners/hacktricks-training.md}}

**Opdragreëlnutsgoed** om **zip-lêers** te bestuur, is noodsaaklik om zip-lêers te diagnoseer, herstel en kraak. Hier is ’n paar belangrike nutsprogramme:<sup>[[1]](#references)</sup>

- **`unzip`**: Wys waarom ’n zip-lêer moontlik nie uitgepak kan word nie.
- **`zipdetails -v`**: Bied ’n gedetailleerde ontleding van die velde in die zip-lêerformaat.<sup>[[3]](#references)</sup>
- **`zipinfo`**: Lys die inhoud van ’n zip-lêer sonder om dit uit te pak.
- **`zip -F input.zip --out output.zip`** en **`zip -FF input.zip --out output.zip`**: Probeer beskadigde zip-lêers herstel.
- **[fcrackzip](https://github.com/hyc/fcrackzip)**: ’n Nutsprogram vir woordeboek- en brute-force-aanvalle op ZIP-wagwoorde; die uitvoerbaarheid hang af van die wagwoordsoekruimte.<sup>[[15]](#references)</sup>

Die [Zip-lêerformaatspesifikasie](https://pkware.cachefly.net/webdocs/casestudies/APPNOTE.TXT) verskaf omvattende besonderhede oor die struktuur en standaarde van zip-lêers.<sup>[[4]](#references)</sup>

Tradisionele wagwoordbeskermde ZIP-lêers laat gewoonlik lêername en lêergroottes sigbaar, anders as kopskrif-enkripsiemodusse wat deur RAR en 7z ondersteun word. ’n Bekende-teks-aanval op ZipCrypto herwin **interne enkripsiesleutels**, nie noodwendig die oorspronklike wagwoord nie; die sleutels is genoeg om inskrywings te dekripteer wat met dieselfde wagwoord geënkripteer is.<sup>[[13]](#references)</sup> Die aanval vereis bekende grepe van die stroom **voor enkripsie**: vir ’n ongekomprimeerde lêer is dit die oorspronklike lêergrepe, maar vir ’n DEFLATE-lêer is dit die saamgeperste grepe, wat kan vereis dat die presiese kompressie-uitset herskep word.<sup>[[13]](#references)[[14]](#references)</sup> Sien [ZIP-aanval met bekende teks](../../../generic-hacking/brute-force.md#known-plaintext-zip-attack) vir ’n praktiese werksvloei. Vir agtergrond oor kriptanalise, sien [die artikel](https://math.ucr.edu/~mike/zipattacks.pdf) en [stap-vir-stap-gids](https://www.hackthissite.org/articles/read/793).<sup>[[11]](#references)[[12]](#references)</sup> Hierdie ZipCrypto- aanval is nie van toepassing op AES-geënkripteerde ZIP-inskrywings nie.<sup>[[13]](#references)</sup>

---

## <span class="translation-source-anchor" id="anti-reversing-tricks-in-apks-using-manipulated-zip-headers"></span>Anti-omkeringstruuks in APK’s met gemanipuleerde ZIP-kopskrifte

Moderne Android-wanware-aflaaiers gebruik misvormde ZIP-metadata om statiese nutsprogramme (jadx/apktool/unzip) te laat misluk, terwyl die APK op die toestel installeerbaar bly. Die algemeenste truuks is:<sup>[[2]](#references)</sup>

- Vals enkripsie deur bis 0 van die ZIP General Purpose Bit Flag (GPBF) in te stel
- Misbruik van groot/aangepaste ekstra velde om ontleders te verwar
- Botsings tussen lêer-/gidsname om werklike artefakte te versteek (bv. ’n gids met die naam `classes.dex/` langs die werklike `classes.dex`)

### <span class="translation-source-anchor" id="1-fake-encryption-gpbf-bit-0-set-without-real-crypto"></span>1) Vals enkripsie (GPBF-bis 0 gestel) sonder werklike kriptografie

Symptoms:
- `jadx-gui` misluk met foutboodskappe soos:
  
  ```
  java.util.zip.ZipException: invalid CEN header (encrypted entry)
  ```
- `unzip` vra vir ’n wagwoord vir kern-APK-lêers, hoewel ’n geldige APK nie geënkripteerde `classes*.dex`, `resources.arsc` of `AndroidManifest.xml` kan bevat nie:
  
  ```bash
  unzip sample.apk
  [sample.apk] classes3.dex password:
    skipping: classes3.dex                          incorrect password
    skipping: AndroidManifest.xml/res/vhpng-xhdpi/mxirm.png  incorrect password
    skipping: resources.arsc/res/domeo/eqmvo.xml            incorrect password
    skipping: classes2.dex                          incorrect password
  ```

Opsporing met zipdetails:

```bash
zipdetails -v sample.apk | less
```

Kyk na die General Purpose Bit Flag in die plaaslike en sentrale kopskrifte. ’n Aanduidende waarde is bis 0 gestel (Enkripsie), selfs vir kerninskrywings:

```
Extract Zip Spec      2D '4.5'
General Purpose Flag  0A09
  [Bit 0]   1 'Encryption'
  [Bits 1-2] 1 'Maximum Compression'
  [Bit 3]   1 'Streamed'
  [Bit 11]  1 'Language Encoding'
```

Heuristiek: As ’n APK op die toestel installeer en loop, maar kerningange vir nutsmiddels “geënkripteer” lyk, is daar met die GPBF gepeuter.

Los dit op deur GPBF-bis 0 in beide die plaaslike lêeropskrifte (LFH) en sentrale-gidsinskrywings (CD) skoon te maak. Minimale greepveranderaar:

<details>
<summary>Minimale GPBF-bis-skoonmaakgreepveranderaar</summary>

```python
# gpbf_clear.py – clear encryption bit (bit 0) in ZIP local+central headers
import struct, sys

SIG_LFH = b"\x50\x4b\x03\x04"  # Local File Header
SIG_CDH = b"\x50\x4b\x01\x02"  # Central Directory Header

def patch_flags(buf: bytes, sig: bytes, flag_off: int):
    out = bytearray(buf)
    i = 0
    patched = 0
    while True:
        i = out.find(sig, i)
        if i == -1:
            break
        flags, = struct.unpack_from('<H', out, i + flag_off)
        if flags & 1:  # encryption bit set
            struct.pack_into('<H', out, i + flag_off, flags & 0xFFFE)
            patched += 1
        i += 4  # move past signature to continue search
    return bytes(out), patched

if __name__ == '__main__':
    inp, outp = sys.argv[1], sys.argv[2]
    data = open(inp, 'rb').read()
    data, p_lfh = patch_flags(data, SIG_LFH, 6)  # LFH flag at +6
    data, p_cdh = patch_flags(data, SIG_CDH, 8)  # CDH flag at +8
    open(outp, 'wb').write(data)
    print(f'Patched: LFH={p_lfh}, CDH={p_cdh}')
```

</details>

Usage:

```bash
python3 gpbf_clear.py obfuscated.apk normalized.apk
zipdetails -v normalized.apk | grep -A2 "General Purpose Flag"
```

Slegs bis 0 behoort te verander: byvoorbeeld, `0A09` word `0A08`, nie `0000` nie. Hierdie minimale greepveranderaar soek na opskrifhandtekeninge in rou grepe, dus kan grepe wat soos handtekeninge lyk binne lêerdata vals ooreenstemmings veroorsaak; werk op ’n kopie en bevestig die gevolglike inskrywingslys en opskrifte voordat jy die uitvoer gebruik.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="2-largecustom-extra-fields-to-break-parsers"></span>2) Groot/aangepaste Ekstra-velde om ontleders te breek

Aanvallers prop opskrifte vol oorgroot Ekstra-velde en vreemde ID’s om dekompileerders te laat struikel. In die praktyk kan jy pasgemaakte merkers teëkom (bv. stringe soos `JADXBLOCK`) wat daarin ingebed is.

Inspection:

```bash
zipdetails -v sample.apk | sed -n '/Extra ID/,+4p' | head -n 50
```

Voorbeelde wat waargeneem is: onbekende ID’s soos `0xCAFE` (“Java Executable”) of `0x414A` (“JA:”) met groot loonvragte.<sup>[[2]](#references)</sup>

DFIR-heuristieke:
- Maak ’n waarskuwing wanneer Ekstra-velde buitengewoon groot is vir kerningange (`classes*.dex`, `AndroidManifest.xml`, `resources.arsc`).
- Beskou onbekende Ekstra-ID’s op daardie inskrywings as verdag.

Praktiese versagting: deur die argief te herbou (bv. deur onttrekte lêers weer te argiveer), word kwaadwillige Ekstra-velde verwyder. As nutsmiddels weier om te onttrek weens vals enkripsie, maak eers GPBF-bis 0 skoon soos hierbo, en pak dan weer in:

```bash
mkdir /tmp/apk
unzip -qq normalized.apk -d /tmp/apk
(cd /tmp/apk && zip -qr ../clean.apk .)
```

### <span class="translation-source-anchor" id="3-filedirectory-name-collisions-hiding-real-artifacts"></span>3) Lêer-/gidsnaam-botsings (wat regte artefakte versteek)

’n ZIP kan sowel ’n lêer `X` as ’n gids `X/` bevat. Sommige onttrekkers en dekompileerders raak deurmekaar en kan die regte lêer met ’n gidsinskrywing oorlê of versteek. Dit is waargeneem by inskrywings wat bots met kern-APK-name soos `classes.dex`.

Triage en veilige onttrekking:

```bash
# List potential collisions (names that differ only by trailing slash)
zipinfo -1 sample.apk | awk '{n=$0; sub(/\/$/,"",n); print n}' | sort | uniq -d

# Extract while preserving the real files by renaming on conflict
unzip normalized.apk -d outdir
# When prompted:
# replace outdir/classes.dex? [y]es/[n]o/[A]ll/[N]one/[r]ename: r
# new name: unk_classes.dex
```

Programmatiese opsporing ná die regstelling:

```python
from zipfile import ZipFile
from collections import defaultdict

with ZipFile('normalized.apk') as z:
    names = z.namelist()

collisions = defaultdict(list)
for n in names:
    base = n[:-1] if n.endswith('/') else n
    collisions[base].append(n)

for base, variants in collisions.items():
    if len(variants) > 1:
        print('COLLISION', base, '->', variants)
```

Idees vir blouspan-opsporing:
- Merk APK’s waarvan die plaaslike opskrifte enkripsie aandui (GPBF-bis 0 = 1), maar wat steeds installeer/loop.
- Merk groot/onbekende Ekstra-velde op kerningange (soek na merkers soos `JADXBLOCK`).
- Merk padbotsings (`X` en `X/`), spesifiek vir `AndroidManifest.xml`, `resources.arsc`, `classes*.dex`.

---

## <span class="translation-source-anchor" id="other-malicious-zip-tricks-20242026"></span>Ander kwaadwillige ZIP-truuks (2024–2026)

### <span class="translation-source-anchor" id="concatenated-central-directories-multi-eocd-evasion"></span>Aaneengeskakelde sentrale gidse (ontduiking deur verskeie EOCD’s)

In ’n uitvissingveldtog in 2024 het aanvallers ’n enkele blok versprei wat in werklikheid **twee ZIP-lêers was wat aan mekaar gekoppel is**. Elkeen het sy eie End of Central Directory (EOCD)-rekord en sentrale gids gehad. Verskillende onttrekkers het verskillende gidse ontleed (7-Zip het die eerste een gelees, terwyl WinRAR die laaste een gelees het), wat aanvallers in staat gestel het om loonvragte te versteek wat net sommige nutsmiddels gewys het; skandeerders wat net een gids ondersoek, kan die ander argief miskyk.<sup>[[5]](#references)[[6]](#references)</sup>

**Triage-opdragte**

```bash
# Count EOCD signatures
binwalk -R "PK\x05\x06" suspect.zip
# Show EOCD records and their central-directory offsets
zipdetails --scan -v suspect.zip | grep -ni -A2 "end central"
```

As meer as een EOCD voorkom of daar waarskuwings oor "data after payload" is, verdeel die blob en ondersoek elke deel:

```bash
# Recover the second archive from its first local-file-header offset.
binwalk -R "PK\x03\x04" suspect.zip
# Adjust OFF to the second archive's local-header offset from that output.
OFF=123456
dd if=suspect.zip bs=1 skip="$OFF" of=tail.zip
7z l tail.zip   # list hidden content
```

### <span class="translation-source-anchor" id="quoted-overlap--overlapping-entry-bombs-non-recursive"></span>Kwotasie-oorvleuelingsbomme / oorvleuelende-inskrywingsbomme (nie-rekursief)

Kwotasie-oorvleuelings-ZIP-bomme bou ’n klein **kern** (’n hoogs saamgeperste DEFLATE-blok) en hergebruik dit oor oorvleuelende inskrywings. Volledige-oorvleuelingsvariante laat verskeie sentrale-gidsinskrywings na een plaaslike kop wys, terwyl kwotasie-oorvleuelingsvariante plaaslike koppe binne DEFLATE-strome aanhaal; die gepubliseerde konstruksie bereik meer as 28M:1 sonder geneste argiewe.<sup>[[7]](#references)</sup>

**Vinnige opsporing (dubbele LFH-offsets)**

```python
# detect full-overlap variants by identical relative offsets
import struct, sys
buf=open(sys.argv[1],'rb').read()
off=0; seen=set()
while True:
    i = buf.find(b'PK\x01\x02', off)
    if i<0: break
    rel = struct.unpack_from('<I', buf, i+42)[0]
    if rel in seen:
        print('OVERLAP at offset', rel)
        break
    seen.add(rel); off = i+4
```

**Hantering**
- Voer ’n proeflopie uit: `zipdetails -v file.zip | grep -n "Local Header Offset"` en vergelyk die verwysde plaaslike-kop-offsets en saamgeperste-datareekse; dubbele offsets dui op volledige-oorvleuelingsvariante.<sup>[[7]](#references)[[8]](#references)</sup>
- Beperk die aanvaarde totale ongekomprimeerde grootte en aantal inskrywings met ’n ontleder voordat jy uitpak; `zipinfo -t file.zip` rapporteer totale, maar dwing nie ’n veiligheidslimiet af nie.<sup>[[8]](#references)</sup>
- Wanneer jy wel moet uitpak, doen dit binne ’n cgroup/VM met SVE- en skyflimiete (vermy ineenstortings weens onbeperkte dekompressie).<sup>[[8]](#references)</sup>

---

### <span class="translation-source-anchor" id="local-header-vs-central-directory-parser-confusion"></span>Verwarring tussen plaaslike-kop- en sentrale-gidsontleders

Onlangse navorsing oor differensiële ontleders het getoon dat dubbelsinnigheid in ZIP-lêers steeds in moderne gereedskapkettings uitgebuit kan word. Die hoofgedagte is eenvoudig: sommige sagteware vertrou die **Local File Header (LFH)** , terwyl ander die **Central Directory (CD)** vertrou; een argief kan dus verskillende lêername, paaie, opmerkings, offsets of stelle inskrywings aan verskillende nutsmiddels voorlê.<sup>[[9]](#references)</sup>

Praktiese aanvallende gebruike:
- Laat ’n oplaai-filter, AV-voorskandering of pakketvalideerder ’n onskadelike lêer in die CD sien, terwyl die onttrekker ’n ander LFH-naam/-pad volg.
- Misbruik duplikaatname, inskrywings wat net in een struktuur voorkom, of dubbelsinnige Unicode-padmetadata (byvoorbeeld, die Info-ZIP Unicode Path Extra Field `0x7075`) sodat verskillende ontleders verskillende gidstrukture saamstel.
- Kombineer dit met padtraversering om ’n "onskadelike" argiefaansig tydens uitpak in ’n skryfprimitief te verander. Vir die uitpakgedeelte, sien [Argiefonttrekking-padtraversering](../../../generic-hacking/archive-extraction-path-traversal.md).

DFIR-triage:

```python
# compare Central Directory names against the referenced Local File Header names
import struct, sys
b = open(sys.argv[1], 'rb').read()
lfh = {}
i = 0
while (i := b.find(b'PK\x03\x04', i)) != -1:
    n, e = struct.unpack_from('<HH', b, i + 26)
    lfh[i] = b[i + 30:i + 30 + n].decode('utf-8', 'replace')
    i += 4
i = 0
while (i := b.find(b'PK\x01\x02', i)) != -1:
    n = struct.unpack_from('<H', b, i + 28)[0]
    off = struct.unpack_from('<I', b, i + 42)[0]
    cd = b[i + 46:i + 46 + n].decode('utf-8', 'replace')
    if off in lfh and cd != lfh[off]:
        print(f'NAME_MISMATCH off={off} cd={cd!r} lfh={lfh[off]!r}')
    i += 4
```

Vul dit aan met:

```bash
zipdetails -v suspect.zip | less
zipinfo -v suspect.zip | grep -E "file name|offset|comment"
```

Heuristics:
- Vir sekuriteitsensitiewe invoer, verwerp of isoleer argiewe met nie-ooreenstemmende LFH/CD-name, duplikaatlêername, verskeie EOCD-rekords of agterblywende grepe ná die finale EOCD.<sup>[[9]](#references)[[10]](#references)</sup>
- Beskou ZIP-lêers met ongewone ekstra Unicode-padvelde of teenstrydige opmerkings as verdag indien verskillende nutsmiddels nie oor die uitgepakte gidstruktuur saamstem nie.<sup>[[4]](#references)[[9]](#references)</sup>
- As ontleding belangriker is as die behoud van die oorspronklike grepe, pak die argief met ’n streng ontleder weer in nadat jy dit in ’n sandbox uitgepak het, en vergelyk die gevolglike lêerlys met die oorspronklike metadata.

Dit is belangrik buite pakket-ekosisteme: dieselfde soort dubbelsinnigheid kan loonvragte vir e-pospoorthekke, statiese skandeerders en pasgemaakte invoerpypleidings versteek wat ZIP-inhoud "loer" voordat ’n ander onttrekker die argief hanteer.<sup>[[9]](#references)</sup>

---





## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [CTF-forensiese veldgids (Mike se blog, CTF-kategorie)](https://michael-myers.github.io/blog/categories/ctf/)
- [2] [GodFather – Deel 1 – ’n multistadium-aflaaiprogram (APK ZIP-antiontleding)](https://shindan.io/blog/godfather-part-1-a-multistage-dropper)
- [3] [zipdetails (IO::Compress-skrip)](https://metacpan.org/dist/IO-Compress/view/bin/zipdetails)
- [4] [ZIP-lêerformaatspesifikasie (PKWARE APPNOTE.TXT)](https://pkware.cachefly.net/webdocs/casestudies/APPNOTE.TXT)
- [5] [Buigsame struktuur van ZIP-argiewe uitgebuit om wanware onopspoorbaar te versteek (Perception Point)](https://perception-point.io/news/flexible-structure-of-zip-archives-exploited-to-hide-malware-undetected/)
- [6] [Kuberkrakers versteek wanware in nuwe ZIP-lêeraanval — aaneengeskakelde ZIP-sentrale gidse](https://www.tomshardware.com/tech-industry/cyber-security/hackers-bury-malware-in-new-zip-file-attack-combining-multiple-zips-into-one-bypasses-antivirus-protections)
- [7] [’n Beter ZIP-bom (David Fifield, USENIX WOOT 2019)](https://www.usenix.org/system/files/woot19-paper_fifield_0.pdf)
- [8] [Verstaan ZIP-bomme: konstruksie van oorvleuelende/aangehaalde oorvleuelingskerne](https://ubos.tech/news/understanding-zip-bombs-construction-risks-and-mitigation-2/)
- [9] [My ZIP is nie jou ZIP nie: Identifisering en uitbuiting van semantiese gapings tussen ZIP-ontleders (USENIX Security 2025)](https://www.usenix.org/conference/usenixsecurity25/presentation/you)
- [10] [Voorkoming van verwarringsaanvalle op ZIP-ontleders in Python-pakketinstalleerders](https://blog.pypi.org/posts/2025-08-07-wheel-archive-confusion-attacks/)
- [11] [ZIP-aanvalle met minder bekende gewone teks (Michael Stay, AccessData Corporation)](https://math.ucr.edu/~mike/zipattacks.pdf)
- [12] [Hack This Site: Realistiese webmissie, vlak 15 (ZIP-aanval met bekende gewone teks)](https://www.hackthissite.org/articles/read/793)
- [13] [gebruik van bkcrack](https://github.com/kimci86/bkcrack/blob/master/readme.md)
- [14] [bkcrack-handleiding oor bekende gewone teks](https://github.com/kimci86/bkcrack/blob/master/example/tutorial.md)
- [15] [fcrackzip-bewaarplek](https://github.com/hyc/fcrackzip)
{{#include ../../../banners/hacktricks-training.md}}
