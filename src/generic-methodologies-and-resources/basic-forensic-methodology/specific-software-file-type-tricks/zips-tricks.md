# <span class="translation-source-anchor" id="zips-tricks"></span>Trikovi sa ZIP arhivama

{{#include ../../../banners/hacktricks-training.md}}

**Alati komandne linije** za upravljanje **ZIP datotekama** neophodni su za dijagnostiku, popravku i razbijanje ZIP datoteka. Evo nekoliko važnih alatki:<sup>[[1]](#references)</sup>

- **`unzip`**: Otkriva zašto ZIP datoteka možda ne može da se raspakuje.
- **`zipdetails -v`**: Pruža detaljnu analizu polja formata ZIP datoteke.<sup>[[3]](#references)</sup>
- **`zipinfo`**: Prikazuje sadržaj ZIP datoteke bez njegovog raspakivanja.
- **`zip -F input.zip --out output.zip`** i **`zip -FF input.zip --out output.zip`**: Pokušavaju da poprave oštećene ZIP datoteke.
- **[fcrackzip](https://github.com/hyc/fcrackzip)**: Alatka za napade rečnikom i grubom silom na ZIP lozinke; izvodljivost zavisi od prostora mogućih lozinki.<sup>[[15]](#references)</sup>

[Specifikacija formata Zip datoteke](https://pkware.cachefly.net/webdocs/casestudies/APPNOTE.TXT) pruža sveobuhvatne pojedinosti o strukturi i standardima ZIP datoteka.<sup>[[4]](#references)</sup>

Tradicionalne ZIP datoteke zaštićene lozinkom uglavnom ostavljaju nazive datoteka i njihove veličine vidljivim, za razliku od režima šifrovanja zaglavlja koje podržavaju RAR i 7z. Napad poznatim otvorenim tekstom na ZipCrypto oporavlja **interne ključeve za šifrovanje**, a ne nužno originalnu lozinku; ti ključevi su dovoljni za dešifrovanje stavki šifrovanih istom lozinkom.<sup>[[13]](#references)</sup> Napad zahteva poznavanje bajtova toka **pre šifrovanja**: kod nekompresovane stavke to su bajtovi originalne datoteke, dok su kod DEFLATE stavke to kompresovani bajtovi, što može zahtevati ponovno stvaranje potpuno istog rezultata kompresije.<sup>[[13]](#references)[[14]](#references)</sup> Pogledajte [napad poznatim otvorenim tekstom na ZIP](../../../generic-hacking/brute-force.md#known-plaintext-zip-attack) za praktičan postupak. Za pozadinu kriptoanalize pogledajte [rad](https://math.ucr.edu/~mike/zipattacks.pdf) i [vodič](https://www.hackthissite.org/articles/read/793).<sup>[[11]](#references)[[12]](#references)</sup> Ovaj napad ZipCrypto ne može da se primeni na AES-šifrovane ZIP stavke.<sup>[[13]](#references)</sup>

---

## <span class="translation-source-anchor" id="anti-reversing-tricks-in-apks-using-manipulated-zip-headers"></span>Trikovi protiv obrnutog inženjerstva u APK-ovima pomoću izmenjenih ZIP zaglavlja

Savremeni dropperi za Android malver koriste neispravne ZIP metapodatke da bi omeli statičke alatke (jadx/apktool/unzip), a da APK i dalje može da se instalira na uređaj. Najčešći trikovi su:<sup>[[2]](#references)</sup>

- Lažno šifrovanje postavljanjem bita 0 ZIP zastavice opšte namene (GPBF)
- Zloupotreba velikih/prilagođenih dodatnih polja radi zbunjivanja parsera
- Sukobi imena datoteka i direktorijuma radi skrivanja stvarnih artefakata (npr. direktorijum pod nazivom `classes.dex/` pored stvarne datoteke `classes.dex`)

### <span class="translation-source-anchor" id="1-fake-encryption-gpbf-bit-0-set-without-real-crypto"></span>1) Lažno šifrovanje (postavljen bit 0 GPBF-a) bez stvarne kriptografije

Symptoms:
- `jadx-gui` javlja greške poput:
  
  ```
  java.util.zip.ZipException: invalid CEN header (encrypted entry)
  ```
- `unzip` traži lozinku za ključne APK datoteke iako važeći APK ne može da sadrži šifrovane datoteke `classes*.dex`, `resources.arsc` ili `AndroidManifest.xml`:
  
  ```bash
  unzip sample.apk
  [sample.apk] classes3.dex password:
    skipping: classes3.dex                          incorrect password
    skipping: AndroidManifest.xml/res/vhpng-xhdpi/mxirm.png  incorrect password
    skipping: resources.arsc/res/domeo/eqmvo.xml            incorrect password
    skipping: classes2.dex                          incorrect password
  ```

Otkrivanje pomoću zipdetails:

```bash
zipdetails -v sample.apk | less
```

Proverite zastavicu opšte namene u lokalnim i centralnim zaglavljima. Znakovita vrednost je postavljen bit 0 (šifrovanje), čak i za ključne stavke:

```
Extract Zip Spec      2D '4.5'
General Purpose Flag  0A09
  [Bit 0]   1 'Encryption'
  [Bits 1-2] 1 'Maximum Compression'
  [Bit 3]   1 'Streamed'
  [Bit 11]  1 'Language Encoding'
```

Heuristika: Ako se APK instalira i pokreće na uređaju, ali ga alati prikazuju kao da su ključne stavke „šifrovane“, GPBF je izmenjen.

Popravka: obrišite bit 0 GPBF-a u zaglavljima lokalnih datoteka (LFH) i stavkama centralnog direktorijuma (CD). Minimalni alat za ispravku bajtova:

<details>
<summary>Minimalni alat za brisanje bita GPBF-a</summary>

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

Treba menjati samo bit 0: na primer, `0A09` postaje `0A08`, a ne `0000`. Ovaj minimalni alat pretražuje sirove bajtove tražeći potpise zaglavlja, pa bajtovi unutar podataka datoteke koji liče na potpis mogu dovesti do lažnih podudaranja; radite na kopiji i proverite rezultujuću listu stavki i zaglavlja pre upotrebe izlazne datoteke.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="2-largecustom-extra-fields-to-break-parsers"></span>2) Velika/prilagođena polja Extra za ometanje parsera

Napadači ubacuju prevelika polja Extra i neobične ID-jeve u zaglavlja kako bi zbunili dekompilatore. U praksi se mogu videti prilagođeni markeri (npr. stringovi poput `JADXBLOCK`) ugrađeni u njih.

Inspection:

```bash
zipdetails -v sample.apk | sed -n '/Extra ID/,+4p' | head -n 50
```

Uočeni primeri: nepoznati ID-jevi poput `0xCAFE` („Java Executable“) ili `0x414A` („JA:“) sa velikim sadržajima.<sup>[[2]](#references)</sup>

Heuristike za DFIR:
- Upozorite kada su polja Extra neuobičajeno velika u ključnim stavkama (`classes*.dex`, `AndroidManifest.xml`, `resources.arsc`).
- Nepoznate ID-jeve polja Extra u tim stavkama tretirajte kao sumnjive.

Praktična mera ublažavanja: ponovna izgradnja arhive (npr. ponovno pakovanje izdvojenih datoteka u ZIP) uklanja zlonamerna polja Extra. Ako alati odbijaju izdvajanje zbog lažne enkripcije, prvo obrišite bit 0 GPBF-a kao što je prethodno opisano, a zatim ponovo zapakujte:

```bash
mkdir /tmp/apk
unzip -qq normalized.apk -d /tmp/apk
(cd /tmp/apk && zip -qr ../clean.apk .)
```

### <span class="translation-source-anchor" id="3-filedirectory-name-collisions-hiding-real-artifacts"></span>3) Sukobi naziva datoteka i direktorijuma (skrivanje stvarnih artefakata)

ZIP može da sadrži i datoteku `X` i direktorijum `X/`. Neki alati za raspakivanje i dekompilatori se zbune i mogu da preklope ili sakriju stvarnu datoteku unosom direktorijuma. Ovo je primećeno kod stavki koje se sukobljavaju sa ključnim nazivima APK datoteka, poput `classes.dex`.

Trijaža i bezbedno izdvajanje:

```bash
# List potential collisions (names that differ only by trailing slash)
zipinfo -1 sample.apk | awk '{n=$0; sub(/\/$/,"",n); print n}' | sort | uniq -d

# Extract while preserving the real files by renaming on conflict
unzip normalized.apk -d outdir
# When prompted:
# replace outdir/classes.dex? [y]es/[n]o/[A]ll/[N]one/[r]ename: r
# new name: unk_classes.dex
```

Programatsko otkrivanje nakon ispravke:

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

Ideje za detekciju u plavom timu:
- Označite APK-ove čija lokalna zaglavlja označavaju enkripciju (GPBF bit 0 = 1), a ipak se instaliraju/pokreću.
- Označite velika/nepoznata polja Extra u ključnim stavkama (tražite markere poput `JADXBLOCK`).
- Označite sukobe putanja (`X` i `X/`), posebno za `AndroidManifest.xml`, `resources.arsc`, `classes*.dex`.

---

## <span class="translation-source-anchor" id="other-malicious-zip-tricks-20242026"></span>Drugi zlonamerni ZIP trikovi (2024–2026)

### <span class="translation-source-anchor" id="concatenated-central-directories-multi-eocd-evasion"></span>Nadovezani centralni direktorijumi (zaobilaženje detekcije pomoću više EOCD zapisa)

U fišing kampanji iz 2024. napadači su isporučili jedan blok podataka koji je zapravo bio **dve nadovezane ZIP datoteke**. Svaka je imala sopstveni zapis End of Central Directory (EOCD) i centralni direktorijum. Različiti alati za raspakivanje analizirali su različite direktorijume (7-Zip je čitao prvi, a WinRAR poslednji), što je napadačima omogućavalo da sakriju sadržaj koji su prikazivali samo neki alati; skeneri koji pregledaju samo jedan direktorijum mogu da previde drugi arhiv.<sup>[[5]](#references)[[6]](#references)</sup>

**Komande za trijažu**

```bash
# Count EOCD signatures
binwalk -R "PK\x05\x06" suspect.zip
# Show EOCD records and their central-directory offsets
zipdetails --scan -v suspect.zip | grep -ni -A2 "end central"
```

Ako se pojavi više od jednog EOCD zapisa ili upozorenja „podaci nakon sadržaja“, podelite blob i pregledajte svaki deo:

```bash
# Recover the second archive from its first local-file-header offset.
binwalk -R "PK\x03\x04" suspect.zip
# Adjust OFF to the second archive's local-header offset from that output.
OFF=123456
dd if=suspect.zip bs=1 skip="$OFF" of=tail.zip
7z l tail.zip   # list hidden content
```

### <span class="translation-source-anchor" id="quoted-overlap--overlapping-entry-bombs-non-recursive"></span>ZIP bombe sa navedenim preklapanjem / preklapajućim stavkama (nerekurzivne)

ZIP bombe sa navedenim preklapanjem grade mali **kernel** (DEFLATE blok sa visokim stepenom kompresije) i ponovo ga koriste u preklapajućim stavkama. Varijante sa potpunim preklapanjem usmeravaju više stavki centralnog direktorijuma na isto lokalno zaglavlje, dok varijante sa navedenim preklapanjem citiraju lokalna zaglavlja unutar DEFLATE tokova; objavljena konstrukcija postiže odnos veći od 28M:1 bez ugnježdenih arhiva.<sup>[[7]](#references)</sup>

**Brzo otkrivanje (duplirani LFH pomaci)**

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

**Postupanje**
- Obavite probni prolazak: `zipdetails -v file.zip | grep -n "Local Header Offset"` i uporedite navedene pomake lokalnih zaglavlja i opsege komprimovanih podataka; duplirani pomaci ukazuju na varijante sa potpunim preklapanjem.<sup>[[7]](#references)[[8]](#references)</sup>
- Pomoću parsera ograničite prihvaćenu ukupnu nekomprimovanu veličinu i broj stavki pre raspakivanja; `zipinfo -t file.zip` prikazuje ukupne vrednosti, ali ne nameće bezbednosno ograničenje.<sup>[[8]](#references)</sup>
- Kada morate da raspakujete arhivu, uradite to unutar cgroup-a/VM-a sa ograničenjima za CPU i disk (izbegavajte padove zbog neograničenog raspakivanja).<sup>[[8]](#references)</sup>

---

### <span class="translation-source-anchor" id="local-header-vs-central-directory-parser-confusion"></span>Zabuna parsera između lokalnog zaglavlja i centralnog direktorijuma

Nedavna istraživanja diferencijalnih parsera pokazala su da se dvosmislenost ZIP formata i dalje može iskoristiti u savremenim lancima alata. Osnovna ideja je jednostavna: neki softver veruje **lokalnom zaglavlju datoteke (LFH)** , dok drugi veruje **centralnom direktorijumu (CD)**, pa jedna arhiva može različitim alatima prikazati različita imena datoteka, putanje, komentare, pomake ili skupove stavki.<sup>[[9]](#references)</sup>

Praktične ofanzivne primene:
- Učinite da filter za otpremanje, AV pretpregled ili validator paketa u CD-u vidi bezopasnu datoteku, dok alat za raspakivanje prihvata drugo LFH ime/putanju.
- Zloupotrebite duplirana imena, stavke prisutne samo u jednoj strukturi ili dvosmislene metapodatke Unicode putanje (na primer, Info-ZIP Unicode Path Extra Field `0x7075`) kako bi različiti parseri rekonstruisali različita stabla.
- Kombinujte ovo sa prelaskom granica putanje kako biste pretvorili „bezazlen“ prikaz arhive u mogućnost upisa tokom raspakivanja. Za stranu koja se odnosi na raspakivanje pogledajte [Prelazak granica putanje pri raspakivanju arhive](../../../generic-hacking/archive-extraction-path-traversal.md).

DFIR trijaža:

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

Dopunite to sledećim:

```bash
zipdetails -v suspect.zip | less
zipinfo -v suspect.zip | grep -E "file name|offset|comment"
```

Heuristics:
- Za unos podataka osetljivih sa stanovišta bezbednosti odbacite ili izolujte arhive sa neusaglašenim LFH/CD imenima, dupliranim nazivima datoteka, više EOCD zapisa ili pratećim bajtovima nakon poslednjeg EOCD zapisa.<sup>[[9]](#references)[[10]](#references)</sup>
- Smatrajte ZIP arhive koje koriste neuobičajena dodatna polja Unicode putanje ili nedosledne komentare sumnjivim ako se alati ne slažu oko stabla izdvojenog sadržaja.<sup>[[4]](#references)[[9]](#references)</sup>
- Ako je analiza važnija od očuvanja originalnih bajtova, nakon raspakivanja u izolovanom okruženju ponovo zapakujte arhivu pomoću strogog parsera i uporedite dobijeni spisak datoteka sa originalnim metapodacima.

Ovo je važno i izvan ekosistema paketa: ista klasa dvosmislenosti može da sakrije sadržaj od mejl-gejtveja, statičkih skenera i prilagođenih tokova za unos podataka koji „zavire“ u ZIP sadržaj pre nego što arhivu obradi drugi alat za raspakivanje.<sup>[[9]](#references)</sup>

---





## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [Водич за CTF форензику (Мајков блог, категорија CTF)](https://michael-myers.github.io/blog/categories/ctf/)
- [2] [GodFather – део 1 – вишестепени дропер (APK ZIP заштита од реверзног инжењеринга)](https://shindan.io/blog/godfather-part-1-a-multistage-dropper)
- [3] [zipdetails (скрипта за IO::Compress)](https://metacpan.org/dist/IO-Compress/view/bin/zipdetails)
- [4] [Спецификација формата ZIP датотека (PKWARE APPNOTE.TXT)](https://pkware.cachefly.net/webdocs/casestudies/APPNOTE.TXT)
- [5] [Флексибилна структура ZIP архива искоришћена за непримећено скривање малвера (Perception Point)](https://perception-point.io/news/flexible-structure-of-zip-archives-exploited-to-hide-malware-undetected/)
- [6] [Хакери скривају малвер у новом ZIP нападу — конкатенирани централни директоријуми ZIP архива](https://www.tomshardware.com/tech-industry/cyber-security/hackers-bury-malware-in-new-zip-file-attack-combining-multiple-zips-into-one-bypasses-antivirus-protections)
- [7] [Боља ZIP бомба (Дејвид Филд, USENIX WOOT 2019)](https://www.usenix.org/system/files/woot19-paper_fifield_0.pdf)
- [8] [Разумевање ZIP бомби: конструкција језгра са преклапањем/цитираним преклапањем](https://ubos.tech/news/understanding-zip-bombs-construction-risks-and-mitigation-2/)
- [9] [Мој ZIP није твој ZIP: препознавање и искоришћавање семантичких разлика између ZIP парсера (USENIX Security 2025)](https://www.usenix.org/conference/usenixsecurity25/presentation/you)
- [10] [Спречавање напада изазивањем забуне код ZIP парсера у инсталатерима Python пакета](https://blog.pypi.org/posts/2025-08-07-wheel-archive-confusion-attacks/)
- [11] [ZIP напади са смањеним познатим отвореним текстом (Мајкл Стеј, AccessData Corporation)](https://math.ucr.edu/~mike/zipattacks.pdf)
- [12] [Hack This Site: реалистична веб мисија, ниво 15 (ZIP напад са познатим отвореним текстом)](https://www.hackthissite.org/articles/read/793)
- [13] [употреба алата bkcrack](https://github.com/kimci86/bkcrack/blob/master/readme.md)
- [14] [bkcrack упутство за напад са познатим отвореним текстом](https://github.com/kimci86/bkcrack/blob/master/example/tutorial.md)
- [15] [репозиторијум fcrackzip](https://github.com/hyc/fcrackzip)
{{#include ../../../banners/hacktricks-training.md}}
