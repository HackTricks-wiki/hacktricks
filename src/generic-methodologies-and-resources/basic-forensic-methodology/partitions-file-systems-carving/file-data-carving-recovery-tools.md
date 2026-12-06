# <span class="translation-source-anchor" id="filedata-carving--recovery-tools"></span>Lêer-/datakerf- en herwinningsnutsgoed

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="carving--recovery-tools"></span>Kerf- en herwinningsnutsgoed

Kerf altyd ’n **geverifieerde kopie**, nie die oorspronklike toestel nie. Sien [Beeldverkryging en -montering](../image-acquisition-and-mount.md) vir werkvloeie vir leesalleen-verkryging en hashing.

Meer nutsgoed in [https://github.com/Claudio-C/awesome-datarecovery](https://github.com/Claudio-C/awesome-datarecovery)

### <span class="translation-source-anchor" id="autopsy"></span>Nadoodse ondersoek

Die nutsding wat die meeste in forensiese ondersoeke gebruik word om lêers uit beelde te onttrek, is [**Autopsy**](https://www.autopsy.com/download/). Laai dit af, installeer dit en laat dit die lêer inneem om “verborge” lêers te vind. Let daarop dat Autopsy ontwerp is om skyfbeelde en ander soorte beelde te ondersteun, maar nie eenvoudige lêers nie.

### Binwalk <a href="#binwalk" id="binwalk"></a>

**Binwalk** is ’n nutsding om binêre lêers te ontleed en ingebedde inhoud te vind. **Binwalk v3** is ’n herskrywing in Rust met outomatiese onttrekking (`-e`), rou kerwing van bekende en onbekende voorwerpe (`-c`), rekursiewe/Matrosjka-skandering (`-M`) en instelbare werkergedrade. Die projek beveel sy Docker-bou aan wanneer alle eksterne onttrekkers nodig is; `cargo install binwalk` installeer die Rust-CLI, maar nie daardie eksterne afhanklikhede nie.<sup>[[11]](#references)</sup>

**Nuttige v3-opdragte**:

```bash
cargo install binwalk                 # CLI only; install extractors separately
binwalk firmware.bin                  # Identify embedded content
binwalk -e firmware.bin               # Extract recognised objects
binwalk -c -d carved firmware.bin     # Carve known and unknown objects
binwalk -Me -d extracted firmware.bin # Extract and recursively scan results
binwalk -e -l results.json firmware.bin
```

Die ou v2-resep `--dd='.*'` is **nie** die v3-ekwivalent van `-c` nie; kontroleer eers `binwalk --version` wanneer jy ou CTF-/skryfselopdragte volg.<sup>[[11]](#references)</sup>

⚠️  **Sekuriteitsnota** – Weergawes **2.1.2b tot en met 2.3.3** word deur ’n **paddeurloop** -kwesbaarheid (CVE-2022-4510) geraak; die veiligheidsadvies lys geen reggestelde pip-weergawe nie. Vermy dit om onbetroubare monsters met geraakte vrystellings te onttrek, of isoleer die nutsding met ’n houer/nie-bevoorregte UID.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="foremost"></span>Hoofsaaklik

Nog ’n algemene nutsding om verborge lêers te vind, is **foremost**. Jy kan foremost se konfigurasielêer by `/etc/foremost.conf` vind. As jy net na sekere lêers wil soek, haal die kommentaartekens daarvoor weg. As jy niks se kommentaartekens verwyder nie, sal foremost na die lêertipes soek wat by verstek opgestel is.

```bash
sudo apt-get install foremost
foremost -v -i file.img -o output
# Discovered files will appear inside the folder "output"
```

### **Scalpel**

**Scalpel** is nog ’n nutsding wat gebruik kan word om **lêers te vind en te onttrek wat in ’n lêer ingebed is**. In hierdie geval moet jy in die konfigurasielêer (_/etc/scalpel/scalpel.conf_) die kommentaartekens verwyder by die lêertipes wat jy wil laat onttrek.

```bash
sudo apt-get install scalpel
scalpel file.img -o output
```

### <span class="translation-source-anchor" id="scalpel3-fragmented-carving"></span>Scalpel3-fragmentkerwing

Wanneer herstel wat eerste op metadata staatmaak en aaneenlopende kerwers gesplete lêers onvolledig laat, kan **Scalpel3** ondersteunde formate met lêer-/blokvalideerders weer saamstel. Dit is ’n ander kodebasis as die verouderde `scalpel`-opdrag hierbo. Skep eers die vereiste blokkaart met dieselfde **blokgrootte** as dié wat vir kerwing gebruik word; gebruik die lêerstelsel se groepgrootte vanaf `fsstat` indien dit bekend is, of bepaal ’n verdedigbare waarde voordat jy ’n partisieskyfbeeld skandeer. Werk slegs op ’n geverifieerde kopie en plaas die uitvoer op ’n aparte volume.<sup>[[13]](#references)[[14]](#references)[[15]](#references)</sup>

```bash
git clone https://github.com/nolaforensix/scalpel3-release.git
cd scalpel3-release && ./init_scalpel3.sh && cd src
./crblockmap -q 4096 /evidence/partition.img /analysis/partition.blockmap
./scalpel3 -Y cpu -q 4096 -w -b -o /analysis/scalpel3 \
  /evidence/partition.img /analysis/partition.blockmap
```

Vervang `4096` met die gekose blokgrootte. `-w` behou **PROMISING** -kandidate sowel as gevalideerde kandidate, en `-b` skryf blokvektore om te help met die nagaan van gerekonstrueerde uitlegte. ’n Lêer in PROMISING, of een met ’n bekende lêeruitbreiding, bewys nie dat herstel volledig is nie; valideer die inhoud voordat jy dit gebruik.<sup>[[13]](#references)[[14]](#references)</sup> Om geskrapte partisies of gapings op te spoor voordat jy kerf, sien [Vind data buite die gelyste partisies](./#finding-data-outside-listed-partitions).

### Bulk Extractor 2.x   

Hierdie hulpmiddel is by Kali ingesluit, maar jy kan dit hier vind: <https://github.com/simsong/bulk_extractor>

Bulk Extractor kan ’n bewysbeeld skandeer en **pcap-fragmente**, **netwerkartefakte (URL’s, domeine, IP’s, MAC’s, e-posse)** en baie ander voorwerpe **parallel met behulp van verskeie skandeerders** uitsny.

Die v2.1.1-vrystelling dokumenteer ’n Autotools-bouproses en die instelling `-S jpeg_carve_mode=2` om alle aaneenlopende JPEG’s uit te sny.<sup>[[2]](#references)</sup>

```bash
# Build from source – v2.1.1 (April 2024) requires C++17
git clone --branch v2.1.1 --recurse-submodules https://github.com/simsong/bulk_extractor.git
cd bulk_extractor
./bootstrap.sh
./configure
make -j"$(nproc)"
sudo make install

# Scan an image and carve contiguous JPEGs
bulk_extractor -o out_folder -S jpeg_carve_mode=2 /evidence/disk.img
```

Die ingeslote `bulk_diff.py` vergelyk twee bulk_extractor-uitvoere, terwyl `bulk_extractor_reader.py` die verslag- en kenmerklêers lees.<sup>[[3]](#references)</sup>

### PhotoRec

Jy kan dit vind by <https://www.cgsecurity.org/wiki/TestDisk_Download>

Dit kom met GUI- en CLI-weergawes. Jy kan die **lêertipes** kies waarna PhotoRec moet soek.

![Laat elke skandeerder loop, sny JPEG’s aggressief uit en genereer ’n bodyfile - PhotoRec: Dit kom met GUI- en CLI-weergawes. Jy kan die lêertipes kies waarna PhotoRec moet soek](<../../../images/image (242).png>)

### <span class="translation-source-anchor" id="the-sleuth-kit-tsk_recover-metadata-first"></span>The Sleuth Kit `tsk_recover` (metadata eerste)

Voordat jy rou handtekeninge uitsny, probeer lêerstelselbewuste herstel wanneer die volume se metadata nog ontleed kan word. `tsk_recover` voer by verstek slegs ontoegewysde lêers uit; `-a` kies toegewysde lêers en `-e` voer albei uit. Vir ’n hele skyfbeeld, gee die partisie se **beginsektor** vanaf `mmls` aan `-o` deur (moet dit nie na grepe omskakel nie). As die invoer reeds ’n partisiebeeld is, laat `-o` weg.<sup>[[12]](#references)</sup>

```bash
sudo apt install sleuthkit
mmls disk.img                         # Note the partition start sector, e.g. 2048
mkdir recovered-deleted recovered-all
tsk_recover -o 2048 disk.img recovered-deleted/
tsk_recover -e -o 2048 disk.img recovered-all/
```

Hierdie stap kan lêerstelsel-afgeleide name en paaie bewaar wat kop-/voetskrif-uitsnyding nie kan nie; voer daarna Foremost, Scalpel of PhotoRec uit vir inskrywings waarvan die metadata ontbreek of onbruikbaar is.<sup>[[12]](#references)</sup>

### <span class="translation-source-anchor" id="ddrescue--ddrescueview-imaging-failing-drives"></span>ddrescue + ddrescueview (beeldvorming van foutiewe aandrywers)

Wanneer ’n fisiese aandrywer onstabiel is, is dit die beste praktyk om **dit eers te beeld** en snyhulpmiddels slegs op die beeld uit te voer. `ddrescue` (GNU-projek) fokus daarop om foutiewe skywe betroubaar te kopieer terwyl ’n logboek van onleesbare sektore gehou word.

```bash
sudo apt install gddrescue ddrescueview   # On Debian-based systems
# First pass – try to get as much data as possible without retries
sudo ddrescue -f -n /dev/sdX suspect.img suspect.log
# Second pass – aggressive, 3 retries on the remaining bad areas
sudo ddrescue -d -r3 /dev/sdX suspect.img suspect.log

# Visualise the status map (green=good, red=bad)
 ddrescueview suspect.log
```

Die opsie **`--cluster-size`** bepaal hoeveel sektore op ’n slag gekopieer word; kleiner waardes kan met stadige aandrywers help.<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="extundelete--ext4magic-ext-34-undelete"></span>Extundelete / Ext4magic (EXT 3/4-ontskraping)

As die bronnlêerstelsel op Linux EXT gebaseer is, kan jy moontlik onlangs geskrapte lêers herstel **sonder volledige uitsnyding**; hierdie joernaalgebaseerde hulpmiddels werk op ’n ontkoppelde lêerstelsel of ’n leesalleenbeeld.<sup>[[8]](#references)[[9]](#references)</sup>

```bash
# Attempt journal-based undelete (metadata must still be present)
extundelete disk.img --restore-all

# Multi-stage recovery from an ext4 image
ext4magic disk.img -M -d ./recovered
```

> **Verenigbaarheidsnota** – ext4magic is nie meer in ontwikkeling nie; die projekblad waarsku dat huidige lêerstelsels nie meer daarmee versoenbaar is nie.<sup>[[10]](#references)</sup>

> 🛈 As die lêerstelsel ná die skrapping gemonteer is, is die datablokke moontlik reeds hergebruik – in daardie geval is behoorlike uitsnyding (Foremost/Scalpel) steeds nodig.

### binvis

Kyk na die [kode](https://code.google.com/archive/p/binvis/) en die [webbladnutsmiddel](https://binvis.io/#/).

#### <span class="translation-source-anchor" id="features-of-binvis"></span>Kenmerke van BinVis

- Visuele en aktiewe **struktuurkyker**
- Veelvuldige grafieke vir verskillende fokuspunte
- Fokus op dele van ’n monster
- **Bespeur stringe en hulpbronne**, byvoorbeeld in PE- of ELF-uitvoerbare lêers
- Kry **patrone** vir kriptanalise van lêers
- **Ontdek** pakker- of enkodeerderalgoritmes
- **Identifiseer** steganografie deur patrone
- **Visuele** binêre verskilontleding

BinVis is ’n uitstekende **beginpunt om vertroud te raak met ’n onbekende teiken** in ’n swartboks-scenario.

Nadat jy ’n verdagte lêer herwin het, volg die [steganografie-triage-werkvloei](../../../stego/workflow/README.md#quick-triage-checklist) om ingebedde lêers of aangehegte grepe te onderskei van inhoudsvlak-verberging.

## <span class="translation-source-anchor" id="specific-data-carving-tools"></span>Spesifieke data-uitsnyhulpmiddels

### FindAES

Soek na AES-sleutels deur na hul sleutelskedules te soek. Kan 128-, 192- en 256-bis-sleutels vind, soos dié wat TrueCrypt en BitLocker gebruik.

Laai [hier](https://sourceforge.net/projects/findaes/) af.

### <span class="translation-source-anchor" id="yara-x-triaging-carved-artefacts"></span>YARA-X (triage van uitgesnyde artefakte)

[YARA-X](https://github.com/VirusTotal/yara-x) is ’n Rust-herskrywing van YARA wat in 2024 bekendgestel is; VirusTotal meld dat sommige reëlmatige uitdrukkings en reëls met komplekse lusse aansienlik vinniger kan loop.<sup>[[5]](#references)</sup> Die CLI daarvan heet `yr`, en die `scan`-opdrag ondersteun rekursiewe skanderings, ’n draadtelling en metadata-uitvoer.<sup>[[6]](#references)</sup>

```bash
# Scan every carved object produced by bulk_extractor
yr scan --recursive --threads 8 --print-meta rules/index.yar out_folder/
```

## <span class="translation-source-anchor" id="complementary-tools"></span>Aanvullende hulpmiddels

Jy kan [**viu** ](https://github.com/atanunq/viu)gebruik om beelde vanaf die terminaal te bekyk.  \
Jy kan die Linux-opdragreëlnutsmiddel **pdftotext** gebruik om ’n PDF na teks om te skakel en dit te lees.







## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [Vrystellingsnotas van Autopsy 4.21](https://github.com/sleuthkit/autopsy/releases/tag/autopsy-4.21.0)
- [2] [LEESMY van bulk_extractor v2.1.1](https://github.com/simsong/bulk_extractor/blob/v2.1.1/README.md)
- [3] [LEESMY van bulk_extractor se Python-nutsmiddels](https://raw.githubusercontent.com/simsong/bulk_extractor/v2.1.1/python/README.txt)
- [4] [Paddeurgang in binwalk (CVE-2022-4510) - GitHub-adviesdatabasis](https://github.com/advisories/GHSA-3cm8-v4mc-gppg)
- [5] [YARA is dood, lank lewe YARA-X - VirusTotal-blog](https://blog.virustotal.com/2024/05/yara-is-dead-long-live-yara-x.html)
- [6] [YARA-X CLI-opdragte](https://virustotal.github.io/yara-x/docs/cli/commands/)
- [7] [GNU ddrescue-handleiding](https://www.gnu.org/software/ddrescue/manual/ddrescue_manual.html)
- [8] [extundelete](https://extundelete.sourceforge.net/)
- [9] [ext4magic-handleiding](https://ext4magic.sourceforge.net/manpage_en.html)
- [10] [ext4magic-projekstatus](https://sourceforge.net/projects/ext4magic/)
- [11] [Binwalk v3-LEESMY](https://github.com/ReFirmLabs/binwalk/blob/master/README.md)
- [12] [The Sleuth Kit: tsk_recover-handleiding](https://sleuthkit.org/sleuthkit/man/tsk_recover.html)
- [13] [Scalpel3-LEESMY](https://github.com/nolaforensix/scalpel3-release/blob/main/README.md)
- [14] [Scalpel3-handleiding](https://github.com/nolaforensix/scalpel3-release/blob/main/man/scalpel3.1)
- [15] [Scalpel3-toetswerkvloei](https://github.com/nolaforensix/scalpel3-release/blob/main/src/TESTS/cmdline.test)
{{#include ../../../banners/hacktricks-training.md}}
