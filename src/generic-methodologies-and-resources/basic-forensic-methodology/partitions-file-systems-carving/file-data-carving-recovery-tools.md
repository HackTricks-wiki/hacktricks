# <span class="translation-source-anchor" id="filedata-carving--recovery-tools"></span>Zana za Kuchonga na Kurejesha Faili/Data

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="carving--recovery-tools"></span>Zana za Kuchonga na Kurejesha

Chonga kila mara **nakala iliyothibitishwa**, si kifaa asili. Tazama [Upataji wa Picha na Uwekaji](../image-acquisition-and-mount.md) kwa taratibu za upataji wa kusoma tu na kufanya heshi.

Zana zaidi katika [https://github.com/Claudio-C/awesome-datarecovery](https://github.com/Claudio-C/awesome-datarecovery)

### <span class="translation-source-anchor" id="autopsy"></span>Uchunguzi wa maiti

Zana inayotumiwa sana katika uchunguzi wa kitaalamu kutoa faili kutoka kwenye picha ni [**Autopsy**](https://www.autopsy.com/download/). Ipakue, isakinishe na uifanye ichanganue faili ili kupata faili "zilizofichwa". Kumbuka kuwa Autopsy imeundwa kusaidia picha za diski na aina nyingine za picha, lakini si faili za kawaida.

### Binwalk <a href="#binwalk" id="binwalk"></a>

**Binwalk** ni zana ya kuchanganua faili za jozi ili kupata maudhui yaliyopachikwa. **Binwalk v3** ni toleo jipya lililoandikwa upya kwa Rust, lenye uchimbaji otomatiki (`-e`), uchongaji ghafi wa vitu vinavyojulikana na visivyojulikana (`-c`), uchanganuzi wa kujirudia/Matryoshka (`-M`) na nyuzi za wafanyakazi zinazoweza kusanidiwa. Mradi unapendekeza muundo wake wa Docker wakati vichimbaji vyote vya nje vinahitajika; `cargo install binwalk` husakinisha CLI ya Rust lakini si vitegemezi hivyo vya nje.<sup>[[11]](#references)</sup>

**Amri muhimu za v3**:

```bash
cargo install binwalk                 # CLI only; install extractors separately
binwalk firmware.bin                  # Identify embedded content
binwalk -e firmware.bin               # Extract recognised objects
binwalk -c -d carved firmware.bin     # Carve known and unknown objects
binwalk -Me -d extracted firmware.bin # Extract and recursively scan results
binwalk -e -l results.json firmware.bin
```

Mbinu ya zamani ya v2 `--dd='.*'` **siyo** sawa na `-c` katika v3; kwanza angalia `binwalk --version` unapofuata amri za zamani za CTF/maandishi ya uchambuzi.<sup>[[11]](#references)</sup>

⚠️  **Dokezo la usalama** – Matoleo **2.1.2b hadi 2.3.3** yanaathiriwa na udhaifu wa **Path Traversal** (CVE-2022-4510); taarifa ya ushauri haijaorodhesha toleo lolote la pip lenye kiraka. Epuka kutoa sampuli zisizoaminika kwa matoleo yaliyoathiriwa, au tenga zana hiyo kwa kutumia kontena/UID isiyo na haki za msimamizi.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="foremost"></span>Kwanza kabisa

Zana nyingine ya kawaida ya kupata faili zilizofichwa ni **foremost**. Unaweza kupata faili ya usanidi ya foremost katika `/etc/foremost.conf`. Ikiwa unataka tu kutafuta aina fulani za faili, ondoa maoni kwenye mistari yake. Usipoondoa maoni yoyote, foremost itatafuta aina za faili zilizosanidiwa kwa chaguomsingi.

```bash
sudo apt-get install foremost
foremost -v -i file.img -o output
# Discovered files will appear inside the folder "output"
```

### **Scalpel**

**Scalpel** ni zana nyingine inayoweza kutumiwa kupata na kutoa **faili zilizopachikwa ndani ya faili**. Katika hali hii, utahitaji kuondoa maoni kwenye aina za faili unazotaka itoe katika faili ya usanidi (_/etc/scalpel/scalpel.conf_).

```bash
sudo apt-get install scalpel
scalpel file.img -o output
```

### <span class="translation-source-anchor" id="scalpel3-fragmented-carving"></span>Uchongaji wa vipande vilivyotawanyika kwa Scalpel3

Urejeshaji unaoanza na metadata na zana za kuchonga zilizoungana zinapoacha faili zilizogawanyika hazijakamilika, **Scalpel3** inaweza kuviunganisha upya kwa kutumia vithibitishaji vya faili/vitalu. Ni msingi tofauti wa msimbo na amri ya zamani ya `scalpel` iliyo hapo juu. Kwanza tengeneza blockmap inayohitajika kwa kutumia **ukubwa uleule wa kizuizi** unaotumika kuchonga; tumia ukubwa wa klasta ya mfumo wa faili kutoka `fsstat` unapoujua, au bainisha thamani inayoweza kutetewa kabla ya kuchanganua picha ya kizigeu. Endesha tu dhidi ya nakala iliyothibitishwa na uweke matokeo kwenye hifadhi tofauti.<sup>[[13]](#references)[[14]](#references)[[15]](#references)</sup>

```bash
git clone https://github.com/nolaforensix/scalpel3-release.git
cd scalpel3-release && ./init_scalpel3.sh && cd src
./crblockmap -q 4096 /evidence/partition.img /analysis/partition.blockmap
./scalpel3 -Y cpu -q 4096 -w -b -o /analysis/scalpel3 \
  /evidence/partition.img /analysis/partition.blockmap
```

Badilisha `4096` na ukubwa wa kizuizi uliochagua. `-w` huhifadhi watahiniwa **WENYE MATUMAINI** pamoja na waliothibitishwa, na `-b` huandika blockvectors ili kusaidia kukagua mpangilio ulioundwa upya. Faili iliyo katika hali ya WENYE MATUMAINI, au yenye kiendelezi kinachofahamika, haithibitishi kuwa urejeshaji umekamilika; thibitisha maudhui kabla ya kuitumia.<sup>[[13]](#references)[[14]](#references)</sup> Ili kupata sehemu zilizofutwa au mapengo kabla ya kuchonga, tazama [Kupata data nje ya sehemu zilizoorodheshwa](./#finding-data-outside-listed-partitions).

### Bulk Extractor 2.x   

Zana hii inakuja ndani ya Kali, lakini unaweza kuipata hapa: <https://github.com/simsong/bulk_extractor>

Bulk Extractor inaweza kuchanganua picha ya ushahidi na kuchopoa **vipande vya pcap**, **vizalia vya mtandao (URL, vikoa, IP, MAC, barua pepe)** na vitu vingine vingi **kwa wakati mmoja kwa kutumia vichanganuzi vingi**.

Toleo la v2.1.1 linaandika kuhusu ujenzi wa Autotools na mpangilio wa `-S jpeg_carve_mode=2` wa kuchopoa JPEG zote zilizo mfululizo.<sup>[[2]](#references)</sup>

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

`bulk_diff.py` iliyojumuishwa hulinganisha matokeo ya uendeshaji wa bulk_extractor mbili, huku `bulk_extractor_reader.py` ikisoma ripoti na faili za vipengele.<sup>[[3]](#references)</sup>

### PhotoRec

Unaweza kuipata katika <https://www.cgsecurity.org/wiki/TestDisk_Download>

Inakuja katika matoleo ya GUI na CLI. Unaweza kuchagua **aina za faili** unazotaka PhotoRec izitafute.

![Endesha vichanganuzi vyote, chopoa JPEG kwa ukali na utengeneze faili ya bodyfile - PhotoRec: Inakuja katika matoleo ya GUI na CLI. Unaweza kuchagua aina za faili unazotaka PhotoRec izitafute](<../../../images/image (242).png>)

### <span class="translation-source-anchor" id="the-sleuth-kit-tsk_recover-metadata-first"></span>The Sleuth Kit `tsk_recover` (metadata kwanza)

Kabla ya kuchopoa kwa kutumia sahihi ghafi, jaribu urejeshaji unaozingatia mfumo wa faili wakati metadata ya ujazo bado inaweza kuchanganuliwa. Kwa chaguomsingi, `tsk_recover` husafirisha faili zisizotengewa nafasi pekee; `-a` huchagua faili zilizotengewa nafasi na `-e` husafirisha zote mbili. Kwa picha ya diski nzima, tumia **sekta ya kuanzia** ya kizigeu kutoka `mmls` na `-o` (usiibadilishe kuwa baiti). Ikiwa ingizo tayari ni picha ya kizigeu, usitumie `-o`.<sup>[[12]](#references)</sup>

```bash
sudo apt install sleuthkit
mmls disk.img                         # Note the partition start sector, e.g. 2048
mkdir recovered-deleted recovered-all
tsk_recover -o 2048 disk.img recovered-deleted/
tsk_recover -e -o 2048 disk.img recovered-all/
```

Hatua hii inaweza kuhifadhi majina na njia zilizotokana na mfumo wa faili, ambazo haziwezi kuhifadhiwa kwa kuchopoa kwa kutumia vichwa/mikia; baadaye endesha Foremost, Scalpel au PhotoRec ili kupata maingizo ambayo metadata yake haipo au haiwezi kutumika.<sup>[[12]](#references)</sup>

### <span class="translation-source-anchor" id="ddrescue--ddrescueview-imaging-failing-drives"></span>ddrescue + ddrescueview (kutengeneza picha za diski zinazoharibika)

Wakati diski halisi haifanyi kazi kwa uthabiti, ni bora **kuunda picha yake kwanza** na kuendesha zana za uchopoa kwenye picha pekee. `ddrescue` (mradi wa GNU) hulenga kunakili diski mbovu kwa uhakika huku ikihifadhi kumbukumbu ya sekta zisizosomeka.

```bash
sudo apt install gddrescue ddrescueview   # On Debian-based systems
# First pass – try to get as much data as possible without retries
sudo ddrescue -f -n /dev/sdX suspect.img suspect.log
# Second pass – aggressive, 3 retries on the remaining bad areas
sudo ddrescue -d -r3 /dev/sdX suspect.img suspect.log

# Visualise the status map (green=good, red=bad)
 ddrescueview suspect.log
```

Chaguo la **`--cluster-size`** hudhibiti idadi ya sekta zinazonakiliwa kwa wakati mmoja; thamani ndogo zinaweza kusaidia kwa diski zinazofanya kazi polepole.<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="extundelete--ext4magic-ext-34-undelete"></span>Extundelete / Ext4magic (kurejesha faili zilizofutwa za EXT 3/4)

Ikiwa mfumo wa faili chanzo umetokana na Linux EXT, unaweza kurejesha faili zilizofutwa hivi karibuni **bila kuchopoa kikamilifu**; zana hizi zinazotumia jarida hufanya kazi kwenye mfumo wa faili ambao haujaunganishwa au picha ya kusoma pekee.<sup>[[8]](#references)[[9]](#references)</sup>

```bash
# Attempt journal-based undelete (metadata must still be present)
extundelete disk.img --restore-all

# Multi-stage recovery from an ext4 image
ext4magic disk.img -M -d ./recovered
```

> **Dokezo kuhusu uoanifu** – ext4magic imeachwa; ukurasa wa mradi wake unaonya kuwa mifumo ya sasa ya faili haiendani tena nayo.<sup>[[10]](#references)</sup>

> 🛈 Ikiwa mfumo wa faili uliunganishwa baada ya kufutwa, vizuizi vya data huenda tayari vimetumika tena – katika hali hiyo uchopoa sahihi (Foremost/Scalpel) bado unahitajika.

### binvis

Angalia [msimbo](https://code.google.com/archive/p/binvis/) na [zana ya ukurasa wa wavuti](https://binvis.io/#/).

#### <span class="translation-source-anchor" id="features-of-binvis"></span>Vipengele vya BinVis

- **Kitazamaji cha muundo** kinachoonekana na shirikishi
- Michoro mingi ya sehemu tofauti za kuangazia
- Kuzingatia sehemu za sampuli
- **Kuona mifuatano ya baiti na rasilimali**, katika faili tekelezi za PE au ELF, kwa mfano
- Kupata **miundo** ya uchanganuzi wa kriptografia kwenye faili
- **Kutambua** algoriti za pakiaji au usimbaji
- **Kutambua** steganografia kupitia miundo
- Ulinganishaji wa tofauti za binari kwa **kuonekana**

BinVis ni **mahali pazuri pa kuanzia ili kufahamiana na lengwa lisilojulikana** katika hali ya uchunguzi wa kisanduku cheusi.

Baada ya kurejesha faili inayotiliwa shaka, fuata [mtiririko wa kazi wa uchunguzi wa awali wa steganografia](../../../stego/workflow/README.md#quick-triage-checklist) ili kutofautisha faili zilizopachikwa au baiti zilizoongezwa na ufichaji wa kiwango cha maudhui.

## <span class="translation-source-anchor" id="specific-data-carving-tools"></span>Zana Mahususi za Kuchimbua Data

### FindAES

Hutafuta funguo za AES kwa kutafuta ratiba za funguo hizo. Inaweza kupata funguo za biti 128, 192 na 256, kama zile zinazotumiwa na TrueCrypt na BitLocker.

Pakua [hapa](https://sourceforge.net/projects/findaes/).

### <span class="translation-source-anchor" id="yara-x-triaging-carved-artefacts"></span>YARA-X (uchunguzi wa awali wa vibaki vilivyochimbuliwa)

[YARA-X](https://github.com/VirusTotal/yara-x) ni uandishi upya wa YARA kwa Rust ulioanzishwa mwaka wa 2024; VirusTotal inaripoti kuwa baadhi ya kanuni za misemo ya kawaida na zile zenye mizunguko changamano zinaweza kutekelezwa kwa kasi zaidi.<sup>[[5]](#references)</sup> CLI yake inaitwa `yr`, na amri ya `scan` hutumia uchanganuzi unaojirudia, idadi ya nyuzi za utekelezaji na matokeo ya metadata.<sup>[[6]](#references)</sup>

```bash
# Scan every carved object produced by bulk_extractor
yr scan --recursive --threads 8 --print-meta rules/index.yar out_folder/
```

## <span class="translation-source-anchor" id="complementary-tools"></span>Zana za ziada

Unaweza kutumia [**viu** ](https://github.com/atanunq/viu)kutazama picha kutoka kwenye terminal.  \
Unaweza kutumia zana ya mstari wa amri ya Linux **pdftotext** kubadilisha PDF kuwa maandishi na kuyasoma.







## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Maelezo ya toleo la Autopsy 4.21](https://github.com/sleuthkit/autopsy/releases/tag/autopsy-4.21.0)
- [2] [README ya bulk_extractor v2.1.1](https://github.com/simsong/bulk_extractor/blob/v2.1.1/README.md)
- [3] [README ya zana za Python za bulk_extractor](https://raw.githubusercontent.com/simsong/bulk_extractor/v2.1.1/python/README.txt)
- [4] [Upitishaji wa njia katika binwalk (CVE-2022-4510) - Hifadhidata ya Ushauri wa Usalama ya GitHub](https://github.com/advisories/GHSA-3cm8-v4mc-gppg)
- [5] [YARA imekufa, YARA-X idumu - Blogu ya VirusTotal](https://blog.virustotal.com/2024/05/yara-is-dead-long-live-yara-x.html)
- [6] [Amri za CLI za YARA-X](https://virustotal.github.io/yara-x/docs/cli/commands/)
- [7] [Mwongozo wa GNU ddrescue](https://www.gnu.org/software/ddrescue/manual/ddrescue_manual.html)
- [8] [extundelete](https://extundelete.sourceforge.net/)
- [9] [Mwongozo wa ext4magic](https://ext4magic.sourceforge.net/manpage_en.html)
- [10] [Hali ya mradi wa ext4magic](https://sourceforge.net/projects/ext4magic/)
- [11] [README ya Binwalk v3](https://github.com/ReFirmLabs/binwalk/blob/master/README.md)
- [12] [The Sleuth Kit: mwongozo wa tsk_recover](https://sleuthkit.org/sleuthkit/man/tsk_recover.html)
- [13] [README ya Scalpel3](https://github.com/nolaforensix/scalpel3-release/blob/main/README.md)
- [14] [Mwongozo wa Scalpel3](https://github.com/nolaforensix/scalpel3-release/blob/main/man/scalpel3.1)
- [15] [Mtiririko wa kazi ya majaribio ya Scalpel3](https://github.com/nolaforensix/scalpel3-release/blob/main/src/TESTS/cmdline.test)
{{#include ../../../banners/hacktricks-training.md}}
