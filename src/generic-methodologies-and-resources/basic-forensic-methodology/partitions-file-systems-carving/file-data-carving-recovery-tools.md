# <span class="translation-source-anchor" id="filedata-carving--recovery-tools"></span>Alati za izdvajanje i oporavak datoteka/podataka

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="carving--recovery-tools"></span>Alati za izdvajanje i oporavak

Uvek izdvajajte **proverenu kopiju**, a ne originalni uređaj. Pogledajte [Preuzimanje slike i montiranje](../image-acquisition-and-mount.md) za postupke preuzimanja samo za čitanje i heširanja.

Još alata u [https://github.com/Claudio-C/awesome-datarecovery](https://github.com/Claudio-C/awesome-datarecovery)

### Autopsy

Najčešći alat koji se koristi u forenzici za izdvajanje datoteka iz slika je [**Autopsy**](https://www.autopsy.com/download/). Preuzmite ga, instalirajte i podesite da obradi datoteku kako bi pronašao „skrivene“ datoteke. Imajte na umu da je Autopsy napravljen za podršku slikama diskova i drugim vrstama slika, ali ne i običnim datotekama.

### Binwalk <a href="#binwalk" id="binwalk"></a>

**Binwalk** je alat za analizu binarnih datoteka i pronalaženje ugrađenog sadržaja. **Binwalk v3** je ponovo napisana verzija u Rustu sa automatskim izdvajanjem (`-e`), sirovim izdvajanjem poznatih i nepoznatih objekata (`-c`), rekurzivnim/Matryoshka skeniranjem (`-M`) i podesivim nitima radnika. Projekat preporučuje Docker verziju kada su potrebni svi spoljašnji alati za izdvajanje; `cargo install binwalk` instalira Rust CLI, ali ne i te spoljašnje zavisnosti.<sup>[[11]](#references)</sup>

**Korisne v3 komande**:

```bash
cargo install binwalk                 # CLI only; install extractors separately
binwalk firmware.bin                  # Identify embedded content
binwalk -e firmware.bin               # Extract recognised objects
binwalk -c -d carved firmware.bin     # Carve known and unknown objects
binwalk -Me -d extracted firmware.bin # Extract and recursively scan results
binwalk -e -l results.json firmware.bin
```

Stari recept za v2 `--dd='.*'` **nije** ekvivalent v3 komande `-c`; pre korišćenja starih CTF/tekstova sa uputstvima proverite `binwalk --version`.<sup>[[11]](#references)</sup>

⚠️  **Bezbednosna napomena** – Verzije od **2.1.2b do 2.3.3** pogođene su ranjivošću **Path Traversal** (CVE-2022-4510); u bezbednosnom obaveštenju nije navedena zakrpljena pip verzija. Izbegavajte izdvajanje nepouzdanih uzoraka pogođenim izdanjima ili izolujte alat pomoću kontejnera/UID-a bez privilegija.<sup>[[4]](#references)</sup>

### Foremost

Još jedan uobičajen alat za pronalaženje skrivenih datoteka je **foremost**. Konfiguracionu datoteku programa foremost možete pronaći na `/etc/foremost.conf`. Ako želite da pretražite samo neke određene datoteke, uklonite oznaku komentara ispred njih. Ako ne uklonite oznaku komentara ni sa čim, foremost će pretraživati podrazumevano podešene tipove datoteka.

```bash
sudo apt-get install foremost
foremost -v -i file.img -o output
# Discovered files will appear inside the folder "output"
```

### **Scalpel**

**Scalpel** je još jedan alat koji se može koristiti za pronalaženje i izdvajanje **datoteka ugrađenih u datoteku**. U tom slučaju, u konfiguracionoj datoteci (_/etc/scalpel/scalpel.conf_) moraćete da uklonite oznaku komentara ispred tipova datoteka koje želite da izdvoji.

```bash
sudo apt-get install scalpel
scalpel file.img -o output
```

### <span class="translation-source-anchor" id="scalpel3-fragmented-carving"></span>Izdvajanje fragmentiranih datoteka pomoću Scalpel3

Kada oporavak zasnovan na metapodacima i alati za izdvajanje uzastopnih podataka ne uspeju da oporave podeljene datoteke u celosti, **Scalpel3** može da ih ponovo sastavi u podržanim formatima koristeći validatore datoteka/blokova. Reč je o drugačijoj bazi koda od stare komande `scalpel` iznad. Prvo napravite potrebnu mapu blokova sa **istom veličinom bloka** koja se koristi za izdvajanje; ako je poznata, koristite veličinu klastera sistema datoteka iz `fsstat`, a u suprotnom utvrdite opravdanu vrednost pre skeniranja slike particije. Pokrećite alat samo nad proverenom kopijom, a izlaz sačuvajte na zasebnom volumenu.<sup>[[13]](#references)[[14]](#references)[[15]](#references)</sup>

```bash
git clone https://github.com/nolaforensix/scalpel3-release.git
cd scalpel3-release && ./init_scalpel3.sh && cd src
./crblockmap -q 4096 /evidence/partition.img /analysis/partition.blockmap
./scalpel3 -Y cpu -q 4096 -w -b -o /analysis/scalpel3 \
  /evidence/partition.img /analysis/partition.blockmap
```

Zamenite `4096` izabranom veličinom bloka. `-w` zadržava kandidate u stanju **PROMISING** , kao i validirane kandidate, a `-b` zapisuje vektore blokova koji pomažu pri proveri rekonstruisanog rasporeda. Datoteka u stanju PROMISING, ili datoteka sa poznatom ekstenzijom, nije dokaz potpunog oporavka; proverite sadržaj pre upotrebe.<sup>[[13]](#references)[[14]](#references)</sup> Da biste pronašli obrisane particije ili praznine pre izdvajanja, pogledajte [Pronalaženje podataka izvan navedenih particija](./#finding-data-outside-listed-partitions).

### Bulk Extractor 2.x   

Овај алат долази уз Kali, али га можете пронаћи овде: <https://github.com/simsong/bulk_extractor>

Bulk Extractor може да скенира форензичку слику и издвоји **pcap фрагменте**, **мрежне артефакте (URL-ове, домене, IP адресе, MAC адресе, е-пошту)** и многе друге објекте **паралелно, помоћу више скенера**.

Издање v2.1.1 документује изградњу помоћу Autotools-а и поставку `-S jpeg_carve_mode=2` за издвајање свих непрекидних JPEG слика.<sup>[[2]](#references)</sup>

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

Приложени `bulk_diff.py` упоређује два покретања програма bulk_extractor, док `bulk_extractor_reader.py` чита извештај и датотеке са пронађеним карактеристикама.<sup>[[3]](#references)</sup>

### PhotoRec

Можете га пронаћи на <https://www.cgsecurity.org/wiki/TestDisk_Download>

Доступан је у верзијама са графичким интерфејсом и интерфејсом командне линије. Можете да изаберете **типове датотека** које желите да PhotoRec тражи.

![Покрените сваки скенер, интензивно издвајајте JPEG слике и генеришите bodyfile – PhotoRec: Доступан је у верзијама са графичким интерфејсом и интерфејсом командне линије. Можете да изаберете типове датотека које желите да PhotoRec тражи](<../../../images/image (242).png>)

### <span class="translation-source-anchor" id="the-sleuth-kit-tsk_recover-metadata-first"></span>The Sleuth Kit `tsk_recover` (прво метаподаци)

Пре издвајања на основу сирових потписа, покушајте са опоравком који узима у обзир систем датотека, ако су метаподаци волумена и даље читљиви. `tsk_recover` подразумевано извози само недодељене датотеке; `-a` бира додељене датотеке, а `-e` извози обе врсте. За слику целог диска, проследите **почетни сектор** партиције из команде `mmls` опцији `-o` (немојте га претварати у бајтове). Ако је улаз већ слика партиције, изоставите `-o`.<sup>[[12]](#references)</sup>

```bash
sudo apt install sleuthkit
mmls disk.img                         # Note the partition start sector, e.g. 2048
mkdir recovered-deleted recovered-all
tsk_recover -o 2048 disk.img recovered-deleted/
tsk_recover -e -o 2048 disk.img recovered-all/
```

Овим пролазом могу да се сачувају имена и путање изведени из система датотека, које издвајање на основу заглавља и подножја не може да сачува; затим покрените Foremost, Scalpel или PhotoRec за ставке чији метаподаци недостају или нису употребљиви.<sup>[[12]](#references)</sup>

### <span class="translation-source-anchor" id="ddrescue--ddrescueview-imaging-failing-drives"></span>ddrescue + ddrescueview (прављење слика дискова у квару)

Када је физички диск нестабилан, препоручљиво је да га **прво снимите у датотеку слике** и алате за издвајање покрећете само над том сликом. `ddrescue` (пројекат GNU) усредсређен је на поуздано копирање неисправних дискова уз бележење сектора који се не могу прочитати.

```bash
sudo apt install gddrescue ddrescueview   # On Debian-based systems
# First pass – try to get as much data as possible without retries
sudo ddrescue -f -n /dev/sdX suspect.img suspect.log
# Second pass – aggressive, 3 retries on the remaining bad areas
sudo ddrescue -d -r3 /dev/sdX suspect.img suspect.log

# Visualise the status map (green=good, red=bad)
 ddrescueview suspect.log
```

Опција **`--cluster-size`** одређује колико се сектора копира одједном; мање вредности могу помоћи код спорих дискова.<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="extundelete--ext4magic-ext-34-undelete"></span>Extundelete / Ext4magic (опоравак обрисаних датотека у EXT 3/4)

Ако је изворни систем датотека заснован на Linux EXT-у, можда ћете моћи да опоравите недавно обрисане датотеке **без потпуног издвајања**; ови алати засновани на журналу раде са демонтираним системом датотека или сликом само за читање.<sup>[[8]](#references)[[9]](#references)</sup>

```bash
# Attempt journal-based undelete (metadata must still be present)
extundelete disk.img --restore-all

# Multi-stage recovery from an ext4 image
ext4magic disk.img -M -d ./recovered
```

> **Напомена о компатибилности** – ext4magic се више не одржава; на страници пројекта упозоравају да садашњи системи датотека више нису компатибилни са њим.<sup>[[10]](#references)</sup>

> 🛈 Ако је систем датотека био монтиран након брисања, блокови података су можда већ поново употребљени – у том случају је и даље потребно одговарајуће издвајање (Foremost/Scalpel).

### binvis

Погледајте [изворни код](https://code.google.com/archive/p/binvis/) и [веб-алатку](https://binvis.io/#/).

#### <span class="translation-source-anchor" id="features-of-binvis"></span>Функције програма BinVis

- Vizuelni i interaktivni **pregledač strukture**
- Više dijagrama za različite tačke fokusa
- Fokusiranje na delove uzorka
- **Uočavanje nizova i resursa**, npr. u PE ili ELF izvršnim datotekama
- Pronalaženje **obrazaca** u datotekama za kriptoanalizu
- **Uočavanje** algoritama za pakovanje ili kodiranje
- **Prepoznavanje** steganografije na osnovu obrazaca
- **Vizuelno** poređenje binarnih datoteka

BinVis je odlična **polazna tačka za upoznavanje s nepoznatom metom** u scenariju analize crne kutije.

Nakon oporavka sumnjive datoteke, pratite [tok trijaže steganografije](../../../stego/workflow/README.md#quick-triage-checklist) da biste razlikovali ugrađene datoteke ili dodate bajtove od skrivanja na nivou sadržaja.

## <span class="translation-source-anchor" id="specific-data-carving-tools"></span>Posebni alati za izdvajanje podataka

### FindAES

Pretražuje AES ključeve tražeći njihove rasporede ključeva. Može da pronađe ključeve dužine 128, 192 i 256 bita, poput onih koje koriste TrueCrypt i BitLocker.

Preuzmite [ovde](https://sourceforge.net/projects/findaes/).

### <span class="translation-source-anchor" id="yara-x-triaging-carved-artefacts"></span>YARA-X (trijaža izdvojenih artefakata)

[YARA-X](https://github.com/VirusTotal/yara-x) je prerađena verzija YARA-e napisana u Rustu, predstavljena 2024. godine; VirusTotal navodi da se neka pravila sa regularnim izrazima i složenim petljama mogu izvršavati znatno brže.<sup>[[5]](#references)</sup> Njegov CLI se zove `yr`, a komanda `scan` podržava rekurzivna skeniranja, podešavanje broja niti i ispis metapodataka.<sup>[[6]](#references)</sup>

```bash
# Scan every carved object produced by bulk_extractor
yr scan --recursive --threads 8 --print-meta rules/index.yar out_folder/
```

## <span class="translation-source-anchor" id="complementary-tools"></span>Dodatni alati

Možete koristiti [**viu** ](https://github.com/atanunq/viu)za prikazivanje slika u terminalu.  \
Možete koristiti alat komandne linije za Linux **pdftotext** da biste pretvorili PDF u tekst i pročitali ga.







## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [Beleške o izdanju Autopsy 4.21](https://github.com/sleuthkit/autopsy/releases/tag/autopsy-4.21.0)
- [2] [README za bulk_extractor v2.1.1](https://github.com/simsong/bulk_extractor/blob/v2.1.1/README.md)
- [3] [README za Python alate bulk_extractor](https://raw.githubusercontent.com/simsong/bulk_extractor/v2.1.1/python/README.txt)
- [4] [Path traversal u binwalk-u (CVE-2022-4510) - GitHub Advisory Database](https://github.com/advisories/GHSA-3cm8-v4mc-gppg)
- [5] [YARA je mrtav, živeo YARA-X - VirusTotal Blog](https://blog.virustotal.com/2024/05/yara-is-dead-long-live-yara-x.html)
- [6] [YARA-X CLI команде](https://virustotal.github.io/yara-x/docs/cli/commands/)
- [7] [Приручник за GNU ddrescue](https://www.gnu.org/software/ddrescue/manual/ddrescue_manual.html)
- [8] [extundelete](https://extundelete.sourceforge.net/)
- [9] [Приручник за ext4magic](https://ext4magic.sourceforge.net/manpage_en.html)
- [10] [Статус пројекта ext4magic](https://sourceforge.net/projects/ext4magic/)
- [11] [Binwalk v3: README](https://github.com/ReFirmLabs/binwalk/blob/master/README.md)
- [12] [The Sleuth Kit: приручник за tsk_recover](https://sleuthkit.org/sleuthkit/man/tsk_recover.html)
- [13] [Scalpel3: README](https://github.com/nolaforensix/scalpel3-release/blob/main/README.md)
- [14] [Приручник за Scalpel3](https://github.com/nolaforensix/scalpel3-release/blob/main/man/scalpel3.1)
- [15] [Scalpel3: ток рада за тестирање](https://github.com/nolaforensix/scalpel3-release/blob/main/src/TESTS/cmdline.test)
{{#include ../../../banners/hacktricks-training.md}}
