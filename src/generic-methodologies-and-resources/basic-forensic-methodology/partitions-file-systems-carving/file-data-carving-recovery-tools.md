# <span class="translation-source-anchor" id="filedata-carving--recovery-tools"></span>Narzędzia do odzyskiwania plików/danych i carvingu

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="carving--recovery-tools"></span>Narzędzia do carvingu i odzyskiwania

Zawsze wykonuj carving **zweryfikowanej kopii**, a nie oryginalnego urządzenia. Zobacz [Pozyskiwanie obrazów i montowanie](../image-acquisition-and-mount.md), aby poznać procedury pozyskiwania danych w trybie tylko do odczytu i tworzenia sum kontrolnych.

Więcej narzędzi w [https://github.com/Claudio-C/awesome-datarecovery](https://github.com/Claudio-C/awesome-datarecovery)

### Autopsy

Najczęściej używanym w informatyce śledczej narzędziem do wyodrębniania plików z obrazów jest [**Autopsy**](https://www.autopsy.com/download/). Pobierz je, zainstaluj i załaduj do niego plik, aby znaleźć „ukryte” pliki. Pamiętaj, że Autopsy obsługuje obrazy dysków i inne rodzaje obrazów, ale nie zwykłe pliki.

### Binwalk <a href="#binwalk" id="binwalk"></a>

**Binwalk** to narzędzie do analizowania plików binarnych w celu znalezienia osadzonej zawartości. **Binwalk v3** to przepisana w Rust wersja narzędzia, oferująca automatyczne wyodrębnianie (`-e`), surowy carving znanych i nieznanych obiektów (`-c`), rekurencyjne skanowanie w stylu Matrioszki (`-M`) oraz konfigurowalne wątki robocze. Projekt zaleca użycie obrazu Dockera, jeśli potrzebne są wszystkie zewnętrzne narzędzia do wyodrębniania; `cargo install binwalk` instaluje interfejs CLI w Rust, ale nie te zewnętrzne zależności.<sup>[[11]](#references)</sup>

**Przydatne polecenia v3**:

```bash
cargo install binwalk                 # CLI only; install extractors separately
binwalk firmware.bin                  # Identify embedded content
binwalk -e firmware.bin               # Extract recognised objects
binwalk -c -d carved firmware.bin     # Carve known and unknown objects
binwalk -Me -d extracted firmware.bin # Extract and recursively scan results
binwalk -e -l results.json firmware.bin
```

Przepis dla starszej wersji v2, `--dd='.*'`, **nie** jest odpowiednikiem `-c` w v3; przed użyciem starych poleceń z CTF-ów lub opisów rozwiązań sprawdź `binwalk --version`.<sup>[[11]](#references)</sup>

⚠️  **Uwaga dotycząca bezpieczeństwa** – wersje od **2.1.2b do 2.3.3** są podatne na lukę **Path Traversal** (CVE-2022-4510); w zaleceniu nie wskazano poprawionej wersji pakietu pip. Unikaj wyodrębniania niezaufanych próbek za pomocą podatnych wersji lub odizoluj narzędzie w kontenerze albo uruchom je z nieuprzywilejowanym UID.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="foremost"></span>Przede wszystkim

Innym popularnym narzędziem do wyszukiwania ukrytych plików jest **foremost**. Plik konfiguracyjny foremost znajduje się w `/etc/foremost.conf`. Jeśli chcesz wyszukać tylko określone pliki, usuń znak komentarza przy odpowiednich pozycjach. Jeśli nie usuniesz żadnych komentarzy, foremost wyszuka domyślnie skonfigurowane typy plików.

```bash
sudo apt-get install foremost
foremost -v -i file.img -o output
# Discovered files will appear inside the folder "output"
```

### **Scalpel**

**Scalpel** to kolejne narzędzie, którego można użyć do wyszukiwania i wyodrębniania **plików osadzonych w pliku**. W tym przypadku należy usunąć w pliku konfiguracyjnym (_/etc/scalpel/scalpel.conf_) znaki komentarza przy typach plików, które mają zostać wyodrębnione.

```bash
sudo apt-get install scalpel
scalpel file.img -o output
```

### <span class="translation-source-anchor" id="scalpel3-fragmented-carving"></span>Scalpel3: carving fragmentów

Gdy odzyskiwanie oparte na metadanych i carving ciągłych danych nie pozwalają w pełni odzyskać podzielonych plików, **Scalpel3** może je złożyć ponownie, korzystając z walidatorów formatów plików i bloków. To inna baza kodu niż omówione wyżej starsze polecenie `scalpel`. Najpierw utwórz wymagany dla tego narzędzia blockmap, używając **tego samego rozmiaru bloku** co podczas carvingu; jeśli jest znany, użyj rozmiaru klastra systemu plików z `fsstat`, a w przypadku obrazu partycji przed skanowaniem ustal uzasadnioną wartość. Uruchamiaj narzędzie wyłącznie na zweryfikowanej kopii, a wyniki zapisuj na osobnym woluminie.<sup>[[13]](#references)[[14]](#references)[[15]](#references)</sup>

```bash
git clone https://github.com/nolaforensix/scalpel3-release.git
cd scalpel3-release && ./init_scalpel3.sh && cd src
./crblockmap -q 4096 /evidence/partition.img /analysis/partition.blockmap
./scalpel3 -Y cpu -q 4096 -w -b -o /analysis/scalpel3 \
  /evidence/partition.img /analysis/partition.blockmap
```

Zastąp `4096` wybranym rozmiarem bloku. Opcja `-w` zachowuje kandydatów **PROMISING** oraz zweryfikowane pliki, a `-b` zapisuje wektory bloków, które pomagają sprawdzić odtworzony układ. Plik ze zbioru PROMISING albo plik o znajomym rozszerzeniu nie stanowi dowodu pełnego odzyskania; przed użyciem zweryfikuj jego zawartość.<sup>[[13]](#references)[[14]](#references)</sup> Aby przed carvingiem znaleźć usunięte partycje lub luki, zobacz [Znajdowanie danych poza wymienionymi partycjami](./#finding-data-outside-listed-partitions).

### Bulk Extractor 2.x   

To narzędzie jest dołączone do Kali, ale możesz je znaleźć tutaj: <https://github.com/simsong/bulk_extractor>

Bulk Extractor może skanować obraz dowodowy i odzyskiwać **fragmenty pcap**, **artefakty sieciowe (adresy URL, domeny, adresy IP, adresy MAC, e-maile)** oraz wiele innych obiektów **równolegle, za pomocą wielu skanerów**.

W wydaniu v2.1.1 opisano budowanie za pomocą Autotools oraz ustawienie `-S jpeg_carve_mode=2`, które pozwala odzyskać wszystkie ciągłe pliki JPEG.<sup>[[2]](#references)</sup>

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

Dołączony skrypt `bulk_diff.py` porównuje wyniki dwóch uruchomień bulk_extractor, a `bulk_extractor_reader.py` odczytuje pliki raportów i pliki funkcji.<sup>[[3]](#references)</sup>

### PhotoRec

Znajdziesz go w <https://www.cgsecurity.org/wiki/TestDisk_Download>

Jest dostępny w wersji z interfejsem graficznym i wierszem poleceń. Możesz wybrać **typy plików** , których ma szukać PhotoRec.

![Uruchom wszystkie skanery, intensywnie odzyskuj pliki JPEG i wygeneruj plik bodyfile — PhotoRec: Jest dostępny w wersji z interfejsem graficznym i wierszem poleceń. Możesz wybrać typy plików, których ma szukać PhotoRec](<../../../images/image (242).png>)

### <span class="translation-source-anchor" id="the-sleuth-kit-tsk_recover-metadata-first"></span>The Sleuth Kit `tsk_recover` (najpierw metadane)

Przed odzyskiwaniem na podstawie surowych sygnatur wypróbuj odzyskiwanie uwzględniające system plików, jeśli metadane woluminu nadal dają się analizować. Domyślnie `tsk_recover` eksportuje tylko nieprzydzielone pliki; `-a` wybiera pliki przydzielone, a `-e` eksportuje oba rodzaje. W przypadku obrazu całego dysku przekaż do `-o` **sektor początkowy** partycji z `mmls` (nie przeliczaj go na bajty). Jeśli wejściem jest już obraz partycji, pomiń `-o`.<sup>[[12]](#references)</sup>

```bash
sudo apt install sleuthkit
mmls disk.img                         # Note the partition start sector, e.g. 2048
mkdir recovered-deleted recovered-all
tsk_recover -o 2048 disk.img recovered-deleted/
tsk_recover -e -o 2048 disk.img recovered-all/
```

Ten etap może zachować nazwy i ścieżki wywnioskowane z systemu plików, których nie da się odzyskać na podstawie nagłówków i stopek; następnie uruchom Foremost, Scalpel lub PhotoRec dla wpisów, których metadane są brakujące lub nieużyteczne.<sup>[[12]](#references)</sup>

### <span class="translation-source-anchor" id="ddrescue--ddrescueview-imaging-failing-drives"></span>ddrescue + ddrescueview (tworzenie obrazów uszkodzonych dysków)

Gdy dysk fizyczny działa niestabilnie, najlepiej **najpierw utworzyć jego obraz** i uruchamiać narzędzia do odzyskiwania plików wyłącznie na obrazie. `ddrescue` (projekt GNU) służy do niezawodnego kopiowania uszkodzonych dysków przy jednoczesnym prowadzeniu dziennika nieczytelnych sektorów.

```bash
sudo apt install gddrescue ddrescueview   # On Debian-based systems
# First pass – try to get as much data as possible without retries
sudo ddrescue -f -n /dev/sdX suspect.img suspect.log
# Second pass – aggressive, 3 retries on the remaining bad areas
sudo ddrescue -d -r3 /dev/sdX suspect.img suspect.log

# Visualise the status map (green=good, red=bad)
 ddrescueview suspect.log
```

Opcja **`--cluster-size`** określa, ile sektorów jest kopiowanych jednocześnie; mniejsze wartości mogą pomóc w przypadku wolnych dysków.<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="extundelete--ext4magic-ext-34-undelete"></span>Extundelete / Ext4magic (odzyskiwanie usuniętych plików EXT 3/4)

Jeśli źródłowy system plików jest oparty na Linuksowym EXT, możesz odzyskać niedawno usunięte pliki **bez pełnego odzyskiwania na podstawie sygnatur**; te narzędzia oparte na dzienniku działają na odmontowanym systemie plików lub obrazie tylko do odczytu.<sup>[[8]](#references)[[9]](#references)</sup>

```bash
# Attempt journal-based undelete (metadata must still be present)
extundelete disk.img --restore-all

# Multi-stage recovery from an ext4 image
ext4magic disk.img -M -d ./recovered
```

> **Uwaga dotycząca zgodności** – ext4magic nie jest już rozwijany; na stronie projektu ostrzeżono, że obecne systemy plików nie są już z nim zgodne.<sup>[[10]](#references)</sup>

> 🛈 Jeśli system plików został zamontowany po usunięciu plików, bloki danych mogły już zostać ponownie użyte — w takim przypadku nadal konieczne jest właściwe odzyskiwanie na podstawie sygnatur (Foremost/Scalpel).

### binvis

Sprawdź [kod źródłowy](https://code.google.com/archive/p/binvis/) i [narzędzie na stronie internetowej](https://binvis.io/#/).

#### <span class="translation-source-anchor" id="features-of-binvis"></span>Funkcje BinVis

- Wizualna i interaktywna **przeglądarka struktury**
- Wiele wykresów dla różnych punktów ostrości
- Skupianie się na fragmentach próbki
- **Wyszukiwanie ciągów i zasobów**, np. w plikach wykonywalnych PE lub ELF
- Pozyskiwanie **wzorców** do kryptoanalizy plików
- **Wykrywanie** algorytmów pakujących lub kodujących
- **Identyfikacja** steganografii na podstawie wzorców
- **Wizualne** porównywanie plików binarnych

BinVis to świetny **punkt wyjścia do zapoznania się z nieznanym celem** w scenariuszu analizy black-box.

Po odzyskaniu podejrzanego pliku postępuj zgodnie z [procedurą wstępnej analizy steganograficznej](../../../stego/workflow/README.md#quick-triage-checklist), aby odróżnić osadzone pliki lub dołączone bajty od ukrywania na poziomie zawartości.

## <span class="translation-source-anchor" id="specific-data-carving-tools"></span>Wybrane narzędzia do wycinania danych

### FindAES

Wyszukuje klucze AES, znajdując ich harmonogramy kluczy. Potrafi znaleźć klucze 128-, 192- i 256-bitowe, takie jak używane przez TrueCrypt i BitLocker.

Pobierz [tutaj](https://sourceforge.net/projects/findaes/).

### <span class="translation-source-anchor" id="yara-x-triaging-carved-artefacts"></span>YARA-X (wstępna analiza wyciętych artefaktów)

[YARA-X](https://github.com/VirusTotal/yara-x) to przepisana w języku Rust wersja YARA, wprowadzona w 2024 r.; VirusTotal informuje, że niektóre reguły wykorzystujące wyrażenia regularne i złożone pętle mogą działać znacznie szybciej.<sup>[[5]](#references)</sup> Jej interfejs wiersza poleceń nosi nazwę `yr`, a polecenie `scan` obsługuje skanowanie rekurencyjne, określanie liczby wątków oraz wyświetlanie metadanych.<sup>[[6]](#references)</sup>

```bash
# Scan every carved object produced by bulk_extractor
yr scan --recursive --threads 8 --print-meta rules/index.yar out_folder/
```

## <span class="translation-source-anchor" id="complementary-tools"></span>Narzędzia uzupełniające

Możesz użyć [**viu** ](https://github.com/atanunq/viu), aby wyświetlać obrazy w terminalu.  \
Możesz użyć linuxowego narzędzia wiersza poleceń **pdftotext** , aby przekształcić plik PDF w tekst i go odczytać.







## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Informacje o wydaniu Autopsy 4.21](https://github.com/sleuthkit/autopsy/releases/tag/autopsy-4.21.0)
- [2] [Plik README bulk_extractor v2.1.1](https://github.com/simsong/bulk_extractor/blob/v2.1.1/README.md)
- [3] [Plik README narzędzi Pythona bulk_extractor](https://raw.githubusercontent.com/simsong/bulk_extractor/v2.1.1/python/README.txt)
- [4] [Przechodzenie przez katalogi w binwalk (CVE-2022-4510) — baza porad GitHub](https://github.com/advisories/GHSA-3cm8-v4mc-gppg)
- [5] [YARA nie żyje, niech żyje YARA-X — blog VirusTotal](https://blog.virustotal.com/2024/05/yara-is-dead-long-live-yara-x.html)
- [6] [Polecenia CLI YARA-X](https://virustotal.github.io/yara-x/docs/cli/commands/)
- [7] [Podręcznik GNU ddrescue](https://www.gnu.org/software/ddrescue/manual/ddrescue_manual.html)
- [8] [extundelete](https://extundelete.sourceforge.net/)
- [9] [Podręcznik ext4magic](https://ext4magic.sourceforge.net/manpage_en.html)
- [10] [Status projektu ext4magic](https://sourceforge.net/projects/ext4magic/)
- [11] [Plik README Binwalk v3](https://github.com/ReFirmLabs/binwalk/blob/master/README.md)
- [12] [The Sleuth Kit: podręcznik tsk_recover](https://sleuthkit.org/sleuthkit/man/tsk_recover.html)
- [13] [Plik README Scalpel3](https://github.com/nolaforensix/scalpel3-release/blob/main/README.md)
- [14] [Podręcznik Scalpel3](https://github.com/nolaforensix/scalpel3-release/blob/main/man/scalpel3.1)
- [15] [Przebieg testów Scalpel3](https://github.com/nolaforensix/scalpel3-release/blob/main/src/TESTS/cmdline.test)
{{#include ../../../banners/hacktricks-training.md}}
