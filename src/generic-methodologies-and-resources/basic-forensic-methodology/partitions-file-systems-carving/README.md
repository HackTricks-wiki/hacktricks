# <span class="translation-source-anchor" id="partitionsfile-systemscarving"></span>Partycje/Systemy plików/Odzyskiwanie danych

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="partitions"></span>Partycje

Dysk może zawierać wiele **partycji**: logicznych zakresów bloków, a nie fizycznie oddzielnych nośników. Początki i długości partycji są mierzone w **sektorach logicznych**; nie zakładaj, że każdy obraz używa sektorów o rozmiarze 512 bajtów, ponieważ istnieją również sektory logiczne o rozmiarze 4096 bajtów.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="mbr-master-boot-record"></span>MBR (główny rekord rozruchowy)

MBR zajmuje pierwszy sektor logiczny (LBA 0); jego cztery 16-bajtowe wpisy partycji zaczynają się od bajtu 446. Poprzedzający obszar zawiera kod rozruchowy i może zawierać sygnaturę dysku.<sup>[[4]](#references)</sup>\
Umożliwia utworzenie maksymalnie **4 partycji** (aktywna/**rozruchowa** może być najwyżej **tylko 1** ). Jeśli jednak potrzebujesz więcej partycji, możesz użyć **partycji rozszerzonych**. Ostatnie **dwa bajty** 512-bajtowego MBR to sygnatura rozruchowa **0x55 0xAA**. Tylko jedną partycję można oznaczyć jako aktywną.\
W przypadku sektorów logicznych o rozmiarze 512 bajtów 32-bitowe pola sektorów MBR ograniczają adresowalny obszar do około **2 TiB** (2,2 TB).<sup>[[4]](#references)</sup>

![Partycje - MBR (główny rekord rozruchowy): MBR obsługuje maksymalnie 2,2 TB](<../../../images/image (350).png>)

![Partycje - MBR (główny rekord rozruchowy): MBR obsługuje maksymalnie 2,2 TB](<../../../images/image (304).png>)

W **bajtach od 440 do 443** MBR znajduje się **sygnatura dysku Windows** (jeśli używany jest system Windows). Litera dysku logicznego zależy od sygnatury dysku Windows. Zmiana tej sygnatury może uniemożliwić uruchomienie systemu Windows (narzędzie: [**Active Disk Editor**](https://www.disk-editor.org/index.html)).

![Partycje - MBR (główny rekord rozruchowy): W bajtach od 440 do 443 MBR znajduje się sygnatura dysku Windows (jeśli używany jest system Windows). Litera dysku logicznego...](<../../../images/image (310).png>)

**Format**

| Przesunięcie      | Długość     | Element                |
| ----------- | ---------- | ------------------- |
| 0 (0x00)    | 446(0x1BE) | Kod rozruchowy           |
| 446 (0x1BE) | 16 (0x10)  | Pierwsza partycja     |
| 462 (0x1CE) | 16 (0x10)  | Druga partycja    |
| 478 (0x1DE) | 16 (0x10)  | Trzecia partycja     |
| 494 (0x1EE) | 16 (0x10)  | Czwarta partycja    |
| 510 (0x1FE) | 2 (0x2)    | Sygnatura 0x55 0xAA |

**Format rekordu partycji**

| Przesunięcie    | Długość   | Element                                                   |
| --------- | -------- | ------------------------------------------------------ |
| 0 (0x00)  | 1 (0x01) | Flaga aktywności (0x80 = rozruchowa)                          |
| 1 (0x01)  | 1 (0x01) | Głowica początkowa                                             |
| 2 (0x02)  | 1 (0x01) | Sektor początkowy (bity 0–5); górne bity cylindra (6–7) |
| 3 (0x03)  | 1 (0x01) | Najniższe 8 bitów cylindra początkowego                           |
| 4 (0x04)  | 1 (0x01) | Kod typu partycji (0x83 = Linux)                     |
| 5 (0x05)  | 1 (0x01) | Głowica końcowa                                               |
| 6 (0x06)  | 1 (0x01) | Sektor końcowy (bity 0–5); górne bity cylindra (6–7)   |
| 7 (0x07)  | 1 (0x01) | Najniższe 8 bitów cylindra końcowego                             |
| 8 (0x08)  | 4 (0x04) | Sektory poprzedzające partycję (little endian)            |
| 12 (0x0C) | 4 (0x04) | Sektory w partycji                                   |

Aby sprawdzić partycję w obrazie MBR całego dysku, najpierw uzyskaj jej początkowy LBA i rozmiar sektora logicznego. `mount` przyjmuje **przesunięcie w bajtach**, a nie LBA; poniższy przykład jest poprawny wyłącznie dla obrazu z sektorami o rozmiarze 512 bajtów, którego partycja zaczyna się od LBA 63. W przypadku niezaufanych obrazów lub systemów plików z dziennikiem zamiast tego użyj odizolowanej procedury tylko do odczytu opisanej w sekcji [Pozyskiwanie i montowanie obrazów](../image-acquisition-and-mount.md).<sup>[[5]](#references)[[11]](#references)</sup>

![Partycje — MBR (główny rekord rozruchowy): Aby zamontować MBR w systemie Linux, najpierw trzeba uzyskać przesunięcie początkowe (można użyć fdisk i polecenia p)](<../../../images/image (413) (3) (3) (3) (2) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1).png>)

```bash
mmls -b 512 /path/to/image.dd  # Confirm the start LBA from this image
sudo mount -o ro,loop,offset=$((63 * 512)),noatime /path/to/image.dd /media/part/
```

**LBA (adresowanie bloków logicznych)**

**Adresowanie bloków logicznych** (**LBA**) to powszechnie stosowany schemat **określania lokalizacji bloków** danych zapisanych na urządzeniach pamięci masowej, zwykle w systemach pamięci masowej drugiego rzędu, takich jak dyski twarde. LBA to wyjątkowo prosty, liniowy schemat adresowania; **bloki są lokalizowane za pomocą indeksu całkowitego**, przy czym pierwszy blok ma numer LBA 0, drugi LBA 1 i tak dalej.

### <span class="translation-source-anchor" id="gpt-guid-partition-table"></span>GPT (tablica partycji GUID)

Tablica partycji GUID (GPT) przechowuje unikatowy identyfikator GUID dla każdej partycji oraz korzysta z podstawowych i zapasowych metadanych. Jej układ różni się od MBR w następujący sposób:<sup>[[4]](#references)</sup>

- **Położenie i rozmiar**: LBA 0 zawiera **ochronny MBR**. Podstawowy nagłówek GPT znajduje się w LBA 1; bezpośrednio za nim znajduje się tablica wpisów partycji, a zapasowa tablica i nagłówek są umieszczone na końcu dysku. GPT używa 64-bitowych pól LBA, natomiast wpisy partycji MBR — 32-bitowych pól LBA.
- **Ograniczenia liczby partycji**: Typowa tablica wpisów o rozmiarze 16 KiB mieści **128 wpisów po 128 bajtów**, ale liczba wpisów jest zapisywana w nagłówku, a nie ustalona przez GPT. Maksymalny adresowalny rozmiar zależy również od rozmiaru sektora logicznego (około **9,4 ZB** przy sektorach 512-bajtowych).<sup>[[4]](#references)</sup>
- **Nazwy partycji**: Umożliwia nadawanie partycjom nazw o długości do 36 znaków Unicode.

**Odporność danych i odzyskiwanie**:

- **Nadmiarowość**: W przeciwieństwie do MBR GPT nie ogranicza danych o partycjach i rozruchu do jednego miejsca. Powiela te dane na dysku, zwiększając integralność danych i odporność na awarie.
- **Kontrola cykliczna CRC (CRC)**: Nagłówek i tablica wpisów partycji mają osobne sumy CRC32. CRC wykrywa niespójności; nie monitoruje dysku w sposób ciągły ani samodzielnie go nie naprawia. Jeśli podstawowa kopia jest nieprawidłowa, przed rozpoczęciem odzyskiwania sprawdź zapasową kopię w ostatnim LBA, pracując na kopii roboczej.<sup>[[4]](#references)</sup>

**Ochronny MBR (LBA 0)**:

- GPT zapewnia wsteczną zgodność za pomocą ochronnego MBR. Funkcja ta znajduje się w obszarze przeznaczonym dla starszego formatu MBR, ale została zaprojektowana tak, by zapobiegać przypadkowemu nadpisaniu dysków GPT przez starsze narzędzia oparte na MBR, a tym samym chronić integralność danych na dyskach sformatowanych w GPT.

![Układ dysku GPT z ochronnym MBR, podstawową tablicą partycji i zapasową tablicą na końcu dysku](<../../../images/image (1062).png>)

Kbolino / Scorpiuss · [Wikimedia Commons](https://commons.wikimedia.org/wiki/File:GUID_Partition_Table_Scheme.svg) · [CC BY-SA 2.5](https://creativecommons.org/licenses/by-sa/2.5/) · PNG, 240 × 330.

**Hybrydowy MBR (LBA 0 + GPT)**

[Z Wikipedii](https://en.wikipedia.org/wiki/GUID_Partition_Table).<sup>[[1]](#references)</sup>

W systemach operacyjnych obsługujących **rozruch oparty na GPT za pośrednictwem** usług BIOS, a nie EFI, pierwszy sektor może nadal służyć do przechowywania pierwszego etapu kodu **programu rozruchowego** , ale **zmodyfikowanego** tak, by rozpoznawał **partycje** **GPT**. Program rozruchowy w MBR nie może zakładać, że rozmiar sektora wynosi 512 bajtów.

**Nagłówek tablicy partycji (LBA 1)**

[Z Wikipedii](https://en.wikipedia.org/wiki/GUID_Partition_Table).<sup>[[1]](#references)</sup>

Nagłówek tablicy partycji określa użyteczne bloki na dysku. Określa również liczbę i rozmiar wpisów partycji, które składają się na tablicę partycji (przesunięcia 80 i 84 w tablicy).

| Przesunięcie    | Długość   | Zawartość                                                                                                                                                                     |
| --------- | -------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 0 (0x00)  | 8 bajtów  | Sygnatura ("EFI PART", 45h 46h 49h 20h 50h 41h 52h 54h lub 0x5452415020494645ULL[ ](https://en.wikipedia.org/wiki/GUID_Partition_Table#cite_note-8)na maszynach little-endian) |
| 8 (0x08)  | 4 bajty  | Wersja 1.0 (00h 00h 01h 00h) dla UEFI 2.8                                                                                                                                  |
| 12 (0x0C) | 4 bajty  | Rozmiar nagłówka w porządku little-endian (w bajtach, zwykle 5Ch 00h 00h 00h lub 92 bajty)                                                                                                 |
| 16 (0x10) | 4 bajty  | [CRC32](https://en.wikipedia.org/wiki/CRC32) nagłówka (od przesunięcia +0 do rozmiaru nagłówka) w porządku little-endian; podczas obliczania to pole jest wyzerowane                             |
| 20 (0x14) | 4 bajty  | Zarezerwowane; musi mieć wartość zero                                                                                                                                                       |
| 24 (0x18) | 8 bajtów  | Bieżący LBA (położenie tej kopii nagłówka)                                                                                                                                   |
| 32 (0x20) | 8 bajtów  | LBA zapasowego nagłówka (lokalizacja kopii drugiego nagłówka)                                                                                                                               |
| 40 (0x28) | 8 bajtów  | Pierwszy użyteczny LBA dla partycji (ostatni LBA podstawowej tablicy partycji + 1)                                                                                                       |
| 48 (0x30) | 8 bajtów  | Ostatni użyteczny LBA (pierwszy LBA zapasowej tablicy partycji − 1)                                                                                                                    |
| 56 (0x38) | 16 bajtów | GUID dysku w mieszanej kolejności bajtów                                                                                                                                                    |
| 72 (0x48) | 8 bajtów  | Początkowy LBA tablicy wpisów partycji (w kopii podstawowej zawsze 2)                                                                                                     |
| 80 (0x50) | 4 bajty  | Liczba wpisów partycji w tablicy                                                                                                                                         |
| 84 (0x54) | 4 bajty  | Rozmiar pojedynczego wpisu partycji (zwykle 80h lub 128)                                                                                                                        |
| 88 (0x58) | 4 bajty  | CRC32 tablicy wpisów partycji w kolejności little-endian                                                                                                                            |
| 92 (0x5C) | \*       | Zarezerwowane; pozostała część bloku musi być wypełniona zerami (420 bajtów przy rozmiarze sektora wynoszącym 512 bajtów; przy większych sektorach może być ich więcej)                                      |

**Wpisy partycji (LBA 2–33)**

| Format wpisu partycji GUID |          |                                                                                                               |
| --------------------------- | -------- | ------------------------------------------------------------------------------------------------------------- |
| Przesunięcie                      | Długość   | Zawartość                                                                                                      |
| 0 (0x00)                    | 16 bajtów | [GUID typu partycji](https://en.wikipedia.org/wiki/GUID_Partition_Table#Partition_type_GUIDs) (mieszana kolejność bajtów) |
| 16 (0x10)                   | 16 bajtów | Unikatowy GUID partycji (mieszana kolejność bajtów)                                                                          |
| 32 (0x20)                   | 8 bajtów  | Pierwszy LBA ([little endian](https://en.wikipedia.org/wiki/Little_endian))                                      |
| 40 (0x28)                   | 8 bajtów  | Ostatni LBA (włącznie, zwykle nieparzysty)                                                                             |
| 48 (0x30)                   | 8 bajtów  | Flagi atrybutów (np. bit 60 oznacza tryb tylko do odczytu)                                                               |
| 56 (0x38)                   | 72 bajty | Nazwa partycji (36 jednostek kodowych [UTF-16](https://en.wikipedia.org/wiki/UTF-16)LE)                               |

**Typy partycji**

![MBR (główny rekord rozruchowy) - GPT (tablica partycji GUID): 56 (0x38) | 72 bajty | Nazwa partycji (36 jednostek kodowych UTF-16LE)](<../../../images/image (83).png>)

Więcej typów partycji: [https://en.wikipedia.org/wiki/GUID_Partition_Table](https://en.wikipedia.org/wiki/GUID_Partition_Table).<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="inspecting"></span>Inspekcja

Po zamontowaniu obrazu kryminalistycznego za pomocą [**ArsenalImageMounter**](https://arsenalrecon.com/downloads/) możesz sprawdzić pierwszy sektor przy użyciu narzędzia systemu Windows [**Active Disk Editor**](https://www.disk-editor.org/index.html). Na poniższym obrazie wykryto i zinterpretowano **MBR** w **sektorze 0** :

![GPT (tablica partycji GUID) - Inspekcja: Po zamontowaniu obrazu kryminalistycznego za pomocą ArsenalImageMounter możesz sprawdzić pierwszy sektor przy użyciu narzędzia systemu Windows Active Disk Editor. Na...](<../../../images/image (354).png>)

W przypadku GPT poszukaj sygnatury _EFI PART_ w nagłówku głównym pod adresem **LBA 1**; LBA 0 nadal zawiera ochronny MBR.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="finding-data-outside-listed-partitions"></span>Wyszukiwanie danych poza wymienionymi partycjami

Usunięty wpis partycji lub celowo pozostawiony niewykorzystany obszar może sprawić, że system plików znajdzie się poza bieżącą mapą partycji. Na **zweryfikowanej, surowej kopii roboczej** wyświetl nieprzydzielone zakresy, a następnie sprawdź, czy kandydacki początkowy LBA zawiera system plików. Narzędzia `mmls` i `fsstat` używają **przesunięć sektorów**; podaj im rzeczywisty logiczny rozmiar sektora. Nie pomyl sektorów metadanych GPT z ukrytym woluminem.<sup>[[5]](#references)[[6]](#references)</sup>

```bash
mmls -b 512 -A disk.img                # Unallocated ranges: Start and Length
fsstat -b 512 -o 2048 disk.img       # Replace 2048 with a candidate Start LBA
```

Jeśli `fsstat` nie może zidentyfikować systemu plików na początku luki, użyj TestDisk: **Analyse → Quick Search**, a w razie potrzeby następnie **Deeper Search** . Naciśnij `P` przy kandydacie, aby przejrzeć pliki; nie wybieraj **Write** na nośniku stanowiącym materiał dowodowy. W przypadku obrazów GPT polecenie `sgdisk --verify disk.img` sprawdza sumy kontrolne CRC i zgodność nagłówka głównego z zapasowym, ale zapasowy nagłówek może być nieaktualny po ponownym partycjonowaniu, dlatego przed odzyskiwaniem potwierdź granice kandydackich partycji na podstawie struktur systemu plików.<sup>[[9]](#references)[[10]](#references)[[4]](#references)</sup>

## <span class="translation-source-anchor" id="file-systems"></span>Systemy plików

### <span class="translation-source-anchor" id="windows-file-systems-list"></span>Lista systemów plików Windows

- **FAT12/16**: MSDOS, WIN95/98/NT/200
- **FAT32**: 95/2000/XP/2003/VISTA/7/8/10
- **ExFAT**: 2008/2012/2016/VISTA/7/8/10
- **NTFS**: XP/2003/2008/2012/VISTA/7/8/10
- **ReFS**: 2012/2016

### FAT

System plików **FAT (File Allocation Table, tablica alokacji plików)** zaprojektowano wokół jego kluczowego elementu — tablicy alokacji plików, umieszczonej na początku woluminu. Wolumin zwykle zawiera **dwie kopie FAT**, choć BPB dopuszcza jedną. W systemach FAT12/16 katalog główny znajduje się w stałym obszarze; w FAT32 jest przechowywany w obszarze danych, w klastrze wskazanym przez `BPB_RootClus`.<sup>[[7]](#references)</sup>

Jednostką alokacji jest **klaster**: `BPB_BytsPerSec × BPB_SecPerClus`, a niekoniecznie 512 bajtów. Typ FAT określa liczba klastrów danych, a nie ciąg wersji w sektorze rozruchowym. Granice liczby klastrów są następujące:<sup>[[7]](#references)</sup>

- **FAT12**: mniej niż 4085 klastrów danych.
- **FAT16**: od 4085 do 65 524 klastrów danych.
- **FAT32**: co najmniej 65 525 klastrów danych; do numeru klastra używa się tylko 28 bitów każdego 32-bitowego wpisu FAT.

32-bitowe pole rozmiaru pliku ogranicza rozmiar zwykłego pliku do **2³²−1 bajtów** (nieco poniżej 4 GiB).<sup>[[7]](#references)</sup>

Do kluczowych elementów katalogu głównego, szczególnie w FAT12 i FAT16, należą:

- **Nazwa pliku/folderu** (do 8 znaków)
- **Atrybuty**
- **Daty utworzenia, modyfikacji i ostatniego dostępu**
- **Adres tablicy FAT** (wskazujący klaster początkowy pliku)
- **Rozmiar pliku**

### EXT

**Ext2** to najczęściej używany system plików na partycjach **bez dziennika** (**partycjach, na których niewiele się zmienia**), takich jak partycja rozruchowa. **Ext3/4** obsługują **dziennikowanie** i są zwykle używane na **pozostałych partycjach**.

## <span class="translation-source-anchor" id="metadata"></span>**Metadane**

Niektóre pliki zawierają metadane. Są to informacje o zawartości pliku, które mogą czasem zainteresować analityka. Zależnie od typu pliku mogą one obejmować takie informacje jak:

- Tytuł
- Używana wersja pakietu MS Office
- Autor
- Daty utworzenia i ostatniej modyfikacji
- Model aparatu
- Współrzędne GPS
- Informacje o obrazie

Do uzyskiwania metadanych pliku można użyć narzędzi takich jak [**exiftool**](https://exiftool.org) i [**Metadiver**](https://www.easymetadata.com/metadiver-2/).

## <span class="translation-source-anchor" id="deleted-files-recovery"></span>**Odzyskiwanie usuniętych plików**

### <span class="translation-source-anchor" id="logged-deleted-files"></span>Zarejestrowane usunięte pliki

Jak widzieliśmy wcześniej, istnieje kilka miejsc, w których plik nadal jest zapisany po jego „usunięciu”. Dzieje się tak, ponieważ zwykle usunięcie pliku z systemu plików jedynie oznacza go jako usunięty, ale nie narusza samych danych. Następnie można przejrzeć rejestry plików (takie jak MFT) i znaleźć usunięte pliki.<sup>[[2]](#references)</sup>

Ponadto system operacyjny zwykle zapisuje wiele informacji o zmianach w systemie plików i kopiach zapasowych, więc można spróbować wykorzystać je do odzyskania pliku lub jak największej ilości informacji.


{{#ref}}
file-data-carving-recovery-tools.md
{{#endref}}

### <span class="translation-source-anchor" id="file-carving"></span>**Odzyskiwanie plików metodą carvingu**

**Carving plików** to technika, której celem jest **znajdowanie plików w surowych danych**. Istnieją 3 główne metody działania takich narzędzi: **na podstawie nagłówków i stopek typów plików**, na podstawie **struktur** typów plików oraz na podstawie samej **zawartości** .

Prosty carving oparty na nagłówku i stopce zakłada, że bloki sąsiadują ze sobą, więc w przypadku podziału pliku może zwrócić tylko jego fragment. Nie jest to bezwzględne ograniczenie: PhotoRec oferuje wymagającą intensywnej pracy procesora opcję **Paranoid → bruteforce** dla niektórych pofragmentowanych plików JPEG, a ponowne składanie fragmentów z uwzględnieniem formatu może odzyskać inne obsługiwane typy plików. Aktualny przebieg pracy z ponownym składaniem fragmentów opisano w artykule [narzędzia do carvingu i odzyskiwania plików](file-data-carving-recovery-tools.md#scalpel3-fragmented-carving).<sup>[[8]](#references)</sup>

Do carvingu plików można użyć różnych narzędzi, wskazując typy plików, których chcesz szukać


{{#ref}}
file-data-carving-recovery-tools.md
{{#endref}}

### <span class="translation-source-anchor" id="data-stream-carving"></span>Carving **s**trumieni danych

Carving strumieni danych jest podobny do carvings plików, ale **zamiast szukać całych plików, wyszukuje interesujące fragmenty** informacji.\
Na przykład zamiast szukać całego pliku zawierającego zarejestrowane adresy URL, technika ta wyszukuje adresy URL.


{{#ref}}
file-data-carving-recovery-tools.md
{{#endref}}

### <span class="translation-source-anchor" id="secure-deletion"></span>Bezpieczne usuwanie

Oczywiście istnieją sposoby na **„bezpieczne” usuwanie plików i części dotyczących ich dzienników**. Na przykład można **nadpisać zawartość** pliku kilkakrotnie bezużytecznymi danymi, a następnie **usunąć** **dzienniki** dotyczące pliku z **$MFT** i **$LOGFILE** , oraz **usunąć kopie w tle woluminu**.<sup>[[3]](#references)</sup>\
Możesz zauważyć, że nawet po wykonaniu tych czynności **istnienie pliku może być nadal odnotowane w innych miejscach** — to prawda, a odnalezienie ich należy do zadań specjalisty ds. informatyki śledczej.



## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Tablica partycji GUID — Wikipedia](https://en.wikipedia.org/wiki/GUID_Partition_Table)
- [2] [Jak skanować wpisy katalogowe NTFS $I30 w poszukiwaniu dowodów usuniętych plików](https://www.osforensics.com/faqs-and-tutorials/how-to-scan-ntfs-i30-entries-deleted-files.html)
- [3] [Usługa kopiowania woluminów w tle (VSS)](https://docs.microsoft.com/en-us/windows-server/storage/file-server/volume-shadow-copy-service)
- [4] [Specyfikacja UEFI: układ dysku GPT](https://uefi.org/specs/UEFI/2.9_A/05_GUID_Partition_Table_Format.html)
- [5] [Podręcznik mmls pakietu The Sleuth Kit](https://sleuthkit.org/sleuthkit/man/mmls.html)
- [6] [Podręcznik fsstat pakietu The Sleuth Kit](https://www.sleuthkit.org/sleuthkit/man/fsstat.html)
- [7] [Specyfikacja FAT firmy Microsoft](https://academy.cba.mit.edu/classes/networking_communications/SD/FAT.pdf)
- [8] [Opcje odzyskiwania PhotoRec](https://www.cgsecurity.org/testdisk_doc/photorec.html)
- [9] [Odzyskiwanie usuniętych partycji za pomocą TestDisk](https://www.cgsecurity.org/testdisk_doc/partition_recovery.html)
- [10] [Podręcznik sgdisk](https://manpages.debian.org/trixie/gdisk/sgdisk.8.en.html)
- [11] [Podręcznik mount(8)](https://man7.org/linux/man-pages/man8/mount.8.html)
{{#include ../../../banners/hacktricks-training.md}}
