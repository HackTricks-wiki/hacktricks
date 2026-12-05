# <span class="translation-source-anchor" id="macos-universal-binaries--mach-o-format"></span>Pliki uniwersalne macOS i format Mach-O

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Podstawowe informacje

macOS używa formatu plików wykonywalnych **Mach-O** . Plik **uniwersalny**, czyli fat, zawiera w jednym pliku wiele wycinków Mach-O przeznaczonych dla różnych architektur. Nagłówki Apple udostępnione na otwartej licencji, `fat.h` i `loader.h`, definiują struktury i stałe opisane na tej stronie. <sup>[[5]](#references)</sup>

Obraz Mach-O składa się z:

- Nagłówka
- Poleceń ładowania
- Danych

![https://alexdremov.me/content/images/2022/10/6XLCD.gif](<../../../images/image (470).png>)

## <span class="translation-source-anchor" id="fat-header"></span>Nagłówka fat

Wyszukaj plik za pomocą: `mdfind fat.h | grep -i mach-o | grep -E "fat.h$"`

<pre class="language-c"><code class="lang-c"><strong>#define FAT_MAGIC	0xcafebabe
</strong><strong>#define FAT_CIGAM	0xbebafeca	/* NXSwapLong(FAT_MAGIC) */
</strong>
struct fat_header {
<strong>	uint32_t	magic;		/* FAT_MAGIC or FAT_MAGIC_64 */
</strong><strong>	uint32_t	nfat_arch;	/* number of structs that follow */
</strong>};

struct fat_arch {
	cpu_type_t	cputype;	/* cpu specifier (int) */
	cpu_subtype_t	cpusubtype;	/* machine specifier (int) */
	uint32_t	offset;		/* file offset to this object file */
	uint32_t	size;		/* size of this object file */
	uint32_t	align;		/* alignment as a power of 2 */
};
</code></pre>

Nagłówek zawiera bajty **magic** , po których następuje **liczba** **architektur** , które plik **zawiera** (`nfat_arch`), a każda architektura będzie miała strukturę `fat_arch`.

Sprawdź to za pomocą:

<pre class="language-shell-session"><code class="lang-shell-session">% file /bin/ls
/bin/ls: Mach-O universal binary with 2 architectures: [x86_64:Mach-O 64-bit executable x86_64] [arm64e:Mach-O 64-bit executable arm64e]
/bin/ls (for architecture x86_64):	Mach-O 64-bit executable x86_64
/bin/ls (for architecture arm64e):	Mach-O 64-bit executable arm64e

% otool -f -v /bin/ls
Fat headers
fat_magic FAT_MAGIC
<strong>nfat_arch 2
</strong><strong>architecture x86_64
</strong>    cputype CPU_TYPE_X86_64
    cpusubtype CPU_SUBTYPE_X86_64_ALL
    capabilities 0x0
<strong>    offset 16384
</strong><strong>    size 72896
</strong>    align 2^14 (16384)
<strong>architecture arm64e
</strong>    cputype CPU_TYPE_ARM64
    cpusubtype CPU_SUBTYPE_ARM64E
    capabilities PTR_AUTH_VERSION USERSPACE 0
<strong>    offset 98304
</strong><strong>    size 88816
</strong>    align 2^14 (16384)
</code></pre>

lub za pomocą narzędzia [Mach-O View](https://sourceforge.net/projects/machoview/):

<figure><img src="../../../images/image (1094).png" alt=""><figcaption></figcaption></figure>

Jak zapewne się domyślasz, uniwersalny plik binarny skompilowany dla 2 architektur zwykle **ma dwukrotnie większy rozmiar** niż plik skompilowany tylko dla 1 architektury.

> [!TIP]
> Podczas analizowania złośliwego oprogramowania lub podejrzanych aplikacji nie poprzestawaj na architekturze uznanej przez `file` za „najlepszą”. Plik uniwersalny może ukrywać różne importy, polecenia ładowania lub metadane kompilatora w poszczególnych wycinkach, dlatego najpierw wyodrębnij **wszystkie** wycinki, a następnie przeanalizuj każdy z osobna:

```bash
BIN=/path/to/bin
lipo -archs "$BIN"
for A in $(lipo -archs "$BIN"); do
  lipo -thin "$A" "$BIN" -output "/tmp/$(basename "$BIN").$A"
  otool -hv "/tmp/$(basename "$BIN").$A"
  otool -l "/tmp/$(basename "$BIN").$A" | egrep 'LC_BUILD_VERSION|LC_LOAD_DYLIB|LC_RPATH|LC_DYLD_CHAINED_FIXUPS|LC_CODE_SIGNATURE'
done
```

Najnowsze pakiety SDK macOS udostępniają również funkcje `macho_for_each_slice()` i `macho_best_slice()` w `<mach-o/utils.h>`. Na komputerach Apple Silicon przed macOS 15 funkcja `macho_best_slice()` mogła nieprawidłowo zwracać `EBADARCH` dla możliwego do uruchomienia pliku binarnego `arm64` innej firmy; działanie API poprawiono w macOS 15. Użyj `macho_for_each_slice()` lub `lipo -archs`, aby zinwentaryzować każdy wycinek, zamiast uznawać nieudaną próbę znalezienia najlepszego wycinka za dowód, że żaden wycinek nie może zostać uruchomiony.<sup>[[1]](#references)[[7]](#references)</sup>

### <span class="translation-source-anchor" id="compare-code-signatures-across-slices"></span>Porównywanie podpisów kodu między wycinkami

Każda architektura w pliku uniwersalnym ma własne CodeDirectory i CDHash. Podczas audytu podpisanego pliku wykonywalnego lub uprzywilejowanego pomocnika sprawdź **podpis każdego wycinka**. Różne wartości CDHash są normalne; porównuj tożsamość podpisującego, flagi CodeDirectory i uprawnienia zamiast tego.<sup>[[8]](#references)</sup>

W przypadku zasad dopasowujących CDHash jeden skrót identyfikuje tylko jedną ścieżkę wykonania specyficzną dla danej architektury. Apple zaleca wyodrębnienie wycinków i użycie `codesign --arch` do sprawdzenia każdego z nich.<sup>[[9]](#references)</sup>

```bash
BIN=/path/to/executable
for A in $(lipo -archs "$BIN"); do
  printf "\n== %s ==\n" "$A"
  codesign -dvvv --arch "$A" "$BIN" 2>&1
  codesign -d --entitlements - --arch "$A" "$BIN"
done
```

Informacje o strukturze podpisu i szczegółach weryfikacji znajdziesz w artykule [Podpisywanie kodu w macOS](../macos-security-protections/macos-code-signing.md).

## <span class="translation-source-anchor" id="mach-o-header"></span>**Nagłówek Mach-O**

Nagłówek zawiera podstawowe informacje o pliku, takie jak bajty magiczne identyfikujące go jako plik Mach-O oraz informacje o docelowej architekturze. Znajdziesz go w: `mdfind loader.h | grep -i mach-o | grep -E "loader.h$"`

```c
#define	MH_MAGIC	0xfeedface	/* the mach magic number */
#define MH_CIGAM	0xcefaedfe	/* NXSwapInt(MH_MAGIC) */
struct mach_header {
	uint32_t	magic;		/* mach magic number identifier */
	cpu_type_t	cputype;	/* cpu specifier (e.g. I386) */
	cpu_subtype_t	cpusubtype;	/* machine specifier */
	uint32_t	filetype;	/* type of file (usage and alignment for the file) */
	uint32_t	ncmds;		/* number of load commands */
	uint32_t	sizeofcmds;	/* the size of all the load commands */
	uint32_t	flags;		/* flags */
};

#define MH_MAGIC_64 0xfeedfacf /* the 64-bit mach magic number */
#define MH_CIGAM_64 0xcffaedfe /* NXSwapInt(MH_MAGIC_64) */
struct mach_header_64 {
	uint32_t	magic;		/* mach magic number identifier */
	int32_t		cputype;	/* cpu specifier */
	int32_t		cpusubtype;	/* machine specifier */
	uint32_t	filetype;	/* type of file */
	uint32_t	ncmds;		/* number of load commands */
	uint32_t	sizeofcmds;	/* the size of all the load commands */
	uint32_t	flags;		/* flags */
	uint32_t	reserved;	/* reserved */
};
```

### <span class="translation-source-anchor" id="mach-o-file-types"></span>Typy plików Mach-O

Istnieją różne typy plików; ich definicje można znaleźć w [**kodzie źródłowym, na przykład tutaj**](https://opensource.apple.com/source/xnu/xnu-2050.18.24/EXTERNAL_HEADERS/mach-o/loader.h). Najważniejsze z nich to:

- `MH_OBJECT`: Relokowalny plik obiektowy (pośredni wynik kompilacji, który nie jest jeszcze plikiem wykonywalnym).
- `MH_EXECUTE`: Pliki wykonywalne.
- `MH_FVMLIB`: Plik biblioteki o stałym adresie wirtualnym.
- `MH_CORE`: Zrzuty pamięci.
- `MH_PRELOAD`: Wstępnie załadowany plik wykonywalny (nie jest już obsługiwany w XNU).
- `MH_DYLIB`: Biblioteki dynamiczne.
- `MH_DYLINKER`: Konsolidator dynamiczny.
- `MH_BUNDLE`: „Pliki wtyczek”. Generowane przy użyciu opcji -bundle w gcc i jawnie ładowane przez `NSBundle` lub `dlopen`.
- `MH_DSYM`: Towarzyszący plik `.dSYM` (plik zawierający symbole używane do debugowania).
- `MH_KEXT_BUNDLE`: Rozszerzenia jądra.

```bash
# Checking the mac header of a binary
otool -arch arm64e -hv /bin/ls
Mach header
      magic  cputype cpusubtype  caps    filetype ncmds sizeofcmds      flags
MH_MAGIC_64    ARM64          E USR00     EXECUTE    19       1728   NOUNDEFS DYLDLINK TWOLEVEL PIE
```

Lub za pomocą [Mach-O View](https://sourceforge.net/projects/machoview/):

<figure><img src="../../../images/image (1133).png" alt=""><figcaption></figcaption></figure>

## <span class="translation-source-anchor" id="mach-o-flags"></span>**Flagi Mach-O**

Kod źródłowy definiuje również kilka flag przydatnych przy ładowaniu bibliotek:

- `MH_NOUNDEFS`: Brak niezdefiniowanych odwołań (pełna konsolidacja).
- `MH_DYLDLINK`: Konsolidacja przez dyld.
- `MH_PREBOUND`: Odwołania dynamiczne są wstępnie powiązane.
- `MH_SPLIT_SEGS`: Plik dzieli segmenty tylko do odczytu i do odczytu oraz zapisu.
- `MH_WEAK_DEFINES`: Plik binarny zawiera słabo zdefiniowane symbole.
- `MH_BINDS_TO_WEAK`: Plik binarny używa słabych symboli.
- `MH_ALLOW_STACK_EXECUTION`: Stos może być wykonywalny.
- `MH_NO_REEXPORTED_DYLIBS`: Biblioteka nie zawiera poleceń LC_REEXPORT.
- `MH_PIE`: Niezależny pozycyjnie plik wykonywalny.
- `MH_HAS_TLV_DESCRIPTORS`: Zawiera sekcję ze zmiennymi lokalnymi dla wątków.
- `MH_NO_HEAP_EXECUTION`: Brak wykonywania na stronach sterty/danych
- `MH_HAS_OBJC`: Plik binarny zawiera sekcje Objective-C
- `MH_SIM_SUPPORT`: Obsługa symulatora
- `MH_DYLIB_IN_CACHE`: Używane w bibliotekach dylib/frameworkach znajdujących się we współdzielonej pamięci podręcznej bibliotek.

## <span class="translation-source-anchor" id="mach-o-load-commands"></span>**Polecenia ładowania Mach-O**

Tutaj określony jest **układ pliku w pamięci** , w tym **położenie tablicy symboli**, kontekst głównego wątku w chwili rozpoczęcia wykonywania oraz wymagane **biblioteki współdzielone**. Programowi ładującemu dynamicznie **(dyld)** przekazywane są instrukcje dotyczące ładowania pliku binarnego do pamięci.

Wykorzystywana jest tu struktura **load_command** , zdefiniowana w wymienionym pliku **`loader.h`**:

```objectivec
struct load_command {
        uint32_t cmd;           /* type of load command */
        uint32_t cmdsize;       /* total size of command in bytes */
};
```

Istnieje około **50 różnych typów poleceń ładowania** , które system obsługuje na różne sposoby. Najczęściej spotykane to: `LC_SEGMENT_64`, `LC_LOAD_DYLINKER`, `LC_MAIN`, `LC_LOAD_DYLIB` i `LC_CODE_SIGNATURE`.

### **LC_SEGMENT/LC_SEGMENT_64**

> [!TIP]
> Zasadniczo ten typ polecenia ładowania określa **sposób ładowania \_\_TEXT** (kodu wykonywalnego) **oraz \_\_DATA** (danych procesu) **segmentów** zgodnie z **przesunięciami wskazanymi w sekcji Data** podczas wykonywania pliku binarnego.

Polecenia te **definiują segmenty** , które są **mapowane** do **wirtualnej przestrzeni adresowej** procesu podczas jego wykonywania.

Istnieją **różne typy** segmentów, takie jak segment **\_\_TEXT** , zawierający kod wykonywalny programu, oraz segment **\_\_DATA** , zawierający dane używane przez proces. Te **segmenty znajdują się w sekcji danych** pliku Mach-O.

**Każdy segment** można dodatkowo **podzielić** na wiele **sekcji**. **Struktura polecenia ładowania** zawiera **informacje** o **tych sekcjach** w obrębie odpowiedniego segmentu.

W nagłówku jako pierwszy znajduje się **nagłówek segmentu**:

<pre class="language-c"><code class="lang-c">struct segment_command_64 { /* for 64-bit architectures */
	uint32_t	cmd;		/* LC_SEGMENT_64 */
	uint32_t	cmdsize;	/* includes sizeof section_64 structs */
	char		segname[16];	/* segment name */
	uint64_t	vmaddr;		/* memory address of this segment */
	uint64_t	vmsize;		/* memory size of this segment */
	uint64_t	fileoff;	/* file offset of this segment */
	uint64_t	filesize;	/* amount to map from the file */
	int32_t		maxprot;	/* maximum VM protection */
	int32_t		initprot;	/* initial VM protection */
<strong>	uint32_t	nsects;		/* number of sections in segment */
</strong>	uint32_t	flags;		/* flags */
};
</code></pre>

Przykład nagłówka segmentu:

<figure><img src="../../../images/image (1126).png" alt=""><figcaption></figcaption></figure>

Ten nagłówek określa **liczbę sekcji, których nagłówki znajdują się za nim** :

```c
struct section_64 { /* for 64-bit architectures */
	char		sectname[16];	/* name of this section */
	char		segname[16];	/* segment this section goes in */
	uint64_t	addr;		/* memory address of this section */
	uint64_t	size;		/* size in bytes of this section */
	uint32_t	offset;		/* file offset of this section */
	uint32_t	align;		/* section alignment (power of 2) */
	uint32_t	reloff;		/* file offset of relocation entries */
	uint32_t	nreloc;		/* number of relocation entries */
	uint32_t	flags;		/* flags (section type and attributes)*/
	uint32_t	reserved1;	/* reserved (for offset or index) */
	uint32_t	reserved2;	/* reserved (for count or sizeof) */
	uint32_t	reserved3;	/* reserved */
};
```

Przykład **nagłówka sekcji**:

<figure><img src="../../../images/image (1108).png" alt=""><figcaption></figcaption></figure>

Jeśli **dodasz** **przesunięcie sekcji** (0x37DC) do **przesunięcia** , od którego **zaczyna się architektura**, w tym przypadku `0x18000` --> `0x37DC + 0x18000 = 0x1B7DC`

<figure><img src="../../../images/image (701).png" alt=""><figcaption></figcaption></figure>

Informacje o **nagłówkach** można również uzyskać z **wiersza poleceń** za pomocą:

```bash
otool -lv /bin/ls
```

Typowe segmenty ładowane przez to polecenie:

- **`__PAGEZERO`:** Instruuje jądro, aby **mapowało** **adres zerowy** , tak aby nie można było go **odczytywać, zapisywać ani wykonywać z niego kodu**. Zmienne maxprot i minprot w strukturze są ustawione na zero, aby wskazać, że na tej stronie **nie ma praw do odczytu, zapisu ani wykonywania**.
  - Ta alokacja jest ważna, aby **ograniczyć podatności wynikające z dereferencji wskaźnika NULL**. Dzieje się tak, ponieważ XNU wymusza istnienie chronionej strony zerowej, dzięki czemu pierwsza strona pamięci (i tylko ona) jest niedostępna (z wyjątkiem i386). Plik binarny może spełnić to wymaganie, tworząc mały \_\_PAGEZERO (za pomocą `-pagezero_size`), który obejmuje pierwsze 4k, i udostępniając pozostałą część pamięci 32-bitowej zarówno w trybie użytkownika, jak i jądra.
- **`__TEXT`**: Zawiera **wykonywalny** **kod** z uprawnieniami do **odczytu** i **wykonywania** (bez możliwości zapisu). Typowe sekcje tego segmentu:
  - `__text`: skompilowany kod binarny
  - `__const`: dane stałe (tylko do odczytu)
  - `__[c/u/os_log]string`: stałe tekstowe C, Unicode lub dzienników os
  - `__stubs` i `__stubs_helper`: używane podczas procesu ładowania bibliotek dynamicznych
  - `__unwind_info`: dane odwijania stosu.
  - Należy pamiętać, że cała ta zawartość jest podpisana, ale oznaczona jako wykonywalna (co daje więcej możliwości wykorzystania sekcji, które niekoniecznie wymagają tego uprawnienia, takich jak sekcje przeznaczone na ciągi znaków).
- **`__DATA`**: Zawiera dane, które można **odczytywać** i **modyfikować** (bez możliwości wykonywania).
  - `__got:` globalna tablica offsetów
  - `__nl_symbol_ptr`: wskaźnik do symbolu bez opóźnionego wiązania (wiązanie podczas ładowania)
  - `__la_symbol_ptr`: wskaźnik do symbolu z opóźnionym wiązaniem (wiązanie przy użyciu)
  - `__const`: dane, które powinny być tylko do odczytu (ale w rzeczywistości nie są)
  - `__cfstring`: ciągi znaków CoreFoundation
  - `__data`: zmienne globalne (którym przypisano wartość początkową)
  - `__bss`: zmienne statyczne (którym nie przypisano wartości początkowej)
  - `__objc_*` (\_\_objc_classlist, \_\_objc_protolist itd.): informacje używane przez środowisko wykonawcze Objective-C
- **`__DATA_CONST`**: \_\_DATA.\_\_const nie musi być stała (ma uprawnienia do zapisu), podobnie jak inne wskaźniki i GOT. Ta sekcja sprawia, że `__const`, niektóre inicjalizatory i tablica GOT (po rozwiązaniu) stają się **tylko do odczytu** za pomocą `mprotect`.
- **`__AUTH` / `__AUTH_CONST`**: często spotykane w nowszych plikach binarnych dla układów Apple Silicon. Te segmenty zawierają wskaźniki, które muszą zostać uwierzytelnione podczas ładowania lub użycia (na przykład `__auth_got`). Jeśli mechanizm ponownego wiązania, hak lub sztuczka polegająca na poprawianiu importów sprawdza tylko starsze sekcje `__got` / `__la_symbol_ptr`, może przeoczyć rzeczywiste miejsca wywołań w nowoczesnych plikach binarnych `arm64e`. Więcej informacji o tych sekcjach znajdziesz na [tej stronie](../macos-apps-inspecting-debugging-and-fuzzing/objects-in-memory.md).
- **`__LINKEDIT`**: Zawiera informacje dla linkera (dyld), takie jak wpisy w tablicach symboli, ciągów znaków i relokacji. To ogólny kontener na zawartość, która nie znajduje się w `__TEXT` ani `__DATA`, a jej zawartość jest opisana w innych poleceniach ładowania.
  - Informacje dyld: rebazowanie, kody operacji wiązania leniwego/nieleniwego/słabego oraz informacje o eksportach
  - Początki funkcji: tabela adresów początkowych funkcji
  - Dane w kodzie: wyspy danych w \_\_text
  - Tablica symboli: symbole w pliku binarnym
  - Tablica symboli pośrednich: symbole wskaźników/stubów
  - Tablica ciągów znaków
  - Podpis kodu
- **`__OBJC`**: Zawiera informacje używane przez środowisko uruchomieniowe Objective-C. Informacje te mogą jednak znajdować się także w segmencie \_\_DATA, w różnych sekcjach \_\_objc\_\*.
- **`__RESTRICT`**: Segment bez zawartości, zawierający jedną sekcję o nazwie **`__restrict`** (również pustą), która sprawia, że podczas uruchamiania pliku binarnego ignorowane są zmienne środowiskowe DYLD.

Jak można było zobaczyć w kodzie, **segmenty obsługują również flagi** (choć nie są one zbyt często używane):

- `SG_HIGHVM`: Tylko dla rdzenia (nieużywane)
- `SG_FVMLIB`: Nieużywane
- `SG_NORELOC`: Segment nie zawiera relokacji
- `SG_PROTECTED_VERSION_1`: Szyfrowanie. Używane na przykład przez Findera do szyfrowania segmentu tekstowego `__TEXT`.

### **`LC_UNIXTHREAD/LC_MAIN`**

**`LC_MAIN`** zawiera punkt wejścia w atrybucie **entryoff.** Podczas ładowania **dyld** po prostu **dodaje** tę wartość do (znajdującej się w pamięci) **bazy pliku binarnego**, a następnie **przeskakuje** do tej instrukcji, aby rozpocząć wykonywanie kodu pliku binarnego.

**`LC_UNIXTHREAD`** zawiera wartości, jakie rejestry muszą mieć podczas uruchamiania głównego wątku. To rozwiązanie zostało już wycofane, ale **`dyld`** nadal z niego korzysta. Wartości rejestrów ustawione w ten sposób można zobaczyć za pomocą:

```bash
otool -l /usr/lib/dyld
[...]
Load command 13
        cmd LC_UNIXTHREAD
    cmdsize 288
     flavor ARM_THREAD_STATE64
      count ARM_THREAD_STATE64_COUNT
	    x0  0x0000000000000000 x1  0x0000000000000000 x2  0x0000000000000000
	    x3  0x0000000000000000 x4  0x0000000000000000 x5  0x0000000000000000
	    x6  0x0000000000000000 x7  0x0000000000000000 x8  0x0000000000000000
	    x9  0x0000000000000000 x10 0x0000000000000000 x11 0x0000000000000000
	    x12 0x0000000000000000 x13 0x0000000000000000 x14 0x0000000000000000
	    x15 0x0000000000000000 x16 0x0000000000000000 x17 0x0000000000000000
	    x18 0x0000000000000000 x19 0x0000000000000000 x20 0x0000000000000000
	    x21 0x0000000000000000 x22 0x0000000000000000 x23 0x0000000000000000
	    x24 0x0000000000000000 x25 0x0000000000000000 x26 0x0000000000000000
	    x27 0x0000000000000000 x28 0x0000000000000000  fp 0x0000000000000000
	     lr 0x0000000000000000 sp  0x0000000000000000  pc 0x0000000000004b70
	   cpsr 0x00000000

[...]
```

### **`LC_CODE_SIGNATURE`**

{{#ref}}
../../../generic-methodologies-and-resources/basic-forensic-methodology/specific-software-file-type-tricks/mach-o-entitlements-and-ipsw-indexing.md
{{#endref}}


Zawiera informacje o **podpisie kodu pliku Mach-O**. Zawiera jedynie **przesunięcie** , które **wskazuje** na **blok danych podpisu**. Zazwyczaj znajduje się na samym końcu pliku.\
Więcej informacji o tej sekcji znajdziesz w [**tym wpisie na blogu**](https://davedelong.com/blog/2018/01/10/reading-your-own-entitlements/) i [**tym giscie**](https://gist.github.com/carlospolop/ef26f8eb9fafd4bc22e69e1a32b81da4).<sup>[[3]](#references)</sup><sup>[[4]](#references)</sup>

### **`LC_ENCRYPTION_INFO[_64]`**

Obsługa szyfrowania plików binarnych. Jeśli jednak atakującemu uda się przejąć kontrolę nad procesem, będzie mógł zrzucić pamięć w postaci niezaszyfrowanej.

### **`LC_LOAD_DYLINKER`**

Zawiera **ścieżkę do pliku wykonywalnego konsolidatora dynamicznego** , który mapuje biblioteki współdzielone w przestrzeni adresowej procesu. **Wartość jest zawsze ustawiona na `/usr/lib/dyld`**. Należy pamiętać, że w systemie macOS mapowanie dylibów odbywa się w **trybie użytkownika**, a nie w trybie jądra.

### **`LC_IDENT`**

Przestarzałe, ale gdy skonfigurowane do tworzenia zrzutów podczas paniki, powoduje utworzenie zrzutu pamięci Mach-O, a wersja jądra jest ustawiana w poleceniu `LC_IDENT`.

### **`LC_UUID`**

Losowy identyfikator UUID. Sam w sobie nie jest do niczego przydatny, ale XNU buforuje go wraz z pozostałymi informacjami o procesie. Może być używany w raportach o awariach.

### **`LC_BUILD_VERSION`**

Nowoczesne pliki binarne zwykle zawierają to polecenie, aby zadeklarować **platformę docelową**, **minimalną wersję systemu operacyjnego**, **wersję SDK** oraz opcjonalnie **wersje narzędzi** użytych do zbudowania tego wycinka. Z perspektywy analizy ofensywnej/inżynierii wstecznej jest to bardzo przydatne do ustalenia, jak zbudowano próbkę, i szybkiego wykrywania nietypowych plików uniwersalnych, w których jeden wycinek został skompilowany przy użyciu innego SDK lub z innym celem wdrożeniowym. Starsze pliki binarne mogą zamiast tego nadal używać `LC_VERSION_MIN_*`.

```bash
vtool -show-build /bin/ls
otool -l /bin/ls | grep -A 8 LC_BUILD_VERSION
```

### **`LC_DYLD_ENVIRONMENT`**

Umożliwia przekazanie zmiennych środowiskowych do dyld przed uruchomieniem procesu. Może to być bardzo niebezpieczne, ponieważ umożliwia wykonanie dowolnego kodu w procesie. Dlatego to polecenie ładowania jest używane tylko w kompilacji dyld z `#define SUPPORT_LC_DYLD_ENVIRONMENT` i dodatkowo ogranicza przetwarzanie do zmiennych o postaci `DYLD_..._PATH`, określających ścieżki ładowania.

### <span class="translation-source-anchor" id="lc_dyld_exports_trie-and-lc_dyld_chained_fixups"></span>**`LC_DYLD_EXPORTS_TRIE` i `LC_DYLD_CHAINED_FIXUPS`**

Nowsze łańcuchy narzędzi często przechowują metadane eksportu/powiązań/relokacji w tych poleceniach zamiast polegać wyłącznie na starszych kodach operacji `LC_DYLD_INFO[_ONLY]`. Oba wpisy typu `linkedit_data_command` wskazują na dane w **`__LINKEDIT`**:

- **`LC_DYLD_EXPORTS_TRIE`**: Kompaktowe drzewo trie zawierające symbole eksportowane przez obraz.
- **`LC_DYLD_CHAINED_FIXUPS`**: Łańcuchy poprawek dla poszczególnych segmentów, których dyld używa do stosowania relokacji i wiązań. Na komputerach Apple Silicon można tu również znaleźć wiele nowoczesnych poprawek uwierzytelnionych wskaźników.

Te metadane są bardzo przydatne przy odtwarzaniu importów/eksportów, ustalaniu, dlaczego zależność załadowana przez `@rpath` została rozwiązana w dany sposób, lub wyjaśnianiu, dlaczego próba podpięcia haka/ponownego wiązania nie powiodła się na nowoczesnym celu `arm64e`. `dyld_info` można też stosować do **ścieżek dylibów dostępnych wyłącznie w pamięci podręcznej** , które nie istnieją na dysku jako samodzielne pliki. Jest to bardzo przydatne we współczesnym systemie macOS, gdzie wiele bibliotek systemowych znajduje się wyłącznie we współdzielonej pamięci podręcznej.<sup>[[2]](#references)</sup>

```bash
dyld_info -arch arm64e -exports -fixup_chains -fixup_chain_details /bin/ls
```

### **`LC_FILESET_ENTRY`**

To nowoczesne polecenie ładowania ma znaczenie głównie podczas analizowania **kolekcji jądra / zestawów plików w stylu kernelcache**. Zewnętrzny Mach-O nie reprezentuje pojedynczego, samodzielnego obrazu, lecz pełni funkcję kontenera, a każdy element `LC_FILESET_ENTRY` wskazuje na osadzony plik Mach-O z własnym, przypominającym ścieżkę **identyfikatorem wpisu**, adresem VM i przesunięciem w pliku. Jeśli analizujesz wstecznie nowoczesne komponenty jądra macOS/iOS, to polecenie często łączy kontener najwyższego poziomu z właściwym obrazem, który chcesz wyodrębnić lub zdemontować.

```bash
otool -l /System/Library/KernelCollections/BootKernelExtensions.kc | grep -A 6 LC_FILESET_ENTRY
```

Informacje o praktycznych metodach wyodrębniania znajdziesz na [tej drugiej stronie o rozszerzeniach jądra macOS i kernelcache](../mac-os-architecture/macos-kernel-extensions.md).

### **`LC_LOAD_DYLIB`**

To polecenie ładowania opisuje zależność od **dynamicznej** **biblioteki** , która **nakazuje** **programowi ładującemu** (dyld) **załadowanie i połączenie tej biblioteki**. Dla **każdej biblioteki** wymaganej przez plik binarny Mach-O istnieje polecenie ładowania `LC_LOAD_DYLIB`.

- To polecenie ładowania jest strukturą typu **`dylib_command`** (zawierającą strukturę dylib opisującą właściwą zależność od biblioteki dynamicznej):

```objectivec
struct dylib_command {
        uint32_t        cmd;            /* LC_LOAD_{,WEAK_}DYLIB */
        uint32_t        cmdsize;        /* includes pathname string */
        struct dylib    dylib;          /* the library identification */
};

struct dylib {
    union lc_str  name;                 /* library's path name */
    uint32_t timestamp;                 /* library's build time stamp */
    uint32_t current_version;           /* library's current version number */
    uint32_t compatibility_version;     /* library's compatibility vers number*/
};
```

![LC DYLD ENVIRONMENT - LC LOAD DYLIB: uint32 t wersji zgodności; / numer wersji zgodności biblioteki /](<../../../images/image (486).png>)

Te informacje można też uzyskać z wiersza poleceń za pomocą:

```bash
otool -L /bin/ls
/bin/ls:
	/usr/lib/libutil.dylib (compatibility version 1.0.0, current version 1.0.0)
	/usr/lib/libncurses.5.4.dylib (compatibility version 5.4.0, current version 5.4.0)
	/usr/lib/libSystem.B.dylib (compatibility version 1.0.0, current version 1319.0.0)
```

Niektóre biblioteki potencjalnie związane ze złośliwym oprogramowaniem:

- **DiskArbitration**: monitorowanie dysków USB
- **AVFoundation:** przechwytywanie dźwięku i obrazu
- **CoreWLAN**: skanowanie sieci Wi-Fi.

> [!TIP]
> Plik binarny Mach-O może zawierać jeden lub **więcej** **konstruktorów**, które zostaną **wykonane** **przed** adresem określonym w **LC_MAIN**.\
> Przesunięcia dowolnych konstruktorów są przechowywane w sekcji **\_\_mod_init_func** segmentu **\_\_DATA_CONST** .

## <span class="translation-source-anchor" id="mach-o-data"></span>**Dane Mach-O**

W centrum pliku znajduje się obszar danych, składający się z kilku segmentów zdefiniowanych w obszarze poleceń ładowania. **W każdym segmencie może znajdować się wiele sekcji danych**, a każda sekcja **zawiera kod lub dane** właściwe dla danego typu.

> [!TIP]
> Dane to w zasadzie część zawierająca wszystkie **informacje** ładowane przez polecenia ładowania **LC_SEGMENTS_64**

![https://www.oreilly.com/api/v2/epubs/9781785883378/files/graphics/B05055_02_38.jpg](<../../../images/image (507) (3).png>)

Obejmuje to:

- **Tablica funkcji:** zawiera informacje o funkcjach programu.
- **Tablica symboli**: zawiera informacje o funkcjach zewnętrznych używanych przez plik binarny.
- Może również zawierać nazwy funkcji wewnętrznych, zmiennych i nie tylko.

Możesz to sprawdzić za pomocą narzędzia [**Mach-O View**](https://sourceforge.net/projects/machoview/):

<figure><img src="../../../images/image (1120).png" alt=""><figcaption></figcaption></figure>

Lub z wiersza poleceń:

```bash
size -m /bin/ls
```

### <span class="translation-source-anchor" id="appended-data-and-reverse-parsed-overlays"></span>Dane dołączone i nakładki analizowane wstecz

Program ładujący może przechowywać konfigurację w dołączonych danych zamiast w nazwanej sekcji Mach-O. Parser działający wstecz opiera się następnie na znaczniku końcowym, odczytuje rozmiar zapisany bezpośrednio przed nim i używa tej wartości do zlokalizowania oraz odszyfrowania poprzedzającego bloku danych. W jednym zaobserwowanym uniwersalnym programie ładującym użyto tego układu dla adresu URL programu pobierającego zaszyfrowanego metodą XOR:<sup>[[6]](#references)</sup>

```text
[XOR-encrypted URL][8-byte ciphertext length][SONOMAC1]
```

Podczas analizy nieznanego pliku binarnego sprawdź bajty wokół rozpoznawalnych znaczników końcowych i prześledź wszystkie obliczenia rozmiaru wykonywane wstecz, zanim założysz, że ciągi znaków lub konfiguracja muszą należeć do sekcji poleceń ładowania. Znacznik i klucz XOR są specyficzne dla próbki; techniką, którą można wielokrotnie wykorzystać, jest samookreślający się znacznik końcowy.

## <span class="translation-source-anchor" id="objective-c-common-sections"></span>Typowe sekcje Objective-C

W segmencie `__TEXT` (r-x):

- `__objc_classname`: Nazwy klas (ciągi znaków)
- `__objc_methname`: Nazwy metod (ciągi znaków)
- `__objc_methtype`: Typy metod (ciągi znaków)

W segmencie `__DATA` (rw-):

- `__objc_classlist`: Wskaźniki do wszystkich klas Objective-C
- `__objc_nlclslist`: Wskaźniki do klas Objective-C nieinicjowanych leniwie
- `__objc_catlist`: Wskaźnik do kategorii
- `__objc_nlcatlist`: Wskaźnik do kategorii nieinicjowanych leniwie
- `__objc_protolist`: Lista protokołów
- `__objc_const`: Dane stałe
- `__objc_imageinfo`, `__objc_selrefs`, `objc__protorefs`...

Zobacz też: [Odbicie przy ładowaniu Mach-O](../macos-proces-abuse/reflective-mach-o-loading.md#activating-objective-c-metadata).

## Swift

- `_swift_typeref`, `_swift3_capture`, `_swift3_assocty`, `_swift3_types, _swift3_proto`, `_swift3_fieldmd`, `_swift3_builtin`, `_swift3_reflstr`



## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Wycinanie fragmentów Mach-O nie jest tak proste, jak mogłoby się wydawać](https://objective-see.org/blog/blog_0x80.html)
- [2] [Strona podręcznika dyld_info(1)](https://keith.github.io/xcode-man-pages/dyld_info.1.html)
- [3] [Odczytywanie własnych uprawnień](https://davedelong.com/blog/2018/01/10/reading-your-own-entitlements/)
- [4] [carlospolop/machoreader.py (fragment kodu)](https://gist.github.com/carlospolop/ef26f8eb9fafd4bc22e69e1a32b81da4)
- [5] [Otwarte źródła Apple — Mach-O `fat.h` i `loader.h`](https://github.com/apple-oss-distributions/xnu/tree/main/EXTERNAL_HEADERS/mach-o)
- [6] [Kaspersky Securelist — Nowa wersja złodzieja danych MacSync na macOS atakuje entuzjastów kryptowalut i deweloperów](https://securelist.com/macsync-new-version/121383/)
- [7] [Sztuka złośliwego oprogramowania na Maca, tom 2 — analiza plików binarnych](https://taomm.org/vol2/pdfs/CH%202%20Parsing%20Binaries.pdf)
- [8] [Apple Developer — TN3126: Wewnątrz podpisywania kodu: skróty](https://developer.apple.com/documentation/technotes/tn3126-inside-code-signing-hashes.md)
- [9] [Apple Developer — Zezwalanie na aplikacje i pliki binarne oraz ich blokowanie](https://developer.apple.com/documentation/devicemanagement/allowing-and-denying-apps-and-binaries.md)
{{#include ../../../banners/hacktricks-training.md}}
