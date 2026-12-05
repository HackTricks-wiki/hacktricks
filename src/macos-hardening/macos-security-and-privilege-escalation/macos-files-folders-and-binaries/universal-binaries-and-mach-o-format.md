# <span class="translation-source-anchor" id="macos-universal-binaries--mach-o-format"></span>Univerzalne binarne datoteke za macOS i Mach-O format

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Osnovne informacije

macOS koristi izvršni format **Mach-O** . **Univerzalna**, odnosno „fat“ binarna datoteka sadrži više Mach-O isečaka specifičnih za pojedine arhitekture u jednoj datoteci. Appleova zaglavlja otvorenog koda `fat.h` i `loader.h` definišu strukture i konstante opisane na ovoj stranici. <sup>[[5]](#references)</sup>

Mach-O slika sastoji se od:

- Zaglavlja
- Komandi za učitavanje
- Podataka

![https://alexdremov.me/content/images/2022/10/6XLCD.gif](<../../../images/image (470).png>)

## <span class="translation-source-anchor" id="fat-header"></span>Fat zaglavlja

Potražite datoteku pomoću: `mdfind fat.h | grep -i mach-o | grep -E "fat.h$"`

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

Zaglavlje sadrži **magične** bajtove, iza kojih slede **broj** **arhitektura** koje datoteka **sadrži** (`nfat_arch`), a svaka arhitektura ima strukturu `fat_arch`.

Proverite pomoću:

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

ili pomoću alata [Mach-O View](https://sourceforge.net/projects/machoview/):

<figure><img src="../../../images/image (1094).png" alt=""><figcaption></figcaption></figure>

Kao što verovatno pretpostavljate, univerzalna binarna datoteka kompajlirana za 2 arhitekture obično ima **dvostruko veću veličinu** od one kompajlirane za samo 1 arhitekturu.

> [!TIP]
> Prilikom trijaže zlonamernog softvera ili sumnjivih aplikacija, nemojte stati nakon što `file` prijavi „najbolju“ arhitekturu. Univerzalna binarna datoteka može da sakrije različite uvoze, komande za učitavanje ili metapodatke kompajlera u svakom isečku, zato prvo nabrojte **sve** isečke, a zatim ih pregledajte zasebno:

```bash
BIN=/path/to/bin
lipo -archs "$BIN"
for A in $(lipo -archs "$BIN"); do
  lipo -thin "$A" "$BIN" -output "/tmp/$(basename "$BIN").$A"
  otool -hv "/tmp/$(basename "$BIN").$A"
  otool -l "/tmp/$(basename "$BIN").$A" | egrep 'LC_BUILD_VERSION|LC_LOAD_DYLIB|LC_RPATH|LC_DYLD_CHAINED_FIXUPS|LC_CODE_SIGNATURE'
done
```

Noviji SDK-ovi za macOS takođe izlažu `macho_for_each_slice()` i `macho_best_slice()` u `<mach-o/utils.h>`. Na Apple Silicon računarima, pre macOS-a 15, `macho_best_slice()` je mogao pogrešno da vrati `EBADARCH` za pokrenutu binarnu datoteku treće strane `arm64`; API je ispravljen u macOS-u 15. Koristite `macho_for_each_slice()` ili `lipo -archs` da biste popisali svaki isečak, umesto da neuspešno pronalaženje najboljeg isečka tretirate kao dokaz da nijedan isečak ne može da se pokrene.<sup>[[1]](#references)[[7]](#references)</sup>

### <span class="translation-source-anchor" id="compare-code-signatures-across-slices"></span>Uporedite potpise koda u svim isečcima

Svaka arhitektura u univerzalnoj binarnoj datoteci ima svoj CodeDirectory i CDHash. Kada proveravate potpisanu izvršnu datoteku ili pomoćni program sa privilegijama, pregledajte **potpis svakog isečka**. Različit CDHash je uobičajen; umesto toga uporedite identitet potpisnika, zastavice CodeDirectory-ja i ovlašćenja.<sup>[[8]](#references)</sup>

Za pravila koja se podudaraju sa CDHash-om, jedan heš identifikuje samo jednu putanju izvršavanja specifičnu za arhitekturu. Apple preporučuje nabrajanje isečaka i korišćenje komande `codesign --arch` za pregled svakog od njih.<sup>[[9]](#references)</sup>

```bash
BIN=/path/to/executable
for A in $(lipo -archs "$BIN"); do
  printf "\n== %s ==\n" "$A"
  codesign -dvvv --arch "$A" "$BIN" 2>&1
  codesign -d --entitlements - --arch "$A" "$BIN"
done
```

Detalje o strukturi potpisa i proveri valjanosti potražite u tekstu [Potpisivanje koda u macOS-u](../macos-security-protections/macos-code-signing.md).

## <span class="translation-source-anchor" id="mach-o-header"></span>**Mach-O zaglavlje**

Zaglavlje sadrži osnovne informacije o datoteci, kao što su magični bajtovi koji je identifikuju kao Mach-O datoteku i informacije o ciljnoj arhitekturi. Pronađite ga pomoću: `mdfind loader.h | grep -i mach-o | grep -E "loader.h$"`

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

### <span class="translation-source-anchor" id="mach-o-file-types"></span>Tipovi Mach-O datoteka

Postoje različite vrste datoteka, čije definicije možete pronaći u [**izvornom kodu, na primer ovde**](https://opensource.apple.com/source/xnu/xnu-2050.18.24/EXTERNAL_HEADERS/mach-o/loader.h). Najvažnije su:

- `MH_OBJECT`: Relokabilna objektna datoteka (međurezultat kompajliranja, još uvek nije izvršna datoteka).
- `MH_EXECUTE`: Izvršne datoteke.
- `MH_FVMLIB`: Datoteka biblioteke sa fiksnom virtuelnom memorijom.
- `MH_CORE`: Izvorni ispisi memorije.
- `MH_PRELOAD`: Unapred učitana izvršna datoteka (više nije podržana u XNU-u).
- `MH_DYLIB`: Dinamičke biblioteke.
- `MH_DYLINKER`: Dinamički povezivač.
- `MH_BUNDLE`: „Datoteke dodataka“. Generišu se pomoću opcije -bundle u gcc-u i eksplicitno ih učitavaju `NSBundle` ili `dlopen`.
- `MH_DSYM`: Prateća datoteka `.dSYM` (datoteka sa simbolima za otklanjanje grešaka).
- `MH_KEXT_BUNDLE`: Proširenja kernela.

```bash
# Checking the mac header of a binary
otool -arch arm64e -hv /bin/ls
Mach header
      magic  cputype cpusubtype  caps    filetype ncmds sizeofcmds      flags
MH_MAGIC_64    ARM64          E USR00     EXECUTE    19       1728   NOUNDEFS DYLDLINK TWOLEVEL PIE
```

Ili pomoću alata [Mach-O View](https://sourceforge.net/projects/machoview/):

<figure><img src="../../../images/image (1133).png" alt=""><figcaption></figcaption></figure>

## <span class="translation-source-anchor" id="mach-o-flags"></span>**Mach-O zastavice**

Izvorni kod takođe definiše nekoliko zastavica korisnih za učitavanje biblioteka:

- `MH_NOUNDEFS`: Nema nedefinisanih referenci (potpuno povezano).
- `MH_DYLDLINK`: Povezivanje pomoću dyld-a.
- `MH_PREBOUND`: Dinamičke reference su unapred povezane.
- `MH_SPLIT_SEGS`: Datoteka razdvaja segmente samo za čitanje i za čitanje i pisanje.
- `MH_WEAK_DEFINES`: Binarna datoteka sadrži slabe definicije simbola.
- `MH_BINDS_TO_WEAK`: Binarna datoteka koristi slabe simbole.
- `MH_ALLOW_STACK_EXECUTION`: Učiniti stek izvršnim.
- `MH_NO_REEXPORTED_DYLIBS`: Biblioteka nema komande LC_REEXPORT.
- `MH_PIE`: Pozicijski nezavisna izvršna datoteka.
- `MH_HAS_TLV_DESCRIPTORS`: Postoji odeljak sa lokalnim promenljivama niti.
- `MH_NO_HEAP_EXECUTION`: Nema izvršavanja na heap/data stranicama
- `MH_HAS_OBJC`: Binarna datoteka sadrži odeljke Objective-C
- `MH_SIM_SUPPORT`: Podrška za simulator
- `MH_DYLIB_IN_CACHE`: Koristi se za dylib/framework biblioteke u kešu deljenih biblioteka.

## <span class="translation-source-anchor" id="mach-o-load-commands"></span>**Mach-O komande za učitavanje**

Ovde je navedeno **raspoređivanje datoteke u memoriji** , uključujući **lokaciju tabele simbola**, kontekst glavne niti na početku izvršavanja i potrebne **deljene biblioteke**. Dinamičkom učitavaču **(dyld)** daju se uputstva o procesu učitavanja binarne datoteke u memoriju.

Koristi se struktura **load_command** , definisana u pomenutom zaglavlju **`loader.h`**:

```objectivec
struct load_command {
        uint32_t cmd;           /* type of load command */
        uint32_t cmdsize;       /* total size of command in bytes */
};
```

Postoji oko **50 različitih tipova komandi za učitavanje** koje sistem različito obrađuje. Najčešće su: `LC_SEGMENT_64`, `LC_LOAD_DYLINKER`, `LC_MAIN`, `LC_LOAD_DYLIB` i `LC_CODE_SIGNATURE`.

### **LC_SEGMENT/LC_SEGMENT_64**

> [!TIP]
> U osnovi, ova vrsta komande za učitavanje definiše **kako da se učitaju \_\_TEXT** (izvršni kod) **i \_\_DATA** (podaci za proces) **segmenti** u skladu sa **pomacima navedenim u odeljku Data** prilikom izvršavanja binarne datoteke.

Ove komande **definišu segmente** koji se **mapiraju** u **prostor virtuelne memorije** procesa prilikom njegovog izvršavanja.

Postoje **različiti tipovi** segmenata, kao što je segment **\_\_TEXT** , koji sadrži izvršni kod programa, i segment **\_\_DATA** , koji sadrži podatke koje proces koristi. Ovi **segmenti se nalaze u odeljku podataka** Mach-O datoteke.

**Svaki segment** se može dalje **podeliti** na više **odeljaka**. Struktura **komande za učitavanje** sadrži **informacije** o **tim odeljcima** unutar odgovarajućeg segmenta.

U zaglavlju se prvo nalazi **zaglavlje segmenta**:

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

Primer zaglavlja segmenta:

<figure><img src="../../../images/image (1126).png" alt=""><figcaption></figcaption></figure>

Ovo zaglavlje definiše **broj odeljaka čija se zaglavlja pojavljuju iza njega** :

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

Primer **zaglavlja odeljka**:

<figure><img src="../../../images/image (1108).png" alt=""><figcaption></figcaption></figure>

Ako **dodate** **pomak odeljka** (0x37DC) i **pomak** na kojem **počinje arhitektura**, u ovom slučaju `0x18000` --> `0x37DC + 0x18000 = 0x1B7DC`

<figure><img src="../../../images/image (701).png" alt=""><figcaption></figcaption></figure>

Takođe je moguće dobiti **informacije o zaglavljima** iz **komandne linije** pomoću:

```bash
otool -lv /bin/ls
```

Uobičajeni segmenti koje učitava ova komanda:

- **`__PAGEZERO`:** Upućuje kernel da **mapira** **adresu nula** , tako da se ona **ne može čitati, menjati niti izvršavati**. Променљиве maxprot и minprot у структури постављене су на нулу како би означиле да на овој страници **нема права за читање, писање и извршавање**.
  - Ова алокација је важна за **ублажавање рањивости услед дереференцирања NULL показивача**. То је зато што XNU намеће строгу нулту страницу, чиме осигурава да прва страница меморије (и само она) буде недоступна (осим на i386). Бинарни фајл би могао да испуни овај захтев тако што би направио мали \_\_PAGEZERO (користећи `-pagezero_size`) који покрива прва 4k, а остатак 32-битне меморије учинио доступним и у корисничком и у кернел режиму.
- **`__TEXT`**: Садржи **извршни** **код** са дозволама за **читање** и **извршавање** дозволе (без дозволе за писање). Уобичајени одељци овог сегмента:
  - `__text`: Компилирани бинарни код
  - `__const`: Константни подаци (само за читање)
  - `__[c/u/os_log]string`: Константне ниске за C, Unicode или os логове
  - `__stubs` и `__stubs_helper`: Користе се током процеса учитавања динамичких библиотека
  - `__unwind_info`: Подаци за одмотавање стека.
  - Имајте на уму да је сав овај садржај потписан, али и означен као извршив (што отвара додатне могућности за експлоатацију одељака којима ова привилегија није нужно потребна, попут одељака намењених нискама).
- **`__DATA`**: Садржи податке који су **читљиви** и **уписиви** (нису извршни).
  - `__got:` Табела глобалних помераја
  - `__nl_symbol_ptr`: Показивач на симбол који није лењо повезан (повезује се при учитавању)
  - `__la_symbol_ptr`: Показивач на симбол који се лењо повезује (повезује се при употреби)
  - `__const`: Требало би да садржи податке само за читање (у стварности није тако)
  - `__cfstring`: CoreFoundation ниске
  - `__data`: Глобалне променљиве (које су иницијализоване)
  - `__bss`: Статичке променљиве (које нису иницијализоване)
  - `__objc_*` (\_\_objc_classlist, \_\_objc_protolist итд.): Информације које користи Objective-C окружење за извршавање
- **`__DATA_CONST`**: \_\_DATA.\_\_const није гарантовано константан (дозволе за писање), а исто важи и за друге показиваче и GOT. Овај одељак помоћу `mprotect` поставља `__const`, неке иницијализаторе и GOT табелу (након разрешавања) на **режим само за читање** .
- **`__AUTH` / `__AUTH_CONST`**: Чести су у новијим бинарним фајловима за Apple Silicon. Ови сегменти садрже показиваче који морају бити аутентификовани приликом учитавања или коришћења (на пример `__auth_got`). Ако неки трик за поновно повезивање, уметање кукице или закрпљивање увоза проверава само застареле одељке `__got` / `__la_symbol_ptr`, може да пропусти стварна места позива у модерним бинарним датотекама `arm64e`. Више детаља о овим одељцима потражите на [овој страници](../macos-apps-inspecting-debugging-and-fuzzing/objects-in-memory.md).
- **`__LINKEDIT`**: Садржи информације за повезивач (dyld), као што су ставке у табелама симбола, ниски и релокација. То је генерички контејнер за садржаје који нису ни у `__TEXT` ни у `__DATA`, а његов садржај је описан у другим командама за учитавање.
  - Информације о dyld-у: ребејзовање, опкоди за везивање које није лењо, лењо и слабо везивање и информације о извозу
  - Почеци функција: табела почетних адреса функција
  - Подаци у коду: острвца података у \_\_тексту
  - Табела симбола: симболи у бинарној датотеци
  - Табела индиректних симбола: симболи показивача/заступника
  - Табела ниски
  - Потпис кода
- **`__OBJC`**: Садржи информације које користи извршно окружење за Objective-C. Ипак, ове информације могу се наћи и у сегменту \_\_DATA, у разним одељцима \_\_objc\_\*.
- **`__RESTRICT`**: Сегмент без садржаја са једним одељком под називом **`__restrict`** (такође празним), који обезбеђује да се при покретању бинарне датотеке занемаре променљиве окружења DYLD.

Као што се могло видети у коду, **сегменти подржавају и заставице** (мада се не користе често):

- `SG_HIGHVM`: Само за језгро (не користи се)
- `SG_FVMLIB`: Не користи се
- `SG_NORELOC`: Сегмент нема релокације
- `SG_PROTECTED_VERSION_1`: Шифровање. На пример, Finder га користи за шифровање текстуалног сегмента `__TEXT`.

### **`LC_UNIXTHREAD/LC_MAIN`**

**`LC_MAIN`** садржи улазну тачку у **атрибуту entryoff.** Приликом учитавања, **dyld** једноставно **додаје** ову вредност на (у меморији) **основу бинарне датотеке**, а затим **скаче** на ову инструкцију да би започео извршавање кода бинарне датотеке.

**`LC_UNIXTHREAD`** садржи вредности које регистри морају имати при покретању главне нити. Ово је већ застарело, али га **`dyld`** и даље користи. Вредности регистара које се овим постављају могу се видети помоћу:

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


Садржи информације о **потпису кода Macho-O датотеке**. Садржи само **померај** који **указује** на **блок потписа**. Obično se nalazi sasvim na kraju datoteke.\
Više informacija o ovom odeljku možete pronaći u [**ovoj objavi na blogu**](https://davedelong.com/blog/2018/01/10/reading-your-own-entitlements/) i [**ovom gist-u**](https://gist.github.com/carlospolop/ef26f8eb9fafd4bc22e69e1a32b81da4).<sup>[[3]](#references)</sup><sup>[[4]](#references)</sup>

### **`LC_ENCRYPTION_INFO[_64]`**

Podržava šifrovanje binarnih datoteka. Međutim, naravno, ako napadač uspe da kompromituje proces, moći će da preuzme sadržaj memorije u nešifrovanom obliku.

### **`LC_LOAD_DYLINKER`**

Sadrži **putanju do izvršne datoteke dinamičkog povezivača** koja mapira deljene biblioteke u adresni prostor procesa. **Vrednost je uvek postavljena na `/usr/lib/dyld`**. Važno je napomenuti da se u macOS-u mapiranje dylib biblioteka obavlja u **korisničkom režimu**, a ne u režimu jezgra.

### **`LC_IDENT`**

Zastarelo, ali kada je podešeno generisanje ispisa pri panici, kreira se Mach-O ispis jezgra, a verzija jezgra se postavlja u komandi `LC_IDENT`.

### **`LC_UUID`**

Nasumični UUID. Sam po sebi nije naročito koristan, ali ga XNU kešira zajedno sa ostalim informacijama o procesu. Može se koristiti u izveštajima o rušenju.

### **`LC_BUILD_VERSION`**

Savremene binarne datoteke obično sadrže ovu komandu za deklarisanje **ciljne platforme**, **minimalne verzije operativnog sistema**, **verzije SDK-a** i, opciono, **verzija alata** korišćenih za izgradnju tog segmenta. Iz perspektive ofanzivnog rada i reverznog inženjerstva, ovo je veoma korisno za utvrđivanje načina na koji je uzorak izgrađen i za brzo uočavanje neobičnih univerzalnih binarnih datoteka čiji je jedan segment kompajliran drugim SDK-om ili sa drugim ciljem za primenu. Starije binarne datoteke mogu umesto toga koristiti `LC_VERSION_MIN_*`.

```bash
vtool -show-build /bin/ls
otool -l /bin/ls | grep -A 8 LC_BUILD_VERSION
```

### **`LC_DYLD_ENVIRONMENT`**

Omogućava navođenje promenljivih okruženja za dyld pre izvršavanja procesa. Ovo može biti veoma opasno jer može omogućiti izvršavanje proizvoljnog koda unutar procesa, pa se ova komanda za učitavanje koristi samo u verziji dyld-a izgrađenoj sa `#define SUPPORT_LC_DYLD_ENVIRONMENT` i dodatno ograničava obradu samo na promenljive oblika `DYLD_..._PATH` koje navode putanje za učitavanje.

### <span class="translation-source-anchor" id="lc_dyld_exports_trie-and-lc_dyld_chained_fixups"></span>**`LC_DYLD_EXPORTS_TRIE` i `LC_DYLD_CHAINED_FIXUPS`**

Noviji lanci alata često čuvaju metapodatke o izvozu, povezivanju i relokaciji u ovim komandama, umesto da se oslanjaju samo na starije opkodove `LC_DYLD_INFO[_ONLY]`. Obe su stavke tipa `linkedit_data_command` koje upućuju na **`__LINKEDIT`**:

- **`LC_DYLD_EXPORTS_TRIE`**: Kompaktno trie-stablo sa simbolima koje slika izvozi.
- **`LC_DYLD_CHAINED_FIXUPS`**: Lanci ispravki po segmentima koje dyld koristi za primenu relokacija i povezivanja. Na Apple Silicon-u ovde ćete naići i na mnoge savremene ispravke autentifikovanih pokazivača.

Ovi metapodaci su veoma korisni pri rekonstrukciji uvoza i izvoza, razumevanju zašto je zavisnost učitana preko `@rpath` razrešena na određeni način ili utvrđivanju zašto pokušaj postavljanja kuke ili ponovnog povezivanja nije uspeo na savremenom cilju `arm64e`. `dyld_info` se može koristiti i sa **putanjama do dylib biblioteka dostupnih samo u kešu** , koje ne postoje kao zasebne datoteke na disku. To je veoma korisno u savremenom macOS-u, gde mnoge sistemske biblioteke postoje samo u deljenom kešu.<sup>[[2]](#references)</sup>

```bash
dyld_info -arch arm64e -exports -fixup_chains -fixup_chain_details /bin/ls
```

### **`LC_FILESET_ENTRY`**

Ova savremena komanda za učitavanje uglavnom je relevantna pri analizi **kolekcija jezgra i skupova datoteka tipa kernelcache**. Umesto da predstavlja jednu samostalnu sliku, spoljašnji Mach-O služi kao kontejner, a svaki `LC_FILESET_ENTRY` upućuje na ugrađeni Mach-O sa sopstvenim **identifikatorom unosa** nalik putanji, VM adresom i ofsetom u datoteci. Ako analizirate savremene komponente jezgra macOS-a/iOS-a obrnutim inženjerstvom, ova komanda je često veza između kontejnera najvišeg nivoa i stvarne slike koju želite da izdvojite ili disasemblirate.

```bash
otool -l /System/Library/KernelCollections/BootKernelExtensions.kc | grep -A 6 LC_FILESET_ENTRY
```

Za praktične postupke izdvajanja pogledajte [ovu drugu stranicu o ekstenzijama jezgra za macOS i kernelcache-u](../mac-os-architecture/macos-kernel-extensions.md).

### **`LC_LOAD_DYLIB`**

Ova komanda za učitavanje opisuje **dinamičku** **biblioteku** kao zavisnost i **nalaže** **učitavaču** (dyld-u) da **učita i poveže tu biblioteku**. Postoji komanda za učitavanje `LC_LOAD_DYLIB` **za svaku biblioteku** koju Mach-O binarna datoteka zahteva.

- Ova komanda za učitavanje je struktura tipa **`dylib_command`** (koja sadrži strukturu dylib koja opisuje samu zavisnu dinamičku biblioteku):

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

![LC DYLD ENVIRONMENT - LC LOAD DYLIB: uint32 t верзија компатибилности; / верзија компатибилности библиотеке /](<../../../images/image (486).png>)

Ове информације можете добити и преко командне линије:

```bash
otool -L /bin/ls
/bin/ls:
	/usr/lib/libutil.dylib (compatibility version 1.0.0, current version 1.0.0)
	/usr/lib/libncurses.5.4.dylib (compatibility version 5.4.0, current version 5.4.0)
	/usr/lib/libSystem.B.dylib (compatibility version 1.0.0, current version 1319.0.0)
```

Неке библиотеке које могу бити повезане са злонамерним софтвером су:

- **DiskArbitration**: надгледање USB дискова
- **AVFoundation:** снимање звука и видеа
- **CoreWLAN**: Wi-Fi скенирања.

> [!TIP]
> Mach-O бинарна датотека може да садржи један или **више** **конструктора**, који ће бити **извршени** **пре** адресе наведене у **LC_MAIN**.\
> Помераји конструктора чувају се у одељку **\_\_mod_init_func** сегмента **\_\_DATA_CONST** .

## <span class="translation-source-anchor" id="mach-o-data"></span>**Mach-O подаци**

У сржи датотеке налази се област података, састављена од неколико сегмената дефинисаних у области команди за учитавање. **Сваки сегмент може да садржи разне одељке са подацима**, при чему сваки одељак **садржи код или податке** одређеног типа.

> [!TIP]
> Подаци у основи представљају део који садржи све **информације** које учитавају команде за учитавање **LC_SEGMENTS_64**

![https://www.oreilly.com/api/v2/epubs/9781785883378/files/graphics/B05055_02_38.jpg](<../../../images/image (507) (3).png>)

То обухвата:

- **Табела функција:** садржи информације о функцијама програма.
- **Табела симбола**: садржи информације о спољним функцијама које бинарна датотека користи.
- Може да садржи и називе интерних функција и променљивих, као и још тога.

Да бисте је проверили, можете да употребите алатку [**Mach-O View**](https://sourceforge.net/projects/machoview/):

<figure><img src="../../../images/image (1120).png" alt=""><figcaption></figcaption></figure>

Или преко командне линије:

```bash
size -m /bin/ls
```

### <span class="translation-source-anchor" id="appended-data-and-reverse-parsed-overlays"></span>Додати подаци и преклапајући слојеви декодирани уназад

Учитавач може да чува конфигурацију у додатим подацима уместо у именованом Mach-O одељку. Парсер који обрађује податке уназад затим се ослања на ознаку на крају, чита величину сачувану непосредно пре ње и користи ту вредност да пронађе и дешифрује претходни блок података. Уочено је да је један универзални учитавач користио овај распоред за URL преузимача шифрован XOR-ом:<sup>[[6]](#references)</sup>

```text
[XOR-encrypted URL][8-byte ciphertext length][SONOMAC1]
```

Када анализирате непознату бинарну датотеку, прегледајте бајтове око препознатљивих ознака на крају и пратите свако израчунавање величине уназад пре него што закључите да стрингови или конфигурација морају припадати одељку команде за учитавање. Ознака и XOR кључ специфични су за узорак; техника која се може поново користити јесте самоописујући завршни запис.

## <span class="translation-source-anchor" id="objective-c-common-sections"></span>Уобичајени одељци Objective-C-а

У сегменту `__TEXT` (r-x):

- `__objc_classname`: Имена класа (стрингови)
- `__objc_methname`: Имена метода (стрингови)
- `__objc_methtype`: Типови метода (стрингови)

У сегменту `__DATA` (rw-):

- `__objc_classlist`: Показивачи на све Objective-C класе
- `__objc_nlclslist`: Показивачи на Objective-C класе које нису лење
- `__objc_catlist`: Показивач на категорије
- `__objc_nlcatlist`: Показивач на категорије које нису лење
- `__objc_protolist`: Листа протокола
- `__objc_const`: Константни подаци
- `__objc_imageinfo`, `__objc_selrefs`, `objc__protorefs`...

Pogledajte i: [Reflektivno učitavanje Mach-O-a](../macos-proces-abuse/reflective-mach-o-loading.md#activating-objective-c-metadata).

## <span class="translation-source-anchor" id="swift"></span>Brz

- `_swift_typeref`, `_swift3_capture`, `_swift3_assocty`, `_swift3_types, _swift3_proto`, `_swift3_fieldmd`, `_swift3_builtin`, `_swift3_reflstr`



## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [Mach-O исечци нису тако једноставни као што можда мислите](https://objective-see.org/blog/blog_0x80.html)
- [2] [Страница приручника за dyld_info(1)](https://keith.github.io/xcode-man-pages/dyld_info.1.html)
- [3] [Читање сопствених права приступа](https://davedelong.com/blog/2018/01/10/reading-your-own-entitlements/)
- [4] [carlospolop/machoreader.py (исечак)](https://gist.github.com/carlospolop/ef26f8eb9fafd4bc22e69e1a32b81da4)
- [5] [Apple Open Source — Mach-O `fat.h` и `loader.h`](https://github.com/apple-oss-distributions/xnu/tree/main/EXTERNAL_HEADERS/mach-o)
- [6] [Kaspersky Securelist — Нова верзија крадљивца података MacSync за macOS циља љубитеље криптовалута и програмере](https://securelist.com/macsync-new-version/121383/)
- [7] [Умеће злонамерног софтвера за Mac, том 2 — рашчлањивање бинарних датотека](https://taomm.org/vol2/pdfs/CH%202%20Parsing%20Binaries.pdf)
- [8] [Apple Developer — TN3126: Унутар потписивања кода: хешеви](https://developer.apple.com/documentation/technotes/tn3126-inside-code-signing-hashes.md)
- [9] [Apple Developer — Дозвољавање и одбијање апликација и бинарних датотека](https://developer.apple.com/documentation/devicemanagement/allowing-and-denying-apps-and-binaries.md)
{{#include ../../../banners/hacktricks-training.md}}
