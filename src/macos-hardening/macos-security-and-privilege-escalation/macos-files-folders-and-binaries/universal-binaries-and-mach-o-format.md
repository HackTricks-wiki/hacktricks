# <span class="translation-source-anchor" id="macos-universal-binaries--mach-o-format"></span>macOS Universal-binaries en Mach-O-formaat

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Basiese inligting

macOS gebruik die **Mach-O** -uitvoerbare formaat. ’n **Universele**, of vet, binêre lêer bevat verskeie argitektuurspesifieke Mach-O-skywe in een lêer. Apple se oopbron-`fat.h`- en `loader.h`-koplêers definieer die strukture en konstantes wat op hierdie bladsy beskryf word. <sup>[[5]](#references)</sup>

’n Mach-O-beeld bestaan uit:

- Kopskrif
- Laaiopdragte
- Data

![https://alexdremov.me/content/images/2022/10/6XLCD.gif](<../../../images/image (470).png>)

## <span class="translation-source-anchor" id="fat-header"></span>Vetkopskrif

Soek vir die lêer met: `mdfind fat.h | grep -i mach-o | grep -E "fat.h$"`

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

Die kopskrif bevat die **magiese** grepe, gevolg deur die **aantal** **argitekture** wat die lêer **bevat** (`nfat_arch`), en elke argitektuur het ’n `fat_arch`-struktuur.

Kontroleer dit met:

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

of gebruik die [Mach-O View](https://sourceforge.net/projects/machoview/)-nutsding:

<figure><img src="../../../images/image (1094).png" alt=""><figcaption></figcaption></figure>

Soos jy dalk dink, is ’n universele binêre lêer wat vir 2 argitekture saamgestel is gewoonlik **dubbel so groot** as een wat vir net 1 argitektuur saamgestel is.

> [!TIP]
> Wanneer jy wanware of verdagte toepassings ondersoek, moenie ophou nadat `file` die “beste” argitektuur aangedui het nie. ’n Universele binêre lêer kan verskillende invoere, laaiopdragte of samestellermetadata in elke skyf verberg; lys dus eers **al** die skywe en ondersoek hulle dan afsonderlik:

```bash
BIN=/path/to/bin
lipo -archs "$BIN"
for A in $(lipo -archs "$BIN"); do
  lipo -thin "$A" "$BIN" -output "/tmp/$(basename "$BIN").$A"
  otool -hv "/tmp/$(basename "$BIN").$A"
  otool -l "/tmp/$(basename "$BIN").$A" | egrep 'LC_BUILD_VERSION|LC_LOAD_DYLIB|LC_RPATH|LC_DYLD_CHAINED_FIXUPS|LC_CODE_SIGNATURE'
done
```

Onlangse macOS-SDK’s stel ook `macho_for_each_slice()` en `macho_best_slice()` in `<mach-o/utils.h>` beskikbaar. Op Apple Silicon kon `macho_best_slice()` voor macOS 15 verkeerdelik `EBADARCH` teruggee vir ’n uitvoerbare derdeparty-`arm64`-binêre lêer; die API is in macOS 15 reggestel. Gebruik `macho_for_each_slice()` of `lipo -archs` om elke skyf te inventariseer, eerder as om ’n mislukte beste-skyf-opsoek as bewys te beskou dat geen skyf kan loop nie.<sup>[[1]](#references)[[7]](#references)</sup>

### <span class="translation-source-anchor" id="compare-code-signatures-across-slices"></span>Vergelyk kodesignature oor skywe heen

Elke argitektuur in ’n universele binêre lêer het sy eie CodeDirectory en CDHash. Wanneer jy ’n ondertekende uitvoerbare lêer of bevoorregte helper oudit, ondersoek die **handtekening van elke skyf**. ’n Ander CDHash is normaal; vergelyk eerder die ondertekeningsidentiteit, CodeDirectory-vlae en toestemmings.<sup>[[8]](#references)</sup>

Vir beleide wat met ’n CDHash ooreenstem, identifiseer een hash slegs een argitektuurspesifieke uitvoeringspad. Apple beveel aan dat jy skywe lys en `codesign --arch` gebruik om elkeen te ondersoek.<sup>[[9]](#references)</sup>

```bash
BIN=/path/to/executable
for A in $(lipo -archs "$BIN"); do
  printf "\n== %s ==\n" "$A"
  codesign -dvvv --arch "$A" "$BIN" 2>&1
  codesign -d --entitlements - --arch "$A" "$BIN"
done
```

Sien [macOS-kodeondertekening](../macos-security-protections/macos-code-signing.md) vir besonderhede oor die handtekeningstruktuur en validering.

## <span class="translation-source-anchor" id="mach-o-header"></span>**Mach-O-kopskrif**

Die kopskrif bevat basiese inligting oor die lêer, soos magiese grepe wat dit as ’n Mach-O-lêer identifiseer, en inligting oor die teikenargitektuur. Jy kan dit hier vind: `mdfind loader.h | grep -i mach-o | grep -E "loader.h$"`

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

### <span class="translation-source-anchor" id="mach-o-file-types"></span>Mach-O-lêertipes

Daar is verskillende lêertipes; jy kan hulle byvoorbeeld [**hier in die bronkode**](https://opensource.apple.com/source/xnu/xnu-2050.18.24/EXTERNAL_HEADERS/mach-o/loader.h) gedefinieer vind. Die belangrikstes is:

- `MH_OBJECT`: Verskuifbare objeklêer (tussentydse samestellingsprodukte, nog nie uitvoerbare lêers nie).
- `MH_EXECUTE`: Uitvoerbare lêers.
- `MH_FVMLIB`: Lêer vir ’n vaste VM-biblioteek.
- `MH_CORE`: Kodedumps
- `MH_PRELOAD`: Voorafgelaaide uitvoerbare lêer (word nie meer in XNU ondersteun nie)
- `MH_DYLIB`: Dinamiese biblioteke
- `MH_DYLINKER`: Dinamiese skakelprogram
- `MH_BUNDLE`: “Inprop-lêers”. Gegenereer met -bundle in gcc en uitdruklik deur `NSBundle` of `dlopen` gelaai.
- `MH_DSYM`: Gepaardgaande `.dSYM`-lêer (lêer met simbole vir ontfouting).
- `MH_KEXT_BUNDLE`: Kernuitbreidings.

```bash
# Checking the mac header of a binary
otool -arch arm64e -hv /bin/ls
Mach header
      magic  cputype cpusubtype  caps    filetype ncmds sizeofcmds      flags
MH_MAGIC_64    ARM64          E USR00     EXECUTE    19       1728   NOUNDEFS DYLDLINK TWOLEVEL PIE
```

Of met [Mach-O View](https://sourceforge.net/projects/machoview/):

<figure><img src="../../../images/image (1133).png" alt=""><figcaption></figcaption></figure>

## <span class="translation-source-anchor" id="mach-o-flags"></span>**Mach-O-vlae**

Die bronkode definieer ook verskeie vlae wat nuttig is vir die laai van biblioteke:

- `MH_NOUNDEFS`: Geen ongedefinieerde verwysings nie (volledig geskakel)
- `MH_DYLDLINK`: Dyld-skakeling
- `MH_PREBOUND`: Dinamiese verwysings is vooraf gebind.
- `MH_SPLIT_SEGS`: Lêer verdeel leesalleen- en lees/skryf-segmente.
- `MH_WEAK_DEFINES`: Binêre lêer het swak gedefinieerde simbole
- `MH_BINDS_TO_WEAK`: Binêre lêer gebruik swak simbole
- `MH_ALLOW_STACK_EXECUTION`: Maak die stapel uitvoerbaar
- `MH_NO_REEXPORTED_DYLIBS`: Biblioteek het nie LC_REEXPORT-opdragte nie
- `MH_PIE`: Posisie-onafhanklike uitvoerbare lêer
- `MH_HAS_TLV_DESCRIPTORS`: Daar is ’n afdeling met draadplaaslike veranderlikes
- `MH_NO_HEAP_EXECUTION`: Geen uitvoering vir heap-/databladsye
- `MH_HAS_OBJC`: Binêre lêer bevat Objective-C-afdelings
- `MH_SIM_SUPPORT`: Simulatorondersteuning
- `MH_DYLIB_IN_CACHE`: Gebruik vir dylibs/frameworks in die gedeelde biblioteekkas.

## <span class="translation-source-anchor" id="mach-o-load-commands"></span>**Mach-O-laa opdragte**

Die **lêer se uitleg in die geheue** word hier gespesifiseer, met besonderhede oor die **ligging van die simbooltabel**, die konteks van die hoofdraad wanneer uitvoering begin, en die vereiste **gedeelde biblioteke**. Instruksies oor die laaiproses van die binêre lêer in die geheue word aan die dinamiese laaier **(dyld)** verskaf.

Die gebruik die **load_command** -struktuur, wat in die genoemde **`loader.h`** gedefinieer word:

```objectivec
struct load_command {
        uint32_t cmd;           /* type of load command */
        uint32_t cmdsize;       /* total size of command in bytes */
};
```

Daar is ongeveer **50 verskillende tipes laa-opdragte** wat die stelsel verskillend hanteer. Die algemeenste is: `LC_SEGMENT_64`, `LC_LOAD_DYLINKER`, `LC_MAIN`, `LC_LOAD_DYLIB` en `LC_CODE_SIGNATURE`.

### **LC_SEGMENT/LC_SEGMENT_64**

> [!TIP]
> Basies definieer hierdie tipe laa-opdrag **hoe om die \_\_TEXT** (uitvoerbare kode) **en \_\_DATA** (data vir die proses) **segmente** te laai volgens die **verskuiwings wat in die Data-afdeling aangedui word** wanneer die binêre lêer uitgevoer word.

Hierdie opdragte **definieer segmente** wat in die **virtuele geheueruimte** van ’n proses **gekoppel** word wanneer dit uitgevoer word.

Daar is **verskillende tipes** segmente, soos die **\_\_TEXT** -segment, wat ’n program se uitvoerbare kode bevat, en die **\_\_DATA** -segment, wat data bevat wat deur die proses gebruik word. Hierdie **segmente is in die data-afdeling** van die Mach-O-lêer geleë.

**Elke segment** kan verder in verskeie **afdelings** **verdeel** word. Die **laa-opdragstruktuur** bevat **inligting** oor **hierdie afdelings** binne die onderskeie segment.

In die kopstuk vind jy eerste die **segmentkopstuk**:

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

Voorbeeld van ’n segmentkopstuk:

<figure><img src="../../../images/image (1126).png" alt=""><figcaption></figcaption></figure>

Hierdie kopstuk definieer die **aantal afdelings waarvan die kopstukke daarna verskyn** :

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

Voorbeeld van ’n **afdelingskopstuk**:

<figure><img src="../../../images/image (1108).png" alt=""><figcaption></figcaption></figure>

As jy die **afdelingverskuiwing** (0x37DC) **bytel** by die **verskuiwing** waar die **argitektuur begin**, in hierdie geval `0x18000` --> `0x37DC + 0x18000 = 0x1B7DC`

<figure><img src="../../../images/image (701).png" alt=""><figcaption></figcaption></figure>

Dit is ook moontlik om **kopstukinligting** vanaf die **opdragreël** te kry met:

```bash
otool -lv /bin/ls
```

Algemene segmente wat deur hierdie opdrag gelaai word:

- **`__PAGEZERO`:** Dit gee die kern opdrag om die **nuladres** te **koppel** , sodat dit **nie gelees, geskryf of uitgevoer kan word nie**. Die maxprot- en minprot-veranderlikes in die struktuur word op nul gestel om aan te dui dat daar **geen lees-skryf-uitvoerregte op hierdie bladsy is nie**.
  - Hierdie toekenning is belangrik om **kwesbaarhede weens NULL-wyserontwrigting te versag**. Dit is omdat XNU ’n harde nulbladsy afdwing wat verseker dat die eerste geheuebladsy (slegs die eerste) ontoeganklik is (behalwe in i386). ’n Binêre lêer kan aan hierdie vereiste voldoen deur ’n klein \_\_PAGEZERO te skep (met behulp van `-pagezero_size`) om die eerste 4k te dek, en die res van die 32-bis-geheue in beide gebruikers- en kernmodus toeganklik te maak.
- **`__TEXT`**: Bevat **uitvoerbare** **kode** met **lees-** en **uitvoer-** toestemmings (nie skryfbaar nie). Algemene afdelings van hierdie segment:
  - `__text`: Gekompileerde binêre kode
  - `__const`: Konstante data (slegs leesbaar)
  - `__[c/u/os_log]string`: Stringkonstantes vir C, Unicode of os-logboeke
  - `__stubs` en `__stubs_helper`: Betrokke tydens die laai van dinamiese biblioteke
  - `__unwind_info`: Stapelontwindingsdata.
  - Let daarop dat al hierdie inhoud onderteken is, maar ook as uitvoerbaar gemerk is (wat meer uitbuitingsmoontlikhede skep vir afdelings wat nie noodwendig hierdie voorreg nodig het nie, soos afdelings wat uitsluitlik vir stringe bedoel is).
- **`__DATA`**: Bevat data wat **leesbaar** en **skryfbaar** is (nie uitvoerbaar nie).
  - `__got:` Globale afwykingstabel
  - `__nl_symbol_ptr`: Nie-lui (gekoppel tydens laai) simboolwyser
  - `__la_symbol_ptr`: Lui (gekoppel tydens gebruik) simboolwyser
  - `__const`: Behoort leesalleen-data te wees (maar is nie regtig nie)
  - `__cfstring`: CoreFoundation-stringe
  - `__data`: Globale veranderlikes (wat geïnisialiseer is)
  - `__bss`: Statiese veranderlikes (wat nie geïnisialiseer is nie)
  - `__objc_*` (\_\_objc_classlist, \_\_objc_protolist, ens.): Inligting wat deur die Objective-C-looptyd gebruik word
- **`__DATA_CONST`**: \_\_DATA.\_\_const is nie gewaarborg om konstant te wees nie (skryftoestemmings); dieselfde geld vir ander wysers en die GOT. Hierdie afdeling maak `__const`, sommige inisialiseerders en die GOT-tabel (sodra dit opgelos is) **leesalleen** deur `mprotect` te gebruik.
- **`__AUTH` / `__AUTH_CONST`**: Kom algemeen voor in onlangse Apple Silicon-binêre lêers. Hierdie segmente bevat wysers wat tydens laai- of gebruikstyd geverifieer moet word (byvoorbeeld `__auth_got`). As ’n herkoppeling-, haak- of invoerpleistertruuk slegs die verouderde `__got` / `__la_symbol_ptr`-afdelings nagaan, kan dit die werklike oproepterreine in moderne `arm64e`-binêre lêers mis. Vir meer besonderhede oor hierdie afdelings, kyk na [hierdie bladsy](../macos-apps-inspecting-debugging-and-fuzzing/objects-in-memory.md).
- **`__LINKEDIT`**: Bevat inligting vir die skakelaar (dyld), soos simbool-, string- en hervestigingstabelinskrywings. Dit is ’n generiese houer vir inhoud wat nóg in `__TEXT` nóg in `__DATA` voorkom, en die inhoud daarvan word in ander laaibevele beskryf.
  - dyld-inligting: Herbasisering, lui/nielui-/swakbindingopkodes en uitvoerinligting
  - Funksiestartpunte: Tabel met funksies se beginadresse
  - Data in kode: Data-eilande in \_\_teks
  - Simbooltabel: Simbole in binêre lêer
  - Indirekte simbooltabel: Wyser-/stubsimbole
  - Stringtabel
  - Kodesignatuur
- **`__OBJC`**: Bevat inligting wat deur die Objective-C-looptyd gebruik word. Hoewel hierdie inligting ook in die \_\_DATA-segment gevind kan word, binne verskeie \_\_objc\_\*-afdelings.
- **`__RESTRICT`**: ’n Segment sonder inhoud met ’n enkele afdeling genaamd **`__restrict`** (ook leeg), wat verseker dat die binêre lêer DYLD-omgewingsveranderlikes ignoreer wanneer dit uitgevoer word.

Soos in die kode gesien kon word, **ondersteun segmente ook vlae** (hoewel dit nie baie gebruik word nie):

- `SG_HIGHVM`: Slegs kern (nie gebruik nie)
- `SG_FVMLIB`: Nie gebruik nie
- `SG_NORELOC`: Segment het geen hervestiging nie
- `SG_PROTECTED_VERSION_1`: Enkripsie. Word byvoorbeeld deur Finder gebruik om die tekssegment `__TEXT` te enkripteer.

### **`LC_UNIXTHREAD/LC_MAIN`**

**`LC_MAIN`** bevat die toegangspunt in die **entryoff-kenmerk.** Tydens laai **tel** **dyld** eenvoudig hierdie waarde by die (in-geheue-) **basis van die binêre lêer** dan **spring** dit na hierdie instruksie om die uitvoering van die binêre lêer se kode te begin.

**`LC_UNIXTHREAD`** bevat die waardes wat die registers moet hê wanneer die hoofdraad begin. Dit is reeds afgekeur, maar **`dyld`** gebruik dit steeds. Dit is moontlik om die registerwaardes te sien wat hierdeur ingestel word met:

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


Bevat inligting oor die **kodesignatuur van die Macho-O-lêer**. Dit bevat slegs ’n **verskuiwing** wat na die **handtekeningblob** **wys**. Dit is gewoonlik heel aan die einde van die lêer.\
Jy kan meer inligting oor hierdie afdeling vind in [**hierdie blogplasing**](https://davedelong.com/blog/2018/01/10/reading-your-own-entitlements/) en [**hierdie gist**](https://gist.github.com/carlospolop/ef26f8eb9fafd4bc22e69e1a32b81da4).<sup>[[3]](#references)</sup><sup>[[4]](#references)</sup>

### **`LC_ENCRYPTION_INFO[_64]`**

Ondersteuning vir binêre enkripsie. As ’n aanvaller egter natuurlik daarin slaag om die proses te kompromitteer, sal hy die geheue onversleuteld kan dump.

### **`LC_LOAD_DYLINKER`**

Bevat die **pad na die uitvoerbare lêer van die dinamiese skakelaar** wat gedeelde biblioteke in die proses se adresruimte karteer. Die **waarde is altyd op `/usr/lib/dyld` gestel**. Dit is belangrik om daarop te let dat dylib-kartering in macOS in **gebruikersmodus** plaasvind, nie in kernmodus nie.

### **`LC_IDENT`**

Verouderd, maar wanneer dit ingestel is om stortingslêers tydens ’n paniek te genereer, word ’n Mach-O-kerndump geskep en word die kernweergawe in die `LC_IDENT`-opdrag gestel.

### **`LC_UUID`**

Willekeurige UUID. Dit is nie direk vir enigiets nuttig nie, maar XNU kas dit saam met die res van die prosesinligting. Dit kan in omvalverslae gebruik word.

### **`LC_BUILD_VERSION`**

Moderne binêre lêers bevat gewoonlik hierdie opdrag om die **teikenplatform**, **minimum bedryfstelselweergawe**, **SDK-weergawe** en, opsioneel, die **nutsmiddelweergawes** wat gebruik is om daardie segment te bou, te verklaar. Vanuit ’n offensiewe/omgekeerde-ingenieurswese-perspektief is dit baie nuttig om vas te stel hoe ’n monster gebou is en om vinnig vreemde universele binêre lêers raak te sien waarin een segment met ’n ander SDK of ontplooiingsteiken saamgestel is. Ouer binêre lêers kan eerder steeds `LC_VERSION_MIN_*` gebruik.

```bash
vtool -show-build /bin/ls
otool -l /bin/ls | grep -A 8 LC_BUILD_VERSION
```

### **`LC_DYLD_ENVIRONMENT`**

Laat toe dat omgewingsveranderlikes vir dyld aangedui word voordat die proses uitgevoer word. Dit kan baie gevaarlik wees, aangesien dit die uitvoering van arbitrêre kode binne die proses kan toelaat. Hierdie laaiopdrag word dus slegs in dyld-bouweergawes met `#define SUPPORT_LC_DYLD_ENVIRONMENT` gebruik en beperk verwerking verder tot veranderlikes van die vorm `DYLD_..._PATH` wat laaipaaie aandui.

### <span class="translation-source-anchor" id="lc_dyld_exports_trie-and-lc_dyld_chained_fixups"></span>**`LC_DYLD_EXPORTS_TRIE` en `LC_DYLD_CHAINED_FIXUPS`**

Onlangse gereedskapkettings stoor uitvoer-/bind-/herbaseringsmetadata dikwels in hierdie opdragte, eerder as om net op die ouer `LC_DYLD_INFO[_ONLY]`-opkodes staat te maak. Albei is `linkedit_data_command`-inskrywings wat na **`__LINKEDIT`** verwys:

- **`LC_DYLD_EXPORTS_TRIE`**: Kompakte trie met die simbole wat deur die beeld uitgevoer word.
- **`LC_DYLD_CHAINED_FIXUPS`**: Herstelkettings per segment wat deur dyld gebruik word om herbaserings en bindinge toe te pas. Op Apple Silicon sal jy ook baie moderne, geverifieerde wyserherstelpunte hier teëkom.

Hierdie metadata is baie handig wanneer invoere/uitvoere gerekonstrueer word, wanneer jy wil verstaan waarom ’n afhanklikheid wat via `@rpath` gelaai is op ’n bepaalde manier opgelos is, of wanneer jy wil uitvind waarom ’n haak-/herbindingspoging op ’n moderne `arm64e`-teiken misluk het. `dyld_info` kan ook gebruik word met **dylib-paaie wat slegs in die kas bestaan** en nie as selfstandige lêers op die skyf bestaan nie. Dit is baie handig op moderne macOS, waar baie stelselbiblioteke slegs in die gedeelde kas voorkom.<sup>[[2]](#references)</sup>

```bash
dyld_info -arch arm64e -exports -fixup_chains -fixup_chain_details /bin/ls
```

### **`LC_FILESET_ENTRY`**

Hierdie moderne laaiopdrag is hoofsaaklik relevant wanneer **kernversamelings-/kernelcache-styl-lêerstelle** ondersoek word. In plaas daarvan om ’n enkele selfstandige beeld voor te stel, tree die buitenste Mach-O as ’n houer op, en elke `LC_FILESET_ENTRY` verwys na ’n ingebedde Mach-O met sy eie padagtige **inskrywing-ID**, VM-adres en lêerverskuiwing. As jy moderne macOS-/iOS-kernkomponente omgekeerd ontleed, vorm hierdie opdrag dikwels die skakel tussen die houer op die hoogste vlak en die werklike beeld wat jy wil onttrek of disassembleer.

```bash
otool -l /System/Library/KernelCollections/BootKernelExtensions.kc | grep -A 6 LC_FILESET_ENTRY
```

Vir praktiese onttrekkingswerkvloeie, kyk na [hierdie ander bladsy oor macOS-kernuitbreidings en kernelcache](../mac-os-architecture/macos-kernel-extensions.md).

### **`LC_LOAD_DYLIB`**

Hierdie laaiopdrag beskryf ’n **dinamiese** **biblioteek** -afhanklikheid wat die **laaier** (dyld) **opdrag gee** om daardie biblioteek te **laai en te skakel**. Daar is ’n `LC_LOAD_DYLIB`-laaiopdrag **vir elke biblioteek** wat die Mach-O-binêre lêer benodig.

- Hierdie laaiopdrag is ’n struktuur van die tipe **`dylib_command`** (wat ’n dylib-struktuur bevat wat die werklike afhanklike dinamiese biblioteek beskryf):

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

![LC DYLD-OMGEWING - LC LOAD DYLIB: uint32 t-versoenbaarheidsweergawe; / biblioteek se versoenbaarheidsweergawenommer /](<../../../images/image (486).png>)

Jy kan hierdie inligting ook met die CLI kry:

```bash
otool -L /bin/ls
/bin/ls:
	/usr/lib/libutil.dylib (compatibility version 1.0.0, current version 1.0.0)
	/usr/lib/libncurses.5.4.dylib (compatibility version 5.4.0, current version 5.4.0)
	/usr/lib/libSystem.B.dylib (compatibility version 1.0.0, current version 1319.0.0)
```

Sommige biblioteke wat moontlik met wanware verband hou, is:

- **DiskArbitration**: Monitering van USB-aandrywers
- **AVFoundation:** Neem oudio en video op
- **CoreWLAN**: Wi-Fi-skanderings.

> [!TIP]
> ’n Mach-O-binêre lêer kan een of **meer** **konstruktors**, wat **uitgevoer** sal word **voordat** die adres wat in **LC_MAIN** gespesifiseer is.\
> Die offsets van enige konstruktors word in die **\_\_mod_init_func** -afdeling van die **\_\_DATA_CONST** -segment gehou.

## **Mach-O-data**

In die kern van die lêer lê die data-area, wat uit verskeie segmente bestaan soos gedefinieer in die laaibevele-area. **’n Verskeidenheid data-afdelings kan binne elke segment gehuisves word**, en elke afdeling **bevat kode of data** wat eie is aan ’n tipe.

> [!TIP]
> Die data is basies die deel wat al die **inligting** bevat wat deur die laaibevele **LC_SEGMENTS_64** gelaai word

![https://www.oreilly.com/api/v2/epubs/9781785883378/files/graphics/B05055_02_38.jpg](<../../../images/image (507) (3).png>)

Dit sluit in:

- **Funksietabel:** Bevat inligting oor die program se funksies.
- **Simboltabel**: Bevat inligting oor die eksterne funksie wat deur die binêre lêer gebruik word.
- Dit kan ook interne funksie- en veranderlikename, en nog meer, bevat.

Om dit na te gaan, kan jy die [**Mach-O View**](https://sourceforge.net/projects/machoview/)-nutsding gebruik:

<figure><img src="../../../images/image (1120).png" alt=""><figcaption></figcaption></figure>

Of vanaf die CLI:

```bash
size -m /bin/ls
```

### <span class="translation-source-anchor" id="appended-data-and-reverse-parsed-overlays"></span>Aangehegte data en omgekeerd ontlede oorlegsels

’n Laaier kan konfigurasie in aangehegte data hou in plaas van in ’n benoemde Mach-O-afdeling. ’n Omgekeerde ontleder anker hom dan aan ’n sleepmerk, lees ’n grootte wat onmiddellik daarvoor gestoor is, en gebruik daardie waarde om die voorafgaande blob op te spoor en te dekripteer. Een waargenome universele laaier het hierdie uitleg vir ’n XOR-geënkripteerde aflaaier-URL gebruik:<sup>[[6]](#references)</sup>

```text
[XOR-encrypted URL][8-byte ciphertext length][SONOMAC1]
```

Wanneer jy ’n onbekende binêre lêer omkeer, ondersoek die grepe rondom herkenbare eindmerkers en volg elke berekening van ’n grootte terug voordat jy aanneem dat stringe of konfigurasie noodwendig by ’n laaibevelafdeling hoort. Die merker en XOR-sleutel is spesifiek vir die voorbeeld; die herbruikbare tegniek is die selfbeskrywende sleepdeel.

## <span class="translation-source-anchor" id="objective-c-common-sections"></span>Algemene Objective-C-afdelings

In die `__TEXT`-segment (r-x):

- `__objc_classname`: Klasname (stringe)
- `__objc_methname`: Metodename (stringe)
- `__objc_methtype`: Metodetipes (stringe)

In die `__DATA`-segment (rw-):

- `__objc_classlist`: Aanwysers na alle Objective-C-klasse
- `__objc_nlclslist`: Aanwysers na nie-lui Objective-C-klasse
- `__objc_catlist`: Aanwyser na kategorieë
- `__objc_nlcatlist`: Aanwyser na nie-lui kategorieë
- `__objc_protolist`: Protokollys
- `__objc_const`: Konstante data
- `__objc_imageinfo`, `__objc_selrefs`, `objc__protorefs`...

Sien ook: [Reflektiewe Mach-O-laaiing](../macos-proces-abuse/reflective-mach-o-loading.md#activating-objective-c-metadata).

## <span class="translation-source-anchor" id="swift"></span>Vinnig

- `_swift_typeref`, `_swift3_capture`, `_swift3_assocty`, `_swift3_types, _swift3_proto`, `_swift3_fieldmd`, `_swift3_builtin`, `_swift3_reflstr`



## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [Mach-O-skywe is nie so eenvoudig soos jy dalk dink nie](https://objective-see.org/blog/blog_0x80.html)
- [2] [dyld_info(1)-manbladsy](https://keith.github.io/xcode-man-pages/dyld_info.1.html)
- [3] [Lees jou eie regte](https://davedelong.com/blog/2018/01/10/reading-your-own-entitlements/)
- [4] [carlospolop/machoreader.py (kodebrokkie)](https://gist.github.com/carlospolop/ef26f8eb9fafd4bc22e69e1a32b81da4)
- [5] [Apple Open Source - Mach-O `fat.h` en `loader.h`](https://github.com/apple-oss-distributions/xnu/tree/main/EXTERNAL_HEADERS/mach-o)
- [6] [Kaspersky Securelist - ’n Nuwe weergawe van die MacSync-macOS-diefstalprogram teiken kripto-entoesiaste en ontwikkelaars](https://securelist.com/macsync-new-version/121383/)
- [7] [The Art of Mac Malware, Volume 2 — Ontleding van binêre lêers](https://taomm.org/vol2/pdfs/CH%202%20Parsing%20Binaries.pdf)
- [8] [Apple Developer — TN3126: Binne kodeondertekening: Hutswaardes](https://developer.apple.com/documentation/technotes/tn3126-inside-code-signing-hashes.md)
- [9] [Apple Developer — Programme en binêre lêers toelaat en weier](https://developer.apple.com/documentation/devicemanagement/allowing-and-denying-apps-and-binaries.md)
{{#include ../../../banners/hacktricks-training.md}}
