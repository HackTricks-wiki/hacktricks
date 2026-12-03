# <span class="translation-source-anchor" id="macos-universal-binaries--mach-o-format"></span>Faili za binary za macOS Universal na Umbizo la Mach-O

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Taarifa za Msingi

macOS hutumia umbizo la utekelezaji la **Mach-O** . Faili ya binary ya **universal**, au fat, huwa na vipande vingi vya Mach-O maalum kwa usanifu tofauti ndani ya faili moja. Vichwa vya programu huria vya Apple, `fat.h` na `loader.h`, hufafanua miundo na viambajengo vilivyoelezwa kwenye ukurasa huu. <sup>[[5]](#references)</sup>

Picha ya Mach-O ina sehemu hizi:

- Kichwa
- Amri za Kupakia
- Data

![https://alexdremov.me/content/images/2022/10/6XLCD.gif](<../../../images/image (470).png>)

## <span class="translation-source-anchor" id="fat-header"></span>Kichwa cha Fat

Tafuta faili kwa kutumia: `mdfind fat.h | grep -i mach-o | grep -E "fat.h$"`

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

Kichwa kina baiti za **uchawi** , zikifuatiwa na **idadi** ya **usanifu** ambao faili **ina** (`nfat_arch`), na kila usanifu utakuwa na muundo wa `fat_arch`.

Iangalie kwa kutumia:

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

au kwa kutumia zana ya [Mach-O View](https://sourceforge.net/projects/machoview/):

<figure><img src="../../../images/image (1094).png" alt=""><figcaption></figcaption></figure>

Kama unavyoweza kufikiri, kwa kawaida faili ya binary ya universal iliyokusanywa kwa usanifu 2 huwa na **ukubwa mara mbili** ya faili iliyokusanywa kwa usanifu 1 pekee.

> [!TIP]
> Unapochunguza programu hasidi au programu zinazotiliwa shaka, usiishie baada ya `file` kuripoti usanifu "bora". Faili ya binary ya universal inaweza kuficha uagizaji, amri za kupakia au metadata ya kikusanyaji tofauti katika kila kipande, kwa hivyo orodhesha kwanza **vipande vyote** , kisha vikague kila kimoja kivyake:

```bash
BIN=/path/to/bin
lipo -archs "$BIN"
for A in $(lipo -archs "$BIN"); do
  lipo -thin "$A" "$BIN" -output "/tmp/$(basename "$BIN").$A"
  otool -hv "/tmp/$(basename "$BIN").$A"
  otool -l "/tmp/$(basename "$BIN").$A" | egrep 'LC_BUILD_VERSION|LC_LOAD_DYLIB|LC_RPATH|LC_DYLD_CHAINED_FIXUPS|LC_CODE_SIGNATURE'
done
```

SDK za hivi karibuni za macOS pia hutoa `macho_for_each_slice()` na `macho_best_slice()` katika `<mach-o/utils.h>`. Kwenye Apple Silicon, kabla ya macOS 15, `macho_best_slice()` ingeweza kurudisha `EBADARCH` kimakosa kwa faili ya binary ya `arm64` ya mhusika mwingine ambayo inaweza kutekelezwa; API ilirekebishwa katika macOS 15. Tumia `macho_for_each_slice()` au `lipo -archs` kuorodhesha kila kipande badala ya kuchukulia kushindwa kupata kipande bora kuwa uthibitisho kwamba hakuna kipande kinachoweza kutekelezwa.<sup>[[1]](#references)[[7]](#references)</sup>

### <span class="translation-source-anchor" id="compare-code-signatures-across-slices"></span>Linganisha saini za msimbo katika vipande vyote

Kila usanifu katika faili ya binary ya universal una CodeDirectory na CDHash yake. Unapokagua faili ya utekelezaji iliyotiwa saini au msaidizi mwenye upendeleo, kagua **saini ya kila kipande**. CDHash tofauti ni jambo la kawaida; linganisha utambulisho wa mtia saini, alama za CodeDirectory na ruhusa badala yake.<sup>[[8]](#references)</sup>

Kwa sera zinazolingana na CDHash, heshi moja hutambulisha njia moja tu ya utekelezaji maalum kwa usanifu. Apple inapendekeza kuorodhesha vipande na kutumia `codesign --arch` kukagua kila kimoja.<sup>[[9]](#references)</sup>

```bash
BIN=/path/to/executable
for A in $(lipo -archs "$BIN"); do
  printf "\n== %s ==\n" "$A"
  codesign -dvvv --arch "$A" "$BIN" 2>&1
  codesign -d --entitlements - --arch "$A" "$BIN"
done
```

Kwa maelezo kuhusu muundo wa saini na uthibitishaji, tazama [Kutia Saini Msimbo wa macOS](../macos-security-protections/macos-code-signing.md).

## <span class="translation-source-anchor" id="mach-o-header"></span>**Kichwa cha Mach-O**

Kichwa kina maelezo ya msingi kuhusu faili, kama vile baiti za uchawi zinazoitambulisha kuwa faili ya Mach-O na maelezo kuhusu usanifu lengwa. Unaweza kukipata hapa: `mdfind loader.h | grep -i mach-o | grep -E "loader.h$"`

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

### <span class="translation-source-anchor" id="mach-o-file-types"></span>Aina za Faili za Mach-O

Kuna aina tofauti za faili, unaweza kuzipata zikifafanuliwa katika [**msimbo chanzo, kwa mfano hapa**](https://opensource.apple.com/source/xnu/xnu-2050.18.24/EXTERNAL_HEADERS/mach-o/loader.h). Zilizo muhimu zaidi ni:

- `MH_OBJECT`: Faili ya kitu inayoweza kuhamishwa (matokeo ya kati ya uundaji, bado si faili zinazoweza kutekelezwa).
- `MH_EXECUTE`: Faili zinazoweza kutekelezwa.
- `MH_FVMLIB`: Faili ya maktaba ya VM isiyobadilika.
- `MH_CORE`: Nakala za hali ya programu ilipoanguka
- `MH_PRELOAD`: Faili ya programu inayoweza kutekelezwa iliyopakiwa awali (haitumiki tena katika XNU)
- `MH_DYLIB`: Maktaba zinazobadilika
- `MH_DYLINKER`: Kiunganishi kinachobadilika
- `MH_BUNDLE`: "Faili za programu-jalizi". Hutengenezwa kwa kutumia -bundle katika gcc na kupakiwa waziwazi na `NSBundle` au `dlopen`.
- `MH_DSYM`: Faili shirikishi ya `.dSYM` (faili yenye alama za utatuzi wa hitilafu).
- `MH_KEXT_BUNDLE`: Viendelezi vya kernel.

```bash
# Checking the mac header of a binary
otool -arch arm64e -hv /bin/ls
Mach header
      magic  cputype cpusubtype  caps    filetype ncmds sizeofcmds      flags
MH_MAGIC_64    ARM64          E USR00     EXECUTE    19       1728   NOUNDEFS DYLDLINK TWOLEVEL PIE
```

Au kwa kutumia [Mach-O View](https://sourceforge.net/projects/machoview/):

<figure><img src="../../../images/image (1133).png" alt=""><figcaption></figcaption></figure>

## <span class="translation-source-anchor" id="mach-o-flags"></span>**Bendera za Mach-O**

Msimbo chanzo pia unafafanua bendera kadhaa zinazosaidia kupakia maktaba:

- `MH_NOUNDEFS`: Hakuna marejeleo yasiyofafanuliwa (imeunganishwa kikamilifu)
- `MH_DYLDLINK`: Uunganishaji wa Dyld
- `MH_PREBOUND`: Marejeleo yanayobadilika yameunganishwa awali.
- `MH_SPLIT_SEGS`: Faili hugawanya sehemu za kusoma tu na kusoma/kuandika.
- `MH_WEAK_DEFINES`: Faili ya jozi ina alama zilizofafanuliwa kwa udhaifu
- `MH_BINDS_TO_WEAK`: Faili ya jozi hutumia alama dhaifu
- `MH_ALLOW_STACK_EXECUTION`: Fanya stack iweze kutekelezwa
- `MH_NO_REEXPORTED_DYLIBS`: Maktaba haina amri za LC_REEXPORT
- `MH_PIE`: Programu inayoweza kutekelezwa isiyotegemea nafasi
- `MH_HAS_TLV_DESCRIPTORS`: Kuna sehemu yenye vigeu vya ndani vya nyuzi
- `MH_NO_HEAP_EXECUTION`: Hakuna utekelezaji kwenye kurasa za heap/data
- `MH_HAS_OBJC`: Binary ina sehemu za Objective-C
- `MH_SIM_SUPPORT`: Usaidizi wa simulator
- `MH_DYLIB_IN_CACHE`: Hutumika kwenye dylib/framework zilizomo kwenye akiba ya maktaba zinazoshirikiwa.

## <span class="translation-source-anchor" id="mach-o-load-commands"></span>**Amri za kupakia za Mach-O**

**Mpangilio wa faili katika kumbukumbu** umebainishwa hapa, ukieleza **mahali pa jedwali la alama**, muktadha wa nyuzi kuu mwanzoni mwa utekelezaji, na **maktaba zinazoshirikiwa** zinazohitajika. Maelekezo hutolewa kwa kipakiaji kinachobadilika **(dyld)** kuhusu mchakato wa kupakia binary kwenye kumbukumbu.

Hii hutumia muundo wa **load_command** , uliofafanuliwa katika **`loader.h`** iliyotajwa:

```objectivec
struct load_command {
        uint32_t cmd;           /* type of load command */
        uint32_t cmdsize;       /* total size of command in bytes */
};
```

Kuna takriban **aina 50 tofauti za amri za kupakia** ambazo mfumo huzishughulikia kwa njia tofauti. Zinazotumika sana ni: `LC_SEGMENT_64`, `LC_LOAD_DYLINKER`, `LC_MAIN`, `LC_LOAD_DYLIB`, na `LC_CODE_SIGNATURE`.

### **LC_SEGMENT/LC_SEGMENT_64**

> [!TIP]
> Kimsingi, aina hii ya Amri ya Kupakia hufafanua **jinsi ya kupakia \_\_TEXT** (msimbo unaoweza kutekelezwa) **na \_\_DATA** (data ya mchakato) **segmenti** kulingana na **nafasiofseti zilizoonyeshwa katika sehemu ya Data** wakati binary inatekelezwa.

Amri hizi **hufafanua segmenti** ambazo **huwekwa kwenye ramani** katika **nafasi ya kumbukumbu pepe** ya mchakato unapotekelezwa.

Kuna **aina tofauti** za segmenti, kama vile segmenti ya **\_\_TEXT** , inayohifadhi msimbo unaoweza kutekelezwa wa programu, na segmenti ya **\_\_DATA** , iliyo na data inayotumiwa na mchakato. **Segmenti hizi ziko katika sehemu ya data** ya faili ya Mach-O.

**Kila segmenti** inaweza **kugawanywa** zaidi katika **sehemu** nyingi. **Muundo wa amri ya kupakia** una **maelezo** kuhusu **sehemu hizi** ndani ya segmenti husika.

Kwanza kwenye kichwa utapata **kichwa cha segmenti**:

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

Mfano wa kichwa cha segmenti:

<figure><img src="../../../images/image (1126).png" alt=""><figcaption></figcaption></figure>

Kichwa hiki hufafanua **idadi ya sehemu ambazo vichwa vyake huonekana baada yake** :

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

Mfano wa **kichwa cha sehemu**:

<figure><img src="../../../images/image (1108).png" alt=""><figcaption></figcaption></figure>

Uki**jumlisha** **ofseti ya sehemu** (0x37DC) + **ofseti** ambako **usanifu huanza**, katika hali hii `0x18000` --> `0x37DC + 0x18000 = 0x1B7DC`

<figure><img src="../../../images/image (701).png" alt=""><figcaption></figcaption></figure>

Pia inawezekana kupata **maelezo ya vichwa** kutoka kwenye **mstari wa amri** kwa kutumia:

```bash
otool -lv /bin/ls
```

Segmenti za kawaida zinazopakiwa na amri hii:

- **`__PAGEZERO`:** Huelekeza kernel **kuweka kwenye ramani** **anwani sufuri** ili **isiweze kusomwa, kuandikiwa au kutekelezwa**. Vigezo vya maxprot na minprot katika muundo vimewekwa kuwa sifuri kuashiria kwamba **hakuna ruhusa za kusoma-kuandika-kutekeleza kwenye ukurasa huu**.
  - Ugawaji huu ni muhimu ili **kupunguza udhaifu wa kufikia kupitia kielekezi cha NULL**. Hii ni kwa sababu XNU hutekeleza ukurasa sifuri usiobadilika, unaohakikisha kwamba ukurasa wa kwanza tu wa kumbukumbu hauwezi kufikiwa (isipokuwa katika i386). Faili ya mfumo inayotekelezeka inaweza kutimiza mahitaji haya kwa kuunda \_\_PAGEZERO ndogo (kwa kutumia `-pagezero_size`) kufunika 4k za kwanza na kufanya sehemu iliyobaki ya kumbukumbu ya biti 32 ipatikane katika hali za mtumiaji na kernel.
- **`__TEXT`**: Ina **msimbo** **unaotekelezeka** wenye ruhusa za **kusoma** na **kutekeleza** (hakuna ruhusa ya kuandika). Sehemu za kawaida za segmenti hii:
  - `__text`: Msimbo wa binary uliokusanywa
  - `__const`: Data zisizobadilika (za kusoma tu)
  - `__[c/u/os_log]string`: Mifuatano isiyobadilika ya C, Unicode au kumbukumbu za os
  - `__stubs` na `__stubs_helper`: Hutumika wakati wa mchakato wa kupakia maktaba inayobadilika
  - `__unwind_info`: Data ya kuondoa fremu za stack.
  - Kumbuka kwamba maudhui haya yote yametiwa sahihi lakini pia yamewekewa alama ya kutekelezeka (jambo linalotoa chaguo zaidi za kutumia vibaya sehemu ambazo hazihitaji ruhusa hii, kama vile sehemu maalumu za mifuatano).
- **`__DATA`**: Ina data ambazo **zinaweza kusomwa** na **kuandikwa** (haziwezi kutekelezwa).
  - `__got:` Jedwali la Global Offset
  - `__nl_symbol_ptr`: Kielekezi cha alama kisicho cha uvivu (hufungwa wakati wa kupakia)
  - `__la_symbol_ptr`: Kielekezi cha alama cha uvivu (hufungwa kinapotumiwa)
  - `__const`: Inapaswa kuwa data ya kusoma tu (lakini sivyo hasa)
  - `__cfstring`: Mifuatano ya CoreFoundation
  - `__data`: Vigezo vya kimataifa (vilivyoanzishwa)
  - `__bss`: Vigezo tuli (ambavyo havijaanzishwa)
  - `__objc_*` (\_\_objc_classlist, \_\_objc_protolist, n.k.): Taarifa zinazotumiwa na mfumo wa uendeshaji wa Objective-C
- **`__DATA_CONST`**: \_\_DATA.\_\_const haihakikishwi kuwa ni thabiti (ruhusa za kuandika), wala viashiria vingine na GOT. Sehemu hii hufanya `__const`, baadhi ya vianzilishi na jedwali la GOT (baada ya kutatuliwa) kuwa **za kusoma tu** kwa kutumia `mprotect`.
- **`__AUTH` / `__AUTH_CONST`**: Ni za kawaida katika faili za binary za Apple Silicon za hivi karibuni. Sehemu hizi zina viashiria vinavyopaswa kuthibitishwa wakati wa kupakia au kuzitumia (kwa mfano `__auth_got`). Ikiwa mbinu ya kubadilisha uunganishaji upya, kutumia hook au kurekebisha uingizaji inakagua tu sehemu za zamani za `__got` / `__la_symbol_ptr`, huenda ikakosa maeneo halisi ya miito katika jozi za kisasa za `arm64e`. Kwa maelezo zaidi kuhusu sehemu hizi, angalia [ukurasa huu](../macos-apps-inspecting-debugging-and-fuzzing/objects-in-memory.md).
- **`__LINKEDIT`**: Ina taarifa za kiunganishi (dyld), kama vile maingizo ya jedwali la alama, mifuatano na uhamishaji. Ni kontena la jumla la maudhui ambayo hayamo katika `__TEXT` au `__DATA`, na maudhui yake yanaelezwa katika amri nyingine za upakiaji.
  - Taarifa za dyld: Rebase, opkodi za uunganishaji zisizo za uvivu/za uvivu/za udhaifu na taarifa za uhamishaji nje
  - Mianzo ya vitendakazi: Jedwali la anwani za mwanzo za vitendakazi
  - Data In Code: Visiwa vya data katika \_\_maandishi
  - Jedwali la Alama: Alama katika jozi
  - Jedwali la Alama Zisizo za Moja kwa Moja: Alama za viashiria/stubu
  - Jedwali la Mifuatano
  - Sahihi ya Msimbo
- **`__OBJC`**: Lina taarifa zinazotumiwa na mfumo wa wakati wa utekelezaji wa Objective-C. Ingawa taarifa hizi zinaweza pia kupatikana katika sehemu ya \_\_DATA, ndani ya sehemu mbalimbali za \_\_objc\_\*.
- **`__RESTRICT`**: Sehemu isiyo na maudhui yenye sehemu moja inayoitwa **`__restrict`** (ambayo pia haina maudhui), inayohakikisha kuwa wakati jozi inaendeshwa, itapuuza vigezo vya mazingira vya DYLD.

Kama ilivyoonekana kwenye msimbo, **sehemu pia zinaweza kuwa na alama** (ingawa hazitumiki sana):

- `SG_HIGHVM`: Kwa Core pekee (haitumiki)
- `SG_FVMLIB`: Haitumiki
- `SG_NORELOC`: Sehemu haina uhamishaji
- `SG_PROTECTED_VERSION_1`: Usimbaji fiche. Kwa mfano, Finder huitumia kusimba kwa fiche sehemu ya maandishi `__TEXT`.

### **`LC_UNIXTHREAD/LC_MAIN`**

**`LC_MAIN`** ina sehemu ya kuanzia katika **sifa ya entryoff.** Wakati wa kupakia, **dyld** huongeza tu **thamani** hii kwenye **msingi wa jozi** (ulio kwenye kumbukumbu), kisha **hurukia** agizo hili ili kuanza kutekeleza msimbo wa jozi.

**`LC_UNIXTHREAD`** ina thamani ambazo rejista lazima ziwe nazo wakati uzi mkuu unaanza. Kipengele hiki kimepitwa na wakati, lakini **`dyld`** bado hukitumia. Unaweza kuona thamani zilizowekwa kwenye rejista kwa kutumia:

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


Ina taarifa kuhusu **sahihi ya msimbo ya faili la Macho-O**. Ina **offset** pekee, ambayo **huelekeza** kwenye **blobu ya sahihi**. Kwa kawaida hii huwa mwishoni kabisa mwa faili.\
Unaweza kupata maelezo zaidi kuhusu sehemu hii katika [**chapisho hili la blogu**](https://davedelong.com/blog/2018/01/10/reading-your-own-entitlements/) na [**gist hii**](https://gist.github.com/carlospolop/ef26f8eb9fafd4bc22e69e1a32b81da4).<sup>[[3]](#references)</sup><sup>[[4]](#references)</sup>

### **`LC_ENCRYPTION_INFO[_64]`**

Usaidizi wa usimbaji fiche wa jozi. Hata hivyo, bila shaka, mshambulizi akifaulu kuhatarisha mchakato, ataweza kunakili kumbukumbu bila usimbaji fiche.

### **`LC_LOAD_DYLINKER`**

Ina **njia ya faili ya kitekelezi cha kiunganishi chenye nguvu** kinachopanga maktaba zilizoshirikiwa kwenye nafasi ya anwani ya mchakato. **Thamani huwekwa kuwa `/usr/lib/dyld` kila wakati**. Ni muhimu kutambua kwamba katika macOS, upangaji wa dylib hufanyika katika **hali ya mtumiaji**, si hali ya kernel.

### **`LC_IDENT`**

Imepitwa na wakati, lakini ikisanidiwa kuzalisha nakala za kumbukumbu panapotokea hofu ya kernel, nakala ya msingi ya Mach-O huundwa na toleo la kernel huwekwa katika amri ya `LC_IDENT`.

### **`LC_UUID`**

UUID nasibu. Haina matumizi ya moja kwa moja, lakini XNU huihifadhi pamoja na maelezo mengine ya mchakato. Inaweza kutumika katika ripoti za kuharibika kwa programu.

### **`LC_BUILD_VERSION`**

Jozi za kisasa kwa kawaida huwa na amri hii ya kutangaza **jukwaa lengwa**, **toleo la chini kabisa la OS**, **toleo la SDK**, na kwa hiari **matoleo ya zana** zilizotumika kuunda sehemu hiyo. Kwa mtazamo wa uchunguzi wa kiusalama/reversing, hii ni muhimu sana kutambua jinsi sampuli ilivyoundwa na kugundua haraka jozi za universal zisizo za kawaida ambamo sehemu moja ilikusanywa kwa SDK au lengo la uwekaji tofauti. Jozi za zamani bado zinaweza kutumia `LC_VERSION_MIN_*` badala yake.

```bash
vtool -show-build /bin/ls
otool -l /bin/ls | grep -A 8 LC_BUILD_VERSION
```

### **`LC_DYLD_ENVIRONMENT`**

Huwezesha kuashiria vigeu vya mazingira kwa dyld kabla mchakato haujatekelezwa. Hili linaweza kuwa hatari sana kwa kuwa linaweza kuruhusu kutekeleza msimbo wowote ndani ya mchakato, kwa hiyo amri hii ya upakiaji hutumika tu katika miundo ya dyld iliyojengwa kwa `#define SUPPORT_LC_DYLD_ENVIRONMENT` na huzuia zaidi uchakataji ufanyike kwa vigeu vya muundo wa `DYLD_..._PATH` pekee, vinavyobainisha njia za upakiaji.

### <span class="translation-source-anchor" id="lc_dyld_exports_trie-and-lc_dyld_chained_fixups"></span>**`LC_DYLD_EXPORTS_TRIE` na `LC_DYLD_CHAINED_FIXUPS`**

Minyororo ya zana ya hivi karibuni mara nyingi huhifadhi metadata ya export/bind/rebase katika amri hizi badala ya kutegemea tu opcodes za zamani za `LC_DYLD_INFO[_ONLY]`. Zote ni maingizo ya `linkedit_data_command` yanayoelekeza ndani ya **`__LINKEDIT`**:

- **`LC_DYLD_EXPORTS_TRIE`**: Trie fupi yenye alama za uhamishaji zilizotolewa na picha.
- **`LC_DYLD_CHAINED_FIXUPS`**: Minyororo ya marekebisho kwa kila segment inayotumiwa na dyld kutekeleza rebases na binds. Kwenye Apple Silicon, hapa pia ndipo utakapokutana na marekebisho mengi ya kisasa ya viashiria vilivyothibitishwa.

Metadata hii ni muhimu sana unapounda upya imports/exports, kuelewa kwa nini tegemezi lililopakiwa kwa `@rpath` lilitatuliwa jinsi lilivyotatuliwa, au kubaini kwa nini jaribio la hook/rebinding lilishindwa kwenye lengo la kisasa la `arm64e`. `dyld_info` inaweza pia kutumika kwa **njia za dylib zilizo kwenye cache pekee** ambazo hazipo kama faili huru kwenye diski; hii ni muhimu sana katika macOS za kisasa ambamo maktaba nyingi za mfumo zinapatikana tu kwenye cache iliyoshirikiwa.<sup>[[2]](#references)</sup>

```bash
dyld_info -arch arm64e -exports -fixup_chains -fixup_chain_details /bin/ls
```

### **`LC_FILESET_ENTRY`**

Amri hii ya kisasa ya upakiaji inahusika zaidi unapokagua **mkusanyiko wa kernel / faili za aina ya kernelcache**. Badala ya kuwakilisha picha moja huru, Mach-O ya nje hutumika kama kontena na kila `LC_FILESET_ENTRY` huelekeza kwenye Mach-O iliyopachikwa yenye **kitambulisho cha ingizo** kinachofanana na njia, anwani ya VM na nafasi ya faili. Ikiwa unafanya reversing ya vipengele vya kernel vya kisasa vya macOS/iOS, mara nyingi amri hii huwa kiungo kati ya kontena la kiwango cha juu na picha halisi unayotaka kutoa au kutenganisha kwa disassembler.

```bash
otool -l /System/Library/KernelCollections/BootKernelExtensions.kc | grep -A 6 LC_FILESET_ENTRY
```

Kwa taratibu za vitendo za kutoa faili, angalia [ukurasa huu mwingine kuhusu viendelezi vya kernel vya macOS na kernelcache](../mac-os-architecture/macos-kernel-extensions.md).

### **`LC_LOAD_DYLIB`**

Amri hii ya upakiaji hufafanua tegemezi la **maktaba** **yenye nguvu** ambalo **huagiza** **kipakiaji** (dyld) **kupakia na kuunganisha maktaba hiyo**. Kuna amri ya upakiaji ya `LC_LOAD_DYLIB` **kwa kila maktaba** inayohitajika na jozi ya Mach-O.

- Amri hii ya upakiaji ni muundo wa aina ya **`dylib_command`** (wenye muundo wa dylib unaofafanua maktaba halisi tegemezi yenye nguvu):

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

![LC DYLD ENVIRONMENT - LC LOAD DYLIB: uint32 t toleo la uoanifu; / nambari ya toleo la uoanifu ya maktaba /](<../../../images/image (486).png>)

Unaweza pia kupata maelezo haya kutoka kwa CLI kwa kutumia:

```bash
otool -L /bin/ls
/bin/ls:
	/usr/lib/libutil.dylib (compatibility version 1.0.0, current version 1.0.0)
	/usr/lib/libncurses.5.4.dylib (compatibility version 5.4.0, current version 5.4.0)
	/usr/lib/libSystem.B.dylib (compatibility version 1.0.0, current version 1319.0.0)
```

Baadhi ya maktaba zinazoweza kuhusishwa na programu hasidi ni:

- **DiskArbitration**: Kufuatilia viendeshi vya USB
- **AVFoundation:** Kunasa sauti na video
- **CoreWLAN**: Kuchanganua mitandao ya Wi-Fi.

> [!TIP]
> Binary ya Mach-O inaweza kuwa na **kiunda** **kimoja au zaidi**, ambacho **kitatekelezwa** **kabla** ya anwani iliyobainishwa katika **LC_MAIN**.\
> Mifichuo ya viunda vyovyote huhifadhiwa katika sehemu ya **\_\_mod_init_func** ya segmenti ya **\_\_DATA_CONST** .

## <span class="translation-source-anchor" id="mach-o-data"></span>**Data ya Mach-O**

Kiini cha faili kina eneo la data, ambalo limeundwa na segmenti kadhaa kama zilivyobainishwa katika eneo la amri za upakiaji. **Aina mbalimbali za sehemu za data zinaweza kuwekwa ndani ya kila segmenti**, huku kila sehemu **ikiwa na msimbo au data** maalum kwa aina fulani.

> [!TIP]
> Data kimsingi ni sehemu iliyo na **taarifa** zote zinazopakiwa na amri za upakiaji **LC_SEGMENTS_64**

![https://www.oreilly.com/api/v2/epubs/9781785883378/files/graphics/B05055_02_38.jpg](<../../../images/image (507) (3).png>)

Hii inajumuisha:

- **Jedwali la vitendaji:** Huhifadhi taarifa kuhusu vitendaji vya programu.
- **Jedwali la alama**: Huhifadhi taarifa kuhusu vitendaji vya nje vinavyotumiwa na binary.
- Linaweza pia kuwa na vitendaji vya ndani, majina ya vigeu, na zaidi.

Ili kulikagua, unaweza kutumia zana ya [**Mach-O View**](https://sourceforge.net/projects/machoview/):

<figure><img src="../../../images/image (1120).png" alt=""><figcaption></figcaption></figure>

Au kupitia CLI:

```bash
size -m /bin/ls
```

### <span class="translation-source-anchor" id="appended-data-and-reverse-parsed-overlays"></span>Data iliyoambatishwa na viwekeleo vilivyochanganuliwa kinyume

Kipakiaji kinaweza kuhifadhi usanidi katika data iliyoambatishwa badala ya sehemu yenye jina ya Mach-O. Kisha kichanganuaji cha kinyume hujikita kwenye alama ya mwisho, husoma ukubwa uliohifadhiwa mara moja kabla yake, na hutumia thamani hiyo kupata na kusimbua blob iliyotangulia. Kipakiaji kimoja cha jumla kilichozingatiwa kilitumia mpangilio huu kwa URL ya kipakuzi iliyosimbwa kwa XOR:<sup>[[6]](#references)</sup>

```text
[XOR-encrypted URL][8-byte ciphertext length][SONOMAC1]
```

Unapochanganua kinyume binary usiyoifahamu, kagua baiti zilizo karibu na alama za mwisho zinazotambulika na ufuatilie kila hesabu ya ukubwa inayofanywa kuelekea mwanzo kabla ya kudhani kwamba mifuatano au usanidi lazima iwe katika sehemu ya amri za upakiaji. Alama na ufunguo wa XOR hutegemea sampuli husika; mbinu inayoweza kutumika tena ni trela inayojieleza yenyewe.

## <span class="translation-source-anchor" id="objective-c-common-sections"></span>Sehemu za Kawaida za Objective-C

Katika segmenti ya `__TEXT` (r-x):

- `__objc_classname`: Majina ya class (stringi)
- `__objc_methname`: Majina ya method (stringi)
- `__objc_methtype`: Aina za method (stringi)

Katika segmenti ya `__DATA` (rw-):

- `__objc_classlist`: Viashiria vya class zote za Objective-C
- `__objc_nlclslist`: Viashiria vya class za Objective-C zisizo za Lazy
- `__objc_catlist`: Kielekezi cha Categories
- `__objc_nlcatlist`: Kielekezi cha Categories zisizo za Lazy
- `__objc_protolist`: Orodha ya protocols
- `__objc_const`: Data isiyobadilika
- `__objc_imageinfo`, `__objc_selrefs`, `objc__protorefs`...

Tazama pia: [Upakiaji wa Mach-O wa Kutafakari](../macos-proces-abuse/reflective-mach-o-loading.md#activating-objective-c-metadata).

## Swift

- `_swift_typeref`, `_swift3_capture`, `_swift3_assocty`, `_swift3_types, _swift3_proto`, `_swift3_fieldmd`, `_swift3_builtin`, `_swift3_reflstr`



## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Vipande vya Mach-O si rahisi kuelewa kama unavyoweza kudhani](https://objective-see.org/blog/blog_0x80.html)
- [2] [Ukurasa wa mwongozo wa dyld_info(1)](https://keith.github.io/xcode-man-pages/dyld_info.1.html)
- [3] [Kusoma Entitlements Zako Mwenyewe](https://davedelong.com/blog/2018/01/10/reading-your-own-entitlements/)
- [4] [carlospolop/machoreader.py (kiini)](https://gist.github.com/carlospolop/ef26f8eb9fafd4bc22e69e1a32b81da4)
- [5] [Chanzo Huria cha Apple - Mach-O `fat.h` na `loader.h`](https://github.com/apple-oss-distributions/xnu/tree/main/EXTERNAL_HEADERS/mach-o)
- [6] [Kaspersky Securelist - Toleo jipya la mwizi wa macOS MacSync linalenga wapenda sarafu za kidijitali na wasanidi programu](https://securelist.com/macsync-new-version/121383/)
- [7] [Sanaa ya Programu Hasidi za Mac, Juzuu ya 2 — Kuchanganua Binaries](https://taomm.org/vol2/pdfs/CH%202%20Parsing%20Binaries.pdf)
- [8] [Apple Developer — TN3126: Ndani ya Usainishaji wa Msimbo: Hashi](https://developer.apple.com/documentation/technotes/tn3126-inside-code-signing-hashes.md)
- [9] [Apple Developer — Kuruhusu na kukataa programu na binaries](https://developer.apple.com/documentation/devicemanagement/allowing-and-denying-apps-and-binaries.md)
{{#include ../../../banners/hacktricks-training.md}}
