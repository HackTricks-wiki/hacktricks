# <span class="translation-source-anchor" id="macos-universal-binaries--mach-o-format"></span>macOS Evrensel İkili Dosyaları ve Mach-O Biçimi

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Temel Bilgiler

macOS, **Mach-O** çalıştırılabilir dosya biçimini kullanır. **Evrensel** ya da fat ikili dosya, tek bir dosyada mimariye özgü birden fazla Mach-O dilimi içerir. Apple'ın açık kaynaklı `fat.h` ve `loader.h` başlık dosyaları, bu sayfada açıklanan yapıları ve sabitleri tanımlar. <sup>[[5]](#references)</sup>

Bir Mach-O imajı şu bileşenlerden oluşur:

- Başlık
- Yükleme Komutları
- Veri

![https://alexdremov.me/content/images/2022/10/6XLCD.gif](<../../../images/image (470).png>)

## <span class="translation-source-anchor" id="fat-header"></span>Fat Başlığı

Dosyayı şu komutla arayın: `mdfind fat.h | grep -i mach-o | grep -E "fat.h$"`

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

Başlıkta **magic** baytları, ardından dosyanın **içerdiği** **arch** sayısı (**adet** ) (`nfat_arch`) ve her mimari için bir `fat_arch` yapısı bulunur.

Şununla kontrol edin:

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

veya [Mach-O View](https://sourceforge.net/projects/machoview/) aracını kullanarak:

<figure><img src="../../../images/image (1094).png" alt=""><figcaption></figcaption></figure>

Tahmin edebileceğiniz gibi, genellikle 2 mimari için derlenen evrensel bir ikili dosya, yalnızca 1 mimari için derlenen dosyanın **boyutunu ikiye katlar** .

> [!TIP]
> Kötü amaçlı yazılımları veya şüpheli uygulamaları incelerken, `file` en “uygun” mimariyi bildirdi diye incelemeyi bırakmayın. Evrensel bir ikili dosya her dilimde farklı içe aktarımları, yükleme komutlarını veya derleyici meta verilerini gizleyebilir. Bu nedenle önce **tüm** dilimleri listeleyin, ardından her birini ayrı ayrı inceleyin:

```bash
BIN=/path/to/bin
lipo -archs "$BIN"
for A in $(lipo -archs "$BIN"); do
  lipo -thin "$A" "$BIN" -output "/tmp/$(basename "$BIN").$A"
  otool -hv "/tmp/$(basename "$BIN").$A"
  otool -l "/tmp/$(basename "$BIN").$A" | egrep 'LC_BUILD_VERSION|LC_LOAD_DYLIB|LC_RPATH|LC_DYLD_CHAINED_FIXUPS|LC_CODE_SIGNATURE'
done
```

Yeni macOS SDK'ları ayrıca `macho_for_each_slice()` ve `macho_best_slice()` işlevlerini `<mach-o/utils.h>` içinde sunar. Apple Silicon'da, macOS 15 öncesinde `macho_best_slice()`, çalıştırılabilir bir üçüncü taraf `arm64` ikili dosyası için yanlışlıkla `EBADARCH` döndürebiliyordu; API macOS 15'te düzeltildi. Her dilimi envantere almak için `macho_for_each_slice()` veya `lipo -archs` kullanın; başarısız bir en iyi dilim aramasını hiçbir dilimin çalışamayacağının kanıtı saymayın.<sup>[[1]](#references)[[7]](#references)</sup>

### <span class="translation-source-anchor" id="compare-code-signatures-across-slices"></span>Dilimlerdeki kod imzalarını karşılaştırın

Evrensel bir ikili dosyadaki her mimarinin kendine ait CodeDirectory ve CDHash değeri vardır. İmzalı bir yürütülebilir dosyayı veya ayrıcalıklı bir yardımcı programı denetlerken, **her dilimin imzasını** inceleyin. CDHash değerlerinin farklı olması normaldir; bunun yerine imzalayanın kimliğini, CodeDirectory işaretlerini ve yetkileri karşılaştırın.<sup>[[8]](#references)</sup>

CDHash ile eşleşen ilkelerde, tek bir karma değer yalnızca mimariye özgü tek bir yürütme yolunu tanımlar. Apple, dilimlerin listelenmesini ve her birinin incelenmesi için `codesign --arch` kullanılmasını önerir.<sup>[[9]](#references)</sup>

```bash
BIN=/path/to/executable
for A in $(lipo -archs "$BIN"); do
  printf "\n== %s ==\n" "$A"
  codesign -dvvv --arch "$A" "$BIN" 2>&1
  codesign -d --entitlements - --arch "$A" "$BIN"
done
```

İmza yapısı ve doğrulama ayrıntıları için [macOS Kod İmzalama](../macos-security-protections/macos-code-signing.md) bölümüne bakın.

## <span class="translation-source-anchor" id="mach-o-header"></span>**Mach-O Başlığı**

Başlık, dosyayı Mach-O dosyası olarak tanımlayan magic baytları ve hedef mimari hakkındaki bilgiler gibi dosyaya ilişkin temel bilgileri içerir. Şu konumda bulabilirsiniz: `mdfind loader.h | grep -i mach-o | grep -E "loader.h$"`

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

### <span class="translation-source-anchor" id="mach-o-file-types"></span>Mach-O Dosya Türleri

Farklı dosya türleri vardır; bunların tanımlarını örneğin [**buradaki kaynak kodunda**](https://opensource.apple.com/source/xnu/xnu-2050.18.24/EXTERNAL_HEADERS/mach-o/loader.h) bulabilirsiniz. En önemlileri şunlardır:

- `MH_OBJECT`: Yeniden konumlandırılabilir nesne dosyası (derlemenin ara çıktıları; henüz çalıştırılabilir dosya değildir).
- `MH_EXECUTE`: Çalıştırılabilir dosyalar.
- `MH_FVMLIB`: Sabit VM kitaplığı dosyası.
- `MH_CORE`: Bellek dökümleri
- `MH_PRELOAD`: Önceden yüklenmiş çalıştırılabilir dosya (XNU'da artık desteklenmiyor)
- `MH_DYLIB`: Dinamik kitaplıklar
- `MH_DYLINKER`: Dinamik bağlayıcı
- `MH_BUNDLE`: "Eklenti dosyaları". gcc'de -bundle kullanılarak oluşturulur ve `NSBundle` veya `dlopen` tarafından açıkça yüklenir.
- `MH_DSYM`: Eşlikçi `.dSYM` dosyası (hata ayıklama için semboller içeren dosya).
- `MH_KEXT_BUNDLE`: Çekirdek uzantıları.

```bash
# Checking the mac header of a binary
otool -arch arm64e -hv /bin/ls
Mach header
      magic  cputype cpusubtype  caps    filetype ncmds sizeofcmds      flags
MH_MAGIC_64    ARM64          E USR00     EXECUTE    19       1728   NOUNDEFS DYLDLINK TWOLEVEL PIE
```

Ya da [Mach-O View](https://sourceforge.net/projects/machoview/) kullanarak:

<figure><img src="../../../images/image (1133).png" alt=""><figcaption></figcaption></figure>

## <span class="translation-source-anchor" id="mach-o-flags"></span>**Mach-O işaretleri**

Kaynak kodu ayrıca kitaplıkları yüklemek için yararlı olan çeşitli işaretler tanımlar:

- `MH_NOUNDEFS`: Tanımsız başvuru yok (bağlantı tamamen kurulmuş)
- `MH_DYLDLINK`: Dyld bağlantısı
- `MH_PREBOUND`: Dinamik başvurular önceden bağlanmış.
- `MH_SPLIT_SEGS`: Dosya, salt okunur ve okunabilir-yazılabilir segmentlere ayrılır.
- `MH_WEAK_DEFINES`: İkili dosyada zayıf tanımlı semboller bulunur
- `MH_BINDS_TO_WEAK`: İkili dosya zayıf semboller kullanır
- `MH_ALLOW_STACK_EXECUTION`: Yığını çalıştırılabilir hâle getirir
- `MH_NO_REEXPORTED_DYLIBS`: Kitaplıkta LC_REEXPORT komutları yok
- `MH_PIE`: Konumdan bağımsız çalıştırılabilir dosya
- `MH_HAS_TLV_DESCRIPTORS`: İş parçacığına özgü değişkenler içeren bir bölüm vardır
- `MH_NO_HEAP_EXECUTION`: Yığın/veri sayfalarında yürütme yok
- `MH_HAS_OBJC`: İkili dosyada Objective-C bölümleri var
- `MH_SIM_SUPPORT`: Simülatör desteği
- `MH_DYLIB_IN_CACHE`: Paylaşımlı kitaplık önbelleğindeki dylib'ler/framework'ler için kullanılır.

## <span class="translation-source-anchor" id="mach-o-load-commands"></span>**Mach-O yükleme komutları**

**Dosyanın bellekteki düzeni** burada belirtilir; **sembol tablosunun konumu**, yürütme başladığında ana iş parçacığının bağlamı ve gerekli **paylaşımlı kitaplıklar** ayrıntılandırılır. İkili dosyanın belleğe yüklenme süreciyle ilgili olarak dinamik yükleyiciye **(dyld)** talimatlar verilir.

Bu, belirtilen **`loader.h`** içinde tanımlanan **load_command** yapısını kullanır:

```objectivec
struct load_command {
        uint32_t cmd;           /* type of load command */
        uint32_t cmdsize;       /* total size of command in bytes */
};
```

Sistemin farklı biçimlerde işlediği yaklaşık **50 farklı yükleme komutu türü** vardır. En yaygın olanları şunlardır: `LC_SEGMENT_64`, `LC_LOAD_DYLINKER`, `LC_MAIN`, `LC_LOAD_DYLIB` ve `LC_CODE_SIGNATURE`.

### **LC_SEGMENT/LC_SEGMENT_64**

> [!TIP]
> Temel olarak bu tür Yükleme Komutu, ikili dosya yürütüldüğünde **\_\_TEXT** (yürütülebilir kod) **ve \_\_DATA** (sürece ait veriler) **bölümlerinin** nasıl yükleneceğini belirtir **Veri bölümünde belirtilen ofsetlere** göre.

Bu komutlar, yürütüldüğünde bir sürecin **sanal bellek alanına** **eşlenen** **bölümleri tanımlar** .

**Farklı bölüm türleri** vardır; örneğin bir programın yürütülebilir kodunu barındıran **\_\_TEXT** bölümü ve süreç tarafından kullanılan verileri içeren **\_\_DATA** bölümü. Bu **bölümler Mach-O dosyasının veri kısmında bulunur** .

**Her bölüm** birden fazla **kısma** **ayrılabilir** . **Yükleme komutu yapısı** , ilgili bölümdeki **bu kısımlar** hakkında **bilgi** içerir.

Başlıkta önce **bölüm başlığını** bulursunuz:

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

Bölüm başlığı örneği:

<figure><img src="../../../images/image (1126).png" alt=""><figcaption></figcaption></figure>

Bu başlık, **başlıkları ardından gelen kısımların sayısını** tanımlar:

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

**Kısım başlığı** örneği:

<figure><img src="../../../images/image (1108).png" alt=""><figcaption></figcaption></figure>

Bu durumda **mimarinin başladığı** **ofseti** (`0x18000`) ile **bölüm ofsetini** (0x37DC) **toplarsanız** --> `0x37DC + 0x18000 = 0x1B7DC`

<figure><img src="../../../images/image (701).png" alt=""><figcaption></figcaption></figure>

**Başlık bilgilerini** **komut satırından** şu komutla da alabilirsiniz:

```bash
otool -lv /bin/ls
```

Bu komutla yüklenen yaygın bölümler:

- **`__PAGEZERO`:** Çekirdeğe, **sıfır adresini** **eşlemesini** ve böylece bu adresten **okuma, yazma veya yürütme yapılamamasını** söyler. Yapıdaki maxprot ve minprot değişkenleri, bu sayfada **okuma-yazma-çalıştırma izinlerinin olmadığını** belirtmek için sıfıra ayarlanır.
  - Bu ayırma, **NULL işaretçisi başvurusu çözümleme açıklarını azaltmak** için önemlidir. Bunun nedeni, XNU'nun belleğin ilk sayfasının (yalnızca ilk sayfanın) erişilemez olmasını sağlayan kesin bir sıfır sayfası uygulamasıdır (i386 hariç). Bir ikili dosya, ilk 4k'yı kapsayan küçük bir \_\_PAGEZERO oluşturarak (`-pagezero_size` kullanıp) ve 32 bit belleğin geri kalanını hem kullanıcı hem de çekirdek modunda erişilebilir kılarak bu gereksinimi karşılayabilir.
- **`__TEXT`**: **Çalıştırılabilir** **kod** içerir; **okuma** ve **çalıştırma** izinlerine sahiptir (yazma izni yoktur). Bu segmentin yaygın bölümleri:
  - `__text`: Derlenmiş ikili kod
  - `__const`: Sabit veriler (salt okunur)
  - `__[c/u/os_log]string`: C, Unicode veya os günlük dizgesi sabitleri
  - `__stubs` ve `__stubs_helper`: Dinamik kitaplık yükleme sürecinde kullanılır
  - `__unwind_info`: Yığın çözme verileri.
  - Tüm bu içeriğin imzalı olduğunu, ancak aynı zamanda çalıştırılabilir olarak işaretlendiğini unutmayın (dizelere ayrılmış bölümler gibi bu ayrıcalığa mutlaka ihtiyaç duymayan bölümlerin istismar edilmesi için daha fazla seçenek ortaya çıkarır).
- **`__DATA`**: **Okunabilir** ve **yazılabilir** veriler içerir (çalıştırılabilir değildir).
  - `__got:` Genel Ofset Tablosu
  - `__nl_symbol_ptr`: Tembel olmayan (yükleme sırasında bağlanan) sembol işaretçisi
  - `__la_symbol_ptr`: Tembel (kullanım sırasında bağlanan) sembol işaretçisi
  - `__const`: Salt okunur veri olması gerekir (aslında değil)
  - `__cfstring`: CoreFoundation dizgeleri
  - `__data`: Genel değişkenler (başlatılmış olanlar)
  - `__bss`: Statik değişkenler (başlatılmamış olanlar)
  - `__objc_*` (\_\_objc_classlist, \_\_objc_protolist vb.): Objective-C çalışma zamanı tarafından kullanılan bilgiler
- **`__DATA_CONST`**: \_\_DATA.\_\_const sabit olacağı garanti edilmez (yazma izinleri vardır); diğer işaretçiler ve GOT da öyle. Bu bölüm, `__const`'u, bazı başlatıcıları ve GOT tablosunu (çözümlendikten sonra) `mprotect` kullanarak **salt okunur** hale getirir.
- **`__AUTH` / `__AUTH_CONST`**: Yeni Apple Silicon ikili dosyalarında yaygındır. Bu segmentler, yükleme veya kullanım sırasında doğrulanması gereken işaretçileri tutar (örneğin `__auth_got`). Yeniden bağlama, kanca veya içe aktarma yamalama yöntemi yalnızca eski `__got` / `__la_symbol_ptr` bölümlerini denetliyorsa, modern `arm64e` ikililerindeki gerçek çağrı noktalarını gözden kaçırabilir. Bu bölümler hakkında daha fazla bilgi için [bu sayfaya](../macos-apps-inspecting-debugging-and-fuzzing/objects-in-memory.md) göz atın.
- **`__LINKEDIT`**: Sembol, dizge ve yeniden konumlandırma tablosu girdileri gibi bağlayıcıya (dyld) yönelik bilgileri içerir. `__TEXT` veya `__DATA` içinde bulunmayan içerikler için genel bir kapsayıcıdır ve içeriği diğer yükleme komutlarında açıklanır.
  - dyld bilgileri: Rebase, tembel olmayan/tembel/zayıf bağlama işlem kodları ve dışa aktarma bilgileri
  - Fonksiyon başlangıçları: Fonksiyonların başlangıç adresleri tablosu
  - Kod içindeki veriler: \_\_text içindeki veri adacıkları
  - Sembol Tablosu: İkili dosyadaki semboller
  - Dolaylı Sembol Tablosu: İşaretçi/stub sembolleri
  - Dizge Tablosu
  - Kod İmzası
- **`__OBJC`**: Objective-C çalışma zamanı tarafından kullanılan bilgileri içerir. Bu bilgiler \_\_DATA segmentinde, çeşitli \_\_objc\_\* bölümlerinde de bulunabilir.
- **`__RESTRICT`**: **`__restrict`** adlı tek bir bölüm içeren (bu bölüm de boştur), içeriksiz bir segmenttir; ikili dosya çalıştırılırken DYLD ortam değişkenlerinin yok sayılmasını sağlar.

Kodda görülebileceği üzere, **segmentler bayrakları da destekler** (pek sık kullanılmasalar da):

- `SG_HIGHVM`: Yalnızca çekirdek için (kullanılmıyor)
- `SG_FVMLIB`: Kullanılmıyor
- `SG_NORELOC`: Segmentte yeniden konumlandırma yok
- `SG_PROTECTED_VERSION_1`: Şifreleme. Örneğin Finder tarafından `__TEXT` metin segmentini şifrelemek için kullanılır.

### **`LC_UNIXTHREAD/LC_MAIN`**

**`LC_MAIN`** giriş noktasını **entryoff özniteliğinde** içerir. Yükleme sırasında **dyld** bu değeri (bellekteki) ikili dosyanın **taban adresine** **ekler** , ardından ikili dosyanın kodunun yürütülmesini başlatmak için **bu komuta atlar** .

**`LC_UNIXTHREAD`** , ana iş parçacığı başlarken yazmaçların sahip olması gereken değerleri içerir. Bu özellik artık kullanımdan kaldırılmış olsa da **`dyld`** hâlâ bunu kullanır. Bununla ayarlanan yazmaç değerlerini şu komutla görmek mümkündür:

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


**Macho-O dosyasının kod imzası** hakkında bilgi içerir. Yalnızca **imza blob'una** **işaret eden** bir **ofset** içerir. Bu genellikle dosyanın en sonunda bulunur.\
Bu bölüm hakkında daha fazla bilgiyi [**bu blog yazısında**](https://davedelong.com/blog/2018/01/10/reading-your-own-entitlements/) ve [**bu gist'te**](https://gist.github.com/carlospolop/ef26f8eb9fafd4bc22e69e1a32b81da4).<sup>[[3]](#references)</sup><sup>[[4]](#references)</sup>

### **`LC_ENCRYPTION_INFO[_64]`**

İkili dosya şifrelemesini destekler. Ancak elbette, bir saldırgan süreci ele geçirmeyi başarırsa belleği şifrelenmemiş hâlde dökebilir.

### **`LC_LOAD_DYLINKER`**

Paylaşılan kitaplıkları süreç adres alanına eşleyen **dinamik bağlayıcı yürütülebilir dosyasının yolunu** içerir. **Değer her zaman `/usr/lib/dyld` olarak ayarlanır**. macOS'te dylib eşlemesinin çekirdek kipinde değil, **kullanıcı kipinde** gerçekleştiğini belirtmek önemlidir.

### **`LC_IDENT`**

Kullanımdan kalkmıştır; ancak panik durumunda döküm oluşturacak şekilde yapılandırıldığında Mach-O çekirdek dökümü oluşturulur ve çekirdek sürümü `LC_IDENT` komutunda ayarlanır.

### **`LC_UUID`**

Rastgele UUID. Tek başına pek bir işe yaramaz; ancak XNU bunu sürece ilişkin diğer bilgilerle birlikte önbelleğe alır. Çökme raporlarında kullanılabilir.

### **`LC_BUILD_VERSION`**

Modern ikili dosyalarda genellikle **hedef platformu**, **minimum işletim sistemi sürümünü**, **SDK sürümünü** ve isteğe bağlı olarak bu dilimi derlemek için kullanılan **araç sürümlerini** bildiren bu komut bulunur. Saldırı analizi/tersine mühendislik açısından bu, bir örneğin nasıl derlendiğini belirlemek ve bir dilimin farklı bir SDK veya dağıtım hedefiyle derlendiği tuhaf evrensel ikili dosyaları hızla fark etmek için çok kullanışlıdır. Eski ikili dosyalarda bunun yerine hâlâ `LC_VERSION_MIN_*` kullanılıyor olabilir.

```bash
vtool -show-build /bin/ls
otool -l /bin/ls | grep -A 8 LC_BUILD_VERSION
```

### **`LC_DYLD_ENVIRONMENT`**

Süreç çalıştırılmadan önce dyld'ye ortam değişkenleri bildirmeyi sağlar. Bu oldukça tehlikeli olabilir; çünkü sürecin içinde gelişigüzel kod çalıştırılmasına olanak tanıyabilir. Bu nedenle bu yükleme komutu yalnızca `#define SUPPORT_LC_DYLD_ENVIRONMENT` ile derlenmiş dyld'de kullanılır ve işlemeyi, yükleme yollarını belirten `DYLD_..._PATH` biçimindeki değişkenlerle sınırlar.

### <span class="translation-source-anchor" id="lc_dyld_exports_trie-and-lc_dyld_chained_fixups"></span>**`LC_DYLD_EXPORTS_TRIE` ve `LC_DYLD_CHAINED_FIXUPS`**

Yeni araç zincirleri, yalnızca eski `LC_DYLD_INFO[_ONLY]` işlem kodlarına güvenmek yerine dışa aktarma/bağlama/yeniden konumlandırma üst verilerini sıklıkla bu komutlarda saklar. Her ikisi de **`__LINKEDIT`** içine işaret eden `linkedit_data_command` girdileridir:

- **`LC_DYLD_EXPORTS_TRIE`**: Görüntünün dışa aktardığı sembolleri içeren kompakt trie.
- **`LC_DYLD_CHAINED_FIXUPS`**: dyld'nin yeniden konumlandırmaları ve bağlamaları uygulamak için kullandığı, her segmente özgü düzeltme zincirleri. Apple Silicon'da birçok modern kimliği doğrulanmış işaretçi düzeltmesiyle de burada karşılaşırsınız.

Bu üst veriler; içe/dışa aktarımları yeniden oluştururken, `@rpath` ile yüklenen bir bağımlılığın neden o şekilde çözümlendiğini anlamaya çalışırken veya modern bir `arm64e` hedefinde bir kanca/yeniden bağlama girişiminin neden başarısız olduğunu araştırırken çok kullanışlıdır. `dyld_info`, diskte bağımsız dosyalar olarak bulunmayan **yalnızca önbellekte bulunan dylib yolları** için de kullanılabilir. Birçok sistem kitaplığının yalnızca paylaşılan önbellekte bulunduğu modern macOS'te bu çok işe yarar.<sup>[[2]](#references)</sup>

```bash
dyld_info -arch arm64e -exports -fixup_chains -fixup_chain_details /bin/ls
```

### **`LC_FILESET_ENTRY`**

Bu modern yükleme komutu en çok **çekirdek koleksiyonlarını / kernelcache tarzı dosya kümelerini** incelerken önem taşır. Tek başına bir görüntüyü temsil etmek yerine, dış Mach-O bir kapsayıcı görevi görür ve her `LC_FILESET_ENTRY`, kendine ait yol benzeri bir **giriş kimliği**, VM adresi ve dosya ofseti bulunan gömülü bir Mach-O'ya işaret eder. Modern macOS/iOS çekirdek bileşenlerini tersine mühendislikle inceliyorsanız bu komut, üst düzey kapsayıcı ile çıkarmak veya ayrıştırmak istediğiniz asıl görüntü arasında genellikle köprü görevi görür.

```bash
otool -l /System/Library/KernelCollections/BootKernelExtensions.kc | grep -A 6 LC_FILESET_ENTRY
```

Pratik çıkarma iş akışları için [macOS çekirdek uzantıları ve kernelcache hakkındaki şu diğer sayfaya](../mac-os-architecture/macos-kernel-extensions.md) göz atın.

### **`LC_LOAD_DYLIB`**

Bu yükleme komutu, **dinamik** bir **kitaplık** bağımlılığını tanımlar; bu bağımlılık, **yükleyiciye** (dyld) söz konusu kitaplığı **yükleyip bağlaması** için **talimat verir** . Mach-O ikili dosyasının gerektirdiği **her kitaplık için** bir `LC_LOAD_DYLIB` yükleme komutu bulunur.

- Bu yükleme komutu, **`dylib_command`** türünde bir yapıdır (gerçek bağımlı dinamik kitaplığı açıklayan bir dylib yapısı içerir):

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

![LC DYLD ENVIRONMENT - LC LOAD DYLIB: uint32 t uyumluluk sürümü; / kitaplığın uyumluluk sürüm numarası /](<../../../images/image (486).png>)

Bu bilgiyi CLI üzerinden de alabilirsiniz:

```bash
otool -L /bin/ls
/bin/ls:
	/usr/lib/libutil.dylib (compatibility version 1.0.0, current version 1.0.0)
	/usr/lib/libncurses.5.4.dylib (compatibility version 5.4.0, current version 5.4.0)
	/usr/lib/libSystem.B.dylib (compatibility version 1.0.0, current version 1319.0.0)
```

Kötü amaçlı yazılımla ilişkili olabilecek bazı kitaplıklar:

- **DiskArbitration**: USB sürücülerini izleme
- **AVFoundation:** Ses ve video yakalama
- **CoreWLAN**: Wi-Fi taramaları.

> [!TIP]
> Bir Mach-O ikilisi, **birden fazla** **kurucu** içerebilir; bunlar **LC_MAIN** içinde belirtilen adresten **önce** **çalıştırılır**.\
> Herhangi bir kurucunun ofsetleri, **\_\_mod_init_func** bölümünde, **\_\_DATA_CONST** segmentinde tutulur.

## <span class="translation-source-anchor" id="mach-o-data"></span>**Mach-O verileri**

Dosyanın temelinde, yükleme komutları bölgesinde tanımlandığı gibi birkaç segmentten oluşan veri bölgesi bulunur. **Her segmentte çeşitli veri bölümleri barındırılabilir** ve her bölüm, belirli bir türe ait **kod veya verileri barındırır** .

> [!TIP]
> Veriler, temel olarak **LC_SEGMENTS_64** yükleme komutları tarafından yüklenen tüm **bilgileri** içeren kısımdır.

![https://www.oreilly.com/api/v2/epubs/9781785883378/files/graphics/B05055_02_38.jpg](<../../../images/image (507) (3).png>)

Bunlar şunları içerir:

- **İşlev tablosu:** Program işlevleri hakkındaki bilgileri içerir.
- **Sembol tablosu**: İkilinin kullandığı harici işlevler hakkındaki bilgileri içerir.
- Ayrıca dahili işlevleri, değişken adlarını ve daha fazlasını da içerebilir.

Bunu kontrol etmek için [**Mach-O Görünümü**](https://sourceforge.net/projects/machoview/) aracını kullanabilirsiniz:

<figure><img src="../../../images/image (1120).png" alt=""><figcaption></figcaption></figure>

Ya da CLI üzerinden:

```bash
size -m /bin/ls
```

### <span class="translation-source-anchor" id="appended-data-and-reverse-parsed-overlays"></span>Eklenmiş veriler ve tersine ayrıştırılmış katmanlar

Bir yükleyici, yapılandırmayı adlandırılmış bir Mach-O bölümü yerine eklenmiş verilerde tutabilir. Ardından bir tersine ayrıştırıcı, bir son işaretçisini referans noktası alır, hemen öncesinde saklanan boyutu okur ve bu değeri kullanarak önceki blob'un konumunu bulup şifresini çözer. Gözlemlenen bir evrensel yükleyici, XOR ile şifrelenmiş indirici URL'si için bu düzeni kullanıyordu:<sup>[[6]](#references)</sup>

```text
[XOR-encrypted URL][8-byte ciphertext length][SONOMAC1]
```

Bilinmeyen bir ikiliyi tersine incelerken, tanınabilir son işaretçilerinin çevresindeki baytları inceleyin ve dizelerin veya yapılandırmanın bir yükleme komutu bölümüne ait olduğunu varsaymadan önce geriye doğru yapılan her boyut hesaplamasını izleyin. İşaretçi ve XOR anahtarı örneğe özgüdür; yeniden kullanılabilir teknik, kendi kendini tanımlayan son ektir.

## <span class="translation-source-anchor" id="objective-c-common-sections"></span>Objective-C Yaygın Bölümleri

Segmentul `__TEXT` (r-x):

- `__objc_classname`: Numele claselor (șiruri)
- `__objc_methname`: Numele metodelor (șiruri)
- `__objc_methtype`: Tipurile metodelor (șiruri)

Segmentul `__DATA` (rw-):

- `__objc_classlist`: Pointeri către toate clasele Objective-C
- `__objc_nlclslist`: Pointeri către clasele Objective-C Non-Lazy
- `__objc_catlist`: Pointer către categorii
- `__objc_nlcatlist`: Pointer către categorii Non-Lazy
- `__objc_protolist`: Lista protocoalelor
- `__objc_const`: Date constante
- `__objc_imageinfo`, `__objc_selrefs`, `objc__protorefs`...

Ayrıca bkz.: [Yansıtmalı Mach-O Yükleme](../macos-proces-abuse/reflective-mach-o-loading.md#activating-objective-c-metadata).

## <span class="translation-source-anchor" id="swift"></span>Hızlı

- `_swift_typeref`, `_swift3_capture`, `_swift3_assocty`, `_swift3_types, _swift3_proto`, `_swift3_fieldmd`, `_swift3_builtin`, `_swift3_reflstr`



## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [Secțiunile Mach-O nu sunt atât de simple pe cât ai putea crede](https://objective-see.org/blog/blog_0x80.html)
- [2] [Pagina de manual dyld_info(1)](https://keith.github.io/xcode-man-pages/dyld_info.1.html)
- [3] [Cum să-ți citești propriile entitlements](https://davedelong.com/blog/2018/01/10/reading-your-own-entitlements/)
- [4] [carlospolop/machoreader.py (kod parçası)](https://gist.github.com/carlospolop/ef26f8eb9fafd4bc22e69e1a32b81da4)
- [5] [Apple Open Source - Mach-O `fat.h` și `loader.h`](https://github.com/apple-oss-distributions/xnu/tree/main/EXTERNAL_HEADERS/mach-o)
- [6] [Kaspersky Securelist - O nouă versiune a programului de furt de date MacSync pentru macOS vizează pasionații de criptomonede și dezvoltatorii](https://securelist.com/macsync-new-version/121383/)
- [7] [Arta malware-ului pentru Mac, volumul 2 — Analizarea binarelor](https://taomm.org/vol2/pdfs/CH%202%20Parsing%20Binaries.pdf)
- [8] [Apple Developer — TN3126: În interiorul semnării codului: hash-uri](https://developer.apple.com/documentation/technotes/tn3126-inside-code-signing-hashes.md)
- [9] [Apple Developer — Permiterea și blocarea aplicațiilor și a binarelor](https://developer.apple.com/documentation/devicemanagement/allowing-and-denying-apps-and-binaries.md)
{{#include ../../../banners/hacktricks-training.md}}
