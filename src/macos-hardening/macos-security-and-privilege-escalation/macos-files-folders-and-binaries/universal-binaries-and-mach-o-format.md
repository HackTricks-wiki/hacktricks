# <span class="translation-source-anchor" id="macos-universal-binaries--mach-o-format"></span>macOS Universal बाइनरी और Mach-O फ़ॉर्मैट

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>मूल जानकारी

macOS **Mach-O** निष्पादन फ़ॉर्मैट का उपयोग करता है। **यूनिवर्सल**, या फ़ैट, बाइनरी में एक ही फ़ाइल में कई आर्किटेक्चर-विशिष्ट Mach-O स्लाइस होते हैं। Apple के ओपन-सोर्स `fat.h` और `loader.h` हेडर इस पृष्ठ पर वर्णित संरचनाओं और स्थिरांकों को परिभाषित करते हैं। <sup>[[5]](#references)</sup>

Mach-O इमेज इनसे मिलकर बनी होती है:

- हेडर
- लोड कमांड
- डेटा

![https://alexdremov.me/content/images/2022/10/6XLCD.gif](<../../../images/image (470).png>)

## <span class="translation-source-anchor" id="fat-header"></span>फ़ैट हेडर

फ़ाइल खोजने के लिए यह चलाएँ: `mdfind fat.h | grep -i mach-o | grep -E "fat.h$"`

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

हेडर में **मैजिक** बाइट्स होते हैं, जिनके बाद फ़ाइल में **शामिल** **आर्क्स** की **संख्या** (`nfat_arch`) होती है, और हर आर्क में एक `fat_arch` स्ट्रक्चर होता है।

इसे इस तरह जाँचें:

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

या [Mach-O View](https://sourceforge.net/projects/machoview/) टूल का उपयोग करके:

<figure><img src="../../../images/image (1094).png" alt=""><figcaption></figcaption></figure>

जैसा कि आप सोच रहे होंगे, आम तौर पर 2 आर्किटेक्चर के लिए कंपाइल की गई यूनिवर्सल बाइनरी का आकार, केवल 1 आर्क के लिए कंपाइल की गई बाइनरी के आकार से **दोगुना होता है**।

> [!TIP]
> मैलवेयर या संदिग्ध ऐप्स की जाँच करते समय, `file` द्वारा "सबसे उपयुक्त" आर्किटेक्चर बताए जाने पर ही न रुकें। यूनिवर्सल बाइनरी हर स्लाइस में अलग-अलग इंपोर्ट, लोड कमांड या कंपाइलर मेटाडेटा छिपा सकती है, इसलिए पहले **सभी** स्लाइस की सूची बनाएँ और फिर हर एक की अलग से जाँच करें:

```bash
BIN=/path/to/bin
lipo -archs "$BIN"
for A in $(lipo -archs "$BIN"); do
  lipo -thin "$A" "$BIN" -output "/tmp/$(basename "$BIN").$A"
  otool -hv "/tmp/$(basename "$BIN").$A"
  otool -l "/tmp/$(basename "$BIN").$A" | egrep 'LC_BUILD_VERSION|LC_LOAD_DYLIB|LC_RPATH|LC_DYLD_CHAINED_FIXUPS|LC_CODE_SIGNATURE'
done
```

हाल के macOS SDK में `<mach-o/utils.h>` के अंतर्गत `macho_for_each_slice()` और `macho_best_slice()` भी उपलब्ध हैं। Apple Silicon पर, macOS 15 से पहले `macho_best_slice()` किसी चल सकने वाली तृतीय-पक्ष `arm64` बाइनरी के लिए गलती से `EBADARCH` लौटा सकता था; macOS 15 में API को ठीक कर दिया गया। हर स्लाइस की सूची बनाने के लिए `macho_for_each_slice()` या `lipo -archs` का उपयोग करें। सर्वश्रेष्ठ-स्लाइस खोज विफल होने को इस बात का प्रमाण न मानें कि कोई भी स्लाइस नहीं चल सकती।<sup>[[1]](#references)[[7]](#references)</sup>

### <span class="translation-source-anchor" id="compare-code-signatures-across-slices"></span>स्लाइसों के कोड हस्ताक्षरों की तुलना करें

यूनिवर्सल बाइनरी के हर आर्किटेक्चर की अपनी CodeDirectory और CDHash होती है। हस्ताक्षरित एक्ज़ीक्यूटेबल या विशेषाधिकार-प्राप्त हेल्पर का ऑडिट करते समय, **हर स्लाइस के हस्ताक्षर** की जाँच करें। अलग CDHash होना सामान्य है; इसके बजाय हस्ताक्षर करने वाली पहचान, CodeDirectory फ़्लैग और एंटाइटलमेंट की तुलना करें।<sup>[[8]](#references)</sup>

CDHash से मेल खाने वाली नीतियों में, एक हैश केवल एक आर्किटेक्चर-विशिष्ट निष्पादन पथ की पहचान करता है। Apple स्लाइसों की सूची बनाने और हर एक की जाँच के लिए `codesign --arch` का उपयोग करने की अनुशंसा करता है।<sup>[[9]](#references)</sup>

```bash
BIN=/path/to/executable
for A in $(lipo -archs "$BIN"); do
  printf "\n== %s ==\n" "$A"
  codesign -dvvv --arch "$A" "$BIN" 2>&1
  codesign -d --entitlements - --arch "$A" "$BIN"
done
```

हस्ताक्षर की संरचना और सत्यापन के विवरण के लिए, [macOS कोड साइनिंग](../macos-security-protections/macos-code-signing.md) देखें।

## <span class="translation-source-anchor" id="mach-o-header"></span>**Mach-O हेडर**

हेडर में फ़ाइल की बुनियादी जानकारी होती है, जैसे इसे Mach-O फ़ाइल के रूप में पहचानने वाले मैजिक बाइट्स और लक्ष्य आर्किटेक्चर की जानकारी। इसे यहाँ ढूँढ़ें: `mdfind loader.h | grep -i mach-o | grep -E "loader.h$"`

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

### <span class="translation-source-anchor" id="mach-o-file-types"></span>Mach-O फ़ाइल प्रकार

अलग-अलग फ़ाइल प्रकार होते हैं, जिन्हें आप [**उदाहरण के लिए यहाँ स्रोत कोड में**](https://opensource.apple.com/source/xnu/xnu-2050.18.24/EXTERNAL_HEADERS/mach-o/loader.h) परिभाषित देख सकते हैं। सबसे महत्वपूर्ण प्रकार हैं:

- `MH_OBJECT`: स्थानांतरित किया जा सकने वाला ऑब्जेक्ट फ़ाइल (कंपाइलेशन के मध्यवर्ती उत्पाद, अभी निष्पादन योग्य नहीं)।
- `MH_EXECUTE`: निष्पादन योग्य फ़ाइलें।
- `MH_FVMLIB`: फ़िक्स्ड VM लाइब्रेरी फ़ाइल।
- `MH_CORE`: कोड डंप
- `MH_PRELOAD`: प्रीलोड की गई निष्पादन योग्य फ़ाइल (अब XNU में समर्थित नहीं)
- `MH_DYLIB`: डायनेमिक लाइब्रेरीज़
- `MH_DYLINKER`: डायनेमिक लिंकर
- `MH_BUNDLE`: "प्लगइन फ़ाइलें"। gcc में -bundle का उपयोग करके जनरेट की जाती हैं और `NSBundle` या `dlopen` द्वारा स्पष्ट रूप से लोड की जाती हैं।
- `MH_DSYM`: साथी `.dSYM` फ़ाइल (डिबगिंग के लिए प्रतीकों वाली फ़ाइल)।
- `MH_KEXT_BUNDLE`: कर्नेल एक्सटेंशन।

```bash
# Checking the mac header of a binary
otool -arch arm64e -hv /bin/ls
Mach header
      magic  cputype cpusubtype  caps    filetype ncmds sizeofcmds      flags
MH_MAGIC_64    ARM64          E USR00     EXECUTE    19       1728   NOUNDEFS DYLDLINK TWOLEVEL PIE
```

या [Mach-O View](https://sourceforge.net/projects/machoview/) का उपयोग करके:

<figure><img src="../../../images/image (1133).png" alt=""><figcaption></figcaption></figure>

## <span class="translation-source-anchor" id="mach-o-flags"></span>**Mach-O फ़्लैग**

स्रोत कोड में लाइब्रेरी लोड करने के लिए उपयोगी कई फ़्लैग भी परिभाषित हैं:

- `MH_NOUNDEFS`: कोई अपरिभाषित संदर्भ नहीं (पूरी तरह लिंक किया गया)
- `MH_DYLDLINK`: Dyld लिंकिंग
- `MH_PREBOUND`: डायनेमिक संदर्भ पहले से बाउंड हैं।
- `MH_SPLIT_SEGS`: फ़ाइल r/o और r/w सेगमेंट में विभाजित होती है।
- `MH_WEAK_DEFINES`: बाइनरी में कमज़ोर परिभाषित प्रतीक हैं
- `MH_BINDS_TO_WEAK`: बाइनरी कमज़ोर प्रतीकों का उपयोग करती है
- `MH_ALLOW_STACK_EXECUTION`: स्टैक को निष्पादन योग्य बनाएं
- `MH_NO_REEXPORTED_DYLIBS`: लाइब्रेरी में LC_REEXPORT कमांड नहीं हैं
- `MH_PIE`: स्थान-स्वतंत्र निष्पादन योग्य
- `MH_HAS_TLV_DESCRIPTORS`: थ्रेड लोकल वेरिएबल वाला एक सेक्शन मौजूद है
- `MH_NO_HEAP_EXECUTION`: हीप/डेटा पेजों का निष्पादन नहीं
- `MH_HAS_OBJC`: बाइनरी में oBject-C सेक्शन हैं
- `MH_SIM_SUPPORT`: सिम्युलेटर समर्थन
- `MH_DYLIB_IN_CACHE`: साझा लाइब्रेरी कैश में मौजूद dylib/frameworks पर उपयोग किया जाता है।

## <span class="translation-source-anchor" id="mach-o-load-commands"></span>**Mach-O लोड कमांड**

**मेमोरी में फ़ाइल का लेआउट** यहाँ निर्दिष्ट किया जाता है, जिसमें **सिंबल टेबल का स्थान**, निष्पादन शुरू होने पर मुख्य थ्रेड का संदर्भ, और आवश्यक **साझा लाइब्रेरी** का विवरण शामिल है। बाइनरी को मेमोरी में लोड करने की प्रक्रिया के बारे में डायनेमिक लोडर **(dyld)** को निर्देश दिए जाते हैं।

यहाँ **load_command** संरचना का उपयोग किया जाता है, जिसे उल्लिखित **`loader.h`** में परिभाषित किया गया है:

```objectivec
struct load_command {
        uint32_t cmd;           /* type of load command */
        uint32_t cmdsize;       /* total size of command in bytes */
};
```

लगभग **50 अलग-अलग प्रकार के लोड कमांड** हैं, जिन्हें सिस्टम अलग-अलग तरीके से संभालता है। सबसे आम हैं: `LC_SEGMENT_64`, `LC_LOAD_DYLINKER`, `LC_MAIN`, `LC_LOAD_DYLIB`, और `LC_CODE_SIGNATURE`।

### **LC_SEGMENT/LC_SEGMENT_64**

> [!TIP]
> मूलतः, इस प्रकार का लोड कमांड परिभाषित करता है कि बाइनरी निष्पादित होने पर डेटा सेक्शन में दिए गए ऑफ़सेट के अनुसार **\_\_TEXT** (निष्पादन योग्य कोड) और **\_\_DATA** (प्रक्रिया के लिए डेटा) **सेगमेंट** कैसे लोड किए जाएँ। बाइनरी निष्पादित होने पर **डेटा सेक्शन में दिए गए ऑफ़सेट** के अनुसार।

ये कमांड ऐसे **सेगमेंट परिभाषित** करते हैं, जिन्हें प्रक्रिया के निष्पादित होने पर उसके **वर्चुअल मेमोरी स्पेस** में **मैप** किया जाता है।

**अलग-अलग प्रकार** के सेगमेंट होते हैं, जैसे **\_\_TEXT** सेगमेंट, जिसमें प्रोग्राम का निष्पादन योग्य कोड होता है, और **\_\_DATA** सेगमेंट, जिसमें प्रक्रिया द्वारा उपयोग किया जाने वाला डेटा होता है। ये **सेगमेंट Mach-O फ़ाइल के डेटा सेक्शन में स्थित होते हैं**।

**हर सेगमेंट** को आगे कई **सेक्शन** में **विभाजित** किया जा सकता है। **लोड कमांड संरचना** में संबंधित सेगमेंट के भीतर **इन सेक्शनों** के बारे में **जानकारी** होती है।

हेडर में सबसे पहले आपको **सेगमेंट हेडर** मिलता है:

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

सेगमेंट हेडर का उदाहरण:

<figure><img src="../../../images/image (1126).png" alt=""><figcaption></figcaption></figure>

यह हेडर उन सेक्शनों की **संख्या परिभाषित करता है जिनके हेडर इसके बाद आते हैं** :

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

**सेक्शन हेडर** का उदाहरण:

<figure><img src="../../../images/image (1108).png" alt=""><figcaption></figcaption></figure>

यदि आप **सेक्शन ऑफ़सेट** (0x37DC) + उस **ऑफ़सेट** को **जोड़ते** हैं जहाँ **आर्क शुरू होता है**, इस मामले में `0x18000` --> `0x37DC + 0x18000 = 0x1B7DC`

<figure><img src="../../../images/image (701).png" alt=""><figcaption></figcaption></figure>

कमांड लाइन से भी **हेडर की जानकारी** **प्राप्त** की जा सकती है:

```bash
otool -lv /bin/ls
```

इस cmd द्वारा लोड किए जाने वाले सामान्य सेगमेंट:

- **`__PAGEZERO`:** यह कर्नेल को **शून्य पते** को **मैप** करने का निर्देश देता है, ताकि उसे **पढ़ा, लिखा या निष्पादित न किया जा सके**। संरचना में maxprot और minprot वेरिएबल शून्य पर सेट किए जाते हैं, जो दर्शाता है कि **इस पेज पर पढ़ने-लिखने-निष्पादित करने के कोई अधिकार नहीं हैं**।
  - यह आवंटन **NULL पॉइंटर डिरेफ़रेंस की कमज़ोरियों को कम करने** के लिए महत्वपूर्ण है। ऐसा इसलिए है क्योंकि XNU एक हार्ड पेज ज़ीरो लागू करता है, जो सुनिश्चित करता है कि मेमोरी का पहला पेज (केवल पहला) पहुंच से बाहर हो (i386 को छोड़कर)। कोई बाइनरी पहले 4k को कवर करने के लिए एक छोटा \_\_PAGEZERO (`-pagezero_size` का उपयोग करके) तैयार करके और 32-बिट मेमोरी के बाकी हिस्से को उपयोगकर्ता और कर्नेल, दोनों मोड में सुलभ रखकर इस आवश्यकता को पूरा कर सकती है।
- **`__TEXT`**: इसमें **निष्पादन योग्य** **कोड** होता है, जिसे **पढ़ने** और **निष्पादित करने** की अनुमतियाँ होती हैं (लिखने की अनुमति नहीं)**।** इस सेगमेंट के सामान्य सेक्शन:
  - `__text`: संकलित बाइनरी कोड
  - `__const`: स्थिर डेटा (केवल पढ़ने योग्य)
  - `__[c/u/os_log]string`: C, Unicode या os लॉग स्ट्रिंग स्थिरांक
  - `__stubs` और `__stubs_helper`: डायनेमिक लाइब्रेरी लोडिंग प्रक्रिया के दौरान उपयोग किए जाते हैं
  - `__unwind_info`: स्टैक अनवाइंड डेटा।
  - ध्यान दें कि यह सारी सामग्री हस्ताक्षरित है, लेकिन निष्पादन योग्य के रूप में भी चिह्नित है (जिससे उन सेक्शनों के शोषण के अधिक विकल्प बनते हैं जिन्हें इस विशेषाधिकार की आवश्यकता नहीं होती, जैसे स्ट्रिंग के लिए समर्पित सेक्शन)।
- **`__DATA`**: इसमें ऐसा डेटा होता है जो **पढ़ने योग्य** और **लिखने योग्य** होता है (निष्पादन योग्य नहीं)**।**
  - `__got:` ग्लोबल ऑफ़सेट टेबल
  - `__nl_symbol_ptr`: नॉन-लेज़ी (लोड होने पर बाइंड) सिंबल पॉइंटर
  - `__la_symbol_ptr`: लेज़ी (उपयोग के समय बाइंड) सिंबल पॉइंटर
  - `__const`: डेटा केवल पढ़ने योग्य होना चाहिए (वास्तव में नहीं)
  - `__cfstring`: CoreFoundation स्ट्रिंग्स
  - `__data`: ग्लोबल वेरिएबल (जिन्हें प्रारंभ किया गया है)
  - `__bss`: स्टैटिक वेरिएबल (जिन्हें प्रारंभ नहीं किया गया है)
  - `__objc_*` (\_\_objc_classlist, \_\_objc_protolist, आदि): Objective-C रनटाइम द्वारा उपयोग की जाने वाली जानकारी
- **`__DATA_CONST`**: \_\_DATA.\_\_const के स्थिर होने की गारंटी नहीं है (लिखने की अनुमतियाँ), और न ही अन्य पॉइंटर तथा GOT स्थिर हैं। यह सेक्शन `__const`, कुछ इनिशियलाइज़र और GOT टेबल (रिज़ॉल्व होने के बाद) को `mprotect` का उपयोग करके **केवल-पढ़ने योग्य** बनाता है।
- **`__AUTH` / `__AUTH_CONST`**: हाल के Apple Silicon बाइनरी में आम है। इन सेगमेंट में ऐसे पॉइंटर होते हैं जिन्हें लोड या उपयोग के समय प्रमाणित करना आवश्यक है (उदाहरण के लिए `__auth_got`)। अगर कोई रीबाइंडिंग, हुक या इम्पोर्ट-पैचिंग तरकीब केवल पुराने `__got` / `__la_symbol_ptr` सेक्शन की जाँच करती है, तो वह आधुनिक `arm64e` बाइनरी में वास्तविक कॉल साइटों को चूक सकती है। इन सेक्शन के बारे में अधिक जानकारी के लिए [यह पृष्ठ](../macos-apps-inspecting-debugging-and-fuzzing/objects-in-memory.md) देखें।
- **`__LINKEDIT`**: इसमें लिंकर (dyld) के लिए जानकारी होती है, जैसे सिंबल, स्ट्रिंग और रिलॉकेशन टेबल की प्रविष्टियाँ। यह ऐसी सामग्री के लिए एक सामान्य कंटेनर है जो `__TEXT` या `__DATA` में नहीं होती, और इसकी सामग्री का वर्णन अन्य लोड कमांड में किया जाता है।
  - dyld जानकारी: रीबेस, नॉन-लेज़ी/लेज़ी/वीक बाइंडिंग ऑपकोड और एक्सपोर्ट जानकारी
  - फ़ंक्शन स्टार्ट: फ़ंक्शन के शुरुआती पतों की तालिका
  - कोड में डेटा: \_\_text में डेटा आइलैंड
  - सिंबल तालिका: बाइनरी में सिंबल
  - इनडायरेक्ट सिंबल तालिका: पॉइंटर/स्टब सिंबल
  - स्ट्रिंग तालिका
  - कोड सिग्नेचर
- **`__OBJC`**: इसमें Objective-C रनटाइम द्वारा उपयोग की जाने वाली जानकारी होती है। हालाँकि यह जानकारी \_\_DATA सेगमेंट में, विभिन्न \_\_objc\_\* सेक्शन के भीतर भी मिल सकती है।
- **`__RESTRICT`**: यह ऐसा सेगमेंट है जिसमें कोई सामग्री नहीं होती और इसमें **`__restrict`** नाम का एक ही सेक्शन होता है (यह भी खाली होता है)। यह सुनिश्चित करता है कि बाइनरी चलाते समय DYLD पर्यावरणीय चरों को अनदेखा किया जाए।

जैसा कि कोड में देखा जा सकता है, **सेगमेंट फ़्लैग भी समर्थित करते हैं** (हालाँकि उनका बहुत अधिक उपयोग नहीं होता):

- `SG_HIGHVM`: केवल कोर (उपयोग नहीं किया जाता)
- `SG_FVMLIB`: उपयोग नहीं किया जाता
- `SG_NORELOC`: सेगमेंट में कोई रिलॉकेशन नहीं है
- `SG_PROTECTED_VERSION_1`: एन्क्रिप्शन। उदाहरण के लिए, Finder इसका उपयोग टेक्स्ट `__TEXT` सेगमेंट को एन्क्रिप्ट करने के लिए करता है।

### **`LC_UNIXTHREAD/LC_MAIN`**

**`LC_MAIN`** में एंट्रीपॉइंट **entryoff एट्रिब्यूट** में होता है। लोड के समय, **dyld** बस इस मान को (मेमोरी में मौजूद) बाइनरी के **बेस** में **जोड़ता** है, फिर बाइनरी के कोड का निष्पादन शुरू करने के लिए इस निर्देश पर **जंप** करता है।

**`LC_UNIXTHREAD`** में वे मान होते हैं जो मुख्य थ्रेड शुरू होने पर रजिस्टरों में होने चाहिए। यह पहले ही अप्रचलित हो चुका है, लेकिन **`dyld`** अब भी इसका उपयोग करता है। इसके द्वारा सेट किए गए रजिस्टरों के मान देखना संभव है:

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


इसमें **Mach-O फ़ाइल के कोड सिग्नेचर** के बारे में जानकारी होती है। इसमें केवल एक **ऑफ़सेट** होता है जो **सिग्नेचर ब्लॉब** की ओर **संकेत करता है**। यह आमतौर पर फ़ाइल के बिल्कुल अंत में होता है।\
इस अनुभाग के बारे में अधिक जानकारी आपको [**इस ब्लॉग पोस्ट**](https://davedelong.com/blog/2018/01/10/reading-your-own-entitlements/) और [**इस gist**](https://gist.github.com/carlospolop/ef26f8eb9fafd4bc22e69e1a32b81da4) में मिल सकती है।<sup>[[3]](#references)</sup><sup>[[4]](#references)</sup>

### **`LC_ENCRYPTION_INFO[_64]`**

बाइनरी एन्क्रिप्शन के लिए समर्थन। हालांकि, ज़ाहिर है, यदि कोई हमलावर प्रक्रिया से समझौता करने में सफल हो जाता है, तो वह मेमोरी को अनएन्क्रिप्टेड रूप में डंप कर सकेगा।

### **`LC_LOAD_DYLINKER`**

इसमें **डायनेमिक लिंकर एक्ज़ीक्यूटेबल का पाथ** होता है, जो साझा लाइब्रेरीज़ को प्रक्रिया के एड्रेस स्पेस में मैप करता है। **मान हमेशा `/usr/lib/dyld` पर सेट होता है**। यह ध्यान देना महत्वपूर्ण है कि macOS में dylib मैपिंग **यूज़र मोड** में होती है, कर्नेल मोड में नहीं।

### **`LC_IDENT`**

अप्रचलित है, लेकिन पैनिक होने पर डंप बनाने के लिए कॉन्फ़िगर किए जाने पर Mach-O कोर डंप बनाया जाता है और कर्नेल संस्करण `LC_IDENT` कमांड में सेट होता है।

### **`LC_UUID`**

रैंडम UUID। इसका अपने आप में कोई खास उपयोग नहीं है, लेकिन XNU इसे प्रक्रिया की बाकी जानकारी के साथ कैश करता है। इसका उपयोग क्रैश रिपोर्ट में किया जा सकता है।

### **`LC_BUILD_VERSION`**

आधुनिक बाइनरी आमतौर पर इस कमांड का उपयोग **लक्ष्य प्लेटफ़ॉर्म**, **न्यूनतम OS संस्करण**, **SDK संस्करण** और वैकल्पिक रूप से उस स्लाइस को बनाने के लिए इस्तेमाल किए गए **टूल संस्करणों** की घोषणा करने के लिए करती हैं। ऑफ़ेंसिव/रिवर्सिंग के नज़रिए से, यह जानने के लिए बहुत उपयोगी है कि कोई सैंपल कैसे बनाया गया था और ऐसे अजीब यूनिवर्सल बाइनरी को तुरंत पहचानने के लिए, जिनके एक स्लाइस को अलग SDK या डिप्लॉयमेंट टारगेट के साथ कंपाइल किया गया हो। पुरानी बाइनरी इसके बजाय `LC_VERSION_MIN_*` का उपयोग कर सकती हैं।

```bash
vtool -show-build /bin/ls
otool -l /bin/ls | grep -A 8 LC_BUILD_VERSION
```

### **`LC_DYLD_ENVIRONMENT`**

यह dyld को प्रक्रिया निष्पादित होने से पहले पर्यावरण चर निर्दिष्ट करने की अनुमति देता है। यह बहुत ख़तरनाक हो सकता है, क्योंकि इससे प्रक्रिया के भीतर मनमाना कोड निष्पादित किया जा सकता है। इसलिए यह लोड कमांड केवल `#define SUPPORT_LC_DYLD_ENVIRONMENT` के साथ बने dyld में इस्तेमाल होता है और आगे इसकी प्रक्रिया को केवल लोड पाथ निर्दिष्ट करने वाले `DYLD_..._PATH` रूप के चरों तक सीमित करता है।

### <span class="translation-source-anchor" id="lc_dyld_exports_trie-and-lc_dyld_chained_fixups"></span>**`LC_DYLD_EXPORTS_TRIE` और `LC_DYLD_CHAINED_FIXUPS`**

हाल के टूलचेन अक्सर पुराने `LC_DYLD_INFO[_ONLY]` ऑपकोड पर निर्भर रहने के बजाय, एक्सपोर्ट/बाइंड/रीबेस मेटाडेटा को इन कमांड में रखते हैं। दोनों `linkedit_data_command` एंट्रीज़ हैं, जो **`__LINKEDIT`** के भीतर के स्थान की ओर संकेत करती हैं:

- **`LC_DYLD_EXPORTS_TRIE`**: इमेज द्वारा एक्सपोर्ट किए गए सिंबलों वाली कॉम्पैक्ट ट्राइ।
- **`LC_DYLD_CHAINED_FIXUPS`**: प्रति-सेगमेंट फ़िक्सअप चेन, जिनका उपयोग dyld रीबेस और बाइंड लागू करने के लिए करता है। Apple Silicon पर, आधुनिक ऑथेंटिकेटेड पॉइंटर फ़िक्सअप भी आपको यहीं मिलेंगे।

यह मेटाडेटा इम्पोर्ट/एक्सपोर्ट को फिर से बनाने, यह समझने कि `@rpath` से लोड हुई निर्भरता का समाधान उस तरह क्यों हुआ, या यह पता लगाने में बहुत काम आता है कि आधुनिक `arm64e` लक्ष्य पर हुक/रीबाइंड करने का प्रयास क्यों विफल हुआ। `dyld_info` का उपयोग **केवल-कैश वाले dylib पाथ** पर भी किया जा सकता है, जो डिस्क पर अलग फ़ाइलों के रूप में मौजूद नहीं होते। आधुनिक macOS में यह बहुत उपयोगी है, जहाँ कई सिस्टम लाइब्रेरी केवल साझा कैश में मौजूद हैं।<sup>[[2]](#references)</sup>

```bash
dyld_info -arch arm64e -exports -fixup_chains -fixup_chain_details /bin/ls
```

### **`LC_FILESET_ENTRY`**

यह आधुनिक लोड कमांड मुख्य रूप से **कर्नेल कलेक्शन / kernelcache-शैली की फ़ाइलसेट** की जाँच करते समय प्रासंगिक होता है। एक अकेली स्वतंत्र इमेज को दर्शाने के बजाय, बाहरी Mach-O एक कंटेनर की तरह काम करता है और हर `LC_FILESET_ENTRY` अपने पाथ-जैसे **एंट्री आईडी**, VM एड्रेस और फ़ाइल ऑफ़सेट वाली एम्बेडेड Mach-O की ओर संकेत करता है। यदि आप आधुनिक macOS/iOS कर्नेल घटकों को रिवर्स कर रहे हैं, तो यह कमांड अक्सर शीर्ष-स्तरीय कंटेनर और उस वास्तविक इमेज के बीच की कड़ी होता है, जिसे आप निकालना या डिसअसेंबल करना चाहते हैं।

```bash
otool -l /System/Library/KernelCollections/BootKernelExtensions.kc | grep -A 6 LC_FILESET_ENTRY
```

व्यावहारिक रूप से निकालने के तरीकों के लिए, [macOS कर्नेल एक्सटेंशन और kernelcache पर यह अन्य पेज देखें](../mac-os-architecture/macos-kernel-extensions.md)।

### **`LC_LOAD_DYLIB`**

यह लोड कमांड **डायनेमिक** **लाइब्रेरी** निर्भरता का वर्णन करता है, जो **लोडर** (dyld) को उक्त लाइब्रेरी को **लोड और लिंक करने** का **निर्देश देता है**। Mach-O बाइनरी को जिन हर लाइब्रेरी की ज़रूरत होती है, उसके लिए एक `LC_LOAD_DYLIB` लोड कमांड **होता है**।

- यह लोड कमांड **`dylib_command`** प्रकार की संरचना है (जिसमें dylib संरचना होती है, जो वास्तविक निर्भर डायनेमिक लाइब्रेरी का वर्णन करती है):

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

![LC DYLD ENVIRONMENT - LC LOAD DYLIB: uint32 t संगतता संस्करण; / लाइब्रेरी का संगतता संस्करण /](<../../../images/image (486).png>)

आप यह जानकारी CLI से भी प्राप्त कर सकते हैं:

```bash
otool -L /bin/ls
/bin/ls:
	/usr/lib/libutil.dylib (compatibility version 1.0.0, current version 1.0.0)
	/usr/lib/libncurses.5.4.dylib (compatibility version 5.4.0, current version 5.4.0)
	/usr/lib/libSystem.B.dylib (compatibility version 1.0.0, current version 1319.0.0)
```

मैलवेयर से संबंधित कुछ संभावित लाइब्रेरी हैं:

- **DiskArbitration**: USB ड्राइव की निगरानी
- **AVFoundation:** ऑडियो और वीडियो कैप्चर करना
- **CoreWLAN**: वाई-फ़ाई स्कैन।

> [!TIP]
> Mach-O बाइनरी में एक या **अधिक** **कंस्ट्रक्टर** हो सकते हैं, जो **LC_MAIN** में निर्दिष्ट पते से **पहले** **निष्पादित** होंगे।\
> किसी भी कंस्ट्रक्टर के ऑफ़सेट, **\_\_mod_init_func** सेक्शन में, **\_\_DATA_CONST** सेगमेंट के होते हैं।

## <span class="translation-source-anchor" id="mach-o-data"></span>**Mach-O डेटा**

फ़ाइल के केंद्र में डेटा क्षेत्र होता है, जो लोड-कमांड क्षेत्र में परिभाषित कई सेगमेंट से बना होता है। **हर सेगमेंट में विभिन्न प्रकार के डेटा सेक्शन हो सकते हैं**, और प्रत्येक सेक्शन में किसी विशिष्ट प्रकार का **कोड या डेटा** होता है।

> [!TIP]
> डेटा मूलतः वह हिस्सा है जिसमें लोड कमांड **LC_SEGMENTS_64** द्वारा लोड की जाने वाली सारी **जानकारी** होती है

![https://www.oreilly.com/api/v2/epubs/9781785883378/files/graphics/B05055_02_38.jpg](<../../../images/image (507) (3).png>)

इसमें शामिल हैं:

- **फ़ंक्शन तालिका:** इसमें प्रोग्राम के फ़ंक्शनों की जानकारी होती है।
- **सिंबल तालिका**: इसमें बाइनरी द्वारा उपयोग किए जाने वाले बाहरी फ़ंक्शन की जानकारी होती है
- इसमें आंतरिक फ़ंक्शन और वेरिएबल के नाम आदि भी हो सकते हैं।

इसे देखने के लिए आप [**Mach-O View**](https://sourceforge.net/projects/machoview/) टूल का उपयोग कर सकते हैं:

<figure><img src="../../../images/image (1120).png" alt=""><figcaption></figcaption></figure>

या CLI से:

```bash
size -m /bin/ls
```

### <span class="translation-source-anchor" id="appended-data-and-reverse-parsed-overlays"></span>जोड़ा गया डेटा और रिवर्स-पार्स किए गए ओवरले

लोडर नामित Mach-O सेक्शन के बजाय जोड़े गए डेटा में कॉन्फ़िगरेशन रख सकता है। इसके बाद रिवर्स पार्सर ट्रेलर मार्कर को आधार बनाता है, उससे ठीक पहले संग्रहित आकार पढ़ता है और उस मान का उपयोग करके पहले वाले ब्लॉब का स्थान खोजता और उसे डिक्रिप्ट करता है। देखे गए एक यूनिवर्सल लोडर ने XOR-एन्क्रिप्टेड डाउनलोडर URL के लिए यह लेआउट इस्तेमाल किया:<sup>[[6]](#references)</sup>

```text
[XOR-encrypted URL][8-byte ciphertext length][SONOMAC1]
```

किसी अपरिचित बाइनरी को रिवर्स करते समय, पहचाने जा सकने वाले अंतिम मार्करों के आसपास के बाइट्स की जाँच करें और यह मानने से पहले कि स्ट्रिंग या कॉन्फ़िगरेशन किसी लोड-कमांड सेक्शन का हिस्सा होना चाहिए, पीछे की ओर की हर आकार-गणना का पता लगाएँ। मार्कर और XOR कुंजी नमूने के अनुसार अलग-अलग होते हैं; दोबारा इस्तेमाल की जा सकने वाली तकनीक है स्वयं-वर्णन करने वाला ट्रेलर।

## <span class="translation-source-anchor" id="objective-c-common-sections"></span>Objective-C के सामान्य सेक्शन

`__TEXT` सेगमेंट में (r-x):

- `__objc_classname`: क्लास के नाम (स्ट्रिंग)
- `__objc_methname`: मेथड के नाम (स्ट्रिंग)
- `__objc_methtype`: मेथड के प्रकार (स्ट्रिंग)

`__DATA` सेगमेंट में (rw-):

- `__objc_classlist`: सभी Objective-C क्लास के पॉइंटर
- `__objc_nlclslist`: Non-Lazy Objective-C क्लास के पॉइंटर
- `__objc_catlist`: कैटेगरी का पॉइंटर
- `__objc_nlcatlist`: Non-Lazy कैटेगरी का पॉइंटर
- `__objc_protolist`: प्रोटोकॉल की सूची
- `__objc_const`: कॉन्स्टेंट डेटा
- `__objc_imageinfo`, `__objc_selrefs`, `objc__protorefs`...

यह भी देखें: [Reflective Mach-O Loading](../macos-proces-abuse/reflective-mach-o-loading.md#activating-objective-c-metadata).

## <span class="translation-source-anchor" id="swift"></span>स्विफ्ट

- `_swift_typeref`, `_swift3_capture`, `_swift3_assocty`, `_swift3_types, _swift3_proto`, `_swift3_fieldmd`, `_swift3_builtin`, `_swift3_reflstr`



## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [Mach-O स्लाइस उतने सीधे-सादे नहीं हैं, जितना आप सोच सकते हैं](https://objective-see.org/blog/blog_0x80.html)
- [2] [dyld_info(1) मैन पेज](https://keith.github.io/xcode-man-pages/dyld_info.1.html)
- [3] [अपने एंटाइटलमेंट पढ़ना](https://davedelong.com/blog/2018/01/10/reading-your-own-entitlements/)
- [4] [carlospolop/machoreader.py (गिस्ट)](https://gist.github.com/carlospolop/ef26f8eb9fafd4bc22e69e1a32b81da4)
- [5] [Apple ओपन सोर्स - Mach-O `fat.h` और `loader.h`](https://github.com/apple-oss-distributions/xnu/tree/main/EXTERNAL_HEADERS/mach-o)
- [6] [Kaspersky Securelist - MacSync macOS स्टीलर का नया संस्करण क्रिप्टो उत्साही लोगों और डेवलपरों को निशाना बनाता है](https://securelist.com/macsync-new-version/121383/)
- [7] [Mac Malware की कला, खंड 2 — बाइनरी पार्स करना](https://taomm.org/vol2/pdfs/CH%202%20Parsing%20Binaries.pdf)
- [8] [Apple Developer — TN3126: कोड साइनिंग के भीतर: हैश](https://developer.apple.com/documentation/technotes/tn3126-inside-code-signing-hashes.md)
- [9] [Apple Developer — ऐप्स और बाइनरी को अनुमति देना और अस्वीकार करना](https://developer.apple.com/documentation/devicemanagement/allowing-and-denying-apps-and-binaries.md)
{{#include ../../../banners/hacktricks-training.md}}
