# <span class="translation-source-anchor" id="objects-in-memory"></span>Vitu katika kumbukumbu

{{#include ../../../banners/hacktricks-training.md}}

## CFRuntimeClass

Vitu vya CF* hutoka CoreFoundation, ambayo hutoa zaidi ya aina 50 za vitu kama vile `CFString`, `CFNumber` au `CFAllocator`.

Aina hizi zote ni vielelezo vya aina ya `CFRuntimeClass`, ambayo inapoitwa hurudisha faharasa ya `__CFRuntimeClassTable`. CFRuntimeClass imefafanuliwa katika [**CFRuntime.h**](https://opensource.apple.com/source/CF/CF-1153.18/CFRuntime.h.auto.html):

```objectivec
// Some comments were added to the original code

enum { // Version field constants
    _kCFRuntimeScannedObject =     (1UL << 0),
    _kCFRuntimeResourcefulObject = (1UL << 2),  // tells CFRuntime to make use of the reclaim field
    _kCFRuntimeCustomRefCount =    (1UL << 3),  // tells CFRuntime to make use of the refcount field
    _kCFRuntimeRequiresAlignment = (1UL << 4),  // tells CFRuntime to make use of the requiredAlignment field
};

typedef struct __CFRuntimeClass {
    CFIndex version;  // This is made a bitwise OR with the relevant previous flags

    const char *className; // must be a pure ASCII string, nul-terminated
    void (*init)(CFTypeRef cf);  // Initializer function
    CFTypeRef (*copy)(CFAllocatorRef allocator, CFTypeRef cf); // Copy function, taking CFAllocatorRef and CFTypeRef to copy
    void (*finalize)(CFTypeRef cf); // Finalizer function
    Boolean (*equal)(CFTypeRef cf1, CFTypeRef cf2); // Function to be called by CFEqual()
    CFHashCode (*hash)(CFTypeRef cf); // Function to be called by CFHash()
    CFStringRef (*copyFormattingDesc)(CFTypeRef cf, CFDictionaryRef formatOptions); // Provides a CFStringRef with a textual description of the object// return str with retain
    CFStringRef (*copyDebugDesc)(CFTypeRef cf);	// CFStringRed with textual description of the object for CFCopyDescription

#define CF_RECLAIM_AVAILABLE 1
    void (*reclaim)(CFTypeRef cf); // Or in _kCFRuntimeResourcefulObject in the .version to indicate this field should be used
                                    // It not null, it's called when the last reference to the object is released

#define CF_REFCOUNT_AVAILABLE 1
    // If not null, the following is called when incrementing or decrementing reference count
    uint32_t (*refcount)(intptr_t op, CFTypeRef cf); // Or in _kCFRuntimeCustomRefCount in the .version to indicate this field should be used
        // this field must be non-NULL when _kCFRuntimeCustomRefCount is in the .version field
        // - if the callback is passed 1 in 'op' it should increment the 'cf's reference count and return 0
        // - if the callback is passed 0 in 'op' it should return the 'cf's reference count, up to 32 bits
        // - if the callback is passed -1 in 'op' it should decrement the 'cf's reference count; if it is now zero, 'cf' should be cleaned up and deallocated (the finalize callback above will NOT be called unless the process is running under GC, and CF does not deallocate the memory for you; if running under GC, finalize should do the object tear-down and free the object memory); then return 0
        // remember to use saturation arithmetic logic and stop incrementing and decrementing when the ref count hits UINT32_MAX, or you will have a security bug
        // remember that reference count incrementing/decrementing must be done thread-safely/atomically
        // objects should be created/initialized with a custom ref-count of 1 by the class creation functions
        // do not attempt to use any bits within the CFRuntimeBase for your reference count; store that in some additional field in your CF object

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wmissing-field-initializers"
#define CF_REQUIRED_ALIGNMENT_AVAILABLE 1
    // If not 0, allocation of object must be on this boundary
    uintptr_t requiredAlignment; // Or in _kCFRuntimeRequiresAlignment in the .version field to indicate this field should be used; the allocator to _CFRuntimeCreateInstance() will be ignored in this case; if this is less than the minimum alignment the system supports, you'll get higher alignment; if this is not an alignment the system supports (e.g., most systems will only support powers of two, or if it is too high), the result (consequences) will be up to CF or the system to decide

} CFRuntimeClass;
```

## Objective-C

### <span class="translation-source-anchor" id="memory-sections-used"></span>Sehemu za kumbukumbu zinazotumiwa

Data nyingi zinazotumiwa na mfumo wa uendeshaji wa Objective‑C hubadilika wakati wa utekelezaji, kwa hiyo hutumia sehemu kadhaa kutoka kwa familia ya segment za Mach‑O `__DATA` kwenye kumbukumbu. Kihistoria, hizi zilijumuisha:

- `__objc_msgrefs` (`message_ref_t`): Marejeleo ya ujumbe
- `__objc_ivar` (`ivar`): Vigezo vya mfano
- `__objc_data` (`...`): Data inayoweza kubadilishwa
- `__objc_classrefs` (`Class`): Marejeleo ya aina
- `__objc_superrefs` (`Class`): Marejeleo ya aina kuu
- `__objc_protorefs` (`protocol_t *`): Marejeleo ya itifaki
- `__objc_selrefs` (`SEL`): Marejeleo ya viteuzi
- `__objc_const` (`...`): Data ya aina ya kusoma pekee na data nyingine (kwa matumaini) isiyobadilika
- `__objc_imageinfo` (`version, flags`): Hutumika wakati wa kupakia picha: Toleo kwa sasa ni `0`; Bendera hubainisha usaidizi wa GC ulioboreshwa awali, n.k.
- `__objc_protolist` (`protocol_t *`): Orodha ya itifaki
- `__objc_nlcatlist` (`category_t`): Kielekezi cha Kategoria Zisizo za Uvivu zilizofafanuliwa katika mfumo huu wa jozi
- `__objc_catlist` (`category_t`): Kielekezi cha Kategoria zilizofafanuliwa katika mfumo huu wa jozi
- `__objc_nlclslist` (`classref_t`): Kielekezi cha aina za Objective‑C Zisizo za Uvivu zilizofafanuliwa katika mfumo huu wa jozi
- `__objc_classlist` (`classref_t`): Vielekezi vya aina zote za Objective‑C zilizofafanuliwa katika mfumo huu wa jozi

Pia hutumia sehemu chache katika segment ya `__TEXT` kuhifadhi vibainishi:

- `__objc_methname` (C‑String): Majina ya mbinu
- `__objc_classname` (C‑String): Majina ya aina
- `__objc_methtype` (C‑String): Aina za mbinu

macOS/iOS za kisasa (hasa kwenye Apple Silicon) pia huhifadhi metadata ya Objective‑C/Swift katika:

- `__DATA_CONST`: metadata isiyobadilika ya Objective‑C inayoweza kushirikiwa kama ya kusoma pekee kati ya michakato (kwa mfano, orodha nyingi za `__objc_*` sasa ziko hapa).
- `__AUTH` / `__AUTH_CONST`: sehemu zilizo na viashiria vinavyohitaji kuthibitishwa wakati wa kupakia au wakati wa matumizi kwenye arm64e (Uthibitishaji wa Viashiria). Pia utaona `__auth_got` katika `__AUTH_CONST` badala ya kutumia tu `__la_symbol_ptr`/`__got` za zamani. Unapoweka vifaa vya ufuatiliaji au kutekeleza hooking, kumbuka kuzingatia maingizo ya `__got` na `__auth_got` katika programu za kisasa za mfumo wa jozi.

Kwa maelezo ya utangulizi kuhusu uboreshaji wa awali wa dyld (kwa mfano, kuunganisha viashiria vya selector na ukokotoaji wa awali wa class/protocol) na kwa nini sehemu nyingi hizi huwa "tayari zimewekwa" zinapotoka kwenye akiba ya pamoja, angalia vyanzo vya Apple vya `objc-opt` na maelezo ya akiba ya pamoja ya dyld. Hili huathiri mahali na jinsi unavyoweza kurekebisha metadata wakati wa utekelezaji.

{{#ref}}
../macos-files-folders-and-binaries/universal-binaries-and-mach-o-format.md
{{#endref}}

### <span class="translation-source-anchor" id="type-encoding"></span>Usimbaji wa Aina

Objective‑C hutumia usimbaji fiche kufafanua aina za selector na vigeu vya aina rahisi na changamano:

- Aina za msingi hutumia herufi ya kwanza ya aina: `i` kwa `int`, `c` kwa `char`, `l` kwa `long`... na hutumia herufi kubwa ikiwa aina haina alama (`L` kwa `unsigned long`).
- Aina nyingine za data hutumia herufi au alama nyingine, kama vile `q` kwa `long long`, `b` kwa sehemu za biti, `B` kwa thamani za boolean, `#` kwa madarasa, `@` kwa `id`, `*` kwa `char *`, `^` kwa viashiria vya jumla na `?` kwa aina isiyobainishwa.
- Safu, miundo na muungano hutumia `[`, `{` na `(` mtawalia.

#### <span class="translation-source-anchor" id="example-method-declaration"></span>Mfano wa Tamko la Mbinu

```objectivec
- (NSString *)processString:(id)input withOptions:(char *)options andError:(id)error;
```

Selector itakuwa `processString:withOptions:andError:`

#### <span class="translation-source-anchor" id="encoded-signature"></span>Sahihi Iliyosimbwa

- `id` husimbwa kama `@`
- `char *` husimbwa kama `*`

Usimbaji kamili wa aina ya mbinu ni:

```less
@24@0:8@16*20^@24
```

#### <span class="translation-source-anchor" id="detailed-breakdown"></span>Uchanganuzi wa Kina

1. Aina ya Thamani ya Kurudisha (`NSString *`): Husimbwa kama `@` yenye urefu wa 24
2. `self` (kielelezo cha kitu): Husimbwa kama `@`, katika nafasi ya 0
3. `_cmd` (selector): Husimbwa kama `:`, katika nafasi ya 8
4. Hoja ya kwanza (`char * input`): Husimbwa kama `*`, katika nafasi ya 16
5. Hoja ya pili (`NSDictionary * options`): Imewekwa katika umbizo la `@`, kwenye nafasi ya 20
6. Hoja ya tatu (`NSError ** error`): Imewekwa katika umbizo la `^@`, kwenye nafasi ya 24

Ukiwa na kiteuzi pamoja na umbizo, unaweza kuunda upya mbinu hiyo.

### <span class="translation-source-anchor" id="classes"></span>Madarasa

Madarasa katika Objective‑C ni miundo ya C yenye sifa, vielekezi vya mbinu, n.k. Inawezekana kupata muundo wa `objc_class` katika [**msimbo chanzo**](https://opensource.apple.com/source/objc4/objc4-756.2/runtime/objc-runtime-new.h.auto.html):

```objectivec
struct objc_class : objc_object {
    // Class ISA;
    Class superclass;
    cache_t cache;             // formerly cache pointer and vtable
    class_data_bits_t bits;    // class_rw_t * plus custom rr/alloc flags

    class_rw_t *data() {
        return bits.data();
    }
    void setData(class_rw_t *newData) {
        bits.setData(newData);
    }

    void setInfo(uint32_t set) {
        assert(isFuture()  ||  isRealized());
        data()->setFlags(set);
    }
[...]
```

Darasa hili hutumia baadhi ya biti za sehemu ya `isa` kuonyesha maelezo kuhusu darasa.

Kisha, muundo huo una kielekezi cha muundo wa `class_ro_t` uliohifadhiwa kwenye diski, unaojumuisha sifa za darasa kama vile jina lake, mbinu za msingi, sifa na vigeu vya mfano. Wakati wa utekelezaji, muundo wa ziada `class_rw_t` hutumika, ukiwa na vielekezi vinavyoweza kubadilishwa kama vile mbinu, itifaki na sifa.

{{#ref}}
../macos-basic-objective-c.md
{{#endref}}

---

## <span class="translation-source-anchor" id="modern-object-representations-in-memory-arm64e-tagged-pointers-swift"></span>Uwakilishaji wa kisasa wa vitu kwenye kumbukumbu (arm64e, vielekezi vilivyowekwa lebo, Swift)

### <span class="translation-source-anchor" id="nonpointer-isa-and-pointer-authentication-arm64e"></span>`isa` isiyo kielekezi na Uthibitishaji wa Kielekezi (arm64e)

Kwenye Apple Silicon na mazingira ya hivi karibuni ya wakati wa utekelezaji, `isa` ya Objective‑C si kielekezi ghafi cha darasa kila wakati. Kwenye arm64e ni muundo uliopakiwa ambao unaweza pia kuwa na Msimbo wa Uthibitishaji wa Kielekezi (PAC). Kulingana na mfumo, unaweza kuwa na sehemu kama `nonpointer`, `has_assoc`, `weakly_referenced`, `extra_rc`, na kielekezi chenyewe cha darasa (kilichosogezwa au kutiwa saini). Hii inamaanisha kuwa kusoma moja kwa moja baiti 8 za kwanza za kitu cha Objective‑C hakutatoa kila mara kielekezi halali cha `Class`.<sup>[[2]](#references)</sup>

Mambo ya kuzingatia unapofanya utatuzi kwenye arm64e:

- Kwa kawaida LLDB hukuondolea biti za PAC unapochapisha vitu vya Objective‑C kwa kutumia `po`, lakini unaposhughulikia vielekezi ghafi huenda ukahitaji kuondoa uthibitishaji wewe mwenyewe:
  
  ```lldb
  (lldb) expr -l objc++ -- #include <ptrauth.h>
  (lldb) expr -l objc++ -- void *raw = ptrauth_strip((void*)0x000000016f123abc, ptrauth_key_asda);
  (lldb) expr -l objc++ -O -- (Class)object_getClass((id)raw)
  ```

- Vielekezi vingi vya vitendakazi/data katika Mach‑O hupatikana kwenye `__AUTH`/`__AUTH_CONST` na vinahitaji uthibitishaji kabla ya kutumika. Ikiwa unaingilia au kuunganisha upya (kwa mfano, kwa mtindo wa fishhook), hakikisha pia unashughulikia `__auth_got` pamoja na `__got` ya zamani.

Kwa maelezo ya kina kuhusu hakikisho za lugha/ABI na intrinsics za `<ptrauth.h>` zinazopatikana kutoka Clang/LLVM, tazama marejeleo yaliyo mwishoni mwa ukurasa huu.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="tagged-pointer-objects"></span>Vitu vya vielekezi vilivyowekwa lebo

Baadhi ya madarasa ya Foundation huepuka ugawaji wa kumbukumbu kwenye lundo kwa kusimba moja kwa moja data ya kitu ndani ya thamani ya kielekezi (vielekezi vilivyowekwa lebo). Ugunduzi hutofautiana kulingana na mfumo (kwa mfano, biti yenye umuhimu mkubwa zaidi kwenye arm64, iliyo na umuhimu mdogo zaidi kwenye macOS ya x86_64). Vitu vilivyowekwa lebo havina `isa` ya kawaida iliyohifadhiwa kwenye kumbukumbu; mazingira ya wakati wa utekelezaji hutambua darasa kutoka kwenye biti za lebo.<sup>[[2]](#references)</sup> Unapokagua thamani za kiholela za `id`:

- Tumia API za mazingira ya wakati wa utekelezaji badala ya kuchunguza sehemu ya `isa`: `object_getClass(obj)` / `[obj class]`.
- Katika LLDB, tumia tu `po (id)0xADDR` ili kuchapisha kwa usahihi mifano ya vielekezi vilivyowekwa lebo, kwa sababu mazingira ya wakati wa utekelezaji hutumika kutambua darasa.

### <span class="translation-source-anchor" id="swift-heap-objects-and-metadata"></span>Vitu vya Swift vilivyo kwenye lundo na metadata

Madarasa safi za Swift pia ni objekti zenye kichwa kinachoelekeza kwenye metadata ya Swift (si `isa` ya Objective‑C). Ili kukagua michakato ya Swift inayoendelea bila kuirekebisha, unaweza kutumia `swift-inspect` ya zana za Swift, inayotumia maktaba ya Remote Mirror kusoma metadata ya wakati wa utekelezaji:

```bash
# Xcode toolchain (or Swift.org toolchain) provides swift-inspect
swift-inspect dump-raw-metadata <pid-or-name>
swift-inspect dump-arrays <pid-or-name>
# On Darwin additionally:
swift-inspect dump-concurrency <pid-or-name>
```

Hii ni muhimu sana kwa kupanga objekti za heap za Swift na ulinganifu wa itifaki wakati wa kufanya uchanganuzi wa kinyume wa programu mseto za Swift/ObjC.

---

## <span class="translation-source-anchor" id="runtime-inspection-cheatsheet-lldb--frida"></span>Mwongozo wa haraka wa ukaguzi wa wakati wa utekelezaji (LLDB / Frida)

### LLDB

- Chapisha objekti au darasa kutoka kwa kielekezi ghafi:

```lldb
(lldb) expr -l objc++ -O -- (id)0x0000000101234560
(lldb) expr -l objc++ -O -- (Class)object_getClass((id)0x0000000101234560)
```

- Kagua darasa la Objective‑C kutoka kwa kielekezi cha `self` ya mbinu ya objekti kwenye kituo cha kusitisha:

```lldb
(lldb) br se -n '-[NSFileManager fileExistsAtPath:]'
(lldb) r
... breakpoint hit ...
(lldb) po (id)$x0                 # self
(lldb) expr -l objc++ -O -- (Class)object_getClass((id)$x0)
```

- Tupa sehemu zilizo na metadata ya Objective‑C (kumbuka: nyingi sasa ziko katika `__DATA_CONST` / `__AUTH_CONST`):

```lldb
(lldb) image dump section --section __DATA_CONST.__objc_classlist
(lldb) image dump section --section __DATA_CONST.__objc_selrefs
(lldb) image dump section --section __AUTH_CONST.__auth_got
```

- Soma kumbukumbu ya objekti ya darasa inayojulikana ili kuelekeza kwenye `class_ro_t` / `class_rw_t` wakati wa kuchanganua kinyume orodha za mbinu:

```lldb
(lldb) image lookup -r -n _OBJC_CLASS_$_NSFileManager
(lldb) memory read -fx -s8 0xADDRESS_OF_CLASS_OBJECT
```

### <span class="translation-source-anchor" id="frida-objectivec-and-swift"></span>Frida (Objective‑C na Swift)

Frida hutoa madaraja ya kiwango cha juu ya wakati wa utekelezaji ambayo husaidia sana kugundua na kuweka vifaa vya uchunguzi kwenye objekti zinazoendelea bila alama:

- Orodhesha madarasa na mbinu, tambua majina halisi ya madarasa wakati wa utekelezaji, na uingilie kati viteuzi vya Objective‑C:

```js
if (ObjC.available) {
  // List a class' methods
  console.log(ObjC.classes.NSFileManager.$ownMethods);

  // Intercept and inspect arguments/return values
  const impl = ObjC.classes.NSFileManager['- fileExistsAtPath:isDirectory:'].implementation;
  Interceptor.attach(impl, {
    onEnter(args) {
      this.path = new ObjC.Object(args[2]).toString();
    },
    onLeave(retval) {
      console.log('fileExistsAtPath:', this.path, '=>', retval);
    }
  });
}
```

- Daraja la Swift: orodhesha aina za Swift na uingiliane na vielelezo vya Swift (linahitaji Frida ya hivi karibuni; linafaa sana kwa vifaa lengwa vya Apple Silicon).

---

## <span class="translation-source-anchor" id="references"></span>Marejeleo


- [1] [Clang/LLVM: Uthibitishaji wa Vielekezi na vitendaji vya ndani vya ptrauth.h (arm64e ABI)](https://clang.llvm.org/docs/PointerAuthentication.html)
- [2] [Chanzo Huria cha Apple - wakati wa utekelezaji wa Objective-C `objc-object.h`](https://github.com/apple-oss-distributions/objc4/blob/main/runtime/objc-object.h)

{{#include ../../../banners/hacktricks-training.md}}
