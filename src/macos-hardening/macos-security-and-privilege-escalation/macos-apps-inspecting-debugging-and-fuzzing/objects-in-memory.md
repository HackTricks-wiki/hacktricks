# <span class="translation-source-anchor" id="objects-in-memory"></span>Objekte in geheue

{{#include ../../../banners/hacktricks-training.md}}

## CFRuntimeClass

CF*-objekte kom van CoreFoundation, wat meer as 50 klasse objekte verskaf, soos `CFString`, `CFNumber` of `CFAllocator`.

Al hierdie klasse is instansies van die klas `CFRuntimeClass`, wat, wanneer dit aangeroep word, ’n indeks na `__CFRuntimeClassTable` teruggee. CFRuntimeClass word in [**CFRuntime.h**](https://opensource.apple.com/source/CF/CF-1153.18/CFRuntime.h.auto.html) gedefinieer:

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

### <span class="translation-source-anchor" id="memory-sections-used"></span>Gebruikte geheueafdelings

Die meeste data wat deur die Objective‑C-looptyd gebruik word, verander tydens uitvoering; daarom gebruik dit ’n aantal afdelings uit die Mach‑O-`__DATA`-segmentfamilie in die geheue. Histories het dit die volgende ingesluit:

- `__objc_msgrefs` (`message_ref_t`): Boodskapverwysings
- `__objc_ivar` (`ivar`): Instansieveranderlikes
- `__objc_data` (`...`): Veranderlike data
- `__objc_classrefs` (`Class`): Klasverwysings
- `__objc_superrefs` (`Class`): Superklasverwysings
- `__objc_protorefs` (`protocol_t *`): Protokolverwysings
- `__objc_selrefs` (`SEL`): Kieserverwysings
- `__objc_const` (`...`): Klasdata wat slegs gelees kan word en ander (hopelik) konstante data
- `__objc_imageinfo` (`version, flags`): Word tydens beeldlaai gebruik: Die huidige weergawe is `0`; vlae spesifiseer voorafgeoptimaliseerde GC-ondersteuning, ens.
- `__objc_protolist` (`protocol_t *`): Protokollys
- `__objc_nlcatlist` (`category_t`): Aanwyser na nie-lui kategorieë wat in hierdie binêre lêer gedefinieer is
- `__objc_catlist` (`category_t`): Aanwyser na kategorieë wat in hierdie binêre lêer gedefinieer is
- `__objc_nlclslist` (`classref_t`): Aanwyser na nie-lui Objective‑C-klasse wat in hierdie binêre lêer gedefinieer is
- `__objc_classlist` (`classref_t`): Aanwysers na alle Objective‑C-klasse wat in hierdie binêre lêer gedefinieer is

Dit gebruik ook ’n paar afdelings in die `__TEXT`-segment om konstantes te stoor:

- `__objc_methname` (C-string): Metodename
- `__objc_classname` (C-string): Klasname
- `__objc_methtype` (C-string): Metodetipes

Moderne macOS/iOS (veral op Apple Silicon) plaas ook Objective-C/Swift-metadata in:

- `__DATA_CONST`: onveranderlike Objective-C-metadata wat leesalleen tussen prosesse gedeel kan word (byvoorbeeld, baie `__objc_*`-lyste is nou hier).
- `__AUTH` / `__AUTH_CONST`: segmente wat aanwysers bevat wat tydens laai of gebruik op arm64e geverifieer moet word (aanwyserverifikasie). Jy sal ook `__auth_got` in `__AUTH_CONST` sien in plaas van slegs die verouderde `__la_symbol_ptr`/`__got`. Wanneer instrumentering of hooking toegepas word, moet jy onthou om in moderne binaries vir beide `__got`- en `__auth_got`-inskrywings voorsiening te maak.

Vir agtergrond oor dyld-voorafoptimalisering (bv. selektor-unifisering en voorafberekening van klasse/protokolle) en waarom baie van hierdie afdelings "reeds reggestel" is wanneer hulle uit die gedeelde kas kom, raadpleeg die Apple `objc-opt`-bronkode en notas oor die dyld-gedeelde kas. Dit beïnvloed waar en hoe jy metadata tydens looptyd kan regmaak.

{{#ref}}
../macos-files-folders-and-binaries/universal-binaries-and-mach-o-format.md
{{#endref}}

### <span class="translation-source-anchor" id="type-encoding"></span>Tipekodering

Objective-C gebruik mangleerwerk om selektor- en veranderlike tipes vir eenvoudige en komplekse tipes te enkodeer:

- Primitiewe tipes gebruik die eerste letter van die tipe: `i` vir `int`, `c` vir `char`, `l` vir `long`... en gebruik die hoofletter as dit unsigned is (`L` vir `unsigned long`).
- Ander datatipes gebruik ander letters of simbole, soos `q` vir `long long`, `b` vir bisvelde, `B` vir booleans, `#` vir klasse, `@` vir `id`, `*` vir `char *`, `^` vir generiese aanwysers en `?` vir ongedefinieerd.
- Skikkings, strukture en unions gebruik onderskeidelik `[`, `{` en `(`.

#### <span class="translation-source-anchor" id="example-method-declaration"></span>Voorbeeld van metodedeclarasie

```objectivec
- (NSString *)processString:(id)input withOptions:(char *)options andError:(id)error;
```

Die selektor sal `processString:withOptions:andError:` wees

#### <span class="translation-source-anchor" id="encoded-signature"></span>Geënkodeerde handtekening

- `id` word as `@` geënkodeer
- `char *` word as `*` geënkodeer

Die volledige tipekodering vir die metode is:

```less
@24@0:8@16*20^@24
```

#### <span class="translation-source-anchor" id="detailed-breakdown"></span>Gedetailleerde uiteensetting

1. Terugkeertipe (`NSString *`): Geënkodeer as `@` met lengte 24
2. `self` (objekinstansie): Geënkodeer as `@`, by afset 0
3. `_cmd` (selektor): Geënkodeer as `:`, by afset 8
4. Eerste argument (`char * input`): Geënkodeer as `*`, by afset 16
5. Tweede argument (`NSDictionary * options`): Geënkodeer as `@`, by offset 20
6. Derde argument (`NSError ** error`): Geënkodeer as `^@`, by offset 24

Met die selector + die enkodering kan jy die metode rekonstrueer.

### <span class="translation-source-anchor" id="classes"></span>Klasse

Klasse in Objective‑C is C-strukture met eienskappe, metodewysers, ens. Dit is moontlik om die struktuur `objc_class` in die [**bronkode**](https://opensource.apple.com/source/objc4/objc4-756.2/runtime/objc-runtime-new.h.auto.html) te vind:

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

Hierdie klas gebruik sommige bisse van die `isa`-veld om inligting oor die klas aan te dui.

Die struktuur het dan ’n wyser na die struktuur `class_ro_t` wat op skyf gestoor word en eienskappe van die klas bevat, soos sy naam, basismetodes, eienskappe en instansieveranderlikes. Tydens looptyd word ’n bykomende struktuur `class_rw_t` gebruik wat wysers bevat wat verander kan word, soos metodes, protokolle en eienskappe.

{{#ref}}
../macos-basic-objective-c.md
{{#endref}}

---

## <span class="translation-source-anchor" id="modern-object-representations-in-memory-arm64e-tagged-pointers-swift"></span>Moderne voorstellings van objekte in geheue (arm64e, gemerkte wysers, Swift)

### <span class="translation-source-anchor" id="nonpointer-isa-and-pointer-authentication-arm64e"></span>Nie-wyser-`isa` en wyserverifikasie (arm64e)

Op Apple Silicon en onlangse looptydomgewings is die Objective‑C `isa` nie altyd ’n rou klaswyser nie. Op arm64e is dit ’n gepakte struktuur wat ook ’n Pointer Authentication Code (PAC) kan bevat. Afhangend van die platform kan dit velde insluit soos `nonpointer`, `has_assoc`, `weakly_referenced`, `extra_rc`, en die klaswyser self (verskuif of onderteken). Dit beteken dat die eerste 8 grepe van ’n Objective‑C-objek nie sonder meer gedereferensieer kan word om altyd ’n geldige `Class`-wyser te lewer nie.<sup>[[2]](#references)</sup>

Praktiese aantekeninge wanneer op arm64e ontfout word:

- LLDB sal gewoonlik PAC-bisse vir jou verwyder wanneer Objective‑C-objekte met `po` vertoon word, maar wanneer jy met rou wysers werk, sal jy dalk die verifikasie met die hand moet verwyder:
  
  ```lldb
  (lldb) expr -l objc++ -- #include <ptrauth.h>
  (lldb) expr -l objc++ -- void *raw = ptrauth_strip((void*)0x000000016f123abc, ptrauth_key_asda);
  (lldb) expr -l objc++ -O -- (Class)object_getClass((id)raw)
  ```

- Baie funksie-/datawysers in Mach‑O kom in `__AUTH`/`__AUTH_CONST` voor en moet geverifieer word voordat dit gebruik word. As jy onderskep of herkoppel (bv. in die styl van fishhook), maak seker dat jy ook `__auth_got` hanteer, benewens die verouderde `__got`.

Vir ’n diepgaande bespreking van taal-/ABI-waarborge en die `<ptrauth.h>`-intrinsics wat van Clang/LLVM beskikbaar is, sien die verwysing aan die einde van hierdie bladsy.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="tagged-pointer-objects"></span>Gemerkte wyser-objekte

Sommige Foundation-klasse vermy heap-toekenning deur die objek se inhoud direk in die wyserwaarde te enkodeer (gemerkte wysers). Opsporing verskil per platform (bv. die mees betekenisvolle bis op arm64, die minste betekenisvolle bis op x86_64 macOS). Gemerkte objekte het nie ’n gewone `isa` wat in geheue gestoor is nie; die looptydomgewing bepaal die klas aan die hand van die merkerbisse.<sup>[[2]](#references)</sup> Wanneer willekeurige `id`-waardes ondersoek word:

- Gebruik looptyd-API’s eerder as om aan die `isa`-veld te peuter: `object_getClass(obj)` / `[obj class]`.
- In LLDB sal `po (id)0xADDR` die gemerkte wyser-instansies korrek vertoon, omdat die looptydomgewing geraadpleeg word om die klas te bepaal.

### <span class="translation-source-anchor" id="swift-heap-objects-and-metadata"></span>Swift-heap-objekte en metadata

Suiwer Swift-klasse is ook objekte met ’n kop wat na Swift-metadata wys (nie Objective‑C `isa` nie). Om aktiewe Swift-prosesse te ondersoek sonder om hulle te wysig, kan jy die Swift-gereedskapketting se `swift-inspect` gebruik, wat die Remote Mirror-biblioteek benut om looptydmetadata te lees:

```bash
# Xcode toolchain (or Swift.org toolchain) provides swift-inspect
swift-inspect dump-raw-metadata <pid-or-name>
swift-inspect dump-arrays <pid-or-name>
# On Darwin additionally:
swift-inspect dump-concurrency <pid-or-name>
```

Dit is baie nuttig om Swift-heapobjekte en protokolkonformiteit te karteer wanneer gemengde Swift/ObjC-toepassings omgekeerd ontleed word.

---

## <span class="translation-source-anchor" id="runtime-inspection-cheatsheet-lldb--frida"></span>Naslaangids vir looptydinspeksie (LLDB / Frida)

### LLDB

- Druk ’n objek of klas vanaf ’n rou wyser af:

```lldb
(lldb) expr -l objc++ -O -- (id)0x0000000101234560
(lldb) expr -l objc++ -O -- (Class)object_getClass((id)0x0000000101234560)
```

- Ondersoek ’n Objective‑C-klas vanaf ’n wyser na ’n objekmetode se `self` by ’n breekpunt:

```lldb
(lldb) br se -n '-[NSFileManager fileExistsAtPath:]'
(lldb) r
... breakpoint hit ...
(lldb) po (id)$x0                 # self
(lldb) expr -l objc++ -O -- (Class)object_getClass((id)$x0)
```

- Stort afdelings wat Objective‑C-metadata bevat (let wel: baie is nou in `__DATA_CONST` / `__AUTH_CONST`):

```lldb
(lldb) image dump section --section __DATA_CONST.__objc_classlist
(lldb) image dump section --section __DATA_CONST.__objc_selrefs
(lldb) image dump section --section __AUTH_CONST.__auth_got
```

- Lees geheue vir ’n bekende klasobjek om na `class_ro_t` / `class_rw_t` oor te skakel wanneer metode-lyste omgekeerd ontleed word:

```lldb
(lldb) image lookup -r -n _OBJC_CLASS_$_NSFileManager
(lldb) memory read -fx -s8 0xADDRESS_OF_CLASS_OBJECT
```

### <span class="translation-source-anchor" id="frida-objectivec-and-swift"></span>Frida (Objective‑C en Swift)

Frida bied hoëvlak-looptydbrûe wat baie handig is om aktiewe objekte sonder simbole te ontdek en instrumenteer:

- Tel klasse en metodes op, bepaal werklike klasname tydens looptyd en onderskep Objective‑C-selektors:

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

- Swift-brug: tel Swift-tipes op en werk met Swift-instansies (vereis ’n onlangse weergawe van Frida; baie nuttig op Apple Silicon-teikens).

---

## <span class="translation-source-anchor" id="references"></span>Verwysings


- [1] [Clang/LLVM: Wyserverifikasie en die ptrauth.h-intrinsieke (arm64e-ABI)](https://clang.llvm.org/docs/PointerAuthentication.html)
- [2] [Apple se oopbronkode - Objective-C-looptyd `objc-object.h`](https://github.com/apple-oss-distributions/objc4/blob/main/runtime/objc-object.h)

{{#include ../../../banners/hacktricks-training.md}}
