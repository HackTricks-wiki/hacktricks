# <span class="translation-source-anchor" id="objects-in-memory"></span>Објекти у меморији

{{#include ../../../banners/hacktricks-training.md}}

## CFRuntimeClass

Објекти CF* потичу из CoreFoundation-а, који пружа више од 50 класа објеката, као што су `CFString`, `CFNumber` или `CFAllocator`.

Све ове класе су инстанце класе `CFRuntimeClass`, која при позиву враћа индекс у `__CFRuntimeClassTable`. CFRuntimeClass је дефинисан у [**CFRuntime.h**](https://opensource.apple.com/source/CF/CF-1153.18/CFRuntime.h.auto.html):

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

### <span class="translation-source-anchor" id="memory-sections-used"></span>Коришћене меморијске секције

Већина података које користи извршно окружење Objective-C-а мења се током извршавања, па зато користи низ секција из породице сегмената `__DATA` формата Mach-O у меморији. Историјски, ту су спадале:

- `__objc_msgrefs` (`message_ref_t`): Референце на поруке
- `__objc_ivar` (`ivar`): Променљиве инстанце
- `__objc_data` (`...`): Променљиви подаци
- `__objc_classrefs` (`Class`): Референце на класе
- `__objc_superrefs` (`Class`): Референце на суперкласе
- `__objc_protorefs` (`protocol_t *`): Референце на протоколе
- `__objc_selrefs` (`SEL`): Референце на селекторе
- `__objc_const` (`...`): Подаци класа само за читање и други (надамо се) непроменљиви подаци
- `__objc_imageinfo` (`version, flags`): Користи се при учитавању слике: тренутна верзија је `0`; заставице наводе подршку за претходно оптимизовани GC итд.
- `__objc_protolist` (`protocol_t *`): Листа протокола
- `__objc_nlcatlist` (`category_t`): Показивач на категорије које се не учитавају лењо, дефинисане у овом бинарном фајлу
- `__objc_catlist` (`category_t`): Показивач на категорије дефинисане у овом бинарном фајлу
- `__objc_nlclslist` (`classref_t`): Показивач на Objective-C класе које се не учитавају лењо, дефинисане у овом бинарном фајлу
- `__objc_classlist` (`classref_t`): Показивачи на све Objective-C класе дефинисане у овом бинарном фајлу

Користи и неколико секција у сегменту `__TEXT` за чување константи:

- `__objc_methname` (C-ниска): Имена метода
- `__objc_classname` (C-ниска): Имена класа
- `__objc_methtype` (C‑string): tipovi metoda

Модерни macOS/iOS системи (нарочито на Apple Silicon-у) такође смештају Objective‑C/Swift метаподатке у:

- `__DATA_CONST`: непроменљиви Objective‑C метаподаци који се могу делити између процеса само за читање (на пример, многе листе `__objc_*` сада се налазе овде).
- `__AUTH` / `__AUTH_CONST`: сегменти који садрже показиваче које је потребно аутентификовати при учитавању или у тренутку употребе на arm64e архитектури (аутентификација показивача). Уместо само застарелих `__la_symbol_ptr`/`__got`, у сегменту `__AUTH_CONST` видећете и `__auth_got`. При инструментовању или пресретању, имајте на уму да у модерним бинарним датотекама треба обухватити уносе и за `__got` и за `__auth_got`.

За позадинске информације о dyld предоптимизацији (нпр. обједињавању селектора и предизрачунавању класа/протокола) и о томе зашто су многи од ових одељака „већ поправљени“ када потичу из дељене кеш-меморије, погледајте Apple-ове изворне кодове `objc-opt` и белешке о dyld дељеној кеш-меморији. То утиче на то где и како можете да измените метаподатке током извршавања.

{{#ref}}
../macos-files-folders-and-binaries/universal-binaries-and-mach-o-format.md
{{#endref}}

### <span class="translation-source-anchor" id="type-encoding"></span>Кодирање типова

Objective‑C користи манглирање за кодирање типова селектора и променљивих, како простих тако и сложених:

- Примитивни типови користе почетно слово назива типа: `i` за `int`, `c` за `char`, `l` за `long`... а за неозначене типове користи се велико слово (`L` за `unsigned long`).
- Други типови података користе друга слова или симболе, као што је `q` за `long long`, `b` за битска поља, `B` за логичке вредности, `#` за класе, `@` за `id`, `*` за `char *`, `^` за генеричке показиваче и `?` за недефинисан тип.
- Низови, структуре и уније користе редом `[`, `{` и `(`.

#### <span class="translation-source-anchor" id="example-method-declaration"></span>Пример декларације методе

```objectivec
- (NSString *)processString:(id)input withOptions:(char *)options andError:(id)error;
```

Селектор би био `processString:withOptions:andError:`

#### <span class="translation-source-anchor" id="encoded-signature"></span>Кодирани потпис

- `id` се кодира као `@`
- `char *` се кодира као `*`

Потпуно кодирање типа за методу је:

```less
@24@0:8@16*20^@24
```

#### <span class="translation-source-anchor" id="detailed-breakdown"></span>Детаљна анализа

1. Тип повратне вредности (`NSString *`): кодира се као `@`, дужине 24
2. `self` (инстанца објекта): кодира се као `@`, на померају 0
3. `_cmd` (селектор): кодира се као `:`, на померају 8
4. Први аргумент (`char * input`): кодира се као `*`, на померају 16
5. Drugi argument (`NSDictionary * options`): kodiran kao `@`, na pomeraju 20
6. Treći argument (`NSError ** error`): kodiran kao `^@`, na pomeraju 24

Pomoću selektora + kodiranja možete rekonstruisati metodu.

### <span class="translation-source-anchor" id="classes"></span>Klase

Klase u Objective‑C-u su C strukture sa svojstvima, pokazivačima na metode itd. Strukturu `objc_class` možete pronaći u [**izvornom kodu**](https://opensource.apple.com/source/objc4/objc4-756.2/runtime/objc-runtime-new.h.auto.html)]:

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

Ova klasa koristi neke bitove polja `isa` za označavanje informacija o klasi.

Zatim struktura sadrži pokazivač na strukturu `class_ro_t`, koja je sačuvana na disku i sadrži atribute klase, kao što su njeno ime, osnovne metode, svojstva i promenljive instance. Tokom izvršavanja koristi se dodatna struktura `class_rw_t`, koja sadrži pokazivače koji se mogu menjati, kao što su pokazivači na metode, protokole i svojstva.

{{#ref}}
../macos-basic-objective-c.md
{{#endref}}

---

## <span class="translation-source-anchor" id="modern-object-representations-in-memory-arm64e-tagged-pointers-swift"></span>Savremeni prikazi objekata u memoriji (arm64e, označeni pokazivači, Swift)

### <span class="translation-source-anchor" id="nonpointer-isa-and-pointer-authentication-arm64e"></span>`isa` koji nije pokazivač i autentifikacija pokazivača (arm64e)

Na Apple Silicon uređajima i u novijim izvršnim okruženjima, Objective‑C `isa` nije uvek sirovi pokazivač na klasu. Na arm64e-u, to je upakovana struktura koja može sadržati i kôd za autentifikaciju pokazivača (PAC). U zavisnosti od platforme, može sadržati polja kao što su `nonpointer`, `has_assoc`, `weakly_referenced`, `extra_rc` i sam pokazivač na klasu (pomeren ili potpisan). To znači da slepo dereferenciranje prvih 8 bajtova Objective‑C objekta neće uvek dati važeći pokazivač `Class`.<sup>[[2]](#references)</sup>

Praktične napomene za otklanjanje grešaka na arm64e-u:

- LLDB će obično ukloniti PAC bitove prilikom prikaza Objective‑C objekata pomoću `po`, ali pri radu sa sirovim pokazivačima možda ćete morati ručno da uklonite autentifikaciju:
  
  ```lldb
  (lldb) expr -l objc++ -- #include <ptrauth.h>
  (lldb) expr -l objc++ -- void *raw = ptrauth_strip((void*)0x000000016f123abc, ptrauth_key_asda);
  (lldb) expr -l objc++ -O -- (Class)object_getClass((id)raw)
  ```

- Mnogi pokazivači na funkcije/podatke u Mach‑O-u nalaze se u odeljcima `__AUTH`/`__AUTH_CONST` i zahtevaju autentifikaciju pre upotrebe. Ako presrećete ili ponovo povezujete simbole (npr. u stilu fishhook-a), obavezno obradite i `__auth_got`, pored zastarelog `__got`.

Za detaljniji pregled garancija jezika/ABI-ja i intrinzičnih funkcija `<ptrauth.h>` dostupnih u Clang/LLVM-u, pogledajte referencu na kraju ove stranice.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="tagged-pointer-objects"></span>Objekti sa označenim pokazivačima

Neke Foundation klase izbegavaju alokaciju na hipu tako što sadržaj objekta kodiraju direktno u vrednosti pokazivača (označeni pokazivači). Način otkrivanja se razlikuje u zavisnosti od platforme (npr. najznačajniji bit na arm64-u, najmanje značajan bit na macOS-u za x86_64). Označeni objekti nemaju uobičajeni `isa` sačuvan u memoriji; izvršno okruženje određuje klasu na osnovu bitova oznake.<sup>[[2]](#references)</sup> Prilikom pregledanja proizvoljnih vrednosti `id`]:

- Koristite API-je izvršnog okruženja umesto direktnog pristupa polju `isa`: `object_getClass(obj)` / `[obj class]`.
- U LLDB-u je dovoljno da unesete `po (id)0xADDR`; označene instance pokazivača biće ispravno prikazane jer izvršno okruženje određuje klasu.

### <span class="translation-source-anchor" id="swift-heap-objects-and-metadata"></span>Swift objekti na hipu i metapodaci

Чисте Swift класе су такође објекти са заглављем које показује на Swift метаподатке (не на Objective‑C `isa`). Да бисте испитали активне Swift процесе без њиховог мењања, можете користити `swift-inspect` из Swift алата, који користи библиотеку Remote Mirror за читање метаподатака током извршавања:

```bash
# Xcode toolchain (or Swift.org toolchain) provides swift-inspect
swift-inspect dump-raw-metadata <pid-or-name>
swift-inspect dump-arrays <pid-or-name>
# On Darwin additionally:
swift-inspect dump-concurrency <pid-or-name>
```

Ово је веома корисно за мапирање објеката у Swift хипу и усклађености са протоколима приликом обрнутог инжењеринга апликација које комбинују Swift и ObjC.

---

## <span class="translation-source-anchor" id="runtime-inspection-cheatsheet-lldb--frida"></span>Подсетник за испитивање током извршавања (LLDB / Frida)

### LLDB

- Испис објекта или класе из сировог показивача:

```lldb
(lldb) expr -l objc++ -O -- (id)0x0000000101234560
(lldb) expr -l objc++ -O -- (Class)object_getClass((id)0x0000000101234560)
```

- Испитајте Objective‑C класу преко показивача на `self` методе објекта у тачки прекида:

```lldb
(lldb) br se -n '-[NSFileManager fileExistsAtPath:]'
(lldb) r
... breakpoint hit ...
(lldb) po (id)$x0                 # self
(lldb) expr -l objc++ -O -- (Class)object_getClass((id)$x0)
```

- Испишите секције које садрже Objective‑C метаподатке (напомена: многе се сада налазе у `__DATA_CONST` / `__AUTH_CONST`):

```lldb
(lldb) image dump section --section __DATA_CONST.__objc_classlist
(lldb) image dump section --section __DATA_CONST.__objc_selrefs
(lldb) image dump section --section __AUTH_CONST.__auth_got
```

- Прочитајте меморију за познати објекат класе да бисте прешли на `class_ro_t` / `class_rw_t` приликом обрнутог инжењеринга спискова метода:

```lldb
(lldb) image lookup -r -n _OBJC_CLASS_$_NSFileManager
(lldb) memory read -fx -s8 0xADDRESS_OF_CLASS_OBJECT
```

### <span class="translation-source-anchor" id="frida-objectivec-and-swift"></span>Frida (Objective‑C и Swift)

Frida пружа мостове високог нивоа за рад са окружењем током извршавања, који су веома корисни за откривање и инструментовање активних објеката без симбола:

- Набројте класе и методе, разрешите стварна имена класа током извршавања и пресрећите Objective‑C селекторе:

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

- Swift мост: набројте Swift типове и ступите у интеракцију са Swift инстанцама (захтева новију верзију Frida-е; веома корисно на циљевима са Apple Silicon процесорима).

---

## <span class="translation-source-anchor" id="references"></span>Literatura


- [1] [Clang/LLVM: аутентификација показивача и ptrauth.h интринзичне функције (arm64e ABI)](https://clang.llvm.org/docs/PointerAuthentication.html)
- [2] [Apple Open Source - Objective-C окружење током извршавања `objc-object.h`](https://github.com/apple-oss-distributions/objc4/blob/main/runtime/objc-object.h)

{{#include ../../../banners/hacktricks-training.md}}
