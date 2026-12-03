# <span class="translation-source-anchor" id="objects-in-memory"></span>Obiekty w pamięci

{{#include ../../../banners/hacktricks-training.md}}

## CFRuntimeClass

Obiekty CF* pochodzą z CoreFoundation, które udostępnia ponad 50 klas obiektów, takich jak `CFString`, `CFNumber` czy `CFAllocator`.

Wszystkie te klasy są instancjami klasy `CFRuntimeClass`, która po wywołaniu zwraca indeks do `__CFRuntimeClassTable`. Klasa CFRuntimeClass jest zdefiniowana w pliku [**CFRuntime.h**](https://opensource.apple.com/source/CF/CF-1153.18/CFRuntime.h.auto.html):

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

### <span class="translation-source-anchor" id="memory-sections-used"></span>Używane sekcje pamięci

Większość danych używanych przez środowisko uruchomieniowe Objective‑C zmienia się podczas wykonywania, dlatego korzysta ono z kilku sekcji z rodziny segmentów Mach‑O `__DATA` w pamięci. Historycznie obejmowały one:

- `__objc_msgrefs` (`message_ref_t`): Odwołania do komunikatów
- `__objc_ivar` (`ivar`): Zmienne instancji
- `__objc_data` (`...`): Dane zmienne
- `__objc_classrefs` (`Class`): Odwołania do klas
- `__objc_superrefs` (`Class`): Odwołania do klas nadrzędnych
- `__objc_protorefs` (`protocol_t *`): Odwołania do protokołów
- `__objc_selrefs` (`SEL`): Odwołania do selektorów
- `__objc_const` (`...`): Niezmienne dane klas i inne (miejmy nadzieję) stałe dane
- `__objc_imageinfo` (`version, flags`): Używane podczas ładowania obrazu: obecna wersja to `0`; flagi określają obsługę wstępnie zoptymalizowanego GC itp.
- `__objc_protolist` (`protocol_t *`): Lista protokołów
- `__objc_nlcatlist` (`category_t`): Wskaźnik do kategorii nieopóźnionych zdefiniowanych w tym pliku binarnym
- `__objc_catlist` (`category_t`): Wskaźnik do kategorii zdefiniowanych w tym pliku binarnym
- `__objc_nlclslist` (`classref_t`): Wskaźnik do klas Objective‑C nieopóźnionych zdefiniowanych w tym pliku binarnym
- `__objc_classlist` (`classref_t`): Wskaźniki do wszystkich klas Objective‑C zdefiniowanych w tym pliku binarnym

Do przechowywania stałych używa również kilku sekcji segmentu `__TEXT`:

- `__objc_methname` (ciąg C): Nazwy metod
- `__objc_classname` (ciąg C): Nazwy klas
- `__objc_methtype` (C-string): typy metod

We współczesnych systemach macOS/iOS (zwłaszcza na układach Apple Silicon) metadane Objective-C/Swift znajdują się również w:

- `__DATA_CONST`: niezmienne metadane Objective-C, które można udostępniać procesom w trybie tylko do odczytu (na przykład wiele list `__objc_*` znajduje się teraz tutaj).
- `__AUTH` / `__AUTH_CONST`: segmenty zawierające wskaźniki, które muszą zostać uwierzytelnione podczas ładowania lub użycia w arm64e (uwierzytelnianie wskaźników). W `__AUTH_CONST` można również znaleźć `__auth_got` zamiast wyłącznie starszych `__la_symbol_ptr`/`__got`. Podczas instrumentacji lub hakowania pamiętaj o uwzględnieniu zarówno wpisów `__got`, jak i `__auth_got` we współczesnych plikach binarnych.

Informacje o optymalizacji wstępnej dyld (np. ujednolicaniu selektorów i wstępnym obliczaniu klas/protokołów) oraz o tym, dlaczego wiele z tych sekcji jest „już poprawionych” pochodząc z pamięci podręcznej współdzielonej, znajdziesz w źródłach Apple `objc-opt` i notatkach dotyczących pamięci podręcznej współdzielonej dyld. Ma to wpływ na to, gdzie i jak można modyfikować metadane w czasie działania.

{{#ref}}
../macos-files-folders-and-binaries/universal-binaries-and-mach-o-format.md
{{#endref}}

### <span class="translation-source-anchor" id="type-encoding"></span>Kodowanie typów

Objective-C używa kodowania nazw do zapisywania typów selektorów i zmiennych dla typów prostych i złożonych:

- Typy podstawowe są kodowane pierwszą literą nazwy typu: `i` dla `int`, `c` dla `char`, `l` dla `long`…; dla typów bez znaku używa się wielkiej litery (`L` dla `unsigned long`).
- Inne typy danych są kodowane innymi literami lub symbolami, na przykład `q` dla `long long`, `b` dla pól bitowych, `B` dla wartości logicznych, `#` dla klas, `@` dla `id`, `*` dla `char *`, `^` dla wskaźników ogólnych i `?` dla typu niezdefiniowanego.
- Tablice, struktury i unie używają odpowiednio `[`, `{` i `(`.

#### <span class="translation-source-anchor" id="example-method-declaration"></span>Przykładowa deklaracja metody

```objectivec
- (NSString *)processString:(id)input withOptions:(char *)options andError:(id)error;
```

Selektor miałby postać `processString:withOptions:andError:`

#### <span class="translation-source-anchor" id="encoded-signature"></span>Zakodowany podpis

- `id` jest kodowane jako `@`
- `char *` jest kodowane jako `*`

Pełne kodowanie typów tej metody to:

```less
@24@0:8@16*20^@24
```

#### <span class="translation-source-anchor" id="detailed-breakdown"></span>Szczegółowe omówienie

1. Typ zwracany (`NSString *`): kodowany jako `@`, długość 24
2. `self` (instancja obiektu): kodowane jako `@`, przesunięcie 0
3. `_cmd` (selektor): kodowane jako `:`, przesunięcie 8
4. Pierwszy argument (`char * input`): kodowany jako `*`, przesunięcie 16
5. Drugi argument (`NSDictionary * options`): zakodowany jako `@`, pod przesunięciem 20
6. Trzeci argument (`NSError ** error`): zakodowany jako `^@`, pod przesunięciem 24

Na podstawie selektora i kodowania można odtworzyć metodę.

### <span class="translation-source-anchor" id="classes"></span>Klasy

Klasy w Objective‑C to struktury C zawierające właściwości, wskaźniki do metod itp. Strukturę `objc_class` można znaleźć w [**kodzie źródłowym**](https://opensource.apple.com/source/objc4/objc4-756.2/runtime/objc-runtime-new.h.auto.html):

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

Ta klasa używa niektórych bitów pola `isa` do wskazywania informacji o klasie.

Struktura zawiera następnie wskaźnik do zapisanej na dysku struktury `class_ro_t`, która przechowuje atrybuty klasy, takie jak jej nazwa, podstawowe metody, właściwości i zmienne instancji. W czasie działania programu używana jest dodatkowa struktura `class_rw_t`, zawierająca wskaźniki, które można modyfikować, na przykład do metod, protokołów i właściwości.

{{#ref}}
../macos-basic-objective-c.md
{{#endref}}

---

## <span class="translation-source-anchor" id="modern-object-representations-in-memory-arm64e-tagged-pointers-swift"></span>Współczesne reprezentacje obiektów w pamięci (arm64e, wskaźniki tagowane, Swift)

### <span class="translation-source-anchor" id="nonpointer-isa-and-pointer-authentication-arm64e"></span>`isa` bez wskaźnika i uwierzytelnianie wskaźników (arm64e)

Na układach Apple Silicon i w nowszych środowiskach wykonawczych `isa` w Objective‑C nie zawsze jest surowym wskaźnikiem do klasy. W arm64e jest to spakowana struktura, która może również zawierać kod uwierzytelniania wskaźnika (PAC). W zależności od platformy może zawierać pola takie jak `nonpointer`, `has_assoc`, `weakly_referenced`, `extra_rc` oraz sam wskaźnik do klasy (przesunięty lub podpisany). Oznacza to, że bezrefleksyjne dereferencjonowanie pierwszych 8 bajtów obiektu Objective‑C nie zawsze zwróci prawidłowy wskaźnik `Class`.<sup>[[2]](#references)</sup>

Praktyczne uwagi dotyczące debugowania w arm64e:

- LLDB zwykle usuwa bity PAC podczas wyświetlania obiektów Objective‑C za pomocą `po`, ale podczas pracy z surowymi wskaźnikami może być konieczne ręczne usunięcie uwierzytelnienia:
  
  ```lldb
  (lldb) expr -l objc++ -- #include <ptrauth.h>
  (lldb) expr -l objc++ -- void *raw = ptrauth_strip((void*)0x000000016f123abc, ptrauth_key_asda);
  (lldb) expr -l objc++ -O -- (Class)object_getClass((id)raw)
  ```

- Wiele wskaźników do funkcji i danych w Mach‑O znajduje się w `__AUTH`/`__AUTH_CONST` i wymaga uwierzytelnienia przed użyciem. Jeśli stosujesz interpozycję lub ponowne wiązanie (np. w stylu fishhook), pamiętaj o obsłudze także `__auth_got`, oprócz starszego `__got`.

Szczegółowe omówienie gwarancji języka/ABI i funkcji wewnętrznych `<ptrauth.h>` dostępnych w Clang/LLVM znajdziesz w odnośniku na końcu tej strony.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="tagged-pointer-objects"></span>Obiekty ze wskaźnikami tagowanymi

Niektóre klasy Foundation unikają alokacji na stercie, kodując ładunek obiektu bezpośrednio w wartości wskaźnika (wskaźniki tagowane). Sposób wykrywania różni się w zależności od platformy (np. najbardziej znaczący bit w arm64, najmniej znaczący w macOS na x86_64). Obiekty tagowane nie mają zwykłego `isa` zapisanego w pamięci; środowisko wykonawcze ustala klasę na podstawie bitów tagu.<sup>[[2]](#references)</sup> Podczas sprawdzania dowolnych wartości `id`:

- Zamiast odczytywać pole `isa`, używaj interfejsów API środowiska wykonawczego: `object_getClass(obj)` / `[obj class]`.
- W LLDB wystarczy użyć `po (id)0xADDR`, aby prawidłowo wyświetlić instancje ze wskaźnikami tagowanymi, ponieważ środowisko wykonawcze ustala ich klasę.

### <span class="translation-source-anchor" id="swift-heap-objects-and-metadata"></span>Obiekty Swift na stercie i metadane

Czyste klasy Swift są również obiektami z nagłówkiem wskazującym metadane Swift (a nie Objective-C `isa`). Aby analizować działające procesy Swift bez ich modyfikowania, możesz użyć narzędzia `swift-inspect` z łańcucha narzędzi Swift, które wykorzystuje bibliotekę Remote Mirror do odczytu metadanych środowiska uruchomieniowego:

```bash
# Xcode toolchain (or Swift.org toolchain) provides swift-inspect
swift-inspect dump-raw-metadata <pid-or-name>
swift-inspect dump-arrays <pid-or-name>
# On Darwin additionally:
swift-inspect dump-concurrency <pid-or-name>
```

Jest to bardzo przydatne przy mapowaniu obiektów sterty Swift i zgodności z protokołami podczas inżynierii wstecznej aplikacji łączących Swift i Objective-C.

---

## <span class="translation-source-anchor" id="runtime-inspection-cheatsheet-lldb--frida"></span>Ściągawka dotycząca inspekcji środowiska uruchomieniowego (LLDB / Frida)

### LLDB

- Wyświetl obiekt lub klasę na podstawie surowego wskaźnika:

```lldb
(lldb) expr -l objc++ -O -- (id)0x0000000101234560
(lldb) expr -l objc++ -O -- (Class)object_getClass((id)0x0000000101234560)
```

- Zbadaj klasę Objective-C na podstawie wskaźnika do `self` metody obiektu w punkcie przerwania:

```lldb
(lldb) br se -n '-[NSFileManager fileExistsAtPath:]'
(lldb) r
... breakpoint hit ...
(lldb) po (id)$x0                 # self
(lldb) expr -l objc++ -O -- (Class)object_getClass((id)$x0)
```

- Zrzutuj sekcje zawierające metadane Objective-C (uwaga: wiele z nich znajduje się obecnie w `__DATA_CONST` / `__AUTH_CONST`):

```lldb
(lldb) image dump section --section __DATA_CONST.__objc_classlist
(lldb) image dump section --section __DATA_CONST.__objc_selrefs
(lldb) image dump section --section __AUTH_CONST.__auth_got
```

- Odczytaj pamięć znanego obiektu klasy, aby przejść do `class_ro_t` / `class_rw_t` podczas analizy list metod:

```lldb
(lldb) image lookup -r -n _OBJC_CLASS_$_NSFileManager
(lldb) memory read -fx -s8 0xADDRESS_OF_CLASS_OBJECT
```

### <span class="translation-source-anchor" id="frida-objectivec-and-swift"></span>Frida (Objective-C i Swift)

Frida udostępnia wysokopoziomowe interfejsy środowiska uruchomieniowego, które są bardzo przydatne do wykrywania i instrumentowania działających obiektów bez symboli:

- Wylicz klasy i metody, ustal rzeczywiste nazwy klas w czasie działania i przechwytuj selektory Objective-C:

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

- Mostek Swift: wyliczaj typy Swift i wchodź w interakcje z instancjami Swift (wymaga nowszej wersji Fridy; bardzo przydatne w przypadku celów z układami Apple Silicon).

---

## <span class="translation-source-anchor" id="references"></span>Źródła


- [1] [Clang/LLVM: uwierzytelnianie wskaźników i intrinsics z ptrauth.h (ABI arm64e)](https://clang.llvm.org/docs/PointerAuthentication.html)
- [2] [Otwarte źródła Apple — środowisko uruchomieniowe Objective-C `objc-object.h`](https://github.com/apple-oss-distributions/objc4/blob/main/runtime/objc-object.h)

{{#include ../../../banners/hacktricks-training.md}}
