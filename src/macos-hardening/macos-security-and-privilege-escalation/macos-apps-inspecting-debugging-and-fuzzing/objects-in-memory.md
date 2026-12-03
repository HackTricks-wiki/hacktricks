# <span class="translation-source-anchor" id="objects-in-memory"></span>Objekte im Speicher

{{#include ../../../banners/hacktricks-training.md}}

## CFRuntimeClass

CF*-Objekte stammen aus CoreFoundation, das mehr als 50 Objektklassen bereitstellt, etwa `CFString`, `CFNumber` oder `CFAllocator`.

Alle diese Klassen sind Instanzen der Klasse `CFRuntimeClass`. Bei ihrem Aufruf gibt sie einen Index für die `__CFRuntimeClassTable` zurück. CFRuntimeClass ist in [**CFRuntime.h**](https://opensource.apple.com/source/CF/CF-1153.18/CFRuntime.h.auto.html) definiert:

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

### <span class="translation-source-anchor" id="memory-sections-used"></span>Verwendete Speicherbereiche

Die meisten vom Objective-C-Runtime verwendeten Daten ändern sich während der Ausführung. Daher nutzt sie mehrere Speicherbereiche aus der Mach-O-Segmentfamilie `__DATA`. Historisch gehörten dazu:

- `__objc_msgrefs` (`message_ref_t`): Nachrichtenreferenzen
- `__objc_ivar` (`ivar`): Instanzvariablen
- `__objc_data` (`...`): Veränderliche Daten
- `__objc_classrefs` (`Class`): Klassenreferenzen
- `__objc_superrefs` (`Class`): Oberklassenreferenzen
- `__objc_protorefs` (`protocol_t *`): Protokollreferenzen
- `__objc_selrefs` (`SEL`): Selektorreferenzen
- `__objc_const` (`...`): Schreibgeschützte Klassendaten und andere (hoffentlich) konstante Daten
- `__objc_imageinfo` (`version, flags`): Wird beim Laden des Images verwendet: Die aktuelle Version ist `0`; die Flags geben unter anderem die Unterstützung für voroptimiertes GC an.
- `__objc_protolist` (`protocol_t *`): Protokollliste
- `__objc_nlcatlist` (`category_t`): Zeiger auf nicht verzögert geladene Kategorien, die in dieser Binärdatei definiert sind
- `__objc_catlist` (`category_t`): Zeiger auf Kategorien, die in dieser Binärdatei definiert sind
- `__objc_nlclslist` (`classref_t`): Zeiger auf nicht verzögert geladene Objective-C-Klassen, die in dieser Binärdatei definiert sind
- `__objc_classlist` (`classref_t`): Zeiger auf alle Objective-C-Klassen, die in dieser Binärdatei definiert sind

Außerdem nutzt sie einige Speicherbereiche im Segment `__TEXT`, um Konstanten zu speichern:

- `__objc_methname` (C-String): Methodennamen
- `__objc_classname` (C-String): Klassennamen
- `__objc_methtype` (C-String): Methodentypen

Modernes macOS/iOS (insbesondere auf Apple Silicon) speichert Objective-C-/Swift-Metadaten auch in:

- `__DATA_CONST`: unveränderliche Objective-C-Metadaten, die prozessübergreifend schreibgeschützt gemeinsam genutzt werden können (beispielsweise befinden sich viele `__objc_*`-Listen inzwischen hier).
- `__AUTH` / `__AUTH_CONST`: Segmente mit Zeigern, die beim Laden oder zur Laufzeit auf arm64e authentifiziert werden müssen (Pointer Authentication). In `__AUTH_CONST` finden Sie außerdem `__auth_got` anstelle ausschließlich der älteren `__la_symbol_ptr`/`__got`. Berücksichtigen Sie beim Instrumentieren oder Hooking in modernen Binärdateien sowohl `__got`- als auch `__auth_got`-Einträge.

Hintergrundinformationen zur dyld-Voroptimierung (z. B. zur Vereinheitlichung von Selektoren und zur Vorberechnung von Klassen/Protokollen) und dazu, warum viele dieser Abschnitte bei Verwendung des Shared Caches „bereits angepasst“ sind, finden Sie in den Apple-Quellen zu `objc-opt` und den Hinweisen zum dyld Shared Cache. Dies wirkt sich darauf aus, wo und wie Sie Metadaten zur Laufzeit patchen können.

{{#ref}}
../macos-files-folders-and-binaries/universal-binaries-and-mach-o-format.md
{{#endref}}

### <span class="translation-source-anchor" id="type-encoding"></span>Typkodierung

Objective-C verwendet Mangling, um Selektor- und Variablentypen einfacher und komplexer Typen zu kodieren:

- Primitive Typen werden mit ihrem Anfangsbuchstaben kodiert: `i` für `int`, `c` für `char`, `l` für `long` … Bei vorzeichenlosen Typen wird der Großbuchstabe verwendet (`L` für `unsigned long`).
- Andere Datentypen werden mit anderen Buchstaben oder Symbolen kodiert, etwa `q` für `long long`, `b` für Bitfelder, `B` für boolesche Werte, `#` für Klassen, `@` für `id`, `*` für `char *`, `^` für generische Zeiger und `?` für undefinierte Typen.
- Arrays, Strukturen und Unions verwenden jeweils `[`, `{` und `(`.

#### <span class="translation-source-anchor" id="example-method-declaration"></span>Beispiel einer Methodendeklaration

```objectivec
- (NSString *)processString:(id)input withOptions:(char *)options andError:(id)error;
```

Der Selektor wäre `processString:withOptions:andError:`.

#### <span class="translation-source-anchor" id="encoded-signature"></span>Kodierte Signatur

- `id` wird als `@` kodiert.
- `char *` wird als `*` kodiert.

Die vollständige Typkodierung für die Methode lautet:

```less
@24@0:8@16*20^@24
```

#### <span class="translation-source-anchor" id="detailed-breakdown"></span>Detaillierte Aufschlüsselung

1. Rückgabetyp (`NSString *`): als `@` mit Länge 24 kodiert
2. `self` (Objektinstanz): als `@` kodiert, bei Offset 0
3. `_cmd` (Selektor): als `:` kodiert, bei Offset 8
4. Erstes Argument (`char * input`): als `*` kodiert, bei Offset 16
5. Zweites Argument (`NSDictionary * options`): kodiert als `@`, bei Offset 20
6. Drittes Argument (`NSError ** error`): kodiert als `^@`, bei Offset 24

Mit dem Selektor und der Kodierung lässt sich die Methode rekonstruieren.

### <span class="translation-source-anchor" id="classes"></span>Klassen

Klassen in Objective‑C sind C-Strukturen mit Eigenschaften, Methodenzeigern usw. Die Struktur `objc_class` findet sich im [**Quellcode**](https://opensource.apple.com/source/objc4/objc4-756.2/runtime/objc-runtime-new.h.auto.html):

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

Diese Klasse verwendet einige Bits des Felds `isa`, um Informationen über die Klasse anzugeben.

Die Struktur enthält dann einen Zeiger auf die auf der Festplatte gespeicherte Struktur `class_ro_t`, die Klassenattribute wie den Namen, Basismethoden, Eigenschaften und Instanzvariablen enthält. Zur Laufzeit wird zusätzlich die Struktur `class_rw_t` verwendet, die Zeiger auf veränderbare Elemente wie Methoden, Protokolle und Eigenschaften enthält.

{{#ref}}
../macos-basic-objective-c.md
{{#endref}}

---

## <span class="translation-source-anchor" id="modern-object-representations-in-memory-arm64e-tagged-pointers-swift"></span>Moderne Objektrepräsentationen im Speicher (arm64e, Tagged Pointer, Swift)

### <span class="translation-source-anchor" id="nonpointer-isa-and-pointer-authentication-arm64e"></span>Nicht-Zeiger-`isa` und Pointer Authentication (arm64e)

Auf Apple-Silicon-Geräten und in aktuellen Laufzeitumgebungen ist `isa` in Objective‑C nicht immer ein unveränderter Klassenzeiger. Auf arm64e ist es eine gepackte Struktur, die auch einen Pointer Authentication Code (PAC) enthalten kann. Je nach Plattform kann sie Felder wie `nonpointer`, `has_assoc`, `weakly_referenced`, `extra_rc` und den Klassenzeiger selbst (verschoben oder signiert) enthalten. Das bedeutet, dass das blinde Dereferenzieren der ersten 8 Bytes eines Objective‑C-Objekts nicht immer einen gültigen `Class`-Zeiger ergibt.<sup>[[2]](#references)</sup>

Praktische Hinweise zum Debuggen auf arm64e:

- LLDB entfernt PAC-Bits normalerweise für dich, wenn es Objective‑C-Objekte mit `po` ausgibt. Bei der Arbeit mit rohen Zeigern musst du die Authentifizierung jedoch möglicherweise manuell entfernen:
  
  ```lldb
  (lldb) expr -l objc++ -- #include <ptrauth.h>
  (lldb) expr -l objc++ -- void *raw = ptrauth_strip((void*)0x000000016f123abc, ptrauth_key_asda);
  (lldb) expr -l objc++ -O -- (Class)object_getClass((id)raw)
  ```

- Viele Funktions- und Datenzeiger in Mach‑O befinden sich in `__AUTH`/`__AUTH_CONST` und müssen vor der Verwendung authentifiziert werden. Wenn du Funktionen abfängst oder neu bindest (z. B. im Stil von fishhook), musst du neben dem älteren `__got` auch `__auth_got` berücksichtigen.

Ausführliche Informationen zu Sprach-/ABI-Garantien und den `<ptrauth.h>` Intrinsics von Clang/LLVM findest du in der Referenz am Ende dieser Seite.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="tagged-pointer-objects"></span>Tagged-Pointer-Objekte

Einige Foundation-Klassen vermeiden Heap-Allokationen, indem sie die Nutzdaten des Objekts direkt im Zeigerwert codieren (Tagged Pointer). Die Erkennung unterscheidet sich je nach Plattform (z. B. höchstwertiges Bit auf arm64, niederwertigstes Bit auf macOS mit x86_64). Tagged-Objekte haben kein reguläres `isa`, das im Speicher abgelegt ist; die Laufzeitumgebung ermittelt die Klasse anhand der Tag-Bits.<sup>[[2]](#references)</sup> Beim Untersuchen beliebiger `id`-Werte:

- Verwende Laufzeit-APIs, statt das Feld `isa` direkt auszulesen: `object_getClass(obj)` / `[obj class]`.
- In LLDB gibt `po (id)0xADDR` Tagged-Pointer-Instanzen korrekt aus, da die Laufzeitumgebung zur Ermittlung der Klasse herangezogen wird.

### <span class="translation-source-anchor" id="swift-heap-objects-and-metadata"></span>Swift-Heap-Objekte und Metadaten

Reine Swift-Klassen sind ebenfalls Objekte mit einem Header, der auf Swift-Metadaten verweist (nicht auf Objective‑C `isa`). Um laufende Swift-Prozesse zu untersuchen, ohne sie zu verändern, können Sie die Swift-Toolchain `swift-inspect` verwenden, die mithilfe der Remote-Mirror-Bibliothek Laufzeitmetadaten ausliest:

```bash
# Xcode toolchain (or Swift.org toolchain) provides swift-inspect
swift-inspect dump-raw-metadata <pid-or-name>
swift-inspect dump-arrays <pid-or-name>
# On Darwin additionally:
swift-inspect dump-concurrency <pid-or-name>
```

Das ist sehr nützlich, um Swift-Heap-Objekte und Protokollkonformitäten zuzuordnen, wenn man Apps mit einer Mischung aus Swift und Objective-C zurückentwickelt.

---

## <span class="translation-source-anchor" id="runtime-inspection-cheatsheet-lldb--frida"></span>Spickzettel zur Laufzeitinspektion (LLDB / Frida)

### LLDB

- Objekt oder Klasse anhand eines rohen Zeigers ausgeben:

```lldb
(lldb) expr -l objc++ -O -- (id)0x0000000101234560
(lldb) expr -l objc++ -O -- (Class)object_getClass((id)0x0000000101234560)
```

- Objective-C-Klasse anhand eines Zeigers auf das `self` einer Objektmethode an einem Haltepunkt untersuchen:

```lldb
(lldb) br se -n '-[NSFileManager fileExistsAtPath:]'
(lldb) r
... breakpoint hit ...
(lldb) po (id)$x0                 # self
(lldb) expr -l objc++ -O -- (Class)object_getClass((id)$x0)
```

- Abschnitte mit Objective-C-Metadaten ausgeben (Hinweis: Viele davon befinden sich inzwischen in `__DATA_CONST` / `__AUTH_CONST`):

```lldb
(lldb) image dump section --section __DATA_CONST.__objc_classlist
(lldb) image dump section --section __DATA_CONST.__objc_selrefs
(lldb) image dump section --section __AUTH_CONST.__auth_got
```

- Speicher eines bekannten Klassenobjekts auslesen, um bei der Analyse von Methodenlisten zu `class_ro_t` / `class_rw_t` zu gelangen:

```lldb
(lldb) image lookup -r -n _OBJC_CLASS_$_NSFileManager
(lldb) memory read -fx -s8 0xADDRESS_OF_CLASS_OBJECT
```

### <span class="translation-source-anchor" id="frida-objectivec-and-swift"></span>Frida (Objective-C und Swift)

Frida bietet praktische Laufzeit-Bridges auf hoher Ebene, mit denen sich laufende Objekte ohne Symbole leicht entdecken und instrumentieren lassen:

- Klassen und Methoden aufzählen, tatsächliche Klassennamen zur Laufzeit ermitteln und Objective-C-Selektoren abfangen:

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

- Swift-Bridge: Swift-Typen aufzählen und mit Swift-Instanzen interagieren (erfordert eine aktuelle Frida-Version; sehr nützlich auf Apple-Silicon-Zielen).

---

## <span class="translation-source-anchor" id="references"></span>Quellen


- [1] [Clang/LLVM: Pointer Authentication und die ptrauth.h-Intrinsics (arm64e-ABI)](https://clang.llvm.org/docs/PointerAuthentication.html)
- [2] [Apple Open Source – Objective-C-Laufzeit `objc-object.h`](https://github.com/apple-oss-distributions/objc4/blob/main/runtime/objc-object.h)

{{#include ../../../banners/hacktricks-training.md}}
