# <span class="translation-source-anchor" id="objects-in-memory"></span>Oggetti in memoria

{{#include ../../../banners/hacktricks-training.md}}

## CFRuntimeClass

Gli oggetti CF* provengono da CoreFoundation, che fornisce più di 50 classi di oggetti come `CFString`, `CFNumber` o `CFAllocator`.

Tutte queste classi sono istanze della classe `CFRuntimeClass`, la cui chiamata restituisce un indice di `__CFRuntimeClassTable`. CFRuntimeClass è definita in [**CFRuntime.h**](https://opensource.apple.com/source/CF/CF-1153.18/CFRuntime.h.auto.html):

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

### <span class="translation-source-anchor" id="memory-sections-used"></span>Sezioni di memoria utilizzate

La maggior parte dei dati utilizzati dal runtime Objective‑C cambia durante l'esecuzione; perciò, utilizza varie sezioni della famiglia di segmenti Mach‑O `__DATA` in memoria. Storicamente, queste includevano:

- `__objc_msgrefs` (`message_ref_t`): riferimenti ai messaggi
- `__objc_ivar` (`ivar`): variabili di istanza
- `__objc_data` (`...`): dati mutabili
- `__objc_classrefs` (`Class`): riferimenti alle classi
- `__objc_superrefs` (`Class`): riferimenti alle superclassi
- `__objc_protorefs` (`protocol_t *`): riferimenti ai protocolli
- `__objc_selrefs` (`SEL`): riferimenti ai selettori
- `__objc_const` (`...`): dati di sola lettura delle classi e altri dati (si spera) costanti
- `__objc_imageinfo` (`version, flags`): utilizzato durante il caricamento dell'immagine: la versione attuale è `0`; i flag specificano il supporto GC preottimizzato, ecc.
- `__objc_protolist` (`protocol_t *`): elenco dei protocolli
- `__objc_nlcatlist` (`category_t`): puntatore alle categorie non lazy definite in questo binario
- `__objc_catlist` (`category_t`): puntatore alle categorie definite in questo binario
- `__objc_nlclslist` (`classref_t`): puntatore alle classi Objective‑C non lazy definite in questo binario
- `__objc_classlist` (`classref_t`): puntatori a tutte le classi Objective‑C definite in questo binario

Utilizza anche alcune sezioni del segmento `__TEXT` per memorizzare le costanti:

- `__objc_methname` (stringa C): nomi dei metodi
- `__objc_classname` (stringa C): nomi delle classi
- `__objc_methtype` (stringa C): Tipi dei metodi

Anche le versioni moderne di macOS/iOS (soprattutto sui chip Apple Silicon) collocano i metadati Objective‑C/Swift in:

- `__DATA_CONST`: metadati Objective‑C immutabili, condivisibili in sola lettura tra processi (ad esempio, molti elenchi `__objc_*` si trovano ora qui).
- `__AUTH` / `__AUTH_CONST`: segmenti contenenti puntatori che devono essere autenticati al caricamento o al momento dell'uso su arm64e (autenticazione dei puntatori). Inoltre, in `__AUTH_CONST` troverai `__auth_got`, anziché solo i legacy `__la_symbol_ptr`/`__got`. Quando strumentate o agganciate il codice, ricordate di considerare sia le voci `__got` sia quelle `__auth_got` nei binari moderni.

Per approfondire la pre-ottimizzazione di dyld (ad es. l'unificazione dei selettori e il precalcolo di classi e protocolli) e capire perché molte di queste sezioni sono «già corrette» quando provengono dalla cache condivisa, consultate i sorgenti Apple di `objc-opt` e le note sulla cache condivisa di dyld. Ciò influisce su dove e come è possibile modificare i metadati in fase di esecuzione.

{{#ref}}
../macos-files-folders-and-binaries/universal-binaries-and-mach-o-format.md
{{#endref}}

### <span class="translation-source-anchor" id="type-encoding"></span>Codifica dei tipi

Objective‑C usa la codifica per rappresentare i tipi di selettori e variabili, semplici e complessi:

- I tipi primitivi usano la prima lettera del tipo: `i` per `int`, `c` per `char`, `l` per `long`... Per i tipi senza segno si usa la lettera maiuscola (`L` per `unsigned long`).
- Gli altri tipi di dati usano lettere o simboli diversi, ad esempio `q` per `long long`, `b` per i campi di bit, `B` per i valori booleani, `#` per le classi, `@` per `id`, `*` per `char *`, `^` per i puntatori generici e `?` per i tipi non definiti.
- Gli array, le strutture e le unioni usano rispettivamente `[`, `{` e `(`.

#### <span class="translation-source-anchor" id="example-method-declaration"></span>Esempio di dichiarazione di un metodo

```objectivec
- (NSString *)processString:(id)input withOptions:(char *)options andError:(id)error;
```

Il selettore sarebbe `processString:withOptions:andError:`

#### <span class="translation-source-anchor" id="encoded-signature"></span>Firma codificata

- `id` viene codificato come `@`
- `char *` viene codificato come `*`

La codifica completa del tipo per il metodo è:

```less
@24@0:8@16*20^@24
```

#### <span class="translation-source-anchor" id="detailed-breakdown"></span>Analisi dettagliata

1. Tipo restituito (`NSString *`): codificato come `@`, con lunghezza 24
2. `self` (istanza dell'oggetto): codificato come `@`, all'offset 0
3. `_cmd` (selettore): codificato come `:`, all'offset 8
4. Primo argomento (`char * input`): codificato come `*`, all'offset 16
5. Secondo argomento (`NSDictionary * options`): codificato come `@`, all’offset 20
6. Terzo argomento (`NSError ** error`): codificato come `^@`, all’offset 24

Con il selettore e la codifica puoi ricostruire il metodo.

### <span class="translation-source-anchor" id="classes"></span>Classi

Le classi in Objective‑C sono struct C con proprietà, puntatori ai metodi e così via. È possibile trovare la struct `objc_class` nel [**codice sorgente**](https://opensource.apple.com/source/objc4/objc4-756.2/runtime/objc-runtime-new.h.auto.html):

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

Questa classe usa alcuni bit del campo `isa` per indicare informazioni sulla classe.

La struct contiene quindi un puntatore alla struct `class_ro_t`, memorizzata su disco, che contiene attributi della classe come il nome, i metodi di base, le proprietà e le variabili di istanza. Durante l’esecuzione viene usata una struttura aggiuntiva, `class_rw_t`, che contiene puntatori modificabili, ad esempio a metodi, protocolli e proprietà.

{{#ref}}
../macos-basic-objective-c.md
{{#endref}}

---

## <span class="translation-source-anchor" id="modern-object-representations-in-memory-arm64e-tagged-pointers-swift"></span>Rappresentazioni moderne degli oggetti in memoria (arm64e, puntatori tagged, Swift)

### <span class="translation-source-anchor" id="nonpointer-isa-and-pointer-authentication-arm64e"></span>`isa` non puntatore e autenticazione dei puntatori (arm64e)

Sui chip Apple Silicon e nei runtime recenti, `isa` di Objective‑C non è sempre un puntatore grezzo alla classe. Su arm64e è una struttura compressa che può contenere anche un codice di autenticazione del puntatore (PAC). A seconda della piattaforma, può includere campi come `nonpointer`, `has_assoc`, `weakly_referenced`, `extra_rc` e il puntatore alla classe stesso (traslato o firmato). Ciò significa che dereferenziare alla cieca i primi 8 byte di un oggetto Objective‑C non restituirà sempre un puntatore `Class` valido.<sup>[[2]](#references)</sup>

Note pratiche per il debug su arm64e:

- In genere LLDB rimuove i bit PAC quando stampa oggetti Objective‑C con `po`, ma quando si lavora con puntatori grezzi potrebbe essere necessario rimuovere manualmente l’autenticazione:
  
  ```lldb
  (lldb) expr -l objc++ -- #include <ptrauth.h>
  (lldb) expr -l objc++ -- void *raw = ptrauth_strip((void*)0x000000016f123abc, ptrauth_key_asda);
  (lldb) expr -l objc++ -O -- (Class)object_getClass((id)raw)
  ```

- Molti puntatori a funzioni e dati in Mach‑O risiedono in `__AUTH`/`__AUTH_CONST` e richiedono l’autenticazione prima dell’uso. Se si esegue l’interposizione o il re-binding (ad esempio, in stile fishhook), assicurarsi di gestire anche `__auth_got`, oltre al legacy `__got`.

Per un approfondimento sulle garanzie del linguaggio/ABI e sugli intrinseci `<ptrauth.h>` disponibili in Clang/LLVM, consultare il riferimento alla fine di questa pagina.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="tagged-pointer-objects"></span>Oggetti con puntatore tagged

Alcune classi di Foundation evitano l’allocazione heap codificando direttamente il payload dell’oggetto nel valore del puntatore (puntatori tagged). Il rilevamento varia a seconda della piattaforma (ad esempio, il bit più significativo su arm64, quello meno significativo su macOS x86_64). Gli oggetti tagged non hanno un `isa` regolare memorizzato in memoria; il runtime determina la classe dai bit del tag.<sup>[[2]](#references)</sup> Quando si esaminano valori `id` arbitrari:

- Usare le API del runtime invece di intervenire sul campo `isa`: `object_getClass(obj)` / `[obj class]`.
- In LLDB, basta usare `po (id)0xADDR` per stampare correttamente le istanze con puntatore tagged, perché il runtime viene consultato per determinare la classe.

### <span class="translation-source-anchor" id="swift-heap-objects-and-metadata"></span>Oggetti heap Swift e metadati

Anche le classi Swift pure sono oggetti con un’intestazione che punta ai metadati Swift (non a `isa` di Objective‑C). Per esaminare i processi Swift in esecuzione senza modificarli, puoi usare `swift-inspect` della toolchain Swift, che sfrutta la libreria Remote Mirror per leggere i metadati di runtime:

```bash
# Xcode toolchain (or Swift.org toolchain) provides swift-inspect
swift-inspect dump-raw-metadata <pid-or-name>
swift-inspect dump-arrays <pid-or-name>
# On Darwin additionally:
swift-inspect dump-concurrency <pid-or-name>
```

È molto utile per mappare gli oggetti heap Swift e le conformità ai protocolli quando si esegue il reverse engineering di app che combinano Swift e Objective‑C.

---

## <span class="translation-source-anchor" id="runtime-inspection-cheatsheet-lldb--frida"></span>Promemoria per l’ispezione a runtime (LLDB / Frida)

### LLDB

- Stampa un oggetto o una classe a partire da un puntatore grezzo:

```lldb
(lldb) expr -l objc++ -O -- (id)0x0000000101234560
(lldb) expr -l objc++ -O -- (Class)object_getClass((id)0x0000000101234560)
```

- Esamina la classe Objective‑C a partire da un puntatore a `self` del metodo di un oggetto in corrispondenza di un breakpoint:

```lldb
(lldb) br se -n '-[NSFileManager fileExistsAtPath:]'
(lldb) r
... breakpoint hit ...
(lldb) po (id)$x0                 # self
(lldb) expr -l objc++ -O -- (Class)object_getClass((id)$x0)
```

- Elenca le sezioni che contengono metadati Objective‑C (nota: molte si trovano ora in `__DATA_CONST` / `__AUTH_CONST`):

```lldb
(lldb) image dump section --section __DATA_CONST.__objc_classlist
(lldb) image dump section --section __DATA_CONST.__objc_selrefs
(lldb) image dump section --section __AUTH_CONST.__auth_got
```

- Leggi la memoria di un oggetto classe noto per passare a `class_ro_t` / `class_rw_t` durante il reverse engineering degli elenchi di metodi:

```lldb
(lldb) image lookup -r -n _OBJC_CLASS_$_NSFileManager
(lldb) memory read -fx -s8 0xADDRESS_OF_CLASS_OBJECT
```

### <span class="translation-source-anchor" id="frida-objectivec-and-swift"></span>Frida (Objective‑C e Swift)

Frida offre bridge di runtime di alto livello, molto utili per individuare e strumentare oggetti in esecuzione senza simboli:

- Enumera classi e metodi, risolvi i nomi effettivi delle classi a runtime e intercetta i selettori Objective‑C:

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

- Bridge Swift: enumera i tipi Swift e interagisci con le istanze Swift (richiede una versione recente di Frida; molto utile sui target Apple Silicon).

---

## <span class="translation-source-anchor" id="references"></span>Riferimenti


- [1] [Clang/LLVM: autenticazione dei puntatori e intrinseche ptrauth.h (ABI arm64e)](https://clang.llvm.org/docs/PointerAuthentication.html)
- [2] [Codice sorgente aperto Apple - runtime Objective-C `objc-object.h`](https://github.com/apple-oss-distributions/objc4/blob/main/runtime/objc-object.h)

{{#include ../../../banners/hacktricks-training.md}}
