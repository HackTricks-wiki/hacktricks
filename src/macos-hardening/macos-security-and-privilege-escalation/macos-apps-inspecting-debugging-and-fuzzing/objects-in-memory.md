# <span class="translation-source-anchor" id="objects-in-memory"></span>Objets en mémoire

{{#include ../../../banners/hacktricks-training.md}}

## CFRuntimeClass

Les objets CF* proviennent de CoreFoundation, qui fournit plus de 50 classes d’objets, comme `CFString`, `CFNumber` ou `CFAllocator`.

Toutes ces classes sont des instances de la classe `CFRuntimeClass`, qui, lorsqu’elle est appelée, renvoie un index vers `__CFRuntimeClassTable`. CFRuntimeClass est définie dans [**CFRuntime.h**](https://opensource.apple.com/source/CF/CF-1153.18/CFRuntime.h.auto.html) :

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

### <span class="translation-source-anchor" id="memory-sections-used"></span>Sections de mémoire utilisées

La plupart des données utilisées par l’environnement d’exécution Objective‑C changent pendant l’exécution ; celui-ci utilise donc plusieurs sections de la famille de segments Mach‑O `__DATA` en mémoire. Historiquement, elles comprenaient :

- `__objc_msgrefs` (`message_ref_t`) : références de messages
- `__objc_ivar` (`ivar`) : variables d’instance
- `__objc_data` (`...`) : données modifiables
- `__objc_classrefs` (`Class`) : références de classes
- `__objc_superrefs` (`Class`) : références de superclasses
- `__objc_protorefs` (`protocol_t *`) : références de protocoles
- `__objc_selrefs` (`SEL`) : références de sélecteurs
- `__objc_const` (`...`) : données de classe en lecture seule et autres données (espérons-le) constantes
- `__objc_imageinfo` (`version, flags`) : utilisé lors du chargement de l’image : la version actuelle est `0` ; les indicateurs spécifient notamment la prise en charge du GC préoptimisé.
- `__objc_protolist` (`protocol_t *`) : liste de protocoles
- `__objc_nlcatlist` (`category_t`) : pointeur vers les catégories non paresseuses définies dans ce binaire
- `__objc_catlist` (`category_t`) : pointeur vers les catégories définies dans ce binaire
- `__objc_nlclslist` (`classref_t`) : pointeur vers les classes Objective‑C non paresseuses définies dans ce binaire
- `__objc_classlist` (`classref_t`) : pointeurs vers toutes les classes Objective‑C définies dans ce binaire

Il utilise également quelques sections du segment `__TEXT` pour stocker des constantes :

- `__objc_methname` (chaîne C) : noms des méthodes
- `__objc_classname` (chaîne C) : noms des classes
- `__objc_methtype` (chaîne C) : types de méthodes

Les versions modernes de macOS/iOS (en particulier sur les puces Apple Silicon) stockent également les métadonnées Objective-C/Swift dans :

- `__DATA_CONST` : métadonnées Objective-C immuables, partageables en lecture seule entre les processus (par exemple, de nombreuses listes `__objc_*` se trouvent désormais ici).
- `__AUTH` / `__AUTH_CONST` : segments contenant des pointeurs qui doivent être authentifiés au chargement ou lors de leur utilisation sur arm64e (authentification des pointeurs). Vous verrez également `__auth_got` dans `__AUTH_CONST`, à la place des seules sections historiques `__la_symbol_ptr`/`__got`. Lors de l’instrumentation ou de l’interception, pensez à prendre en compte les entrées `__got` et `__auth_got` dans les binaires modernes.

Pour en savoir plus sur la pré-optimisation de dyld (par ex., l’unicisation des sélecteurs et le pré-calcul des classes/protocoles), ainsi que sur les raisons pour lesquelles nombre de ces sections sont « déjà corrigées » lorsqu’elles proviennent du cache partagé, consultez les sources `objc-opt` d’Apple et les notes sur le cache partagé de dyld. Cela influe sur les endroits et les méthodes permettant de modifier les métadonnées à l’exécution.

{{#ref}}
../macos-files-folders-and-binaries/universal-binaries-and-mach-o-format.md
{{#endref}}

### <span class="translation-source-anchor" id="type-encoding"></span>Encodage des types

Objective-C utilise le mangling pour encoder les types des sélecteurs et des variables, qu’ils soient simples ou complexes :

- Les types primitifs utilisent leur première lettre : `i` pour `int`, `c` pour `char`, `l` pour `long`… La lettre majuscule est utilisée pour les types non signés (`L` pour `unsigned long`).
- Les autres types de données utilisent d’autres lettres ou symboles, comme `q` pour `long long`, `b` pour les champs de bits, `B` pour les booléens, `#` pour les classes, `@` pour `id`, `*` pour `char *`, `^` pour les pointeurs génériques et `?` pour un type indéfini.
- Les tableaux, les structures et les unions utilisent respectivement `[`, `{` et `(`.

#### <span class="translation-source-anchor" id="example-method-declaration"></span>Exemple de déclaration de méthode

```objectivec
- (NSString *)processString:(id)input withOptions:(char *)options andError:(id)error;
```

Le sélecteur serait `processString:withOptions:andError:`

#### <span class="translation-source-anchor" id="encoded-signature"></span>Signature encodée

- `id` est encodé sous la forme `@`
- `char *` est encodé sous la forme `*`

L’encodage complet du type de la méthode est :

```less
@24@0:8@16*20^@24
```

#### <span class="translation-source-anchor" id="detailed-breakdown"></span>Analyse détaillée

1. Type de retour (`NSString *`) : encodé sous la forme `@`, avec une longueur de 24
2. `self` (instance d’objet) : encodé sous la forme `@`, à la position 0
3. `_cmd` (sélecteur) : encodé sous la forme `:`, à la position 8
4. Premier argument (`char * input`) : encodé sous la forme `*`, à la position 16
5. Deuxième argument (`NSDictionary * options`) : encodé sous la forme `@`, à l’offset 20
6. Troisième argument (`NSError ** error`) : encodé sous la forme `^@`, à l’offset 24

Le sélecteur et l’encodage permettent de reconstruire la méthode.

### Classes

Les classes Objective‑C sont des structures C contenant des propriétés, des pointeurs de méthode, etc. Il est possible de trouver la structure `objc_class` dans le [**code source**](https://opensource.apple.com/source/objc4/objc4-756.2/runtime/objc-runtime-new.h.auto.html) :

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

Cette classe utilise certains bits du champ `isa` pour indiquer des informations sur la classe.

La structure contient ensuite un pointeur vers la structure `class_ro_t`, stockée sur disque, qui contient des attributs de la classe tels que son nom, ses méthodes de base, ses propriétés et ses variables d’instance. À l’exécution, une structure supplémentaire, `class_rw_t`, est utilisée ; elle contient des pointeurs modifiables, notamment vers les méthodes, les protocoles et les propriétés.

{{#ref}}
../macos-basic-objective-c.md
{{#endref}}

---

## <span class="translation-source-anchor" id="modern-object-representations-in-memory-arm64e-tagged-pointers-swift"></span>Représentations modernes des objets en mémoire (arm64e, pointeurs balisés, Swift)

### <span class="translation-source-anchor" id="nonpointer-isa-and-pointer-authentication-arm64e"></span>`isa` sans pointeur et authentification des pointeurs (arm64e)

Sur Apple Silicon et dans les environnements d’exécution récents, `isa` d’Objective‑C n’est pas toujours un pointeur de classe brut. Sur arm64e, il s’agit d’une structure compactée qui peut aussi contenir un code d’authentification de pointeur (PAC). Selon la plateforme, elle peut inclure des champs tels que `nonpointer`, `has_assoc`, `weakly_referenced`, `extra_rc` et le pointeur de classe lui-même (décalé ou signé). Cela signifie que déréférencer aveuglément les 8 premiers octets d’un objet Objective‑C ne renverra pas toujours un pointeur `Class` valide.<sup>[[2]](#references)</sup>

Conseils pratiques pour le débogage sur arm64e :

- Lorsqu’il affiche des objets Objective‑C avec `po`, LLDB supprime généralement pour vous les bits PAC ; toutefois, si vous manipulez des pointeurs bruts, vous devrez peut-être supprimer manuellement l’authentification :
  
  ```lldb
  (lldb) expr -l objc++ -- #include <ptrauth.h>
  (lldb) expr -l objc++ -- void *raw = ptrauth_strip((void*)0x000000016f123abc, ptrauth_key_asda);
  (lldb) expr -l objc++ -O -- (Class)object_getClass((id)raw)
  ```

- De nombreux pointeurs de fonction ou de données dans Mach‑O se trouvent dans `__AUTH`/`__AUTH_CONST` et doivent être authentifiés avant utilisation. Si vous effectuez de l’interposition ou une nouvelle liaison (par exemple, à la manière de fishhook), veillez également à gérer `__auth_got`, en plus de l’ancien `__got`.

Pour approfondir les garanties du langage et de l’ABI ainsi que les intrinsèques `<ptrauth.h>` disponibles dans Clang/LLVM, consultez la référence à la fin de cette page.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="tagged-pointer-objects"></span>Objets à pointeur balisé

Certaines classes Foundation évitent l’allocation sur le tas en encodant directement la charge utile de l’objet dans la valeur du pointeur (pointeurs balisés). La détection varie selon la plateforme (par exemple, le bit de poids fort sur arm64, le bit de poids faible sur macOS x86_64). Les objets balisés n’ont pas de `isa` classique stocké en mémoire ; l’environnement d’exécution détermine la classe à partir des bits de balisage.<sup>[[2]](#references)</sup> Lors de l’inspection de valeurs `id` arbitraires :

- Utilisez les API d’exécution plutôt que de consulter le champ `isa` : `object_getClass(obj)` / `[obj class]`.
- Dans LLDB, il suffit d’utiliser `po (id)0xADDR` pour afficher correctement les instances à pointeur balisé, car l’environnement d’exécution est consulté pour déterminer la classe.

### <span class="translation-source-anchor" id="swift-heap-objects-and-metadata"></span>Objets Swift sur le tas et métadonnées

Les classes Swift pures sont également des objets avec un en-tête pointant vers les métadonnées Swift (et non vers `isa` d’Objective-C). Pour examiner des processus Swift en cours d’exécution sans les modifier, vous pouvez utiliser `swift-inspect`, fourni avec la chaîne d’outils Swift, qui s’appuie sur la bibliothèque Remote Mirror pour lire les métadonnées d’exécution :

```bash
# Xcode toolchain (or Swift.org toolchain) provides swift-inspect
swift-inspect dump-raw-metadata <pid-or-name>
swift-inspect dump-arrays <pid-or-name>
# On Darwin additionally:
swift-inspect dump-concurrency <pid-or-name>
```

C’est très utile pour cartographier les objets du tas Swift et les conformités aux protocoles lors de la rétro-ingénierie d’applications mêlant Swift et Objective-C.

---

## <span class="translation-source-anchor" id="runtime-inspection-cheatsheet-lldb--frida"></span>Aide-mémoire pour l’inspection à l’exécution (LLDB / Frida)

### LLDB

- Afficher l’objet ou la classe à partir d’un pointeur brut :

```lldb
(lldb) expr -l objc++ -O -- (id)0x0000000101234560
(lldb) expr -l objc++ -O -- (Class)object_getClass((id)0x0000000101234560)
```

- Examiner la classe Objective-C à partir d’un pointeur vers `self`, dans une méthode d’objet au niveau d’un point d’arrêt :

```lldb
(lldb) br se -n '-[NSFileManager fileExistsAtPath:]'
(lldb) r
... breakpoint hit ...
(lldb) po (id)$x0                 # self
(lldb) expr -l objc++ -O -- (Class)object_getClass((id)$x0)
```

- Afficher les sections contenant les métadonnées Objective-C (remarque : nombre d’entre elles se trouvent désormais dans `__DATA_CONST` / `__AUTH_CONST`) :

```lldb
(lldb) image dump section --section __DATA_CONST.__objc_classlist
(lldb) image dump section --section __DATA_CONST.__objc_selrefs
(lldb) image dump section --section __AUTH_CONST.__auth_got
```

- Lire la mémoire d’un objet de classe connu pour accéder à `class_ro_t` / `class_rw_t` lors de la rétro-ingénierie des listes de méthodes :

```lldb
(lldb) image lookup -r -n _OBJC_CLASS_$_NSFileManager
(lldb) memory read -fx -s8 0xADDRESS_OF_CLASS_OBJECT
```

### <span class="translation-source-anchor" id="frida-objectivec-and-swift"></span>Frida (Objective-C et Swift)

Frida fournit des passerelles d’exécution de haut niveau très pratiques pour découvrir et instrumenter des objets en cours d’exécution sans symboles :

- Énumérer les classes et les méthodes, résoudre les noms réels des classes à l’exécution et intercepter les sélecteurs Objective-C :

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

- Passerelle Swift : énumérer les types Swift et interagir avec les instances Swift (nécessite une version récente de Frida ; très utile sur les cibles Apple Silicon).

---

## <span class="translation-source-anchor" id="references"></span>Références


- [1] [Clang/LLVM : authentification des pointeurs et fonctions intrinsèques de ptrauth.h (ABI arm64e)](https://clang.llvm.org/docs/PointerAuthentication.html)
- [2] [Code source ouvert d’Apple — environnement d’exécution Objective-C `objc-object.h`](https://github.com/apple-oss-distributions/objc4/blob/main/runtime/objc-object.h)

{{#include ../../../banners/hacktricks-training.md}}
