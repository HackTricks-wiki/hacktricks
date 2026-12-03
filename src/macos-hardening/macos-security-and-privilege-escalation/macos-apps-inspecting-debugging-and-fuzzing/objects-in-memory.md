# <span class="translation-source-anchor" id="objects-in-memory"></span>Objetos en memoria

{{#include ../../../banners/hacktricks-training.md}}

## CFRuntimeClass

Los objetos CF* provienen de CoreFoundation, que ofrece más de 50 clases de objetos, como `CFString`, `CFNumber` o `CFAllocator`.

Todas estas clases son instancias de la clase `CFRuntimeClass`, que, al invocarse, devuelve un índice de `__CFRuntimeClassTable`. CFRuntimeClass se define en [**CFRuntime.h**](https://opensource.apple.com/source/CF/CF-1153.18/CFRuntime.h.auto.html):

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

### <span class="translation-source-anchor" id="memory-sections-used"></span>Secciones de memoria utilizadas

La mayoría de los datos utilizados por el entorno de ejecución de Objective‑C cambian durante la ejecución; por lo tanto, utiliza varias secciones de la familia de segmentos Mach‑O `__DATA` en memoria. Históricamente, estas incluían:

- `__objc_msgrefs` (`message_ref_t`): referencias a mensajes
- `__objc_ivar` (`ivar`): variables de instancia
- `__objc_data` (`...`): datos mutables
- `__objc_classrefs` (`Class`): referencias a clases
- `__objc_superrefs` (`Class`): referencias a superclases
- `__objc_protorefs` (`protocol_t *`): referencias a protocolos
- `__objc_selrefs` (`SEL`): referencias a selectores
- `__objc_const` (`...`): datos de solo lectura de clases y otros datos (esperemos) constantes
- `__objc_imageinfo` (`version, flags`): se utiliza durante la carga de la imagen: versión actual `0`; las marcas especifican compatibilidad con GC preoptimizado, etc.
- `__objc_protolist` (`protocol_t *`): lista de protocolos
- `__objc_nlcatlist` (`category_t`): puntero a las categorías no perezosas definidas en este binario
- `__objc_catlist` (`category_t`): puntero a las categorías definidas en este binario
- `__objc_nlclslist` (`classref_t`): puntero a las clases de Objective‑C no perezosas definidas en este binario
- `__objc_classlist` (`classref_t`): punteros a todas las clases de Objective‑C definidas en este binario

También utiliza algunas secciones del segmento `__TEXT` para almacenar constantes:

- `__objc_methname` (cadena C): nombres de métodos
- `__objc_classname` (cadena C): nombres de clases
- `__objc_methtype` (cadena C): tipos de método

En las versiones modernas de macOS/iOS (especialmente en Apple Silicon), los metadatos de Objective‑C/Swift también se encuentran en:

- `__DATA_CONST`: metadatos inmutables de Objective‑C que se pueden compartir en modo de solo lectura entre procesos (por ejemplo, muchas listas `__objc_*` ahora se encuentran aquí).
- `__AUTH` / `__AUTH_CONST`: segmentos que contienen punteros que deben autenticarse al cargarse o al usarse en arm64e (autenticación de punteros). También encontrarás `__auth_got` en `__AUTH_CONST` en lugar de únicamente los antiguos `__la_symbol_ptr`/`__got`. Al instrumentar o interceptar funciones, recuerda tener en cuenta tanto las entradas `__got` como las `__auth_got` en los binarios modernos.

Para obtener información de contexto sobre la preoptimización de dyld (por ejemplo, la unificación de selectores y el precálculo de clases/protocolos) y por qué muchas de estas secciones ya están «ajustadas» al provenir de la caché compartida, consulta el código fuente de Apple `objc-opt` y las notas sobre la caché compartida de dyld. Esto afecta dónde y cómo puedes modificar los metadatos en tiempo de ejecución.

{{#ref}}
../macos-files-folders-and-binaries/universal-binaries-and-mach-o-format.md
{{#endref}}

### <span class="translation-source-anchor" id="type-encoding"></span>Codificación de tipos

Objective‑C utiliza la alteración de nombres para codificar los tipos de selectores y variables, tanto simples como complejos:

- Los tipos primitivos usan la primera letra de su nombre: `i` para `int`, `c` para `char`, `l` para `long`... y usan la mayúscula si no tienen signo (`L` para `unsigned long`).
- Otros tipos de datos usan otras letras o símbolos, como `q` para `long long`, `b` para campos de bits, `B` para booleanos, `#` para clases, `@` para `id`, `*` para `char *`, `^` para punteros genéricos y `?` para tipos indefinidos.
- Los arreglos, las estructuras y las uniones usan `[`, `{` y `(`, respectivamente.

#### <span class="translation-source-anchor" id="example-method-declaration"></span>Ejemplo de declaración de método

```objectivec
- (NSString *)processString:(id)input withOptions:(char *)options andError:(id)error;
```

El selector sería `processString:withOptions:andError:`

#### <span class="translation-source-anchor" id="encoded-signature"></span>Firma codificada

- `id` se codifica como `@`
- `char *` se codifica como `*`

La codificación completa del tipo del método es:

```less
@24@0:8@16*20^@24
```

#### <span class="translation-source-anchor" id="detailed-breakdown"></span>Desglose detallado

1. Tipo de retorno (`NSString *`): se codifica como `@` con longitud 24
2. `self` (instancia del objeto): se codifica como `@`, en el desplazamiento 0
3. `_cmd` (selector): se codifica como `:`, en el desplazamiento 8
4. Primer argumento (`char * input`): se codifica como `*`, en el desplazamiento 16
5. Segundo argumento (`NSDictionary * options`): codificado como `@`, en el desplazamiento 20
6. Tercer argumento (`NSError ** error`): codificado como `^@`, en el desplazamiento 24

Con el selector y la codificación puedes reconstruir el método.

### <span class="translation-source-anchor" id="classes"></span>Clases

Las clases en Objective‑C son estructuras C con propiedades, punteros a métodos, etc. Es posible encontrar la estructura `objc_class` en el [**código fuente**](https://opensource.apple.com/source/objc4/objc4-756.2/runtime/objc-runtime-new.h.auto.html):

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

Esta clase utiliza algunos bits del campo `isa` para indicar información sobre la clase.

A continuación, la estructura tiene un puntero a la estructura `class_ro_t`, almacenada en disco, que contiene atributos de la clase, como su nombre, métodos base, propiedades y variables de instancia. Durante la ejecución se utiliza una estructura adicional, `class_rw_t`, que contiene punteros que pueden modificarse, como los de métodos, protocolos y propiedades.

{{#ref}}
../macos-basic-objective-c.md
{{#endref}}

---

## <span class="translation-source-anchor" id="modern-object-representations-in-memory-arm64e-tagged-pointers-swift"></span>Representaciones modernas de objetos en memoria (arm64e, punteros etiquetados, Swift)

### <span class="translation-source-anchor" id="nonpointer-isa-and-pointer-authentication-arm64e"></span>`isa` sin puntero y autenticación de punteros (arm64e)

En Apple Silicon y en los entornos de ejecución recientes, `isa` de Objective‑C no siempre es un puntero de clase sin procesar. En arm64e es una estructura empaquetada que también puede contener un código de autenticación de punteros (PAC). Según la plataforma, puede incluir campos como `nonpointer`, `has_assoc`, `weakly_referenced`, `extra_rc` y el propio puntero de clase (desplazado o firmado). Esto significa que desreferenciar a ciegas los primeros 8 bytes de un objeto de Objective‑C no siempre dará como resultado un puntero `Class` válido.<sup>[[2]](#references)</sup>

Notas prácticas para depurar en arm64e:

- LLDB normalmente elimina los bits PAC al mostrar objetos de Objective‑C con `po`, pero al trabajar con punteros sin procesar puede que tengas que quitar la autenticación manualmente:
  
  ```lldb
  (lldb) expr -l objc++ -- #include <ptrauth.h>
  (lldb) expr -l objc++ -- void *raw = ptrauth_strip((void*)0x000000016f123abc, ptrauth_key_asda);
  (lldb) expr -l objc++ -O -- (Class)object_getClass((id)raw)
  ```

- Muchos punteros a funciones o datos en Mach‑O se encuentran en `__AUTH`/`__AUTH_CONST` y requieren autenticación antes de usarse. Si estás interceptando o volviendo a vincular (por ejemplo, al estilo de fishhook), asegúrate de gestionar también `__auth_got`, además del `__got` heredado.

Para profundizar en las garantías del lenguaje/ABI y los intrínsecos `<ptrauth.h>` disponibles en Clang/LLVM, consulta la referencia al final de esta página.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="tagged-pointer-objects"></span>Objetos con punteros etiquetados

Algunas clases de Foundation evitan asignar memoria en el montón codificando directamente la carga útil del objeto en el valor del puntero (punteros etiquetados). La detección varía según la plataforma (por ejemplo, el bit más significativo en arm64 y el menos significativo en macOS x86_64). Los objetos etiquetados no tienen un `isa` convencional almacenado en memoria; el entorno de ejecución determina la clase a partir de los bits de etiqueta.<sup>[[2]](#references)</sup> Al inspeccionar valores `id` arbitrarios:

- Usa las API del entorno de ejecución en lugar de acceder directamente al campo `isa`: `object_getClass(obj)` / `[obj class]`.
- En LLDB, basta con `po (id)0xADDR` para mostrar correctamente las instancias de punteros etiquetados, porque el entorno de ejecución determina la clase.

### <span class="translation-source-anchor" id="swift-heap-objects-and-metadata"></span>Objetos de montón y metadatos de Swift

Las clases puras de Swift también son objetos con un encabezado que apunta a metadatos de Swift (no a `isa` de Objective‑C). Para inspeccionar procesos de Swift en ejecución sin modificarlos, puedes usar `swift-inspect` de la cadena de herramientas de Swift, que aprovecha la biblioteca Remote Mirror para leer los metadatos del entorno de ejecución:

```bash
# Xcode toolchain (or Swift.org toolchain) provides swift-inspect
swift-inspect dump-raw-metadata <pid-or-name>
swift-inspect dump-arrays <pid-or-name>
# On Darwin additionally:
swift-inspect dump-concurrency <pid-or-name>
```

Esto resulta muy útil para mapear objetos del heap de Swift y las conformidades a protocolos al realizar ingeniería inversa de aplicaciones que combinan Swift y ObjC.

---

## <span class="translation-source-anchor" id="runtime-inspection-cheatsheet-lldb--frida"></span>Guía rápida de inspección del entorno de ejecución (LLDB / Frida)

### LLDB

- Imprimir un objeto o una clase a partir de un puntero sin procesar:

```lldb
(lldb) expr -l objc++ -O -- (id)0x0000000101234560
(lldb) expr -l objc++ -O -- (Class)object_getClass((id)0x0000000101234560)
```

- Inspeccionar la clase de Objective‑C a partir de un puntero a `self` del método de un objeto en un punto de interrupción:

```lldb
(lldb) br se -n '-[NSFileManager fileExistsAtPath:]'
(lldb) r
... breakpoint hit ...
(lldb) po (id)$x0                 # self
(lldb) expr -l objc++ -O -- (Class)object_getClass((id)$x0)
```

- Volcar las secciones que contienen metadatos de Objective‑C (nota: muchas ahora están en `__DATA_CONST` / `__AUTH_CONST`):

```lldb
(lldb) image dump section --section __DATA_CONST.__objc_classlist
(lldb) image dump section --section __DATA_CONST.__objc_selrefs
(lldb) image dump section --section __AUTH_CONST.__auth_got
```

- Leer la memoria de un objeto de clase conocido para pasar a `class_ro_t` / `class_rw_t` al realizar ingeniería inversa de las listas de métodos:

```lldb
(lldb) image lookup -r -n _OBJC_CLASS_$_NSFileManager
(lldb) memory read -fx -s8 0xADDRESS_OF_CLASS_OBJECT
```

### <span class="translation-source-anchor" id="frida-objectivec-and-swift"></span>Frida (Objective‑C y Swift)

Frida ofrece puentes de alto nivel al entorno de ejecución que resultan muy prácticos para descubrir e instrumentar objetos en ejecución sin símbolos:

- Enumerar clases y métodos, resolver los nombres reales de las clases en tiempo de ejecución e interceptar selectores de Objective‑C:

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

- Puente de Swift: enumerar tipos de Swift e interactuar con instancias de Swift (requiere una versión reciente de Frida; muy útil en destinos Apple Silicon).

---

## <span class="translation-source-anchor" id="references"></span>Referencias


- [1] [Clang/LLVM: autenticación de punteros e intrínsecos de ptrauth.h (ABI arm64e)](https://clang.llvm.org/docs/PointerAuthentication.html)
- [2] [Código abierto de Apple: entorno de ejecución de Objective-C `objc-object.h`](https://github.com/apple-oss-distributions/objc4/blob/main/runtime/objc-object.h)

{{#include ../../../banners/hacktricks-training.md}}
