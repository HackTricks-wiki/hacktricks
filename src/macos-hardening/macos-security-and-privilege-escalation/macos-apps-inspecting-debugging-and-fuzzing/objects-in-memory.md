# <span class="translation-source-anchor" id="objects-in-memory"></span>Bellekteki nesneler

{{#include ../../../banners/hacktricks-training.md}}

## CFRuntimeClass

CF* nesneleri, `CFString`, `CFNumber` veya `CFAllocator` gibi 50’den fazla nesne sınıfı sağlayan CoreFoundation’dan gelir.

Tüm bu sınıflar `CFRuntimeClass` sınıfının örnekleridir. Bu sınıf çağrıldığında `__CFRuntimeClassTable` dizinine bir indeks döndürür. CFRuntimeClass, [**CFRuntime.h**](https://opensource.apple.com/source/CF/CF-1153.18/CFRuntime.h.auto.html) içinde tanımlanmıştır:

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

### <span class="translation-source-anchor" id="memory-sections-used"></span>Kullanılan bellek bölümleri

Objective‑C çalışma zamanı tarafından kullanılan verilerin çoğu yürütme sırasında değişir; bu nedenle bellekte Mach‑O `__DATA` segment ailesinden bir dizi bölüm kullanır. Tarihsel olarak bunlar şunları içeriyordu:

- `__objc_msgrefs` (`message_ref_t`): İleti başvuruları
- `__objc_ivar` (`ivar`): Örnek değişkenleri
- `__objc_data` (`...`): Değiştirilebilir veriler
- `__objc_classrefs` (`Class`): Sınıf başvuruları
- `__objc_superrefs` (`Class`): Üst sınıf başvuruları
- `__objc_protorefs` (`protocol_t *`): Protokol başvuruları
- `__objc_selrefs` (`SEL`): Seçici başvuruları
- `__objc_const` (`...`): Salt okunur sınıf verileri ve diğer (umarız) sabit veriler
- `__objc_imageinfo` (`version, flags`): Görüntü yüklenirken kullanılır: Geçerli sürüm `0`; bayraklar önceden optimize edilmiş GC desteğini vb. belirtir.
- `__objc_protolist` (`protocol_t *`): Protokol listesi
- `__objc_nlcatlist` (`category_t`): Bu ikili dosyada tanımlanan Tembel Olmayan Kategorilere işaretçi
- `__objc_catlist` (`category_t`): Bu ikili dosyada tanımlanan Kategorilere işaretçi
- `__objc_nlclslist` (`classref_t`): Bu ikili dosyada tanımlanan Tembel Olmayan Objective‑C sınıflarına işaretçi
- `__objc_classlist` (`classref_t`): Bu ikili dosyada tanımlanan tüm Objective‑C sınıflarına işaretçiler

Sabitleri depolamak için `__TEXT` segmentindeki birkaç bölümü de kullanır:

- `__objc_methname` (C dizgesi): Yöntem adları
- `__objc_classname` (C dizgesi): Sınıf adları
- `__objc_methtype` (C‑Dizesi): Metot türleri

Modern macOS/iOS sürümleri (özellikle Apple Silicon’da) Objective‑C/Swift meta verilerini ayrıca şu bölümlere de yerleştirir:

- `__DATA_CONST`: süreçler arasında salt okunur olarak paylaşılabilen değişmez Objective‑C meta verileri (örneğin, birçok `__objc_*` listesi artık burada bulunur).
- `__AUTH` / `__AUTH_CONST`: arm64e’de yükleme sırasında veya kullanım anında kimlik doğrulaması gerektiren işaretçileri içeren bölümler (İşaretçi Kimlik Doğrulaması). Eski `__la_symbol_ptr`/`__got` yerine `__AUTH_CONST` içinde `__auth_got` da görürsünüz. Enstrümantasyon veya kancalama yaparken modern ikililerde hem `__got` hem de `__auth_got` girdilerini hesaba katmayı unutmayın.

dyld ön optimizasyonu (ör. seçici tekilleştirme ve sınıf/protokol ön hesaplaması) ve paylaşılan önbellekten geldiklerinde bu bölümlerin çoğunun neden "önceden düzeltilmiş" olduğu hakkında bilgi için Apple’ın `objc-opt` kaynaklarına ve dyld paylaşılan önbellek notlarına bakın. Bu, çalışma zamanında meta verileri nerede ve nasıl yamalayabileceğinizi etkiler.

{{#ref}}
../macos-files-folders-and-binaries/universal-binaries-and-mach-o-format.md
{{#endref}}

### <span class="translation-source-anchor" id="type-encoding"></span>Tür Kodlaması

Objective‑C, basit ve karmaşık türlerin seçici ve değişken türlerini kodlamak için ad mangling kullanır:

- İlkel türlerde türün ilk harfi kullanılır: `i`, `int` için; `c`, `char` için; `l`, `long` için... İşaretsiz türlerde ise büyük harf kullanılır (`L`, `unsigned long` için).
- Diğer veri türlerinde farklı harfler veya semboller kullanılır: `q`, `long long` için; `b`, bit alanları için; `B`, Boole değerleri için; `#`, sınıflar için; `@`, `id` için; `*`, `char *` için; `^`, genel işaretçiler için ve `?`, tanımsız türler için.
- Diziler, yapılar ve birleşimler sırasıyla `[`, `{` ve `(` kullanır.

#### <span class="translation-source-anchor" id="example-method-declaration"></span>Örnek Metot Bildirimi

```objectivec
- (NSString *)processString:(id)input withOptions:(char *)options andError:(id)error;
```

Seçici `processString:withOptions:andError:` olur.

#### <span class="translation-source-anchor" id="encoded-signature"></span>Kodlanmış İmza

- `id`, `@` olarak kodlanır.
- `char *`, `*` olarak kodlanır.

Metot için tam tür kodlaması:

```less
@24@0:8@16*20^@24
```

#### <span class="translation-source-anchor" id="detailed-breakdown"></span>Ayrıntılı Açıklama

1. Dönüş türü (`NSString *`): Uzunluğu 24 olan `@` olarak kodlanır
2. `self` (nesne örneği): `@` olarak, 0 ofsetinde kodlanır
3. `_cmd` (seçici): `:` olarak, 8 ofsetinde kodlanır
4. İlk bağımsız değişken (`char * input`): `*` olarak, 16 ofsetinde kodlanır
5. İkinci argüman (`NSDictionary * options`): `@` olarak kodlanır, 20. ofsette
6. Üçüncü argüman (`NSError ** error`): `^@` olarak kodlanır, 24. ofsette

Seçici ve kodlamayı kullanarak yöntemi yeniden oluşturabilirsiniz.

### <span class="translation-source-anchor" id="classes"></span>Sınıflar

Objective‑C'deki sınıflar; özellikleri, yöntem işaretçileri vb. olan C yapılarıdır. [**Kaynak kodunda**](https://opensource.apple.com/source/objc4/objc4-756.2/runtime/objc-runtime-new.h.auto.html) `objc_class` yapısını bulmak mümkündür:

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

Bu sınıf, sınıfla ilgili bilgileri belirtmek için `isa` alanının bazı bitlerini kullanır.

Ardından yapıda, diskte saklanan ve sınıfın adı, temel yöntemleri, özellikleri ve örnek değişkenleri gibi niteliklerini içeren `class_ro_t` yapısına bir işaretçi bulunur. Çalışma zamanında, yöntemler, protokoller ve özellikler gibi değiştirilebilen işaretçiler içeren ek bir `class_rw_t` yapısı kullanılır.

{{#ref}}
../macos-basic-objective-c.md
{{#endref}}

---

## <span class="translation-source-anchor" id="modern-object-representations-in-memory-arm64e-tagged-pointers-swift"></span>Bellekteki modern nesne gösterimleri (arm64e, etiketli işaretçiler, Swift)

### <span class="translation-source-anchor" id="nonpointer-isa-and-pointer-authentication-arm64e"></span>İşaretçi olmayan `isa` ve İşaretçi Kimlik Doğrulaması (arm64e)

Apple Silicon'da ve yeni çalışma zamanı sürümlerinde Objective‑C `isa` değeri her zaman ham bir sınıf işaretçisi değildir. arm64e'de bu, İşaretçi Kimlik Doğrulama Kodu (PAC) da taşıyabilen paketlenmiş bir yapıdır. Platforma bağlı olarak `nonpointer`, `has_assoc`, `weakly_referenced`, `extra_rc` gibi alanları ve sınıf işaretçisinin kendisini (kaydırılmış veya imzalanmış) içerebilir. Bu, bir Objective‑C nesnesinin ilk 8 baytının gelişigüzel çözümlenmesinin her zaman geçerli bir `Class` işaretçisi vermeyeceği anlamına gelir.<sup>[[2]](#references)</sup>

arm64e'de hata ayıklarken pratik notlar:

- LLDB, Objective‑C nesnelerini `po` ile yazdırırken PAC bitlerini genellikle sizin için kaldırır; ancak ham işaretçilerle çalışırken kimlik doğrulamasını elle kaldırmanız gerekebilir:
  
  ```lldb
  (lldb) expr -l objc++ -- #include <ptrauth.h>
  (lldb) expr -l objc++ -- void *raw = ptrauth_strip((void*)0x000000016f123abc, ptrauth_key_asda);
  (lldb) expr -l objc++ -O -- (Class)object_getClass((id)raw)
  ```

- Mach‑O'daki birçok işlev/veri işaretçisi `__AUTH`/`__AUTH_CONST` içinde yer alır ve kullanılmadan önce kimlik doğrulaması gerektirir. Araya girme veya yeniden bağlama (ör. fishhook tarzı) işlemleri yapıyorsanız, eski `__got`'a ek olarak `__auth_got`'u da işlediğinizden emin olun.

Dil/ABI garantileri ve Clang/LLVM'den edinilebilen `<ptrauth.h>` iç işlevleri hakkında ayrıntılı bilgi için bu sayfanın sonundaki başvuruya bakın.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="tagged-pointer-objects"></span>Etiketli işaretçi nesneleri

Bazı Foundation sınıfları, nesnenin yükünü doğrudan işaretçi değerinde kodlayarak yığın belleği ayırmaktan kaçınır (etiketli işaretçiler). Algılama platforma göre değişir (ör. arm64'te en anlamlı bit, x86_64 macOS'ta en az anlamlı bit). Etiketli nesnelerin bellekte normal bir `isa` değeri bulunmaz; çalışma zamanı sınıfı etiket bitlerinden belirler.<sup>[[2]](#references)</sup> Herhangi bir `id` değerini incelerken:

- `isa` alanını doğrudan incelemek yerine çalışma zamanı API'lerini kullanın: `object_getClass(obj)` / `[obj class]`.
- LLDB'de yalnızca `po (id)0xADDR` kullanmanız, etiketli işaretçi örneklerini doğru yazdırır; bunun nedeni sınıfı belirlemek için çalışma zamanına başvurulmasıdır.

### <span class="translation-source-anchor" id="swift-heap-objects-and-metadata"></span>Swift yığın nesneleri ve meta verileri

Saf Swift sınıfları da Swift meta verilerine işaret eden bir başlığa sahip nesnelerdir (Objective‑C `isa` değil). Canlı Swift süreçlerini değiştirmeden incelemek için, çalışma zamanı meta verilerini okumak üzere Remote Mirror kitaplığından yararlanan Swift araç zincirindeki `swift-inspect` aracını kullanabilirsiniz:

```bash
# Xcode toolchain (or Swift.org toolchain) provides swift-inspect
swift-inspect dump-raw-metadata <pid-or-name>
swift-inspect dump-arrays <pid-or-name>
# On Darwin additionally:
swift-inspect dump-concurrency <pid-or-name>
```

Bu, karma Swift/ObjC uygulamalarını tersine mühendislikle incelerken Swift yığın nesnelerini ve protokol uyumluluklarını eşlemek için çok kullanışlıdır.

---

## <span class="translation-source-anchor" id="runtime-inspection-cheatsheet-lldb--frida"></span>Çalışma zamanı inceleme başvuru kılavuzu (LLDB / Frida)

### LLDB

- Ham bir işaretçiden nesneyi veya sınıfı yazdırın:

```lldb
(lldb) expr -l objc++ -O -- (id)0x0000000101234560
(lldb) expr -l objc++ -O -- (Class)object_getClass((id)0x0000000101234560)
```

- Bir kesme noktasında, nesne yönteminin `self` değerini gösteren işaretçiden Objective‑C sınıfını inceleyin:

```lldb
(lldb) br se -n '-[NSFileManager fileExistsAtPath:]'
(lldb) r
... breakpoint hit ...
(lldb) po (id)$x0                 # self
(lldb) expr -l objc++ -O -- (Class)object_getClass((id)$x0)
```

- Objective‑C meta verilerini taşıyan bölümleri dökün (not: bunların çoğu artık `__DATA_CONST` / `__AUTH_CONST` içinde):

```lldb
(lldb) image dump section --section __DATA_CONST.__objc_classlist
(lldb) image dump section --section __DATA_CONST.__objc_selrefs
(lldb) image dump section --section __AUTH_CONST.__auth_got
```

- Yöntem listelerini tersine mühendislikle incelerken `class_ro_t` / `class_rw_t` öğelerine geçmek için bilinen bir sınıf nesnesinin belleğini okuyun:

```lldb
(lldb) image lookup -r -n _OBJC_CLASS_$_NSFileManager
(lldb) memory read -fx -s8 0xADDRESS_OF_CLASS_OBJECT
```

### <span class="translation-source-anchor" id="frida-objectivec-and-swift"></span>Frida (Objective‑C ve Swift)

Frida, simgeler olmadan canlı nesneleri keşfetmek ve araçlandırmak için çok kullanışlı üst düzey çalışma zamanı köprüleri sağlar:

- Sınıfları ve yöntemleri numaralandırın, gerçek sınıf adlarını çalışma zamanında çözümleyin ve Objective‑C seçicilerini yakalayın:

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

- Swift köprüsü: Swift türlerini numaralandırın ve Swift örnekleriyle etkileşim kurun (güncel Frida sürümü gerektirir; Apple Silicon hedeflerinde çok kullanışlıdır).

---

## <span class="translation-source-anchor" id="references"></span>Kaynaklar


- [1] [Clang/LLVM: İşaretçi Kimlik Doğrulaması ve ptrauth.h iç işlevleri (arm64e ABI)](https://clang.llvm.org/docs/PointerAuthentication.html)
- [2] [Apple Açık Kaynak - Objective-C çalışma zamanı `objc-object.h`](https://github.com/apple-oss-distributions/objc4/blob/main/runtime/objc-object.h)

{{#include ../../../banners/hacktricks-training.md}}
