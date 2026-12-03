# <span class="translation-source-anchor" id="objects-in-memory"></span>Об’єкти в пам’яті

{{#include ../../../banners/hacktricks-training.md}}

## CFRuntimeClass

Об’єкти CF* походять із CoreFoundation, який надає понад 50 класів об’єктів, як-от `CFString`, `CFNumber` або `CFAllocator`.

Усі ці класи є екземплярами класу `CFRuntimeClass`, виклик якого повертає індекс у `__CFRuntimeClassTable`. CFRuntimeClass визначено у файлі [**CFRuntime.h**](https://opensource.apple.com/source/CF/CF-1153.18/CFRuntime.h.auto.html):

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

### <span class="translation-source-anchor" id="memory-sections-used"></span>Використовувані секції пам’яті

Більшість даних, які використовує середовище виконання Objective‑C, змінюються під час виконання, тому воно використовує низку секцій із сімейства сегментів Mach‑O `__DATA` у пам’яті. Історично до них належали:

- `__objc_msgrefs` (`message_ref_t`): посилання на повідомлення
- `__objc_ivar` (`ivar`): змінні екземпляра
- `__objc_data` (`...`): змінювані дані
- `__objc_classrefs` (`Class`): посилання на класи
- `__objc_superrefs` (`Class`): посилання на суперкласи
- `__objc_protorefs` (`protocol_t *`): посилання на протоколи
- `__objc_selrefs` (`SEL`): посилання на селектори
- `__objc_const` (`...`): дані класів лише для читання та інші (сподіваємося) незмінні дані
- `__objc_imageinfo` (`version, flags`): використовується під час завантаження образу: поточна версія — `0`; прапорці визначають підтримку попередньо оптимізованого GC тощо.
- `__objc_protolist` (`protocol_t *`): список протоколів
- `__objc_nlcatlist` (`category_t`): вказівник на категорії, що не є лінивими, визначені в цьому бінарному файлі
- `__objc_catlist` (`category_t`): вказівник на категорії, визначені в цьому бінарному файлі
- `__objc_nlclslist` (`classref_t`): вказівник на класи Objective‑C, що не є лінивими, визначені в цьому бінарному файлі
- `__objc_classlist` (`classref_t`): вказівники на всі класи Objective‑C, визначені в цьому бінарному файлі

Він також використовує кілька секцій у сегменті `__TEXT` для зберігання констант:

- `__objc_methname` (C‑рядок): назви методів
- `__objc_classname` (C‑рядок): назви класів
- `__objc_methtype` (C-рядок): типи методів

У сучасних macOS/iOS (особливо на Apple Silicon) метадані Objective-C/Swift також розміщуються в:

- `__DATA_CONST`: незмінні метадані Objective-C, доступні лише для читання та спільного використання між процесами (наприклад, багато списків `__objc_*` тепер містяться тут).
- `__AUTH` / `__AUTH_CONST`: сегменти, що містять покажчики, які потрібно автентифікувати під час завантаження або використання на arm64e (автентифікація покажчиків). У `__AUTH_CONST` ви також побачите `__auth_got` замість того, щоб використовувати лише застарілі `__la_symbol_ptr`/`__got`. Під час інструментування або перехоплення не забудьте врахувати записи і `__got`, і `__auth_got` у сучасних бінарних файлах.

Щоб дізнатися більше про попередню оптимізацію dyld (наприклад, унікалізацію селекторів і попереднє обчислення класів/протоколів), а також про те, чому багато з цих секцій уже «виправлено» у спільному кеші, перегляньте вихідний код Apple `objc-opt` і примітки до спільного кешу dyld. Це впливає на те, де і як можна змінювати метадані під час виконання.

{{#ref}}
../macos-files-folders-and-binaries/universal-binaries-and-mach-o-format.md
{{#endref}}

### <span class="translation-source-anchor" id="type-encoding"></span>Кодування типів

Objective-C використовує манглінг для кодування типів селекторів і змінних — як простих, так і складних:

- Для примітивних типів використовується перша літера назви типу: `i` для `int`, `c` для `char`, `l` для `long`... Для беззнакових типів використовується велика літера (`L` для `unsigned long`).
- Для інших типів даних використовуються інші літери або символи: `q` для `long long`, `b` для бітових полів, `B` для булевих значень, `#` для класів, `@` для `id`, `*` для `char *`, `^` для універсальних покажчиків і `?` для невизначеного типу.
- Для масивів, структур і об'єднань відповідно використовуються `[`, `{` і `(`.

#### <span class="translation-source-anchor" id="example-method-declaration"></span>Приклад оголошення методу

```objectivec
- (NSString *)processString:(id)input withOptions:(char *)options andError:(id)error;
```

Селектором буде `processString:withOptions:andError:`

#### <span class="translation-source-anchor" id="encoded-signature"></span>Закодований сигнатурний рядок

- `id` кодується як `@`
- `char *` кодується як `*`

Повне кодування типів для методу:

```less
@24@0:8@16*20^@24
```

#### <span class="translation-source-anchor" id="detailed-breakdown"></span>Детальний розбір

1. Тип повернення (`NSString *`): кодується як `@`, довжина — 24
2. `self` (екземпляр об'єкта): кодується як `@`, зі зміщенням 0
3. `_cmd` (селектор): кодується як `:`, зі зміщенням 8
4. Перший аргумент (`char * input`): кодується як `*`, зі зміщенням 16
5. Другий аргумент (`NSDictionary * options`): закодований як `@`, зі зміщенням 20
6. Третій аргумент (`NSError ** error`): закодований як `^@`, зі зміщенням 24

За допомогою селектора й кодування можна відновити метод.

### <span class="translation-source-anchor" id="classes"></span>Класи

Класи в Objective‑C — це структури C із властивостями, вказівниками на методи тощо. Структуру `objc_class` можна знайти у [**вихідному коді**](https://opensource.apple.com/source/objc4/objc4-756.2/runtime/objc-runtime-new.h.auto.html):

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

Цей клас використовує деякі біти поля `isa`, щоб указати інформацію про клас.

Структура містить вказівник на структуру `class_ro_t`, збережену на диску, яка містить атрибути класу, як-от його назву, базові методи, властивості та змінні екземпляра. Під час виконання використовується додаткова структура `class_rw_t`, що містить вказівники на змінювані дані, як-от методи, протоколи та властивості.

{{#ref}}
../macos-basic-objective-c.md
{{#endref}}

---

## <span class="translation-source-anchor" id="modern-object-representations-in-memory-arm64e-tagged-pointers-swift"></span>Сучасні представлення об’єктів у пам’яті (arm64e, tagged pointers, Swift)

### <span class="translation-source-anchor" id="nonpointer-isa-and-pointer-authentication-arm64e"></span>Невказівниковий `isa` і автентифікація вказівників (arm64e)

На Apple Silicon і в новіших середовищах виконання `isa` в Objective‑C не завжди є звичайним вказівником на клас. В arm64e це упакована структура, яка може також містити код автентифікації вказівника (PAC). Залежно від платформи, вона може містити такі поля, як `nonpointer`, `has_assoc`, `weakly_referenced`, `extra_rc`, а також сам вказівник на клас (зсунений або підписаний). Це означає, що бездумне розіменування перших 8 байтів об’єкта Objective‑C не завжди дасть дійсний вказівник `Class`.<sup>[[2]](#references)</sup>

Практичні поради щодо налагодження в arm64e:

- LLDB зазвичай видаляє біти PAC під час виведення об’єктів Objective‑C за допомогою `po`, але під час роботи з необробленими вказівниками автентифікацію може знадобитися знімати вручну:
  
  ```lldb
  (lldb) expr -l objc++ -- #include <ptrauth.h>
  (lldb) expr -l objc++ -- void *raw = ptrauth_strip((void*)0x000000016f123abc, ptrauth_key_asda);
  (lldb) expr -l objc++ -O -- (Class)object_getClass((id)raw)
  ```

- Багато вказівників на функції й дані в Mach‑O містяться в `__AUTH`/`__AUTH_CONST` і потребують автентифікації перед використанням. Якщо ви перехоплюєте виклики або повторно прив’язуєте символи (наприклад, у стилі fishhook), обов’язково також обробляйте `__auth_got` поряд із застарілим `__got`.

Щоб докладніше розібратися в гарантіях мови й ABI та інтринсиках `<ptrauth.h>`, доступних у Clang/LLVM, див. посилання наприкінці цієї сторінки.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="tagged-pointer-objects"></span>Об’єкти з тегованими вказівниками

Деякі класи Foundation уникають виділення пам’яті в купі, кодуючи дані об’єкта безпосередньо в значенні вказівника (теговані вказівники). Спосіб виявлення залежить від платформи (наприклад, старший біт в arm64, молодший — в macOS на x86_64). Теговані об’єкти не мають звичайного `isa`, збереженого в пам’яті; середовище виконання визначає клас за бітами тегу.<sup>[[2]](#references)</sup> Під час перевірки довільних значень `id`:

- Використовуйте API середовища виконання замість прямого доступу до поля `isa`: `object_getClass(obj)` / `[obj class]`.
- У LLDB достатньо виконати `po (id)0xADDR`, щоб коректно вивести екземпляри з тегованими вказівниками, оскільки середовище виконання визначає їхній клас.

### <span class="translation-source-anchor" id="swift-heap-objects-and-metadata"></span>Об’єкти Swift у купі та метадані

Чисті класи Swift — це також об’єкти із заголовком, що вказує на метадані Swift (а не на Objective‑C `isa`). Щоб досліджувати запущені процеси Swift, не змінюючи їх, можна скористатися інструментарієм Swift — `swift-inspect`, який використовує бібліотеку Remote Mirror для читання метаданих середовища виконання:

```bash
# Xcode toolchain (or Swift.org toolchain) provides swift-inspect
swift-inspect dump-raw-metadata <pid-or-name>
swift-inspect dump-arrays <pid-or-name>
# On Darwin additionally:
swift-inspect dump-concurrency <pid-or-name>
```

Це дуже корисно для зіставлення об’єктів у купі Swift і відповідностей протоколам під час реверс-інжинірингу застосунків, що поєднують Swift і ObjC.

---

## <span class="translation-source-anchor" id="runtime-inspection-cheatsheet-lldb--frida"></span>Шпаргалка з інспектування середовища виконання (LLDB / Frida)

### LLDB

- Вивести об’єкт або клас за сирим вказівником:

```lldb
(lldb) expr -l objc++ -O -- (id)0x0000000101234560
(lldb) expr -l objc++ -O -- (Class)object_getClass((id)0x0000000101234560)
```

- Перевірити клас Objective‑C за вказівником на `self` методу об’єкта в точці зупинки:

```lldb
(lldb) br se -n '-[NSFileManager fileExistsAtPath:]'
(lldb) r
... breakpoint hit ...
(lldb) po (id)$x0                 # self
(lldb) expr -l objc++ -O -- (Class)object_getClass((id)$x0)
```

- Вивести дамп секцій із метаданими Objective‑C (зауважте: багато з них тепер розміщено в `__DATA_CONST` / `__AUTH_CONST`):

```lldb
(lldb) image dump section --section __DATA_CONST.__objc_classlist
(lldb) image dump section --section __DATA_CONST.__objc_selrefs
(lldb) image dump section --section __AUTH_CONST.__auth_got
```

- Прочитати пам’ять відомого об’єкта класу, щоб перейти до `class_ro_t` / `class_rw_t` під час реверс-інжинірингу списків методів:

```lldb
(lldb) image lookup -r -n _OBJC_CLASS_$_NSFileManager
(lldb) memory read -fx -s8 0xADDRESS_OF_CLASS_OBJECT
```

### <span class="translation-source-anchor" id="frida-objectivec-and-swift"></span>Frida (Objective‑C і Swift)

Frida надає високорівневі мости до середовища виконання, які дуже зручні для виявлення та інструментування активних об’єктів без символів:

- Перелічувати класи й методи, визначати фактичні назви класів під час виконання та перехоплювати селектори Objective‑C:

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

- Міст Swift: перелічувати типи Swift і взаємодіяти з екземплярами Swift (потрібна новіша версія Frida; дуже корисно на цільових пристроях з Apple Silicon).

---

## <span class="translation-source-anchor" id="references"></span>Джерела


- [1] [Clang/LLVM: автентифікація вказівників та інтринсики ptrauth.h (ABI arm64e)](https://clang.llvm.org/docs/PointerAuthentication.html)
- [2] [Відкритий вихідний код Apple — середовище виконання Objective-C `objc-object.h`](https://github.com/apple-oss-distributions/objc4/blob/main/runtime/objc-object.h)

{{#include ../../../banners/hacktricks-training.md}}
