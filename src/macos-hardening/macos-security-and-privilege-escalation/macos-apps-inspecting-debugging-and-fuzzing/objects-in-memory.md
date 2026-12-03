# <span class="translation-source-anchor" id="objects-in-memory"></span>内存中的对象

{{#include ../../../banners/hacktricks-training.md}}

## CFRuntimeClass

CF* 对象来自 CoreFoundation。CoreFoundation 提供了 50 多种对象类，例如 `CFString`、`CFNumber` 或 `CFAllocator`。

所有这些类都是 `CFRuntimeClass` 类的实例。调用该类时，它会返回指向 `__CFRuntimeClassTable` 的索引。CFRuntimeClass 定义在 [**CFRuntime.h**](https://opensource.apple.com/source/CF/CF-1153.18/CFRuntime.h.auto.html) 中：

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

### <span class="translation-source-anchor" id="memory-sections-used"></span>使用的内存区段

Objective‑C 运行时使用的大多数数据都会在执行过程中发生变化，因此它会使用内存中 Mach‑O `__DATA` 系列段的多个区段。历史上，这些区段包括：

- `__objc_msgrefs`（`message_ref_t`）：消息引用
- `__objc_ivar`（`ivar`）：实例变量
- `__objc_data`（`...`）：可变数据
- `__objc_classrefs`（`Class`）：类引用
- `__objc_superrefs`（`Class`）：父类引用
- `__objc_protorefs`（`protocol_t *`）：协议引用
- `__objc_selrefs`（`SEL`）：选择器引用
- `__objc_const`（`...`）：类的只读数据及其他（希望是）常量数据
- `__objc_imageinfo`（`version, flags`）：在映像加载期间使用：当前版本为 `0`；标志用于指定预优化的 GC 支持等信息。
- `__objc_protolist`（`protocol_t *`）：协议列表
- `__objc_nlcatlist`（`category_t`）：指向此二进制文件中定义的非惰性类别的指针
- `__objc_catlist`（`category_t`）：指向此二进制文件中定义的类别的指针
- `__objc_nlclslist`（`classref_t`）：指向此二进制文件中定义的非惰性 Objective‑C 类的指针
- `__objc_classlist`（`classref_t`）：指向此二进制文件中定义的所有 Objective‑C 类的指针

它还会使用 `__TEXT` 段中的几个区段来存储常量：

- `__objc_methname`（C 字符串）：方法名称
- `__objc_classname`（C 字符串）：类名称
- `__objc_methtype`（C 字符串）：方法类型

现代 macOS/iOS（尤其是 Apple Silicon）也会将 Objective-C/Swift 元数据放在：

- `__DATA_CONST`：可在进程间以只读方式共享的不可变 Objective-C 元数据（例如，许多 `__objc_*` 列表现在都位于此处）。
- `__AUTH` / `__AUTH_CONST`：在 arm64e 上需要在加载时或使用时进行身份验证的指针所在的段（指针身份验证）。你还会在 `__AUTH_CONST` 中看到 `__auth_got`，而不再只有旧版的 `__la_symbol_ptr`/`__got`。进行插桩或挂钩时，请记得在现代二进制文件中同时处理 `__got` 和 `__auth_got` 条目。

有关 dyld 预优化（例如选择子唯一化以及类/协议预计算）的背景，以及从共享缓存加载时这些段为何有许多“已完成修正”，请参阅 Apple 的 `objc-opt` 源码和 dyld 共享缓存说明。这会影响你在运行时修补元数据的位置和方式。

{{#ref}}
../macos-files-folders-and-binaries/universal-binaries-and-mach-o-format.md
{{#endref}}

### <span class="translation-source-anchor" id="type-encoding"></span>类型编码

Objective-C 使用名称修饰来编码简单和复杂类型的选择子及变量类型：

- 基本类型使用类型名称的首字母：`i` 表示 `int`，`c` 表示 `char`，`l` 表示 `long`……无符号类型则使用大写字母（`L` 表示 `unsigned long`）。
- 其他数据类型使用其他字母或符号，例如 `q` 表示 `long long`，`b` 表示位域，`B` 表示布尔值，`#` 表示类，`@` 表示 `id`， `*` 表示 `char *`，`^` 表示通用指针，`?` 表示未定义。
- 数组、结构体和联合体分别使用 `[`、`{` 和 `(`。

#### <span class="translation-source-anchor" id="example-method-declaration"></span>方法声明示例

```objectivec
- (NSString *)processString:(id)input withOptions:(char *)options andError:(id)error;
```

选择子为 `processString:withOptions:andError:`

#### <span class="translation-source-anchor" id="encoded-signature"></span>编码后的签名

- `id` 编码为 `@`
- `char *` 编码为 `*`

该方法的完整类型编码为：

```less
@24@0:8@16*20^@24
```

#### <span class="translation-source-anchor" id="detailed-breakdown"></span>详细分解

1. 返回类型（`NSString *`）：编码为 `@`，长度为 24
2. `self`（对象实例）：编码为 `@`，偏移量为 0
3. `_cmd`（选择子）：编码为 `:`，偏移量为 8
4. 第一个参数（`char * input`）：编码为 `*`，偏移量为 16
5. 第二个参数（`NSDictionary * options`）：编码为 `@`，偏移量为 20
6. 第三个参数（`NSError ** error`）：编码为 `^@`，偏移量为 24

结合选择子和编码信息，即可重构该方法。

### <span class="translation-source-anchor" id="classes"></span>类

Objective‑C 中的类是 C 结构体，包含属性、方法指针等。可以在[**源代码**](https://opensource.apple.com/source/objc4/objc4-756.2/runtime/objc-runtime-new.h.auto.html)中找到结构体 `objc_class`：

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

该类使用 `isa` 字段中的若干位来表示类的相关信息。

接着，该结构体包含一个指向存储在磁盘上的 `class_ro_t` 结构体的指针，其中包含类的名称、基础方法、属性和实例变量等特性。运行时还会使用额外的结构体 `class_rw_t`，其中包含可修改的指针，例如指向方法、协议和属性的指针。

{{#ref}}
../macos-basic-objective-c.md
{{#endref}}

---

## <span class="translation-source-anchor" id="modern-object-representations-in-memory-arm64e-tagged-pointers-swift"></span>现代对象在内存中的表示（arm64e、Tagged Pointer、Swift）

### <span class="translation-source-anchor" id="nonpointer-isa-and-pointer-authentication-arm64e"></span>非指针 `isa` 与指针认证（arm64e）

在 Apple Silicon 和较新的运行时中，Objective‑C 的 `isa` 并不总是原始类指针。在 arm64e 上，它是一个打包结构，也可能包含指针认证码（PAC）。具体取决于平台，它可能包含 `nonpointer`、`has_assoc`、`weakly_referenced`、`extra_rc` 等字段，以及类指针本身（经过移位或签名）。这意味着，盲目解引用 Objective‑C 对象的前 8 个字节，并不总能得到有效的 `Class` 指针。<sup>[[2]](#references)</sup>

在 arm64e 上进行调试的实用提示：

- 使用 `po` 打印 Objective‑C 对象时，LLDB 通常会为你去除 PAC 位；但处理原始指针时，可能需要手动去除认证信息：
  
  ```lldb
  (lldb) expr -l objc++ -- #include <ptrauth.h>
  (lldb) expr -l objc++ -- void *raw = ptrauth_strip((void*)0x000000016f123abc, ptrauth_key_asda);
  (lldb) expr -l objc++ -O -- (Class)object_getClass((id)raw)
  ```

- Mach‑O 中的许多函数指针和数据指针位于 `__AUTH`/`__AUTH_CONST` 中，使用前需要进行认证。如果要进行插桩或重新绑定（例如采用 fishhook 风格），请确保除了传统的 `__got` 之外，也处理 `__auth_got`。

有关语言/ABI 保证以及 Clang/LLVM 提供的 `<ptrauth.h>` 内建函数的深入介绍，请参阅本页末尾的参考资料。<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="tagged-pointer-objects"></span>Tagged Pointer 对象

某些 Foundation 类通过将对象载荷直接编码到指针值中（Tagged Pointer），避免堆分配。检测方式因平台而异（例如，arm64 上使用最高有效位，x86_64 macOS 上使用最低有效位）。Tagged 对象在内存中没有常规的 `isa`；运行时会根据标记位解析类。<sup>[[2]](#references)</sup>检查任意 `id` 值时：

- 使用运行时 API，而不要直接访问 `isa` 字段：`object_getClass(obj)` / `[obj class]`。
- 在 LLDB 中，只需执行 `po (id)0xADDR`，即可正确打印 Tagged Pointer 实例，因为运行时会解析其类。

### <span class="translation-source-anchor" id="swift-heap-objects-and-metadata"></span>Swift 堆对象与元数据

纯 Swift 类也是带有头部的对象，该头部指向 Swift 元数据（而非 Objective‑C `isa`）。若要在不修改进程的情况下检查正在运行的 Swift 进程，可以使用 Swift 工具链中的 `swift-inspect`，它利用 Remote Mirror 库读取运行时元数据：

```bash
# Xcode toolchain (or Swift.org toolchain) provides swift-inspect
swift-inspect dump-raw-metadata <pid-or-name>
swift-inspect dump-arrays <pid-or-name>
# On Darwin additionally:
swift-inspect dump-concurrency <pid-or-name>
```

在逆向分析混合使用 Swift/ObjC 的应用时，这对于映射 Swift 堆对象和协议遵循关系非常有用。

---

## <span class="translation-source-anchor" id="runtime-inspection-cheatsheet-lldb--frida"></span>运行时检查速查表（LLDB / Frida）

### LLDB

- 从原始指针打印对象或类：

```lldb
(lldb) expr -l objc++ -O -- (id)0x0000000101234560
(lldb) expr -l objc++ -O -- (Class)object_getClass((id)0x0000000101234560)
```

- 在断点处，从指向对象方法 `self` 的指针检查 Objective‑C 类：

```lldb
(lldb) br se -n '-[NSFileManager fileExistsAtPath:]'
(lldb) r
... breakpoint hit ...
(lldb) po (id)$x0                 # self
(lldb) expr -l objc++ -O -- (Class)object_getClass((id)$x0)
```

- 转储包含 Objective‑C 元数据的段（注意：其中许多现在位于 `__DATA_CONST` / `__AUTH_CONST` 中）：

```lldb
(lldb) image dump section --section __DATA_CONST.__objc_classlist
(lldb) image dump section --section __DATA_CONST.__objc_selrefs
(lldb) image dump section --section __AUTH_CONST.__auth_got
```

- 读取已知类对象的内存，以便在逆向方法列表时转向 `class_ro_t` / `class_rw_t`：

```lldb
(lldb) image lookup -r -n _OBJC_CLASS_$_NSFileManager
(lldb) memory read -fx -s8 0xADDRESS_OF_CLASS_OBJECT
```

### <span class="translation-source-anchor" id="frida-objectivec-and-swift"></span>Frida（Objective‑C 和 Swift）

Frida 提供了高级运行时桥接，非常便于在没有符号的情况下发现并检测正在运行的对象：

- 枚举类和方法、在运行时解析实际类名，并拦截 Objective‑C 选择器：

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

- Swift 桥接：枚举 Swift 类型并与 Swift 实例交互（需要较新版本的 Frida；对于 Apple Silicon 目标非常有用）。

---

## <span class="translation-source-anchor" id="references"></span>参考资料


- [1] [Clang/LLVM：指针认证与 ptrauth.h 内建函数（arm64e ABI）](https://clang.llvm.org/docs/PointerAuthentication.html)
- [2] [Apple 开源项目 - Objective-C 运行时 `objc-object.h`](https://github.com/apple-oss-distributions/objc4/blob/main/runtime/objc-object.h)

{{#include ../../../banners/hacktricks-training.md}}
