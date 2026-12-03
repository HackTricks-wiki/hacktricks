# <span class="translation-source-anchor" id="objects-in-memory"></span>메모리의 객체

{{#include ../../../banners/hacktricks-training.md}}

## CFRuntimeClass

CF* 객체는 50개가 넘는 클래스의 객체를 제공하는 CoreFoundation에서 비롯됩니다. 여기에는 `CFString`, `CFNumber` 또는 `CFAllocator` 등이 있습니다.

이 모든 클래스는 `CFRuntimeClass` 클래스의 인스턴스입니다. 이를 호출하면 `__CFRuntimeClassTable`의 인덱스가 반환됩니다. CFRuntimeClass는 [**CFRuntime.h**](https://opensource.apple.com/source/CF/CF-1153.18/CFRuntime.h.auto.html)에 정의되어 있습니다:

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

### <span class="translation-source-anchor" id="memory-sections-used"></span>사용되는 메모리 섹션

Objective-C 런타임에서 사용하는 데이터는 대부분 실행 중에 변경되므로, 메모리에서 Mach-O `__DATA` 계열 세그먼트의 여러 섹션을 사용합니다. 과거에는 다음 섹션이 포함되었습니다:

- `__objc_msgrefs` (`message_ref_t`): 메시지 참조
- `__objc_ivar` (`ivar`): 인스턴스 변수
- `__objc_data` (`...`): 변경 가능한 데이터
- `__objc_classrefs` (`Class`): 클래스 참조
- `__objc_superrefs` (`Class`): 슈퍼클래스 참조
- `__objc_protorefs` (`protocol_t *`): 프로토콜 참조
- `__objc_selrefs` (`SEL`): 셀렉터 참조
- `__objc_const` (`...`): 클래스 읽기 전용 데이터 및 기타 (아마도) 상수 데이터
- `__objc_imageinfo` (`version, flags`): 이미지 로드 중 사용됩니다. 현재 버전은 `0`이며, 플래그는 사전 최적화된 GC 지원 등을 지정합니다.
- `__objc_protolist` (`protocol_t *`): 프로토콜 목록
- `__objc_nlcatlist` (`category_t`): 이 바이너리에 정의된 비지연 카테고리를 가리키는 포인터
- `__objc_catlist` (`category_t`): 이 바이너리에 정의된 카테고리를 가리키는 포인터
- `__objc_nlclslist` (`classref_t`): 이 바이너리에 정의된 비지연 Objective-C 클래스를 가리키는 포인터
- `__objc_classlist` (`classref_t`): 이 바이너리에 정의된 모든 Objective-C 클래스를 가리키는 포인터

상수를 저장하기 위해 `__TEXT` 세그먼트의 몇몇 섹션도 사용합니다:

- `__objc_methname` (C 문자열): 메서드 이름
- `__objc_classname` (C 문자열): 클래스 이름
- `__objc_methtype` (C 문자열): 메서드 타입

최신 macOS/iOS(특히 Apple Silicon)는 Objective-C/Swift 메타데이터도 다음 위치에 저장합니다.

- `__DATA_CONST`: 프로세스 간 읽기 전용으로 공유할 수 있는 변경 불가 Objective-C 메타데이터입니다(예를 들어 여러 `__objc_*` 목록이 이제 여기에 있습니다).
- `__AUTH` / `__AUTH_CONST`: arm64e에서 로드 시 또는 사용 시점에 인증이 필요한 포인터를 포함하는 세그먼트입니다(Pointer Authentication). 레거시 `__la_symbol_ptr`/`__got`만 사용하는 대신 `__AUTH_CONST`에서 `__auth_got`도 볼 수 있습니다. 계측하거나 후킹할 때는 최신 바이너리에서 `__got` 항목과 `__auth_got` 항목을 모두 고려해야 합니다.

dyld 사전 최적화(예: 셀렉터 고유화와 클래스/프로토콜 사전 계산)의 배경과 공유 캐시에서 가져온 많은 섹션이 왜 "이미 수정된 상태"인지 알아보려면 Apple의 `objc-opt` 소스와 dyld 공유 캐시 관련 참고 자료를 확인하세요. 이는 런타임에 메타데이터를 패치할 수 있는 위치와 방법에 영향을 줍니다.

{{#ref}}
../macos-files-folders-and-binaries/universal-binaries-and-mach-o-format.md
{{#endref}}

### <span class="translation-source-anchor" id="type-encoding"></span>타입 인코딩

Objective-C는 단순형과 복합형의 셀렉터 및 변수 타입을 인코딩하기 위해 맹글링을 사용합니다.

- 기본 타입은 타입 이름의 첫 글자를 사용합니다. `i`는 `int`, `c`는 `char`, `l`은 `long`을 나타내며, 부호 없는 타입에는 대문자를 사용합니다(`L`은 `unsigned long`).
- 그 밖의 데이터 타입은 `q`는 `long long`, `b`는 비트 필드, `B`는 불리언, `#`는 클래스, `@`는 `id`를 나타내는 등 다른 문자나 기호를 사용합니다. `*`는 `char *`, `^`는 일반 포인터, `?`는 정의되지 않은 타입을 나타냅니다.
- 배열, 구조체, 공용체에는 각각 `[`, `{`, `(`를 사용합니다.

#### <span class="translation-source-anchor" id="example-method-declaration"></span>메서드 선언 예시

```objectivec
- (NSString *)processString:(id)input withOptions:(char *)options andError:(id)error;
```

셀렉터는 `processString:withOptions:andError:`가 됩니다.

#### <span class="translation-source-anchor" id="encoded-signature"></span>인코딩된 시그니처

- `id`는 `@`로 인코딩됩니다.
- `char *`는 `*`로 인코딩됩니다.

메서드의 전체 타입 인코딩은 다음과 같습니다.

```less
@24@0:8@16*20^@24
```

#### <span class="translation-source-anchor" id="detailed-breakdown"></span>세부 분석

1. 반환 타입(`NSString *`): 길이 24인 `@`로 인코딩됩니다.
2. `self`(객체 인스턴스): 오프셋 0에서 `@`로 인코딩됩니다.
3. `_cmd`(셀렉터): 오프셋 8에서 `:`로 인코딩됩니다.
4. 첫 번째 인수(`char * input`): 오프셋 16에서 `*`로 인코딩됩니다.
5. 두 번째 인수(`NSDictionary * options`): `@`로 인코딩되며 오프셋은 20입니다.
6. 세 번째 인수(`NSError ** error`): `^@`로 인코딩되며 오프셋은 24입니다.

셀렉터와 인코딩을 사용하면 메서드를 재구성할 수 있습니다.

### <span class="translation-source-anchor" id="classes"></span>클래스

Objective‑C의 클래스는 속성, 메서드 포인터 등을 가진 C 구조체입니다. [**소스 코드**](https://opensource.apple.com/source/objc4/objc4-756.2/runtime/objc-runtime-new.h.auto.html)에서 `objc_class` 구조체를 찾을 수 있습니다.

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

이 클래스는 `isa` 필드의 일부 비트를 사용해 클래스 정보를 표시합니다.

그런 다음 구조체에는 디스크에 저장된 `class_ro_t` 구조체를 가리키는 포인터가 있으며, 여기에는 이름, 기본 메서드, 속성, 인스턴스 변수와 같은 클래스 특성이 포함됩니다. 런타임에는 메서드, 프로토콜, 속성처럼 변경할 수 있는 포인터가 포함된 추가 구조체 `class_rw_t`가 사용됩니다.

{{#ref}}
../macos-basic-objective-c.md
{{#endref}}

---

## <span class="translation-source-anchor" id="modern-object-representations-in-memory-arm64e-tagged-pointers-swift"></span>메모리에서의 최신 객체 표현(arm64e, 태그 포인터, Swift)

### <span class="translation-source-anchor" id="nonpointer-isa-and-pointer-authentication-arm64e"></span>논포인터 `isa` 및 포인터 인증(arm64e)

Apple Silicon과 최신 런타임에서 Objective‑C의 `isa`는 항상 원시 클래스 포인터인 것은 아닙니다. arm64e에서는 포인터 인증 코드(PAC)도 포함할 수 있는 패킹된 구조체입니다. 플랫폼에 따라 `nonpointer`, `has_assoc`, `weakly_referenced`, `extra_rc`와 같은 필드 및 클래스 포인터 자체(시프트되거나 서명됨)가 포함될 수 있습니다. 즉, Objective‑C 객체의 첫 8바이트를 무작정 역참조해도 유효한 `Class` 포인터를 얻을 수 있는 것은 아닙니다.<sup>[[2]](#references)</sup>

arm64e에서 디버깅할 때 참고할 사항:

- LLDB는 `po`로 Objective‑C 객체를 출력할 때 대개 PAC 비트를 제거해 줍니다. 하지만 원시 포인터를 다룰 때는 인증을 직접 제거해야 할 수 있습니다.
  
  ```lldb
  (lldb) expr -l objc++ -- #include <ptrauth.h>
  (lldb) expr -l objc++ -- void *raw = ptrauth_strip((void*)0x000000016f123abc, ptrauth_key_asda);
  (lldb) expr -l objc++ -O -- (Class)object_getClass((id)raw)
  ```

- Mach‑O의 많은 함수/데이터 포인터는 `__AUTH`/`__AUTH_CONST`에 있으며 사용 전에 인증이 필요합니다. 인터포징하거나 재바인딩하는 경우(예: fishhook 방식), 기존 `__got`뿐 아니라 `__auth_got`도 처리해야 합니다.

언어/ABI 보장 사항과 Clang/LLVM에서 사용할 수 있는 `<ptrauth.h>` 인트린식에 대한 자세한 내용은 이 페이지 끝에 있는 참조 자료를 확인하세요.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="tagged-pointer-objects"></span>태그 포인터 객체

일부 Foundation 클래스는 객체 페이로드를 포인터 값에 직접 인코딩해 힙 할당을 피합니다(태그 포인터). 감지 방식은 플랫폼마다 다릅니다(예: arm64에서는 최상위 비트, x86_64 macOS에서는 최하위 비트). 태그 객체는 메모리에 일반적인 `isa`를 저장하지 않습니다. 런타임이 태그 비트에서 클래스를 확인합니다.<sup>[[2]](#references)</sup> 임의의 `id` 값을 검사할 때:

- `isa` 필드를 직접 건드리는 대신 런타임 API를 사용하세요: `object_getClass(obj)` / `[obj class]`.
- LLDB에서 `po (id)0xADDR`만 입력하면 런타임이 클래스를 확인하므로 태그 포인터 인스턴스가 올바르게 출력됩니다.

### <span class="translation-source-anchor" id="swift-heap-objects-and-metadata"></span>Swift 힙 객체와 메타데이터

순수 Swift 클래스도 Swift 메타데이터를 가리키는 헤더가 있는 객체입니다(Objective-C의 `isa`가 아님). 실행 중인 Swift 프로세스를 수정하지 않고 내부를 살펴보려면 Swift 툴체인의 `swift-inspect`를 사용할 수 있습니다. 이 도구는 Remote Mirror 라이브러리를 활용해 런타임 메타데이터를 읽습니다:

```bash
# Xcode toolchain (or Swift.org toolchain) provides swift-inspect
swift-inspect dump-raw-metadata <pid-or-name>
swift-inspect dump-arrays <pid-or-name>
# On Darwin additionally:
swift-inspect dump-concurrency <pid-or-name>
```

혼합 Swift/ObjC 앱을 역분석할 때 Swift 힙 객체와 프로토콜 채택 관계를 파악하는 데 매우 유용합니다.

---

## <span class="translation-source-anchor" id="runtime-inspection-cheatsheet-lldb--frida"></span>런타임 검사 요약표(LLDB / Frida)

### LLDB

- 원시 포인터에서 객체 또는 클래스를 출력합니다:

```lldb
(lldb) expr -l objc++ -O -- (id)0x0000000101234560
(lldb) expr -l objc++ -O -- (Class)object_getClass((id)0x0000000101234560)
```

- 중단점에서 객체 메서드의 `self`를 가리키는 포인터로 Objective-C 클래스를 검사합니다:

```lldb
(lldb) br se -n '-[NSFileManager fileExistsAtPath:]'
(lldb) r
... breakpoint hit ...
(lldb) po (id)$x0                 # self
(lldb) expr -l objc++ -O -- (Class)object_getClass((id)$x0)
```

- Objective-C 메타데이터가 있는 섹션을 덤프합니다(참고: 현재는 상당수가 `__DATA_CONST` / `__AUTH_CONST`에 있습니다):

```lldb
(lldb) image dump section --section __DATA_CONST.__objc_classlist
(lldb) image dump section --section __DATA_CONST.__objc_selrefs
(lldb) image dump section --section __AUTH_CONST.__auth_got
```

- 메서드 목록을 역분석할 때 알려진 클래스 객체의 메모리를 읽어 `class_ro_t` / `class_rw_t`로 이동합니다:

```lldb
(lldb) image lookup -r -n _OBJC_CLASS_$_NSFileManager
(lldb) memory read -fx -s8 0xADDRESS_OF_CLASS_OBJECT
```

### <span class="translation-source-anchor" id="frida-objectivec-and-swift"></span>Frida(Objective-C 및 Swift)

Frida는 심볼 없이 실행 중인 객체를 찾아 계측하는 데 매우 유용한 고수준 런타임 브리지를 제공합니다:

- 클래스와 메서드를 열거하고, 런타임에 실제 클래스 이름을 확인하며, Objective-C 셀렉터를 가로챕니다:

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

- Swift 브리지: Swift 타입을 열거하고 Swift 인스턴스와 상호작용합니다(최신 Frida 필요. Apple Silicon 대상에서 특히 유용합니다).

---

## <span class="translation-source-anchor" id="references"></span>참고 자료


- [1] [Clang/LLVM: 포인터 인증 및 ptrauth.h 인트린식(arm64e ABI)](https://clang.llvm.org/docs/PointerAuthentication.html)
- [2] [Apple 오픈 소스 - Objective-C 런타임 `objc-object.h`](https://github.com/apple-oss-distributions/objc4/blob/main/runtime/objc-object.h)

{{#include ../../../banners/hacktricks-training.md}}
