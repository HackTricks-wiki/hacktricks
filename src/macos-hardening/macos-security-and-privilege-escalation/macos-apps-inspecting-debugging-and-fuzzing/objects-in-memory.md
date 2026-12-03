# <span class="translation-source-anchor" id="objects-in-memory"></span>メモリ内のオブジェクト

{{#include ../../../banners/hacktricks-training.md}}

## CFRuntimeClass

CF*オブジェクトはCoreFoundationに由来し、`CFString`、`CFNumber`、`CFAllocator`など、50種類以上のオブジェクトクラスを提供します。

これらのクラスはすべて`CFRuntimeClass`クラスのインスタンスです。これを呼び出すと、`__CFRuntimeClassTable`へのインデックスが返されます。CFRuntimeClassは[**CFRuntime.h**](https://opensource.apple.com/source/CF/CF-1153.18/CFRuntime.h.auto.html)で次のように定義されています。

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

### <span class="translation-source-anchor" id="memory-sections-used"></span>使用されるメモリセクション

Objective‑Cランタイムが使用するデータの大半は実行中に変化するため、メモリ内のMach‑Oの`__DATA`ファミリーのセグメントから複数のセクションを使用します。従来、これらには次のものが含まれていました。

- `__objc_msgrefs`（`message_ref_t`）：メッセージ参照
- `__objc_ivar`（`ivar`）：インスタンス変数
- `__objc_data`（`...`）：変更可能なデータ
- `__objc_classrefs`（`Class`）：クラス参照
- `__objc_superrefs`（`Class`）：スーパークラス参照
- `__objc_protorefs`（`protocol_t *`）：プロトコル参照
- `__objc_selrefs`（`SEL`）：セレクター参照
- `__objc_const`（`...`）：クラスの読み取り専用データおよびその他の（できれば）定数データ
- `__objc_imageinfo`（`version, flags`）：イメージの読み込み時に使用されます。現在のバージョンは`0`です。フラグは事前最適化されたGCのサポートなどを指定します。
- `__objc_protolist`（`protocol_t *`）：プロトコルリスト
- `__objc_nlcatlist`（`category_t`）：このバイナリで定義された非遅延カテゴリへのポインター
- `__objc_catlist`（`category_t`）：このバイナリで定義されたカテゴリへのポインター
- `__objc_nlclslist`（`classref_t`）：このバイナリで定義された非遅延Objective‑Cクラスへのポインター
- `__objc_classlist`（`classref_t`）：このバイナリで定義されたすべてのObjective‑Cクラスへのポインター

定数の格納には、`__TEXT`セグメント内のいくつかのセクションも使用します。

- `__objc_methname`（C文字列）：メソッド名
- `__objc_classname`（C文字列）：クラス名
- `__objc_methtype`（C文字列）：メソッド型

最新のmacOS/iOS（特にApple Silicon搭載機）では、Objective-C/Swiftのメタデータは次の場所にも配置されます：

- `__DATA_CONST`：プロセス間で読み取り専用として共有できる不変のObjective-Cメタデータ（たとえば、多くの`__objc_*`リストが現在ここに格納されています）。
- `__AUTH` / `__AUTH_CONST`：arm64eで読み込み時または使用時に認証が必要なポインターを含むセグメント（ポインター認証）。従来の`__la_symbol_ptr`/`__got`だけでなく、`__AUTH_CONST`内に`__auth_got`も見られます。インストルメンテーションやフックを行う際は、最新のバイナリでは`__got`と`__auth_got`の両方のエントリを考慮してください。

dyldの事前最適化（セレクターの一意化やクラス／プロトコルの事前計算など）の背景や、共有キャッシュから読み込まれたときにこれらのセクションの多くが「すでに修正済み」である理由については、Appleの`objc-opt`ソースとdyld共有キャッシュの解説を確認してください。これは、実行時にメタデータをどこでどのようにパッチできるかに影響します。

{{#ref}}
../macos-files-folders-and-binaries/universal-binaries-and-mach-o-format.md
{{#endref}}

### <span class="translation-source-anchor" id="type-encoding"></span>型エンコーディング

Objective-Cでは、単純型と複合型のセレクターや変数の型をエンコードするためにマングリングを使用します：

- プリミティブ型には、型名の先頭文字を使用します。`i`は`int`、`c`は`char`、`l`は`long`を表し、符号なしの場合は大文字を使用します（`L`は`unsigned long`）。
- その他のデータ型には、`q`（`long long`）、`b`（ビットフィールド）、`B`（ブール値）、`#`（クラス）、`@`（`id`）、`*`（`char *`）、`^`（汎用ポインター）、`?`（未定義）など、別の文字や記号を使用します。
- 配列、構造体、共用体には、それぞれ`[`、`{`、`(`を使用します。

#### <span class="translation-source-anchor" id="example-method-declaration"></span>メソッド宣言の例

```objectivec
- (NSString *)processString:(id)input withOptions:(char *)options andError:(id)error;
```

セレクターは`processString:withOptions:andError:`となります

#### <span class="translation-source-anchor" id="encoded-signature"></span>エンコードされたシグネチャ

- `id`は`@`としてエンコードされます
- `char *`は`*`としてエンコードされます

メソッドの完全な型エンコーディングは次のとおりです：

```less
@24@0:8@16*20^@24
```

#### <span class="translation-source-anchor" id="detailed-breakdown"></span>詳細な内訳

1. 戻り値の型（`NSString *`）：`@`としてエンコードされ、長さは24
2. `self`（オブジェクトのインスタンス）：`@`としてエンコードされ、オフセットは0
3. `_cmd`（セレクター）：`:`としてエンコードされ、オフセットは8
4. 最初の引数（`char * input`）：`*`としてエンコードされ、オフセットは16
5. 第2引数（`NSDictionary * options`）：`@`としてエンコードされ、オフセット20にあります
6. 第3引数（`NSError ** error`）：`^@`としてエンコードされ、オフセット24にあります

セレクターとエンコーディングから、メソッドを再構成できます。

### <span class="translation-source-anchor" id="classes"></span>クラス

Objective‑Cのクラスは、プロパティやメソッドポインターなどを持つC構造体です。構造体 `objc_class` は[**ソースコード**](https://opensource.apple.com/source/objc4/objc4-756.2/runtime/objc-runtime-new.h.auto.html)で確認できます：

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

このクラスでは、`isa`フィールドの一部のビットを使って、クラスに関する情報を示します。

この構造体にはさらに、クラスの名前、基本メソッド、プロパティ、インスタンス変数などの属性を含む、ディスク上に格納された構造体 `class_ro_t` へのポインターがあります。実行時には、メソッド、プロトコル、プロパティなど変更可能なポインターを含む追加の構造体 `class_rw_t` が使われます。

{{#ref}}
../macos-basic-objective-c.md
{{#endref}}

---

## <span class="translation-source-anchor" id="modern-object-representations-in-memory-arm64e-tagged-pointers-swift"></span>メモリ上の最新のオブジェクト表現（arm64e、タグ付きポインター、Swift）

### <span class="translation-source-anchor" id="nonpointer-isa-and-pointer-authentication-arm64e"></span>非ポインター `isa` とポインター認証（arm64e）

Apple Siliconと最近のランタイムでは、Objective‑Cの `isa` は常に生のクラスへのポインターとは限りません。arm64eでは、ポインター認証コード（PAC）を含む場合もあるパック構造体です。プラットフォームによっては、`nonpointer`、`has_assoc`、`weakly_referenced`、`extra_rc`などのフィールドと、クラスへのポインター自体（シフトまたは署名済み）が含まれる場合があります。つまり、Objective‑Cオブジェクトの先頭8バイトを無条件に逆参照しても、有効な `Class` ポインターが得られるとは限りません。<sup>[[2]](#references)</sup>

arm64eでデバッグする際の実用的な注意点：

- LLDBは通常、`po`でObjective‑Cオブジェクトを表示する際にPACビットを取り除きますが、生のポインターを扱う場合は認証を手動で解除する必要があることがあります：
  
  ```lldb
  (lldb) expr -l objc++ -- #include <ptrauth.h>
  (lldb) expr -l objc++ -- void *raw = ptrauth_strip((void*)0x000000016f123abc, ptrauth_key_asda);
  (lldb) expr -l objc++ -O -- (Class)object_getClass((id)raw)
  ```

- Mach‑O内の多くの関数ポインターやデータポインターは `__AUTH`/`__AUTH_CONST` にあり、使用前に認証が必要です。インターセプトや再バインド（fishhookのような手法）を行う場合は、従来の `__got` に加えて `__auth_got` も処理してください。

言語やABIの保証、およびClang/LLVMで利用できる `<ptrauth.h>` 組み込み関数について詳しくは、このページ末尾の参考資料をご覧ください。<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="tagged-pointer-objects"></span>タグ付きポインターオブジェクト

一部のFoundationクラスは、オブジェクトのペイロードをポインター値に直接エンコードすることで、ヒープ割り当てを回避します（タグ付きポインター）。検出方法はプラットフォームによって異なります（例：arm64では最上位ビット、x86_64 macOSでは最下位ビット）。タグ付きオブジェクトは、メモリ上に通常の `isa` を持ちません。ランタイムがタグビットからクラスを解決します。<sup>[[2]](#references)</sup> 任意の `id` 値を調べる場合：

- `isa`フィールドを直接調べるのではなく、ランタイムAPIを使います：`object_getClass(obj)` / `[obj class]`。
- LLDBでは、`po (id)0xADDR`を実行するだけで、ランタイムがクラスを解決するため、タグ付きポインターのインスタンスが正しく表示されます。

### <span class="translation-source-anchor" id="swift-heap-objects-and-metadata"></span>Swiftのヒープオブジェクトとメタデータ

純粋なSwiftクラスも、Swiftメタデータを指すヘッダーを持つオブジェクトです（Objective‑Cの`isa`ではありません）。実行中のSwiftプロセスを変更せずに調べるには、Swiftツールチェーンの`swift-inspect`を使用できます。これはRemote Mirrorライブラリを利用して、実行時メタデータを読み取ります。

```bash
# Xcode toolchain (or Swift.org toolchain) provides swift-inspect
swift-inspect dump-raw-metadata <pid-or-name>
swift-inspect dump-arrays <pid-or-name>
# On Darwin additionally:
swift-inspect dump-concurrency <pid-or-name>
```

これは、SwiftとObjCが混在するアプリをリバースエンジニアリングする際に、Swiftヒープオブジェクトとプロトコル適合性を把握するのに非常に役立ちます。

---

## <span class="translation-source-anchor" id="runtime-inspection-cheatsheet-lldb--frida"></span>実行時調査の早見表（LLDB / Frida）

### LLDB

- 生ポインターからオブジェクトまたはクラスを表示する：

```lldb
(lldb) expr -l objc++ -O -- (id)0x0000000101234560
(lldb) expr -l objc++ -O -- (Class)object_getClass((id)0x0000000101234560)
```

- ブレークポイントで、オブジェクトメソッドの`self`を指すポインターからObjective‑Cクラスを調べる：

```lldb
(lldb) br se -n '-[NSFileManager fileExistsAtPath:]'
(lldb) r
... breakpoint hit ...
(lldb) po (id)$x0                 # self
(lldb) expr -l objc++ -O -- (Class)object_getClass((id)$x0)
```

- Objective‑Cメタデータを含むセクションをダンプする（注：現在は多くが`__DATA_CONST` / `__AUTH_CONST`にあります）：

```lldb
(lldb) image dump section --section __DATA_CONST.__objc_classlist
(lldb) image dump section --section __DATA_CONST.__objc_selrefs
(lldb) image dump section --section __AUTH_CONST.__auth_got
```

- 既知のクラスオブジェクトのメモリを読み取り、メソッドリストをリバースエンジニアリングする際に`class_ro_t` / `class_rw_t`へたどる：

```lldb
(lldb) image lookup -r -n _OBJC_CLASS_$_NSFileManager
(lldb) memory read -fx -s8 0xADDRESS_OF_CLASS_OBJECT
```

### <span class="translation-source-anchor" id="frida-objectivec-and-swift"></span>Frida（Objective‑CおよびSwift）

Fridaは高水準の実行時ブリッジを備えており、シンボルなしで実行中のオブジェクトを見つけて計測するのに非常に便利です：

- クラスとメソッドを列挙し、実行時に実際のクラス名を解決して、Objective‑Cセレクターをインターセプトする：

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

- Swiftブリッジ：Swiftの型を列挙し、Swiftインスタンスを操作します（最近のFridaが必要です。Apple Siliconのターゲットで非常に便利です）。

---

## <span class="translation-source-anchor" id="references"></span>参考資料


- [1] [Clang/LLVM：ポインター認証とptrauth.hの組み込み関数（arm64e ABI）](https://clang.llvm.org/docs/PointerAuthentication.html)
- [2] [Appleオープンソース - Objective-Cランタイムの`objc-object.h`](https://github.com/apple-oss-distributions/objc4/blob/main/runtime/objc-object.h)

{{#include ../../../banners/hacktricks-training.md}}
