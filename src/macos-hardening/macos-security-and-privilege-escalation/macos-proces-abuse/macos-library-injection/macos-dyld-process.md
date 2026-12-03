# <span class="translation-source-anchor" id="macos-dyld-process"></span>macOS dyldプロセス

{{#include ../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>基本情報

Mach-Oバイナリの実際の**エントリーポイント**は、`LC_LOAD_DYLINKER`で定義されたダイナミックリンカーで、通常は`/usr/lib/dyld`です。<sup>[[3]](#references)</sup>

このリンカーは、実行ファイルが依存するすべてのライブラリを探し、メモリにマップして、遅延読み込みでないライブラリをすべてリンクする必要があります。この処理の後に初めて、バイナリのエントリーポイントが実行されます。

もちろん、**`dyld`** には依存関係がありません（システムコールとlibSystemの一部を使用します）。

> [!CAUTION]
> このリンカーに脆弱性がある場合、あらゆるバイナリ（高度な権限を持つものも含む）の実行前に実行されるため、**権限昇格**が可能になります。

### <span class="translation-source-anchor" id="flow"></span>処理の流れ

dyldは **`dyldboostrap::start`** によって読み込まれます。この関数は**スタックカナリア**なども読み込みます。これは、この関数が引数ベクトル **`apple`** で、これらを含む**機密** **値**を受け取るためです。<sup>[[1]](#references)</sup>

**`dyls::_main()`** はdyldのエントリーポイントで、最初のタスクとして`configureProcessRestrictions()`を実行します。通常、この関数は以下で説明するように **`DYLD_*`** 環境変数を制限します。<sup>[[2]](#references)</sup>


{{#ref}}
./
{{#endref}}

次に、重要なシステムライブラリをあらかじめリンクしたdyld共有キャッシュをマップし、バイナリが依存するライブラリをマップします。その後、必要なライブラリがすべて読み込まれるまで再帰的に処理を続けます。したがって、読み込み順は次のとおりです。

1. まず、許可されている場合は`DYLD_INSERT_LIBRARIES`で挿入されたライブラリを読み込みます
2. 次に、共有キャッシュ内のライブラリ
3. 次に、インポートされたライブラリ
   1. その後、ライブラリのインポートを再帰的に続けます

すべて読み込まれると、これらのライブラリの**初期化子**が実行されます。初期化子は **`__attribute__((constructor))`** を使って記述し、（現在は非推奨の）`LC_ROUTINES[_64]`で定義するか、`S_MOD_INIT_FUNC_POINTERS`フラグが設定されたセクション（通常は **`__DATA.__MOD_INIT_FUNC`**）内のポインターで指定します。

終了処理関数は **`__attribute__((destructor))`** を使って記述し、`S_MOD_TERM_FUNC_POINTERS`フラグが設定されたセクション（**`__DATA.__mod_term_func`**）に配置します。

こちらも参照: [Reflective Mach-O Loading](../reflective-mach-o-loading.md)。

### <span class="translation-source-anchor" id="stubs"></span>スタブ

macOS上のすべてのバイナリは動的リンクされています。そのため、異なるマシンやコンテキストでバイナリが適切なコードにジャンプできるよう、スタブセクションが含まれています。バイナリの実行時にこれらのアドレス（少なくとも遅延読み込みでないもの）を解決する役目を担うのがdyldです。

バイナリ内のスタブセクションの例：

- **`__TEXT.__[auth_]stubs`**：`__DATA`セクションからのポインター
- **`__TEXT.__stub_helper`**：呼び出す関数の情報を使って動的リンクを実行する小さなコード
- **`__DATA.__[auth_]got`**：グローバルオフセットテーブル（インポートされた関数のアドレス。解決時にバインドされる。フラグ `S_NON_LAZY_SYMBOL_POINTERS` が設定されているため、ロード時にバインドされる）
- **`__DATA.__nl_symbol_ptr`**：非遅延シンボルポインター（フラグ `S_NON_LAZY_SYMBOL_POINTERS` が設定されているため、ロード時にバインドされる）
- **`__DATA.__la_symbol_ptr`**：遅延シンボルポインター（初回アクセス時にバインドされる）

> [!WARNING]
> 接頭辞が「auth\_」のポインターは、プロセス内共通の暗号鍵を使用して保護されている（PAC）ことに注意してください。さらに、arm64命令 `BLRA[A/B]` を使用して、ポインターをたどる前に検証できます。また、RETアドレスの代わりに RETA\[A/B]を使用できます。\
> 実際、**`__TEXT.__auth_stubs`** 内のコードは、ポインターを認証するため、要求された関数を呼び出す際に **`braa`** を **`bl`** の代わりに使用します。
>
> 現在のdyldバージョンでは、**すべてが非遅延としてロードされる**ことにも注意してください。

### <span class="translation-source-anchor" id="finding-lazy-symbols"></span>遅延シンボルを見つける

```c
//gcc load.c -o load
#include <stdio.h>
int main (int argc, char **argv, char **envp, char **apple)
{
    printf("Hi\n");
}
```

興味深い逆アセンブル部分：

```armasm
; objdump -d ./load
100003f7c: 90000000    	adrp	x0, 0x100003000 <_main+0x1c>
100003f80: 913e9000    	add	x0, x0, #4004
100003f84: 94000005    	bl	0x100003f98 <_printf+0x100003f98>
```

printfを呼び出すジャンプ先が **`__TEXT.__stubs`** であることがわかります。

```bash
objdump --section-headers ./load

./load:	file format mach-o arm64

Sections:
Idx Name          Size     VMA              Type
  0 __text        00000038 0000000100003f60 TEXT
  1 __stubs       0000000c 0000000100003f98 TEXT
  2 __cstring     00000004 0000000100003fa4 DATA
  3 __unwind_info 00000058 0000000100003fa8 DATA
  4 __got         00000008 0000000100004000 DATA
```

**`__stubs`** セクションの逆アセンブルでは、

```bash
objdump -d --section=__stubs ./load

./load:	file format mach-o arm64

Disassembly of section __TEXT,__stubs:

0000000100003f98 <__stubs>:
100003f98: b0000010    	adrp	x16, 0x100004000 <__stubs+0x4>
100003f9c: f9400210    	ldr	x16, [x16]
100003fa0: d61f0200    	br	x16
```

**GOTのアドレスへジャンプしている**ことがわかります。この場合、非遅延として解決され、printf関数のアドレスが格納されます。

別の状況では、GOTへ直接ジャンプする代わりに、**`__DATA.__la_symbol_ptr`** へジャンプすることがあります。そこでは、ロードしようとしている関数を表す値が読み込まれ、続いて **`__TEXT.__stub_helper`** へジャンプします。そこから **`__DATA.__nl_symbol_ptr`** へジャンプします。このポインターには **`dyld_stub_binder`** のアドレスが格納されており、関数番号とアドレスをパラメーターとして受け取ります。\
バインダーはシンボルを解決し、**`__DATA.__la_symbol_ptr`** のスロットを更新します。スタブは以降の呼び出しでその解決済みポインターを使用します。`__TEXT.__stub_helper`内の値が書き換えられるわけではありません。<sup>[[5]](#references)</sup>

> [!TIP]
> ただし、現在のdyldバージョンではすべてが非遅延としてロードされることに注意してください。

#### <span class="translation-source-anchor" id="dyld-opcodes"></span>Dyldオペコード

最後に、**`dyld_stub_binder`** は指定された関数を見つけて、再度検索しなくて済むよう適切なアドレスに書き込む必要があります。そのためにdyld内のオペコード（有限状態機械）を使用します。

## <span class="translation-source-anchor" id="apple-argument-vector"></span>apple\[]引数ベクトル

macOSでは、main関数は実際には3つではなく4つの引数を受け取ります。4つ目はappleと呼ばれ、各エントリーは`key=value`の形式です。例：

```c
// gcc apple.c -o apple
#include <stdio.h>
int main (int argc, char **argv, char **envp, char **apple)
{
    for (int i=0; apple[i]; i++)
        printf("%d: %s\n", i, apple[i])
}
```

Result:

```
0: executable_path=./a
1:
2:
3:
4: ptr_munge=
5: main_stack=
6: executable_file=0x1a01000012,0x5105b6a
7: dyld_file=0x1a01000012,0xfffffff0009834a
8: executable_cdhash=757a1b08ab1a79c50a66610f3adbca86dfd3199b
9: executable_boothash=f32448504e788a2c5935e372d22b7b18372aa5aa
10: arm64e_abi=os
11: th_port=
```

> [!TIP]
> これらの値がmain関数に届く時点では、データ漏えいを防ぐため、機密情報はすでに削除されています。

mainに入る前にデバッグすると、これらの興味深い値をすべて確認できます。

<pre><code>lldb ./apple

<strong>(lldb) target create "./a"
</strong>Current executable set to '/tmp/a' (arm64).
(lldb) process launch -s
[..]

<strong>(lldb) mem read $sp
</strong>0x16fdff510: 00 00 00 00 01 00 00 00 01 00 00 00 00 00 00 00  ................
0x16fdff520: d8 f6 df 6f 01 00 00 00 00 00 00 00 00 00 00 00  ...o............

<strong>(lldb) x/55s 0x016fdff6d8
</strong>[...]
0x16fdffd6a: "TERM_PROGRAM=WarpTerminal"
0x16fdffd84: "WARP_USE_SSH_WRAPPER=1"
0x16fdffd9b: "WARP_IS_LOCAL_SHELL_SESSION=1"
0x16fdffdb9: "SDKROOT=/Applications/Xcode.app/Contents/Developer/Platforms/MacOSX.platform/Developer/SDKs/MacOSX14.4.sdk"
0x16fdffe24: "NVM_DIR=/Users/carlospolop/.nvm"
0x16fdffe44: "CONDA_CHANGEPS1=false"
0x16fdffe5a: ""
0x16fdffe5b: ""
0x16fdffe5c: ""
0x16fdffe5d: ""
0x16fdffe5e: ""
0x16fdffe5f: ""
0x16fdffe60: "pfz=0xffeaf0000"
0x16fdffe70: "stack_guard=0x8af2b510e6b800b5"
0x16fdffe8f: "malloc_entropy=0xf2349fbdea53f1e4,0x3fd85d7dcf817101"
0x16fdffec4: "ptr_munge=0x983e2eebd2f3e746"
0x16fdffee1: "main_stack=0x16fe00000,0x7fc000,0x16be00000,0x4000000"
0x16fdfff17: "executable_file=0x1a01000012,0x5105b6a"
0x16fdfff3e: "dyld_file=0x1a01000012,0xfffffff0009834a"
0x16fdfff67: "executable_cdhash=757a1b08ab1a79c50a66610f3adbca86dfd3199b"
0x16fdfffa2: "executable_boothash=f32448504e788a2c5935e372d22b7b18372aa5aa"
0x16fdfffdf: "arm64e_abi=os"
0x16fdfffed: "th_port=0x103"
0x16fdffffb: ""
</code></pre>

## dyld_all_image_infos

これは、dyld の状態に関する情報を含む、dyld がエクスポートする構造体です。バージョンなどの情報は[**ソースコード**](https://github.com/apple-oss-distributions/dyld/blob/dyld-852.2/include/mach-o/dyld_images.h)で確認できます。dyld_image_info 配列へのポインター、dyld_image_notifier へのポインター、プロセスが共有キャッシュから切り離されているかどうか、libSystem の初期化子が呼び出されたかどうか、dyld 自身の Mach ヘッダーへのポインター、dyld のバージョン文字列へのポインターなどです。<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="dyld-env-variables"></span>dyld 環境変数

### <span class="translation-source-anchor" id="debug-dyld"></span>dyld のデバッグ

dyld の動作を理解するのに役立つ、興味深い環境変数：

- **DYLD_PRINT_LIBRARIES**

読み込まれる各ライブラリを確認します：

```
DYLD_PRINT_LIBRARIES=1 ./apple
dyld[19948]: <9F848759-9AB8-3BD2-96A1-C069DC1FFD43> /private/tmp/a
dyld[19948]: <F0A54B2D-8751-35F1-A3CF-F1A02F842211> /usr/lib/libSystem.B.dylib
dyld[19948]: <C683623C-1FF6-3133-9E28-28672FDBA4D3> /usr/lib/system/libcache.dylib
dyld[19948]: <BFDF8F55-D3DC-3A92-B8A1-8EF165A56F1B> /usr/lib/system/libcommonCrypto.dylib
dyld[19948]: <B29A99B2-7ADE-3371-A774-B690BEC3C406> /usr/lib/system/libcompiler_rt.dylib
dyld[19948]: <65612C42-C5E4-3821-B71D-DDE620FB014C> /usr/lib/system/libcopyfile.dylib
dyld[19948]: <B3AC12C0-8ED6-35A2-86C6-0BFA55BFF333> /usr/lib/system/libcorecrypto.dylib
dyld[19948]: <8790BA20-19EC-3A36-8975-E34382D9747C> /usr/lib/system/libdispatch.dylib
dyld[19948]: <4BB77515-DBA8-3EDF-9AF7-3C9EAE959EA6> /usr/lib/system/libdyld.dylib
dyld[19948]: <F7CE9486-FFF5-3CB8-B26F-75811EF4283A> /usr/lib/system/libkeymgr.dylib
dyld[19948]: <1A7038EC-EE49-35AE-8A3C-C311083795FB> /usr/lib/system/libmacho.dylib
[...]
```

- **DYLD_PRINT_SEGMENTS**

各ライブラリがどのように読み込まれるかを確認します：

```
DYLD_PRINT_SEGMENTS=1 ./apple
dyld[21147]: re-using existing shared cache (/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_arm64e):
dyld[21147]:         0x181944000->0x1D5D4BFFF init=5, max=5 __TEXT
dyld[21147]:         0x1D5D4C000->0x1D5EC3FFF init=1, max=3 __DATA_CONST
dyld[21147]:         0x1D7EC4000->0x1D8E23FFF init=3, max=3 __DATA
dyld[21147]:         0x1D8E24000->0x1DCEBFFFF init=3, max=3 __AUTH
dyld[21147]:         0x1DCEC0000->0x1E22BFFFF init=1, max=3 __AUTH_CONST
dyld[21147]:         0x1E42C0000->0x1E5457FFF init=1, max=1 __LINKEDIT
dyld[21147]:         0x1E5458000->0x22D173FFF init=5, max=5 __TEXT
dyld[21147]:         0x22D174000->0x22D9E3FFF init=1, max=3 __DATA_CONST
dyld[21147]:         0x22F9E4000->0x230F87FFF init=3, max=3 __DATA
dyld[21147]:         0x230F88000->0x234EC3FFF init=3, max=3 __AUTH
dyld[21147]:         0x234EC4000->0x237573FFF init=1, max=3 __AUTH_CONST
dyld[21147]:         0x239574000->0x270BE3FFF init=1, max=1 __LINKEDIT
dyld[21147]: Kernel mapped /private/tmp/a
dyld[21147]:     __PAGEZERO (...) 0x000000904000->0x000101208000
dyld[21147]:         __TEXT (r.x) 0x000100904000->0x000100908000
dyld[21147]:   __DATA_CONST (rw.) 0x000100908000->0x00010090C000
dyld[21147]:     __LINKEDIT (r..) 0x00010090C000->0x000100910000
dyld[21147]: Using mapping in dyld cache for /usr/lib/libSystem.B.dylib
dyld[21147]:         __TEXT (r.x) 0x00018E59D000->0x00018E59F000
dyld[21147]:   __DATA_CONST (rw.) 0x0001D5DFDB98->0x0001D5DFDBA8
dyld[21147]:   __AUTH_CONST (rw.) 0x0001DDE015A8->0x0001DDE01878
dyld[21147]:         __AUTH (rw.) 0x0001D9688650->0x0001D9688658
dyld[21147]:         __DATA (rw.) 0x0001D808AD60->0x0001D808AD68
dyld[21147]:     __LINKEDIT (r..) 0x000239574000->0x000270BE4000
dyld[21147]: Using mapping in dyld cache for /usr/lib/system/libcache.dylib
dyld[21147]:         __TEXT (r.x) 0x00018E597000->0x00018E59D000
dyld[21147]:   __DATA_CONST (rw.) 0x0001D5DFDAF0->0x0001D5DFDB98
dyld[21147]:   __AUTH_CONST (rw.) 0x0001DDE014D0->0x0001DDE015A8
dyld[21147]:     __LINKEDIT (r..) 0x000239574000->0x000270BE4000
[...]
```

- **DYLD_PRINT_INITIALIZERS**

各ライブラリの初期化子が実行されるタイミングを出力します：

```
DYLD_PRINT_INITIALIZERS=1 ./apple
dyld[21623]: running initializer 0x18e59e5c0 in /usr/lib/libSystem.B.dylib
[...]
```

### <span class="translation-source-anchor" id="trace-runtime-library-resolution"></span>実行時のライブラリ解決をトレースする

制御可能な起動では、置き換え用 dylib を配置する前に、`@rpath` または弱いライブラリ候補をトレースできます。`DYLD_PRINT_SEARCHING`は dyld が検討したパスを報告し、`DYLD_PRINT_LIBRARIES`は実際に読み込まれたイメージを示します。`DYLD_PRINT_LOADERS`は`JustInTimeLoader`と`PrebuiltLoader`を区別し、事前構築済みローダーセットの使用状況を報告します。<sup>[[6]](#references)</sup>

```bash
DYLD_PRINT_SEARCHING=1 DYLD_PRINT_LOADERS=1 DYLD_PRINT_LIBRARIES=1 /path/to/binary 2>&1 | tee /tmp/dyld-search.log
```

実行パスを提供したイメージを特定する`LC_RPATH`行を探し、`possible path(...)`の候補を`found: dylib-from-disk`、`found: dylib-from-cache`、または拒否の表示と照合します。候補パスが表示されても、dylib が読み込まれた**証拠にはなりません**。想定するライブラリより前にある、最初に使用可能なディスク上のパスについて、書き込み権限と[ライブラリ検証の制限](./#library-validation)を確認してください。<sup>[[7]](#references)</sup>

事前構築済みローダーは、パス検索を一から繰り返す代わりに、記録済みの依存関係情報を再利用できます。そのため、検索出力がまばらだからといって、イメージに依存関係がないとは限りません。`otool -l`でロードコマンドを調べ、ライブラリ一覧と照合してください。<sup>[[8]](#references)</sup>これらの診断機能を使うには dyld の print-variable 権限も必要です。そのため、保護されたターゲットでは完全に無視されることがあります。<sup>[[2]](#references)</sup>実際に置き換え用ライブラリを使うための前提条件については、[Dylib Hijacking](./#dylib-hijacking)を参照してください。

### <span class="translation-source-anchor" id="others"></span>その他

以下のスイッチには、古い dyld リリース固有のものがあります。すべての変数が現在も動作すると決めつけず、ターゲットのバージョンでサポートされているか確認してください。<sup>[[2]](#references)[[9]](#references)</sup>

- `DYLD_BIND_AT_LAUNCH`：遅延バインディングを非遅延バインディングとともに解決する
- `DYLD_DISABLE_PREFETCH`：\_\_DATA および \_\_LINKEDIT コンテンツの先読みを無効にする
- `DYLD_FORCE_FLAT_NAMESPACE`：単一レベルのバインディング
- `DYLD_[FRAMEWORK/LIBRARY]_PATH | DYLD_FALLBACK_[FRAMEWORK/LIBRARY]_PATH | DYLD_VERSIONED_[FRAMEWORK/LIBRARY]_PATH`: 解決パス
- `DYLD_INSERT_LIBRARIES`: 特定のライブラリを読み込む
- `DYLD_PRINT_TO_FILE`: dyld のデバッグ情報をファイルに書き込む
- `DYLD_PRINT_APIS`: libdyld の API 呼び出しを出力する
- `DYLD_PRINT_APIS_APP`: main による libdyld の API 呼び出しを出力する
- `DYLD_PRINT_BINDINGS`: バインド時にシンボルを出力する
- `DYLD_PRINT_WEAK_BINDINGS` (dyld2): 弱シンボルのバインドを出力する
- `DYLD_PRINT_CODE_SIGNATURES`: コード署名の登録操作を出力する
- `DYLD_PRINT_DOFS`: 読み込み時に D-Trace オブジェクト形式のセクションを出力する
- `DYLD_PRINT_ENV`: dyld が認識した環境変数を出力する
- `DYLD_PRINT_INTERPOSING`: インターポジション操作を出力する
- `DYLD_PRINT_LIBRARIES`: 読み込まれたライブラリを出力する
- `DYLD_PRINT_OPTS`: 読み込みオプションを出力する
- `DYLD_PRINT_REBASINGS` (dyld2): シンボルのリベース操作を出力する
- `DYLD_PRINT_RPATHS` (dyld2): `@rpath` の展開を出力する
- `DYLD_PRINT_SEGMENTS`: Mach-O セグメントのマッピングを出力する
- `DYLD_PRINT_STATISTICS`: タイミング統計を出力する
- `DYLD_PRINT_STATISTICS_DETAILS`: 詳細なタイミング統計を出力する
- `DYLD_PRINT_WARNINGS`: 警告メッセージを出力する
- `DYLD_SHARED_CACHE_DIR`: 共有ライブラリキャッシュに使用するパス
- `DYLD_SHARED_REGION`: 「use」、「private」、「avoid」
- `DYLD_USE_CLOSURES`: クロージャを有効にする

次のような方法で、さらに見つけられる可能性があります:

```bash
strings /usr/lib/dyld | grep "^DYLD_" | sort -u
```

または dyld プロジェクトを [https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz](https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz) からダウンロードし、フォルダー内で次を実行します:

```bash
find . -type f | xargs grep strcmp| grep key,\ \" | cut -d'"' -f2 | sort -u
```



## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [dyld — `dyld/dyldMain.cpp`（プロセス起動経路）](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/dyldMain.cpp)
- [2] [dyld — `dyld/DyldProcessConfig.cpp`（プロセス／セキュリティ設定）](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/DyldProcessConfig.cpp)
- [3] [XNU — `bsd/kern/kern_exec.c`（`execve`のカーネル側処理、dyldの読み込み）](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/kern_exec.c)
- [4] [dyld — `include/mach-o/dyld_images.h`（`dyld_all_image_infos`構造体）](https://github.com/apple-oss-distributions/dyld/blob/dyld-852.2/include/mach-o/dyld_images.h)
- [5] [fishhook — 遅延および非遅延シンボルポインターのバインド](https://github.com/meta/fishhook)
- [6] [dyld(1) — 動的リンカの診断](https://github.com/apple-oss-distributions/dyld/blob/main/doc/man/man1/dyld.1)
- [7] [dyld — 実行時のライブラリパス検索](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/Loader.cpp)
- [8] [dyld4 — 事前構築型およびジャストインタイム型ローダー](https://github.com/apple-oss-distributions/dyld/blob/main/doc/dyld4.md)
- [9] [dyld2 — 旧式の診断用変数名](https://github.com/apple-oss-distributions/dyld/blob/dyld-852.2/src/dyld2.cpp)
{{#include ../../../../banners/hacktricks-training.md}}
