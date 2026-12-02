# <span class="translation-source-anchor" id="macos-library-injection"></span>macOS ライブラリインジェクション

{{#include ../../../../banners/hacktricks-training.md}}

> [!CAUTION]
> **dyld のコードはオープンソース**で、[https://opensource.apple.com/source/dyld/](https://opensource.apple.com/source/dyld/) で見つけることができます。また、**次のような URL**を使って tar ファイルとしてダウンロードできます：[https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz](https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz)

## <span class="translation-source-anchor" id="dyld-process"></span>**Dyld の処理**

Dyld がバイナリ内でライブラリをどのようにロードするかについては、以下をご覧ください：


{{#ref}}
macos-dyld-process.md
{{#endref}}

関連項目：[Reflective Mach-O のロード](../reflective-mach-o-loading.md)。

## **DYLD_INSERT_LIBRARIES**

これは Linux の [**LD_PRELOAD**](../../../../linux-hardening/linux-basics/linux-privilege-escalation/index.html#ld_preload) に似ています。実行されるプロセスに、指定したパスのライブラリをロードするよう指示できます（この環境変数が有効な場合）<sup>[[4]](#references)</sup>

この手法は **ASEP の手法としても使用できます**。インストールされたすべてのアプリケーションには「Info.plist」という plist があり、`LSEnvironmental` というキーを使って **環境変数を設定**できるためです。

> [!TIP]
> 2012 年以降、Apple は **`DYLD_INSERT_LIBRARIES`** **の効力を大幅に制限しています**。次のいずれかに該当するプロセスは **制限対象**と見なされ、`dyld` はその環境からすべての `DYLD_*` 変数を削除します：
>
> - バイナリが `setuid/setgid` である
> - Mach-O に **`__RESTRICT/__restrict`** セクションがある
> - バイナリが hardened runtime を使用して署名されており、AMFI が「path/print variables」の権限を付与していない。つまり、[`com.apple.security.cs.allow-dyld-environment-variables`](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables)<sup>[[3]](#references)</sup> がない
>   - バイナリの **entitlements** は、`codesign -dv --entitlements :- </path/to/bin>` で確認できます
>
> 現在の `dyld` では、これはもはや `dyld` だけでは決まりません。`ProcessConfig::Security::Security()` は `amfi_check_dyld_policy_self()` を介して **AMFI** に問い合わせ、その後 `pruneEnvVars()` を呼び出します。具体的なコードの流れは、以下の [`DYLD_*` 環境変数の除去](#prune-dyld_-env-variables)] で説明しています。

### <span class="translation-source-anchor" id="library-validation"></span>ライブラリ検証

バイナリが **`DYLD_INSERT_LIBRARIES`** 環境変数を許可していても、ライブラリの署名を検証する場合は、カスタムライブラリをロードしません。

カスタムライブラリをロードするには、バイナリに **次のいずれかの entitlements** が必要です：

- [`com.apple.security.cs.disable-library-validation`](../../macos-security-protections/macos-dangerous-entitlements.md#com.apple.security.cs.disable-library-validation)
- [`com.apple.private.security.clear-library-validation`](../../macos-security-protections/macos-dangerous-entitlements.md#com.apple.private.security.clear-library-validation)

または、バイナリに **hardened runtime フラグ** や **library validation フラグ** が設定されていては **なりません**。

バイナリに **hardened runtime** が設定されているかどうかは、次の方法で確認できます。 `codesign --display --verbose <bin>` フラグのランタイムを **`CodeDirectory`** 例: **`CodeDirectory v=20500 size=767 flags=0x10000(runtime) hashes=13+7 location=embedded`**

ライブラリが **バイナリと同じ証明書で署名されている** 場合も、そのライブラリを読み込めます。

これを（悪用する）方法の例と、その制限事項については、以下を参照してください：


{{#ref}}
macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

## <span class="translation-source-anchor" id="dylib-hijacking"></span>Dylibハイジャック

> [!CAUTION]
> Dylibハイジャック攻撃を実行する際にも、**前述のLibrary Validationによる制限が適用される**ことを忘れないでください。

Windowsと同様に、macOSでも**dylibをハイジャック**して、**アプリケーションに任意のコードを実行させる**ことができます。通常のユーザーアカウントでは、アプリケーション内への書き込みができないため、これは不可能な場合があります。 `.app` ライブラリをハイジャックするためのbundleには、TCCの権限が必要になる場合があります。\
しかし、**macOS**のアプリケーションがライブラリを**読み込む**方法は、Windowsよりも**制限が厳しくなっています**。マルウェアの開発者は、**ステルス性**を高めるためにこの手法を使うことはできますが、これを悪用して権限を昇格させられる可能性はずっと低くなります。

第一に、読み込むライブラリについては、**より一般的**なのは、**MacOSのバイナリがフルパスを指定している**ケースです。第二に、**MacOSがライブラリの検索時に決して参照しない**のが、**$PATH**に含まれるフォルダーです。

この機能に関連する**主要な**部分を占める**コード**は、**`ImageLoader::recursiveLoadLibraries`** 内で `ImageLoader.cpp`.

macho バイナリがライブラリをロードするために使用できるヘッダーコマンドは **4 種類**あります。

- **`LC_LOAD_DYLIB`** コマンドは dylib をロードするための一般的なコマンドです。
- **`LC_LOAD_WEAK_DYLIB`** コマンドは前のものと同じように動作しますが、dylib が見つからない場合でも、エラーは発生せずに実行が続行されます。
- **`LC_REEXPORT_DYLIB`** コマンドは別のライブラリのシンボルをプロキシ（または再エクスポート）します。
- **`LC_LOAD_UPWARD_DYLIB`** コマンドは、2つのライブラリが相互に依存している場合に使用されます（これは _上向き依存関係_ と呼ばれます）。

ただし、**dylibハイジャックには2つの種類**があります。

- **見つからない弱リンクライブラリ**: これは、アプリケーションが **LC_LOAD_WEAK_DYLIB** で指定された、存在しないライブラリを読み込もうとすることを意味します。そのため、**攻撃者が想定される場所に dylib を配置すると、その dylib が読み込まれます**。
  - リンクが「弱い」ということは、ライブラリが見つからなくてもアプリケーションが実行を続けることを意味します。
  - これに**関連するコード**は関数内にあります `ImageLoaderMachO::doGetDependentLibraries` の `ImageLoaderMachO.cpp` どこ `lib->required` のみです `false` いつ `LC_LOAD_WEAK_DYLIB` は真です。
  - バイナリ内の**弱くリンクされたライブラリを探す**には（後ほどハイジャック用ライブラリの作成方法の例を示します）：
    - ```bash
      otool -l </path/to/bin> | grep LC_LOAD_WEAK_DYLIB -A 5 cmd LC_LOAD_WEAK_DYLIB
      cmdsize 56
      name /var/tmp/lib/libUtl.1.dylib (offset 24)
      time stamp 2 Wed Jun 21 12:23:31 1969
      current version 1.0.0
      compatibility version 1.0.0
      ```
- **@rpath で構成されている場合**: Mach-O バイナリには、**`LC_RPATH`** と **`LC_LOAD_DYLIB`** というコマンドを含めることができます。これらのコマンドの **値** に応じて、**ライブラリ** は **異なるディレクトリ** から **ロード** されます。
  - **`LC_RPATH`** には、バイナリがライブラリのロードに使用するフォルダのパスが含まれます。
  - **`LC_LOAD_DYLIB`** には、ロードする特定のライブラリへのパスが含まれます。これらのパスには **`@rpath`** を含めることができ、これは **`LC_RPATH`** の値で **置換** されます。**`LC_RPATH`** に複数のパスがある場合、ロードするライブラリの検索にはそのすべてが使用されます。例:
    - **`LC_LOAD_DYLIB`** に `@rpath/library.dylib` が含まれ、**`LC_RPATH`** に `/application/app.app/Contents/Framework/v1/` と `/application/app.app/Contents/Framework/v2/` が含まれる場合、両方のフォルダが `library.dylib` のロードに使用されます。ライブラリが `[...]/v1/` に存在しなければ、攻撃者はそこにライブラリを配置して、`[...]/v2/` にあるライブラリのロードをハイジャックできます。これは **`LC_LOAD_DYLIB`** に記載されたパスの順序に従うためです。
  - バイナリ内の **rpath のパスとライブラリを調べる** には、次を使用します: `otool -l </path/to/binary> | grep -E "LC_RPATH|LC_LOAD_DYLIB" -A 5`

> [!NOTE] > **`@executable_path`**: **メインの実行可能ファイル** を含むディレクトリへの **パス** です。
>
> **`@loader_path`**: ロードコマンドを含む **Mach-O バイナリ** がある **ディレクトリ** への **パス** です。
>
> - 実行可能ファイルで使用する場合、**`@loader_path`** は実質的に **`@executable_path`** と **同じ** です。
> - **dylib** で使用する場合、**`@loader_path`** はその **dylib** への **パス** を示します。

この機能を悪用して **権限を昇格** するには、**root** **によって** 実行される **アプリケーション** が、**攻撃者に書き込み権限のあるフォルダ内のライブラリを** **探している** という、まれな状況が必要です。

> [!TIP]
> アプリケーション内の **見つからないライブラリ** を探すのに便利な **スキャナー** として、[**Dylib Hijack Scanner**](https://objective-see.com/products/dhs.html) や [**CLI 版**](https://github.com/pandazheng/DylibHijack) があります。\
> この手法に関する **技術的な詳細を記したレポート** は [**こちら**](https://www.virusbulletin.com/virusbulletin/2015/03/dylib-hijacking-os-x) にあります。

**例**


{{#ref}}
macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

## <span class="translation-source-anchor" id="dlopen-hijacking"></span>Dlopen ハイジャック

> [!CAUTION]
> Dlopen ハイジャック攻撃にも、**前述の Library Validation の制限が適用される** ことを忘れないでください。

**`man dlopen`** より:

- パスに **スラッシュ文字が含まれない** 場合（つまり、単なるリーフ名の場合）、**dlopen() は検索を行います**。起動時に **`$DYLD_LIBRARY_PATH`** が設定されていた場合、dyld はまず **そのディレクトリを探し**ます。次に、呼び出し元の mach-o ファイルまたはメインの実行ファイルが **`LC_RPATH`** を指定している場合、dyld は **それらの** ディレクトリを探します。その次に、プロセスが **制限されていない** 場合、dyld は **現在の作業ディレクトリ** を検索します。最後に、古いバイナリについては、dyld はいくつかのフォールバックを試します。起動時に **`$DYLD_FALLBACK_LIBRARY_PATH`** が設定されていた場合、dyld は **それらのディレクトリ** を検索します。設定されていない場合、dyld は **`/usr/local/lib/`** を探し（プロセスが制限されていない場合）、続いて **`/usr/lib/`** を探します（この情報は **`man dlopen`** から取得しました）。
  1. `$DYLD_LIBRARY_PATH`
  2. `LC_RPATH`
  3. `CWD`（制限されていない場合）
  4. `$DYLD_FALLBACK_LIBRARY_PATH`
  5. `/usr/local/lib/` （制限されていない場合）
  6. `/usr/lib/`

> [!CAUTION]
> 名前にスラッシュが含まれない場合、ハイジャックする方法は2つあります。
>
> - いずれかの **`LC_RPATH`** が **書き込み可能** な場合（ただし署名がチェックされるため、この方法にはバイナリが制限されていないことも必要です）
> - バイナリが **制限されていない** 場合。CWD から何かをロードできます（または、前述の環境変数を悪用できます）

- パスが **フレームワークのパスに見える** 場合（例: `/stuff/foo.framework/foo`）、起動時に **`$DYLD_FRAMEWORK_PATH`** が設定されていれば、dyld はまずそのディレクトリ内で **フレームワークの部分パス**（例: `foo.framework/foo`）を探します。次に、dyld は **指定されたパスをそのまま** 試します（相対パスの場合は現在の作業ディレクトリを使用します）。最後に、古いバイナリについては、dyld はいくつかのフォールバックを試します。起動時に **`$DYLD_FALLBACK_FRAMEWORK_PATH`** が設定されていた場合、dyld はそれらのディレクトリを検索します。設定されていない場合、**`/Library/Frameworks`** を検索し（macOS ではプロセスが制限されていない場合）、続いて **`/System/Library/Frameworks`** を検索します。
  1. `$DYLD_FRAMEWORK_PATH`
  2. 指定されたパス（制限されていない場合、相対パスには現在の作業ディレクトリを使用）
  3. `$DYLD_FALLBACK_FRAMEWORK_PATH`
  4. `/Library/Frameworks` （制限されていない場合）
  5. `/System/Library/Frameworks`

> [!CAUTION]
> フレームワークのパスの場合、ハイジャックする方法は次のとおりです。
>
> - プロセスが **制限されていない** 場合、**CWD からの相対パス** や前述の環境変数を悪用する（ドキュメントには明記されていませんが、プロセスが制限されている場合、DYLD\_\* 環境変数は削除されます）

- パスに **スラッシュが含まれるが、フレームワークのパスではない** 場合（つまり、dylib へのフルパスまたは部分パスの場合）、dlopen() は最初に、設定されていれば **`$DYLD_LIBRARY_PATH`** 内を探します（パスの末尾部分を使用）。次に、dyld は **指定されたパスを試します**（相対パスには現在の作業ディレクトリを使用しますが、これは制限のないプロセスに限られます）。最後に、古いバイナリでは、dyld はフォールバックを試します。起動時に **`$DYLD_FALLBACK_LIBRARY_PATH`** が設定されていれば、dyld はそれらのディレクトリを検索します。そうでなければ、dyld は **`/usr/local/lib/`**（プロセスに制限がない場合）を探し、続いて **`/usr/lib/`** を探します。
  1. `$DYLD_LIBRARY_PATH`
  2. 指定されたパス（制限がない場合、相対パスには現在の作業ディレクトリを使用）
  3. `$DYLD_FALLBACK_LIBRARY_PATH`
  4. `/usr/local/lib/`（制限がない場合）
  5. `/usr/lib/`

> [!CAUTION]
> 名前にスラッシュが含まれ、フレームワークではない場合、ハイジャックする方法は次のとおりです。
>
> - バイナリに **制限がない** 場合、CWD または `/usr/local/lib` から何かを読み込めます（あるいは、前述の環境変数のいずれかを悪用できます）。

> [!TIP]
> 注: **dlopen の検索を制御する** 設定ファイルは **ありません**。
>
> 注: メインの実行ファイルが **set\[ug]id バイナリであるか、entitlements 付きでコード署名されている** 場合、**すべての環境変数が無視され**、フルパスしか使用できません（詳しくは [DYLD_INSERT_LIBRARIES の制限を確認](macos-dyld-hijacking-and-dyld_insert_libraries.md#check-dyld_insert_librery-restrictions)）。
>
> 注: Apple プラットフォームでは、32 ビットと 64 ビットのライブラリを組み合わせるために「ユニバーサル」ファイルを使用します。つまり、**32 ビット用と 64 ビット用の検索パスは分かれていません**。
>
> 注: Apple プラットフォームでは、OS の dylib の大半が **dyld キャッシュに統合されており**、ディスク上には存在しません。そのため、OS の dylib が存在するかどうかを事前に確認するために **`stat()`** を呼び出しても **機能しません**。ただし、**`dlopen_preflight()`** は、互換性のある mach-o ファイルを見つけるために **`dlopen()`** と同じ手順を使用します。

**パスを確認する**

次のコードですべての選択肢を確認しましょう:

```c
// gcc dlopentest.c -o dlopentest -Wl,-rpath,/tmp/test
#include <dlfcn.h>
#include <stdio.h>

int main(void)
{
    void* handle;

    fprintf("--- No slash ---\n");
    handle = dlopen("just_name_dlopentest.dylib",1);
    if (!handle) {
        fprintf(stderr, "Error loading: %s\n\n\n", dlerror());
    }

    fprintf("--- Relative framework ---\n");
    handle = dlopen("a/framework/rel_framework_dlopentest.dylib",1);
    if (!handle) {
        fprintf(stderr, "Error loading: %s\n\n\n", dlerror());
    }

    fprintf("--- Abs framework ---\n");
    handle = dlopen("/a/abs/framework/abs_framework_dlopentest.dylib",1);
    if (!handle) {
        fprintf(stderr, "Error loading: %s\n\n\n", dlerror());
    }

    fprintf("--- Relative Path ---\n");
    handle = dlopen("a/folder/rel_folder_dlopentest.dylib",1);
    if (!handle) {
        fprintf(stderr, "Error loading: %s\n\n\n", dlerror());
    }

    fprintf("--- Abs Path ---\n");
    handle = dlopen("/a/abs/folder/abs_folder_dlopentest.dylib",1);
    if (!handle) {
        fprintf(stderr, "Error loading: %s\n\n\n", dlerror());
    }

    return 0;
}
```

これをコンパイルして実行すると、**各ライブラリがどこで検索され、見つからなかったか**を確認できます。また、**FSログをフィルタリング**することもできます。

```bash
sudo fs_usage | grep "dlopentest"
```

## <span class="translation-source-anchor" id="relative-path-hijacking"></span>相対パスのハイジャック

**特権を持つバイナリ／アプリ**（SUID や強力なエンタイトルメントを持つバイナリなど）が、**相対パスで指定された**ライブラリを読み込んでいる場合（たとえば、使用しているのが `@executable_path` または `@loader_path`) かつ **Library Validation が無効**になっている場合、攻撃者が**相対パスで読み込まれるライブラリを変更**できる場所にバイナリを移動し、それを悪用してプロセスにコードを注入できる可能性があります。

## <span class="translation-source-anchor" id="prune-dyld_-env-variables"></span>Prune `DYLD_*` 環境変数

古いもの `dyld` リリース (`dyld2.cpp`) はこれをプロセス内で、以下を用いて決定した `issetugid()`, `hasRestrictedSegment()` と `csops(CS_OPS_STATUS)`. **現在において `dyld` その判断は AMFI** に委ねられ、コードは `ProcessConfig::Security::Security()` で `dyld/DyldProcessConfig.cpp`:<sup>[[1]](#references)</sup>

```cpp
    const uint64_t amfiFlags = getAMFI(process, syscall);
    this->allowAtPaths              = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_AT_PATH);
    this->allowEnvVarsPrint         = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_PRINT_VARS);
    this->allowEnvVarsPath          = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_PATH_VARS);
    this->allowEnvVarsSharedCache   = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_CUSTOM_SHARED_CACHE);
    this->allowClassicFallbackPaths = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_FALLBACK_PATHS);
    this->allowInsertFailures       = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_FAILED_LIBRARY_INSERTION);
    this->allowInterposing          = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_LIBRARY_INTERPOSING);
    this->allowEmbeddedVars         = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_EMBEDDED_VARS);
    this->allowDevelopmentVars      = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_DEVELOPMENT_VARS);
    this->allowLibSystemOverrides   = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_LIBSYSTEM_OVERRIDE);
    ...
    // env vars are only pruned on macOS
    switch ( process.platform.value() ) {
        case PLATFORM_MACOS:
        case PLATFORM_IOSMAC:
        case PLATFORM_DRIVERKIT:
            break;
        default:
            return;
    }

    // env vars are only pruned when process is restricted
    if ( this->allowEnvVarsPrint || this->allowEnvVarsPath || this->allowEnvVarsSharedCache )
        return;

    this->pruneEnvVars(process);
```

ここから読み取れる重要な点は2つあります。

- プルーニングが行われるのは **macOS / Mac Catalyst / DriverKit** の場合だけです。さらに、AMFI が `allowEnvVarsPrint`、`allowEnvVarsPath`、`allowEnvVarsSharedCache` の**いずれも**許可しなかった場合に限られます。
- AMFI への問い合わせには、実行ファイル自体のプロパティが渡されます。

```cpp
uint64_t amfiFlags = sys.amfiFlags(proc.mainExecutableHdr->isRestricted(),
                                   proc.mainExecutableHdr->isFairPlayEncrypted(fpTextOffset, fpSize));
```

ここで、`isRestricted()` は文字どおり `__RESTRICT` のセグメントチェック（`mach_o/UnsafeHeader.cpp`）です：<sup>[[2]](#references)</sup>

```cpp
bool UnsafeHeader::isRestricted() const
{
    return this->hasSection("__RESTRICT", "__restrict");
}
```

`pruneEnvVars()` は次に、名前が `DYLD_` で始まる変数を**すべて**削除し、`apple[]` のパラメータを後ろにずらします。そのため、制限されたプロセスの子プロセスもそれらを継承しません。

```cpp
    // For security, setuid programs ignore DYLD_* environment variables.
    // Additionally, the DYLD_* environment variables are removed
    // from the environment, so that any child processes doesn't see them.
    for ( const char* const* s = proc.envp; *s != NULL; s++ ) {
        if ( strncmp(*s, "DYLD_", 5) != 0 ) {
            *d++ = *s;
        }
        ...
```

> [!TIP]
> 実務上の帰結: **`DYLD_*` はプロセスが制限されている場合に除去されます** — setuid/setgid、`__RESTRICT/__restrict` セクション、または AMFI が path/print フラグの付与を拒否する hardened runtime のバイナリや entitlement を持つバイナリが該当します。一方、プロセスに **library validation** (`CS_REQUIRE_LV`) しか適用されていない場合、変数は残りますが、挿入する dylib は **同じ Team ID**（または Apple）による署名が必要です。そのため、実際にコードを実行させるには、library validation を無効化する entitlement のいずれかが必要です。

現在は AMFI が判断を下すため、特定のバイナリに何が許可されるかを最も早く知るには、`dyld` 自体ではなく、AMFI が判断材料とする entitlement と署名フラグを確認します:

```bash
BIN=/path/to/bin
codesign -d --entitlements :- "$BIN" 2>/dev/null | \
  egrep "allow-dyld-environment-variables|disable-library-validation|clear-library-validation"
codesign -dvvv "$BIN" 2>&1 | egrep "flags=|TeamIdentifier="
otool -l "$BIN" | grep -A2 __RESTRICT
```

## <span class="translation-source-anchor" id="check-restrictions"></span>制限の確認

### SUID & SGID

```bash
# Make it owned by root and suid
sudo chown root hello
sudo chmod +s hello
# Insert the library
DYLD_INSERT_LIBRARIES=inject.dylib ./hello

# Remove suid
sudo chmod -s hello
```

### <span class="translation-source-anchor" id="section-__restrict-with-segment-__restrict"></span>セクション `__RESTRICT` とセグメント `__restrict`

```bash
gcc -sectcreate __RESTRICT __restrict /dev/null hello.c -o hello-restrict
DYLD_INSERT_LIBRARIES=inject.dylib ./hello-restrict
```

### Hardened runtime

Keychain で新しい証明書を作成し、それを使ってバイナリに署名します:

```bash
# Apply runtime protection
codesign -s <cert-name> --option=runtime ./hello
DYLD_INSERT_LIBRARIES=inject.dylib ./hello #Library won't be injected

# Apply library validation
codesign -f -s <cert-name> --option=library ./hello
DYLD_INSERT_LIBRARIES=inject.dylib ./hello-signed #Will throw an error because signature of binary and library aren't signed by same cert (signs must be from a valid Apple-signed developer certificate)

# Sign it
## If the signature is from an unverified developer the injection will still work
## If it's from a verified developer, it won't
codesign -f -s <cert-name> inject.dylib
DYLD_INSERT_LIBRARIES=inject.dylib ./hello-signed

# Apply CS_RESTRICT protection
codesign -f -s <cert-name> --option=restrict hello-signed
DYLD_INSERT_LIBRARIES=inject.dylib ./hello-signed # Won't work
```

> [!CAUTION]
> フラグ **`0x0(none)`** を付けて署名されたバイナリでも、実行時に **`CS_RESTRICT`** フラグが動的に付与されることがあるため、そのようなバイナリではこの手法は機能しません。
>
> proc にこのフラグがあるかどうかは、次の方法で確認できます（[**csops はこちらから入手**](https://github.com/axelexic/CSOps)）:
>
> ```bash
> csops -status <pid>
> ```
>
> そして、フラグ 0x800 が有効かどうかを確認します。

## <span class="translation-source-anchor" id="参考資料"></span>References

- [1] [dyld — `dyld/DyldProcessConfig.cpp` (`ProcessConfig::Security`, `getAMFI`, `pruneEnvVars`)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/DyldProcessConfig.cpp)
- [2] [dyld — `mach_o/UnsafeHeader.cpp` (`isRestricted()` / `__RESTRICT` のチェック)](https://github.com/apple-oss-distributions/dyld/blob/main/mach_o/UnsafeHeader.cpp)
- [3] [Apple Developer — `com.apple.security.cs.allow-dyld-environment-variables`](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables)
- [4] [dyld — `dyld/dyldMain.cpp` (プロセスの起動とライブラリの挿入)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/dyldMain.cpp)

{{#include ../../../../banners/hacktricks-training.md}}
