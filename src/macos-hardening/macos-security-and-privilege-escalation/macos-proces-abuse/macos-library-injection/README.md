# <span class="translation-source-anchor" id="macos-library-injection"></span>macOSライブラリインジェクション

{{#include ../../../../banners/hacktricks-training.md}}

> [!CAUTION]
> コードは**オープンソースのdyld**であり、[https://opensource.apple.com/source/dyld/](https://opensource.apple.com/source/dyld/)で確認できます。また、次のような**URL**からtarアーカイブをダウンロードできます。 [https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz](https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz)

## <span class="translation-source-anchor" id="dyld-process"></span>**Dyldプロセス**

バイナリ内でDyldがライブラリをどのように読み込むか、以下で確認してください。


{{#ref}}
macos-dyld-process.md
{{#endref}}

こちらも参照: [Reflective Mach-O Loading](../reflective-mach-o-loading.md)。

## **DYLD_INSERT_LIBRARIES**

これは[**LinuxのLD_PRELOAD**](../../../../linux-hardening/linux-basics/linux-privilege-escalation/index.html#ld_preload)に似ています。実行するプロセスに、パスで指定した特定のライブラリを読み込ませることができます（環境変数が有効な場合）。<sup>[[4]](#references)</sup>

この手法は**ASEPの手法としても使用できます**。インストールされたすべてのアプリケーションには「Info.plist」というplistがあり、`LSEnvironmental`というキーを使って**環境変数を割り当てる**ことができるためです。

> [!TIP]
> 2012年以降、**Appleは** **`DYLD_INSERT_LIBRARIES`** の権限を大幅に縮小しました。次のいずれかに該当する場合、プロセスは**制限付き**とみなされ、`dyld`は環境からすべての`DYLD_*`変数を削除します。
>
> - バイナリが`setuid/setgid`である
> - Mach-Oに **`__RESTRICT/__restrict`** セクションがある
> - バイナリがHardened Runtimeを有効にして署名されており、AMFIが「path/print variables」権限を付与していない場合、つまり [`com.apple.security.cs.allow-dyld-environment-variables`](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables)がありません<sup>[[3]](#references)</sup>
>   - 次のコマンドでバイナリの**エンタイトルメント**を確認できます。`codesign -dv --entitlements :- </path/to/bin>`
>
> 現在の`dyld`では、これは`dyld`だけで決まるわけではありません。`ProcessConfig::Security::Security()`が**AMFI**に`amfi_check_dyld_policy_self()`で問い合わせ、その後`pruneEnvVars()`を呼び出します。正確なコードの流れは、以下の[「`DYLD_*`環境変数の削除」](#prune-dyld_-env-variables)で説明します。

### <span class="translation-source-anchor" id="library-validation"></span>ライブラリ検証

バイナリが **`DYLD_INSERT_LIBRARIES`** 環境変数を許可していても、ライブラリの署名を検証する場合、カスタムライブラリは読み込まれません。

カスタムライブラリを読み込むには、バイナリに**次のいずれかのエンタイトルメント**が必要です。

- [`com.apple.security.cs.disable-library-validation`](../../macos-security-protections/macos-dangerous-entitlements.md#com.apple.security.cs.disable-library-validation)
- [`com.apple.private.security.clear-library-validation`](../../macos-security-protections/macos-dangerous-entitlements.md#com.apple.private.security.clear-library-validation)

または、バイナリに**Hardened Runtimeフラグ**や**ライブラリ検証フラグ**を**設定しないでください**。

`codesign --display --verbose <bin>`を使い、**`CodeDirectory`** のランタイムフラグを次のように確認すると、バイナリで**Hardened Runtime**が有効かどうかを確認できます。**`CodeDirectory v=20500 size=767 flags=0x10000(runtime) hashes=13+7 location=embedded`**

バイナリと**同じ証明書で署名された**ライブラリも読み込めます。

この手法の悪用例と制限の確認方法については、以下を参照してください。


{{#ref}}
macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

## <span class="translation-source-anchor" id="dylib-hijacking"></span>Dylibハイジャック

> [!CAUTION]
> Dylibハイジャック攻撃を実行する際にも、**以前のライブラリ検証の制限が適用される**ことに注意してください。

Windowsと同様に、macOSでは**dylibをハイジャック**して、**アプリケーションに任意のコードを実行させる**ことができます。通常のユーザーアカウントからは、ライブラリを乗っ取るために`.app`バンドル内へ書き込む必要があり、TCC権限が必要となる場合があるため、これはできない可能性があります。\
ただし、**macOS**アプリケーションがライブラリを**読み込む**方法は、Windowsよりも**制限が厳しくなっています**。マルウェア開発者はこの手法を**隠密性**のために今でも利用できますが、これを悪用して権限を昇格させる可能性ははるかに低くなります。

まず、**より一般的**なのは、**MacOSのバイナリが読み込むライブラリのフルパスを指定している**ことです。次に、**MacOSはライブラリを探す際に**、**$PATH**内のフォルダーを決して検索しません。

この機能に関連する**コード**の**主要な**部分は、`ImageLoader.cpp`にある **`ImageLoader::recursiveLoadLibraries`** です。

Mach-Oバイナリがライブラリの読み込みに使用できるヘッダーコマンドは、**4種類**あります。

- **`LC_LOAD_DYLIB`** コマンドは、dylibの読み込みに使われる一般的なコマンドです。
- **`LC_LOAD_WEAK_DYLIB`** コマンドは前述のコマンドと同様に機能しますが、dylibが見つからない場合、エラーを出さずに実行を続けます。
- **`LC_REEXPORT_DYLIB`** コマンドは、別のライブラリのシンボルをプロキシ（または再エクスポート）します。
- **`LC_LOAD_UPWARD_DYLIB`** コマンドは、2つのライブラリが互いに依存している場合に使用されます（これは _上位依存関係_ と呼ばれます）。

ただし、**dylibハイジャックには2種類**あります。

- **見つからない弱リンクライブラリ**：これは、アプリケーションが**LC_LOAD_WEAK_DYLIB**を使って設定された、存在しないライブラリを読み込もうとすることを意味します。その後、**攻撃者が想定される場所にdylibを配置すると、それが読み込まれます**。
  - リンクが「弱い」ということは、ライブラリが見つからなくてもアプリケーションの実行が続くことを意味します。
  - これに**関連するコード**は、`ImageLoaderMachO.cpp`の`ImageLoaderMachO::doGetDependentLibraries`関数にあり、`lib->required`が`LC_LOAD_WEAK_DYLIB`がtrueの場合にのみ`false`になります。
  - 以下を使ってバイナリ内の**弱リンクライブラリを探します**（後ほど、ハイジャック用ライブラリの作成例を示します）。
    - ```bash
      otool -l </path/to/bin> | grep LC_LOAD_WEAK_DYLIB -A 5 cmd LC_LOAD_WEAK_DYLIB
      cmdsize 56
      name /var/tmp/lib/libUtl.1.dylib (offset 24)
      time stamp 2 Wed Jun 21 12:23:31 1969
      current version 1.0.0
      compatibility version 1.0.0
      ```
- **@rpathで設定**：Mach-Oバイナリには、**`LC_RPATH`** コマンドと **`LC_LOAD_DYLIB`** コマンドを含めることができます。これらのコマンドの**値**に基づいて、**ライブラリ**は**さまざまなディレクトリ**から**読み込まれます**。
  - **`LC_RPATH`** には、バイナリがライブラリの読み込みに使用するフォルダーのパスが含まれます。
  - **`LC_LOAD_DYLIB`** には、読み込む特定のライブラリへのパスが含まれます。これらのパスには **`@rpath`** を含めることができ、これは **`LC_RPATH`** の値で**置き換えられます**。**`LC_RPATH`** に複数のパスがある場合、それらすべてを使って読み込むライブラリを検索します。例：
    - **`LC_LOAD_DYLIB`** に`@rpath/library.dylib`が含まれ、**`LC_RPATH`** に`/application/app.app/Contents/Framework/v1/`と`/application/app.app/Contents/Framework/v2/`が含まれている場合。どちらのフォルダも`library.dylib`の読み込みに使われます。`[...]/v1/`にライブラリが存在せず、攻撃者がそこに配置できる場合、**`LC_LOAD_DYLIB`** 内のパスの順序に従って読み込まれるため、`[...]/v2/`にあるライブラリの読み込みを乗っ取れます。
  - バイナリ内の**rpathパスとライブラリを検索**するには：`otool -l </path/to/binary> | grep -E "LC_RPATH|LC_LOAD_DYLIB" -A 5`

> [!NOTE] > **`@executable_path`**：メインの**実行可能ファイル**を含むディレクトリへの**パス**です。
>
> **`@loader_path`**：ロードコマンドを含む**Mach-Oバイナリ**を格納する**ディレクトリ**への**パス**です。
>
> - 実行可能ファイル内で使用する場合、**`@loader_path`** は実質的に **`@executable_path`** と**同じ**です。
> - **dylib**内で使用する場合、**`@loader_path`** はその**dylib**への**パス**を示します。

この機能を悪用して**権限を昇格させる**方法は、まれなケースとして、**アプリケーション**が**root** **によって**実行され、**探している**何らかの 攻撃者が書き込み権限を持つフォルダにある**ライブラリを探している場合です。**

> [!TIP]
> アプリケーション内の**不足しているライブラリ**を見つける優れた**スキャナー**として、[**Dylib Hijack Scanner**](https://objective-see.com/products/dhs.html)や [**CLI版**](https://github.com/pandazheng/DylibHijack)があります。\
> この手法について技術的な詳細を記載した**レポート**は[**こちら**](https://www.virusbulletin.com/virusbulletin/2015/03/dylib-hijacking-os-x)にあります。

**例**


{{#ref}}
macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

### <span class="translation-source-anchor" id="symlinked-executable-and-app-translocation"></span>シンボリックリンクされた実行可能ファイルとApp Translocation

ダウンロードしたディスクイメージまたはZIPから初めて起動すると、[App Translocation](../../macos-security-protections/macos-gatekeeper.md)は通常、アプリをランダムな読み取り専用の場所から実行します。そのため、元のバンドルを基準とする相対パスで指定された外部ファイルは利用できなくなります。<sup>[[6]](#references)</sup>macOS 26のデモでは、`.app`ではなく**アプリの実行可能ファイルへのシンボリックリンク**を開くと、ディスクイメージ内の元のパスから起動しました。これにより、通常なら有効な乗っ取りで到達できる外部の相対dylibパスが利用可能な状態に保たれます。<sup>[[5]](#references)</sup>

この変種をテストするには、まず外部dylibを相対パスで検索する信頼できるアプリを特定し、[ライブラリ検証](#library-validation)の条件を確認します。署名済みアプリは変更しないでください。ローダーが先に検索するパスに候補のdylibを配置し、テスト用コンテナをパッケージ化する前に、アプリの`Contents/MacOS`実行可能ファイルへの相対シンボリックリンクを作成します。コンテナをダウンロードしてマウントしたら、Finderでそのシンボリックリンクを開き、プロセスのパスと読み込まれたイメージを確認します。パスに`AppTranslocation`が含まれていれば、回避は成功していません。ライブラリのバージョンとエクスポートを一致させるには、[乗っ取り用ライブラリの作成例](macos-dyld-hijacking-and-dyld_insert_libraries.md#dyld-hijacking-example)を参照してください。<sup>[[5]](#references)</sup>

```bash
STAGE=/path/to/staging-directory
BIN="$STAGE/Trusted.app/Contents/MacOS/Trusted"
otool -l "$BIN" | grep -A3 -E 'LC_RPATH|LC_LOAD_(WEAK_)?DYLIB'
codesign -dv --verbose=4 "$BIN" 2>&1 | grep -E 'flags=|TeamIdentifier='
codesign -d --entitlements :- "$BIN" 2>/dev/null | grep 'disable-library-validation'
ln -s 'Trusted.app/Contents/MacOS/Trusted' "$STAGE/Launch Trusted"
# After packaging/download, open the symlink in Finder and inspect its PID:
ps -p <pid> -o command=
lsof -p <pid> | grep '\.dylib'
```

これはトランスロケーションにのみ対処するものです。Gatekeeperによる評価、公証、ライブラリ検証によって、アプリやdylibが引き続き拒否される場合があります。`ps`に`AppTranslocation`が表示されないことは、乗っ取り用ライブラリが読み込まれた証拠にはなりません。<sup>[[5]](#references)[[6]](#references)</sup>

## <span class="translation-source-anchor" id="dlopen-hijacking"></span>Dlopenハイジャック

> [!CAUTION]
> Dlopenハイジャック攻撃を行う場合も、**前述のライブラリ検証の制限が適用される**ことを忘れないでください。

**`man dlopen`** より:

- パスに**スラッシュ文字が含まれていない**場合（つまり、末尾の名前だけの場合）、**dlopen()は検索を行います**。起動時に **`$DYLD_LIBRARY_PATH`** が設定されていた場合、dyldはまずその**ディレクトリを検索し**ます。次に、呼び出し元のmach-oファイルまたはメイン実行ファイルで **`LC_RPATH`** が指定されている場合、dyldはそれらのディレクトリを**検索し**ます。次に、プロセスが**制限なし**の場合、dyldは**現在の作業ディレクトリ**を検索します。最後に、古いバイナリの場合、dyldはいくつかのフォールバックを試します。起動時に **`$DYLD_FALLBACK_LIBRARY_PATH`** が設定されていた場合、dyldは**そのディレクトリ**を検索します。設定されていない場合は、プロセスが制限なしであれば **`/usr/local/lib/`** を検索し、続いて **`/usr/lib/`** を検索します（この情報は **`man dlopen`** から取得）。
  1. `$DYLD_LIBRARY_PATH`
  2. `LC_RPATH`
  3. `CWD`（制限なしの場合）
  4. `$DYLD_FALLBACK_LIBRARY_PATH`
  5. `/usr/local/lib/`（制限なしの場合）
  6. `/usr/lib/`

> [!CAUTION]
> 名前にスラッシュがない場合、ハイジャックする方法は2つあります。
>
> - **`LC_RPATH`** のいずれかが**書き込み可能**である（ただし署名が検証されるため、そのためにはバイナリも制限なしである必要があります）
> - バイナリが**制限なし**であれば、CWDから何かを読み込ませることが可能（または、前述の環境変数のいずれかを悪用する）

- パスが**フレームワークのパスのような形式**（例：`/stuff/foo.framework/foo`）の場合、起動時に **`$DYLD_FRAMEWORK_PATH`** が設定されていれば、dyldはまずそのディレクトリ内で**フレームワークの部分パス**（例：`foo.framework/foo`）を検索します。次に、dyldは**指定されたパスをそのまま**試します（相対パスには現在の作業ディレクトリを使用）。最後に、古いバイナリの場合、dyldはいくつかのフォールバックを試します。起動時に **`$DYLD_FALLBACK_FRAMEWORK_PATH`** が設定されていれば、dyldはそのディレクトリを検索します。それ以外の場合、（プロセスが制限なしであればmacOS上で）**`/Library/Frameworks`** を検索し、次に **`/System/Library/Frameworks`** を検索します。
  1. `$DYLD_FRAMEWORK_PATH`
  2. 指定されたパス（制限なしの場合、相対パスには現在の作業ディレクトリを使用）
  3. `$DYLD_FALLBACK_FRAMEWORK_PATH`
  4. `/Library/Frameworks`（制限なしの場合）
  5. `/System/Library/Frameworks`

> [!CAUTION]
> フレームワークのパスの場合、ハイジャックする方法は次のとおりです。
>
> - プロセスが**制限なし**であれば、前述の環境変数に加えて**CWDからの相対パス**を悪用する（制限付きプロセスでは環境変数が削除されることは、ドキュメントに記載されていないもののDYLD\_\*）

- パスに**スラッシュが含まれているが、フレームワークのパスではない**場合（つまり、dylibへの完全パスまたは部分パスの場合）、dlopen()はまず（設定されていれば）パスの末尾部分を使って **`$DYLD_LIBRARY_PATH`** 内を検索します。次に、dyldは**指定されたパスを試します**（相対パスには現在の作業ディレクトリを使用します。ただし、制限なしのプロセスに限ります）。最後に、古いバイナリの場合、dyldはいくつかのフォールバックを試します。起動時に **`$DYLD_FALLBACK_LIBRARY_PATH`** が設定されていれば、dyldはそのディレクトリを検索します。設定されていない場合は、プロセスが制限なしであれば **`/usr/local/lib/`** を検索し、続いて **`/usr/lib/`** を検索します。
  1. `$DYLD_LIBRARY_PATH`
  2. 指定されたパス（制限なしの場合、相対パスには現在の作業ディレクトリを使用）
  3. `$DYLD_FALLBACK_LIBRARY_PATH`
  4. `/usr/local/lib/`（制限なしの場合）
  5. `/usr/lib/`

> [!CAUTION]
> 名前にスラッシュが含まれ、フレームワークでない場合、乗っ取りの方法は次のとおりです。
>
> - バイナリが**制限なし**であれば、CWD または `/usr/local/lib` から何かを読み込めます（あるいは、前述の環境変数のいずれかを悪用できます）。

> [!TIP]
> 注：**dlopen の検索を制御する**設定ファイルは**ありません**。
>
> 注：setuid/setgid 実行ファイル、または AMFI が制限対象とみなす別のプロセスでは、すべての環境変数ではなく、**`DYLD_*` 変数が削除されます**。エンタイトルメントがあるだけでこの制限が適用されるわけではありません。[AMFI による削除](#prune-dyld_-env-variables)と[ライブラリ検証](#library-validation)はそれぞれ別に確認してください。<sup>[[1]](#references)</sup>
>
> 注：Apple プラットフォームでは、「ユニバーサル」ファイルを使って32ビットと64ビットのライブラリをまとめます。つまり、**32ビット用と64ビット用の検索パスは分かれていません**。
>
> 注：Apple プラットフォームでは、OS の dylib の大半は**dyld キャッシュに統合されており**、ディスク上には存在しません。したがって、OS の dylib が存在するかどうかを事前に確認するために **`stat()`** を呼び出しても、**機能しません**。ただし、**`dlopen_preflight()`** は、互換性のある mach-o ファイルを見つけるために **`dlopen()`** と同じ手順を使います。

**パスを確認する**

次のコードですべての選択肢を確認してみましょう。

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

コンパイルして実行すると、**各ライブラリの検索に失敗した場所**を確認できます。また、**FS ログをフィルタリング**することもできます。

```bash
sudo fs_usage | grep "dlopentest"
```

## <span class="translation-source-anchor" id="relative-path-hijacking"></span>相対パスの乗っ取り

**特権を持つバイナリ／アプリ**（SUID や強力なエンタイトルメントを持つバイナリなど）が**相対パスの**ライブラリを読み込み（たとえば `@executable_path` や `@loader_path` を使用）、**ライブラリ検証が無効**になっている場合、攻撃者がバイナリを、**相対パスで読み込まれるライブラリを変更できる**場所に移動し、それを悪用してプロセスにコードを注入できる可能性があります。

## <span class="translation-source-anchor" id="prune-dyld_-env-variables"></span>`DYLD_*`環境変数を削除する

以前の `dyld` リリース（`dyld2.cpp`）では、`issetugid()`、`hasRestrictedSegment()`、`csops(CS_OPS_STATUS)`を使ってプロセス内で判定していました。**現在の `dyld` では、判定は AMFI に委ねられており**、コードは `dyld/DyldProcessConfig.cpp` の `ProcessConfig::Security::Security()` にあります。<sup>[[1]](#references)</sup>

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

ここから押さえておくべき点は2つです。

- 削除が行われるのは**macOS / Mac Catalyst / DriverKit**のみで、かつ AMFI が `allowEnvVarsPrint`、`allowEnvVarsPath`、`allowEnvVarsSharedCache` のいずれにも**許可を与えていない**場合に限られます。
- AMFI への問い合わせには、実行ファイル自体のプロパティが渡されます。

```cpp
uint64_t amfiFlags = sys.amfiFlags(proc.mainExecutableHdr->isRestricted(),
                                   proc.mainExecutableHdr->isFairPlayEncrypted(fpTextOffset, fpSize));
```

ここで `isRestricted()` は、文字どおり `mach_o/UnsafeHeader.cpp` にある `__RESTRICT` セグメントのチェックです。<sup>[[2]](#references)</sup>

```cpp
bool UnsafeHeader::isRestricted() const
{
    return this->hasSection("__RESTRICT", "__restrict");
}
```

`pruneEnvVars()`は、名前が`DYLD_`で始まる**すべての**変数を削除し、`apple[]`パラメーターを前に詰めます。そのため、制限対象プロセスの子プロセスもそれらを継承しません。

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
> 実際の影響：プロセスが制限されている場合、**`DYLD_*`は削除されます** — setuid/setgid、`__RESTRICT/__restrict`セクション、またはAMFIがパス／出力フラグの付与を拒否する、ハードニングランタイム／エンタイトルメント付きバイナリが該当します。一方、プロセスにあるのが**ライブラリ検証**（`CS_REQUIRE_LV`）だけなら、環境変数は残りますが、挿入するdylibには**同じTeam ID**（またはApple）の署名が必要です。そのため、実際にコードを挿入するには、ライブラリ検証を無効にするエンタイトルメントが必要です。

判定を行うのがAMFIになったため、特定のバイナリに何が適用されるかをすばやく確認するには、`dyld`自体ではなく、AMFIが参照するエンタイトルメントと署名フラグを確認します。

```bash
BIN=/path/to/bin
codesign -d --entitlements :- "$BIN" 2>/dev/null | \
  egrep "allow-dyld-environment-variables|disable-library-validation|clear-library-validation"
codesign -dvvv "$BIN" 2>&1 | egrep "flags=|TeamIdentifier="
otool -l "$BIN" | grep -A2 __RESTRICT
```

## <span class="translation-source-anchor" id="check-restrictions"></span>制限を確認する

### <span class="translation-source-anchor" id="suid--sgid"></span>SUIDとSGID

```bash
# Make it owned by root and suid
sudo chown root hello
sudo chmod +s hello
# Insert the library
DYLD_INSERT_LIBRARIES=inject.dylib ./hello

# Remove suid
sudo chmod -s hello
```

### <span class="translation-source-anchor" id="section-__restrict-with-segment-__restrict"></span>セグメント`__restrict`内のセクション`__RESTRICT`

```bash
gcc -sectcreate __RESTRICT __restrict /dev/null hello.c -o hello-restrict
DYLD_INSERT_LIBRARIES=inject.dylib ./hello-restrict
```

### <span class="translation-source-anchor" id="hardened-runtime"></span>ハードニングランタイム

キーチェーンで新しい証明書を作成し、それを使ってバイナリに署名します。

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
> フラグが **`0x0(none)`** の署名が付いたバイナリでも、実行時に **`CS_RESTRICT`** フラグが動的に設定されることがあるため、この手法は使えない場合がある点に注意してください。
>
> プロセスにこのフラグがあるかどうかは、（[**こちらのcsops**](https://github.com/axelexic/CSOps)で取得して）確認できます。
>
> ```bash
> csops -status <pid>
> ```
>
> 次に、フラグ0x800が有効になっているかを確認します。

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [dyld — `dyld/DyldProcessConfig.cpp`（`ProcessConfig::Security`、`getAMFI`、`pruneEnvVars`）](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/DyldProcessConfig.cpp)
- [2] [dyld — `mach_o/UnsafeHeader.cpp`（`isRestricted()`／`__RESTRICT`の確認）](https://github.com/apple-oss-distributions/dyld/blob/main/mach_o/UnsafeHeader.cpp)
- [3] [Apple Developer — `com.apple.security.cs.allow-dyld-environment-variables`](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables)
- [4] [dyld — `dyld/dyldMain.cpp`（プロセスの起動とライブラリの挿入）](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/dyldMain.cpp)
- [5] [Patrick Wardle — macOSでのdylibハイジャック：終わったのか、それとも健在なのか？](https://speakerdeck.com/patrickwardle/dylib-hijacking-on-macos-dead-or-alive-66e98af6-a27a-4bcc-b749-fd0f22f7e2c6)
- [6] [Apple Developer — Macソフトウェアの配布用パッケージ化](https://developer.apple.com/documentation/xcode/packaging-mac-software-for-distribution.md)

{{#include ../../../../banners/hacktricks-training.md}}
