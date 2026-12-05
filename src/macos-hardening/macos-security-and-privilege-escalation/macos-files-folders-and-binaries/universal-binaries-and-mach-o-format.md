# <span class="translation-source-anchor" id="macos-universal-binaries--mach-o-format"></span>macOSユニバーサルバイナリとMach-O形式

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>基本情報

macOSでは、実行形式として**Mach-O**が使われます。**ユニバーサル**バイナリ（fatバイナリ）は、複数のアーキテクチャ固有のMach-Oスライスを1つのファイルに格納します。Appleのオープンソースヘッダーである`fat.h`と`loader.h`では、このページで説明する構造体と定数が定義されています。<sup>[[5]](#references)</sup>

Mach-Oイメージは次の要素で構成されます：

- ヘッダー
- ロードコマンド
- データ

![https://alexdremov.me/content/images/2022/10/6XLCD.gif](<../../../images/image (470).png>)

## <span class="translation-source-anchor" id="fat-header"></span>Fatヘッダー

次のコマンドでファイルを検索します：`mdfind fat.h | grep -i mach-o | grep -E "fat.h$"`

<pre class="language-c"><code class="lang-c"><strong>#define FAT_MAGIC	0xcafebabe
</strong><strong>#define FAT_CIGAM	0xbebafeca	/* NXSwapLong(FAT_MAGIC) */
</strong>
struct fat_header {
<strong>	uint32_t	magic;		/* FAT_MAGIC or FAT_MAGIC_64 */
</strong><strong>	uint32_t	nfat_arch;	/* number of structs that follow */
</strong>};

struct fat_arch {
	cpu_type_t	cputype;	/* cpu specifier (int) */
	cpu_subtype_t	cpusubtype;	/* machine specifier (int) */
	uint32_t	offset;		/* file offset to this object file */
	uint32_t	size;		/* size of this object file */
	uint32_t	align;		/* alignment as a power of 2 */
};
</code></pre>

ヘッダーには**マジック**バイトがあり、その後にファイルに**含まれる** **アーキテクチャ**の**数**（`nfat_arch`）が続きます。また、各アーキテクチャには`fat_arch`構造体があります。

次のコマンドで確認します：

<pre class="language-shell-session"><code class="lang-shell-session">% file /bin/ls
/bin/ls: Mach-O universal binary with 2 architectures: [x86_64:Mach-O 64-bit executable x86_64] [arm64e:Mach-O 64-bit executable arm64e]
/bin/ls (for architecture x86_64):	Mach-O 64-bit executable x86_64
/bin/ls (for architecture arm64e):	Mach-O 64-bit executable arm64e

% otool -f -v /bin/ls
Fat headers
fat_magic FAT_MAGIC
<strong>nfat_arch 2
</strong><strong>architecture x86_64
</strong>    cputype CPU_TYPE_X86_64
    cpusubtype CPU_SUBTYPE_X86_64_ALL
    capabilities 0x0
<strong>    offset 16384
</strong><strong>    size 72896
</strong>    align 2^14 (16384)
<strong>architecture arm64e
</strong>    cputype CPU_TYPE_ARM64
    cpusubtype CPU_SUBTYPE_ARM64E
    capabilities PTR_AUTH_VERSION USERSPACE 0
<strong>    offset 98304
</strong><strong>    size 88816
</strong>    align 2^14 (16384)
</code></pre>

または[Mach-O View](https://sourceforge.net/projects/machoview/)ツールを使います：

<figure><img src="../../../images/image (1094).png" alt=""><figcaption></figcaption></figure>

ご想像のとおり、通常、2つのアーキテクチャ向けにコンパイルされたユニバーサルバイナリは、1つのアーキテクチャ向けにコンパイルされたものの**2倍のサイズ**になります。

> [!TIP]
> マルウェアや不審なアプリをトリアージする際は、`file`が「最適」と判定したアーキテクチャだけを見て終わりにしないでください。ユニバーサルバイナリでは、スライスごとに異なるインポート、ロードコマンド、コンパイラメタデータが隠されている場合があります。まず**すべて**のスライスを列挙し、それぞれを個別に調べてください：

```bash
BIN=/path/to/bin
lipo -archs "$BIN"
for A in $(lipo -archs "$BIN"); do
  lipo -thin "$A" "$BIN" -output "/tmp/$(basename "$BIN").$A"
  otool -hv "/tmp/$(basename "$BIN").$A"
  otool -l "/tmp/$(basename "$BIN").$A" | egrep 'LC_BUILD_VERSION|LC_LOAD_DYLIB|LC_RPATH|LC_DYLD_CHAINED_FIXUPS|LC_CODE_SIGNATURE'
done
```

最近のmacOS SDKでは、`<mach-o/utils.h>`に`macho_for_each_slice()`と`macho_best_slice()`も公開されています。Apple Siliconでは、macOS 15より前のバージョンで、実行可能なサードパーティ製`arm64`バイナリに対して`macho_best_slice()`が誤って`EBADARCH`を返すことがありました。このAPIはmacOS 15で修正されました。最適なスライスの検索に失敗したからといって、実行可能なスライスがないと判断せず、`macho_for_each_slice()`または`lipo -archs`を使ってすべてのスライスを確認してください。<sup>[[1]](#references)[[7]](#references)</sup>

### <span class="translation-source-anchor" id="compare-code-signatures-across-slices"></span>スライス間でコード署名を比較する

ユニバーサルバイナリでは、各アーキテクチャに独自のCodeDirectoryとCDHashがあります。署名済みの実行ファイルや特権ヘルパーを監査する際は、**各スライスの署名**を調べてください。CDHashが異なるのは正常です。代わりに、署名ID、CodeDirectoryフラグ、エンタイトルメントを比較してください。<sup>[[8]](#references)</sup>

CDHashに一致するポリシーでは、1つのハッシュが識別するのは、1つのアーキテクチャ固有の実行パスのみです。Appleは、スライスを列挙し、`codesign --arch`を使ってそれぞれを調べることを推奨しています。<sup>[[9]](#references)</sup>

```bash
BIN=/path/to/executable
for A in $(lipo -archs "$BIN"); do
  printf "\n== %s ==\n" "$A"
  codesign -dvvv --arch "$A" "$BIN" 2>&1
  codesign -d --entitlements - --arch "$A" "$BIN"
done
```

署名の構造と検証の詳細については、[macOSコード署名](../macos-security-protections/macos-code-signing.md)を参照してください。

## <span class="translation-source-anchor" id="mach-o-header"></span>**Mach-Oヘッダー**

ヘッダーには、ファイルがMach-Oファイルであることを識別するマジックバイトや、対象アーキテクチャに関する情報など、ファイルの基本情報が含まれています。次のコマンドで場所を検索できます：`mdfind loader.h | grep -i mach-o | grep -E "loader.h$"`

```c
#define	MH_MAGIC	0xfeedface	/* the mach magic number */
#define MH_CIGAM	0xcefaedfe	/* NXSwapInt(MH_MAGIC) */
struct mach_header {
	uint32_t	magic;		/* mach magic number identifier */
	cpu_type_t	cputype;	/* cpu specifier (e.g. I386) */
	cpu_subtype_t	cpusubtype;	/* machine specifier */
	uint32_t	filetype;	/* type of file (usage and alignment for the file) */
	uint32_t	ncmds;		/* number of load commands */
	uint32_t	sizeofcmds;	/* the size of all the load commands */
	uint32_t	flags;		/* flags */
};

#define MH_MAGIC_64 0xfeedfacf /* the 64-bit mach magic number */
#define MH_CIGAM_64 0xcffaedfe /* NXSwapInt(MH_MAGIC_64) */
struct mach_header_64 {
	uint32_t	magic;		/* mach magic number identifier */
	int32_t		cputype;	/* cpu specifier */
	int32_t		cpusubtype;	/* machine specifier */
	uint32_t	filetype;	/* type of file */
	uint32_t	ncmds;		/* number of load commands */
	uint32_t	sizeofcmds;	/* the size of all the load commands */
	uint32_t	flags;		/* flags */
	uint32_t	reserved;	/* reserved */
};
```

### <span class="translation-source-anchor" id="mach-o-file-types"></span>Mach-Oファイルタイプ

ファイルの種類はいくつかあり、[**こちらのソースコードの例**](https://opensource.apple.com/source/xnu/xnu-2050.18.24/EXTERNAL_HEADERS/mach-o/loader.h)で定義を確認できます。主なものは次のとおりです。

- `MH_OBJECT`：再配置可能なオブジェクトファイル（コンパイルの中間生成物で、まだ実行ファイルではありません）。
- `MH_EXECUTE`：実行ファイル。
- `MH_FVMLIB`：固定 VM ライブラリファイル。
- `MH_CORE`：コアダンプ。
- `MH_PRELOAD`：プリロードされた実行ファイル（XNU ではサポートされなくなっています）。
- `MH_DYLIB`：動的ライブラリ。
- `MH_DYLINKER`：動的リンカー。
- `MH_BUNDLE`：「プラグインファイル」。gcc の -bundle オプションで生成され、`NSBundle` または `dlopen` によって明示的に読み込まれます。
- `MH_DSYM`：デバッグ用シンボルを含む付属の `.dSYM` ファイル。
- `MH_KEXT_BUNDLE`：カーネル拡張機能。

```bash
# Checking the mac header of a binary
otool -arch arm64e -hv /bin/ls
Mach header
      magic  cputype cpusubtype  caps    filetype ncmds sizeofcmds      flags
MH_MAGIC_64    ARM64          E USR00     EXECUTE    19       1728   NOUNDEFS DYLDLINK TWOLEVEL PIE
```

または、[Mach-O View](https://sourceforge.net/projects/machoview/) を使用します。

<figure><img src="../../../images/image (1133).png" alt=""><figcaption></figcaption></figure>

## <span class="translation-source-anchor" id="mach-o-flags"></span>**Mach-O フラグ**

ソースコードでは、ライブラリの読み込みに役立つフラグもいくつか定義されています。

- `MH_NOUNDEFS`：未定義の参照がない（完全にリンク済み）。
- `MH_DYLDLINK`：Dyld によるリンク。
- `MH_PREBOUND`：動的参照が事前バインド済み。
- `MH_SPLIT_SEGS`：ファイルを読み取り専用セグメントと読み書き可能セグメントに分割。
- `MH_WEAK_DEFINES`：バイナリに弱い定義のシンボルが含まれる。
- `MH_BINDS_TO_WEAK`：バイナリが弱いシンボルを使用する。
- `MH_ALLOW_STACK_EXECUTION`：スタックを実行可能にする。
- `MH_NO_REEXPORTED_DYLIBS`：ライブラリに LC_REEXPORT コマンドがない。
- `MH_PIE`：位置独立実行ファイル。
- `MH_HAS_TLV_DESCRIPTORS`：スレッドローカル変数を含むセクションがある。
- `MH_NO_HEAP_EXECUTION`: ヒープ／データページでの実行なし
- `MH_HAS_OBJC`: バイナリにObjective-Cセクションがある
- `MH_SIM_SUPPORT`: シミュレーターのサポート
- `MH_DYLIB_IN_CACHE`: 共有ライブラリキャッシュ内のdylib／フレームワークで使用。

## <span class="translation-source-anchor" id="mach-o-load-commands"></span>**Mach-Oロードコマンド**

**ファイルのメモリ上のレイアウト**はここで指定され、**シンボルテーブルの位置**、実行開始時のメインスレッドの状態、必要な**共有ライブラリ**について詳しく記述されています。バイナリをメモリに読み込む処理について、動的ローダー **（dyld）** への指示が記述されます。

これは、前述の **`loader.h`** で定義されている**load_command**構造体を使用します。

```objectivec
struct load_command {
        uint32_t cmd;           /* type of load command */
        uint32_t cmdsize;       /* total size of command in bytes */
};
```

システムがそれぞれ異なる方法で処理する**約50種類のロードコマンド**があります。最も一般的なものは、`LC_SEGMENT_64`、`LC_LOAD_DYLINKER`、`LC_MAIN`、`LC_LOAD_DYLIB`、`LC_CODE_SIGNATURE`です。

### **LC_SEGMENT/LC_SEGMENT_64**

> [!TIP]
> 基本的に、この種類のロードコマンドは、バイナリの実行時に、データセクションに示された **\_\_TEXT**（実行可能コード）および **\_\_DATA**（プロセスのデータ）**セグメント**の読み込み方法を定義します。バイナリの実行時に、データセクションに示された**オフセット**に従います。

これらのコマンドは、プロセスの実行時に、その**仮想メモリ空間**に**マッピング**される**セグメントを定義**します。

**さまざまな種類**のセグメントがあります。たとえば、プログラムの実行可能コードを格納する **\_\_TEXT**セグメントや、プロセスが使用するデータを含む **\_\_DATA**セグメントがあります。これらの**セグメントはMach-Oファイルのデータセクションに配置されています**。

**各セグメント**はさらに複数の**セクション**に**分割**できます。**ロードコマンド構造体**には、該当するセグメント内の**これらのセクション**に関する**情報**が含まれています。

ヘッダー内の最初に**セグメントヘッダー**があります。

<pre class="language-c"><code class="lang-c">struct segment_command_64 { /* for 64-bit architectures */
	uint32_t	cmd;		/* LC_SEGMENT_64 */
	uint32_t	cmdsize;	/* includes sizeof section_64 structs */
	char		segname[16];	/* segment name */
	uint64_t	vmaddr;		/* memory address of this segment */
	uint64_t	vmsize;		/* memory size of this segment */
	uint64_t	fileoff;	/* file offset of this segment */
	uint64_t	filesize;	/* amount to map from the file */
	int32_t		maxprot;	/* maximum VM protection */
	int32_t		initprot;	/* initial VM protection */
<strong>	uint32_t	nsects;		/* number of sections in segment */
</strong>	uint32_t	flags;		/* flags */
};
</code></pre>

セグメントヘッダーの例：

<figure><img src="../../../images/image (1126).png" alt=""><figcaption></figcaption></figure>

このヘッダーは、**後に続くヘッダーのセクション数**を定義します。

```c
struct section_64 { /* for 64-bit architectures */
	char		sectname[16];	/* name of this section */
	char		segname[16];	/* segment this section goes in */
	uint64_t	addr;		/* memory address of this section */
	uint64_t	size;		/* size in bytes of this section */
	uint32_t	offset;		/* file offset of this section */
	uint32_t	align;		/* section alignment (power of 2) */
	uint32_t	reloff;		/* file offset of relocation entries */
	uint32_t	nreloc;		/* number of relocation entries */
	uint32_t	flags;		/* flags (section type and attributes)*/
	uint32_t	reserved1;	/* reserved (for offset or index) */
	uint32_t	reserved2;	/* reserved (for count or sizeof) */
	uint32_t	reserved3;	/* reserved */
};
```

**セクションヘッダー**の例：

<figure><img src="../../../images/image (1108).png" alt=""><figcaption></figcaption></figure>

**加算**するのは、**セクションオフセット**（0x37DC）と、**アーキテクチャの開始位置**の**オフセット**（この場合は`0x18000`）です。`0x37DC + 0x18000 = 0x1B7DC`

<figure><img src="../../../images/image (701).png" alt=""><figcaption></figcaption></figure>

**ヘッダー情報**は、**コマンドライン**から次のように取得することもできます。

```bash
otool -lv /bin/ls
```

このコマンドで読み込まれる一般的なセグメント：

- **`__PAGEZERO`：** カーネルに**アドレス0**を**マッピング**させ、そこから**読み取り、書き込み、実行ができない**ようにします。構造体内のmaxprot変数とminprot変数は、このページに**読み取り・書き込み・実行の権限がない**ことを示すため、ゼロに設定されています。
  - この割り当ては、**NULLポインターのデリファレンス脆弱性を緩和する**うえで重要です。これは、XNUがハードページゼロを適用し、メモリの最初のページ（最初のページのみ）にアクセスできないようにするためです（i386を除く）。バイナリは、小さな\_\_PAGEZERO（`-pagezero_size`を使用）を作成して最初の4kをカバーし、残りの32ビットメモリをユーザーモードとカーネルモードの両方からアクセス可能にすることで、この要件を満たせます。
- **`__TEXT`**：**実行可能**な**コード**を含み、**読み取り**および**実行**の権限を持つ 権限を持つ（書き込み不可）。このセグメントの一般的なセクション：
  - `__text`：コンパイル済みバイナリコード
  - `__const`：定数データ（読み取り専用）
  - `__[c/u/os_log]string`：C、Unicode、またはosログの文字列定数
  - `__stubs`および`__stubs_helper`：動的ライブラリの読み込み処理に関与します
  - `__unwind_info`：スタックのアンワインドデータ。
  - これらのコンテンツはすべて署名されていますが、実行可能としてもマークされています（文字列専用セクションなど、本来この権限を必要としないセクションを悪用する選択肢が増えます）。
- **`__DATA`**：**読み取り可能**かつ**書き込み可能**なデータを含む（実行不可）。
  - `__got:`グローバルオフセットテーブル
  - `__nl_symbol_ptr`：非遅延バインド（ロード時にバインド）されるシンボルポインター
  - `__la_symbol_ptr`：遅延バインド（使用時にバインド）されるシンボルポインター
  - `__const`：読み取り専用データであるべきもの（実際はそうではありません）
  - `__cfstring`：CoreFoundation文字列
  - `__data`：グローバル変数（初期化済み）
  - `__bss`：静的変数（未初期化）
  - `__objc_*`（\_\_objc_classlist、\_\_objc_protolistなど）：Objective-Cランタイムが使用する情報
- **`__DATA_CONST`**：\_\_DATA.\_\_constは定数であること（書き込み権限がないこと）が保証されておらず、他のポインターやGOTも同様です。このセクションでは`mprotect`を使用して、`__const`、一部の初期化子、GOTテーブル（解決後）を**読み取り専用**にします。
- **`__AUTH` / `__AUTH_CONST`**：近年のApple Siliconバイナリでよく見られます。これらのセグメントには、ロード時または使用時に認証が必要なポインターが格納されます（例: `__auth_got`）。リバインド、フック、インポートのパッチ適用などの手法が従来の `__got` / `__la_symbol_ptr` セクションだけをチェックする場合、最新の `arm64e` バイナリにある実際の呼び出し箇所を見落とす可能性があります。これらのセクションの詳細については、[こちらのページ](../macos-apps-inspecting-debugging-and-fuzzing/objects-in-memory.md)をご覧ください。
- **`__LINKEDIT`**: シンボル、文字列、再配置テーブルのエントリーなど、リンカー（dyld）用の情報を格納します。`__TEXT`にも`__DATA`にも含まれない内容を格納する汎用コンテナーで、その内容はほかのロードコマンドで記述されます。
  - dyld 情報: リベース、非遅延／遅延／弱バインディングのオペコード、エクスポート情報
  - 関数開始位置: 関数の開始アドレスのテーブル
  - コード内データ: \_\_text 内のデータ領域
  - シンボルテーブル: バイナリ内のシンボル
  - 間接シンボルテーブル: ポインター／スタブのシンボル
  - 文字列テーブル
  - コード署名
- **`__OBJC`**: Objective-C ランタイムが使用する情報を格納します。この情報は、\_\_DATA セグメント内のさまざまな \_\_objc\_\* セクションにも含まれている場合があります。
- **`__RESTRICT`**: コンテンツを持たないセグメントで、**`__restrict`** という単一のセクション（こちらも空）を含みます。これにより、バイナリの実行時に DYLD 環境変数が無視されます。

コードで確認できたように、**セグメントはフラグにも対応しています**（ただし、あまり使われません）。:

- `SG_HIGHVM`: コアのみ（未使用）
- `SG_FVMLIB`: 未使用
- `SG_NORELOC`: セグメントに再配置なし
- `SG_PROTECTED_VERSION_1`: 暗号化。たとえば Finder がテキストの `__TEXT` セグメントの暗号化に使用します。

### **`LC_UNIXTHREAD/LC_MAIN`**

**`LC_MAIN`** には、**entryoff 属性**にエントリーポイントが含まれています。ロード時に、**dyld** はこの値を（メモリ内の）**バイナリのベースアドレス**に単純に**加算し**、その後、この命令に**ジャンプして**バイナリのコードの実行を開始します。

**`LC_UNIXTHREAD`** には、メインスレッドの開始時にレジスターが持つべき値が含まれています。これはすでに非推奨になっていますが、**`dyld`** は今も使用しています。これを使って設定されるレジスターの値は、次のコマンドで確認できます。:

```bash
otool -l /usr/lib/dyld
[...]
Load command 13
        cmd LC_UNIXTHREAD
    cmdsize 288
     flavor ARM_THREAD_STATE64
      count ARM_THREAD_STATE64_COUNT
	    x0  0x0000000000000000 x1  0x0000000000000000 x2  0x0000000000000000
	    x3  0x0000000000000000 x4  0x0000000000000000 x5  0x0000000000000000
	    x6  0x0000000000000000 x7  0x0000000000000000 x8  0x0000000000000000
	    x9  0x0000000000000000 x10 0x0000000000000000 x11 0x0000000000000000
	    x12 0x0000000000000000 x13 0x0000000000000000 x14 0x0000000000000000
	    x15 0x0000000000000000 x16 0x0000000000000000 x17 0x0000000000000000
	    x18 0x0000000000000000 x19 0x0000000000000000 x20 0x0000000000000000
	    x21 0x0000000000000000 x22 0x0000000000000000 x23 0x0000000000000000
	    x24 0x0000000000000000 x25 0x0000000000000000 x26 0x0000000000000000
	    x27 0x0000000000000000 x28 0x0000000000000000  fp 0x0000000000000000
	     lr 0x0000000000000000 sp  0x0000000000000000  pc 0x0000000000004b70
	   cpsr 0x00000000

[...]
```

### **`LC_CODE_SIGNATURE`**

{{#ref}}
../../../generic-methodologies-and-resources/basic-forensic-methodology/specific-software-file-type-tricks/mach-o-entitlements-and-ipsw-indexing.md
{{#endref}}


**Mach-O ファイルのコード署名**に関する情報を含みます。含まれているのは、**署名 blob**を**指す** **オフセット**だけです。通常、ファイルの一番末尾にあります。\
このセクションについて詳しくは、[**こちらのブログ記事**](https://davedelong.com/blog/2018/01/10/reading-your-own-entitlements/)と [**こちらのgist**](https://gist.github.com/carlospolop/ef26f8eb9fafd4bc22e69e1a32b81da4)をご覧ください。<sup>[[3]](#references)</sup><sup>[[4]](#references)</sup>

### **`LC_ENCRYPTION_INFO[_64]`**

バイナリ暗号化をサポートします。ただし、当然ながら、攻撃者がプロセスの侵害に成功した場合、暗号化されていない状態でメモリをダンプできます。

### **`LC_LOAD_DYLINKER`**

共有ライブラリをプロセスのアドレス空間にマッピングする**動的リンカー実行ファイルへのパス**を格納します。**値は常に`/usr/lib/dyld`に設定されます**。macOSでは、dylibのマッピングはカーネルモードではなく**ユーザーモード**で行われる点に注意が必要です。

### **`LC_IDENT`**

現在は使われていませんが、パニック時にダンプを生成するよう設定されていると、Mach-Oコアダンプが作成され、カーネルのバージョンが`LC_IDENT`コマンドに設定されます。

### **`LC_UUID`**

ランダムなUUIDです。直接的な用途はありませんが、XNUはプロセス情報とともにこれをキャッシュします。クラッシュレポートで使用されることがあります。

### **`LC_BUILD_VERSION`**

最新のバイナリでは通常、このコマンドを使って**ターゲットプラットフォーム**、**最小OSバージョン**、**SDKバージョン**、および任意で、そのスライスのビルドに使用された**ツールのバージョン**を宣言します。攻撃やリバースエンジニアリングの観点では、サンプルのビルド方法を特定したり、異なるSDKやデプロイメントターゲットでコンパイルされたスライスを含む不自然なユニバーサルバイナリをすばやく見つけたりするのに非常に役立ちます。古いバイナリでは、代わりに`LC_VERSION_MIN_*`が使われている場合があります。

```bash
vtool -show-build /bin/ls
otool -l /bin/ls | grep -A 8 LC_BUILD_VERSION
```

### **`LC_DYLD_ENVIRONMENT`**

プロセスの実行前にdyldへ環境変数を指定できます。プロセス内で任意のコードを実行できてしまうため、非常に危険です。そのため、このロードコマンドは`#define SUPPORT_LC_DYLD_ENVIRONMENT`を指定してビルドされたdyldでのみ使用され、さらに、ロードパスを指定する`DYLD_..._PATH`形式の変数だけを処理するよう制限されています。

### <span class="translation-source-anchor" id="lc_dyld_exports_trie-and-lc_dyld_chained_fixups"></span>**`LC_DYLD_EXPORTS_TRIE`と`LC_DYLD_CHAINED_FIXUPS`**

最近のツールチェーンでは、古い`LC_DYLD_INFO[_ONLY]`オペコードだけに依存するのではなく、エクスポート、バインド、リベースのメタデータをこれらのコマンドに格納することがよくあります。どちらも`linkedit_data_command`エントリであり、**`__LINKEDIT`** 内の位置を指します。

- **`LC_DYLD_EXPORTS_TRIE`**：イメージがエクスポートするシンボルを格納したコンパクトなトライです。
- **`LC_DYLD_CHAINED_FIXUPS`**：dyldがリベースとバインドを適用するために使用する、セグメントごとのフィックスアップチェーンです。Apple Siliconでは、最新の認証付きポインターフィックスアップの多くもここで見つかります。

このメタデータは、インポート／エクスポートの再構築、`@rpath`経由で読み込まれる依存ライブラリがそのように解決された理由の理解、あるいは最新の`arm64e`ターゲットでフックや再バインドが失敗した理由の特定に非常に役立ちます。`dyld_info`は、ディスク上に単体ファイルとして存在しない**共有キャッシュ内のみのdylibパス**に対しても使用できます。多くのシステムライブラリが共有キャッシュ内にしか存在しない最新のmacOSでは、これは非常に便利です。<sup>[[2]](#references)</sup>

```bash
dyld_info -arch arm64e -exports -fixup_chains -fixup_chain_details /bin/ls
```

### **`LC_FILESET_ENTRY`**

この最新のロードコマンドは、主に**カーネルコレクション／kernelcache形式のファイルセット**を調べる際に関係します。単体イメージを表すのではなく、外側のMach-Oがコンテナとして機能し、各`LC_FILESET_ENTRY`は、パスのような**エントリID**、VMアドレス、ファイルオフセットを持つ埋め込みMach-Oを指します。最新のmacOS／iOSのカーネルコンポーネントをリバースエンジニアリングする場合、このコマンドが、最上位のコンテナと、抽出または逆アセンブルしたい実際のイメージをつなぐ役割を果たすことがよくあります。

```bash
otool -l /System/Library/KernelCollections/BootKernelExtensions.kc | grep -A 6 LC_FILESET_ENTRY
```

実際の抽出手順については、[macOSカーネル拡張とkernelcacheに関するこちらのページ](../mac-os-architecture/macos-kernel-extensions.md)をご覧ください。

### **`LC_LOAD_DYLIB`**

このロードコマンドは**動的** **ライブラリ**依存関係を記述し、**ローダー**（dyld）にそのライブラリを**読み込んでリンクする**よう**指示します**。Mach-Oバイナリが必要とする**各ライブラリにつき**、`LC_LOAD_DYLIB`ロードコマンドが1つあります。

- このロードコマンドは、**`dylib_command`** 型の構造体です（実際の依存先の動的ライブラリを記述するstruct dylibを含みます）。

```objectivec
struct dylib_command {
        uint32_t        cmd;            /* LC_LOAD_{,WEAK_}DYLIB */
        uint32_t        cmdsize;        /* includes pathname string */
        struct dylib    dylib;          /* the library identification */
};

struct dylib {
    union lc_str  name;                 /* library's path name */
    uint32_t timestamp;                 /* library's build time stamp */
    uint32_t current_version;           /* library's current version number */
    uint32_t compatibility_version;     /* library's compatibility vers number*/
};
```

![LC DYLD ENVIRONMENT - LC LOAD DYLIB: uint32 t 互換性バージョン; / ライブラリの互換性バージョン /](<../../../images/image (486).png>)

この情報は、CLIから次のように取得することもできます:

```bash
otool -L /bin/ls
/bin/ls:
	/usr/lib/libutil.dylib (compatibility version 1.0.0, current version 1.0.0)
	/usr/lib/libncurses.5.4.dylib (compatibility version 5.4.0, current version 5.4.0)
	/usr/lib/libSystem.B.dylib (compatibility version 1.0.0, current version 1319.0.0)
```

マルウェアに関連する可能性のあるライブラリ:

- **DiskArbitration**: USBドライブの監視
- **AVFoundation:** 音声と動画のキャプチャ
- **CoreWLAN**: Wi-Fiのスキャン。

> [!TIP]
> Mach-Oバイナリには、**1つ以上の** **コンストラクタ**を含めることができ、これらは、**LC_MAIN**で指定されたアドレスより**前に** **実行**されます。\
> コンストラクタのオフセットは、**\_\_DATA_CONST**セグメント内の **\_\_mod_init_func**セクションに格納されています。

## <span class="translation-source-anchor" id="mach-o-data"></span>**Mach-Oデータ**

ファイルの中心にはデータ領域があり、これはロードコマンド領域で定義された複数のセグメントで構成されています。**各セグメントにはさまざまなデータセクションを格納できます**。各セクションには、特定の種類の**コードまたはデータ**が含まれます。

> [!TIP]
> データとは基本的に、ロードコマンド**LC_SEGMENTS_64**によって読み込まれるすべての**情報**を含む部分です

![https://www.oreilly.com/api/v2/epubs/9781785883378/files/graphics/B05055_02_38.jpg](<../../../images/image (507) (3).png>)

これには次のものが含まれます:

- **関数テーブル:** プログラム関数に関する情報を保持します。
- **シンボルテーブル**: バイナリが使用する外部関数に関する情報を含みます。
- 内部関数や変数の名前などが含まれる場合もあります。

確認するには、[**Mach-O View**](https://sourceforge.net/projects/machoview/)ツールを使用できます:

<figure><img src="../../../images/image (1120).png" alt=""><figcaption></figcaption></figure>

または、CLIから:

```bash
size -m /bin/ls
```

### <span class="translation-source-anchor" id="appended-data-and-reverse-parsed-overlays"></span>追加データと逆方向に解析されるオーバーレイ

ローダーは、名前付きのMach-Oセクションではなく、追加データに設定を保持することがあります。その後、逆方向パーサーはトレーラーマーカーを基点とし、その直前に格納されたサイズを読み取り、その値を使って前方にあるblobの位置を特定して復号します。観測されたあるユニバーサルローダーでは、XOR暗号化されたダウンローダーURLにこのレイアウトが使われていました:<sup>[[6]](#references)</sup>

```text
[XOR-encrypted URL][8-byte ciphertext length][SONOMAC1]
```

見慣れないバイナリをリバースする際は、認識できる終端マーカーの周辺のバイトを調べ、文字列や設定がロードコマンドのセクションに属すると決めつける前に、サイズを逆方向に計算する処理をすべて追跡してください。マーカーとXORキーはサンプル固有です。再利用できる手法は、自己記述型のトレーラーです。

## <span class="translation-source-anchor" id="objective-c-common-sections"></span>Objective-Cの共通セクション

`__TEXT`セグメント（r-x）:

- `__objc_classname`: クラス名（文字列）
- `__objc_methname`: メソッド名（文字列）
- `__objc_methtype`: メソッド型（文字列）

`__DATA`セグメント（rw-）:

- `__objc_classlist`: すべてのObjective-Cクラスへのポインター
- `__objc_nlclslist`: Non-Lazy Objective-Cクラスへのポインター
- `__objc_catlist`: カテゴリへのポインター
- `__objc_nlcatlist`: Non-Lazyカテゴリへのポインター
- `__objc_protolist`: プロトコルのリスト
- `__objc_const`: 定数データ
- `__objc_imageinfo`, `__objc_selrefs`, `objc__protorefs`...

こちらも参照: [Reflective Mach-O Loading](../macos-proces-abuse/reflective-mach-o-loading.md#activating-objective-c-metadata)。

## Swift

- `_swift_typeref`, `_swift3_capture`, `_swift3_assocty`, `_swift3_types, _swift3_proto`, `_swift3_fieldmd`, `_swift3_builtin`, `_swift3_reflstr`



## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [Mach-Oスライスは思ったほど単純ではない](https://objective-see.org/blog/blog_0x80.html)
- [2] [dyld_info(1)のマニュアルページ](https://keith.github.io/xcode-man-pages/dyld_info.1.html)
- [3] [自分のエンタイトルメントを読み取る](https://davedelong.com/blog/2018/01/10/reading-your-own-entitlements/)
- [4] [carlospolop/machoreader.py（gist）](https://gist.github.com/carlospolop/ef26f8eb9fafd4bc22e69e1a32b81da4)
- [5] [Appleオープンソース — Mach-O `fat.h`と`loader.h`](https://github.com/apple-oss-distributions/xnu/tree/main/EXTERNAL_HEADERS/mach-o)
- [6] [Kaspersky Securelist — MacSync macOS情報窃取マルウェアの新バージョン、暗号資産愛好家と開発者を標的に](https://securelist.com/macsync-new-version/121383/)
- [7] [Macマルウェアの技法、第2巻 — バイナリの解析](https://taomm.org/vol2/pdfs/CH%202%20Parsing%20Binaries.pdf)
- [8] [Apple Developer — TN3126: コード署名の内部：ハッシュ](https://developer.apple.com/documentation/technotes/tn3126-inside-code-signing-hashes.md)
- [9] [Apple Developer — アプリとバイナリの許可と拒否](https://developer.apple.com/documentation/devicemanagement/allowing-and-denying-apps-and-binaries.md)
{{#include ../../../banners/hacktricks-training.md}}
