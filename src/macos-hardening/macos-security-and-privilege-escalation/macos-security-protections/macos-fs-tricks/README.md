# <span class="translation-source-anchor" id="macos-fs-tricks"></span>macOS FS のトリック

{{#include ../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="posix-permissions-combinations"></span>POSIX 権限の組み合わせ

**ディレクトリ**では、3 つの権限ビットは通常のファイルとは異なる意味を持ちます。`chmod(1)` は、ディレクトリに適用される実行ビットを「**検索**」と呼びます。<sup>[[2]](#references)</sup>

> `0100` ファイルの場合は、所有者による実行を許可します。ディレクトリの場合は、所有者によるディレクトリ内の **検索** を許可します。

- **読み取り** - ディレクトリのエントリを **列挙** できます（名前を一覧表示できます）。
- **書き込み** - ディレクトリ内のエントリを **作成、名前変更、削除** できます。これはファイルではなく、そのファイルを *含む* ディレクトリの属性であることに注意してください。親ディレクトリに書き込める限り、読み取りも書き込みもできないファイルを削除できます。
  - **サブディレクトリ**を削除するには、その中が空でなければなりません。そのためには、中にあるものをすべて削除できるだけの権限が必要です。
  - ディレクトリに **sticky bit** が設定されている場合（`S_ISVTX`、`/tmp` など）、これは制限されます。POSIX では、その場合、プロセスがディレクトリ内のファイルを削除または名前変更できるのは、そのファイルまたはディレクトリを所有しているか、適切な特権を持つ場合に限られます。<sup>[[1]](#references)</sup>
- **実行 / 検索** - ディレクトリを **たどることが許可** されます。パス名の解決では、各構成要素を「その直前の構成要素が指定するディレクトリ内」で探します。したがって、**パスの途中にある構成要素のいずれか 1 つでも検索権限を失うと、それより下のすべてにパス経由でアクセスできなくなります**。末端のファイル自体が誰にでも読み取り可能であっても同様です。<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="dangerous-combinations"></span>危険な組み合わせ

**root が所有するファイルやフォルダーを上書きする方法**。次のいずれかに該当する場合です。

- パス内の親 **ディレクトリの所有者** の 1 つがユーザーである
- パス内の親 **ディレクトリの所有者** の 1 つが、**書き込み権限** を持つ **users group** である
- users **group** が **ファイル** に対する **書き込み** 権限を持つ

上記のいずれの組み合わせでも、攻撃者は想定されるパスに **シンボリックリンクまたはハードリンク** を **挿入** し、特権を伴う任意の書き込みを実現できる可能性があります。

### <span class="translation-source-anchor" id="folder-root-rx-special-case"></span>フォルダーで root にのみ R+X がある特殊なケース

これは、前述のパス名解決の規則から直接導かれます。**ディレクトリが root にしか R+X を許可しない**場合、ほかのユーザーは中のファイルに *パス経由では* アクセスできません。しかし、**ファイル自体の権限ビットは依然として緩い可能性があります**。アクセスを妨げているのはディレクトリだけです。

そのため、ファイルを **そのディレクトリの外に出せる** プリミティブがあれば、任意の読み取りにつながります。たとえば、攻撃者が選んだパスを、攻撃者が *たどれる* 場所へ **移動・名前変更・コピー** する特権プロセスが該当します。ファイル自体の権限設定を破る必要はありません。

```bash
# Reproduce the primitive locally
sudo mkdir -p /tmp/locked && sudo chmod 700 /tmp/locked
sudo sh -c 'echo secret > /tmp/locked/data.txt; chmod 644 /tmp/locked/data.txt'

ls -l /tmp/locked/data.txt   # Permission denied: cannot even stat through the directory
cat /tmp/locked/data.txt     # Permission denied

# The file itself is mode 644 - only the parent directory's search bit blocks you.
sudo ls -l /tmp/locked/
```

権限の低いユーザーからソースパスを受け取る、特権を持つファイル移動機能（インストーラー、ログローテーター、クラッシュ・診断情報の収集ツール、バックアップ機能、「エクスポート」機能）を探します。

## <span class="translation-source-anchor" id="symbolic-link--hard-link"></span>シンボリックリンク / ハードリンク

### <span class="translation-source-anchor" id="書き込み可能なファイルフォルダー"></span><span class="translation-source-anchor" id="permissive-filefolder"></span>権限設定が緩いファイル・フォルダー

特権プロセスが、**権限の低いユーザー**によって**制御**できる**ファイル**、または権限の低いユーザーによって**事前に作成**された可能性のあるファイルにデータを書き込む場合、ユーザーはシンボリックリンクまたはハードリンクを使って、そのファイルの参照先を**別のファイルに向ける**だけで、特権プロセスにその別のファイルへ書き込ませることができます。

攻撃者が**任意の書き込みを悪用して権限を昇格できる**ケースについては、ほかのセクションを確認してください。

### <span class="translation-source-anchor" id="o_nofollow-を指定した-open"></span><span class="translation-source-anchor" id="open-o_nofollow"></span>`O_NOFOLLOW` で開く

[`open(2)`](https://keith.github.io/xcode-man-pages/open.2.html)]によると、*「マスクで `O_NOFOLLOW` を使用し、`open()` に渡された対象ファイルがシンボリックリンクである場合、`open()` は失敗します」*。チェックされるのは**最後**の構成要素だけで、**途中**の構成要素はすべて通常どおり解決され、たどられます。そのため、開発者が `O_NOFOLLOW` で書き込みを「保護」していても、攻撃者は対象パスのいずれかの**親ディレクトリ**にシンボリックリンクを置くことで攻撃できます。<sup>[[3]](#references)</sup>

同じマニュアルページには、この抜け穴を実際に塞ぐフラグが記載されています。<sup>[[3]](#references)</sup>

- **`O_NOFOLLOW_ANY`** — *「... `open()` に渡されたパスのいずれかの構成要素がシンボリックリンクである場合、`open()` は失敗します」*
- **`O_RESOLVE_BENEATH`** — *「... 指定されたパスの解決結果が fd に関連付けられたディレクトリの外に出る場合、`openat()` は失敗します」*

それ以外では、検証済みのディレクトリ FD を基準にした `openat()`、または `realpath()` と再検証の組み合わせが、パスの途中にあるシンボリックリンクのすり替えを防ぐ残りの方法です。

## .fileloc

拡張子が **`.fileloc`** のファイルは、ほかのアプリケーションやバイナリを指すことができます。そのため、そのファイルを開くと、参照先のアプリケーションまたはバイナリが実行されます。\
例:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>URL</key>
    <string>file:///System/Applications/Calculator.app</string>
    <key>URLPrefix</key>
    <integer>0</integer>
</dict>
</plist>
```

## <span class="translation-source-anchor" id="file-descriptors"></span>ファイルディスクリプタ

### <span class="translation-source-anchor" id="leak-fd-no-o_cloexec"></span>FD の漏洩（なし `O_CLOEXEC`)

への呼び出しがあった場合 `open` フラグを持っていない `O_CLOEXEC` ファイルディスクリプタは子プロセスに引き継がれます。そのため、特権プロセスが特権ファイルを開き、攻撃者が制御するプロセスを実行すると、攻撃者は**その特権ファイルの FD を引き継ぎます**。

典型的な例は、**`DYLD_PRINT_TO_FILE` OS X 10.10でのLPE** ([SektionEins](https://www.sektioneins.de/en/blog/15-07-07-dyld_print_to_file_lpe.html)):<sup>[[4]](#references)</sup>

- `dyld` 栄誉を受けた `DYLD_PRINT_TO_FILE=/path` **制限された（suid root）バイナリ**でも、その特定の変数が次のものの外側で解析されていたため `processDyldEnvironmentVariable()`.
- 実際にそうなりました `open(loggingPath, O_WRONLY | O_CREAT | O_APPEND, 0644)`、そのため **任意のパスに root 所有のファイルを作成しました**。
- FD は **一度も閉じられず、close-on-exec フラグも設定されていなかった** ため、suid バイナリのすべての子プロセスが **root 所有のファイルに書き込み可能な FD** を継承しました。
- たとえば、次を実行すると `DYLD_PRINT_TO_FILE=/etc/target suid_binary` その後、子プロセスで継承された FD 番号を読み取ることで、root 所有のファイルに任意の書き込みが可能になった。 `fcntl(fd, F_SETFL, 0)` クリアされても `O_APPEND` 追記ではなく上書きできるようにするためです。

同じ構図は、特権プロセスがファイルを **開く前に**、いつでも現れます。 `exec`自分が制御できるもの (ヘルパーツール、 `crontab`-style のエディタが呼び出される仕組みを通じて `$EDITOR`、環境変数で指定されたパスから開かれたログ／デバッグファイルなど）。次のコマンドで、引き継いだFDを列挙します:

```bash
# From inside the child process
ls -l /dev/fd/
# or
lsof -p $$
```

上記の `2` のうち、自分では開けないファイルを指すものはすべて、任意書き込み（または任意読み取り）のプリミティブです。

## <span class="translation-source-anchor" id="quarantine-xattrs-の小技を避ける"></span><span class="translation-source-anchor" id="avoid-quarantine-xattrs-tricks"></span>quarantine xattrs を回避するトリック

### <span class="translation-source-anchor" id="削除する"></span><span class="translation-source-anchor" id="remove-it"></span>それを削除する

```bash
xattr -d com.apple.quarantine /path/to/file_or_app
```

### <span class="translation-source-anchor" id="uchg--uchange--uimmutable-flag"></span>uchg / uchange / uimmutable フラグ

ファイルまたはフォルダーにこの immutable 属性が設定されている場合、xattr を付与することはできません。

```bash
echo asd > /tmp/asd
chflags uchg /tmp/asd # "chflags uchange /tmp/asd" or "chflags uimmutable /tmp/asd"
xattr -w com.apple.quarantine "" /tmp/asd
xattr: [Errno 1] Operation not permitted: '/tmp/asd'

ls -lO /tmp/asd
# check the "uchg" in the output
```

### <span class="translation-source-anchor" id="file-systems-without-xattr-support"></span>xattr をサポートしないファイルシステム

macOS がマウントできるすべてのファイルシステムが、**拡張属性**をネイティブに保存できるわけではありません。HFS+ と APFS は保存できますが、**FAT32、exFAT、および（ほとんどの）NFS マウントは保存できません**。macOS は、`._<filename>` という名前の **AppleDouble** サイドファイルを書き込むことで、拡張属性をエミュレートします（[The Eclectic Light Company](https://eclecticlight.co/2018/01/12/which-file-systems-and-cloud-services-preserve-extended-attributes/)）。<sup>[[5]](#references)</sup>

これは隔離属性にとって重要です。xattr が保持されるのは、同じボリューム上で実際に**書き込み、読み戻すことができる**場合に限られるためです。

```bash
# Check whether a mount point round-trips xattrs at all
xattr -w com.apple.quarantine "0081;00000000;test;" /Volumes/SOMEUSB/file
xattr -p com.apple.quarantine /Volumes/SOMEUSB/file
ls -a /Volumes/SOMEUSB/          # look for the ._file AppleDouble companion
```

後でそのボリュームが `._` コンパニオンファイルを無視するパスから読み込まれた場合（またはコンパニオンファイルが除去・削除された場合）、ファイルには **quarantine フラグが付かないまま** 渡されます。そして、quarantine フラグのない `.app` があれば、[macOS Sandbox のデバッグとバイパス](../macos-sandbox/macos-sandbox-debug-and-bypass/README.md#bypassing-quarantine-attribute) で説明されているように、App Sandbox から脱出できます。

### <span class="translation-source-anchor" id="writeextattr-acl-と-appledouble-quarantine-の動作"></span><span class="translation-source-anchor" id="writeextattr-acl-and-appledouble-quarantine-behavior"></span>writeextattr ACL と AppleDouble の quarantine に関する動作

`writeextattr` ACL の例、`com.apple.acl.text` AppleDouble の仕組み、およびサイドカーファイルの作成と検証の手順については、[AppleDouble/ACL を使用した quarantine バイパスの再現](macos-appledouble-acl-quarantine-bypass.md) を参照してください。

## <span class="translation-source-anchor" id="bypass-signature-checks"></span>署名チェックのバイパス

### <span class="translation-source-anchor" id="platform-binaries-チェックのバイパス"></span><span class="translation-source-anchor" id="bypass-platform-binaries-checks"></span>プラットフォームバイナリのチェックのバイパス

一部のセキュリティチェックでは、たとえば XPC サービスへの接続を許可するために、バイナリが **プラットフォームバイナリ** かどうかを確認します。しかし、https://jhftss.github.io/A-New-Era-of-macOS-Sandbox-Escapes/ で紹介されているバイパスのように、プラットフォームバイナリ（/bin/ls など）を使い、環境変数 `DYLD_INSERT_LIBRARIES` を介して dyld でエクスプロイトを注入することで、このチェックをバイパスできます。<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="cs_require_lv-と-cs_forced_lv-フラグのバイパス"></span><span class="translation-source-anchor" id="bypass-flags-cs_require_lv-and-cs_forced_lv"></span>フラグ `CS_REQUIRE_LV` と `CS_FORCED_LV` のバイパス

実行中のバイナリは、次のようなコードで自身のフラグを変更し、チェックをバイパスできます。<sup>[[7]](#references)</sup>

```c
// Code from https://jhftss.github.io/A-New-Era-of-macOS-Sandbox-Escapes/
int pid = getpid();
NSString *exePath = NSProcessInfo.processInfo.arguments[0];

uint32_t status = SecTaskGetCodeSignStatus(SecTaskCreateFromSelf(0));
status |= 0x2000; // CS_REQUIRE_LV
csops(pid, 9, &status, 4); // CS_OPS_SET_STATUS

status = SecTaskGetCodeSignStatus(SecTaskCreateFromSelf(0));
NSLog(@"=====Inject successfully into %d(%@), csflags=0x%x", pid, exePath, status);
```



## <span class="translation-source-anchor" id="bypass-code-signatures"></span>コード署名のバイパス

バンドルには **`_CodeSignature/CodeResources`** というファイルが含まれており、**バンドル**内のすべての **ファイル**の **ハッシュ**が記録されています。CodeResources のハッシュも **実行ファイルに埋め込まれている**ため、これも変更できません。

ただし、署名がチェックされないファイルもあります。これらには、次のように plist 内に omit キーがあります。

```xml
<dict>
...
	<key>rules</key>
	<dict>
...
		<key>^Resources/.*\.lproj/locversion.plist$</key>
		<dict>
			<key>omit</key>
			<true/>
			<key>weight</key>
			<real>1100</real>
		</dict>
...
	</dict>
	<key>rules2</key>
...
		<key>^(.*/index.html)?\.DS_Store$</key>
		<dict>
			<key>omit</key>
			<true/>
			<key>weight</key>
			<real>2000</real>
		</dict>
...
		<key>^PkgInfo$</key>
		<dict>
			<key>omit</key>
			<true/>
			<key>weight</key>
			<real>20</real>
		</dict>
...
		<key>^Resources/.*\.lproj/locversion.plist$</key>
		<dict>
			<key>omit</key>
			<true/>
			<key>weight</key>
			<real>1100</real>
		</dict>
...
</dict>
```

CLI からリソースの署名を計算するには、次のコマンドを使用できます。

```bash
openssl dgst -binary -sha1 /System/Cryptexes/App/System/Applications/Safari.app/Contents/Resources/AppIcon.icns | openssl base64
```

## <span class="translation-source-anchor" id="mount-dmgs"></span>dmgをマウントする

ユーザーは、既存のフォルダの一部に重ねる形で、独自に作成したdmgをマウントできます。以下のようにして、独自のコンテンツを含むdmgパッケージを作成できます。

```bash
# Create the volume
hdiutil create /private/tmp/tmp.dmg -size 2m -ov -volname CustomVolName -fs APFS 1>/dev/null
mkdir /private/tmp/mnt

# Mount it
hdiutil attach -mountpoint /private/tmp/mnt /private/tmp/tmp.dmg 1>/dev/null

# Add custom content to the volume
mkdir /private/tmp/mnt/custom_folder
echo "hello" > /private/tmp/mnt/custom_folder/custom_file

# Detach it
hdiutil detach /private/tmp/mnt 1>/dev/null

# Next time you mount it, it will have the custom content you wrote

# You can also create a dmg from an app using:
hdiutil create -srcfolder justsome.app justsome.dmg
```

通常、macOS は `com.apple.DiskArbitrarion.diskarbitrariond` Mach サービス（`/usr/libexec/diskarbitrationd` が提供）と通信してディスクをマウントします。LaunchDaemons の plist ファイルにパラメータ `-d` を追加して再起動すると、ログが保存され、ログが `/var/log/diskarbitrationd.log` に保存されます。\
ただし、`hdik` や `hdiutil` のようなツールを使って、`com.apple.driver.DiskImages` kext と直接通信することもできます。

## <span class="translation-source-anchor" id="任意書き込み"></span><span class="translation-source-anchor" id="arbitrary-writes"></span>任意の書き込み

### <span class="translation-source-anchor" id="定期実行される-sh-スクリプト"></span><span class="translation-source-anchor" id="periodic-sh-scripts"></span>定期的に実行される sh スクリプト

スクリプトが **シェルスクリプト** として解釈される場合、毎日起動される **`/etc/periodic/daily/999.local`** シェルスクリプトを上書きできます。

次のコマンドで、このスクリプトの実行を **偽装** できます: **`sudo periodic daily`**

### <span class="translation-source-anchor" id="daemons"></span>デーモン

任意のスクリプトを実行する plist を含む、**`/Library/LaunchDaemons/xyz.hacktricks.privesc.plist`** のような任意の **LaunchDaemon** を書き込みます。plist の例:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple Computer//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
    <dict>
        <key>Label</key>
        <string>com.sample.Load</string>
        <key>ProgramArguments</key>
        <array>
            <string>/Applications/Scripts/privesc.sh</string>
        </array>
        <key>RunAtLoad</key>
        <true/>
    </dict>
</plist>
```

rootとして実行したい**コマンド**を含むスクリプト `/Applications/Scripts/privesc.sh` を作成するだけです。

### <span class="translation-source-anchor" id="sudoers-file"></span>Sudoersファイル

**任意の書き込み権限**があれば、フォルダ **`/etc/sudoers.d/`** 内にファイルを作成し、自分に**sudo**権限を付与できます。

### <span class="translation-source-anchor" id="path-files"></span>PATHファイル

ファイル **`/etc/paths`** は、PATH環境変数を設定する主な場所の一つです。これを上書きするにはroot権限が必要ですが、**特権プロセス**のスクリプトが**フルパスを指定せずにコマンドを実行**している場合、このファイルを変更してそのコマンドを**ハイジャック**できる可能性があります。

また、**`/etc/paths.d`** にファイルを書き込み、`PATH` 環境変数に新しいフォルダを追加することもできます。

### cups-files.conf

この手法は[こちらの解説記事](https://www.kandji.io/blog/macos-audit-story-part1).<sup>[[8]](#references)</sup>で使用されました。

次の内容でファイル `/etc/cups/cups-files.conf` を作成します。

```
ErrorLog /etc/sudoers.d/lpe
LogFilePerm 777
<some junk>
```

これにより、パーミッションが777のファイル `/etc/sudoers.d/lpe` が作成されます。末尾に付けた余分なデータは、エラーログの作成を引き起こすためのものです。

次に、`/etc/sudoers.d/lpe` に、`%staff ALL=(ALL) NOPASSWD:ALL` のように権限を昇格するために必要な設定を書き込みます。

その後、`/etc/cups/cups-files.conf` を再度変更して `LogFilePerm 700` を指定します。これにより、`cupsctl` の呼び出し時に新しいsudoersファイルが有効になります。

### <span class="translation-source-anchor" id="sandbox-escape"></span>サンドボックスからの脱出

FSへの任意の書き込みができれば、macOSのサンドボックスから脱出できます。例については、[macOSの自動起動](../../../../macos-auto-start-locations.md) のページを参照してください。一般的な方法の一つは、起動時にコマンドを実行するTerminalの環境設定ファイルを `~/Library/Preferences/com.apple.Terminal.plist` に書き込み、`open` を使ってそれを呼び出すことです。

## <span class="translation-source-anchor" id="generate-writable-files-as-other-users"></span>他のユーザーとして書き込み可能なファイルを生成する

非常に一般的な権限昇格の手法は、制御下にあるディレクトリに**権限の高いプロセスにファイルを作成させ**、そのファイルへの**書き込み権限**を保持することです。必要な要素は次の2つです。

1. 自分が所有するディレクトリ（または**継承可能なACL**を設定できるディレクトリ）。その中に作成されたものに自分の権限が継承されます。
2. ファイルを作成する**場所**を指定できる、権限の高い/`suid` プロセス。通常は、デバッグやログ出力用の環境変数、設定ファイル、またはヘルパーのXPC APIを通じて指定します。

**継承可能なACL**があることで、作成されたファイルの所有者が別のユーザーであっても、自分がそのファイルに書き込めます。`file_inherit` / `directory_inherit` の継承フラグについては、[`chmod(1)`](https://keith.github.io/xcode-man-pages/chmod.1.html):<sup>[[2]](#references)</sup> に記載されています。

```bash
DIRNAME=/tmp/inherit_test
mkdir -p "$DIRNAME"

# file_inherit + directory_inherit => everything created inside is writable by me
chmod +a "$(whoami) allow read,write,append,execute,readattr,writeattr,readextattr,writeextattr,chown,delete,writesecurity,readsecurity,list,search,add_file,add_subdirectory,delete_child,file_inherit,directory_inherit" "$DIRNAME"

ls -lde "$DIRNAME"   # confirm the ACE is present
```

これで、特権プロセスが `$DIRNAME` 内に作成したファイルはすべて、**あなたが書き込み可能**になります。そのディレクトリが、後で **root として実行される**場所でもある場合（`/etc/periodic/*`、`/etc/cron.d`、`/etc/sudoers.d`、LaunchDaemon ディレクトリなど）、直接 root 権限を取得できます。ファイルを入手した後に何を書き込むかについては、上の [Sudoers ファイル](#sudoers-file) と [cups-files.conf](#cups-filesconf) のセクションを参照してください。

「環境変数によって root プロセスにファイルを作成させ、その FD があなたに漏れる」という一連の手順を示す完全な例については、上の [FD の漏洩（`O_CLOEXEC` なし）](#leak-fd-no-o_cloexec) を参照してください。

## <span class="translation-source-anchor" id="posix共有メモリ"></span><span class="translation-source-anchor" id="posix-shared-memory"></span>POSIX 共有メモリ

**POSIX 共有メモリ**を使うと、POSIX 準拠のオペレーティングシステム上のプロセスが共通のメモリ領域にアクセスでき、ほかのプロセス間通信方式より高速に通信できます。`shm_open()` で共有メモリオブジェクトを作成または開き、`ftruncate()` でそのサイズを設定し、`mmap()` を使ってプロセスのアドレス空間にマッピングします。その後、プロセスはこのメモリ領域を直接読み書きできます。同時アクセスを管理し、データの破損を防ぐため、mutex や semaphore などの同期機構がよく使われます。最後に、プロセスは `munmap()` と `close()` で共有メモリのマッピングを解除して閉じ、必要に応じて `shm_unlink()` でメモリオブジェクトを削除します。この仕組みは、複数のプロセスが共有データにすばやくアクセスする必要がある環境で、効率的かつ高速な IPC を実現するのに特に有効です。

<details>

<summary>プロデューサーのコード例</summary>

```c
// gcc producer.c -o producer -lrt
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>

int main() {
    const char *name = "/my_shared_memory";
    const int SIZE = 4096; // Size of the shared memory object

    // Create the shared memory object
    int shm_fd = shm_open(name, O_CREAT | O_RDWR, 0666);
    if (shm_fd == -1) {
        perror("shm_open");
        return EXIT_FAILURE;
    }

    // Configure the size of the shared memory object
    if (ftruncate(shm_fd, SIZE) == -1) {
        perror("ftruncate");
        return EXIT_FAILURE;
    }

    // Memory map the shared memory
    void *ptr = mmap(0, SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, shm_fd, 0);
    if (ptr == MAP_FAILED) {
        perror("mmap");
        return EXIT_FAILURE;
    }

    // Write to the shared memory
    sprintf(ptr, "Hello from Producer!");

    // Unmap and close, but do not unlink
    munmap(ptr, SIZE);
    close(shm_fd);

    return 0;
}
```

</details>

<details>

<summary>コンシューマー側のコード例</summary>

```c
// gcc consumer.c -o consumer -lrt
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>

int main() {
    const char *name = "/my_shared_memory";
    const int SIZE = 4096; // Size of the shared memory object

    // Open the shared memory object
    int shm_fd = shm_open(name, O_RDONLY, 0666);
    if (shm_fd == -1) {
        perror("shm_open");
        return EXIT_FAILURE;
    }

    // Memory map the shared memory
    void *ptr = mmap(0, SIZE, PROT_READ, MAP_SHARED, shm_fd, 0);
    if (ptr == MAP_FAILED) {
        perror("mmap");
        return EXIT_FAILURE;
    }

    // Read from the shared memory
    printf("Consumer received: %s\n", (char *)ptr);

    // Cleanup
    munmap(ptr, SIZE);
    close(shm_fd);
    shm_unlink(name); // Optionally unlink

    return 0;
}

```

</details>

## <span class="translation-source-anchor" id="macos-guarded-descriptors"></span>macOSのガード付きディスクリプタ

**macOSのガード付きディスクリプタ**は、ユーザーアプリケーションにおける**ファイルディスクリプタの操作**の安全性と信頼性を高めるために導入されたセキュリティ機能です。ガード付きディスクリプタを使うと、ファイルディスクリプタに特定の制限、すなわち「ガード」を関連付けることができます。この制限はカーネルによって適用されます。

この機能は、**不正なファイルアクセス**や**競合状態**など、特定の種類のセキュリティ脆弱性を防ぐうえで特に有用です。こうした脆弱性は、たとえば、あるスレッドがファイルディスクリプタにアクセスしている間に**別の脆弱なスレッドがそのディスクリプタにアクセスできる**場合や、脆弱な子プロセスがファイルディスクリプタを**継承する**場合に発生します。この機能に関連する関数には、次のものがあります。

- `guarded_open_np`: ガード付きのファイルディスクリプタを開く
- `guarded_close_np`: それを閉じる
- `change_fdguard_np`: ディスクリプタのガードフラグを変更する（ガードによる保護の解除も可能）

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [POSIX.1-2024 — 基本定義、第4章（ファイルアクセス権限、ディレクトリの保護、パス名の解決）](https://pubs.opengroup.org/onlinepubs/9799919799/basedefs/V1_chap04.html)
- [2] [`chmod(1)` マニュアルページ](https://keith.github.io/xcode-man-pages/chmod.1.html) (directory search/execute bit, ACL inheritance flags)
- [3] [`open(2)` マニュアルページ](https://keith.github.io/xcode-man-pages/open.2.html) (`O_NOFOLLOW`, `O_NOFOLLOW_ANY`, `O_RESOLVE_BENEATH`)
- [4] [SektionEins - OS X 10.10のDYLD_PRINT_TO_FILEを利用したローカル権限昇格](https://www.sektioneins.de/en/blog/15-07-07-dyld_print_to_file_lpe.html) (leaked FD without close-on-exec)
- [5] [The Eclectic Light Company - 拡張属性を保持するファイルシステムとクラウドサービスはどれか？](https://eclecticlight.co/2018/01/12/which-file-systems-and-cloud-services-preserve-extended-attributes/)
- [7] [Mickey (Jhftss) - macOS Sandboxからの脱出の新時代](https://jhftss.github.io/A-New-Era-of-macOS-Sandbox-Escapes/)
- [8] [Kandji - Appleの脆弱性を明らかにする：diskarbitrationdとstoragekitdの監査、第1部](https://www.kandji.io/blog/macos-audit-story-part1)

{{#include ../../../../banners/hacktricks-training.md}}
