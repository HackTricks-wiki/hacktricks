# <span class="translation-source-anchor" id="macos-apps---inspecting-debugging-and-fuzzing"></span>macOSアプリ — 調査、デバッグ、ファジング

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="static-analysis"></span>静的解析

### <span class="translation-source-anchor" id="otool--objdump--nm"></span>otool、objdump、nm

```bash
otool -L /bin/ls #List dynamically linked libraries
otool -tv /bin/ps #Decompile application
```

```bash
objdump -m --dylibs-used /bin/ls #List dynamically linked libraries
objdump -m -h /bin/ls # Get headers information
objdump -m --syms /bin/ls # Check if the symbol table exists to get function names
objdump -m --full-contents /bin/ls # Dump every section
objdump -d /bin/ls # Dissasemble the binary
objdump --disassemble-symbols=_hello --x86-asm-syntax=intel toolsdemo #Disassemble a function using intel flavour
```

```bash
nm -m ./tccd # List of symbols
```

### <span class="translation-source-anchor" id="disarm-old-jtool2"></span>Disarm（旧jtool2）

[**こちらからDisarmをダウンロード**](https://newosxbook.com/tools/disarm.html)できます。

> [!TIP]
> **`disarm`** は、圧縮されたIM4Pファイル（`kernelcache`など）にも対応しており、必要な部分だけを抽出したり、抽出せずに必要な部分を解析したりできる点に注意してください。

```bash
export JCOLOR=1
ARCH=arm64e disarm -c -i -I --signature /path/bin # Get bin info and signature
ARCH=arm64e disarm -c -l /path/bin # Get binary sections
ARCH=arm64e disarm -c -L /path/bin # Get binary commands (dependencies included)
ARCH=arm64e disarm -c -S /path/bin # Get symbols (func names, strings...)
ARCH=arm64e disarm -c -d /path/bin # Get disasembled

disarm -e filesets kernelcache.release.d23 # Extract filesets from kernelcache
JDEBUG=1 disarm -e filesets kernelcache.release.d23 # Extract filesets from kernelcache with debug info
disarm -r "code signature" /bin/ps # Check code signature of a binary
disarm -e "code signature" /bin/ps # Extract code signature of a binary
```


### <span class="translation-source-anchor" id="codesign--ldid"></span>Codesign／ldid

> [!TIP]
> **`Codesign`** は**macOS**に、**`ldid`** は**iOS**にあります

```bash
# Get signer
codesign -vv -d /bin/ls 2>&1 | grep -E "Authority|TeamIdentifier"

# Check if the app’s contents have been modified
codesign --verify --verbose /Applications/Safari.app

# Get entitlements from the binary
codesign -d --entitlements :- /System/Applications/Automator.app # Check the TCC perms

# Check if the signature is valid
spctl --assess --verbose /Applications/Safari.app

# Sign a binary
codesign -s <cert-name-keychain> toolsdemo

# Get signature info
ldid -h <binary>

# Get entitlements
ldid -e <binary>

# Change entilements
## /tmp/entl.xml is a XML file with the new entitlements to add
ldid -S/tmp/entl.xml <binary>
```

### <span class="translation-source-anchor" id="suspiciouspackage"></span>疑わしいパッケージ

[**SuspiciousPackage**](https://mothersruin.com/software/SuspiciousPackage/get.html)は、**.pkg**ファイル（インストーラー）を調べ、インストール前にその内容を確認するのに役立つツールです。\
これらのインストーラーには`preinstall`および`postinstall`のBashスクリプトが含まれており、マルウェアの作成者は通常これらを悪用して、**その** **マルウェア**を**永続化**させます。

### hdiutil

このツールはAppleディスクイメージ（`.dmg`）ファイルを**マウント**するため、何も実行する前に内容を調べられます。

```bash
hdiutil attach ~/Downloads/Firefox\ 58.0.2.dmg
```

`/Volumes`にマウントされます

### <span class="translation-source-anchor" id="packed-binaries"></span>パックされたバイナリ

- エントロピーが高いか確認する
- 文字列を確認する（理解できる文字列がほとんどない場合は、パックされている）
- macOS向けのUPXパッカーは、`__XHDR`というセクションを生成します。

## <span class="translation-source-anchor" id="static-objective-c-analysis"></span>Objective-Cの静的解析

### <span class="translation-source-anchor" id="metadata"></span>メタデータ

> [!CAUTION]
> Objective-Cで書かれたプログラムは、クラス宣言を**保持する**点に注意してください。[Mach-Oバイナリ](../macos-files-folders-and-binaries/universal-binaries-and-mach-o-format.md)に**コンパイルされる** **際**も同様です。このようなクラス宣言には、次の名前と型が**含まれます** ]：

- 定義されたインターフェース
- インターフェースのメソッド
- インターフェースのインスタンス変数
- 定義されているプロトコル

バイナリのリバースをより困難にするため、これらの名前は難読化されている可能性があることに注意してください。

### <span class="translation-source-anchor" id="function-calling"></span>関数呼び出し

Objective-Cを使用するバイナリで関数が呼び出されると、コンパイルされたコードはその関数を直接呼び出すのではなく、**`objc_msgSend`** を呼び出します。これにより、最終的に次の関数が呼び出されます。

![メタデータ - 関数呼び出し：Objective-Cを使用するバイナリで関数が呼び出されると、コンパイルされたコードはその関数を直接呼び出すのではなく、objc msgSend を呼び出します。これにより、最終的に次の関数が呼び出されます...](<../../../images/image (305).png>)

この関数が受け取るパラメーターは次のとおりです。

- 最初のパラメーター（**self**）は、「**メッセージを受け取るクラスのインスタンスを指すポインター**」です。簡単に言えば、メソッドが呼び出される対象のオブジェクトです。メソッドがクラスメソッドの場合、これはクラスオブジェクト全体のインスタンスです。一方、インスタンスメソッドの場合、selfはオブジェクトとしてインスタンス化されたクラスのインスタンスを指します。
- 2番目のパラメーター（**op**）は、「メッセージを処理するメソッドのセレクター」です。より簡単に言えば、これは単に**メソッドの名前**です。
- 残りのパラメーターは、メソッド（op）が必要とする**値**です。

このページでは、ARM64で`lldb`を使って**この情報を簡単に取得する方法**を確認できます。


{{#ref}}
arm64-basic-assembly.md
{{#endref}}

x64:

| **引数**      | **レジスター**                                                    | **(objc_msgSendの)引数**                                 |
| ----------------- | --------------------------------------------------------------- | ------------------------------------------------------ |
| **第1引数**  | **rdi**                                                         | **self：メソッドが呼び出される対象のオブジェクト** |
| **第2引数**  | **rsi**                                                         | **op：メソッドの名前**                             |
| **第3引数**  | **rdx**                                                         | **メソッドの第1引数**                         |
| **第4引数**  | **rcx**                                                         | **メソッドの第2引数**                         |
| **第5引数**  | **r8**                                                          | **メソッドの第3引数**                         |
| **第6引数**  | **r9**                                                          | **メソッドの第4引数**                         |
| **第7引数以降** | <p><strong>rsp+</strong><br><strong>(スタック上)</strong></p> | **メソッドの第5引数以降**                        |

### <span class="translation-source-anchor" id="dump-objectivec-metadata"></span>Objective-Cメタデータをダンプする

### Dynadump

[**Dynadump**](https://github.com/DerekSelander/dynadump)は、Objective-Cバイナリのクラスダンプを行うツールです。GitHubではdylibが対象とされていますが、実行ファイルでも動作します。

```bash
./dynadump dump /path/to/bin
```

執筆時点では、**現在最もよく機能するツールです**。

#### <span class="translation-source-anchor" id="regular-tools"></span>一般的なツール

```bash
nm --dyldinfo-only /path/to/bin
otool -ov /path/to/bin
objdump --macho --objc-meta-data /path/to/bin
```

#### class-dump

[**class-dump**](https://github.com/nygard/class-dump/)は、Objective-C形式のコードでクラス、カテゴリ、プロトコルの宣言を生成する元祖ツールです。

古く、メンテナンスもされていないため、正しく動作しない可能性があります。

#### ICDump

[**iCDump**](https://github.com/romainthomas/iCDump)は、最新のクロスプラットフォーム対応Objective-Cクラスダンプツールです。既存のツールと比べて、Appleのエコシステムに依存せずに実行でき、Pythonバインディングも公開しています。

```python
import icdump
metadata = icdump.objc.parse("/path/to/bin")

print(metadata.to_decl())
```

## <span class="translation-source-anchor" id="static-swift-analysis"></span>Swiftの静的解析

SwiftバイナリはObjective-Cとの互換性があるため、[class-dump](https://github.com/nygard/class-dump/)を使って宣言を抽出できる場合がありますが、常にできるわけではありません。

**`jtool -l`** または **`otool -l`** コマンドを使うと、**`__swift5`** で始まる複数のセクションを見つけられます。

```bash
jtool2 -l /Applications/Stocks.app/Contents/MacOS/Stocks
LC 00: LC_SEGMENT_64              Mem: 0x000000000-0x100000000    __PAGEZERO
LC 01: LC_SEGMENT_64              Mem: 0x100000000-0x100028000    __TEXT
    [...]
    Mem: 0x100026630-0x100026d54        __TEXT.__swift5_typeref
    Mem: 0x100026d60-0x100027061        __TEXT.__swift5_reflstr
    Mem: 0x100027064-0x1000274cc        __TEXT.__swift5_fieldmd
    Mem: 0x1000274cc-0x100027608        __TEXT.__swift5_capture
    [...]
```

[**これらのセクションに保存されている情報については、このブログ記事**](https://knight.sc/reverse%20engineering/2019/07/17/swift-metadata.html)をご覧ください。<sup>[[5]](#references)</sup>

さらに、**Swiftバイナリにはシンボルが含まれている場合があります**（たとえば、ライブラリでは関数を呼び出せるようにシンボルを保存する必要があります）。**シンボルには通常、関数名や属性に関する情報が含まれています**が、分かりにくい形式になっています。そのため非常に役立つ「**デマングラー」があり、元の名前を取得できます。**

```bash
# Ghidra plugin
https://github.com/ghidraninja/ghidra_scripts/blob/master/swift_demangler.py

# Swift cli
swift demangle
```

## <span class="translation-source-anchor" id="dynamic-analysis"></span>動的解析

> [!WARNING]
> **SIPをデフォルトのデバッグ手順として無効にしないでください。** `com.apple.security.get-task-allow`が設定された開発ビルドは、SIPを有効にしたままデバッグできます。LLDBを試す前に、`codesign -d --entitlements :- /path/to/binary`で対象を確認してください。デバッガーのエンタイトルメントだけでは、SIPで保護された対象へのアクセスは許可されません。<sup>[[15]](#references)</sup>
>
> 配布用アプリでは通常、ハードニングされたランタイムにより`get-task-allow`が省略され、デバッガーの接続がブロックされます。可能であれば、開発者から提供されたデバッグビルドを使用してください。使い捨てのコピーに再署名すると、検証対象の動作が変わることがあります。保護された対象のデバッグにSIPの無効化が必要な場合は、普段使用しているマシンではなく、専用のテストマシンまたはVMを使用してください。<sup>[[16]](#references)</sup>
>
> 以前、隔離されたテスト環境で保護対象を扱うための代替策として、次の方法が挙げられていました。
>
> バイナリをデバッグするには、SIPを無効にする（`csrutil disable`または`csrutil enable --without debug`）か、バイナリを一時フォルダにコピーして、`codesign --remove-signature <binary-path>`を使って署名を削除する必要があることに注意してください。または、バイナリのデバッグを許可します（[このスクリプト](https://gist.github.com/carlospolop/a66b8d72bb8f43913c4b5ae45672578b)を使用できます）。
>
> これはSIPに関する一般的な要件ではありません。デバッグビルドを優先してください。また、コピーや署名の変更により、検証対象の動作が変わる場合があることに注意してください。

> [!WARNING]
> macOSで（`cloudconfigurationd`などの）**システムバイナリに計測を追加する**には、**SIPを無効にする必要があります**（署名を削除するだけでは不十分です）。

### <span class="translation-source-anchor" id="apis"></span>API

macOSには、プロセスに関する情報を取得できる興味深いAPIがいくつかあります。

- `proc_info`：プロセスごとの豊富な情報を取得できる主要なAPIです。他のプロセスの情報を取得するにはroot権限が必要ですが、特別なエンタイトルメントやmachポートは必要ありません。
- `libsysmon.dylib`：XPC関数を通じてプロセス情報を公開しますが、呼び出し元には`com.apple.sysmond.client`エンタイトルメントが必要です。

### <span class="translation-source-anchor" id="stackshot--microstackshots"></span>スタックショットとマイクロスタックショット

**スタックショットの取得**は、実行中のすべてのスレッドのコールスタックを含む、プロセスの状態を記録する手法です。これは、デバッグ、パフォーマンス分析、特定の時点におけるシステムの挙動の把握に特に役立ちます。iOSとmacOSでは、**`sample`** や **`spindump`** などのツールを使って、スタックショットを取得できます。

### Sysdiagnose

このツール（`/usr/bini/ysdiagnose`）は基本的に、`ps`や`zprint`など、数十種類のコマンドを実行してコンピュータから大量の情報を収集します...

**root**として実行する必要があり、デーモン`/usr/libexec/sysdiagnosed`には`com.apple.system-task-ports`や`get-task-allow`など、非常に興味深いエンタイトルメントがあります。

その plist は`/System/Library/LaunchDaemons/com.apple.sysdiagnose.plist`にあり、3つのMachServicesを宣言しています。

- `com.apple.sysdiagnose.CacheDelete`：/var/rmp内の古いアーカイブを削除します
- `com.apple.sysdiagnose.kernel.ipc`：特殊ポート23（カーネル）
- `com.apple.sysdiagnose.service.xpc`：`Libsysdiagnose` Objective-Cクラスを介したユーザーモードのインターフェース。辞書で3つの引数（`compress`、`display`、`run`）を渡せます

### <span class="translation-source-anchor" id="unified-logs"></span>統合ログ

macOSは、アプリケーションの動作を分析する際に役立つ詳細なログを生成します。

一部のログフィールドには、ユーザーやデバイスを特定できる情報を隠すためのタグ `<private>` が含まれています。古い手順では、これらのフィールドを表示するために証明書をインストールすると説明されていることがありますが、現在のデバッグガイダンスでは、適用範囲を明示した構成プロファイルで`Enable-Private-Data`を設定するか、アプリケーションごとに`OSLogPreferences`を設定します。また、動作はサブシステムやmacOSのリリースによって異なる場合があります。以前の証明書／プロファイルに関する説明は、参考資料に残されています。 <sup>[[8]](#references)</sup><sup>[[9]](#references)</sup>

### Hopper

#### <span class="translation-source-anchor" id="left-panel"></span>左側のパネル

Hopperの左側のパネルでは、バイナリのシンボル（**ラベル**）、プロシージャと関数の一覧（**Proc**）、文字列（**Str**）を確認できます。これらがすべての文字列というわけではなく、Mac-Oファイル内のいくつかの部分（_cstringや_ `objc_methname`など）で定義されているものです。

#### <span class="translation-source-anchor" id="middle-panel"></span>中央のパネル

中央のパネルには**逆アセンブルされたコード**が表示されます。また、対応するアイコンをクリックすると、**raw**逆アセンブル、**グラフ**、**逆コンパイル**、**バイナリ**の各表示に切り替えられます。

<figure><img src="../../../images/image (343).png" alt=""><figcaption></figcaption></figure>

コードオブジェクトを右クリックすると、そのオブジェクトへの参照やそのオブジェクトからの参照（**references to/from that object**）を確認したり、名前を変更したりできます（逆コンパイルされた疑似コードでは機能しません）。

<figure><img src="../../../images/image (1117).png" alt=""><figcaption></figcaption></figure>

さらに、**中央下部ではPythonコマンドを入力できます**。

#### <span class="translation-source-anchor" id="right-panel"></span>右側のパネル

右側のパネルでは、**ナビゲーション履歴**（現在の状態にどうたどり着いたかを確認できます）など、興味深い情報を確認できます。また、**呼び出しグラフ**では、現在の関数を**呼び出している関数**と、この関数が**呼び出す関数**をすべて確認でき、**ローカル変数**の情報も表示されます。

### dtrace

ユーザーがアプリケーションに**非常に低いレベル**でアクセスできるようにし、**プログラム**を**トレース**したり、実行フローを変更したりする手段を提供します。Dtraceは、**カーネル全体に配置された** **プローブ**を使用します。プローブはシステムコールの開始時や終了時などに配置されています。

DTraceは、各システムコールのプローブを作成するために **`dtrace_probe_create`** 関数を使用します。これらのプローブは、各システムコールの**開始点と終了点**で発火させることができます。DTraceとのやり取りには/dev/dtraceを使用しますが、これはrootユーザーのみが利用できます。<sup>[[1]](#references)</sup>

> [!TIP]
> SIP保護を完全に無効にせずにDtraceを有効にするには、リカバリモードで次を実行します: `csrutil enable --without dtrace`
>
> **自分でコンパイルした**バイナリに対して、**`dtrace`** や **`dtruss`** を実行することもできます。

dtraceで利用できるプローブは、次のコマンドで確認できます:

```bash
dtrace -l | head
   ID   PROVIDER            MODULE                          FUNCTION NAME
    1     dtrace                                                     BEGIN
    2     dtrace                                                     END
    3     dtrace                                                     ERROR
   43    profile                                                     profile-97
   44    profile                                                     profile-199
```

プローブ名は、プロバイダー、モジュール、関数、名前の4つの部分で構成されます（`fbt:mach_kernel:ptrace:entry`）。名前の一部を指定しない場合、Dtraceはその部分をワイルドカードとして扱います。

プローブを有効にするようDTraceを設定し、プローブが発火したときに実行するアクションを指定するには、D言語を使用する必要があります。

より詳しい説明と追加の例は、[https://illumos.org/books/dtrace/chp-intro.html](https://illumos.org/books/dtrace/chp-intro.html)にあります。

#### <span class="translation-source-anchor" id="examples"></span>例

`man -k dtrace`を実行すると、**利用可能なDTraceスクリプト**が一覧表示されます。例: `sudo dtruss -n binary`

- インライン

```bash
#Count the number of syscalls of each running process
sudo dtrace -n 'syscall:::entry {@[execname] = count()}'
```

- スクリプト

```bash
syscall:::entry
/pid == $1/
{
}

#Log every syscall of a PID
sudo dtrace -s script.d 1234
```

```bash
syscall::open:entry
{
    printf("%s(%s)", probefunc, copyinstr(arg0));
}
syscall::close:entry
{
        printf("%s(%d)\n", probefunc, arg0);
}

#Log files opened and closed by a process
sudo dtrace -s b.d -c "cat /etc/hosts"
```

```bash
syscall:::entry
{
        ;
}
syscall:::return
{
        printf("=%d\n", arg1);
}

#Log sys calls with values
sudo dtrace -s syscalls_info.d -c "cat /etc/hosts"
```

### dtruss

```bash
dtruss -c ls #Get syscalls of ls
dtruss -c -p 1000 #get syscalls of PID 1000
```

### kdebug

これはカーネルトレース機能です。文書化されているコードは **`/usr/share/misc/trace.codes`** にあります。

`latency`、`sc_usage`、`fs_usage`、`trace`などのツールは、内部でこれを使用します。

`kdebug`とやり取りするには、`kern.kdebug`名前空間を介して`sysctl`を使用します。使用するMIBは`sys/sysctl.h`にあり、関数は`bsd/kern/kdebug.c`に実装されています。

独自のクライアントを使ってkdebugとやり取りする場合、通常は次の手順を実行します:

- KERN_KDSETREMOVEで既存の設定を削除する
- KERN_KDSETBUFとKERN_KDSETUPでトレースを設定する
- KERN_KDGETBUFを使用してバッファエントリ数を取得する
- KERN_KDPINDEXでトレースから自身のクライアントを取得する
- KERN_KDENABLEでトレースを有効にする
- KERN_KDREADTRを呼び出してバッファを読み取る
- 各スレッドをプロセスに対応付けるには、KERN_KDTHRMAPを呼び出します。

この情報を取得するには、Appleのツール **`trace`** またはカスタムツール[kDebugView (kdv)](https://newosxbook.com/tools/kdv.html)を使用できます。

**Kdebugは一度に1人のユーザーしか利用できないことに注意してください。** そのため、k-debugを利用するツールは同時に1つしか実行できません。

### ktrace

`ktrace_*` APIは`libktrace.dylib`に由来し、`Kdebug`のAPIをラップしています。そのため、クライアントは`ktrace_session_create`と`ktrace_events_[single/class]`を呼び出して特定のコードにコールバックを設定し、`ktrace_start`で開始するだけです。

**SIPが有効な状態**でも使用できます

クライアントとして、次のユーティリティ`ktrace`を使用できます。

```bash
ktrace trace -s -S -t c -c ls | grep "ls("
```

または`tailspin`。

### kperf

これはカーネルレベルのプロファイリングに使用され、`Kdebug`のコールアウトを使って構築されています。

基本的には、グローバル変数`kernel_debug_active`が確認され、有効な場合は、呼び出し元のカーネルフレームの`Kdebug`コードとアドレスを指定して`kperf_kdebug_handler`が呼び出されます。`Kdebug`コードが選択されたものと一致すると、ビットマップとして設定された「アクション」が取得されます（選択肢については`osfmk/kperf/action.h`を確認してください）。

Kperfにはsysctl MIBテーブルもあります（rootとして実行）：`sysctl kperf`。これらのコードは`osfmk/kperf/kperfbsd.c`にあります。

さらに、Kperfの機能の一部は`kpc`にあり、マシンのパフォーマンスカウンターに関する情報を提供します。

### ProcessMonitor

[**ProcessMonitor**](https://objective-see.com/products/utilities.html#ProcessMonitor)は、プロセスが実行しているプロセス関連の操作（たとえば、プロセスが新たに作成するプロセスの監視）を確認するのに便利なツールです。

### SpriteTree

[**SpriteTree**](https://themittenmac.com/tools/)は、プロセス間の関係を表示するツールです。\
**`sudo eslogger fork exec rename create > cap.json`** のようなコマンドでMacを監視する必要があります（これを起動するターミナルにはFDAが必要です）。その後、このツールにJSONを読み込ませると、すべての関係を表示できます。

<figure><img src="../../../images/image (1182).png" alt="" width="375"><figcaption></figcaption></figure>

### FileMonitor

[**FileMonitor**](https://objective-see.com/products/utilities.html#FileMonitor)は、ファイルの作成、変更、削除などのイベントを監視します。

### Crescendo

[**Crescendo**](https://github.com/SuprHackerSteve/Crescendo)は、Microsoft Sysinternals の _Procmon_ に似た外観と操作感を備えた、Windows ユーザーにはおなじみの GUI ツールです。このツールでは、さまざまな種類のイベントの記録を開始・停止でき、ファイル、プロセス、ネットワークなどのカテゴリでイベントをフィルタリングできます。また、記録したイベントを JSON 形式で保存する機能も備えています。

### Apple Instruments

[**Apple Instruments**](https://developer.apple.com/library/archive/documentation/Performance/Conceptual/CellularBestPractices/Appendix/Appendix.html)はXcodeの開発者向けツールの一部で、アプリケーションのパフォーマンスの監視、メモリリークの特定、ファイルシステムの動作の追跡に使用されます。

![Crescendo - Apple Instruments：Apple InstrumentsはXcodeの開発者向けツールの一部で、アプリケーションのパフォーマンスの監視、メモリリークの特定、ファイルシステムの動作の追跡に使用されます](<../../../images/image (1138).png>)

### fs_usage

プロセスが実行したアクションを追跡できます：

```bash
fs_usage -w -f filesys ls #This tracks filesystem actions of proccess names containing ls
fs_usage -w -f network curl #This tracks network actions
```

### TaskExplorer

[**Taskexplorer**](https://objective-see.com/products/taskexplorer.html)は、バイナリが使用している**ライブラリ**、使用中の**ファイル**や**ネットワーク**接続を確認するのに便利です。\
また、バイナリのプロセスを**VirusTotal**でチェックし、そのバイナリに関する情報を表示します。

## PT_DENY_ATTACH <a href="#page-title" id="page-title"></a>

[**こちらのブログ記事**](https://knight.sc/debugging/2019/06/03/debugging-apple-binaries-that-use-pt-deny-attach.html)では、**`PT_DENY_ATTACH`** を使っていた実行中のデーモンを**デバッグする**方法の例を紹介しています。SIP が無効になっていてもデバッグを防止する。<sup>[[6]](#references)</sup>

`PT_DENY_ATTACH`はDarwin固有の`ptrace(2)`要求で、値は**31**（`0x1f`）です。その他の引数は無視されます。プロセスはフォークせずに直接これを呼び出し、以降の親プロセスによるトレースを拒否できます。<sup>[[10]](#references)[[12]](#references)</sup>

```c
#include <sys/ptrace.h>

if (ptrace(PT_DENY_ATTACH, 0, 0, 0) == -1) {
    /* A debugger may already be present. */
}
```

### <span class="translation-source-anchor" id="xnu-state-and-call-ordering"></span>XNUの状態と呼び出し順序

結果は、どの`ptrace`要求が先にXNUに届くかによって異なります。<sup>[[11]](#references)[[12]](#references)</sup>

- **先にLLDBがアタッチする場合：** `debugserver`は`PT_ATTACHEXC`を使用します。XNUはこれを`PT_ATTACH`に変換し、`KAUTH_PROCESS_CANTRACE`による認可を行い、対象プロセスに`P_LTRACED`を設定します。その後に`PT_DENY_ATTACH`が実行されると、このフラグが検出され、対象プロセスは`W_EXITCODE(ENOTSUP, 0)`で終了します。通常、LLDBではステータス**45**（`0x2d`）と表示されます。
- **先に対象プロセスが拒否する場合：** XNUは`P_LNOATTACH`を設定します。その後のアタッチはプロセストレースの認可によって拒否されます。アタッチのエラー処理では`P_LNOATTACH`が検出され、アタッチしようとしたプロセスに`SIGSEGV`が送信されます。その結果、LLDBでは`debugserver`との接続が失われたように見えることがあります。

この2つの経路を見分けるには、起動またはアタッチの前に`debugserver`のログを有効にし、`ptrace`要求を確認します。<sup>[[12]](#references)</sup>

```bash
export LLDB_DEBUGSERVER_LOG_FILE=./debugserver.log
lldb ./target                 # or: lldb -p <pid>
grep ptrace ./debugserver.log
```

### <span class="translation-source-anchor" id="arm64-static-identification-and-bypass"></span>ARM64での静的な識別と回避

難読化されていないARM64 Mach-Oでは、インポートされた`_ptrace`スタブを見つけ、呼び出し箇所を調べます。最初の整数引数は`w0`に渡されるため、この命令列からアンチデバッグ要求を直接特定できます。ただし、コードが`ptrace`を動的に解決する場合があるため、インポートが見つからなくても断定はできません。インポートされた`_sysctl`もアンチデバッグチェックを示している可能性がありますが、これも動的に解決される場合があります。<sup>[[7]](#references)[[10]](#references)[[12]](#references)</sup>

```armasm
movz    w0, #0x1f            ; PT_DENY_ATTACH
bl      imp___stubs__ptrace
```

提示したサンプルでは、即値を`0x1f`から`0x0`にパッチすると、リクエストが`PT_TRACE_ME`に変わり、LLDB上でプログラムを続行できます。これは**サンプル固有のバイパス**であり、汎用的な何もしない処理ではありません。リクエストを変更するか、呼び出しをスキップするか、成功を返すよう強制するかを選ぶ前に、呼び出し元の戻り値チェックと制御フローを確認してください。<sup>[[10]](#references)[[12]](#references)</sup>

```armasm
movz    w0, #0x0             ; PT_TRACE_ME
bl      imp___stubs__ptrace
```

### lldb

**lldb**は、**macOS**バイナリの**デバッグ**におけるデファクト**ツール**です。

```bash
lldb ./malware.bin
lldb -p 1122
lldb -n malware.bin
lldb -n malware.bin --waitfor
```

lldb使用時にIntel形式を設定するには、ホームフォルダに **`.lldbinit`** というファイルを作成し、次の行を記述します。

```bash
settings set target.x86-disassembly-flavor intel
```

> [!WARNING]
> lldb内で`process save-core`を使ってプロセスのダンプを取得します

<table data-header-hidden>
<thead><tr><th width="225"></th><th></th></tr></thead>
<tbody>
<tr><td><strong>（lldb）コマンド</strong></td><td><strong>説明</strong></td></tr>
<tr><td><strong><code>run (r)</code></strong></td><td>実行を開始し、ブレークポイントに到達するかプロセスが終了するまで実行を続けます。</td></tr>
<tr><td><strong><code>process launch --stop-at-entry</code></strong></td><td>実行を開始し、エントリーポイントで停止します。</td></tr>
<tr><td><strong><code>continue (c)</code></strong></td><td>デバッグ対象のプロセスの実行を続行します。</td></tr>
<tr><td><strong><code>nexti (n / ni)</code></strong></td><td>次の命令を実行します。このコマンドは関数呼び出しをステップオーバーします。</td></tr>
<tr><td><strong><code>stepi (s / si)</code></strong></td><td>次の命令を実行します。<code>nexti</code>コマンドとは異なり、このコマンドは関数呼び出しにステップインします。</td></tr>
<tr><td><strong><code>finish (f)</code></strong></td><td>現在の関数（フレーム）の残りの命令を実行して戻り、停止します。</td></tr>
<tr><td><strong><code>control + c</code></strong></td><td>実行を一時停止します。プロセスが実行（<code>r</code>）または続行（<code>c</code>）されている場合、現在実行中の場所で停止します。</td></tr>
<tr><td><strong><code>breakpoint (b)</code></strong></td><td>
<p><code>b main</code> # mainという名前の関数</p>
<p><code>b &lt;binname&gt;`main</code> # バイナリのメイン関数</p>
<p><code>b set -n main --shlib &lt;lib_name&gt;</code> # 指定された バイナリ</p>
<p><code>breakpoint set -r '\[NSFileManager .*\]$'</code> # NSFileManagerの任意のメソッド</p>
<p><code>breakpoint set -r '\[NSFileManager contentsOfDirectoryAtPath:.*\]$'</code></p>
<p><code>break set -r . -s libobjc.A.dylib</code> # そのライブラリ内のすべての関数にブレークポイントを設定</p>
<p><code>b -a 0x0000000100004bd9</code></p>
<p><code>br l</code> # ブレークポイント一覧</p>
<p><code>br e/dis &lt;num&gt;</code> # 有効化／無効化 ブレークポイント</p>
<p><code>breakpoint delete &lt;num&gt;</code></p>
</td></tr>
<tr><td><strong><code>help</code></strong></td><td>
<p><code>help breakpoint</code> # ブレークポイントコマンドのヘルプを表示</p>
<p><code>help memory write</code> # メモリへの書き込み方法のヘルプを表示</p>
</td></tr>
<tr><td><strong><code>reg</code></strong></td><td>
<p><code>reg read</code></p>
<p><code>reg read $rax</code></p>
<p><code>reg read $rax --format &lt;<a href="https://lldb.llvm.org/use/variable.html#type-format">format</a>&gt;</code></p>
<p><code>reg write $rip 0x100035cc0</code></p>
</td></tr>
<tr><td><strong><code>x/s &lt;register/memory address&gt;</code></strong></td><td>メモリをヌル終端文字列として表示します。</td></tr>
<tr><td><strong><code>x/i &lt;register/memory address&gt;</code></strong></td><td>メモリをアセンブリ命令として表示します。</td></tr>
<tr><td><strong><code>x/b &lt;register/memory address&gt;</code></strong></td><td>メモリをバイトとして表示します。</td></tr>
<tr><td><strong><code>print object (po)</code></strong></td><td>
<p>パラメーターが参照するオブジェクトを出力します。</p>
<p><code>po $raw</code></p>
<p><code>{</code></p>
<p><code>dnsChanger = {</code></p>
<p><code>"affiliate" = "";</code></p>
<p><code>"blacklist_dns" = ();</code></p>
<p>ほとんどの AppleのObjective-C APIやメソッドはオブジェクトを返すため、「オブジェクトを出力」（<code>po</code>）コマンドで表示する必要があります。<code>po</code>で意味のある出力が得られない場合は、<code>x/b</code>を使用します。</p>
</td></tr>
<tr><td><strong><code>memory</code></strong></td><td>
<code>memory read 0x000....</code><br>
<code>memory read $x0+0xf2a</code><br>
<code>memory write 0x100600000 -s 4 0x41414141</code> # そのアドレスにAAAAを書き込む<br>
<code>memory write -f s $rip+0x11f+7 "AAAA"</code> # アドレスにAAAAを書き込む
</td></tr>
<tr><td><strong><code>disassembly</code></strong></td><td>
<p><code>dis</code> # 現在の関数を逆アセンブル</p>
<p><code>dis -n &lt;funcname&gt;</code> # 関数を逆アセンブル</p>
<p><code>dis -n &lt;funcname&gt; -b &lt;basename&gt;</code> # 関数を逆アセンブルする 関数<br>
<code>dis -c 6</code> # 6行を逆アセンブル<br>
<code>dis -c 0x100003764 -e 0x100003768</code> # 一方のアドレスからもう一方のアドレスまで逆アセンブル<br>
<code>dis -p -c 4</code> # 現在のアドレスから逆アセンブルを開始</p>
</td></tr>
<tr><td><strong><code>parray</code></strong></td><td><code>parray 3 (char **)$x1</code> # <code>x1</code>レジスター内の3つの要素からなる配列を調べる</td></tr>
<tr><td><strong><code>image dump sections</code></strong></td><td>現在のプロセスメモリのマップを出力します。</td></tr>
<tr><td><strong><code>image dump symtab &lt;library&gt;</code></strong></td><td><code>image dump symtab CoreNLP</code> # CoreNLPのすべてのシンボルのアドレスを取得</td></tr>
</tbody>
</table>

> [!TIP]
> **`objc_sendMsg`** 関数を呼び出す際、**rsi**レジスタには、ヌル終端された（「C」形式の）文字列として**メソッド名**が格納されます。lldbで名前を表示するには、次のようにします。
>
> `(lldb) x/s $rsi: 0x1000f1576: "startMiningWithPort:password:coreCount:slowMemory:currency:"`
>
> `(lldb) print (char*)$rsi:`\
> `(char *) $1 = 0x00000001000f1576 "startMiningWithPort:password:coreCount:slowMemory:currency:"`
>
> `(lldb) reg read $rsi: rsi = 0x00000001000f1576 "startMiningWithPort:password:coreCount:slowMemory:currency:"`

### <span class="translation-source-anchor" id="anti-dynamic-analysis"></span>動的解析対策

#### <span class="translation-source-anchor" id="vm-detection"></span>VMの検出

- 通常、**`sysctl hw.model`** コマンドは物理ハードウェア上でMacのモデル識別子を返しますが、VMでは異なる値を返す場合があります。<sup>[[3]](#references)</sup>
- 一部のマルウェアは、**`hw.logicalcpu`** と **`hw.physicalcpu`** の値を操作して、VMかどうかを検出しようとします。<sup>[[4]](#references)</sup>
- ローダーは、次のステージを展開する前にVMを確認する際、`sysctl`経由で`kern.hv_vmm_present`と`machdep.cpu.brand_string`を照会する場合もあります。これらのチェックは、以下で説明するデバッガ接続チェックを補完するものであり、置き換えるものではありません。<sup>[[20]](#references)</sup>
- 一部のマルウェアは、MACアドレス（00:50:56）をもとに、マシンが**VMware**ベースかどうかを**検出**することもできます。
- 次のような簡単なコードを使って、**プロセスがデバッグされているかどうか**を調べることもできます。
  - `if(P_TRACED == (info.kp_proc.p_flag & P_TRACED)){ //process being debugged }`
- `PT_DENY_ATTACH`フラグを指定して`ptrace`システムコールを呼び出すこともできます。これにより、デバッガの接続とトレースが阻止されます。順序に依存するXNUの挙動、`debugserver`のログ、ARM64のパッチ適用手順については、[PT_DENY_ATTACHのセクション](#page-title)を確認してください。<sup>[[7]](#references)[[12]](#references)</sup>
- **`PT_DENY_ATTACH`** フラグを指定して **`ptrace`** システムコールを呼び出すこともできます。順序に依存するXNUの挙動、`debugserver`のログ、ARM64のパッチ適用手順については、[PT_DENY_ATTACHのセクション](#page-title)を確認してください。<sup>[[7]](#references)[[12]](#references)</sup>
  - **`sysctl`** 関数や **`ptrace`** 関数が**インポート**されているか確認できます（ただし、マルウェアが動的にインポートしている可能性があります）。
  - この解説記事「[アンチデバッグ手法の回避：macOSのptrace亜種](https://alexomara.com/blog/defeating-anti-debug-techniques-macos-ptrace-variants/)」で述べられているように、<sup>[[7]](#references)</sup>\
    「_Process # exited with **status = 45 (0x0000002d)** というメッセージは、デバッグ対象が**PT_DENY_ATTACH**を使用していることを示す典型的な兆候です_」
#### <span class="translation-source-anchor" id="fork-process-handoff"></span>`fork()`によるプロセスの引き継ぎ

プロセスは、起動直後に`fork()`を呼び出し、親プロセスを終了させ（`fork()`は正の子PIDを返す）、保護されたロジックを子プロセス内でのみ続行する（`fork()`は`0`を返す）ことで、元のPIDに接続したままのデバッガを回避できます。`fork`を`dlsym(RTLD_DEFAULT, "fork")`で解決すると、直接の`_fork`呼び出し箇所もなくなりますが、これはあくまで解析を妨げるものにすぎません。シンボル名の文字列と動的解決のデータフローは、Mach-Oバイナリ内に引き続き可視のままです。<sup>[[13]](#references)[[14]](#references)</sup>

arm64では、固定アドレスではなくデータフローをたどってこのパターンを検出します。`dlsym`の最初の2つの引数は`x0`と`x1`で渡され、`RTLD_DEFAULT`は`-2`（たとえば`movn x0, #1`）として現れることがあります。また、`adrp`/`add`の組み合わせで`"fork"`文字列のアドレスを構築するのが一般的です。`bl`で`dlsym`スタブを呼び出した後、返されたポインターを`x0`から、ヌルチェックと保存処理を経て、後続の間接`blr`まで追跡します。次に、`fork()`の結果を`w0`で追います。ゼロなら子プロセスの処理に進み、正の値と`-1`なら親プロセス／エラーの経路に進みます。<sup>[[13]](#references)[[14]](#references)</sup>

静的に回避するには、間接呼び出しを抑止し、既存の結果チェックが子プロセスの経路を選ぶようにします。たとえば、コンパイラーが以下に示す命令列を生成した場合、`blr`と結果の保存命令を`nop`にパッチし、合成したゼロ値を設定したうえで、比較／分岐ロジックはそのまま残します。すると、子プロセスを作成せずに、アプリケーションは元のPIDのまま処理を続けます。命令レジスターと分岐先は、解析対象のビルドに合わせて調整する必要があります。<sup>[[13]](#references)[[14]](#references)</sup>

```armasm
ldr  x8, [sp, #0x10]
nop                              ; patched blr x8
nop                              ; patched str w0, [sp, #0xc]
mov  w8, #0                      ; patched ldr w8, [sp, #0xc]
subs w8, w8, #0
cset w8, eq
tbnz w8, #0, child_continuation
```

## <span class="translation-source-anchor" id="core-dumps"></span>コアダンプ

コアダンプは、次の場合に作成されます。

- `kern.coredump` sysctlが1に設定されている（デフォルト）。
- プロセスがsuid/sgidでない場合、または`kern.sugid_coredump`が1に設定されている（デフォルトは0）。
- `AS_CORE`制限が操作を許可している場合。`ulimit -c 0`を実行するとコアダンプの作成を抑止でき、`ulimit -c unlimited`で再び有効にできます。

この場合、コアダンプは`kern.corefile` sysctlの設定に従って生成され、通常は`/cores/core/.%P`に保存されます。

## <span class="translation-source-anchor" id="fuzzing"></span>ファジング

### [ReportCrash](https://ss64.com/osx/reportcrash.html)

ReportCrashは、クラッシュしたプロセスを**解析し、クラッシュレポートをディスクに保存します**。クラッシュレポートには、開発者がクラッシュの原因を**診断するのに役立つ**情報が含まれています。\
**ユーザーごとのlaunchdコンテキストで実行される**アプリケーションやその他のプロセスの場合、ReportCrashはLaunchAgentとして実行され、ユーザーの`~/Library/Logs/DiagnosticReports/`にクラッシュレポートを保存します。\
デーモン、**システムのlaunchdコンテキストで実行される**その他のプロセス、およびその他の特権プロセスの場合、ReportCrashはLaunchDaemonとして実行され、システムの`/Library/Logs/DiagnosticReports`にクラッシュレポートを保存します。

クラッシュレポートが**Appleに送信されること**を懸念している場合は、無効にできます。そうでなければ、クラッシュレポートは**サーバーがクラッシュした原因を調べる**のに役立ちます。

```bash
#To disable crash reporting:
launchctl unload -w /System/Library/LaunchAgents/com.apple.ReportCrash.plist
sudo launchctl unload -w /System/Library/LaunchDaemons/com.apple.ReportCrash.Root.plist

#To re-enable crash reporting:
launchctl load -w /System/Library/LaunchAgents/com.apple.ReportCrash.plist
sudo launchctl load -w /System/Library/LaunchDaemons/com.apple.ReportCrash.Root.plist
```

### <span class="translation-source-anchor" id="sleep"></span>スリープ

macOSでファジングを行う間は、Macがスリープしないようにします。

- systemsetup -setsleep しない
- pmset、システム設定
- [KeepingYouAwake](https://github.com/newmarcel/KeepingYouAwake)

#### <span class="translation-source-anchor" id="ssh-disconnect"></span>SSHの切断

SSH接続経由でファジングを行う場合、セッションが終了しないようにすることが重要です。そのため、次のように sshd_config ファイルを変更します。

- TCPKeepAlive はい
- ClientAliveInterval 0
- ClientAliveCountMax 0

```bash
sudo launchctl unload /System/Library/LaunchDaemons/ssh.plist
sudo launchctl load -w /System/Library/LaunchDaemons/ssh.plist
```

### <span class="translation-source-anchor" id="internal-handlers"></span>内部ハンドラー

**次のページを確認して**、指定した**スキームまたはプロトコルを処理する**アプリを特定する方法を確認してください。


{{#ref}}
../macos-file-extension-apps.md
{{#endref}}

### <span class="translation-source-anchor" id="enumerating-network-processes"></span>ネットワークプロセスの列挙

ネットワークデータを管理しているプロセスを見つけるのに役立ちます。

```bash
dtrace -n 'syscall::recv*:entry { printf("-> %s (pid=%d)", execname, pid); }' >> recv.log
#wait some time
sort -u recv.log > procs.txt
cat procs.txt
```

または、`netstat`や`lsof`を使います

### Libgmalloc

<figure><img src="../../../images/Pasted Graphic 14.png" alt=""><figcaption></figcaption></figure>

```bash
lldb -o "target create `which some-binary`" -o "settings set target.env-vars DYLD_INSERT_LIBRARIES=/usr/lib/libgmalloc.dylib" -o "run arg1 arg2" -o "bt" -o "reg read" -o "dis -s \$pc-32 -c 24 -m -F intel" -o "quit"
```

### <span class="translation-source-anchor" id="stateful-mach-ipc-fuzzing"></span>ステートフルなMach IPCファジング

特権デーモンが公開するMachサービスは、権限のないクライアントやサンドボックス化されたクライアントが送信権を取得できる場合、有用なファジング対象となります。デーモンの`MachServices` launchdエントリーを起点に、[MIG分析ワークフロー](../macos-proces-abuse/macos-ipc-inter-process-communication/macos-mig-mach-interface-generator.md)を使ってメッセージIDとハンドラーを対応付けます。バイト列を変更する前に、通常のクライアントがサービスを利用している間にMIGサーバールーチンでブレークし、有効なリクエストメッセージをシード入力として保存します。ディスパッチ時にすぐ失敗するのではなく、ハンドラーまでミューテーションが届くよう、必須のヘッダーフィールド、メッセージサイズ、ディスクリプターの配置を維持してください。<sup>[[17]](#references)</sup>

多くのハンドラーは、それ以前の呼び出しに依存します。ハーネスでサービスの状態を初期化し、各ファジング入力を**操作と引数のシーケンス**として処理します。たとえば、セットアップリクエスト（openやcreateなど）を送信し、返された識別子を保持して後続のリクエストで使用します。これにより、未初期化オブジェクトのチェックに繰り返し引っかかるのではなく、カバレッジフィードバックを使って状態遷移を探索できます。<sup>[[17]](#references)</sup>

クローズドソースの対象では、MIGディスパッチルーチンを呼び出すインプロセスハーネスにJackalope/TinyInstでインストルメンテーションを適用できます。[CoreAudioFuzzハーネス](https://github.com/googleprojectzero/p0tools/tree/master/CoreAudioFuzz)は具体的な実装例であり、他のサービスにそのまま使えるハーネスではありません。<sup>[[17]](#references)[[18]](#references)[[19]](#references)</sup>

**実際のIPC経路を通じて、すべてのクラッシュを検証してください。** ダイレクトディスパッチハーネスでは、Machメッセージに対するカーネルの検証が省略されるため、誤検知が生じることがあります。特に、不正なアウトオブライン（OOL）メモリやポートディスクリプターを渡す場合に注意が必要です。ハーネス内で有効なOOLバックメモリを割り当てたうえで、元のサービスへのアクセス権を持つクライアントから`mach_msg`を使って縮小済みテストケースを再生し、デーモンが依然としてクラッシュすることを確認してください。<sup>[[17]](#references)</sup>

### <span class="translation-source-anchor" id="fuzzers"></span>ファザー

#### [AFL++](https://github.com/AFLplusplus/AFLplusplus)

CLIツールで動作

#### [Litefuzz](https://github.com/sec-tools/litefuzz)

多くのmacOS GUIツールで「**そのまま動作**」します。アプリケーションによっては、一意のファイル名や特定の拡張子が必要だったり、サンドボックスコンテナ（`~/Library/Containers/com.apple.Safari/Data`）内のファイルを読み込む必要があったりします。

例をいくつか紹介します：

```bash
# iBooks
litefuzz -l -c "/System/Applications/Books.app/Contents/MacOS/Books FUZZ" -i files/epub -o crashes/ibooks -t /Users/test/Library/Containers/com.apple.iBooksX/Data/tmp -x 10 -n 100000 -ez

# -l : Local
# -c : cmdline with FUZZ word (if not stdin is used)
# -i : input directory or file
# -o : Dir to output crashes
# -t : Dir to output runtime fuzzing artifacts
# -x : Tmeout for the run (default is 1)
# -n : Num of fuzzing iterations (default is 1)
# -e : enable second round fuzzing where any crashes found are reused as inputs
# -z : enable malloc debug helpers

# Font Book
litefuzz -l -c "/System/Applications/Font Book.app/Contents/MacOS/Font Book FUZZ" -i input/fonts -o crashes/font-book -x 2 -n 500000 -ez

# smbutil (using pcap capture)
litefuzz -lk -c "smbutil view smb://localhost:4455" -a tcp://localhost:4455 -i input/mac-smb-resp -p -n 100000 -z

# screensharingd (using pcap capture)
litefuzz -s -a tcp://localhost:5900 -i input/screenshared-session --reportcrash screensharingd -p -n 100000
```

### <span class="translation-source-anchor" id="more-macos-fuzzing-information"></span>macOSファジングに関するその他の情報

- [https://www.youtube.com/watch?v=T5xfL9tEg44](https://www.youtube.com/watch?v=T5xfL9tEg44) <sup>[[2]](#references)</sup>
- [https://github.com/bnagy/slides/blob/master/OSXScale.pdf](https://github.com/bnagy/slides/blob/master/OSXScale.pdf)
- [https://github.com/bnagy/francis/tree/master/exploitaben](https://github.com/bnagy/francis/tree/master/exploitaben)
- [https://github.com/ant4g0nist/crashwrangler](https://github.com/ant4g0nist/crashwrangler)

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [OS Xインシデント対応：スクリプト作成と分析](https://www.amazon.com/OS-Incident-Response-Scripting-Analysis-ebook/dp/B01FHOHHVS)
- [2] [Jeremy Brown - ファズの夏：MacOS - DEF CON 29 AppSec Village](https://www.youtube.com/watch?v=T5xfL9tEg44)
- [3] [Macマルウェアの技法 第1巻：分析](https://taomm.org/)
- [4] [No Starch Press - Macマルウェアの技法：悪意のあるソフトウェアを分析するためのガイド](https://nostarch.com/art-mac-malware)
- [5] [knight.sc - このブログ記事のセクションに記載された情報](https://knight.sc/reverse%20engineering/2019/07/17/swift-metadata.html)
- [6] [knight.sc - Pt Deny Attachを使用するAppleバイナリのデバッグ](https://knight.sc/debugging/2019/06/03/debugging-apple-binaries-that-use-pt-deny-attach.html)
- [7] [alexomara.com - デバッグ対策の回避：macOSのptrace派生機能](https://alexomara.com/blog/defeating-anti-debug-techniques-macos-ptrace-variants)
- [8] [Apple Developer Forums - Xcodeの構造化ログと`Enable-Private-Data`](https://developer.apple.com/forums/thread/738648)
- [9] [Super User - macOS統合ログで非公開データを表示する](https://superuser.com/questions/1532031/how-to-show-private-data-in-macos-unified-log)
- [10] [Apple XNUの`ptrace.h`リクエスト定義](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/ptrace.h)
- [11] [`mach_process.c`におけるApple XNUの`ptrace`実装](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/mach_process.c)
- [12] [Reverse Society - ptraceの内部：デバッガのアタッチを防ぐ仕組み](https://blog.reversesociety.co/blog/2024/anti-debugging-using-ptrace)
- [13] [tony-go/antidebug-examples - forkの例](https://github.com/tony-go/antidebug-examples/tree/main/fork)
- [14] [Reverse Society - dlsymとforkを使用したデバッグ対策](https://blog.reversesociety.co/blog/2024/anti-debugging-detection-with-fork)
- [15] [Apple - デバッグツールのエンタイトルメント](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.security.cs.debugger)
- [16] [Apple Developer Forums - 強化された他社製アプリのデバッグ](https://developer.apple.com/forums/thread/776503)
- [17] [Project Zero - 音の壁を破る 第1部：Machメッセージを使ったCoreAudioのファジング](https://projectzero.google/2025/05/breaking-sound-barrier-part-i-fuzzing.html)
- [18] [Project Zero - CoreAudioFuzzハーネス](https://github.com/googleprojectzero/p0tools/tree/master/CoreAudioFuzz)
- [19] [Project Zero - Jackalope ファザー](https://github.com/googleprojectzero/Jackalope)
- [20] [Kaspersky Securelist - 新バージョンのMacSync macOS情報窃取マルウェア、暗号資産愛好家と開発者を標的に](https://securelist.com/macsync-new-version/121383/)

{{#include ../../../banners/hacktricks-training.md}}
