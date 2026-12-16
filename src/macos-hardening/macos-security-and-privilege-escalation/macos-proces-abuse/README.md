# <span class="translation-source-anchor" id="macos-process-abuse"></span>macOSのプロセス悪用

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="processes-basic-information"></span>プロセスの基礎知識

プロセスとは、実行中の実行ファイルのインスタンスです。ただし、プロセスがコードを実行するのではなく、実行するのはスレッドです。したがって、**プロセスは実行中のスレッドを格納するコンテナにすぎず**、メモリ、ファイル記述子、ポート、権限などを提供します。

従来、プロセスは（PID 1を除き）**`fork`** を呼び出して別のプロセス内で起動されていました。これにより現在のプロセスの完全なコピーが作成され、その後、**子プロセス**は通常、新しい実行ファイルを読み込んで実行するために **`execve`** を呼び出します。その後、メモリをコピーせずにこの処理を高速化するため、**`vfork`** が導入されました。\
続いて、**`posix_spawn`** が導入され、**`vfork`** と **`execve`** を1回の呼び出しにまとめ、次のフラグを指定できるようになりました。

- `POSIX_SPAWN_RESETIDS`：実効IDを実IDにリセット
- `POSIX_SPAWN_SETPGROUP`：プロセスグループへの所属を設定
- `POSUX_SPAWN_SETSIGDEF`：シグナルのデフォルト動作を設定
- `POSIX_SPAWN_SETSIGMASK`：シグナルマスクを設定
- `POSIX_SPAWN_SETEXEC`：同じプロセス内で実行（オプションを追加した`execve`と同様）
- `POSIX_SPAWN_START_SUSPENDED`：一時停止状態で起動
- `_POSIX_SPAWN_DISABLE_ASLR`：ASLRを無効にして起動
- `_POSIX_SPAWN_NANO_ALLOCATOR:` libmallocのNanoアロケーターを使用
- `_POSIX_SPAWN_ALLOW_DATA_EXEC:` データセグメントで`rwx`を許可
- `POSIX_SPAWN_CLOEXEC_DEFAULT`：デフォルトでexec(2)時にすべてのファイル記述子を閉じる
- `_POSIX_SPAWN_HIGH_BITS_ASLR:` ASLRスライドの上位ビットをランダム化

さらに、`posix_spawn`は、生成されるプロセスの各種設定を制御する **`posix_spawnattr`** 設定と、ファイル記述子を変更する **`posix_spawn_file_actions`** エントリを受け取ります。

プロセスが終了すると、シグナル`SIGCHLD`とともに**戻り値を親プロセスに送信します**（親プロセスが終了している場合は、新しい親プロセスはPID 1です）。親プロセスは`wait4()`または`waitid()`を呼び出してこの値を取得する必要があります。それが行われるまでは、子プロセスはゾンビ状態にとどまり、一覧には表示されますが、リソースは消費しません。

### <span class="translation-source-anchor" id="pids"></span>PID

PID（プロセス識別子）は、一意のプロセスを識別します。XNUでは、**PID**は**64ビット**で単調に増加し、（悪用を防ぐため）**ラップアラウンドしません**。

### <span class="translation-source-anchor" id="process-groups-sessions--coalations"></span>プロセスグループ、セッション、コアレーション

**プロセス**は、管理を容易にするために**グループ**に所属させることができます。たとえば、シェルスクリプト内のコマンドは同じプロセスグループに属するため、たとえば kill を使って**まとめてシグナルを送る**ことができます。\
プロセスを**セッションにまとめる**こともできます。プロセスがセッションを開始すると（`setsid(2)`）、子プロセスは、それぞれが独自のセッションを開始しない限り、そのセッションに属します。

Darwinでは、プロセスをグループ化するもう1つの方法としてコアリションがあります。プロセスがコアリションに参加すると、リソースプールにアクセスできるようになり、台帳を共有したり、Jetsamの対象になったりします。コアリションには、リーダー、XPCサービス、エクステンションという異なる役割があります。

### <span class="translation-source-anchor" id="credentials--personae"></span>資格情報とペルソナ

各プロセスは、システム内での**権限を特定する** **資格情報**を保持しています。各プロセスにはプライマリ`uid`とプライマリ`gid`が1つずつあります（ただし、複数のグループに属する場合もあります）。\
バイナリに`setuid/setgid`ビットが設定されていれば、ユーザーIDとグループIDを変更することもできます。\
**新しいuid/gidを設定する**関数はいくつかあります。

システムコール **`persona`** は、**代替の** **資格情報**を提供します。ペルソナを採用すると、そのuid、gid、グループメンバーシップが**一度に**引き継がれます。[**ソースコード**](https://github.com/apple/darwin-xnu/blob/main/bsd/sys/persona.h)では、次の構造体を確認できます。

```c
struct kpersona_info { uint32_t persona_info_version;
    uid_t    persona_id; /* overlaps with UID */
    int      persona_type;
    gid_t    persona_gid;
    uint32_t persona_ngroups;
    gid_t    persona_groups[NGROUPS];
    uid_t    persona_gmuid;
    char     persona_name[MAXLOGNAME + 1];

    /* TODO: MAC policies?! */
}
```

## <span class="translation-source-anchor" id="threads-basic-information"></span>スレッドの基礎情報

1. **POSIXスレッド（pthreads）：** macOSはPOSIXスレッド（`pthreads`）をサポートしています。これはC/C++向けの標準スレッドAPIの一部です。macOSのpthreadsの実装は`/usr/lib/system/libsystem_pthread.dylib`にあり、一般公開されている`libpthread`プロジェクトに由来します。このライブラリは、スレッドの作成と管理に必要な関数を提供します。
2. **スレッドの作成：** 新しいスレッドの作成には`pthread_create()`関数を使用します。この関数は内部で`bsdthread_create()`を呼び出します。これは、XNUカーネル（macOSの基盤となるカーネル）固有の、より低レベルなシステムコールです。このシステムコールは`pthread_attr`（属性）から取得したさまざまなフラグを受け取り、スケジューリングポリシーやスタックサイズなど、スレッドの動作を指定します。
   - **デフォルトのスタックサイズ：** 新しいスレッドのデフォルトのスタックサイズは512 KBです。一般的な処理には十分ですが、必要に応じてスレッド属性を使って増減できます。
3. **スレッドの初期化：** スレッドのセットアップでは`__pthread_init()`関数が重要な役割を果たし、`env[]`引数を使って、スタックの場所やサイズなどを含む環境変数を解析します。

#### <span class="translation-source-anchor" id="thread-termination-in-macos"></span>macOSにおけるスレッドの終了

1. **スレッドの終了：** 通常、スレッドは`pthread_exit()`を呼び出して終了します。この関数を使うと、必要なクリーンアップを行ってスレッドを正常に終了し、joinする側のスレッドに戻り値を渡せます。
2. **スレッドのクリーンアップ：** `pthread_exit()`を呼び出すと、`pthread_terminate()`関数が実行され、関連するすべてのスレッド構造体の削除を処理します。この関数はMachスレッドポート（MachはXNUカーネルの通信サブシステム）を解放し、スレッドに関連付けられたカーネルレベルの構造体を削除するシステムコール`bsdthread_terminate`を呼び出します。

#### <span class="translation-source-anchor" id="synchronization-mechanisms"></span>同期メカニズム

共有リソースへのアクセスを管理し、競合状態を回避するために、macOSにはいくつかの同期プリミティブが用意されています。データの整合性とシステムの安定性を確保するうえで、これらはマルチスレッド環境において重要です。

1. **ミューテックス：**
   - **通常のミューテックス（シグネチャ：0x4D555458）：** 標準的なミューテックスで、メモリ使用量は60バイトです（ミューテックスに56バイト、シグネチャに4バイト）。
   - **高速ミューテックス（シグネチャ：0x4d55545A）：** 通常のミューテックスと同様ですが、処理速度が向上するよう最適化されており、サイズも60バイトです。
2. **条件変数：**
   - 特定の条件が発生するまで待機するために使用されます。サイズは44バイトです（40バイトと4バイトのシグネチャ）。
   - **条件変数属性（シグネチャ：0x434e4441）：** 条件変数の構成属性で、サイズは12バイトです。
3. **Once変数（シグネチャ：0x4f4e4345）：**
   - 初期化コードが一度だけ実行されることを保証します。サイズは12バイトです。
4. **読み書きロック：**
   - 複数の読み取り側、または一度に1つの書き込み側を許可し、共有データへの効率的なアクセスを実現します。
   - **読み書きロック（シグネチャ：0x52574c4b）：** サイズは196バイトです。
   - **読み書きロック属性（シグネチャ：0x52574c41）：** 読み書きロックの属性で、サイズは20バイトです。

> [!TIP]
> これらのオブジェクトの末尾4バイトは、オーバーフローの検出に使用されます。

### <span class="translation-source-anchor" id="thread-local-variables-tlv"></span>スレッドローカル変数（TLV）

Mach-Oファイル（macOSの実行ファイル形式）における**スレッドローカル変数（TLV）** は、マルチスレッドアプリケーションで**各スレッド**に固有の変数を宣言するために使用されます。これにより、各スレッドが変数の独立したインスタンスを持つことができ、ミューテックスなどの明示的な同期メカニズムを使わずに、競合を回避してデータの整合性を保てます。

Cおよび関連言語では、**`__thread`** キーワードを使ってスレッドローカル変数を宣言できます。例では次のように動作します。

```c
cCopy code__thread int tlv_var;

void main (int argc, char **argv){
    tlv_var = 10;
}
```

このコード片では、`tlv_var`をスレッドローカル変数として定義しています。このコードを実行する各スレッドはそれぞれ独自の`tlv_var`を持ち、あるスレッドが`tlv_var`に加えた変更は、別のスレッドの`tlv_var`には影響しません。

Mach-Oバイナリでは、スレッドローカル変数に関連するデータは、特定のセクションに整理されています。

- **`__DATA.__thread_vars`**：スレッドローカル変数の型や初期化状態などのメタデータを格納するセクションです。
- **`__DATA.__thread_bss`**：明示的に初期化されていないスレッドローカル変数に使用されるセクションです。ゼロ初期化データ用に確保されたメモリ領域の一部です。

Mach-Oには、スレッド終了時にスレッドローカル変数を管理するための専用API、**`tlv_atexit`** も用意されています。このAPIを使うと、スレッドの終了時にスレッドローカルデータをクリーンアップする特殊な関数である**デストラクター**を登録できます。

### <span class="translation-source-anchor" id="threading-priorities"></span>スレッドの優先順位

スレッドの優先順位を理解するには、オペレーティングシステムがどのスレッドをいつ実行するかをどのように決定するかを見ていく必要があります。この決定は、各スレッドに割り当てられた優先度によって左右されます。macOSやUnix系システムでは、`nice`、`renice`、Quality of Service（QoS）クラスなどの概念を使ってこれを処理します。

#### <span class="translation-source-anchor" id="nice-and-renice"></span>niceとrenice

1. **nice：**
   - プロセスの`nice`値は、その優先度に影響する数値です。すべてのプロセスには、-20（最高優先度）から19（最低優先度）までのnice値があります。プロセス作成時のデフォルトのnice値は通常0です。
   - nice値が低い（-20に近い）ほど、プロセスはより「自己中心的」になり、nice値が高い他のプロセスと比べて、より多くのCPU時間を割り当てられます。
2. **renice：**
   - `renice`は、すでに実行中のプロセスのnice値を変更するコマンドです。新しいnice値に基づいてCPU時間の割り当てを増減し、プロセスの優先度を動的に調整できます。
   - たとえば、プロセスが一時的により多くのCPUリソースを必要とする場合は、`renice`を使ってnice値を下げることができます。

#### <span class="translation-source-anchor" id="quality-of-service-qos-classes"></span>Quality of Service（QoS）クラス

QoSクラスは、特に**Grand Central Dispatch（GCD）** に対応するmacOSなどのシステムで、スレッドの優先順位を扱うための、より現代的な方法です。QoSクラスを使うと、開発者は作業の重要度や緊急度に基づいて、作業を異なるレベルに**分類**できます。macOSは、これらのQoSクラスに基づいてスレッドの優先順位を自動的に管理します。

1. **ユーザー対話型：**
   - ユーザーが現在操作しているタスクや、快適なユーザー体験のために即時の結果が必要なタスク向けのクラスです。インターフェースの応答性を保つため、これらのタスクには最も高い優先度が割り当てられます（例：アニメーションやイベント処理）。
2. **ユーザー開始：**
   - 書類を開く、あるいは計算が必要なボタンをクリックするといった、ユーザーが開始し、すぐに結果を期待するタスクです。優先度は高いものの、ユーザー対話型よりは低くなります。
3. **ユーティリティ：**
   - これらは長時間実行され、通常は進行状況インジケーターが表示されるタスクです（例：ファイルのダウンロード、データの読み込み）。ユーザー開始タスクより優先度は低く、すぐに完了する必要はありません。
4. **バックグラウンド：**
   - ユーザーから見えない状態でバックグラウンドで動作するタスク向けのクラスです。インデックス作成、同期、バックアップなどが該当します。優先度は最も低く、システムパフォーマンスへの影響も最小限です。

QoSクラスを使うことで、開発者は正確な優先度の数値を管理する必要がなくなり、タスクの性質に集中できます。それに応じて、システムがCPUリソースを最適化します。

さらに、スケジューラが考慮するスケジューリングパラメータのセットを指定する、さまざまな**スレッドスケジューリングポリシー**があります。これは`thread_policy_[set/get]`を使って設定できます。これは競合状態を利用した攻撃で役立つ場合があります。

## <span class="translation-source-anchor" id="macos-process-abuse-1"></span>macOSのプロセス悪用

macOSには、**プロセス同士が相互作用し、通信し、データを共有する**ための仕組みが数多く用意されています。これらの仕組みは通常のシステム動作に不可欠ですが、攻撃者はこれを悪用して、インジェクション、コード実行、データアクセスを行う可能性があります。

### <span class="translation-source-anchor" id="library-injection"></span>ライブラリインジェクション

ライブラリインジェクションとは、攻撃者が**プロセスに悪意のあるライブラリを強制的に読み込ませる**手法です。インジェクションされると、そのライブラリは標的プロセスのコンテキスト内で実行され、攻撃者はそのプロセスと同じ権限やアクセス権を得ます。


{{#ref}}
macos-library-injection/
{{#endref}}

### <span class="translation-source-anchor" id="reflective-mach-o-loading"></span>Reflective Mach-O ローディング

{{#ref}}
reflective-mach-o-loading.md
{{#endref}}

### <span class="translation-source-anchor" id="function-hooking"></span>関数フッキング

関数フッキングとは、ソフトウェアコード内の**関数呼び出し**やメッセージを傍受する手法です。関数をフックすることで、攻撃者はプロセスの**動作を変更**したり、機密データを監視したり、実行フローを掌握したりできます。


{{#ref}}
macos-function-hooking.md
{{#endref}}

### <span class="translation-source-anchor" id="arm64arm64e-call-stack-spoofing"></span>ARM64/ARM64e コールスタックの偽装

このページでは、ARM64 のアンワインドメタデータ、arm64e の PAC 制約、および合成コールチェーンについて説明します。

{{#ref}}
arm64-arm64e-call-stack-spoofing.md
{{#endref}}

### <span class="translation-source-anchor" id="inter-process-communication"></span>プロセス間通信

プロセス間通信（IPC）とは、別々のプロセスが**データを共有・交換する**ためのさまざまな方法を指します。IPC は多くの正当なアプリケーションに不可欠ですが、プロセスの隔離を侵害したり、機密情報を漏えいさせたり、許可されていない操作を実行したりするために悪用されることもあります。


{{#ref}}
macos-ipc-inter-process-communication/
{{#endref}}

### <span class="translation-source-anchor" id="electron-applications-injection"></span>Electron アプリケーションへのインジェクション

特定の環境変数を設定して実行された Electron アプリケーションは、プロセスインジェクションに対して脆弱な可能性があります：


{{#ref}}
macos-electron-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="chromium-injection"></span>Chromium インジェクション

フラグ `--load-extension` と `--use-fake-ui-for-media-stream` を使うと、キー入力や通信、Cookie を窃取したり、ページにスクリプトを挿入したりできる**ブラウザー内中間者攻撃**を実行できます：


{{#ref}}
macos-chromium-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="dirty-nib"></span>ダーティNIB

NIB ファイルは、アプリケーション内の**ユーザーインターフェース（UI）要素**とその相互作用を定義します。しかし、NIB ファイルは**任意のコマンドを実行**でき、**Gatekeeper は、すでに実行されたアプリケーションの再実行を阻止しません**。これは、**NIB ファイルが変更されている**場合でも同様です。そのため、任意のプログラムに任意のコマンドを実行させるために利用される可能性があります：


{{#ref}}
macos-dirty-nib.md
{{#endref}}

### <span class="translation-source-anchor" id="java-applications-injection"></span>Java アプリケーションへのインジェクション

アプリケーションの起動前に、**`_JAVA_OPTIONS`**、**`JAVA_TOOL_OPTIONS`**、または **`JDK_JAVA_OPTIONS`** を通じて JVM オプションを注入し、Java エージェントまたはネイティブエージェントを読み込ませることができます。


{{#ref}}
macos-java-apps-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="nodejs-injection"></span>Node.js インジェクション

**`NODE_OPTIONS`** は、`--require`（ファイル）または `--import data:text/javascript,…`（ファイルレス、Node ≥ 20.6）を使って攻撃者の JavaScript を事前に読み込みます。また、**`NODE_REPL_EXTERNAL_MODULE`** は対話型 REPL にモジュールを読み込み、**`ELECTRON_RUN_AS_NODE`** は Electron バイナリ上でこれらすべての機能を再び有効にします。

{{#ref}}
macos-nodejs-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="net-applications-injection"></span>.NET アプリケーションへのインジェクション

**`DOTNET_STARTUP_HOOKS`** を使って `Main` の前にコードを注入するか、前提条件が満たされている場合に .NET のデバッグ機能を悪用して、.NET アプリケーションにコードを注入できます。


{{#ref}}
macos-.net-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="shell-injection"></span>シェルインジェクション

非対話型 Bash は **`BASH_ENV`** を読み込み、対話型 POSIX シェルは **`ENV`** を読み込み、zsh は **`$ZDOTDIR/.zshenv`** を読み込み、fish は **`XDG_CONFIG_HOME`** または **`XDG_DATA_DIRS`** 以下の設定を読み込みます。どのシェルも、意図したコマンドの実行前に、制御下にある起動ファイルを実行する可能性があります。また Bash では、xtrace が有効な場合（例：**`SHELLOPTS=xtrace`** が引き継がれている場合）、**`PS4`** に設定されたコマンド置換も実行されます。

{{#ref}}
macos-bash-applications-injection.md
{{#endref}}

特権サービスがファイルシステムイベントのパスをシェルコマンドに挿入する場合は、[rootシェルに渡されるファイルシステムパス](../macos-privilege-escalation.md#filesystem-paths-passed-to-a-root-shell)を参照してください。これはシェル起動ファイルへのインジェクションとは異なります。

### <span class="translation-source-anchor" id="shell-stdin-command-smuggling"></span>シェルの標準入力を介したコマンドの密輸

`/bin/zsh -s` を起動すると、シェルは標準入力からプログラムを読み込みます。そのため、信頼できない構造化文書を解析せずに子プロセスの標準入力へコピーするダウンローダーは、文書全体をシェルのソースコードにしてしまいます。実際に確認されたローダーの一つは、公開されているiCalendarファイルを匿名パイプ経由で1行ずつ渡していました。カレンダーのメタデータはコマンドとしては失敗しましたが、zshは`DESCRIPTION:`の後に置かれた実行可能な行に到達するまで処理を続けました。その行は次のアプリケーションバンドルをダウンロードして起動しました。データの種類が想定どおりで、ホスティング元が信頼できても、安全になるわけではありません。危険な境界は、そのバイト列をインタープリターに渡すことでした。<sup>[[5]](#references)</sup>

関連する段階については、[Mach-Oオーバーレイ](../macos-files-folders-and-binaries/universal-binaries-and-mach-o-format.md)、[Gatekeeperと隔離属性](../macos-security-protections/macos-gatekeeper.md)、[macOSの自動起動場所](../../macos-auto-start-locations.md)をご覧ください。

### <span class="translation-source-anchor" id="php-injection"></span>PHPインジェクション

**`PHPRC`** または **`PHP_INI_SCAN_DIR`** を利用すると、制御下にあるPHP設定を読み込ませ、その **`auto_prepend_file`** によって対象スクリプトより前にコードを実行できます。

[PHP設定と`auto_prepend_file`による起動時インジェクション](macos-interpreter-startup-file-injection.md#php-startup-configuration)。

### <span class="translation-source-anchor" id="lua-injection"></span>Luaインジェクション

スタンドアロンのLuaインタープリターは、対象スクリプトを処理する前に、**`LUA_INIT`**（またはバージョン固有の変数）で指定されたコードや`@file`を実行します。

[Luaの`LUA_INIT`による起動時インジェクション（ファイルとインラインコード）](macos-interpreter-startup-file-injection.md#lua-startup-code)。

### <span class="translation-source-anchor" id="r-injection"></span>Rインジェクション

**`R_PROFILE_USER`** と **`R_PROFILE`** を使うと、Rコードを含む起動プロファイルの読み込み先を変更できます。**`R_DEFAULT_PACKAGES`** / **`R_SCRIPT_DEFAULT_PACKAGES`** とRライブラリパスを組み合わせると、インストール済みパッケージを代わりに自動読み込みできます。

[Rの起動プロファイルとパッケージの読み込み](macos-interpreter-startup-file-injection.md#r-startup-profiles-and-package-loading)

### <span class="translation-source-anchor" id="julia-injection"></span>Juliaインジェクション

**`JULIA_DEPOT_PATH`** は、`config/startup.jl`が自動実行されるデポの参照先を変更します。

[Juliaの`JULIA_DEPOT_PATH`および`startup.jl`へのインジェクション](macos-interpreter-startup-file-injection.md#julia-startup-depot)。

### <span class="translation-source-anchor" id="erlang-and-elixir-injection"></span>ErlangおよびElixirへのインジェクション

**`ERL_AFLAGS`**、**`ERL_FLAGS`**、または **`ERL_ZFLAGS`** を使うと、ペイロードを必要とせずに Erlang VM の **`-eval`** 式を注入できます ファイルなしで、Elixirのワークロードも一般に同じVMを起動します。

[Erlang/Elixir VMフラグのインジェクション](macos-interpreter-startup-file-injection.md#erlang-and-elixir-vm-flags)

### <span class="translation-source-anchor" id="gnu-octave-injection"></span>GNU Octaveへのインジェクション

**`OCTAVE_SITE_INITFILE`** と **`OCTAVE_VERSION_INITFILE`** は、Octaveの起動スクリプトの参照先を変更します。

[GNU Octaveの起動ファイルへのインジェクション](macos-interpreter-startup-file-injection.md#gnu-octave-startup-files)。

### <span class="translation-source-anchor" id="powershell-injection"></span>PowerShellへのインジェクション

`pwsh`はクロスプラットフォームの.NETアプリであるため、いくつかの環境変数によってコマンド実行前にコードを実行できます。**`XDG_CONFIG_HOME`** は起動時に実行されるプロファイルスクリプトの参照先を変更し、**`PSModulePath`** はモジュールの自動読み込みを乗っ取ります（仕込んだ`.psm1`はインポート時に実行され、組み込みのコマンドレットを偽装できます）。また、.NETの **`CORECLR_PROFILER`**/**`COR_PROFILER`** および **`DOTNET_STARTUP_HOOKS`** 変数は、`Main`の前に攻撃者のコードをプロセスに読み込みます。

{{#ref}}
macos-powershell-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="perl-injection"></span>Perlへのインジェクション

Perlスクリプトに任意のコードを実行させるためのさまざまな方法を確認してください：


{{#ref}}
macos-perl-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="ruby-injection"></span>Rubyへのインジェクション

任意のスクリプトに任意のコードを実行させるため、Rubyの環境変数（**`RUBYOPT`**、**`RUBYLIB`**）を悪用することもできます：


[Rubyの`RUBYOPT`/`RUBYLIB`ローダーオプション](macos-interpreter-startup-file-injection.md#ruby-loader-options)

### <span class="translation-source-anchor" id="python-injection"></span>Pythonへのインジェクション

**`PYTHONWARNINGS`** と **`BROWSER`** を使った標準ライブラリの連鎖により、警告フィルターの解析中にコマンドを実行できます。ファイルを使う別の方法では、`sitecustomize.py`を **`PYTHONPATH`** 上に配置し、通常の`site`初期化時に対象スクリプトより先にインポートさせます。**`PYTHONBREAKPOINT`** は、コードが`breakpoint()`に到達したときに指定した呼び出し可能オブジェクトまたはモジュールを実行します。

CPython 3.13以降では、ターミナル上でPyREPLが起動する場合、スクリプト実行後に **`PYTHONSTARTUP`** ファイルを実行するために **`PYTHONINSPECT`** を使うこともできます。<sup>[[6]](#references)</sup>

**`pyinstaller`** でコンパイルされた実行ファイルは、組み込みPythonを使って実行されていても、これらの環境変数を使用しないことに注意してください。

{{#ref}}
macos-python-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="vimneovim-injection"></span>Vim/Neovimへのインジェクション

**`VIMINIT`**（およびフォールバックの`EXINIT`）は通常の起動時にExコマンドとして実行されるため、制御された環境で被害者がVim/Neovimを起動すると、`:!cmd` / `:call system(...)`によってコードが実行されます。

{{#ref}}
macos-vim-applications-injection.md
{{#endref}}

また、Homebrewは通常`/opt/homebrew`以下にPythonをインストールします。この場所では、ローカルの`admin`グループのメンバーがランチャーを置き換えられる場合があります。これは環境変数の注入ではなく、書き換え可能なバイナリの乗っ取りです。悪用可能と判断する前に、所有者とACLを確認してください。


## <span class="translation-source-anchor" id="detection"></span>検出

### <span class="translation-source-anchor" id="shield"></span>シールド

[**Shield**](https://github.com/theevilbit/Shield)は、**EndpointSecurity**を利用するオープンソースのアプリケーションで、プロセスへのコード注入を検出してブロックします。Endpoint Securityでどのシグナルを監視できるかを知るうえで参考になります。次の動作を検知すると警告します。<sup>[[1]](#references)</sup><sup>[[2]](#references)</sup>

- プロセスの実行時における**コード注入用環境変数**：`DYLD_INSERT_LIBRARIES`、`CFNETWORK_LIBRARY_PATH`、`RAWCAMERA_BUNDLE_PATH`、`ELECTRON_RUN_AS_NODE`。
- **`task_for_pid`** の呼び出し — あるプロセスが別のプロセスのタスクポートを要求すること。これは、そのプロセスにコードを注入する前提条件です。
- **Electronのデバッグ用引数** — `--inspect`、`--inspect-brk`、`--remote-debugging-port`。これらはElectronアプリをデバッグモードで起動し、誰でも接続してコードを実行できるようにします。<sup>[[3]](#references)</sup>
- **異なる権限レベル間でのシンボリックリンク／ハードリンクの作成** — 通常ユーザーとしてリンクを仕掛け、特権のある場所を指すようにする古典的な手法です。**シンボリックリンクは検知できても、ブロックはできません**。EndpointSecurityでは、リンクの作成前にリンク先を取得できないためです。

### <span class="translation-source-anchor" id="calls-made-by-other-processes"></span>他のプロセスによる呼び出し

[**こちらのブログ記事**](https://knight.sc/reverse%20engineering/2019/04/15/detecting-task-modifications.html)では、関数 **`task_name_for_pid`** を使って、他の **プロセスにコードを注入しているプロセス**に関する情報を取得し、さらにそのプロセス自体の情報を取得する方法が紹介されています。<sup>[[4]](#references)</sup>

この関数を呼び出すには、対象プロセスを実行しているユーザーと**同じuid**であるか、**root**である必要があります（この関数が返すのはプロセスの情報であり、コードを注入する手段ではありません）。

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [Shield — macOS向けオープンソースのプロセスコード注入検知ツール（GitHub）](https://github.com/theevilbit/Shield)
- [2] [Apple Developer — EndpointSecurityフレームワーク](https://developer.apple.com/documentation/endpointsecurity)
- [3] [Metnew — Electronアプリが秘密情報を機密に保管できない理由：--inspectオプション](https://medium.com/@metnew/why-electron-apps-cant-store-your-secrets-confidentially-inspect-option-a49950d6d51f)
- [4] [Scott Knight — タスクの改変を検知する](https://knight.sc/reverse%20engineering/2019/04/15/detecting-task-modifications.html)
- [5] [Kaspersky Securelist — MacSync macOS情報窃取マルウェアの新バージョン、暗号資産愛好家と開発者を標的に](https://securelist.com/macsync-new-version/121383/)
- [6] [Python コマンドラインと環境 — `PYTHONINSPECT`](https://docs.python.org/3/using/cmdline.html#envvar-PYTHONINSPECT)
