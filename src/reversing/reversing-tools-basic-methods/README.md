# <span class="translation-source-anchor" id="reversing-tools--basic-methods"></span>リバースエンジニアリングツールと基本的な手法

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="imgui-based-reversing-tools"></span>ImGui ベースのリバースエンジニアリングツール

ソフトウェア:

- ReverseKit: [https://github.com/zer0condition/ReverseKit](https://github.com/zer0condition/ReverseKit)

## <span class="translation-source-anchor" id="windbg-user-mode-automation"></span>WinDbg のユーザーモード自動化

{{#ref}}
windbg-automation.md
{{#endref}}

## <span class="translation-source-anchor" id="office-document-macro-analysis"></span>Office 文書のマクロ分析

疑わしい Office 文書については、[VBA マクロのジャンクコードと非表示の UserForm コントロール](../../generic-methodologies-and-resources/basic-forensic-methodology/specific-software-file-type-tricks/office-file-analysis.md#vba-macro-analysis-junk-code-and-userforms)を調べてください。

## <span class="translation-source-anchor" id="windows-exception-driven-control-flow"></span>Windows の例外を利用した制御フロー

{{#ref}}
../windows-exception-driven-control-flow.md
{{#endref}}

## <span class="translation-source-anchor" id="windows-kernel-debugging"></span>Windows カーネルのデバッグ

{{#ref}}
windows-kernel-debugging-kernelflirt.md
{{#endref}}

## <span class="translation-source-anchor" id="wasm-decompiler--wat-compiler"></span>Wasm デコンパイラ / Wat コンパイラ

オンライン:

- [https://webassembly.github.io/wabt/demo/wasm2wat/index.html](https://webassembly.github.io/wabt/demo/wasm2wat/index.html)を使用して、wasm（バイナリ）から wat（可読テキスト）へ **デコンパイル** します
- [https://webassembly.github.io/wabt/demo/wat2wasm/](https://webassembly.github.io/wabt/demo/wat2wasm/)を使用して、wat から wasm へ **コンパイル** します
- デコンパイルには、[web-wasmdec](https://wwwg.github.io/web-wasmdec/)も試せます。

ソフトウェア:

- [https://www.pnfsoftware.com/jeb/demo](https://www.pnfsoftware.com/jeb/demo)
- [https://github.com/wwwg/wasmdec](https://github.com/wwwg/wasmdec)

## <span class="translation-source-anchor" id="nodejs--v8-cached-bytecode"></span>Node.js / V8 のキャッシュ済みバイトコード

{{#ref}}
nodejs-v8-cached-bytecode.md
{{#endref}}

## <span class="translation-source-anchor" id="virtualized-payloads-and-custom-vms"></span>仮想化されたペイロードとカスタム VM

{{#ref}}
../../windows-hardening/virtualized-payload-execution.md
{{#endref}}

## <span class="translation-source-anchor" id="net-decompiler"></span>.NET デコンパイラ

### [dotPeek](https://www.jetbrains.com/decompiler/)

dotPeek は、**複数の形式をデコンパイルして調査する** デコンパイラです。対象には **ライブラリ**（.dll）、**Windows メタデータファイル**類（.winmd）、**実行可能ファイル**（.exe）が含まれます。デコンパイルしたアセンブリは、Visual Studio プロジェクト（.csproj）として保存できます。

この機能の利点は、失われたソースコードを古いアセンブリから復元する必要がある場合に、時間を節約できることです。さらに、dotPeek はデコンパイルされたコード内を移動するための便利な機能を備えており、**Xamarin のアルゴリズム分析に最適なツールの一つです。**

### [.NET Reflector](https://www.red-gate.com/products/reflector/)

.NET Reflector は、包括的なアドインモデルと、個々のニーズに合わせてツールを拡張できる API により、時間を節約し、開発を簡素化します。このツールが提供する多様なリバースエンジニアリング機能を見てみましょう。

- ライブラリやコンポーネント内でデータがどのように流れるかを把握できます
- .NET の言語やフレームワークの実装と使い方を理解できます
- 文書化されていない機能や公開されていない機能を見つけ、使用している API や技術をさらに活用できます。
- 依存関係やさまざまなアセンブリを見つけられます
- 自分のコード、サードパーティー製コンポーネント、ライブラリに含まれるエラーの正確な場所を特定できます。
- 作業対象となるすべての .NET コードのソースまで追ってデバッグできます。

### <span class="translation-source-anchor" id="ilspy--dnspy"></span>[ILSpy](https://github.com/icsharpcode/ILSpy) と [dnSpy](https://github.com/dnSpy/dnSpy/releases)

[Visual Studio Code 用 ILSpy プラグイン](https://github.com/icsharpcode/ilspy-vscode): どの OS でも使用できます（VSCode から直接インストールできるため、git をダウンロードする必要はありません。**Extensions** をクリックして **ILSpy を検索** してください）。\
**デコンパイル**、**変更**、そして再 **コンパイル** が必要な場合は、[**dnSpy**](https://github.com/dnSpy/dnSpy/releases)または活発にメンテナンスされているそのフォークである[**dnSpyEx**](https://github.com/dnSpyEx/dnSpy/releases)を使用できます。（関数内の内容を変更するには、**Right Click -> Modify Method** を選択します）。

### <span class="translation-source-anchor" id="execution-free-managed-inspection-with-rea"></span>REA による、実行を伴わないマネージドコードの調査

**REA** は、アセンブリをロードせずに PE/CLI メタデータと CIL を調査できます。まず対象ファイルの識別情報を確認し、次にメンバーと宣言されたネイティブコードとの境界を調べます。これは、デコンパイラを使用したりプログラムを実行したりする前に、不審な呼び出しを確認する際に役立ちます。<sup>[[16]](#references)[[17]](#references)</sup>

```bash
rea inspect-managed-artifact /absolute/path/Assembly.dll --json
rea inspect-managed-members /absolute/path/Assembly.dll --json
rea inspect-managed-native-boundaries /absolute/path/Assembly.dll --json
```

バージョン間の差分を比較する際、`compare_managed_members` は、メタデータトークンがビルド間で安定していると見なすのではなく、生の CIL／シグネチャの識別情報と、デコードした命令のフィンガープリントを使用します。P/Invoke 宣言は、ネイティブコードが実行された証拠にはなりません。`verify_managed_native_boundaries` がその境界を確認するには、一致するネイティブのエクスポートまたは関数の Evidence が必要です。結果とともに、アーティファクトのダイジェスト、MVID、未解決のマッピングを保持してください。<sup>[[17]](#references)</sup>

### <span class="translation-source-anchor" id="dnspy-logging"></span>DNSpy のログ記録

**DNSpy に情報をファイルへ記録させる**には、次のスニペットを使用できます。

```cs
using System.IO;
path = "C:\\inetpub\\temp\\MyTest2.txt";
File.AppendAllText(path, "Password: " + password + "\n");
```

### <span class="translation-source-anchor" id="dnspy-debugging"></span>DNSpy でのデバッグ

DNSpy を使用してコードをデバッグするには、次の操作が必要です。

まず、**デバッグ** に関連する **Assembly 属性** を変更します。

![DNSpy のログ記録 - DNSpy でのデバッグ：まず、デバッグに関連する Assembly 属性を変更します](<../../images/image (973).png>)

変更前：

```aspnet
[assembly: Debuggable(DebuggableAttribute.DebuggingModes.IgnoreSymbolStoreSequencePoints)]
```

宛先:

```
[assembly: Debuggable(DebuggableAttribute.DebuggingModes.Default |
DebuggableAttribute.DebuggingModes.DisableOptimizations |
DebuggableAttribute.DebuggingModes.IgnoreSymbolStoreSequencePoints |
DebuggableAttribute.DebuggingModes.EnableEditAndContinue)]
```

そして、**compile** をクリックします:

![DNSpy Logging - DNSpy Debugging: compile をクリックする](<../../images/image (314) (1).png>)

次に、_**File >> Save module...**_ から新しいファイルを保存します:

![DNSpy Logging - DNSpy Debugging: File >> Save module... から新しいファイルを保存する](<../../images/image (602).png>)

これが必要なのは、この操作を行わないと、**実行時**にコードへ複数の**最適化**が適用され、デバッグ中に**ブレークポイントに一度も到達しない**、または一部の**変数が存在しない**可能性があるためです。

次に、.NET アプリケーションが **IIS** によって**実行されている**場合は、次の方法で**再起動**できます:

```
iisreset /noforce
```

次に、デバッグを開始するため、開いているファイルをすべて閉じ、**Debug Tab** で **Attach to Process...** を選択します。

![DNSpy Logging - DNSpy Debugging: デバッグを開始するため、開いているファイルをすべて閉じ、Debug Tab で Attach to Process を選択する](<../../images/image (318).png>)

次に、**IIS server** にアタッチする対象として **w3wp.exe** を選び、**attach** をクリックします。

![DNSpy Logging - DNSpy Debugging: IIS server にアタッチする対象として w3wp.exe を選び、attach をクリックする](<../../images/image (113).png>)

これでプロセスをデバッグできるようになったので、実行を停止してすべてのモジュールを読み込みます。まず _Debug >> Break All_ をクリックし、次に _**Debug >> Windows >> Modules**_ をクリックします。

![DNSpy Logging - DNSpy Debugging: プロセスのデバッグ中に実行を停止してすべてのモジュールを読み込むため、まず Debug Break All をクリックし、次に Debug Windows Modules をクリックする](<../../images/image (132).png>)

![DNSpy Logging - DNSpy Debugging: プロセスのデバッグ中に実行を停止してすべてのモジュールを読み込むため、まず Debug Break All をクリックし、次に Debug Windows Modules をクリックする](<../../images/image (834).png>)

**Modules** 内の任意のモジュールをクリックし、**Open All Modules** を選択します。

![DNSpy Logging - DNSpy Debugging: Modules 内の任意のモジュールをクリックし、Open All Modules を選択する](<../../images/image (922).png>)

**Assembly Explorer** 内の任意のモジュールを右クリックし、**Sort Assemblies** をクリックします。

![DNSpy Logging - DNSpy Debugging: Assembly Explorer 内の任意のモジュールを右クリックし、Sort Assemblies をクリックする](<../../images/image (339).png>)

## <span class="translation-source-anchor" id="java-decompiler"></span>Java デコンパイラ

[https://github.com/skylot/jadx](https://github.com/skylot/jadx)\
[https://github.com/java-decompiler/jd-gui/releases](https://github.com/java-decompiler/jd-gui/releases)

## <span class="translation-source-anchor" id="debugging-dlls"></span>DLL のデバッグ

### <span class="translation-source-anchor" id="using-ida"></span>IDA を使用する

- **rundll32 を読み込む**（64 ビット版は C:\Windows\System32\rundll32.exe、32 ビット版は C:\Windows\SysWOW64\rundll32.exe）
- **Windbg** デバッガを選択する
- 「**Suspend on library load/unload**」を選択する

![DLL のデバッグ - IDA を使用する: 「Suspend on library load/unload」を選択する](<../../images/image (868).png>)

- **DLL のパス**と呼び出したい関数を指定して、実行の**パラメータ**を設定する。

![DLL のデバッグ - IDA を使用する: DLL のパスと呼び出したい関数を指定して、実行のパラメータを設定する](<../../images/image (704).png>)

その後、デバッグを開始すると、**各 DLL が読み込まれるたびに実行が停止します**。したがって、rundll32 が対象の DLL を読み込んだときにも実行が停止します。

この方法ではモジュールの読み込みイベントで停止しますが、読み込まれた DLL のエントリポイントに到達する手順は、以下の x64dbg を使う方法ほど直接的ではありません。

### <span class="translation-source-anchor" id="using-x64dbgx32dbg"></span>x64dbg/x32dbg を使用する

- **rundll32 を読み込む**（64 ビット版は C:\Windows\System32\rundll32.exe、32 ビット版は C:\Windows\SysWOW64\rundll32.exe）
- **コマンドラインを変更する**（ _File --> Change Command Line_ ）。DLL のパスと呼び出したい関数を設定します。例: "C:\Windows\SysWOW64\rundll32.exe" "Z:\shared\Cybercamp\rev2\\\14.ridii_2.dll",DLLMain
- _Options --> Settings_ を開き、「**DLL Entry**」を選択する。
- 次に**実行を開始します**。デバッガは各 DLL のエントリポイントで停止するため、いずれ**対象の DLL のエントリポイントで停止します**。そこから、ブレークポイントを設定したい箇所を探すだけです。

win64dbg では、何らかの理由で実行が停止したとき、**現在どのコードを実行しているか**を **win64dbg ウィンドウの上部**で確認できることに注意してください。

![IDA を使用する - x64dbg/x32dbg を使用する: win64dbg では、何らかの理由で実行が停止したとき、現在どのコードを実行しているかを win64dbg ウィンドウの上部で確認できる](<../../images/image (842).png>)

この表示により、デバッグしたい DLL 内で実行が停止したことを確認できます。

## <span class="translation-source-anchor" id="gui-apps--videogames"></span>GUI アプリ / ビデオゲーム

[**Cheat Engine**](https://www.cheatengine.org/downloads.php) は、実行中のゲームのメモリ内で重要な値が保存されている場所を見つけ、その値を変更するのに役立つプログラムです。詳しくは以下を参照してください。


{{#ref}}
cheat-engine.md
{{#endref}}

[**PiNCE**](https://github.com/korcankaraokcu/PINCE) は、ゲームに重点を置いた GNU Project Debugger（GDB）用のフロントエンド兼リバースエンジニアリングツールです。ただし、リバースエンジニアリングに関連するあらゆる用途に使用できます。

[**Decompiler Explorer**](https://dogbolt.org/) は、複数のデコンパイラに対応した Web フロントエンドです。この Web サービスでは、小規模な実行ファイルについて、異なるデコンパイラの出力を比較できます。

### <span class="translation-source-anchor" id="godot-pck-decryption-and-project-recovery"></span>Godot PCK の復号とプロジェクトの復元

配布された Godot ゲームでは、単独の `.pck` ファイル、実行ファイルに追加または埋め込まれたパック、あるいは APK の `assets` ディレクトリから PCK を探します。[gore](https://github.com/figurophobia/gore) でパックを調査・展開できますが、スクリプトとリソースを完全に再構築するには GDRE Tools が必要です（`gore setup` でインストールするか、`--gdre` を使用します）。このツールは、このワークフローにおいて Godot 4.x の PCK フォーマット v2～v4 をサポートします。v1 のヘッダーは検出できますが、v1 には指定された鍵が必要です。<sup>[[25]](#references)</sup>

鍵を自動復元するには、ファイルテーブルが暗号化されている必要があります。ファイルの内容だけが暗号化されている場合は、代わりに既知の鍵を指定してください。復元に失敗しても、そのパックが暗号化されていないとは断定できません。<sup>[[28]](#references)</sup>

この鍵探索は、AES-256 の鍵空間に対する攻撃では**ありません**。暗号化されたファイルテーブルからは、平文の MD5、平文の長さ、IV、AES-256-CFB 暗号文を取得できます。<sup>[[27]](#references)</sup> `gore` は、ゲームの実行ファイルまたは周辺ファイル内の 32 バイトの範囲を鍵候補としてテストします。復号されたパスの長さとプレフィックスが妥当かどうかで候補を絞り込み、バイナリスキャンで見つかった候補については、テーブル全体を復号して MD5 を照合することで確認します。<sup>[[26]](#references)[[28]](#references)</sup> 最初に初期化済みの PE/ELF データセクションを探索し、見つからなければファイル全体のスキャンに切り替えます。`--scan` を指定すると、ほかの候補ファイルも探索対象に加わります。<sup>[[28]](#references)</sup>

埋め込まれた鍵が見つからない場合は、組み込みの小規模なパスワードリストを試します。`--wordlist` で別の候補を指定できます。各パスワードは、エンジンのパスワードから導出される鍵の表現、ゼロ埋めしたリテラル、または 64 文字の 16 進数の鍵としてテストされます。バイナリスキャンで見つかった候補とは異なり、この実装では、ワードリストで見つかった候補はパス構造のフィルターを通過するだけです。パックを開いて展開したアセットを検証し、その候補を確認してください。<sup>[[26]](#references)[[28]](#references)</sup>

ゲームのファイルをローカルで利用できる状態にしたら、分析に必要な処理段階を選びます。`recover` は GDRE を呼び出して開ける状態のプロジェクトを再構築し、`extract` は生のファイルを展開するだけです。`key` は、別のツールで使用するための鍵候補を出力します。<sup>[[25]](#references)[[28]](#references)</sup>

```bash
gore info game.exe
gore key game.pck --scan game.exe
gore extract game.pck -o ./raw
gore setup
gore recover game.exe -o ./game_project
```

## <span class="translation-source-anchor" id="evidence-backed-native-investigation-with-rea"></span>REA による証拠に基づくネイティブ解析

**REA** は Hopper、Ghidra、IDA の解析機能を CLI と MCP を通じて提供します。Node.js 22.x（22.19 以上）、24.x（24.11 以上）、または 26 以降と、npm が必要です。まず既存のネイティブプロバイダーを設定してください。`rea providers --json` を確認し、対象をサポートするプロバイダーが複数ある場合は明示的に選択してください。以下の `0x1000` の代わりに、インベントリで確認した関数名またはアドレスを使用してください。<sup>[[16]](#references)[[18]](#references)</sup>

```bash
npm install --global rea-agents
rea providers --json
rea inspect /absolute/path/to/program --provider ghidra --json
rea search /absolute/path/to/program "search" --provider ghidra --json
rea trace /absolute/path/to/program "search" --provider ghidra --json
rea xrefs /absolute/path/to/program 0x1000 --provider ghidra --json
rea function /absolute/path/to/program 0x1000 --provider ghidra --json
```

機能を表す文字列やシンボルから始めて、参照と呼び出し元をたどり、選択した関数の詳細情報と `rea decompile` による疑似コードを調べます。REA は、障害が発生してもプロバイダーを暗黙に切り替えず、セッションを選択したプロバイダーに結び付けます。再現可能なクエリでは、`--snapshot PATH` は、アーティファクトのバイト列、プロバイダー、設定、操作、パラメーターがすべて一致する場合にのみ再利用されます。スナップショットはローカルキャッシュであり、保存されたプロバイダーのデータベースではありません。推測されたパスやデコンパイラの出力を元のソースとして扱わず、返された Evidence と、明示された不明点を保持してください。<sup>[[16]](#references)[[18]](#references)</sup>

ネイティブアドオンにつながる JavaScript/Electron のエントリーポイントについては、[Electron デスクトップアプリ](../../desktop-application-security/electron-desktop-apps/#static-asar-to-native-boundary-tracing-with-rea)を参照してください。

## <span class="translation-source-anchor" id="scripted-ida-and-ghidra-analysis-with-a-local-tcp-bridge"></span>ローカル TCP ブリッジを使った IDA と Ghidra のスクリプトによる解析

[IDA-Ghidra-bridge](https://github.com/oscarsantanaarias/IDA-Ghidra-bridge) は、**すでに開かれている** IDA データベースまたは Ghidra CodeBrowser のプログラム内で動作し、別のスクリプトからその解析データベースを照会・変更できるようにします。IDA の Python CLI から `ID_Server.py` を実行するには `import ID_Server` を使用し、Ghidra では Script Manager から `Ghidra_Server.py` を実行します。IDA はポート `5073` から `127.0.0.1` へのバインドを試み、使用できなければより大きいポート番号を探します。現在の Ghidra スクリプトはポート `5093` から始めて `5102` までの 10 個のポートを試します。その Java ソケットはループバックアドレスだけでなく、ワイルドカードアドレスにバインドします。接続する前に、インスタンスが表示したポートを確認してください。ヘッドレスアナライザーとは異なり、このブリッジは、その GUI インスタンスで現在開かれているプログラムを対象に動作します。<sup>[[21]](#references)[[22]](#references)[[23]](#references)[[24]](#references)</sup>

接続ごとに **改行で終わるコマンドを 1 つ** 送信し、改行で終わる応答を読み取ります。結果は通常 JSON です。たとえば、入力パスに関係するインポート済み API を見つけたら、`IMPORTXREF` でその呼び出し箇所を探し、続いて `DECOMP_XREF` で選択したアドレスの呼び出し元を一括でデコンパイルします。`FUNC` は関数を調べ、`PCODE` はデコンパイラの中間表現を返します。異なるベースアドレスに再配置されたバイナリからコピーしたアドレスではなく、現在使用中のデータベースのアドレスを使ってください。以下の例では IDA のデフォルトポートを使用します。Ghidra では、そのスクリプトが表示したポートを使用してください。<sup>[[21]](#references)[[22]](#references)[[23]](#references)</sup>

```python
import socket

with socket.create_connection(("127.0.0.1", 5073)) as sock:
    sock.sendall(b"IMPORTXREF memcpy\n")
    print(sock.makefile("r", encoding="utf-8").readline())
```

同じチャネルから**解析データベースを変更する**こともできます。`RENAME_FUNC`、`RETYPE`、`SETCONV`、`DEFSTRUCT`/`SETFIELD`、`MAKEFUNC`、`PATCH`は、名前、型、構造体の定義、関数の境界、保存されているバイト列を変更します。`PATCH`はデータベースの編集であり、実行中のプロセスにパッチを適用した証拠**ではありません**。どちらのリスナーのドキュメントにも認証についての記載はありません。IDAはループバック経由でのみアクセスできますが、Ghidraにはネットワークインターフェース経由でアクセスできる場合があります。Ghidraのリスナーを使用する際は、アクセスを制限してください。`QUIT`はどちらのリスナーも停止し、IDAでは`ida_bridge_stop()`も使用できます。<sup>[[21]](#references)[[22]](#references)[[23]](#references)[[24]](#references)</sup>

## <span class="translation-source-anchor" id="arm--mips"></span>ARMとMIPS


{{#ref}}
https://github.com/nongiach/arm_now
{{#endref}}

## <span class="translation-source-anchor" id="shellcodes"></span>シェルコード

### <span class="translation-source-anchor" id="debugging-a-shellcode-with-blobrunner"></span>BlobRunnerを使用したシェルコードのデバッグ

[**BlobRunner**](https://github.com/OALabs/BlobRunner)は**シェルコード**用のメモリを確保し、その**メモリアドレス**を表示して、実行を一時停止します。\
IDAやx64dbgなどのデバッガーをアタッチし、表示されたアドレスにブレークポイントを設定して実行を再開すると、シェルコードをデバッグできます。

GitHubのリリースページには、コンパイル済みリリースを収めたzipファイルがあります：[https://github.com/OALabs/BlobRunner/releases/tag/v0.0.5](https://github.com/OALabs/BlobRunner/releases/tag/v0.0.5)\
次のリンクには、BlobRunnerを少し変更したバージョンがあります。コンパイルするには、**Visual Studio CodeでC/C++プロジェクトを作成し、コードをコピーして貼り付け、ビルドするだけです**。


{{#ref}}
blobrunner.md
{{#endref}}

### <span class="translation-source-anchor" id="debugging-a-shellcode-with-jmp2it"></span>jmp2itを使用したシェルコードのデバッグ

[**jmp2it**](https://github.com/adamkramer/jmp2it/releases/tag/v1.4)はBlobRunnerに似ています。シェルコード用のメモリを確保してから、無限ループに入ります。デバッガーをアタッチし、**2～5秒間**実行を再開してから、そのループ内で一時停止し、確保したメモリ上のシェルコードへ実行を移す後続のcall命令までステップ実行します。

![確保したメモリ上のシェルコードを呼び出す直前に、jmp2itの無限ループ内で一時停止したデバッガー](<../../images/image (509).png>)

コンパイル済みバージョンは、[jmp2itのリリースページ](https://github.com/adamkramer/jmp2it/releases/)からダウンロードできます。

### <span class="translation-source-anchor" id="debugging-shellcode-using-cutter"></span>Cutterを使用したシェルコードのデバッグ

[**Cutter**](https://github.com/rizinorg/cutter/releases/tag/v1.12.0)はradareのGUIです。Cutterを使用すると、シェルコードをエミュレートして動的に調査できます。

Cutterには「Open File」と「Open Shellcode」があります。私の場合、シェルコードをファイルとして開くと正しくデコンパイルされましたが、シェルコードとして開くと正しくデコンパイルされませんでした。

![同じバイト列をファイルとして開いた場合とシェルコードとして開いた場合で異なる解析結果を示すCutter](<../../images/image (562).png>)

目的の位置からエミュレーションを開始するには、そこにブレークポイントを設定します。そうすると、Cutterは自動的にそこからエミュレーションを開始するようです。

![Cutterでエミュレーションを開始する前に、目的のシェルコードのエントリーポイントにブレークポイントを設定する様子](<../../images/image (589).png>)

![選択したシェルコードのブレークポイントで一時停止したCutterのエミュレーター](<../../images/image (387).png>)

たとえば、hexダンプ内でスタックを確認できます。

![Cutterのhexダンプでエミュレートされたシェルコードのスタックを表示する様子](<../../images/image (186).png>)

### <span class="translation-source-anchor" id="deobfuscating-shellcode-and-getting-executed-functions"></span>シェルコードの難読化解除と実行された関数の特定

[**scdbg**](http://sandsprite.com/blogs/index.php?uid=7&pid=152)を試してみてください。\
シェルコードが**どの関数**を使用しているか、また、メモリ内で自分自身を**デコード**しているかどうかなどを確認できます。

```bash
scdbg.exe -f shellcode # Get info
scdbg.exe -f shellcode -r #show analysis report at end of run
scdbg.exe -f shellcode -i -r #enable interactive hooks (file and network) and show analysis report at end of run
scdbg.exe -f shellcode -d #Dump decoded shellcode
scdbg.exe -f shellcode /findsc #Find offset where starts
scdbg.exe -f shellcode /foff 0x0000004D #Start the executing in that offset
```

scDbg には、必要なオプションを選択してシェルコードを実行できるグラフィカルランチャーもあります。

![シェルコードのエミュレーションとトレースのオプションを選択するための scDbg グラフィカルランチャー](<../../images/image (258).png>)

**Create Dump** オプションは、メモリ内でシェルコードが動的に変更された場合に、最終的なシェルコードをダンプします（デコードされたシェルコードの取得に役立ちます）。**start offset** は、特定のオフセットからシェルコードを開始する際に役立ちます。**Debug Shell** オプションは、scDbg のターミナルを使ってシェルコードをデバッグする際に役立ちます（ただし、この用途には、Ida や x64dbg を使用できるようになるため、前述のいずれかの方法のほうが優れていると思います）。

### <span class="translation-source-anchor" id="disassembling-using-cyberchef"></span>CyberChef を使用した逆アセンブル

シェルコードのファイルを入力としてアップロードし、次のレシピを使用して逆アセンブルします：[https://gchq.github.io/CyberChef/#recipe=To_Hex('Space',0)Disassemble_x86('32','Full%20x86%20architecture',16,0,true,true)](<https://gchq.github.io/CyberChef/index.html#recipe=To_Hex('Space',0)Disassemble_x86('32','Full%20x86%20architecture',16,0,true,true)>)

## <span class="translation-source-anchor" id="mba-obfuscation-deobfuscation"></span>MBA 難読化の解除

**混合ブール算術（MBA）** による難読化は、`x + y` のような単純な式を、算術演算子（`+`、`-`、`*`）とビット演算子（`&`、`|`、`^`、`~`、シフト）を組み合わせた式で隠します。重要なのは、こうした恒等式は通常、**固定幅の剰余演算** の下でのみ成り立つため、桁上がりとオーバーフローが重要になるという点です。

```c
(x ^ y) + 2 * (x & y) == x + y
```

汎用の代数ツールでこの種の式を単純化すると、ビット幅に固有の意味が無視され、誤った結果になりやすくなります。<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="practical-workflow"></span>実践的な手順

1. リフトされたコード、IR、デコンパイラの出力に含まれる **元のビット幅を維持します**（`8/16/32/64` ビット）。
2. 単純化を試みる前に、**式を分類します**。
   - **線形**: ビット演算による項の重み付き和
   - **半線形**: 線形式に `x & 0xFF` のような定数マスクを加えたもの
   - **多項式**: 積が現れるもの
   - **混合**: 積とビット演算が入り交じり、同じ部分式が繰り返し現れることが多いもの
3. 書き換えの候補はすべて、ランダムテストまたはSMTによる証明で **検証します**。等価性を証明できない場合は、推測で書き換えず、元の式を維持します。

### <span class="translation-source-anchor" id="bypass-flattened-control-flow-with-a-narrow-execution-slice"></span>範囲を絞った実行スライスで平坦化された制御フローを回避する

制御フローグラフ全体を復元する必要は、多くの場合ありません。制御フローの平坦化、不透明な述語、大規模なディスパッチャー、MBAを多用したコードに対しては、暗号化されたデータの塊や出力バッファからの参照をたどり、それらを変換する最小のルーチンを見つけます。その後、そのデータフローの範囲だけを再現するか、独立して実行します。関連する状態を直接初期化できるなら、ディスパッチャーを解決に含める必要はありません。<sup>[[7]](#references)</sup>

実践的な手順は次のとおりです。<sup>[[7]](#references)</sup>

1. 実行可能セクションとデータセクション、リロケーション、相互参照を調べます。バイト順と要素のビット幅を維持しながら、候補となるテーブルを `.rodata` からダンプします。
2. 平文または出力バッファに書き込む最後のルーチンを特定します。その入力、参照するテーブル、インポートされた呼び出し、必要なグローバル状態を記録します。
3. その範囲の演算だけを、固定ビット幅を扱うPythonモデルに移します。それでも依存する状態が多すぎる場合は、プログラム全体をエミュレートする代わりに、Unicorn、QEMU、またはデバッガーでルーチンを呼び出し、無関係なインポートをフックします。
4. 抽出プログラムが実際に、与えられたバイナリから出力を導いていることを検証します。暗黙のフォールバックを取り除き、答えが埋め込まれていないか検索し、文字列、キー、識別子、レイアウト、難読化のシードが変更された未見のビルドに対して実行します。

最初の調査に役立つコマンドは次のとおりです。<sup>[[7]](#references)</sup>

```bash
readelf -SW target
objdump -s -j .rodata target > rodata.txt
objdump -d target | rg 'adrp|add|ldr|str'
```

#### <span class="translation-source-anchor" id="detect-mba-expressions-that-are-disguised-constants"></span>定数に偽装された MBA 式を検出する

一見すると入力に依存するバイト式でも、入力の影響が完全に打ち消されることがあります。テーブルを抽出した後、8 ビットの全入力値について式を評価してください。出力値の集合に要素が 1 つしかなければ、周囲の状態機械を復元しなくても、そのバイトが定数であると証明できます。<sup>[[7]](#references)</sup>

```python
def mba(a, b, c, d, e, x):
    return ((((a | (~x & 0xff)) & c) +
             ((x | b) & d)) ^ e) & 0xff

decoded = bytearray()
for row in zip(A, B, C, D, E):
    outputs = {mba(*row, x) for x in range(256)}
    if len(outputs) != 1:
        raise ValueError("expression depends on x")
    decoded.append(outputs.pop())
print(decoded)
```

元の加算ではバイト幅でラップアラウンドが起きるため、最後のマスクは残してください。より広い値域については、同じビット幅を持つ2つのシンボリック入力に対して `f(x1) != f(x2)` が充足可能かどうかを SMT ソルバーに問い合わせてください。`unsat` なら不変性が証明され、`sat` なら反例が得られるため、その入力を除外することはできません。<sup>[[7]](#references)</sup>

#### <span class="translation-source-anchor" id="recognize-environment-bound-decoding"></span>実行環境に依存するデコードを見抜く

アンチ解析チェックは、分岐やクラッシュを伴うとは限りません。デコーダーはセンサーの結果を鍵のビット、不透明な述語の定数、または平坦化されたディスパッチャーの状態に組み込み、正常に処理を続けながら、エミュレーター上ではもっともらしいものの誤った平文を生成できます。したがって、目に見える失敗時の分岐だけをパッチしても不十分です。環境プローブからデコーダーの状態までのデータ依存関係を追跡し、実機とエミュレーターで同じコード部分を比較し、各センサーの結果を強制的に変えたときに最終バッファーがどう変化するかを検証してください。<sup>[[7]](#references)</sup>

### CoBRA

[**CoBRA**](https://github.com/trailofbits/CoBRA) は、マルウェア解析や保護されたバイナリーのリバースエンジニアリングに使える実用的な MBA 簡約ツールです。すべてに単一の汎用的な書き換えパスを適用するのではなく、式を分類して専用の処理パイプラインに振り分けます。<sup>[[2]](#references)</sup>

簡単な使用方法:

```bash
# Recover arithmetic from a logic-heavy MBA
cobra-cli --mba "(x&y)+(x|y)"
# x + y

# Preserve fixed-width wraparound semantics
cobra-cli --mba "(x&0xFF)+(x&0xFF00)" --bitwidth 16
# x

# Ask CoBRA to prove the rewrite with Z3
cobra-cli --mba "(a^b)+(a&b)+(a&b)" --verify
```

有用なケース：

- **線形MBA**：CoBRAは式をブール入力で評価してシグネチャを導出し、パターンマッチング、ANF変換、係数補間など、複数の復元手法を並行して試します。
- **半線形MBA**：定数マスク付きの項をビット分割による再構成で組み立て直し、マスクされた領域の正しさを維持します。
- **多項式／混合MBA**：積を核となる部分に分解し、繰り返し現れる部分式を一時変数に取り出してから外側の関係を簡約できます。

復元を試す価値がある、一般的な混合恒等式の例：

```c
(x & y) * (x | y) + (x & ~y) * (~x & y)
```

これは次のようにまとめられます。

```c
x * y
```

### <span class="translation-source-anchor" id="reversing-notes"></span>リバースエンジニアリングのメモ

- 正確な計算処理を特定した後、CoBRA は **リフトされた IR 式** またはデコンパイラの出力に対して実行することを優先してください。
- 式がマスクされた算術演算や幅の狭いレジスタに由来する場合は、`--bitwidth` を明示的に指定してください。
- より強い証明が必要な場合は、こちらのローカルの Z3 に関するメモを確認してください。


{{#ref}}
satisfiability-modulo-theories-smt-z3.md
{{#endref}}

- CoBRA は **LLVM パスプラグイン**（`libCobraPass.so`）としても提供されており、後続の解析パスの前に、MBA を多用した LLVM IR を正規化したい場合に役立ちます。
- サポートされていない、キャリーに依存する混合ドメインの残余式は、元の式を残し、キャリーの経路を手動で検討すべきことを示すものとして扱ってください。

## <span class="translation-source-anchor" id="recovering-xor-state-control-flow-flattening"></span>XOR 状態を使った制御フローの平坦化を復元する

OLLVM スタイルのフラットナーは、現在の基本ブロックの状態を 2 つの 64 ビットレジスタに保持し、ディスパッチャで XOR によって再構成することがあります。各元のブロックは次の状態に対応するレジスタのペアを書き込み、ディスパッチャへジャンプして戻ります。条件付きブロックでは、CPU フラグに応じてペアの片方を置き換えるために `CMOVcc` を使用できるため、目に見える分岐命令だけを追っていては、2 つの後続ブロックを見落とします。間接ジャンプを使うディスパッチャとは異なり、この構造では、戻りエッジ全体に直接ジャンプを使用できます。<sup>[[19]](#references)[[20]](#references)</sup>

グラフを復元するには、ディスパッチャの比較ツリーと 2 つの状態レジスタを特定し、比較される各 XOR 状態を対象ブロックに対応付けたうえで、元の各ブロック内でレジスタのペアに到達する書き込みを追跡します。条件付き書き込みについては、フラグを設定する命令と、`CMOVcc` の両方の結果を含めます。各ブロックからディスパッチャへ向かう出口を、特定した直接の後続ブロックへの遷移または条件分岐に書き換えます。これにより、バイナリにパッチを当てなくてもディスパッチャは到達不能になります。これは CFG 全体を対象とする方法です。必要なのが 1 つのデコーダだけなら、上記の[範囲を絞った実行スライスのワークフロー](#bypass-flattened-control-flow-with-a-narrow-execution-slice)のほうが速い場合があります。<sup>[[19]](#references)[[20]](#references)</sup>

[DispatchThis](https://github.com/YungBinary/DispatchThis) は、Binary Ninja でこの構造の処理を自動化します。`plugins/DispatchThis` を Binary Ninja のユーザープラグインディレクトリにコピーし、再起動してください。対象の関数で **Function Settings** を開き、`OLLVM_XOR_64` を選択します。解析が始まらない場合は、**Analysis → Reanalyze All Functions** を使用してください。このモードは MLIL の制御フローエッジを書き換えるもので、ファイルのバイト列は変更せず、Z3 や間接ジャンプのリゾルバーも必要としません。Binary Ninja 5.3.9757 以降で動作が確認されています。各ブロックに残った不要な状態書き込みは削除しないため、それらをまだ有効な遷移と取り違えないでください。<sup>[[19]](#references)</sup>

## [Movfuscator](https://github.com/xoreaxeaxeax/movfuscator)

この難読化ツールは、プログラムの操作を `mov` ベースの命令列に置き換え、シグナルや例外の処理を使って制御フローを変更します。詳細は以下を参照してください。

- [https://www.youtube.com/watch?v=2VF_wPkiBJY](https://www.youtube.com/watch?v=2VF_wPkiBJY)
- [https://github.com/xoreaxeaxeax/movfuscator/blob/master/slides/domas_2015_the_movfuscator.pdf](https://github.com/xoreaxeaxeax/movfuscator/blob/master/slides/domas_2015_the_movfuscator.pdf)

対応するバイナリでは、[demovfuscator](https://github.com/kirschju/demovfuscator) を使って結果の難読化を解除できます。これには複数の依存関係があります。

```
apt-get install libcapstone-dev
apt-get install libz3-dev
```

そして [keystone をインストール](https://github.com/keystone-engine/keystone/blob/master/docs/COMPILE-NIX.md) します（`apt-get install cmake; mkdir build; cd build; ../make-share.sh; make install`）。

**CTF に取り組んでいる場合、フラグを見つけるためのこの回避策**は非常に役立つかもしれません：[https://dustri.org/b/defeating-the-recons-movfuscator-crackme.html](https://dustri.org/b/defeating-the-recons-movfuscator-crackme.html)

## Rust

**エントリポイント**を見つけるには、次のように `::main` で関数を検索します。

![Ghidra で関数名にダブルコロン付きの main を指定して Rust のエントリポイントを探す](<../../images/image (1080).png>)

この場合、バイナリの名前は authenticator だったため、これが注目すべき main 関数であることは明らかです。\
呼び出されている **関数**の **名前**が分かったら、その **入力**と **出力**を調べるために **インターネット**で検索します。

### <span class="translation-source-anchor" id="recovering-rust-strings-from-elf-firmware"></span>ELF ファームウェアから Rust の文字列を復元する

**Rust ELF** バイナリでは、多くの静的文字列は C 形式の NUL 終端ポインタとして参照されません。一般的な `rustc` のレイアウトでは、**`.data.rel.ro`** 内の **ポインタと長さのタプル**が、**`.rodata`** に格納された実際の文字列データを指します。

```text
[8-byte little-endian pointer][8-byte little-endian length]
```

これは、`strings` や Ghidra のデフォルト解析では、隣接する文字列が結合されたり、クロスリファレンスがまったく見つからなかったりする可能性があることを意味します。<sup>[[3]](#references)</sup>

簡単な作業手順:

```bash
readelf -S <bin>
objdump -h <bin>
```

1. **`.rodata`** の仮想アドレスとサイズを取得します。
2. **`.data.rel.ro`** を1ワードずつ列挙します。
3. `.rodata` のアドレス範囲内にある値を、文字列ポインタの候補として扱います。
4. 次のワードを長さの候補として扱います。
5. 妥当性を確認するフィルタを適用します（たとえば、長さが **4** バイトから **100** バイトまでのものを残します）。
6. `0x00` が現れるまでスキャンするのではなく、`.rodata` から正確に `length` バイトを読み取ります。

最小限の抽出ロジック:

```python
for off in range(0, len(data_rel_ro), 8):
    ptr = u64(data_rel_ro[off:off+8])
    length = u64(data_rel_ro[off+8:off+16])
    if rodata_start <= ptr < rodata_end and 4 <= length <= 100:
        start = ptr - rodata_start
        print(rodata[start:start+length])
```

これはファームウェアのリバースエンジニアリングで特に役立ちます。復元された Rust の文字列から、**HTTP ルート、RPC 名、ログメッセージ、アサーション、ファイル名、設定キー、コマンドハンドラ、認証関連のロジック**が明らかになることが多いためです。

Ghidra がそれらの文字列を見つけられない場合は、同じヒューリスティックを適用し、参照先の `.rodata` オフセットに文字列データを作成するカスタムスクリプトまたはプラグインを実行してください。Pen Test Partners が公開している `rust-strings` と `RustStrings.py` は、この手法を異なる **ワードサイズ、エンディアン、セクション配置**に適応させる際のよい参考資料です。<sup>[[4]](#references)</sup><sup>[[5]](#references)</sup>

## **Delphi**

Delphi でコンパイルされたバイナリには、[https://github.com/crypto2011/IDR](https://github.com/crypto2011/IDR) を使用できます。

Delphi のバイナリをリバースエンジニアリングする必要がある場合は、IDA プラグインの [https://github.com/Coldzer0/IDA-For-Delphi](https://github.com/Coldzer0/IDA-For-Delphi) をお勧めします。

IDA で **Alt+F7** を押して Python プラグインを読み込み、プラグインファイルを選択します。

このプラグインはバイナリを実行し、デバッグ開始時に関数名を動的に解決します。デバッグを開始した後、もう一度 Start ボタン（緑色のボタン、または f9）を押すと、実際のコードの冒頭でブレークポイントに到達します。

グラフィカルアプリケーションのボタンを押すと、デバッガーがそのボタンから呼び出された関数内で停止することがあります。

## Golang

通常の Go バイナリでは、[IDAGolangHelper](https://github.com/sibears/IDAGolangHelper) を使うと、IDA でランタイム構造を復元し、関数名を改善できます。**Alt+F7** でその Python プラグインを読み込んでください。

Golang のバイナリをリバースエンジニアリングする必要がある場合は、IDA プラグインの [https://github.com/sibears/IDAGolangHelper](https://github.com/sibears/IDAGolangHelper) をお勧めします。

IDA で **Alt+F7** を押して Python プラグインを読み込み、プラグインファイルを選択します。

これにより、関数名が解決されます。

### <span class="translation-source-anchor" id="recover-metadata-without-the-symbol-table"></span>シンボルテーブルなしでメタデータを復元する

シンボルが削除された Go 実行ファイルでも、プログラムカウンターを関数に対応付けるためにランタイムメタデータが必要です。[GoReSym](https://github.com/mandiant/GoReSym) は、Go ランタイム由来のコードを使用して、`pclntab` や `moduledata` などの構造を検出・解析します。これにより、従来のシンボルテーブルに依存せずに、関数の境界、名前、ソースパス、型、ビルドの詳細を復元できます。<sup>[[9]](#references)[[13]](#references)</sup>

```bash
GoReSym.exe -t -d -p /path/to/sample.exe > goresym.json
```

難読化ツールは、これらの構造を利用可能な状態に保ちながら、復元される名前を置き換えることがある。たとえば Garble は識別子とパッケージパスをハッシュ化し、ビルド情報、モジュール情報、デバッグ情報を削除する。<sup>[[12]](#references)</sup> 難読化されたパッケージのトークンは、そのパッケージに属する関数間で一貫していなければならない。繰り返し現れるトークンで関数をグループ化し、呼び出し先、文字列、API からいずれかのパッケージを推定したうえで、そのパッケージ名をグループ全体に適用する。<sup>[[13]](#references)</sup>

### <span class="translation-source-anchor" id="recover-garble-names-with-goresolver"></span>GoResolver で Garble によって難読化された名前を復元する

[GoResolver](https://github.com/volexity/GoResolver) は、ランタイムシンボルの抽出と、難読化されていない参照用バイナリの生成、制御フローグラフ（CFG）の照合を組み合わせる。次の手順で使用する。<sup>[[10]](#references)[[13]](#references)</sup>

1. **コンパイラのバージョンを特定する。** まず `BuildInfo` と埋め込まれたバージョン文字列を調べる。難読化ツールがそれらを削除している場合は、バイナリに含まれる Go ランタイムの一部を、バージョン別の参照用ランタイムと比較する。Volexity のテストでは、ランタイムの約 `2%` で Go のメジャーバージョンを区別できた。これは経験に基づく最適化として扱い、普遍的なしきい値とは考えない。<sup>[[13]](#references)</sup>
2. **照合用の参照バイナリを構築する。** 特定した Go のバージョン、対象アーキテクチャ、使用されている可能性の高いライブラリに合わせて、難読化されていないバイナリを生成する。ツールチェーンを一致させることで、コンパイラが生成する CFG の差異を減らせる。<sup>[[10]](#references)[[13]](#references)</sup>
3. **関数を比較する。** GoGrapher は関数の CFG を照合し、`0.0` から `1.0` までの正規化スコアを出力する。基本ブロックの照合は、類似する命令の重み付き比較に基づく。信頼度の高い一致からは、ランダム化された関数を難読化されていない実装に対応付けられる。信頼度の低い一致でも、パッケージやモジュールを特定できる場合がある。<sup>[[8]](#references)[[11]](#references)[[13]](#references)</sup>
4. **検証して取り込む。** 提案された名前を呼び出し関係、定数、文字列、副作用で確認してから、IDA または Ghidra 用の GoResolver プラグインで JSON レポートを取り込む。<sup>[[10]](#references)[[13]](#references)</sup>

ツールチェーンをインストールし、抽出とグラフ照合を組み合わせたツールを実行する。<sup>[[10]](#references)</sup>

```bash
python3 -m venv goresolver-env
source goresolver-env/bin/activate
pip install goresolver

# Automatic Go-version detection and reference selection
goresolver resolve -o report.json /path/to/sample.exe

# Override the version/libraries and confidence threshold when known
goresolver resolve -v go1.23.4 -l os/exec net/http \
  -t 0.9 -o report.json /path/to/sample.exe
```

デフォルトの有意な一致とみなすしきい値は `0.9` です。`--extract` と `--graph` のスイッチを使うと各段階を個別に実行できますが、デフォルトでは両方が実行されます。復元されたランタイムメタデータと CFG の証拠が互いを補完するためです。<sup>[[10]](#references)</sup> CFG スコアはヒューリスティックなものです。インライン化、ビルドフラグ、アーキテクチャ、ライブラリのバージョンの違いによってグラフの形状が変わり得るため、確信度の低い名前を無理に付けず、特定できない関数はそのまま残してください。<sup>[[13]](#references)</sup>

### <span class="translation-source-anchor" id="recovering-the-go-string-table"></span>Go の文字列テーブルの復元

Go バイナリでは、リンクされたすべてのパッケージの文字列バイトが、連続した1つのテーブルに配置されます。各エントリは NUL 終端ではなく、ランタイム構造体からはテーブルの先頭アドレスやサイズも分かりません。しかし、コンパイラはオペレーティングシステムやアーキテクチャを問わず、まず長さ、次にアルファベット順でエントリを並べます。そのため、1つのエントリを見つければ、解析者は隣接するエントリをたどり、データへの相互参照を使って文字列をコードに対応付けることができます。<sup>[[15]](#references)</sup>

[GoStringExtractor](https://github.com/volexity/GoStringExtractor) は、IDA Pro と Ghidra でこの作業を自動化します。このプラグインはデータセグメントへの相互参照に依存するため、先に自動解析を完了させてください。デフォルトの起点はランタイム文字列 `entersyscall` です。そこからどちらの方向にもスキャンし、復元した文字列をデータベースに定義して、文字列とそれを参照する関数の対応を JSON としてエクスポートできます。<sup>[[14]](#references)</sup>

参照元の関数が属するパッケージでレポートを絞り込み、アプリケーションやマルウェアのコードと、リンクされたライブラリに由来するノイズを分けてください。この手法では、Garble の `-literals` 変換のような難読化によって元の形が失われた文字列リテラルは復元できません。それでも、難読化されずに残っているランタイム文字列を整理できます。<sup>[[14]](#references)[[15]](#references)</sup>

### <span class="translation-source-anchor" id="recovering-go-runtime-types"></span>Go のランタイム型の復元

Go は、ガベージコレクションなどの機能で使用するランタイム型情報を埋め込みます。ビルド情報が削除されている場合や、逆アセンブラがこのメタデータを解析しない場合、命令が任意のデータアドレスを読み込んでいるように見え、その参照先の領域には型が付かないままになります。メタデータを復元すると、それらのアドレスを読める型参照に変換でき、パッケージが持つ機能も理解しやすくなります。<sup>[[15]](#references)</sup>

[GoResolver](https://github.com/volexity/GoResolver) は、シンボルを抽出し、ランタイム型を解析して JSON レポートにまとめることができます。現在の CLI では `resolve` サブコマンドを使用します。<sup>[[10]](#references)</sup>

```bash
pip install goresolver
goresolver resolve -x -y -o report.json sample_bin.exe
```

`-y`/`--types` オプションを指定すると、型の解析が有効になります。GoResolver の IDA Pro または Ghidra プラグインでレポートをインポートすると、復元された型が定義され、解析データベース内でそれらへの参照が適用されます。この機能で導入されたレポート形式では、`-y` を省略すると、RTTI アドレスと復元された型のメンバーは null のままになります。<sup>[[10]](#references)[[15]](#references)</sup>

GoResolver は、x86、AMD64、ARM、ARM64 の PE、ELF、Mach-O サンプルに対応しているため、同じ手順を Windows、Linux、macOS の Go バイナリに適用できます。<sup>[[10]](#references)</sup>

## <span class="translation-source-anchor" id="compiled-python"></span>コンパイル済み Python

このページでは、ELF/EXE 形式のコンパイル済み Python バイナリから Python コードを取得する方法を説明します。


{{#ref}}
../../generic-methodologies-and-resources/basic-forensic-methodology/specific-software-file-type-tricks/.pyc.md
{{#endref}}

## GBA - Game Boy Advance

GBA ゲームの **バイナリ** を入手した場合、さまざまなツールを使って **エミュレート** や **デバッグ** ができます。

- [**no$gba**](https://problemkaputt.de/gba.htm)（_デバッグ版をダウンロード_） - インターフェース付きのデバッガーを備えています
- [**mgba** ](https://mgba.io)- CLI デバッガーを備えています
- [**gba-ghidra-loader**](https://github.com/pudii/gba-ghidra-loader) - Ghidra プラグイン
- [**GhidraGBA**](https://github.com/SiD3W4y/GhidraGBA) - Ghidra プラグイン

[**no$gba**](https://problemkaputt.de/gba.htm) では、_**Options --> Emulation Setup --> Controls**_ を開くと、Game Boy Advance の **ボタン** を押す方法を確認できます。

![Game Boy Advance のボタン割り当てを示す no$gba の操作設定](<../../images/image (581).png>)

各 **キーには識別用の値** があり、押すとその値が使用されます。

```
A = 1
B = 2
SELECT = 4
START = 8
RIGHT = 16
LEFT = 32
UP = 64
DOWN = 128
R = 256
L = 256
```

この種のプログラムでは、注目すべき点は、**プログラムがユーザー入力をどのように扱うか**です。アドレス **0x4000130** には、よく見られる関数 **KEYINPUT** があります。

![アドレス 0x4000130 で KEYINPUT を参照する GBA バイナリの Ghidra 画面](<../../images/image (447).png>)

上の画像から、この関数が **FUN_080015a8** から呼び出されていることがわかります（アドレス: _0x080015fa_ と _0x080017ac_）。

この関数では、いくつかの初期化処理（重要ではありません）の後に、

```c
void FUN_080015a8(void)

{
  ushort uVar1;
  undefined4 uVar2;
  undefined4 uVar3;
  ushort uVar4;
  int iVar5;
  ushort *puVar6;
  undefined *local_2c;

  DISPCNT = 0x1140;
  FUN_08000a74();
  FUN_08000ce4(1);
  DISPCNT = 0x404;
  FUN_08000dd0(&DAT_02009584,0x6000000,&DAT_030000dc);
  FUN_08000354(&DAT_030000dc,0x3c);
  uVar4 = DAT_030004d8;
```

このコードが見つかりました：

```c
  do {
    DAT_030004da = uVar4; //This is the last key pressed
    DAT_030004d8 = KEYINPUT | 0xfc00;
    puVar6 = &DAT_0200b03c;
    uVar4 = DAT_030004d8;
    do {
      uVar2 = DAT_030004dc;
      uVar1 = *puVar6;
      if ((uVar1 & DAT_030004da & ~uVar4) != 0) {
```

最後の if は、**`uVar4`** が **前回のキー一覧** に含まれ、現在のキーではないことを確認しています。これはボタンを離した状態とも呼ばれます（現在のキーは **`uVar1`** に格納されています）。

```c
        if (uVar1 == 4) {
          DAT_030000d4 = 0;
          uVar3 = FUN_08001c24(DAT_030004dc);
          FUN_08001868(uVar2,0,uVar3);
          DAT_05000000 = 0x1483;
          FUN_08001844(&DAT_0200ba18);
          FUN_08001844(&DAT_0200ba20,&DAT_0200ba40);
          DAT_030000d8 = 0;
          uVar4 = DAT_030004d8;
        }
        else {
          if (uVar1 == 8) {
            if (DAT_030000d8 == 0xf3) {
              DISPCNT = 0x404;
              FUN_08000dd0(&DAT_02008aac,0x6000000,&DAT_030000dc);
              FUN_08000354(&DAT_030000dc,0x3c);
              uVar4 = DAT_030004d8;
            }
          }
          else {
            if (DAT_030000d4 < 8) {
              DAT_030000d4 = DAT_030000d4 + 1;
              FUN_08000864();
              if (uVar1 == 0x10) {
                DAT_030000d8 = DAT_030000d8 + 0x3a;
```

前のコードでは、**uVar1**（**押されたボタンの値**が格納されている場所）をいくつかの値と比較していることがわかります。

- まず、**値 4**（**SELECT** ボタン）と比較します。このチャレンジでは、このボタンを押すと画面がクリアされます
- 次に、値を **8**（**START** ボタン）と比較します。このチャレンジでは、その分岐で入力されたコードが有効かどうかを確認します。
  - この場合、変数 **`DAT_030000d8`** を 0xf3 と比較し、値が同じなら特定のコードを実行します。
- それ以外の場合はすべて、カウンター（`DAT_030000d4`）を確認してインクリメントします。\
  カウンターが 8 未満の間、押されたキーの値が `DAT_030000d8` に加算されます。

したがって、このチャレンジではボタンの値を把握したうえで、**長さが 8 未満で、値の合計が 0xf3 になる組み合わせを押す必要がありました。**

**このチュートリアルの参考資料：** [アーカイブされた Nostalgia チャレンジの解説](https://web.archive.org/web/20220328215728/https://exp.codes/Nostalgia/)。<sup>[[6]](#references)</sup>

## Game Boy


{{#ref}}
https://www.youtube.com/watch?v=VVbRe7wr3G4
{{#endref}}

## <span class="translation-source-anchor" id="courses"></span>講座

- [https://github.com/0xZ0F/Z0FCourse_ReverseEngineering](https://github.com/0xZ0F/Z0FCourse_ReverseEngineering)
- [https://github.com/malrev/ABD](https://github.com/malrev/ABD)（バイナリの難読化解除）

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [CoBRA を使用した MBA 難読化の簡素化](https://blog.trailofbits.com/2026/04/03/simplifying-mba-obfuscation-with-cobra/)
- [2] [Trail of Bits の CoBRA リポジトリ](https://github.com/trailofbits/CoBRA)
- [3] [Rust の文字列を解読する - Pen Test Partners](https://www.pentestpartners.com/security-blog/decoding-rust-strings/)
- [4] [pentestpartners/reverse-engineering - rust-strings](https://github.com/pentestpartners/reverse-engineering/blob/main/rust-strings)
- [5] [pentestpartners/reverse-engineering - RustStrings.py](https://github.com/pentestpartners/reverse-engineering/blob/main/RustStrings.py)
- [6] [Nostalgia - GBA リバースエンジニアリングのチュートリアル（アーカイブ）](https://web.archive.org/web/20220328215728/https://exp.codes/Nostalgia/)
- [7] [AI 支援によるリバースエンジニアリングを阻止する、または少なくとも阻止を試みる](http://blog.quarkslab.com/defeating-ai-assisted-reverse-engineering-or-at-least-trying-to.html)
- [8] [基本ブロックのマッチングに基づく制御フローグラフの比較手法](https://www.ijcse.com/docs/INDJCSE20-11-03-237.pdf)
- [9] [Mandiant GoReSym](https://github.com/mandiant/GoReSym)
- [10] [Volexity GoResolver リポジトリ](https://github.com/volexity/GoResolver)
- [11] [Volexity GoGrapher](https://github.com/volexity/GoGrapher)
- [12] [Garble の難読化メカニズム](https://github.com/burrowers/garble#mechanism)
- [13] [GoResolver：制御フローグラフの類似性を利用して Golang バイナリの難読化を自動的に解除する](https://volexity.com/blog/2025/04/01/goresolver-using-control-flow-graph-similarity-to-deobfuscate-golang-binaries-automatically)
- [14] [Volexity GoStringExtractor リポジトリ](https://github.com/volexity/GoStringExtractor)
- [15] [Go Get 'Em：Volexity の Golang ツール群のアップデート](https://www.volexity.com/blog/2025/08/11/go-get-em-updates-to-volexity-golang-tooling/)
- [16] [REA：あらゆるものをリバースエンジニアリングする](https://github.com/morluto/rea)
- [17] [REA のマネージドコード解析](https://github.com/morluto/rea/blob/main/docs/managed-code-analysis.md)
- [18] [REA の CLI とエビデンスに関するガイド](https://github.com/morluto/rea/blob/main/docs/cli.md)
- [19] [DispatchThis：Binary Ninja で制御フローの平坦化を解除するワークフロー](https://github.com/YungBinary/DispatchThis)
- [20] [eSentire：PaperCut MF のゼロデイ侵入、Java ローダー、Web シェル、AdaptixC2](https://esentire.com/blog/papercut-mf-zero-day-intrusion-java-loader-web-shell-and-adaptixc2-via-cve-2026-82078-and-cve-2026-81578)
- [21] [IDA-Ghidra-bridge の README](https://github.com/oscarsantanaarias/IDA-Ghidra-bridge)
- [22] [IDA ブリッジサーバーの実装](https://github.com/oscarsantanaarias/IDA-Ghidra-bridge/blob/main/ID_Server.py)
- [23] [Ghidra ブリッジサーバーの実装](https://github.com/oscarsantanaarias/IDA-Ghidra-bridge/blob/main/Ghidra_Server.py)
- [24] [Oracle - InetSocketAddress(int) はワイルドカードアドレスにバインドする](https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/net/InetSocketAddress.html)
- [25] [gore：Godot のリバースエンジニアリングツールキット](https://github.com/figurophobia/gore)
- [26] [gore の鍵復元の実装](https://github.com/figurophobia/gore/blob/master/src/keyfind.rs)
- [27] [gore の暗号化された BLOB の形式](https://github.com/figurophobia/gore/blob/master/src/crypto.rs)
- [28] [gore のコマンドと復元の実装](https://github.com/figurophobia/gore/blob/master/src/main.rs)

{{#include ../../banners/hacktricks-training.md}}
