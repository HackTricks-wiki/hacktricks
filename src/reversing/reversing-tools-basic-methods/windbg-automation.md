# <span class="translation-source-anchor" id="windbg-automation-for-targeted-instrumentation"></span>対象を絞った計測のためのWinDbg自動化

{{#include ../../banners/hacktricks-training.md}}

WinDbgとWinDbgXでは、起動時、例外発生時、ブレークポイント発生時にデバッガーコマンドを実行できます。これにより、ファジングやリバースエンジニアリングのセッションで、すべてのイベントごとに手動で停止するのではなく、入力によって実行される経路の前後だけで状態を収集できます。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="start-at-a-useful-exception"></span>有用な例外で開始する

`-c`は、デバッガーが最初にブレークしたときにコマンドを実行します。セットアップ後に再開するには`;g`を追加します。WinDbg Classicを無人実行する場合、`-logo`はコマンドウィンドウをログに記録し、`-Q`はワークスペースの自動保存を無効にし、`-G`は最後のブレークポイントを無視して、対象プロセスの終了時にセッションを終了します。WinDbgXも`-c`を受け付けます。その後、設定済みの起動コマンドが実行されます。<sup>[[1]](#references)[[7]](#references)</sup>

```text
windbg.exe -c "sxd av;g" -logo C:\logs\triage.txt C:\path\target.exe
```

アクセス違反の場合、**`sxe av`は初回の例外でブレークし**、**`sxd av`は初回の例外をスキップして、未処理の2回目の例外でブレークし**、**`sxi av`はどちらの例外も無視します**。この記事の`sxi`/`sxd`の説明はここでは逆になっています。Microsoftの説明では、`sxd`は2回目の例外用フィルター、`sxi`は無視を指定します。初回の例外用コマンドには`-c`を、2回目の例外用コマンドには`-c2`を使います。フィルターが`sxd`だからといって、初回の例外用`-c`ハンドラーが2回目の例外用ハンドラーに変わるわけではありません。有効なフィルターは`sx`で確認します。<sup>[[1]](#references)[[2]](#references)</sup>

```text
sxd -c2 "r;kv;!analyze -v" av
sxe -c "lm" ld
```

1つ目のコマンドは、未処理のアクセス違反に限って、レジスター、スタックトレース、例外の分析情報を収集します。2つ目は、モジュールが読み込まれたときに`lm`を実行します。ブレークポイント（`bp`）、モジュール読み込み（`ld`）、アクセス違反（`av`）の各イベントはライフサイクルが異なるため、デバッガーのブレークポイントを利用する場合は、`bp`を全体的に無視しないでください。<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="gate-expensive-breakpoints-with-a-controlled-trigger"></span>制御可能なトリガーで負荷の高いブレークポイントを有効化する

関心のある処理経路の直前に呼び出せる、スクリプトから見える関数、または入力で制御できる関数を選びます。調査するアロケーター、パーサー、API呼び出しに**アクションブレークポイント**を設定します。`bd`を使ってIDで無効化します。**トリガーブレークポイント**を設定し、そこに付加したコマンドで`be`を使って対象のIDを有効化し、その後`g`で再開します。もう一つの制御可能なトリガーを使えば、再び無効化できます。トリガーを設定する前に`bl`でIDを確認してください。IDはブレークポイントの作成順によって変わります。これにより、低負荷の制御ポイントと高負荷のトレースを分離し、対象のタイミングやヒープレイアウトへの影響を抑えられます。<sup>[[1]](#references)[[3]](#references)[[4]](#references)</sup>

2つのシンボルを解決したら、以下のコマンドパターンを使います。角括弧で囲まれたシンボルと、`bl`で返されるアクションブレークポイントのIDを置き換えてください。IDが0だと決めつけないでください。<sup>[[1]](#references)[[3]](#references)[[4]](#references)</sup>

```text
bp <action-symbol> "r;g"
bl
bd <action-id>
bp <trigger-symbol> "be <action-id>;g"
```

アクションブレークポイントのコマンドでは、`@$ip`と`%y`（シンボル化されたアドレス）を出力し、選択した引数やメモリをダンプしてから続行できます。条件付きブレークポイントが選択した範囲内のポインターだけを記録する場合は、まずその範囲がテスト入力を実際にカバーしているか確認してください。条件が誤っていると、証拠を気づかれないまま取りこぼします。<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="find-a-trigger-with-symbols"></span>シンボルを使ってトリガーを見つける

実装モジュールが不明な場合は、読み込み済みのすべてのモジュールを検索します。`bm`は一致するすべてのシンボルにブレークポイントを設定します。スクリプトから見える関数を呼び出し、どのブレークポイントで停止するかを確認します。たとえば、ソースコードは任意のブラウザープロセスではなく、デバッグ対象のレンダラーで`Math.cos(0)`を実行します。<sup>[[1]](#references)[[5]](#references)</sup>

```text
x *!*math*cos*
bm *edge*!*math*cos* ".printf \"%y called\n\", @$ip;g"
g
```

ヒットによって正確な関数が特定できたら、`lm a <symbol>`でそれを含むイメージを解決し、`? <symbol> - <module>`でモジュール相対オフセットを計算します。WinDbgでは、実行ファイルとDLLに同じ短いモジュール名が表示されることがあります。そのため、別のプロセスでオフセットを使う前にイメージのパスを確認してください。ワイルドカードブレークポイントを特定済みのシンボルに絞り、オーバーヘッドを抑えます。<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="find-a-candidate-without-symbols"></span>シンボルなしで候補を見つける

CorelanのFridaベースの`corelan_trigscan.py`は、選択したプロセスモジュールをスキャンし、浮動小数点、SSE、AVX、三角関数の命令パターンを探します。WinDbgのブレークポイントコマンドを`corelan_trigscan.bps`と、番号付きの小さな`.bps`ファイルに出力します。Pythonと`frida-tools`を使って、対象に**別のデバッガーをアタッチせずに**実行します。その後、同じプロセス／モジュールにWinDbgをアタッチし、扱いやすい数のブレークポイントを読み込みます。<sup>[[1]](#references)[[6]](#references)</sup>

```text
py -3.9-64 corelan_trigscan.py -p msedge.exe -m msedge.dll --min-density 0.5 --min-relevant 50 --min-total 20 --min-trig 1
$$><C:\logs\msedge.dll\corelan_trigscan_0001.bps
```

既知のモジュール相対オフセットについて、出力されたブレークポイントをすべてインポートする前に、次のしきい値を満たすか確認します。<sup>[[1]](#references)[[6]](#references)</sup>

```text
py -3.9-64 corelan_trigscan.py -p msedge.exe -m msedge.dll --min-density 0.15 --min-relevant 8 --min-total 45 --check-offset 00e13dc0 --min-icall 1
```

`--min-density`は関連命令の密度、`--min-relevant`と`--min-total`は命令数の下限を設定し、`--min-trig`は強い三角関数様のシグナルを要求します。既知の関数が見つからない場合は、その**モジュール相対**オフセットを`--check-offset`に渡し、プロローグ、密度、カウント、間接呼び出しを調べます。薄いラッパーは密度が低く、三角関数命令がない場合があります。しきい値を下げ、ラッパーを探す場合は、スクリプトで実際に使えるオプション`--min-icall 1`を指定します（`--min-ical`ではありません）。直接呼び出し先は解析されますが、間接呼び出しのターゲットは確実には追跡できません。生成されるブレークポイントが多く、WinDbgの動作が遅くなる場合は、`--splitsize`の値を小さくしてバッチを分割すると役立ちます。意図した入力でブレークポイントが発火するまでは、候補を検証したことにはなりません。<sup>[[1]](#references)[[6]](#references)</sup>

## <span class="translation-source-anchor" id="small-debugger-programs-and-pykd"></span>小さなデバッガープログラムとPyKD

条件が確実な場合は`.if`を、空白区切りの出力を反復処理するには`.foreach`を、メモリや構造体をたどるには疑似レジスターと`.for`を使います。`.foreach`は列を**保持しません**。可変幅の`lm`出力のようなものは、たとえば入力として適していません。一方、`lm 1m`なら、トークンごとにモジュール名が得られます。推測した条件によって失敗経路が隠れる可能性がある場合は、まずフィルターをかけずにデータを記録してください。<sup>[[1]](#references)</sup>

```text
.foreach (mod { lm 1m }) { .echo ${mod} }
r $t0 = 0
.for ( ; @$t0 < 5 ; r $t0 = @$t0 + 1 ) { .printf "i = %d\n", @$t0 }
```

`as name value`で作成するエイリアスは、型付き変数ではなくテキスト置換です。`al`で一覧表示し、`ad name`で削除できます。また、`${name}`を使うと曖昧さなく展開できます。エイリアスが組み込みコマンドを隠してしまうことがあるため、`bp`、`x`、`r`のような名前は避けてください。ポインター演算には`poi(@$t0)`のようなMASM式が適しています。シンボルがある場合は`@@c++(...)`で型付きフィールドにアクセスでき、構造体のオフセットをハードコードせずに済みます。<sup>[[1]](#references)</sup>

長いコマンド列はコマンドファイルに記述します。`$$><filename`で行を結合して1つのコマンドブロックにし、その後にセミコロンで区切ったデバッガーコマンドを続けられます。複数行の制御構造は不安定な場合があります。各`.if`または`.for`文は1行に収めてください。同じファイルは、起動時に`-c`から呼び出すこともできます。<sup>[[1]](#references)[[8]](#references)</sup>

コマンド言語では扱いにくいロジックに対して、PyKDは型付き構造体、レジスタ、メモリ、デバッガーの出力をPythonに提供します。たとえば、`pykd.typedVar("ntdll!_PEB", pykd.getCurrentProcess())`はPEBのフィールドにアクセスし、`pykd.loadBytes(address, size)`はメモリを読み取り、`pykd.dbgCommand("lm")`は解析用のデバッガー出力を返します。終端されていない可能性のあるデータでは、上限のない文字列読み取りではなく、上限を指定できる`loadChars`/`loadWChars`を使ってください。PyKDの`disasm(address).asm(instruction)`は、そのアドレスに組み立てたバイト列を**書き込む**ため、実行中のプロセスでオペコードを取得する目的で使用する場合は、元のメモリを保存して復元してください。<sup>[[1]](#references)</sup>

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [Corelan: デバッグ - WinDBG(X) の自動化とスクリプト作成 - パート1](https://corelan.be/index.php/2026/04/17/debugging-windbgx-automation-scripting-part-1)
- [2] [Microsoft: sx、sxd、sxe、sxi、sxn、sxr、sx-（例外の設定）](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/sx--sxd--sxe--sxi--sxn--sxr--sx---set-exceptions-)
- [3] [Microsoft: be（ブレークポイントの有効化）](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/be--breakpoint-enable-)
- [4] [Microsoft: bd（ブレークポイントの無効化）](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/bd--breakpoint-disable-)
- [5] [Microsoft: bp、bu、bm（ブレークポイントの設定）](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/bp--bu--bm--set-breakpoint-)
- [6] [Corelan trigscan のソース](https://github.com/corelan/blogposts/blob/main/debugging/scripts/frida/corelan_trigscan.py)
- [7] [Microsoft: WinDbgのコマンドライン オプション](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/windbg-command-line-options)
- [8] [Microsoft: スクリプト ファイルの実行](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/-----------------------a---run-script-file-)
