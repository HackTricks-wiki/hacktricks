# <span class="translation-source-anchor" id="macos-memory-dumping"></span>macOSのメモリダンプ

{{#include ../../../banners/hacktricks-training.md}}

取得したシステムメモリイメージや小規模なクラッシュダンプには、[クロスプラットフォームのメモリ分析インデックス](../../../generic-methodologies-and-resources/basic-forensic-methodology/memory-dump-analysis/README.md#choose-by-evidence-or-task)を使用してください。このページでは、macOSの取得とプロセス／ヒープの検査をまとめています。

## <span class="translation-source-anchor" id="memory-artifacts"></span>メモリアーティファクト

### <span class="translation-source-anchor" id="swap-files"></span>スワップファイル

`/private/var/vm/swapfile0`などのスワップファイルは、**物理メモリがいっぱいになったときのキャッシュ**として機能します。物理メモリに空きがなくなると、そのデータはスワップファイルに転送され、必要に応じて物理メモリに戻されます。swapfile0、swapfile1などの名前が付いた複数のスワップファイルが存在する場合があります。

### <span class="translation-source-anchor" id="hibernate-image"></span>休止状態イメージ

`/private/var/vm/sleepimage`にあるファイルは、**休止状態モード**で重要な役割を果たします。**OS Xが休止状態になると、メモリのデータがこのファイルに保存されます**。コンピューターを起動すると、システムはこのファイルからメモリデータを読み込み、ユーザーは中断したところから作業を再開できます。

最新のmacOSシステムでは、このファイルは通常暗号化されているため、復元は困難です。

- sleepimageの暗号化が有効かどうかを確認するには、`sysctl vm.swapusage`コマンドを実行します。これにより、ファイルが暗号化されているかどうかを確認できます。

### <span class="translation-source-anchor" id="memory-pressure-logs"></span>メモリプレッシャーのログ

macOSにおけるもう1つのメモリ関連アーティファクトは、**メモリプレッシャーのログ**です。これらのログには、メモリ使用量やメモリプレッシャーのイベントに関する情報が含まれており、システムが時間の経過とともにどのようにメモリを管理したかを把握するのに役立ちます。旧バージョンでは、関連ファイルは`/var/log`に保存されていることがあります。現行バージョンでは、統合ログや診断レポートからもメモリプレッシャー情報を確認できます。

## <span class="translation-source-anchor" id="dumping-memory-with-osxpmem"></span>osxpmemでメモリをダンプする

対応する旧バージョンのmacOSで物理メモリをダンプするには、[**osxpmem**](https://github.com/google/rekall/releases/download/v1.5.1/osxpmem-2.1.post4.zip)を使用できます。

**注**：現在では、これは主に**旧式の手順**です。`osxpmem`はカーネル拡張機能の読み込みに依存しており、[Rekall](https://github.com/google/rekall)プロジェクトはアーカイブされており、最新リリースは**2017**年で、公開されているバイナリは**Intel Mac**を対象としています。現行のmacOS、特に**Apple Silicon**搭載システムでは、最新のカーネル拡張機能に関する制限、SIP、プラットフォーム署名要件により、kextベースの全RAM取得は通常ブロックされます。実際には、最新のシステムではRAM全体のイメージではなく、**プロセス単位のダンプ**を行うことが多くなります。

```bash
#Dump raw format
sudo osxpmem.app/osxpmem --format raw -o /tmp/dump_mem

#Dump aff4 format
sudo osxpmem.app/osxpmem -o /tmp/dump_mem.aff4
```

このエラーが表示された場合：`osxpmem.app/MacPmem.kext failed to load - (libkern/kext) authentication failure (file ownership/permissions); check the system/kernel logs for errors or try kextutil(8)` 次の手順で修正できます：

```bash
sudo cp -r osxpmem.app/MacPmem.kext "/tmp/"
sudo kextutil "/tmp/MacPmem.kext"
#Allow the kext in "Security & Privacy --> General"
sudo osxpmem.app/osxpmem --format raw -o /tmp/dump_mem
```

**その他のエラー**は、「Security & Privacy --> General」で**kextの読み込みを許可**すると解決する場合があります。**許可**してください。

この**ワンライナー**を使って、アプリケーションをダウンロードし、kextを読み込んでメモリをダンプすることもできます：

```bash
sudo su
cd /tmp; wget https://github.com/google/rekall/releases/download/v1.5.1/osxpmem-2.1.post4.zip; unzip osxpmem-2.1.post4.zip; chown -R root:wheel osxpmem.app/MacPmem.kext; kextload osxpmem.app/MacPmem.kext; osxpmem.app/osxpmem --format raw -o /tmp/dump_mem
```

## <span class="translation-source-anchor" id="live-process-dumping-with-lldb"></span>LLDBを使った実行中プロセスのダンプ

**最近のmacOSバージョン**では、通常、物理メモリ全体をイメージ化しようとするより、**特定のプロセス**のメモリをダンプする方法が最も実用的です。

LLDBを使うと、実行中のターゲットからMach-Oコアファイルを保存できます。

```bash
sudo lldb --attach-pid <pid>
(lldb) process save-core /tmp/target.core
```

通常、デフォルトでは**スキニーコア**が作成されます。LLDBにマップ済みのプロセスメモリをすべて含めるには、次のようにします。

```bash
sudo lldb --attach-pid <pid>
(lldb) process save-core /tmp/target-full.core --style full
```

ダンプの前に実行しておくと便利なコマンド：

```bash
# Show loaded images and main binary
(lldb) image list

# Inspect mapped regions and permissions
(lldb) memory region --all

# Dump only one interesting range
(lldb) memory read --force --outfile /tmp/region.bin --binary <start> <end>
```

次の情報を復元することが目的なら、通常はこれで十分です。

- 復号済みの設定データ
- メモリ内のトークン、Cookie、認証情報
- 保存時にのみ保護されている平文の秘密情報
- 展開／JIT／実行時パッチ適用後の、復号済みMach-Oページ

ターゲットが**Hardened Runtime**で保護されている場合、または`taskgated`によってアタッチが拒否される場合、通常は次のいずれかの条件が必要です。

- ターゲットに **`get-task-allow`** が設定されている
- デバッガが適切な**デバッガ用エンタイトルメント**を付与されて署名されている
- 自分が**root**で、ターゲットがHardened Runtimeの対象ではないサードパーティ製プロセスである

タスクポートの取得方法と、それを使ってできることについて詳しくは、こちらを参照してください。

{{#ref}}
../macos-proces-abuse/macos-ipc-inter-process-communication/macos-thread-injection-via-task-port.md
{{#endref}}

### <span class="translation-source-anchor" id="fast-pre-attach-checks"></span>アタッチ前の簡易チェック

LLDB／Fridaに時間をかける前に、ターゲットが現実的に**ダンプ可能**かどうかを手早く確認しましょう。

```bash
# Check entitlements that commonly decide whether an attach will work
codesign -d --entitlements - /Applications/Target.app 2>/dev/null | \
  egrep -A1 'get-task-allow|com.apple.security.cs.debugger'

# Quick view of hardened runtime / code-signing flags
codesign -dvvv /Applications/Target.app 2>&1 | egrep 'Runtime Version|flags='

# Inspect memory layout before deciding between a full core and a selective dump
vmmap <pid>
```

実際には、通常、次のことを意味します。

- **`get-task-allow`** を付けて配布されたサードパーティ製アプリは、LLDBで直接ダンプできることが多く、そのダンプから、アプリがすでにアクセスしたTCC保護対象のデータが明らかになる場合があります。<sup>[[1]](#references)</sup>
- **Hardened**なターゲットでは、`get-task-allow`がない場合、関連するデバッガのエンタイトルメントやポリシー経路を自分で制御できない限り、`root`であってもアタッチが拒否されることがよくあります。
- Hardened Runtimeの対象ではないサードパーティ製プロセスは、`lldb`、`vmmap`、Frida、または独自の`task_for_pid`／`vm_read`リーダーを使うのに、今でも最も適した対象です。

### <span class="translation-source-anchor" id="hunt-dumpable-nested-helpers"></span>ダンプ可能なネストされたヘルパーを探す

公証済みmacOSアプリに関する最近の調査では、メインのGUIバイナリではなく、ネストされたヘルパーに **`get-task-allow`が設定されている**ケースが繰り返し見つかっています。最上位のアプリがHardened Runtimeの対象に見える場合は、あきらめる前に、その**XPCサービス**、**ログイン項目**、**ヘルパーツール**、同梱CLIを列挙してください。

```bash
find /Applications/Target.app -type f -perm -111 -print0 | while IFS= read -r -d '' bin; do
  codesign -d --entitlements - "$bin" 2>/dev/null | grep -q 'get-task-allow' && echo "$bin"
done
```

`get-task-allow`が設定されたネスト実行ファイルは、メインアプリの保護がより強固な場合でも、`lldb`でアタッチしてコアをダンプしたり、独自の`task_for_pid`クライアントでメモリを取得したりするのに、最も手軽な対象であることがよくあります。

## <span class="translation-source-anchor" id="selective-dumps-with-frida-or-userland-readers"></span>Fridaまたはユーザーランドのリーダーによる選択的ダンプ

完全なコアダンプでは情報が多すぎる場合、**読み取り可能な興味深い領域**だけをダンプするほうが、多くの場合高速です。プロセスにアタッチできれば、Fridaは**対象を絞った抽出**に特に便利です。

アプローチの例：

1. 読み取り／書き込み可能な領域を列挙する
2. モジュール、ヒープ、スタック、または匿名メモリで絞り込む
3. 候補となる文字列、キー、protobuf、plist/XMLデータ、または復号済みコード／データを含む領域だけをダンプする

読み取り可能な匿名領域をすべてダンプする、最小限のFridaの例：

```javascript
Process.enumerateRanges({ protection: 'rw-', coalesce: true }).forEach(function (range) {
  try {
    if (range.file) return;
    var dump = range.base.readByteArray(range.size);
    var f = new File('/tmp/' + range.base + '.bin', 'wb');
    f.write(dump);
    f.close();
  } catch (e) {}
});
```

巨大なコアファイルを避け、次のものだけを収集したい場合に便利です。

- 秘密情報を含むアプリのヒープチャンク
- カスタムパッカーやローダーが作成した匿名領域
- 保護属性の変更後のJIT／展開済みコードページ

ダンプ中に対象が**割り当て／解放**を繰り返す場合、不安定な領域には`readByteArray()`よりも、Fridaの **`readVolatile()`** プリミティブを使ってください。速度は遅くなりますが、読み取りの途中でページが読み取り不能になっても、対象プロセスが終了するのを防げます。大規模な取得では、対象内に小さなファイルを何千個も作成する代わりに、`send(..., data)`でチャンクをストリーミングしてコントローラー側で圧縮するほうが、すっきりする場合もあります。

[`readmem`](https://github.com/gdbinit/readmem)のような古いユーザーランドツールもありますが、主に`task_for_pid`/`vm_read`形式の直接ダンプの**ソース参照**として役立つものであり、最新のApple Silicon環境向けには十分に保守されていません。

## <span class="translation-source-anchor" id="heap--vm-snapshots-with-memgraph"></span>`.memgraph`によるヒープ／VMスナップショット

主に**ヒープオブジェクト**、**割り当て元の追跡**、または別のマシンに移せるスナップショットが必要なら、巨大なMach-Oコアよりも`.memgraph`のほうが実用的な場合がよくあります。`leaks`ツールを使えば、実行中のプロセスから生成できます。<sup>[[2]](#references)</sup>

```bash
# Capture a memory graph from a live process
leaks <pid> -outputGraph /tmp/target.memgraph

# Include richer object content when you expect to inspect strings / heap data offline
leaks <pid> -outputGraph /tmp/target-full.memgraph -fullContent
```

その後、標準のAppleツールを使ってオフラインでトリアージします。

```bash
vmmap /tmp/target.memgraph
heap /tmp/target.memgraph
stringdups /tmp/target-full.memgraph
malloc_history /tmp/target.memgraph 0xADDR
```

最小構成の`.memgraph`ではメモリ内容を説明するラベルが省略されるため、`stringdups`を使うことが、`-fullContent`を指定してキャプチャを保存しておく主な理由です。

特に次のような場合に便利です。

- フルコアの代わりに、**小さく共有しやすいスナップショット**が欲しい
- `MallocStackLogging`が有効で、**割り当て時のバックトレース**を確認したい
- すでに**興味深いヒープアドレス**が分かっていて、`malloc_history`を使って調査を広げたい
- ダンプ全体の情報量に見合うか判断する前に、簡単な**VM／ヒープの内訳**を確認したい

### <span class="translation-source-anchor" id="differential-memgraph-triage"></span>差分メモリーグラフのトリアージ

対象の起動方法を制御できる場合は、起動前に**割り当て履歴のログ記録**を有効にしておくと、後続のスナップショットに有用な割り当て／解放のバックトレースが保存されます。

```bash
env MallocStackLoggingNoCompact=1 /path/to/TargetBinary
```

注目する操作の前後でスナップショットを取得し、オフラインで差分を比較します。

```bash
# Baseline before login / decrypt / unpack
leaks <pid> -outputGraph /tmp/pre.memgraph -fullContent -fullStackHistory

# Snapshot after the sensitive action
leaks <pid> -outputGraph /tmp/post.memgraph -fullContent -fullStackHistory

# Show only new leaks introduced after the baseline
leaks /tmp/post.memgraph -diffFrom=/tmp/pre.memgraph

# Walk from roots to one candidate allocation, or filter the whole tree by class / VM type
leaks /tmp/post.memgraph -traceTree 0xADDR
leaks /tmp/post.memgraph -referenceTree='CFData[50k+]'

# Pivot into the preserved stack history at the interesting high-water mark
malloc_history /tmp/post.memgraph -callTree -highWaterMark
```

これは、復号、展開、秘密情報の取得といった段階の後にのみ現れる**認証後のオブジェクト**、**大きな`CFData`バッファー**、または**匿名 VM 領域**を特定する実用的な方法です。

## <span class="translation-source-anchor" id="swift-heavy-targets-swift-inspect"></span>Swift を多用する対象：`swift-inspect`

**Swift ランタイムオブジェクト**内に価値の高いデータを保持するアプリケーションでは、`swift-inspect`が LLDB や Frida を補完する便利なツールになります。まずすべてをダンプする代わりに、実行中のプロセスから特定の Swift ランタイム構造を照会できます。

```bash
# Usually available from the Xcode / Swift toolchain
swift-inspect dump-raw-metadata <pid-or-name>
swift-inspect dump-arrays <pid-or-name>
swift-inspect dump-concurrency <pid-or-name> # Darwin-only
```

次のものを特定するのに便利です。

- 注目データをバッファリングする大きな Swift 配列
- 実行時に読み込まれた型を明らかにするメタデータの割り当て
- より対象を絞ったダンプを行う前の Swift 並行処理の状態（`Task`、アクター、スレッドの関係）

プロセスをすでに調査できる場合の、オブジェクトレベルでのランタイムトリアージについては、[メモリー内オブジェクトに関する専用ページ](../macos-apps-inspecting-debugging-and-fuzzing/objects-in-memory.md)を確認してください。

## <span class="translation-source-anchor" id="quick-triage-notes"></span>クイックトリアージのメモ

- `sysctl vm.swapusage`は、**スワップの使用状況**と、スワップが**暗号化されているか**をすばやく確認する方法として、今でも有効です。
- `sleepimage`は主に**休止状態／セーフスリープ**の調査で引き続き関係しますが、最近のシステムでは一般に保護されているため、信頼できる取得手段ではなく、**確認すべきアーティファクトの入手元**として扱うべきです。
- 最近の macOS リリースでは、起動ポリシー、SIP の状態、kext の読み込みを制御できない限り、**物理メモリー全体のイメージ取得**よりも**プロセス単位のダンプ**のほうが一般に現実的です。

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [get-task-allow を許可するか否か：macOS セキュリティ分析](https://afine.com/to-allow-or-not-to-get-task-allow-that-is-the-question)
- [2] [leaks(1) マニュアルページ](https://keith.github.io/xcode-man-pages/leaks.1.html)

{{#include ../../../banners/hacktricks-training.md}}
