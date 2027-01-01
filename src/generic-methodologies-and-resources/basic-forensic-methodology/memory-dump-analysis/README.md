# <span class="translation-source-anchor" id="memory-dump-analysis"></span>メモリダンプの分析

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="choose-by-evidence-or-task"></span>証拠またはタスクから選択

すでに取得した証拠に適した分析手順を選ぶか、プラットフォーム別の取得リンクを参照してください。収集の前提条件と制限事項は、各ワークフローに記載されています。

| 証拠または作業 | 最初に見る項目 |
| --- | --- |
| 取得済みのシステムメモリイメージ | [Volatilityの概要](#volatility)と[OSシンボルとプロファイル](volatility-cheatsheet.md#os-profiles) |
| 小容量のクラッシュダンプ | [ミニダンプのクラッシュレポート調査](#mini-dump-crash-report) |
| 稼働中のLinuxシステムからメモリを取得する | [LiMEによる取得、対応するカーネルヘッダー、出力形式](../linux-forensics.md#memory-dump) |
| Androidの物理メモリを取得する | [LiMEによる取得とデバイス／カーネルの前提条件](../android-forensics.md#memory) |
| 対応する旧型Intel Macから物理メモリを取得する | [osxpmemのワークフローと最新macOSの制限事項](../../../macos-hardening/macos-security-and-privilege-escalation/macos-files-folders-and-binaries/macos-memory-dumping.md#dumping-memory-with-osxpmem) |
| macOSのプロセスコアをキャプチャする | [LLDBによるプロセスダンプとアタッチの前提条件](../../../macos-hardening/macos-security-and-privilege-escalation/macos-files-folders-and-binaries/macos-memory-dumping.md#live-process-dumping-with-lldb) |
| macOSのヒープ／VMスナップショットをキャプチャまたは調査する | [`.memgraph`の取得、オフラインでの調査、差分トリアージ](../../../macos-hardening/macos-security-and-privilege-escalation/macos-files-folders-and-binaries/macos-memory-dumping.md#heap--vm-snapshots-with-memgraph) |

## [Volatility](volatility-cheatsheet.md)

**Volatilityは、メモリダンプ分析のためのオープンソースフレームワークです**。このPythonツールは、外部ソースやVMware仮想マシンから取得したダンプを分析し、ダンプのOSプロファイルに基づいてプロセスやパスワードなどのデータを特定します。プラグインで拡張できるため、フォレンジック調査において非常に柔軟に活用できます。<sup>[[1]](#references)[[2]](#references)</sup>

[**こちらのチートシートをご覧ください**](volatility-cheatsheet.md)

## <span class="translation-source-anchor" id="mini-dump-crash-report"></span>ミニダンプのクラッシュレポート

ダンプが小さい場合（数KB、場合によっては数MB程度）、完全なメモリダンプではなく、ミニダンプのクラッシュレポートである可能性があります。<sup>[[3]](#references)</sup>

![Volatility - ミニダンプのクラッシュレポート: Mini DuMPクラッシュレポートと識別された小さなダンプファイル](<../../../images/image (532).png>)

Visual Studioがインストールされていれば、このファイルを開いて、プロセス名、アーキテクチャ、例外の詳細、読み込まれたモジュールなどの基本情報を確認できます。<sup>[[4]](#references)</sup>

![Volatility - ミニダンプのクラッシュレポート: Visual Studioがインストールされていれば、このファイルを開いて、プロセス名、アーキテクチャ、例外情報などの基本情報を確認できます...](<../../../images/image (263).png>)

例外を調べたり、モジュールの逆アセンブリを表示したりすることもできます。<sup>[[4]](#references)</sup>

![Visual Studioのミニダンプのアクションパネル。ネイティブデバッグやシンボルパスの設定などのオプションを表示](<../../../images/image (142).png>)

![ミニダンプ内の例外から取得した命令のVisual Studioでの逆アセンブリ表示](<../../../images/image (610).png>)

いずれにしても、ダンプを詳細に分析するには、Visual Studioは最適なツールではありません。

**開いて**、**IDA**または**Radare**を使って、**詳細に**調べることをお勧めします。

## <span class="translation-source-anchor" id="related-pcap-evidence"></span>関連するPCAPの証拠

pcapファイル内の**マルウェア**を**探し始めましょう**。[**マルウェア解析**](../malware-analysis.md)で紹介されている**ツール**を使ってください。

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [Volatility Framework](https://github.com/volatilityfoundation/volatility)
- [2] [Volatilityの使い方](https://github.com/volatilityfoundation/volatility/wiki/volatility-usage)
- [3] [ミニダンプファイル](https://learn.microsoft.com/en-us/windows/win32/debug/minidump-files)
- [4] [Visual Studioデバッガーでダンプファイルを使用する](https://learn.microsoft.com/en-us/visualstudio/debugger/using-dump-files?view=visualstudio)

{{#include ../../../banners/hacktricks-training.md}}
