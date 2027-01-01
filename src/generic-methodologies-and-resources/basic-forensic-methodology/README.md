# <span class="translation-source-anchor" id="basic-forensic-methodology"></span>基本的なフォレンジック手法

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="choose-by-evidence-type"></span>証拠の種類から選ぶ

書籍のナビゲーションにある**デジタルフォレンジック**のセクションを使うか、手元にある証拠に応じた入口を選んでください。以下のセクションからは、プラットフォーム固有のアーティファクトやマルウェア解析にもアクセスできます。

| 証拠または作業 | 最初に見る項目 |
| --- | --- |
| 取得するデバイスまたはディスクイメージ | [イメージの取得と検証](image-acquisition-and-mount.md#acquisition) |
| 調査のためにマウントするイメージ | [イメージのマウントと悪意のあるファイルシステムの取り扱い](image-acquisition-and-mount.md#mount) |
| ライブシステムのメモリを取得する | [プラットフォーム別のメモリ取得の開始点](memory-dump-analysis/README.md#choose-by-evidence-or-task) |
| メモリイメージ | [メモリダンプの解析とVolatility](memory-dump-analysis/README.md#volatility) |
| 小容量のクラッシュダンプ | [ミニダンプのクラッシュレポート調査](memory-dump-analysis/README.md#mini-dump-crash-report) |
| ネットワークキャプチャ | [PCAPの調査と情報抽出](pcap-inspection/README.md#extract-information) |
| Zeekログ | [Zeekの接続ログとDNSログの解析](network-log-analysis.md#connection-durations-counts-and-beacons) |
| Windowsのファイルシステム、アプリケーション、またはレジストリの証拠 | [Windowsアーティファクトカタログ](windows-forensics/README.md#choose-by-evidence-type) |
| Windowsイベントログ（EVTX） | [ログの保存場所、ビューアー、イベント分析](windows-forensics/windows-event-logs.md#log-locations-and-viewers) |
| Linuxのシステム／認証ログと履歴 | [Linuxのログファイルと履歴アーティファクト](linux-log-analysis.md#system-and-authentication-log-files) |
| Linuxのsystemdジャーナルまたは監査記録 | [ジャーナルの保存、オフラインでの検査、フィルタリング](linux-log-analysis.md#systemd-journal-triage-journalctl)；[auditdによる帰属確認とキー指定検索](linux-log-analysis.md#audit-framework-triage-auditd) |
| ファイルの変更またはベースラインの逸脱 | [ファイル整合性監視（FIM）とベースラインの比較](file-integrity-monitoring.md#baseline) |
| 復元したアプリケーションまたはファイル形式のアーティファクト | [ソフトウェアやファイル形式に特化した調査](specific-software-file-type-tricks/README.md) |

## <span class="translation-source-anchor" id="creating-and-mounting-an-image"></span>イメージの作成とマウント


{{#ref}}
../../generic-methodologies-and-resources/basic-forensic-methodology/image-acquisition-and-mount.md
{{#endref}}

## <span class="translation-source-anchor" id="malware-analysis"></span>マルウェア解析

これは**イメージを取得した後に最初に行う必要のある手順ではありません**。ただし、ファイル、ファイルシステムイメージ、メモリイメージ、pcapなどがあれば、これらのマルウェア解析手法を個別に利用できます。そのため、次の**操作を覚えておく**とよいでしょう。


{{#ref}}
malware-analysis.md
{{#endref}}

## <span class="translation-source-anchor" id="inspecting-an-image"></span>イメージの検査

デバイスの**フォレンジックイメージ**を渡された場合は、使用されている**パーティションやファイルシステムの分析**を開始し、興味深い可能性のある**ファイル**（削除済みのものも含む）を**復元**できます。詳しくは次をご覧ください。


{{#ref}}
partitions-file-systems-carving/
{{#endref}}

使用されているOSやプラットフォームによって、調査すべき興味深いアーティファクトは異なります。


{{#ref}}
windows-forensics/
{{#endref}}


{{#ref}}
linux-forensics.md
{{#endref}}


{{#ref}}
docker-forensics.md
{{#endref}}


{{#ref}}
ios-backup-forensics.md
{{#endref}}

ロックされたAndroidデバイス、取得方法、メモリイメージの作成については、[Androidフォレンジック](android-forensics.md)をご覧ください。

## <span class="translation-source-anchor" id="deep-inspection-of-specific-file-types-and-software"></span>特定のファイル形式とソフトウェアの詳細な検査

非常に**疑わしい** **ファイル**がある場合、**ファイル形式と作成に使用されたソフトウェアに応じて**、いくつかの**テクニック**が役立つことがあります。\
役立つテクニックについては、次のページをご覧ください。


{{#ref}}
specific-software-file-type-tricks/
{{#endref}}

データが隠されている可能性のある画像、音声、文書、その他の復元ファイルについては、形式固有の抽出を行う前に[ステガノグラフィのトリアージ手順](../../stego/workflow/README.md#quick-triage-checklist)を使用してください。

特に次のページを紹介しておきます。


{{#ref}}
specific-software-file-type-tricks/browser-artifacts.md
{{#endref}}

## <span class="translation-source-anchor" id="memory-dump-inspection"></span>メモリダンプの検査


{{#ref}}
memory-dump-analysis/
{{#endref}}

## <span class="translation-source-anchor" id="pcap-inspection"></span>Pcapの検査


{{#ref}}
pcap-inspection/
{{#endref}}

## <span class="translation-source-anchor" id="anti-forensic-techniques"></span>**アンチフォレンジック技術**

アンチフォレンジック技術が使われている可能性を念頭に置いてください。


{{#ref}}
anti-forensic-techniques.md
{{#endref}}

## <span class="translation-source-anchor" id="file-integrity-monitoring-and-baselines"></span>ファイル整合性の監視とベースライン


{{#ref}}
file-integrity-monitoring.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>参考資料

{{#include ../../banners/hacktricks-training.md}}
