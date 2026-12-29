# <span class="translation-source-anchor" id="linux-hardening"></span>Linuxの強化

{{#include ../banners/hacktricks-training.md}}

このセクションでは、Linuxホストを調査し、権限境界を理解し、ローカルアクセスを制限する制御を確認します。一般的な評価には、まず[Linuxの基礎](linux-basics/README.md)と[権限昇格チェックリスト](main-system-information/linux-privilege-escalation-checklist.md)を確認し、該当するトピックに進んでください。

- [Linuxの基礎](linux-basics/README.md)：権限昇格の方法、便利なコマンド、環境変数、制限の回避方法。
- [主なシステム情報](main-system-information/README.md)：カーネル、モジュール、sudo、ファイルシステムの動作、jail、権限昇格チェックリスト。
- [ユーザー情報](user-information/README.md)：LinuxのID、グループ、SSHエージェント転送、Active Directoryとの統合。
- [注目すべきファイルと権限](interesting-files-permissions/README.md)：書き込み可能なパス、ケイパビリティ、SUIDの動作、NFS、ワイルドカード展開、SELinux。
- [ネットワーク情報](network-information/README.md)：ローカルサービス、ソケット、ネットワーク関連のエクスプロイト例。
- [ソフトウェア情報](software-information/README.md)：認証モジュールとアプリケーション固有の攻撃対象領域。
- [プロセス、crontab、systemd、D-Bus](processes-crontab-systemd-dbus/README.md)：スケジュール実行とプロセス間通信。
- [コンテナと名前空間](containers-namespaces/README.md)：ランタイム、分離境界、コンテナの強化。
- [AppArmorのポリシー制御ファイルの悪用](containers-namespaces/container-security/protections/apparmor.md#policy-control-files-as-a-privileged-write-primitive)：特権ヘルパーが、ローカルユーザーによって開かれたAppArmor制御ファイルに書き込めるかどうかを評価します。
- [侵害後の対応](post-exploitation/README.md)：認証情報の発見、永続化、ホストレベルでの追加調査手法。

影響を受けるカーネルでは、非特権ユーザーがAppArmorのsecurityfsポリシー制御ファイルを開くことができ、直接の書き込みは拒否されます。特権ヘルパーがそのファイルを標準出力として継承している場合、そのヘルパーによる書き込みで読み込み済みのポリシーを変更できる可能性があります。これは、脆弱なコンテナプロファイルを見つけるだけの場合とは異なるローカル攻撃経路です。テストする前に、ベンダーのカーネルとヘルパーの修正を確認してください。<sup>[[1]](#references)[[2]](#references)</sup>



## <span class="translation-source-anchor" id="incident-response"></span>インシデント対応

稼働中のホストからの証拠収集、ファイルシステムの証拠、システムコールトレースのトリアージには、[Linuxフォレンジック](../generic-methodologies-and-resources/basic-forensic-methodology/linux-forensics.md#choose-by-evidence-or-task)を利用してください。その[eBPFテレメトリとルートキットハンティング](../generic-methodologies-and-resources/basic-forensic-methodology/linux-forensics.md#ebpf-telemetry-and-rootkit-hunting)のセクションでは、BPFプログラムとマップを扱っています。syslog、ジャーナル、auditd、コマンド履歴、USBイベント履歴については、[Linuxログ分析](../generic-methodologies-and-resources/basic-forensic-methodology/linux-log-analysis.md#system-and-authentication-log-files)を利用してください。

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [Qualys CrackArmorの技術アドバイザリ](https://cdn2.qualys.com/advisory/2026/03/10/crack-armor.txt)
- [2] [Ubuntu CrackArmorの脆弱性ナレッジベース](https://ubuntu.com/security/vulnerabilities/crackarmor)
{{#include ../banners/hacktricks-training.md}}
