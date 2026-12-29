# <span class="translation-source-anchor" id="network-information"></span>ネットワーク情報

{{#include ../../banners/hacktricks-training.md}}

ローカルのリスナー、Unixソケット、ネットワークに接続するソフトウェアは、外部スキャンでは見えない経路を公開している場合があります。まず、ホストで待ち受けているサービスと、各エンドポイントを所有するプロセスを確認します。

- [トラフィックキャプチャ、ファイアウォール、送信トラフィックのトリアージ](traffic-capture-and-firewall-egress.md)では、パケットキャプチャ、フィルタリング、プロキシ、接続テストを扱います。
- [IptablesファイアウォールとSuricata IDS/IPS](iptables-and-suricata.md)では、ルールの例、永続化、シグネチャ、インライン検査について説明します。
- [ローカルネットワークとソケットのトリアージ](local-network-and-socket-triage.md)では、ループバックサービス、Unixソケット、コンテナネットワークを扱います。
- [ソケット経由のコマンドインジェクション](socket-command-injection.md)では、公開されたローカルソケット経由で受け付けられるコマンドを扱います。
- Cisco SD-WAN Managerアプライアンスへの足がかりについては、[vManageのローカル権限昇格](../../network-services-pentesting/cisco-sd-wan-manager-local-privilege-escalation.md)を参照してください。ConfD CLI、REST API、root所有のインポートパスは、一般的なソケットのトリアージとは別のものです。
{{#include ../../banners/hacktricks-training.md}}
