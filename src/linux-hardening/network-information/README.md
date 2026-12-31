# <span class="translation-source-anchor" id="network-information"></span>ネットワーク情報

{{#include ../../banners/hacktricks-training.md}}

ローカルのリスナー、Unixソケット、ネットワークに接続するソフトウェアは、外部スキャンでは見えない経路を公開している場合があります。まず、ホストで待ち受けているサービスと、各エンドポイントを所有するプロセスを確認します。

- [トラフィックキャプチャ、ファイアウォール、送信トラフィックのトリアージ](traffic-capture-and-firewall-egress.md)では、パケットキャプチャ、フィルタリング、プロキシ、接続テストを扱います。
- [IptablesファイアウォールとSuricata IDS/IPS](iptables-and-suricata.md)では、ルールの例、永続化、シグネチャ、インライン検査について説明します。
- [ローカルネットワークとソケットのトリアージ](local-network-and-socket-triage.md)では、ループバックサービス、Unixソケット、コンテナネットワークを扱います。
- [ソケット経由のコマンドインジェクション](socket-command-injection.md)では、公開されたローカルソケット経由で受け付けられるコマンドを扱います。
- Cisco SD-WAN Manager アプライアンスへの足掛かりについては、[vManage のローカル権限昇格](../../network-services-pentesting/cisco-sd-wan-manager-local-privilege-escalation.md)を参照してください。ConfD CLI、REST API、root 所有のインポートパスは、一般的なソケットのトリアージとは別のものです。

また、[ソケットで起動されるサービス](local-network-and-socket-triage.md#socket-activated-services-and-inherited-network-access)も把握してください。デーモンが停止中でも、systemd が保持するリスナー経由で到達できる場合があります。<sup>[[1]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [systemd.socket — ソケットユニットの設定](https://www.freedesktop.org/software/systemd/man/latest/systemd.socket.html)
{{#include ../../banners/hacktricks-training.md}}
