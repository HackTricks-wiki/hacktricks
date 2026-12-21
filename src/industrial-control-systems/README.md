# <span class="translation-source-anchor" id="industrial-control-systems-hacking"></span>産業用制御システムのハッキング

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="about-this-section"></span>このセクションについて

このセクションでは、産業用制御システム（ICS）の構成要素、アーキテクチャ、プロトコル、およびセキュリティ評価手法を紹介します。ICSは、物理プロセスを監視したり、その状態を変化させたりするプログラム可能なシステムやデバイスを含む、より広範な運用技術（OT）分野の一部です。一般的な例として、監視制御・データ収集（SCADA）システム、分散制御システム（DCS）、プログラマブルロジックコントローラー（PLC）があります。<sup>[[1]](#references)</sup>

こうした環境でのセキュリティ業務では、プロセスの安全性、信頼性、可用性、決定論的な動作、機器のライフサイクルなど、従来のITとは異なる要件を考慮する必要があります。技術的に有効なセキュリティ制御であっても、物理プロセスを妨げる場合は適切とは限りません。そのため、テストや修正はシステム所有者および運用担当者と調整して実施する必要があります。<sup>[[1]](#references)</sup>

侵害や意図しない障害が起きると、生産が停止したり、機器が損傷したり、有害物質が放出されたり、環境に悪影響が及んだりするほか、負傷や人命の損失につながる可能性があります。物理的な影響が生じ得るため、能動的なテストを始める前に、制御対象のプロセスと安全な運転限界を理解することが重要です。<sup>[[1]](#references)</sup>

多くのOT環境では、機器の耐用期間が長く、変更には運用面と安全面のテストが必要なことから、旧式のオペレーティングシステム、アプリケーション、プロトコルが引き続き使われています。一部のプロトコルは、最新の認証や暗号化を備えずに設計されており、ベンダーのサポートや保守時間帯の制約により、パッチ適用が難しい場合があります。直接アップグレードできない場合は、ネットワーク分割、アクセス制御、監視で補完してください。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="assessment-priorities"></span>評価の優先事項

まず、制御対象のプロセス、システム境界、ネットワークトポロジー、資産、データフロー、信頼関係、外部接続を把握します。同じ種類のデバイスでも、拠点によって機能が異なる場合があります。ある環境のアーキテクチャや影響モデルが、別の環境にも当てはまると決めつけないでください。<sup>[[1]](#references)</sup>

可能な場合は、パッシブな探索と既存のエンジニアリング文書を優先してください。能動的なスキャンやエクスプロイトは、作業の安全上の制約、保守時間帯、復旧手順、中止条件を定めた承認済みのテスト計画に従って実施してください。発見事項は、サイバーセキュリティへの影響と、物理プロセスに及ぼす可能性のある影響の両方を評価する必要があります。<sup>[[1]](#references)</sup>

同じアーキテクチャの知識は、資産台帳の作成、ネットワーク分割、監視、インシデント対応、リスクに基づく脆弱性管理などの防御活動にも役立ちます。<sup>[[1]](#references)</sup>

冷蔵ケースに対する監視制御のモデル固有の例については、[日付から生成されるメンテナンスコードを使ったログインと、一括設定／除霜ヒーターの悪用](supervisory-refrigeration-controller-abuse.md)を参照してください。

## <span class="translation-source-anchor" id="protocol-entry-points"></span>プロトコルのエントリーポイント

プロトコル固有のテストについては、「ネットワークサービス」の各章を参照してください。このOTアセスメントの概要を各サービスの確認の代わりにするのではなく、対象で観測されたプロトコルを選択してください。

- [DDS/RTPSのディスカバリーとサービスのなりすまし](../network-services-pentesting/dds-rtps-security.md#ddsrtps-attack-surface)は、ロボティクスやその他のリアルタイムシステムにおける参加者、トピック、サービスゲートウェイの信頼境界を対象としています。
- [Modbus（TCPおよびシリアル版）](../network-services-pentesting/pentesting-modbus.md)では、ファンクションコードとレジスターへのアクセスを扱います。
- [IEC 61850 MMS](../network-services-pentesting/102-pentesting-iec-61850-mms.md)では、MMSサービスと関連するGOOSE/SVトラフィックを扱います。
- [IEC 60870-5-104](../network-services-pentesting/2404-pentesting-iec-60870-5-104.md)では、サービスの列挙と制御ポイントを扱います。
- [DNP3](../network-services-pentesting/20000-pentesting-dnp3.md)では、ファンクションコードと制御の意味を扱います。
- [EtherNet/IP（CIP）](../network-services-pentesting/44818-ethernetip.md)では、デバイス識別とCIPの列挙を扱います。
- [PROFINET IO](../network-services-pentesting/pentesting-profinet.md)では、DCP、RT、CM-RPCを扱います。
- [OPC UA](../network-services-pentesting/4840-pentesting-opc-ua.md)では、産業用データ交換サービスを扱います。
- [BACnet](../network-services-pentesting/47808-udp-bacnet.md)はビルディングオートメーション制御ネットワークをカバーします。

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [NIST SP 800-82 Rev. 3 - 運用技術（OT）セキュリティガイド](https://csrc.nist.gov/pubs/sp/800/82/r3/final)

{{#include ../banners/hacktricks-training.md}}
