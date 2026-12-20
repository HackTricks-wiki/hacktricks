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

## <span class="translation-source-anchor" id="supervisory-refrigeration-controller-abuse"></span>冷凍設備の監視制御装置の悪用

冷凍システムマネージャーは、圧縮機やショーケースのコントローラーを連携させますが、それ自体がショーケースを冷却するわけではありません。したがって、その管理インターフェースへのアクセスは、通常の設定配布を通じて、多数の下位デバイスを制御する手段になり得ます。これは、サーモスタットを1台変更したり、圧縮機を直接駆動したりすることとは異なります。<sup>[[3]](#references)[[4]](#references)</sup>

### <span class="translation-source-anchor" id="date-derived-maintenance-code-login"></span>日付から生成される保守コードによるログイン

影響を受けるDanfoss製システムマネージャーでは、代替のXMLログインが、アカウントのパスワードではなく、コントローラーの日付から生成されたコードを受け入れます。<sup>[[2]](#references)[[3]](#references)</sup>SM800およびSC255では、Synacktivは、`eds_only`属性と`quantum_only`属性を、`xml_load_file`および`check_authorize`を経由して`check_code_of_day`まで追跡しました。同社のアドバイザリでは、`read_date_time`を`xml.cgi`で実行すると、認証なしでコントローラーの日付が漏えいすることも示されています。<sup>[[2]](#references)</sup>Clarotyは、AK-SM 800Aにも対応する`getauth`の経路を確認しましたが、トリガー属性は伏せられており、旧モデルの属性名がこのプラットフォームでも機能すると想定すべきではありません。<sup>[[3]](#references)</sup>

Synacktivは、認証不要の日付照会について次のように説明しています。<sup>[[2]](#references)</sup>

```bash
curl -k -d '<cmd action="read_date_time"/>' https://<controller>/xml.cgi
```

このコードにはデバイス固有の秘密情報はありません。[ファームウェア](../hardware-physical-access/firmware-analysis/)からアルゴリズムを復元すれば、同じ影響を受ける 実装を使うデバイスで、日付に基づく有効な認証情報を生成できる可能性があります。<sup>[[2]](#references)[[3]](#references)</sup>まずモデルとファームウェアを確認してください。日付の応答だけでは、別のログイン方法が存在することも、セッションを取得したことも証明できません。

### <span class="translation-source-anchor" id="bulk-configuration-and-defrost-heater-abuse"></span>一括設定とデフロストヒーターの悪用

管理者アクセスを取得したら、システムマネージャーに登録されているショーケースコントローラーと、設定配信機能でそれらを一括更新できるかどうかを確認します。ショーケースの設定温度を変更しても、通常は庫内が室温近くまで暖まるにとどまります。周囲温度を超えて加熱するには、ショーケースコントローラーの電気式蒸発器デフロストヒーターが関係します。デフロスト中は冷却が停止し、センサーまたはタイマーでサイクルが終了するまでヒーターが作動します。デフロスト方式、スケジュール、終了温度、制限時間を変更すると、代わりにヒーターを作動し続けさせることができます。マネージャーから多数のショーケースに変更を配信し、関連アラームを抑制することで、1件の監視システム侵害を店舗全体のプロセス変更へと発展させる可能性があります。<sup>[[4]](#references)</sup>

これは物理プロセス上の危険であり、稼働中のシステムで安全に実証できる概念実証ではありません。サーマルカットアウトが備わっていればヒーターの動作を制限できる場合がありますが、連続運転によって、もともと劣化していた電気接続部が過熱する可能性はなお残ります。設定と影響の検証は、承認済みのラボ、または運用者のプロセス安全計画に従ってのみ実施してください。<sup>[[4]](#references)</sup>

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
- [2] [Synacktiv - Danfoss System-Managers SM800およびSC255の認証バイパス](https://www.synacktiv.com/sites/default/files/2023-10/synacktiv-danfoss-sm800-sc255-sc355-auth-bypass.pdf)
- [3] [Claroty Team82 - コントローラーを停止して、食品を解凍する](https://claroty.com/team82/research/freeze-the-controller-defrost-the-food-uncovering-vulnerabilities-in-danfoss-refrigeration-controllers)
- [4] [Pen Test Partners - 冷蔵庫を温めるのに国家レベルの攻撃者は必要ない](https://pentestpartners.com/security-blog/you-dont-need-a-nation-state-to-warm-up-a-fridge)

{{#include ../banners/hacktricks-training.md}}
