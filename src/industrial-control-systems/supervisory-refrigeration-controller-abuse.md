# <span class="translation-source-anchor" id="supervisory-refrigeration-controller-abuse"></span>監視用冷凍設備コントローラーの悪用

{{#include ../banners/hacktricks-training.md}}

能動的な評価の前に必要なOTプロセス安全上の前提条件については、[OT/ICSの評価と安全性](README.md#assessment-priorities)を参照してください。

冷凍システムマネージャーは、圧縮機やショーケースのコントローラーを連携させますが、それ自体がショーケースを冷却するわけではありません。したがって、その管理インターフェースへのアクセスは、通常の設定配布を通じて、多数の下位デバイスを制御する手段になり得ます。これは、単一のサーモスタットを変更したり、コンプレッサーを直接駆動したりすることとは異なります。<sup>[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="date-derived-maintenance-code-login"></span>日付から生成される保守コードによるログイン

影響を受けるDanfossのシステムマネージャーでは、別のXMLログインで、アカウントのパスワードの代わりにコントローラーの日付から導出したコードが受け入れられます。<sup>[[1]](#references)[[2]](#references)</sup> SM800およびSC255では、Synacktivは、`eds_only`属性と`quantum_only`属性を`xml_load_file`および`check_authorize`経由で`check_code_of_day`まで追跡しました。同社のアドバイザリでは、`xml.cgi`上の`read_date_time`が認証なしでコントローラーの日付を漏えいさせることも示されています。<sup>[[1]](#references)</sup>ClarotyはAK-SM 800A上で対応する`getauth`経路を発見しましたが、そのトリガー属性は伏せられているため、旧モデルの属性名がそのプラットフォームでも機能すると想定すべきではありません。<sup>[[2]](#references)</sup>

Synacktivは、認証なしの日付照会について次のように記載しています。<sup>[[1]](#references)</sup>

```bash
curl -k -d '<cmd action="read_date_time"/>' https://<controller>/xml.cgi
```

このコードにはデバイス固有の秘密情報がありません。[ファームウェア](../hardware-physical-access/firmware-analysis/)からアルゴリズムを特定すれば、同じ影響を受ける 実装を備えたデバイスで、日付に基づく有効な認証情報を取得できる可能性があります。<sup>[[1]](#references)[[2]](#references)</sup> まずモデルとファームウェアを確認してください。日付の応答だけでは、別のログイン方法が存在することも、セッションを取得したことも証明できません。

## <span class="translation-source-anchor" id="bulk-configuration-and-defrost-heater-abuse"></span>一括設定とデフロストヒーターの悪用

管理者アクセスを取得したら、システムマネージャーに登録されているショーケースコントローラーと、設定配信機能でそれらを一括更新できるかどうかを確認します。ショーケースの設定温度を変更しても、通常は庫内が室温近くまで暖まるにとどまります。周囲温度を超えて加熱するには、ショーケースコントローラーの電気式蒸発器デフロストヒーターが関係します。デフロスト中は冷却が停止し、センサーまたはタイマーでサイクルが終了するまでヒーターが作動します。デフロスト方式、スケジュール、終了温度、制限時間を変更すると、代わりにヒーターを作動し続けさせることができます。マネージャーはこれらの変更を多数のケースに一斉に適用し、関連するアラームを抑制できるため、監視システムへの侵害が店舗全体のプロセス変更につながるおそれがあります。<sup>[[3]](#references)</sup>

これは物理プロセス上の危険であり、稼働中のシステムで安全に実証できる概念実証ではありません。サーマルカットアウトが備わっていればヒーターの動作を制限できる場合がありますが、連続運転によって、もともと劣化していた電気接続部が過熱する可能性はなお残ります。構成と影響の検証は、承認されたラボ内、または運用者のプロセス安全計画に従ってのみ行ってください。<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [Synacktiv - Danfoss System-Managers SM800およびSC255の認証バイパス](https://www.synacktiv.com/sites/default/files/2023-10/synacktiv-danfoss-sm800-sc255-sc355-auth-bypass.pdf)
- [2] [Claroty Team82 - コントローラーを凍結し、食品を解凍する](https://claroty.com/team82/research/freeze-the-controller-defrost-the-food-uncovering-vulnerabilities-in-danfoss-refrigeration-controllers)
- [3] [Pen Test Partners - 冷蔵庫を温めるのに国家レベルの攻撃者は必要ない](https://pentestpartners.com/security-blog/you-dont-need-a-nation-state-to-warm-up-a-fridge)

{{#include ../banners/hacktricks-training.md}}
