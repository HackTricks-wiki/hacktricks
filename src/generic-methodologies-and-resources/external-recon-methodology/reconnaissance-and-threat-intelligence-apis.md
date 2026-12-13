# <span class="translation-source-anchor" id="reconnaissance-and-threat-intelligence-apis"></span>偵察・脅威インテリジェンス API

{{#include ../../banners/hacktricks-training.md}}

これらのサービスは、偵察、レピュテーション、情報漏えい、または情報補完のワークフローを支援します。API、利用枠、料金、許可される用途は頻繁に変更されます。顧客識別情報や機密データを送信する前に、ベンダーの最新のドキュメントと、作業の実施許可を確認してください。資産探索の手順については、[外部偵察の方法論](README.md)を参照してください。

## <span class="translation-source-anchor" id="project-honey-pot-1"></span>[プロジェクト・ハニー・ポット](https://www.projecthoneypot.org/) <sup>[[1]](#references)</sup>

IP アドレスが不審または悪意のある活動に関連付けられているかどうかを照会します。利用にはアカウントまたは API キーが必要な場合があります。

## [**BotScout**](https://botscout.com/api.htm) <sup>[[2]](#references)</sup>

IP アドレス、ユーザー名、またはメールアドレスが、自動アカウント登録やその他の報告済みボット活動に関連付けられているかどうかを確認します。

## [Hunter](https://hunter.io/) <sup>[[3]](#references)</sup>

業務用メールアドレスを検索・検証し、ドメインに関連する連絡先の傾向を確認します。リクエスト上限と許可される用途については、現在のプランを確認してください。

## [AlienVault OTX](https://otx.alienvault.com/api) <sup>[[4]](#references)</sup>

IP アドレスやドメインに関連する脅威インテリジェンスの指標と活動を検索します。

## [Clearbit](https://dashboard.clearbit.com/) <sup>[[5]](#references)</sup>

メールアドレス、ドメイン、または企業に、利用可能なビジネス／プロフィール情報を付加します。データの網羅性、アクセス、プライバシー上の制約は、現在の製品とプランによって異なります。

## [BuiltWith](https://builtwith.com/) <sup>[[6]](#references)</sup>

ウェブサイトで確認されたテクノロジーを特定し、選択したプランで許可されている場合は、過去のデータや関連データを取得します。

## [FraudGuard](https://fraudguard.io/) <sup>[[7]](#references)</sup>

IP アドレスが不審または悪意のある活動に関連付けられているかどうかを確認します。現在の API プランと利用上限を確認してください。

## [FortiGuard](https://fortiguard.com/) <sup>[[8]](#references)</sup>

ドメイン、URL、または IP アドレスについて、FortiGuard のカテゴリ分類と脅威インテリジェンスを照会します。利用可否はサービスによって異なります。

## [SpamCop](https://www.spamcop.net/) <sup>[[9]](#references)</sup>

IP アドレスが、報告されたスパム活動を理由にリストへ登録されているかどうかを確認します。

## [myWOT](https://www.mywot.com/) <sup>[[10]](#references)</sup>

サービスのコミュニティやその他のシグナルに基づくドメインのレピュテーションを取得します。

## [IPinfo](https://ipinfo.io/) <sup>[[11]](#references)</sup>

IPアドレスの位置情報、ASN、組織、および関連メタデータを取得します。利用枠については現在のプランを確認してください。

## [SecurityTrails](https://securitytrails.com/app/account) <sup>[[12]](#references)</sup>

このプラットフォームでは、過去の名前解決履歴、IPアドレスやネームサーバーに関連付けられたドメイン、および関連レコードなど、DNSやインフラに関する情報を提供します。過去のDNS情報から以前のオリジンアドレスが判明する場合がありますが、CDNを確実に回避できるわけではなく、検証が必要です。

## [FullContact](https://www.fullcontact.com/) <sup>[[13]](#references)</sup>

メールアドレス、ドメイン、または会社名に、入手可能な本人確認情報や企業属性を付加します。個人データは、承認およびプライバシー要件に従って取り扱ってください。

## <span class="translation-source-anchor" id="riskiq--microsoft-defender-threat-intelligence-legacy-transition-14"></span>RiskIQ / Microsoft Defender Threat Intelligence（従来版からの移行） <sup>[[14]](#references)</sup>

RiskIQのPassiveTotal機能は、Microsoft Defender Threat Intelligenceに移行しました。製品へのアクセス、API、および維持されている機能は変更されているため、従来のPassiveTotalに関する想定ではなく、Microsoftの最新ドキュメントを参照してください。

## [Intelligence X](https://intelx.io/) <sup>[[15]](#references)</sup>

サービスのアクセス制御に従って、ドメイン、IPアドレス、メールアドレス、およびインデックス化された過去のデータや漏えいデータを検索できます。

## <span class="translation-source-anchor" id="ibm-x-force-exchange-16"></span>[IBM X-フォース・エクスチェンジ](https://exchange.xforce.ibmcloud.com/) <sup>[[16]](#references)</sup>

IPアドレスやその他の指標を検索し、脅威インテリジェンスやレピュテーションに関するデータを確認できます。

## [GreyNoise](https://viz.greynoise.io/) <sup>[[17]](#references)</sup>

IPアドレスまたは範囲を検索し、インターネットスキャンや一般的なサービスアクティビティの観測情報を確認できます。現在のトライアルおよびコミュニティアクセスの利用条件を確認してください。

## [Shodan](https://www.shodan.io/) <sup>[[18]](#references)</sup>

IPアドレス、ホスト、または検索クエリについて、インターネットスキャン情報やサービス情報を取得します。APIの利用可否はアカウントプランによって異なります。

## [Censys](https://censys.io/) <sup>[[19]](#references)</sup>

ホスト、証明書、ドメイン、およびインターネットサービスのデータセットを検索できます。データモデルとカバレッジはShodanとは異なります。

## <span class="translation-source-anchor" id="grayhatwarfare-bucket-search-20"></span>[GrayHatWarfareのバケット検索](https://buckets.grayhatwarfare.com/) <sup>[[20]](#references)</sup>

キーワードを使って、プロバイダーが公開情報として観測したクラウドストレージのオブジェクトやバケットのインデックスを検索できます。

## [DeHashed](https://www.dehashed.com/data) <sup>[[21]](#references)</sup>

インデックス化された侵害データから、メールアドレス、ユーザー名、ドメイン、および関連レコードを検索できます。承認を得たうえでのみ利用し、侵害データを不必要に露出しないでください。

## [psbdmp](https://psbdmp.ws/) <sup>[[22]](#references)</sup>

インデックス化されたペースト内容を検索し、メールアドレスやその他の語句が含まれているか確認できます。組み込む前に、サービスが現在も利用可能か確認してください。

## [EmailRep](https://emailrep.io/key) <sup>[[23]](#references)</sup>

メールアドレスの評価とリスク情報を取得します。

## <span class="translation-source-anchor" id="ghostproject-historical-24"></span>GhostProject（過去のサービス） <sup>[[24]](#references)</sup>

過去には、流出したメールアドレス／パスワードのデータを検索できるとうたっていました。第三者による取り扱いのリスクが高いサービスとして扱い、利用前にサービスの提供状況、合法性、利用権限を確認してください。

## <span class="translation-source-anchor" id="binaryedge-discontinued-25"></span>BinaryEdge（サービス終了） <sup>[[25]](#references)</sup>

IPアドレスや関連資産に関するインターネットスキャン、露出状況、脅威インテリジェンスのデータを提供していました。現在、サイトはCoalitionの移行案内にリダイレクトされ、APIもリクエストを拒否するため、利用できないものとして扱ってください。

## <span class="translation-source-anchor" id="have-i-been-pwned-26"></span>[自分の情報は漏洩した？](https://haveibeenpwned.com/) <sup>[[26]](#references)</sup>

メールアドレスまたは検証済みドメインが既知のデータ侵害に含まれているかを確認します。別サービスのPwned Passwordsでは、パスワードハッシュを先頭部分で照合します。平文のパスワードが明らかになることは**ありません**。

## <span class="translation-source-anchor" id="have-i-been-ransomed-33"></span>[ランサムウェアの被害に遭いましたか？](https://haveibeenransom.com/) <sup>[[33]](#references)</sup>

メールアドレス、電話番号、ユーザー名、またはドメインが、ランサムウェアのリークデータ、スティーラーログ、またはデータ侵害に含まれているかを確認できます。APIの利用には、有料プランに付属する個人用トークンが必要です。`Authorization: Bearer <token>`として送信してください。

## [Breach House](https://breach.house/) <sup>[[34]](#references)</sup>

リークサイトから収集したランサムウェアやデータ侵害に関する投稿を、各投稿のソースと発見日とともに検索できます。APIアクセスはProfessionalプランに付属しています。トークンは`Authorization: Bearer <token>`に記載するか、`X-API-Key`ヘッダーに含めてください。

### [IP2Location.io](https://www.ip2location.io/) <sup>[[27]](#references)</sup>

IPの位置情報、データセンター、ASN、プロキシ／VPNなどの関連情報を取得します。利用枠は現在のプランによって異なります。

### [IPQuery.io](https://www.ipquery.io/) <sup>[[28]](#references)</sup>
IPの位置情報と、選択されたデータポイントを含むOSINT向けの情報を取得します。商用利用については、最新の利用規約を確認してください。

### [NetAPI](https://netapi.com/) <sup>[[32]](#references)</sup>
ドメイン（レジストラ、登録日と有効期限、ネームサーバー、ホスティングIPと国）またはIPアドレス（そのIPでホストされている他のドメイン）を検索し、ドメインまたはIPが無料の侵害リストに掲載されているかを確認できます。リストの内容は、フィッシングサイトやシンクホール化されたマルウェアドメイン、および過去48時間にハニーポットセンサーを攻撃したアドレスです。ウェブ検索と侵害チェックAPIはアカウント不要ですが、検索機能をAPI経由で利用するには有料プランが必要です。


[DNSDumpster](https://dnsdumpster.com/)はDNS偵察の結果を提供します。<sup>[[29]](#references)</sup>

[Netcraft](https://www.netcraft.com/)はサイト、ホスティング、インターネットインフラに関する情報を提供します。<sup>[[30]](#references)</sup>

[NMMapper](https://www.nmmapper.com/sys/tools/subdomainfinder/)はサブドメインをオンラインで発見するインターフェースを提供します。<sup>[[31]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [プロジェクト・ハニーポット](https://www.projecthoneypot.org/)
- [2] [BotScout API](https://botscout.com/api.htm)
- [3] [Hunter API](https://hunter.io/api-documentation)
- [4] [AlienVault OTX API](https://otx.alienvault.com/api)
- [5] [Clearbit](https://dashboard.clearbit.com/)
- [6] [BuiltWith](https://builtwith.com/)
- [7] [FraudGuard](https://fraudguard.io/)
- [8] [FortiGuard Labs](https://www.fortiguard.com/)
- [9] [SpamCop](https://www.spamcop.net/)
- [10] [信頼の網](https://www.mywot.com/)
- [11] [IPinfo](https://ipinfo.io/)
- [12] [SecurityTrails](https://securitytrails.com/)
- [13] [FullContact](https://www.fullcontact.com/)
- [14] [Microsoft Defender 脅威インテリジェンス](https://learn.microsoft.com/en-us/defender/threat-intelligence/what-is-microsoft-defender-threat-intelligence-defender-ti)
- [15] [Intelligence X](https://intelx.io/)
- [16] [IBM X-Force エクスチェンジ](https://exchange.xforce.ibmcloud.com/)
- [17] [GreyNoise](https://www.greynoise.io/)
- [18] [Shodan](https://www.shodan.io/)
- [19] [Censys](https://censys.com/)
- [20] [GrayHatWarfare](https://buckets.grayhatwarfare.com/)
- [21] [DeHashed](https://www.dehashed.com/)
- [22] [psbdmp](https://psbdmp.ws/)
- [23] [EmailRep](https://emailrep.io/)
- [24] [コーネル大学の研究 — 漏えいした認証情報を確認するためのプロトコル（GhostProjectを含む）](https://rist.tech.cornell.edu/papers/c3.pdf)
- [25] [BinaryEdge](https://www.binaryedge.io/)
- [26] [Have I Been Pwned の API](https://haveibeenpwned.com/API/v3)
- [27] [IP2Location.io](https://www.ip2location.io/)
- [28] [IPQuery](https://www.ipquery.io/)
- [29] [DNSDumpster](https://dnsdumpster.com/)
- [30] [Netcraft](https://www.netcraft.com/)
- [31] [NMMapper サブドメイン検索](https://www.nmmapper.com/sys/tools/subdomainfinder/)
- [32] [NetAPI API ドキュメント](https://netapi.com/help/api/)
- [33] [身代金を要求されたことがありますか？API](https://haveibeenransom.com/howapi)
- [34] [Breach House API ドキュメント](https://breach.house/docs)

{{#include ../../banners/hacktricks-training.md}}
