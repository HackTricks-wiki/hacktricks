# <span class="translation-source-anchor" id="database-leaks"></span>データベースの情報漏えい

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="data-breach-search-engines"></span>データ侵害検索エンジン

侵害データやレピュテーションデータを検索する際のAPIアクセスとサービス固有の注意事項については、[偵察・脅威インテリジェンスAPIカタログ](reconnaissance-and-threat-intelligence-apis.md)をご覧ください。

- [GreyNoise Visualizer](https://viz.greynoise.io/) - IPアドレスやCIDRを検索し、タグ、CVE、メタデータでスキャナーの活動を照会できます。<sup>[[1]](#references)</sup>
- [DeHashed](https://www.dehashed.com/) - ユーザー名、メールアドレス、IPアドレスなどの条件で漏えいデータを検索できます。監視機能とAPIも利用できます。<sup>[[2]](#references)</sup>
- [Have I Been Pwned?](https://haveibeenpwned.com/) - メールアドレスが既知のデータ侵害やペースト記録に含まれているか確認できます。通知機能とAPIも利用できます。<sup>[[3]](#references)</sup>
- [ScamSearch](https://scamsearch.io/) - プロフィール画像、メールアドレス、ユーザー名、電話番号、暗号資産アドレス、ウェブサイトから、報告された詐欺師の記録を検索できます。<sup>[[4]](#references)</sup>
- [Intelligence X](https://intelx.io/) - メールアドレス、ドメイン、URL、IPアドレス、CIDRなどの条件で、インデックス化された情報源を横断検索できます。<sup>[[5]](#references)</sup>
- [SpyCloud](https://spycloud.com/check-your-exposure/) - 業務用メールアドレスまたはドメインを調べ、漏えいした認証情報、情報窃取マルウェアに感染したID、盗まれたセッションCookieを確認できます。<sup>[[6]](#references)</sup>
- [WeLeakInfo](https://weleakinfo.io/) - ドメイン、名前、メールアドレス、ID、電話番号、IPアドレス、URL、ハッシュを使って、漏えいしたデータベースを検索できます。<sup>[[7]](#references)</sup>
- [BreachDirectory](https://breachdirectory.org/) - メールアドレスまたはユーザー名が侵害されていないか確認できます。
- [LeakCheck](https://leakcheck.io/) - メールアドレス、ユーザー名、電話番号、ハッシュ、ドメインに関する漏えいデータを検索し、新たなデータの登録を監視できます。<sup>[[8]](#references)</sup>
- [Findemail.io](https://findemail.io/) - 指定した企業のメールアドレスを検索できます。
- [Library of Leaks](https://search.libraryofleaks.org/) - 漏えいデータセットを含む公開文書、企業、人物を検索できます。<sup>[[9]](#references)</sup>
- [LeakRadar](https://leakradar.io/) - メールアドレス、ドメイン、または文字列から漏えいした認証情報を検索し、新たな漏えいを監視できます。<sup>[[10]](#references)</sup>
- [InfoStealers](https://infostealers.info/en/info) - 感染端末の情報窃取ログを検索し、新しいデータを監視できます。<sup>[[11]](#references)</sup>
- [Leak-Lookup](https://leak-lookup.com/) - データ侵害を横断検索し、認証情報の漏えいを監視できます。<sup>[[12]](#references)</sup>
- [Scylla.so](https://scylla.so/) - コミュニティ主導のデータベース侵害検索エンジン。
- [Leaked.domains](https://leaked.domains/) - ドメイン、メールアドレス、ユーザー名、パスワード、IPアドレスなどの条件で、漏えいした認証情報や関連記録を検索できます。<sup>[[13]](#references)</sup>
- [WhiteIntel](https://whiteintel.io/) - ダークウェブ上の活動、認証情報の漏えい、情報窃取マルウェアのデータ、ブランドへの言及を監視できます。<sup>[[14]](#references)</sup>
- [PSBDMP](https://psbdmp.ws/) - Pastebinのダンプを検索・監視するプラットフォーム。
- [Have I Been Ransomed?](https://haveibeenransom.com/) - メールアドレス、電話番号、ユーザー名、ドメインがランサムウェアによる漏えいデータ、情報窃取ログ、データ侵害に含まれているか確認できます。APIも利用できます。<sup>[[16]](#references)</sup>
- [Breach House](https://breach.house/) - 漏えいサイトから収集したランサムウェアやデータ侵害に関する投稿を、各投稿の情報源と発見日とともに検索できます。APIも利用できます。<sup>[[17]](#references)</sup>

## <span class="translation-source-anchor" id="tools-to-enumerate-data-leaks"></span>データ漏えいを列挙するツール

- [Leaker](https://github.com/vflame6/leaker) - メールアドレス、ユーザー名、ドメイン、キーワード、電話番号を使って複数のオンラインソースを検索し、受動的に情報漏えいを発見するCLI。<sup>[[15]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [GreyNoise Visualizerの使い方](https://docs.greynoise.io/docs/using-the-greynoise-visualizer)
- [2] [DeHashed](https://www.dehashed.com/)
- [3] [私の情報は漏えいしたことがありますか](https://haveibeenpwned.com/)
- [4] [グローバル詐欺師データベース - ScamSearch](https://scamsearch.io/)
- [5] [Intelligence X](https://intelx.io/)
- [6] [自分の情報漏えいを確認 - SpyCloud](https://spycloud.com/check-your-exposure/)
- [7] [WeLeakInfo](https://weleakinfo.io/)
- [8] [データ侵害検索エンジン - LeakCheck](https://leakcheck.io/)
- [9] [リーク情報ライブラリ](https://search.libraryofleaks.org/)
- [10] [LeakRadar](https://leakradar.io/)
- [11] [OSINT InfoStealers.Info](https://infostealers.info/en/info)
- [12] [Leak-Lookup - データ侵害検索エンジン](https://leak-lookup.com/)
- [13] [Leaked.Domains - ユニバーサル検索](https://leaked.domains/)
- [14] [WhiteIntel - ダークウェブ情報分析・監視プラットフォーム](https://whiteintel.io/)
- [15] [vflame6/leaker](https://github.com/vflame6/leaker)
- [16] [ランサムウェア被害に遭いましたか？ API](https://haveibeenransom.com/howapi)
- [17] [Breach House APIドキュメント](https://breach.house/docs)

{{#include ../../banners/hacktricks-training.md}}
