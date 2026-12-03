# <span class="translation-source-anchor" id="external-recon-methodology"></span>外部偵察の手法

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="assets-discoveries"></span>資産の発見

その他のOSINTおよびWeb上での発見プロジェクトの分類別リストについては、[サードパーティ製ツールとリソース](../third-party-tools-and-resources.md#osint)を参照してください。

> ある企業に属するものはすべてスコープ内だと言われ、その企業が実際に何を所有しているのかを把握したいと考えているとします。

このフェーズの目的は、**親会社が所有するすべての企業**と、それらの企業の**すべての資産**を特定することです。そのために、次のことを行います。<sup>[[1]](#references)</sup>

1. 親会社による買収を調べます。これにより、スコープ内の企業が分かります。
2. 各企業のASN（存在する場合）を調べます。これにより、各企業が所有するIP範囲が分かります。
3. 逆引きWHOIS検索を使って、最初の項目に関連する他の情報（組織名、ドメインなど）を探します（再帰的に実行できます）。
4. Shodanの`org`や`ssl`のフィルターなど、他の手法を使って他の資産を検索します（`ssl`を使う手法は再帰的に実行できます）。

解決済みサブドメインからHTTPクローリングやポート検出へ引き継ぐ段階的な手順については、[ペネトレーションテストの手法](../pentesting-methodology.md#11-modern-recon-pipeline)を参照してください。

### <span class="translation-source-anchor" id="acquisitions"></span>**買収**

まず、**親会社が所有する他の企業**を把握する必要があります。\
方法の一つは、[https://www.crunchbase.com/](https://www.crunchbase.com)にアクセスして、**検索**で**親会社**を探し、**クリック**して「**買収**」を選ぶことです。そこには、親会社が買収した他の企業が表示されます。\
別の方法として、親会社の**Wikipedia**ページにアクセスし、**買収**について調べます。\
上場企業については、**SEC/EDGARへの提出書類**、**投資家向け広報**のページ、または各国の会社登記簿（例：英国の**Companies House**）を確認してください。\
企業グループ全体の構造や子会社を調べるには、**OpenCorporates**（[https://opencorporates.com/](https://opencorporates.com/)）や**GLEIF LEI**データベース（[https://www.gleif.org/](https://www.gleif.org/)）を試してください。

> さて、これでスコープ内の企業がすべて分かったはずです。それらの資産を見つける方法を確認しましょう。

### <span class="translation-source-anchor" id="asns"></span>**ASN**

自律システム番号（**ASN**）は、**Internet Assigned Numbers Authority（IANA）** が**自律システム**（AS）に割り当てる**一意の番号**です。\
**AS**は**IPアドレス**の**ブロック**で構成され、外部ネットワークへのアクセスに関する明確に定義されたポリシーを持ち、単一の組織によって管理されます。ただし、複数の事業者で構成される場合もあります。

**企業にASNが割り当てられているか**を調べると、**IP範囲**を特定するのに役立ちます。これらのIP内の**ホスト**すべてに対して**脆弱性テスト**を実施し、**スコープ**内のホストを調べ、これらのIP内にある**ドメインを探す**とよいでしょう。\
[https://bgp.he.net/](https://bgp.he.net)または[https://ipinfo.io/](https://ipinfo.io/)で、会社名、IP、ドメインを検索できます。\
**会社の地域によっては、さらに情報を集めるのに次のリンクが役立ちます。** [**AFRINIC**](https://www.afrinic.net) **（アフリカ）、** [**Arin**](https://www.arin.net/about/welcome/region/)**（北米）、** [**APNIC**](https://www.apnic.net) **（アジア）、** [**LACNIC**](https://www.lacnic.net) **（ラテンアメリカ）、** [**RIPE NCC**](https://www.ripe.net) **（ヨーロッパ）。いずれにせよ、有用な情報のほとんどは** useful information **（IP範囲やWhois）** 最初のリンクにすでに掲載されています。

```bash
#You can try "automate" this with amass, but it's not very recommended
amass intel -org tesla
amass intel -asn 8911,50313,394161
```

また、[**BBOT**](https://github.com/blacklanternsecurity/bbot)**の** 
 列挙機能は、スキャンの最後にASNを自動的に集約して要約します。

```bash
bbot -t tesla.com -f subdomain-enum
...
[INFO] bbot.modules.asn: +----------+---------------------+--------------+----------------+----------------------------+-----------+
[INFO] bbot.modules.asn: | AS394161 | 8.244.131.0/24      | 5            | TESLA          | Tesla Motors, Inc.         | US        |
[INFO] bbot.modules.asn: +----------+---------------------+--------------+----------------+----------------------------+-----------+
[INFO] bbot.modules.asn: | AS16509  | 54.148.0.0/15       | 4            | AMAZON-02      | Amazon.com, Inc.           | US        |
[INFO] bbot.modules.asn: +----------+---------------------+--------------+----------------+----------------------------+-----------+
[INFO] bbot.modules.asn: | AS394161 | 8.45.124.0/24       | 3            | TESLA          | Tesla Motors, Inc.         | US        |
[INFO] bbot.modules.asn: +----------+---------------------+--------------+----------------+----------------------------+-----------+
[INFO] bbot.modules.asn: | AS3356   | 8.32.0.0/12         | 1            | LEVEL3         | Level 3 Parent, LLC        | US        |
[INFO] bbot.modules.asn: +----------+---------------------+--------------+----------------+----------------------------+-----------+
[INFO] bbot.modules.asn: | AS3356   | 8.0.0.0/9           | 1            | LEVEL3         | Level 3 Parent, LLC        | US        |
[INFO] bbot.modules.asn: +----------+---------------------+--------------+----------------+----------------------------+-----------+

```

組織のIP範囲は、無料APIの利用枠が限られている[ASNLookup](https://asnlookup.com/)でも確認できます。

### <span class="translation-source-anchor" id="looking-for-vulnerabilities"></span>**脆弱性を探す**

この時点で、**スコープ内のすべての資産**が分かっています。許可されている場合は、すべてのホストに対して**脆弱性スキャナー**（Nessus、OpenVAS、[**Nuclei**](https://github.com/projectdiscovery/nuclei)）を実行できます。\
また、[**ポートスキャン**](../pentesting-network/index.html#discovering-hosts-from-the-outside)を実行したり、Shodan、Censys、**などのサービスを使って** または ZoomEye **を使って**開いているポートを見つけ、**見つかった内容に応じて**稼働している可能性のある各種サービスのペンテスト方法について本書を参照してください。\
**また、デフォルトのユーザー名**と**パスワード** **のリストを用意して、** [https://github.com/x90skysn3k/brutespray](https://github.com/x90skysn3k/brutespray)でサービスへのブルートフォース攻撃を試みるのも有効です。

## <span class="translation-source-anchor" id="domains"></span>ドメイン

> スコープ内の企業とその資産がすべて分かったので、次はスコープ内のドメインを見つけましょう。

_以下で提案する手法ではサブドメインも見つかる可能性があることに注意してください。その情報を軽視してはいけません。_

まず、各企業の**メインドメイン**を特定します。たとえば、_Tesla Inc._ の場合は _tesla.com_ です。

### <span class="translation-source-anchor" id="reverse-dns"></span>**逆引きDNS**

ドメインのIP範囲が分かったら、それらのIPに対して**逆引きDNSルックアップ**を実行し、スコープ内のドメインをさらに見つけられます。対象のDNSサーバー、またはよく知られたDNSサーバー（1.1.1.1、8.8.8.8）を使ってください。

```bash
dnsrecon -r <DNS Range> -n <IP_DNS>   #DNS reverse of all of the addresses
dnsrecon -d facebook.com -r 157.240.221.35/24 #Using facebooks dns
dnsrecon -r 157.240.221.35/24 -n 1.1.1.1 #Using cloudflares dns
dnsrecon -r 157.240.221.35/24 -n 8.8.8.8 #Using google dns
```

これを機能させるには、管理者がPTRを手動で有効にする必要があります。\
この情報には[SecurityTrails](https://securitytrails.com/)も利用できますが、過去のDNSデータを確認するには有料プランが必要です。\
大規模な範囲では、[**massdns**](https://github.com/blechschmidt/massdns)や[**dnsx**](https://github.com/projectdiscovery/dnsx)などのツールを使うと、逆引きルックアップと情報の補完を自動化できます。

### <span class="translation-source-anchor" id="reverse-whois-loop"></span>**逆引きWhois（ループ）**

**whois**では、**組織名**、**住所**、**メールアドレス**、電話番号など、興味深い**情報**を数多く確認できます。さらに興味深いのは、これらの項目を使って**逆引きWhois検索**を行うと、**その企業に関連する資産をさらに見つけられる**ことです（たとえば、同じメールアドレスが登録されている別のWhoisレジストリなど）。\
次のようなオンラインツールを利用できます。

- [https://ip.thc.org/](https://ip.thc.org/) - **無料**（WebおよびAPI）
- [https://viewdns.info/reversewhois/](https://viewdns.info/reversewhois/) - **無料**
- [https://www.reversewhois.io/](https://www.reversewhois.io) - **無料**
- [https://www.whoxy.com/](https://www.whoxy.com) - **無料**のウェブインターフェース。APIは有料。
- [https://reversewhois.domaintools.com/](https://reversewhois.domaintools.com) - 有料
- [https://drs.whoisxmlapi.com/reverse-whois-search](https://drs.whoisxmlapi.com/reverse-whois-search) - 無料ではありません（**検索100回まで無料**）
- [https://www.domainiq.com/](https://www.domainiq.com) - 無料ではありません
- [https://securitytrails.com/](https://securitytrails.com/) - 現在のDNS／サブドメイン情報には無料でAPIを限定利用できます。過去の情報や逆引きには有料プランが必要です。
- [https://whoisfreaks.com/](https://whoisfreaks.com/) - 登録時にAPIクレジット500件分が無料。以降は有料です。

[**DomLink** ](https://github.com/vysecurity/DomLink)を使ってこの作業を自動化できます（Whoxy APIキーが必要です）。\
また、[amass](https://github.com/owasp-amass/amass)を使って逆引きWHOIS情報を自動的に調べることもできます: `amass intel -d tesla.com -whois`

**新しいドメインを見つけるたびに、この手法を使ってさらに多くのドメイン名を見つけられます。**

### <span class="translation-source-anchor" id="trackers"></span>**トラッカー**

2つの異なるページで**同じトラッカーの同じID**が見つかった場合、**両方のページ**は**同じチームによって管理されている**と推測できます。\
たとえば、複数のページで同じ**Google Analytics ID**や**Adsense ID**が見つかる場合です。

これらのトラッカーなどを使って検索できるページやツールがあります:

- [**Udon**](https://github.com/dhn/udon)
- [**BuiltWith**](https://builtwith.com)
- [**Publicwww**](https://publicwww.com)
- [**SpyOnWeb**](https://spyonweb.net/)
- [**StackScan**](https://www.stackscan.com) - ウェブおよびAPIの**有料**サービス（[料金](https://www.stackscan.com/pricing)）。現在、無料プランは案内されていません。トラッカーIDに限らず、配信されているアセットを手がかりに検索できます。スクリプトのパス、自社ホストのバンドル名、アセットの読み込み元ホストなどを指定すると、それを使用するすべてのサイトが返されます

APIは単一ドメインの技術スタックを返すため、候補のアセットが同じ管理下のサイト群に属することの確認に便利です:

```bash
curl -H "Authorization: Bearer $TOKEN" -H "X-Tenant-Id: $WORKSPACE" \
  "https://api.stackscan.com/v1/tech-lookup/domains/lookup?domain=tesla.com"
```

検出された各テクノロジーをカテゴリーとともに返します。アセットを手がかりにした検索は現在ウェブ版のみで、APIではドメインごとの検索が可能です。

### <span class="translation-source-anchor" id="favicon"></span>**ファビコン**

同じファビコンのハッシュを調べることで、対象に関連するドメインやサブドメインを見つけられることをご存じですか？これは[favihash.py](https://github.com/m4ll0k/BBTz/blob/master/favihash.py)という、[@m4ll0k2](https://twitter.com/m4ll0k2)が作成したツールで実現できます。使い方は次のとおりです:

```bash
cat my_targets.txt | xargs -I %% bash -c 'echo "http://%%/favicon.ico"' > targets.txt
python3 favihash.py -f https://target/favicon.ico -t targets.txt -s
```

![ファビコンのハッシュを共有するドメインの発見に使用したFavihashの検索結果](https://www.infosecmatter.com/wp-content/uploads/2020/07/favihash.jpg)

簡単に言うと、favihashを使うと、ターゲットと同じファビコンのアイコンハッシュを持つドメインを見つけられます。

![同じファビコンハッシュを持つドメインの発見に使うfavihashの出力](https://www.infosecmatter.com/wp-content/uploads/2020/07/favihash.jpg)<sup>[[11]](#references)</sup>

既知のファビコンハッシュをShodanやFOFAでのピボットとして使い、同じ技術を使う、外部に公開された他のインスタンスを見つけましょう。<sup>[[5]](#references)</sup>

```bash
shodan search org:"Target" http.favicon.hash:116323821 --fields ip_str,port --separator " " | awk '{print $1":"$2}'
# FOFA
icon_hash="116323821"
```

Webサイトのファビコンハッシュ（ファビコンのバイト列を**Base64エンコード**したものに対するMMH3）の**計算方法**は次のとおりです。

```python
import mmh3
import requests
import codecs

def fav_hash(url):
    response = requests.get(url, timeout=10)
    favicon = codecs.encode(response.content, "base64")
    fhash = mmh3.hash(favicon)
    print(f"{url} : {fhash}")
    return fhash
```

[**httpx**](https://github.com/projectdiscovery/httpx)（`httpx -l targets.txt -favicon`）を使えば、ファビコンハッシュを大規模に取得することもできます。その後、Shodan/Censysでピボットできます。

ファビコンのフィンガープリントは手掛かりとして扱い、周辺のシグナルで検証しましょう。<sup>[[3]](#references)[[4]](#references)</sup>

- **ハッシュは証明ではなく指標として扱いましょう**。MMH3はコンパクトなため、衝突やアイコンの使い回し、意図的な偽装が起こり得ます。
- **`/favicon.ico`以外も調べましょう**。フレームワークやビルド関連のパス、マニフェストファイル、`browserconfig.xml`、`site.webmanifest`、`apple-touch-icon*`、インラインのデータURL、HTMLの`<link rel="icon">`タグを確認します。
- **WAF/SSO/IdPによる制御下でも、静的アセットには引き続きアクセスできる場合があります**。アイコンに直接リクエストを送り、`ETag`、`Last-Modified`、リダイレクト、キャッシュヘッダーを確認しましょう。
- **周辺のシグナルで一致を検証しましょう**。タイトル、HTML/本文のハッシュ、ヘッダー、TLS証明書のサブジェクト/SAN、製品コンポーネント、公開ポートを比較します。
- **HTML/本文のハッシュでクラスタリングしましょう**。テンプレートが一貫していればフィンガープリントの信頼性が高まります。テンプレートが混在していれば、汎用または共有されたアイコンである可能性があります。
- **無関係なシグネチャ、ポート、製品にまたがって同じハッシュが現れる場合は、ハニーポットやプレースホルダーの可能性を考慮しましょう。**
- **判定が難しいターゲットでは、実在するページと存在しないパス（`/_favicon_probe_<8-hex>`など）を比較しましょう**。ホスティング用またはパーキング用の応答が一致する場合、アイコンが共有されている理由を説明できることがあります。
- **ファビコンハッシュを製品やCPEに対応付けたNucleiの検出ルールや公開データセット**を使って、初期トリアージを行いましょう。
- **IPを中心としたカバレッジのギャップに注意しましょう**。CDN経由、SNIルーティング、エニーキャスト、ドメイン限定のサーフェスは、Shodanのようなデータセットに含まれない場合があります。

### <span class="translation-source-anchor" id="copyright--uniq-string"></span>**著作権表示 / 固有の文字列**

Webページ内で、**同じ組織内の異なるWebサイトに共通して含まれていそうな文字列**を探します。**著作権表示の文字列**はそのよい例です。その文字列を**Google**や他の**検索エンジン**、さらには**Shodan**で検索します。`shodan search http.html:"Copyright string"`

### <span class="translation-source-anchor" id="crt-time"></span>**証明書の作成時刻**

次のようなcronジョブを使うのはよくあることです。

```bash
# /etc/crontab
37 13 */10 * * certbot renew --post-hook "systemctl reload nginx"
```

サーバー上のすべての証明書を同時に更新するためです。証明書のタイムスタンプやCertificate Transparencyログ上の位置を関連付けることで、関連するドメインを見つけられる場合があります。<sup>[[6]](#references)</sup>

**Certificate Transparency**ログを直接使う方法もあります。

- [https://crt.sh/](https://crt.sh/)
- [https://sslmate.com/certspotter/](https://sslmate.com/certspotter/)
- [https://search.censys.io/](https://search.censys.io/)
- [https://chaos.projectdiscovery.io/](https://chaos.projectdiscovery.io/) + [**chaos-client**](https://github.com/projectdiscovery/chaos-client)

### <span class="translation-source-anchor" id="mail-dmarc-information"></span>メールのDMARC情報

[https://dmarc.live/info/google.com](https://dmarc.live/info/google.com)のようなウェブサイトや[https://github.com/Tedixx/dmarc-subdomains](https://github.com/Tedixx/dmarc-subdomains)のようなツールを使って、**同じDMARC情報を共有するドメインやサブドメイン**を見つけることができます。\
ほかに便利なサービスとして[**dmarcian**](https://dmarcian.com/)があります。

### <span class="translation-source-anchor" id="passive-takeover"></span>**パッシブテイクオーバー**

放棄されたAレコードは、クラウドプロバイダーがIPアドレスを再割り当てすると到達可能になることがあります。参照されている調査では、インスタンスをプロビジョニングし、そのアドレスをパッシブDNSデータと照合する、機会を利用したワークフローが示されています。テイクオーバーのシナリオをテストする場合は、必ず許可された範囲内でのみ行ってください。<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="other-ways"></span>**その他の方法**

新しいドメインを見つけるたびに、該当する探索の手がかりを繰り返し確認してください。それぞれの結果から、最初のシードだけでは見つからなかった追加の証明書名、パッシブDNSの関連性、ファビコンの一致、組織識別子が明らかになることがあります。<sup>[[9]](#references)[[10]](#references)</sup>

**Shodan**

IP空間を所有する組織の名前はすでに分かっています。その情報を使って、shodanで次のように検索できます。`org:"Tesla, Inc."` 見つかったホストのTLS証明書を確認し、新たに見つかった予期しないドメインがないか調べてください。

メインのウェブページの**TLS証明書**にアクセスして**組織名**を取得し、その名前を、**shodan**が把握しているすべてのウェブページの**TLS証明書**内で、次のフィルターを使って検索できます。`ssl:"Tesla Motors"`。または、[**sslsearch**](https://github.com/HarshVaragiya/sslsearch)のようなツールを使います。

**Assetfinder**

[**Assetfinder** ](https://github.com/tomnomnom/assetfinder)は、メインドメインに**関連するドメイン**や、その**サブドメイン**を探すツールで、とても便利です。

**パッシブDNS／過去のDNS**

パッシブDNSデータは、今も名前解決できる、あるいは乗っ取り可能な**古くて忘れられたレコード**を見つけるのに役立ちます。以下を確認してください。

- [https://securitytrails.com/](https://securitytrails.com/)
- [https://www.domaintools.com/platform](https://www.domaintools.com/platform)
- [https://docs.domaintools.com/dnsdb/](https://docs.domaintools.com/dnsdb/)

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-1"></span>**脆弱性を探す**

[ドメインテイクオーバー](../../pentesting-web/domain-subdomain-takeover.md#domain-takeover)が可能か確認してください。企業が**あるドメインを利用している**ものの、**所有権を失っている**場合があります。（十分に安価であれば）そのドメインを登録し、企業に知らせましょう。

アセット探索ですでに見つけたものとは**異なるIPアドレスを持つドメイン**が見つかった場合、（NessusまたはOpenVASを使って）**基本的な脆弱性スキャン**を実施し、**nmap/masscan/shodan**で[**ポートスキャン**](../pentesting-network/index.html#discovering-hosts-from-the-outside)も行ってください。稼働しているサービスに応じて、この書籍の中から**それらを「攻撃」するためのテクニック**を見つけられます。\
_ドメインが、クライアントの管理下にないIPアドレス上でホストされている場合があり、その場合はスコープ外です。注意してください。_

## <span class="translation-source-anchor" id="subdomains"></span>サブドメイン

> スコープ内の企業、それぞれの企業のすべてのアセット、そして企業に関連するすべてのドメインが分かりました。

見つかった各ドメインについて、考えられるすべてのサブドメインを探す段階です。

> [!TIP]
> ドメインを見つけるためのツールや手法の中には、サブドメインの発見にも役立つものがあることに注意してください。

### **DNS**

**サブドメイン**を**DNS**レコードから取得してみましょう。**ゾーン転送**も試してみましょう（脆弱性がある場合は報告してください）。

```bash
dnsrecon -a -d tesla.com
```

### **OSINT**

サブドメインの発見にとどまらず、インフラ、レピュテーション、漏えい記録、情報の補完を扱うAPIやプラットフォームについては、[偵察・脅威インテリジェンスAPIカタログ](reconnaissance-and-threat-intelligence-apis.md)をご覧ください。

大量のサブドメインを最も手早く取得する方法は、外部ソースを検索することです。最もよく使われる**ツール**は次のとおりです（より良い結果を得るには、APIキーを設定してください）。


- [**BBOT**](https://github.com/blacklanternsecurity/bbot)

```bash
# subdomains
bbot -t tesla.com -f subdomain-enum

# subdomains (passive only)
bbot -t tesla.com -f subdomain-enum -rf passive

# subdomains + port scan + web screenshots
bbot -t tesla.com -f subdomain-enum -m naabu gowitness -n my_scan -o .
```

- [**Amass**](https://github.com/owasp-amass/amass)

```bash
amass enum [-active] [-ip] -d tesla.com
amass enum -d tesla.com | grep tesla.com # To just list subdomains
```

- [**subfinder**](https://github.com/projectdiscovery/subfinder)

```bash
# Subfinder, use -silent to only have subdomains in the output
./subfinder-linux-amd64 -d tesla.com [-silent]
```

- [**findomain**](https://github.com/Findomain/Findomain)

```bash
# findomain, use -silent to only have subdomains in the output
./findomain-linux -t tesla.com [--quiet]
```

- [**OneForAll**](https://github.com/shmilylty/OneForAll/tree/master/docs/en-us)

```bash
python3 oneforall.py --target tesla.com [--dns False] [--req False] [--brute False] run
```

- [**assetfinder**](https://github.com/tomnomnom/assetfinder)

```bash
assetfinder --subs-only <domain>
```

- [**Sudomy**](https://github.com/Screetsec/Sudomy)

```bash
# It requires that you create a sudomy.api file with API keys
sudomy -d tesla.com
```

- [**vita**](https://github.com/junnlikestea/vita)

```
vita -d tesla.com
```

- [**theHarvester**](https://github.com/laramies/theHarvester)

```bash
theHarvester -d tesla.com -b "anubis, baidu, bing, binaryedge, bingapi, bufferoverun, censys, certspotter, crtsh, dnsdumpster, duckduckgo, fullhunt, github-code, google, hackertarget, hunter, intelx, linkedin, linkedin_links, n45ht, omnisint, otx, pentesttools, projectdiscovery, qwant, rapiddns, rocketreach, securityTrails, spyse, sublist3r, threatcrowd, threatminer, trello, twitter, urlscan, virustotal, yahoo, zoomeye"
```

サブドメインの発見に直接特化していなくても、サブドメインの発見に役立つ**その他の興味深いツール/API**もあります。たとえば、次のとおりです。

- [**IP.THC.ORG**](https://ip.thc.org)の無料API

```bash
curl https://ip.thc.org/tesla.com
```

- [**AnubisDBの無料API**](https://github.com/jonluca/Anubis-DB)

```bash
curl https://anubisdb.com/anubis/subdomains/tesla.com | jq -r ".[]"
```

- [**RapidDNS**](https://rapiddns.io)の無料API

```bash
# Get Domains from rapiddns free API
rapiddns(){
 curl -s "https://rapiddns.io/subdomain/$1?full=1" \
  | grep -oE "[\.a-zA-Z0-9-]+\.$1" \
  | sort -u
}
rapiddns tesla.com
```

- [**https://crt.sh/**](https://crt.sh)

```bash
# Get Domains from crt free API
crt(){
 curl -s "https://crt.sh/?q=%25.$1" \
  | grep -oE "[\.a-zA-Z0-9-]+\.$1" \
  | sort -u
}
crt tesla.com
```

- [**gau**](https://github.com/lc/gau)**:** 指定したドメインについて、AlienVaultのOpen Threat Exchange、Wayback Machine、Common Crawlから既知のURLを取得します。

```bash
# Get subdomains from GAUs found URLs
gau --subs tesla.com | cut -d "/" -f 3 | sort -u
```

- [**SubDomainizer**](https://github.com/nsonaniya2010/SubDomainizer) **と** [**subscraper**](https://github.com/Cillian-Collins/subscraper): ウェブを巡回してJSファイルを探し、そこからサブドメインを抽出します。

```bash
# Get only subdomains from SubDomainizer
python3 SubDomainizer.py -u https://tesla.com | grep tesla.com

# Get only subdomains from subscraper, this already perform recursion over the found results
python subscraper.py -u tesla.com | grep tesla.com | cut -d " " -f
```

- [**Shodan**](https://www.shodan.io/)

```bash
# Get info about the domain
shodan domain <domain>
# Get other pages with links to subdomains
shodan search "http.html:help.domain.com"
```

- [**Censysのサブドメイン検索ツール**](https://github.com/christophetd/censys-subdomain-finder)

```bash
export CENSYS_API_ID=...
export CENSYS_API_SECRET=...
python3 censys-subdomain-finder.py tesla.com
```

- [**DomainTrail.py**](https://github.com/gatete/DomainTrail)

```bash
python3 DomainTrail.py -d example.com
```

- [**SecurityTrails**](https://securitytrails.com/)では、現在のDNSおよびサブドメインデータに対する無料APIアクセスが制限付きで提供されています。過去のDNS/IPデータを利用するには、有料プランが必要です。
- [**chaos.projectdiscovery.io**](https://chaos.projectdiscovery.io/#/)
- [**activedns.net**](https://activedns.net/)

このプロジェクトでは、**バグ報奨金プログラムに関連するすべてのサブドメインを無料で提供**しています。このデータには[chaospy](https://github.com/Moaaz-0x/chaospy)を使ってアクセスすることも、あるいはこのプロジェクトで使用されているスコープに[https://github.com/projectdiscovery/public-bugbounty-programs](https://github.com/projectdiscovery/public-bugbounty-programs)アクセスすることもできます。

これらのツールの多くを[https://blog.blacklanternsecurity.com/p/subdomain-enumeration-tool-face-off](https://blog.blacklanternsecurity.com/p/subdomain-enumeration-tool-face-off)で**比較**できます。

### <span class="translation-source-anchor" id="dns-brute-force"></span>**DNSブルートフォース**

あり得るサブドメイン名を使ってDNSサーバーをブルートフォースし、新しい**サブドメイン**を見つけてみましょう。

この作業には、次のような**一般的なサブドメイン用ワードリスト**が必要です。

- [https://gist.github.com/jhaddix/86a06c5dc309d08580a018c66354a056](https://gist.github.com/jhaddix/86a06c5dc309d08580a018c66354a056)
- [https://wordlists-cdn.assetnote.io/data/manual/best-dns-wordlist.txt](https://wordlists-cdn.assetnote.io/data/manual/best-dns-wordlist.txt)
- [https://localdomain.pw/subdomain-bruteforce-list/all.txt.zip](https://localdomain.pw/subdomain-bruteforce-list/all.txt.zip)
- [https://github.com/pentester-io/commonspeak](https://github.com/pentester-io/commonspeak)
- [https://github.com/danielmiessler/SecLists/tree/master/Discovery/DNS](https://github.com/danielmiessler/SecLists/tree/master/Discovery/DNS)

また、信頼できるDNSリゾルバーのIPアドレスも必要です。信頼できるDNSリゾルバーのリストを作成するには、[https://www.wirewiki.com/dns-servers/all.txt](https://www.wirewiki.com/dns-servers/all.txt)からリゾルバーをダウンロードし、[**dnsvalidator**](https://github.com/vortexau/dnsvalidator)を使ってフィルタリングできます。または、こちらを使用できます。[https://raw.githubusercontent.com/trickest/resolvers/main/resolvers-trusted.txt](https://raw.githubusercontent.com/trickest/resolvers/main/resolvers-trusted.txt)

DNSブルートフォースに最もおすすめのツールは次のとおりです。

- [**massdns**](https://github.com/blechschmidt/massdns)：効果的なDNSブルートフォースを初めて実現したツールです。非常に高速ですが、誤検出が発生しやすいです。

```bash
sed 's/$/.domain.com/' subdomains.txt > bf-subdomains.txt
./massdns -r resolvers.txt -w /tmp/results.txt bf-subdomains.txt
grep -E "tesla.com. [0-9]+ IN A .+" /tmp/results.txt
```

- [**gobuster**](https://github.com/OJ/gobuster)：こちらはリゾルバーを1つだけ使うようです。

```
gobuster dns -d mysite.com -t 50 -w subdomains.txt
```

- [**shuffledns**](https://github.com/projectdiscovery/shuffledns)はGoで書かれた`massdns`のラッパーで、アクティブなブルートフォースによる有効なサブドメインの列挙に加え、ワイルドカードを考慮したサブドメインの名前解決や、簡単な入出力に対応しています。

```
shuffledns -d example.com -list example-subdomains.txt -r resolvers.txt
```

- [**puredns**](https://github.com/d3mondev/puredns)：こちらも`massdns`を使用します。

```
puredns bruteforce all.txt domain.com
```

- [**aiodnsbrute**](https://github.com/blark/aiodnsbrute)はasyncioを使って、ドメイン名を非同期にブルートフォースします。

```
aiodnsbrute -r resolvers -w wordlist.txt -vv -t 1024 domain.com
```

### <span class="translation-source-anchor" id="second-dns-brute-force-round"></span>DNSブルートフォースの第2ラウンド

オープンソースの情報収集やブルートフォースでサブドメインを見つけた後、見つかったサブドメインのバリエーションを生成し、さらに多くのサブドメインを探すことができます。この目的には、次のツールが役立ちます。

- [**dnsgen**](https://github.com/AlephNullSK/dnsgen)**：** ドメインとサブドメインを指定すると、組み合わせを生成します。

```bash
cat subdomains.txt | dnsgen -
```

- [**goaltdns**](https://github.com/subfinder/goaltdns)：ドメインとサブドメインを指定すると、組み合わせを生成します。
  - goaltdnsの組み合わせ生成に使う**ワードリスト**は[**こちら**](https://github.com/subfinder/goaltdns/blob/master/words.txt)から入手できます。

```bash
goaltdns -l subdomains.txt -w /tmp/words-permutations.txt -o /tmp/final-words-s3.txt
```

- [**gotator**](https://github.com/Josue87/gotator)**：** ドメインとサブドメインを指定すると、組み合わせを生成します。組み合わせのファイルが指定されていない場合、gotatorは独自のファイルを使用します。

```
gotator -sub subdomains.txt -silent [-perm /tmp/words-permutations.txt]
```

- [**altdns**](https://github.com/infosec-au/altdns)：サブドメインの組み合わせを生成するだけでなく、それらの名前解決も試行できます（ただし、前述のツールを使うほうがよいでしょう）。
  - altdnsの置換候補**ワードリスト**は[**こちら**](https://github.com/infosec-au/altdns/blob/master/words.txt)で入手できます。

```
altdns -i subdomains.txt -w /tmp/words-permutations.txt -o /tmp/asd3
```

- [**dmut**](https://github.com/bp0lr/dmut)：サブドメインの置換、変異、変更を行う別のツールです。このツールは結果を総当たりで検証します（DNSワイルドカードには対応していません）。
  - dmutの置換候補ワードリストは[**こちら**](https://raw.githubusercontent.com/bp0lr/dmut/main/words.txt)で入手できます。

```bash
cat subdomains.txt | dmut -d /tmp/words-permutations.txt -w 100 \
    --dns-errorLimit 10 --use-pb --verbose -s /tmp/resolvers-trusted.txt
```

- [**alterx**](https://github.com/projectdiscovery/alterx)**：** ドメインを基に、指定されたパターンに沿って**新たなサブドメイン名の候補を生成**し、さらに多くのサブドメインの発見を試みます。

#### <span class="translation-source-anchor" id="smart-permutations-generation"></span>スマートな置換候補の生成

- [**regulator**](https://github.com/cramppet/regulator)：検出されたサブドメインから正規表現のようなパターンを学習し、名前解決候補を生成します。<sup>[[8]](#references)</sup>

```bash
python3 main.py adobe.com adobe adobe.rules
make_brute_list.sh adobe.rules adobe.brute
puredns resolve adobe.brute --write adobe.valid
```

- [**subzuf**](https://github.com/elceef/subzuf)**：** _subzuf_ は、非常にシンプルながら効果的なDNS応答誘導型アルゴリズムを組み合わせた、サブドメイン総当たり用のファザーです。カスタマイズしたワードリストや過去のDNS/TLSレコードなど、与えられた入力データセットを活用して、対応するドメイン名を正確に合成します。さらに、DNSスキャン中に収集した情報を基にループ処理で候補を拡張します。

```
echo www | subzuf facebook.com
```

### <span class="translation-source-anchor" id="subdomain-discovery-workflow"></span>**サブドメイン検出のワークフロー**

Trickestのワークフロー例では、OSINT、DNS総当たり、置換候補の生成を組み合わせ、繰り返し実行可能なサブドメイン列挙を行います。<sup>[[9]](#references)[[10]](#references)</sup>

### <span class="translation-source-anchor" id="vhosts--virtual-hosts"></span>**VHost / 仮想ホスト**

サブドメインに属する**1つまたは複数のウェブページ**を持つIPアドレスが見つかった場合、**OSINTソース**でそのIP上のドメインを調べるか、**そのIP上のVHostドメイン名を総当たり**することで、**同じIP上にウェブサイトがある別のサブドメインを探す**ことができます。

#### OSINT

**IPアドレス上のVHostは** [**HostHunter**](https://github.com/SpiderLabs/HostHunter) **や他のAPI**を使って見つけられます。

**総当たり**

ウェブサーバーにサブドメインが隠れている可能性がある場合は、総当たりを試してみましょう。

名前ベースのvhostでは、`Host`ヘッダーをファジングし、ffufの自動キャリブレーションを使ってデフォルトの応答を除外します。<sup>[[2]](#references)</sup>

```bash
ffuf -u http://10.10.10.10 -H "Host: FUZZ.example.com" \
  -w /opt/SecLists/Discovery/DNS/subdomains-top1million-20000.txt -ac
```

```bash
ffuf -c -w /path/to/wordlist -u http://victim.com -H "Host: FUZZ.victim.com"

gobuster vhost -u https://mysite.com -t 50 -w subdomains.txt

wfuzz -c -w /usr/share/wordlists/SecLists/Discovery/DNS/subdomains-top1million-20000.txt --hc 400,404,403 -H "Host: FUZZ.example.com" -u http://example.com -t 100

#From https://github.com/allyshka/vhostbrute
vhostbrute.py --url="example.com" --remoteip="10.1.1.15" --base="www.example.com" --vhosts="vhosts_full.list"

#https://github.com/codingo/VHostScan
VHostScan -t example.com
```

> [!TIP]
> この手法を使えば、内部または隠されたエンドポイントにもアクセスできる場合があります。

### <span class="translation-source-anchor" id="cors-brute-force"></span>**CORSの総当たり**

有効なドメインまたはサブドメインを _**Origin**_ ヘッダーに設定した場合にのみ、_**Access-Control-Allow-Origin**_ ヘッダーを返すページが見つかることがあります。このような状況では、この挙動を利用して新しい**サブドメイン**を**発見**できます。

```bash
ffuf -w subdomains-top1million-5000.txt -u http://10.10.10.208 -H 'Origin: http://FUZZ.crossfit.htb' -mr "Access-Control-Allow-Origin" -ignore-body
```

### <span class="translation-source-anchor" id="buckets-brute-force"></span>**バケットの総当たり**

**サブドメイン**を探す際は、何らかの**バケット**を**指している**かどうかにも注意してください。その場合は[**権限を確認**](https://cloud.hacktricks.wiki/en/pentesting-cloud/aws-security/aws-unauthenticated-enum-access/aws-s3-unauthenticated-enum.html#aws---s3-unauthenticated-enum)してください。\
また、この時点ではスコープ内のすべてのドメインが分かっているはずなので、試しに[**考えられるバケット名を総当たりで調べ、権限を確認しましょう**](https://cloud.hacktricks.wiki/en/pentesting-cloud/aws-security/aws-unauthenticated-enum-access/aws-s3-unauthenticated-enum.html#aws---s3-unauthenticated-enum)。

### <span class="translation-source-anchor" id="monitorization"></span>**モニタリング**

**監視**することで、ドメインの**新しいサブドメイン**が作成されたかどうかを確認できます。[**sublert** ](https://github.com/yassineaboukir/sublert/blob/master/sublert.py)は**Certificate Transparency**ログを監視します。

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-2"></span>**脆弱性を探す**

[**サブドメインテイクオーバー**](../../pentesting-web/domain-subdomain-takeover.md#subdomain-takeover)の可能性を確認しましょう。\
**サブドメイン**が**S3バケット**を参照している場合は、[**権限を確認**](https://cloud.hacktricks.wiki/en/pentesting-cloud/aws-security/aws-unauthenticated-enum-access/aws-s3-unauthenticated-enum.html#aws---s3-unauthenticated-enum)してください。

アセットの探索ですでに見つけたものとは**異なるIPを持つサブドメイン**を見つけた場合は、（NessusまたはOpenVASを使って）**基本的な脆弱性スキャン**を実施し、[**ポートスキャン**](../pentesting-network/index.html#discovering-hosts-from-the-outside)も**nmap/masscan/shodan**で行ってください。稼働しているサービスに応じて、この本の中から**それらを「攻撃」するための手法**を見つけられます。\
_サブドメインが、クライアントの管理下にないIP上でホストされている場合があります。その場合はスコープ外なので注意してください。_

## <span class="translation-source-anchor" id="ips"></span>IPアドレス

初期段階で、**いくつかのIP範囲、ドメイン、サブドメイン**を見つけているかもしれません。\
これらの範囲からすべてのIPアドレスを**集め**、**ドメイン／サブドメインについてはDNSクエリ**を行う時です。

以下のようなサービスを使うと、**ドメインやサブドメインで過去に使われていたIPアドレス**も見つけられます。これらのIPアドレスはまだクライアントが所有している可能性があり、[**CloudFlareのバイパス**](../../network-services-pentesting/pentesting-web/uncovering-cloudflare.md)を見つける手掛かりになる場合もあります。

- [**SecurityTrails**](https://securitytrails.com/)（過去のDNS/IPデータの閲覧には有料プランが必要）

特定のIPアドレスを参照しているドメインは、[**hakip2host**](https://github.com/hakluke/hakip2host)や、[**NetAPI**](https://netapi.com/lookup-ip/)などのオンライン逆引きIP検索ツールでも確認できます。

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-3"></span>**脆弱性を探す**

**CDNに属さないすべてのIPアドレスをポートスキャン**してください（CDNではおそらく興味深いものは見つからないためです）。検出した稼働中のサービスから、**脆弱性を見つけられる**可能性があります。

**ホストのスキャン方法についての**[**ガイド**](../pentesting-network/index.html)**を探す**

## <span class="translation-source-anchor" id="web-servers-hunting"></span>Webサーバーの探索

> すべての企業とそのアセットを見つけ、スコープ内のIP範囲、ドメイン、サブドメインも把握できました。Webサーバーを探す段階です。

前の手順ですでに、見つかったIPアドレスやドメインの**偵察を行っている**でしょう。そのため、**考えられるWebサーバーはすべてすでに見つかっている**かもしれません。まだの場合は、スコープ内のWebサーバーを探すための**手早い方法**をいくつか紹介します。

これは**Webアプリの発見を目的としている**点に注意してください。そのため、（スコープで**許可されている場合**は）**脆弱性スキャン**と**ポートスキャン**も実施してください。

**素早く見つける方法**は、**ウェブ**サーバーに関連する**開放ポート**を使用して [**こちらで確認できます** ](../pentesting-network/index.html#http-port-discovery)。\
Webサーバーを探すのに便利な別のツールとして、[**httprobe**](https://github.com/tomnomnom/httprobe)**、** [**fprobe**](https://github.com/theblackturtle/fprobe)、[**httpx**](https://github.com/projectdiscovery/httpx)があります。ドメインのリストを渡すだけで、ポート80（http）と443（https）への接続を試みます。さらに、ほかのポートも試すよう指定できます。

```bash
cat /tmp/domains.txt | httprobe #Test all domains inside the file for port 80 and 443
cat /tmp/domains.txt | httprobe -p http:8080 -p https:8443 #Check port 80, 443 and 8080 and 8443
```

### <span class="translation-source-anchor" id="screenshots"></span>**スクリーンショット**

対象範囲内にある**すべてのWebサーバー**（会社の**IP**やすべての**ドメイン**、**サブドメイン**）を見つけても、**どこから始めればいいかわからない**かもしれません。そこで、簡単にするため、まずはすべてのサーバーのスクリーンショットを撮ってみましょう。**メインページ**を**見る**だけで、**奇妙な**エンドポイントを見つけられることがあります。そうしたエンドポイントは、より**脆弱**である**可能性が高い**です。

この方法を実行するには、[**EyeWitness**](https://github.com/RedSiege/EyeWitness)、[**HttpScreenshot**](https://github.com/breenmachine/httpscreenshot)、[**Aquatone**](https://github.com/michenriksen/aquatone)、[**Shutter**](https://shutter-project.org/downloads/third-party-packages/)、[**Gowitness**](https://github.com/sensepost/gowitness)、または[**webscreenshot**](https://github.com/maaaaz/webscreenshot)を使えます。

さらに、[**eyeballer**](https://github.com/BishopFox/eyeballer)を使ってすべての**スクリーンショット**を調べ、**脆弱性を含んでいる可能性が高いもの**とそうでないものを判別することもできます。

## <span class="translation-source-anchor" id="public-cloud-assets"></span>パブリッククラウドのアセット

企業に属するクラウドアセットの候補を見つけるには、まず**その企業を特定できるキーワードのリストを用意**します。たとえば、暗号資産関連企業なら、次のような単語を使えます：`"crypto", "wallet", "dao", "<domain_name>", <"subdomain_names">`。

また、**バケット名によく使われる一般的な単語**のワードリストも必要です。

- [https://raw.githubusercontent.com/cujanovic/goaltdns/master/words.txt](https://raw.githubusercontent.com/cujanovic/goaltdns/master/words.txt)
- [https://raw.githubusercontent.com/infosec-au/altdns/master/words.txt](https://raw.githubusercontent.com/infosec-au/altdns/master/words.txt)
- [https://raw.githubusercontent.com/jordanpotti/AWSBucketDump/master/BucketNames.txt](https://raw.githubusercontent.com/jordanpotti/AWSBucketDump/master/BucketNames.txt)

次に、それらの単語から**組み合わせ**を生成します（詳しくは[**第2段階のDNSブルートフォース**](#second-dns-bruteforce-round)を参照してください）。

生成したワードリストを使って、[**cloud_enum**](https://github.com/initstring/cloud_enum)**、** [**CloudScraper**](https://github.com/jordanpotti/CloudScraper)**、** [**cloudlist**](https://github.com/projectdiscovery/cloudlist)、**または** [**S3Scanner**](https://github.com/sa7mon/S3Scanner)などのツールを使えます。

クラウドアセットを探すときは、**AWSのバケットだけでなく、ほかのものも探す**ようにしてください。

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-4"></span>**脆弱性を探す**

**公開バケットや外部に公開されたクラウド関数**などを見つけたら、**アクセスして**、どのような情報が得られるか、また悪用できるかを確認してください。

## <span class="translation-source-anchor" id="emails"></span>メールアドレス

対象範囲内の**ドメイン**と**サブドメイン**があれば、**メールアドレスの検索を始めるために必要なものはほぼ揃っています**。企業のメールアドレスを見つけるのに、私が特に役立つと感じた**API**と**ツール**はこちらです。

- [**theHarvester**](https://github.com/laramies/theHarvester)（APIを使用）
- [**https://hunter.io/**](https://hunter.io/)のAPI（無料版）
- [**https://app.snov.io/**](https://app.snov.io/)のAPI（無料版）
- [**https://minelead.io/**](https://minelead.io/)のAPI（無料版）

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-5"></span>**脆弱性を探す**

メールアドレスは、後で**Webログインや認証サービス（SSHなど）へのブルートフォース攻撃**に役立ちます。また、**フィッシング**にも必要です。さらに、これらのAPIを使うと、メールアドレスの背後にいる**人物についての情報**も得られ、フィッシング攻撃に役立ちます。

## <span class="translation-source-anchor" id="credential-leaks"></span>認証情報の漏洩

**ドメイン**、**サブドメイン**、**メールアドレス**があれば、過去に漏洩した、それらのメールアドレスに紐づく認証情報を探し始めることができます。

- [https://leak-lookup.com](https://leak-lookup.com/account/login)
- [https://www.dehashed.com/](https://www.dehashed.com/)

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-6"></span>**脆弱性を探す**

**有効な漏洩済み**認証情報が見つかれば、非常に簡単に成果を上げられます。

## <span class="translation-source-anchor" id="secrets-leaks"></span>シークレットの漏洩

認証情報の漏洩は、**機密情報が流出して売買された**企業へのハッキングに関係しています。しかし、企業は、情報がこれらのデータベースに含まれていない**別の漏洩**の被害に遭っている可能性もあります。

### <span class="translation-source-anchor" id="github-leaks"></span>GitHubでの漏洩

認証情報やAPIが、**企業**またはその企業で働く**ユーザー**の**公開リポジトリ**から漏洩している可能性があります。\
**ツール** [**Leakos**](https://github.com/carlospolop/Leakos)を使うと、**組織**とその**開発者**の**公開リポジトリ**をすべて**ダウンロード**し、[**gitleaks**](https://github.com/gitleaks/gitleaks)を使って自動的にチェックできます。

**Leakos**は、渡された**URL**から提供されるすべての**テキスト**に対して**gitleaks**を実行するのにも使えます。**ウェブページにもシークレットが含まれている**ことがあるためです。

#### <span class="translation-source-anchor" id="github-dorks"></span>GitHub Dork

組織内を検索するための**GitHub Dork**を探すには、[GitHub Dorkと漏洩のページ](github-leaked-secrets.md)を確認してください。

### <span class="translation-source-anchor" id="pastes-leaks"></span>ペーストサイトでの漏洩

攻撃者や従業員が、**ペーストサイトに会社のコンテンツを公開する**ことがあります。そこに**機密情報**が含まれている場合も、含まれていない場合もありますが、検索してみる価値は十分にあります。\
ツール[**Pastos**](https://github.com/carlospolop/Pastos)を使うと、80以上のペーストサイトを同時に検索できます。

### <span class="translation-source-anchor" id="google-dorks"></span>Googleの検索演算子

昔からある定番のGoogle Dorksは、**公開されるべきではない情報の露出**を見つけるのにいつでも役立ちます。唯一の問題は、[**google-hacking-database**](https://www.exploit-db.com/google-hacking-database)には、手動では実行できないクエリが**何千件も**含まれていることです。そのため、お気に入りの10件を選ぶか、**たとえば** [**Gorks**](https://github.com/carlospolop/Gorks)のようなツールを使って、**すべて実行する**ことができます。

_データベース内のすべてのクエリを通常のGoogleブラウザーで実行しようとするツールは、Googleにすぐにブロックされるため、いつまでたっても終わらないことに注意してください。_

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-7"></span>**脆弱性を探す**

**有効な漏えい**認証情報やAPIトークンを見つけた場合、これは非常に簡単に成果を上げられる方法です。

## <span class="translation-source-anchor" id="public-code-vulnerabilities"></span>公開コードの脆弱性

その企業が**オープンソースコード**を公開しているとわかったら、それを**分析**し、**脆弱性**を探すことができます。

**言語に応じて**使用できる**ツール**は異なります。「[ソースコードレビュー用ツール](../../network-services-pentesting/pentesting-web/code-review-tools.md)」の一覧を参照してください。

**公開リポジトリをスキャン**できる無料サービスもあります。たとえば、次のようなものです。

- [**Snyk**](https://app.snyk.io/)

## <span class="translation-source-anchor" id="pentesting-web-methodology"></span>[**ペネトレーションテストのWeb手法**](../../network-services-pentesting/pentesting-web/index.html)

バグハンターが発見する**脆弱性の大半**は**Webアプリケーション**に存在するため、ここでは**Webアプリケーションのテスト手法**について説明します。また、この情報は[**こちらで確認できます**](../../network-services-pentesting/pentesting-web/index.html)。

また、[**Web自動スキャナーのオープンソースツール**](../../network-services-pentesting/pentesting-web/index.html#automatic-scanners)のセクションについても特に触れておきたいと思います。非常に深刻な脆弱性を見つけてくれると期待すべきではありませんが、初期段階でWebの情報を収集するための**ワークフローに組み込むと便利です。**

## <span class="translation-source-anchor" id="recapitulation"></span>振り返り

> おめでとうございます!ここまでで、**基本的な列挙はすべて**完了しました。もちろん基本的な内容にすぎません。さらに多くの列挙を行うことができます（後ほど、より多くのテクニックを紹介します）。

すでに、次のことができています。

1. スコープ内の**企業**をすべて発見した
2. 企業に属する**資産**をすべて発見した（スコープ内であれば、脆弱性スキャンも実施した）
3. 企業に属する**ドメイン**をすべて発見した
4. 各ドメインの**サブドメイン**をすべて発見した（サブドメイン乗っ取りの可能性はないか？）
5. スコープ内のすべての**IP**（**CDN経由かどうかを問わず**）を特定しました。
6. すべての**Webサーバー**を特定し、それらの**スクリーンショット**を撮影しました（詳しく調べる価値のある、何か不審な点はありますか？）
7. その企業に属する**パブリッククラウド上の潜在的なすべての資産**を特定しました。
8. **メール**、**認証情報の漏えい**、**シークレットの漏えい**。これらを見つければ、**簡単に大きな成果を得られる**可能性があります。
9. **見つけたすべてのWebサイトをペネトレーションテストする**

## <span class="translation-source-anchor" id="full-recon-automatic-tools"></span>**自動化された包括的な偵察ツール**

指定したスコープに対して、提案されている作業の一部を実行するツールは数多くあります。

- [**https://github.com/yogeshojha/rengine**](https://github.com/yogeshojha/rengine)
- [**https://github.com/j3ssie/Osmedeus**](https://github.com/j3ssie/Osmedeus)
- [**https://github.com/six2dez/reconftw**](https://github.com/six2dez/reconftw)
- [**https://github.com/hackerspider1/EchoPwn**](https://github.com/hackerspider1/EchoPwn) - 少し古く、更新されていません



## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [Jason Haddix – バグハンターの手法 v4.0：偵察編](https://www.youtube.com/watch?v=p4JgIu1mceI)
- [2] [0xdf – HTB：Guardian](https://0xdf.gitlab.io/2026/02/28/htb-guardian.html)
- [3] [Aaron Ringo（Bishop Fox）– ファビコンについて：ブラウザーアイコンから攻撃対象領域のインテリジェンスまで](https://bishopfox.com/blog/on-favicons-from-browser-icons-to-attack-surface-intelligence)
- [4] [BishopFox/Favicons](https://github.com/BishopFox/Favicons)
- [5] [Devansh Batham（@Asm0d3us）– favicon.icoを武器化してバグバウンティやOSINTなどに活用する](https://medium.com/@Asm0d3us/weaponizing-favicon-ico-for-bugbounties-osint-and-what-not-ace3c214e139)
- [6] [Arseniy Sharoglazov – 証明書の透明性に対する時間相関攻撃によるドメインの発見](https://swarm.ptsecurity.com/discovering-domains-via-a-time-correlation-attack)
- [7] [Kieran Miyamoto（kmsec.uk）– パッシブ・テイクオーバー：高額なサブドメイン・テイクオーバーキャンペーンの解明と再現](https://kmsec.uk/blog/passive-takeover/)
- [8] [cramppet – Regulator：サブドメイン列挙の独自手法](https://cramppet.github.io/regulator/index.html)
- [9] [Carlos Polop – サブドメインを網羅的に発見するワークフロー、第1部](https://trickest.com/blog/full-subdomain-discovery-using-workflow/)
- [10] [Carlos Polop – 自動化されたTrickestワークフローを使ったサブドメインの総当たりによる網羅的な発見、第2部](https://trickest.com/blog/full-subdomain-brute-force-discovery-using-workflow/)
- [11] [InfoSecMatter – favihashの出力スクリーンショット](https://www.infosecmatter.com/wp-content/uploads/2020/07/favihash.jpg)
{{#include ../../banners/hacktricks-training.md}}
