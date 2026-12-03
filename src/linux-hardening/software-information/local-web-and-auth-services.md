# <span class="translation-source-anchor" id="local-web-and-authentication-services"></span>ローカル Web サービスと認証サービス

{{#include ../../banners/hacktricks-training.md}}

Linux シェルを使うと、プロセスの引数、リスナー、ユニットファイル、設定、ログ、ローカル限定インターフェースなど、Web サービスと認証サービスをホスト側から確認できます。この視点を使って、到達可能なサービスと、実際にそのサービスが使用するアカウントやファイルを結び付けましょう。

## <span class="translation-source-anchor" id="map-the-local-web-stack"></span>ローカル Web スタックをマッピングする

```bash
ss -lntup
ps -eo user,pid,args | grep -E '[a]pache|[n]ginx|[p]hp-fpm|[j]enkins'
systemctl list-units --type=service --state=running 2>/dev/null
find /etc/apache2 /etc/httpd /etc/nginx -maxdepth 3 -type f 2>/dev/null | head -80
```

仮想ホスト名、ドキュメントルート、プロキシのルート、アップロードディレクトリ、PHP の実行設定、認証情報を含む設定ファイルを調べます。ループバックリスナーには、プロキシや SSH トンネル経由でアクセスできる場合があります。ローカルリスナーに対して名前付き仮想ホストをテストするには、意図した `Host` ヘッダーを送信するか、正しいアドレスとポートを指定して `curl --resolve` を使用します。仮想ホストの列挙で、デフォルトの応答には含まれない名前が見つかることもあります。書き込み可能なアップロードディレクトリをコード実行手段とみなす前に、Apache が `.htaccess` による上書きを許可しているか、またアップロード先で PHP を実行できるかを確認します。デプロイされた JavaScript のソースマップから、ソースのパスやクライアント側の秘密情報が漏れる場合があります。見つかった値は手がかりとして扱い、実際にどの権限があるかを検証してください。Web 固有の確認項目については、[Apache](../../network-services-pentesting/pentesting-web/apache.md) と [Nginx](../../network-services-pentesting/pentesting-web/nginx.md) を参照してください。

Apache の [mpm-itk](https://mpm-itk.sesse.net/) では、`AssignUserID` が有効になっていると、仮想ホストを別のユーザーおよびグループとして実行できます。低権限アカウントがそのホストの `DocumentRoot` にスクリプトを書き込める場合、到達可能なルートが実際にそのスクリプトを割り当てられた ID で実行するか確認してください。モジュールが読み込まれていること、実効的な仮想ホスト設定（式による ID 上書きを含む）、ディレクトリへの書き込み・検索権限、スクリプトハンドラー、リスナーへのアクセスを確認します。強調表示されたディレクティブや書き込み可能なディレクトリだけでは、別ユーザーとして実行できる証拠にはなりません。

Web サーバー経由で公開されたホームディレクトリには、稼働中の `.ssh` ディレクトリが非公開でも、SSH ID ファイルのバックアップアーカイブが露出している場合があります。たとえば、[Nostromo の `homedirs_public` 設定](https://www.nazgul.ch/dev/nostromo_man.html)は、ユーザーのホームディレクトリから公開するサブディレクトリを指定します。パスだけで見つかったアーカイブは手がかりにすぎません。サーバーの実効的なマッピング、ローカルでの読み取り可否または HTTP 認可、アーカイブの内容、秘密鍵のパスフレーズ、対応するアカウントが実際にその鍵を受け入れるかを検証してください。通常のホスト列挙では、アーカイブを展開したり、鍵の内容を表示したりしないでください。

権限の高いローカル Web アプリのバックアップは、稼働中のソースにアクセスできない場合でも、認証やファイル読み取りのロジックを明らかにすることがあります。その内容を信頼する前に、バックアップとデプロイ済みのサービスを比較してください。特に、呼び出し元が制御するテキストの後ろに秘密情報とロールフラグを続けて暗号化して Cookie を作成する場合、アプリが決定論的な ECB ブロックを使い、指定したテキストに対して新しい Cookie を返し、さらに、復号した値をエスケープされていない区切り文字で分割するなら、注意して調べる必要があります。[NIST は ECB の独立かつ再現可能なブロック写像について説明しています](https://csrc.nist.gov/news/2022/proposal-to-revise-sp-800-38a)。この性質は選択した入力の比較に利用できる場合がありますが、それだけで高いロールが付与されるわけではありません。この性質は選択した入力の比較に利用できる場合がありますが、それだけで高いロールが付与されるわけではありません。稼働中のルート、セッションの前提条件、正確なパーサーとデータフロー、サービスの実行 ID、さらに別個の特権アクションまたはファイル読み取り経路を確認してください。パッシブなインベントリ調査では、アーカイブの内容を読んだり認証プローブを送信したりせずに、バックアップのメタデータとリスナーの所有者を報告する必要があります。

同じソースレビューの手法は、カスタムのSSHバックエンドインターフェースなど、特権を持つ**非HTTP**ループバックサービスにも適用できます。アクセス可能なソースバックアップに、呼び出し元が指定したファイルパスを受け付けるコマンドが示されている場合は、その認証ゲート、パスの解決方法、さらに解決後のファイルが開かれる前に意図されたディレクトリ配下にあることを検証しているかを確認してください。Goでは、[`filepath.Join`](https://pkg.go.dev/path/filepath#Join)はパスを正規化しますが、その配下にあることまでは保証しません。バックアップが実行中のビルドと一致していること、リスナーに到達できること、権限の低いアカウントでコマンドを使用できること、プロセスが対象を読み取れることを確認してください。読み取り可能なSSHキーを所持していることは、別途ログインポリシーの問題です。アーカイブの内容やキーを抽出して自動出力に含めることなく、ソースアーカイブのパスとサービスの所有者を報告してください。

TCPループバックで待ち受けるPHP-FPMプールは、Webサイトで認証が必要な場合でも、別のローカルアカウントから接続できる可能性があります。[PHPの警告によると、FastCGIに接続できるクライアントは、`auto_prepend_file`などのリクエスト設定を制御できます](https://www.php.net/manual/en/install.fpm.php)。プールの`listen`および`listen.allowed_clients`設定を、実際に待ち受けているリスナー、ワーカーのUID、既存のスクリプトパス、さらに`security.limit_extensions`や`php_admin_value`による制限と照らし合わせて確認してください。プールの設定ファイルには`env[...]`ディレクティブに認証情報が含まれることがあるため、自動インベントリでは内容ではなくパスを報告してください。設定ファイルやポートが存在するだけでは、ユーザーをまたいだ実行経路の証明にはなりません。プロトコルの詳細については[FastCGIガイド](../../network-services-pentesting/9000-pentesting-fastcgi.md)を参照してください。

特権を持つローカルAPIについては、コード実行だけでなく認可も追跡してください。権限の低いアカウントが変更できるデータベースロールによってAPIルートが利用可能になることがありますが、その先の境界はルートの実装によって異なります。たとえば、リクエストのJSONをJavaScriptオブジェクトにマージしてから[`child_process.exec`](https://nodejs.org/api/child_process.html)を呼び出す処理では、[プロトタイプ汚染から実行に至るデータフロー](../../pentesting-web/deserialization/nodejs-proto-prototype-pollution/prototype-pollution-to-rce.md)を確認する必要があります。実際に使われているマージライブラリとバージョン、入力検証、到達可能なルート、プロセスの実行ユーザー、子プロセスのオプションを確認してください。root所有のNodeリスナーや、脆弱な依存関係の名前だけでは、調査の手がかりにとどまります。

ファイルベースのCMSストアには、一般的な`.php`設定ファイル以外の場所に管理者パスワードの検証情報が保存されていることがあります。例として、サイトの`data/database.js`や`data/settings/pass.php`があります。手作業で確認する前にファイルの所有者と読み取り権限を確認し、共有される自動出力にはハッシュを含めないでください。復元可能なアプリケーションのパスワードは、Unixアカウントとは別の権限境界です。パスワードの使い回しが主張されている場合は、該当するアカウントと許可された認証方式で検証してください。

アプリケーションの認証コントローラーには、設定ファイルではなくソースコード内にログインパスワードが直接記述されていることもあります。権限の低いユーザーがデプロイ済みのコントローラーを読み取れる場合は、認証比較処理をローカルで確認し、値を共有される列挙結果に含めないでください。ローカルでの権限昇格を主張する前に、そのコードパスが有効であること、パスワードがアプリケーションで有効であること、さらに別の高権限Unixアカウントが同じパスワードを実際に受け付けることを確認してください。コントローラーのファイル名だけでは、確認の手がかりにすぎません。

Dolibarrは、[設定リファレンス](https://wiki.dolibarr.org/index.php/Configuration_file)にあるように、`htdocs/conf/conf.php`に`dolibarr_main_db_pass`などのデータベース接続設定を保存します。読み取り可能なファイルは認証情報の手がかりになりますが、ローカル権限昇格と判断するには、別途、アカウント間でパスワードが再利用されていることを確認するか、ほかのデータベース権限を確認する必要があります。まずアクセス権を確認し、自動出力に値を表示しないようにしてください。

GitLabのLinuxパッケージでは、通常、設定ファイルは`/etc/gitlab/gitlab.rb`ですが、デプロイ環境によっては、ほかの場所にも読み取り可能なコピーが残されていることがあります。[GitLabのドキュメント](https://docs.gitlab.com/omnibus/settings/smtp/)によると、このファイルには`gitlab_rails['smtp_password']`が含まれる場合があります。ただし、暗号化されたSMTP設定では、パスワードが平文ファイルの外部に保存されていることがあります。読み取り可能な設定ファイルは認証情報の手がかりとして扱い、パスワードの再利用を主張する前に、その設定が有効であること、認証情報が現在も使われていること、そして特定の高権限アカウントがその認証情報を受け入れることを確認してください。別の問題として、[GitLabは`gitlab-ctl reconfigure`の実行時に、`gitlab.rb`をroot権限でRubyコードとして実行します](https://docs.gitlab.com/omnibus/settings/configuration/)。そのため、書き込み可能な有効ファイルや、読み込まれる`from_file`が実行上の問題となるのは、実際に特権で再設定される経路がある場合に限られます。設定のプレビューには認証情報の値が表示される可能性があるため、出力は機密情報として扱い、代わりにパスとアクセス権を共有してください。

セルフホスト型のMattermostでは、`SqlSettings.DataSource`が`/opt/mattermost/config/config.json`に保存されていることがあります。[Mattermostのドキュメント](https://docs.mattermost.com/deployment-guide/server/troubleshooting)では、この一般的なパスに加え、有効な設定をデータベースに保存するデプロイ環境についても説明されています。読み取り可能なファイルからアプリケーションのデータベース認証情報が漏れることはありますが、それだけではデータベースへのアクセス権やUnixのroot権限があるとは言えません。有効な設定の保存先、データベースロールが実際に持つ権限、別途回収したアプリケーションパスワードの有無、そしてそのパスワードが特定の高権限Unixアカウントで使えるかどうかを確認してください。パスワードハッシュの形式はMattermostのバージョンによって変わる場合があります。列挙時には、接続文字列を表示したりデータベースに問い合わせたりせず、設定ファイルのパスとアクセスメタデータを記録してください。

```bash
curl -i -H 'Host: admin.example.local' http://127.0.0.1:8080/
ffuf -w wordlist.txt -u http://127.0.0.1:8080/ -H 'Host: FUZZ.example.local' -fs 1234 # replace 1234 with the default response size
grep -R 'sourceMappingURL' /var/www /opt 2>/dev/null | head
```

仮想ホストの結果は、デフォルト応答のサイズや別の安定した基準と照合して絞り込み、推測した名前がすべて有効に見えることを避けてください。ソースマップは、実際にデプロイされているか、ほかの方法で読み取り可能な場合にのみ役立ちます。

リバースプロキシによって、アプリケーションが信頼するクライアントヘッダーが変わることがあります。`X-Forwarded-For`、`X-Forwarded-Host`などのヘッダーが呼び出し元の身元を証明すると決めつける前に、プロキシ経由と直接のリクエストを比較してください。プロキシとアプリケーションの設定を併せて確認してください。

PHPが`$_SERVER['HTTP_X_FORWARDED_FOR']`を[`system()`](https://www.php.net/manual/en/function.system.php)に渡される文字列へコピーしている場合、到達可能なリクエスト経路で呼び出し元が任意のヘッダーを指定できるか、またシェルのメタ文字が変更されずにその文字列へ渡るかを確認してください。先頭に`sudo iptables`を含むコマンドでも、その後にシェル区切り文字でつないだコマンドがroot権限で実行されるわけでは**ありません**。別途、有効なsudoルールで昇格が許可されていない限り、それらはWebワーカーの権限で実行されます。root権限で実行される経路を主張する前に、ワーカーの実行ユーザー、`sudo -l`で確認できる正確な許可内容と認証要件、そしてコマンドの引数境界を確認してください。通常のホスト列挙では、インジェクションを試すリクエストを送信せずに、ソースとポリシーを確認してください。

## <span class="translation-source-anchor" id="privileged-loopback-apis-after-a-web-foothold"></span>Web侵入後の、root権限で実行されるループバックAPI

Webプロセスのシェルからは、リスナーが`127.0.0.1`にバインドされていても、ローカルのHTTPサービスを呼び出せます。報告されている脆弱なControl Web Panelのビルドでは、アカウントダッシュボードはホスティングユーザーとして実行されますが、`https://127.0.0.1:2302`のユーザーAPIはrootとして実行されます。その`/v1/restoredatabase/` POSTルートではアクセストークンの確認が省略され、`file`フィールドが`shell_exec('mysql ... < ' . $file)`に渡されます。したがって、ホスティングユーザーとして侵入した状態から`file`にシェル区切り文字を含めると、root権限で実行されます。ルートのゲートと、実効プロセスのAPI実行ユーザーの両方を確認してください。ループバックへのバインドだけでは認証になりません。足掛かりを得る方法の一例は、[リダイレクト後のPHP実行](../../pentesting-web/login-bypass/#php-execution-after-redirect)を参照してください。報告された脆弱性は、CWP 1.29で完全に修正されました。<sup>[[1]](#references)</sup>

```bash
curl -sk 'https://127.0.0.1:2302/v1/restoredatabase/' \
  --data-urlencode 'file=/dev/null ; id > /tmp/root-proof ; echo'
```

同じAPIには、これとは別に認証ゲートの脆弱性もあります。`access_token()`は、指定されたトークンを`WHERE authorization_code='$access_token' AND client_id='$user'`に補間します。想定された列を持ち、有効期限が未来の`UNION`行を使うと、元のクライアントID条件をコメントアウトしながらトークンチェックを通過できます。これにより、`/v1/newpass/`などの保護されたルートが利用可能になります。このルートでは、生の`user`がroot所有の`passwd`シェルコマンドに追加されます。トークンインジェクションによってゲートを迂回できますが、コマンド実行には2つ目のシンクが必要です。[SQLインジェクションによる認証バイパス](../../pentesting-web/login-bypass/#sql-injection-authentication-bypass)を参照してください。<sup>[[1]](#references)</sup>

公開された6列のゲートでは、注入したトークンで未来の有効期限を指定し、残りの述語を無効化できます。列の構成はそのビルドに固有です。<sup>[[1]](#references)</sup>

```sql
' UNION SELECT 'a','x','c','d','2099-01-01 00:00:00','f' -- -
```

別の、トークン不要の`/v1/user_panel_dashboard/`ルートでは、`user`が`oauth_clients`の検索に補間されます。これはAPIのMySQLルート接続を使ったブラインドデータベース読み取りであり、OSのroot権限での実行では**ありません**。MySQLサーバーはOS上の`mysql`ユーザーとして動作します。照会対象のテーブルが空の場合、[定数を使った派生テーブルによる時間差プローブ](../../pentesting-web/sql-injection/#exploiting-time-based-sqli)を使えば、行がないために遅延を取り逃すことを避けられます。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="login-credentials-in-access-logs"></span>アクセスログ内のログイン認証情報

アプリケーションがログインフォームを`GET`で送信すると、ユーザー名とパスワードがリクエストURIのクエリパラメーターになることがあります。`POST`リクエストにもクエリ文字列を含めることができます。`POST`を使っても、無関係なフォームフィールドに入力したパスワードなど、誤ってURIに含めた秘密情報は隠せません。設定されたフォーマットで`%r`を使っている場合、[Apacheの一般的なアクセスログのリクエスト行](https://httpd.apache.org/docs/2.4/logs.html)には、クエリ文字列を含むメソッドとURIが記録されます。そのログを読み取れるアカウントは、たとえば一部のLinuxシステムにおける`adm`グループのアカウントであれば、認証情報の手掛かりを見つける可能性があります。実際のログ形式と権限を確認し、その値が秘密情報であること、そのアカウントでログインできること、そして権限境界を越えられることを検証してください。リクエスト本文がログに記録されていると決めつけず、候補となる値を共有出力にコピーしないでください。

読み取り可能なアクセスログだけを調べ、認証情報の値を共有コマンド出力に含めないでください。長いリクエスト行にはリファラーやユーザーエージェントも含まれることがあるため、短い行だけに絞ると、調べたいリクエストそのものが隠れてしまう場合があります。Apache、httpd、Nginxで一般的なアクセスログの場所は、`/var/log/apache2/access.log`、`/var/log/httpd/access_log`、`/var/log/nginx/access.log`です。ローテーションされたログに古い認証情報が含まれている場合もあります。[LFIによるログファイルへのアクセス](../../pentesting-web/file-inclusion/README.md#read-access-logs-to-harvest-get-based-auth-tokens-token-replay)も、同じデータにたどり着く関連手段です。

アプリケーションの認証ログには、ログイン失敗時に**ユーザー名**フィールドへ誤って入力されたパスワードが記録されていることもあります。まず、ログが読み取り可能で、送信されたユーザー名が記録される形式であることを確認します。該当する範囲だけをローカルで少量確認し、候補となる認証情報を共有出力にコピーしないでください。パスワードのようなユーザー名は手がかりであり、有効なパスワードや、より高い権限の証明ではありません。移行を主張する前に、対象のアカウントと、特定のサービスまたは Unix アカウントで認証情報が再利用されているかを確認します。

別のIDで動作するスケジュール済みクライアントがそのエンドポイントに認証情報を送信している場合、書き込み可能なWebログインハンドラーは別途調査する必要があります。**有効な**ハンドラーへの書き込み権限、クライアントの実際のスケジュールとリクエストパス、送信する認証情報の所有者、さらにそのアプリケーションのパスワードが、より高い権限を持つOSアカウントでも独立して有効かどうかを確認します。書き込み可能なページや定期的に実行されるプロセスがあるだけでは、その移行が成立するとは言えません。受動的なインベントリでは、ハンドラーを変更したりパスワードを収集したりせずに、パスの権限とジョブのメタデータを報告してください。

FTPイベントの記録が有効な場合、SuricataのEVE JSONログには、FTPの`USER`および`PASS`コマンドとその`command_data`も記録されることがあります。`/var/log/suricata/eve*.json*`が、ローテーション済みファイルや圧縮ファイルも含めて読み取り可能か確認してから、該当する範囲だけをローカルで少量確認します。EVEファイルが読み取り可能であることは、あくまで手がかりにすぎません。FTPイベントが記録されていること、データに利用可能な認証情報が含まれていること、そして権限境界を越えるものであることを確認してください。共有の列挙出力に`command_data`を表示しないでください。Suricataの[FTPイベントフィールド](https://docs.suricata.io/en/suricata-8.0.2/output/eve/eve-json-format.html)と[EVEのローテーションおよびファイル名のバリエーション](https://docs.suricata.io/en/suricata-7.0.15/output/eve/eve-json-output.html)に関するドキュメントを参照してください。

## <span class="translation-source-anchor" id="generated-apache-configuration-and-piped-logs"></span>生成されるApache設定とパイプログ

[remco](https://github.com/HeavyHorst/remco)は、キー／値バックエンドを監視し、テンプレートをApache設定ファイルに展開し、再読み込みコマンドを実行できます。実行中のremcoプロセスのID、設定されたテンプレートのソースと出力先、監視対象のキーのプレフィックス、およびバックエンドの値が`ServerName`のようなApacheディレクティブに直接挿入されるかを確認します。ローカルのバックエンドリスナーが存在するだけでは、現在のユーザーが監視対象のキーに書き込めるとは言えません。権限昇格を主張する前に、バックエンドの認証と権限を確認してください。

書き込み可能なバックエンドの値にエスケープされていない改行が含まれると、意図したディレクティブ値が追加のApacheディレクティブに変わる可能性があります。[Apacheのパイプログ](https://httpd.apache.org/docs/2.4/logs.html#piped)は特に注意が必要です。`CustomLog`または`ErrorLog`に`|`コマンドを指定すると、親httpdのID（多くの場合root）でヘルパーが起動します。`|$`を指定すると、Apacheはシェルを使用します。列挙中にバックエンドのデータを変更したりサービスを再起動したりせずに、生成された設定とその再読み込み経路を確認してください。引数にシークレットが含まれている場合があるため、パイプコマンド全体は非公開にしてください。

## <span class="translation-source-anchor" id="authentication-and-service-identities"></span>認証とサービスID

Monitの制御ファイルは通常`~/.monitrc`または`/etc/monitrc`ですが、`monit -c`で別のパスを指定できます。読み取り可能なファイルには、Webインターフェース用の`set httpd`および`allow user:password`エントリが含まれている場合があり、多くの場合、ローカルポート2812で待ち受けます。ファイルを確認する前に所有者と権限を確認し、パスワードの値を共有の列挙出力に含めないでください。Web認証情報で付与されるのは、設定されたMonitロールのみです。読み取り専用ユーザーは制御アクションを実行できません。別のUnixアカウントへの権限昇格には、パスワードの使い回しが確認されているか、認証済みロールが実際に実行できる特権付きMonitアクションが必要です。[Monitの制御ファイルと認証に関するドキュメント](https://www.mmonit.com/monit/documentation/monit.html)を参照してください。

Webminでは、`/etc/webmin/miniserv.conf`にサーバー設定が記載され、`/etc/webmin/webmin.acl`にユーザーがアクセスできるモジュールが記録されています。[Webminのドキュメントでは、モジュールの許可範囲が説明されています](https://webmin.com/docs/development/creating-modules/)。Unixパスワードや読み取り可能なACLファイルがあるだけでは、Webminセッションは取得できません。実際の認証マッピング、到達可能なリスナー、認証済みアカウント、Package Updatesモジュールに対する実効権限、インストール済みコードまたはベンダー修正、そしてWebminプロセスの実行ユーザーを確認してください。影響を受けるバージョン（1.910まで）では、[CVE-2019-12840](https://nvd.nist.gov/vuln/detail/CVE-2019-12840)により、このモジュール権限を持つアカウントが更新ハンドラー経由でコマンドを実行できました。受動的な列挙では、認証情報を表示したり更新を試みたりせずに、設定ファイルのパスと権限を報告してください。

```bash
find /etc/pam.d /etc/sssd /etc/postfix -maxdepth 2 -type f -ls 2>/dev/null
systemctl cat sssd postfix jenkins 2>/dev/null
getent passwd
```

- [PAM](pam-pluggable-authentication-modules.md)はサービスごとの認証を制御します。書き込み可能なポリシーまたはモジュールのパスは、ログイン動作を変える可能性があります。
- LDAP/SSSDの設定から、ディレクトリエンドポイント、バインドID、アクセスルールが分かることがあります。バインドパスワードが判明すると、現在のOSアカウントを超えるLDAPクエリが可能になる場合があります。該当するバインドIDとディレクトリACLを検証してください。シークレットを調べる前にファイル権限を確認してください。チケットとディレクトリの利用については、[Linux Active Directory](../user-information/linux-active-directory.md)および[FreeIPA](freeipa-pentesting.md)を参照してください。
- Postfixのエイリアスは、受信メールをローカルコマンドにパイプできます。権限の低いユーザーが参照先スクリプトを変更できる場合、メールの配信によって、そのユーザーのコードが配信時の実行ユーザー権限で動作する可能性があります。この経路を主張する前に、エイリアスマップとスクリプトの所有者を確認してください。[SMTPとメールサービスのテスト](../../network-services-pentesting/pentesting-smtp/README.md)を参照してください。
- JenkinsなどのCIサービスは、強い権限を持つローカルアカウントでジョブを実行する場合があります。パイプラインやプラグインをテストする前に、サービスユーザー、書き込み可能なジョブ／ワークスペースのパス、ローカル管理インターフェースを調べてください。**ジョブが利用できる認証情報**と、それらで認証できるアカウントも確認してください。[SSH Agentステップ](https://www.jenkins.io/doc/pipeline/steps/ssh-agent/)を使うPipelineは、SSH認証情報のユーザーとしてホストにアクセスできます。Jenkins自体が、より権限の低いUnixアカウントで実行されている場合でも同様です。ホスト上での権限昇格を主張する前に、現在のJenkins IDに`Job/Create`、`Job/Configure`、またはPipelineを変更する別の実効的な手段があること、そのジョブで当該認証情報を利用できること、そして対象のSSHアカウントがその鍵を受け入れることを確認してください。認証情報の表示名やIDだけでは、これらの条件を満たすことの証明にはなりません。Jenkinsは、ジョブの作成者や、多くの場合ジョブの設定者が、自分の権限範囲で利用可能な認証情報を任意に使用できると警告しています。そのため、[認証情報のスコープ](https://www.jenkins.io/doc/book/security/credentials/)と[Pipelineの信頼性](https://www.jenkins.io/doc/book/security/securing-org-folders-and-multibranch-pipelines/)は、サービスのUIDと同じくらい重要です。共有する列挙結果に認証情報の値や秘密鍵を含めないでください。

## <span class="translation-source-anchor" id="gogs-repository-file-writes"></span>Gogsリポジトリへのファイル書き込み

ローカルのGogsサービスでは、`gogs web`プロセスの所有者を、実行ファイルのバージョンおよび`custom/conf/app.ini`と照合します。設定から、サービスの実行ユーザー、リポジトリのルート、リスナーアドレス、登録が無効化されているかどうかを確認できます。ループバックのみで待ち受けていても、ローカルユーザーからアクセスできます。バージョン0.13.3までのGogsには、認証済みの`PutContents`によるシンボリックリンク経由のファイル書き込み問題（[CVE-2025-8110](https://github.com/advisories/GHSA-mq8m-42gh-wq7r)）があります。リポジトリへの書き込み権限を持つユーザーはシンボリックリンクをコミットし、その後APIの書き込み先をそのリンク経由にできます。その結果のファイルアクセス権限はGogsプロセスの権限に従うため、root所有のインスタンスは速やかに対処する必要があります。悪用可能な経路があると判断する前に、修正が適用されていることと認証要件を確認してください。APIエラーが返っても、ファイル書き込みが失敗した証拠にはなりません。

## <span class="translation-source-anchor" id="gitea-repository-description-xss-and-privileged-viewers"></span>Giteaのリポジトリ説明欄のXSSと特権ユーザーによる閲覧

Gitea 1.22.0ではリポジトリの説明欄に保存型JavaScriptを埋め込めました（[CVE-2024-6886](https://github.com/advisories/GHSA-4h4p-553m-46qh)）。1.22.1で修正されています。説明欄を編集できるユーザーは、より高い権限を持つユーザーがリポジトリを閲覧し、悪意あるリンクをクリックすると、そのブラウザーセッションに影響を与えられます。そのブラウザーのユーザーIDを利用して、非公開リポジトリの内容やその他のアプリケーションデータを窃取できる可能性があります。これとは別にローカル権限を昇格するには、再利用された管理者パスワードなど、そのコンテンツを通じて取得可能な認証情報または権限が必要です。Giteaプロセスの所有者が分かっただけでは、root権限への影響は確認できません。攻撃の連鎖を主張する前に、導入済みバージョン、説明欄の編集権限、閲覧者の操作手順、実際のブラウザー上での挙動を確認してください。

## <span class="translation-source-anchor" id="cobbler-provisioning-api"></span>CobblerプロビジョニングAPI

Cobblerの管理サービスはXML-RPC APIを公開しており、通常はポート`25151`を使用します。影響を評価する前に、リスナーと`cobblerd`プロセスの所有者を確認してください。ループバックのみで待ち受けるAPIでも、ホスト上のユーザーからアクセスできます。`/etc/cobbler/modules.conf`にある認証・認可モジュール、`/etc/cobbler/settings`または`/etc/cobbler/settings.yaml`にあるサービス設定、および`/etc/cobbler/users.conf`、`/etc/cobbler/users.digest`、`/var/lib/cobbler/web.ss`のアクセス権限を確認してください。ダイジェストファイルと共有シークレットファイルには認証情報が含まれるため、通常は内容を表示せず、読み取り可能なユーザーを記録してください。

```bash
ps -eo user,pid,args | grep '[c]obblerd'
ss -ltn 2>/dev/null | grep ':25151'
for file in /etc/cobbler/modules.conf /etc/cobbler/settings /etc/cobbler/settings.yaml \
            /etc/cobbler/users.conf /etc/cobbler/users.digest /var/lib/cobbler/web.ss; do
    [ -e "$file" ] && ls -l "$file"
done
```

**CVE-2024-47533**は、Cobbler 3.0.0～3.2.2および3.3.0～3.3.6におけるXML-RPCの認証回避脆弱性です。共有シークレットの読み取りエラー時に予測可能な値`-1`が返され、APIはこれをパスワードとして受け付けていました。修正済みバージョンは3.2.3および3.3.7です。パッケージのバージョンは調査の手掛かりです。脆弱性の有無を報告する前に、実際に導入されたコードとバックポート修正の有無を確認してください。

`cobblerd`がrootで実行されている場合、認証済みAPIセッションが特権実行経路になる可能性があります。影響を受ける実装では、`background_import`がユーザー制御の`rsync_flags`をシェルコマンドに渡し、ユーザー制御のCheetah自動インストールテンプレートをレンダリングするとPythonが評価される可能性があります。いずれかの経路をテストする前に、API権限とインストール済みバージョンを確認してください。管理APIへのアクセスを制限し、認証回避の脆弱性にパッチを適用するとともに、設定ファイルと認証情報ファイルをサービス管理者のみが読み取れるようにしてください。

## <span class="translation-source-anchor" id="motion-and-motioneye-configuration"></span>MotionとmotionEyeの設定

`/etc/motioneye/motioneye.conf`を調べて`conf_path`を確認し、そのディレクトリにある`motion.conf`と少数の`camera-*.conf`ファイルを確認します。読み取り可能な`# @admin_password`ハッシュが存在するかを、値を表示せずに報告してください。[以前のmotionEyeリリースでは、これらのファイルに広範な読み取り権限が設定されていました](https://github.com/motioneye-project/motioneye/security/advisories/GHSA-rhgp-6wq6-9j67)。この問題は0.44.0で修正されています。Motionの`webcontrol_port`、`webcontrol_parms`、`webcontrol_auth_method`、`webcontrol_localhost`の設定をまとめて確認します。認証が無効な状態で高度な制御（`2`または`3`）が有効だと、ループバックリスナー経由も含め、ローカルユーザーに強力な操作を許す可能性があります。ループバックリスナー上であっても、[Motionのドキュメントには値とデフォルトが記載されています](https://motion-project.github.io/motion_config.html)。

0.43.1b5より前のmotionEyeでは、管理者セッションを使ってカメラのファイル名設定を変更し、Motionがその設定を処理する際にコマンドを実行できました（[CVE-2025-60787](https://github.com/motioneye-project/motioneye/security/advisories/GHSA-j945-qm58-4gjx)）。権限昇格を主張する前に、実行中のバージョン、サービスの実行ユーザー、利用可能な認証経路、カメラが設定されているかを確認してください。設定だけでは、サービスが実行中であることや、特権を持つことの証明にはなりません。

サービス名やインストール済みパッケージは、調査の手がかりにすぎません。権限境界を判断するには、到達可能な入力、プロセスの実行ユーザー、書き込み可能な設定、そして最終的に制御されるコマンドやファイルを組み合わせて確認する必要があります。

## <span class="translation-source-anchor" id="local-aws-emulators-and-stored-credentials"></span>ローカルAWSエミュレーターと保存済み認証情報

ホスト上のユーザーは、コンテナ内で実行されているAWS互換エミュレーターに、公開されたループバックエンドポイント経由でアクセスできる場合があります。稼働中のリスナー、クライアントが選択したエンドポイントとアカウント、エミュレーターに導入されている認可設定を照合してから、[Secrets Manager](https://docs.localstack.cloud/aws/services/secretsmanager/)または[KMS](https://docs.localstack.cloud/aws/services/kms/)へのアクセスを評価してください。LocalStackでは、[IAMポリシーの適用は別個の設定です](https://docs.localstack.cloud/aws/developer-tools/security-testing/iam-policy-enforcement/)。認証情報ファイル、IAMポリシー、またはリスナーだけを根拠に、実効API権限を推測しないでください。導入されているリリースと設定における動作を確認してください。

保存されたシークレットがローカルでの権限昇格に役立つのは、現在のAPI IDでそれを取得でき、かつ別の高権限アカウントが復元された認証情報を受け入れる場合に限られます。暗号化されたローカルデータにも、ファイルの読み取り権限、使用可能な対応KMSキーとアルゴリズム、そして実効的な復号権限が必要です。[非対称KMSキー](https://docs.aws.amazon.com/cli/latest/reference/kms/decrypt.html)の場合、復号リクエストでは、データの暗号化に使用したアルゴリズムを指定する必要があります。ホストの自動インベントリでは、プロセス、リスナー、設定パス、ファイル権限に関する証拠の収集にとどめてください。通常の列挙中にシークレットの値や復号済みの平文を要求または表示しないでください。

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [VulnCheck - CWP2Shell：決して拒否しないログインページ](https://www.vulncheck.com/blog/control-web-panel-pre-auth-module-dispatch-rce)
