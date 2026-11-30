# <span class="translation-source-anchor" id="databases-and-secret-material-on-linux-hosts"></span>Linuxホスト上のデータベースと秘密情報

{{#include ../../banners/hacktricks-training.md}}

データベースやアプリケーションの認証情報は、それらが支えるサービスの近くに置かれていることがよくあります。アカウントがデータを読み取れるか、または特権操作を実行できるかをテストする前に、プロセス、ローカルソケットまたはポート、設定、認証情報ファイルを特定してください。

## <span class="translation-source-anchor" id="locate-local-data-services-and-credentials"></span>ローカルのデータサービスと認証情報を探す

```bash
ss -lntup
ss -lnx
ps -eo user,pid,args | grep -E '[m]ysqld|[m]ariadbd|[p]ostgres|[r]edis-server|[m]ongod'
find /etc /opt /var/www /home -type f \( -name '*.env' -o -name '*config*' -o -name '.my.cnf' -o -name '.pgpass' \) -ls 2>/dev/null | head -100
```

読み取り可能なアプリケーション設定ファイル、デプロイメントファイル、サービス環境ファイル、バックアップを調べ、接続文字列やキーがないか確認してください。DBプロセスのUnixソケットには、TCPリスナーとは異なるアクセス規則が適用される場合があります。データベースの権限はOSの権限とは異なります。回収したDBパスワードで付与されるのは、そのDBアカウントに割り当てられたロールだけです。別の経路が実証されている場合は除きます。PostgreSQLでは、行レベルセキュリティポリシーによって、あるロールからレコードが隠される一方、ポリシー管理権限を持つロールはその見え方を変更できます。データへのアクセスとポリシー管理を区別してください。[MySQL/MariaDB](../../network-services-pentesting/pentesting-mysql.md)、[PostgreSQL](../../network-services-pentesting/pentesting-postgresql.md)、[Redis](../../network-services-pentesting/6379-pentesting-redis.md)のサービス固有ガイドを参照してください。

別のアカウントのホームディレクトリにある読み取り可能な自動化スクリプトには、ファイル名にパスワードへの言及がなくても、認証情報が埋め込まれていることがあります。たとえば、Pythonスクリプトが`su`を起動し、[`pexpect.sendline`](https://pexpect.readthedocs.io/en/latest/api/pexpect.html)を使ってパスワードプロンプトにリテラル値を渡す場合があります。それでも[`su`](https://man7.org/linux/man-pages/man1/su.1.html)は認証ポリシーを適用します。現ユーザーがディレクトリをたどって対象のスクリプトを正確に読み取れること、そのリテラル値が対象アカウントのパスワードとして意図されていること、アカウント移行として扱う前にその認証情報が現在も有効であることを確認してください。スクリプト自体が正常に実行できなくても、そのテキストから秘密情報が漏れることはあります。受動的な出力には、値を表示したりログインを試したりせず、パスと権限を示してください。

読み取り可能なSQLiteアプリケーションデータベースには、リスニング中のデータベースサービスがなくても、ユーザー名やパスワードハッシュが含まれている場合があります。ハッシュをオフライン監査の手掛かりとして扱う前に、スキーマとファイル権限を確認してください。回収したアプリケーションパスワードでOSアカウントやローカル管理パネルにアクセスできるのは、パスワードの再利用が別途確認された場合に限られます。ハッシュ形式やユーザー名が一致しても、再利用の証明にはなりません。

Apache OFBizは、`runtime/data/derby/<database>/`の下に組み込みDerbyデータベースを使用することがあります。Derbyの`service.properties`ファイルはデータベースのディレクトリを示し、隣接する`seg0`ディレクトリにはテーブルファイルが格納されています。`USER_LOGIN`などのアプリケーションレコードを調べる前に、データベースディレクトリ全体の権限を確認してください。目印となるファイルが読み取り可能でも、テーブルを読み取れること、パスワードを回収できること、アプリケーションの認証情報がUnixアカウントで使えることの証明にはなりません。通常の列挙出力には、データベースの内容やパスワードハッシュを含めないでください。[Derbyのデータベースディレクトリに関するドキュメント](https://db.apache.org/derby/docs/10.4/devguide/cdevdvlp40724.html)と[OFBizのログインAPI](https://nightlies.apache.org/ofbiz/stable/javadoc/org/apache/ofbiz/common/login/LoginServices.html)を参照してください。

TeamCityは、サーバーデータを設定可能なデータディレクトリ（多くの場合`.BuildServer`）に保持します。`config/projects/<project>/pluginData/ssh_keys`、`config/database.properties`、組み込みHSQLDBを使用している場合は`system/buildserver.*`、および`backup/TeamCity_Backup_*.zip`の権限を確認してください。アップロードされたSSHキーなどのセキュア設定は暗号化されている場合があるため、パスを読み取れるだけでは、使用可能な秘密鍵があるとは限りません。データベースやバックアップには、アプリケーションユーザーやパスワードハッシュが含まれる場合があります。それらをUnixアカウントに利用するには、パスワード再利用を示す別の証拠が必要です。列挙時には、キー、ハッシュ、データベースの行を表示せず、パスとアクセス権を記録してください。バージョン固有の詳細については、TeamCityの[データディレクトリ](https://www.jetbrains.com/help/teamcity/teamcity-data-directory.html)、[SSHキー](https://www.jetbrains.com/help/teamcity/ssh-keys-management.html)、[バックアップ](https://www.jetbrains.com/help/teamcity/manual-backup-and-restore.html)に関するドキュメントを参照してください。

Duplicatiバックアップサーバーは、設定を`Duplicati-server.sqlite`に保存します。データディレクトリは、サービスアカウントのホームディレクトリ、`/var/lib/Duplicati`、またはコンテナボリュームにある場合があり、`--server-datafolder`や`DUPLICATI_HOME`によって変更されることもあります。読み取り可能なデータベースは、接続認証情報やサーバー署名用の情報を保持している可能性があるため、価値の高い手掛かりです。ただし、新しいインストールでは機密フィールドが暗号化され、ディレクトリアクセスが制限されている場合があります。データベースの権限を、実際のサーバーアカウントや、認証済みUIまたはServerUtilでのアクセス状況と照合してください。そのサーバーがホストの`/`をコンテナにマウントした状態でrootとして実行されている場合、許可されたバックアップの復元やジョブフックによって、ホストのファイルシステム境界を越えられることがあります。ループバックリスナーやデータベースのファイル名だけでは、制御できることの証明にはなりません。旧リリースのnonceベースのログイン動作を、現行バージョンにも当てはめてはいけません。現行バージョンでは別の[認証モデル](https://docs.duplicati.com/technical-details/server-authentication-model)が使用されています。バージョン固有の詳細については、Duplicatiの[サーバーデータベース](https://docs.duplicati.com/database-and-storage/the-server-database)および[ServerUtil](https://docs.duplicati.com/duplicati-programs/command-line-interface-cli-1/serverutil)のドキュメントを参照してください。

PostgreSQLでは、`pg_policies`と`pg_class.relrowsecurity`を調べ、クエリによるフィルタリングとレコードの欠落を区別してください。ポリシーの変更や無効化には、適切なテーブル所有権または管理者権限が必要です。別途漏えいしたメンテナンスアカウントには、アプリケーションアカウントにはない権限がある場合があります。認証されていないRedisリスナーは、これとは別の所見です。秘密情報の取得元として扱う前に、ループバックのみにバインドされているか、保護モードまたはACLが現在の接続を制限しているかを確認してください。

## <span class="translation-source-anchor" id="read-systemd-credentials-from-a-compromised-service"></span>侵害されたサービスからsystemdの認証情報を読み取る

サービスは、`LoadCredential=`、`LoadCredentialEncrypted=`、`ImportCredential=`、または`SetCredentialEncrypted=`を通じて認証情報を受け取ることがあります。systemdマネージャーはソースを読み取るか復号し、ユニットに個別の読み取り専用コピーを渡します。そのユニットの`User=`または`DynamicUser=`として実行されるコードは、root所有のソースを読み取れない場合や、保存された暗号文を復号できない場合でも、渡されたファイルを読み取れます。これはそのユニットの認証情報へのアクセスであり、すべてのサービスの認証情報へのアクセスではありません。<sup>[[1]](#references)</sup> マウントの名前空間化によって、各ユニットを他のユニットの認証情報ディレクトリからさらに隔離できる場合もあります。<sup>[[2]](#references)</sup>

**影響を受けるサービスのコンテキスト内**にあるシェルから、`$CREDENTIALS_DIRECTORY`を使って値を表示せずに認証情報の名前を列挙してください。システムサービスの場合、通常ディレクトリは`/run/credentials/<unit>`ですが、ユーザーサービスでも環境変数を使用できます。<sup>[[1]](#references)</sup> `systemd-creds list`は、名前、サイズ、セキュリティ状態を表示します。範囲と権限を確認した後、`systemd-creds cat <credential-name>`で選択した1つの値を読み取れます。ホストの権限が得られると決めつけず、意図されたサービスに対して認証情報を検証してください。<sup>[[3]](#references)</sup>

```bash
printf 'credential directory: %s\n' "${CREDENTIALS_DIRECTORY:-unset}"
systemd-creds list
# Inspect only names and permissions if the variable is set:
[ -n "${CREDENTIALS_DIRECTORY:-}" ] && find "$CREDENTIALS_DIRECTORY" -maxdepth 1 -type f -printf '%f %m %u\n'
```

ユニットファイルとプロセス環境変数の調査については、[Linux のポストエクスプロイト](../post-exploitation/#systemd-stored-credentials-in-unit-files-environment)を参照してください。

## <span class="translation-source-anchor" id="review-key-and-token-stores"></span>キーとトークンの保存先を確認する

```bash
find /home /root -maxdepth 4 -type f \( -name 'id_*' -o -name '*.ppk' -o -name '*.p12' -o -name '*.pfx' -o -name '*.kdb' -o -name '*.kdbx' -o -name '*.gpg' -o -name '.git-credentials' \) -ls 2>/dev/null
find /home /root -maxdepth 4 -type d -name '.gnupg' -ls 2>/dev/null
printenv SSH_AUTH_SOCK KRB5CCNAME GNUPGHOME 2>/dev/null
```

SSH秘密鍵、agent socket、Kerberosキャッシュ、GPGキーリング、またはPKCS#12バンドルが役立つのは、現在のユーザーがアクセスでき、必要なパスフレーズやポリシーによって使用が許可されている場合に限られます。まず所有者と権限を確認してください。[ユーザーとセッション](../user-information/user-and-session-triage.md)、[Linux AD](../user-information/linux-active-directory.md)、[侵害後](../post-exploitation/README.md)のページでは、対応するアクセス経路を説明しています。Gitの履歴、古いバックアップ、シェルの履歴にも、稼働中の設定から削除された後で秘密情報が残っていることがあります。読み取り可能な`.git`ディレクトリには、作業ツリーが空でも、削除されたソースコードや以前のコミットに含まれる認証情報が保持されている場合があります。アクセスを確認し、自動列挙中に内容を一括出力するのではなく、手動で履歴を確認してください。

`/boot`にある読み取り可能なブートイメージも、アーカイブ調査の手がかりになります。[Initramfsのブートスクリプトとコピーされたヘルパー](https://manpages.debian.org/testing/initramfs-tools-core/initramfs-tools.7.en.html)には、[`cryptsetup --key-file=-`](https://manpages.debian.org/testing/cryptsetup-bin/cryptsetup.8.en.html)にキーを渡すカスタムロジックが含まれている場合があります。イメージのアクセス権を確認し、許可されたオフラインコピーで、関連するブートスクリプトとヘルパーだけを確認してください。ディスクのロック解除に使うパスフレーズが埋め込まれていたり、導出できたりしても、それが自動的にUnixアカウントのパスワードになるわけではありません。アカウントへの移行経路とみなす前に、ヘルパーの入力、実際のブート経路、認証情報の使い回しの有無を個別に確認してください。通常の列挙では、イメージの展開、ヘルパーの実行、候補キーの表示を行わないでください。

Vault CLIは[通常、認証トークンを`~/.vault-token`にキャッシュします](https://developer.hashicorp.com/vault/docs/commands/token-helper)。ただし、カスタムトークンヘルパーによって別の場所に保存される場合があります。読み取り可能なパスは認証情報の手がかりにすぎません。シークレットエンジンへのアクセスを推測する前に、トークンの有効性とポリシーを確認してください。[VaultのSSHワンタイムパスワード](https://developer.hashicorp.com/vault/docs/secrets/ssh/one-time-ssh-passwords)の場合、トークンには、対象アカウントとホストを含むユーザーおよびCIDRを持つロールに対して認証情報を発行する権限が必要です。また、そのホストにはSSH検証ヘルパーが設定され、ログインが許可されている必要があります。ロールに`root`と記載されていることや、トークンファイルがあることだけでは、rootアクセスが可能だとは証明できません。受動的な列挙では、トークンを読み取ったりOTPを要求したりせず、ファイルパスを報告してください。

[KeePass 1.xでは`.kdb`、KeePass 2.xでは`.kdbx`を使用します](https://keepass.info/help/v2/version.html)。他の製品も`.kdb`拡張子を使用する場合があるため、一致するファイル名は暗号化された保管庫の可能性を示すものとして扱ってください。読み取り可能な保管庫でも、必要なマスターパスワードまたはキーファイルがなければエントリーを確認できません。添付ファイルとして保存されたSSHキーは別の手がかりであり、そのホストへのアクセス可否を検証する必要があります。[KeePassでは画像を含む任意のファイルをキーファイルとして使用できます](https://keepass.info/help/base/keys.html)。ただし、近くにあるファイルは候補にすぎません。その役割、必要なマスターキーの全要素、より高い権限を持つアカウントでのログイン可否を、それぞれ独立して確認してください。

サポート用アーカイブには、KeePass保管庫とプロセスメモリダンプの両方が含まれる場合があります。[KeePass 2.xの2.54より前のバージョンでは、CVE-2023-32784](https://nvd.nist.gov/vuln/detail/CVE-2023-32784)により、対応するダンプからマスターパスワードを復元できる可能性があります。暗号化された保管庫だけ、あるいは無関係なダンプだけでは不十分です。通常の列挙中に一括展開したり秘密情報を表示したりせず、アーカイブのエントリーとアクセス権を手動で確認してください。PuTTYの秘密鍵は、`.ppk`ファイルとして、または保管庫内のエントリーにある`PuTTY-User-Key-File`形式のテキストとして見つかることがあります。鍵が想定するアカウント、暗号化の有無、接続先ホストで受け入れられるかを、それぞれ別途確認してください。

読み取り可能な`.har` HTTPアーカイブには、認証ヘッダー、Cookie、フォームフィールドを含むブラウザーのリクエストとレスポンスが保存されている場合があります。アーカイブは直接保存されることも、サポート用添付ファイル内に保存されることもあります。まず所有者とアクセス権を確認し、関連するエントリーだけを調べてください。ファイル名だけでは、再利用可能な認証情報が含まれているとは証明できません。自動列挙では、取得した値を表示せず、アーカイブのパスを列挙してください。[Microsoft Edgeのドキュメント](https://learn.microsoft.com/en-us/microsoft-edge/devtools/network/reference#save-all-network-requests-to-a-har-file)では、機密データを含めるエクスポートオプションについて説明しています。

暗号化されたデータベースバックアップについて結論を出す前に、読み取り可能なアーカイブ、アクセス可能な秘密鍵素材、パスフレーズの要件を照合してください。許可されている場合、保護された鍵のパスフレーズを復元することと、復号したバックアップデータを調べることは、別々の手動作業です。データベースの`root`認証情報はUnixの`root`認証情報ではありません。これらのアカウント間でパスワードが使い回されているかどうかは、許可を得たうえで別途検証する必要があります。Webアプリケーションにおけるファイルシステムの信頼境界によって、これらの素材を所有するアカウントが露出することもあります。[Djangoのファイルキャッシュの確認](../../network-services-pentesting/pentesting-web/django.md#cache-manipulation-to-rce)を参照してください。

コンテナのrootとホストのrootは別々のIDです。コンテナ内でrootになった後にのみ読み取り可能な秘密SSH鍵でも、ホストがその鍵を受け入れる場合はホストアカウントへの認証に使える可能性がありますが、鍵のファイル名や公開鍵のコメントだけでは、そのアクセスが可能だとは証明できません。同様に、タイムスタンプ付きのパスワード変更記録の隣で見つかったカスタムパスワード生成器は、手動分析の手がかりにすぎません。時刻をシードとする非暗号学的な生成器では候補となるシードの範囲が狭い場合がありますが、タイムゾーン、時計の精度、ライブラリの挙動、その後のパスワード変更が復元に影響します。認証情報候補を検証するのは、許可されている場合に限ってください。生成された候補を確認済みのパスワードとして扱わないでください。

コンテナ内のサービスアカウントは、ディレクトリをたどることができ、ファイル権限が許可していれば、名目上は特権ユーザー用のホームディレクトリにある古いプロビジョニングスクリプトを読み取れる場合があります。スクリプトに埋め込まれたアプリケーション管理者パスワードは、認証情報が露出した可能性を示す手がかりであり、ホストのrootアクセスを意味するものではありません。スクリプトと認証情報が有効だったか、その値がどのアカウントに属するか、別のホストアカウントが今も同じパスワードを受け入れるかを確認してください。受動的な列挙中は、秘密情報を表示したりホストへの認証を試みたりせず、ファイルパスとアクセス権を記録してください。

読み取り可能な`.p12`または`.pfx`バンドルのパスワードがアプリケーション設定に露出している場合は、`openssl pkcs12 -info -in bundle.p12 -noout`で確認してください。バンドルにエクスポート可能な秘密鍵が含まれる場合、`openssl pkcs12 -in bundle.p12 -nocerts -nodes -out extracted.key`を実行すると、その鍵は暗号化されずに書き出されます。出力ファイルを保護し、分析後に削除してください。復元した鍵は、実際に適合するサービスまたは暗号文にのみ使用してください。バンドルがあるだけでは、その秘密鍵が別のアプリケーションでも役立つとは限りません。


## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [systemd.exec — 認証情報](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec)
- [2] [システムおよびサービスの認証情報](https://systemd.io/CREDENTIALS/)
- [3] [systemd-creds](https://www.freedesktop.org/software/systemd/man/latest/systemd-creds.html)
{{#include ../../banners/hacktricks-training.md}}
