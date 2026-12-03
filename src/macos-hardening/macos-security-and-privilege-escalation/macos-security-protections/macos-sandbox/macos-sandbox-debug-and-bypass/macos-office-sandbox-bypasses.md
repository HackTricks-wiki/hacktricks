# <span class="translation-source-anchor" id="macos-office-sandbox-bypasses"></span>macOS Officeのサンドボックス回避

{{#include ../../../../../banners/hacktricks-training.md}}

以下は、**過去のMicrosoft Office for Macのサンドボックス脱出**の事例です。再利用可能な信頼境界の不備を記録したものですが、正確なバージョンとポリシーで再現しない限り、パッチ適用済みのOffice/macOSの組み合わせが脆弱だと決めつけるべきではありません。

### <span class="translation-source-anchor" id="word-sandbox-bypass-via-launchagents"></span>LaunchAgentsを利用したWordのサンドボックス回避

影響を受けたアプリケーションは、`com.apple.security.temporary-exception.sbpl`を使ったカスタムサンドボックスルールを使用していました。このルールでは、ベース名が`~$`で始まる通常ファイルが許可されていました: `(require-any (require-all (vnode-type REGULAR-FILE) (regex #"(^|/)~$[^/]+$")))`.<sup>[[1]](#references)</sup>

そのため、`~/Library/LaunchAgents/~$escape.plist`にLaunchAgentの`plist`を**書き込む**だけで、簡単にサンドボックスを脱出できました。

[**元のレポートはこちら**](https://www.mdsec.co.uk/2018/08/escaping-the-sandbox-microsoft-office-on-macos/)をご覧ください。<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="word-sandbox-bypass-via-login-items-and-zip"></span>ログイン項目とzipを利用したWordのサンドボックス回避

最初の脱出事例で示されたとおり、Wordは`~$`で始まる名前の任意のファイルを書き込めます。ただし、前の脆弱性へのパッチ適用後は、`/Library/Application Scripts`や`/Library/LaunchAgents`への書き込みはできませんでした。

影響を受けたサンドボックスでは、ユーザーのログイン時に起動する**ログイン項目**を作成できました。実証された手法では、受け入れ可能な署名・公証済みアプリケーションが必要で、任意の引数を指定できなかったため、リバースシェルの引数付きで`bash`を追加しても不十分でした。<sup>[[2]](#references)</sup>

前述のサンドボックス回避を受け、Microsoftは`~/Library/LaunchAgents`へのファイル書き込みを無効にしました。しかし、**zipファイルをログイン項目として登録**すると、`Archive Utility`がそのファイルを現在の場所に**解凍**することが判明しました。そのため、`~/Library`内に`LaunchAgents`フォルダーがデフォルトでは作成されていないことを利用し、**`LaunchAgents/~$escape.plist`をzipにまとめ**、zipファイルを **`~/Library`** に**置く**ことで、解凍時に永続化先へ配置できました。

[**元のレポートはこちら**](https://objective-see.org/blog/blog_0x4B.html)をご覧ください。<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="word-sandbox-bypass-via-login-items-and-zshenv"></span>ログイン項目と.zshenvを利用したWordのサンドボックス回避

（最初の脱出事例で示されたとおり、Wordは`~$`で始まる名前の任意のファイルを書き込めます。）

ただし、前述の手法には制約があり、他のソフトウェアによって **`~/Library/LaunchAgents`** フォルダーが作成済みの場合は失敗します。そこで、この問題に対する別のログイン項目の連鎖手法が見つかりました。

攻撃者は、ペイロードを含む **`.bash_profile`** と **`.zshenv`** を作成してアーカイブし、ZIPを**被害者**のホームディレクトリに **`~/~$escape.zip`** として書き込みます。

続いて、ZIPと**ターミナル**をログイン項目に追加します。次回のログイン時にアーカイブユーティリティがドットファイルをユーザーのホームディレクトリに展開し、ターミナルのシェルが該当する起動ファイル（実証されたBashの手法では`.bash_profile`、Zshでは`.zshenv`）を評価します。<sup>[[3]](#references)</sup>

[**元のレポートはこちら**](https://desi-jarvis.medium.com/office365-macos-sandbox-escape-fcce4fa4123c)をご覧ください。<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="word-sandbox-bypass-with-open-and-env-variables"></span>openと環境変数を利用したWordのサンドボックス回避

サンドボックス化されたプロセスでも、**`open`** を介してアプリケーションの起動を要求できました。起動したアプリケーションは、Wordとまったく同じサンドボックスプロファイルを引き継ぐのではなく、独自のセキュリティコンテキストで実行されました。<sup>[[4]](#references)</sup>

影響を受けた`open`ユーティリティには、環境変数を指定するための **`--env`** オプションがありました。このエクスプロイトでは、サンドボックス内に`.zshenv`を作成し、`HOME`をそのディレクトリに設定してから、Zshがそのファイルを評価するようターミナルを起動しました。報告されたチェーンでは、スペルミスのあるプライベート変数 `__OSINSTALL_ENVIROMENT` も設定されていました。過去の PoC を再現する際は、この正確なスペルを維持してください。<sup>[[4]](#references)</sup>

[**元のレポート**](https://perception-point.io/blog/technical-analysis-of-cve-2021-30864/)をご確認ください。<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="word-sandbox-bypass-with-open-and-stdin"></span>Word のサンドボックスを回避する Open と stdin の使用

**`open`** ユーティリティは、**`--stdin`** パラメーターにも対応していました（また、前述の回避策の後は `--env` を使用できなくなっていました）。

Apple の Python アプリケーションは隔離されたスクリプトファイルを拒否しますが、脆弱なワークフローでは同じスクリプトを標準入力経由で渡し、ファイルベースの隔離チェックを回避できました。<sup>[[5]](#references)</sup>

1. 任意の Python コマンドを記述した **`~$exploit.py`** ファイルを配置します。
2. `open --stdin='~$exploit.py' -a Python` を実行します。起動した Python アプリケーションは、配置されたコードを標準入力から受け取り、脆弱なバージョンでは、LaunchServices が `launchd` の下で起動するため、Word のサンドボックスの外部で実行されます。<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [サンドボックスからの脱出 – macOS 版 Microsoft Office](https://www.mdsec.co.uk/2018/08/escaping-the-sandbox-microsoft-office-on-macos/)
- [2] [macOS 版 Office の騒動](https://objective-see.org/blog/blog_0x4B.html)
- [3] [Office365 macOS サンドボックスからの脱出](https://desi-jarvis.medium.com/office365-macos-sandbox-escape-fcce4fa4123c)
- [4] [CVE-2021-30864 の技術分析](https://perception-point.io/blog/technical-analysis-of-cve-2021-30864/)
- [5] [macOS アプリのサンドボックス回避の脆弱性を解明：CVE-2022-26706 の詳細 - Microsoft Security Blog](https://www.microsoft.com/en-us/security/blog/2022/07/13/uncovering-a-macos-app-sandbox-escape-vulnerability-a-deep-dive-into-cve-2022-26706/)

{{#include ../../../../../banners/hacktricks-training.md}}
