# <span class="translation-source-anchor" id="wide-source-code-search"></span>広範囲なソースコード検索

{{#include ../../banners/hacktricks-training.md}}

このページでは、**数千〜数百万のリポジトリ**を横断して（リテラル検索、正規表現検索、シンボル認識検索、またはパス指定検索で）**コードを検索できるプラットフォーム**を列挙します。

次のような用途に役立ちます。

- **漏えいした情報を検索する**
- **脆弱なパターンを検索する**
- **テクノロジー、内部ホスト、CI/CD、Infrastructure as Codeを把握する**
- **企業名や組織名を起点に、リポジトリ、ブランチ、重要度の高いファイルをたどる**

- [**Sourcebot**](https://www.sourcebot.dev/)：正規表現、シンボル、リポジトリ横断の絞り込み検索に対応した、オープンソース／セルフホスト型のコード検索ツールです。追加のブランチやタグを設定でき、ブランチの網羅性が重要な場合は`rev:`を使って検索できます。<sup>[[5]](#references)[[6]](#references)[[7]](#references)</sup>
- [**Sourcegraph**](https://sourcegraph.com/search)：正規表現、ブール検索、シンボル、リポジトリ／ファイル／言語、ブランチ／コミット、差分、コミットメッセージを対象にした検索に対応しています。<sup>[[8]](#references)[[10]](#references)</sup>構造検索はオプションです。現行のドキュメントでは、デフォルトで無効であり、パフォーマンスにも制約があるとされています。<sup>[[9]](#references)</sup>
- [**GitHub Code Search**](https://github.com/search)：正規表現とブール論理に対応し、`repo:`、`org:`、`user:`、`path:`、`language:`、`symbol:`、`content:`、`is:`などの修飾子を利用できます。<sup>[[1]](#references)</sup>
- [**GitLab Exact Code Search**](https://docs.gitlab.com/user/search/exact_code_search/)：Zoektを利用したコード検索で、完全一致モードと正規表現モードに対応し、`file:`、`lang:`、`repo:`、`sym:`などのフィルターを利用できます。<sup>[[2]](#references)</sup>
  - [**GitLab Advanced Search**](https://docs.gitlab.com/user/search/advanced_search/)は、コード、コメント、コミット、マージリクエスト、Wikiを検索できる、より広範な代替手段です。<sup>[[11]](#references)</sup>
- [**SearchCode**](https://searchcode.com/)：ブール検索／正規表現／構造検索によるコード検索に加え、ファイルやシンボルの取得もできるコードインテリジェンスサービスです。<sup>[[12]](#references)</sup>
- [**Grep**](https://grep.app/)：100万件のGitHubリポジトリを横断して公開コードを検索でき、コンテンツ、ファイル、パスの検索に対応しています。<sup>[[13]](#references)</sup>

## <span class="translation-source-anchor" id="useful-search-capabilities"></span>便利な検索機能

バグバウンティやレッドチームの活動で組織を監査する際、特に役立つ機能は次のとおりです。

- トークン形式、URLスキーム、危険な関数名、複数行の断片を検索するための**正規表現**サポート。
- **パスフィルター**を使うと、`.github/workflows/`、`terraform/`、`helm/`、`.env`、`values.yaml`、`secrets.*`、`credentials.*`、`Dockerfile`、`Jenkinsfile`、`nginx.conf`など、価値の高いファイルを直接見つけられます。
- アプリケーションコードとIaC、パイプラインを分けるための**言語フィルター**。
- ハンドラー、認証ミドルウェア、Webhookコンシューマー、危険なヘルパー関数、特定のクラスやメソッドを列挙できる**シンボル認識検索**。
- ノイズを減らすための**ブール演算子**：`NOT path:test`、`NOT is:generated`、`NOT is:vendored`、`foo OR bar`。
- **リビジョン／差分検索**が利用できる場合は、すべてを先にクローンせずに、**削除された文字列**を復元したり、**セキュリティに関わる変更**を追跡したり、**デフォルト以外のブランチ／タグ**を調べたりできます。

## <span class="translation-source-anchor" id="practical-methodology"></span>実践的な方法

1. **まずインデックス化されたプラットフォームから始める**と、リポジトリ、所有者、パス、コードの種類をすばやく特定できます。
2. 汎用的な`password`／`secret`文字列だけを検索するのではなく、**有力な手掛かりが得られる場所へ検索対象を絞り込んでください**。
3. **認証情報だけでなく、攻撃対象領域を検索する**：
   - CI/CD ワークフロー、再利用可能なワークフロー、複合アクション、デプロイスクリプト
   - Dev Containers／Codespaces のブートストラップファイルとカスタム機能
   - Terraform／Helm／Kubernetes のマニフェスト
   - SSO／OIDC／SAML の統合
   - 内部 URL、ステージング用ホスト、管理パネル、メッセージブローカー、コールバックエンドポイント
   - 危険なコードパス（`exec`、テンプレートレンダリング、SSRF フェッチャー、デシリアライザー、ZIP 展開、YAML ローダーなど）
4. デフォルト以外のブランチ、全履歴、より優れた正規表現サポート、一括自動化が必要な場合は、**ローカルにクローンして検索する**。
5. 目的がシークレットのトリアージや検証であれば、**専用スキャナーを利用する**（たとえば、以下の専用ページを参照）。

### <span class="translation-source-anchor" id="high-signal-query-ideas"></span>有力な手掛かりを得るためのクエリ例

これらは意図的に幅広くしてあります。GitHub、GitLab、Sourcegraph、Sourcebot の構文に合わせて調整してください。

```text
org:target path:.github/workflows ("pull_request_target" OR "workflow_run" OR "ACTIONS_STEP_DEBUG")
org:target (path:terraform OR path:helm OR language:HCL OR language:YAML) ("role_arn" OR "assume_role" OR "client_secret" OR "access_key")
org:target ("BEGIN PRIVATE KEY" OR "ghp_" OR "github_pat_" OR "AIza" OR "xoxb-")
org:target (path:.env OR path:values.yaml OR path:application-prod OR path:credentials)
org:target path:.github/workflows ("pull_request_target" OR "workflow_run" OR "workflow_call" OR "secrets: inherit" OR "id-token: write" OR "self-hosted")
org:target path:.github/workflows ("uses:" AND NOT /@[0-9a-f]{40}/)
org:target (path:.devcontainer OR path:devcontainer.json) ("remoteEnv" OR "containerEnv" OR "initializeCommand" OR "postCreateCommand" OR "mounts")
org:target ("devcontainer-feature.json" OR "install.sh") ("curl " OR "wget " OR "docker.sock" OR "sudo ")
org:target ("internal" OR "corp" OR "staging") ("https://" OR "ssh://") NOT path:test
```

### <span class="translation-source-anchor" id="newer-high-signal-files-worth-prioritizing"></span>優先的に確認したい、近年の有力な手掛かりとなるファイル

- **`.github/workflows/*.yml`**：権限の強い`pull_request_target`および`workflow_run`トリガーと、完全なコミット SHA ではなくタグ／ブランチだけに固定されたサードパーティの`uses:`行を確認します。<sup>[[3]](#references)</sup>また、`workflow_call`、`secrets: inherit`、`id-token: write`、`runs-on: self-hosted`も検索してください。
- **`.devcontainer/devcontainer.json`**、**`.devcontainer/<variant>/devcontainer.json`**、および **`.devcontainer.json`**：`remoteEnv`、`containerEnv`、`initializeCommand`、`postCreateCommand`、`mounts`を検索します、参照されている Dockerfile／スクリプトを検索し、環境値、ブートストラップコマンド、マウント、関連ファイルを見つけます。<sup>[[4]](#references)</sup>
- **Dev Container Features**（`devcontainer-feature.json`、`install.sh`）：Feature の最小構成にはメタデータと`install.sh`のエントリーポイントスクリプトが含まれるため、両方のファイルを確認します。<sup>[[14]](#references)</sup>
- **その他の CI／制御プレーン関連ファイル**：`.gitlab-ci.yml`、`azure-pipelines.yml`、`cloudbuild.yaml`、`Jenkinsfile`、`buildkite*`、`atlantis.yaml`、 `terragrunt.hcl`, `helmfile.yaml`, `skaffold.yaml`, `argocd*`.

### <span class="translation-source-anchor" id="mass-local-search-when-indexed-search-is-not-enough"></span>インデックス検索だけでは不十分な場合の大規模なローカル検索

```bash
gh repo list TARGET_ORG --limit 1000 --json nameWithOwner,sshUrl \
| jq -r '.[].sshUrl' \
| while read -r repo; do
    dst="repos/$(basename "$repo" .git)"
    git clone --depth 1 "$repo" "$dst" 2>/dev/null || true
  done

rg -n --pcre2 \
  -g '!{.git,node_modules,vendor,dist,build,coverage}' \
  '(AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9_]{20,255}|github_pat_[A-Za-z0-9_]{20,255}|AIza[0-9A-Za-z\-_]{35}|BEGIN (RSA|OPENSSH|EC) PRIVATE KEY)' \
  repos/
```

次のような場合は、ローカル検索を使用してください。

- **デフォルト以外のブランチ**または**タグ**を検索
- **Git の履歴**を検索
- **PCRE2/複数行**クエリをより積極的に実行
- UI の制限を受けずに、多数のリポジトリをまとめてトリアージ

### <span class="translation-source-anchor" id="search-history-branches-and-diffs-explicitly"></span>履歴、ブランチ、差分を明示的に検索

```bash
REPO_DIR=repos/some-repo
git -C "$REPO_DIR" fetch --all --tags --prune

git -C "$REPO_DIR" for-each-ref --format='%(refname:short)' refs/remotes/origin refs/tags \
| while read -r ref; do
    git -C "$REPO_DIR" grep -nI -E 'pull_request_target|workflow_call|id-token: write|secrets: inherit|remoteEnv|containerEnv' "$ref" || true
  done

git -C "$REPO_DIR" log --all -p -G 'gh[pousr]_|github_pat_|BEGIN [A-Z ]+PRIVATE KEY|internal.*https?://' -- .
```

これは、探している文字列が**リリースブランチ**、**タグ**、または**削除されたコミット**にしか存在しなかった場合に特に役立ちます。Sourcegraph のデプロイ環境が対応している場合、`type:diff` と `type:commit` の検索は、同じ問題に対するクローン不要の優れた切り口になります。<sup>[[8]](#references)[[10]](#references)</sup>

## <span class="translation-source-anchor" id="common-blind-spots"></span>よくある見落とし

- **デフォルトブランチのみのインデックス作成**はよくあります。コード検索ですべてのブランチ、タグ、履歴を対象にできるとは限りません。
- **大きなファイル、ベンダーコード、生成コード、アーカイブ**は、検索対象から除外されていたり、ノイズが多かったりする場合があります。
- **コメント、課題、PR、gist、Wiki**は汎用的なコード検索の対象外であることが多く、プラットフォーム固有のツールが必要な場合があります。
- **Codespaces / devcontainer の設定はブランチごとに異なる場合があります**。複数の`.devcontainer/<variant>/devcontainer.json`パスに存在することもあるため、デフォルトブランチがクリーンでも、すべてのブランチで開発環境がクリーンとは限りません。<sup>[[4]](#references)</sup>
- **再利用可能なワークフローやアクション、devcontainer の機能は、ひと目で分かるファイル以外に存在する場合があります**。トップレベルのワークフローファイルだけでなく、`.github/actions/`、`action.yml`、`action.yaml`、`devcontainer-feature.json`、`install.sh`も検索してください。
- **検索構文はプラットフォームごとに異なります**。GitHub Code Search で使える検索式も、GitLab、Sourcegraph、Sourcebot では少し変更が必要な場合があります。

### <span class="translation-source-anchor" id="platform-specific-gotchas"></span>プラットフォーム固有の注意点

- **GitHub Code Search**は素早い調査に便利ですが、検索対象は**デフォルトブランチ**のみです。フィーチャーブランチ、削除されたシークレット、過去のコードを調べる必要がある場合は、リポジトリをクローンしてローカルで検索してください。<sup>[[15]](#references)</sup>
- **GitLab Exact Code Search**には**デフォルトブランチ**に限られるという制約があり、インデックス対象はサイズが 1 MB 未満かつトライグラムが 20,000 個未満のファイルのみです。<sup>[[2]](#references)</sup> **Advanced Search**では、コメント、コミット、Wikiも検索できます。<sup>[[11]](#references)</sup>
- **Sourcebot**はデフォルトで**デフォルトブランチ**をインデックス化しますが、設定によって追加のブランチやタグもインデックス化でき、インデックスを管理している場合は`rev:`フィルターで検索できます。<sup>[[7]](#references)</sup>
- **Sourcegraph**は正規表現、シンボル、差分、コミットのクエリに対応しています。構造検索は有効になっている場合にのみ使い、ドキュメントに記載されたパフォーマンス上の制限を考慮してください。<sup>[[8]](#references)[[9]](#references)[[10]](#references)</sup>

> [!WARNING]
> リポジトリ内の漏えいを調べる際、`git log -p`のようなコマンドを実行するときは、シークレットを含む**別のコミットがある別のブランチ**が存在する可能性も忘れないでください。!

専用のシークレット探索、組織全体を対象とする GitHub 検索式、TruffleHog/Gitleaks などのツールについては、[GitHub の漏えいしたシークレットのページ](github-leaked-secrets.md)をご覧ください。

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [GitHub Code Search の構文](https://docs.github.com/en/search-github/github-code-search/understanding-github-code-search-syntax)
- [2] [GitLabの完全一致コード検索](https://docs.gitlab.com/user/search/exact_code_search/)
- [3] [GitHub Actions の安全な使用に関するリファレンス](https://docs.github.com/en/actions/reference/security/secure-use)
- [4] [Dev Container メタデータのリファレンス](https://containers.dev/implementors/json_reference/)
- [5] [Sourcebot](https://www.sourcebot.dev/)
- [6] [Sourcebot 検索 API](https://docs.sourcebot.dev/api-reference/search-%26-navigation/search-code)
- [7] [Sourcebot のマルチブランチインデックス作成](https://docs.sourcebot.dev/docs/features/search/multi-branch-indexing)
- [8] [Sourcegraph コード検索](https://sourcegraph.com/docs/code-search)
- [9] [Sourcegraph 構造検索](https://sourcegraph.com/docs/code-search/types/structural)
- [10] [Sourcegraph 検索クエリ構文](https://sourcegraph.com/docs/code-search/queries)
- [11] [GitLab 高度な検索](https://docs.gitlab.com/user/search/advanced_search/)
- [12] [SearchCode](https://searchcode.com/)
- [13] [Grep.app](https://grep.app/)
- [14] [Dev Container 機能の作成](https://containers.dev/guide/author-a-feature)
- [15] [セキュリティインシデントの調査ツール](https://docs.github.com/en/enterprise-cloud%40latest/code-security/reference/security-incident-response/investigation-tools)

{{#include ../../banners/hacktricks-training.md}}
