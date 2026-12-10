# <span class="translation-source-anchor" id="source-code-review--sast-tools"></span>ソースコードレビュー／SASTツール

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="guidance-and-tool-lists"></span>ガイダンスとツール一覧

- [**https://owasp.org/www-community/Source_Code_Analysis_Tools**](https://owasp.org/www-community/Source_Code_Analysis_Tools)
- [**https://github.com/analysis-tools-dev/static-analysis**](https://github.com/analysis-tools-dev/static-analysis)

## <span class="translation-source-anchor" id="cc-manual-review-gotchas"></span>C/C++の手動レビューで見落としやすい点

**C/C++** を手動でレビューする際は、単独では安全に見えても、その出力が後続の制御フローで再利用されると悪用可能になるAPIやパターンに注意してください。<sup>[[1]](#references)[[2]](#references)</sup>

### <span class="translation-source-anchor" id="non-reentrant-libc-return-buffers-breaking-security-checks"></span>再入可能でないlibcの戻り値バッファがセキュリティチェックを破綻させる

一部の古いネットワーク／文字列ヘルパーは、**静的な内部ストレージ**へのポインターを返します。典型例は`inet_ntoa()`です。返されたポインターを保存した後にこの関数を再度呼び出すと、通常、2回目の呼び出しで同じバッファが上書きされます。

```c
char *user_ip = inet_ntoa(addr_from_user);
char *allowed_ip = inet_ntoa(addr_from_policy);

if (strcmp(user_ip, allowed_ip) != 0) {
    return DENY;
}
```

この種のコードでは、両方のポインターが同じ最終文字列を参照するため、**許可リスト／等価性チェック**が気付かないうちに無効になる可能性があります。レビューでは、返されたポインターが次のように使われている場合、これらのAPIを疑ってください。

- 後で比較するために保存されている
- 分岐をまたいで再利用されている
- SSRF防止やホスト許可リストなどのポリシー判断に依存している

呼び出し元が用意したバッファに書き込むAPI（`inet_ntop`、`snprintf`、固定長の明示的なコピーなど）を優先してください。

### <span class="translation-source-anchor" id="validated-input-reused-later-in-system--shell-outs"></span>検証済み入力を後で`system()`／シェル呼び出しに再利用する

よくあるレビュー上の見落としは、パーサーで入力を検証した後、**元の生の文字列**をシェルコマンドで再利用することです。

```c
if (!inet_aton(ip_addr, &parsed)) {
    return 1;
}

snprintf(cmd, sizeof(cmd), "ping '%s'", ip_addr);
system(cmd);
```

データを解析しても、元の文字列が安全になる**わけではありません**。実行が`system()`、`popen()`、`execl("/bin/sh", ...)`、または同様のシェルを介するヘルパーに到達すると、元の入力に含まれるメタ文字が依然として**コマンドインジェクション／RCE**につながる可能性があります。

レビューでは、次の流れがないか確認してください。

1. 入力を解析または正規化して、構造化オブジェクトにする。
2. 解析後の形式を使ってセキュリティ判断を行う。
3. その後、元の文字列をシェルに渡す。

より安全なパターン：

- シェルを完全に使わない
- 固定のargv配列を使って`execve()`／`posix_spawn()`を使用する
- 元の入力ではなく、検証済みの正規形式から実行する引数を導出する

### <span class="translation-source-anchor" id="user-controlled-registryconfig-source-steering-kernel-control-flow"></span>ユーザーが制御できるレジストリ／設定ソースがカーネルの制御フローを左右する

Windowsドライバーのコードでは、**ユーザーが選択できるレジストリパス**などの設定ソースが、特権付きの制御フローに直接影響してはなりません。次のようなパターンをレビューしてください。

- `WdfRequestRetrieveInputBuffer` またはレジストリパスを指定する IOCTL 入力
- `RtlQueryRegistryValues(..., RTL_QUERY_REGISTRY_DIRECT, ...)`でスタック変数／ローカル変数に直接書き込む
- コールバック、操作モード、その他のセキュリティ上重要な分岐を選択するクエリ済みの値

攻撃者がキーのパスを制御できる場合、多くの場合、データだけでなく**値の型、サイズ、有無の扱い**も制御できます。その結果、「設定を読み込んでコールバックを選択する」ワークフローが、**確実な DoS**、場合によっては**カーネルコード実行の足掛かり**に変わることがあります。

レビュー時に注意すべき危険信号：

- ユーザーモードから指定された絶対レジストリパスを受け入れる
- 信頼できるハイブ／キーの許可リストがない
- 整数や構造体にコピーする前に、型や長さを厳密に検証していない
- レジストリ由来の値をグローバルに保存し、後で関数ポインター、ディスパッチセレクター、または機能フラグとして使用する

### <span class="translation-source-anchor" id="windows-path-handling-footguns-worth-checking"></span>確認すべき、Windows のパス処理における落とし穴

Windows ユーザーモードのレビューでは、次の点を明示的に監査してください：<sup>[[1]](#references)[[2]](#references)</sup>

- `CreateProcess*`の呼び出し箇所やサービス定義における**引用符で囲まれていないパス**の問題
- パスの正規化時に Unicode 文字が変換される原因となる、ANSI／ワイド文字の不一致
- ANSI API が Unicode を区切り文字やパストラバーサルの要素として再解釈する**WorstFit / Best-Fit**型の問題<sup>[[3]](#references)</sup>

パスがワイド文字形式で検証された後、ANSI API やコマンドライン構築処理で使用される場合、これらは特に重要です。

## <span class="translation-source-anchor" id="multi-language-tools"></span>マルチ言語ツール

### <span class="translation-source-anchor" id="naxus---ai-gents"></span>[Naxus - AIエージェント](https://www.naxusai.com/)

**PR をレビューする無料パッケージ**があります。

### <span class="translation-source-anchor" id="agentic-sast-pipelines"></span>エージェント型 SAST パイプライン

最新の**AI 支援コードレビュー**は、単一の`scan this repo`というプロンプトよりも、**段階的なパイプライン**として実施するほうが効果的です。**[Visa Vulnerability Agentic Harness (VVAH)](https://github.com/visa/visa-vulnerability-agentic-harness)** などのツールで使われる実用的なパターンは次のとおりです：<sup>[[4]](#references)[[5]](#references)</sup>

Project Glasswing のような大規模な防御イニシアチブも、脆弱性の発見に最先端モデルがますます活用されていることを示しています。ただし、修正に着手する前に、モデルの出力を人間が証拠に基づいて検証する必要があります。<sup>[[7]](#references)</sup>

1. **脅威モデルを先に作成**：詳細なレビューの前に、エントリーポイント、資産、信頼境界、API 境界、認可経路、汚染候補、および到達可能なコンポーネントを洗い出します。利用可能であれば、CMDB／既知の CVE／制御データで情報を補強し、孤立したコード上の懸念ではなく、現実的な攻撃経路をモデルが優先できるようにします。
2. **観点ごとに調査を分割**：汎用的なレビューを一度行うだけで済ませず、アクセス制御、ビジネスロジック、暗号、デシリアライズ、IaC、バッチ／ETL、または言語固有のシンクについて、個別にレビューを実行します。
3. **決定論的なゲートを設ける**：証拠の完全性、多数決、独立したレビューの反復などのポリシーチェックを通過した場合にのみ、検出結果を昇格させます。
4. **敵対的検証を追加する**：信頼境界の越境と悪用可能性を立証しようとする2回目の検証を必須にします。攻撃者が制御できる入力、ソースからシンクへの到達可能性、認可の欠如、権限境界の越境、現実的な影響を確認します。
5. **単一のバグだけでなく、脆弱性の連鎖を報告する**：関連する検出結果を重複排除し、**CWE/CVSS**に対応付け、**SARIF**を出力して、コードスキャンや脆弱性管理のプラットフォームに取り込めるようにします。

通常、これにより**より有用なトリアージ候補**を少数に絞ることができ、検出数そのものよりアナリストのトリアージ時間がボトルネックとなる大規模なリポジトリで特に役立ちます。

決定論的なファイル単位の網羅的な確認、モバイルのエントリーポイントのタスクフロー、カーネルのパターン監査、特定のツールに限定されない証拠に基づく検証については、[AI支援によるソースレビューと脆弱性検証](../AI/AI-Assisted-Source-Review-and-Vulnerability-Validation.md#deterministic-file-by-file-ai-code-review)をご覧ください。

#### <span class="translation-source-anchor" id="quick-start-example-with-vvaharness"></span>`vvaharness`を使ったクイックスタート例

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install .
vvaharness doctor
vvaharness estimate --repo /path/to/target
vvaharness scan --repo /path/to/target --application-id 12345
```

運用上の便利な詳細：

- `vvaharness scan --resume`は、中断後に完了済みのチェックポイントをスキップします。
- ターゲットごとの出力は`<target>/security-scan/`の下に、Markdownレポート、`*.sarif`、`*_errors.jsonl`として書き込まれます。
- 結果は確定した脆弱性ではなく、**トリアージ候補**として扱ってください。この種のパイプラインは、手動レビューに取って代わるのではなく、その優先順位付けに最適です。

### [**Semgrep**](https://github.com/returntocorp/semgrep)

**オープンソースのツール**です。

#### <span class="translation-source-anchor" id="supported-languages"></span>対応言語

| カテゴリ     | 言語                                                                                             |
| ------------ | ----------------------------------------------------------------------------------------------------- |
| GA           | C#・Go・Java・JavaScript・JSX・JSON・PHP・Python・Ruby・Scala・Terraform・TypeScript・TSX |
| ベータ         | Kotlin · Rust                                                                                         |
| 実験的 | Bash · C · C++ · Clojure · Dart · Dockerfile · Elixir · HTML · Julia · Jsonnet · リスプ ·               |

#### <span class="translation-source-anchor" id="quick-start"></span>クイックスタート

```bash
# Install https://github.com/returntocorp/semgrep#option-1-getting-started-from-the-cli
brew install semgrep

# Go to your repo code and scan
cd repo
semgrep scan --config auto
```

[**semgrep VSCode Extension**](https://marketplace.visualstudio.com/items?itemName=Semgrep.semgrep)を使うと、VSCode内で検出結果を確認することもできます。

#### <span class="translation-source-anchor" id="targeted-taint-rule-for-a-project-specific-path"></span>プロジェクト固有のパスを対象としたテイントルール

汎用スキャンでアプリケーション固有のソースやシンクを検出できない場合は、ローカルの taint ルールを作成し、疑わしいソースからシンクへの経路をテストします。たとえば、Flask のクエリパラメーターは攻撃者が制御できる一方、`os.system()` はシェル経由でコマンドを実行します。次のルールは、`request.args.get()` からそのシンクへの直接フローと関数内フローを検出します。<sup>[[17]](#references)[[18]](#references)[[19]](#references)</sup>

これを `flask-shell.yml` として保存します。

```yaml
rules:
  - id: flask-query-to-system
    languages: [python]
    severity: WARNING
    message: Query parameter reaches a shell command.
    mode: taint
    pattern-sources:
      - pattern: request.args.get(...)
        exact: true
    pattern-sinks:
      - pattern: os.system(...)
```

`semgrep scan --config flask-shell.yml /path/to/repo` を実行します。2つのパターンを対象アプリケーションで実際に使われている入力 API と実行 API に置き換え、検出結果ごとに到達可能性と実際の検証処理を確認します。Semgrep Community Edition はファイルをまたいで追跡しないため、結果がクリーンでも、別ファイルのラッパーを経由するフローがないとは限りません。それらは個別に確認するか、ファイル間解析ツールを使用してください。<sup>[[17]](#references)[[20]](#references)</sup>シンクを確認した後のペイロードの挙動については、[コマンドインジェクション](../pentesting-web/command-injection.md)を参照してください。

### [**SonarQube**](https://www.sonarsource.com/products/sonarqube/downloads/)

インストール可能な**無料版**があります。

#### <span class="translation-source-anchor" id="quick-start-1"></span>クイックスタート

```bash
# Run the platform in Docker
docker run -d --name sonarqube -e SONAR_ES_BOOTSTRAP_CHECKS_DISABLE=true -p 9000:9000 sonarqube:latest
# Install cli tool
brew install sonar-scanner

# Go to localhost:9000 and login with admin:admin or admin:sonar
# Generate a local project and then a TOKEN for it

# Using the token and from the folder with the repo, scan it
cd path/to/repo
sonar-scanner \
  -Dsonar.projectKey=<project-name> \
  -Dsonar.sources=. \
  -Dsonar.host.url=http://localhost:9000 \
  -Dsonar.token=<sonar_project_token>
```

### CodeQL

CodeQL CLI は、研究およびオープンソースでの利用が可能です。非公開または商用の解析に使用する前に、最新の GitHub CodeQL 利用規約を確認してください。

#### <span class="translation-source-anchor" id="install"></span>インストール

```bash
# Download your release from https://github.com/github/codeql-action/releases
## Example
wget https://github.com/github/codeql-action/releases/download/codeql-bundle-v2.14.3/codeql-bundle-osx64.tar.gz

# Move it to the destination folder
mkdir ~/codeql
mv codeql-bundle* ~/codeql

# Decompress it
cd ~/codeql
tar -xzvf codeql-bundle-*.tar.gz
rm codeql-bundle-*.tar.gz

# Add to path
echo 'export PATH="$PATH:/Users/username/codeql/codeql"' >> ~/.zshrc

# Check it's correctly installed
## Open a new terminal
codeql resolve qlpacks #Get paths to QL packs
```

#### <span class="translation-source-anchor" id="quick-start---prepare-the-database"></span>クイックスタート - データベースの準備

> [!TIP]
> まず、後でクエリを実行できるように、**データベースを準備**（コードツリーを作成）する必要があります。

- CodeQL にリポジトリの言語を自動で識別させ、データベースを作成させることができます。

```bash
codeql database create <database> --language <language>

# Example
codeql database create /path/repo/codeql_db --source-root /path/repo
## DB will be created in /path/repo/codeql_db
```

> [!CAUTION]
> 複数の言語が指定されている場合、または自動検出された場合、エラーが報告されることがあります。次のいずれかの方法を使用してください。

- **手動で指定**して、**リポジトリ**と**言語**（[言語の一覧](https://docs.github.com/en/code-security/codeql-cli/getting-started-with-the-codeql-cli/preparing-your-code-for-codeql-analysis#running-codeql-database-create)）を設定できます。

```bash
codeql database create <database> --language <language> --source-root </path/to/repo>

# Example
codeql database create /path/repo/codeql_db --language javascript --source-root /path/repo
## DB will be created in /path/repo/codeql_db
```

- リポジトリで**複数の言語**を使用している場合は、言語ごとに指定して**言語ごとに1つの DB**を作成することもできます。

```bash
export GITHUB_TOKEN=ghp_32849y23hij4...
codeql database create <database> --source-root /path/to/repo --db-cluster --language "javascript,python"

# Example
export GITHUB_TOKEN=ghp_32849y23hij4...
codeql database create /path/repo/codeql_db --source-root /path/to/repo --db-cluster --language "javascript,python"
## DBs will be created in /path/repo/codeql_db/*
```

- `codeql` に**すべての言語を識別**させ、言語ごとに DB を作成させることもできます。その場合は **GITHUB_TOKEN** を指定する必要があります。

```bash
export GITHUB_TOKEN=ghp_32849y23hij4...
codeql database create <database> --db-cluster --source-root </path/to/repo>

# Example
export GITHUB_TOKEN=ghp_32849y23hij4...
codeql database create /tmp/codeql_db --db-cluster --source-root /path/repo
## DBs will be created in /path/repo/codeql_db/*
```

#### <span class="translation-source-anchor" id="quick-start---analyze-the-code"></span>クイックスタート - コードの解析

> [!TIP]
> いよいよコードを解析します。

複数の言語を選択した場合、CodeQL は指定したパスの下に**言語ごとに1つのデータベース**を作成します。

```bash
# Default analysis
codeql database analyze <database> --format=<format> --output=</out/file/path>
# Example
codeql database analyze /tmp/codeql_db/javascript --format=sarif-latest --output=/tmp/graphql_results.sarif

# Specify QL pack to use in the analysis
codeql database analyze <database> \
    <qls pack> --sarif-category=<language> \
    --sarif-add-baseline-file-info --format=<format> \
    --output=/out/file/path>
# Example
codeql database analyze /tmp/codeql_db \
    javascript-security-extended --sarif-category=javascript \
    --sarif-add-baseline-file-info --format=sarif-latest \
    --output=/tmp/sec-extended.sarif
```

#### <span class="translation-source-anchor" id="quick-start---scripted"></span>クイックスタート - スクリプトによる実行

```bash
export GITHUB_TOKEN=ghp_32849y23hij4...
export REPO_PATH=/path/to/repo
export OUTPUT_DIR_PATH="$REPO_PATH/codeql_results"
mkdir -p "$OUTPUT_DIR_PATH"
export FINAL_MSG="Results available in: "

echo "Creating DB"
codeql database create "$REPO_PATH/codeql_db" --db-cluster --source-root "$REPO_PATH"
for db_path in "$REPO_PATH"/codeql_db/*; do
    db=$(basename "$db_path")
    echo "Analyzing $db"
    codeql database analyze "$db_path" --format=sarif-latest --output="${OUTPUT_DIR_PATH}/$db.sarif"
    FINAL_MSG="$FINAL_MSG ${OUTPUT_DIR_PATH}/$db.sarif ,"
    echo ""
done

echo $FINAL_MSG
```

調査結果は[**https://microsoft.github.io/sarif-web-component/**](https://microsoft.github.io/sarif-web-component/)、またはVSCode拡張機能[**SARIF viewer**](https://marketplace.visualstudio.com/items?itemName=MS-SarifVSCode.sarif-viewer)を使って視覚化できます。

[**VSCode拡張機能**](https://marketplace.visualstudio.com/items?itemName=GitHub.vscode-codeql)を使って、調査結果をVSCode内で確認することもできます。データベースは手動で作成する必要がありますが、その後、任意のファイルを選択して`Right Click` -> `CodeQL: Run Queries in Selected Files`をクリックできます。

### [**Snyk**](https://snyk.io/product/snyk-code/)

**インストール可能な無料版**があります。Snyk Codeを使うには`snyk code test`を実行してください。`snyk test`は依存関係をスキャンします。<sup>[[21]](#references)[[22]](#references)</sup>

#### <span class="translation-source-anchor" id="quick-start-2"></span>クイックスタート

```bash
# Install
sudo npm install -g snyk

# Authenticate (you can use a free account)
snyk auth

# Test for open source vulns & license issues
snyk test [--all-projects]

# Test for code vulnerabilities
## This will upload your code and you need to enable this option in: Settings > Snyk Code
snyk code test

# Test for vulns in images
snyk container test [image]

# Test for IaC vulns
snyk iac test
```

[**snyk VSCode Extension**](https://marketplace.visualstudio.com/items?itemName=snyk-security.snyk-vulnerability-scanner)を使って、調査結果をVSCode内で確認することもできます。

### <span class="translation-source-anchor" id="insider"></span>[インサイダー](https://github.com/insidersec/insider)

**オープンソース**ですが、**メンテナンスされていない**ようです。

#### <span class="translation-source-anchor" id="supported-languages-1"></span>対応言語

Java（MavenおよびAndroid）、Kotlin（Android）、Swift（iOS）、.NET Full Framework、C#、JavaScript（Node.js）。

#### <span class="translation-source-anchor" id="quick-start-3"></span>クイックスタート

```bash
# Check the correct release for your environment
$ wget https://github.com/insidersec/insider/releases/download/2.1.0/insider_2.1.0_linux_x86_64.tar.gz
$ tar -xf insider_2.1.0_linux_x86_64.tar.gz
$ chmod +x insider
$ ./insider --tech javascript  --target <projectfolder>
```

### [**DeepSource**](https://deepsource.com/pricing)

**公開リポジトリ**は無料です。

## NodeJS

- **`yarn`**

```bash
# Install
brew install yarn
# Run
cd /path/to/repo
yarn install
yarn audit # In lower versions
yarn npm audit # In 2+ versions

npm audit
```

- **`pnpm`**

```bash
# Install
npm install -g pnpm
# Run
cd /path/to/repo
pnpm install
pnpm audit
```

- [**nodejsscan**](https://github.com/ajinabraham/nodejsscan)：[libsast](https://github.com/ajinabraham/libsast)と[semgrep](https://github.com/returntocorp/semgrep)を活用した、Node.jsアプリケーション向けの静的セキュリティコードスキャナー（SAST）。

```bash
# Install & run
docker run -it -p 9090:9090 opensecurity/nodejsscan:latest
# Go to localhost:9090
# Upload a zip file with the code
```

- [**RetireJS**](https://github.com/RetireJS/retire.js)：Retire.jsは、既知の脆弱性があるバージョンのJSライブラリの使用を検出することを目的としています。

```bash
# Install
npm install -g retire
# Run
cd /path/to/repo
retire --colors
```

## Electron

- [**electronegativity**](https://github.com/doyensec/electronegativity)：Electronベースのアプリケーションにおける設定ミスやセキュリティ上のアンチパターンを特定するツールです。

## Python

- [**Bandit**](https://github.com/PyCQA/bandit)：Banditは、Pythonコードにおける一般的なセキュリティ問題を検出するためのツールです。そのために、Banditは各ファイルを処理してASTを構築し、ASTノードに適切なプラグインを実行します。すべてのファイルのスキャンが完了すると、レポートを生成します。

```bash
# Install
pip3 install bandit

# Run
bandit -r <path to folder>
```

- [**safety**](https://github.com/pyupio/safety): SafetyはPythonの依存関係に既知のセキュリティ脆弱性がないか確認し、検出された脆弱性に対する適切な修正方法を提案します。Safetyは開発者のマシン、CI/CDパイプライン、本番システムで実行できます。

```bash
# Install
pip install safety
# Run
safety check
```

- [~~**Pyt**~~](https://github.com/python-security/pyt): メンテナンスされていません。

## .NET

```bash
# dnSpy
https://github.com/0xd4d/dnSpy

# .NET compilation
C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe test.cs
```

## Rust

安全でないコードのレビューと再現可能なMiriチェックについては、[Rust Basics](rust-basics.md#unsafe-code--memory-safety)を参照してください。

```bash
# Install
cargo install cargo-audit

# Run
cargo audit

#Update the Advisory Database
cargo audit fetch
```

## Java

```bash
# JD-Gui
https://github.com/java-decompiler/jd-gui

# Java compilation step-by-step
javac -source 1.8 -target 1.8 test.java
mkdir META-INF
echo "Main-Class: test" > META-INF/MANIFEST.MF
jar cmvf META-INF/MANIFEST.MF test.jar test.class
```

| タスク            | コマンド                                                   |
| --------------- | --------------------------------------------------------- |
| Jarを実行     | java -jar \[JARファイル]                                          |
| Jarを解凍       | unzip -d \[出力ディレクトリ] \[jar]                       |
| Jarを作成      | jar -cmf META-INF/MANIFEST.MF \[出力Jar] \*            |
| Base64 SHA256   | 以下のコマンドを使用してください                                     |
| 署名を削除  | 削除 META-INF/_.SF META-INF/_.RSA META-INF/\*.DSA           |
| Jarから削除 | zip -d \[jar] \[削除するファイル]                           |
| クラスを逆コンパイル | procyon -o . \[クラスへのパス]                             |
| Jarを逆コンパイル   | procyon -jar \[jar] -o \[出力ディレクトリ]                |
| クラスをコンパイル   | javac \[.javaファイルへのパス]                               |

```bash
sha256sum [file] | cut -d' ' -f1 | xxd -r -p | base64
```

## <span class="translation-source-anchor" id="go"></span>実行

```bash
https://github.com/securego/gosec
```

## PHP

[Psalm](https://phpmagazine.net/2018/12/find-errors-in-your-php-applications-with-psalm.html)と[PHPStan](https://phpmagazine.net/2020/09/phpstan-pro-edition-launched.html)。

### <span class="translation-source-anchor" id="wordpress-plugins"></span>WordPressプラグイン

[https://www.pluginvulnerabilities.com/plugin-security-checker/](https://www.pluginvulnerabilities.com/plugin-security-checker/)

## Solidity

- [https://www.npmjs.com/package/solium](https://www.npmjs.com/package/solium)

## JavaScript

### <span class="translation-source-anchor" id="discovery"></span>検出

1. Burp:
   - コンテンツをクロールして検出する
   - サイトマップ > フィルター
   - サイトマップ > ドメインを右クリック > エンゲージメントツール > スクリプトを検索
2. [WaybackURLs](https://github.com/tomnomnom/waybackurls):
   - `waybackurls <domain> |grep -i "\.js" |sort -u`

### <span class="translation-source-anchor" id="static-analysis"></span>静的解析

#### Unminimize/Beautify/Prettify

- [https://prettier.io/playground/](https://prettier.io/playground/)
- [https://beautifier.io/](https://beautifier.io/)
- [OlaJS JavaScript整形ツール](https://olajs.com/javascript-prettifier)<sup>[[14]](#references)</sup>
- 以下の「難読化解除／アンパック」で紹介するツールもいくつか参照してください。

#### Deobfuscate/Unpack

**注**：完全に難読化を解除できない場合があります。<sup>[[6]](#references)</sup>

1. .mapファイルを探して使用する：
   - .mapファイルが公開されていれば、簡単に難読化を解除するために使用できます。
   - 通常、foo.js.mapはfoo.jsに対応します。手動で探してください。
   - [JS Miner](https://github.com/PortSwigger/js-miner)を使って探してください。
   - アクティブスキャンが実行されていることを確認してください。
   - 「[ヒント／メモ](https://github.com/minamo7sen/burp-JS-Miner/wiki#tips--notes)」を読む
   - 見つかった場合は、[Maximize](https://www.npmjs.com/package/maximize)を使って難読化を解除してください。
   - webpackのチャンク構造、ランタイムインジェクション、React/Vue/Angularの内部構造、DevToolsのワークフローについては、webpackのリバースエンジニアリングに関するメモと、関連するJavaScriptの調査用gistを参照してください。<sup>[[11]](#references)[[12]](#references)</sup>
2. .mapファイルがない場合は、JSniceを試してください：
   - 参考資料：[http://jsnice.org/](http://jsnice.org/) & [https://www.npmjs.com/package/jsnice](https://www.npmjs.com/package/jsnice)
   - Tips:
     - jsnice.orgを使用する場合は、「Nicify JavaScript」ボタンの横にあるオプションボタンをクリックし、「Infer types」の選択を解除すると、コメントでコードが煩雑になるのを抑えられます。
     - スクリプトの前に空行を残さないでください。難読化解除の処理に影響し、不正確な結果になることがあります。
3. JSNiceに代わる、より新しいツールをお探しなら、以下をご覧ください。

- [https://github.com/pionxzh/wakaru](https://github.com/pionxzh/wakaru)
  - > JavaScriptデコンパイラー、アンパッカー、アンミニファイツールキットのWakaruは、最新のフロントエンド向けJavaScriptデコンパイラーです。バンドルされ、トランスパイルされたソースから元のコードを復元します。
- [https://github.com/j4k0xb/webcrack](https://github.com/j4k0xb/webcrack)
  - > obfuscator.ioを難読化解除し、バンドルされたJavaScriptをアンミニファイ・アンパックする
- [https://github.com/jehna/humanify](https://github.com/jehna/humanify)
  - > LLMを使ってJavaScriptコードをアンミニファイします。モデルが変数名と関数名を提案し、Babelが構造変換を行って、同等のコードを保持します。
  - [https://thejunkland.com/blog/using-llms-to-reverse-javascript-minification.html](https://thejunkland.com/blog/using-llms-to-reverse-javascript-minification.html)
    - > LLMを使ってJavaScriptの変数名のミニファイを元に戻す

4. `console.log()`を使います。
   - 末尾にある戻り値を探し、それを`console.log(<packerReturnVariable>);`に変更すると、難読化解除されたJavaScriptが実行されずに出力されます。
   - 次に、変更した（まだ難読化されたままの）jsを[https://jsconsole.com/](https://jsconsole.com/)に貼り付けると、難読化解除されたjsがコンソールに出力されます。
   - 最後に、難読化解除された出力を[https://prettier.io/playground/](https://prettier.io/playground/)に貼り付けて、分析しやすいように整形します。
   - **注**：異なる内容のパック済みjsが表示される場合は、再帰的にパックされている可能性があります。この手順を繰り返してください。

#### <span class="translation-source-anchor" id="tools"></span>ツール

- [https://portswigger.net/burp/documentation/desktop/tools/dom-invader](https://portswigger.net/burp/documentation/desktop/tools/dom-invader)
- 動的解析の手順：DAST JavaScript動的解析。<sup>[[8]](#references)</sup>
- Angularに特化したレビューの参考資料：アーカイブ版「Angular for Pentesters」第1部、第2部。<sup>[[9]](#references)[[10]](#references)</sup>
- [CyberChef](https://cyberchef.org/)は、取得したバンドルデータのデコード、展開、変換に役立ちます。<sup>[[13]](#references)</sup>
- [JSHint](https://jshint.com/)とそのソースリポジトリは、軽量なJavaScript品質チェック／静的チェックを提供します。<sup>[[15]](#references)[[16]](#references)</sup>





## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [Trail of Bitsブログ：新しいTesting Handbookの章でCとC++をマスター](https://blog.trailofbits.com/2026/04/09/master-c-and-c-with-our-new-testing-handbook-chapter/)
- [2] [Trail of Bits Testing Handbook：C/C++](https://appsec.guide/docs/languages/c-cpp/)
- [3] [DEVCORE：WorstFit - Windows ANSIに隠された変換処理を解明](https://devco.re/blog/2025/01/09/worstfit-unveiling-hidden-transformers-in-windows-ansi/)
- [4] [Visaの脆弱性エージェント型ハーネス](https://github.com/visa/visa-vulnerability-agentic-harness)
- [5] [VVAHアーキテクチャ](https://github.com/visa/visa-vulnerability-agentic-harness/blob/main/docs/architecture.md)
- [6] [devalias – 難読化されたWebアプリコードの難読化解除／アンミニファイ（GitHub Gist）](https://gist.github.com/0xdevalias/d8b743efb82c0e9406fc69da0d6c6581#deobfuscating--unminifying-obfuscated-web-app-code)
- [7] [Anthropicのプロジェクト「グラスウィング」](https://www.anthropic.com/glasswing)
- [8] [YouTube：DAST - JavaScript動的解析](https://www.youtube.com/watch?v=_v8r_t4v6hQ)
- [9] [nVisiumブログ：Angular for Pentesters – 第1部](https://web.archive.org/web/20221226054137/https://blog.nvisium.com/angular-for-pentesters-part-1)
- [10] [nVisiumブログ：ペンテスターのためのAngular – パート2](https://web.archive.org/web/20230204012439/https://blog.nvisium.com/angular-for-pentesters-part-2)
- [11] [devalias – Webpackアプリのリバースエンジニアリング（GitHub Gist）](https://gist.github.com/0xdevalias/8c621c5d09d780b1d321bfdb86d67cdd#reverse-engineering-webpack-apps)
- [12] [devalias – JavaScript関連のその他のGitHub Gist（検索）](https://gist.github.com/search?q=user:0xdevalias+javascript)
- [13] [CyberChef](https://cyberchef.org/)
- [14] [OlaJS JavaScript整形ツール](https://olajs.com/javascript-prettifier)
- [15] [JSHint](https://jshint.com/)
- [16] [jshint（GitHubリポジトリ）](https://github.com/jshint/jshint/)
- [17] [Semgrep：汚染分析の概要](https://docs.semgrep.dev/writing-rules/data-flow/taint-mode/overview)
- [18] [Flask：クイックスタート](https://flask.palletsprojects.com/en/stable/quickstart/)
- [19] [Python：os.system](https://docs.python.org/3/library/os.html#os.system)
- [20] [Semgrep：静的解析とルール作成の用語集](https://docs.semgrep.dev/writing-rules/glossary)
- [21] [Snyk CLI：コードテスト](https://docs.snyk.io/developer-tools/snyk-cli/commands/code-test)
- [22] [Snyk CLI: テスト](https://docs.snyk.io/developer-tools/snyk-cli/commands/test)
{{#include ../banners/hacktricks-training.md}}
