# <span class="translation-source-anchor" id="github-issues-and-repository-files-as-a-c2-channel"></span>C2チャネルとしてのGitHub Issuesとリポジトリファイル

{{#include ../banners/hacktricks-training.md}}

プライベートリポジトリを使うと、**セッション状態**と**ペイロード転送**を分離できます。Issuesには各ホストとそのハンドシェイク状態を記録し、リポジトリファイルでは暗号化データを双方向にやり取りします。これは単にIssue本文をポーリングしてコマンドを取得するだけのものではありません。観測された実装では、両方のAPIへのアクセスにGitHubの個人用アクセストークン（PAT）を使用しています。<sup>[[1]](#references)</sup> 細粒度PATの場合、Issueの作成や更新にはIssuesの書き込み権限が、ファイルのアップロードにはContentsの書き込み権限が必要です。一方、クラシックPATには`repo`スコープが必要です。十分な権限を持つトークンを入手した者は、同じチャネルにアクセスできます。<sup>[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="issue-and-file-handshake"></span>Issueとファイルによるハンドシェイク

観測されたワークフローの1つでは、短い16進数のホストIDと、以下の状態遷移を使用します。IDの正確な範囲、文字列、プレフィックスはプロトコル上のマーカーであり、GitHub APIの要件ではありません。<sup>[[1]](#references)</sup>

1. 起動時に`GET /repos/{owner}/{repo}/issues?state=open`（および`state=closed`）で未解決とクローズ済みのIssueを検索し、以前のセッション状態を探します。`POST /repos/{owner}/{repo}/issues`を使って、タイトルを`1[ID]`、本文を`hel`とするオープンIssueを作成します。
2. 名前が`2[ID]`で始まるリポジトリファイルを読み込みます。このファイルにはサーバーのRSA公開鍵が格納されています。新しい16バイトのセッションキーを生成してRSAで暗号化し、その結果を`1[ID]`で始まるファイルとしてアップロードします。
3. 以降のIVは、埋め込みIVとそのセッションキーをXORして導出します。交換する各ファイルについて、そのファイル名に含まれるランダムな16バイトのキーを使って、内容をAESで暗号化または復号します。`2`のプレフィックスはサーバーからホストへのデータを示し、`1`のプレフィックスはホストからサーバーへのデータを示します。つまり、ファイル名にはルーティング情報とファイルごとのキー情報が含まれ、Issueには状態が記録されます。
4. 次に`2`で始まるファイルを読み込み、復号した内容が`hel`と一致することを確認します。暗号化したホスト情報をアップロードした後、`PATCH /repos/{owner}/{repo}/issues/{issue_number}`を使ってIssue本文を`hey`に変更します。その後にのみ、コマンドのポーリングを開始します。

GitHubのContents APIでは、`GET /repos/{owner}/{repo}/contents/{path}`でファイルを読み込み、そのパスに対して`PUT`を実行するとファイルを作成または置換できます。1 MB以下のファイルでは、既定のJSONレスポンスにBase64エンコードされた内容が含まれます。1～100 MBのファイルの内容を取得するには、rawメディアタイプが必要です。アップロードリクエストの本文には、コミットメッセージとBase64エンコードされたファイル内容が必要です。既存ファイルを置き換える場合は、現在のblob SHAも必要です。これらのAPIの詳細は、上記の暗号化プロトコルとは別のものです。<sup>[[2]](#references)[[3]](#references)</sup>

認可済みのテストリポジトリでは、REST APIを使ってIssue制御部分を試すことができます（テスト用リポジトリとテスト用PATに置き換えてください）。有効なトークンをURL、Issue本文、コミットするファイルに含めないでください。<sup>[[2]](#references)</sup>

```bash
base="https://api.github.com/repos/$OWNER/$REPO"
curl -fsS -H "Authorization: Bearer $GH_TOKEN" "$base/issues?state=open"
issue_number=$(curl -fsS -X POST -H "Authorization: Bearer $GH_TOKEN" -H 'Accept: application/vnd.github+json' \
  "$base/issues" -d '{"title":"11000","body":"hel"}' | jq -r .number)
curl -fsS -X PATCH -H "Authorization: Bearer $GH_TOKEN" -H 'Accept: application/vnd.github+json' \
  "$base/issues/$issue_number" -d '{"body":"hey"}'
```

この仕組みでは、ここに示したIssueタイトル、`hel`/`hey`のマーカー、特定の暗号方式は**必須ではありません**。これらは1つの実装を示すものです。再利用できる考え方は、変更可能なホスト状態と双方向の暗号化オブジェクトを分離し、両方をホストIDに紐付けることです。<sup>[[1]](#references)</sup> 別のGitHub Issueを使ったトランスポートについては、[AdaptixC2のカスタムリスナーに関するノート](basic-forensic-methodology/adaptixc2-config-extraction-and-ttps.md#custom-listener-profiles-dont-hard-code-only-the-classic-http-schema)を参照してください。セッション状態を運ばずにリポジトリ認証情報をローテーションする、Issueコメントを使ったフォールバックについては、[Webサービスとデッドドロップリゾルバー](../privacy/offensive-infrastructure-and-attribution-evasion.md#web-services-and-dead-drop-resolvers)を参照してください。

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [カスペルスキー Securelist – FlashHole作戦](https://securelist.com/lazarus-operation-flashhole/121541/)
- [2] [GitHub Docs – issue の REST API エンドポイント](https://docs.github.com/en/rest/issues/issues)
- [3] [GitHub Docs – リポジトリ コンテンツの REST API エンドポイント](https://docs.github.com/en/rest/repos/contents)
