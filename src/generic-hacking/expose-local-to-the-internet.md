# <span class="translation-source-anchor" id="expose-local-to-the-internet"></span>ローカルをインターネットに公開する

{{#include ../banners/hacktricks-training.md}}

**このページの目的は、別のサーバーに何もインストールせず（必要な場合もローカル側のみ）、少なくともローカルの生TCPポートとローカルのWebサイト（HTTP）をインターネットに公開できる代替手段を紹介することです。**

公開リレー経由でサービスを公開するのではなく、ホスト間で転送する方法については、[トンネリングとポートフォワーディング](tunneling-and-port-forwarding.md)を参照してください。

## **Serveo**

Serveoのドキュメントでは、HTTPエンドポイント向けのSSH転送と、プライベート／パブリックTCP転送について説明しています。`0`番ポートを指定すると、匿名セッションでもランダムなパブリックTCPポートが割り当てられますが、匿名セッションには短い時間制限と接続数制限があります。任意のパブリックTCPポートを指定するには、有料アカウントが必要です。<sup>[[1]](#references)</sup>

```bash
# Get a random port from serveo.net to expose local port 4444
ssh -R 0:localhost:4444 serveo.net

# Expose a web listening in localhost:3000 in a random https URL
ssh -R 80:localhost:3000 serveo.net
```

## SocketXP

SocketXPのスタートガイドでは、TCPトンネル用の`socketxp connect tcp://localhost:22`と、HTTPトンネル用の`socketxp connect http://localhost:8080`を紹介しています。エージェントは、まずポータルトークンで認証します。<sup>[[2]](#references)</sup>

```bash
# Expose tcp port 22
socketxp connect tcp://localhost:22

# Expose http port 8080
socketxp connect http://localhost:8080
```

## Ngrok

ngrokのCLIドキュメントでは、HTTPおよびTCPトンネルについて説明しています。TCPエンドポイントにはアカウントで予約したTCPアドレスが必要です。また、無料プランでも有効な支払い方法の登録が必要ですが、FAQによると料金は請求されません。<sup>[[3]](#references)[[4]](#references)</sup>

```bash
# Expose a local web service on port 8000
ngrok http 8000

# Expose a local TCP service on port 9000
ngrok tcp 9000
```

## Telebit

旧版Telebit.jsのCLIヘルプでは、HTTPS転送用の`telebit http <port>`と生TCP用の`telebit tcp <local> [remote]`が説明されています。利用可能かどうかは、デプロイ環境とリレーによって異なります。<sup>[[5]](#references)</sup>

```bash
# Expose web in 3000
/Users/username/Applications/telebit/bin/telebit http 3000

# Expose port in 9000
/Users/username/Applications/telebit/bin/telebit tcp 9000
```

## LocalXpose

LocalXposeの現在のサイトでは、`loclx tunnel http --to 3000`を紹介し、HTTP/TLS/TCP/UDPへの対応を掲載しています。また、無料プランは個人利用および軽度の商用利用を対象とし、TCPトンネリングは有料プランの機能であると説明しています。<sup>[[6]](#references)[[7]](#references)</sup>

```bash
# Expose a local web service on port 8989
loclx tunnel http --to 8989

# Expose a local TCP service on port 4545 (paid plan)
loclx tunnel tcp --to 4545
```

## Expose

Exposeのドキュメントでは、ローカルのHTTP/HTTPS URL向けの`expose share`と、PRO限定でTCPポート向けの`expose share-port`コマンドを紹介しています。<sup>[[8]](#references)[[9]](#references)</sup>

```bash
# Expose a local HTTP service on port 3000
./expose share http://localhost:3000

# Expose a local TCP service on port 4444 (PRO)
./expose share-port 4444
```

## Localtunnel

localtunnelの公式リポジトリでは、テスト用にlocalhostを公開する方法を説明し、以下のNPXコマンドを掲載しています。<sup>[[10]](#references)</sup>

```bash
# Expose web in port 8000
npx localtunnel --port 8000
```

## <span class="translation-source-anchor" id="cloudflare-tunnel-cloudflared"></span>Cloudflare Tunnel（cloudflared）

Cloudflareの現行ドキュメントでは、ローカル開発向けに認証不要の「Quick」トンネルを紹介しており、製品概要では公開に対応するプロトコルとしてHTTP、HTTPS、TCP、SSH、RDPを挙げています。<sup>[[11]](#references)[[12]](#references)</sup> HTTP(S)とは異なり、公開されたTCP、SSH、RDPのルートには、標準のクライアントから直接アクセスできません。Cloudflareでは接続元クライアントに`cloudflared`が必要なため、これらのルートは、このページの「生TCP接続にクライアント側のインストール不要」という要件を満たしません。<sup>[[24]](#references)</sup>

ローカルで管理する名前付きトンネルについて、Cloudflareでは`tunnel login`、`create`、`route dns`、`--config ... run ...`の手順を紹介しています。<sup>[[13]](#references)[[14]](#references)[[17]](#references)</sup>

```bash
# Quick Tunnel exposing localhost:8080 (random trycloudflare subdomain)
cloudflared tunnel --url http://localhost:8080

# Named tunnel bound to a DNS record
cloudflared tunnel login                       # authenticate with Cloudflare
cloudflared tunnel create my-tunnel
cloudflared tunnel route dns my-tunnel app.example.com
cloudflared tunnel --config tunnel.yml run my-tunnel
```

名前付きトンネルでは、YAMLで複数のイングレスルールを定義できます。Cloudflare Accessポリシーで公開アプリケーションへのアクセスを制御でき、コネクタの実行方法としてサービスおよびDockerによるデプロイ手順もCloudflareのドキュメントに記載されています。Quickトンネルは、同時リクエスト数が200件までで、Server-Sent Events（SSE）をサポートしない、匿名の一時的なテスト用トンネルです。<sup>[[11]](#references)[[15]](#references)[[16]](#references)[[17]](#references)</sup>

## <span class="translation-source-anchor" id="tailscale-funnel--serve"></span>Tailscale Funnel / サーブ

Tailscaleの現在のCLIでは、tailnet内のみの共有にServe、一般公開の共有にFunnelを使用します。各コマンドはHTTP/HTTPSリバースプロキシの転送先とTCPフォワーディングに対応しています。Funnelの生TCPモードで使用できるポートは443、8443、10000に限られます。<sup>[[18]](#references)[[19]](#references)</sup>

```bash
# Share localhost:3000 within the tailnet
sudo tailscale serve 3000

# Publish it publicly on port 443 with Funnel
sudo tailscale funnel --https=443 localhost:3000

# Forward raw TCP (expose local SSH)
sudo tailscale funnel --tcp=10000 tcp://localhost:22
```

`--bg`を使うと、フォアグラウンドプロセスを実行したままにせず設定を保持できます。また、`tailscale funnel status`を使って、インターネットから到達可能なサービスを監査できます。HTTPS Funnelの転送先では、リクエストをローカルサービスに転送する前に、ローカルノードでTLSを終端するとTailscaleのドキュメントに記載されています。<sup>[[18]](#references)[[19]](#references)</sup>

## <span class="translation-source-anchor" id="fast-reverse-proxy-frp"></span>Fast Reverse Proxy（frp）

`frp`は、ランデブーサーバー（`frps`）とクライアント（`frpc`）を自分で管理するセルフホスト型の選択肢です。ドキュメントでは、NATやファイアウォールの内側にあるローカルサービスを、固定のリモートポートまたはドメインを使って転送する方法が説明されています。<sup>[[20]](#references)</sup>

<details>
<summary>frps/frpcの設定例</summary>

```bash
# Server: start frps with its server configuration
./frps -c frps.toml

# Client: save this as frpc.toml, then start it
cat > frpc.toml <<'EOF'
serverAddr = "c2.example.com"
serverPort = 7000

[[proxies]]
name = "ssh"
type = "tcp"
localIP = "127.0.0.1"
localPort = 22
remotePort = 6000

[[proxies]]
name = "panel"
type = "http"
localPort = 8080
customDomains = ["panel.example.com"]
EOF
./frpc -c frpc.toml
```

</details>

現行プロジェクトのドキュメントには、QUICトランスポート、トークン/OIDC認証、帯域幅制限、ヘルスチェック、Goテンプレートの範囲マッピングが記載されています。これらのオプションを使う前に、導入環境に対応するリリースのドキュメントを確認してください。<sup>[[20]](#references)</sup>

## <span class="translation-source-anchor" id="pinggy-ssh-based"></span>Pinggy（SSHベース）

Pinggyのドキュメントでは、ポート443経由のSSHリバースフォワーディングが説明されているため、外向きのポート22によるSSH接続がブロックされているネットワークでも動作する場合があります。無料プランは60分後にタイムアウトし、再接続すると新しいURLが割り当てられます。一方、Proでは永続トンネルとカスタムドメインが利用できます。<sup>[[21]](#references)[[22]](#references)</sup>

```bash
# Random subdomain exposing localhost:3000 via SSH reverse tunnel
ssh -p 443 -R0:localhost:3000 qr@free.pinggy.io
```

Proでは、カスタムドメインと永続トンネルをリクエストできます。<sup>[[22]](#references)</sup>コマンドをループで囲むことで、一時トンネルを自動的に再作成できます。

## <span class="translation-source-anchor" id="threat-intel--opsec-notes"></span>脅威インテリジェンスとOPSECに関する注意事項

攻撃者は、一時的なインフラを介してリモートアクセス型トロイの木馬を配布するため、認証不要のCloudflareの`trycloudflare.com`エンドポイントなど、一時的なトンネリングを悪用してきました。Proofpointは、2024年2月に初めて確認された、Xworm、AsyncRAT、VenomRAT、GuLoader、Remcosが関与する活動を報告し、一時的なトンネルは静的なブロックリストに依存する防御を困難にすると指摘しました。<sup>[[23]](#references)</sup>トンネルやドメインは先手を打って定期的に変更し、使用中のトンネリングサービスに対する外部DNS照会の兆候を監視しましょう。そうすることで、ブルーチームによる検知やインフラの遮断を試みる動きを早期に察知できます。

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [Serveoのドキュメント](https://serveo.net/docs/)
- [2] [SocketXPのドキュメント - はじめに](https://docs.socketxp.com/guide/getting-started/getting-started/)
- [3] [ngrok Agentのコマンドラインインターフェース](https://ngrok.com/docs/agent/cli)
- [4] [ngrokのよくある質問](https://ngrok.com/docs/faq)
- [5] [Telebit.jsの旧CLIヘルプ](https://git.rootprojects.org/root/telebit.js/src/commit/4aaa87fd6ca5a8b149ce4a5f9d7b22ee5052f5d7/lib/en-us.toml)
- [6] [LocalXpose](https://localxpose.io/)
- [7] [LocalXposeのドキュメント](https://localxpose.gitbook.io/docs)
- [8] [Expose - サイトの共有](https://expose.dev/docs/client/sharing)
- [9] [Expose - TCPポートの共有](https://github.com/exposedev/expose/blob/master/docs/client/sharing-tcp-ports.md)
- [10] [localtunnel/localtunnel リポジトリ](https://github.com/localtunnel/localtunnel)
- [11] [Cloudflare ドキュメント - Cloudflare Tunnel の設定](https://developers.cloudflare.com/tunnel/setup/)
- [12] [Cloudflare Tunnel の概要](https://developers.cloudflare.com/tunnel/)
- [13] [Cloudflare ドキュメント - 便利な Tunnel コマンド](https://developers.cloudflare.com/tunnel/advanced/local-management/tunnel-useful-commands/)
- [14] [Cloudflare ドキュメント - ルーティング](https://developers.cloudflare.com/tunnel/routing/)
- [15] [Cloudflare ドキュメント - 設定ファイル](https://developers.cloudflare.com/tunnel/advanced/local-management/configuration-file/)
- [16] [Cloudflare Access のポリシー](https://developers.cloudflare.com/cloudflare-one/access-controls/policies/)
- [17] [Cloudflare ドキュメント - 実行パラメーター](https://developers.cloudflare.com/tunnel/advanced/run-parameters/)
- [18] [Tailscale Serve コマンド](https://tailscale.com/docs/reference/tailscale-cli/serve)
- [19] [Tailscale Funnel コマンド](https://tailscale.com/docs/reference/tailscale-cli/funnel)
- [20] [fatedier/frp - 高速リバースプロキシのリポジトリ](https://github.com/fatedier/frp)
- [21] [Pinggy ドキュメント - 使い方](https://pinggy.io/docs/usages/)
- [22] [Pinggy - シンプルなローカルホストトンネル](https://pinggy.io/)
- [23] [Proofpoint - 脅威アクターが Cloudflare Tunnel を悪用して RAT を配信](https://www.proofpoint.com/uk/blog/threat-insight/threat-actor-abuses-cloudflare-tunnels-deliver-rats)
- [24] [Cloudflare ドキュメント - Tunnel のルーティングと対応プロトコル](https://developers.cloudflare.com/tunnel/concepts/routing/)

{{#include ../banners/hacktricks-training.md}}
