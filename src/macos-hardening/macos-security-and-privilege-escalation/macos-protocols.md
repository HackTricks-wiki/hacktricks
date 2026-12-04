# <span class="translation-source-anchor" id="macos-network-services--protocols"></span>macOSのネットワークサービスとプロトコル

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="remote-access-services"></span>リモートアクセスサービス

macOSシステムへのリモートアクセスに一般的に使われるサービスです。<sup>[[11]](#references)</sup>\
`System Settings` --> `Sharing`で、これらのサービスを有効／無効にできます。<sup>[[1]](#references)</sup>

- **VNC**（「画面共有」と呼ばれる、tcp:5900）
- **SSH**（「リモートログイン」と呼ばれる、tcp:22）
- **Apple Remote Desktop**（ARD、「リモート管理」とも呼ばれる、tcp:3283、tcp:5900）
- **AppleEvent**（「リモートAppleイベント」と呼ばれる、tcp:3031）

次のコマンドを実行して、有効になっているものがあるか確認します。

```bash
rmMgmt=$(netstat -na | grep LISTEN | grep tcp46 | grep "*.3283" | wc -l);
scrShrng=$(netstat -na | grep LISTEN | egrep 'tcp4|tcp6' | grep "*.5900" | wc -l);
flShrng=$(netstat -na | grep LISTEN | egrep 'tcp4|tcp6' | egrep "\\*.88|\\*.445|\\*.548" | wc -l);
rLgn=$(netstat -na | grep LISTEN | egrep 'tcp4|tcp6' | grep "*.22" | wc -l);
rAE=$(netstat -na | grep LISTEN | egrep 'tcp4|tcp6' | grep "*.3031" | wc -l);
bmM=$(netstat -na | grep LISTEN | egrep 'tcp4|tcp6' | grep "*.4488" | wc -l);
printf "\nThe following services are OFF if '0', or ON otherwise:\nScreen Sharing: %s\nFile Sharing: %s\nRemote Login: %s\nRemote Mgmt: %s\nRemote Apple Events: %s\nBack to My Mac: %s\n\n" "$scrShrng" "$flShrng" "$rLgn" "$rmMgmt" "$rAE" "$bmM";
```

### <span class="translation-source-anchor" id="enumerating-sharing-configuration-locally"></span>共有設定をローカルで列挙する

Macでローカルコードを実行できる場合は、リスニングソケットだけでなく、**設定済みの状態を確認**してください。通常、`systemsetup`と`launchctl`でサービスが管理上有効になっているかがわかり、`kickstart`と`system_profiler`で実際に適用されているARD／共有設定を確認できます。

```bash
system_profiler SPSharingDataType
sudo /usr/sbin/systemsetup -getremotelogin
sudo /usr/sbin/systemsetup -getremoteappleevents
sudo /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/Resources/kickstart -status
sudo launchctl print-disabled system | egrep 'com.apple.screensharing|com.apple.AEServer|ssh'
```

### <span class="translation-source-anchor" id="pentesting-ard"></span>ARDのペネトレーションテスト

Apple Remote Desktop（ARD）は、macOS向けにカスタマイズされた[Virtual Network Computing（VNC）](https://en.wikipedia.org/wiki/Virtual_Network_Computing)の拡張版で、追加機能を備えています。ARDの注目すべき脆弱性は、画面制御パスワードの認証方式にあります。この方式ではパスワードの最初の8文字しか使用されません。そのため、デフォルトのレート制限がなく、Hydraや[GoRedShell](https://github.com/ahhh/GoRedShell/)などのツールを使った[ブルートフォース攻撃](https://thudinh.blogspot.com/2017/09/brute-forcing-passwords-with-thc-hydra.html)を受けやすくなっています。<sup>[[2]](#references)</sup>

脆弱なインスタンスは、**nmap**の`vnc-info`スクリプトで特定できます。`VNC Authentication (2)`に対応したサービスは、パスワードが8文字に切り詰められるため、特にブルートフォース攻撃を受けやすくなっています。

権限昇格、GUIアクセス、ユーザー監視などの管理タスクでARDを有効にするには、次のコマンドを使用します。

```bash
sudo /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/Resources/kickstart -activate -configure -allowAccessFor -allUsers -privs -all -clientopts -setmenuextra -menuextra yes
```

ARDでは、監視、共有制御、フルコントロールなど、さまざまなレベルの制御が可能で、ユーザーパスワードを変更した後もセッションが維持されます。管理ユーザーの場合、Unixコマンドを直接送信し、rootとして実行できます。タスクのスケジュール設定とリモートSpotlight検索も注目すべき機能です。複数のマシンを対象に、リモートから負荷を抑えて機密ファイルを検索できます。

運用者の観点では、**Monterey 12.1以降、管理対象のフリートでリモート有効化のワークフローが変更されました**。対象のMDMをすでに制御している場合、新しいシステムでリモートデスクトップ機能を有効にするには、Appleの`EnableRemoteDesktop`コマンドが最も簡潔な方法です。ホストにすでに足がかりを得ている場合、コマンドラインからARDの権限を調査または再設定するのに、`kickstart`が引き続き役立ちます。

#### <span class="translation-source-anchor" id="apple-screen-sharing-rfb-003889--security-type-36-pre-auth-file-copy-abuse"></span>Apple画面共有（RFB 003.889／セキュリティタイプ36）の事前認証ファイルコピーの悪用

最近の`screensharingd`の調査により、Apple画面共有は常に従来型のVNC認証を使うわけではないことがわかりました。新しいビルドでは**RFB `003.889`** を使用し、**セキュリティタイプ`36`** を通知します。ここではまず**SRP**で認証し、`ccsrp_server_verify_session`が成功した後にのみ**ChaCha20-Poly1305**が設定されます。公開された報告では、このバグは**macOS Tahoe 26.6**（**2026年7月27日**）で修正済みとされています。<sup>[[8]](#references)</sup><sup>[[9]](#references)</sup>

覚えておくと便利なパターンは、**古いステータスを使ったパーサーバイパス**です。4バイトの長さ読み取りに成功した後は、オーバーサイズやエラーの各分岐で、必ず新しいエラーを返す必要があります。影響を受けるビルドでは、ビッグエンディアンのSRPフレーム長 **`>= 32768`** によって、拒否処理が前回の`NetBufferRead`の成功結果（`0`）を再利用します。そのため、パスワードの証明が行われず、トランスポート暗号も設定されていないにもかかわらず、呼び出し元はセッションを認証済みとして設定します。未読バイトは共有ソケットバッファに残るため、攻撃者は**不正なSRPデータと認証後のRFBメッセージを同じTCPバーストでパイプライン処理し**、それらを**平文の認証済みトラフィック**として解析させることができます。<sup>[[8]](#references)</sup>

バイパス後は、Apple独自の**ファイルコピー**メッセージ **`0x22`** が**root権限での任意ファイル読み書きプリミティブ**になります。これは`screensharingd`がrootとして実行されるためです。<sup>[[8]](#references)</sup>

```text
[u8 0x22][u8 sub][be32 L]
[be16 ver][be16 kind][be32 sid][be32 arg]
[L-12 bytes payload]
```

- `kind=1` / `StartFileSend`：任意のファイル読み取り
- `kind=2` / `StartFileReceive`：任意のファイル書き込み
- 異なる`sid`値を使うと、1つの接続内で複数のトランザクションをパイプライン処理できます
- `kind=101`（`NewItem`）では、通常ファイルの場合、バイト`14` / `arg[0]`を`0x01`に設定し、ペイロードオフセット`+42`には**ゼロ以外**のビッグエンディアン形式のファイルサイズを、ペイロードオフセット`+0x5a`には目的のUnixモードを設定します（crontabを対象とする場合は`0600`）。

書き込み後に興味深い侵入経路となる、書き込み可能なパスには **`/etc/sudoers.d/`**、**`/etc/zshenv`**、**`/Library/LaunchDaemons/`**、**`/var/root/.ssh/authorized_keys`** があります。**SIPは認証バイパスやroot権限でのファイル読み取りを阻止しません**、ただし、**`/var/at`** など、一部の書き込み先は阻止するため、cronを使った実行はSIPが無効の場合に限られます。SIPがデフォルトで有効なホストでは、即座のコード実行ではなく、**「root権限で、特権的な自動読み込み対象ファイルに書き込む」** ことを念頭に置きましょう。<sup>[[8]](#references)</sup>

同じ調査で明らかになった、もう1つのSRPの落とし穴は、サーバーが`A > 0`だけでなく、（RFC 5054に従って）**`A mod N != 0`** を検証しなければならないことです。**`A = N`** を受け入れると、共有秘密をゼロにできてしまい、パスワード検証が損なわれる可能性があります。<sup>[[8]](#references)</sup><sup>[[10]](#references)</sup>

**検出の手がかり**

- 最初のSRPフレーム長が **`>= 32768`** である、セキュリティタイプ`36`のセッション
- SRP証明の成功や暗号の設定より前に、平文の **`0x22`** ファイルコピー通信の処理を開始するセッション
- **TCP/5900**への短時間の再試行が繰り返され、1回のバースト内に複数のファイルコピー`sid`値が含まれる
- Screen Sharingに公開された後に、**`/etc/zshenv`**、**`/etc/sudoers.d/*`**、**`/Library/LaunchDaemons/*.plist`** が予期せず作成される、またはScreen Sharingに公開された後に、**`/var/root/.ssh/authorized_keys`** が予期せず作成される

### <span class="translation-source-anchor" id="pentesting-remote-apple-events-rae--eppc"></span>Remote Apple Events（RAE / EPPC）のペネトレーションテスト

Appleは、現在のシステム設定でこの機能を**リモートアプリケーションスクリプティング**と呼んでいます。内部では、`com.apple.AEServer`サービスを介して、**TCP/3031**上の**EPPC**経由で**Apple Event Manager**をリモートに公開しています。Palo AltoのUnit 42は、実用的な**macOSのラテラルムーブメント**のプリミティブとして改めて注目しました。有効な認証情報があり、RAEサービスが有効になっていれば、オペレーターはリモートMac上のスクリプト対応アプリケーションを操作できるためです。<sup>[[6]](#references)</sup>

便利な確認方法：

```bash
sudo /usr/sbin/systemsetup -getremoteappleevents
sudo launchctl print-disabled system | grep AEServer
lsof -nP -iTCP:3031 -sTCP:LISTEN
```

対象の管理者権限または root 権限をすでに持っていて、有効にしたい場合：

```bash
sudo /usr/sbin/systemsetup -setremoteappleevents on
```

別の Mac からの基本的な接続テスト：

```bash
osascript -e 'tell application "Finder" of machine "eppc://user:pass@192.0.2.10" to get name of startup disk'
```

実際には、悪用の対象は Finder に限りません。必要な Apple イベントを受け付ける**スクリプト実行可能なアプリケーション**は、いずれもリモート攻撃対象となるため、内部の macOS ネットワークで認証情報が窃取された後は、RAE が特に注目されます。

#### <span class="translation-source-anchor" id="recent-screen-sharing--ard-vulnerabilities-2023-2025"></span>最近の画面共有／ARD の脆弱性（2023～2025年）

| 年 | CVE | コンポーネント | 影響 | 修正バージョン |
|------|-----|-----------|--------|----------|
|2023|CVE-2023-42940|画面共有|セッションの描画に誤りがあると、*別の*デスクトップやウインドウが送信され、機密情報が漏えいする可能性がありました。|macOS Sonoma 14.2.1（2023年12月）<sup>[[3]](#references)</sup>|
|2024|CVE-2024-44248|画面共有サーバ|状態管理の問題により、画面共有へのアクセス権を持つユーザーが**別のユーザーの画面**を閲覧できる可能性がありました。|macOS Ventura 13.7.2／Sonoma 14.7.2／Sequoia 15.1（2024年10～12月）<sup>[[7]](#references)</sup>|

**セキュリティ強化のヒント**

* 厳密に必要でない場合は、*画面共有*／*リモート管理*を無効にしてください。
* macOS を常に最新の状態に保ってください（Apple は通常、直近3世代のメジャーリリースにセキュリティ修正を提供します）。
* 可能な場合は、**強力なパスワード**を使用し、*「VNCビューワでパスワードを使って画面を操作する」* オプションを*有効にする*のではなく、**無効**にしてください。
* TCP 5900／3283 をインターネットに公開せず、VPN の背後にサービスを配置してください。
* アプリケーションファイアウォールのルールを追加し、`ARDAgent`をローカルサブネットに制限してください：

  ```bash
  sudo /usr/libexec/ApplicationFirewall/socketfilterfw --add /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/MacOS/ARDAgent
  sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setblockapp /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/MacOS/ARDAgent on
  ```

---

## <span class="translation-source-anchor" id="bonjour-protocol"></span>Bonjourプロトコル

BonjourはAppleが設計したテクノロジーで、**同じネットワーク上のデバイスが、互いに提供されているサービスを検出できる**ようにします。Rendezvous、**Zero Configuration**、またはZeroconfとも呼ばれるこの技術により、デバイスはTCP/IPネットワークに参加し、**IPアドレスを自動的に選択**して、他のネットワークデバイスにサービスを通知できます。

Bonjourが提供するゼロコンフィギュレーションネットワーキングにより、デバイスは次のことが可能になります。

- DHCPサーバーがなくても**IPアドレスを自動的に取得する**。
- DNSサーバーを必要とせずに**名前からアドレスへの変換**を行う。
- ネットワーク上で利用可能なサービスを**検出する**。

Bonjourを使用するデバイスは、自身に**169.254/16の範囲のIPアドレス**を割り当て、ネットワーク上で重複がないことを確認します。Macではこのサブネットのルーティングテーブルエントリが保持され、`netstat -rn | grep 169`で確認できます。

DNSにはBonjourが**マルチキャストDNS（mDNS）プロトコル**を使用します。mDNSは**ポート5353/UDP**で動作し、**標準的なDNSクエリ**を使用しますが、宛先は**マルチキャストアドレス224.0.0.251**です。この方法により、ネットワーク上で待ち受けているすべてのデバイスがクエリを受信して応答できるため、それぞれのレコードを更新できます。

ネットワークに参加すると、各デバイスは自ら名前を選択します。通常は末尾が **.local**で、ホスト名から生成される場合も、ランダムに生成される場合もあります。

ネットワーク内のサービス検出は、**DNS Service Discovery（DNS-SD）** によって実現されます。DNS SRVレコードの形式を活用し、DNS-SDでは**DNS PTRレコード**を使用して、複数のサービスを一覧表示できます。特定のサービスを探すクライアントは`<Service>.<Domain>`のPTRレコードを要求します。そのサービスが複数のホストで提供されている場合は、`<Instance>.<Service>.<Domain>`の形式のPTRレコード一覧が返されます。

`dns-sd`ユーティリティを使うと、**ネットワークサービスの検出と広告**を行えます。使用例を以下に示します。

### <span class="translation-source-anchor" id="searching-for-ssh-services"></span>SSHサービスを検索する

ネットワーク上のSSHサービスを検索するには、次のコマンドを使用します。

```bash
dns-sd -B _ssh._tcp
```

このコマンドは\_ssh.\_tcpサービスのブラウズを開始し、タイムスタンプ、フラグ、インターフェース、ドメイン、サービスタイプ、インスタンス名などの詳細を出力します。

### <span class="translation-source-anchor" id="advertising-an-http-service"></span>HTTPサービスを広告する

HTTPサービスを広告するには、次のコマンドを使用します。

```bash
dns-sd -R "Index" _http._tcp . 80 path=/index.html
```

このコマンドは、ポート80でパス`/index.html`を持つ「Index」という名前のHTTPサービスを登録します。

続いて、ネットワーク上のHTTPサービスを検索するには、次のコマンドを使用します。

```bash
dns-sd -B _http._tcp
```

サービスが起動すると、自身の存在をマルチキャストして、サブネット上のすべてのデバイスに利用可能になったことを通知します。これらのサービスに関心のあるデバイスは、リクエストを送る必要はなく、通知を待ち受けるだけでかまいません。

より使いやすいインターフェースとして、Apple App Storeで入手できる**Discovery - DNS-SD Browser**アプリを使うと、ローカルネットワークで提供されているサービスを可視化できます。

また、`python-zeroconf`ライブラリを使ってサービスをブラウズ、検出するカスタムスクリプトを作成できます。[**python-zeroconf**](https://github.com/jstasiak/python-zeroconf)のスクリプトでは、`_http._tcp.local.`サービスを対象とするサービスブラウザーを作成し、追加または削除されたサービスを出力する方法を示します。

```python
from zeroconf import ServiceBrowser, Zeroconf

class MyListener:

    def remove_service(self, zeroconf, type, name):
        print("Service %s removed" % (name,))

    def add_service(self, zeroconf, type, name):
        info = zeroconf.get_service_info(type, name)
        print("Service %s added, service info: %s" % (name, info))

zeroconf = Zeroconf()
listener = MyListener()
browser = ServiceBrowser(zeroconf, "_http._tcp.local.", listener)
try:
    input("Press enter to exit...\n\n")
finally:
    zeroconf.close()
```

### <span class="translation-source-anchor" id="macos-specific-bonjour-hunting"></span>macOS固有のBonjour探索

macOSネットワークでは、ターゲットに直接触れることなく**リモート管理用の接点**を見つけるには、Bonjourが最も手軽な方法であることがよくあります。Apple Remote Desktop自体もBonjour経由でクライアントを検出できるため、同じ検出データが攻撃者にも役立ちます。

```bash
# Enumerate every advertised service type first
dns-sd -B _services._dns-sd._udp local

# Then look for common macOS admin surfaces
dns-sd -B _rfb._tcp local      # Screen Sharing / VNC
dns-sd -B _ssh._tcp local      # Remote Login
dns-sd -B _eppc._tcp local     # Remote Apple Events / EPPC

# Resolve a specific instance to hostname, port and TXT data
dns-sd -L "<Instance>" _rfb._tcp local
dns-sd -L "<Instance>" _eppc._tcp local
```

より広範な**mDNSのなりすまし、偽装、サブネット間の検出**手法については、専用ページをご覧ください。

{{#ref}}
../../network-services-pentesting/5353-udp-multicast-dns-mdns.md
{{#endref}}

### <span class="translation-source-anchor" id="enumerating-bonjour-over-the-network"></span>ネットワーク経由でBonjourを列挙する

* **Nmap NSE** – 単一ホストがアドバタイズするサービスを検出します。

  ```bash
  nmap -sU -p 5353 --script=dns-service-discovery <target>
  ```

  `dns-service-discovery`スクリプトは`_services._dns-sd._udp.local`クエリを送信し、その後、アドバタイズされた各サービスの種類を列挙します。 

* **mdns_recon** – ユニキャストクエリに応答する*設定ミスのある* mDNSレスポンダーを範囲全体にわたってスキャンするPythonツールです（サブネット／WANを越えて到達可能なデバイスの検出に便利です）。

  ```bash
  git clone https://github.com/chadillac/mdns_recon && cd mdns_recon
  python3 mdns_recon.py -r 192.0.2.0/24 -s _ssh._tcp.local
  ```

  これにより、ローカルリンク外でBonjour経由のSSHを公開しているホストが返されます。 

### <span class="translation-source-anchor" id="security-considerations--recent-vulnerabilities-2024-2025"></span>セキュリティ上の考慮事項と最近の脆弱性（2024～2025年）

| 年 | CVE | 深刻度 | 問題 | 修正バージョン |
|------|-----|----------|-------|------------|
|2024|CVE-2024-44183|中|*mDNSResponder*のロジックエラーにより、細工されたパケットで**サービス拒否**を引き起こすことが可能でした。|macOS Ventura 13.7 / Sonoma 14.7 / Sequoia 15.0（2024年9月）<sup>[[4]](#references)</sup>|
|2025|CVE-2025-31222|高|*mDNSResponder*の正確性に関する問題が悪用され、**ローカル権限昇格**につながる可能性がありました。|macOS Ventura 13.7.6 / Sonoma 14.7.6 / Sequoia 15.5（2025年5月）<sup>[[5]](#references)</sup>|

**緩和策のガイダンス**

1. UDP 5353を*リンクローカル*スコープに制限します。ワイヤレスコントローラー、ルーター、ホストベースのファイアウォールでブロックするか、レート制限を設定してください。
2. サービス検出が不要なシステムでは、Bonjourを完全に無効にします：

   ```bash
   sudo launchctl unload -w /System/Library/LaunchDaemons/com.apple.mDNSResponder.plist
   ```
3. Bonjourを内部で使用する必要がある一方で、ネットワーク境界を越えてはならない環境では、*AirPlayレシーバー*のプロファイル制限（MDM）またはmDNSプロキシを使用してください。
4. **システム整合性保護（SIP）** を有効にし、macOSを最新の状態に保ちます。上記の脆弱性はいずれも速やかに修正されましたが、完全に保護するにはSIPが有効である必要がありました。

### <span class="translation-source-anchor" id="disabling-bonjour"></span>Bonjourを無効にする

セキュリティ上の懸念やその他の理由でBonjourを無効にする場合は、次のコマンドを使用できます：

```bash
sudo launchctl unload -w /System/Library/LaunchDaemons/com.apple.mDNSResponder.plist
```

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [Macハッカーのハンドブック](https://www.amazon.com/-/es/Charlie-Miller-ebook-dp-B004U7MUMU/dp/B004U7MUMU/ref=mt_other?_encoding=UTF8&me=&qid=)
- [2] [LockBoxx - macOSレッドチーム演習 206：ARD（Appleリモートデスクトッププロトコル）](https://lockboxx.blogspot.com/2019/07/macos-red-teaming-206-ard-apple-remote.html)
- [3] [NVD – CVE-2023-42940](https://nvd.nist.gov/vuln/detail/CVE-2023-42940)
- [4] [NVD – CVE-2024-44183](https://nvd.nist.gov/vuln/detail/CVE-2024-44183)
- [5] [NVD – CVE-2025-31222](https://nvd.nist.gov/vuln/detail/CVE-2025-31222)
- [6] [Palo Alto Unit 42 - macOSでのラテラルムーブメント：独自かつ広く使われる手法と実環境での事例](https://unit42.paloaltonetworks.com/unique-popular-techniques-lateral-movement-macos/)
- [7] [Appleサポート - macOS Sonoma 14.7.2のセキュリティコンテンツについて](https://support.apple.com/en-us/121840)
- [8] [Apple画面共有の認証前RCE](https://warez.sl0p.foo/apple-screensharing-rce/)
- [9] [Appleサポート - macOS Tahoe 26.6のセキュリティコンテンツについて](https://support.apple.com/en-us/128067)
- [10] [RFC 5054 - TLS認証におけるセキュアリモートパスワード（SRP）プロトコルの使用](https://www.rfc-editor.org/rfc/rfc5054)
- [11] [Macマルウェアの技法、第1巻：分析 - Patrick Wardle](https://taomm.org/)

{{#include ../../banners/hacktricks-training.md}}
