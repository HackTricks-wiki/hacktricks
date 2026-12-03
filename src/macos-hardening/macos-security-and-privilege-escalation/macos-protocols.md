# <span class="translation-source-anchor" id="macos-network-services--protocols"></span>macOSのネットワークサービスとプロトコル

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="remote-access-services"></span>リモートアクセスサービス

macOSシステムへのリモートアクセスでよく使われるサービスです。<sup>[[11]](#references)</sup>\
これらのサービスは、`System Settings` --> `Sharing`で有効化／無効化できます。<sup>[[1]](#references)</sup>

- **VNC**（「画面共有」とも呼ばれます）（tcp:5900）
- **SSH**（「リモートログイン」とも呼ばれます）（tcp:22）
- **Apple Remote Desktop**（ARD）、または「リモート管理」（tcp:3283、tcp:5900）
- **AppleEvent**（「リモートAppleイベント」とも呼ばれます）（tcp:3031）

次のコマンドを実行して、有効になっているサービスがあるか確認します。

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

Mac上でローカルコードを実行できる場合は、待ち受けソケットだけでなく、**設定されている状態を確認**してください。通常、`systemsetup`と`launchctl`でサービスが管理者によって有効化されているかを確認でき、`kickstart`と`system_profiler`はARD／共有の実際の設定を確認するのに役立ちます。

```bash
system_profiler SPSharingDataType
sudo /usr/sbin/systemsetup -getremotelogin
sudo /usr/sbin/systemsetup -getremoteappleevents
sudo /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/Resources/kickstart -status
sudo launchctl print-disabled system | egrep 'com.apple.screensharing|com.apple.AEServer|ssh'
```

### <span class="translation-source-anchor" id="pentesting-ard"></span>ARDのペネトレーションテスト

Apple Remote Desktop（ARD）は、macOS向けに調整され、追加機能を備えた[Virtual Network Computing（VNC）](https://en.wikipedia.org/wiki/Virtual_Network_Computing)の拡張版です。ARDの顕著な脆弱性の一つは、制御画面のパスワード認証方式です。パスワードの先頭8文字しか使用しません。そのため、デフォルトの試行回数制限がないことから、Hydraや[GoRedShell](https://github.com/ahhh/GoRedShell/)などのツールを使った[ブルートフォース攻撃](https://thudinh.blogspot.com/2017/09/brute-forcing-passwords-with-thc-hydra.html)に対して脆弱です。<sup>[[2]](#references)</sup>

脆弱なインスタンスは、**nmap**の`vnc-info`スクリプトで特定できます。`VNC Authentication (2)`をサポートするサービスは、パスワードが8文字に切り詰められるため、特にブルートフォース攻撃を受けやすくなります。

権限昇格、GUIアクセス、ユーザー監視など、さまざまな管理タスクでARDを有効にするには、次のコマンドを使用します。

```bash
sudo /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/Resources/kickstart -activate -configure -allowAccessFor -allUsers -privs -all -clientopts -setmenuextra -menuextra yes
```

ARDでは、監視、共有操作、フルコントロールなど、柔軟な制御レベルを利用できます。ユーザーのパスワードを変更した後もセッションは維持されます。管理ユーザーの場合、Unixコマンドを直接送信し、rootとして実行できます。タスクのスケジュール設定とリモートSpotlight検索も注目すべき機能です。複数のマシンにまたがって、機密ファイルをリモートから低負荷で検索できます。

オペレーターの観点では、**Monterey 12.1以降、管理対象フリートでリモート有効化のワークフローが変更されました**。すでに被害者のMDMを制御している場合、新しいシステムでリモートデスクトップ機能を有効にするには、Appleの`EnableRemoteDesktop`コマンドが最も簡潔な方法であることがよくあります。すでにホストに足掛かりがある場合、コマンドラインからARDの権限を調査または再設定するには、`kickstart`が今でも役立ちます。

#### <span class="translation-source-anchor" id="apple-screen-sharing-rfb-003889--security-type-36-pre-auth-file-copy-abuse"></span>Apple画面共有（RFB 003.889／セキュリティタイプ36）の認証前ファイルコピー悪用

最近の`screensharingd`に関する調査では、Apple画面共有が常に従来のVNC認証方式とは限らないことが示されました。新しいビルドでは**RFB `003.889`** を使用し、**セキュリティタイプ`36`** を提示します。この方式では、まず**SRP**で認証を行い、`ccsrp_server_verify_session`が成功した後にのみ**ChaCha20-Poly1305**が設定されます。公開された報告では、このバグは**macOS Tahoe 26.6**（**2026年7月27日**）で修正済みとされています。<sup>[[8]](#references)</sup><sup>[[9]](#references)</sup>

覚えておくと役立つパターンは、**古いステータスを利用したパーサーバイパス**です。4バイトの長さ読み取りが成功した後は、サイズ超過やエラーのすべての分岐で、新しいエラーを返す必要があります。影響を受けるビルドでは、ビッグエンディアンのSRPフレーム長 **`>= 32768`** により、拒否処理で直前の`NetBufferRead`の成功値（`0`）が再利用されます。その結果、パスワードの証明が実行されず、トランスポート暗号も設定されていないにもかかわらず、呼び出し元はセッションを認証済みとして設定します。未読バイトは共有ソケットバッファに残るため、攻撃者は**不正なSRPデータと認証後のRFBメッセージを、同じTCPバーストにパイプライン化**し、それらを**暗号化されていない認証済みトラフィック**として解析させることができます。<sup>[[8]](#references)</sup>

バイパス後は、Apple独自の**ファイルコピー**メッセージ **`0x22`** が**root権限でのファイル読み書きプリミティブ**になります。`screensharingd`がrootとして動作するためです。<sup>[[8]](#references)</sup>

```text
[u8 0x22][u8 sub][be32 L]
[be16 ver][be16 kind][be32 sid][be32 arg]
[L-12 bytes payload]
```

- `kind=1` / `StartFileSend`：任意のファイル読み取り
- `kind=2` / `StartFileReceive`：任意のファイル書き込み
- 異なる`sid`値を使えば、1つの接続で複数のトランザクションをパイプライン化できます
- `kind=101`（`NewItem`）では、通常ファイルの場合、バイト`14` / `arg[0]`を`0x01`に設定し、ペイロードのオフセット`+42`には**ゼロ以外**のビッグエンディアン形式のファイルサイズを、ペイロードのオフセット`+0x5a`には目的のUnixモードを設定します（crontabを対象とする場合は`0600`）。

書き込み後の興味深い侵入経路として、書き込み可能なパスである **`/etc/sudoers.d/`**、**`/etc/zshenv`**、**`/Library/LaunchDaemons/`**、**`/var/root/.ssh/authorized_keys`** などがあります。**SIPは認証バイパスやroot権限でのファイル読み取りを防ぎません**。ただし、**`/var/at`** など、一部の書き込み先はブロックするため、cronを使った実行はSIPが無効な場合に限られます。SIPがデフォルトで有効なホストでは、即時のコード実行ではなく、**「特権プロセスが自動的に読み込むファイルへのroot権限での書き込み」** として考えてください。<sup>[[8]](#references)</sup>

同じ調査で明らかになったSRPの別の落とし穴として、サーバーは`A > 0`だけでなく、（RFC 5054に従い）**`A mod N != 0`** を検証する必要があります。**`A = N`** を受け入れると、共有秘密をゼロにでき、パスワード検証が損なわれるおそれがあります。<sup>[[8]](#references)</sup><sup>[[10]](#references)</sup>

**検出のヒント**

- 最初のSRPフレーム長が **`>= 32768`** である、セキュリティタイプ`36`のセッション
- SRPの証明が成功する、または暗号が設定される前に、暗号化されていない **`0x22`** のファイルコピー通信の処理を開始するセッション
- **TCP/5900**への短時間の再試行が繰り返され、1回のバースト内に複数のファイルコピー`sid`値が含まれる
- Screen Sharingへの露出後に、**`/etc/zshenv`**、**`/etc/sudoers.d/*`**、**`/Library/LaunchDaemons/*.plist`**、または **`/var/root/.ssh/authorized_keys`** が予期せず作成される

### <span class="translation-source-anchor" id="pentesting-remote-apple-events-rae--eppc"></span>リモートApple Events（RAE / EPPC）のペネトレーションテスト

Appleは、最新の「システム設定」ではこの機能を**リモートアプリケーションスクリプティング**と呼んでいます。内部的には、`com.apple.AEServer`サービスを介して、**TCP/3031**上の**EPPC**経由で**Apple Event Manager**をリモートに公開します。Palo AltoのUnit 42は、実用的な**macOSのラテラルムーブメント**のプリミティブとして、これを改めて取り上げました。有効な認証情報と有効化されたRAEサービスがあれば、オペレーターはリモートMac上のスクリプト対応アプリケーションを操作できるためです。<sup>[[6]](#references)</sup>

役立つ確認項目：

```bash
sudo /usr/sbin/systemsetup -getremoteappleevents
sudo launchctl print-disabled system | grep AEServer
lsof -nP -iTCP:3031 -sTCP:LISTEN
```

対象で既に管理者/root権限を持っていて、有効にしたい場合：

```bash
sudo /usr/sbin/systemsetup -setremoteappleevents on
```

別のMacからの基本的な接続テスト：

```bash
osascript -e 'tell application "Finder" of machine "eppc://user:pass@192.0.2.10" to get name of startup disk'
```

実際には、悪用の対象はFinderに限りません。必要なAppleイベントを受け付ける**スクリプト対応アプリケーション**はどれもリモート攻撃対象になり得るため、社内のmacOSネットワークで認証情報が盗まれた後は、RAEが特に注目されます。

#### <span class="translation-source-anchor" id="recent-screen-sharing--ard-vulnerabilities-2023-2025"></span>Screen Sharing / ARDの最近の脆弱性（2023～2025年）

| 年 | CVE | コンポーネント | 影響 | 修正バージョン |
|------|-----|-----------|--------|----------|
|2023|CVE-2023-42940|画面共有|セッションの描画に誤りがあると、*別の*デスクトップやウィンドウが送信され、機密情報が漏えいするおそれがありました|macOS Sonoma 14.2.1（2023年12月）<sup>[[3]](#references)</sup>|
|2024|CVE-2024-44248|画面共有サーバー|画面共有へのアクセス権を持つユーザーが、状態管理の問題により**別のユーザーの画面**を閲覧できる可能性がありました|macOS Ventura 13.7.2 / Sonoma 14.7.2 / Sequoia 15.1（2024年10～12月）<sup>[[7]](#references)</sup>|

**セキュリティ強化のヒント**

* 厳密に必要でない場合は、*画面共有*/*リモート管理*を無効にしてください。
* macOSを常に最新の状態に保ってください（Appleは通常、直近3世代のメジャーリリースにセキュリティ修正を提供します）。
* 可能な場合は、**強力なパスワード**を使用し、*さらに* *「VNCビューアでパスワードを使って画面を操作できる」* オプションを**無効**にしてください。
* TCP 5900/3283をインターネットに公開せず、VPN経由でサービスを利用してください。
* アプリケーションファイアウォールのルールを追加し、`ARDAgent`をローカルサブネットに制限してください：

  ```bash
  sudo /usr/libexec/ApplicationFirewall/socketfilterfw --add /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/MacOS/ARDAgent
  sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setblockapp /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/MacOS/ARDAgent on
  ```

---

## <span class="translation-source-anchor" id="bonjour-protocol"></span>Bonjourプロトコル

Appleが設計したBonjourを使うと、**同じネットワーク上のデバイスが、互いに提供しているサービスを検出できます**》。Rendezvous、**Zero Configuration**、またはZeroconfとも呼ばれるこの技術により、デバイスはTCP/IPネットワークに参加し、**IPアドレスを自動的に選択**して、他のネットワークデバイスに自身のサービスをブロードキャストできます。

Bonjourが提供するゼロコンフィギュレーションネットワーキングにより、デバイスは次のことが可能になります。

- DHCPサーバーがなくても、**IPアドレスを自動的に取得する**。
- DNSサーバーを必要とせずに、**名前をアドレスに変換する**。
- ネットワーク上で利用可能なサービスを**検出する**。

Bonjourを使用するデバイスは、**169.254/16の範囲からIPアドレス**を割り当て、そのアドレスがネットワーク上で一意であることを確認します。Macはこのサブネットのルーティングテーブルエントリを保持しており、`netstat -rn | grep 169`で確認できます。

DNSには、Bonjourは**マルチキャストDNS（mDNS）プロトコル**を使用します。mDNSは**5353/UDPポート**で動作し、**標準的なDNSクエリ**を使用しますが、宛先には**マルチキャストアドレス224.0.0.251**を指定します。この方法により、ネットワーク上で待ち受けているすべてのデバイスがクエリを受信して応答できるため、それぞれのレコードを更新できます。

ネットワークに参加すると、各デバイスは自ら名前を選択します。通常は **.local**で終わる名前で、ホスト名に基づく場合もあれば、ランダムに生成される場合もあります。

ネットワーク内でのサービス検出は、**DNS Service Discovery（DNS-SD）** によって実現されます。DNS SRVレコードの形式を活用し、DNS-SDは**DNS PTRレコード**を使って複数のサービスを一覧表示できるようにします。特定のサービスを探しているクライアントは、`<Service>.<Domain>`のPTRレコードを要求します。そのサービスが複数のホストで利用可能な場合、`<Instance>.<Service>.<Domain>`の形式のPTRレコードの一覧が返されます。

`dns-sd`ユーティリティを使うと、ネットワークサービスの**検出と広告**ができます。使用例をいくつか紹介します。

### <span class="translation-source-anchor" id="searching-for-ssh-services"></span>SSHサービスを検索する

ネットワーク上のSSHサービスを検索するには、次のコマンドを使用します。

```bash
dns-sd -B _ssh._tcp
```

このコマンドは\_ssh.\_tcpサービスの検索を開始し、タイムスタンプ、フラグ、インターフェース、ドメイン、サービスタイプ、インスタンス名などの詳細を出力します。

### <span class="translation-source-anchor" id="advertising-an-http-service"></span>HTTPサービスを広告する

HTTPサービスを広告するには、次のコマンドを使用します。

```bash
dns-sd -R "Index" _http._tcp . 80 path=/index.html
```

このコマンドは、ポート80でパス`/index.html`を使う「Index」という名前のHTTPサービスを登録します。

続いてネットワーク上のHTTPサービスを検索するには、次のようにします。

```bash
dns-sd -B _http._tcp
```

サービスが起動すると、自身の存在をマルチキャストすることで、サブネット上のすべてのデバイスに利用可能であることを通知します。こうしたサービスに関心のあるデバイスは、リクエストを送信する必要はなく、通知を待ち受けるだけで済みます。

より使いやすいインターフェースとして、Apple App Storeで入手できる**Discovery - DNS-SD Browser**アプリを使うと、ローカルネットワークで提供されているサービスを視覚的に確認できます。

また、`python-zeroconf`ライブラリを使用してサービスを参照・検出するカスタムスクリプトを作成することもできます。[**python-zeroconf**](https://github.com/jstasiak/python-zeroconf)スクリプトでは、`_http._tcp.local.`サービスを対象とするサービスブラウザーを作成し、追加または削除されたサービスを出力する方法を示しています。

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

macOSネットワークでは、標的に直接触れることなく**リモート管理の窓口**を見つけるには、Bonjourが最も手軽な方法であることがよくあります。Apple Remote Desktop自体もBonjour経由でクライアントを検出できるため、同じ検出データが攻撃者にも役立ちます。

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

より広範な**mDNSのなりすまし、偽装、サブネットをまたいだ検出**の手法については、専用ページをご覧ください。

{{#ref}}
../../network-services-pentesting/5353-udp-multicast-dns-mdns.md
{{#endref}}

### <span class="translation-source-anchor" id="enumerating-bonjour-over-the-network"></span>ネットワーク経由でBonjourを列挙する

* **Nmap NSE** – 単一ホストがアドバタイズするサービスを検出します。

  ```bash
  nmap -sU -p 5353 --script=dns-service-discovery <target>
  ```

  `dns-service-discovery`スクリプトは`_services._dns-sd._udp.local`クエリを送信し、アドバタイズされた各サービスの種類を列挙します。 

* **mdns_recon** – 範囲全体をスキャンし、ユニキャストクエリに応答する*設定ミスのある* mDNSレスポンダーを探すPythonツールです（サブネットやWANを越えて到達可能なデバイスの検出に便利です）。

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

1. UDP 5353を*リンクローカル*の範囲に制限し、ワイヤレスコントローラー、ルーター、ホストベースのファイアウォールでブロックするか、レート制限を設定します。
2. サービス検出が不要なシステムでは、Bonjourを完全に無効にします。

   ```bash
   sudo launchctl unload -w /System/Library/LaunchDaemons/com.apple.mDNSResponder.plist
   ```
3. Bonjourを内部で使用する必要がある一方、ネットワーク境界を越えてはならない環境では、*AirPlayレシーバー*のプロファイル制限（MDM）またはmDNSプロキシを使用します。
4. **システム整合性保護（SIP）** を有効にし、macOSを最新の状態に保ちます。上記の脆弱性はいずれも迅速に修正されましたが、完全に保護するにはSIPが有効になっている必要がありました。

### <span class="translation-source-anchor" id="disabling-bonjour"></span>Bonjourを無効にする

セキュリティ上の懸念やその他の理由でBonjourを無効にしたい場合は、次のコマンドを使用してオフにできます。

```bash
sudo launchctl unload -w /System/Library/LaunchDaemons/com.apple.mDNSResponder.plist
```

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [『The Mac Hacker's Handbook』](https://www.amazon.com/-/es/Charlie-Miller-ebook-dp-B004U7MUMU/dp/B004U7MUMU/ref=mt_other?_encoding=UTF8&me=&qid=)
- [2] [LockBoxx - macOSレッドチーム演習206：ARD（Apple Remote Desktop Protocol）](https://lockboxx.blogspot.com/2019/07/macos-red-teaming-206-ard-apple-remote.html)
- [3] [NVD – CVE-2023-42940](https://nvd.nist.gov/vuln/detail/CVE-2023-42940)
- [4] [NVD – CVE-2024-44183](https://nvd.nist.gov/vuln/detail/CVE-2024-44183)
- [5] [NVD – CVE-2025-31222](https://nvd.nist.gov/vuln/detail/CVE-2025-31222)
- [6] [Palo Alto Unit 42 - macOSでのラテラルムーブメント：独自の手法と広く使われる手法、実環境での事例](https://unit42.paloaltonetworks.com/unique-popular-techniques-lateral-movement-macos/)
- [7] [Appleサポート - macOS Sonoma 14.7.2のセキュリティコンテンツについて](https://support.apple.com/en-us/121840)
- [8] [Appleの画面共有における認証前RCE](https://warez.sl0p.foo/apple-screensharing-rce/)
- [9] [Appleサポート - macOS Tahoe 26.6のセキュリティコンテンツについて](https://support.apple.com/en-us/128067)
- [10] [RFC 5054 - TLS認証におけるSecure Remote Password（SRP）プロトコルの使用](https://www.rfc-editor.org/rfc/rfc5054)
- [11] [『The Art of Mac Malware, Volume I: Analysis』 - Patrick Wardle](https://taomm.org/)

{{#include ../../banners/hacktricks-training.md}}
