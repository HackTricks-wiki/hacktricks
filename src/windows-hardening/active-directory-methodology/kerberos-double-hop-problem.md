# <span class="translation-source-anchor" id="kerberos-double-hop-problem"></span>Kerberosのダブルホップ問題

{{#include ../../banners/hacktricks-training.md}}


## <span class="translation-source-anchor" id="introduction"></span>概要

Kerberosの「ダブルホップ」問題は、攻撃者がたとえば**PowerShell**/**WinRM**を使用して、**2つの** **ホップ**にわたるKerberos認証を利用しようとしたときに発生します。

**Kerberos**による**認証**では、**資格情報**は**メモリ**にキャッシュ**されません。** そのため、mimikatzを実行しても、ユーザーがプロセスを実行している場合でさえ、そのマシン上でユーザーの**資格情報を見つけることはできません**。

Kerberosで接続する場合、次の手順が実行されるためです。<sup>[[1]](#references)</sup>

1. User1が資格情報を提示すると、**ドメインコントローラー**はUser1にKerberos **TGT**を返します。
2. User1は**TGT**を使って、Server1に**接続**するための**サービスチケット**を要求します。
3. User1は**Server1**に**接続**し、**サービスチケット**を提示します。
4. **Server1**には、User1の**資格情報**もUser1の**TGT**もキャッシュ**されていません。** そのため、Server1から2台目のサーバーにログインしようとしても、User1は**認証できません**。

### <span class="translation-source-anchor" id="unconstrained-delegation"></span>制約のない委任

PCで**制約なし委任**が有効になっている場合は、**サーバー**がアクセスする各ユーザーの**TGT**を**取得する**ため、この問題は発生しません。さらに、制約なし委任を使用すると、そこから**ドメインコントローラーを侵害できる**可能性があります。\
[**制約なし委任のページで詳細を確認**](unconstrained-delegation.md)。

### CredSSP

この問題を回避するもう1つの方法として、[**著しく安全性に欠ける**](https://docs.microsoft.com/en-us/powershell/module/microsoft.wsman.management/enable-wsmancredssp?view=powershell-7)ものの、**Credential Security Support Provider**があります。Microsoftによる説明は次のとおりです。

> CredSSP認証では、ユーザーの資格情報がローカルコンピューターからリモートコンピューターに委任されます。この方法は、リモート操作におけるセキュリティリスクを高めます。リモートコンピューターが侵害され、資格情報が渡された場合、その資格情報を使ってネットワークセッションを制御される可能性があります。

セキュリティ上の懸念があるため、本番システム、機密ネットワーク、および同様の環境では、**CredSSP**を無効にすることを強く推奨します。**CredSSP**が有効かどうかを確認するには、`Get-WSManCredSSP`コマンドを実行します。このコマンドを使うと、**CredSSPの状態を確認**できます。また、**WinRM**が有効であれば、リモートから実行することもできます。

```bash
Invoke-Command -ComputerName bizintel -Credential ta\redsuit -ScriptBlock {
    Get-WSManCredSSP
}
```

### <span class="translation-source-anchor" id="remote-credential-guard-rcg"></span>Remote Credential Guard（RCG）

**Remote Credential Guard**は、ユーザーのTGTを接続元のワークステーションに保持しながら、RDPセッションが次のホップで新しいKerberosサービスチケットを要求できるようにします。**コンピューターの構成 > 管理用テンプレート > システム > 資格情報の委任 > リモート サーバーへの資格情報の委任を制限する**を有効にし、**Remote Credential Guardを必須にする**を選択して、CredSSPにフォールバックせず、`mstsc.exe /remoteGuard /v:server1`を使って接続します。

Microsoftは、Windows 11 22H2以降でマルチホップアクセス時のRCGを、**2024年4月の累積更新プログラム**（KB5036896/KB5036899/KB5036894）が適用されるまで機能しない状態にしました。クライアントと中継サーバーにパッチを適用してください。適用しないと、2番目のホップは引き続き失敗します。<sup>[[5]](#references)</sup> 修正プログラムの簡易確認:

```powershell
("KB5036896","KB5036899","KB5036894") | ForEach-Object {
    Get-HotFix -Id $_ -ErrorAction SilentlyContinue
}
```

これらのビルドがインストールされていれば、最初のサーバーに再利用可能なシークレットを公開することなく、RDPホップで下流のKerberosチャレンジに応答できます。

## <span class="translation-source-anchor" id="workarounds"></span>回避策

### <span class="translation-source-anchor" id="invoke-command"></span>コマンドを実行

ダブルホップの問題に対処する方法として、入れ子にした`Invoke-Command`を使用する方法を紹介します。これは問題を直接解決するものではありませんが、特別な設定を必要としない回避策になります。この方法では、最初の攻撃マシンから実行するPowerShellコマンド、または最初のサーバーとの既存のPSセッションを介して、セカンダリサーバー上でコマンド（`hostname`）を実行できます。手順は次のとおりです。<sup>[[2]](#references)</sup>

```bash
$cred = Get-Credential ta\redsuit
Invoke-Command -ComputerName bizintel -Credential $cred -ScriptBlock {
    Invoke-Command -ComputerName secdev -Credential $cred -ScriptBlock {hostname}
}
```

別の方法として、最初のサーバーとのPSセッションを確立し、`$cred`を使用して`Invoke-Command`を実行することで、タスクを一元管理できます。

### <span class="translation-source-anchor" id="register-pssession-configuration"></span>PSSession Configurationの登録

ダブルホップの問題を回避するには、`Register-PSSessionConfiguration`を`Enter-PSSession`とともに使用します。この方法は`evil-winrm`とは異なるアプローチで、ダブルホップの制限を受けないセッションを利用できます。<sup>[[3]](#references)[[4]](#references)</sup>

```bash
Register-PSSessionConfiguration -Name doublehopsess -RunAsCredential domain_name\username
Restart-Service WinRM
Enter-PSSession -ConfigurationName doublehopsess -ComputerName TARGET_PC -Credential domain_name\username
klist
```

### <span class="translation-source-anchor" id="portforwarding"></span>ポートフォワーディング

中継先のターゲットでローカル管理者権限がある場合、ポートフォワーディングを使って最終サーバーにリクエストを送信できます。`netsh`を使用してポートフォワーディングのルールを追加し、転送するポートを許可するWindowsファイアウォールのルールも設定できます。<sup>[[2]](#references)</sup>

```bash
netsh interface portproxy add v4tov4 listenport=5446 listenaddress=10.35.8.17 connectport=5985 connectaddress=10.35.8.23
netsh advfirewall firewall add rule name=fwd dir=in action=allow protocol=TCP localport=5446
```

#### winrs.exe

WinRMリクエストの転送には`winrs.exe`を使用できます。PowerShellの監視が懸念される場合は、検出されにくい選択肢となる可能性があります。<sup>[[2]](#references)</sup>以下のコマンドで使用方法を示します。

```bash
winrs -r:http://bizintel:5446 -u:ta\redsuit -p:2600leet hostname
```

### OpenSSH

最初のサーバーにOpenSSHをインストールすると、ダブルホップの問題を回避できます。特にジャンプボックスのシナリオで役立ちます。この方法では、CLIを使ってOpenSSH for Windowsをインストールし、セットアップする必要があります。パスワード認証を有効にすると、中継サーバーがユーザーに代わってTGTを取得できるようになります。<sup>[[2]](#references)</sup>

#### <span class="translation-source-anchor" id="openssh-installation-steps"></span>OpenSSHのインストール手順

1. 最新リリースのOpenSSHのzipファイルをダウンロードし、ターゲットサーバーに移動します。
2. 解凍して`Install-sshd.ps1`スクリプトを実行します。
3. ファイアウォールルールを追加してポート22を開き、SSHサービスが実行中であることを確認します。

`Connection reset`エラーを解決するには、OpenSSHディレクトリへの読み取りおよび実行アクセスを全員に許可するよう、アクセス許可を更新する必要がある場合があります。

```bash
icacls.exe "C:\Users\redsuit\Documents\ssh\OpenSSH-Win64" /grant Everyone:RX /T
```

### <span class="translation-source-anchor" id="lsa-whisperer-cachelogon-advanced"></span>LSA Whisperer CacheLogon（上級）

**LSA Whisperer**（2024）は、`msv1_0!CacheLogon` パッケージの呼び出しを公開し、新しいセッションを`LogonUser`で作成する代わりに、既存の*ネットワークログオン*へ既知の NT ハッシュを注入できるようにします。WinRM/PowerShell がホップ #1 ですでに開いたログオンセッションにハッシュを注入すると、そのホストは明示的な資格情報を保存したり、4624 イベントを余分に生成したりせずに、ホップ #2 で認証できます。<sup>[[6]](#references)</sup>

1. LSASS 内でコードを実行できる状態にします（PPL を無効化／悪用するか、自分が管理するラボ VM 上で実行します）。
2. ログオンセッションを列挙し（例：`lsa.exe sessions`）、リモート接続のコンテキストに対応する LUID を取得します。
3. NT ハッシュを事前に計算して`CacheLogon`に渡し、作業が終わったら消去します。

```powershell
lsa.exe cachelogon --session 0x3e4 --domain ta --username redsuit --nthash a7c5480e8c1ef0ffec54e99275e6e0f7
lsa.exe cacheclear --session 0x3e4
```

キャッシュにハッシュを登録した後、ホップ #1 から`Invoke-Command`/`New-PSSession`を再実行します。LSASS は注入されたハッシュを再利用して 2 つ目のホップの Kerberos/NTLM チャレンジに応答するため、ダブルホップの制約を巧みに回避できます。トレードオフとして、テレメトリが増加します（LSASS 内でコードを実行するため）。CredSSP/RCG が許可されない、制約の厳しい環境での使用にとどめてください。

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [Kerberos のダブルホップを理解する - Microsoft Community Hub](https://techcommunity.microsoft.com/t5/ask-the-directory-services-team/understanding-kerberos-double-hop/ba-p/395463?lightbox-message-images-395463=102145i720503211E78AC20)
- [2] [Kerberos のダブルホップの回避策](https://posts.slayerlabs.com/double-hop/)
- [3] [PowerShell リモート処理のマルチホップに対する別の解決策](https://learn.microsoft.com/en-gb/archive/blogs/sergey_babkins_blog/another-solution-to-multi-hop-powershell-remoting)
- [4] [CredSSP を使わずに PowerShell のマルチホップ問題を解決する](https://4sysops.com/archives/solve-the-powershell-multi-hop-problem-without-using-credssp/)
- [5] [2024 年 4 月 9 日—KB5036896（OS ビルド 17763.5696）](https://support.microsoft.com/en-au/topic/april-9-2024-kb5036896-os-build-17763-5696-efb580f1-2ce4-4695-b76c-d2068a00fb92)
- [6] [LSAウィスパラー](https://specterops.io/blog/2024/04/17/lsa-whisperer/)

{{#include ../../banners/hacktricks-training.md}}
