# <span class="translation-source-anchor" id="bloodhound--other-active-directory-enumeration-tools"></span>BloodHound とその他の Active Directory 列挙ツール

{{#include ../../banners/hacktricks-training.md}}

{{#ref}}
adws-enumeration.md
{{#endref}}

> 注: このページでは、Active Directory の関係を**列挙**および**可視化**するのに特に役立つユーティリティをいくつか紹介します。ステルス性の高い**Active Directory Web Services (ADWS)** チャネル経由で収集する方法については、上記のリファレンスを確認してください。

---

## AD Explorer

[AD Explorer](https://docs.microsoft.com/en-us/sysinternals/downloads/adexplorer) (Sysinternals) は、次の機能を備えた高度な**AD ビューアー兼エディター**です。

* ディレクトリツリーを GUI で参照
* オブジェクト属性とセキュリティ記述子を編集
* オフライン分析用のスナップショットの作成／比較

### <span class="translation-source-anchor" id="quick-usage"></span>簡単な使い方

1. ツールを起動し、任意のドメイン資格情報を使用して`dc01.corp.local`に接続します。
2. `File ➜ Create Snapshot`からオフラインスナップショットを作成します。
3. `File ➜ Compare`で2つのスナップショットを比較し、権限の変化を確認します。

---

## ADRecon

[ADRecon](https://github.com/adrecon/ADRecon)は、ドメインから多数のアーティファクト（ACL、GPO、信頼関係、CA テンプレートなど）を抽出し、**Excel レポート**を生成します。

```powershell
# On a Windows host in the domain
PS C:\> .\ADRecon.ps1 -OutputDir C:\Temp\ADRecon
```

---

## <span class="translation-source-anchor" id="bloodhound-graph-visualisation"></span>BloodHound（グラフの可視化）

[BloodHound](https://github.com/SpecterOps/BloodHound)はグラフ理論を利用して、オンプレミスの AD、Entra ID、および OpenGraph 経由で取り込んだ追加の攻撃対象領域データに潜む権限関係を明らかにします。<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="deployment-docker-ce"></span>デプロイ（Docker CE）

```bash
curl -L https://ghst.ly/getbhce | docker compose -f - up
# Web UI ➜ http://localhost:8080  (user: admin / password from logs)
```

### <span class="translation-source-anchor" id="collectors"></span>コレクター

* `SharpHound.exe` / `Invoke-BloodHound` – ネイティブ版または PowerShell 版
* `RustHound-CE` – Linux、macOS、Windows 向けのクロスプラットフォーム CE コレクター
* `NetExec --bloodhound` – Linux から LDAP を利用して手早く収集
* `AzureHound` – Entra ID の列挙
* **SoaPy + BOFHound** – ADWS による収集（上部のリンクを参照）

> BloodHound CE `v8+`では、OpenGraph の導入に伴いコレクターの出力形式が変更されました。従来の BloodHound または旧バージョンの CE からアップグレードした場合は、データをインポートする前に、現在のコレクターを使って検出を再実行してください。<sup>[[1]](#references)</sup>

#### <span class="translation-source-anchor" id="common-sharphound-modes"></span>SharpHound の一般的なモード

```powershell
SharpHound.exe --CollectionMethods All               # Full sweep (noisy)
SharpHound.exe --CollectionMethods Group,LocalAdmin,Session,Trusts,ACL
SharpHound.exe --Stealth --LDAP                      # Low noise LDAP only
SharpHound.exe --CollectionMethods Session --Loop --Loopduration 03:09:41
```

コレクターはJSONを生成し、BloodHound GUIから取り込みます。

#### <span class="translation-source-anchor" id="sharphound-from-a-non-domain-joined-windows-host"></span>ドメインに参加していないWindowsホストからのSharpHound

オペレーターVMがターゲットドメインに参加していない場合は、DNSをDCに向け、**ネットワークのみ**のシェルを起動し、DC上の`SYSVOL`/`NETLOGON`を参照できることを確認してから、リモートドメインを対象に収集します。

```cmd
runas /netonly /user:CORP\svc_bh cmd.exe
net view \\dc01.corp.local
SharpHound.exe -d corp.local --CollectionMethods Group,LocalAdmin,Session,Trusts,ACL
```

これは、ドメインに参加させるべきでない使い捨てのジャンプボックスやオペレーターワークステーションで役立ちます。

#### <span class="translation-source-anchor" id="cross-platform-collection-from-linuxmacos"></span>Linux/macOSからのクロスプラットフォーム収集

```bash
# CE-compatible ZIP from Linux/macOS/Windows
rusthound-ce -d corp.local -u svc.collector@corp.local -p 'Passw0rd!' -z

# Quick LDAP-driven BloodHound dump from Linux
nxc ldap dc01.corp.local -u svc.collector -p 'Passw0rd!' --bloodhound --collection All
```

Windows以外のホストからCE互換の出力を得たい場合は、`RustHound-CE`が適したデフォルトの選択肢です。<sup>[[2]](#references)</sup> `NetExec`は、LDAPの検証やパスワードスプレーにすでに使っていて、すばやくグラフにインポートしたい場合に便利です。AD以外のデータセットでは、BloodHound OpenGraphを[ShareHound](../../network-services-pentesting/pentesting-smb/README.md)などのコレクターで拡張できます。<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="adpathfinder-opengraph-path-prioritisation"></span>ADPathFinder（OpenGraphのパス優先順位付け）

グラフが大きすぎて手動でたどれない場合、[ADPathFinder](https://github.com/NetSPI/AD-PathFinder)はBloodHound CE/OpenGraphを補完します。1つのプリンシパルが1つのターゲットに到達できるかどうかだけを調べるのではなく、多数の低権限ユーザーやコンピューターから重要度の高いオブジェクトへの最短経路を計算し、同じエッジを再利用する経路をグループ化し、最初に修正すべき共通のボトルネックを明らかにします。<sup>[[4]](#references)</sup>

```bash
adpathfinder --setup-bloodhound-api
adpathfinder -i SharpHound.zip --ad
adpathfinder -i SharpHound.zip MSSQLHound.zip ConfigManBearPig.zip --ad --pwd Contoso,ContosoIT --ntds ntds.txt -p hashcat.potfile
```

`MSSQLHound`と`ConfigManBearPig`のデータをインポートすると、1つの検出結果から[AD CS](ad-certificates.md)、[MSSQL ADの悪用](abusing-ad-mssql.md)、[SCCMの攻撃経路](sccm-management-point-relay-sql-policy-secrets.md)を横断して確認でき、それぞれを個別の手掛かりとして残さずに済みます。<sup>[[4]](#references)</sup>経路の例：

```text
J.REPORTER > MSSQL_HasLogin > j.reporter > MSSQL_ExecuteAs > ReportSvc >
MSSQL_Connect > lab-sql01.training.local > MSSQL_LinkedAsAdmin > sccmdb.training.local >
MSSQL_ExecuteOnHost (as DA@TRAINING.LOCAL) > SCCMDB.TRAINING.LOCAL >
SCCM_AssignAllPermissions > SCCM_Site(TRN)
```

- 各エッジでの**実効セキュリティコンテキスト**を追跡します。通常のユーザーから始まった場合でも、特権を持つドメインIDとして実行される遷移が1つでもあれば、その経路はドメインにとって重大なものになります。
- グループ化された検出結果は、**ボトルネックの修正**に最適です。SQLの偽装権限、リンクサーバーの信頼関係、証明書テンプレートの悪用経路、またはSCCMの割り当てを1つ取り除くだけで、多数の最短経路を一度に解消できることがあります。
- **グラフのコンテキスト**を考慮して「中」程度の検出結果の優先順位を見直します。SMB署名の無効化、WebClientの露出、委任設定の誤り、NTLMリレー可能なSQLサーバーは、侵害されたノードからDomain Admins、ドメインコントローラー、CA、またはSCCMサイトサーバーへ至る経路がある場合、より優先度の高い問題です。
- `NTDS.dit`の出力とhashcatのpotfileもある場合、`--pwd`を使うと、解読したパスワードをBloodHoundのプロパティと照合できます。これにより、一般的なパスワード再利用と、特権アカウント、Kerberoast可能なアカウント、AS-REP Roast可能なアカウント、または経路上で重要なアカウントの解読済み認証情報をすばやく区別できます。

### <span class="translation-source-anchor" id="privilege--logon-right-collection"></span>特権とログオン権の収集

Windowsの**トークン特権**（例：`SeBackupPrivilege`、`SeDebugPrivilege`、`SeImpersonatePrivilege`、`SeAssignPrimaryTokenPrivilege`）はDACLチェックを回避できるため、ドメイン全体でマッピングすると、ACLだけのグラフでは見逃されるローカルLPE経路が明らかになります。**ログオン権**（`SeInteractiveLogonRight`、`SeRemoteInteractiveLogonRight`、`SeNetworkLogonRight`、`SeServiceLogonRight`、`SeBatchLogonRight`と、それぞれに対応する`SeDeny*`）は、トークンが作成される前にLSAによって適用されます。拒否権は許可より優先されるため、横方向移動（RDP/SMB/スケジュールタスク/サービスへのログオン）を実質的に制限します。<sup>[[3]](#references)</sup>

可能な場合は**コレクターを昇格して実行**してください。UACは対話型管理者に対して（`NtFilterToken`を介して）フィルター済みトークンを作成し、機密性の高い特権を取り除いて、管理者SIDを拒否専用としてマークします。昇格していないシェルから特権を列挙すると、重要度の高い特権が見えず、BloodHoundにもエッジが取り込まれません。<sup>[[3]](#references)</sup>

現在、相互補完的なSharpHoundの収集戦略が2つあります。<sup>[[3]](#references)</sup>

- **GPO/SYSVOL の解析（ステルス性が高く、低権限で実行可能）：**
  1. LDAP 経由で GPO を列挙し（`(objectCategory=groupPolicyContainer)`）、各 `gPCFileSysPath` を読み取ります。
  2. SYSVOL から `MACHINE\Microsoft\Windows NT\SecEdit\GptTmpl.inf` を取得し、権限名／ログオン権名を SID に対応付ける `[Privilege Rights]` セクションを解析します。
  3. OU、サイト、ドメインの `gPLink` を通じて GPO のリンクを特定し、リンク先コンテナー内のコンピューターを一覧表示して、それらのマシンに権限を割り当てます。
  4. 利点：通常のユーザー権限で実行でき、目立ちません。欠点：GPO 経由で適用された権限しか確認できず、ローカルでの変更は検出されません。

- **LSA RPC による列挙（検知されやすいが、正確）：**
  - 対象ホストのローカル管理者権限を持つ環境から、ローカル セキュリティ ポリシーを開き、各権限／ログオン権について `LsaEnumerateAccountsWithUserRight` を呼び出して、RPC 経由で割り当てられたプリンシパルを列挙します。
  - 利点：ローカルで設定された権限や GPO 以外で設定された権限も取得できます。欠点：ネットワーク通信が目立ち、すべてのホストで管理者権限が必要です。

**これらのエッジから明らかになる悪用経路の例：** `CanRDP` ➜ ユーザーが `SeBackupPrivilege` も持つホスト ➜ フィルタリングされたトークンを避けるため、昇格したシェルを起動 ➜ バックアップ セマンティクスを使って `SAM` と `SYSTEM` ハイブを読み取る 制限の厳しい DACL を回避して読み取り ➜ 持ち出したハイブに対してオフラインで `secretsdump.py` を実行し、ローカル Administrator の NT ハッシュを復元して、横展開／権限昇格に利用します。<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="prioritising-kerberoasting-with-bloodhound"></span>BloodHound で Kerberoasting の優先順位を付ける

グラフのコンテキストを利用して、対象を絞って Kerberoasting を行います。

1. ADWS 対応のコレクターで一度だけ収集し、オフラインで作業します。
   ```bash
   rusthound-ce -d corp.local -u svc.collector -p 'Passw0rd!' -c All -z
   ```
2. ZIP をインポートし、侵害したプリンシパルを所有済みとしてマークしてから、組み込みクエリ（*Kerberoastable Users*、*Shortest Paths to Domain Admins*）を実行し、管理者権限やインフラ権限を持つ SPN アカウントを見つけます。
3. 影響範囲を基準に SPN の優先順位を付け、クラッキングの前に `pwdLastSet`、`lastLogon`、および許可されている暗号化方式を確認します。
4. 対象を選んでチケットを要求し、オフラインでクラッキングした後、新たに得たアクセス権で BloodHound を再度照会します。
   ```bash
   netexec ldap dc01.corp.local -u svc.collector -p 'Passw0rd!' --kerberoasting kerberoast.txt --spn svc-sql
   ```

## Group3r

[Group3r](https://github.com/Group3r/Group3r) は **グループ ポリシー オブジェクト**を列挙し、設定ミスを明らかにします。

```bash
# Execute inside the domain
Group3r.exe -f gpo.log   # -s to stdout
```

---

## PingCastle

[PingCastle](https://www.pingcastle.com/documentation/) は Active Directory の**ヘルスチェック**を実行し、リスク評価付きの HTML レポートを生成します。

```powershell
PingCastle.exe --healthcheck --server corp.local --user bob --password "P@ssw0rd!"
```

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [BloodHound Community Edition v8 が OpenGraph とともに登場：Active Directory と Entra ID を超えた ID 攻撃経路](https://specterops.io/blog/2025/07/29/bloodhound-community-edition-v8-launches-with-opengraph-identity-attack-paths-beyond-active-directory-entra-id/)
- [2] [RustHound-CE](https://github.com/g0h4n/RustHound-CE)
- [3] [ACL を超えて：BloodHound による Windows 権限昇格経路のマッピング](https://www.synacktiv.com/en/publications/beyond-acls-mapping-windows-privilege-escalation-paths-with-bloodhound.html)
- [4] [ADPathFinder：BloodHound CE における OpenGraph 攻撃経路マッピング](https://www.netspi.com/blog/technical-blog/network-pentesting/adpathfinder-opengraph-attack-path-mapping-in-bloodhound-ce/)

{{#include ../../banners/hacktricks-training.md}}
