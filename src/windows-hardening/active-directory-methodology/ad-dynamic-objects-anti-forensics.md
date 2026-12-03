# <span class="translation-source-anchor" id="ad-dynamic-objects-dynamicobject-anti-forensics"></span>AD 動的オブジェクト（dynamicObject）によるアンチフォレンジック

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="mechanics--detection-basics"></span>仕組みと検出の基本

- 補助クラス **`dynamicObject`** を使って作成されたオブジェクトには、**`entryTTL`**（秒単位のカウントダウン）と **`msDS-Entry-Time-To-Die`**（絶対有効期限）が付与されます。`entryTTL` が 0 に達し、**かつオブジェクトに子孫がない**場合、ガベージコレクターは tombstone／ごみ箱を経由せずにオブジェクトを削除し、作成者情報やタイムスタンプを消去して復旧を不可能にします。<sup>[[4]](#references)</sup>
- **`entryTTL` は運用属性／構成属性**です。LDAP クエリで明示的に要求してください。TTL は、有効期限前に `entryTTL` を更新するか、LDAP TTL 更新 OID **`1.3.6.1.4.1.1466.101.119.1`** を使用して更新できます。
- TTL の最小値／デフォルト値は、**`CN=Directory Service,CN=Windows NT,CN=Services,CN=Configuration,...` → `msDS-Other-Settings`** にあるフォレスト全体の AVA です。`DynamicObjectMinTTLSeconds=<seconds>` と `DynamicObjectDefaultTTLSeconds=<seconds>`。Microsoft の文書では、デフォルト TTL は **86400 秒**、有効な TTL のデフォルト最小値は **900 秒**とされています。`entryTTL` のスキーマ範囲は **1～31557600 秒**（1 秒～1 年）です。<sup>[[3]](#references)</sup> 動的オブジェクトは**Configuration／Schema パーティションではサポートされていません**。
- **静的オブジェクトから動的オブジェクトへの変換**はできず、有効期限後に tombstone の段階もありません。インシデント対応チームは、削除済みオブジェクトの制御機能やごみ箱を頼りにできません。GC によって削除される前に、稼働中のオブジェクトとメタデータを取得する必要があります。
- 更新は**レプリカに左右されます**。有効期限の直前に TTL を更新すると、更新がレプリケートされる前に、別の書き込み可能なレプリカまたは GC がローカルでオブジェクトを削除する可能性があります。したがって、攻撃者がどの DC で不正操作を行うかを把握している場合、非常に短い TTL が最も効果的です。一方、防御側はトリアージの際に**すべての名前付けコンテキスト／レプリカ**を照会してください。
- 稼働期間が短い（24 時間未満）DC では、削除が数分遅れる場合があり、属性を照会／バックアップするためのわずかな対応時間が残ります。**`entryTTL`／`msDS-Entry-Time-To-Die` を持つ新しいオブジェクトを検出してアラートを出し**、孤立 SID／リンク切れと関連付けてください。<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="expiry-graph-and-reference-cleanup-edge-cases"></span>有効期限の推移と参照クリーンアップの例外

- 動的オブジェクトの下にあるすべての子孫も、それぞれ動的オブジェクトでなければなりません。有効期限が切れた動的親オブジェクトは、リーフになった後にのみガベージコレクションされます。子孫の `msDS-Entry-Time-To-Die` がより後の時刻である場合、DC は親オブジェクトの有効期限を、最も遅い子孫の有効期限より後に延長します。そのため、書き込み可能な動的サブツリーによって、**まもなく消えるように見える親オブジェクトの有効期限が延長される**ことがあります。サブツリー全体を列挙し、親の観測された `entryTTL` をクリーンアップの期限として扱わないでください。<sup>[[4]](#references)</sup>
- 有効期限切れのクリーンアップは**スキーマリンクを認識します**。レプリカは、削除された動的オブジェクトを参照するリンク属性値を削除しますが、リンクされていない値は保持します。通常の前方リンク／後方リンクのメンバーシップはクリーンアップされる一方、`primaryGroupID` などの整数／SID／文字列による参照、`nTSecurityDescriptor` に埋め込まれた SID、`gPLink` のテキストなどは、フォレンジック上の痕跡として残る可能性があります。<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="fast-enumeration--live-triage"></span>高速列挙／ライブトリアージ

- ドメイン NC だけでなく、**RootDSE からすべての `namingContexts` を取得**してください。動的オブジェクトを使った不正操作は、**`DomainDnsZones`/`ForestDnsZones`**（`dnsNode`）やアプリケーションパーティションに存在する可能性があります。
- オブジェクトがまだ存在するうちに、直ちに**レプリケーションメタデータ**とリンク属性／ACL をすべてダンプしてください。有効期限後には、**`gPLink` のリンク切れ値、孤立 SID、またはキャッシュされた DNS 応答**しか残らない可能性があります。<sup>[[1]](#references)</sup>

```powershell
(Get-ADForest).Domains | ForEach-Object {
  Get-ADDomainController -Filter * -Server $_ | ForEach-Object {
    $dc = $_.HostName
    (Get-ADRootDSE -Server $dc).namingContexts | ForEach-Object {
      Get-ADObject -Server $dc -LDAPFilter '(objectClass=dynamicObject)' -SearchBase $_ `
        -Properties entryTTL,msDS-Entry-Time-To-Die,gPCFileSysPath,msDS-CreatorSID |
        Select-Object @{n='DC';e={$dc}},DistinguishedName,entryTTL,msDS-Entry-Time-To-Die,gPCFileSysPath,msDS-CreatorSID
    }
  }
}
repadmin /showobjmeta <DC> <distinguishedName>
```

## <span class="translation-source-anchor" id="maq-evasion-with-self-deleting-computers"></span>自己削除型コンピューターによる MAQ 回避

- デフォルトでは **`ms-DS-MachineAccountQuota` = 10** で、認証済みユーザーなら誰でもコンピューターを作成できます。作成時に `dynamicObject` を追加すると、そのコンピューターは自動的に削除され、証拠が消去されるとともに、**クォータ枠が空きます**。
- Powermad の `New-MachineAccount` 内での変更（objectClass リスト）：
  ```powershell
  $request.Attributes.Add((New-Object "System.DirectoryServices.Protocols.DirectoryAttribute" -ArgumentList "objectClass", "dynamicObject", "Computer")) > $null
  ```
- 要求された TTL が **`DynamicObjectMinTTL` を下回る**場合、作成方法によってはサーバー側で値が調整されるか、要求が拒否されます。多くのドメインでは実質的な下限は **900 秒**で、フォールバック／デフォルト値は **86400 秒**のままです。ADUC では `entryTTL` が表示されない場合がありますが、LDP／LDAP クエリで確認できます。
- オブジェクトが存在する間は、コンピューターオブジェクトの **`msDS-CreatorSID`** から、非特権ユーザーである作成者を防御側が特定できます。動的コンピューターの有効期限が切れると、そのオブジェクトとともに作成者の情報も失われます。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="stealth-primary-group-membership"></span>プライマリ グループ メンバーシップの隠蔽

- **動的セキュリティグループ**を作成し、ユーザーの **`primaryGroupID`** をそのグループのRIDに設定すると、**`memberOf`には表示されない**ものの、Kerberosやアクセス トークンでは有効なメンバーシップを得られます。<sup>[[1]](#references)</sup>
- TTLの期限が切れると、プライマリ グループの削除保護があっても**グループが削除されます**。その結果、ユーザーの`primaryGroupID`は存在しないRIDを指す不正な値となり、権限がどのように付与されたかを調査するためのトゥームストーンも残りません。
- レポートの結果はツールによって異なります。通常、**`Get-ADGroupMember` / `net group`** はプライマリ グループに由来するメンバーシップを解決しますが、**`memberOf`** と **`Get-ADGroup -Properties member`** は解決しません。`primaryGroupID`を利用する手法の詳細は、[DCShadowとPGID悪用についてのこちらの別ページ](dcshadow.md)を参照してください。
- **AdminSDHolderによる保護対象ではない**標的に対して、攻撃者は動的グループの手法と、**`primaryGroupID`の読み取りを拒否するDACL**（またはグループの`member`属性の読み取り拒否）を組み合わせることができます。これにより、グループの有効期限が切れる前でも、多くのLDAPやPowerShellの処理から関連付けを隠せます。<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="adminsdholder-orphan-sid-pollution"></span>AdminSDHolderにおける孤立SIDのばらまき

- **短命な動的ユーザー／グループ**のACEを **`CN=AdminSDHolder,CN=System,...`** に追加します。TTLの期限が切れると、テンプレートのACL内でSIDが**解決不能（「不明なSID」）** になり、**SDProp（約60分ごと）** がその孤立SIDを、保護対象であるすべてのTier 0オブジェクトに伝播します。
- プリンシパルが消失するため（削除済みオブジェクトのDNも残らないため）、フォレンジック調査では帰属を特定できなくなります。**新しい動的プリンシパルと、AdminSDHolder／特権ACL上で突然発生する孤立SID**を監視してください。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="dynamic-gpo-execution-with-self-destructing-evidence"></span>証拠が自動消去される動的GPO実行

- 悪意のある **`gPCFileSysPath`**（例：GPODDITYのようなSMB共有）を持つ**動的な`groupPolicyContainer`** オブジェクトを作成し、**`gPLink`で**対象のOUにリンクします。
- クライアントはポリシーを処理し、攻撃者のSMB共有からコンテンツを取得します。TTLの期限が切れると、GPOオブジェクト（および`gPCFileSysPath`）は消失し、**壊れた`gPLink`** のGUIDだけが残るため、実行されたペイロードのLDAP上の証拠が取り除かれます。
- これは従来の**GPODDITY形式**のクリーンアップより運用上簡潔です。元の`gPCFileSysPath`を自分で復元する代わりに、タイマーの期限が切れると、ADが悪意のあるGPCを自動的に削除します。<sup>[[1]](#references)</sup>プロトコルとツールの詳細は重複を避けるため、[ACL永続化の悪用](acl-persistence-abuse/README.md#gpcfilesyspath-poisoning-with-gpoddity)を参照してください。

## <span class="translation-source-anchor" id="ephemeral-ad-integrated-dns-redirection"></span>一時的なAD統合DNSリダイレクト

- AD DNSレコードは、**DomainDnsZones/ForestDnsZones**内の **`dnsNode`** オブジェクトです。これらを**動的オブジェクト**として作成すると、一時的にホストをリダイレクトできます（認証情報の窃取／中間者攻撃）。クライアントは悪意のあるA/AAAA応答をキャッシュします。レコードは後で自動削除されるため、ゾーンはクリーンな状態に見えます（表示を更新するには、DNSマネージャーでゾーンの再読み込みが必要な場合があります）。
- 検出：レプリケーションログまたはイベントログで、**`dynamicObject`/`entryTTL`を持つDNSレコード**をすべて検知するアラートを設定してください。一時的なレコードは標準的なDNSログにはほとんど記録されません。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="hybrid-entra-id-delta-sync-gap-note"></span>ハイブリッドEntra IDの差分同期の盲点（注記）

- Entra Connectの差分同期は、削除を検出するために**トゥームストーン**に依存します。**オンプレミスの動的ユーザー**はEntra IDに同期された後、トゥームストーンなしで有効期限切れとなり削除されることがあります。差分同期ではクラウドアカウントが削除されず、**孤立したアクティブなEntraユーザー**が残ります。**初回／完全同期**を実行するか、クラウド側で手動クリーンアップを行うまで、この状態が続きます。<sup>[[1]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [Active Directoryの動的オブジェクト：ひそかな脅威](https://www.tenable.com/blog/active-directory-dynamic-objects-stealthy-threat)
- [2] [プライマリ グループの動作、レポート、悪用をめぐる冒険](https://trustedsec.com/blog/adventures-in-primary-group-behavior-reporting-and-exploitation)
- [3] [TTL制限の構成](https://learn.microsoft.com/en-us/windows/win32/ad/configuration-of-ttl-limits)
- [4] [[MS-ADTS]：DynamicObjectの要件](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/a0ea4e75-4b34-4f97-ae06-a8b19a5aaa5b)
{{#include ../../banners/hacktricks-training.md}}
