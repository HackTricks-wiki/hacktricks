# <span class="translation-source-anchor" id="kerberos-authentication"></span>Kerberos認証

{{#include ../../banners/hacktricks-training.md}}

以下にまとめたやり取りをプロトコルレベルで解説した内容は、TarlogicのKerberos記事をご覧ください。<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="tldr-for-attackers"></span>攻撃者向け要約
- KerberosはADの既定の認証プロトコルであり、横展開のほとんどの経路で関わります。
- **オペレーターが把握すべき3つのフェーズ**で考えましょう。<sup>[[3]](#references)</sup>
  - **AS-REQ / AS-REP** → パスワード／ハッシュ／証明書を使って**TGT**を取得します。**AS-REPロースティング**、**オーバーパス・ザ・ハッシュ／パス・ザ・キー**、**PKINIT**が関わるのはここです。
  - **TGS-REQ / TGS-REP** → TGTを使って**サービスチケット**を取得します。**Kerberoasting**、**S4Uの悪用**、**委任の悪用**、そして大半の**チケット偽造の手法**が関わるのはここです。
  - **AP-REQ / AP-REP** → チケットをサービスに提示します。**パス・ザ・チケット**や、サービス固有の横展開が行われるのはここです。
- 実践向けチートシート（AS-REP／Kerberoasting、チケット偽造、委任の悪用など）は、こちらをご覧ください。
{{#ref}}
../../network-services-pentesting/pentesting-kerberos-88/README.md
{{#endref}}
- このページを**概要／「最近の変更点」** のインデックスとして使い、詳細ページの[Kerberoast](kerberoast.md)、[リソースベースの制約付き委任](resource-based-constrained-delegation.md)、[AD証明書／PKINITの悪用](ad-certificates.md)、または[BadSuccessor／dMSAの悪用](acl-persistence-abuse/BadSuccessor.md)に進んでください。

## <span class="translation-source-anchor" id="fresh-attack-notes-2024-2026"></span>最新の攻撃関連メモ（2024～2026年）
- **RC4の強化で変わったのは既定値であり、Kerberos自体ではありません**。最新のDC強化では、アカウントに`msDS-SupportedEncryptionTypes`が**明示的に設定されていない**場合の**既定の暗号化方式**が重視されています。2026年の展開後、パッチ適用済みのDCでは、こうしたアカウントの既定値がますます**AESのみ**になっているため、無条件に`/rc4`を前提としたKerberoastは通用しないことが増えています。ただし、**RC4が明示的に有効化されたサービスアカウントは、依然としてオフライン解析の格好の標的です**。<sup>[[1]](#references)</sup>
- **偽造チケットではPAC検証の強制が重要です**。2024年のPAC署名強化により、**Golden／Diamond／Sapphire／ExtraSID型の悪用**には、より実態に即したPACデータと正しい署名コンテキストが必要になりました。パッチ未適用のドメインや、互換性重視／監査モードのまま運用されているドメインは、依然として防御が弱い標的です。<sup>[[2]](#references)</sup>
- **証明書ベースのKerberosには2つの変更がありました**。
  - **証明書の強固なバインド**（KB5014754の適用スケジュール）により、完全に強制モードになった環境では、証明書とアカウントの曖昧なマッピングが以前ほど通用しなくなっています。
  - **CVE-2025-26647**では、証明書のSubject Key Identifierを使う`altSecurityIdentities`マッピングに、さらに強化策が加わりました。そのため、パス・ザ・サーティフィケートや関連する証明書ベースの経路を評価する際には、パッチレベル、強制または監査の状態、明示的なマッピング設定が重要です。<sup>[[5]](#references)</sup><sup>[[6]](#references)</sup> PKINITでは、KDCは証明書パスも検証し、NTAuthストアを通じて発行者が信頼されていることを確認します。<sup>[[8]](#references)</sup>
- **ドメイン間／フォレスト間の委任の悪用は、今なお十分に可能です**。Windows は最新のクロスレルム **S4U2Self/S4U2Proxy** フローをサポートしているため、別ドメインにある書き込み可能な委任属性は依然として価値があります。障壁となるのは通常、プロトコルのサポートではなく、ツールの再現性や信頼関係／ポリシーの詳細です。
- **複数ドメインにまたがる再帰的な RBCD は、運用上重要です**。3 つ以上のドメインがあるフォレストでは、**S4U2Self/S4U2Proxy** が信頼紹介を通じて再帰的に処理されることがあり、**SPN なし**の悪用には、最後に **`S4U2Self+U2U`** のホップと、RC4 に依存するチケット処理が必要になる場合があります。[リソースベースの制約付き委任](resource-based-constrained-delegation.md)を参照してください。<sup>[[4]](#references)</sup>
- **Windows Server 2025 では、委任されたマネージド サービス アカウント（dMSA）と、その移行ロジックが導入されました。** 2025 ドメインで OU またはサービス アカウント オブジェクトに対する委任権限を確認した場合は、「単なる gMSA」として扱うのではなく、専用の[BadSuccessor ページ](acl-persistence-abuse/BadSuccessor.md)を確認してください。<sup>[[7]](#references)</sup>

## <span class="translation-source-anchor" id="fast-operator-checks-in-modern-domains"></span>最新のドメインでのオペレーター向け簡易チェック

Kerberos 攻撃経路を選ぶ前に、次の 4 つの質問にすばやく答えてください。

1. **まだ RC4 を使用できるアカウントはどれか？**
2. **事前認証が不要なユーザーは誰か？**
3. **委任の悪用につながるオブジェクトはどれか？**
4. **ドメインのどの部分が新しく、最近の強化策が適用されているか？**

```powershell
# 1) Service accounts explicitly pinned to RC4 / legacy etypes
Get-ADObject -LDAPFilter '(|(msDS-SupportedEncryptionTypes=4)(msDS-SupportedEncryptionTypes=12))' \
  -Properties samAccountName,servicePrincipalName,msDS-SupportedEncryptionTypes

# 2) Service accounts with no explicit etype config
#    (these increasingly inherit AES-only defaults on patched 2026 DCs)
Get-ADObject -LDAPFilter '(&(servicePrincipalName=*)(!(msDS-SupportedEncryptionTypes=*)))' \
  -Properties samAccountName,servicePrincipalName

# 3) AS-REP roastable users
Get-ADUser -LDAPFilter '(&(samAccountType=805306368)(userAccountControl:1.2.840.113556.1.4.803:=4194304))' \
  -Properties userAccountControl

# 4) Delegation hot spots
Get-ADComputer -LDAPFilter '(msDS-AllowedToActOnBehalfOfOtherIdentity=*)' \
  -Properties msDS-AllowedToActOnBehalfOfOtherIdentity
Get-ADObject -LDAPFilter '(|(userAccountControl:1.2.840.113556.1.4.803:=524288)(userAccountControl:1.2.840.113556.1.4.803:=16777216))' \
  -Properties samAccountName,servicePrincipalName,userAccountControl

# 5) DC-side RC4 hardening / compatibility clues
Get-WinEvent -LogName System | Where-Object {
  $_.ProviderName -eq 'Microsoft-Windows-Kerberos-Key-Distribution-Center' -and $_.Id -in 201..209
}
```

実践的な見方：
- **注目すべき SPN アカウントが明示的に RC4 を使用できる**場合、Kerberoasting は手軽で高速なままです。
- ほとんどのサービス アカウントに**明示的な etype 設定がない**場合、更新済みの 2026 年版 DC では **AES のみ**の動作が想定されるため、オフラインでのクラックに時間がかかることを見込むか、別の経路を検討してください。
- **RBCD／KCD／非制約の委任**が存在する場合、S4U が総当たりより有効なことがよくあります。
- **証明書認証**を利用する場合、PKINIT 経路が失敗しても、証明書が使えないとは**限りません**。多くの環境では、同じ証明書を **Schannel/LDAPS** の悪用に引き続き使用できます（[AD 証明書／PKINIT の悪用](ad-certificates.md)を参照）。

## <span class="translation-source-anchor" id="common-kerberos-errors-that-change-the-attack-plan"></span>攻撃計画を変える、よくある Kerberos エラー
- **`KDC_ERR_ETYPE_NOTSUPP`** → 対象アカウントまたは DC は、要求した暗号化タイプを使用しません。RC4 だけで再試行するのはやめ、**AES キー**を指定するか、代わりに **AES** のロースト用データを要求してください。
- **`KRB_AP_ERR_MODIFIED`** → **サービス キー**または **SPN**が間違っているか、偽造したチケットが実際に復号するサービス アカウントと一致していない可能性があります。
- **`KRB_AP_ERR_SKEW`** → 時刻がずれています。ほかの問題を調べる前に、DC と時刻を同期してください。
- **`KDC_ERR_BADOPTION`** が S4U／委任フロー中に発生 → 多くの場合、**機密扱い／委任不可のユーザー**、委任モデルの誤り、または非転送可能な S4U2Self チケットを受け入れるのが **RBCD** のみである状況で、**従来型 KCD**を使おうとしていることを示します。

## <span class="translation-source-anchor" id="references"></span>参考資料
- [1] [Microsoft Learn - Kerberos での RC4 使用の検出と修復](https://learn.microsoft.com/en-us/windows-server/security/kerberos/detect-remediate-rc4-kerberos)
- [2] [Microsoft サポート - Windows の最新の強化ガイダンスと重要な日付](https://support.microsoft.com/en-us/topic/latest-windows-hardening-guidance-and-key-dates-eb1bd411-f68c-4d74-a4e1-456721a6551b)
- [3] [Kerberos（I）：Kerberos の仕組み – 理論](https://www.tarlogic.com/en/blog/how-kerberos-works/)
- [4] [Synacktiv - クロスドメインおよびクロスフォレスト環境でのRBCDの悪用：パート2](https://www.synacktiv.com/publications/exploiter-la-rbcd-en-environnements-cross-domain-cross-forest-partie-2)
- [5] [Microsoft サポート - KB5014754 証明書ベース認証の変更](https://support.microsoft.com/help/5014754)
- [6] [Microsoft - CVE-2025-26647 Kerberos証明書マッピングの脆弱性](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-26647)
- [7] [Microsoft Learn - 委任されたマネージド サービス アカウントの概要](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/delegated-managed-service-accounts/delegated-managed-service-accounts-overview)
- [8] [Microsoft Learn - スマートカード証明書の要件とKDC検証](https://learn.microsoft.com/en-us/windows/security/identity-protection/smart-cards/smart-card-certificate-requirements-and-enumeration)

{{#include ../../banners/hacktricks-training.md}}
