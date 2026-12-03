# <span class="translation-source-anchor" id="ad-certificates"></span>AD 인증서

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="introduction"></span>소개

### <span class="translation-source-anchor" id="components-of-a-certificate"></span>인증서의 구성 요소

- 인증서의 **주체**는 인증서 소유자를 나타냅니다.
- **공개 키**는 비공개로 보유한 키와 쌍을 이루어 인증서를 정당한 소유자와 연결합니다.
- **NotBefore** 및 **NotAfter** 날짜로 정의되는 **유효 기간**은 인증서의 유효 기간을 나타냅니다.
- 인증 기관(CA)이 제공하는 고유한 **일련 번호**는 각 인증서를 식별합니다.
- **발급자**는 인증서를 발급한 CA를 가리킵니다.
- **SubjectAlternativeName**을 사용하면 주체에 추가 이름을 지정하여 식별의 유연성을 높일 수 있습니다.
- **기본 제약 조건**은 인증서가 CA용인지 최종 엔터티용인지 식별하고 사용 제한을 정의합니다.
- **확장 키 사용(EKU)** 은 개체 식별자(OID)를 통해 코드 서명이나 이메일 암호화와 같은 인증서의 특정 용도를 나타냅니다.
- **서명 알고리즘**은 인증서에 서명하는 방식을 지정합니다.
- 발급자의 개인 키로 생성된 **서명**은 인증서의 진위를 보장합니다.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="special-considerations"></span>특별 고려 사항

- **주체 대체 이름(SAN)** 은 인증서를 여러 ID에 적용할 수 있게 하며, 여러 도메인을 사용하는 서버에 특히 중요합니다. 공격자가 SAN 사양을 조작해 사칭하는 위험을 방지하려면 안전한 발급 절차가 필수적입니다.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="certificate-authorities-cas-in-active-directory-ad"></span>Active Directory(AD)의 인증 기관(CA)

AD CS는 AD 포리스트 내의 지정된 컨테이너를 통해 CA 인증서를 관리하며, 각 컨테이너는 고유한 역할을 합니다.<sup>[[4]](#references)</sup>

- **인증 기관** 컨테이너에는 신뢰할 수 있는 루트 CA 인증서가 저장됩니다.
- **등록 서비스** 컨테이너에는 엔터프라이즈 CA와 해당 인증서 템플릿에 대한 정보가 저장됩니다.
- **NTAuthCertificates** 개체에는 AD 인증에 사용할 수 있는 CA 인증서가 포함됩니다.
- **AIA(기관 정보 액세스)** 컨테이너는 중간 CA 인증서 및 교차 CA 인증서를 통해 인증서 체인의 유효성을 검사할 수 있도록 합니다.

### <span class="translation-source-anchor" id="certificate-acquisition-client-certificate-request-flow"></span>인증서 획득: 클라이언트 인증서 요청 흐름

1. 요청 절차는 클라이언트가 엔터프라이즈 CA를 찾는 것부터 시작됩니다.
2. 공개 키와 기타 세부 정보가 포함된 CSR은 공개 키와 개인 키 쌍을 생성한 후 만들어집니다.
3. CA는 사용 가능한 인증서 템플릿을 기준으로 CSR을 평가하고, 템플릿의 권한에 따라 인증서를 발급합니다.
4. 승인되면 CA는 개인 키로 인증서에 서명한 다음 클라이언트에 반환합니다.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="certificate-templates"></span>인증서 템플릿

AD 내에 정의되는 템플릿은 허용되는 EKU와 등록 또는 수정 권한을 비롯해 인증서 발급에 필요한 설정과 권한을 지정하며, 이는 인증서 서비스에 대한 액세스를 관리하는 데 중요합니다.<sup>[[4]](#references)</sup>

**템플릿 스키마 버전이 중요합니다.** 레거시 **v1** 템플릿(예: 기본 제공되는 **WebServer** 템플릿)에는 최신 강제 적용 옵션이 몇 가지 없습니다. **ESC15/EKUwu** 연구에 따르면 **v1 템플릿**에서는 요청자가 CSR에 **애플리케이션 정책/EKU**를 포함할 수 있으며, 이는 템플릿에 구성된 EKU보다 **우선 적용되어** 등록 권한만으로 클라이언트 인증, 등록 에이전트, 또는 코드 서명 인증서를 발급받을 수 있습니다. **v2/v3 템플릿**을 우선 사용하고, v1 기본 템플릿을 제거하거나 대체하며, EKU를 의도한 용도에 맞게 엄격하게 제한하세요.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="certificate-enrollment"></span>인증서 등록

인증서 등록 절차는 관리자가 **인증서 템플릿을 만든** 후 엔터프라이즈 인증 기관(CA)이 해당 템플릿을 **게시**하면서 시작됩니다. 이렇게 하면 클라이언트가 템플릿을 등록에 사용할 수 있게 됩니다. 이를 위해 Active Directory 개체의 `certificatetemplates` 필드에 템플릿 이름을 추가합니다.<sup>[[4]](#references)</sup>

클라이언트가 인증서를 요청하려면 **등록 권한**이 부여되어야 합니다. 이러한 권한은 인증서 템플릿과 엔터프라이즈 CA 자체의 보안 설명자에 정의됩니다. 요청이 성공하려면 두 위치 모두에서 권한을 부여해야 합니다.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="template-enrollment-rights"></span>템플릿 등록 권한

이러한 권한은 다음과 같은 권한을 지정하는 액세스 제어 항목(ACE)을 통해 설정됩니다.<sup>[[4]](#references)</sup>

- **Certificate-Enrollment** 및 **Certificate-AutoEnrollment** 권한(각각 특정 GUID와 연결됨).
- 모든 확장 권한을 허용하는 **ExtendedRights**.
- 템플릿에 대한 완전한 제어 권한을 부여하는 **FullControl/GenericAll**.

### <span class="translation-source-anchor" id="enterprise-ca-enrollment-rights"></span>엔터프라이즈 CA 등록 권한

CA의 권한은 보안 설명자에 명시되어 있으며, 인증 기관 관리 콘솔에서 확인할 수 있습니다. 일부 설정에서는 권한이 낮은 사용자도 원격으로 액세스할 수 있어 보안 문제가 발생할 수 있습니다.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="additional-issuance-controls"></span>추가 발급 제어

다음과 같은 제어가 적용될 수 있습니다.<sup>[[4]](#references)</sup>

- **관리자 승인**: 인증서 관리자가 승인할 때까지 요청을 보류 상태로 둡니다.
- **등록 에이전트 및 승인된 서명**: CSR에 필요한 서명 수와 필수 애플리케이션 정책 OID를 지정합니다.

### <span class="translation-source-anchor" id="methods-to-request-certificates"></span>인증서 요청 방법

인증서는 다음 방법으로 요청할 수 있습니다.<sup>[[4]](#references)</sup>

1. **Windows 클라이언트 인증서 등록 프로토콜** (MS-WCCE)을 사용하며, DCOM 인터페이스를 이용합니다.
2. **ICertPassage 원격 프로토콜** (MS-ICPR)을 사용하며, 명명된 파이프 또는 TCP/IP를 이용합니다.
3. 인증 기관 웹 등록 역할이 설치된 **인증서 등록 웹 인터페이스**.
4. **인증서 등록 서비스** (CES)는 인증서 등록 정책(CEP) 서비스와 함께 사용합니다.
5. 네트워크 장치에는 SCEP(Simple Certificate Enrollment Protocol)를 사용하는 **네트워크 장치 등록 서비스** (NDES)를 이용합니다.

Windows 사용자는 GUI(`certmgr.msc` 또는 `certlm.msc`)나 명령줄 도구(`certreq.exe` 또는 PowerShell의 `Get-Certificate` 명령)를 통해서도 인증서를 요청할 수 있습니다.

```bash
# Example of requesting a certificate using PowerShell
Get-Certificate -Template "User" -CertStoreLocation "cert:\\CurrentUser\\My"
```

## <span class="translation-source-anchor" id="certificate-authentication"></span>인증서 인증

Active Directory(AD)는 주로 **Kerberos** 및 **보안 채널(Schannel)** 프로토콜을 사용한 인증서 인증을 지원합니다.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="kerberos-authentication-process"></span>Kerberos 인증 프로세스

Kerberos 인증 프로세스에서 사용자의 티켓 발급 티켓(TGT) 요청은 사용자 인증서의 **개인 키**로 서명됩니다. 도메인 컨트롤러는 이 요청에 대해 인증서의 **유효성**, **인증 경로**, **폐기 상태** 등을 포함한 여러 검증을 수행합니다. 또한 인증서가 신뢰할 수 있는 출처에서 발급되었는지 확인하고 발급자가 **NTAUTH 인증서 저장소**에 있는지 검증합니다. 검증이 성공하면 TGT가 발급됩니다. AD의 **`NTAuthCertificates`** 개체는 다음 위치에 있으며:

```bash
CN=NTAuthCertificates,CN=Public Key Services,CN=Services,CN=Configuration,DC=<domain>,DC=<com>
```

인증서 인증의 신뢰를 설정하는 데 핵심적인 역할을 합니다.<sup>[[4]](#references)</sup>

**KB5014754** 배포 이후 최신 Kerberos 인증서 인증에서는 EKU뿐 아니라 **매핑 강도**가 주된 고려 사항입니다.<sup>[[2]](#references)</sup> 보안이 강화된 포리스트에서는:

- **UPN/DNS SAN**만 포함된 인증서는 더 이상 로그온에 충분하지 않을 수 있습니다.
- KDC는 일반적으로 **SID 보안 확장** (`1.3.6.1.4.1.311.25.2`)이나 `altSecurityIdentities`의 강력한 명시적 매핑과 같은 **강력한 바인딩**을 우선합니다.
- 인증서에 강력한 매핑이 없으면 DC는 호환성 모드에서 **Kdcsvc 이벤트 ID 39/41**을 기록하고, 적용 모드에서는 인증을 거부합니다.
- 복합 공격 경로에서는 발급된 인증서에서 SID 확장을 제거하는 **ESC9/ESC16**이 중요합니다. 이후 공격자는 공격 경로가 지원하는 경우 명시적 매핑이나 SAN URL SID 형식에 의존합니다.

### <span class="translation-source-anchor" id="secure-channel-schannel-authentication"></span>보안 채널(Schannel) 인증

Schannel은 안전한 TLS/SSL 연결을 지원합니다. 핸드셰이크 중 클라이언트는 인증서를 제시하며, 이 인증서가 성공적으로 검증되면 액세스 권한이 부여됩니다.<sup>[[5]](#references)</sup> 인증서를 AD 계정에 매핑하는 방법으로는 Kerberos의 **S4U2Self** 기능이나 인증서의 **주체 대체 이름(SAN)** 등을 사용할 수 있습니다.<sup>[[4]](#references)</sup>

**PKINIT**을 사용할 수 없을 때 Schannel은 실질적인 대체 수단이기도 합니다. 예를 들어, 도메인 컨트롤러에 적합한 **스마트 카드 로그온** 인증서가 없으면 `certipy auth`/PKINIT 도구로 TGT를 가져오지 못할 수 있지만, 같은 인증서를 **LDAPS** 또는 **LDAP StartTLS**를 통한 인증 및 LDAP 작업에는 계속 사용할 수 있습니다.

### <span class="translation-source-anchor" id="ad-certificate-services-enumeration"></span>AD 인증서 서비스 열거

AD의 인증서 서비스는 LDAP 쿼리를 통해 열거할 수 있으며, 이를 통해 **엔터프라이즈 인증 기관(CA)** 과 해당 구성에 대한 정보를 확인할 수 있습니다. 특별한 권한 없이 도메인 인증을 거친 사용자라면 누구나 이용할 수 있습니다.<sup>[[4]](#references)</sup> **[Certify](https://github.com/GhostPack/Certify)** 및 **[Certipy](https://github.com/ly4k/Certipy)** 같은 도구는 AD CS 환경의 열거 및 취약성 평가에 사용됩니다.<sup>[[6]](#references)</sup>

이러한 도구를 사용하는 명령은 다음과 같습니다:

```bash
# Enumerate trusted root CA certificates, Enterprise CAs, and web endpoints
Certify.exe cas

# Identify vulnerable templates and dump relevant permissions
Certify.exe find /vulnerable
Certify.exe find /showAllPermissions
Certify.exe pkiobjects /showAdmins

# Certipy 5.x enumeration focused on enabled/vulnerable templates
certipy find -enabled -vulnerable -hide-admins -u john@corp.local -p Passw0rd -dc-ip 10.10.10.10

# Save JSON/CSV output for offline review or BloodHound correlation
certipy find -json -output corp_adcs -u john@corp.local -p Passw0rd -dc-ip 10.10.10.10

# Request a certificate over the Web Enrollment endpoint or DCOM/RPC
certipy req -web -ca corp-CA -target ca.corp.local -template WebServer -upn john@corp.local -dns www.corp.local
certipy req -ca corp-CA -target ca.corp.local -template User -upn administrator@corp.local -sid S-1-5-21-...-500

# Use the issued certificate either for PKINIT or directly for LDAP Schannel auth
certipy auth -pfx administrator.pfx -dc-ip 10.10.10.10
certipy auth -pfx administrator.pfx -dc-ip 10.10.10.10 -ldap-shell

# Enumerate Enterprise CAs and certificate templates with certutil
certutil.exe -TCAInfo
certutil -v -dstemplate
```

### <span class="translation-source-anchor" id="certify-enumeration-flags-and-pkinit-with-rubeus"></span>Certify 열거 플래그 및 Rubeus를 이용한 PKINIT

다음 Certify 명령 변형은 각각의 필터와 출력 옵션을 유지합니다.<sup>[[6]](#references)</sup>

```bash
# Enumerate trusted root CA certificates, Enterprise CAs and HTTP enrollment endpoints
# Useful flags: /domain, /path, /hideAdmins, /showAllPermissions, /skipWebServiceChecks
Certify.exe cas [/ca:SERVER\ca-name | /domain:domain.local | /path:CN=Configuration,DC=domain,DC=local] [/hideAdmins] [/showAllPermissions] [/skipWebServiceChecks]

# Identify vulnerable certificate templates and filter for common abuse cases
Certify.exe find
Certify.exe find /vulnerable [/currentuser]
Certify.exe find /enrolleeSuppliesSubject   # ESC1 candidates (CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT)
Certify.exe find /clientauth                # templates with client-auth EKU
Certify.exe find /showAllPermissions        # include template ACLs in output
Certify.exe find /json /outfile:C:\Temp\adcs.json

# Enumerate PKI object ACLs (Enterprise PKI container, templates, OIDs) – useful for ESC4/ESC7 discovery
Certify.exe pkiobjects [/domain:domain.local] [/showAdmins]

# Use Certipy for enumeration and identifying vulnerable templates
certipy find -vulnerable -u john@corp.local -p Passw0rd -dc-ip 172.16.126.128

# Enumerate Enterprise CAs and certificate templates with certutil
certutil.exe -TCAInfo
certutil -v -dstemplate
```

Rubeus는 암호로 보호된 PFX 인증서를 사용해 PKINIT 인증을 수행하고 TGT를 요청할 수도 있습니다. 선택 사항인 `/getcredentials` 스위치는 U2U 서비스 티켓을 요청하고 계정의 NT 해시를 복구하려고 시도합니다:<sup>[[7]](#references)</sup>

```powershell
Rubeus.exe asktgt /user:<USER> /certificate:C:\temp\leaked.pfx /password:<PFX_PASSWORD> /getcredentials /ptt
```

ESC 관련 템플릿 및 CA 악용에 대해서는 [AD CS 도메인 권한 상승](ad-certificates/domain-escalation.md)을 참조하세요.

---

## <span class="translation-source-anchor" id="recent-vulnerabilities--security-updates-2022-2025"></span>최근 취약점 및 보안 업데이트(2022~2025년)

| 연도 | ID / 이름 | 영향 | 주요 내용 |
|------|-----------|--------|----------------|
| 2022 | **CVE-2022-26923** – “서티프라이드” / ESC6 | PKINIT 중 컴퓨터 계정 인증서를 스푸핑하여 *권한 상승* . | 패치는 **2022년 5월 10일** 보안 업데이트에 포함되었습니다. 감사 및 강력한 매핑 제어는 **KB5014754**를 통해 도입되었으며, 이제 환경은 *완전 적용* 모드여야 합니다.  |
| 2023 | **CVE-2023-35350 / 35351** | AD CS 웹 등록(certsrv) 및 CES 역할의 *원격 코드 실행* . | 공개 PoC는 제한적이지만, 취약한 IIS 구성 요소는 내부 네트워크에 노출된 경우가 많습니다. **2023년 7월** 패치 화요일 업데이트를 적용하세요.  |
| 2024 | **CVE-2024-49019** – “EKUwu” / ESC15 | **v1 템플릿**에서 등록 권한이 있는 요청자는 CSR에 **애플리케이션 정책/EKU**를 포함할 수 있으며, 이는 템플릿 EKU보다 우선 적용되어 클라이언트 인증, 등록 에이전트 또는 코드 서명 인증서가 발급될 수 있습니다. | **2024년 11월 12일** 기준으로 패치되었습니다. v1 템플릿(예: 기본 WebServer)을 교체하거나 대체하고, EKU를 용도에 맞게 제한하며, 등록 권한을 제한하세요. |

### <span class="translation-source-anchor" id="microsoft-hardening-timeline-kb5014754"></span>Microsoft 강화 타임라인(KB5014754)

Microsoft는 Kerberos 인증서 인증에서 취약한 암시적 매핑을 없애기 위해 3단계 배포(호환성 → 감사 → 적용)를 도입했습니다. **2025년 2월 11일**부터 `StrongCertificateBindingEnforcement` 레지스트리 값이 설정되어 있지 않으면 도메인 컨트롤러가 자동으로 **전체 적용** 모드로 전환됩니다. Microsoft는 이후 타임라인을 업데이트하여 **2025년 9월 9일** 보안 업데이트까지 호환성 모드로 되돌아갈 수 있도록 했습니다.<sup>[[2]](#references)</sup> 관리자는 다음을 수행해야 합니다:

1. 모든 DC 및 AD CS 서버에 패치를 적용합니다(2022년 5월 또는 이후 업데이트).
2. *감사* 단계에서 취약한 매핑이 있는지 이벤트 ID 39/41을 모니터링합니다.
3. 새 **SID 확장**이 포함된 클라이언트 인증서를 재발급하거나, 적용 단계에서 취약한 매핑이 차단되기 전에 강력한 수동 매핑을 구성합니다.

### <span class="translation-source-anchor" id="operator-notes-for-hardened-forests"></span>강화된 포리스트를 위한 운영자 참고 사항

- 2025년 이후 환경에서는 **ESC1/ESC6만으로는 더 이상 전체 상황을 설명할 수 없습니다.** 다른 보안 주체의 인증서를 요청하는 경우 일반적으로 SID 확장이나 명시적 매핑과 같은 강력한 매핑 아티팩트도 필요합니다.
- **ESC15(EKUwu)** 는 패치되지 않은 환경에서 주로 유효합니다. **v1** 템플릿(예: **WebServer** )에 **애플리케이션 정책**을 삽입해 무해한 템플릿을 인증 또는 등록 에이전트 기능을 갖춘 인증서로 바꾸기 때문입니다. Kerberos PKINIT는 여전히 EKU를 평가하지만, **LDAP Schannel**도 애플리케이션 정책을 따르므로 LDAP 기반 악용은 여전히 유효합니다.<sup>[[1]](#references)</sup>
- **ESC16**은 CA 전체에 적용되는 설정입니다. CA에서 SID 보안 확장을 전역적으로 비활성화하면, 공격 체인에서 지원되는 다른 형식으로 SID를 삽입하지 않는 한 발급되는 모든 인증서가 더 취약한 매핑 방식으로 되돌아갑니다.
- **ESC7 권한은 서로 다릅니다.** CA의 `ManageCA` 권한은 `EDITF_ATTRIBUTESUBJECTALTNAME2`(ESC6)와 같은 설정을 변경할 수 있게 하는 반면, `ManageCertificates` 권한은 요청 승인을 제어합니다. 인증서 관리자 권한에 명시적 거부가 설정되어 있으면 허용 권한도 함께 있어도 해당 승인 경로가 차단될 수 있습니다. 설정과 템플릿을 연계하기 전에 CA ACL의 실효 권한을 평가하세요. [Microsoft의 CA ACL 평가](https://learn.microsoft.com/en-us/defender-for-identity/security-assessment-edit-vulnerable-ca-setting)를 참조하세요.

---

## <span class="translation-source-anchor" id="detection--hardening-enhancements"></span>탐지 및 강화 개선 사항

* **Defender for Identity AD CS 센서(2023~2024)** 는 이제 ESC1~ESC8/ESC11에 대한 보안 상태 평가를 표시하고, *“비 도메인 컨트롤러에 도메인 컨트롤러 인증서 발급”* (ESC8) 및 *“임의의 애플리케이션 정책을 사용한 인증서 등록 방지”* (ESC15)와 같은 실시간 경고를 생성합니다. 이러한 탐지 기능을 활용하려면 모든 AD CS 서버에 센서를 배포해야 합니다.<sup>[[3]](#references)</sup>
* 모든 템플릿에서 **“요청에 지정”** 옵션을 비활성화하거나 범위를 엄격히 제한하고, 명시적으로 정의된 SAN/EKU 값을 사용합니다.
* 절대적으로 필요한 경우가 아니라면 템플릿에서 **모든 용도** 또는 **EKU 없음**을 제거합니다(ESC2 시나리오 해결).
* 중요한 템플릿(예: WebServer/CodeSigning)에는 **관리자 승인**을 요구하거나 전용 등록 에이전트 워크플로를 사용합니다.
* 웹 등록(`certsrv`) 및 CES/NDES 엔드포인트를 신뢰할 수 있는 네트워크로 제한하거나 클라이언트 인증서 인증을 사용하도록 설정합니다.
* ESC11(RPC 릴레이)을 완화하려면 RPC 등록 암호화를 적용합니다(`certutil -setreg CA\InterfaceFlags +IF_ENFORCEENCRYPTICERTREQUEST`). 이 플래그는 기본적으로 **활성화**되어 있지만, 레거시 클라이언트 때문에 비활성화되는 경우가 많아 릴레이 위험이 다시 발생합니다.
* **IIS 기반 등록 엔드포인트** (CES/Certsrv)을 보호하세요. 가능한 경우 NTLM을 비활성화하거나 HTTPS와 Extended Protection을 필수로 설정해 ESC8 릴레이를 차단하세요.

CA를 실행하는 호스트에서 ESC11을 평가하세요. 이 호스트는 도메인 컨트롤러가 아니라 도메인 멤버 서버일 수 있습니다. 활성 CA의 `InterfaceFlags`를 `HKLM\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration`에서 읽으세요. 값을 읽을 수 없거나 누락된 경우 결과는 알 수 없음이며, RPC 암호화가 비활성화되었다는 증거가 아닙니다. `IF_ENFORCEENCRYPTICERTREQUEST` 비트가 설정되지 않은 것은 구성상의 단서일 뿐이며, 여전히 연결 가능한 등록 RPC 엔드포인트, 자격 증명을 강제로 사용하게 할 수단, 사용 가능한 인증서 템플릿이 필요합니다. ESC8의 경우 HTTP NTLM 챌린지만으로는 충분하지 않습니다. 작동하는 등록 엔드포인트가 있는지 확인하세요.

---

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [EKUwu: 또 다른 AD CS ESC가 아닙니다](https://trustedsec.com/blog/ekuwu-not-just-another-ad-cs-esc)
- [2] [KB5014754: Windows 도메인 컨트롤러의 인증서 기반 인증 변경 사항](https://support.microsoft.com/en-us/topic/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers-ad2c23b0-15d8-4340-a468-4d4f3b188f16)
- [3] [인증서 보안 상태 평가 - Microsoft Defender for Identity](https://learn.microsoft.com/en-us/defender-for-identity/security-posture-assessments/certificates)
- [4] [Certified Pre-Owned: Active Directory 인증서 서비스를 악용하기](https://www.specterops.io/assets/resources/Certified_Pre-Owned.pdf)
- [5] [SSL/TLS 클라이언트 인증이란 무엇이며 어떻게 작동하나요?](https://comodosslstore.com/blog/what-is-ssl-tls-client-authentication-how-does-it-work.html)
- [6] [GhostPack/Certify](https://github.com/GhostPack/Certify)
- [7] [GhostPack/Rubeus](https://github.com/GhostPack/Rubeus)

{{#include ../../banners/hacktricks-training.md}}
