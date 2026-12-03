# <span class="translation-source-anchor" id="kerberos-authentication"></span>Kerberos 인증

{{#include ../../banners/hacktricks-training.md}}

아래에 요약된 교환 과정을 프로토콜 수준에서 자세히 살펴보려면 Tarlogic의 Kerberos 문서를 참고하세요.<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="tldr-for-attackers"></span>공격자를 위한 요약
- Kerberos는 AD의 기본 인증 프로토콜이며, 대부분의 측면 이동 체인에서 사용됩니다.
- **운영자 관점의 세 단계**로 생각하세요.<sup>[[3]](#references)</sup>
  - **AS-REQ / AS-REP** → 암호/해시/인증서를 사용해 **TGT**를 획득합니다. 여기서 **AS-REP 로스팅**, **해시 오버패스 / 키 전달**, **PKINIT**이 사용됩니다.
  - **TGS-REQ / TGS-REP** → TGT를 사용해 **서비스 티켓**을 획득합니다. 여기서 **Kerberoasting**, **S4U 악용**, **위임 악용**, 그리고 대부분의 **티켓 위조 기법**이 관련됩니다.
  - **AP-REQ / AP-REP** → 서비스에 티켓을 제시합니다. 여기서 **티켓 전달**과 서비스별 측면 이동이 이루어집니다.
- 실습용 치트시트(AS-REP/Kerberoasting, 티켓 위조, 위임 악용 등)는 다음을 참고하세요.
{{#ref}}
../../network-services-pentesting/pentesting-kerberos-88/README.md
{{#endref}}
- 이 페이지를 **개요 / “최근 변경 사항”** 색인으로 활용한 다음, 전용 페이지에서 [Kerberoast](kerberoast.md), [리소스 기반 제한 위임](resource-based-constrained-delegation.md), [AD 인증서 / PKINIT 악용](ad-certificates.md), 또는 [BadSuccessor / dMSA 악용](acl-persistence-abuse/BadSuccessor.md)을 살펴보세요.

## <span class="translation-source-anchor" id="fresh-attack-notes-2024-2026"></span>최신 공격 노트(2024~2026년)
- **RC4 강화는 기본값을 바꿨을 뿐, Kerberos 자체를 바꾸지는 않았습니다** – 최신 DC 강화는 `msDS-SupportedEncryptionTypes`를 명시적으로 설정하지 **않은** 계정의 **기본 암호화 유형**에 초점을 맞춥니다. 2026년 배포 이후 패치된 DC에서 해당 계정은 점점 더 **AES 전용**으로 기본 설정되므로, 무턱대고 `/rc4`를 가정하는 Kerberoast는 더 자주 실패합니다. 하지만 **RC4를 명시적으로 활성화한 서비스 계정은 여전히 오프라인 크래킹의 훌륭한 표적입니다**.<sup>[[1]](#references)</sup>
- **위조 티켓에는 PAC 유효성 검사 적용이 중요합니다** – 2024년 PAC 서명 강화로 인해 **골든/다이아몬드/사파이어/extraSID 유형의 악용**에는 더 현실적인 PAC 데이터와 올바른 서명 컨텍스트가 필요합니다. 패치되지 않았거나 호환성/감사 방식 배포 상태로 남아 있는 도메인은 여전히 방어가 취약한 표적입니다.<sup>[[2]](#references)</sup>
- **인증서 기반 Kerberos는 두 차례 변경되었습니다**:
  - **강력한 인증서 바인딩** (KB5014754 일정)은 강제 적용이 완전히 이루어진 환경에서 부정확한 인증서-계정 매핑의 신뢰도를 낮춥니다.
  - **CVE-2025-26647**은 인증서의 주체 키 식별자를 사용하는 `altSecurityIdentities` 매핑에 강화 계층을 추가했습니다. 따라서 인증서 전달 및 관련 인증서 기반 경로를 평가할 때는 패치 수준, 강제 적용 또는 감사 상태, 명시적 매핑 구성이 중요합니다.<sup>[[5]](#references)</sup><sup>[[6]](#references)</sup> PKINIT의 경우, KDC는 인증서 경로도 검증하고 NTAuth 저장소를 통해 발급자를 신뢰할 수 있는지 확인합니다.<sup>[[8]](#references)</sup>
- **도메인 간/포리스트 간 위임 악용은 여전히 활발합니다** – Windows는 최신 교차 영역 **S4U2Self/S4U2Proxy** 흐름을 지원하므로, 다른 도메인의 쓰기 가능한 위임 특성은 여전히 가치가 있습니다. 보통 걸림돌은 프로토콜 지원이 아니라 도구의 정확도와 트러스트/정책 세부 사항입니다.
- **재귀적인 다중 도메인 RBCD는 실제 운영에서 중요합니다** – 도메인이 3개 이상인 포리스트에서는 **S4U2Self/S4U2Proxy**가 트러스트 참조를 통해 재귀적으로 이어질 수 있으며, **SPN이 없는** 악용에는 마지막 **`S4U2Self+U2U`** 홉과 RC4에 의존하는 티켓 처리가 필요할 수 있습니다. [리소스 기반 제한 위임](resource-based-constrained-delegation.md)을 참조하세요.<sup>[[4]](#references)</sup>
- **Windows Server 2025에서는 위임된 관리 서비스 계정(dMSA)** 과 해당 계정의 마이그레이션 로직이 도입되었습니다. 2025 도메인에서 OU 또는 서비스 계정 개체에 대한 위임된 권한이 보이면, 이를 “또 다른 gMSA”로 취급하지 말고 전용 [BadSuccessor 페이지](acl-persistence-abuse/BadSuccessor.md)를 확인하세요.<sup>[[7]](#references)</sup>

## <span class="translation-source-anchor" id="fast-operator-checks-in-modern-domains"></span>최신 도메인에서 운영자가 빠르게 확인할 사항

Kerberos 공격 경로를 선택하기 전에 다음 네 가지 질문에 빠르게 답하세요:

1. **여전히 RC4를 사용할 수 있는 계정은 무엇인가요?**
2. **사전 인증이 필요하지 않은 사용자는 누구인가요?**
3. **위임 악용에 노출된 개체는 무엇인가요?**
4. **최근 보안 강화 조치를 적용할 만큼 도메인의 어느 부분이 최신 상태인가요?**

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

실무적 해석:
- **흥미로운 SPN 계정에서 RC4를 명시적으로 사용할 수 있다면**, Kerberoasting은 여전히 빠르고 간편합니다.
- 대부분의 서비스 계정에 **명시적인 etype 구성이 없다면**, 업데이트된 2026년 DC에서는 **AES만** 사용될 것으로 예상하고, 오프라인 크래킹 시간이 더 오래 걸리거나 다른 경로를 택해야 한다고 보고 계획하세요.
- **RBCD / KCD / 무제한 위임**이 있다면, S4U가 무차별 대입보다 효과적인 경우가 많습니다.
- **인증서 인증**을 사용하는 경우, PKINIT 경로가 실패했다고 해서 인증서를 쓸모없다고 **단정할 수는 없습니다** . 많은 환경에서 같은 인증서로 **Schannel/LDAPS** 악용도 가능합니다([AD 인증서 / PKINIT 악용](ad-certificates.md) 참조).

## <span class="translation-source-anchor" id="common-kerberos-errors-that-change-the-attack-plan"></span>공격 계획을 바꾸는 흔한 Kerberos 오류
- **`KDC_ERR_ETYPE_NOTSUPP`** → 대상 계정/DC에서 요청한 암호화 유형을 사용할 수 없습니다. RC4만 사용해 재시도하지 말고, **AES 키**를 제공하거나 대신 **AES** 로스트 자료를 요청하세요.
- **`KRB_AP_ERR_MODIFIED`** → **서비스 키가 잘못되었거나**, **SPN이 잘못되었거나**, 티켓을 실제로 복호화하는 서비스 계정과 일치하지 않는 위조 티켓을 사용했을 가능성이 높습니다.
- **`KRB_AP_ERR_SKEW`** → 시간이 맞지 않습니다. 다른 문제를 디버깅하기 전에 DC와 시간을 동기화하세요.
- S4U/위임 흐름 중 **`KDC_ERR_BADOPTION`** 발생 → 흔히 **민감하거나 위임할 수 없는 사용자**, 잘못된 위임 모델, 또는 비전달형 S4U2Self 티켓을 허용하는 **RBCD**만 가능한 상황에서 **기존 KCD**를 시도하고 있음을 뜻합니다.

## <span class="translation-source-anchor" id="references"></span>참고 자료
- [1] [Microsoft Learn - Kerberos에서 RC4 사용 감지 및 해결](https://learn.microsoft.com/en-us/windows-server/security/kerberos/detect-remediate-rc4-kerberos)
- [2] [Microsoft 지원 - 최신 Windows 보안 강화 지침 및 주요 일정](https://support.microsoft.com/en-us/topic/latest-windows-hardening-guidance-and-key-dates-eb1bd411-f68c-4d74-a4e1-456721a6551b)
- [3] [Kerberos (I): Kerberos는 어떻게 작동하나요? – 이론](https://www.tarlogic.com/en/blog/how-kerberos-works/)
- [4] [Synacktiv - 도메인 간 및 포리스트 간 환경에서 RBCD 악용하기: 2부](https://www.synacktiv.com/publications/exploiter-la-rbcd-en-environnements-cross-domain-cross-forest-partie-2)
- [5] [Microsoft 지원 - KB5014754 인증서 기반 인증 변경 사항](https://support.microsoft.com/help/5014754)
- [6] [Microsoft - CVE-2025-26647 Kerberos 인증서 매핑 취약성](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-26647)
- [7] [Microsoft Learn - 위임된 관리 서비스 계정 개요](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/delegated-managed-service-accounts/delegated-managed-service-accounts-overview)
- [8] [Microsoft Learn - 스마트 카드 인증서 요구 사항 및 KDC 유효성 검사](https://learn.microsoft.com/en-us/windows/security/identity-protection/smart-cards/smart-card-certificate-requirements-and-enumeration)

{{#include ../../banners/hacktricks-training.md}}
