# <span class="translation-source-anchor" id="skeleton-key"></span>스켈레톤 키

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="skeleton-key-attack"></span>스켈레톤 키 공격

**스켈레톤 키 공격**은 공격자가 각 도메인 컨트롤러의 LSASS 프로세스에 **마스터 암호를 주입**하여 **Active Directory 인증을 우회**할 수 있게 하는 기법입니다. 주입 후에는 마스터 암호(기본값 **`mimikatz`**)를 사용해 **모든 도메인 사용자**로 인증할 수 있으며, 사용자의 실제 암호도 계속 유효합니다.<sup>[[1]](#references)[[2]](#references)</sup>

주요 정보:

- 각 DC에서 **도메인 관리자/SYSTEM 권한과 SeDebugPrivilege**가 필요하며, **재부팅할 때마다 다시 적용**해야 합니다.<sup>[[2]](#references)</sup>
- 기본 Mimikatz 구현은 **NTLM** 및 **Kerberos RC4(etype 0x17)** 검증 경로를 패치합니다. AES만 사용하는 인증은 RC4 후크를 통해 **해당 스켈레톤 암호를 허용하지 않습니다**.<sup>[[2]](#references)</sup>
- 타사 LSA 인증 패키지 또는 추가 스마트 카드/MFA 공급자와 충돌할 수 있습니다.<sup>[[2]](#references)</sup>
- Mimikatz 모듈은 호환성 문제가 있을 때 Kerberos/AES 후크를 건드리지 않도록 선택적 스위치 `/letaes`를 지원합니다.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="execution"></span>실행

기본 LSASS(비-PPL 보호):

```text
mimikatz # privilege::debug
mimikatz # misc::skeleton
```

**LSASS가 PPL(보호된 프로세스 라이트)로 실행 중**이면 사용자 모드 디버그 액세스가 차단됩니다. 아래의 과거 Mimikatz 절차는 커널 드라이버를 로드하고, LSASS를 패치하기 전에 보호를 제거합니다. Credential Guard는 별도의 격리 제어 기능이며 PPL과 같은 의미로 사용해서는 안 됩니다.<sup>[[3]](#references)[[4]](#references)</sup>

```text
mimikatz # privilege::debug
mimikatz # !+
mimikatz # !processprotect /process:lsass.exe /remove   # drop PPL
mimikatz # misc::skeleton                               # inject master password 'mimikatz'
```

주입 후에는 도메인 계정 아무거나 사용해 인증하되 암호로 `mimikatz`(또는 운영자가 설정한 값)를 사용합니다. 다중 DC 환경에서는 **모든 DC**에 반복 적용해야 합니다.

## <span class="translation-source-anchor" id="mitigations"></span>완화 방법

- **로그 모니터링**
  - 시스템 **이벤트 ID 7045** (서비스/드라이버 설치)에서 `mimidrv.sys`와 같은 서명되지 않은 드라이버를 확인합니다.
  - **Sysmon**: 이벤트 ID 7(드라이버 로드)에서 `mimidrv.sys`를 확인하고, 이벤트 ID 10에서 비시스템 프로세스가 `lsass.exe`에 의심스럽게 액세스하는지 확인합니다.
  - 보안 **이벤트 ID 4673/4611**에서 민감한 권한 사용 또는 LSA 인증 패키지 등록 이상을 확인합니다. DC에서 RC4(etype 0x17)를 사용하는 예상치 못한 4624 로그온과 연관 지어 분석합니다.
- **LSASS 강화**
  - 지원되는 환경에서는 **RunAsPPL**과 **Credential Guard**를 활성화된 상태로 유지합니다. 두 기능은 서로 다른 보호 기능을 제공하며, 함께 사용하면 LSASS 비밀 정보를 수정하거나 추출하려는 시도의 비용과 탐지 신호가 증가합니다.<sup>[[4]](#references)</sup>
  - 가능하면 레거시 **RC4**를 비활성화합니다. AES로 제한된 Kerberos 티켓은 스켈레톤 키가 사용하는 RC4 후크 경로를 차단합니다.<sup>[[2]](#references)</sup>
- 빠른 PowerShell 헌팅:
  - 서명되지 않은 커널 드라이버 설치 감지: `Get-WinEvent -FilterHashtable @{Logname='System';ID=7045} | ?{$_.message -like "*Kernel Mode Driver*"}`
  - Mimikatz 드라이버 검색: `Get-WinEvent -FilterHashtable @{Logname='System';ID=7045} | ?{$_.message -like "*Kernel Mode Driver*" -and $_.message -like "*mimidrv*"}`
  - 재부팅 후 PPL이 적용되는지 확인: `Get-WinEvent -FilterHashtable @{Logname='System';ID=12} | ?{$_.message -like "*protected process*"}`

자격 증명 보안 강화에 대한 추가 지침은 [Windows 자격 증명 보호](../stealing-credentials/credentials-protections.md)를 확인하세요.

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [Netwrix – Active Directory의 Skeleton Key 공격(2022)](https://blog.netwrix.com/2022/11/29/skeleton-key-attack-active-directory/)
- [2] [TheHacker.recipes – Skeleton key(2026)](https://www.thehacker.recipes/ad/persistence/skeleton-key/)
- [3] [TheHacker.Tools – Mimikatz misc::skeleton 모듈](https://tools.thehacker.recipes/mimikatz/modules/misc/skeleton)
- [4] [Microsoft Learn — LSA 보호 추가 구성](https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/configuring-additional-lsa-protection)

{{#include ../../banners/hacktricks-training.md}}
