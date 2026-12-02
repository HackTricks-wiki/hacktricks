# <span class="translation-source-anchor" id="access-tokens"></span>액세스 토큰

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="access-tokens-1"></span>액세스 토큰

모든 프로세스에는 보안 컨텍스트를 정의하는 **기본 액세스 토큰** 이 있습니다. 스레드는 일반적으로 해당 토큰을 사용하지만, 일시적으로 **가장 토큰** 을 가질 수도 있습니다. 토큰에는 사용자 SID, 그룹 SID, 권한, 무결성 정보, 로그온 세션의 로그온 SID가 포함됩니다. 프로세스는 대체로 부모 프로세스의 기본 토큰에 대한 참조를 상속하며, 그 내용을 독립적으로 복사받지는 않습니다.<sup>[[4]](#references)</sup>

`whoami /all`을 실행하면 이 정보를 확인할 수 있습니다.

```
whoami /all

USER INFORMATION
----------------

User Name             SID
===================== ============================================
desktop-rgfrdxl\cpolo S-1-5-21-3359511372-53430657-2078432294-1001


GROUP INFORMATION
-----------------

Group Name                                                    Type             SID                                                                                                           Attributes
============================================================= ================ ============================================================================================================= ==================================================
Mandatory Label\Medium Mandatory Level                        Label            S-1-16-8192
Everyone                                                      Well-known group S-1-1-0                                                                                                       Mandatory group, Enabled by default, Enabled group
NT AUTHORITY\Local account and member of Administrators group Well-known group S-1-5-114                                                                                                     Group used for deny only
BUILTIN\Administrators                                        Alias            S-1-5-32-544                                                                                                  Group used for deny only
BUILTIN\Users                                                 Alias            S-1-5-32-545                                                                                                  Mandatory group, Enabled by default, Enabled group
BUILTIN\Performance Log Users                                 Alias            S-1-5-32-559                                                                                                  Mandatory group, Enabled by default, Enabled group
NT AUTHORITY\INTERACTIVE                                      Well-known group S-1-5-4                                                                                                       Mandatory group, Enabled by default, Enabled group
CONSOLE LOGON                                                 Well-known group S-1-2-1                                                                                                       Mandatory group, Enabled by default, Enabled group
NT AUTHORITY\Authenticated Users                              Well-known group S-1-5-11                                                                                                      Mandatory group, Enabled by default, Enabled group
NT AUTHORITY\This Organization                                Well-known group S-1-5-15                                                                                                      Mandatory group, Enabled by default, Enabled group
MicrosoftAccount\cpolop@outlook.com                           User             S-1-11-96-3623454863-58364-18864-2661722203-1597581903-3158937479-2778085403-3651782251-2842230462-2314292098 Mandatory group, Enabled by default, Enabled group
NT AUTHORITY\Local account                                    Well-known group S-1-5-113                                                                                                     Mandatory group, Enabled by default, Enabled group
LOCAL                                                         Well-known group S-1-2-0                                                                                                       Mandatory group, Enabled by default, Enabled group
NT AUTHORITY\Cloud Account Authentication                     Well-known group S-1-5-64-36                                                                                                   Mandatory group, Enabled by default, Enabled group


PRIVILEGES INFORMATION
----------------------

Privilege Name                Description                          State
============================= ==================================== ========
SeShutdownPrivilege           Shut down the system                 Disabled
SeChangeNotifyPrivilege       Bypass traverse checking             Enabled
SeUndockPrivilege             Remove computer from docking station Disabled
SeIncreaseWorkingSetPrivilege Increase a process working set       Disabled
SeTimeZonePrivilege           Change the time zone                 Disabled
```

또는 Sysinternals의 _Process Explorer_ 를 사용합니다(프로세스를 선택하고 "Security" 탭에 접근):

![액세스 토큰 - 액세스 토큰: 또는 Sysinternals의 Process Explorer 사용(프로세스를 선택하고 "Security" 탭에 접근)](<../../images/image (772).png>)

### <span class="translation-source-anchor" id="local-administrator"></span>로컬 관리자

관리자에게 **UAC Admin Approval Mode** 가 적용되면, 대화형 로그온 시 전체 관리자 토큰과 필터링된 토큰이 생성됩니다. Explorer와 일반 하위 프로세스는 기본적으로 필터링된 토큰을 사용합니다. **Run as administrator** 와 같은 권한 상승 요청은 UAC에 전체 토큰으로 프로그램을 시작하도록 요청합니다. 정확한 동작은 기본 제공 Administrator 계정을 사용하는 경우와 Admin Approval Mode가 비활성화된 경우에 따라 달라집니다.<sup>[[5]](#references)</sup>

우회 기법과 정책에 관한 자세한 내용은 별도의 [**UAC 페이지**](../authentication-credentials-uac-and-efs/uac-user-account-control.md)를 참조하세요.

실제로 이는 **권한 상승 없이 실행된 관리자 셸은 일반적으로 필터링된 토큰으로 실행된다**는 뜻입니다. 따라서 프로세스의 권한을 상승시키기 전까지 `whoami /groups`에서 **`BUILTIN\Administrators`가 `Deny only`로 표시되는** 경우가 많습니다. 내부적으로 Windows는 **연결된 권한 상승 토큰** (`TokenLinkedToken`)을 유지하고 `TokenElevationType`과 같은 필드로 상태를 추적합니다.

### <span class="translation-source-anchor" id="credentials-user-impersonation"></span>자격 증명을 사용한 사용자 가장

다른 사용자의 **유효한 자격 증명**이 있다면, 그 자격 증명으로 **생성**할 수 있는 것은 **새 로그온 세션**입니다 :

```
runas /user:domain\username cmd.exe
```

**액세스 토큰**에는 **LSASS** 내부의 로그온 세션에 대한 **참조**도 포함되어 있습니다. 이는 프로세스가 네트워크의 일부 객체에 액세스해야 할 때 유용합니다.\
다음 명령을 사용하면 **네트워크 서비스에 액세스할 때 다른 자격 증명을 사용하는** 프로세스를 실행할 수 있습니다:

```
runas /user:domain\username /netonly cmd.exe
```

현재 호스트 안에서는 해당 자격 증명이 유효하지 않고 네트워크에서만 사용되더라도, 네트워크의 객체에 접근할 수 있는 자격 증명이 있다면 유용합니다(현재 호스트에서는 현재 사용자의 권한이 사용됩니다).

#### <span class="translation-source-anchor" id="runas-netonly-세부-정보"></span><span class="translation-source-anchor" id="runas-netonly-details"></span>`runas /netonly` 세부 사항

`runas /netonly`(및 `make_token` 같은 C2 도우미)는 **`LOGON32_LOGON_NEW_CREDENTIALS`** 토큰을 생성합니다. 횡적 이동 중에 이를 이해하는 것이 매우 유용한 이유는 다음과 같습니다.<sup>[[3]](#references)</sup>

- **로컬에서는** 새 프로세스가 현재 토큰과 **동일한 로컬 ID**, 그룹, 무결성 수준 및 대부분의 접근 결정 결과를 유지합니다.
- **원격에서는** 외부로 나가는 인증에 SMB / WinRM / LDAP / HTTP / Kerberos / NTLM용으로 **제공된 자격 증명**을 사용할 수 있습니다.
- 따라서 네트워크 접근은 **대체 계정**으로 이루어지는 동안에도 `whoami`에는 **원래 로컬 사용자**가 표시될 수 있습니다.

자격 증명이 도메인이나 다른 호스트에서는 유효하지만 사용자가 현재 시스템에 **로컬로 로그온할 수 없거나 로그온해서는 안 되는** 경우에 좋은 선택지입니다.

### <span class="translation-source-anchor" id="types-of-tokens"></span>토큰 유형

사용할 수 있는 토큰에는 두 가지 유형이 있습니다.<sup>[[4]](#references)[[6]](#references)</sup>

- **기본 토큰**: 프로세스의 보안 컨텍스트를 나타냅니다. 자식 프로세스는 일반적으로 부모의 기본 토큰을 상속하지만, 명시적으로 토큰을 지정하는 프로세스 생성 API에는 각각 고유한 토큰 접근 권한 및 호출자 권한 요구 사항이 적용됩니다.
- **가장 토큰**: 서버 스레드가 접근 검사를 위해 클라이언트의 보안 컨텍스트를 일시적으로 사용할 수 있게 합니다. 네 가지 수준은 다음과 같습니다.
  - **익명**: 식별되지 않은 사용자와 유사한 수준의 서버 접근 권한을 부여합니다.
  - **식별**: 서버가 클라이언트의 ID를 객체 접근에 사용하지 않고 확인할 수 있게 합니다.
  - **가장**: 서버가 클라이언트의 ID로 동작할 수 있게 합니다.
  - **위임**: 인증 메커니즘과 계정 설정이 위임을 지원할 때 서버가 원격 시스템에서 클라이언트를 가장할 수 있게 합니다.

#### <span class="translation-source-anchor" id="사용하기-전에-획득한-토큰을-분류하기"></span><span class="translation-source-anchor" id="triage-a-captured-token-before-using-it"></span>캡처한 토큰을 사용하기 전에 선별하기

사용자 이름만으로 토큰을 선택하지 마세요. 동일한 계정에도 로그온 세션, 서비스 SID, 권한, 무결성 수준, 제한 사항, 네트워크 자격 증명이 서로 다른 여러 토큰이 있을 수 있습니다.<sup>[[9]](#references)</sup> `GetTokenInformation`을 사용해 최소한 **`TokenType`**, **`TokenImpersonationLevel`**, **`TokenElevationType`**, **`TokenLinkedToken`**, **`TokenIntegrityLevel`**, **`TokenSessionId`**, **`TokenIsRestricted`** / **`TokenHasRestrictions`**, 그리고 **`TokenStatistics.AuthenticationId`** 항목을 조회하세요.<sup>[[7]](#references)</sup>

제한된 토큰에는 거부 전용 SID, 제거된 권한, 제한 SID가 포함될 수 있습니다. 제한 SID가 있으면 Windows는 활성화된 SID로 한 번, 제한 SID로 다시 한 번 접근 검사를 수행하며 **두 검사 모두 접근을 허용해야 합니다**. 따라서 출력에 사용하려는 사용자 SID나 활성화된 그룹이 보인다는 사실만으로는 해당 토큰이 대상 객체에 접근할 수 있다고 증명할 수 없습니다.<sup>[[8]](#references)</sup>

문서화된 토큰 및 프로세스 생성 요구 사항에 따라 다음 결정 절차를 사용하세요.<sup>[[6]](#references)[[9]](#references)[[10]](#references)</sup>

1. **기본 토큰**을 `CreateProcessWithTokenW` 또는 `CreateProcessAsUserW`에 전달하려면 먼저 `TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY` 권한이 있는 핸들이 필요합니다.
2. **가장 토큰**은 `DuplicateTokenEx(..., SecurityImpersonation, TokenPrimary, ...)`로 변환하세요. 식별 수준 토큰은 ID 정보를 노출할 수 있지만 해당 클라이언트로서 접근 검사를 수행할 수는 없습니다.
3. `CreateProcessWithTokenW`에는 `SeImpersonatePrivilege`가 필요하며, 자식 프로세스는 호출자의 세션에서 시작됩니다. 반면 `CreateProcessAsUserW`는 토큰의 세션을 사용하지만 일반적으로 `SeIncreaseQuotaPrivilege`가 필요하고 `SeAssignPrimaryTokenPrivilege`가 필요할 수도 있습니다. 자격 증명이 있지만 이러한 권한이 없다면 문서화된 대안은 `CreateProcessWithLogonW`입니다.

#### <span class="translation-source-anchor" id="프로세스-소유자뿐-아니라-토큰-핸들도-검색하기"></span><span class="translation-source-anchor" id="hunt-token-handles-not-only-process-owners"></span>프로세스 소유자뿐 아니라 토큰 핸들도 찾기

각 프로세스의 기본 토큰을 여는 것만으로는 서비스와 브로커 프로세스 내부에 **일반 핸들로 보관된 가장 토큰**을 놓칠 수 있습니다. 재사용할 수 있는 핸들 테이블 작업 절차는 시스템 핸들을 열거하고, 토큰 객체를 필터링하고, 각 소유자 프로세스를 `PROCESS_DUP_HANDLE` 권한으로 열고, 후보 핸들을 현재 프로세스로 복제한 다음 위 필드를 조회하는 것입니다. 복제된 핸들에 `TOKEN_QUERY`와 `TOKEN_DUPLICATE`가 포함되어 있는지 확인하세요. 토큰 핸들이 보인다고 해서 사용 가능한 기본 토큰으로 복제할 수 있다는 뜻은 아닙니다. 보호된 프로세스와 프로세스 DACL로 인해 소유자 프로세스 핸들을 여는 것이 여전히 차단될 수 있습니다.<sup>[[11]](#references)[[12]](#references)</sup>

`SharpToken`은 프로세스 기본 토큰과 보관된 토큰 핸들의 열거를 모두 자동화합니다. `list_token`은 사용자 이름마다 선호되는 후보 하나만 유지하고, `list_all_token`은 모든 후보를 출력합니다. PID를 지정하면 열거 범위가 소유자 프로세스 하나로 제한됩니다.<sup>[[12]](#references)</sup>

```cmd
SharpToken.exe list_token
SharpToken.exe list_all_token
SharpToken.exe list_all_token 1234
SharpToken.exe execute "DOMAIN\User" "cmd /c whoami /all"
```

수동 검사와 접근 권한 확인을 위해 **TokenUniverse**는 프로세스/스레드 토큰을 열고, 기존 토큰 핸들을 검색하고, 제한 사항과 로그온 세션을 조사하고, 토큰을 복제하고, 여러 프로세스 생성 방법을 테스트할 수 있습니다.<sup>[[13]](#references)</sup> 이 기능의 기반이 되는 프로세스 간 핸들 기법은 다음을 참고하세요.

{{#ref}}
leaked-handle-exploitation.md
{{#endref}}

### <span class="translation-source-anchor" id="활성-thread-impersonation-token-찾기"></span><span class="translation-source-anchor" id="hunt-live-thread-impersonation-tokens"></span>활성 스레드 가장 토큰 찾기

서비스 스레드는 **프로세스 기본 토큰**이 서비스 계정에 속하더라도 클라이언트를 일시적으로 가장할 수 있으므로, 프로세스 소유자 검색만으로는 클라이언트 컨텍스트를 놓칠 수 있습니다.<sup>[[4]](#references)</sup> TokenUniverse는 접근 가능한 프로세스/스레드 토큰을 나열할 수 있습니다. System Informer에서는 프로세스의 **Threads** 탭과 **Impersonation** 열을 살펴 후보 스레드를 찾으세요.<sup>[[13]](#references)[[14]](#references)</sup>

특정 대상을 API로 확인하려면 `TH32CS_SNAPTHREAD` 스냅샷을 만들고 `THREADENTRY32.th32OwnerProcessID`를 서비스 PID로 필터링한 다음, 접근 가능한 각 스레드에 대해 `OpenThread(THREAD_QUERY_INFORMATION, FALSE, tid)`와 `OpenThreadToken(thread, TOKEN_QUERY | TOKEN_DUPLICATE, TRUE, &token)`을 호출하세요.<sup>[[15]](#references)[[16]](#references)</sup> `TRUE`를 지정하면 토큰을 열 때의 접근 권한 확인에 호출자의 **프로세스** 컨텍스트가 사용됩니다. 스캐너 자체가 식별 수준으로 가장 중이라면 이 점이 중요합니다.<sup>[[17]](#references)</sup> 위의 복제/프로세스 생성 절차를 시도하기 전에 토큰의 사용자, 유형, 가장 수준, 로그온 ID를 조회하세요.<sup>[[7]](#references)</sup> 열거와 열기 사이에 스레드가 가장을 중지할 수 있습니다. 토큰이 없거나 익명 토큰인 경우, 또는 보호된 스레드, 스레드 DACL, 토큰 DACL 때문에 토큰을 수집하지 못할 수도 있습니다.<sup>[[16]](#references)[[17]](#references)</sup> 서비스가 보유한 토큰 핸들을 검색하는 것과 달리, 이 방법은 **현재 스레드에 할당된 토큰**을 확인합니다.

기존 스레드를 검색하는 대신 권한 있는 클라이언트가 자신의 파이프에 연결하도록 유도해 스레드 토큰을 얻는 공격 경로는 [명명된 파이프 클라이언트 가장](named-pipe-client-impersonation.md)을 참고하세요.

#### <span class="translation-source-anchor" id="token-impersonate하기"></span><span class="translation-source-anchor" id="impersonate-tokens"></span>토큰 가장

충분한 권한이 있다면 metasploit의 _**incognito**_ 모듈을 사용해 다른 **토큰**을 쉽게 **나열**하고 **가장**할 수 있습니다. 이를 통해 **다른 사용자로서 작업을 수행**할 수 있습니다. 이 기법으로 **권한을 상승**시킬 수도 있습니다.

작업 중 잊기 쉬운 실무상 유의 사항은 다음과 같습니다.<sup>[[1]](#references)</sup>

- **`CreateProcessWithTokenW`** 를 사용하려면 호출자에게 **`SeImpersonatePrivilege`** 가 필요하며, 새 프로세스는 **호출자의 세션** 에서 실행됩니다.
- **`CreateProcessAsUserW`** 는 호출자가 필요한 권한 요건을 충족하는 경우에만 `CreateProcessWithTokenW`가 `1314` 오류로 실패했을 때 사용할 수 있는 대안입니다. 자식 프로세스를 **토큰이 참조하는 세션**에서 실행해야 할 때도 올바른 선택입니다.<sup>[[9]](#references)[[10]](#references)</sup>
- **`LogonUser(LOGON32_LOGON_NETWORK)`** 는 **가장 토큰**을 반환합니다. 프로세스를 생성하기 전에 **`DuplicateTokenEx(..., TokenPrimary, ...)`** 로 기본 토큰으로 변환하세요. 변환한 후에도 생성된 프로세스는 이 네트워크 로그온을 사용해 인증이 필요한 원격 공유나 프린터에 접근할 수 없습니다. 이 로그온 유형은 자격 증명을 캐시하지 않기 때문입니다. 자격 증명이 있고 이후에 네트워크 접근이 필요하다면 대화형 로그온이나 네트워크 일반 텍스트 로그온을 사용하세요. 로컬 ID는 유지하면서 외부 접속에 사용할 자격 증명을 제공하는 `LOGON32_LOGON_NEW_CREDENTIALS`(`runas /netonly`)와 혼동하지 마세요.<sup>[[18]](#references)</sup>
- 모든 가장 토큰이 똑같이 유용한 것은 아닙니다. **`SecurityIdentification`** 토큰으로는 사용자를 확인할 수 있지만 **그 사용자로 행동할 수는 없습니다**. 강제 유도 프리미티브나 파이프/RPC 클라이언트가 식별 수준 토큰만 제공한다면 **`TokenImpersonationLevel`** 값을 확인하고 **`SecurityImpersonation`** 또는 그보다 높은 수준의 토큰을 제공하는 프리미티브로 전환하세요.

#### <span class="translation-source-anchor" id="lsass에-접근하지-않고-token-탈취하기"></span><span class="translation-source-anchor" id="token-theft-without-touching-lsass"></span>LSASS를 건드리지 않고 토큰 탈취하기

이미 **서비스** 또는 **SYSTEM** 컨텍스트를 확보했고 **권한 있는 사용자가 로그온해 있다면**, 해당 사용자의 토큰을 탈취하거나 복제하는 것이 **LSASS**를 덤프하는 것보다 흔히 덜 눈에 띕니다. 실제 침해 사례에서는 이것만으로도 다음 작업을 수행하기에 충분한 경우가 많습니다.<sup>[[2]](#references)</sup>

- 로컬에서 해당 사용자로 작업 실행
- 해당 사용자로 원격 리소스에 접근
- 재사용 가능한 자격 증명을 먼저 추출하지 않고 AD 작업 수행

권한이 높은 컨텍스트에서 **세션/사용자 토큰 탈취** 를 수행하는 예시는 [**WTS Impersonator**](../stealing-credentials/wts-impersonator.md)를 참고하세요. **`WTSQueryUserToken`** 과 같은 API는 **신뢰도가 매우 높은 서비스** 를 위한 것이며 일반적으로 **`LocalSystem` + `SeTcbPrivilege`** 가 필요하다는 점을 기억하세요. 따라서 이러한 API는 이미 서비스 수준의 컨텍스트를 제어하고 있을 때 주로 유용합니다. 먼저 **SYSTEM** 권한을 얻는 데 사용할 수 있는 특정 권한별 방법은 아래 페이지를 참고하세요.

### <span class="translation-source-anchor" id="token-privileges"></span>토큰 권한

**권한 상승에 악용할 수 있는 토큰 권한**을 알아보세요.


{{#ref}}
privilege-escalation-abusing-tokens.md
{{#endref}}

[**가능한 모든 토큰 권한과 일부 정의를 정리한 외부 페이지**](https://github.com/gtworek/Priv2Admin)도 살펴보세요.



## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [액세스 토큰의 이해와 악용 — 2부](https://medium.com/@seemant.bisht24/understanding-and-abusing-access-tokens-part-ii-b9069f432962)
- [2] [LSASS를 건드리지 않고 Windows 토큰을 악용해 Active Directory 침해하기](https://sensepost.com/blog/2022/abusing-windows-tokens-to-compromise-active-directory-without-touching-lsass/)
- [3] [Cobalt Strike의 "make_token" 명령 이해하기](https://www.fox-it.com/nl-en/demystifying-cobalt-strike-s-make_token-command/)
- [4] [액세스 토큰 - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/secauthz/access-tokens)
- [5] [사용자 계정 컨트롤의 작동 방식 - Microsoft Learn](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/how-it-works)
- [6] [가장 수준 - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/secauthz/impersonation-levels)
- [7] [TOKEN_INFORMATION_CLASS 열거형 - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ne-winnt-token_information_class)
- [8] [제한된 토큰 - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/secauthz/restricted-tokens)
- [9] [CreateProcessWithTokenW 함수 - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-createprocesswithtokenw)
- [10] [CreateProcessAsUserW 함수 - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-createprocessasuserw)
- [11] [DuplicateHandle 함수 - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/handleapi/nf-handleapi-duplicatehandle)
- [12] [BeichenDream/SharpToken](https://github.com/BeichenDream/SharpToken)
- [13] [diversenok/TokenUniverse](https://github.com/diversenok/TokenUniverse)
- [14] [System Informer 스레드 토큰 기능 요청](https://github.com/winsiderss/systeminformer/issues/1275)
- [15] [스레드 목록 순회하기 - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/toolhelp/traversing-the-thread-list)
- [16] [NtOpenThreadToken - Microsoft Learn](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntopenthreadtoken)
- [17] [OpenThreadToken - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-openthreadtoken)
- [18] [LogonUserA - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-logonusera)
{{#include ../../banners/hacktricks-training.md}}
