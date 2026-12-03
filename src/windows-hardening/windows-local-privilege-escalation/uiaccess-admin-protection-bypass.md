# <span class="translation-source-anchor" id="admin-protection-bypasses-via-uiaccess"></span>UIAccess를 통한 관리자 보호 우회

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>개요
- Windows AppInfo는 접근성 기능을 위해 UIAccess 애플리케이션을 시작할 때 사용하는 내부 `RAiLaunchAdminProcess` 경로를 제공합니다. UIAccess는 사용자 인터페이스 권한 격리(UIPI) 경계를 넘어 선택된 상호작용을 허용하지만, 모든 프로세스 보안 경계를 일반적으로 우회하는 기능은 아닙니다.<sup>[[1]](#references)[[3]](#references)</sup>
- UIAccess를 직접 활성화하려면 `NtSetInformationToken(TokenUIAccess)`과 **SeTcbPrivilege**가 필요하므로, 권한이 낮은 호출자는 서비스를 이용합니다. 서비스는 UIAccess를 설정하기 전에 대상 바이너리에 대해 다음 세 가지 검사를 수행합니다:
  - 포함된 매니페스트에 `uiAccess="true"`가 있습니다.
  - 로컬 컴퓨터 루트 저장소에서 신뢰하는 인증서로 서명되어 있어야 합니다(EKU/Microsoft 요건 없음).
  - 시스템 드라이브의 관리자 전용 경로에 있어야 합니다(예: `C:\Windows`, `C:\Windows\System32`, `C:\Program Files`. 쓰기 가능한 특정 하위 경로는 제외).
- `RAiLaunchAdminProcess`는 UIAccess로 실행할 때 동의 확인 창을 표시하지 않습니다(그렇지 않으면 접근성 도구가 해당 창을 조작할 수 없게 됩니다).<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="token-shaping-and-integrity-levels"></span>토큰 조정 및 무결성 수준
- 검사를 통과하면 AppInfo는 **호출자 토큰을 복사**하고 UIAccess를 활성화한 다음 무결성 수준(IL)을 높입니다:
  - 제한된 관리자 사용자(Administrators 그룹에 속하지만 필터링된 상태로 실행 중) ➜ **높음 IL**.
  - 비관리자 사용자 ➜ IL을 최대 **높음**까지 **16단계** 높입니다(시스템 IL은 할당되지 않음).
  - 호출자 토큰에 이미 UIAccess가 있으면 IL은 변경되지 않습니다.
- “래칫” 기법: UIAccess 프로세스는 자체 UIAccess를 비활성화하고 `RAiLaunchAdminProcess`를 통해 다시 실행해 IL을 16단계 더 높일 수 있습니다. 중간➜높음은 255회 다시 실행해야 합니다(눈에 띄지만 작동함).<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="why-uiaccess-enables-an-admin-protection-escape"></span>UIAccess가 관리자 보호 우회를 가능하게 하는 이유
- UIAccess를 사용하면 IL이 낮은 프로세스가 IL이 높은 창에 창 메시지를 보낼 수 있습니다(UIPI 필터 우회). **동일한 IL**에서는 `SetWindowsHookEx` 같은 기존 UI 프리미티브를 통해 창을 소유한 모든 프로세스(COM에서 사용하는 **메시지 전용 창** 포함)에 **코드를 삽입하거나 DLL을 로드할 수 있습니다** . 
- 관리자 보호는 UIAccess 프로세스를 **제한된 사용자의 ID**로, 하지만 **높음 IL**에서 조용히 실행합니다. 해당 높음 IL UIAccess 프로세스 안에서 임의 코드가 실행되면 공격자는 데스크톱의 다른 높음 IL 프로세스(서로 다른 사용자 소유 프로세스 포함)에 코드를 삽입해 의도된 분리를 무너뜨릴 수 있습니다.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="hwnd-to-process-handle-primitive-getprocesshandlefromhwnd--ntusergetwindowprocesshandle"></span>HWND에서 프로세스 핸들을 가져오는 프리미티브(`GetProcessHandleFromHwnd` / `NtUserGetWindowProcessHandle`)
- Windows 10 1803 이상에서는 API가 Win32k(`NtUserGetWindowProcessHandle`)로 이동했으며, 호출자가 지정한 `DesiredAccess`를 사용해 프로세스 핸들을 열 수 있습니다. 커널 경로는 `ObOpenObjectByPointer(..., KernelMode, ...)`를 사용하여 일반적인 사용자 모드 액세스 검사를 우회합니다.<sup>[[2]](#references)</sup>
- 실제 사전 조건: 대상 창이 같은 데스크톱에 있어야 하며 UIPI 검사를 통과해야 합니다. 과거에는 UIAccess가 있는 호출자가 UIPI 검사 실패를 우회해도 커널 모드 핸들을 얻을 수 있었습니다(CVE-2023-41772로 수정됨).
- 과거의 영향: 창 핸들이 호출자가 일반적으로 얻을 수 없는 `PROCESS_DUP_HANDLE`, `PROCESS_VM_READ`, `PROCESS_VM_WRITE` 또는 `PROCESS_VM_OPERATION` 같은 프로세스 액세스 권한을 부여하는 **능력(capability)** 이 되었습니다. 문서화된 수정 사항이 나오기 전에는 대상이 메시지 전용 창을 포함해 창을 노출한 경우 샌드박스 및 보호된 프로세스 경계를 넘을 수 있었습니다.<sup>[[2]](#references)</sup>
- 실용적인 악용 흐름: HWND를 열거하거나 찾고(예: `EnumWindows`/`FindWindowEx`), 소유 PID를 확인한 다음(`GetWindowThreadProcessId`), `GetProcessHandleFromHwnd`를 호출하고, 반환된 핸들을 메모리 읽기/쓰기 또는 코드 하이재킹 기법에 사용합니다.
- 수정 후 동작: UIAccess는 UIPI 실패 시 더 이상 커널 모드 열기를 허용하지 않으며, 허용되는 액세스 권한은 기존 후크 집합으로 제한됩니다. Windows 11 24H2에는 프로세스 보호 검사와 기능 플래그로 제어되는 더 안전한 경로가 추가되었습니다. 시스템 전체에서 UIPI를 비활성화하면(`EnforceUIPI=0`) 이러한 보호 기능이 약화됩니다.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="secure-directory-validation-weaknesses-appinfo-aichecksecureapplicationdirectory"></span>보안 디렉터리 검증의 취약점(AppInfo `AiCheckSecureApplicationDirectory`)
AppInfo는 `GetFinalPathNameByHandle`을 통해 지정된 경로를 확인한 다음, 하드코딩된 루트/제외 경로를 대상으로 **문자열 허용/거부 검사**를 적용합니다. 이러한 단순한 검증 방식에서 여러 우회 유형이 발생합니다:
- **디렉터리의 명명된 스트림**: 제외 대상인 쓰기 가능한 디렉터리(예: `C:\Windows\tracing`) 자체에 명명된 스트림을 지정하면 우회할 수 있습니다. 예: `C:\Windows\tracing:file.exe`. 문자열 검사는 `C:\Windows\`를 확인하고 제외된 하위 경로는 놓칩니다.
- **허용된 루트 내의 쓰기 가능한 파일/디렉터리**: `CreateProcessAsUser`는 **`.exe` 확장자를 요구하지 않습니다**. 허용된 루트 아래의 쓰기 가능한 파일을 실행 페이로드로 덮어쓰거나, 서명된 `uiAccess="true"` EXE를 쓰기 가능한 하위 디렉터리(예: 있는 경우 `Tasks_Migrated`와 같은 업데이트 잔여 디렉터리)에 복사하면 보안 경로 검사를 통과합니다.
- **MSIX를 `C:\Program Files\WindowsApps`에 설치하는 방식(수정됨)**: 관리자가 아닌 사용자도 서명된 MSIX 패키지를 설치해 `WindowsApps`에 배치할 수 있었으며, 이 경로는 제외 대상이 아니었습니다. MSIX 안에 UIAccess 바이너리를 패키징한 다음 `RAiLaunchAdminProcess`를 통해 실행하면 **프롬프트 없이 높은 IL의 UIAccess 프로세스**가 생성되었습니다. Microsoft는 이 경로를 제외해 완화했습니다. `uiAccess` 제한 MSIX 기능 자체도 이미 관리자 설치가 필요합니다.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="attack-workflow-high-il-without-a-prompt"></span>공격 워크플로(프롬프트 없이 높은 IL 획득)
1. **서명된 UIAccess 바이너리** (매니페스트 `uiAccess="true"`)를 확보하거나 빌드합니다. 현실적인 평가를 위해 실습 환경에서 명시적으로 승인된 신뢰 자료와 경로를 사용해 테스트하세요. 공격자 인증서를 프로덕션 머신의 로컬 컴퓨터 루트 저장소에 추가하지 마세요.
2. AppInfo의 허용 목록이 승인하는 위치에 바이너리를 배치하거나, 위에서 설명한 경로 검증의 허점/쓰기 가능한 아티팩트를 악용합니다.
3. `RAiLaunchAdminProcess`를 호출해 UIAccess와 상승된 IL을 적용하여 **조용히** 실행합니다.
4. 이 높은 IL의 발판에서 **창 후크/DLL 삽입** 또는 다른 동일 IL 기법을 사용해 데스크톱의 다른 높은 IL 프로세스를 표적으로 삼아 관리자 컨텍스트를 완전히 장악합니다.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="enumerating-candidate-writable-paths"></span>쓰기 가능한 후보 경로 열거
PowerShell 도우미를 실행하여 선택한 토큰의 관점에서 명목상 보안 루트 내에 쓰기/덮어쓰기가 가능한 개체를 찾습니다:<sup>[[1]](#references)</sup>

```powershell
$paths = "C:\\Windows","C:\\Program Files","C:\\Program Files (x86)"
Get-AccessibleFile -Win32Path $paths -Access Execute,WriteData `
  -DirectoryAccess AddFile -Recurse -ProcessId <PID>
```

- 더 넓은 범위를 확인하려면 관리자로 실행하고, 해당 토큰의 액세스를 재현하려면 `-ProcessId`를 권한이 낮은 프로세스로 설정합니다.
- 후보 경로를 `RAiLaunchAdminProcess`와 함께 사용하기 전에 알려진 비허용 하위 디렉터리를 수동으로 제외하세요.

## <span class="translation-source-anchor" id="related"></span>관련 항목

보안 데스크톱 접근성 레지스트리 전파 LPE(RegPwn):

{{#ref}}
secure-desktop-accessibility-registry-propagation-regpwn.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [UI Access 악용으로 관리자 보호 우회](https://projectzero.google/2026/02/windows-administrator-protection.html)
- [2] [GetProcessHandleFromHwnd(GPHFH) 심층 분석](https://projectzero.google/2026/02/gphfh-deep-dive.html)
- [3] [Microsoft Learn — UIAccess 애플리케이션](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/how-it-works#uiaccess-applications)

{{#include ../../banners/hacktricks-training.md}}
