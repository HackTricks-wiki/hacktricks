# <span class="translation-source-anchor" id="windows-credentials-protections"></span>Windows 자격 증명 보호

{{#include ../../banners/hacktricks-training.md}}

## WDigest

Windows XP와 함께 도입된 [WDigest](<https://technet.microsoft.com/pt-pt/library/cc778868(v=ws.10).aspx?f=255&MSPPError=-2147217396>) 프로토콜은 HTTP 프로토콜을 통한 인증을 위해 설계되었으며, Windows XP부터 Windows 8.0까지, 그리고 Windows Server 2003부터 Windows Server 2012까지 **기본적으로 활성화되어 있습니다**. 이 기본 설정으로 인해 LSASS(Local Security Authority Subsystem Service)에 **암호가 평문으로 저장됩니다** . 공격자는 다음 명령을 실행하여 Mimikatz로 **이러한 자격 증명을 추출**할 수 있습니다:<sup>[[8]](#references)</sup>

```bash
sekurlsa::wdigest
```

이 기능을 **켜거나 끄려면**, 다음 경로 내의 _**UseLogonCredential**_ 및 _**Negotiate**_ 레지스트리 키를 _**HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\SecurityProviders\WDigest**_ "1"로 설정해야 합니다. 이 키가 **없거나 "0"으로 설정되어 있으면**, WDigest는 **비활성화됩니다**:

```bash
reg query HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest /v UseLogonCredential
```

## <span class="translation-source-anchor" id="lsa-protection-pp--ppl-protected-processes"></span>LSA 보호(PP 및 PPL 보호 프로세스)

**보호된 프로세스(PP)** 와 **보호된 프로세스 라이트(PPL)** 는 **LSASS**와 같은 민감한 프로세스에 대한 무단 액세스를 방지하도록 설계된 **Windows 커널 수준 보호 기능**입니다. **Windows Vista**에서 도입된 **PP 모델**은 원래 **DRM** 적용을 위해 만들어졌으며, **특수 미디어 인증서**로 서명된 바이너리만 보호할 수 있었습니다. **PP**로 지정된 프로세스는 **동일하게 PP**이면서 **동일하거나 더 높은 보호 수준**을 가진 다른 프로세스만 액세스할 수 있으며, 그런 경우에도 특별히 허용되지 않는 한 **제한된 액세스 권한만** 부여됩니다.

**PPL**은 **Windows 8.1**에서 도입된, PP보다 유연한 버전입니다. **디지털 서명의 EKU(확장 키 사용)** 필드를 기반으로 **“보호 수준”** 을 도입하여 LSASS, Defender 등의 **더 폭넓은 사용 사례**를 지원합니다. 보호 수준은 `EPROCESS.Protection` 필드에 저장되며, 이 필드는 다음을 포함하는 `PS_PROTECTION` 구조체입니다:
- **유형** (`Protected` 또는 `ProtectedLight`)
- **서명자** (예: `WinTcb`, `Lsa`, `Antimalware` 등)

이 구조체는 단일 바이트에 압축되어 있으며, **누가 누구에게 액세스할 수 있는지**를 결정합니다:
- **서명자 값이 높을수록 값이 낮은 대상에 액세스할 수 있습니다**
- **PPL은 PP에 액세스할 수 없습니다**
- **보호되지 않은 프로세스는 어떤 PPL/PP에도 액세스할 수 없습니다**
  
### <span class="translation-source-anchor" id="what-you-need-to-know-from-an-offensive-perspective"></span>공격 관점에서 알아야 할 사항

- **LSASS가 PPL로 실행 중인 경우**, 일반 관리자 컨텍스트에서 `OpenProcess(PROCESS_VM_READ | QUERY_INFORMATION)`를 사용해 LSASS를 열려고 하면, `SeDebugPrivilege`가 활성화되어 있어도 **`0x5 (Access Denied)` 오류가 발생합니다**.
- Process Hacker 같은 도구를 사용하거나 `EPROCESS.Protection` 값을 프로그래밍 방식으로 읽어 **LSASS 보호 수준을 확인**할 수 있습니다.
- LSASS는 일반적으로 `PsProtectedSignerLsa-Light`(`0x41`)로 설정되며, 이는 `WinTcb`(`0x61` 또는 `0x62`)와 같이 **더 높은 수준의 서명자로 서명된 프로세스만** 접근할 수 있습니다.
- PPL은 **사용자 영역에만 적용되는 제한**이며, **커널 수준 코드는 이를 완전히 우회할 수 있습니다**.
- LSASS가 PPL로 보호되어도 **커널 셸코드를 실행할 수 있거나** **적절한 접근 권한을 가진 높은 권한의 프로세스를 활용할 수 있다면** 자격 증명 덤프를 막을 수 없습니다.
- PPL을 **설정하거나 제거하려면** 재부팅 또는 **Secure Boot/UEFI 설정**이 필요하며, 레지스트리 변경을 되돌린 후에도 PPL 설정이 유지될 수 있습니다.
  
### <span class="translation-source-anchor" id="create-a-ppl-process-at-launch-documented-api"></span>프로세스 시작 시 PPL 프로세스 만들기(문서화된 API)

Windows는 확장 시작 특성 목록을 사용해 자식 프로세스를 만들 때 해당 프로세스에 보호 프로세스 라이트 수준을 요청하는 문서화된 방법을 제공합니다. 이 방법은 서명 요구 사항을 우회하지 않습니다. 대상 이미지는 요청된 서명자 클래스에 맞게 서명되어 있어야 합니다.

C/C++에서의 최소 흐름:

```c
// Request a PPL protection level for the child process at creation time
// Requires Windows 8.1+ and a properly signed image for the selected level
#include <windows.h>

int wmain(int argc, wchar_t **argv) {
    STARTUPINFOEXW si = {0};
    PROCESS_INFORMATION pi = {0};
    si.StartupInfo.cb = sizeof(si);

    SIZE_T attrSize = 0;
    InitializeProcThreadAttributeList(NULL, 1, 0, &attrSize);
    si.lpAttributeList = (PPROC_THREAD_ATTRIBUTE_LIST)HeapAlloc(GetProcessHeap(), 0, attrSize);
    if (!si.lpAttributeList) return 1;

    if (!InitializeProcThreadAttributeList(si.lpAttributeList, 1, 0, &attrSize)) return 1;

    DWORD level = PROTECTION_LEVEL_ANTIMALWARE_LIGHT; // or WINDOWS_LIGHT/LSA_LIGHT/WINTCB_LIGHT
    if (!UpdateProcThreadAttribute(
            si.lpAttributeList, 0,
            PROC_THREAD_ATTRIBUTE_PROTECTION_LEVEL,
            &level, sizeof(level), NULL, NULL)) {
        return 1;
    }

    DWORD flags = EXTENDED_STARTUPINFO_PRESENT;
    if (!CreateProcessW(L"C\\Windows\\System32\\notepad.exe", NULL, NULL, NULL, FALSE,
                        flags, NULL, NULL, &si.StartupInfo, &pi)) {
        // If the image isn't signed appropriately for the requested level,
        // CreateProcess will fail with ERROR_INVALID_IMAGE_HASH (577).
        return 1;
    }

    // cleanup
    DeleteProcThreadAttributeList(si.lpAttributeList);
    HeapFree(GetProcessHeap(), 0, si.lpAttributeList);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return 0;
}
```

참고 사항 및 제약:
- `STARTUPINFOEX`와 `InitializeProcThreadAttributeList` 및 `UpdateProcThreadAttribute(PROC_THREAD_ATTRIBUTE_PROTECTION_LEVEL, ...)`를 사용한 다음, `CreateProcess*`에 `EXTENDED_STARTUPINFO_PRESENT`를 전달합니다.<sup>[[2]](#references)[[3]](#references)[[4]](#references)</sup>
- 보호 `DWORD`는 `PROTECTION_LEVEL_WINTCB_LIGHT`, `PROTECTION_LEVEL_WINDOWS`, `PROTECTION_LEVEL_WINDOWS_LIGHT`, `PROTECTION_LEVEL_ANTIMALWARE_LIGHT` 또는 `PROTECTION_LEVEL_LSA_LIGHT`와 같은 상수로 설정할 수 있습니다.
- 자식 프로세스는 해당 이미지가 서명자 클래스에 맞게 서명된 경우에만 PPL로 시작됩니다. 그렇지 않으면 프로세스 생성이 실패하며, 일반적으로 `ERROR_INVALID_IMAGE_HASH (577)` / `STATUS_INVALID_IMAGE_HASH (0xC0000428)` 오류가 발생합니다.
- 이는 우회 방법이 아닙니다. 적절히 서명된 이미지를 위해 마련된 지원 API입니다. 도구를 강화하거나 PPL로 보호되는 구성을 검증하는 데 유용합니다.

최소 로더를 사용한 CLI 예시:<sup>[[1]](#references)</sup>
- 맬웨어 방지 서명자: `CreateProcessAsPPL.exe 3 C:\Tools\agent.exe --svc`
- LSA-light 서명자: `CreateProcessAsPPL.exe 4 C:\Windows\System32\notepad.exe`

**PPL 보호 우회 옵션:**

PPL이 적용된 상태에서도 LSASS를 덤프하려면 다음 세 가지 주요 옵션이 있습니다.
1. **서명된 커널 드라이버(예: Mimikatz + mimidrv.sys)를 사용해** **LSASS의 보호 플래그를 제거합니다**:

![자격 증명 보호와의 상호 작용을 보여 주는 Mimikatz mimidrv 드라이버 출력](../../images/mimidrv.png)

2. **취약한 드라이버 가져오기(BYOVD)** 를 통해 사용자 지정 커널 코드를 실행하고 보호를 비활성화합니다. **PPLKiller**, **gdrv-loader**, **kdmapper** 같은 도구를 사용하면 이를 쉽게 수행할 수 있습니다.
3. 열려 있는 LSASS 핸들이 있는 다른 프로세스(예: 백신 프로세스)에서 **기존 LSASS 핸들을 탈취한 다음** , 이를 자신의 프로세스에 **복제합니다** . 이것이 `pypykatz live lsa --method handledup` 기법의 기반입니다.
4. 주소 공간이나 다른 권한 있는 프로세스 내부에 임의의 코드를 로드하도록 허용하는 **권한 있는 프로세스를 악용하면** PPL 제한을 사실상 우회할 수 있습니다. [bypassing-lsa-protection-in-userland](https://blog.scrt.ch/2021/04/22/bypassing-lsa-protection-in-userland/) 또는 [https://github.com/itm4n/PPLdump](https://github.com/itm4n/PPLdump)에서 이에 대한 예시를 확인할 수 있습니다.

**LSASS의 LSA 보호(PPL/PP) 현재 상태 확인**:

```bash
reg query HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\LSA /v RunAsPPL
```

**`mimikatz privilege::debug sekurlsa::logonpasswords`** 를 실행하면 이 보호 기능 때문에 오류 코드 `0x00000005`와 함께 실패할 가능성이 높습니다.

- 이 검사에 대한 자세한 내용은 [https://itm4n.github.io/lsass-runasppl/](https://itm4n.github.io/lsass-runasppl/)<sup>[[5]](#references)</sup>


## <span class="translation-source-anchor" id="credential-guard"></span>자격 증명 보호

**자격 증명 보호**는 **Windows 10(Enterprise 및 Education 에디션)** 에만 제공되는 기능으로, **VSM(가상 보안 모드)** 과 **VBS(가상화 기반 보안)** 을 사용해 컴퓨터 자격 증명의 보안을 강화합니다. 이 기능은 CPU 가상화 확장 기능을 활용해 주요 프로세스를 보호된 메모리 공간에 격리하여 기본 운영 체제가 접근하지 못하도록 합니다. 이러한 격리 덕분에 커널조차 VSM의 메모리에 접근할 수 없으므로, 자격 증명을 **패스 더 해시**와 같은 공격으로부터 효과적으로 보호합니다. **LSA(로컬 보안 기관)** 는 이 보안 환경에서 트러스트렛으로 실행되며, 기본 OS의 **LSASS** 프로세스는 VSM의 LSA와 통신하는 역할만 합니다.

기본적으로 **자격 증명 보호**는 활성화되어 있지 않으며 조직에서 수동으로 활성화해야 합니다. 자격 증명을 추출하기 어려워지는 **Mimikatz**와 같은 도구에 대한 보안을 강화하는 데 매우 중요합니다. 하지만 로그인 시도 중 자격 증명을 평문으로 캡처하도록 사용자 지정 **SSP(보안 지원 공급자)** 를 추가하는 방식으로 취약점을 악용할 수 있습니다.

**자격 증명 보호**의 활성화 상태를 확인하려면, 다음 경로에 있는 레지스트리 키 _**LsaCfgFlags**_ 를 살펴보면 됩니다. _**HKLM\System\CurrentControlSet\Control\LSA**_ 값이 "**1**"이면 **UEFI 잠금**을 사용해 활성화된 것이고, "**2**"이면 잠금 없이 활성화된 것이며, "**0**"이면 활성화되지 않은 것입니다. 이 레지스트리 확인은 강력한 지표이지만, 자격 증명 보호를 활성화하기 위한 유일한 절차는 아닙니다. 이 기능을 활성화하는 자세한 안내와 PowerShell 스크립트는 온라인에서 확인할 수 있습니다.

```bash
reg query HKLM\System\CurrentControlSet\Control\LSA /v LsaCfgFlags
```

Windows 10에서 **자격 증명 보호**를 활성화하는 방법과 **Windows 11 Enterprise 및 Education(버전 22H2)** 의 호환 시스템에서 자동으로 활성화하는 방법에 대한 자세한 설명과 지침은 [Microsoft 설명서](https://docs.microsoft.com/en-us/windows/security/identity-protection/credential-guard/credential-guard-manage)를 참조하세요.<sup>[[9]](#references)</sup>

자격 증명 캡처를 위해 사용자 지정 SSP를 구현하는 방법에 관한 자세한 내용은 [이 가이드](../active-directory-methodology/custom-ssp.md)에서 확인할 수 있습니다.

## <span class="translation-source-anchor" id="rdp-restrictedadmin-mode"></span>RDP 제한된 관리자 모드

**Windows 8.1 및 Windows Server 2012 R2**에는 _**RDP 제한된 관리자 모드**_ 를 비롯한 여러 가지 새로운 보안 기능이 도입되었습니다. 이 모드는 [**패스 더 해시**](https://blog.ahasayen.com/pass-the-hash/) 공격과 관련된 위험을 줄여 보안을 강화하도록 설계되었습니다.

기존에는 RDP를 통해 원격 컴퓨터에 연결할 때 대상 컴퓨터에 자격 증명이 저장되었습니다. 이는 특히 높은 권한의 계정을 사용할 때 심각한 보안 위험을 초래합니다. 하지만 _**제한된 관리자 모드**_ 가 도입되면서 이러한 위험이 크게 줄었습니다.

**mstsc.exe /RestrictedAdmin** 명령을 사용해 RDP 연결을 시작하면 자격 증명을 원격 컴퓨터에 저장하지 않고 인증이 수행됩니다. 이 접근 방식은 맬웨어 감염이 발생하거나 악의적인 사용자가 원격 서버에 액세스하더라도 자격 증명이 서버에 저장되지 않으므로 유출되지 않도록 합니다.

**제한된 관리자 모드**에서는 RDP 세션에서 네트워크 리소스에 액세스하려고 해도 개인 자격 증명이 사용되지 않고 **컴퓨터의 ID**가 사용된다는 점에 유의해야 합니다.

이 기능은 원격 데스크톱 연결의 보안을 강화하고 보안 침해 시 민감한 정보가 노출되지 않도록 보호하는 데 중요한 진전을 이룹니다.

![자격 증명 추출 관련 Windows RAM 메모리 다이어그램](../../images/RAM.png)

자세한 내용은 [이 자료](https://blog.ahasayen.com/restricted-admin-mode-for-rdp/)를 참조하세요.<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="cached-credentials"></span>캐시된 자격 증명

Windows는 **로컬 보안 기관(LSA)** 을 통해 **도메인 자격 증명**을 보호하고, **Kerberos** 및 **NTLM**과 같은 보안 프로토콜을 사용하여 로그온 프로세스를 지원합니다. Windows의 주요 기능 중 하나는 **최근 도메인 로그온 10개**를 캐시하여 **도메인 컨트롤러가 오프라인 상태**인 경우에도 사용자가 컴퓨터에 액세스할 수 있도록 하는 것입니다. 회사 네트워크를 자주 벗어나 있는 노트북 사용자에게 특히 유용합니다.

캐시할 로그온 횟수는 특정 **레지스트리 키 또는 그룹 정책**을 통해 조정할 수 있습니다. 이 설정을 확인하거나 변경할 때는 다음 명령을 사용합니다.

```bash
reg query "HKEY_LOCAL_MACHINE\SOFTWARE\MICROSOFT\WINDOWS NT\CURRENTVERSION\WINLOGON" /v CACHEDLOGONSCOUNT
```

이러한 캐시된 자격 증명에 대한 액세스는 엄격히 제어되며, 이를 확인하는 데 필요한 권한은 **SYSTEM** 계정에만 있습니다. 이 정보에 액세스해야 하는 관리자는 SYSTEM 사용자 권한으로 작업해야 합니다. 자격 증명은 다음 위치에 저장됩니다. `HKEY_LOCAL_MACHINE\SECURITY\Cache`

**Mimikatz**를 사용하면 `lsadump::cache` 명령으로 이러한 캐시된 자격 증명을 추출할 수 있습니다.

자세한 내용은 원본 [자료](http://juggernaut.wikidot.com/cached-credentials)에서 확인할 수 있습니다.<sup>[[7]](#references)</sup>

## <span class="translation-source-anchor" id="protected-users"></span>보호된 사용자

**보호된 사용자 그룹**에 가입하면 사용자에게 여러 보안 기능이 추가되어 자격 증명 도난 및 오용으로부터 더 높은 수준의 보호를 제공합니다.

- **자격 증명 위임(CredSSP)**: **기본 자격 증명 위임 허용** 그룹 정책 설정이 활성화되어 있더라도 보호된 사용자의 일반 텍스트 자격 증명은 캐시되지 않습니다.
- **Windows Digest**: **Windows 8.1 및 Windows Server 2012 R2**부터 Windows Digest 상태와 관계없이 보호된 사용자의 일반 텍스트 자격 증명을 시스템에서 캐시하지 않습니다.
- **NTLM**: 시스템은 보호된 사용자의 일반 텍스트 자격 증명이나 NT 단방향 함수(NTOWF)를 캐시하지 않습니다.
- **Kerberos**: 보호된 사용자에 대해 Kerberos 인증은 **DES** 또는 **RC4 키**를 생성하지 않으며, 초기 티켓 부여 티켓(TGT)을 획득한 이후에는 일반 텍스트 자격 증명이나 장기 키를 캐시하지 않습니다.
- **오프라인 로그인**: 보호된 사용자는 로그인하거나 잠금을 해제할 때 캐시된 검증자가 생성되지 않으므로 해당 계정은 오프라인 로그인을 지원하지 않습니다.

이러한 보호 기능은 **보호된 사용자 그룹**의 구성원이 장치에 로그인하는 즉시 활성화됩니다. 따라서 자격 증명이 여러 방식으로 유출되지 않도록 핵심 보안 조치가 적용됩니다.

자세한 내용은 공식 [문서](https://docs.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/protected-users-security-group)를 참조하세요.<sup>[[10]](#references)</sup>

**표 출처:** [**문서**](https://docs.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/appendix-c--protected-accounts-and-groups-in-active-directory).<sup>[[11]](#references)</sup>

| Windows Server 2003 제조용 출시(RTM) | Windows Server 2003 SP1 이상 | `Windows Server 2012`<br>`Windows Server 2008 R2`<br>`Windows Server 2008` | Windows Server 2016          |
| ----------------------- | ------------------------ | ----------------------------------------------------------------------------- | ---------------------------- |
| 계정 운영자       | 계정 운영자        | 계정 운영자                                                             | 계정 운영자            |
| 관리자           | 관리자            | 관리자                                                                 | 관리자                |
| 관리자          | 관리자           | 관리자                                                                | 관리자               |
| 백업 운영자        | 백업 운영자         | 백업 운영자                                                              | 백업 운영자             |
| 인증서 게시자         |                          |                                                                               |                              |
| 도메인 관리자           | 도메인 관리자            | 도메인 관리자                                                                 | 도메인 관리자                |
| 도메인 컨트롤러      | 도메인 컨트롤러       | 도메인 컨트롤러                                                            | 도메인 컨트롤러           |
| 엔터프라이즈 관리자       | 엔터프라이즈 관리자        | 엔터프라이즈 관리자                                                             | 엔터프라이즈 관리자            |
|                         |                          |                                                                               | 엔터프라이즈 키 관리자        |
|                         |                          |                                                                               | 키 관리자                   |
| Krbtgt                  | Krbtgt                   | Krbtgt                                                                        | Krbtgt                       |
| 인쇄 운영자         | 인쇄 운영자          | 인쇄 운영자                                                               | 인쇄 운영자              |
|                         |                          | 읽기 전용 도메인 컨트롤러                                                  | 읽기 전용 도메인 컨트롤러 |
| 복제자              | 복제자               | 복제자                                                                    | 복제자                   |
| 스키마 관리자           | 스키마 관리자            | 스키마 관리자                                                                 | 스키마 관리자                |
| 서버 운영자        | 서버 운영자         | 서버 운영자                                                              | 서버 운영자             |

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [CreateProcessAsPPL – 최소 PPL 프로세스 실행기](https://github.com/2x7EQ13/CreateProcessAsPPL)
- [2] [STARTUPINFOEX 구조체(Win32 API)](https://learn.microsoft.com/en-us/windows/win32/api/winbase/ns-winbase-startupinfoexw)
- [3] [InitializeProcThreadAttributeList(Win32 API)](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-initializeprocthreadattributelist)
- [4] [UpdateProcThreadAttribute(Win32 API)](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-updateprocthreadattribute)
- [5] [LSASS RunAsPPL – 배경 및 내부 구조](https://itm4n.github.io/lsass-runasppl/)
- [6] [RDP용 제한된 관리자 모드](https://blog.ahasayen.com/restricted-admin-mode-for-rdp/)
- [7] [캐시된 자격 증명 - Juggernaut AppSec Wiki](http://juggernaut.wikidot.com/cached-credentials)
- [8] [WDigest 인증(Microsoft TechNet)](<https://technet.microsoft.com/pt-pt/library/cc778868(v=ws.10).aspx?f=255&MSPPError=-2147217396>)
- [9] [Windows Defender Credential Guard 관리(Microsoft Learn)](https://docs.microsoft.com/en-us/windows/security/identity-protection/credential-guard/credential-guard-manage)
- [10] [보호된 사용자 보안 그룹(Microsoft Learn)](https://docs.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/protected-users-security-group)
- [11] [부록 C: Active Directory의 보호된 계정 및 그룹(Microsoft Learn)](https://docs.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/appendix-c--protected-accounts-and-groups-in-active-directory)

{{#include ../../banners/hacktricks-training.md}}
