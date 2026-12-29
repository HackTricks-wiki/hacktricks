# <span class="translation-source-anchor" id="secure-desktop-accessibility-registry-propagation-lpe-regpwn"></span>보안 데스크톱 접근성 레지스트리 전파 LPE(RegPwn)

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>개요

이 페이지는 **수정 전 동작**을 설명합니다. MDSec은 RegPwn이 **2026년 3월 패치 화요일 업데이트**에서 수정되었다고 보고했습니다.<sup>[[1]](#references)</sup>

Windows 접근성 기능은 사용자 구성을 HKCU에 저장하고 세션별 HKLM 위치로 전파합니다. **보안 데스크톱**으로 전환할 때(잠금 화면 또는 UAC 프롬프트), **SYSTEM** 구성 요소가 이 값을 다시 복사합니다. **세션별 HKLM 키를 사용자가 쓸 수 있으면**, 해당 키는 **레지스트리 심볼릭 링크**를 사용해 리디렉션할 수 있는 권한 상승 쓰기 지점이 되어 **임의의 SYSTEM 레지스트리 쓰기**가 가능합니다.<sup>[[1]](#references)</sup>

RegPwn 기법은 `osk.exe`에서 사용하는 파일에 **기회적 잠금(oplock)** 을 설정해 짧은 경쟁 조건 구간을 안정화함으로써 이 전파 체인을 악용합니다.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="registry-propagation-chain-accessibility---secure-desktop"></span>레지스트리 전파 체인(접근성 -> 보안 데스크톱)

예시 기능: **화상 키보드** (`osk`). 관련 위치는 다음과 같습니다:

- **시스템 전체 기능 목록**:
  - `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATs`
- **사용자별 구성(사용자 쓰기 가능)**:
  - `HKCU\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATConfig\osk`
- **세션별 HKLM 구성(`winlogon.exe`에서 생성, 사용자 쓰기 가능)**:
  - `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\Session<session id>\ATConfig\osk`
- **LocalSystem 프로필 하이브(SYSTEM 컨텍스트)**:
  - `HKU\.DEFAULT\Software\Microsoft\Windows NT\CurrentVersion\Accessibility\ATConfig\osk`

`HKU\.DEFAULT`는 **LocalSystem 프로필 하이브**이며, 새 사용자 프로필을 만드는 데 사용되는 기본 프로필 템플릿(`C:\Users\Default\NTUSER.DAT`)이 아닙니다.<sup>[[3]](#references)[[4]](#references)</sup>

보안 데스크톱 전환 중 전파(간략화):

1. **사용자의 `atbroker.exe`** 가 `HKCU\...\ATConfig\osk`를 `HKLM\...\Session<session id>\ATConfig\osk`로 복사합니다.
2. **SYSTEM의 `atbroker.exe`** 가 `HKLM\...\Session<session id>\ATConfig\osk`를 `HKU\.DEFAULT\...\ATConfig\osk`로 복사합니다.
3. **SYSTEM의 `osk.exe`** 가 `HKU\.DEFAULT\...\ATConfig\osk`를 다시 `HKLM\...\Session<session id>\ATConfig\osk`로 복사합니다.

세션 HKLM 하위 트리를 사용자가 쓸 수 있으면, 2/3단계에서 사용자가 바꿀 수 있는 위치를 통해 SYSTEM 권한으로 쓰기가 이루어집니다.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="primitive-arbitrary-system-registry-write-via-registry-links"></span>기본 기법: 레지스트리 링크를 통한 임의의 SYSTEM 레지스트리 쓰기

사용자 쓰기 가능한 세션별 키를 공격자가 선택한 대상을 가리키는 **레지스트리 심볼릭 링크**로 바꿉니다. SYSTEM이 복사할 때 이 링크를 따라 공격자가 제어하는 값을 임의의 대상 키에 씁니다.

핵심 아이디어:

- 피해자 쓰기 대상(사용자 쓰기 가능):
  - `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\Session<session id>\ATConfig\osk`
- 공격자는 해당 키를 다른 임의의 키를 가리키는 **레지스트리 링크**로 바꿉니다.
- SYSTEM이 복사를 수행하고 SYSTEM 권한으로 공격자가 선택한 키에 씁니다.

이를 통해 **임의의 SYSTEM 레지스트리 쓰기** 기본 기법이 가능합니다.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="winning-the-race-window-with-oplocks"></span>Oplock으로 경쟁 조건 시간 창 확보

**SYSTEM `osk.exe`** 가 시작된 후 세션별 키를 기록하기까지는 짧은 타이밍 창이 있습니다. 이를 안정적으로 이용하기 위해 익스플로잇은 다음에 **oplock**을 설정합니다:

```
C:\Program Files\Common Files\microsoft shared\ink\fsdefinitions\oskmenu.xml
```

oplock이 트리거되면 공격자는 세션별 HKLM 키를 레지스트리 링크로 바꾸고, SYSTEM의 쓰기가 완료되도록 한 다음 링크를 제거합니다.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="example-exploitation-flow-high-level"></span>익스플로잇 흐름 예시(개요)

1. 액세스 토큰에서 현재 **세션 ID**를 가져옵니다.
2. 숨겨진 `osk.exe` 인스턴스를 시작하고 잠시 대기합니다(oplock이 트리거될 수 있도록 합니다).
3. 공격자가 제어하는 값을 다음 위치에 기록합니다:
   - `HKCU\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATConfig\osk`
4. `C:\Program Files\Common Files\microsoft shared\ink\fsdefinitions\oskmenu.xml`에 **oplock**을 설정합니다.
5. **보안 데스크톱** (`LockWorkstation()`)을 트리거하여 SYSTEM의 `atbroker.exe` / `osk.exe`가 시작되게 합니다.
6. oplock이 트리거되면 `HKLM\...\Session<session id>\ATConfig\osk`을(를) 임의의 대상으로 연결되는 **레지스트리 링크**로 바꿉니다.
7. SYSTEM의 복사가 완료될 때까지 잠시 기다린 다음 링크를 제거합니다.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="converting-the-primitive-to-system-execution"></span>기본 프리미티브를 SYSTEM 권한 실행으로 전환하기

간단한 체인 방식 중 하나는 **서비스 구성** 값(예: `ImagePath`)을 덮어쓴 다음 서비스를 시작하는 것입니다. RegPwn PoC는 **`msiserver`** 의 `ImagePath`를 덮어쓰고 **MSI COM 개체**를 인스턴스화하여 이를 트리거합니다. 그 결과 **SYSTEM** 권한으로 코드가 실행됩니다.<sup>[[1]](#references)</sup><sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="related"></span>관련 항목

UAC 권한 상승 프롬프트를 제어하는 정책은 [UAC - 사용자 계정 컨트롤](../authentication-credentials-uac-and-efs/uac-user-account-control.md#uac)을 참조하세요.

그 밖의 보안 데스크톱 / UIAccess 동작에 대해서는 다음을 참조하세요:

{{#ref}}
uiaccess-admin-protection-bypass.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [RIP RegPwn](https://www.mdsec.co.uk/2026/03/rip-regpwn/)
- [2] [RegPwn PoC](https://github.com/mdsecactivebreach/RegPwn)
- [3] [.Default 사용자는 기본 사용자가 아닙니다 - The Old New Thing](https://devblogs.microsoft.com/oldnewthing/20070302-00/?p=27783)
- [4] [CopyProfile을 사용하여 기본 사용자 프로필 사용자 지정 - Microsoft Learn](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/customize-the-default-user-profile-by-using-copyprofile?view=windows-11)

{{#include ../../banners/hacktricks-training.md}}
