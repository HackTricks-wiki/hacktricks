# <span class="translation-source-anchor" id="privilege-escalation-with-autoruns"></span>Autoruns를 이용한 권한 상승

{{#include ../../banners/hacktricks-training.md}}



## WMIC

**Wmic**을 사용하면 **시작 시** 프로그램을 실행할 수 있습니다. 시작 시 실행되도록 설정된 바이너리를 확인하려면 다음을 사용하세요:

```bash
wmic startup get caption,command 2>nul & ^
Get-CimInstance Win32_StartupCommand | select Name, command, Location, User | fl
```

## <span class="translation-source-anchor" id="scheduled-tasks"></span>예약 작업

**작업**은 **특정 주기**로 실행되도록 예약할 수 있습니다. 실행 예약된 바이너리를 확인하려면 다음 명령을 사용하세요:

```bash
schtasks /query /fo TABLE /nh | findstr /v /i "disable deshab"
schtasks /query /fo LIST 2>nul | findstr TaskName
schtasks /query /fo LIST /v > schtasks.txt; cat schtasks.txt | grep "SYSTEM\|Task To Run" | grep -B 1 SYSTEM
Get-ScheduledTask | where {$_.TaskPath -notlike "\Microsoft*"} | ft TaskName,TaskPath,State

#Requires an elevated caller to register a task as SYSTEM
#You can also write that content on a bat file that is being executed by a scheduled task
schtasks /Create /RU "SYSTEM" /SC ONLOGON /TN "SchedPE" /TR "cmd /c net localgroup administrators user /add"
```

`/sc ONLOGON /rl HIGHEST`로 만든 작업은 등록된 주체에 **허용된** 최고 실행 수준을 요청합니다. 이 스위치만으로 해당 주체가 바뀌거나 UAC를 우회할 수는 없습니다. 낮은 권한의 프로세스는 최고 실행 수준 작업을 등록하거나 SYSTEM을 작업 ID로 선택할 수 없습니다. 위 예시는 이미 권한이 상승된 호출자가 수행하는 작업으로 간주해야 하며, 일반 사용자가 SYSTEM 권한을 얻는 경로가 아닙니다.<sup>[[8]](#references)</sup>

SYSTEM으로 실행되는 활성화된 작업은 작업 정의와 작업 파일이 보호되어 있더라도 검토할 필요가 있습니다. [작업을 요청 시 실행하려면 작업에 대한 실행 권한이 필요합니다](https://learn.microsoft.com/en-us/windows/win32/taskschd/security-contexts-for-running-tasks). 낮은 권한의 사용자에게 해당 권한이 있다면 정확한 작업을 확인하세요. 특히 Active Directory ACL을 수정하거나 계정 보호 설정을 재설정하는 PowerShell 스크립트에 주의해야 합니다. 작업의 `AllowDemandStart` 설정을 확인하고 스크립트의 입력과 영향을 검증하세요. 고정된 작업을 시작할 권한만으로 임의 코드 실행이 가능해지는 것은 아닙니다.

## <span class="translation-source-anchor" id="folders"></span>폴더

**시작 폴더에 있는 모든 바이너리는 시작 시 실행됩니다**. 일반적인 시작 폴더는 다음에 나열되어 있지만, 시작 폴더는 레지스트리에 표시됩니다. [위치를 알아보려면 여기를 읽어 보세요.](privilege-escalation-with-autorun-binaries.md#startup-path)

```bash
dir /b "C:\Documents and Settings\All Users\Start Menu\Programs\Startup" 2>nul
dir /b "C:\Documents and Settings\%username%\Start Menu\Programs\Startup" 2>nul
dir /b "%programdata%\Microsoft\Windows\Start Menu\Programs\Startup" 2>nul
dir /b "%appdata%\Microsoft\Windows\Start Menu\Programs\Startup" 2>nul
Get-ChildItem "C:\Users\All Users\Start Menu\Programs\Startup"
Get-ChildItem "C:\Users\$env:USERNAME\Start Menu\Programs\Startup"
```

더 높은 권한의 사용자를 위한 시작 항목이 다른 사용자가 쓸 수 있는 디렉터리에서 파일을 반복적으로 여는 보호된 스크립트를 실행할 수 있습니다. 해당 디렉터리를 권한 상승 경로로 간주하기 전에 항목의 **실제 로그온 ID**, 스크립트의 입력 디렉터리와 ACL, 정확한 작업을 검토하세요. 특히 [`hh.exe`는 컴파일된 HTML 도움말(`.chm`) 파일을 엽니다](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/htmlhelp/about-the-html-help-executable-program). 호출자가 제공한 파일을 전달하는 스크립트는 파일 이름이나 첫 바이트를 검사하더라도 콘텐츠 신뢰 경계를 넘게 됩니다. [HTML Help 정책은 실행 가능한 바로 가기를 제한할 수 있으므로](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/htmlhelp/system-policies-for-shortcut-and-winhelp-commands), 설치된 정책과 접근 가능한 콘텐츠의 동작을 확인하세요. `.chm` 확장자나 매직 바이트만으로 더 높은 권한의 코드 실행이 입증되는 것은 아닙니다. 열거하는 동안 신뢰할 수 없는 파일을 열지 말고 자동 실행 항목, 프로세스 명령줄, 경로 권한을 확인하세요.

다른 사용자가 바꿀 수 있는 문서 폴더의 `.chm` 파일을 더 높은 권한의 사용자가 **수동으로 여는** 경우에도 동일한 콘텐츠 경계 문제가 발생합니다. 정확한 파일과 상위 디렉터리의 쓰기 권한, 실제 뷰어의 ID와 파일을 연 이벤트, 적용 중인 HTML Help 정책을 확인하세요. 폴더에 쓰기 권한이 있거나 문서를 검토해 달라는 요청이 있다는 사실만으로 더 높은 권한의 ID가 공격자가 제어하는 콘텐츠를 열었다고 단정할 수는 없습니다.

> **참고**: 아카이브 압축 해제 *경로 탐색* 취약점(예: WinRAR 7.13 이전 버전에서 악용된 CVE-2025-8088)을 이용하면 압축 해제 중에 페이로드를 **이러한 시작 폴더 안에 직접 넣을 수 있으며**, 다음 사용자가 로그인할 때 코드가 실행됩니다. 이 기법에 대한 자세한 내용은 다음을 참조하세요:


{{#ref}}
../../generic-hacking/archive-extraction-path-traversal.md
{{#endref}}



## <span class="translation-source-anchor" id="registry"></span>레지스트리

> [!TIP]
> [여기에서 참고](https://answers.microsoft.com/en-us/windows/forum/all/delete-registry-key/d425ae37-9dcc-4867-b49c-723dcd15147f): **Wow6432Node** 레지스트리 항목은 64비트 Windows 버전을 실행 중임을 나타냅니다. 운영 체제는 이 키를 사용해 64비트 Windows 버전에서 실행되는 32비트 애플리케이션을 위한 HKEY_LOCAL_MACHINE\SOFTWARE의 별도 보기를 표시합니다.

### <span class="translation-source-anchor" id="runs"></span>실행

**일반적으로 알려진** 자동 실행 레지스트리:

- `HKLM\Software\Microsoft\Windows\CurrentVersion\Run`
- `HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce`
- `HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run`
- `HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce`
- `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`
- `HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce`
- `HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run`
- `HKCU\Software\Wow6432Npde\Microsoft\Windows\CurrentVersion\RunOnce`
- `HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\Run`
- `HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\Runonce`
- `HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\RunonceEx`

**Run** 및 **RunOnce**라는 레지스트리 키는 사용자가 시스템에 로그인할 때마다 프로그램을 자동으로 실행하도록 설계되었습니다. 키의 데이터 값으로 지정하는 명령줄은 260자 이하여야 합니다.<sup>[[2]](#references)</sup>

**서비스 실행** (부팅 중 서비스의 자동 시작을 제어할 수 있음):

- `HKLM\Software\Microsoft\Windows\CurrentVersion\RunServicesOnce`
- `HKCU\Software\Microsoft\Windows\CurrentVersion\RunServicesOnce`
- `HKLM\Software\Microsoft\Windows\CurrentVersion\RunServices`
- `HKCU\Software\Microsoft\Windows\CurrentVersion\RunServices`
- `HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServicesOnce`
- `HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServicesOnce`
- `HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServices`
- `HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServices`

**RunOnceEx:**

- `HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\RunOnceEx`
- `HKEY_LOCAL_MACHINE\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnceEx`

Windows Vista 및 이후 버전에서는 **Run** 및 **RunOnce** 레지스트리 키가 자동으로 생성되지 않습니다. 이러한 키의 항목은 프로그램을 직접 시작하거나 종속 항목으로 지정할 수 있습니다. 예를 들어 로그인 시 DLL 파일을 로드하려면 "Depend" 키와 함께 **RunOnceEx** 레지스트리 키를 사용할 수 있습니다. 시스템 시작 중에 "C:\temp\evil.dll"을(를) 실행하도록 레지스트리 항목을 추가하는 방법은 다음과 같습니다:<sup>[[2]](#references)</sup>

```
reg add HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnceEx\\0001\\Depend /v 1 /d "C:\\temp\\evil.dll"
```

> [!TIP]
> **익스플로잇 1**: **HKLM** 아래에 언급된 레지스트리 항목 중 하나라도 쓸 수 있다면, 다른 사용자가 로그인할 때 권한을 상승시킬 수 있습니다.

> [!TIP]
> **익스플로잇 2**: **HKLM** 아래의 레지스트리 항목에 지정된 바이너리 중 하나라도 덮어쓸 수 있다면, 다른 사용자가 로그인할 때 해당 바이너리를 백도어로 바꿔 권한을 상승시킬 수 있습니다.

```bash
#CMD
reg query HKLM\Software\Microsoft\Windows\CurrentVersion\Run
reg query HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce
reg query HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run
reg query HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce
reg query HKCU\Software\Microsoft\Windows\CurrentVersion\Run
reg query HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce
reg query HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run
reg query HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce
reg query HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\Run
reg query HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\RunOnce
reg query HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\RunE

reg query HKLM\Software\Microsoft\Windows\CurrentVersion\RunServicesOnce
reg query HKCU\Software\Microsoft\Windows\CurrentVersion\RunServicesOnce
reg query HKLM\Software\Microsoft\Windows\CurrentVersion\RunServices
reg query HKCU\Software\Microsoft\Windows\CurrentVersion\RunServices
reg query HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServicesOnce
reg query HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServicesOnce
reg query HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServices
reg query HKCU\Software\Wow5432Node\Microsoft\Windows\CurrentVersion\RunServices

reg query HKLM\Software\Microsoft\Windows\RunOnceEx
reg query HKLM\Software\Wow6432Node\Microsoft\Windows\RunOnceEx
reg query HKCU\Software\Microsoft\Windows\RunOnceEx
reg query HKCU\Software\Wow6432Node\Microsoft\Windows\RunOnceEx

#PowerShell
Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows\CurrentVersion\Run'
Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce'
Get-ItemProperty -Path 'Registry::HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run'
Get-ItemProperty -Path 'Registry::HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce'
Get-ItemProperty -Path 'Registry::HKCU\Software\Microsoft\Windows\CurrentVersion\Run'
Get-ItemProperty -Path 'Registry::HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce'
Get-ItemProperty -Path 'Registry::HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run'
Get-ItemProperty -Path 'Registry::HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce'
Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\Run'
Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\RunOnce'
Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\RunE'

Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows\CurrentVersion\RunServicesOnce'
Get-ItemProperty -Path 'Registry::HKCU\Software\Microsoft\Windows\CurrentVersion\RunServicesOnce'
Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows\CurrentVersion\RunServices'
Get-ItemProperty -Path 'Registry::HKCU\Software\Microsoft\Windows\CurrentVersion\RunServices'
Get-ItemProperty -Path 'Registry::HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServicesOnce'
Get-ItemProperty -Path 'Registry::HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServicesOnce'
Get-ItemProperty -Path 'Registry::HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServices'
Get-ItemProperty -Path 'Registry::HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServices'

Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows\RunOnceEx'
Get-ItemProperty -Path 'Registry::HKLM\Software\Wow6432Node\Microsoft\Windows\RunOnceEx'
Get-ItemProperty -Path 'Registry::HKCU\Software\Microsoft\Windows\RunOnceEx'
Get-ItemProperty -Path 'Registry::HKCU\Software\Wow6432Node\Microsoft\Windows\RunOnceEx'
```

### <span class="translation-source-anchor" id="startup-path"></span>시작 경로

- `HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders`
- `HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders`
- `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders`
- `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders`

**Startup** 폴더에 있는 바로 가기는 사용자가 로그인하거나 시스템이 재부팅될 때 서비스 또는 애플리케이션을 자동으로 실행합니다. **Startup** 폴더의 위치는 **로컬 컴퓨터**와 **현재 사용자** 범위 모두에서 레지스트리에 정의되어 있습니다. 따라서 지정된 **Startup** 위치에 바로 가기를 추가하면 연결된 서비스나 프로그램이 로그인 또는 재부팅 후 시작되며, 이를 통해 프로그램을 자동으로 실행되도록 간편하게 예약할 수 있습니다.<sup>[[1]](#references)[[2]](#references)</sup>

> [!TIP]
> **HKLM** 아래의 \[User] Shell Folder를 덮어쓸 수 있다면, 해당 경로를 자신이 제어하는 폴더로 지정하고 사용자가 시스템에 로그인할 때마다 실행되어 권한을 상승시키는 백도어를 배치할 수 있습니다.

```bash
reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders" /v "Common Startup"
reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders" /v "Common Startup"
reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders" /v "Common Startup"
reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders" /v "Common Startup"

Get-ItemProperty -Path 'Registry::HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders' -Name "Common Startup"
Get-ItemProperty -Path 'Registry::HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders' -Name "Common Startup"
Get-ItemProperty -Path 'Registry::HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders' -Name "Common Startup"
Get-ItemProperty -Path 'Registry::HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders' -Name "Common Startup"
```

### UserInitMprLogonScript

- `HKCU\Environment\UserInitMprLogonScript`

사용자별 레지스트리 값으로, 해당 사용자가 로그인할 때 실행되는 스크립트나 명령을 지정할 수 있습니다. 주로 **지속성**을 위한 프리미티브입니다. 영향을 받는 사용자의 컨텍스트에서만 실행되기 때문이지만, 침해 후 점검 및 자동 실행 항목 검토 시 확인해 볼 가치는 있습니다.<sup>[[3]](#references)[[6]](#references)[[7]](#references)</sup>

> [!TIP]
> 현재 사용자의 이 값을 쓸 수 있다면 관리자 권한 없이도 다음 대화형 로그온 시 실행을 다시 트리거할 수 있습니다. 다른 사용자의 하이브에 이 값을 쓸 수 있다면 해당 사용자가 로그온할 때 코드를 실행할 수 있습니다.

```bash
reg query "HKCU\Environment" /v "UserInitMprLogonScript"
reg add "HKCU\Environment" /v "UserInitMprLogonScript" /t REG_SZ /d "C:\Users\Public\logon.bat" /f
reg delete "HKCU\Environment" /v "UserInitMprLogonScript" /f

Get-ItemProperty -Path 'Registry::HKCU\Environment' -Name "UserInitMprLogonScript"
Set-ItemProperty -Path 'Registry::HKCU\Environment' -Name "UserInitMprLogonScript" -Value 'C:\Users\Public\logon.bat'
Remove-ItemProperty -Path 'Registry::HKCU\Environment' -Name "UserInitMprLogonScript"
```

Notes:

- 대상 사용자가 이미 읽을 수 있는 `.bat`, `.cmd`, `.ps1` 파일이나 기타 실행기 파일의 전체 경로를 사용하는 것이 좋습니다.
- 이 값이 제거될 때까지 로그오프하거나 재부팅해도 유지됩니다.
- `HKLM\...\Run`과 달리, 이것만으로는 **권한 상승**이 되지 않습니다. 사용자 범위의 지속성입니다.

### <span class="translation-source-anchor" id="winlogon-keys"></span>Winlogon 키

`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon`

일반적으로 **Userinit** 키는 **userinit.exe**로 설정되어 있습니다. 하지만 이 키를 수정하면 지정한 실행 파일도 사용자가 로그온할 때 **Winlogon**에 의해 실행됩니다. 마찬가지로 **Shell** 키는 Windows의 기본 셸인 **explorer.exe**를 가리키도록 설정되어 있습니다.<sup>[[1]](#references)</sup>

```bash
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v "Userinit"
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v "Shell"
Get-ItemProperty -Path 'Registry::HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -Name "Userinit"
Get-ItemProperty -Path 'Registry::HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -Name "Shell"
```

> [!TIP]
> 레지스트리 값이나 바이너리를 덮어쓸 수 있다면 권한을 상승시킬 수 있습니다.

### <span class="translation-source-anchor" id="policy-settings"></span>정책 설정

- `HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer`
- `HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer`

**Run** 키를 확인합니다.

```bash
reg query "HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer" /v "Run"
reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer" /v "Run"
Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer' -Name "Run"
Get-ItemProperty -Path 'Registry::HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer' -Name "Run"
```

### AlternateShell

### <span class="translation-source-anchor" id="changing-the-safe-mode-command-prompt"></span>안전 모드 명령 프롬프트 변경

Windows 레지스트리의 `HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot`에는 기본적으로 `cmd.exe`로 설정된 **`AlternateShell`** 값이 있습니다. 즉, 시작 중에 F8 키를 눌러 "명령 프롬프트를 사용하는 안전 모드"를 선택하면 `cmd.exe`가 사용됩니다. 그러나 F8 키를 누르고 직접 선택하지 않아도 컴퓨터가 이 모드로 자동 시작되도록 설정할 수 있습니다.

"명령 프롬프트를 사용하는 안전 모드"로 자동 시작하는 부팅 옵션을 만드는 단계:<sup>[[5]](#references)</sup>

1. `boot.ini` 파일의 읽기 전용, 시스템 및 숨김 특성을 제거합니다: `attrib c:\boot.ini -r -s -h`
2. 편집할 `boot.ini` 파일을 엽니다.
3. 다음과 같은 줄을 삽입합니다: `multi(0)disk(0)rdisk(0)partition(1)\WINDOWS="Microsoft Windows XP Professional" /fastdetect /SAFEBOOT:MINIMAL(ALTERNATESHELL)`
4. `boot.ini`에 변경 사항을 저장합니다.
5. 파일의 원래 특성을 다시 적용합니다: `attrib c:\boot.ini +r +s +h`

- **익스플로잇 1:** **AlternateShell** 레지스트리 키를 변경하면 사용자 지정 명령 셸을 설정할 수 있으며, 이를 무단 액세스에 악용할 가능성이 있습니다.
- **익스플로잇 2(PATH 쓰기 권한):** 시스템 **PATH** 변수의 어느 부분이든 쓰기 권한이 있으면, 특히 `C:\Windows\system32`보다 앞에 있는 경로에 쓰기 권한이 있을 경우 사용자 지정 `cmd.exe`를 실행할 수 있습니다. 시스템이 안전 모드로 시작되면 이는 백도어로 악용될 수 있습니다.
- **익스플로잇 3(PATH 및 boot.ini 쓰기 권한):** `boot.ini`에 쓰기 권한이 있으면 안전 모드로 자동 시작되도록 설정할 수 있어 다음 재부팅 시 무단 액세스가 가능해집니다.

현재 **AlternateShell** 설정을 확인하려면 다음 명령을 사용합니다.

```bash
reg query HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot /v AlternateShell
Get-ItemProperty -Path 'Registry::HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\SafeBoot' -Name 'AlternateShell'
```

### <span class="translation-source-anchor" id="installed-component"></span>설치된 구성 요소

Active Setup은 Windows의 기능으로, **데스크톱 환경이 완전히 로드되기 전에 시작됩니다**. 이 기능은 사용자 로그온이 진행되기 전에 완료되어야 하는 특정 명령을 우선 실행합니다. 이 프로세스는 Run 또는 RunOnce 레지스트리 섹션의 항목을 비롯한 다른 시작 항목이 실행되기 전에도 발생합니다.

Active Setup은 다음 레지스트리 키를 통해 관리됩니다.

- `HKLM\SOFTWARE\Microsoft\Active Setup\Installed Components`
- `HKLM\SOFTWARE\Wow6432Node\Microsoft\Active Setup\Installed Components`
- `HKCU\SOFTWARE\Microsoft\Active Setup\Installed Components`
- `HKCU\SOFTWARE\Wow6432Node\Microsoft\Active Setup\Installed Components`

이 키에는 각각 특정 구성 요소에 해당하는 여러 하위 키가 있습니다. 특히 주목할 만한 키 값은 다음과 같습니다.

- **설치됨:**
  - `0`은 구성 요소의 명령이 실행되지 않음을 나타냅니다.
  - `1`은 각 사용자에 대해 명령이 한 번 실행됨을 의미합니다. `IsInstalled` 값이 없을 때 적용되는 기본 동작입니다.
- **StubPath:** Active Setup에서 실행할 명령을 지정합니다. `notepad` 실행과 같이 유효한 명령줄이면 무엇이든 지정할 수 있습니다.

**보안 관련 참고 사항:**

- 특정 **`StubPath`** 가 지정된 상태에서 **`IsInstalled`** 값이 `"1"`인 키를 수정하거나 해당 키에 쓰기 작업을 하면 명령이 무단으로 실행될 수 있으며, 권한 상승으로 이어질 수 있습니다.
- 충분한 권한이 있다면 **`StubPath`** 값에 지정된 바이너리 파일을 변경하는 것만으로도 권한을 상승시킬 수 있습니다.

Active Setup 구성 요소 전반의 **`StubPath`** 구성을 확인하려면 다음 명령을 사용할 수 있습니다.

```bash
reg query "HKLM\SOFTWARE\Microsoft\Active Setup\Installed Components" /s /v StubPath
reg query "HKCU\SOFTWARE\Microsoft\Active Setup\Installed Components" /s /v StubPath
reg query "HKLM\SOFTWARE\Wow6432Node\Microsoft\Active Setup\Installed Components" /s /v StubPath
reg query "HKCU\SOFTWARE\Wow6432Node\Microsoft\Active Setup\Installed Components" /s /v StubPath
```

### <span class="translation-source-anchor" id="browser-helper-objects"></span>브라우저 도우미 개체

### <span class="translation-source-anchor" id="overview-of-browser-helper-objects-bhos"></span>브라우저 도우미 개체(BHO) 개요

브라우저 도우미 개체(BHO)는 Microsoft Internet Explorer에 추가 기능을 제공하는 DLL 모듈입니다. BHO는 시작할 때마다 Internet Explorer와 Windows Explorer에 로드됩니다. 하지만 **NoExplorer** 키를 1로 설정하면 실행을 차단해 Windows Explorer 인스턴스에 로드되지 않도록 할 수 있습니다.<sup>[[1]](#references)</sup>

BHO는 Internet Explorer 11을 통해 Windows 10에서 사용할 수 있지만, 최신 Windows 버전의 기본 브라우저인 Microsoft Edge에서는 지원되지 않습니다.

시스템에 등록된 BHO를 살펴보려면 다음 레지스트리 키를 확인하면 됩니다.

- `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects`
- `HKLM\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects`

각 BHO는 레지스트리에서 고유 식별자 역할을 하는 **CLSID**로 표시됩니다. 각 CLSID에 대한 자세한 정보는 `HKLM\SOFTWARE\Classes\CLSID\{<CLSID>}`에서 확인할 수 있습니다.

레지스트리에서 BHO를 조회할 때 다음 명령을 사용할 수 있습니다:

```bash
reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects" /s
reg query "HKLM\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects" /s
```

### <span class="translation-source-anchor" id="internet-explorer-extensions"></span>Internet Explorer 확장 기능

- `HKLM\Software\Microsoft\Internet Explorer\Extensions`
- `HKLM\Software\Wow6432Node\Microsoft\Internet Explorer\Extensions`

레지스트리에는 각 DLL마다 새 레지스트리 항목이 하나씩 생기며, 이 항목은 **CLSID**로 표시됩니다. CLSID 정보는 `HKLM\SOFTWARE\Classes\CLSID\{<CLSID>}`에서 확인할 수 있습니다.

### <span class="translation-source-anchor" id="font-drivers"></span>글꼴 드라이버

- `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Font Drivers`
- `HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Font Drivers`

```bash
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Font Drivers"
reg query "HKLM\SOFTWARE\Wow6432Node\Microsoft\Windows NT\CurrentVersion\Font Drivers"
Get-ItemProperty -Path 'Registry::HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Font Drivers'
Get-ItemProperty -Path 'Registry::HKLM\SOFTWARE\Wow6432Node\Microsoft\Windows NT\CurrentVersion\Font Drivers'
```

### <span class="translation-source-anchor" id="open-command"></span>열기 명령

- `HKLM\SOFTWARE\Classes\htmlfile\shell\open\command`
- `HKLM\SOFTWARE\Wow6432Node\Classes\htmlfile\shell\open\command`

```bash
reg query "HKLM\SOFTWARE\Classes\htmlfile\shell\open\command" /v ""
reg query "HKLM\SOFTWARE\Wow6432Node\Classes\htmlfile\shell\open\command" /v ""
Get-ItemProperty -Path 'Registry::HKLM\SOFTWARE\Classes\htmlfile\shell\open\command' -Name ""
Get-ItemProperty -Path 'Registry::HKLM\SOFTWARE\Wow6432Node\Classes\htmlfile\shell\open\command' -Name ""
```

### <span class="translation-source-anchor" id="context-menu-com-handlers"></span>컨텍스트 메뉴 COM 처리기

Explorer 컨텍스트 메뉴 처리기는 `HKLM\SOFTWARE\Classes\Directory\shellex\ContextMenuHandlers` 및 `HKLM\SOFTWARE\Classes\Folder\shellex\ContextMenuHandlers`와 같은 키에 등록된 셸 확장입니다. 처리기의 기본값 또는 경우에 따라 키 이름은 CLSID입니다. 해당 CLSID를 따라 `HKLM\SOFTWARE\Classes\CLSID\{CLSID}\InprocServer32`로 이동하세요. 이 키의 기본값은 처리기가 호출될 때 로드되는 DLL의 이름입니다.

```powershell
reg query "HKLM\SOFTWARE\Classes\Directory\shellex\ContextMenuHandlers" /s
reg query "HKLM\SOFTWARE\Classes\CLSID\{CLSID}\InprocServer32" /ve
Get-Acl 'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Classes\CLSID\{CLSID}\InprocServer32' |
  Select-Object -ExpandProperty Access
```

32비트 및 64비트 레지스트리 뷰를 모두 확인하세요. `HKCR`은 사용자별 및 컴퓨터 전체의 클래스 등록 정보를 병합하므로, 프로세스가 실제로 확인하게 될 기본 키를 검증하세요. 낮은 권한의 계정이 컴퓨터 전체에 적용되는 `InprocServer32` 값을 변경할 수 있다면, 더 높은 권한의 프로세스가 다른 DLL을 로드하도록 유도할 수 있습니다. 다만 권한 상승이 이루어지려면 해당 프로세스가 처리기를 호출해야 합니다. 레지스트리 값 자체가 보호되어 있더라도, 쓰기 가능한 DLL 경로는 비슷한 위험을 초래할 수 있습니다.

### <span class="translation-source-anchor" id="image-file-execution-options"></span>이미지 파일 실행 옵션

```
HKLM\Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options
HKLM\Software\Microsoft\Wow6432Node\Windows NT\CurrentVersion\Image File Execution Options
```

## SysInternals

자동 실행 항목을 찾을 수 있는 모든 위치는[ **winpeas.exe**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS/winPEASexe) **에서 이미 검색됩니다**. 하지만 자동 실행되는 파일의 **더 포괄적인 목록을 확인하려면** Sysinternals의 [autoruns ](https://docs.microsoft.com/en-us/sysinternals/downloads/autoruns)를 사용할 수 있습니다:

```
autorunsc.exe -m -nobanner -a * -ct /accepteula
```

## <span class="translation-source-anchor" id="more"></span>더 보기

**레지스트리와 같은 자동 실행 항목에 대한 자세한 내용은** [**https://www.microsoftpressstore.com/articles/article.aspx?p=2762082\&seqNum=2**](https://www.microsoftpressstore.com/articles/article.aspx?p=2762082&seqNum=2)<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [일반적인 악성 코드 지속성 메커니즘](https://resources.infosecinstitute.com/common-malware-persistence-mechanisms/#gref)
- [2] [MITRE ATT&CK T1547.001 – 부팅 또는 로그온 자동 시작 실행: 레지스트리 Run 키 / 시작 폴더](https://attack.mitre.org/techniques/T1547/001/)
- [3] [MITRE ATT&CK T1037.001 – 부팅 또는 로그온 초기화 스크립트: 로그온 스크립트(Windows)](https://attack.mitre.org/techniques/T1037/001/)
- [4] [Autoruns – 자동 시작 범주(Windows Sysinternals 도구를 사용한 문제 해결, 제2판)](https://www.microsoftpressstore.com/articles/article.aspx?p=2762082&seqNum=2)
- [5] [대체 셸을 시작하는 부팅 옵션을 추가하려면 어떻게 해야 하나요?](https://www.itprotoday.com/cloud-computing/how-can-i-add-boot-option-starts-alternate-shell)
- [6] [Metasploit 정리 04/03/2026](https://www.rapid7.com/blog/post/pt-metasploit-wrap-up-04-03-2026)
- [7] [Metasploit 풀 리퀘스트 #21032 – windows/persistence/userinit_mpr_logon_script](https://github.com/rapid7/metasploit-framework/pull/21032)
- [8] [Microsoft Learn – 작업의 보안 컨텍스트](https://learn.microsoft.com/en-us/windows/win32/taskschd/security-contexts-for-running-tasks)

{{#include ../../banners/hacktricks-training.md}}
