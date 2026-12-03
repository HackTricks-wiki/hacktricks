# <span class="translation-source-anchor" id="checklist---local-windows-privilege-escalation"></span>체크리스트 - Windows 로컬 권한 상승

{{#include ../banners/hacktricks-training.md}}

### <span class="translation-source-anchor" id="best-tool-to-look-for-windows-local-privilege-escalation-vectors-winpeas"></span>**Windows 로컬 권한 상승 경로를 찾는 데 가장 유용한 도구:** [**WinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)

### <span class="translation-source-anchor" id="system-info"></span>[시스템 정보](windows-local-privilege-escalation/index.html#system-info)

- [ ] [**시스템 정보**](windows-local-privilege-escalation/index.html#system-info) 가져오기
- [ ] **커널** [**익스플로잇 스크립트**](windows-local-privilege-escalation/index.html#version-exploits) 검색
- [ ] **Google에서 검색**하여 커널 **익스플로잇** 찾기
- [ ] **searchsploit으로 검색**하여 커널 **익스플로잇** 찾기
- [ ] [**환경 변수**](windows-local-privilege-escalation/index.html#environment)에 흥미로운 정보가 있는가?
- [ ] [**PowerShell 기록**](windows-local-privilege-escalation/index.html#powershell-history)에 비밀번호가 있는가?
- [ ] [**인터넷 설정**](windows-local-privilege-escalation/index.html#internet-settings)에 흥미로운 정보가 있는가?
- [ ] [**드라이브**](windows-local-privilege-escalation/index.html#drives)?
- [ ] [**WSUS 익스플로잇**](windows-local-privilege-escalation/index.html#wsus)?
- [ ] [**타사 에이전트 자동 업데이트 프로그램 / IPC 악용**](windows-local-privilege-escalation/abusing-auto-updaters-and-ipc.md)
- [ ] [**AlwaysInstallElevated**](windows-local-privilege-escalation/index.html#alwaysinstallelevated)?

### <span class="translation-source-anchor" id="loggingav-enumeration"></span>[로깅/백신 열거](windows-local-privilege-escalation/index.html#enumeration)

- [ ] [**감사** ](windows-local-privilege-escalation/index.html#audit-settings)및 [**WEF** ](windows-local-privilege-escalation/index.html#wef)설정 확인
- [ ] [**LAPS**](windows-local-privilege-escalation/index.html#laps) 확인
- [ ] [**WDigest** ](windows-local-privilege-escalation/index.html#wdigest)가 활성화되어 있는지 확인
- [ ] [**LSA 보호**](windows-local-privilege-escalation/index.html#lsa-protection)?
- [ ] [**자격 증명 보호**](windows-local-privilege-escalation/index.html#credentials-guard)[?](windows-local-privilege-escalation/index.html#cached-credentials)
- [ ] [**캐시된 자격 증명**](windows-local-privilege-escalation/index.html#cached-credentials)?
- [ ] [**백신**](https://github.com/carlospolop/hacktricks/blob/master/windows-hardening/windows-av-bypass/README.md)이 있는지 확인
- [ ] [**AppLocker 정책**](https://github.com/carlospolop/hacktricks/blob/master/windows-hardening/authentication-credentials-uac-and-efs/README.md#applocker-policy)?
- [ ] [**UAC**](https://github.com/carlospolop/hacktricks/blob/master/windows-hardening/authentication-credentials-uac-and-efs/uac-user-account-control/README.md)
- [ ] [**관리자 보호 / UIAccess 무음 권한 상승**](windows-local-privilege-escalation/uiaccess-admin-protection-bypass.md)?<sup>[[1]](#references)</sup>
- [ ] [**보안 데스크톱 접근성 레지스트리 전파(RegPwn)**](windows-local-privilege-escalation/secure-desktop-accessibility-registry-propagation-regpwn.md)?<sup>[[2]](#references)</sup>
- [ ] [**사용자 권한**](windows-local-privilege-escalation/index.html#users-and-groups)
- [ ] 확인 [**현재** 사용자의 **권한**](windows-local-privilege-escalation/index.html#users-and-groups)
- [ ] [**권한이 높은 그룹의 구성원**](windows-local-privilege-escalation/index.html#privileged-groups)인가요?
- [ ] [현재 토큰에 이러한 권한이 포함되어 있는지](windows-local-privilege-escalation/access-tokens.md) 확인하세요. **사용 안 함**으로 표시된 경우에도 확인해야 합니다: **SeImpersonatePrivilege, SeAssignPrimaryPrivilege, SeTcbPrivilege, SeBackupPrivilege, SeRestorePrivilege, SeCreateTokenPrivilege, SeLoadDriverPrivilege, SeTakeOwnershipPrivilege, SeDebugPrivilege**. 사용 안 함으로 설정된 권한은 이미 토큰에 포함된 경우에만 활성화할 수 있습니다.<sup>[[3]](#references)[[4]](#references)</sup>
- [ ] 볼륨 유지 관리 권한인 [**SeManageVolumePrivilege**](windows-local-privilege-escalation/semanagevolume-perform-volume-maintenance-tasks.md)를 확인하세요. 이 권한만으로 원시 볼륨 읽기 액세스 권한이 부여되는 것은 아닙니다. 디스크나 볼륨을 열려면 별도의 액세스 요건도 충족해야 합니다.<sup>[[5]](#references)[[6]](#references)</sup>
- [ ] [**사용자 세션**](windows-local-privilege-escalation/index.html#logged-users-sessions)?
- [ ] [**사용자 홈 디렉터리**](windows-local-privilege-escalation/index.html#home-folders) 확인(액세스 가능 여부?)
- [ ] [**암호 정책**](windows-local-privilege-escalation/index.html#password-policy) 확인
- [ ] [**클립보드 내용**](windows-local-privilege-escalation/index.html#get-the-content-of-the-clipboard)은 무엇인가요?

### <span class="translation-source-anchor" id="network"></span>[네트워크](windows-local-privilege-escalation/index.html#network)

- [ ] **현재** [**네트워크** **정보**](windows-local-privilege-escalation/index.html#network) 확인
- [ ] 외부에서 접근할 수 없도록 제한된 **숨겨진 로컬 서비스** 확인

### <span class="translation-source-anchor" id="running-processes"></span>[실행 중인 프로세스](windows-local-privilege-escalation/index.html#running-processes)

- [ ] 프로세스 바이너리 [**파일 및 폴더 권한**](windows-local-privilege-escalation/index.html#file-and-folder-permissions)
- [ ] [**메모리에서 암호 검색**](windows-local-privilege-escalation/index.html#memory-password-mining)
- [ ] [**안전하지 않은 GUI 앱**](windows-local-privilege-escalation/index.html#insecure-gui-apps)
- [ ] `ProcDump.exe`를 통해 **주목할 만한 프로세스**에서 자격 증명 탈취? (Firefox, Chrome 등)

### <span class="translation-source-anchor" id="services"></span>[서비스](windows-local-privilege-escalation/index.html#services)

- [ ] [**서비스를 수정**할 수 있나요?](windows-local-privilege-escalation/index.html#permissions)
- [ ] [어떤 **서비스**에서든 **실행되는** **바이너리**를 **수정**할 수 있나요?](windows-local-privilege-escalation/index.html#modify-service-binary-path)
- [ ] [어떤 **서비스**의 **레지스트리**든 **수정**할 수 있나요?](windows-local-privilege-escalation/index.html#services-registry-modify-permissions)
- [ ] [**따옴표로 묶이지 않은 서비스** 바이너리 **경로**를 악용할 수 있나요?](windows-local-privilege-escalation/index.html#unquoted-service-paths)
- [ ] [서비스 트리거: 권한이 있는 서비스를 열거하고 트리거하기](windows-local-privilege-escalation/service-triggers.md)

### <span class="translation-source-anchor" id="applications"></span>[**애플리케이션**](windows-local-privilege-escalation/index.html#applications)

- [ ] **쓰기** [**설치된 애플리케이션에 대한 권한**](windows-local-privilege-escalation/index.html#write-permissions)
- [ ] [**시작 프로그램**](windows-local-privilege-escalation/index.html#run-at-startup)
- [ ] **취약한** [**드라이버**](windows-local-privilege-escalation/index.html#drivers)

### <span class="translation-source-anchor" id="dll-hijacking"></span>[DLL 하이재킹](windows-local-privilege-escalation/index.html#path-dll-hijacking)

- [ ] PATH의 폴더에 **쓰기** 권한이 있나요?
- [ ] **존재하지 않는 DLL을 로드하려고 하는** 알려진 서비스 바이너리가 있나요?
- [ ] **바이너리 폴더**에 **쓰기** 권한이 있나요?

### <span class="translation-source-anchor" id="network-1"></span>[네트워크](windows-local-privilege-escalation/index.html#network)

- [ ] 네트워크(공유, 인터페이스, 경로, 이웃 등)를 열거하세요.
- [ ] 로컬호스트(127.0.0.1)에서 수신 대기 중인 네트워크 서비스도 특히 살펴보세요.

### <span class="translation-source-anchor" id="windows-credentials"></span>[Windows 자격 증명](windows-local-privilege-escalation/index.html#windows-credentials)

- [ ] [**Winlogon** ](windows-local-privilege-escalation/index.html#winlogon-credentials)자격 증명
- [ ] 사용할 수 있는 [**Windows 자격 증명 보관소**](windows-local-privilege-escalation/index.html#credentials-manager-windows-vault) 자격 증명이 있나요?
- [ ] 흥미로운 [**DPAPI 자격 증명**](windows-local-privilege-escalation/index.html#dpapi)이 있나요?
- [ ] 저장된 [**Wi-Fi 네트워크**](windows-local-privilege-escalation/index.html#wifi)의 비밀번호가 있나요?
- [ ] [**저장된 RDP 연결**](windows-local-privilege-escalation/index.html#saved-rdp-connections)에 흥미로운 정보가 있나요?
- [ ] [**최근 실행한 명령**](windows-local-privilege-escalation/index.html#recently-run-commands)에 비밀번호가 있나요?
- [ ] [**원격 데스크톱 자격 증명 관리자**](windows-local-privilege-escalation/index.html#remote-desktop-credential-manager)의 비밀번호가 있나요?
- [ ] [**AppCmd.exe**가 있나요](windows-local-privilege-escalation/index.html#appcmd-exe)? 자격 증명은요?
- [ ] [**SCClient.exe**](windows-local-privilege-escalation/index.html#scclient-sccm)? DLL 사이드 로딩?

### <span class="translation-source-anchor" id="files-and-registry-credentials"></span>[파일 및 레지스트리(자격 증명)](windows-local-privilege-escalation/index.html#files-and-registry-credentials)

- [ ] **Putty:** [**자격 증명**](windows-local-privilege-escalation/index.html#putty-creds) **및** [**SSH 호스트 키**](windows-local-privilege-escalation/index.html#putty-ssh-host-keys)
- [ ] [**레지스트리의 SSH 키**](windows-local-privilege-escalation/index.html#ssh-keys-in-registry)?
- [ ] [**무인 설치 파일**](windows-local-privilege-escalation/index.html#unattended-files)의 비밀번호?
- [ ] [**SAM 및 SYSTEM**](windows-local-privilege-escalation/index.html#sam-and-system-backups) 백업이 있나요?
- [ ] 읽을 수 있는 원시 볼륨 핸들에 대한 액세스가 별도로 허용된 경우 `SAM`, `SYSTEM`, DPAPI 자료 및 `MachineKeys`가 노출될 가능성을 평가하세요. **SeManageVolumePrivilege**만으로 이러한 액세스가 가능하다고 추정하지 마세요.<sup>[[5]](#references)</sup>
- [ ] [**클라우드 자격 증명**](windows-local-privilege-escalation/index.html#cloud-credentials)?
- [ ] [**McAfee SiteList.xml**](windows-local-privilege-escalation/index.html#mcafee-sitelist.xml) 파일?
- [ ] [**캐시된 GPP 비밀번호**](windows-local-privilege-escalation/index.html#cached-gpp-pasword)?
- [ ] [**IIS 웹 구성 파일**](windows-local-privilege-escalation/index.html#iis-web-config)의 비밀번호?
- [ ] [**웹** **로그**](windows-local-privilege-escalation/index.html#logs)에 흥미로운 정보가 있나요?
- [ ] 사용자에게 [**자격 증명을 요청**](windows-local-privilege-escalation/index.html#ask-for-credentials)하시겠습니까?
- [ ] [**휴지통 안에 흥미로운 파일**](windows-local-privilege-escalation/index.html#credentials-in-the-recyclebin)이 있나요?
- [ ] 자격 증명이 들어 있는 다른 [**레지스트리 항목**](windows-local-privilege-escalation/index.html#inside-the-registry)?
- [ ] [**브라우저 데이터**](windows-local-privilege-escalation/index.html#browsers-history)(데이터베이스, 방문 기록, 북마크 등) 안에 있나요?
- [ ] 파일 및 레지스트리에서 [**일반 비밀번호 검색**](windows-local-privilege-escalation/index.html#generic-password-search-in-files-and-registry)
- [ ] 비밀번호를 자동으로 검색하는 [**도구**](windows-local-privilege-escalation/index.html#tools-that-search-for-passwords)

### <span class="translation-source-anchor" id="leaked-handlers"></span>[유출된 핸들](windows-local-privilege-escalation/index.html#leaked-handlers)

- [ ] 관리자가 실행한 프로세스의 핸들에 접근할 수 있나요?

### <span class="translation-source-anchor" id="pipe-client-impersonation"></span>[파이프 클라이언트 가장](windows-local-privilege-escalation/index.html#named-pipe-client-impersonation)

- [ ] 악용할 수 있는지 확인하세요



## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [Project Zero - UI 액세스를 악용해 관리자 보호 우회하기](https://projectzero.google/2026/02/windows-administrator-protection.html)
- [2] [MDSec - RegPwn 종료](https://www.mdsec.co.uk/2026/03/rip-regpwn/)
- [3] [Microsoft - 권한](https://learn.microsoft.com/en-us/windows/win32/secauthz/privileges)
- [4] [Microsoft - 토큰의 권한 변경](https://learn.microsoft.com/en-us/windows/win32/secbp/changing-privileges-in-a-token)
- [5] [Microsoft - 물리 디스크 및 볼륨에 대한 CreateFile](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createfilea#physical-disks-and-volumes)
- [6] [Microsoft - 파일 시스템의 권한 관리](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/privileges)
{{#include ../banners/hacktricks-training.md}}
