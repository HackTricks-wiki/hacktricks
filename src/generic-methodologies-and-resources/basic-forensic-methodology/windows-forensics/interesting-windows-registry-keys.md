# <span class="translation-source-anchor" id="interesting-windows-registry-keys"></span>흥미로운 Windows 레지스트리 키

{{#include ../../../banners/hacktricks-training.md}}

Windows 레지스트리 하이브는 _무슨 일이 있었는가?_ 에서 _어떤 사용자가 언제 어디에서 접속했는가?_ 로 빠르게 분석 범위를 좁힐 수 있는 방법 중 하나입니다. 실시간 분석에서는 `CurrentControlSet`을 사용하고, 오프라인 하이브 분석에서는 `ControlSet001`을 하드코딩하지 말고 먼저 활성 상태였던 `ControlSet00x`를 확인하세요.

### <span class="translation-source-anchor" id="windows-version-and-owner-info"></span>Windows 버전 및 소유자 정보

- `SOFTWARE\Microsoft\Windows NT\CurrentVersion`: Windows 에디션/빌드, 설치 시간, 등록된 소유자, 제품 이름 및 기타 빌드 메타데이터.
- `SYSTEM\Select`: `Current`, `Default`, `LastKnownGood`을 시스템에서 사용하는 실제 `ControlSet00x` 값에 매핑합니다.

### <span class="translation-source-anchor" id="computer-name"></span>컴퓨터 이름

- `SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName`: 현재 호스트 이름.

### <span class="translation-source-anchor" id="time-zone-setting"></span>시간대 설정

- `SYSTEM\CurrentControlSet\Control\TimeZoneInformation`: 설정된 시간대 및 DST 관련 값.

### <span class="translation-source-anchor" id="access-time-tracking"></span>액세스 시간 추적

- `SYSTEM\CurrentControlSet\Control\FileSystem`: `NtfsDisableLastAccessUpdate`는 NTFS의 마지막 액세스 타임스탬프 업데이트 여부를 나타냅니다.
- 사용 설정하려면 다음을 사용하세요: `fsutil behavior set disablelastaccess 0`

### <span class="translation-source-anchor" id="shutdown-details"></span>종료 세부 정보

- `SYSTEM\CurrentControlSet\Control\Windows`: 마지막 종료 시간.
- `SYSTEM\CurrentControlSet\Control\Watchdog\Display`: 구형 시스템에서는 종료 횟수도 확인할 수 있습니다.

### <span class="translation-source-anchor" id="network-configuration"></span>네트워크 구성

- `SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{GUID}`: 인터페이스 IP, DHCP 임대 정보, 게이트웨이 및 DNS 데이터.<sup>[[1]](#references)</sup>
- `SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Profiles\{GUID}`: 네트워크 프로필 이름/SSID와 최초 및 최근 연결 시간.
- `SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Signatures\Managed\{GUID}` 및 `...\Unmanaged\{GUID}`: 게이트웨이 MAC 주소 및 DNS 접미사 같은 프로필 연관 데이터.
- `SYSTEM\CurrentControlSet\Services\LanmanServer\Shares`: 호스트에서 게시한 로컬 공유 폴더.

### <span class="translation-source-anchor" id="remote-access-and-network-share-history"></span>원격 액세스 및 네트워크 공유 기록

- `NTUSER.DAT\Software\Microsoft\Terminal Server Client\Default`: 아웃바운드 RDP 최근 사용 목록(`MRU0`..`MRU9`).<sup>[[1]](#references)</sup>
- `NTUSER.DAT\Software\Microsoft\Terminal Server Client\Servers\<target>`: 호스트별 아웃바운드 RDP 기록. 하위 키에는 일반적으로 `UsernameHint`가 저장되며, 키의 `LastWrite` 시간은 유용한 분석 단서입니다.
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2`: 특정 사용자와 연결된 매핑된 네트워크 드라이브, UNC 공유 및 이동식 미디어 탑재 지점.

### <span class="translation-source-anchor" id="programs-that-start-automatically-and-scheduled-persistence"></span>자동으로 시작되는 프로그램 및 예약된 지속성

- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Run`
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\RunOnce`
- `SOFTWARE\Microsoft\Windows\CurrentVersion\Run`
- `SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce`
- `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\<TaskName>` 및 `...\Tasks\{GUID}`: 예약 작업 메타데이터입니다. 여기에 작업이 있지만 `Tree\<TaskName>`에 `SD` 값이 누락되어 있다면, 숨겨진 Tarrask 유형의 작업 변조를 의심하고 `C:\Windows\System32\Tasks\<TaskName>`와 대조해 보세요.

### <span class="translation-source-anchor" id="searches-typed-paths-and-mrus"></span>검색어, 입력한 경로 및 MRU

- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\WordWheelQuery`: 파일 탐색기 검색어입니다.<sup>[[1]](#references)</sup>
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths`: 탐색기에서 직접 입력한 경로입니다.
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU`: 마지막 26개의 `Win + R` 명령입니다. `MRUList`에 순서가 저장됩니다.
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs`: 최근에 연 문서와 폴더입니다.
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\OpenSavePidlMRU`
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\LastVisitedPidlMRU`
- `NTUSER.DAT\Software\Microsoft\Office\<VERSION>\UserMRU\*\FileMRU`: Office 최근 파일입니다.

### <span class="translation-source-anchor" id="user-activity-tracking"></span>사용자 활동 추적

- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\{GUID}\Count`: GUI를 통해 실행한 기록입니다. 값 이름은 ROT13으로 인코딩되며, 이진 데이터에는 실행 횟수와 마지막 실행 시간이 포함됩니다.<sup>[[1]](#references)</sup>
- `UserAssist`는 단독 판정의 근거가 아니라 강력한 보조 증거로 취급하세요. 주로 탐색기를 통해 실행된 앱이나 `.lnk` 파일을 추적하므로 명령줄 또는 서비스 실행은 놓칠 수 있습니다. Windows 10 이상에서는 일부 항목이 프로세스가 실제로 완전히 실행되었음을 반드시 의미하지는 않습니다.
- `SYSTEM\CurrentControlSet\Services\bam\State\UserSettings\{SID}` 및 `SYSTEM\CurrentControlSet\Services\dam\State\UserSettings\{SID}`: SID로 귀속되고 마지막 실행 시간이 기록되는 최신 Windows 10/11 실행 추적 정보입니다. 로컬에서 실행된 바이너리를 확인할 때 특히 유용하지만, 오래된 항목은 빠르게 만료될 수 있으며 네트워크 공유 또는 이동식 미디어에서 실행된 경우에는 신뢰도가 낮습니다.
- Prefetch, Amcache, ShimCache, SRUM 등의 광범위한 실행 아티팩트는 기본 [Windows 포렌식 개요](./#programs-executed)를 참조하세요.

### <span class="translation-source-anchor" id="shellbags"></span>셸백

- Shellbag은 `NTUSER.DAT\Software\Microsoft\Windows\Shell\BagMRU` / `Bags`와 `UsrClass.dat\Local Settings\Software\Microsoft\Windows\Shell\BagMRU` / `Bags` 양쪽에 저장됩니다.<sup>[[1]](#references)</sup>
- `NTUSER.DAT` 항목은 UNC/네트워크 탐색을 확인하는 데 특히 유용하며, Windows Vista 이상에서는 로컬/이동식 폴더의 shellbag이 일반적으로 `UsrClass.dat`에 저장됩니다.
- 폴더가 삭제된 후에도 폴더의 존재 여부, 탐색 여부, 폴더 보기 설정을 보여줄 수 있습니다. 아카이브 파일에 대한 탐색기와 유사한 접근도 shellbag 흔적을 남길 수 있습니다.<sup>[[1]](#references)</sup>
- 모든 shellbag이 폴더에 성공적으로 접근했음을 증명하는 것은 아니므로 LNK, Jump List, 타임스탬프 또는 볼륨 매핑 정보와 대조하세요.
- **[Shellbag Explorer](https://ericzimmerman.github.io/#!index.md)** 또는 **SBECmd**를 사용해 파싱하세요.

### <span class="translation-source-anchor" id="usb-information"></span>USB 정보

- `HKLM\SYSTEM\CurrentControlSet\Enum\USBSTOR`: USB 대용량 저장 장치의 주요 인벤토리입니다(공급업체, 제품, 리비전, 일련 번호/장치 인스턴스).
- `HKLM\SYSTEM\CurrentControlSet\Enum\USB`: 저장 장치가 아닌 장치를 포함한 더 광범위한 USB 장치 인벤토리입니다.
- `HKLM\SYSTEM\CurrentControlSet\Enum\USB\VID_*\PID_*\...\Properties\{83da6326-97a6-4088-9453-a1923f573b29}`: 최신 Windows 10/11 빌드에서는 장치별 설치, 최초 설치, 마지막 연결 및 마지막 제거 시각과 같은 수명 주기 타임스탬프를 확인할 수 있는 중요한 위치입니다.<sup>[[2]](#references)</sup>
- `HKLM\SYSTEM\MountedDevices`: 볼륨 및 장치 식별자를 드라이브 문자/볼륨 GUID에 매핑합니다. 특정 드라이브 문자에 대해 마지막 매핑만 유지될 수 있습니다.
- `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\EMDMgmt`: 볼륨 일련 번호 및 이전 미디어 메타데이터를 확인하는 데 유용한 조사 시작점입니다.
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2`: 사용자별 드라이브 문자 및 공유 접근 기록입니다.<sup>[[2]](#references)</sup>
- MTP/PTP를 통해 연결된 최신 휴대폰과 태블릿은 `USBSTOR`에 **나타나지 않을** 수 있습니다. `HKLM\SYSTEM\CurrentControlSet\Enum\SWD\WPDBUSENUM` 및 `HKLM\SOFTWARE\Microsoft\Windows Portable Devices\Devices`도 확인하세요.<sup>[[2]](#references)</sup>
- 장치를 사용자와 연결하려면 장치 또는 볼륨 식별자를 시작점으로 삼아 셸백, LNK, 점프 목록, `RecentDocs`, `MountPoints2`와 같은 사용자별 아티팩트를 조사하세요.<sup>[[2]](#references)</sup>

공급자별 로그 레코드와의 상관관계 분석은 [USB 장치 추적 이벤트](windows-event-logs.md#eventids-for-usb-device-tracking)를 참조하세요.



## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [Windows 레지스트리 포렌식 요약표 2026 - Cyber Triage](https://www.cybertriage.com/blog/windows-registry-forensics-cheat-sheet-2026/)
- [2] [Windows 10 및 11의 USB 장치 포렌식 - ElcomSoft](https://blog.elcomsoft.com/2026/02/usb-device-forensics-on-windows-10-and-11/)
{{#include ../../../banners/hacktricks-training.md}}
