# <span class="translation-source-anchor" id="windows-event-log-analysis"></span>Windows 이벤트 로그 분석

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="log-locations-and-viewers"></span>로그 위치 및 뷰어

공급자에 따라 Windows 이벤트에는 다음 정보가 포함될 수 있습니다.

- 발생한 일
- 이벤트 스키마와 호스트의 시간 맥락을 고려해 해석해야 하는 `TimeCreated` 타임스탬프
- 관련 사용자
- 관련 호스트(호스트 이름, IP)
- 액세스한 자산(파일, 폴더, 프린터 또는 서비스).<sup>[[6]](#references)</sup>

Windows Vista 이전에는 이벤트 로그가 일반적으로 `C:\Windows\System32\config` 아래의 레거시 바이너리 형식을 사용했습니다. Vista 이후에는 보통 `C:\Windows\System32\winevt\Logs` 아래에 있는 Windows 이벤트 로그 형식을 사용하며, `.evtx` 파일에는 XML로 렌더링된 이벤트 데이터가 포함됩니다.<sup>[[3]](#references)[[4]](#references)</sup>

SYSTEM 레지스트리는 **`HKLM\SYSTEM\CurrentControlSet\services\EventLog\{Application|System|Security}`** 아래에 채널 구성을 저장하며, 여기에는 설정된 파일 경로와 보존 설정이 포함됩니다.<sup>[[4]](#references)</sup>

Windows 이벤트 뷰어(**`eventvwr.msc`**) 또는 [**Event Log Explorer**](https://eventlogxp.com) 같은 도구와 [**Evtx Explorer/EvtxECmd**](https://ericzimmerman.github.io/#!index.md)를 사용해 볼 수 있습니다.<sup>[[1]](#references)[[5]](#references)[[18]](#references)</sup>

## <span class="translation-source-anchor" id="understanding-windows-security-event-logging"></span>Windows 보안 이벤트 로깅 이해하기

Vista 이상에서는 보안 채널이 일반적으로 `C:\Windows\System32\winevt\Logs\Security.evtx`에 저장됩니다. 최대 크기와 보존 정책은 구성할 수 있습니다. 순환 로깅을 사용하는 경우 파일이 한도에 도달하면 오래된 레코드를 덮어쓸 수 있습니다. 관련 감사를 사용하도록 설정하면 이 채널에 인증, 로그오프, 권한, 감사 정책 및 개체 액세스 이벤트가 기록될 수 있습니다.<sup>[[3]](#references)[[4]](#references)</sup>

### <span class="translation-source-anchor" id="key-event-ids-for-user-authentication"></span>사용자 인증 관련 주요 이벤트 ID:

- **이벤트 ID 4624**: 계정 로그온 성공.<sup>[[7]](#references)</sup>
- **이벤트 ID 4625**: 계정 로그온 실패.<sup>[[8]](#references)</sup>
- **이벤트 ID 4634**: 로그온 세션이 종료됨.<sup>[[9]](#references)</sup>
- **이벤트 ID 4647**: 사용자가 로그오프를 시작함.<sup>[[10]](#references)</sup>
- **이벤트 ID 4672**: 새 로그온에 특별 권한이 할당됨. 시스템 및 관리자 계정에서 흔히 발생하므로, 이것만으로 악의적인 활동의 증거가 되지는 않습니다.<sup>[[11]](#references)</sup>

#### <span class="translation-source-anchor" id="logon-types-commonly-recorded-in-4624-4625-4634-and-4647"></span>4624, 4625, 4634 및 4647에 흔히 기록되는 로그온 유형:

- **대화형(2)**: 로컬에서 대화형으로 로그온합니다.
- **네트워크(3)**: 공유 리소스에 액세스합니다.
- **배치(4)**: 배치 프로세스 로그온입니다.
- **서비스(5)**: 서비스 로그온입니다.
- **잠금 해제(7)**: 워크스테이션 잠금을 해제합니다.
- **NetworkCleartext(8)**: 인증 패키지에 자격 증명을 일반 텍스트로 제공하는 네트워크 로그온입니다.
- **NewCredentials(9)**: 아웃바운드 연결에 제공된 대체 자격 증명을 사용하는 로그온입니다.
- **RemoteInteractive(10)**: 원격 데스크톱 또는 터미널 서비스 로그온입니다.
- **CachedInteractive(11)**: 캐시된 도메인 자격 증명을 사용한 대화형 로그온입니다.
- **CachedRemoteInteractive(12)**: 캐시된 원격 대화형 로그온입니다.
- **CachedUnlock (13)**: 캐시된 자격 증명을 사용한 잠금 해제입니다.<sup>[[7]](#references)[[8]](#references)</sup>

#### <span class="translation-source-anchor" id="status-and-sub-status-codes-for-eventid-4625"></span>이벤트 ID 4625의 상태 및 하위 상태 코드:

- **0xC0000064**: 해당 사용자가 없습니다.
- **0xC000006A**: 사용자 이름은 맞지만 암호가 틀립니다.
- **0xC0000234**: 계정이 잠겼습니다.
- **0xC0000072**: 계정이 비활성화되었습니다.
- **0xC000006F**: 허용된 시간 외에 로그온했습니다.
- **0xC0000070**: 워크스테이션 제한을 위반했습니다.
- **0xC0000193**: 계정이 만료되었습니다.
- **0xC0000071**: 암호가 만료되었습니다.
- **0xC0000133**: 클라이언트와 서버의 시간 차이가 너무 큽니다.
- **0xC0000224**: 계정 암호를 변경해야 합니다.
- **0xC0000225**: `STATUS_NOT_FOUND`; 이 코드만으로는 시스템 버그나 공격 여부를 판단할 수 없습니다.
- **0xC000015B**: 요청한 로그온 유형이 계정에 허용되지 않습니다.<sup>[[8]](#references)[[12]](#references)</sup>

#### <span class="translation-source-anchor" id="eventid-4616"></span>이벤트 ID 4616:

- **시간 변경**: 시스템 시간이 변경되었습니다. 많은 이벤트는 일상적인 시간 서비스 보정을 반영하므로, 변조로 간주하기 전에 행위자와 시간 출처를 대조하세요.<sup>[[13]](#references)</sup>

#### <span class="translation-source-anchor" id="event-ids-12-13-1074-6005-6006-6008-and-6009"></span>이벤트 ID 12, 13, 1074, 6005, 6006, 6008 및 6009:

- **전원 및 서비스 관련 정보**: 이벤트 12는 OS 시작을 기록하고, 13은 OS 종료를 기록하며, 1074는 계획된 종료 또는 다시 시작을 기록하고, 6008은 예기치 않은 종료를 나타내며, 6009는 부팅 시 Windows 버전을 기록합니다. 이벤트 6005와 6006은 각각 이벤트 로그 서비스가 시작되고 중지되었음을 나타냅니다. 이 이벤트만으로는 OS 시작 및 종료를 입증할 수 없습니다.<sup>[[14]](#references)[[15]](#references)</sup>

#### <span class="translation-source-anchor" id="eventid-1102"></span>이벤트 ID 1102:

- **로그 삭제**: 이벤트 1102는 보안 감사 로그가 지워졌음을 기록합니다. 이 이벤트만으로 의도를 단정하지 말고 행위자와 전후 이벤트를 조사하세요.<sup>[[19]](#references)</sup>

#### <span class="translation-source-anchor" id="eventids-for-usb-device-tracking"></span>USB 장치 추적을 위한 이벤트 ID:

- **20001 / 20003**: 최초 사용 또는 설치 활동을 파악하는 데 도움이 될 수 있는 `UserPnp` 장치 설치 이벤트입니다.
- **10000 / 10100**: 장치 활동과 함께 발생할 수 있는 `DriverFrameworks-UserMode` 이벤트입니다.
- **이벤트 ID 112**: 삽입 관련 타임스탬프를 확인하는 데 도움이 될 수 있는 `DeviceSetupManager/Admin` 활동입니다.
- 공급자, 채널, 이벤트의 의미는 Windows 버전에 따라 다릅니다. 의미를 판단하기 전에 공급자 이름과 이벤트 페이로드를 확인하세요.<sup>[[16]](#references)</sup>

로그온 유형과 그에 따른 자격 증명 자료에 관한 실용적인 예시는 [Altered Security의 상세 가이드](https://www.alteredsecurity.com/post/fantastic-windows-logon-types-and-where-to-find-credentials-in-them)를 참조하세요.<sup>[[17]](#references)</sup>

로그온 유형, 상태, 하위 상태, 원본 주소, 프로세스 필드 등의 이벤트 세부 정보는 이벤트 ID 4625의 맥락을 파악하는 데 도움이 됩니다. 상태 코드나 반복되는 실패 패턴은 조사 단서이지 결론이 아닙니다.<sup>[[8]](#references)[[12]](#references)</sup>

### <span class="translation-source-anchor" id="recovering-windows-events"></span>Windows 이벤트 복구

이벤트 로그는 대개 순환 방식으로 기록되므로, 로거가 덮어쓴 레코드는 복구할 수 없을 수 있습니다. 실행 중인 시스템과 상호작용하기 전에 포렌식 이미지나 작업 사본을 보존하세요. **Bulk_extractor**와 같은 검증된 파서 또는 카버는 도구 버전이 대상 `.evtx` 데이터를 지원하는지 확인한 후에만 사용하고, 이벤트를 복구하려는 목적으로만 실행 중인 시스템의 전원을 끄지 마세요.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="identifying-common-attacks-via-windows-events"></span>Windows 이벤트를 통한 일반적인 공격 식별

실용적인 이벤트 ID 참조 자료는 기존 [Red Team Recipe](https://redteamrecipe.com/event-codes/) 링크를 확인하고, 예시를 위의 공급자 문서와 대조해 검증하세요.

#### <span class="translation-source-anchor" id="brute-force-attacks"></span>무차별 대입 공격

반복되는 이벤트 ID 4625 실패를 이후의 4624 성공, 로그온 유형, 상태, 출처, 계정 맥락과 대조하세요. 이러한 순서는 공격의 증거가 아니라 조사가 필요한 지표입니다.<sup>[[7]](#references)[[8]](#references)</sup>

#### <span class="translation-source-anchor" id="time-change"></span>시간 변경

이벤트 ID 4616은 시스템 시간 변경을 기록하므로 타임라인 분석을 복잡하게 만들 수 있습니다. 시간 서비스 기록 및 호스트 증거와 비교하세요.<sup>[[13]](#references)</sup>

#### <span class="translation-source-anchor" id="usb-device-tracking"></span>USB 장치 추적

USB 이벤트 ID는 공급자별로 다릅니다. `UserPnp` 20001/20003, `DriverFrameworks-UserMode` 10000/10100, `DeviceSetupManager/Admin` 112를 [SetupAPI](README.md#setupapi) 및 [레지스트리 아티팩트](interesting-windows-registry-keys.md#usb-information)와 연관 지으세요.<sup>[[2]](#references)[[16]](#references)</sup>

#### <span class="translation-source-anchor" id="system-power-events"></span>시스템 전원 이벤트

OS 시작, 종료, 재시작 및 예기치 않은 전원 차단 상황을 파악할 때는 12/13/1074/6008/6009를 사용하고, 6005/6006은 이벤트 로그 서비스의 시작/중지를 나타냅니다.<sup>[[14]](#references)[[15]](#references)</sup>

#### <span class="translation-source-anchor" id="log-deletion"></span>로그 삭제

보안 이벤트 ID 1102는 보안 감사 로그가 지워졌음을 기록하며, 해당 작업을 수행한 계정 및 프로세스와 연관 지어야 합니다.<sup>[[19]](#references)</sup>

## <span class="translation-source-anchor" id="related-windows-artifacts"></span>관련 Windows 아티팩트

파일 시스템, 애플리케이션 및 레지스트리 증거는 [Windows 아티팩트 카탈로그](README.md#choose-by-evidence-type)를 참조하세요.

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [Eric Zimmerman 포렌식 도구](https://ericzimmerman.github.io/#!index.md)
- [2] [SetupAPI 장치 설치 로그 항목](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/setupapi-device-installation-log-entries)
- [3] [이벤트 로그 파일 형식](https://learn.microsoft.com/en-us/windows/win32/eventlog/event-log-file-format)
- [4] [Eventlog 레지스트리 키](https://learn.microsoft.com/en-us/windows/win32/eventlog/eventlog-key)
- [5] [Get-WinEvent](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent?view=powershell-7.5)
- [6] [TimeCreated 이벤트 속성](https://learn.microsoft.com/en-us/windows/win32/wes/eventschema-timecreated-systempropertiestype-element)
- [7] [이벤트 4624](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624)
- [8] [이벤트 4625](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4625)
- [9] [이벤트 4634](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4634)
- [10] [이벤트 4647](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4647)
- [11] [이벤트 4672](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4672)
- [12] [MS-ERREF: NTSTATUS 값](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-erref/596a1078-e883-4972-9bbc-49e60bebca55)
- [13] [이벤트 4616](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4616)
- [14] [시스템 이벤트 로그를 사용하여 예기치 않은 재부팅 문제 해결](https://learn.microsoft.com/en-us/troubleshoot/windows-server/performance/troubleshoot-unexpected-reboots-system-event-logs)
- [15] [진행 중인 종료 문제 해결](https://learn.microsoft.com/en-us/troubleshoot/windows-server/installing-updates-features-roles/troubleshoot-error-shutdown-in-process)
- [16] [Windows 10의 USB 저장 장치 포렌식](https://www.researchgate.net/publication/318514858_USB_Storage_Device_Forensics_for_Windows_10)
- [17] [Windows 로그온 유형 총정리](https://www.alteredsecurity.com/post/fantastic-windows-logon-types-and-where-to-find-credentials-in-them)
- [18] [이벤트 로그 탐색기](https://eventlogxp.com)
- [19] [이벤트 1102](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-1102)

{{#include ../../../banners/hacktricks-training.md}}
