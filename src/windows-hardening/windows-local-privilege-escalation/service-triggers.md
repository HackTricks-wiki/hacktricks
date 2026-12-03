# <span class="translation-source-anchor" id="windows-service-triggers-enumeration-and-abuse"></span>Windows 서비스 트리거: 열거 및 악용

{{#include ../../banners/hacktricks-training.md}}

Windows 서비스 트리거를 사용하면 특정 조건이 발생할 때(예: IP 주소를 사용할 수 있게 되거나, 명명된 파이프 연결이 시도되거나, ETW 이벤트가 게시될 때) 서비스 제어 관리자(SCM)가 서비스를 시작하거나 중지할 수 있습니다. 대상 서비스에 대한 SERVICE_START 권한이 없더라도 해당 서비스의 트리거를 발생시켜 시작할 수 있는 경우가 있습니다.<sup>[[1]](#references)</sup>

이 페이지에서는 공격자에게 유용한 열거 방법과 일반적인 트리거를 간편하게 활성화하는 방법을 다룹니다.

> 팁: 권한이 높은 기본 제공 서비스(예: RemoteRegistry, WebClient/WebDAV, EFS)를 시작하면 새 RPC/명명된 파이프 리스너가 노출되어 추가 악용 경로가 열릴 수 있습니다.

## <span class="translation-source-anchor" id="enumerating-service-triggers"></span>서비스 트리거 열거

- sc.exe(로컬)
  - 서비스의 트리거 나열: `sc.exe qtriggerinfo <ServiceName>`
- 레지스트리(로컬)
  - 트리거는 다음 위치에 있습니다: `HKLM\SYSTEM\CurrentControlSet\Services\<ServiceName>\TriggerInfo`
  - 재귀적으로 덤프: `reg query HKLM\SYSTEM\CurrentControlSet\Services\<ServiceName>\TriggerInfo /s`
- Win32 API(로컬)
  - SERVICE_CONFIG_TRIGGER_INFO (8)를 지정해 QueryServiceConfig2를 호출하면 SERVICE_TRIGGER_INFO를 가져올 수 있습니다.
    - 문서: QueryServiceConfig2[W/A] 및 SERVICE_TRIGGER/SERVICE_TRIGGER_SPECIFIC_DATA<sup>[[2]](#references)</sup>
- MS‑SCMR을 통한 RPC(원격)
  - MS‑SCMR을 사용하면 SCM에 원격으로 쿼리를 보내 트리거 정보를 가져올 수 있습니다. TrustedSec의 Titanis에서 이를 제공합니다: `Scm.exe qtriggers`.
  - Impacket은 msrpc MS-SCMR에 구조체를 정의하고 있으므로, 해당 구조체를 사용해 원격 쿼리를 구현할 수 있습니다.<sup>[[1]](#references)[[3]](#references)[[4]](#references)</sup>
- PowerShell(일괄 열거)
  - `TriggerInfo` 키가 있는 모든 서비스를 빠르게 나열합니다:
    ```powershell
    Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' |
      Where-Object { Test-Path "$($_.PSPath)\TriggerInfo" } |
      ForEach-Object { sc.exe qtriggerinfo $_.PSChildName }
    ```
- PowerShell(프로그래밍 방식)
  - James Forshaw의 `NtObjectManager` 모듈은 `sc.exe` 출력을 긁어오지 않고도 트리거 메타데이터를 구문 분석할 수 있는 `Get-Win32ServiceTrigger`를 제공합니다.

## <span class="translation-source-anchor" id="high-value-trigger-types-and-how-to-activate-them"></span>주요 트리거 유형과 활성화 방법

### <span class="translation-source-anchor" id="network-endpoint-triggers"></span>네트워크 엔드포인트 트리거

이 트리거는 클라이언트가 IPC 엔드포인트에 연결을 시도할 때 서비스를 시작합니다. 클라이언트가 실제로 연결되기 전에 SCM이 서비스를 자동으로 시작하므로 권한이 낮은 사용자에게 유용합니다.<sup>[[1]](#references)</sup>

- 명명된 파이프 트리거
  - 동작: 클라이언트가 \\.\pipe\<PipeName>에 연결을 시도하면 SCM이 서비스를 시작하여 파이프 수신 대기를 시작할 수 있게 합니다.
  - 활성화(PowerShell):
    ```powershell
    $pipe = new-object System.IO.Pipes.NamedPipeClientStream('.', 'PipeNameFromTrigger', [System.IO.Pipes.PipeDirection]::InOut)
    try { $pipe.Connect(1000) } catch {}
    $pipe.Dispose()
    ```
  - 내부 참고: 명명된 파이프 트리거는 등록된 트리거 파이프 이름에 대한 열기 요청을 감시하는 파일 시스템 미니필터인 `npsvctrig.sys`를 기반으로 합니다. 따라서 서비스가 파이프를 만들거나 수신 대기를 시작하기 전에도 열기 요청만으로 서비스를 시작할 수 있습니다.<sup>[[5]](#references)</sup>
  - 참고: 시작 후 악용에 관한 내용은 명명된 파이프 클라이언트 가장을 참조하세요.

- RPC 엔드포인트 트리거(엔드포인트 매퍼)
  - 동작: 서비스와 연결된 인터페이스 UUID를 엔드포인트 매퍼(EPM, TCP/135)에 질의하면 SCM이 서비스를 시작하여 엔드포인트를 등록할 수 있게 합니다.
  - 활성화(Impacket):
    ```bash
    # Queries local EPM; replace UUID with the service interface GUID
    python3 rpcdump.py @127.0.0.1 -uuid <INTERFACE-UUID>
    ```

### <span class="translation-source-anchor" id="custom-etw-triggers"></span>사용자 지정(ETW) 트리거

서비스는 ETW 공급자/이벤트에 연결된 트리거를 등록할 수 있습니다. 추가 필터(키워드/수준/이진 값/문자열)가 구성되어 있지 않으면 해당 공급자의 모든 이벤트가 서비스를 시작합니다.<sup>[[1]](#references)</sup>

- 예(WebClient/WebDAV): 공급자 {22B6D684-FA63-4578-87C9-EFFCBE6643C7}<sup>[[6]](#references)</sup>
  - 트리거 나열: `sc.exe qtriggerinfo webclient`
  - 공급자 등록 여부 확인: `logman query providers | findstr /I 22b6d684-fa63-4578-87c9-effcbe6643c7`
  - 일치하는 이벤트를 발생시키려면 일반적으로 해당 공급자에 이벤트를 기록하는 코드가 필요합니다. 필터가 없으면 어떤 이벤트든 충분합니다.
  - (추가 ETW 필터가 구성되지 않은 경우) 공급자를 작동시키는 최소한의 C 코드 형태:
    ```c
    GUID g = {0x22B6D684,0xFA63,0x4578,{0x87,0xC9,0xEF,0xFC,0xBE,0x66,0x43,0xC7}};
    REGHANDLE h; EVENT_DESCRIPTOR d;
    EventRegister(&g, NULL, NULL, &h);
    EventDescCreate(&d, 1, 0, 0, 4, 0, 0, 0);
    EventWrite(h, &d, 0, NULL);
    EventUnregister(h);
    ```

### <span class="translation-source-anchor" id="group-policy-triggers"></span>그룹 정책 트리거

하위 유형: 컴퓨터/사용자. 해당 정책이 존재하는 도메인 가입 호스트에서는 부팅 시 트리거가 실행됩니다. 변경 사항이 없으면 `gpupdate`만으로는 트리거되지 않지만:<sup>[[1]](#references)</sup>

- 활성화: `gpupdate /force`
  - 관련 정책 유형이 존재하면 이 명령으로 트리거를 안정적으로 발생시켜 서비스를 시작할 수 있습니다.

### <span class="translation-source-anchor" id="ip-address-available"></span>IP 주소 사용 가능

첫 번째 IP 주소를 얻거나 마지막 IP 주소를 잃을 때 실행됩니다. 부팅 시 트리거되는 경우가 많습니다.<sup>[[1]](#references)</sup>

- 활성화: 다시 트리거하려면 연결 상태를 전환합니다. 예:
  ```cmd
  netsh interface set interface name="Ethernet" admin=disabled
  netsh interface set interface name="Ethernet" admin=enabled
  ```

### <span class="translation-source-anchor" id="device-interface-arrival"></span>장치 인터페이스 도착

일치하는 장치 인터페이스가 도착하면 서비스를 시작합니다. 데이터 항목이 지정되지 않으면 트리거 하위 유형 GUID와 일치하는 모든 장치가 트리거를 발생시킵니다. 부팅 시 및 핫 플러그 시 평가됩니다.<sup>[[1]](#references)</sup>

- 활성화: 트리거 하위 유형에 지정된 클래스/하드웨어 ID와 일치하는 장치(물리적 또는 가상)를 연결하거나 삽입합니다.

### <span class="translation-source-anchor" id="domain-join-state"></span>도메인 가입 상태

MSDN의 설명이 혼란스럽지만, 이 설정은 부팅 시 도메인 상태를 평가합니다:<sup>[[1]](#references)</sup>
- DOMAIN_JOIN_GUID → 도메인에 가입된 경우 서비스 시작
- DOMAIN_LEAVE_GUID → 도메인에 가입되어 있지 않은 경우에만 서비스 시작

### <span class="translation-source-anchor" id="system-state-change--wnf-undocumented"></span>시스템 상태 변경 – WNF(문서화되지 않음)

일부 서비스는 문서화되지 않은 WNF 기반 트리거(SERVICE_TRIGGER_TYPE 0x7)를 사용합니다. 활성화하려면 관련 WNF 상태를 게시해야 하며, 구체적인 내용은 상태 이름에 따라 다릅니다. 배경 지식은 Windows Notification Facility 내부 구조를 참고하세요.

### <span class="translation-source-anchor" id="aggregate-service-triggers-undocumented"></span>집계된 서비스 트리거(문서화되지 않음)

Windows 11에서 일부 서비스(예: CDPSvc)에 대해 관찰되었습니다. 집계된 구성은 다음 위치에 저장됩니다.

- HKLM\SYSTEM\CurrentControlSet\Control\ServiceAggregatedEvents

서비스의 Trigger 값은 GUID이며, 해당 GUID를 이름으로 하는 하위 키가 집계된 이벤트를 정의합니다. 구성 요소 이벤트 중 하나라도 트리거되면 서비스가 시작됩니다.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="firewall-port-event-quirks-and-dos-risk"></span>방화벽 포트 이벤트(특이 사항 및 DoS 위험)

특정 포트/프로토콜로 범위를 한정한 트리거가 지정된 포트뿐만 아니라 모든 방화벽 규칙 변경(사용 안 함/삭제/추가)에도 시작되는 것으로 관찰되었습니다. 더 심각한 문제는 프로토콜 없이 포트를 구성하면 재부팅 후 BFE 시작이 손상되어 여러 서비스의 장애로 이어지고 방화벽 관리가 중단될 수 있다는 점입니다. 각별히 주의해서 사용하세요.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="practical-workflow"></span>실제 작업 절차

1) 관심 있는 서비스(RemoteRegistry, WebClient, EFS, …)의 트리거를 열거합니다:
- `sc.exe qtriggerinfo <Service>`
- `reg query HKLM\SYSTEM\CurrentControlSet\Services\<Service>\TriggerInfo /s`

2) 네트워크 엔드포인트 트리거가 있는 경우:
- 명명된 파이프 → \\.\pipe\<PipeName>에 대한 클라이언트 열기를 시도합니다.
- RPC 엔드포인트 → 인터페이스 UUID에 대해 Endpoint Mapper 조회를 수행합니다.

3) ETW 트리거가 있는 경우:
- `sc.exe qtriggerinfo`로 공급자와 필터를 확인합니다. 필터가 없으면 해당 공급자의 모든 이벤트가 서비스를 시작합니다.

4) 그룹 정책/IP/장치/도메인 트리거의 경우:
- 환경 설정을 활용합니다. `gpupdate /force`를 실행하거나, NIC를 껐다 켜거나, 장치를 핫플러그하는 등의 방법을 사용합니다.

## <span class="translation-source-anchor" id="related"></span>관련 항목

- 명명된 파이프 트리거를 통해 권한 있는 서비스를 시작한 후 해당 서비스를 가장할 수 있습니다:

{{#ref}}
named-pipe-client-impersonation.md
{{#endref}}

## <span class="translation-source-anchor" id="quick-command-recap"></span>빠른 명령어 요약

- 트리거 목록(로컬): `sc.exe qtriggerinfo <Service>`
- 레지스트리 보기: `reg query HKLM\SYSTEM\CurrentControlSet\Services\<Service>\TriggerInfo /s`
- Win32 API: `QueryServiceConfig2(..., SERVICE_CONFIG_TRIGGER_INFO, ...)`
- RPC 원격(Titanis): `Scm.exe qtriggers`
- ETW 공급자 확인(WebClient): `logman query providers | findstr /I 22b6d684-fa63-4578-87c9-effcbe6643c7`

## <span class="translation-source-anchor" id="gotchas--operator-notes"></span>주의 사항 / 운영자 참고

- 먼저 `sc.exe qc <Service>`로 서비스 시작 유형을 확인하세요. `DISABLED`인 경우 트리거를 작동시키는 것만으로는 충분하지 않습니다. 먼저 구성을 변경할 방법을 찾아야 합니다.
- 트리거로 시작된 서비스는 유휴 상태가 되면 다시 중지될 수 있습니다. 후속 작업이 수명이 짧은 리스너(RPC/명명된 파이프/WebDAV)에 의존한다면, 트리거를 작동시킨 직후 이를 사용하세요.
- `sc.exe qtriggerinfo`는 문서화되지 않은 모든 트리거 유형을 완전히 인식하지는 못합니다. 최신 Windows 빌드의 집계 트리거는 `HKLM\SYSTEM\CurrentControlSet\Control\ServiceAggregatedEvents`에서 기반 GUID와 구성 이벤트를 확인하세요.

## <span class="translation-source-anchor" id="detection-and-hardening-notes"></span>탐지 및 강화 참고 사항

- 서비스 전체에서 TriggerInfo의 기준 구성을 설정하고 감사하세요. 집계 트리거는 HKLM\SYSTEM\CurrentControlSet\Control\ServiceAggregatedEvents도 검토하세요.
- 권한 있는 서비스 UUID에 대한 의심스러운 EPM 조회와 서비스 시작에 앞서 발생하는 명명된 파이프 연결 시도를 모니터링하세요.
- 서비스 트리거를 수정할 수 있는 사용자를 제한하세요. 트리거 변경 후 예기치 않은 BFE 오류가 발생하면 의심스러운 것으로 간주하세요.

## <span class="translation-source-anchor" id="references"></span>참고 자료
- [1] [Windows 서비스를 트리거하는 방법은 하나가 아니다(TrustedSec)](https://trustedsec.com/blog/theres-more-than-one-way-to-trigger-a-windows-service)
- [2] [QueryServiceConfig2 함수(Win32 API)](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-queryserviceconfig2a)
- [3] [MS-SCMR: 서비스 제어 관리자 원격 프로토콜 – QueryServiceConfig2](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-scmr/705b624a-13de-43cc-b8a2-99573da3635f)
- [4] [TrustedSec Titanis(SCM 트리거 열거)](https://github.com/trustedsec/Titanis)
- [5] [npsvctrig.sys 리버스 엔지니어링 - 명명된 파이프 서비스 트리거(Inbits)](https://inbits-sec.com/posts/npsvctrig-notes/)
- [6] [프로그래밍 방식으로 WebClient 서비스 시작하기(Tyranid)](https://www.tiraniddo.dev/2015/03/starting-webclient-service.html)

{{#include ../../banners/hacktricks-training.md}}
