# <span class="translation-source-anchor" id="windows-kernel-rootkits-and-dkom"></span>Windows 커널 루트킷과 DKOM

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="scope"></span>범위

침해 후 설치되는 임플란트는 서명된 커널 드라이버를 서비스로 로드하고 `IRP_MJ_DEVICE_CONTROL`을 통해 사용자 모드 제어 인터페이스를 제공할 수 있습니다. 드라이버 서명은 Windows가 해당 이미지를 허용한다는 점만 보장합니다. IOCTL 권한 부여, 메모리 작업, 콜백 또는 후크가 안전하다는 의미는 아닙니다. 분석된 루트킷 하나는 정상 작동 중 세 개의 핸들러를 사용했지만 악용 후 사용할 수 있는 추가 프리미티브를 수십 개나 제공했습니다. 따라서 리버스 엔지니어링은 악성코드 추적에서 관찰된 요청만이 아니라 디스패처 전체를 다뤄야 합니다.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="signed-driver-and-ioctl-triage"></span>서명된 드라이버 및 IOCTL 초기 분석

`DriverEntry`에서 시작해 디바이스 객체와 DOS 심볼릭 링크를 기록하고, `MajorFunction[IRP_MJ_DEVICE_CONTROL]` 루틴을 찾은 다음, 핸들러로 이어지는 모든 비교 및 테이블 항목을 매핑합니다. 사용자 모드에서 여는 이름과 드라이버가 실제로 생성하는 이름을 대조합니다. 관찰된 한 연결 흐름은 `\\.\msagent`를 열었지만, 해당 드라이버는 `\Device\ToolTool`과 `\DosDevices\ToolTool`을 생성했습니다. 이 불일치는 다른 샘플이나 구성, 누락된 설정 로직 또는 분석의 불일치를 식별하는 데 도움이 될 수 있습니다.<sup>[[1]](#references)</sup>

입력 구조체를 재구성하기 전에 각 제어 코드를 디코딩합니다.<sup>[[1]](#references)</sup>

```python
def decode_ioctl(code):
    return {
        "device_type": code >> 16,
        "access": (code >> 14) & 3,
        "function": (code >> 2) & 0xfff,
        "method": code & 3,
    }

for code in (0x2220F0, 0x222120, 0x2221E0):
    print(hex(code), decode_ioctl(code))
```

이 세 코드는 각각 `FILE_DEVICE_UNKNOWN`, `FILE_ANY_ACCESS`, `METHOD_BUFFERED`로 디코딩됩니다. 그렇다고 권한이 없는 호출자가 해당 코드에 접근할 수 있음이 **입증되는 것은 아닙니다** . 디바이스 DACL, 생성/열기 디스패치, 요청별 호출자 검사, 예상 버퍼 길이, 내장 포인터, PID 수명 처리도 살펴보고, 핸들러가 호출자가 제공한 PID나 플래그를 신뢰하는지도 확인해야 합니다.<sup>[[1]](#references)</sup>

임플란트가 명령의 일부만 사용하는 경우 나머지 핸들러를 죽은 코드로 치부하지 말고 프리미티브별로 분류합니다. 다기능 드라이버 하나가 다음과 같은 모든 유형을 제공한 사례도 있습니다.<sup>[[1]](#references)</sup>

- **제어/구성:** 루트킷 상태 전환, 보호 대상 경로·프로세스·C2 주소의 추가, 제거, 조회 또는 초기화.
- **프로세스 조작:** PID 종료, 이미지 매핑 해제, `NtCreateThreadEx`를 이용한 주입, 프로세스나 사용자 모듈 숨김/복원, PPL 보호 제거.
- **커널 조작:** 로드된 드라이버의 링크 해제, 알림 콜백 열거/비활성화/복원, 다른 드라이버 수동 매핑, 임의의 커널 주소에 쓰기.
- **객체 조작:** 파일 삭제/복호화, 레지스트리 값 생성 또는 수정.

## <span class="translation-source-anchor" id="manual-kernel-mapping-through-a-vulnerable-signed-driver"></span>취약한 서명 드라이버를 통한 수동 커널 매핑

커널 메모리 읽기/쓰기 기능이 있는 서명된 드라이버는 Windows에 일반 드라이버처럼 이미지를 로드하도록 요청하지 않고도 서명되지 않은 드라이버 이미지의 로더 역할을 할 수 있습니다.<sup>[[2]](#references)[[7]](#references)</sup> LocalStranger 사례는 기존 `\\.\WinNotify` 디바이스를 엽니다. 소스 코드만으로는 권한이 없는 사용자가 임의의 호스트에 드라이버를 설치, 시작 또는 열 수 있다는 사실이 확인되지 않습니다.<sup>[[2]](#references)[[3]](#references)</sup> 매퍼는 이미지 경로를 받아 로드된 커널의 베이스 주소를 조회하고 디바이스의 가상 메모리 읽기/쓰기 IOCTL을 사용합니다.<sup>[[4]](#references)[[9]](#references)[[10]](#references)</sup>

이 읽기/쓰기 접근 권한으로 커널 호출을 수행하기 위해 매퍼는 `MmGetVirtualForPhysical`에서 PTE 베이스 즉시값을 읽고 `NtAddAtom`을 포함하는 페이징 엔트리를 순회합니다.<sup>[[5]](#references)[[7]](#references)</sup> PTE 계산식은 `PteBase + ((VA >> 9) & 0x7FFFFFFFF8)`이며, 코드는 대형 페이지 PDE도 확인합니다.<sup>[[5]](#references)[[7]](#references)</sup> 매퍼는 일시적으로 해당 엔트리를 쓰기 가능하게 만든 뒤 시스템 호출 엔트리를 원하는 커널 함수로 이동하는 점프 명령으로 바꾸고, 사용자 모드 `NtAddAtom` 스텁을 호출한 다음 원래 바이트와 페이지 엔트리를 모두 복원합니다.<sup>[[6]](#references)</sup>

매퍼는 `ExAllocatePool`에 이 호출 경로를 사용하고, PE 섹션과 가져오기 항목 및 재배치 정보를 이미지에 매핑한 다음, 이를 할당된 메모리에 기록하고 진입점을 호출합니다.<sup>[[7]](#references)[[8]](#references)</sup> 이 구현은 x64, 재배치 가능한 PE 이미지만 지원합니다. PTE 기준 주소를 읽을 때도 고정된 `MmGetVirtualForPhysical + 34` 레이아웃을 가정합니다.<sup>[[5]](#references)[[8]](#references)</sup> 이를 독립적인 KASLR 우회 수단이나 HVCI 또는 PatchGuard가 해당 매핑을 허용한다는 증거가 아니라, 빌드에 따라 달라지는 것으로 간주하세요. 독립적인 KASLR 우회 수단이나 HVCI 또는 PatchGuard가 해당 매핑을 허용한다는 증거는 아닙니다.<sup>[[5]](#references)[[8]](#references)</sup> 커널 R/W를 데이터 전용으로 사용하는 방법은 [SYSTEM 토큰 탈취](arbitrary-kernel-rw-token-theft.md)를 참조하세요.

## <span class="translation-source-anchor" id="trusted-process-exemptions"></span>신뢰 프로세스 예외 처리

유용한 설계 패턴으로 PID와 **신뢰됨** 플래그를 등록하는 IOCTL이 있습니다. 그런 다음 파일, 레지스트리, 프로세스 및 스레드 필터가 동일한 신뢰 조회 결과를 참조합니다. 신뢰되지 않는 도구에는 필터링된 열거 결과, 축소된 핸들 권한 또는 `STATUS_ACCESS_DENIED`를 반환하는 한편, 임플란트는 자체 은닉 객체를 계속 업데이트할 수 있습니다. 이를 권한 부여 경계로 간주하고, 항목의 인증 및 동기화 방식과 프로세스 종료 또는 PID 재사용 후 항목 제거 방식을 확인하세요.<sup>[[1]](#references)</sup>

루트킷은 정책을 `REG_MULTI_SZ` 값에 저장하고 파일, 디렉터리, 레지스트리 키, 레지스트리 값, 제외 이미지, 보호 이미지 및 숨김 이미지 목록을 AVL 트리로 구성할 수 있습니다. 분석 중에는 공유 트리의 모든 읽기 및 쓰기를 추적하세요. 함수 이름이 제거되어 있어도 레지스트리 구성, IOCTL, 콜백 및 필터링 로직이 서로 연결되어 있음을 알 수 있습니다.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="dkom-process-and-module-hiding"></span>DKOM을 이용한 프로세스 및 모듈 은닉

### `EPROCESS.ActiveProcessLinks`

`ActiveProcessLinks` 오프셋은 Windows 빌드마다 다릅니다. 버전 차이에 대응하는 루트킷은 알려진 후보 오프셋을 검사한 다음, `EPROCESS`를 검색해 이웃 노드가 후보를 다시 가리키는 일관된 `LIST_ENTRY`를 찾을 수 있습니다. 발견한 오프셋을 저장하고, 이웃의 `Flink`/`Blink`를 다시 연결해 프로세스를 숨긴 뒤, 나중에 해당 항목을 다시 연결할 수 있도록 상태를 보존합니다. 프로세스는 계속 실행되지만 활성 프로세스 목록을 순회하는 열거 도구에서는 보이지 않습니다.<sup>[[1]](#references)</sup>

이는 종료가 아니라 **DKOM**입니다. 탐지 시에는 목록 기반 결과를 풀/객체 검색, 스레드 소유권, 핸들 테이블, 스케줄러 흔적, 커널 메모리 검사 등 독립적인 증거와 비교해야 합니다. 검색에서는 보이지만 정식 목록에는 없는 프로세스는 어느 한쪽의 결과만 보는 것보다 더 의미가 있습니다.<sup>[[1]](#references)</sup>

### `PsLoadedModuleList`

이에 상응하는 모듈 은닉 기법은 `PsLoadedModuleList`에서 대상 항목을 찾아 인접한 `Flink`/`Blink` 포인터를 수정합니다. 드라이버는 계속 매핑되어 실행 가능하지만, 목록을 기반으로 하는 모듈 조회에서는 제외됩니다. 로더 목록을 실행 가능한 커널 매핑, 풀 태그, 디바이스/드라이버 객체, 서비스 키, 콜백 주소, 그리고 목록에 있는 이미지 영역 밖을 가리키는 디스패치 포인터와 비교하세요.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="callback-based-protection-and-cloaking"></span>콜백 기반 보호 및 은닉

루트킷은 문서화된 콜백 프레임워크에 DKOM과 후킹을 결합할 수 있습니다.<sup>[[1]](#references)</sup>

- `ObRegisterCallbacks`의 `PsProcessType` 및 `PsThreadType` 사전 작업 핸들러는 신뢰되지 않는 호출자가 보호 대상에 대한 핸들을 열 때 종료, VM 접근, 복제 또는 스레드 조작에 사용되는 권한을 제거합니다. 콜백의 고도 값을 기록하고 각 콜백 주소가 어느 모듈에 속하는지 확인하세요.
- `PsSetCreateProcessNotifyRoutineEx` 및 `PsSetLoadImageNotifyRoutine`은 프로세스와 이미지가 나타날 때 보호/제외/숨김 프로세스 상태를 유지합니다. 등록 전에 이미 존재했던 객체는 한 번의 프로세스 순회로 보충할 수 있습니다.
- 파일 시스템 미니필터는 설정된 경로에 대한 액세스를 거부합니다. 비정상적인 구현은 `Instances` 키를 만들고, 고도 값을 동적으로 선택한 뒤, `FltRegisterFilter`가 충돌을 보고하면 값을 증가시켜 재시도할 수 있습니다.
- `CmRegisterCallbackEx` 루틴은 열거 결과에서 보호 대상 이름을 숨기고 직접 열기, 이름 변경, 설정 또는 삭제 작업을 거부하는 한편, 등록된 신뢰 프로세스는 예외로 처리할 수 있습니다.

`ObRegisterCallbacks` 등록, 레지스트리 콜백 고도, `fltmc filters` 출력, 서비스 `Instances` 키, 콜백 주소를 연관 지어 분석합니다. 일반 도구가 필터링되고 있다면 오프라인 메모리 이미지나 다른 신뢰할 수 있는 수집 계층에서 이러한 구조를 검사하세요.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="nsiproxy-result-filtering"></span>Nsiproxy 결과 필터링

네트워크 은폐는 `\Driver\Nsiproxy`를 대상으로 할 수 있습니다. `ObReferenceObjectByName`으로 드라이버 객체를 가져오고, 핸들러 포인터를 저장한 뒤 래퍼로 교체한 다음, IOCTL로 관리되는 C2 목록과 일치하는 반환된 IPv4 레코드를 사용자 모드에 전달되기 전에 제거합니다. 필터링된 NSI 데이터를 기반으로 하는 애플리케이션에서는 트래픽이 여전히 존재하는데도 연결이 표시되지 않을 수 있습니다.<sup>[[1]](#references)</sup>

호스트 연결 정보를 패킷 캡처, WFP/ETW 텔레메트리, 커널 메모리의 네트워크 객체와 비교하세요. 또한 `Nsiproxy` 디스패치/핸들러 포인터를 검사하고 각각이 예상된 서명 모듈 내부를 가리키는지 확인하세요. 목록에 없는 매핑을 가리키는 포인터는 네트워크 필터링을 `PsLoadedModuleList` DKOM과 연관 지을 수 있습니다.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="investigation-checklist"></span>조사 체크리스트

가장 강력한 신호는 특정 파일 이름이나 해시 하나가 아니라 계층 간의 불일치입니다. 다음을 연관 지어 분석하세요.<sup>[[1]](#references)</sup>

1. 커널 서비스 생성과, 인증서 연식·게시자·경로가 설치된 제품과 일치하지 않는 서명된 드라이버.
2. 장치 생성, DOS 링크, IOCTL 트래픽. 여기에는 사용자 모드와 커널의 장치 이름 불일치도 포함됩니다.
3. PID 등록 요청 후 다른 프로세스에서 같은 객체를 열거나, 열거하거나, 수정하거나, 삭제하려 할 때 발생하는 실패.
4. 객체/레지스트리/프로세스/이미지 콜백, 미니필터 인스턴스, 그리고 주소가 정상적으로 열거된 드라이버에 속하지 않는 후크.
5. 목록 기반과 스캔 기반의 프로세스, 모듈, 콜백, 네트워크 인벤토리 간 차이.

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [Kaspersky Securelist - HoneyMyte, 서명된 Windows 커널 루트킷으로 CoolClient를 강화](https://securelist.com/honeymyte-coolclient-driver-rootkit/121028)
- [2] [LocalStranger README](https://github.com/nbs32k/LocalStranger/blob/master/README.md)
- [3] [LocalStranger 드라이버 초기화](https://github.com/nbs32k/LocalStranger/blob/master/lsapi/init.c)
- [4] [LocalStranger 매퍼 명령줄](https://github.com/nbs32k/LocalStranger/blob/master/lsmapper/main.cpp)
- [5] [LocalStranger 커널 내보내기 및 PTE 베이스 확인](https://github.com/nbs32k/LocalStranger/blob/master/lsmapper/core/utils.cpp)
- [6] [LocalStranger 커널 호출 트램펄린](https://github.com/nbs32k/LocalStranger/blob/master/lsmapper/mapper/mapper.h)
- [7] [LocalStranger 매퍼 메모리 할당 및 엔트리 호출](https://github.com/nbs32k/LocalStranger/blob/master/lsmapper/mapper/mapper.cpp)
- [8] [LocalStranger PE 매핑](https://github.com/nbs32k/LocalStranger/blob/master/lsmapper/mapper/pe.cpp)
- [9] [LocalStranger 커널 및 시스템 호출 컨텍스트](https://github.com/nbs32k/LocalStranger/blob/master/lsmapper/core/context.cpp)
- [10] [LocalStranger 가상 메모리 IOCTL 래퍼](https://github.com/nbs32k/LocalStranger/blob/master/lsapi/virtual.c)

{{#include ../../banners/hacktricks-training.md}}
