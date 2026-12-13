# <span class="translation-source-anchor" id="mythic"></span>미식

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="what-is-mythic"></span>Mythic이란?

Mythic은 레드팀 활동을 위해 설계된 오픈 소스 모듈형 협업 명령 및 제어(C2) 프레임워크입니다. 운영자는 이를 통해 Windows, Linux, macOS를 비롯한 다양한 운영 체제에서 에이전트(페이로드)를 관리하고 배포할 수 있습니다. Mythic은 여러 운영자가 작업을 수행하고 파일을 처리하며 SOCKS/rpfwd를 관리하고 페이로드를 생성할 수 있는 브라우저 UI를 제공합니다.

단일체형 프레임워크와 달리 Mythic 저장소 자체에는 페이로드 유형이나 C2 프로필이 **포함되어 있지 않습니다** . 에이전트, 래퍼, C2 프로필은 일반적으로 외부 구성 요소로 설치되며 Mythic 코어와 독립적으로 업데이트할 수 있습니다.

### <span class="translation-source-anchor" id="installation"></span>설치

Mythic을 설치하려면 공식 **[Mythic 저장소](https://github.com/its-a-feature/Mythic)** 의 안내를 따르세요. Mythic 디렉터리에서 일반적으로 사용하는 초기 설정 명령은 다음과 같습니다.

```bash
sudo make
sudo ./mythic-cli start
```

Mythic이 이미 실행 중인 경우 `./mythic-cli install github ...`을 사용하여 새 에이전트나 프로필을 추가한 다음 Mythic을 재시작하거나 새 구성 요소만 바로 시작하면 됩니다.

### <span class="translation-source-anchor" id="agents"></span>에이전트

Mythic은 여러 에이전트를 지원합니다. 에이전트는 **침해된 시스템에서 작업을 수행하는 페이로드**입니다. 각 에이전트는 특정 요구에 맞게 조정할 수 있으며 다양한 운영 체제에서 실행할 수 있습니다.

기본적으로 Mythic에는 에이전트가 설치되어 있지 않습니다. 오픈 소스 커뮤니티 에이전트는 [**https://github.com/MythicAgents**](https://github.com/MythicAgents)에 있으며, [**커뮤니티 기능 매트릭스**](https://mythicmeta.github.io/overview/agent_matrix.html)를 참고하면 지원되는 운영 체제, 페이로드 형식, 래퍼, C2 프로필을 빠르게 확인할 수 있습니다.<sup>[[1]](#references)</sup>

해당 조직의 에이전트를 설치하려면 다음 명령을 실행하면 됩니다.

```bash
sudo ./mythic-cli install github https://github.com/MythicAgents/<agent-name>
sudo ./mythic-cli install github https://github.com/MythicAgents/Apollo.git
sudo -E ./mythic-cli install github https://github.com/MythicAgents/Apollo.git
```

비루트 환경에서 설치할 때는 `sudo -E` 형식을 사용하면 편리합니다. Mythic이 이미 실행 중이어도 앞서 나온 명령으로 에이전트를 추가할 수 있습니다.

### <span class="translation-source-anchor" id="c2-profiles"></span>C2 프로필

Mythic의 C2 프로필은 **에이전트가 Mythic 서버와 통신하는 방식**을 정의합니다. 통신 프로토콜, 암호화 방식 및 기타 설정을 지정합니다. Mythic 웹 인터페이스에서 C2 프로필을 만들고 관리할 수 있습니다.

기본적으로 Mythic에는 프로필이 설치되어 있지 않습니다. 하지만 저장소 [**https://github.com/MythicC2Profiles**](https://github.com/MythicC2Profiles)에서 다음 명령을 실행해 프로필을 다운로드할 수 있습니다.

```bash
sudo ./mythic-cli install github https://github.com/MythicC2Profiles/<c2-profile>
sudo ./mythic-cli install github https://github.com/MythicC2Profiles/http
```

현재 운영자가 참고할 만한 프로필:

- [`http`](https://github.com/MythicC2Profiles/http): 기본적인 비동기 GET/POST 트래픽.
- [`httpx`](https://github.com/MythicC2Profiles/httpx): 여러 콜백 도메인, 장애 조치/라운드 로빈 순환, 사용자 지정 헤더/쿼리 매개변수 및 메시지 변환(`base64`, `base64url`, `xor`, `netbios`, `prepend`, `append`) 기능을 제공하는 유연한 HTTP 트래픽입니다. 변환된 메시지는 쿠키, 헤더, 쿼리 매개변수 또는 본문에 배치됩니다.
- [`dynamichttp`](https://github.com/MythicC2Profiles/dynamichttp): 정적 `http` 프로필이 너무 쉽게 식별되는 경우 JSON/TOML을 기반으로 HTTP 메시지 형태를 구성합니다.

### <span class="translation-source-anchor" id="current-platform-notes"></span>현재 플랫폼 관련 참고 사항

- 현재 많은 공개 에이전트와 프로필은 사전 빌드된 원격 컨테이너 이미지로 설치됩니다.
  컴포넌트를 포크하거나 로컬에서 패치했는데도 Mythic이 이전
  동작을 계속 사용한다면, 생성된 `.env` 항목에서 `*_REMOTE_IMAGE`를 확인하세요,
  `*_USE_BUILD_CONTEXT` 및 `*_USE_VOLUME`을 확인하세요. 
  `*_USE_BUILD_CONTEXT="true"`를 활성화하면 보통 Mythic이 원격 이미지를 조용히 재사용하는 대신 로컬 Docker 컨텍스트에서 다시 빌드합니다.
  
- 브라우저 스크립트는 운영자에게 Mythic의 가장 유용한 편의 기능 중 하나입니다
  . 원시 명령 출력을 표, 스크린샷
  뷰어, 다운로드 링크, 검색 링크로 바꾸고 UI에서 후속 작업을 직접 실행하는
  버튼을 만들 수 있습니다. 현재 Mythic 빌드에서는 운영자마다
  자신의 스크립트를 유지하고, 전체 또는 작업별로 켜고 끌 수 있습니다. 에이전트가 일반 텍스트 대신 구조화된 JSON을 반환할 때
  가장 효과적입니다. 반복적인 `ls`, `ps`, 분류 및 파일 브라우저 작업에 특히
  유용합니다.<sup>[[4]](#references)[[6]](#references)</sup>
- 최신 Mythic 빌드는 대화형 태스킹과 Push C2 패턴도 지원합니다
  . 덕분에 PTY/SOCKS/rpfwd를 많이 사용하는
  작업에서 `sleep 0` 폴링의 필요성이 줄어듭니다. 에이전트/프로필이 지원하는 경우, 대화형
  채널을 사용 가능하게 유지하려고 서버에 끊임없이 체크인을 보내는 것보다 보통 오버헤드가 적습니다
  .<sup>[[3]](#references)</sup>
- 현재 3.4 시대의 Mythic 빌더는 오래된 설명에서
  말하는 것보다 컨텍스트를 더 잘 인식합니다. 선택한 OS
  나 다른 빌드 옵션에 따라 빌드 매개변수를 그룹화하거나 숨길 수 있으며, 페이로드 유형은 다음을 지원하는지 선언할 수 있습니다
  한 빌드에서 여러 C2 프로필 또는 동일한 C2의 여러 인스턴스를 사용할 수 있는지 선언할 수 있으며,
  C2 매개변수 편차를 통해 에이전트가 실제로 구현하지 않은 필드를 숨길 수 있습니다
  . `http`, `httpx`, `smb`,
  `tcp`, `websocket`을 번갈아 사용하는 경우 중요합니다. 안전하거나 유효한 빌드 옵션이 더 이상
  고정된 정적 양식이 아니기 때문입니다.<sup>[[5]](#references)</sup>
- 사용자 지정 에이전트/프로필 쌍을 만들면서 Mythic의
  JSON 메시지 형식이나 기본 암호화를 전송 시 사용하고 싶지 않다면
  `translation_container`를 사용하세요. Mythic은 UUID를 제거하고, 암호화된 블롭과
  키 자료를 gRPC를 통해 변환기에 전달한 다음, 에이전트 고유 형식의 바이트를 반환받습니다
  . 전체 서버를 다시 작성하지 않고도 바이너리 프로토콜, 사용자 지정 프레이밍 또는
  에이전트 측 암호화를 지원하는 깔끔한 방법입니다.
- 연결된/P2P 콜백은 태스킹만 전달하는 것이 아니라는 점을 기억하세요. Mythic의
  `get_tasking` 흐름은 응답뿐 아니라 `delegates`, `socks`,
  `rpfwd` 및 `interactive` 데이터도 전달할 수 있습니다. 실제로 하나의 이그레스 콜백이 동일한 폴링 루프에서
  내부 콜백과 피벗 채널을 처리할 수 있습니다. 자식
  에이전트가 자체적으로 주기적 체크인을 수행한다면 `get_delegate_tasks=false`로 설정하여
  부모가 내부 콜백의 대기열 작업을 실수로 가져가지 않도록 하세요.

### <span class="translation-source-anchor" id="wrapper-payloads"></span>래퍼 페이로드

래퍼 페이로드를 사용하면 동일한 에이전트 로직을 유지하면서 전달되거나 저장되는 디스크상의 표현을 바꿀 수 있습니다.

- `service_wrapper`: 다른 페이로드를 Windows 서비스 실행 파일로 변환합니다. 실행 경로에 유효한 서비스 바이너리가 필요한 경우 유용합니다.
- `scarecrow_wrapper`: 호환되는 셸코드를 ScareCrow 로더로 감싸 EXE/DLL/CPL과 같은 로더 기반 출력을 생성합니다.

## [Apollo Agent](https://github.com/MythicAgents/Apollo)

Apollo는 SpecterOps 교육 과정에서 사용하도록 설계된 4.0 .NET Framework 기반의 C#으로 작성된 Windows 에이전트입니다.<sup>[[2]](#references)</sup>

다음 명령으로 설치합니다:

```bash
./mythic-cli install github https://github.com/MythicAgents/Apollo.git
```

### <span class="translation-source-anchor" id="current-buildprofile-notes"></span>현재 빌드/프로필 참고 사항

- Apollo는 현재 `WinExe`, `Shellcode`, `Service`, `Source` 페이로드를 생성할 수 있습니다.
- 일반적으로 많이 사용되는 Apollo 프로필은 `http`, `httpx`, `smb`, `tcp`, `websocket`입니다.
- 도메인 로테이션, 프록시 지원, 사용자 지정 메시지 배치, 메시지 변환이 필요하다면, 이전의 정적 `http` 프로필 대신 대개 더 유연한 옵션인 `httpx`를 선택합니다.
- Apollo는 기능이 가장 충실한 커뮤니티 에이전트 중 하나이며, 현재 브라우저 스크립트, 파일/프로세스 브라우저 보기, 스크린샷, 키로깅, SOCKS, rpfwd, Push C2, P2P 라우팅 등의 Mythic 측 통합 기능을 제공합니다.
- Apollo는 `service_wrapper`, `scarecrow_wrapper`와 같은 래퍼 페이로드를 지원합니다.
- Apollo는 동적 명령 로드를 지원하므로 초기 페이로드를 가볍게 유지하고 나중에 추가 명령이나 Forge 모듈을 로드할 수 있습니다. 모든 포스트 익스플로잇 기능을 첫 빌드에 넣어 컴파일할 필요가 없습니다.
- 셸코드 출력을 생성할 때 Apollo의 현재 빌더는 Donut 형식 선택 항목(`Binary`, `Base64`, `C`, `Ruby`, `Python`, `Powershell`, `C#`, `Hex`)과 Donut 우회 동작(`None`, `Abort on fail`, `Continue on fail`)도 제공합니다. 최종 목표가 셸코드를 `service_wrapper`, `scarecrow_wrapper` 또는 사용자 지정 로더로 다시 감싸는 것이라면 유용합니다.
- `register_file`과 `register_assembly`는 `execute_assembly`, `execute_pe`, `inline_assembly`, `execute_coff`, `powershell_import`, `powerpick`을 위한 스테이징 기본 요소입니다. 현재 Apollo 빌드에서는 스테이징된 아티팩트가 DPAPI로 보호되는 AES256 블롭으로 클라이언트 측에 캐시됩니다.
- `ls` 및 `ps` 결과는 Mythic의 브라우저 스크립트와 파일/프로세스 브라우저에 특히 잘 통합되므로, 협업 작전에서 오퍼레이터의 초기 분류 작업을 눈에 띄게 빠르게 수행할 수 있습니다.
- Apollo의 포크 앤 런 작업은 희생 프로세스 설정을 
  `spawnto_x86` / `spawnto_x64`에서 상속하고, 부모 프로세스 선택은 `ppid`에서 상속한 다음
  현재 선택된 인젝션 기본 요소를 사용합니다. 실제로는
  한 명령에 대한 OPSEC 조정이 `execute_assembly`,
  `powerpick`, `mimikatz`, `pth`, `dcsync`, `execute_pe`, `spawn`에도 동시에
  영향을 주는 경우가 많습니다.
- 현재 문서화된 Apollo 인젝션 백엔드에는 `CreateRemoteThread`,
  `QueueUserAPC`(얼리버드 방식), 그리고 시스템 호출을 통한 `NtCreateThreadEx`가 포함됩니다. 시끄러운 포스트 익스플로잇 작업 전에
  `get_injection_techniques`를 사용하고, 대상이나 실행하려는 명령과
  맞지 않는 기본 요소를 바꿔야 한다면 `set_injection_technique`를 사용하세요.
  
- `blockdlls`는 포스트 익스플로잇
  작업을 위해 생성된 희생 프로세스에만 영향을 줍니다. 기본값인
  일반 `rundll32.exe`보다 의심을 덜 사는 `spawnto_x64` 대상을 함께 사용하면, 어셈블리/PowerShell 위주의 작업을 실행하기 전에
  적용하기 쉬운 Apollo 측 변경 사항 중 하나입니다.

### <span class="translation-source-anchor" id="detection-aware-net-agent-build-pipeline"></span>탐지에 유의한 .NET 에이전트 빌드 파이프라인

탐지를 고려한 Apollo 포크는 마지막에 `obfuscate.exe`를 실행하는 단계가 아니라 **전체 빌드 시스템의 문제**로 다뤄야 합니다. 이 사례 연구는 일반적인 [AV 우회 방법론](av-bypass.md)과 [.NET 검사 도구](../reversing/reversing-tools-basic-methods/README.md)를 보완합니다. 와이어 식별자, IL 메타데이터, 종속성 패키징, 리플렉션, 동적으로 컴파일되는 작업에 대한 변경은 하나의 호환성 경계를 이룹니다.<sup>[[8]](#references)</sup>

#### <span class="translation-source-anchor" id="yara-aware-protocol-mutation"></span>YARA를 고려한 프로토콜 변경

코드를 변경하기 전에 공개된 파일/메모리 규칙을 점검하세요. 예를 들어 Elastic의 `Multi_Trojan_Mythic_4beb7e17` 규칙은 **11개 중 7개** 이상의 Mythic JSON/작업 문자열이 있으면 일치합니다. 여기에는 `task_id`, `post_response`, `c2_profile`, `get_tasking`, `get_delegate_tasks`가 포함됩니다. 필드를 충분히 바꾸면 해당 임계값을 피할 수 있지만, 이것들은 외형상의 기호가 아닌 프로토콜 값입니다. 에이전트와 이에 대응하는 서버/프로필 구현을 함께 변경해야 합니다.<sup>[[7]](#references)[[8]](#references)</sup>

이렇게 해도 정적 기능 집합 하나만 제거됩니다. 체크인 주기, 메시지 형태, 작업/응답 흐름, 런타임 문자열 재구성은 여전히 동작 또는 메모리 지표로 남을 수 있습니다. 따라서 문자열 검사 결과가 깨끗하다는 이유만으로 성공이라고 여기지 말고, 빌드된 아티팩트와 실제로 콜백을 수행한 결과를 모두 검증하세요.<sup>[[8]](#references)</sup>

#### <span class="translation-source-anchor" id="merge-before-applying-global-transforms"></span>전역 변환을 적용하기 전에 병합

Costura 같은 도구로 리소스를 임베드하면 동반 어셈블리가 압축된 리소스로 남습니다. 따라서 외부 모듈만 검사하는 난독화 도구는 해당 어셈블리의 형식 이름과 메타데이터를 놓칩니다. 각 DLL을 개별적으로 난독화하면 어셈블리 간 계약에 서로 호환되지 않는 이름이 할당될 수도 있습니다. 먼저 IL 수준에서 빌드 출력을 병합한 다음(예: [ILRepack](https://github.com/gluck/il-repack) 사용), 결과 모듈에 하나의 이름 변경 맵을 적용합니다.<sup>[[8]](#references)</sup>

```text
agent.exe + dependency DLLs
          -> ILRepack -> merged.exe
          -> dnlib IL/metadata transforms
          -> AsmResolver PE/resource patching
          -> final payload
```

사용자 지정 패스에서는 관리형 IL/메타데이터 변환에 [dnlib](https://github.com/0xd4d/dnlib)를, 쓰기 후 PE/리소스 패치에 [AsmResolver](https://github.com/Washi1337/AsmResolver)를 사용할 수 있습니다. 사례 연구에서는 대상 `ldstr` 명령이 새로운 16바이트 롤링 XOR 키를 사용하는 정수 토큰/복호화기 호출로 바뀌었으며, 기호와 네임스페이스는 짧은 순차 식별자 대신 그럴듯한 엔터프라이즈 스타일 이름으로 매핑되었습니다. 다른 패스에서는 일부 컴파일러/디버거 특성을 제거하고, 병합/임베딩 참조를 삭제하고, 리소스 이름을 바꾸고, 버전 정보를 패치했습니다. 독립 빌드마다 이름, 데드 코드, 암호화 재료를 새로 초기화하세요. 암호문을 바꾸면 안정적인 바이트는 사라지지만, 안정적인 복호화기나 식별 가능한 변환 패턴 자체가 시그니처가 될 수 있습니다.<sup>[[8]](#references)</sup>

#### <span class="translation-source-anchor" id="keep-dynamic-tasks-synchronized-with-the-payload"></span>동적 작업을 페이로드와 동기화

Apollo는 작업 소스를 서버 측에서 컴파일하고 DLL 바이트를 전송한 다음 `Assembly.Load()`로 로드할 수 있습니다. 기본 에이전트의 공개 형식 이름을 바꾸면 원래 API를 기준으로 컴파일된 후속 작업은 더 이상 확인되지 않습니다. 내보낸 이름 변경 맵을 페이로드별 ABI 산출물로 취급하세요:<sup>[[8]](#references)</sup>

1. 맵과 형식 컨텍스트를 정확한 페이로드/빌드 식별자에 연결합니다.
2. 각 작업 빌드에서 해당 맵을 가져와 임시 소스 트리를 다시 작성합니다.
3. 확인된 네임스페이스, 형식, 중첩/제네릭 형식, 필드, 속성 참조만 다시 작성한 다음 난독화된 병합 어셈블리를 기준으로 컴파일합니다.
4. 맵이 없거나 일치하지 않으면 작업을 전달하기 전에 거부하고, 컴파일 후 초기화 테스트를 실행합니다.

식별자가 문자열, 지역 선언, 멤버 액세스, 프레임워크 형식 또는 관련 없는 네임스페이스에도 나타날 수 있으므로 전역 치환은 안전하지 않습니다. 텍스트/정규식 재작성기를 계속 사용한다면 이러한 컨텍스트를 명시적으로 보호하고, 맵 스키마나 이름 변경 패스가 바뀔 때마다 회귀 테스트를 실행하세요.<sup>[[8]](#references)</sup>

#### <span class="translation-source-anchor" id="make-reflection-contracts-namespace-independent"></span>리플렉션 계약을 네임스페이스에 종속되지 않게 만들기

`t.FullName.StartsWith("Tasks.")`를 확인하는 검색 코드는 네임스페이스에 필수적인 역할을 부여하므로 네임스페이스를 재매핑한 뒤 실패합니다. 대신 안정적인 형식 관계를 기준으로 검색하되, 디스패치에 여전히 `t.Name`을 사용한다면 명령 클래스 이름은 유지하세요:<sup>[[8]](#references)</sup>

```csharp
foreach (Type t in _tasksAsm.GetExportedTypes())
{
    if (t.IsSubclassOf(typeof(Tasking)) && !t.IsAbstract)
        _loadedTaskTypes[t.Name] = t;
}
```

이름을 바꾸면 안 되는 리플렉션 대상 이름, 직렬화기 필드, 진입점, 어셈블리 간 API의 명시적인 허용 목록을 유지합니다. 마지막으로 결과물을 ILSpy/dnSpy로 디컴파일하고, 파일 및 메모리 표현을 모두 검사한 뒤, EDR 실험 환경에서 모든 명령/로더 경로를 실행합니다. 정상적으로 시작되는 빌드에도 이름 변경으로 인해 작동하지 않는 작업이나 실행 후에야 탐지되는 동작이 포함될 수 있습니다.<sup>[[8]](#references)</sup>

이 에이전트에는 명령이 많아 Cobalt Strike의 Beacon과 매우 비슷하지만 몇 가지 기능이 더 있습니다. 지원 기능은 다음과 같습니다:

### <span class="translation-source-anchor" id="common-actions"></span>일반적인 작업

- `cat`: 파일 내용을 출력합니다.
- `cd`: 현재 작업 디렉터리를 변경합니다.
- `cp`: 한 위치에서 다른 위치로 파일 복사
- `ls`: 현재 디렉터리 또는 지정된 경로의 파일과 디렉터리 목록 표시
- `ifconfig`: 네트워크 어댑터 및 인터페이스 정보 가져오기
- `netstat`: TCP 및 UDP 연결 정보 가져오기
- `pwd`: 현재 작업 디렉터리 출력
- `ps`: 대상 시스템에서 실행 중인 프로세스 목록 표시(추가 정보 포함)
- `jobs`: 장시간 실행되는 작업과 관련된 모든 실행 중 작업 목록 표시
- `download`: 대상 시스템에서 로컬 머신으로 파일 다운로드
- `upload`: 로컬 컴퓨터에서 대상 시스템으로 파일 업로드
- `reg_query`: 대상 시스템의 레지스트리 키 및 값 조회
- `reg_write_value`: 지정된 레지스트리 키에 새 값 쓰기
- `sleep`: 에이전트의 대기 간격 변경. 이 간격은 Mythic 서버에 체크인하는 빈도를 결정합니다.
- 그 밖에도 많은 명령이 있습니다. 사용 가능한 명령의 전체 목록을 보려면 `help`를 사용하세요.

### <span class="translation-source-anchor" id="privilege-escalation"></span>권한 상승

- `getprivs`: 현재 스레드 토큰에서 가능한 한 많은 권한 활성화
- `getsystem`: winlogon에 대한 핸들을 열고 토큰을 복제하여 권한을 효과적으로 SYSTEM 수준까지 상승
- `make_token`: 새 로그온 세션을 만들고 에이전트에 적용하여 다른 사용자를 가장할 수 있도록 함
- `steal_token`: 다른 프로세스의 기본 토큰을 탈취하여 에이전트가 해당 프로세스 사용자를 가장할 수 있도록 함
- `pth`: 해시 전달(Pass-the-Hash) 공격. 일반 텍스트 암호 없이 사용자의 NTLM 해시로 인증할 수 있도록 함
- `mimikatz`: Mimikatz 명령을 실행하여 메모리 또는 SAM 데이터베이스에서 자격 증명, 해시 및 기타 민감한 정보 추출
- `rev2self`: 에이전트의 토큰을 기본 토큰으로 되돌려 권한을 원래 수준으로 낮춤
- `ppid`: 새 부모 프로세스 ID를 지정하여 사후 침투 작업의 부모 프로세스 변경. 작업 실행 컨텍스트를 더 세밀하게 제어할 수 있음
- `printspoofer`: PrintSpoofer 명령을 실행하여 인쇄 스풀러 보안 조치를 우회하고 권한 상승 또는 코드 실행을 수행
- `dcsync`: 사용자의 Kerberos 키를 로컬 머신에 동기화하여 오프라인 암호 크래킹이나 추가 공격을 수행할 수 있습니다.
- `ticket_cache_add`: Kerberos 티켓을 현재 로그온 세션이나 지정된 세션에 추가하여 티켓을 재사용하거나 가장할 수 있습니다.

### <span class="translation-source-anchor" id="process-execution"></span>프로세스 실행

- `assembly_inject`: 원격 프로세스에 .NET 어셈블리 로더를 주입합니다.
- `blockdlls`: 악용 후 작업에 Microsoft 서명이 없는 DLL이 로드되지 않도록 차단합니다.
- `execute_assembly`: 에이전트 컨텍스트에서 .NET 어셈블리를 실행합니다.
- `execute_coff`: COFF 파일을 메모리에서 실행하여 컴파일된 코드를 메모리 내에서 실행할 수 있습니다.
- `execute_pe`: 관리되지 않는 실행 파일(PE)을 실행합니다.
- `keylog_inject`: 키로거를 다른 프로세스에 주입하고 키 입력을 Mythic의 키로그 화면으로 스트리밍합니다.
- `screenshot` / `screenshot_inject`: 현재 데스크톱을 직접 캡처하거나
  대상 프로세스/세션에 스크린샷 어셈블리를 주입해 캡처합니다.
- `get_injection_techniques`: 사용 가능한 주입 기법과 현재 선택된 기법을 표시합니다.
- `inline_assembly`: 일회용 AppDomain에서 .NET 어셈블리를 실행하여 에이전트의 기본 프로세스에 영향을 주지 않고 코드를 임시로 실행할 수 있습니다.
- `register_assembly`: 나중에 실행할 .NET 어셈블리를 등록합니다.
- `register_file`: 나중에 `execute_*` 또는 PowerShell 작업에 사용할 파일을 에이전트 캐시에 등록합니다.
- `run`: 시스템의 PATH를 사용해 실행 파일을 찾아 대상 시스템에서 실행합니다.
- `set_injection_technique`: 악용 후 작업에서 사용하는 주입 프리미티브를 변경합니다.
- `shinject`: 셸코드를 원격 프로세스에 주입하여 임의의 코드를 메모리 내에서 실행할 수 있습니다.
- `inject`: 에이전트 셸코드를 원격 프로세스에 주입하여 에이전트 코드를 메모리 내에서 실행할 수 있습니다.
- `spawn`: 지정된 실행 파일에서 새 에이전트 세션을 생성하여 새 프로세스에서 셸코드를 실행할 수 있습니다.
- `spawnto_x64` 및 `spawnto_x86`: 매개변수 없이 실행되어 탐지될 가능성이 큰 `rundll32.exe` 대신, 지정된 경로의 실행 파일을 악용 후 작업에서 사용할 기본 바이너리로 설정합니다.

### <span class="translation-source-anchor" id="mythic-forge"></span>미식 포지

이를 통해 Mythic Forge에서 **COFF/BOF 파일을 로드**할 수 있습니다. Mythic Forge는 대상 시스템에서 실행할 수 있는 사전 컴파일된 페이로드와 도구의 저장소입니다. 로드할 수 있는 명령을 모두 사용하면 현재 에이전트 프로세스에서 BOF로 실행하여 일반적인 작업을 수행할 수 있습니다(대개 별도의 프로세스를 생성하는 것보다 OPSEC 측면에서 유리합니다).

다음 명령으로 설치를 시작하세요:

```bash
./mythic-cli install github https://github.com/MythicAgents/forge.git
```

그런 다음 `forge_collections`를 사용해 Mythic Forge의 COFF/BOF 모듈을 표시하고, 이를 선택해 실행을 위해 에이전트 메모리에 로드합니다. 기본적으로 다음 2개의 컬렉션이 Apollo에 추가됩니다:

- `forge_collections {"collectionName":"SharpCollection"}`
- `forge_collections {"collectionName":"SliverArmory"}`

모듈을 로드하면 `forge_bof_sa-whoami` 또는 `forge_bof_sa-netuser`와 같은 명령이 목록에 추가로 표시됩니다.

BOF의 경우 Forge는 단순히 하나의 평범한 인수 문자열만 **전달하는 것이 아니라는 점**을 기억하세요
 . Apollo로 전달하는 방식이 다릅니다. BOF 매개변수를 Mythic의 형식화된 배열 형식으로 매핑한 다음
 Apollo의 `execute_coff` 흐름으로 전달합니다. Forge에서 로드한 BOF가
 이상하게 작동한다면, 입력한 명령줄만 확인하지 말고 예상되는 BOF 인수 유형과 진입점도 확인하세요
 . 또한 Apollo의 최신 BOF 로더는 훨씬 이전의 2.3.1 버전 빌드와 비교해
 인수 처리 방식이 바뀌었으므로, 오래된 BOF나
 컬렉션은 마샬링 요구 사항의 변경만으로도 실패할 수 있다는 점에 유의하세요.

### <span class="translation-source-anchor" id="powershell--scripting-execution"></span>PowerShell 및 스크립트 실행

- `powershell_import`: 나중에 실행할 수 있도록 새 PowerShell 스크립트(.ps1)를 에이전트 캐시에 가져옵니다.
- `powershell`: 에이전트 컨텍스트에서 PowerShell 명령을 실행하여 고급 스크립팅과 자동화를 지원합니다.
- `powerpick`: PowerShell 로더 어셈블리를 희생 프로세스에 삽입하고 PowerShell 명령을 실행합니다(PowerShell 로깅 없이).
- `psinject`: 지정된 프로세스에서 PowerShell을 실행하여 다른 프로세스의 컨텍스트에서 스크립트를 선택적으로 실행할 수 있습니다.
- `shell`: cmd.exe에서 명령을 실행하는 것과 유사하게 에이전트 컨텍스트에서 셸 명령을 실행합니다.

### <span class="translation-source-anchor" id="lateral-movement"></span>측면 이동

- `jump_psexec`: 먼저 Apollo 에이전트 실행 파일(apollo.exe)을 복사한 다음 실행하여 PsExec 기법으로 새 호스트로 측면 이동합니다.
- `jump_wmi`: 먼저 Apollo 에이전트 실행 파일(apollo.exe)을 복사한 다음 실행하여 WMI 기법으로 새 호스트로 측면 이동합니다.
- `link` 및 `unlink`: 콜백 간에 P2P 링크(예: SMB/TCP를 통한 링크)를 만들고 해제합니다.
- `wmiexecute`: 가장을 위한 선택적 자격 증명을 사용해 WMI로 로컬 시스템 또는 지정된 원격 시스템에서 명령을 실행합니다.
- `net_dclist`: 지정된 도메인의 도메인 컨트롤러 목록을 가져옵니다. 측면 이동의 잠재적 표적을 식별하는 데 유용합니다.
- `net_localgroup`: 컴퓨터를 지정하지 않으면 localhost를 기본값으로 하여 지정된 컴퓨터의 로컬 그룹을 나열합니다.
- `net_localgroup_member`: 로컬 또는 원격 컴퓨터에서 지정된 그룹의 로컬 그룹 구성원 정보를 가져와 특정 그룹의 사용자를 열거할 수 있습니다.
- `net_shares`: 지정된 컴퓨터의 원격 공유 및 접근 가능 여부를 나열합니다. 측면 이동의 잠재적 표적을 식별하는 데 유용합니다.
- `socks`: 대상 네트워크에서 SOCKS 5 호환 프록시를 활성화하여 침해된 호스트를 통해 트래픽을 터널링할 수 있습니다. proxychains 같은 도구와 호환됩니다.
- `rpfwd`: 대상 호스트의 지정된 포트에서 수신 대기한 뒤 Mythic을 통해 원격 IP와 포트로 트래픽을 전달하여 대상 네트워크의 서비스에 원격으로 액세스할 수 있습니다.
- `listpipes`: 로컬 시스템의 모든 명명된 파이프를 나열합니다. IPC 메커니즘과 상호 작용하여 측면 이동이나 권한 상승을 수행할 때 유용할 수 있습니다.

`jump_wmi` 또는 `wmiexecute`의 하위 수준 WMI 실행 프리미티브에 대해서는 [WmiExec](lateral-movement/wmiexec.md)를 참고하세요. 더 폭넓은 피벗 패턴은 [터널링 및 포트 포워딩](../generic-hacking/tunneling-and-port-forwarding.md)을 참고하세요.

### <span class="translation-source-anchor" id="miscellaneous-commands"></span>기타 명령
- `help`: 특정 명령에 대한 자세한 정보나 에이전트에서 사용할 수 있는 모든 명령에 대한 일반 정보를 표시합니다.
- `clear`: 작업을 '초기화됨'으로 표시하여 에이전트가 가져가지 못하게 합니다. `all`을 지정하면 모든 작업을 초기화하고, `task Num`을 지정하면 특정 작업을 초기화할 수 있습니다.  


## <span class="translation-source-anchor" id="poseidon-agent"></span>[Poseidon 에이전트](https://github.com/MythicAgents/poseidon)

Poseidon은 **Linux 및 macOS** 실행 파일로 컴파일되는 Golang 에이전트입니다.

```bash
./mythic-cli install github https://github.com/MythicAgents/poseidon.git
```

### <span class="translation-source-anchor" id="current-buildprofile-notes-1"></span>현재 빌드/프로필 참고 사항

- 현재 Poseidon 빌드는 `x86_64`와 `arm64` 모두에서 Linux와 macOS를 대상으로 합니다.
- 지원되는 출력 형식에는 네이티브 실행 파일과 `dylib` 및 `so` 같은 공유 라이브러리 형식의 출력이 포함됩니다.
- Poseidon은 `http`, `websocket`, `tcp`, `dynamichttp`를 지원하며, 현재 빌더는 `egress_order` 및 장애 조치 임계값 같은 다중 이그레스 설정을 제공합니다.
- 현재 Poseidon의 기능 메타데이터에는 브라우저 스크립트, 파일/프로세스 브라우저 통합, 대화형 태스킹, 키로깅, 스크린샷, Push C2, SOCKS, rpfwd, P2P도 명시되어 있어, 단순한 원격 셸이 아니라 실제 Linux/macOS 피벗 노드로 활용할 수 있습니다.
- 더 깔끔한 네트워크 동작이나 추가적인 Go 바이너리 난독화가 필요한 경우 `proxy_bypass` 및 `garble` 같은 빌드 시 옵션을 확인해 볼 만합니다.
- `pty`는 Linux/macOS
  운영에 유용한 최신 편의 명령 중 하나입니다. 대화형 PTY를 열고 Mythic 측
  포트를 노출해, 이전의 `sleep 0`에 의존하지 않고도 보다 완전한 터미널 상호작용을 지원합니다.
  + SOCKS 우회 방법.
- Poseidon의 최신 문서는 macOS 중심
  트레이드크래프트 측면에서 특히 흥미롭습니다. `jxa`는 JavaScript for Automation을 메모리에서 실행하고,
  `screencapture`는 로그인된 데스크톱 화면을 캡처하며, `clipboard_monitor`는
  페이스트보드 변경 사항을 스트리밍하고, `execute_library`는 로컬 dylib를 로드해 그 안의
  함수를 호출하며, `libinject`는 원격 프로세스가 디스크에 있는
  dylib를 로드하도록 강제합니다.
- 장시간 실행되는 작업의 경우, Poseidon은 포스트 익스플로잇 작업을
  강제로 종료할 수 있는 방식이 아니라 협력적으로 동작하는 고루틴/스레드에서 실행한다는 점을 기억하세요. 문서에는 현재 내장 에이전트
  난독화 기능이 없다고 명시되어 있으므로, 난독화가 강력한 상용 임플란트보다 빌드/프로필 수준의 트레이드크래프트가 더 중요합니다.

Mythic 기반 작전, JAMF 악용 또는 MDM을 C2로 활용하는 아이디어 등 macOS 관련 트레이드크래프트는 [macOS 레드팀 활동](../macos-hardening/macos-red-teaming/README.md)을 참고하세요.

Linux 또는 macOS에서 사용하면 몇 가지 흥미로운 명령을 사용할 수 있습니다.

### <span class="translation-source-anchor" id="common-actions-1"></span>일반적인 작업

- `cat`: 파일 내용을 출력합니다.
- `cd`: 현재 작업 디렉터리를 변경합니다.
- `chmod`: 파일 권한을 변경합니다.
- `config`: 현재 구성 및 호스트 정보 보기
- `cp`: 한 위치에서 다른 위치로 파일 복사
- `curl`: 선택적 헤더와 메서드를 사용해 단일 웹 요청 실행
- `upload`: 대상에 파일 업로드
- `download`: 대상 시스템에서 로컬 머신으로 파일 다운로드
- 그 밖에도 다양한 기능 제공

### <span class="translation-source-anchor" id="search-sensitive-information"></span>민감한 정보 검색

- `triagedirectory`: 호스트의 디렉터리에서 민감한 파일이나 자격 증명 등 주목할 만한 파일 찾기.
- `getenv`: 현재 환경 변수 모두 가져오기.

### <span class="translation-source-anchor" id="macos-specific-tradecraft"></span>macOS 전용 트레이드크래프트

- `jxa`: `OSAScript`를 통해 메모리 내에서 JavaScript for Automation 실행. 별도의 스크립트 파일을 남기지 않고 macOS 기본 기능을 활용해 사후 침투 작업을 수행할 때 유용합니다.
- `clipboard_monitor`: 클립보드를 폴링하고 변경 사항을 Mythic에 보고합니다. 복사·붙여넣기에 의존하는 자격 증명/토큰 탈취 작업에 유용합니다.
- `screencapture`: macOS에서 사용자의 데스크톱 화면 캡처.
- `execute_library`: 디스크에서 dylib를 로드하고 지정된 내보내기 함수를 호출.
- `libinject`: 다른 macOS 프로세스가 디스크에서 dylib를 로드하도록 강제하는 셸코드 스텁 주입.
- `persist_launchd`: 에이전트에서 직접 LaunchAgent / LaunchDaemon 지속성 생성.

### <span class="translation-source-anchor" id="move-laterally"></span>측면 이동

- `ssh`: 지정된 자격 증명을 사용해 호스트에 SSH로 접속하고 ssh를 실행하지 않은 채 PTY 열기.
- `sshauth`: 지정된 자격 증명을 사용해 지정된 호스트에 SSH로 접속합니다. 이를 사용해 SSH를 통해 원격 호스트에서 특정 명령을 실행하거나 파일을 SCP로 전송할 수도 있습니다.
- `link_tcp`: TCP를 통해 다른 에이전트에 연결하여 에이전트 간 직접 통신을 지원.
- `link_webshell`: webshell P2P 프로필을 사용해 에이전트에 연결하여 해당 에이전트의 웹 인터페이스에 원격으로 액세스.
- `rpfwd`: 리버스 포트 포워딩을 시작하거나 중지하여 대상 네트워크의 서비스에 원격으로 액세스.
- `socks`: 대상 네트워크에서 SOCKS5 프록시를 시작하거나 중지하여 침해된 호스트를 통해 트래픽을 터널링합니다. proxychains와 같은 도구와 호환됩니다.
- `portscan`: 호스트에서 열린 포트를 검색합니다. 측면 이동이나 추가 공격의 잠재적 대상을 식별하는 데 유용합니다.

### <span class="translation-source-anchor" id="process-execution-1"></span>프로세스 실행

- `shell`: /bin/sh를 통해 단일 셸 명령을 실행하여 대상 시스템에서 명령을 직접 실행할 수 있습니다.
- `run`: 디스크에서 인수를 사용해 명령을 실행하여 대상 시스템에서 바이너리 또는 스크립트를 실행할 수 있습니다.
- `pty`: 대화형 PTY를 열어 대상 시스템의 셸과 직접 상호작용할 수 있습니다.

## <span class="translation-source-anchor" id="sage-supervised-tasking-through-mythic"></span>Sage: Mythic을 통한 감독형 작업 실행

[Sage](https://github.com/MythicAgents/sage)는 Mythic 채팅 컨테이너이며, 임플란트나 초기 접근 도구가 아닙니다. Mythic v4.0.15 이상과 모델 제공업체 자격 증명 또는 OpenAI 호환 엔드포인트가 필요합니다. 대상에 대한 작업에는 활성 페이로드 콜백도 필요합니다. Mythic 디렉터리에서 Sage를 설치하고, `Sage` 모델로 채팅 채널을 만든 다음 모델과 자격 증명을 구성하세요. 읽기 전용 `conversation` 모드에서 시작하고, 작업 실행을 승인할 준비가 되었을 때만 `supervised`로 전환하세요.<sup>[[9]](#references)[[10]](#references)</sup>

```bash
sudo ./mythic-cli install github https://github.com/MythicAgents/sage
```

승인된 목표 중심 AD 작업에는 다음 워크플로를 사용하세요.<sup>[[9]](#references)[[10]](#references)[[11]](#references)</sup>

1. 대상 콜백이 활성 상태인지 확인하세요. Sage에서 [공격 경로](active-directory-methodology/bloodhound.md)를 조회해야 한다면 BloodHound를 연결하세요. 감독형 채팅은 BloodHound 없이도 사용할 수 있습니다. `collect-graph` 기능은 콜백을 통해 디렉터리 데이터를 수집해 BloodHound로 가져오지만, 자동 수집에는 지원되는 페이로드 프로필이 필요합니다. 문서화된 프로필은 Apollo와 Merlin이며, 실제 환경에서 검증된 것은 Apollo뿐입니다.
2. 채널을 `supervised`로 설정하고 `/goal <scoped objective>`를 사용해 요청 간에도 목표를 유지하세요. 직접 작업을 실행하려면 Mythic 승인 카드에서 콜백, 명령 및 인수를 검토하세요. 기능 카드 하나로 여러 Mythic 작업을 승인할 수 있으므로, 수락하기 전에 적용 범위를 확인하세요. 거부를 선택하면 해당 작업을 건너뛰고, 응답을 선택하면 새로운 제안에 대한 지침을 제공합니다.
3. 각 단계 후 `/state`를 확인하세요. Sage는 검증기가 기능의 달성을 Mythic 작업 출력, 파일, 자격 증명 또는 콜백 기록이나 페이로드가 수집한 BloodHound 데이터와 연결할 수 있을 때만 해당 기능을 달성한 것으로 기록합니다. 대기 중인 항목은 이후 기능의 선행 조건을 충족하지 않습니다. 승인된 작업이 확인된 출력 없이 대기 제한 시간에 도달하면 재시도를 승인하기 전에 Mythic 작업 ID를 확인하세요. 결과는 여전히 알 수 없습니다.

Sage는 직접 작업에 고정된 페이로드를 요구하는 대신 Mythic에서 설치된 에이전트와 해당 에이전트의 명령 스키마를 검색합니다. 제안된 명령을 콜백에 로드된 명령 및 매개변수 스키마와 대조해 확인합니다. 자동화된 기능은 여전히 페이로드별 어댑터에 의존합니다. 명령을 찾았다고 해서 모든 기능이 해당 에이전트에서 작동한다는 뜻은 아닙니다.<sup>[[9]](#references)[[10]](#references)</sup> 스키마 또는 등록된 파일 바인딩이 변경되면 새로운 승인을 받기 위해 직접 작업이 중단됩니다. 채널 토큰에는 해당하는 Mythic 범위도 필요합니다(예: 작업 지시에는 `task.write`). 그렇지 않으면 해당 도구가 비활성화됩니다.<sup>[[9]](#references)[[11]](#references)</sup>

Sage의 기능 계층은 관찰된 Mythic 및 BloodHound 상태를 바탕으로 작업을 선택하고, 검증 후에만 효과를 기록합니다. `gpo-controlled-system-exec`, `adcs-esc-certificate-enroll`, `dcsync-account` 기능을 사용하려면 여전히 관련 액세스 권한이 필요하며, 이 기능들이 기반이 되는 [GPO 악용](active-directory-methodology/acl-persistence-abuse/#sharpgpoabuse---abuse-gpo), [AD CS](active-directory-methodology/ad-certificates.md) 또는 [DCSync](active-directory-methodology/dcsync.md)의 필수 조건을 대신하지는 않습니다.<sup>[[9]](#references)[[11]](#references)</sup>

도구를 사용하는 작업의 경우 승인된 바이너리를 Sage의 `Payload_Type/sage/tools/` 드롭 영역에 배치합니다. `/tools staged`를 입력하면 사용 가능한 파일을 확인할 수 있습니다. 감독 모드에서 Sage는 별도의 승인 카드 없이 `file.write`를 사용해 Mythic의 작업 파일 저장소에 누락된 파일을 준비할 수 있습니다. 이 작업은 콜백에 파일을 업로드하거나 대상에서 실행하지 않습니다. 이후 콜백 작업에는 승인이 필요합니다.<sup>[[9]](#references)[[11]](#references)</sup>

`auto` 모드에서는 작업별 승인이 필요하지 않으며, GOAD 실습 환경에서만 테스트되었습니다. `supervised` 모드에서는 채널 목표를 설정해도 승인이 **필요합니다** .<sup>[[9]](#references)[[10]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [Mythic 커뮤니티 에이전트 기능 매트릭스](https://mythicmeta.github.io/overview/agent_matrix.html)
- [2] [Apollo README](https://github.com/MythicAgents/Apollo/blob/master/README.md)
- [3] [Mythic v3.2 주요 사항: 대화형 작업 지시, 푸시 C2, 동적 파일 브라우저](https://posts.specterops.io/mythic-v3-2-highlights-interactive-tasking-push-c2-and-dynamic-file-browser-7035065e2b3d)
- [4] [브라우저 스크립트 - Mythic 문서](https://docs.mythic-c2.net/operational-pieces/browser-scripts)
- [5] [Mythic 3.3->3.4 업데이트](https://docs.mythic-c2.net/updating/mythic-3.3-greater-than-3.4-updates)
- [6] [Mythic의 숨은 보석으로 레드팀 작전 혁신하기: 브라우저 스크립팅](https://specterops.io/blog/2025/08/21/transforming-red-team-ops-with-mythics-hidden-gems-browser-scripting/)
- [7] [Elastic 보호 기능 아티팩트: Multi_Trojan_Mythic YARA 규칙](https://github.com/elastic/protections-artifacts/blob/main/yara/rules/Multi_Trojan_Mythic.yar)
- [8] [포크에서 프레임워크로: Apollo 수정이 에이전트 침투에 대해 알려준 것](https://bishopfox.com/blog/from-fork-to-framework-what-modifying-apollo-taught-us-about-agent-invasion)
- [9] [Sage README](https://github.com/MythicAgents/sage)
- [10] [Mythic에 내장된 침해 가정 작전을 위한 AI, Sage](https://specterops.io/blog/2026/11/10/sage-ai-for-assumed-breach-operations-built-into-mythic/)
- [11] [Sage 도구 및 기능 참고 자료](https://github.com/MythicAgents/sage/blob/main/docs/reference/TOOLS_AND_CAPABILITIES.md)
