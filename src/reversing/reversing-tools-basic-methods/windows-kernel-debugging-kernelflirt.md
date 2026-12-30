# <span class="translation-source-anchor" id="windows-kernel-debugging-with-kernelflirt"></span>KernelFlirt를 이용한 Windows 커널 디버깅

{{#include ../../banners/hacktricks-training.md}}

KernelFlirt는 통제된 리버스 엔지니어링 실습실용 Windows x64 디버거입니다. 호스트 측 WPF UI 또는 `KfConsole.exe`가 테스트 서명된 Windows VM의 `KfRelay.exe`로 명령을 보냅니다. 릴레이는 이 명령을 `DeviceIoControl` 요청으로 변환해 `KernelFlirt.sys`에 전달하며, 이 드라이버는 메모리, 레지스터, 중단점, 실행 제어 및 커널 모듈 작업을 제공합니다. 또한 드라이버는 `KdpStub`/`KdTrap` 인라인 후크를 사용해 커널 디버깅 경로를 수정하므로, 폐기 가능한 VM에서만 사용하세요.<sup>[[1]](#references)</sup>

```text
Host UI / KfConsole
        |
        | TCP 31337 (CMD + debug-event channels)
        v
KfRelay.exe -- DeviceIoControl/IOCTL --> KernelFlirt.sys
        ^
        |
KfLoader.exe -- SCM load/unload/status
```

릴레이는 일반 원격 서비스가 아니라 권한이 필요한 디버깅 경계입니다. TCP `31337`은 격리된 호스트 전용 네트워크에서만 사용하고, 테스트 서명된 드라이버나 릴레이를 신뢰할 수 없는 네트워크에 절대 노출하지 마세요.<sup>[[1]](#references)</sup>

[Windows 커널 연구 색인](../../binary-exploitation/windows-kernel-exploitation/README.md)에서 드라이버 연구 과제를 선택하세요. 관련 Windows 익스플로잇 기법:

{{#ref}}
../../binary-exploitation/windows-exploiting-basic-guide-oscp-lvl.md
{{#endref}}

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/arbitrary-kernel-rw-token-theft.md
{{#endref}}

## <span class="translation-source-anchor" id="lab-setup-and-first-stop"></span>실습 환경 설정 및 첫 중단

빌드에는 Windows 10/11 x64, C++가 포함된 Visual Studio 2022, WDK 10.0.26100.0 이상, .NET 9가 필요합니다. VM 안에서 드라이버와 릴레이를 로드한 다음 호스트에서 연결하세요. UI에서 원격 EXE 또는 SYS 파일을 열 수 있으며, **커널 모듈** 보기에서는 이미 로드된 드라이버에 중단점을 설정할 수 있습니다.<sup>[[1]](#references)</sup>

```bat
:: VM
KfLoader.exe load
KfLoader.exe status
KfRelay.exe

:: Host
KernelFlirt.exe
:: Connect -> <VM-IP>
```

실습이 끝나면 `KfLoader.exe unload`를 사용하세요. 콘솔은 연결하지 않은 REPL, 직접 로컬 장치에 액세스하는 모드, 릴레이 액세스 모드를 지원합니다. 아래에 설명된 결정적 `open` 워크플로를 구현하는 것은 릴레이 모드뿐입니다.<sup>[[2]](#references)</sup>

```bat
KfConsole.exe
KfConsole.exe local
KfConsole.exe 10.100.102.6
KfConsole.exe 10.100.102.6:31337
```

최소한의 콘솔 워크플로는 다음과 같습니다.<sup>[[2]](#references)</sup>

```text
connect 10.100.102.6:31337
open C:\Temp\target.exe
bp ntdll!NtCreateFile if rcx != 0
g
u rip 8
dq rsp 8
r
detach
```

주소는 식입니다. 숫자만 쓰면 16진수로 해석되며, 식에는 레지스터, 산술 연산, `[rsp]`와 같은 역참조, `ntdll!NtCreateFile`과 같은 심볼을 사용할 수 있습니다. 심볼 중단점은 `open` 또는 `attach`를 실행해 모듈을 열거하고 PDB를 로드한 후에만 추가해야 합니다.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="deterministic-entry-point-trapping-with-eb-fe"></span>`EB FE`를 이용한 결정적 진입점 트래핑

릴레이 측 `open`은 대상 프로세스를 일시 중단된 상태로 생성하고, 첫 진입점 바이트를 저장한 뒤 `EB FE`를 기록합니다. 이어 진입 스레드를 재개하고 명령 포인터가 해당 주소에 도달할 때까지 폴링합니다. `EB FE`는 자기 자신으로 돌아가는 2바이트 짧은 점프입니다. 따라서 사용자 모드 디버그 예외 전달에 의존하지 않고 실행을 트랩합니다. 그런 다음 릴레이는 원래 바이트를 복원하고 대상 프로세스를 진입점에서 중지한 상태로 둡니다.<sup>[[2]](#references)</sup>

이 방법은 일반적인 디버거 설정이 완료되기 전에 초기 로더 경로를 관찰해야 할 때도 유용합니다.<sup>[[2]](#references)</sup>

1. 프로세스를 일시 중단된 상태로 생성하고 이미지 매핑 후 실제 진입점을 확인합니다.
2. 원래 진입점 바이트를 저장하고 2바이트 자기 루프로 바꿉니다.
3. 진입 스레드를 재개한 다음 명령 포인터가 패치된 주소에 도달할 때까지 폴링합니다.
4. 대상 프로세스를 일시 중단하고 분석을 계속하기 전에 원래 바이트를 정확히 복원합니다.

이 기법은 의도적으로 시스템에 직접 개입합니다. 복원 전에 디버거나 릴레이가 종료되면 대상 프로세스가 무한 루프에 빠진 채 남을 수 있습니다. KernelFlirt의 로컬 모드는 릴레이 측 진입점 패치를 제공하지 않습니다. 프로세스를 직접 시작한 뒤 `attach <pid>`를 사용하세요.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="choose-the-breakpoint-primitive"></span>중단점 기본 방식을 선택하세요

KernelFlirt는 부작용이 서로 다른 여러 중단점 메커니즘을 제공합니다. 패킹된 코드가 스스로를 다시 작성하거나, 실행 페이지가 읽기 전용이거나, 소프트웨어 중단점 바이트의 무결성을 검사할 때 다음 명령으로 기본 방식을 전환할 수 있습니다.<sup>[[1]](#references)[[2]](#references)</sup>

| 기본 취약점 유형 | 명령 | 메커니즘 및 사용법 |
| --- | --- | --- |
| 소프트웨어 | `bp <expr>` | MDL 기반 `INT3`; RX `.text` 페이지에 계측을 적용할 수 있음 |
| 조건부 소프트웨어 | `bp <expr> if <condition>` | 적중할 때마다 평가하고, 거짓이면 조용히 실행을 재개함 |
| 하드웨어 실행 | `ba e1 <expr>` | 코드 바이트를 변경하지 않고 DR0-DR3 중 하나를 사용함 |
| 하드웨어 데이터 | `ba w4 <expr>` / `ba r8 <expr>` | 1, 2, 4 또는 8바이트의 쓰기 또는 읽기/쓰기를 감시함 |
| 가드 페이지 | `bm <expr> [size]` | 메모리 범위 중단점에 `PAGE_GUARD`를 사용함 |
| 임시 | `g <expr>`, `p` 또는 `o` | 주소까지 실행, 스텝 오버 및 스텝 아웃을 위한 도우미 중단점 |

`bl`을 사용해 소프트웨어, 하드웨어, 메모리 및 임시 항목을 구분하고, `bc <address|handle|all>`을 사용해 항목을 제거합니다. 하드웨어 슬롯은 제한적이며 디버그 레지스터 상태를 통해 적용됩니다. 반면 가드 페이지는 더 넓은 범위를 다루지만 같은 페이지에 대한 관련 없는 액세스에도 트리거됩니다.

## <span class="translation-source-anchor" id="native-x64-versus-wow64-stepping"></span>네이티브 x64와 WoW64 스테핑

네이티브 x64 단일 스텝은 `IOCTL_KF_SINGLE_STEP`을 통해 프로세서 트랩 플래그를 설정합니다. 스텝 오버는 현재 명령을 디코딩하고 가능한 다음 주소에 임시 중단점을 설정합니다. 스텝 아웃은 현재 스택의 맨 위에서 반환 주소를 읽습니다. 함수 프롤로그에서는 이러한 스택 가정이 틀릴 수 있으므로, 알려진 내부 중단점을 사용하는 것이 좋습니다.<sup>[[2]](#references)</sup>

`KdTrap` 후크는 32비트 예외를 같은 방식으로 포착하지 않습니다. WoW64 대상의 경우 디버거는 Iced로 명령을 디코딩하고, 계산된 다음 `EIP`에 `EB FE`를 기록한 다음 스레드 명령 포인터를 폴링합니다. 결과적으로 `g <address>`는 WoW64에서 사용할 수 없으며, 일반적인 `g` 명령은 중단점에 도달할 때까지 콘솔을 차단합니다. 먼저 도달 가능한 중단점을 설정하고 무기한 실행은 피하세요. `Ctrl+C`는 폴링을 취소하는 대신 콘솔을 종료합니다.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="memory-register-and-symbol-assisted-analysis"></span>메모리, 레지스터 및 심볼 지원 분석

콘솔은 심볼 기반 중단과 메모리 검사, 제어된 패치를 함께 수행할 수 있습니다. 검색 호출은 바이트 와일드카드, ASCII 또는 UTF-16을 지원하며, 최대 4MB까지 검색하고 결과는 최대 256개로 제한됩니다. 할당 및 보호 명령은 드라이버의 할당, 해제 및 보호 IOCTL에 대응합니다.<sup>[[2]](#references)</sup>

```text
s 7ff700000000 100000 48 8b ?? c3
s 7ff700000000 100000 "MZ"
d rip 40
r rax
r rip=module!Function+5
e rip 90 90
.alloc 1000 rwx
.protect <addr> 1000 rx
.free <addr>
```

PDB 로딩은 각 원격 모듈의 PE 디버그 디렉터리를 읽고 RSDS 식별자를 추출한 다음, DbgHelp/SymSrv를 통해 일치하는 PDB를 찾고 PDB로 로드되었는지 확인합니다. 비공개 PDB는 릴레이 머신에서 대상 파일 옆에 두거나 호스트의 `_NT_SYMBOL_PATH`에 해당 디렉터리를 추가하세요.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="kernel-backed-anti-debug-state-changes"></span>커널 기반 안티 디버깅 상태 변경

커널에 접근하면 사용자 모드 디버거가 안정적으로 숨길 수 없는 표시를 디버거가 제거할 수 있습니다. 한 번에 하나씩 변경 사항을 적용하고, 대상의 검사를 확인한 다음, 세션을 끝내기 전에 해당 후크를 원래대로 복구하세요.<sup>[[2]](#references)</sup>

```text
!peb
ad clr_debug_port
ad clr_thread_hide
ad ntqsi on
ad spoof on
stats
ad spoof off
ad ntqsi off
```

- `clr_debug_port`는 `EPROCESS.DebugPort`를 지웁니다.
- `clr_thread_hide`는 대상 스레드에서 `HideFromDebugger`를 제거합니다.
- `ntqsi on`은 `NtQuerySystemInformation` 클래스 `0x23`(`SystemKernelDebuggerInformation`)를 스푸핑합니다.
- `spoof on`은 트랩 메커니즘에 필요한 커널 상태는 유지하면서 사용자 모드에서 `KUSER_SHARED_DATA.KdDebuggerEnabled`를 읽으면 false로 표시되도록 합니다.
- `stats`는 후크 카운터와 기록된 `KiDebugRoutine`, `KdpStub`, `KdTrap` 상태를 확인합니다.

이러한 작업은 프로세스 및 커널 상태를 변경합니다. 충돌, 오래된 인라인 후크, 잘못된 구조체 오프셋 또는 완료되지 않은 패치 복원은 VM을 불안정하게 만들 수 있으므로, 스냅샷과 격리된 테스트 서명 환경을 반드시 사용해야 합니다.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [KernelFlirt 저장소 및 기본 문서](https://github.com/AkaTorich/KernelFlirt)
- [2] [KernelFlirt 콘솔 참조](https://github.com/AkaTorich/KernelFlirt/blob/main/docs/cli.md)

{{#include ../../banners/hacktricks-training.md}}
