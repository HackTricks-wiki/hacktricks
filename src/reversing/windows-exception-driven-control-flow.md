# <span class="translation-source-anchor" id="windows-exception-driven-control-flow-and-anti-debugging"></span>Windows 예외 기반 제어 흐름 및 안티 디버깅

{{#include ../banners/hacktricks-training.md}}

보호된 Windows 프로그램은 의도적으로 예외를 발생시켜 분기할 수 있습니다. 결함을 일으키는 명령은 다음 사용자 코드 주소를 선택하는 핸들러로 들어가는 진입점일 뿐입니다. 이렇게 하면 선형 디스어셈블리에서 제어 흐름 간선이 숨겨지고, 다음 단계가 예외 디스패치로 이동합니다.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="dispatch-matters"></span>디스패치의 중요성

프로세스에 연결된 디버거는 애플리케이션 핸들러보다 먼저 **최초 예외**를 받습니다. 디버거가 해당 이벤트를 처리되지 않은 것으로 넘기면 Windows가 프로세스의 핸들러를 검색합니다. 핸들러가 없는 예외는 **최종 예외**로 디버거에 반환됩니다. 따라서 중단점 또는 단일 단계 이벤트를 소비하는 디버거는 프로그램 핸들러의 실행 여부를 바꿀 수 있습니다.<sup>[[2]](#references)</sup>

`AddVectoredExceptionHandler(1, handler)`는 벡터 예외 처리기(VEH)를 프로세스 전체에 등록하고 벡터 목록의 맨 앞에 배치합니다. VEH는 프레임 기반 SEH보다 먼저 실행되지만, 이후에 우선순위가 가장 높은 핸들러를 등록하면 다른 핸들러가 그보다 앞서도록 순서가 바뀔 수 있습니다. `EXCEPTION_CONTINUE_SEARCH`를 반환하면 예외를 다른 핸들러가 처리하도록 넘깁니다. `EXCEPTION_CONTINUE_EXECUTION`을 반환하면 저장된 `CONTEXT`에서 실행을 재개하며, 여기에는 핸들러가 변경한 레지스터도 포함됩니다.<sup>[[3]](#references)[[4]](#references)[[7]](#references)</sup>

클래식 x86 SEH는 스택에 연결된 등록 정보를 사용하며, `!exchain`으로 이를 검사할 수 있습니다. 네이티브 x64는 해당 x86 체인 대신 `.pdata`의 `RUNTIME_FUNCTION` 항목과 `.xdata`의 언와인드 데이터를 사용합니다. 네이티브 x64 프로세스에 [x86 SEH 오버라이트 워크플로](../binary-exploitation/stack-overflow/windows-seh-overflow.md)를 적용하지 마세요.<sup>[[5]](#references)[[6]](#references)</sup>

## <span class="translation-source-anchor" id="turn-a-fault-into-a-control-flow-edge"></span>결함을 제어 흐름 간선으로 전환하기

예를 들어, 0으로 나누는 연산은 버그가 아니라 의도적으로 `EXCEPTION_INT_DIVIDE_BY_ZERO`를 발생시키도록 할 수 있습니다. 핸들러는 예외와 결함 주소를 인식한 다음, 반환하기 전에 `ContextRecord->Rip`(또는 x86에서는 `Eip`)를 유효한 다음 실행 위치로 설정하고 `EXCEPTION_CONTINUE_EXECUTION`을 반환해야 합니다.<sup>[[5]](#references)[[7]](#references)[[10]](#references)</sup>

```asm
xor ecx, ecx
div ecx                 ; deliberate fault, not a normal fall-through
```

아래 핸들러 핵심 코드는 `fault_site`와 `continuation`이 동일한 제어 흐름 컨텍스트 내의 알려진 주소라고 가정합니다. 실제 구현에서는 예상되는 스택과 레지스터를 보존해야 하며, 같은 결함 명령에서 실행을 재개하면 다시 결함이 발생하므로 그렇게 해서는 안 됩니다.<sup>[[7]](#references)</sup>

```c
if (e->ExceptionRecord->ExceptionCode == EXCEPTION_INT_DIVIDE_BY_ZERO &&
    e->ExceptionRecord->ExceptionAddress == fault_site) {
#ifdef _M_X64
    e->ContextRecord->Rip = (DWORD64)continuation;
#else
    e->ContextRecord->Eip = (DWORD)continuation;
#endif
    return EXCEPTION_CONTINUE_EXECUTION;
}
return EXCEPTION_CONTINUE_SEARCH;
```

같은 메커니즘으로 의도적인 `INT3`/`__debugbreak()`(`EXCEPTION_BREAKPOINT`)를 처리하고 실행을 다른 곳으로 돌릴 수도 있습니다. "중단점을 건너뛰기" 위해 `Rip`를 무작정 늘리지 **마세요** . 저장된 주소와 필요한 조정은 트랩, 명령 인코딩, 디버거 동작에 따라 달라집니다. `ExceptionRecord->ExceptionAddress`를 저장된 명령어 포인터와 비교하고, 다음 실행 위치를 선택하기 전에 바이트를 디스어셈블하세요.<sup>[[8]](#references)</sup> [Vectored Overloading 로더](../binary-exploitation/windows-vectored-overloading.md) 는 로더 시스템 호출의 반환 상태를 변경하는 별도의 하드웨어 중단점 예시입니다.

## <span class="translation-source-anchor" id="fault-driven-page-materialization"></span>결함 기반 페이지 구체화

VEH는 페이지 폴트를 단순한 점프가 아니라 **지연 로더**로 전환할 수 있습니다. 페이지를 커밋하지 않은 상태로 두고 비공개 이미지 범위를 예약하거나, 지원되는 경우 매핑된 페이지에 가드 페이지를 설정합니다. 이미지를 실행하기 전에 재배치 위치와 IAT 썽크를 대상 페이지별로 색인화합니다. 해당 범위 내에서 예외가 발생하면 핸들러는 접근된 페이지를 커밋하거나 쓰기 가능하게 만든 뒤, 섹션 바이트를 복사하고 해당 페이지의 재배치와 가져오기를 적용한 다음 최종 보호 속성을 설정하고 `EXCEPTION_CONTINUE_EXECUTION`을 반환합니다. 원래 명령이 다시 실행됩니다. 오류를 건너뛰는 핸들러처럼 `Rip`을 **증가시키지 마세요** . 한 번도 접근하지 않은 페이지에는 메모리에 페이로드가 들어 있을 필요가 없습니다.<sup>[[11]](#references)</sup>

액세스 위반이 발생하면 `ExceptionRecord->ExceptionAddress`은(는) 오류를 일으킨 **명령**을 가리키고, `ExceptionInformation[1]`은 접근된 주소를 가리킵니다.<sup>[[10]](#references)</sup> 페이지를 구체화하기 전에 예외 코드, 페이지를 구체화하기 전에 매개변수 개수와 접근된 주소의 범위를 확인하세요. 그렇지 않으면 관련 없는 오류를 로더 요청으로 잘못 판단할 수 있습니다.<sup>[[10]](#references)[[11]](#references)</sup> `PAGE_GUARD`는 최초 접근 시 `STATUS_GUARD_PAGE_VIOLATION`(`0x80000001`)을 발생시키며 Windows는 가드 비트를 자동으로 지웁니다. 따라서 다시 설정하는 것은 연속적인 후크가 아니라 별도의 단계입니다.<sup>[[12]](#references)</sup> 디스패치 중에 VEH와 이에 필요한 메타데이터에 접근할 수 있어야 합니다.<sup>[[11]](#references)</sup> x64에서는 첫 번째 오류가 발생하기 전에 언와인드 데이터를 사용할 수 있어야 할 수 있습니다. 초기화 경쟁을 피하기 위해 인용된 로더는 `DllMain`을 호출하기 전에 페이지를 미리 구체화합니다.<sup>[[11]](#references)</sup> 코드를 기록한 후 실행하기 전에 명령 캐시를 플러시하세요. 코드를 기록한 후 실행하기 전에 명령 캐시를 플러시하세요.<sup>[[13]](#references)</sup>

리버싱 중 이 흐름을 파악하려면 최초 기회에 발생하는 가드 페이지 위반과 액세스 위반에서 중단하고 예외 레코드를 살펴본 다음, `gn`으로 이벤트를 애플리케이션 핸들러에 전달하세요.<sup>[[14]](#references)[[16]](#references)[[17]](#references)</sup> 접근된 주소에 `!vprot`를 사용해 현재 페이지 보호 속성을 확인하세요.<sup>[[15]](#references)</sup>

```text
sxe 80000001
sxe av
.exr -1
!vprot <fault-address>
gn
```

핸들러가 페이지를 구체화한 후 바이트를 덤프하고 파일 이미지와 비교하세요.<sup>[[11]](#references)</sup> 오류 발생 후 `!vprot`를 확인해도 가드 상태가 일회성이므로 페이지가 이전에 가드 상태였음을 입증할 수는 없습니다.<sup>[[11]](#references)[[12]](#references)</sup> 관련 이미지 범위를 파악한 후에는 예외 필터나 핸들러 중단점을 좁혀 관련 없는 오류를 피하세요.<sup>[[16]](#references)</sup> 필터 설정은 필터 설정은 [WinDbg 예외 자동화](reversing-tools-basic-methods/windbg-automation.md#start-at-a-useful-exception)를 참조하세요.<sup>[[16]](#references)</sup>

## <span class="translation-source-anchor" id="trap-flag-as-a-debugger-dependent-gate"></span>디버거에 따라 달라지는 게이트로서의 트랩 플래그

`EFLAGS`/`RFLAGS`의 `0x100` 비트는 트랩 플래그(TF)입니다. 이 플래그를 설정하면 다음 명령 경계에서 `STATUS_SINGLE_STEP`(`0x80000004`)이 발생합니다. VEH 또는 SEH 분기는 애플리케이션에 전달된 단일 단계 이벤트와 디버거가 소비한 이벤트를 구별할 수 있지만, 이는 디버거의 예외 정책에 좌우되는 **휴리스틱**일 뿐이며, 디버거가 존재한다는 신뢰할 만한 증거는 아닙니다.<sup>[[2]](#references)[[8]](#references)[[9]](#references)</sup>

```asm
pushfq
or qword ptr [rsp], 100h
popfq
```

핸들러가 한 단계만 실행하려는 경우 계속하기 전에 재개할 컨텍스트의 `EFlags`에서 `0x100`을 지우세요. 또한 트리거 주소와 디버그 상태를 확인해 TF로 인한 단계 실행과 하드웨어 중단점 이벤트를 구분하세요. 둘 다 `EXCEPTION_SINGLE_STEP`으로 나타날 수 있습니다.<sup>[[8]](#references)[[9]](#references)</sup> WinDbg의 `sxe`에 대해서는 최초/이차 기회 설정인 `sxd` 및 `sxi`와 함께 [WinDbg 예외 자동화](reversing-tools-basic-methods/windbg-automation.md#start-at-a-useful-exception)를 참조하세요.

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [체크포인트 리서치 - 안티 디버그: 예외](https://anti-debug.checkpoint.com/techniques/exceptions.html)
- [2] [Microsoft Learn - 디버거 예외 처리](https://learn.microsoft.com/en-us/windows/win32/debug/debugger-exception-handling)
- [3] [Microsoft Learn의 AddVectoredExceptionHandler](https://learn.microsoft.com/en-us/windows/win32/api/errhandlingapi/nf-errhandlingapi-addvectoredexceptionhandler)
- [4] [Microsoft Learn - 벡터 예외 처리](https://learn.microsoft.com/en-us/windows/win32/debug/vectored-exception-handling)
- [5] [Microsoft Learn - x64 예외 처리](https://learn.microsoft.com/en-us/cpp/build/exception-handling-x64?view=msvc-170)
- [6] [Microsoft Learn - !Exchange](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/-exchain)
- [7] [Microsoft Learn - 벡터 예외 처리기 사용](https://learn.microsoft.com/en-us/windows/win32/debug/using-a-vectored-exception-handler)
- [8] [Check Point Research - 안티 디버깅: 어셈블리 명령](https://anti-debug.checkpoint.com/techniques/assembly.html)
- [9] [Microsoft Learn - x86 아키텍처](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/x86-architecture)
- [10] [Microsoft 학습 - EXCEPTION_RECORD](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-exception_record)
- [11] [Eidolon - 오류 기반 이미지 로딩](https://github.com/rafaelwdornelas/Eidolon)
- [12] [Microsoft Learn - 가드 페이지 만들기](https://learn.microsoft.com/en-us/windows/win32/memory/creating-guard-pages)
- [13] [Microsoft 학습 - VirtualProtect](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualprotect)
- [14] [Microsoft Learn - .exr(예외 레코드 표시)](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/-exr--display-exception-record-)
- [15] [Microsoft 학습 - !vprot](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/-vprot)
- [16] [Microsoft Learn - sx 예외 필터](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/sx--sxd--sxe--sxi--sxn--sxr--sx---set-exceptions-)
- [17] [Microsoft Learn - gn(처리되지 않은 예외로 계속 진행)](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/gn--gn--go-with-exception-not-handled-)
{{#include ../banners/hacktricks-training.md}}
