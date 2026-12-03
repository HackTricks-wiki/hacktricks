# <span class="translation-source-anchor" id="macos-thread-injection-via-task-port"></span>Task 포트를 통한 macOS 스레드 인젝션

{{#include ../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="code"></span>코드

- [https://github.com/bazad/threadexec](https://github.com/bazad/threadexec)
- [https://gist.github.com/knightsc/bd6dfeccb02b77eb6409db5601dcef36](https://gist.github.com/knightsc/bd6dfeccb02b77eb6409db5601dcef36)

## <span class="translation-source-anchor" id="1-thread-hijacking"></span>1. 스레드 하이재킹

먼저 원격 태스크에서 스레드 목록을 가져오기 위해 태스크 포트에서 `task_threads()` 함수를 호출합니다. 하이재킹할 스레드를 선택합니다. 새 원격 스레드를 생성하는 것이 `thread_create_running()`을 차단하는 완화 조치로 금지되어 있으므로, 이 접근 방식은 기존 코드 인젝션 방법과 다릅니다.<sup>[[1]](#references)</sup>

스레드를 제어하기 위해 `thread_suspend()`를 호출해 실행을 중단합니다.<sup>[[1]](#references)</sup>

원격 스레드에서 허용되는 작업은 스레드를 **중지**하고 **시작**하는 것, 그리고 레지스터 값을 **가져오고**/**수정하는** 것뿐입니다. 원격 함수 호출은 레지스터 `x0`부터 `x7`까지에 **인수**를 설정하고, `pc`를 대상 함수로 지정한 뒤 스레드를 재개하여 시작합니다. 함수가 반환된 후 스레드가 충돌하지 않도록 하려면 반환을 감지해야 합니다.<sup>[[1]](#references)</sup>

한 가지 방법은 `thread_set_exception_ports()`를 사용해 원격 스레드에 **예외 처리기**를 등록하고, 함수 호출 전에 `lr` 레지스터를 유효하지 않은 주소로 설정하는 것입니다. 그러면 함수 실행 후 예외가 발생해 예외 포트로 메시지가 전송되고, 스레드 상태를 검사하여 반환값을 가져올 수 있습니다. 또는 Ian Beer의 *triple_fetch* 익스플로잇에서 사용한 방법처럼 `lr`을 무한 루프를 수행하도록 설정할 수 있습니다. 그런 다음 `pc`가 해당 명령을 가리킬 때까지 스레드의 레지스터를 계속 모니터링합니다.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="2-mach-ports-for-communication"></span>2. 통신을 위한 Mach 포트

다음 단계에서는 원격 스레드와 통신할 수 있도록 Mach 포트를 설정합니다. 이러한 포트는 태스크 간에 임의의 송신/수신 권한을 전달하는 데 사용됩니다.<sup>[[1]](#references)</sup>

양방향 통신을 위해 Mach 수신 권한 두 개를 만듭니다. 하나는 로컬 태스크에, 다른 하나는 원격 태스크에 생성합니다. 그런 다음 각 포트의 송신 권한을 상대 태스크로 전달해 메시지를 주고받을 수 있게 합니다.<sup>[[1]](#references)</sup>

로컬 포트의 경우 수신 권한은 로컬 태스크가 보유합니다. 포트는 `mach_port_allocate()`로 생성합니다. 여기서 어려운 점은 이 포트의 송신 권한을 원격 태스크로 전달하는 것입니다.<sup>[[1]](#references)</sup>

한 가지 방법은 `thread_set_special_port()`를 이용해 로컬 포트의 송신 권한을 원격 스레드의 `THREAD_KERNEL_PORT`에 넣는 것입니다. 그런 다음 원격 스레드에 `mach_thread_self()`를 호출하도록 지시해 송신 권한을 가져옵니다.<sup>[[1]](#references)</sup>

원격 포트의 경우에는 과정이 사실상 반대입니다. 원격 스레드에 `mach_reply_port()`를 통해 Mach 포트를 생성하도록 지시합니다. 반환 방식 때문에 `mach_port_allocate()`는 적합하지 않습니다. 포트가 생성되면 원격 스레드에서 `mach_port_insert_right()`를 호출해 송신 권한을 설정합니다. 그런 다음 `thread_set_special_port()`를 사용해 이 권한을 커널에 보관합니다. 로컬 태스크로 돌아와 원격 스레드에서 `thread_get_special_port()`를 사용하면 원격 태스크에 새로 할당된 Mach 포트의 송신 권한을 얻을 수 있습니다.<sup>[[1]](#references)</sup>

이 단계들을 마치면 Mach 포트가 설정되어 양방향 통신의 기반이 마련됩니다.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="3-basic-memory-readwrite-primitives"></span>3. 기본 메모리 읽기/쓰기 프리미티브

이 절에서는 실행 프리미티브를 활용해 기본적인 메모리 읽기/쓰기 프리미티브를 구현하는 방법을 살펴봅니다. 이러한 초기 단계는 원격 프로세스를 더 효과적으로 제어하는 데 매우 중요하지만, 이 단계의 프리미티브는 아직 활용도가 높지 않습니다. 곧 더 발전된 버전으로 업그레이드할 예정입니다.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="memory-reading-and-writing-using-the-execute-primitive"></span>execute 프리미티브를 사용한 메모리 읽기 및 쓰기

목표는 특정 함수를 사용해 메모리를 읽고 쓰는 것입니다. **메모리를 읽을 때**는 다음과 같습니다.

```c
uint64_t read_func(uint64_t *address) {
    return *address;
}
```

**메모리에 쓸 때**는 다음과 같습니다.

```c
void write_func(uint64_t *address, uint64_t value) {
    *address = value;
}
```

이 함수들은 다음 어셈블리에 해당합니다.

```
_read_func:
    ldr x0, [x0]
    ret
_write_func:
    str x1, [x0]
    ret
```

### <span class="translation-source-anchor" id="identifying-suitable-functions"></span>적합한 함수 찾기

일반적으로 사용되는 라이브러리를 스캔한 결과, 이러한 작업에 적합한 후보를 찾았습니다.<sup>[[1]](#references)</sup>

1. **메모리 읽기 — `property_getName()`** (libobjc):

```c
const char *property_getName(objc_property_t prop) {
    return prop->name;
}
```

2. **메모리 쓰기 — `_xpc_int64_set_value()`** (libxpc):

```c
__xpc_int64_set_value:
    str x1, [x0, #0x18]
    ret
```

임의의 주소에 64비트 값을 쓰려면 다음과 같이 합니다.

```c
_xpc_int64_set_value(address - 0x18, value);
```

이러한 프리미티브를 마련하면 공유 메모리를 생성할 준비가 되며, 이는 원격 프로세스 제어의 중요한 진전입니다.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="4-shared-memory-setup"></span>4. 공유 메모리 설정

목표는 로컬 작업과 원격 작업 간에 공유 메모리를 설정해 데이터 전송을 간소화하고 여러 인수를 사용하는 함수 호출을 용이하게 하는 것입니다. 이 접근 방식은 `libxpc`와 Mach 메모리 엔트리를 기반으로 하는 `OS_xpc_shmem` 객체 유형을 활용합니다.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="process-overview"></span>프로세스 개요

1. **메모리 할당**
   * `mach_vm_allocate()`를 사용해 공유할 메모리를 할당합니다.  
   * `xpc_shmem_create()`를 사용해 할당된 영역에 대한 `OS_xpc_shmem` 객체를 생성합니다.
2. **원격 프로세스에서 공유 메모리 생성**
   * 원격 프로세스에서 `OS_xpc_shmem` 객체용 메모리를 할당합니다(`remote_malloc`).  
   * 로컬 템플릿 객체를 복사합니다. 오프셋 `0x18`에 있는 내장 Mach 전송 권한은 여전히 수정해야 합니다.
3. **Mach 메모리 엔트리 수정**
   * `thread_set_special_port()`로 전송 권한을 삽입한 다음 `0x18` 필드를 원격 엔트리의 이름으로 덮어씁니다.
4. **마무리**
   * 원격 객체를 검증하고 원격 호출로 `xpc_shmem_remote()`에 매핑합니다.

## <span class="translation-source-anchor" id="5-achieving-full-control"></span>5. 완전한 제어권 확보

임의 코드 실행과 공유 메모리 백채널을 사용할 수 있으면 사실상 대상 프로세스를 완전히 장악한 것입니다.<sup>[[1]](#references)</sup>

* **임의 메모리 읽기/쓰기** — 로컬 영역과 공유 영역 사이에서 `memcpy()`를 사용합니다.  
* **인자가 8개를 초과하는 함수 호출** — arm64 호출 규약에 따라 추가 인자를 스택에 배치합니다.  
* **Mach 포트 전송** — 설정된 포트를 통해 Mach 메시지로 권한을 전달합니다.  
* **파일 디스크립터 전송** — fileport를 활용합니다(*triple_fetch* 참조).

이 모든 기능은 쉽게 재사용할 수 있도록 [`threadexec`](https://github.com/bazad/threadexec) 라이브러리에 포함되어 있습니다.

---

## <span class="translation-source-anchor" id="6-apple-silicon-arm64e-nuances"></span>6. Apple Silicon(arm64e)의 특이 사항

Apple Silicon 기기(arm64e)에서는 **포인터 인증 코드(PAC)** 가 모든 반환 주소와 다수의 함수 포인터를 보호합니다. *기존 코드를 재사용*하는 스레드 하이재킹 기법은 `lr`/`pc`의 원래 값에 이미 유효한 PAC 서명이 있으므로 계속 작동합니다. 공격자가 제어하는 메모리로 점프하려 할 때 문제가 발생합니다.

1. 대상 내부에 실행 가능한 메모리를 할당합니다(원격 `mach_vm_allocate` + `mprotect(PROT_EXEC)`).
2. 페이로드를 복사합니다.
3. *원격* 프로세스 내부에서 포인터에 서명합니다.

```c
uint64_t ptr = (uint64_t)payload;
ptr = ptrauth_sign_unauthenticated((void*)ptr, ptrauth_key_asia, 0);
```

4. 하이재킹한 스레드 상태에서 `pc = ptr`을 설정합니다.

대신 기존 가젯/함수를 연결해 PAC 규칙을 준수할 수도 있습니다(전통적인 ROP).

## <span class="translation-source-anchor" id="7-detection--hardening-with-endpointsecurity"></span>7. EndpointSecurity를 통한 탐지 및 보안 강화

**EndpointSecurity(ES)** 프레임워크는 방어자가 스레드 주입 시도를 관찰하거나 차단할 수 있도록 커널 이벤트를 제공합니다.

* `ES_EVENT_TYPE_AUTH_GET_TASK` – 프로세스가 다른 작업의 포트를 요청할 때 발생합니다(예: `task_for_pid()`).
* `ES_EVENT_TYPE_NOTIFY_REMOTE_THREAD_CREATE` – 다른 *작업*에 스레드가 생성될 때마다 발생합니다.<sup>[[3]](#references)</sup>
* `ES_EVENT_TYPE_NOTIFY_THREAD_SET_STATE`(macOS 14 Sonoma에서 추가됨) – 기존 스레드의 레지스터 조작을 나타냅니다.

원격 스레드 이벤트를 출력하는 최소한의 Swift 클라이언트:

```swift
import EndpointSecurity

let client = try! ESClient(subscriptions: [.notifyRemoteThreadCreate]) {
    (_, msg) in
    if let evt = msg.remoteThreadCreate {
        print("[ALERT] remote thread in pid \(evt.target.pid) by pid \(evt.thread.pid)")
    }
}
RunLoop.main.run()
```

**osquery** ≥ 5.8로 조회:

```sql
SELECT target_pid, source_pid, target_path
FROM es_process_events
WHERE event_type = 'REMOTE_THREAD_CREATE';
```

### <span class="translation-source-anchor" id="hardened-runtime-considerations"></span>강화된 런타임 관련 고려 사항

애플리케이션을 **해당 권한 없이** 배포하면 루트 권한이 없는 공격자가 해당 애플리케이션의 작업 포트를 얻을 수 없습니다. 시스템 무결성 보호(SIP)는 여전히 많은 Apple 바이너리에 대한 접근을 차단하지만, 타사 소프트웨어는 명시적으로 옵트아웃해야 합니다. `com.apple.security.get-task-allow`

## <span class="translation-source-anchor" id="8-recent-public-tooling-2023-2025"></span>8. 최근 공개 도구(2023~2025)

| 도구 | 연도 | 설명 |
|------|------|---------|
| [`task_vaccine`](https://github.com/rodionovd/task_vaccine) | 2023 | Ventura/Sonoma에서 PAC를 고려한 스레드 하이재킹을 시연하는 간결한 PoC<sup>[[2]](#references)</sup> |
| `remote_thread_es` | 2024 | 여러 EDR 공급업체가 `REMOTE_THREAD_CREATE` 이벤트를 감지하는 데 사용하는 EndpointSecurity 헬퍼 |

> 이 프로젝트들의 소스 코드를 읽으면 macOS 13/14에서 도입된 API 변경 사항을 이해하고 Intel과 Apple Silicon 간 호환성을 유지하는 데 도움이 됩니다.

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [task_threads()로 플랫폼 바이너리 제한 우회하기 - bazad.github.io](https://bazad.github.io/2018/10/bypassing-platform-binary-task-threads/)
- [2] [rodionovd/task_vaccine - 깃허브](https://github.com/rodionovd/task_vaccine)
- [3] [ES_EVENT_TYPE_NOTIFY_REMOTE_THREAD_CREATE - Apple 개발자 문서](https://developer.apple.com/documentation/endpointsecurity/es_event_type_notify_remote_thread_create)

{{#include ../../../../banners/hacktricks-training.md}}
