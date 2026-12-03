# <span class="translation-source-anchor" id="macos-xpc_connection_get_audit_token-attack"></span>macOS xpc_connection_get_audit_token 공격

{{#include ../../../../../../banners/hacktricks-training.md}}

**자세한 내용은 원문 게시물을 확인하세요:** [**https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/**](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/). 요약은 다음과 같습니다:<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="mach-messages-basic-info"></span>Mach 메시지 기본 정보

Mach 메시지가 무엇인지 모른다면 이 페이지부터 확인하세요:


{{#ref}}
../../
{{#endref}}

일단 다음을 기억하세요([여기에서 가져온 정의](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing)):<sup>[[1]](#references)</sup>\
Mach 메시지는 _mach 포트_ 를 통해 전송됩니다. mach 포트는 mach 커널에 내장된 **단일 수신자, 다중 송신자 통신** 채널입니다. **여러 프로세스가 메시지를 보낼 수** 있지만, 어느 시점에서든 **단 하나의 프로세스만 메시지를 읽을 수 있습니다**. 파일 디스크립터와 소켓처럼 mach 포트는 커널이 할당하고 관리하며, 프로세스에는 정수 값만 표시됩니다. 프로세스는 이 값을 사용해 자신이 사용할 mach 포트를 커널에 지정할 수 있습니다.

## <span class="translation-source-anchor" id="xpc-connection"></span>XPC 연결

XPC 연결 설정 방법을 모른다면 다음을 확인하세요:


{{#ref}}
../
{{#endref}}

## <span class="translation-source-anchor" id="vuln-summary"></span>취약점 요약

알아둘 점은 **XPC의 추상화가 일대일 연결**이라는 것입니다. 하지만 이는 **여러 송신자가 있을 수 있는** 기술을 기반으로 하므로 다음과 같습니다:

- Mach 포트는 단일 수신자와 **다중 송신자**를 지원합니다.
- XPC 연결의 감사 토큰은 **가장 최근에 수신된 메시지에서 복사한** 감사 토큰입니다.
- XPC 연결의 **감사 토큰**을 얻는 것은 여러 **보안 검사**에 매우 중요합니다.<sup>[[1]](#references)</sup>

앞선 설명은 가능성이 있어 보이지만, 문제가 발생하지 않는 몇 가지 상황이 있습니다([여기에서 가져옴](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing)):<sup>[[1]](#references)</sup>

- 감사 토큰은 연결을 허용할지 결정하는 권한 확인에 자주 사용됩니다. 이는 서비스 포트로 메시지를 보내 수행되므로, 아직 **연결이 설정되지 않았습니다**. 이 포트로 들어오는 추가 메시지는 추가 연결 요청으로 처리될 뿐입니다. 따라서 연결을 수락하기 전에 수행하는 **검사는 취약하지 않습니다** (즉, `-listener:shouldAcceptNewConnection:` 안에서는 감사 토큰이 안전합니다). 따라서 **특정 동작을 검증하는 XPC 연결**을 찾고 있습니다.
- XPC 이벤트 핸들러는 동기적으로 처리됩니다. 즉, 동시 디스패치 큐에서도 다음 메시지의 핸들러를 호출하기 전에 현재 메시지의 이벤트 핸들러 처리가 완료되어야 합니다. 따라서 **XPC 이벤트 핸들러 안에서는 감사 토큰을 덮어쓸 수 없습니다** . 다른 일반 메시지(응답 메시지가 아닌 메시지!)가 이를 덮어쓸 수 없습니다.<sup>[[1]](#references)</sup>

이를 악용할 수 있는 방법은 두 가지입니다:

1. Variant1:
   - **익스플로잇**이 서비스 **A**와 서비스 **B**에 **연결합니다**
     - 서비스 **B**는 사용자가 호출할 수 없는 서비스 A의 **권한이 필요한 기능**을 호출할 수 있습니다
   - 서비스 **A**는 **`xpc_connection_get_audit_token`** 을 호출하면서 _**그 안에 있지 않은**_ **`dispatch_async`** 블록 내 연결의 **이벤트 핸들러**
     - 따라서 이벤트 핸들러 외부에서 비동기적으로 디스패치되기 때문에 **다른** 메시지가 **Audit Token을 덮어쓸** 수 있습니다.
   - 익스플로잇은 **서비스 A의 SEND 권한을 서비스 B에 전달**합니다.
     - 따라서 svc **B**가 실제로 서비스 **A**에 **메시지**를 **보내게** 됩니다.
   - **익스플로잇**은 **권한이 필요한 동작**을 **호출**하려고 합니다. RC에서 svc **A**는 **이 동작**의 권한을 **확인**하는 동안 **svc B가 Audit 토큰을 덮어씁니다** (익스플로잇에 권한이 필요한 동작을 호출할 수 있는 접근 권한을 부여합니다).
2. 변형 2:
   - 서비스 **B**는 사용자가 호출할 수 없는 서비스 A의 **권한이 필요한 기능**을 호출할 수 있습니다
   - 익스플로잇은 **서비스 A**에 연결하고, 서비스 A는 특정 **재생** **포트**에서 응답을 기다리는 **메시지**를 익스플로잇에 **보냅니다** .
   - 익스플로잇은 **해당 응답 포트**를 전달하는 메시지를 서비스 **B**에 보냅니다.
   - 서비스 **B가 응답**하면 **서비스 A에 메시지를 보냅**니다. **한편** **익스플로잇**은 **서비스 A에 다른 메시지**를 보내 **권한이 필요한 기능에 접근**하려고 하며, 서비스 B의 응답이 적절한 순간에 Audit 토큰을 덮어쓰기를 기대합니다(경쟁 조건).

## 변형 1: 이벤트 핸들러 외부에서 xpc_connection_get_audit_token 호출 <a href="#variant-1-calling-xpc_connection_get_audit_token-outside-of-an-event-handler" id="variant-1-calling-xpc_connection_get_audit_token-outside-of-an-event-handler"></a>

Scenario:

- 샌드박스 프로필과 연결 수락 전 권한 확인을 기준으로, 연결할 수 있는 두 개의 mach 서비스 **`A`** 와 **`B`** .
- _**A**_ 에는 특정 동작에 대한 **권한 확인**이 있어야 하며, **`B`** 는 이를 통과할 수 있습니다(하지만 우리 앱은 통과할 수 없습니다).
  - 예를 들어 B에 **권한**이 있거나 **root**로 실행 중이라면, A에 권한이 필요한 동작을 수행하도록 요청할 수 있습니다.
- 이 권한 확인을 위해 **`A`** 는 감사 토큰을 비동기적으로 가져옵니다. 예를 들어 **`dispatch_async`** 에서 `xpc_connection_get_audit_token`을 호출합니다.

> [!CAUTION]
> 이 경우 공격자는 **경쟁 조건**을 유발하여 **익스플로잇**을 만들 수 있습니다. 이 익스플로잇은 **A에 동작을 수행하도록 여러 번 요청하면서** 동시에 **B가 `A`에 메시지를 보내도록** 합니다. RC가 **성공**하면 **B**의 **감사 토큰**이 메모리에 복사되고, **익스플로잇**의 요청이 A에 의해 **처리되는** **동안** , 그 결과 **B만 요청할 수 있는 권한이 필요한 동작에 접근**할 수 있게 됩니다.

이는 **`A`** 가 `smd`이고 **`B`** 가 `diagnosticd`인 경우에 발생했습니다. smb의 [`SMJobBless`](https://developer.apple.com/documentation/servicemanagement/1431078-smjobbless?language=objc) 함수를 사용하면 새로운 권한 있는 도구(**root**로 실행)를 설치할 수 있습니다. **root로 실행 중인 프로세스가** **smd**에 접속하면 다른 검사는 수행되지 않습니다.

따라서 서비스 **B**는 **`diagnosticd`** 입니다. **root**로 실행되며 프로세스를 **모니터링**하는 데 사용할 수 있기 때문입니다. 따라서 모니터링이 시작되면 **초당 여러 메시지를 전송합니다.**

공격을 수행하려면:

1. 표준 XPC 프로토콜을 사용해 `smd`라는 서비스에 **연결**을 시작합니다.
2. `diagnosticd`에 대한 보조 **연결**을 설정합니다. 일반적인 절차와 달리 새 Mach 포트 두 개를 생성해 보내는 대신, 클라이언트 포트의 send right를 `smd` 연결에 연결된 **send right**의 복제본으로 대체합니다.
3. 그 결과 XPC 메시지는 `diagnosticd`로 전달되지만, `diagnosticd`의 응답은 `smd`로 다시 라우팅됩니다. `smd`에서는 사용자와 `diagnosticd` 양쪽에서 보낸 메시지가 모두 동일한 연결에서 온 것처럼 보입니다.

![익스플로잇 과정을 보여 주는 이미지](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/exploit.png)

4. 다음 단계에서는 `diagnosticd`에 선택한 프로세스(사용자 자신의 프로세스일 수도 있음)의 모니터링을 시작하도록 지시합니다. 동시에 일상적인 1004 메시지를 `smd`에 대량으로 보냅니다. 여기서의 목적은 상승된 권한으로 도구를 설치하는 것입니다.
5. 이 작업은 `handle_bless` 함수에서 경쟁 조건을 유발합니다. 타이밍이 중요합니다. `xpc_connection_get_pid` 함수 호출은 사용자의 프로세스 PID를 반환해야 합니다(권한 있는 도구가 사용자의 앱 번들 안에 있으므로). 하지만 `connection_is_authorized` 하위 루틴 내의 `xpc_connection_get_audit_token` 함수는 `diagnosticd`에 속한 감사 토큰을 참조해야 합니다.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="variant-2-reply-forwarding"></span>변형 2: 응답 전달

XPC(Cross-Process Communication) 환경에서는 이벤트 핸들러가 동시에 실행되지는 않지만, 응답 메시지 처리에는 고유한 동작 방식이 있습니다. 구체적으로, 응답을 기다리는 메시지를 보내는 방법은 다음 두 가지입니다:

1. **`xpc_connection_send_message_with_reply`**: 이 경우 XPC 메시지는 지정된 큐에서 수신 및 처리됩니다.
2. **`xpc_connection_send_message_with_reply_sync`**: 반대로 이 메서드에서는 XPC 메시지가 현재 디스패치 큐에서 수신 및 처리됩니다.

이 차이는 **XPC 이벤트 핸들러가 실행되는 동안 응답 패킷이 동시에 파싱될 가능성**을 허용하므로 중요합니다. 특히 `_xpc_connection_set_creds`는 감사 토큰이 부분적으로 덮어써지는 것을 방지하기 위해 잠금을 구현하지만, 이 보호는 연결 객체 전체에 적용되지는 않습니다. 따라서 패킷을 파싱한 시점과 이벤트 핸들러를 실행하는 시점 사이에 감사 토큰을 바꿀 수 있는 취약점이 발생합니다.

이 취약점을 악용하려면 다음과 같은 설정이 필요합니다:

- 연결을 설정할 수 있는 두 개의 Mach 서비스(**`A`** 와 **`B`**)가 있어야 합니다.
- 서비스 **`A`** 에는 특정 작업에 대한 권한 확인이 포함되어야 합니다. 해당 작업은 **`B`** 만 수행할 수 있으며 사용자의 애플리케이션은 수행할 수 없습니다.
- 서비스 **`A`** 는 응답을 예상하는 메시지를 보내야 합니다.
- 사용자는 응답을 받을 수 있도록 **`B`** 에 메시지를 보낼 수 있습니다.

악용 과정은 다음 단계로 이루어집니다:

1. 서비스 **`A`** 가 응답을 기대하는 메시지를 보낼 때까지 기다립니다.
2. **`A`** 에 직접 응답하는 대신, 응답 포트를 가로채 서비스 **`B`** 에 메시지를 보내는 데 사용합니다.
3. 그런 다음 금지된 동작이 포함된 메시지를 전송하고, 이 메시지가 **`B`** 의 응답과 동시에 처리되기를 기대합니다.<sup>[[1]](#references)</sup>

아래는 설명한 공격 시나리오를 시각적으로 나타낸 것입니다:

<figure><img src="../../../../../../images/image (33).png" alt="https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/variant2.png" width="563"><figcaption></figcaption></figure>

## <span class="translation-source-anchor" id="discovery-problems"></span>발견 과정의 문제점

- **인스턴스 탐색의 어려움**: `xpc_connection_get_audit_token` 사용 인스턴스를 정적 및 동적으로 찾는 일이 어려웠습니다.
- **방법론**: Frida를 사용해 `xpc_connection_get_audit_token` 함수를 후킹하고 이벤트 핸들러에서 시작되지 않은 호출을 필터링했습니다. 하지만 이 방법은 후킹한 프로세스에만 적용할 수 있었고, 실제 사용이 필요했습니다.
- **분석 도구**: IDA/Ghidra와 같은 도구로 도달 가능한 mach 서비스를 조사했지만, dyld 공유 캐시와 관련된 호출 때문에 분석에 시간이 오래 걸리고 복잡했습니다.
- **스크립트의 한계**: `dispatch_async` 블록에서 `xpc_connection_get_audit_token`을 호출하는 코드를 분석하는 스크립트를 작성하려 했지만, 블록 구문 분석과 dyld 공유 캐시와의 상호작용이 복잡해 어려움을 겪었습니다.<sup>[[1]](#references)</sup>

## 수정 사항 <a href="#the-fix" id="the-fix"></a>

- **보고된 문제**: `smd`에서 발견된 일반적인 문제와 구체적인 문제를 상세히 설명한 보고서를 Apple에 제출했습니다.
- **Apple의 대응**: Apple은 `xpc_connection_get_audit_token`을 `xpc_dictionary_get_audit_token`으로 대체해 `smd`의 문제를 해결했습니다.<sup>[[1]](#references)[[2]](#references)</sup>
- **수정의 성격**: `xpc_dictionary_get_audit_token` 함수는 수신한 XPC 메시지와 연결된 mach 메시지에서 감사 토큰을 직접 가져오므로 안전한 것으로 간주됩니다. 하지만 `xpc_connection_get_audit_token`과 마찬가지로 공개 API에는 포함되어 있지 않습니다.
- **포괄적인 수정의 부재**: 연결에 저장된 감사 토큰과 일치하지 않는 메시지를 폐기하는 등 Apple이 더 포괄적인 수정을 적용하지 않은 이유는 여전히 불분명합니다. 일부 상황(예: `setuid` 사용)에서는 감사 토큰이 정당하게 변경될 수 있다는 점이 원인일 수 있습니다.
- **현재 상태**: iOS 17과 macOS 14에서도 문제가 지속되어, 문제를 찾아내고 이해하려는 사람들에게 어려움을 초래합니다.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="finding-vulnerable-code-paths-in-practice-20242025"></span>실제 환경에서 취약한 코드 경로 찾기(2024–2025)

이 취약점 유형을 대상으로 XPC 서비스를 감사할 때는 메시지 이벤트 핸들러 외부에서 수행되거나 응답 처리와 동시에 수행되는 권한 확인에 주목하세요.

정적 분석을 위한 단서:
- `dispatch_async`/`dispatch_after`를 통해 대기열에 추가된 블록이나 메시지 핸들러 외부에서 실행되는 다른 작업자 대기열에서 도달할 수 있는 `xpc_connection_get_audit_token` 호출을 검색합니다.
- 연결별 상태와 메시지별 상태를 혼합하는 권한 확인 도우미를 찾아보세요(예: `xpc_connection_get_pid`에서 PID를 가져오면서 `xpc_connection_get_audit_token`에서 감사 토큰을 가져오는 경우).
- NSXPC 코드에서는 `-listener:shouldAcceptNewConnection:`에서 확인을 수행하는지 검증합니다. 메시지별 확인이라면 하위 수준 코드에서 메시지별 감사 토큰(예: 메시지의 딕셔너리에 대해 `xpc_dictionary_get_audit_token`을 호출하는 방식)을 사용하는지도 확인합니다.

동적 분석을 위한 팁:
- `xpc_connection_get_audit_token`을 후킹하고, 사용자 스택에 이벤트 전달 경로(예: `_xpc_connection_mach_event`)가 포함되지 않은 호출을 표시합니다. Frida 후킹 예시:

```javascript
Interceptor.attach(Module.getExportByName(null, 'xpc_connection_get_audit_token'), {
  onEnter(args) {
    const bt = Thread.backtrace(this.context, Backtracer.ACCURATE)
      .map(DebugSymbol.fromAddress).join('\n');
    if (!bt.includes('_xpc_connection_mach_event')) {
      console.log('[!] xpc_connection_get_audit_token outside handler\n' + bt);
    }
  }
});
```

Notes:
- macOS에서 보호된 바이너리나 Apple 바이너리를 계측하려면 SIP를 비활성화하거나 개발 환경을 사용해야 할 수 있습니다. 자체 빌드 또는 사용자 공간 서비스를 테스트하는 편이 좋습니다.
- 응답 전달 경쟁 상태(변형 2)의 경우, `xpc_connection_send_message_with_reply`와 일반 요청의 타이밍을 퍼징해 응답 패킷의 동시 파싱을 모니터링하고, 권한 부여 중 사용되는 유효 감사 토큰에 영향을 줄 수 있는지 확인합니다.

## <span class="translation-source-anchor" id="exploitation-primitives-you-will-likely-need"></span>필요할 가능성이 높은 익스플로잇 프리미티브

- 다중 발신자 설정(변형 1): A와 B에 연결을 만들고, A의 클라이언트 포트에 대한 전송 권한을 복제한 뒤 이를 B의 클라이언트 포트로 사용하여 B의 응답이 A로 전달되게 합니다.

```c
// Duplicate a SEND right you already hold
mach_port_t dup;
mach_port_insert_right(mach_task_self(), a_client, a_client, MACH_MSG_TYPE_MAKE_SEND);
dup = a_client; // use `dup` when crafting B’s connect packet instead of a fresh client port
```

- 응답 하이재킹(변형 2): A의 대기 중인 요청에서 단일 전송 권한(응답 포트)을 가로챈 다음, 해당 응답 포트를 사용해 B에 조작된 메시지를 보내면 권한이 있는 요청이 파싱되는 동안 B의 응답이 A에 도착합니다.

이를 위해서는 XPC 부트스트랩 및 메시지 형식에 맞는 저수준 mach 메시지를 만들어야 합니다. 정확한 패킷 레이아웃과 플래그는 이 섹션의 mach/XPC 입문 페이지를 참조하세요.

## <span class="translation-source-anchor" id="useful-tooling"></span>유용한 도구

- XPC 스니핑/동적 검사: 오픈 소스 XPC 스니퍼인 gxpc를 사용하면 연결을 열거하고 트래픽을 관찰하여 다중 발신자 설정과 타이밍을 검증할 수 있습니다. 예: `gxpc -p <PID> --whitelist <service-name>`.
- libxpc의 전통적인 dyld 인터포징: 블랙박스 테스트 중 호출 지점과 스택을 기록하려면 `xpc_connection_send_message*` 및 `xpc_connection_get_audit_token`에 인터포즈를 적용합니다.



## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [섹터 7 – 한꺼번에 말하지 마세요! 감사 토큰 스푸핑으로 macOS 권한 상승](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/)
- [2] [Apple – macOS Ventura 13.4의 보안 콘텐츠에 관하여(CVE‑2023‑32405)](https://support.apple.com/en-us/106333)


{{#include ../../../../../../banners/hacktricks-training.md}}

