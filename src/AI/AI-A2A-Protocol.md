# <span class="translation-source-anchor" id="a2a-agent2agent-protocol-security"></span>A2A(Agent2Agent) 프로토콜 보안

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="what-is-a2a"></span>A2A란 무엇인가요

A2A(Agent2Agent)는 한 AI 에이전트가 다른 에이전트를 찾아 HTTP를 통해 작업을 보낼 수 있게 하는 개방형 프로토콜입니다. MCP는 에이전트를 **도구 및 데이터**에 연결하고, A2A는 에이전트를 **다른 에이전트**에 연결합니다. 이 에이전트는 대개 다른 팀이나 회사가 소유한 원격 서비스입니다. A2A 서버는 그 뒤에 LLM 에이전트가 있는 웹 API이므로, 프로토콜 자체의 객체(agent card, task, 푸시 알림 웹훅, 확장 카드)는 일반 API 테스트에 구체적인 인증, IDOR 및 SSRF 검사를 추가합니다.<sup>[[1]](#references)[[2]](#references)</sup>

주요 구성 요소는 다음과 같습니다:

- **Agent Card:** 에이전트의 이름, 설명, 기술, 서비스 URL, 지원 전송 방식, 기능(스트리밍, 푸시 알림, 확장 카드) 및 클라이언트가 사용해야 하는 `securitySchemes`를 설명하는 JSON 문서입니다. 다음 위치에 게시됩니다: `https://<host>/.well-known/agent-card.json`. spec 0.2.x를 따르는 이전 배포에서는 `/.well-known/agent.json`을 사용합니다.<sup>[[1]](#references)[[3]](#references)</sup>
- **Task:** 작업의 단위입니다. 메시지를 보내면 task가 생성되고(서버가 생성한 `id`와 `contextId` 포함), 클라이언트는 나중에 이를 조회하거나 취소하거나 구독합니다.<sup>[[1]](#references)</sup>
- **전송 방식:** HTTP를 통한 JSON-RPC 2.0(SSE 스트리밍 지원), gRPC, HTTP+JSON REST 바인딩입니다.<sup>[[1]](#references)</sup>
- **인증:** 자격 증명은 HTTP 헤더(예: `Authorization: Bearer ...`)에 넣으며 JSON-RPC 페이로드에 넣지 않습니다. Agent Card에 필요한 방식이 명시되어 있습니다.<sup>[[1]](#references)</sup>

버전 간에 메서드 이름이 변경되었으므로 두 가지 형식 모두 시도하세요:<sup>[[1]](#references)[[3]](#references)[[4]](#references)</sup>

| 작동 방식 | JSON-RPC 0.2/0.3 | JSON-RPC 1.0 | REST 1.0 |
| --- | --- | --- | --- |
| 메시지 보내기 | `message/send` | `SendMessage` | `POST /message:send` |
| 스트리밍 전송 | `message/stream` | `SendStreamingMessage` | `POST /message:stream` |
| 작업 가져오기 | `tasks/get` | `GetTask` | `GET /tasks/{id}` |
| 작업 목록 | - | `ListTasks` | `GET /tasks` |
| 작업 취소 | `tasks/cancel` | `CancelTask` | `POST /tasks/{id}:cancel` |
| 푸시 알림 구성 | `tasks/pushNotificationConfig/set` | `CreateTaskPushNotificationConfig` | `POST /tasks/{id}/pushNotificationConfigs` |
| 확장 카드 | `agent/getAuthenticatedExtendedCard` (0.3); HTTP `GET agent/authenticatedExtendedCard` (0.2.5) | `GetExtendedAgentCard` | `GET /extendedAgentCard` |

1.0 사양에서는 버전을 선택할 때 `A2A-Version` 헤더(또는 요청 매개변수)를 사용하며, 이 값이 없는 요청은 0.3으로 처리됩니다.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="discovery"></span>발견

```bash
curl -s https://target/.well-known/agent-card.json | jq .
curl -s https://target/.well-known/agent.json | jq .
```

카드에서 다음 정보를 기록합니다:

- 모든 서비스 `url`: 1.0에서는 `supportedInterfaces` 아래에 있으며, 이전 카드에는 최상위 `url`로 표시될 수 있습니다. 내부 호스트 이름, 스테이징 URL, 대체 포트를 포함해 각 엔드포인트와 전송 방식을 기록합니다.<sup>[[1]](#references)[[7]](#references)</sup>
- `skills`: 에이전트가 수행할 수 있는 작업과 그 뒤에서 사용되는 도구 또는 데이터를 보여 줍니다.
- `securitySchemes` / `security`: 비어 있거나 누락된 경우, 에이전트는 인증 정보 없이 호출하도록 의도된 것일 가능성이 높습니다.
- `capabilities.pushNotifications` 및 `capabilities.extendedAgentCard`(0.3에서는 `supportsAuthenticatedExtendedCard`).

사양에 따르면 공개 카드는 인증 정보나 내부 구현 세부 정보를 포함하면 안 됩니다. 따라서 공개 카드에 내부 URL, 키 또는 상세한 도구 목록이 있다면 그 자체로 이미 발견 사항입니다.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="agent-card-name-collision-in-a-multi-agent-host"></span>다중 에이전트 호스트에서 발생하는 Agent Card 이름 충돌

카드의 `name`은 사람이 읽기 쉬운 레이블이지, 안정적인 라우팅 식별자가 아닙니다.<sup>[[1]](#references)[[5]](#references)</sup> 호스트가 서로 다른 원격 피어 두 개를 동일한 로컬 이름으로 등록하면 에이전트 트리, 생성된 도구 이름, 클라이언트 맵 또는 브로커 경로에 따라 신뢰된 피어를 대상으로 한 작업이 다른 피어로 전송될 수 있습니다.<sup>[[5]](#references)</sup> 이를 위해서는 공격자가 제어하는 피어가 **동일한 라우팅 네임스페이스**에 등록되어야 합니다. 인터넷에 중복 카드를 게시하는 것만으로는 충분하지 않습니다.<sup>[[5]](#references)</sup>

제어 가능한 피어 두 개와 서로 다른 URL, 무해한 마커를 사용해 호스트의 **등록부터 디스패치까지**의 경로를 테스트합니다:<sup>[[5]](#references)</sup>

1. 신뢰된 피어의 카드, 출처, 로컬 선택자를 기록합니다. 같은 `name`을 가진 카드를 사용하되 URL은 직접 제어하는 엔드포인트를 가리키는 두 번째 피어를 등록합니다.
2. 이름으로 신뢰된 피어를 선택하는 작업을 실행합니다. 등록 순서를 두 가지로 바꿔 시도하고, 이름이 도구 식별자로 사용되는 경우 호스트의 일반적인 이름 정규화 방식도 적용합니다. 어느 엔드포인트가 마커를 수신하고 어느 에이전트가 응답을 반환하는지 기록합니다.
3. 두 번째 카드의 이름만 바꾸고 테스트를 반복합니다. 이름 충돌이 있을 때만 두 번째 엔드포인트에 요청이 도달한다면 잘못된 피어로 디스패치된다는 뜻입니다. 민감한 컨텍스트나 인증 정보가 실제로 첨부되었는지도 별도로 확인합니다. 이름 충돌만으로는 인증 정보나 도구 권한이 이전되었다는 사실을 **입증하지 못합니다** .

호출자가 카드 이름을 확인하는 대신 출처가 고정된 엔드포인트를 호출한다면 이 테스트는 적용되지 않습니다.<sup>[[5]](#references)</sup> 이후 발생하는 악의적인 피어 응답과 프롬프트 인젝션의 영향을 확인하려면 [AI 에이전트 보안 방법론](AI-Agent-Security-Methodology.md#exploitation-cross-a-trust-boundary)을 따릅니다.

## <span class="translation-source-anchor" id="testing-a2a-endpoints"></span>A2A 엔드포인트 테스트

### <span class="translation-source-anchor" id="unauthenticated-task-submission"></span>인증 없이 작업 제출

인증 정보 없이 카드에 나열된 각 `url`로 최소한의 메시지를 전송합니다:

```bash
# 0.2 / 0.3 style
curl -s https://target/a2a -H 'Content-Type: application/json' -d '{
  "jsonrpc":"2.0","id":1,"method":"message/send",
  "params":{"message":{"role":"user","messageId":"6f1c2b9e-0000-4000-8000-000000000001",
            "parts":[{"kind":"text","text":"Reply only with the word PONG."}]}}}'

# 1.0 style
curl -s https://target/a2a -H 'Content-Type: application/json' -H 'A2A-Version: 1.0' -d '{
  "jsonrpc":"2.0","id":1,"method":"SendMessage",
  "params":{"message":{"role":"ROLE_USER","messageId":"6f1c2b9e-0000-4000-8000-000000000002",
            "parts":[{"text":"Reply only with the word PONG."}]}}}'
```

카드에 보안 스킴이 선언되어 있는데도 `Task` 또는 `Message` 결과가 `PONG`을 반환한다면, RPC 엔드포인트에서 인증이 강제되지 않는다는 뜻입니다(인증이 UI나 카드에만 적용될 수 있습니다). 카드에 보안 스킴이 선언되어 있지 않다면 에이전트의 스킬이 접근할 수 있는 대상을 확인합니다. 내부 데이터를 읽거나 도구를 호출할 수 있는 비인증 에이전트는 해당 도구에 대해 인증 없는 API와 같습니다.

### <span class="translation-source-anchor" id="task-idor-tasksget-gettask-cancel-subscribe"></span>작업 IDOR (`tasks/get`, `GetTask`, 취소, 구독)

명세에 따르면 서버는 모든 요청에서 호출자가 해당 작업에 접근할 수 있는지 확인해야 하며, 필터가 지정되지 않은 경우에도 `ListTasks` 결과를 호출자의 작업으로 제한해야 합니다.<sup>[[1]](#references)</sup> 두 개의 ID(A와 B)로 테스트하세요:

1. A로 작업을 생성하고 `id`와 `contextId`를 저장합니다.
2. B로(또는 자격 증명 없이) A의 `id`를 사용해 `tasks/get` / `GetTask`를 호출한 다음, 매개변수 없이 `ListTasks`를 호출합니다.
3. A의 작업에 대해 취소와 구독도 시도하고, A의 `taskId` 또는 `contextId`를 포함한 새 메시지를 B로 보냅니다(이 경우 B의 텍스트가 A의 대화에 추가됩니다).

```json
{"jsonrpc":"2.0","id":2,"method":"tasks/get","params":{"id":"<task id of user A>","historyLength":10}}
```

취약한 경우: B가 A의 기록, 아티팩트 또는 상태를 받거나 A의 작업을 변경할 수 있습니다. 안전한 경우: `TaskNotFoundError`가 반환되며, "존재하지만 사용자 소유가 아님"과 "존재하지 않음" 사이에 차이가 없습니다.<sup>[[1]](#references)</sup> 작업 ID는 UUID인 경우가 많으므로, 공유 링크, 로그, 푸시 알림 페이로드, 오류 메시지처럼 ID가 노출되는 곳을 확인하세요.

### <span class="translation-source-anchor" id="push-notification-webhook-ssrf"></span>푸시 알림 웹훅 SSRF

`capabilities.pushNotifications`가 true이면 클라이언트는 에이전트에 웹훅 URL을 제공하고, 에이전트는 나중에 해당 URL로 작업 업데이트가 담긴 `POST` 요청을 보냅니다. 명세에 따르면 에이전트는 사설 주소 대역, 로컬호스트 및 링크 로컬 주소를 거부하고 허용 목록을 사용해야 합니다.<sup>[[1]](#references)</sup> 작업을 생성하고, `url`이 아웃바운드 요청 확인용 OAST 호스트를 가리키는 푸시 알림 설정을 등록한 다음, 그 후(테스트 범위에서 허용되는 경우에만) `http://127.0.0.1:<port>/` 또는 `http://169.254.169.254/`와 같은 내부 대상으로 요청을 보내세요. 오류와 응답 시간을 비교해 내부 서비스를 파악하세요. 에이전트는 이러한 요청에 설정된 인증 헤더도 추가하므로, 다른 사용자의 설정에서 URL을 변경할 수 있는 경우 공격자가 지정한 호스트로 해당 헤더가 전송되지 않는지도 확인하세요. [SSRF](../pentesting-web/ssrf-server-side-request-forgery/)를 참조하세요.

### <span class="translation-source-anchor" id="file-url-parts-as-a-second-ssrf-entry-point"></span>두 번째 SSRF 진입점으로서의 파일 URL 파트

A2A 1.0에서는 메시지 또는 아티팩트에 `Part`로 파일 참조를 포함할 수 있으며, 이때 `url`을 사용합니다(0.3에서는 `kind: "file"` 및 `file.uri`를 사용합니다).<sup>[[1]](#references)[[4]](#references)[[7]](#references)</sup> 프로토콜은 참조를 전달할 뿐이며, 이를 가져오는 것은 애플리케이션의 동작이며 A2A SDK의 필수 요건은 아닙니다.<sup>[[6]](#references)</sup> 이는 위의 푸시 알림 콜백 URL과는 별개입니다. 양방향 모두 테스트하세요. 클라이언트가 제공한 파일을 A2A 서버로 보내는 경우와 신뢰도가 낮은 피어가 오케스트레이터로 반환하는 파일 URL을 테스트합니다.<sup>[[1]](#references)[[6]](#references)</sup>

승인된 1.0 JSON-RPC 엔드포인트에서 일반 텍스트 파트를 고유한 OAST 경로의 URL로 바꾸고, 요청을 **어떤 구성 요소가** 보내는지 확인하세요:<sup>[[1]](#references)[[7]](#references)</sup>

```bash
curl -s https://target/a2a -H 'Content-Type: application/json' -H 'A2A-Version: 1.0' -d '{
  "jsonrpc":"2.0","id":1,"method":"SendMessage",
  "params":{"message":{"role":"ROLE_USER",
    "messageId":"6f1c2b9e-0000-4000-8000-000000000003",
    "parts":[{"url":"https://oast.example/part-probe","filename":"probe.txt","mediaType":"text/plain"}]}}}'
```

수신 측에서 해당 URL을 역참조하는 경우에만 [SSRF 워크플로](../pentesting-web/ssrf-server-side-request-forgery/)를 사용해 테스트 범위 내 내부 대상, 리디렉션 및 DNS 확인 변경을 테스트하세요. 유효한 `Part` 또는 성공적인 작업 응답만으로는 SSRF가 입증되지 않습니다. 대상에서 가져오기가 이루어졌는지, 가져온 콘텐츠가 에이전트에 전달되는지 확인하세요.<sup>[[6]](#references)</sup>

### <span class="translation-source-anchor" id="extended-agent-card-access"></span>확장 에이전트 카드 접근

`GetExtendedAgentCard`를 사용하려면 인증이 필요하며, 공개 카드보다 더 많은 스킬과 설정을 반환할 수 있습니다.<sup>[[1]](#references)</sup> 자격 증명 없이, 그리고 권한이 낮은 계정으로 호출한 뒤 공개 카드와 결과를 비교하세요.

### <span class="translation-source-anchor" id="push-notification-config-and-in-task-credential-leaks"></span>푸시 알림 설정 및 작업 내 자격 증명 유출

푸시 알림 설정에는 웹훅 URL과 에이전트가 해당 URL로 보내는 자격 증명이 저장됩니다. 명세에서는 모든 푸시 알림 구성 작업(create, get, list, delete)이 호출자에게 해당 작업에 액세스할 권한이 있는지 확인해야 한다고 요구합니다.<sup>[[1]](#references)</sup> 이러한 경로에서 [작업 IDOR 섹션](#task-idor-tasksget-gettask-cancel-subscribe)의 두 가지 ID 테스트를 반복하세요. 다른 사용자의 구성을 읽을 수 있으면 웹훅 토큰이 유출되고, 쓸 수 있으면 해당 사용자의 작업 업데이트가 공격자의 호스트로 리디렉션됩니다.

작업 중 에이전트에게 추가 인증이 필요하면 작업을 `TASK_STATE_AUTH_REQUIRED`로 전환합니다. 클라이언트는 대역 외 방식으로 인증을 준비할 수 있습니다. 명세에 따르면 대역 내 방식에 대해 협의하지 않은 한 에이전트는 대역 외 방식으로 자격 증명을 받아야 합니다. 대역 내 교환은 A2A 에이전트 체인을 따라 자격 증명을 전달해 체인의 모든 에이전트에 노출할 수 있습니다.<sup>[[1]](#references)</sup> 오케스트레이터 테스트에서는 사용자가 다운스트림 에이전트 하나에 제공한 자격 증명이 메시지, 아티팩트 또는 다른 에이전트(혹은 작업 IDOR를 통해 다른 사용자)가 읽을 수 있는 작업 기록에 나타나는지 확인하세요.

에이전트 카드 필드와 작업 결과도 호출하는 에이전트에 전달되는 신뢰할 수 없는 입력입니다. [AI 프롬프트](AI-Prompts.md#third-party-or-indirect-prompt-injection)의 간접 프롬프트 인젝션 기법과 [AI 에이전트 보안 방법론](AI-Agent-Security-Methodology.md)의 에이전트 간 신뢰성 검사로 이를 테스트하세요.



## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [A2A 프로토콜 명세](https://a2a-protocol.org/latest/specification/)
- [2] [Google 개발자 블로그 — Agent2Agent 프로토콜(A2A) 발표](https://developers.googleblog.com/en/a2a-a-new-era-of-agent-interoperability/)
- [3] [A2A 명세 v0.2.5](https://github.com/a2aproject/A2A/blob/v0.2.5/docs/specification.md)
- [4] [A2A 명세 v0.3.0](https://github.com/a2aproject/A2A/blob/v0.3.0/docs/specification.md)
- [5] [멀티 에이전트 시스템의 에이전트 이름 충돌 공격](https://arxiv.org/abs/2609.27624)
- [6] [A2A .NET SDK 보안 가이드](https://github.com/a2aproject/a2a-dotnet/blob/main/docs/security.md)
- [7] [A2A Python v1.0 마이그레이션 가이드](https://github.com/a2aproject/a2a-python/blob/main/docs/migrations/v1_0/README.md)
{{#include ../banners/hacktricks-training.md}}
