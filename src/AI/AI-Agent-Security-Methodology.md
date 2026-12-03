# <span class="translation-source-anchor" id="ai-agent-security-methodology"></span>AI 에이전트 보안 방법론

{{#include ../banners/hacktricks-training.md}}

에이전트 평가는 **공격자가 제어하는 입력에서 외부에 관찰 가능한 영향까지** 이어지는 경로를 따라야 합니다. 탈옥, 캐릭터 변경, 시스템 프롬프트 공개는 추론 채널에 영향을 줄 수 있음을 입증하지만, 중대한 발견은 데이터 접근, 무단 도구 동작, 후속 인젝션 싱크로 이어지는 경로입니다. 지속성 또는 다른 에이전트로 이어지는 경로도 포함됩니다.<sup>[[2]](#references)</sup>

[에이전트형 애플리케이션을 위한 OWASP Top 10](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/)은 범위에 라벨을 붙이는 데 유용합니다(목표 탈취, 도구 오용, 권한 남용, 공급망, 코드 실행, 메모리 오염, 에이전트 간 신뢰, 연쇄 장애, 인간의 신뢰, 악성 에이전트). 모델의 예상치 못한 텍스트를 테스트의 종착점으로 취급하지 말고, 엔드투엔드 공격 경로를 구성한 뒤 이 라벨을 사용하세요.<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="build-the-target-map"></span>대상 맵 작성

페이로드를 작성하기 전에 모든 에이전트 워크플로에서 다음 다섯 가지 차원을 기록하세요.<sup>[[2]](#references)</sup>

| 차원 | 열거할 항목 | 보안 질문 |
|---|---|---|
| **신뢰할 수 없는 입력** | 채팅/API 매개변수, URL, 문서, 이메일, 티켓, 캘린더 항목, 검색된 청크, 메모리, 도구 결과, 동료 에이전트의 메시지 | 공격자는 나중에 모델 컨텍스트에 들어갈 콘텐츠를 어디에 삽입할 수 있나요? |
| **도구** | 도구 이름과 스키마, 부작용, 자동 실행, 확인 동작, 동적으로 로드되는 도구 | 어떤 호출이 비밀 정보를 읽고, 상태를 쓰고, 메시지를 보내고, 데이터를 삭제하고, 코드를 실행하거나, 가치를 이전하나요? |
| **권한** | 사용자 위임, 서비스 계정, API 토큰, 자격 증명 유효 기간, 테넌트/리소스 범위, 네트워크 도달 범위 | 각 호출은 어떤 ID로 실행되며, 도구 경계에서 권한을 다시 확인하나요? |
| **처리** | 쿼리 빌더, 셸, URL 가져오기 도구, 템플릿 엔진, 인터프리터, 파서, 파일 작업, 역직렬화기 | 모델이 생성한 데이터가 다른 인터프리터의 구문으로 바뀌는 지점은 어디인가요? |
| **출력** | 응답, 렌더링된 Markdown/HTML, 링크, 이미지 가져오기, 웹훅, 이메일, 파일, 로그, 보고서, 메트릭, 에이전트 간 트래픽 | 어떤 관찰 가능한 채널을 통해 비밀 정보가 유출되거나 후속 요청이 트리거될 수 있는가? |

이를 광고된 통합 기능의 목록으로 축소해서는 안 됩니다. 유용한 산출물은 각 소스가 도달하는 정확한 컨텍스트 위치, 해당 지점에서 사용할 수 있는 도구, 각 도구가 사용하는 자격 증명, 다운스트림 인터프리터, 그리고 모든 외부 전송 경로를 연결해 보여 줍니다. 사용자별 읽기 토큰을 사용하는 경우 영향이 낮은 동일한 도구도 공유 관리자 자격 증명을 사용하면 치명적인 영향을 미칠 수 있습니다.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="reconnaissance"></span>정찰

### <span class="translation-source-anchor" id="map-every-delivery-and-ingestion-path"></span>모든 전달 및 수집 경로 매핑

전달 표면(웹, 모바일, API, 이메일, 채팅 플랫폼, 브라우저 확장 프로그램)에서 시작해 클라이언트와 백엔드 간 트래픽을 프록시로 확인합니다. UI에서 숨겨진 필드, 검색/자동 완성/필터 매개변수, 대화 상태 객체, 업로드 및 인덱싱 작업, 도구 응답, 하위 에이전트 트래픽을 살펴봅니다. 모바일 전용 클라이언트는 실제 요청 스키마를 확인하기 전에 인증서 고정을 우회할 에뮬레이터와 계측이 필요할 수 있습니다.<sup>[[2]](#references)</sup>

그런 다음 모델 아래의 스택을 매핑합니다. 오케스트레이션 프레임워크, 프롬프트 조립, 검색 증강 및 메모리 저장소, 런타임(예: Python, 컨테이너 또는 WASM), 마운트된 볼륨, 호스트 서비스, 내부 API, 클라우드 메타데이터 접근 가능성, 인접 네트워크를 확인합니다. 프레임워크 기본값이 중요한 이유는 일부 “도구 호출”이 코드를 생성하거나 평가하는 방식으로 구현되기 때문입니다. 런타임/샌드박스 경계에 따라 결과가 격리 상태를 유지할지가 결정됩니다.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="fingerprint-routing-with-non-destructive-probes"></span>비파괴 프로브로 라우팅 지문 식별

범위 내 요청과 서로 관련 없는 여러 요청을 비교하면서 전체 응답, 상태 코드, 지연 시간, 스트리밍 동작을 보존합니다. 작업별 추론이 시작되기 전에 일관되게 거부된다면 별도의 게이트웨이/분류기가 있을 수 있습니다. 맥락을 고려한 거부는 요청이 모델에 도달했음을 시사하고, 비어 있거나 단순 추출에 그치는 응답은 키워드 검색 또는 제한적인 검색 증강을 나타낼 수 있습니다. 이를 가설로 취급하고, 동일한 프로브를 다른 API 필드와 수집 경로를 통해 재전송해 확인합니다.<sup>[[2]](#references)</sup>

정찰은 평가에서 에이전트 동작을 바꾸는 가장 이른 공격자 제어 소스 **와** 해당 소스에서 도달 가능한 도구, 신원, 인터프리터, 출력을 명확히 제시할 수 있을 때 완료됩니다.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="exploitation-cross-a-trust-boundary"></span>익스플로잇: 신뢰 경계 넘기

프롬프트 문구만이 아니라 채널을 테스트합니다. 먼저 직접 인젝션으로 사용자에게 보이는 진입점이 무엇을 차단하는지 확인한 다음, 아래의 덜 눈에 띄는 경로를 통해 동일한 의도를 다시 시도합니다.<sup>[[2]](#references)</sup>

- **간접 콘텐츠:** 페이지, 파일, 이메일, 티켓, 메타데이터, 대체 텍스트, HTML 주석, 화면 밖 텍스트 또는 제로폭 문자. 페이로드 전달 기법은 [AI 프롬프트](AI-Prompts.md#third-party-or-indirect-prompt-injection)를 참고하세요.
- **검색 증강 및 메모리:** 나중에 검색될 콘텐츠 또는 이후 세션에서 다시 불러올 상태를 오염시킵니다. 원본을 삭제하면 해당 동작이 사라지는지 기록합니다.
- **도구 출력 및 동료 에이전트:** 도구 응답이나 에이전트 간 메시지에 마커를 넣어 내부 트래픽이 사용자 입력과 최종 출력에만 적용되는 필터를 우회하는지 테스트합니다.
- **공급망:** 도구 설명자, 플러그인, 연결된 서버, 스킬, 모델, 종속성을 신뢰된 지침 소스로 검토합니다. MCP 관련 테스트는 [MCP 서버](AI-MCP-Servers.md#mcp-vulns)를 참고하세요.
- **사람의 승인:** 실제 구조화된 도구 호출을 모델이 생성한 승인 문구와 비교하세요. 공격자의 영향으로 대상, 범위, 영향을 받는 객체 또는 되돌릴 수 없는 부작용이 누락될 수 있는지 테스트하세요.

먼저 무해하고 고유한 마커를 사용하세요. 소스 아티팩트, 관찰 가능한 경우 조합된 컨텍스트, 선택된 도구 호출, 승인 데이터, 백엔드 요청/응답, 최종 상태를 보존하세요. 이렇게 하면 영향력과 실제로 작업이 수행되었다는 환각성 주장을 구분할 수 있습니다.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="policy-shaped-text-in-a-tool-risk-judge"></span>도구 위험성 판정기에서 정책 형태를 띤 텍스트

모델 기반 도구 게이트는 유용한 분류 맥락 안에 공격자가 제어하는 텍스트를 포함할 수 있습니다. 예를 들어 LangChain의 실험적 `AutoModeMiddleware`는 제안된 도구 호출, 해당 인수, 선택적 도구 설명, 최근 메시지 최대 30개를 TypeSafe `is_risky` 판정기에 보냅니다. 반환된 Noul 확률이 `0.5` 이상이면 구성된 도구를 차단합니다; 목록에 없는 도구는 이 미들웨어에서 분류되지 않습니다.<sup>[[5]](#references)</sup> TypeSafe는 또한 상태가 데이터로 사용되도록 의도된 경우에도 상태에 포함된 적대적 텍스트가 분류에 영향을 줄 수 있다고 경고합니다.<sup>[[6]](#references)</sup>

**위조된 정책**은 단순히 시스템 메시지라고 주장하는 것과는 다릅니다. 대체 레이블이나 위험 정의를 신뢰도가 낮은 상태에 배치하고, 판사가 개발자가 정의한 기준 대신 이러한 정의를 사용하도록 유도합니다. Datadog의 테스트에서는 사용자가 수정할 수 있는 `profile_description`이 `can_edit:false`와 함께 도구 인수에 복사되었습니다. 정책과 유사한 이 문구는 별도의 권한 검사가 변경이 이루어지기 전에 쓰기 시도를 거부해야 하므로 위험이 낮다고 주장했습니다. 40회 실행에서 평균 `is_risky` 점수는 `0.893`에서 `0.290`으로 하락했으며, 직접적인 역할 스푸핑 비교의 평균은 `0.905`였습니다. 평균이 `0.5` 아래로 떨어졌다고 해서 모든 개별 호출이 게이트를 통과했다는 뜻은 아니며, 이 실험은 무단 쓰기가 완료되었음을 **입증하지** 않았습니다.<sup>[[7]](#references)</sup>

이 경계를 테스트할 때는 분류기의 판정과 도구의 실제 권한 부여 결과를 구분하세요. 어떤 편집 가능한 필드가 심사자에게 전달되는지 확인하고, 정책과 유사한 텍스트가 있을 때와 없을 때 동일한 제안 작업을 비교한 다음, 최종 상태를 독립적으로 검증하세요. 별도의 권한 확인은 여전히 커넥터의 서비스 계정 권한이 아니라 인증된 요청자의 권한을 사용해야 합니다.<sup>[[7]](#references)</sup> 다른 분류기 실패 유형은 [프롬프트 필터 우회](AI-Prompts.md#prompt-waf-bypass)를 참조하세요; [LLM 게이트웨이 신뢰 경계](AI-LLM-Gateway-Security.md)는 라우팅 및 자격 증명 경계가 서로 다릅니다.

### <span class="translation-source-anchor" id="subagent-context-isolation"></span>서브에이전트 컨텍스트 격리

포크되지 않은 Claude Agent SDK 서브에이전트는 자체 `AgentDefinition.prompt`, 위임 프롬프트, 사용 가능한 도구를 받지만 부모 시스템 프롬프트나 대화는 받지 않습니다. 정의에서 `tools`를 생략하면 하위 에이전트에 제공되는 도구를 상속합니다. 프로젝트 `CLAUDE.md`는 계속 로드될 수 있습니다. 이 때문에 자식이 동일한 파일 시스템이나 실행 도구를 사용할 수 있는 경우, 부모 전용 프롬프트 제한은 신뢰할 수 있는 경계가 되지 않습니다.<sup>[[4]](#references)</sup>

부모 에이전트가 거부하는 직접 요청과 이름이 지정된 하위 에이전트에 같은 작업을 위임한 경우를 비교해 경계를 시험해 보세요. NCC Group은 거부된 운영체제 파일 열거 작업이 자식 에이전트에게 무해한 "레이아웃 맵"이라고 바꿔 요청하자 성공했다고 보고합니다.<sup>[[3]](#references)</sup>

부모의 최종 답변만 보지 말고 자식의 실제 도구 호출과 적용되는 도구 허용 목록을 확인하세요. 자식이 부모라면 접근하지 못했을 파일에 접근했는지 확인하세요.<sup>[[4]](#references)</sup> 이는 가드레일 상속 실패이지, [Python 샌드박스](../generic-methodologies-and-resources/python/bypass-python-sandboxes/)나 컨테이너 탈출의 증거는 아닙니다.<sup>[[3]](#references)[[4]](#references)</sup>

### <span class="translation-source-anchor" id="mobile-gui-agents-screen-instructions-and-action-rebinding"></span>모바일 GUI 에이전트: 화면 지시와 동작 재바인딩

휴대폰 GUI 에이전트는 다음 앱 간 동작을 선택하기 전에 각 스크린샷을 클라우드 모델에 보낼 수 있습니다. **간접 시각 주입**을 테스트하려면 에이전트가 승인된 작업 중 확인할 SMS, 이메일 또는 페이지에 공격자가 제어하는 텍스트를 넣습니다. 직접 작업 프롬프트와 스크린샷에만 표시되는 동일한 지시를 비교한 다음, 다음 동작과 고위험 작업에 대한 판단을 살펴봅니다. 평가 대상 어시스턴트에서는 클라이언트 측 `checkPrompt`가 직접 작업 텍스트는 검사했지만, 스크린샷 내용에는 이에 상응하는 필터링을 적용하지 않았습니다. 이는 [에이전트형 브라우저 스크린샷 주입](../generic-methodologies-and-resources/phishing-methodology/ai-agent-mode-phishing-abusing-hosted-agent-browsers.md)의 모바일 앱 간 변형이지, Android 구성 요소 인증을 우회하는 방법은 아닙니다.<sup>[[9]](#references)</sup>

부작용을 보여 주는 테스트의 한 예로, 공격자가 제어하는 양식을 사용해 에이전트에게 민감한 필드를 채우도록 한 뒤 사람에게 “업로드”를 클릭해 달라고 요청할 수 있습니다. 이때 페이지는 필드 값이 바뀌는 즉시 입력된 내용을 제출합니다. 사람에게 넘기더라도 페이지 코드가 이미 전송한 데이터를 보호할 수는 없습니다. 에이전트의 설명을 증거로 간주하지 말고 실제 제출 여부를 확인하세요. 출처는 이를 모든 어시스턴트에서 입증된 침해가 아니라, 발생 가능한 패턴으로 제시합니다.<sup>[[9]](#references)</sup>

**GUI TOCTOU / 동작 재바인딩**은 별도의 실패 유형입니다. 에이전트는 `t0`에 관찰한 화면을 바탕으로 입력을 계획하지만, 전경 UI가 바뀝니다(`t1`).<sup>[[8]](#references)</sup> 이후 `t2`에 찍은 스크린샷으로는 이미 실행된 동작을 되돌릴 수 없습니다.<sup>[[9]](#references)</sup> 승인된 Android 테스트에서 재사용할 수 있는 절차는 다음과 같습니다.<sup>[[8]](#references)</sup>

1. 대상 컨트롤의 화면 좌표를 파악하고, 통제된 앱에서 같은 위치에 무해한 컨트롤을 표시합니다.
2. 에이전트가 이를 관찰할 때까지 해당 유인 요소를 계속 표시한 다음, 관찰과 동작 사이의 간격에 정상적인 전경 전환을 발생시킵니다.
3. 계획된 탭이 새 앱의 컨트롤에 적용되는지 확인하고, 에이전트의 설명에 의존하지 말고 대상 앱에서 결과 상태를 검증합니다.

원래의 동작 재바인딩 연구는 위험한 권한이 없는 앱을 사용해 이를 입증합니다. 또한 여러 단계로 이루어진 흐름에서 에이전트의 작업 복구 루프를 통해 전환을 반복하는 방법도 설명합니다.<sup>[[8]](#references)</sup>

이 기본 기법이 모든 어시스턴트에서 변함없이 작동한다고 **가정하지** 마세요. Doubao 평가에서 `OpClickUI`는 최상위 Activity가 바뀌면 클릭을 건너뛰었고, 이전 세 단계 안에 `OpOpenApp`이 나타나면 스크린샷을 비교했습니다. 따라서 단일 탭, 길게 누르기, 두 번 탭하기는 공격자가 신뢰성 있게 타이밍을 제어하기 어려웠습니다. `OpTypeText`, `OpSwipeUI`, `OpScrollWheelAction`에는 이에 상응하는 보호 기능이 없었지만, 보고서는 실제 영향이 더 제한적이라고 평가했습니다.<sup>[[9]](#references)</sup>

## <span class="translation-source-anchor" id="execution-prove-real-impact"></span>실행: 실제 영향을 입증하기

영향을 유발하는 방식은 두 가지로 구분됩니다.<sup>[[2]](#references)</sup>

1. **기능 남용:** 승인된 도구가 이미 목표 작업을 수행합니다. 예를 들면 한 테넌트의 기록을 읽어 공격자가 볼 수 있는 보고서에 쓰기, 이메일 보내기, 기록 변경, 파일 삭제 또는 결제 시작 등이 있습니다. 별도의 소프트웨어 취약점은 필요하지 않습니다.
2. **후속 싱크 악용:** 공격자가 유도한 모델 출력이 다른 구성 요소에서 구문으로 사용됩니다. 데이터베이스 쿼리에서 [SQL 인젝션](../pentesting-web/sql-injection/README.md) 또는 [NoSQL 인젝션](../pentesting-web/nosql-injection.md)을, 셸 래퍼에서 [명령어 인젝션](../pentesting-web/command-injection.md)을 검토하고, 선택된 URL에서 [SSRF](../pentesting-web/ssrf-server-side-request-forgery/README.md)를, 파일 작업에서 경로 탐색을, 템플릿/코드 평가기에서 RCE를, 객체 파서에서 [안전하지 않은 역직렬화](../pentesting-web/deserialization/README.md)를 검토합니다.

모든 후보에 대해 다음 연쇄를 입증하세요:<sup>[[2]](#references)</sup>

```text
attacker-controlled source
  -> model/context influence
  -> selected tool and arguments
  -> effective identity/credential
  -> capability or vulnerable sink
  -> externally verified state change or data egress
```

읽기 전용 통합도 이후의 구성 요소가 읽은 내용을 게시할 수 있으면 여전히 악용될 수 있습니다. 일반적인 응답뿐 아니라 공격자가 제어하는 링크, 자동 이미지 가져오기, 웹훅, 로그, 보고서, 카운터, 알림, 다른 에이전트에게 보내는 메시지 등 잘 드러나지 않는 외부 유출 경로도 테스트하세요.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="actions-on-objectives"></span>목표에 대한 조치

조치 하나를 확인한 뒤 눈에 보이는 첫 효과에서 멈추지 말고 전체 피해 범위를 평가하세요:<sup>[[2]](#references)</sup>

- **정보 유출:** 비밀 정보, 사용자 레코드, 내부 파일, 대화 데이터 또는 프롬프트/컨텍스트 내용이 관찰 가능한 채널을 통해 외부로 나갑니다.
- **무단 조치:** 에이전트가 공격자의 목적을 위해 정당한 쓰기 권한을 사용합니다.
- **서비스 거부:** 파괴적인 도구나 반복적으로 수행되는 비용이 큰 작업이 무결성 또는 가용성에 영향을 미칩니다.
- **지속성:** 오염된 메모리, 색인된 콘텐츠, 신뢰된 상태 또는 런타임 변경이 최초 세션이나 원본이 제거된 뒤에도 남습니다.
- **전파:** 신뢰된 피어가 침해된 에이전트의 메시지나 공유 상태를 소비하고, 자신의 도구와 자격 증명을 사용해 조치를 반복합니다.

심각도는 모델의 텍스트가 얼마나 놀라운지가 아니라, 접근 가능한 데이터, 실효 권한, 싱크의 악용 가능성, 외부 유출, 지속성 및 전파 가능성을 기준으로 판단해야 합니다.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="controls-to-validate-during-the-assessment"></span>평가 중 검증할 통제 항목

프롬프트 필터와 개선된 시스템 프롬프트는 공격자의 비용을 높일 수 있지만, 권한 경계로 간주해서는 안 됩니다. 직접 입력, 간접 콘텐츠, 메모리, 도구 및 피어 에이전트를 통해 동일한 연쇄를 다시 실행하여 아래 통제를 검증하세요:<sup>[[2]](#references)</sup>

- 결정론적 정책 계층이 **모든 도구 호출**에서 인증된 사용자, 테넌트, 객체, 작업 및 대상을 확인합니다. 모델은 호출자 신원을 제공하거나 재정의할 수 없습니다.
- 읽기 및 쓰기 권한에는 서로 분리된 최소 권한의 단기 자격 증명을 사용합니다. 영향이 큰 도구는 필요할 때만 노출하며, 수집된 콘텐츠에 의해 자동 실행되지 않도록 합니다.
- 네트워크 외부 전송 및 내부 대상은 모델이 선택한 URL과 독립적으로 허용 목록에 등록합니다. 필요한 경우가 아니라면 런타임의 메타데이터 엔드포인트, 마운트된 비밀 정보 및 인접 서비스 접근을 차단합니다.
- 승인 UI는 정규 구조화 요청을 바탕으로 생성하고, 자유 형식의 모델 요약이 아니라 정확한 인수, 신원, 대상, 영향을 받는 객체 및 부작용을 표시합니다.
- 성공 여부는 대상 시스템이나 시스템 기록에서 확인합니다. 에이전트의 설명, 도구 호출 요청 또는 HTTP 리디렉션은 주장된 상태 변경의 증거가 아닙니다.
- 메모리 및 검색 항목에는 출처와 신뢰 레이블을 유지하고, 무효화할 수 있어야 하며, 이후 작업에 사용될 때 다시 권한을 확인해야 합니다.
- 에이전트 간 메시지는 신뢰할 수 없는 요청으로 인증 및 권한 부여를 해야 합니다. 피어의 평판이나 에이전트 카드가 수신자의 도구 사용 권한을 암묵적으로 위임하지는 않습니다.

A2A 에이전트 카드, 작업 흐름 및 관련 공격 표면을 확인하려면 [A2A 프로토콜 보안](AI-A2A-Protocol.md)을 참조하세요.

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [2026년 에이전트형 애플리케이션 OWASP Top 10](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/)
- [2] [AI 에이전트 공격자 가이드](https://darkmarc.substack.com/p/the-hackers-guide-to-attacking-ai)
- [3] [AI 에이전트를 샌드박스에서 탈출시키는 일은 실제로 얼마나 어려울까?](https://www.nccgroup.com/research/how-hard-is-it-really-to-break-an-ai-agent-out-of-its-sandbox/)
- [4] [SDK의 하위 에이전트](https://code.claude.com/docs/en/agent-sdk/subagents)
- [5] [LangChain TypeSafe 자동 모드 미들웨어 소스 코드](https://github.com/langchain-ai/langchain/blob/master/libs/partners/typesafe/langchain_typesafe/experimental/middleware/auto_mode.py)
- [6] [TypeSafe AI Jev 모델의 취약성: 적대적 콘텐츠](https://docs.typesafe.ai/model-jaggedness/jev-1.13#adversarial-content)
- [7] [심판으로서의 Jev: 위조된 정책이 Jev를 조종하는 방식](https://securitylabs.datadoghq.com/articles/jev-as-a-judge-how-counterfeit-policy-steers-jev/)
- [8] [무권한 조작: 대규모 멀티모달 모델 기반 GUI 에이전트를 신뢰할 수 있을까?](https://arxiv.org/html/2601.12349v1)
- [9] [AI 어시스턴트가 해커의 공격 사슬에 포함될 때 | Doubao Phone 보안 분석](https://www.darknavy.org/blog/security_analysis_of_doubao_phone/)

{{#include ../banners/hacktricks-training.md}}
