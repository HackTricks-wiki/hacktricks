# <span class="translation-source-anchor" id="ai-in-cybersecurity"></span>사이버 보안에서의 AI

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="main-machine-learning-algorithms"></span>주요 머신러닝 알고리즘

AI를 배우기 위한 가장 좋은 출발점은 주요 머신러닝 알고리즘이 어떻게 작동하는지 이해하는 것입니다. 이를 통해 AI의 작동 방식과 활용법, 공격 방법을 이해할 수 있습니다.


{{#ref}}
./AI-Supervised-Learning-Algorithms.md
{{#endref}}


{{#ref}}
./AI-Unsupervised-Learning-Algorithms.md
{{#endref}}


{{#ref}}
./AI-Reinforcement-Learning-Algorithms.md
{{#endref}}


{{#ref}}
./AI-Deep-Learning.md
{{#endref}}

### <span class="translation-source-anchor" id="model-data-preparation-and-evaluation"></span>모델 데이터 준비 및 평가

데이터셋 분할, 기본 지표, LLM 기반 채점의 답변 측 공격에 대해서는 [모델 데이터 준비 및 평가](AI-Model-Data-Preparation-and-Evaluation.md#attacking-llm-based-evaluation-with-answer-side-injection)를 참조하세요.

### <span class="translation-source-anchor" id="llms-architecture"></span>LLM 아키텍처

다음 페이지에서 트랜스포머를 사용해 기본적인 LLM을 구축하는 데 필요한 각 구성 요소의 기초를 알아볼 수 있습니다:


{{#ref}}
AI-llm-architecture/README.md
{{#endref}}

## <span class="translation-source-anchor" id="model-tools-and-platforms"></span>모델 도구 및 플랫폼

모델 실행, 미세 조정, 서빙 또는 테스트에 대해서는 [AI 모델 도구 및 플랫폼 가이드](AI-Model-Tools-and-Platforms.md)를 참조하세요.

## <span class="translation-source-anchor" id="ai-security"></span>AI 보안

### <span class="translation-source-anchor" id="llm-gateway-trust-boundaries"></span>LLM 게이트웨이 신뢰 경계

게이트웨이 보안에 대해서는 다음을 참조하세요:

{{#ref}}
AI-LLM-Gateway-Security.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-agent-security-methodology"></span>AI 에이전트 보안 방법론

{{#ref}}
AI-Agent-Security-Methodology.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-risk-frameworks"></span>AI 위험 프레임워크

AI 시스템 위험을 평가하기 위한 유용한 시작점으로 OWASP 머신러닝 보안 Top 10과 Google의 Secure AI Framework(SAIF)가 있습니다. 이 두 프레임워크는 AI 위험 프레임워크의 포괄적인 목록이라기보다는 상호 보완적입니다.<sup>[[1]](#references)[[2]](#references)</sup>


{{#ref}}
AI-Risk-Frameworks.md
{{#endref}}

### <span class="translation-source-anchor" id="mechanistic-interpretability-guided-adversarial-attacks"></span>메커니즘 해석 가능성 기반 적대적 공격

{{#ref}}
AI-Mechanistic-Interpretability-Adversarial-Attacks.md
{{#endref}}

### <span class="translation-source-anchor" id="embedded-browser-trust-boundaries"></span>임베디드 브라우저 신뢰 경계

데스크톱 어시스턴트의 브라우저 브리지, 탭 주소 스푸핑, 워커 컨텍스트에서의 로컬 파일 읽기에 대해서는 [AI 어시스턴트 임베디드 브라우저 신뢰 경계](AI-Embedded-Browser-Trust-Boundaries.md)를 참조하세요.

### <span class="translation-source-anchor" id="ai-prompts-security"></span>AI 프롬프트 보안

지난 몇 년간 LLM의 등장으로 AI 활용이 폭발적으로 늘었지만, LLM은 완벽하지 않으며 적대적 프롬프트에 속을 수 있습니다. AI를 안전하게 사용하는 방법과 공격하는 방법을 이해하는 데 매우 중요한 주제입니다:


{{#ref}}
AI-Prompts.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-models-rce"></span>AI 모델 원격 코드 실행(RCE)

개발자와 기업이 인터넷에서 내려받은 모델을 실행하는 것은 흔한 일이지만, 모델을 불러오는 것만으로도 시스템에서 임의의 코드가 실행될 수 있습니다. AI를 안전하게 사용하는 방법과 공격하는 방법을 이해하는 데 매우 중요한 주제입니다:


{{#ref}}
AI-Models-RCE.md
{{#endref}}

Keras `.keras`/HDF5 모델 로딩 위험, Lambda 레이어, 수정 후 가젯 분석에 대해서는 [Keras 모델 역직렬화 및 가젯 탐색](keras-model-deserialization-rce-and-gadget-hunting.md)을 참조하세요.

### <span class="translation-source-anchor" id="ai-assisted-kyc-bypass"></span>AI 지원 KYC 우회

생성형 비디오는 가상 카메라 주입 및 카메라 API 조작과 결합해 취약한 KYC, 연령 확인, 생체 인식 라이브니스 검증 절차를 우회할 수 있습니다:


{{#ref}}
KYC-Bypass-Using-AI.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-model-context-protocol"></span>AI 모델 컨텍스트 프로토콜

MCP(Model Context Protocol)는 AI 애플리케이션을 도구 및 데이터 소스에 연결하기 위한 개방형 프로토콜입니다. MCP 서버는 데이터와 작업을 노출할 수 있으므로, 보안 평가에는 권한 부여, 동의, 도구 입력 검증 및 신뢰 경계 검토가 포함되어야 합니다.<sup>[[3]](#references)</sup>


{{#ref}}
AI-MCP-Servers.md
{{#endref}}

MCP 클라이언트를 사용해 가로챈 웹 트래픽을 검토하는 방법은 [Burp MCP: LLM 지원 트래픽 검토](../pentesting-web/burp-mcp.md)를 참조하세요. MCP 서버 자체에 대한 테스트는 MCP 보안 장에서 다룹니다.

### <span class="translation-source-anchor" id="ai-agent-to-agent-a2a-protocol"></span>AI 에이전트 간(A2A) 프로토콜

A2A를 사용하면 에이전트 카드로 서로를 검색하고 HTTP를 통해 작업을 주고받을 수 있습니다. 에이전트 카드, 작업 권한 부여, 푸시 알림 웹훅, 확장 카드를 테스트하세요:

{{#ref}}
AI-A2A-Protocol.md
{{#endref}}

### <span class="translation-source-anchor" id="exposed-self-hosted-ai-services"></span>노출된 자체 호스팅 AI 서비스

인증 없이 실행되는 노출된 모델 러너, 에이전트 빌더, ML 데모 UI, 컴퓨팅 클러스터 및 벡터 데이터베이스의 핑거프린팅 및 테스트:

{{#ref}}
AI-Exposed-Self-Hosted-AI-Services.md
{{#endref}}

### <span class="translation-source-anchor" id="self-hosted-llm-inference-hardening"></span>셀프 호스팅 LLM 추론 보안 강화

온프레미스 배포 제어에 대해서는 [셀프 호스팅 LLM 추론 보안 강화](AI-Self-Hosted-LLM-Inference-Hardening.md)를 참조하세요. 프롬프트 유출, 루트리스 컨테이너, GPU 장치 액세스 및 LSM 격리.

### <span class="translation-source-anchor" id="ai-assisted-fuzzing--automated-vulnerability-discovery"></span>AI 지원 퍼징 및 자동화된 취약점 탐지


{{#ref}}
AI-Assisted-Fuzzing-and-Vulnerability-Discovery.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-assisted-source-review-and-vulnerability-validation"></span>AI 지원 소스 코드 검토 및 취약점 검증

소스/싱크 검토, 모바일 진입점 태스크플로, 커널 패턴 감사 및 증거 기반 검증:

{{#ref}}
AI-Assisted-Source-Review-and-Vulnerability-Validation.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-assisted-reverse-engineering"></span>AI 지원 리버스 엔지니어링

[부분 리프팅, 불변량 MBA 탐지, 환경 종속 디코딩 및 자동 추출기 검증](../reversing/reversing-tools-basic-methods/README.md#bypass-flattened-control-flow-with-a-narrow-execution-slice)

### <span class="translation-source-anchor" id="web-black-box-ai-pentester-bots"></span>웹 블랙박스 AI 침투 테스트 봇

LLM 기반 에이전트는 관측 가능성, 오케스트레이션, 인증된 세션 처리 및 적대적 검증이 지원될 때 장시간 실행되는 블랙박스 웹 침투 테스트 워크플로를 자동화할 수 있습니다:


{{#ref}}
Web-Black-Box-AI-Pentester-Bots.md
{{#endref}}



## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [OWASP 머신러닝 보안 10대 항목](https://owasp.org/www-project-machine-learning-security-top-10/)
- [2] [Google — 보안 AI 프레임워크(SAIF)](https://saif.google/)
- [3] [Model Context Protocol — 소개](https://modelcontextprotocol.io/docs/getting-started/intro)
{{#include ../banners/hacktricks-training.md}}
