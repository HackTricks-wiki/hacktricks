# <span class="translation-source-anchor" id="ai-model-tools-and-platforms"></span>AI 모델 도구 및 플랫폼

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="run--train-models-locally"></span>로컬에서 모델 실행 및 학습

### <span class="translation-source-anchor" id="hugging-face-transformers"></span>[**Hugging Face 트랜스포머**](https://github.com/huggingface/transformers)

Hugging Face Transformers는 텍스트, 비전, 오디오, 비디오 및 멀티모달 작업 전반에서 사전 학습된 모델을 불러오고, 학습하고, 제공하기 위한 오픈 소스 라이브러리입니다. 모델 및 데이터 세트 호스팅은 Hugging Face Hub에서 별도로 제공합니다.<sup>[[1]](#references)</sup>

### [**LangChain**](https://github.com/langchain-ai/langchain)

LangChain은 프롬프트 구성, 대화 기록 및 상태 관리, 도구, 검색 증강, 모델, API 및 데이터베이스 통합 기능을 활용해 모델 기반 애플리케이션과 에이전트를 구축하는 프레임워크입니다.<sup>[[2]](#references)</sup>

#### <span class="translation-source-anchor" id="test-langchain-serialized-object-revival"></span>LangChain 직렬화 객체 복원 테스트

애플리케이션이 **구조화된** 사용자 입력이나 모델 출력을 받는 경우, 중첩된 딕셔너리가 `metadata`, `additional_kwargs`, `response_metadata`, 저장된 채팅 기록 또는 실행 스트림에서 그대로 유지되는지 추적하세요. LangChain은 직렬화 객체에 `lc` 태그가 붙은 딕셔너리를 사용합니다. 영향을 받는 `dumps()`/`dumpd()` → `load()`/`loads()` 왕복 과정에서는 공격자가 제어하는 딕셔너리가 데이터로 남는 대신 프레임워크 객체로 복원될 수 있었습니다. 신뢰할 수 없는 매니페스트를 직접 불러오는 것도 위험합니다. 딕셔너리로 파싱되지 않는 일반 문자열 입력은 이 전제 조건에 해당하지 않습니다.<sup>[[10]](#references)[[11]](#references)</sup>

승인된 테스트에서는 문자열이 아니라 **중첩된 JSON 객체로** 무해한 생성자 형태의 카나리 값을 제출하고, 후속 기록이나 스트림에 원래 딕셔너리 대신 `AIMessage` 객체가 포함되는지 확인하세요:<sup>[[11]](#references)</sup>

```json
{"lc":1,"type":"constructor","id":["langchain_core","messages","ai","AIMessage"],"kwargs":{"content":"serialization-canary"}}
```

실제로 사용되는 경우 `RunnableWithMessageHistory`, `astream_log()`, `astream_events(version="v1")`를 확인하세요. 객체 복원이 성공하면 이후 채팅 기록이 오염될 수 있습니다. 더 광범위한 허용 목록을 사용하면 부작용이 있는 생성자를 가진 다른 신뢰된 클래스도 인스턴스화될 수 있습니다. 이를 제한 없는 pickle 실행과 동일시하지 마세요. 최초의 이스케이프 결함은 `langchain-core` 0.3.81/1.2.5에서 수정되었고, 이후 광범위한 허용 목록 및 비밀값 마커 수정은 0.3.85/1.3.3에 반영되었습니다. 신뢰할 수 없는 매니페스트에는 최신 릴리스를 사용하고 `allowed_objects`를 메시지 클래스 또는 명시적인 안전 목록으로 제한하세요. `secrets_from_env=False`로 설정하세요.<sup>[[10]](#references)[[11]](#references)[[12]](#references)</sup> [에이전트 신뢰 경계 매핑](AI-Agent-Security-Methodology.md)은 [모델 파일 로드 RCE](AI-Models-RCE.md)와 구분해야 합니다.

### [**LitGPT**](https://github.com/Lightning-AI/litgpt)

LitGPT는 지원되는 언어 모델의 사전 학습, 미세 조정, 평가 및 배포를 위한 읽기 쉬운 구현과 명령줄 워크플로를 제공합니다.<sup>[[3]](#references)</sup>

### [**LitServe**](https://github.com/Lightning-AI/LitServe)

**설명:**\
LitServe는 배칭, 스트리밍, 가속 및 확장을 위한 후크를 갖춘 추론 API를 제공하는 Lightning AI의 모델 서빙 프레임워크입니다.<sup>[[4]](#references)</sup>

### [**Axolotl**](https://github.com/axolotl-ai-cloud/axolotl)

Axolotl은 YAML 구성으로 구동되는 오픈 소스 사후 학습 및 미세 조정 프레임워크입니다. 전체 미세 조정, LoRA/QLoRA, 선호도 최적화, 멀티 GPU 학습 등의 기법을 지원하며, 그 자체로는 클라우드 배포 플랫폼이 아닙니다.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="try-models-online"></span>온라인에서 모델 사용해 보기

### [**Hugging Face**](https://huggingface.co/)

**Hugging Face**는 머신러닝을 위한 주요 플랫폼이자 커뮤니티로, 특히 자연어 처리(NLP) 분야의 활동으로 잘 알려져 있습니다. 머신러닝 모델을 더 쉽게 개발하고 공유하며 배포할 수 있도록 도구, 라이브러리, 리소스를 제공합니다.\
Hub에는 다음과 같은 관련 섹션이 있습니다.<sup>[[6]](#references)</sup>

* **모델**: 다양한 작업에 사용할 수 있도록 사전 학습된 **머신러닝 모델**을 모아 둔 방대한 저장소입니다. 사용자는 텍스트 생성, 번역, 이미지 인식 등의 모델을 찾아보고 다운로드해 통합할 수 있습니다.
* **데이터 세트:** 모델 학습과 평가에 사용되는 포괄적인 **데이터 세트 모음**입니다. 다양한 데이터 소스에 쉽게 접근할 수 있어 사용자는 특정 머신러닝 프로젝트에 필요한 데이터를 찾고 활용할 수 있습니다.
* **Spaces:** **대화형 머신러닝 애플리케이션**과 데모를 호스팅하고 공유하는 플랫폼입니다. 개발자는 모델이 작동하는 모습을 **선보이고** , 사용자 친화적인 인터페이스를 만들며, 실시간 데모를 공유해 다른 사람들과 협업할 수 있습니다.

#### <span class="translation-source-anchor" id="inspect-public-space-runtime-logs"></span>공개 Space의 런타임 로그 검사

공개 Space의 저장소 코드를 보면 앱이 어떤 입력과 환경 변수를 기록하는지 알 수 있습니다. 승인된 평가에서는 앱 UI와 별개의 확인 대상으로 **실행** 로그 스트림을 검사하세요. Hugging Face는 Space 로그 SSE 엔드포인트를 문서화하고 있습니다. 조사에 따르면 공개 Space 로그는 다른 Hub 사용자도 읽을 수 있었으며, 때로는 API 키, 사용자 프롬프트 또는 요청 URL에 기록된 Dev Mode 액세스 토큰이 포함되어 있었습니다. 로그에 토큰이 있더라도 해당 토큰에 연결된 권한 모드가 계속 활성화되어 있고 토큰이 여전히 유효한 경우에만 문제가 됩니다.<sup>[[13]](#references)[[14]](#references)</sup>

```bash
SPACE='owner/space-name'
curl -NsS -H "Authorization: Bearer $HF_TOKEN" \
  "https://huggingface.co/api/spaces/$SPACE/logs/run?tail=100"
```

승인된 Hub 계정의 토큰을 사용하세요. 이는 Space 소유자의 비밀 정보를 요청하는 것이 **아닙니다** . 응답은 SSE 스트림(`data:` 행)입니다. 변수 이름만으로 값이 유출되었다고 단정하지 말고, 노출된 값을 Space 코드 및 현재 런타임과 대조하세요. [자체 호스팅 Gradio 또는 모델 실행기 엔드포인트](AI-Exposed-Self-Hosted-AI-Services.md)의 경우 해당 페이지의 안내를 따르세요.<sup>[[13]](#references)[[14]](#references)</sup>

## <span class="translation-source-anchor" id="tensorflow-hub--kaggle"></span>[**TensorFlow Hub**](https://www.tensorflow.org/hub) **와** [**Kaggle**](https://www.kaggle.com/)

**TensorFlow Hub**는 재사용 가능한 학습된 모델 구성 요소를 위한 저장소이자 라이브러리로, 특히 TensorFlow/Keras를 통해 사용하는 모듈에 중점을 둡니다. **Kaggle**은 별도로 노트북, 데이터 세트, 대회 및 모델을 제공합니다.<sup>[[7]](#references)[[9]](#references)</sup>

* **모듈:** 이미지 분류, 텍스트 임베딩 등의 작업에 사용할 수 있도록 사전 학습된 모델과 모델 구성 요소를 방대하게 모아 둔 곳입니다. 사용자는 모듈을 찾아보고 다운로드해 통합할 수 있습니다.
* **튜토리얼:** TensorFlow Hub를 사용해 모델을 구현하고 미세 조정하는 데 도움이 되는 단계별 안내와 예제입니다.
* **문서:** 개발자가 저장소의 리소스를 효과적으로 활용할 수 있도록 돕는 포괄적인 안내서와 API 참조 자료입니다.

## [**Replicate**](https://replicate.com/home)

**Replicate**는 웹 인터페이스나 API를 통해 패키징된 머신러닝 모델을 실행할 수 있는 호스팅 플랫폼입니다.<sup>[[8]](#references)</sup>

* **모델:** 커뮤니티가 제공한 머신러닝 모델 저장소입니다. 사용자는 모델을 찾아보고 사용해 보거나 최소한의 노력으로 애플리케이션에 통합할 수 있습니다.
* **API 액세스:** 기본 추론 인프라를 직접 운영하지 않고도 애플리케이션에서 모델을 호출할 수 있는 API입니다.

## <span class="translation-source-anchor" id="self-hosted-inference-hardening"></span>자체 호스팅 추론 보안 강화

온프레미스 모델 서버를 배포하려면 엔드포인트 허용 목록, 루트리스 UNIX 소켓 컨테이너, GPU 장치 권한 및 LSM 격리에 관한 [자체 호스팅 LLM 추론 보안 강화](AI-Self-Hosted-LLM-Inference-Hardening.md)를 참조하세요.

## <span class="translation-source-anchor" id="attacking-exposed-self-hosted-ai-services"></span>노출된 자체 호스팅 AI 서비스 공격

자체 호스팅 모델 실행기, 에이전트 빌더, ML 데모 UI, 컴퓨팅 클러스터 및 벡터 데이터베이스를 블랙박스 방식으로 지문 식별하고 테스트하려면 [노출된 자체 호스팅 AI 서비스](AI-Exposed-Self-Hosted-AI-Services.md)를 확인하세요.



## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [허깅 페이스 트랜스포머](https://github.com/huggingface/transformers)
- [2] [LangChain](https://github.com/langchain-ai/langchain)
- [3] [LitGPT](https://github.com/Lightning-AI/litgpt)
- [4] [LitServe](https://github.com/Lightning-AI/LitServe)
- [5] [Axolotl](https://github.com/axolotl-ai-cloud/axolotl)
- [6] [Hugging Face Hub 문서](https://huggingface.co/docs/hub/index)
- [7] [TensorFlow Hub](https://www.tensorflow.org/hub)
- [8] [Replicate 문서](https://replicate.com/docs)
- [9] [Kaggle 문서](https://www.kaggle.com/docs)
- [10] [LangChain 직렬화 인젝션 보안 권고](https://github.com/langchain-ai/langchain/security/advisories/GHSA-c67j-w6g6-q2cm)
- [11] [LangChain 안전하지 않은 객체 복원 보안 권고](https://github.com/langchain-ai/langchain/security/advisories/GHSA-pjwx-r37v-7724)
- [12] [LangChain load API 및 위협 모델](https://github.com/langchain-ai/langchain/blob/master/libs/core/langchain_core/load/load.py)
- [13] [Hugging Face Spaces 로그 API](https://huggingface.co/docs/hub/main/en/spaces-gpus#streaming-logs-events-and-metrics)
- [14] [내 Space가 곧 당신의 영역: 모델 허브 AI 앱의 보안 위험](https://arxiv.org/abs/2606.30373)
{{#include ../banners/hacktricks-training.md}}
