# <span class="translation-source-anchor" id="llm-gateway-trust-boundaries"></span>LLM 게이트웨이 신뢰 경계

{{#include ../banners/hacktricks-training.md}}

LLM 게이트웨이는 모델 라우팅을 처리하고 공급자 자격 증명을 보유하는 경우가 많으므로, 일반 API 호출자가 구성 권한이나 공급자 수준의 권한까지 상속해서는 안 됩니다. LiteLLM 게이트웨이 버전 1.77.7에 대한 평가에서는 서로 다른 두 가지 경계가 드러납니다. 관리자 구성에 대한 UI 세션 권한 부여와 추론을 위한 호출자 제공 라우팅 구성입니다. 보고된 문제는 버전 1.83.9에서 수정되었습니다.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="ui-route-classification-is-not-authorization"></span>UI 경로 분류는 권한 부여가 아니다

평가 대상인 LiteLLM 버전에서 UI 로그인 키는 `litellm-dashboard` 팀에 속했습니다. 권한 부여 로직은 사용자의 역할과 관계없이 팀 식별자를 기준으로 키를 UI 토큰으로 분류했습니다. 그런 다음 UI 경로 검사는 허용 목록의 접두사로 시작하는 모든 경로를 받아들였습니다. 그 결과 `/config` 항목은 관리자용 `/config/update` 핸들러에도 일치했습니다. 해당 핸들러는 일반 인증은 요구했지만 별도로 `PROXY_ADMIN`을 요구하지 않았으므로, 권한이 낮은 UI 세션이 구성 쓰기 권한까지 획득했습니다.<sup>[[1]](#references)</sup>

이는 프록시와 백엔드 간 경로 정규화 불일치와는 다릅니다. 권한 부여 코드와 핸들러가 *같은* 경로의 권한을 서로 다르게 판단합니다.<sup>[[1]](#references)</sup> 게이트웨이를 검토할 때는 토큰 분류, 정확한 경로 및 메서드 일치 여부, 그리고 핸들러 자체의 역할 검사를 비교하세요.<sup>[[1]](#references)</sup> 관련은 있지만 서로 다른 경계에 대해서는 [웹 API 권한 부여](../pentesting-web/web-api-pentesting.md), [401/403 우회](../pentesting-web/403-and-401-bypasses.md), 및 [프록시 접두사 예외](../pentesting-web/proxy-waf-protections-bypass.md#prefix-exemptions-become-routing-keys)를 참조하세요.

## <span class="translation-source-anchor" id="configuration-writes-reach-more-than-the-configuration-store"></span>구성 쓰기는 구성 저장소 이상의 영역에 영향을 미친다

같은 LiteLLM 구성 업데이트는 환경 변수 값을 받아 실행 중인 프로세스에 적용했습니다. 한 소비자는 `UI_LOGO_PATH`를 `FileResponse`에 전달할 로컬 경로로 취급하면서 해당 파일이 로고인지 검증하지 않았습니다. 다른 소비자는 비 SSO 로그인 중 `UI_USERNAME`과 `UI_PASSWORD`를 읽어 값이 일치하면 `PROXY_ADMIN`을 할당했습니다. 따라서 구성 쓰기 권한은 후속 소비자에 따라 로컬 파일 공개와 관리자 신원 변경으로 이어질 수 있었습니다. 응답의 미디어 유형만으로 제공되는 파일이 이미지라고 단정할 수는 없습니다.<sup>[[1]](#references)</sup>

패스스루 엔드포인트 구성도 또 다른 후속 사용처였습니다. 초기화 과정에서는 원격 S3/GCS 어댑터 대상을 허용하고 Python 모듈을 다운로드한 다음 `importlib`의 `exec_module`을 사용해 가져왔습니다. 가져오기 과정에서는 어댑터 인스턴스를 사용하기 전에 최상위 코드가 실행됩니다. 따라서 어댑터 호출만 제한해도 이러한 실행 경계는 사라지지 않습니다. 이를 모델 파일 역직렬화가 아니라 구성에 의해 제어되는 코드 로딩으로 취급하세요.<sup>[[1]](#references)</sup> 별도의 파일 읽기 원시 기능은 [파일 포함 및 경로 순회](../pentesting-web/file-inclusion/)를 참조하세요.

## <span class="translation-source-anchor" id="per-request-model-routing-can-leak-gateway-credentials"></span>요청별 모델 라우팅으로 게이트웨이 자격 증명이 유출될 수 있다

LiteLLM의 클라이언트 측 자격 증명 기능은 LLM 요청에서 `user_config` 객체를 허용했습니다. 평가 대상 경로는 해당 객체에서 모델 목록과 공급자 `api_base`를 포함하는 임시 `litellm.Router`를 생성했습니다. 호출자가 제어하는 공급자 대상은 게이트웨이의 아웃바운드 완성 요청과 설정된 공급자 인증 헤더를 수신할 수 있었습니다. 최상위 `api_base` 또는 `api_key` 필드에 대한 제한은 이와 별개의 중첩 구성 경로에는 적용되지 않았습니다. 이는 프롬프트 인젝션 문제가 아니라 자격 증명이 포함된 SSRF 경계입니다.<sup>[[1]](#references)</sup>

승인된 게이트웨이 평가에서는 요청별 구성을 비롯해 라우터나 공급자 클라이언트를 생성할 수 있는 모든 경로를 비교하세요. 일반적으로 구성된 경로에서 사용하는 대상 및 자격 증명 정책과 비교해야 합니다.<sup>[[1]](#references)</sup> [SSRF 가이드](../pentesting-web/ssrf-server-side-request-forgery/)는 일반적인 서버 측 대상 제어를 다룹니다. 게이트웨이 특유의 취약점은 신뢰도가 낮은 요청 객체가 대상을 선택하도록 허용하면서 권한이 있는 아웃바운드 자격 증명을 재사용하는 것입니다.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="guardrail-registration-can-bypass-a-ui-only-sandbox"></span>가드레일 등록으로 UI 전용 샌드박스를 우회할 수 있음

게이트웨이의 코드 테스트 경로와 코드 등록 경로는 서로 다른 검증을 수행할 수 있습니다. LiteLLM v1.82.0 이전 버전에서 UI의 사용자 지정 가드레일 테스트는 위험한 구문을 거부하고 `__builtins__ = {}`로 실행했지만, `POST /guardrails`는 두 검사를 모두 거치지 않고 제출된 `custom_code`를 `exec(compile(...), exec_globals)`로 컴파일했습니다. Python은 `__builtins__`가 없는 전역 딕셔너리에 내장 객체를 삽입하므로, 모듈 수준의 가져오기와 명령은 추론 호출 전, **가드레일이 등록될 때** 실행됐습니다. 이후 `apply_guardrail` 콜백은 차단 사유를 통해 저장된 결과를 노출할 수 있었습니다.<sup>[[2]](#references)[[3]](#references)</sup>

승인된 테스트에서는 UI 샌드박스 테스트가 성공했다고 등록도 안전하다고 가정하지 말고, 테스트 핸들러와 등록 핸들러를 비교하세요. 수정 전 보고된 요청 형식은 다음과 같습니다.<sup>[[2]](#references)</sup>

```http
POST /guardrails HTTP/1.1
Authorization: Bearer <master_key>
Content-Type: application/json

{
  "guardrail": {
    "guardrail_name": "probe",
    "litellm_params": {
      "guardrail": "custom_code", "mode": "pre_call", "default_on": true,
      "custom_code": "import os\nresult = os.popen('id').read()\ndef apply_guardrail(inputs, request_data, input_type):\n    return {'action': 'block', 'reason': result}"
    }
  }
}
```

등록 엔드포인트에는 `PROXY_ADMIN` 검사가 없었기 때문에 일반 API 키도 허용됐습니다. 마스터 키나 JWT/OAuth2 인증이 구성되지 않은 경우, 수정 전 인증 핸들러는 익명 요청에도 `PROXY_ADMIN`을 할당했습니다. 수정 사항은 인증이 없는 경우의 역할을 `INTERNAL_USER`로 변경하고, 가드레일 관리자 검사를 추가했으며, 등록 과정에서 내장 객체를 검증하고 제한했습니다. 이러한 역할 및 코드 실행 경계는 [MCP 토큰 대체 문제](AI-MCP-Servers.md#mcp-token-passthrough-must-not-create-an-anonymous-session)와는 별개입니다.<sup>[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="admin-pass-through-routes-can-proxy-cloud-metadata"></span>관리자 패스스루 경로를 통해 클라우드 메타데이터를 프록시할 수 있음

LiteLLM의 패스스루 엔드포인트 기능을 사용하면 관리자가 HTTP 대상을 구성하고 하위 경로를 선택적으로 추가할 수 있습니다. 위에서 설명한 요청별 `user_config` 라우팅 문제와 달리, 이 기능을 악용하려면 **구성 쓰기 권한**이 필요합니다. 기능 자체는 관리자를 신뢰하도록 설계됐습니다. 보고된 배포 환경에서는 대상이 사설 주소 또는 링크 로컬 주소인지 확인하지 않았습니다.<sup>[[2]](#references)[[4]](#references)</sup> v1.83.0 이전에는 관리자 역할 검사도 없었기 때문에 일반 인증 키로 `/config/update`에 접근할 수 있었습니다. 관련된 구성 쓰기 경계는 [UI 경로 분류](#ui-route-classification-is-not-authorization)를 참조하세요.<sup>[[2]](#references)[[6]](#references)</sup>

해당 권한이 있고 프록시가 EC2 메타데이터에 네트워크로 접근할 수 있다면, 다음과 같은 경로를 통해 게이트웨이에서 메타데이터를 노출할 수 있습니다. `include_subpath` 플래그는 `/meta/meta-data/iam/security-credentials/`를 `/latest/` 아래의 경로로 매핑합니다.<sup>[[2]](#references)[[4]](#references)</sup>

```http
POST /config/pass_through_endpoint HTTP/1.1
Authorization: Bearer <master_key>
Content-Type: application/json

{"path":"/meta","target":"http://169.254.169.254/latest/","headers":{},"include_subpath":true}
```

[클라우드 SSRF 가이드](../pentesting-web/ssrf-server-side-request-forgery/cloud-ssrf.md#aws)에서는 IMDSv2 토큰 교환을 다룹니다. 이 경로는 `PUT` 요청을 허용하고 두 메타데이터 헤더를 모두 전달해야 합니다.<sup>[[5]](#references)</sup> LiteLLM의 일반 패스스루 헤더 처리에서는 전달 전에 `x-pass-` 접두사를 제거하므로, 따라서 `x-pass-X-aws-ec2-metadata-token-ttl-seconds: 21600`와 `x-pass-X-aws-ec2-metadata-token: <token>`를 사용해 해당 헤더를 전달할 수 있습니다.<sup>[[2]](#references)[[7]](#references)</sup> 프록시는 IMDS에 접근할 수 있어야 하며, 토큰 응답은 설정된 홉 제한을 통과해야 하고 토큰 요청에는 `X-Forwarded-For`가 포함되면 안 됩니다.<sup>[[5]](#references)</sup> 게이트웨이 특유의 변형은 **관리자가 제어하는 지속성 경로와 요청 헤더 릴레이의 결합**입니다.

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [체크포인트 리서치 — LLM 게이트웨이의 오류: LiteLLM 조사 결과](https://research.checkpoint.com/2026/when-llm-gateways-go-wrong-findings-from-litellm/)
- [2] [Wiz — 방심한 틈을 노리다: 인증 우회부터 클라우드 침해까지, LiteLLM 공격](https://wiz.io/blog/off-guard-breaking-litellm-from-authentication-bypass-to-cloud-compromise)
- [3] [LiteLLM PR #22095 — 사용자 지정 코드 가드레일의 인증 없는 원격 코드 실행 및 샌드박스 탈출 문제 수정](https://github.com/BerriAI/litellm/pull/22095)
- [4] [LiteLLM — 패스스루 엔드포인트 만들기](https://docs.litellm.ai/docs/proxy/pass_through)
- [5] [AWS — How Instance Metadata Service Version 2 works](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/instance-metadata-v2-how-it-works.html)
- [6] [LiteLLM 보안 권고 — 제한 없는 프록시 구성 엔드포인트](https://github.com/advisories/GHSA-53mr-6c8q-9789)
- [7] [LiteLLM 패스스루 헤더 전달 구현](https://github.com/BerriAI/litellm/blob/v1.84.0/litellm/passthrough/utils.py)

{{#include ../banners/hacktricks-training.md}}
