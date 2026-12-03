# <span class="translation-source-anchor" id="github-issues-and-repository-files-as-a-c2-channel"></span>C2 채널로서의 GitHub 이슈와 저장소 파일

{{#include ../banners/hacktricks-training.md}}

비공개 저장소는 **세션 상태**와 **페이로드 전송**을 분리할 수 있습니다. 이슈에는 각 호스트와 핸드셰이크 상태를 기록하고, 저장소 파일은 양방향으로 암호화된 데이터를 전달합니다. 이는 단순히 명령을 확인하기 위해 이슈 본문을 폴링하는 것 이상입니다. 관찰된 구현에서는 GitHub 개인 액세스 토큰(PAT)을 사용해 두 API에 모두 액세스합니다.<sup>[[1]](#references)</sup> 세분화된 PAT의 경우 이슈를 생성하거나 업데이트하려면 Issues 쓰기 권한이 필요하고, 파일을 업로드하려면 Contents 쓰기 권한이 필요합니다. 반면 클래식 PAT에는 `repo` 범위가 필요합니다. 충분한 권한을 가진 토큰을 얻은 사람은 누구나 동일한 채널에 액세스할 수 있습니다.<sup>[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="issue-and-file-handshake"></span>이슈 및 파일 핸드셰이크

관찰된 워크플로 중 하나는 짧은 16진수 호스트 ID와 다음 상태 머신을 사용합니다. 정확한 ID 범위, 문자열 및 접두사는 프로토콜 표식이며 GitHub API의 요구 사항이 아닙니다.<sup>[[1]](#references)</sup>

1. 시작 시 `GET /repos/{owner}/{repo}/issues?state=open`(및 `state=closed`)를 사용해 열려 있거나 닫힌 이슈를 조회하여 이전 세션 상태를 찾습니다. `POST /repos/{owner}/{repo}/issues`를 사용해 제목이 `1[ID]`이고 본문이 `hel`인 열린 이슈를 생성합니다.
2. 이름이 `2[ID]`로 시작하는 저장소 파일을 읽습니다. 이 파일에는 서버의 RSA 공개 키가 들어 있습니다. 새로운 16바이트 세션 키를 생성해 RSA로 암호화한 다음, `1[ID]` 접두사가 붙은 파일로 결과를 업로드합니다.
3. 내장된 IV와 세션 키를 XOR하여 이후에 사용할 IV를 파생합니다. 교환되는 각 파일에 대해 파일 이름에 포함된 임의의 16바이트 키를 사용하여 내용을 AES로 암호화하거나 복호화합니다. 접두사 `2`는 서버에서 호스트로 전달되는 데이터를 나타내고, 접두사 `1`은 호스트에서 서버로 전달되는 데이터를 나타냅니다. 따라서 파일 이름은 라우팅 정보와 파일별 키 자료를 전달하고, 이슈는 상태를 전달합니다.
4. 다음으로 `2` 접두사가 붙은 파일을 읽고, 복호화된 내용이 `hel`과 일치하는지 확인합니다. 호스트 정보를 암호화해 업로드한 다음, `PATCH /repos/{owner}/{repo}/issues/{issue_number}`를 사용해 이슈 본문을 `hey`로 변경합니다. 그 후에야 명령 폴링을 시작합니다.

GitHub Contents API에서는 `GET /repos/{owner}/{repo}/contents/{path}`로 파일을 읽고, 해당 경로에 `PUT` 요청을 보내 파일을 생성하거나 교체합니다. 최대 1MB인 파일은 기본 JSON 응답에 Base64로 인코딩된 내용이 포함됩니다. 1MB 초과 100MB 이하의 파일 내용을 가져오려면 원시 미디어 유형을 사용해야 합니다. 업로드 본문에는 커밋 메시지와 Base64로 인코딩된 파일 내용이 필요합니다. 기존 파일을 교체할 때는 현재 blob SHA도 필요합니다. 이러한 API 세부 사항은 위의 암호화 프로토콜과는 별개입니다.<sup>[[2]](#references)[[3]](#references)</sup>

권한이 있는 테스트 저장소에서는 REST API를 사용해 이슈 제어 부분을 테스트할 수 있습니다(테스트 저장소와 테스트 PAT로 바꿔 사용하세요). 실제 토큰을 URL, 이슈 본문 또는 커밋하는 파일에 넣지 마세요.<sup>[[2]](#references)</sup>

```bash
base="https://api.github.com/repos/$OWNER/$REPO"
curl -fsS -H "Authorization: Bearer $GH_TOKEN" "$base/issues?state=open"
issue_number=$(curl -fsS -X POST -H "Authorization: Bearer $GH_TOKEN" -H 'Accept: application/vnd.github+json' \
  "$base/issues" -d '{"title":"11000","body":"hel"}' | jq -r .number)
curl -fsS -X PATCH -H "Authorization: Bearer $GH_TOKEN" -H 'Accept: application/vnd.github+json' \
  "$base/issues/$issue_number" -d '{"body":"hey"}'
```

이 메커니즘에 이슈 제목, `hel`/`hey` 표식 또는 여기에 나온 특정 암호 방식이 **필요한 것은 아닙니다** . 이는 하나의 구현을 식별하는 요소입니다. 재사용할 수 있는 핵심 아이디어는 변경 가능한 호스트 상태를 양방향 암호화 객체와 분리하고, 둘 모두를 호스트 ID에 연결하는 것입니다.<sup>[[1]](#references)</sup> 다른 GitHub 이슈 전송 방식은 [AdaptixC2 사용자 지정 리스너 참고 자료](basic-forensic-methodology/adaptixc2-config-extraction-and-ttps.md#custom-listener-profiles-dont-hard-code-only-the-classic-http-schema)를 참조하세요. 세션 상태를 전달하는 대신 저장소 자격 증명을 순환하는 이슈 댓글 대체 방식은 [웹 서비스 및 데드 드롭 리졸버](../privacy/offensive-infrastructure-and-attribution-evasion.md#web-services-and-dead-drop-resolvers)를 참조하세요.

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [카스퍼스키 시큐어리스트 – 플래시홀 작전](https://securelist.com/lazarus-operation-flashhole/121541/)
- [2] [GitHub 문서 – 이슈 REST API 엔드포인트](https://docs.github.com/en/rest/issues/issues)
- [3] [GitHub 문서 – 리포지토리 콘텐츠 REST API 엔드포인트](https://docs.github.com/en/rest/repos/contents)
