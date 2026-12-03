# <span class="translation-source-anchor" id="wide-source-code-search"></span>광범위한 소스 코드 검색

{{#include ../../banners/hacktricks-training.md}}

이 페이지의 목표는 **코드 검색을 지원하는 플랫폼** (리터럴, 정규식, 심볼 인식 또는 경로 범위 지정)을 **수천/수백만 개의 저장소**에서 열거하는 것입니다.

다음과 같은 용도로 유용합니다:

- **유출된 정보 검색**
- **취약한 패턴 검색**
- **기술, 내부 호스트, CI/CD, 인프라를 코드로 관리하는 방식을 파악**
- **회사/조직 이름을 시작점으로 저장소, 브랜치, 주요 단서가 있는 파일을 찾아가기**

- [**Sourcebot**](https://www.sourcebot.dev/): 저장소 전반에서 정규식, 심볼 및 필터 기반 검색을 지원하는 오픈 소스/자체 호스팅 코드 검색 도구입니다. 브랜치/태그를 추가로 구성하고 브랜치 범위가 중요한 경우 `rev:`로 검색할 수 있습니다.<sup>[[5]](#references)[[6]](#references)[[7]](#references)</sup>
- [**Sourcegraph**](https://sourcegraph.com/search): 정규식, 불리언, 심볼, 저장소/파일/언어, 브랜치/커밋, diff, 및 커밋 메시지 쿼리를 지원하는 코드 검색 도구입니다.<sup>[[8]](#references)[[10]](#references)</sup> 구조 검색은 선택 사항입니다. 최신 문서에 따르면 기본적으로 비활성화되어 있으며 성능에 제한이 있습니다.<sup>[[9]](#references)</sup>
- [**GitHub Code Search**](https://github.com/search): 정규식과 불리언 논리를 지원하며, `repo:`, `org:`, `user:`, `path:`, `language:`, `symbol:` 같은 한정자를 사용할 수 있습니다. `content:` 및 `is:`.<sup>[[1]](#references)</sup>
- [**GitLab Exact Code Search**](https://docs.gitlab.com/user/search/exact_code_search/): Zoekt 기반 코드 검색으로, 정확 일치 및 정규식 모드와 `file:`, `lang:`, `repo:`, `sym:` 같은 필터를 지원합니다.<sup>[[2]](#references)</sup>
  - [**GitLab Advanced Search**](https://docs.gitlab.com/user/search/advanced_search/)는 코드, 댓글, 커밋, 병합 요청, 위키까지 검색할 수 있어 더 폭넓은 대안입니다.<sup>[[11]](#references)</sup>
- [**SearchCode**](https://searchcode.com/): 불리언/정규식/구조 기반 코드 검색과 파일 및 심볼 검색 기능을 제공하는 코드 인텔리전스 서비스입니다.<sup>[[12]](#references)</sup>
- [**Grep**](https://grep.app/): 백만 개의 공개 GitHub 저장소에서 콘텐츠, 파일, 경로를 검색할 수 있습니다.<sup>[[13]](#references)</sup>

## <span class="translation-source-anchor" id="useful-search-capabilities"></span>유용한 검색 기능

버그 바운티/레드팀 활동의 일환으로 조직을 감사할 때 일반적으로 가장 유용한 기능은 다음과 같습니다:

- 토큰 형식, URL 스킴, 위험한 함수 이름 또는 여러 줄에 걸친 문자열을 검색하는 **정규식** 지원.
- `.github/workflows/`, `terraform/`, `helm/`, `.env`, `values.yaml`, `secrets.*` 같은 중요한 파일로 바로 이동할 수 있는 **경로 필터** , `credentials.*`, `Dockerfile`, `Jenkinsfile`, `nginx.conf` 등입니다.
- 애플리케이션 코드와 IaC 및 파이프라인을 구분하는 **언어 필터** .
- 핸들러, 인증 미들웨어, 웹훅 처리기, 위험한 헬퍼 함수 또는 특정 클래스/메서드를 찾아내는 **심볼 인식 검색** .
- 검색 결과의 잡음을 줄이는 **불리언 연산자** : `NOT path:test`, `NOT is:generated`, `NOT is:vendored`, `foo OR bar`.
- **리비전/차이점 검색**을 사용할 수 있다면 이를 통해 **삭제된 문자열**을 복구하고, **보안과 관련된 변경 사항**을 추적하거나, 먼저 전체를 복제하지 않고도 **기본 브랜치가 아닌 브랜치/태그**를 살펴볼 수 있습니다.

## <span class="translation-source-anchor" id="practical-methodology"></span>실용적인 방법론

1. **색인된 플랫폼부터 시작**해 저장소, 소유자, 경로, 코드 계열을 빠르게 파악하세요.
2. 일반적인 `password`/`secret` 문자열만 검색하는 대신 **신호가 뚜렷한 위치를 중심으로 검색**하세요.
3. **자격 증명뿐 아니라 공격 표면도 검색**하세요:
   - CI/CD 워크플로, 재사용 가능한 워크플로, 복합 액션, 배포 스크립트
   - Dev Containers / Codespaces 부트스트랩 파일 및 사용자 지정 기능
   - Terraform/Helm/Kubernetes 매니페스트
   - SSO/OIDC/SAML 통합
   - 내부 URL, 스테이징 호스트, 관리 패널, 메시지 브로커, 콜백 엔드포인트
   - 위험한 코드 경로(`exec`, 템플릿 렌더링, SSRF 페처, 역직렬화기, ZIP 추출, YAML 로더 등)
4. 기본 브랜치가 아닌 브랜치, 전체 이력, 더 나은 정규식 지원 또는 대량 자동화가 필요하면 **로컬에 복제해 검색**하세요.
5. 목표가 비밀 정보 분류 또는 검증이라면 **전용 스캐너를 사용하세요** (예를 들어 아래 전용 페이지를 참조하세요).

### <span class="translation-source-anchor" id="high-signal-query-ideas"></span>신호가 뚜렷한 검색어 아이디어

다음 검색어는 GitHub, GitLab, Sourcegraph 또는 Sourcebot 문법에 맞게 조정할 수 있도록 의도적으로 범위를 넓게 잡았습니다:

```text
org:target path:.github/workflows ("pull_request_target" OR "workflow_run" OR "ACTIONS_STEP_DEBUG")
org:target (path:terraform OR path:helm OR language:HCL OR language:YAML) ("role_arn" OR "assume_role" OR "client_secret" OR "access_key")
org:target ("BEGIN PRIVATE KEY" OR "ghp_" OR "github_pat_" OR "AIza" OR "xoxb-")
org:target (path:.env OR path:values.yaml OR path:application-prod OR path:credentials)
org:target path:.github/workflows ("pull_request_target" OR "workflow_run" OR "workflow_call" OR "secrets: inherit" OR "id-token: write" OR "self-hosted")
org:target path:.github/workflows ("uses:" AND NOT /@[0-9a-f]{40}/)
org:target (path:.devcontainer OR path:devcontainer.json) ("remoteEnv" OR "containerEnv" OR "initializeCommand" OR "postCreateCommand" OR "mounts")
org:target ("devcontainer-feature.json" OR "install.sh") ("curl " OR "wget " OR "docker.sock" OR "sudo ")
org:target ("internal" OR "corp" OR "staging") ("https://" OR "ssh://") NOT path:test
```

### <span class="translation-source-anchor" id="newer-high-signal-files-worth-prioritizing"></span>우선순위를 두고 살펴볼 만한 최신 신호 파일

- **`.github/workflows/*.yml`**: 권한이 높은 `pull_request_target` 및 `workflow_run` 트리거와, 전체 커밋 SHA가 아닌 태그/브랜치에만 고정된 서드파티 `uses:` 줄을 검토하세요.<sup>[[3]](#references)</sup> 또한 `workflow_call`, `secrets: inherit`, `id-token: write`, `runs-on: self-hosted`도 검색하세요.
- **`.devcontainer/devcontainer.json`**, **`.devcontainer/<variant>/devcontainer.json`**, **`.devcontainer.json`**: 환경 값, 부트스트랩 명령, 마운트 및 관련 파일을 찾으려면 `remoteEnv`, `containerEnv`, `initializeCommand`, `postCreateCommand`, `mounts`, 그리고 참조된 Dockerfile/스크립트도 검색하세요.<sup>[[4]](#references)</sup>
- **Dev Container 기능** (`devcontainer-feature.json`, `install.sh`): 기능의 최소 구성에 메타데이터와 `install.sh` 엔트리포인트 스크립트가 포함되므로 두 파일을 모두 살펴보세요.<sup>[[14]](#references)</sup>
- **기타 CI/제어 플레인 파일**: `.gitlab-ci.yml`, `azure-pipelines.yml`, `cloudbuild.yaml`, `Jenkinsfile`, `buildkite*`, `atlantis.yaml`, `terragrunt.hcl`, `helmfile.yaml`, `skaffold.yaml`, `argocd*`.

### <span class="translation-source-anchor" id="mass-local-search-when-indexed-search-is-not-enough"></span>색인 검색만으로 부족할 때 대량 로컬 검색

```bash
gh repo list TARGET_ORG --limit 1000 --json nameWithOwner,sshUrl \
| jq -r '.[].sshUrl' \
| while read -r repo; do
    dst="repos/$(basename "$repo" .git)"
    git clone --depth 1 "$repo" "$dst" 2>/dev/null || true
  done

rg -n --pcre2 \
  -g '!{.git,node_modules,vendor,dist,build,coverage}' \
  '(AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9_]{20,255}|github_pat_[A-Za-z0-9_]{20,255}|AIza[0-9A-Za-z\-_]{35}|BEGIN (RSA|OPENSSH|EC) PRIVATE KEY)' \
  repos/
```

다음과 같은 경우 로컬 검색을 사용하세요:

- **기본이 아닌 브랜치** 또는 **태그** 검색
- **Git 기록** 검색
- **PCRE2/멀티라인** 쿼리를 더 적극적으로 실행
- UI 제한 없이 여러 저장소를 일괄 분류

### <span class="translation-source-anchor" id="search-history-branches-and-diffs-explicitly"></span>기록, 브랜치, diff를 명시적으로 검색

```bash
REPO_DIR=repos/some-repo
git -C "$REPO_DIR" fetch --all --tags --prune

git -C "$REPO_DIR" for-each-ref --format='%(refname:short)' refs/remotes/origin refs/tags \
| while read -r ref; do
    git -C "$REPO_DIR" grep -nI -E 'pull_request_target|workflow_call|id-token: write|secrets: inherit|remoteEnv|containerEnv' "$ref" || true
  done

git -C "$REPO_DIR" log --all -p -G 'gh[pousr]_|github_pat_|BEGIN [A-Z ]+PRIVATE KEY|internal.*https?://' -- .
```

흥미로운 문자열이 **릴리스 브랜치**, **태그** 또는 **삭제된 커밋**에만 존재했던 경우 특히 유용합니다. Sourcegraph 배포 환경에서 지원한다면, `type:diff` 및 `type:commit` 검색은 같은 문제를 해결하기 위해 저장소를 복제하지 않고도 사용할 수 있는 훌륭한 방법입니다.<sup>[[8]](#references)[[10]](#references)</sup>

## <span class="translation-source-anchor" id="common-blind-spots"></span>흔히 놓치는 부분

- **기본 브랜치만 인덱싱**하는 경우가 흔합니다. 코드 검색이 모든 브랜치/태그/기록을 포함한다고 가정하지 마세요.
- **대용량 파일, 벤더 코드, 생성된 코드 또는 아카이브**는 검색에서 제외되거나 결과에 잡음이 많을 수 있습니다.
- **댓글, 이슈, PR, gist, 위키**는 일반 코드 검색 범위에 포함되지 않는 경우가 많으며 플랫폼별 도구가 필요할 수 있습니다.
- **Codespaces/devcontainer 설정은 브랜치마다 다를 수 있습니다**. 여러 `.devcontainer/<variant>/devcontainer.json` 경로에 있을 수 있으므로, 기본 브랜치가 깨끗하다고 해서 개발 환경이 모든 곳에서 깨끗한 것은 아닙니다.<sup>[[4]](#references)</sup>
- **재사용 가능한 워크플로/액션과 devcontainer 기능은 눈에 띄는 파일 외부에 있을 수 있습니다**. 최상위 워크플로 파일뿐 아니라 `.github/actions/`, `action.yml`, `action.yaml`, `devcontainer-feature.json`, `install.sh`도 검색하세요.
- **플랫폼마다 검색 구문이 다릅니다**. GitHub Code Search에서 작동하는 검색식은 GitLab, Sourcegraph 또는 Sourcebot에서 약간 수정해야 할 수 있습니다.

### <span class="translation-source-anchor" id="platform-specific-gotchas"></span>플랫폼별 주의 사항

- **GitHub Code Search**는 빠른 정찰에 유용하지만 **기본 브랜치**만 검색합니다. 기능 브랜치, 삭제된 비밀 정보 또는 이전 코드가 필요하다면 저장소를 복제한 뒤 로컬에서 검색하세요.<sup>[[15]](#references)</sup>
- **GitLab Exact Code Search**에는 **기본 브랜치** 제한이 있으며, 1MB 미만이면서 트라이그램이 20,000개 미만인 파일만 인덱싱합니다.<sup>[[2]](#references)</sup> **Advanced Search**로 댓글, 커밋, 위키를 검색할 수는 있습니다.<sup>[[11]](#references)</sup>
- **Sourcebot**은 기본적으로 **기본 브랜치**를 인덱싱하지만, 추가 브랜치/태그를 인덱싱하도록 설정할 수 있으며, 인덱스를 직접 관리하는 경우 `rev:` 필터로 검색할 수 있습니다.<sup>[[7]](#references)</sup>
- **Sourcegraph**는 정규식, 심볼, diff, 커밋 쿼리를 지원합니다. 구조 검색은 활성화된 경우에만 사용하고, 문서에 명시된 성능 제한도 고려하세요.<sup>[[8]](#references)[[9]](#references)[[10]](#references)</sup>

> [!WARNING]
> 저장소의 유출 정보를 찾으면서 `git log -p` 같은 명령을 실행할 때는 비밀 정보가 포함된 **다른 커밋이 있는 다른 브랜치**도 있을 수 있다는 점을 잊지 마세요!

전용 비밀 정보 검색, 조직 전체 대상 GitHub 검색식, TruffleHog/Gitleaks 같은 도구에 관해서는 [GitHub 유출 비밀 정보 페이지](github-leaked-secrets.md)를 확인하세요.

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [GitHub Code Search 구문](https://docs.github.com/en/search-github/github-code-search/understanding-github-code-search-syntax)
- [2] [GitLab 정확한 코드 검색](https://docs.gitlab.com/user/search/exact_code_search/)
- [3] [GitHub Actions 보안 사용 참고 자료](https://docs.github.com/en/actions/reference/security/secure-use)
- [4] [Dev Container 메타데이터 참조](https://containers.dev/implementors/json_reference/)
- [5] [Sourcebot](https://www.sourcebot.dev/)
- [6] [Sourcebot 검색 API](https://docs.sourcebot.dev/api-reference/search-%26-navigation/search-code)
- [7] [Sourcebot 멀티 브랜치 인덱싱](https://docs.sourcebot.dev/docs/features/search/multi-branch-indexing)
- [8] [Sourcegraph 코드 검색](https://sourcegraph.com/docs/code-search)
- [9] [Sourcegraph 구조 검색](https://sourcegraph.com/docs/code-search/types/structural)
- [10] [Sourcegraph 검색 쿼리 구문](https://sourcegraph.com/docs/code-search/queries)
- [11] [GitLab 고급 검색](https://docs.gitlab.com/user/search/advanced_search/)
- [12] [SearchCode](https://searchcode.com/)
- [13] [Grep.app](https://grep.app/)
- [14] [Dev Container 기능 작성](https://containers.dev/guide/author-a-feature)
- [15] [보안 사고 조사 도구](https://docs.github.com/en/enterprise-cloud%40latest/code-security/reference/security-incident-response/investigation-tools)

{{#include ../../banners/hacktricks-training.md}}
