# <span class="translation-source-anchor" id="source-code-review--sast-tools"></span>소스 코드 리뷰 / SAST 도구

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="guidance-and-tool-lists"></span>가이드 및 도구 목록

- [**https://owasp.org/www-community/Source_Code_Analysis_Tools**](https://owasp.org/www-community/Source_Code_Analysis_Tools)
- [**https://github.com/analysis-tools-dev/static-analysis**](https://github.com/analysis-tools-dev/static-analysis)

## <span class="translation-source-anchor" id="cc-manual-review-gotchas"></span>C/C++ 수동 리뷰 시 주의 사항

**C/C++** 를 수동으로 검토할 때는 단독으로는 안전해 보이지만, 제어 흐름의 뒷부분에서 출력값을 재사용하면 악용될 수 있는 API와 패턴을 살펴보세요.<sup>[[1]](#references)[[2]](#references)</sup>

### <span class="translation-source-anchor" id="non-reentrant-libc-return-buffers-breaking-security-checks"></span>재진입 불가능한 libc 반환 버퍼로 인해 보안 검사가 무력화되는 경우

일부 레거시 네트워킹/문자열 헬퍼는 **정적 내부 저장 공간**을 가리키는 포인터를 반환합니다. 대표적인 예로 `inet_ntoa()`가 있습니다. 반환된 포인터를 저장한 뒤 함수를 다시 호출하면, 보통 두 번째 호출이 동일한 버퍼를 덮어씁니다.

```c
char *user_ip = inet_ntoa(addr_from_user);
char *allowed_ip = inet_ntoa(addr_from_policy);

if (strcmp(user_ip, allowed_ip) != 0) {
    return DENY;
}
```

이런 코드는 두 포인터가 동일한 최종 문자열을 가리킬 수 있기 때문에 **허용 목록 / 동등성 검사**를 조용히 무력화할 수 있습니다. 리뷰 중에는 반환된 포인터가 다음과 같은 경우 이러한 API를 의심하세요:

- 나중에 비교하기 위해 저장됨
- 분기 간에 재사용됨
- SSRF 방지 또는 호스트 허용 목록과 같은 정책 결정에 사용됨

호출자가 제공한 버퍼에 기록하는 API(`inet_ntop`, `snprintf`, 고정된 상한을 둔 명시적 복사)를 우선 사용하세요.

### <span class="translation-source-anchor" id="validated-input-reused-later-in-system--shell-outs"></span>검증된 입력을 나중에 `system()` / 셸 호출에 재사용하는 경우

흔히 발생하는 리뷰 실수는 파서로 입력을 검증한 뒤 **원본 원시 문자열**을 셸 명령에서 재사용하는 것입니다:

```c
if (!inet_aton(ip_addr, &parsed)) {
    return 1;
}

snprintf(cmd, sizeof(cmd), "ping '%s'", ip_addr);
system(cmd);
```

데이터를 파싱했다고 해서 원본 문자열이 안전해지는 것은 **아닙니다** . 실행 흐름이 `system()`, `popen()`, `execl("/bin/sh", ...)` 또는 이와 유사한 셸 기반 헬퍼에 도달하면, 원본 입력의 메타문자가 여전히 **명령어 삽입 / 원격 코드 실행(RCE)** 으로 이어질 수 있습니다.

리뷰 중 다음 순서를 확인하세요:

1. 입력을 파싱하거나 정규화하여 구조화된 객체로 만듭니다.
2. 파싱된 형식을 사용해 보안 결정을 내립니다.
3. 나중에 원본 문자열을 셸에 전달합니다.

더 안전한 패턴:

- 셸을 아예 사용하지 않기
- 고정된 argv 배열과 함께 `execve()`/`posix_spawn()` 사용하기
- 원본 입력이 아니라 검증된 표준 형식에서 실행 인수를 만들기

### <span class="translation-source-anchor" id="user-controlled-registryconfig-source-steering-kernel-control-flow"></span>사용자 제어 레지스트리/구성 소스가 커널 제어 흐름을 좌우하는 경우

Windows 드라이버 코드에서 **사용자가 선택한 레지스트리 경로**나 유사한 구성 소스가 권한이 높은 제어 흐름에 직접 영향을 주어서는 안 됩니다. 다음과 같은 패턴을 검토하세요:

- `WdfRequestRetrieveInputBuffer` 또는 레지스트리 경로를 제공하는 IOCTL 입력
- `RtlQueryRegistryValues(..., RTL_QUERY_REGISTRY_DIRECT, ...)`를 사용해 스택/로컬 변수에 직접 기록
- 콜백, 작업 모드 또는 기타 보안에 민감한 분기를 선택하는 쿼리 값

공격자가 키 경로를 제어할 수 있다면 데이터뿐 아니라 **값의 형식, 크기, 존재 여부에 따른 동작**까지 제어하는 경우가 많습니다. 그 결과 "구성을 읽고 콜백을 선택하는" 작업 흐름이 **안정적인 서비스 거부(DoS)** 로 이어지고, 때로는 **커널 코드 실행을 가능하게 하는 원시 요소**가 될 수도 있습니다.

검토 시 주의해야 할 위험 신호:

- 사용자 모드에서 전달받은 절대 레지스트리 경로
- 신뢰할 수 있는 하이브/키의 허용 목록이 없음
- 정수/구조체에 복사하기 전에 엄격한 형식/길이 검증을 하지 않음
- 레지스트리에서 가져온 값을 전역에 저장한 뒤 함수 포인터, 디스패치 선택자 또는 기능 플래그로 사용

### <span class="translation-source-anchor" id="windows-path-handling-footguns-worth-checking"></span>확인해 볼 가치가 있는 Windows 경로 처리의 함정

Windows 사용자 모드 코드를 검토할 때 다음 항목을 명시적으로 감사하세요:<sup>[[1]](#references)[[2]](#references)</sup>

- `CreateProcess*` 호출 지점 및 서비스 정의의 **따옴표로 감싸지 않은 경로** 문제
- 경로 정규화 과정에서 유니코드 문자가 변환될 수 있는 ANSI/와이드 문자 불일치
- ANSI API가 유니코드를 구분자나 경로 탐색 원시 요소로 재해석하는 **WorstFit / Best-Fit** 유형의 문제<sup>[[3]](#references)</sup>

특히 경로가 와이드 문자 형식으로 검증된 후 ANSI API나 명령줄 생성기에서 처리되는 경우에 중요합니다.

## <span class="translation-source-anchor" id="multi-language-tools"></span>다중 언어 도구

### <span class="translation-source-anchor" id="naxus---ai-gents"></span>[Naxus - AI 에이전트](https://www.naxusai.com/)

**PR을 검토할 수 있는 무료 패키지**가 있습니다.

### <span class="translation-source-anchor" id="agentic-sast-pipelines"></span>에이전트 기반 SAST 파이프라인

최신 **AI 지원 코드 검토**는 단일 `scan this repo`는 프롬프트보다 **단계별 파이프라인**으로 구성할 때 더 효과적입니다. **[Visa Vulnerability Agentic Harness (VVAH)](https://github.com/visa/visa-vulnerability-agentic-harness)** 같은 도구에서 사용하는 실용적인 패턴은 다음과 같습니다:<sup>[[4]](#references)[[5]](#references)</sup>

Project Glasswing과 같은 대규모 방어 이니셔티브에서도 취약점 발견에 최첨단 모델을 사용하는 사례가 늘고 있음을 볼 수 있습니다. 하지만 조치에 앞서 모델의 출력은 여전히 증거에 기반한 사람의 검증을 거쳐야 합니다.<sup>[[7]](#references)</sup>

1. **위협 모델링 우선**: 심층 검토에 앞서 진입점, 자산, 신뢰 경계, API 경계, 인증·권한 부여 경로, 오염 가능성이 있는 요소, 도달 가능한 구성 요소를 목록화합니다. 이용할 수 있다면 CMDB / 알려진 CVE / 제어 데이터를 보강해 모델이 고립된 코드 냄새가 아니라 현실적인 공격 경로에 우선순위를 두도록 합니다.
2. **관점별로 조사 분리**: 하나의 범용 검토에 의존하는 대신 접근 제어, 비즈니스 로직, 암호화, 역직렬화, IaC, 배치/ETL 또는 언어별 싱크를 각각 별도로 검토합니다.
3. **결정론적 게이트 적용**: 증거의 완전성, 다수결 또는 반복적인 독립 검토와 같은 정책 검사를 통과한 경우에만 발견 사항을 승격합니다.
4. **적대적 검증 추가**: 신뢰 경계 침범과 악용 가능성을 입증하려는 2차 검토를 수행합니다. 공격자가 제어하는 입력, 소스에서 싱크까지의 도달 가능성, 권한 부재, 권한 경계 침범, 현실적인 영향을 확인합니다.
5. **개별 버그뿐 아니라 연쇄 공격을 보고**: 관련 발견 사항의 중복을 제거하고 **CWE/CVSS**에 매핑한 뒤 **SARIF** 형식으로 출력하여 코드 스캔 및 취약점 관리 플랫폼에서 수집할 수 있도록 합니다.

이렇게 하면 일반적으로 **신호 대 잡음비가 높은 분류 후보**를 더 적게 얻을 수 있습니다. 원시 발견 건수보다 분석가의 분류 시간이 병목인 대규모 저장소에서 특히 유용합니다.

결정론적인 파일별 검사 범위, 모바일 진입점 태스크 플로우, 커널 패턴 감사, 특정 도구에 한정되지 않는 증거 기반 검증에 대해서는 [AI 지원 소스 검토 및 취약점 검증](../AI/AI-Assisted-Source-Review-and-Vulnerability-Validation.md#deterministic-file-by-file-ai-code-review)을 참조하세요.

#### <span class="translation-source-anchor" id="quick-start-example-with-vvaharness"></span>`vvaharness` 빠른 시작 예제

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install .
vvaharness doctor
vvaharness estimate --repo /path/to/target
vvaharness scan --repo /path/to/target --application-id 12345
```

유용한 운영 세부 정보:

- `vvaharness scan --resume`은 중단 후 완료된 체크포인트를 건너뜁니다.
- 대상별 출력은 `<target>/security-scan/` 아래에 Markdown 보고서, `*.sarif`, `*_errors.jsonl` 파일로 저장됩니다.
- 결과를 확정된 취약점이 아니라 **분류 후보**로 취급하세요. 이러한 파이프라인은 수동 검토를 대체하기보다 우선순위를 정하는 데 가장 적합합니다.

### [**Semgrep**](https://github.com/returntocorp/semgrep)

**오픈 소스 도구**입니다.

#### <span class="translation-source-anchor" id="supported-languages"></span>지원 언어

| 범주     | 언어                                                                                             |
| ------------ | ----------------------------------------------------------------------------------------------------- |
| 정식 출시           | 씨샵 · 고 · 자바 · 자바스크립트 · 제이에스엑스 · 제이슨 · 피에이치피 · 파이썬 · 루비 · 스칼라 · 테라폼 · 타입스크립트 · 티에스엑스 |
| 베타         | Kotlin · Rust                                                                                         |
| 실험적 | Bash · C · C++ · Clojure · Dart · Dockerfile · Elixir · HTML · Julia · Jsonnet · Lisp ·               |

#### <span class="translation-source-anchor" id="quick-start"></span>빠른 시작

```bash
# Install https://github.com/returntocorp/semgrep#option-1-getting-started-from-the-cli
brew install semgrep

# Go to your repo code and scan
cd repo
semgrep scan --config auto
```

또한 [**semgrep VSCode 확장 프로그램**](https://marketplace.visualstudio.com/items?itemName=Semgrep.semgrep)을 사용하면 VSCode에서 발견 사항을 확인할 수 있습니다.

#### <span class="translation-source-anchor" id="targeted-taint-rule-for-a-project-specific-path"></span>프로젝트별 경로를 위한 타겟팅된 taint 규칙

일반 스캔에서 애플리케이션별 소스나 싱크를 놓친다면, 로컬 taint 규칙을 작성하고 의심되는 소스-싱크 경로를 테스트하세요. 예를 들어 Flask 쿼리 매개변수는 공격자가 제어할 수 있는 반면, `os.system()`은 셸을 통해 명령을 실행합니다. 다음 규칙은 `request.args.get()`에서 해당 싱크로 이어지는 직접 흐름과 함수 내부 흐름을 찾습니다.<sup>[[17]](#references)[[18]](#references)[[19]](#references)</sup>

다음 내용을 `flask-shell.yml`로 저장합니다:

```yaml
rules:
  - id: flask-query-to-system
    languages: [python]
    severity: WARNING
    message: Query parameter reaches a shell command.
    mode: taint
    pattern-sources:
      - pattern: request.args.get(...)
        exact: true
    pattern-sinks:
      - pattern: os.system(...)
```

`semgrep scan --config flask-shell.yml /path/to/repo`를 실행하세요. 두 패턴을 대상 애플리케이션의 실제 입력 API와 실행 API로 바꾼 다음, 탐지된 각 항목에 도달 가능한지와 실제 검증이 이루어지는지 확인하세요. Semgrep Community Edition은 파일 간 추적을 수행하지 않으므로, 결과가 깨끗하더라도 다른 파일의 래퍼를 거치는 데이터 흐름이 없다고 단정할 수 없습니다. 해당 부분을 별도로 검토하거나 파일 간 분석기를 사용하세요.<sup>[[17]](#references)[[20]](#references)</sup> 싱크를 확인한 후 페이로드 동작을 살펴보려면 [명령어 인젝션](../pentesting-web/command-injection.md)을 참조하세요.

### [**SonarQube**](https://www.sonarsource.com/products/sonarqube/downloads/)

설치 가능한 **무료 버전**이 있습니다.

#### <span class="translation-source-anchor" id="quick-start-1"></span>빠른 시작

```bash
# Run the platform in Docker
docker run -d --name sonarqube -e SONAR_ES_BOOTSTRAP_CHECKS_DISABLE=true -p 9000:9000 sonarqube:latest
# Install cli tool
brew install sonar-scanner

# Go to localhost:9000 and login with admin:admin or admin:sonar
# Generate a local project and then a TOKEN for it

# Using the token and from the folder with the repo, scan it
cd path/to/repo
sonar-scanner \
  -Dsonar.projectKey=<project-name> \
  -Dsonar.sources=. \
  -Dsonar.host.url=http://localhost:9000 \
  -Dsonar.token=<sonar_project_token>
```

### CodeQL

CodeQL CLI는 연구 및 오픈 소스 용도로 사용할 수 있습니다. 비공개 또는 상업적 분석에 사용하기 전에 최신 GitHub CodeQL 약관을 확인하세요.

#### <span class="translation-source-anchor" id="install"></span>설치

```bash
# Download your release from https://github.com/github/codeql-action/releases
## Example
wget https://github.com/github/codeql-action/releases/download/codeql-bundle-v2.14.3/codeql-bundle-osx64.tar.gz

# Move it to the destination folder
mkdir ~/codeql
mv codeql-bundle* ~/codeql

# Decompress it
cd ~/codeql
tar -xzvf codeql-bundle-*.tar.gz
rm codeql-bundle-*.tar.gz

# Add to path
echo 'export PATH="$PATH:/Users/username/codeql/codeql"' >> ~/.zshrc

# Check it's correctly installed
## Open a new terminal
codeql resolve qlpacks #Get paths to QL packs
```

#### <span class="translation-source-anchor" id="quick-start---prepare-the-database"></span>빠른 시작 - 데이터베이스 준비

> [!TIP]
> 먼저 **데이터베이스를 준비**해야 합니다(코드 트리를 생성해야 합니다). 그래야 이후 쿼리를 해당 데이터베이스에 실행할 수 있습니다.

- codeql이 저장소의 언어를 자동으로 식별하고 데이터베이스를 생성하도록 할 수 있습니다.

```bash
codeql database create <database> --language <language>

# Example
codeql database create /path/repo/codeql_db --source-root /path/repo
## DB will be created in /path/repo/codeql_db
```

> [!CAUTION]
> 언어를 두 개 이상 지정하거나 자동으로 감지하면 오류가 보고될 수 있습니다. 다음 옵션 중 하나를 사용하세요.

- **저장소**와 **언어** ([언어 목록](https://docs.github.com/en/code-security/codeql-cli/getting-started-with-the-codeql-cli/preparing-your-code-for-codeql-analysis#running-codeql-database-create))를 **직접 지정**할 수 있습니다.

```bash
codeql database create <database> --language <language> --source-root </path/to/repo>

# Example
codeql database create /path/repo/codeql_db --language javascript --source-root /path/repo
## DB will be created in /path/repo/codeql_db
```

- 저장소에서 **언어를 두 개 이상** 사용한다면, 각 언어를 지정하여 **언어별로 데이터베이스 하나씩** 생성할 수도 있습니다.

```bash
export GITHUB_TOKEN=ghp_32849y23hij4...
codeql database create <database> --source-root /path/to/repo --db-cluster --language "javascript,python"

# Example
export GITHUB_TOKEN=ghp_32849y23hij4...
codeql database create /path/repo/codeql_db --source-root /path/to/repo --db-cluster --language "javascript,python"
## DBs will be created in /path/repo/codeql_db/*
```

- `codeql`이 **모든 언어를 식별**하고 언어별 데이터베이스를 생성하도록 할 수도 있습니다. 이때 **GITHUB_TOKEN**을 제공해야 합니다.

```bash
export GITHUB_TOKEN=ghp_32849y23hij4...
codeql database create <database> --db-cluster --source-root </path/to/repo>

# Example
export GITHUB_TOKEN=ghp_32849y23hij4...
codeql database create /tmp/codeql_db --db-cluster --source-root /path/repo
## DBs will be created in /path/repo/codeql_db/*
```

#### <span class="translation-source-anchor" id="quick-start---analyze-the-code"></span>빠른 시작 - 코드 분석

> [!TIP]
> 이제 드디어 코드를 분석할 차례입니다.

여러 언어를 선택한 경우, CodeQL은 지정된 경로에 **언어별 데이터베이스 하나씩** 생성합니다.

```bash
# Default analysis
codeql database analyze <database> --format=<format> --output=</out/file/path>
# Example
codeql database analyze /tmp/codeql_db/javascript --format=sarif-latest --output=/tmp/graphql_results.sarif

# Specify QL pack to use in the analysis
codeql database analyze <database> \
    <qls pack> --sarif-category=<language> \
    --sarif-add-baseline-file-info --format=<format> \
    --output=/out/file/path>
# Example
codeql database analyze /tmp/codeql_db \
    javascript-security-extended --sarif-category=javascript \
    --sarif-add-baseline-file-info --format=sarif-latest \
    --output=/tmp/sec-extended.sarif
```

#### <span class="translation-source-anchor" id="quick-start---scripted"></span>빠른 시작 - 스크립트 방식

```bash
export GITHUB_TOKEN=ghp_32849y23hij4...
export REPO_PATH=/path/to/repo
export OUTPUT_DIR_PATH="$REPO_PATH/codeql_results"
mkdir -p "$OUTPUT_DIR_PATH"
export FINAL_MSG="Results available in: "

echo "Creating DB"
codeql database create "$REPO_PATH/codeql_db" --db-cluster --source-root "$REPO_PATH"
for db_path in "$REPO_PATH"/codeql_db/*; do
    db=$(basename "$db_path")
    echo "Analyzing $db"
    codeql database analyze "$db_path" --format=sarif-latest --output="${OUTPUT_DIR_PATH}/$db.sarif"
    FINAL_MSG="$FINAL_MSG ${OUTPUT_DIR_PATH}/$db.sarif ,"
    echo ""
done

echo $FINAL_MSG
```

다음에서 결과를 시각화할 수 있습니다: [**https://microsoft.github.io/sarif-web-component/**](https://microsoft.github.io/sarif-web-component/) 또는 VSCode 확장 프로그램 [**SARIF 뷰어**](https://marketplace.visualstudio.com/items?itemName=MS-SarifVSCode.sarif-viewer)를 사용할 수 있습니다.

[**VSCode 확장 프로그램**](https://marketplace.visualstudio.com/items?itemName=GitHub.vscode-codeql)을 사용해 VSCode 내에서 결과를 확인할 수도 있습니다. 데이터베이스는 여전히 수동으로 만들어야 하지만, 그런 다음 원하는 파일을 선택하고 `Right Click` -> `CodeQL: Run Queries in Selected Files`을 클릭하면 됩니다.

### [**Snyk**](https://snyk.io/product/snyk-code/)

**설치 가능한 무료 버전**이 있습니다. Snyk Code에는 `snyk code test`를 사용하세요. `snyk test`는 종속성을 검사합니다.<sup>[[21]](#references)[[22]](#references)</sup>

#### <span class="translation-source-anchor" id="quick-start-2"></span>빠른 시작

```bash
# Install
sudo npm install -g snyk

# Authenticate (you can use a free account)
snyk auth

# Test for open source vulns & license issues
snyk test [--all-projects]

# Test for code vulnerabilities
## This will upload your code and you need to enable this option in: Settings > Snyk Code
snyk code test

# Test for vulns in images
snyk container test [image]

# Test for IaC vulns
snyk iac test
```

[**snyk VSCode 확장 프로그램**](https://marketplace.visualstudio.com/items?itemName=snyk-security.snyk-vulnerability-scanner)을 사용해 VSCode 내에서 결과를 확인할 수도 있습니다.

### <span class="translation-source-anchor" id="insider"></span>[인사이더](https://github.com/insidersec/insider)

**오픈 소스**이지만, **유지 관리가 중단된** 것으로 보입니다.

#### <span class="translation-source-anchor" id="supported-languages-1"></span>지원 언어

Java(Maven 및 Android), Kotlin(Android), Swift(iOS), .NET Full Framework, C#, JavaScript(Node.js).

#### <span class="translation-source-anchor" id="quick-start-3"></span>빠른 시작

```bash
# Check the correct release for your environment
$ wget https://github.com/insidersec/insider/releases/download/2.1.0/insider_2.1.0_linux_x86_64.tar.gz
$ tar -xf insider_2.1.0_linux_x86_64.tar.gz
$ chmod +x insider
$ ./insider --tech javascript  --target <projectfolder>
```

### [**DeepSource**](https://deepsource.com/pricing)

**공개 저장소**는 무료입니다.

## NodeJS

- **`yarn`**

```bash
# Install
brew install yarn
# Run
cd /path/to/repo
yarn install
yarn audit # In lower versions
yarn npm audit # In 2+ versions

npm audit
```

- **`pnpm`**

```bash
# Install
npm install -g pnpm
# Run
cd /path/to/repo
pnpm install
pnpm audit
```

- [**nodejsscan**](https://github.com/ajinabraham/nodejsscan): [libsast](https://github.com/ajinabraham/libsast)와 [semgrep](https://github.com/returntocorp/semgrep) 기반의 Node.js 애플리케이션용 정적 보안 코드 분석기(SAST)입니다.

```bash
# Install & run
docker run -it -p 9090:9090 opensecurity/nodejsscan:latest
# Go to localhost:9090
# Upload a zip file with the code
```

- [**RetireJS**](https://github.com/RetireJS/retire.js): Retire.js는 알려진 취약점이 있는 JS 라이브러리 버전의 사용 여부를 탐지하는 데 도움을 줍니다.

```bash
# Install
npm install -g retire
# Run
cd /path/to/repo
retire --colors
```

## Electron

- [**electronegativity**](https://github.com/doyensec/electronegativity): Electron 기반 애플리케이션의 잘못된 구성과 보안 안티패턴을 식별하는 도구입니다.

## <span class="translation-source-anchor" id="python"></span>파이썬

- [**Bandit**](https://github.com/PyCQA/bandit): Bandit은 Python 코드에서 흔히 발생하는 보안 문제를 찾도록 설계된 도구입니다. 이를 위해 각 파일을 처리해 AST를 생성하고, AST 노드에 적절한 플러그인을 실행합니다. 모든 파일의 검사가 끝나면 보고서를 생성합니다.

```bash
# Install
pip3 install bandit

# Run
bandit -r <path to folder>
```

- [**safety**](https://github.com/pyupio/safety): Safety는 Python 종속성에 알려진 보안 취약점이 있는지 확인하고 탐지된 취약점에 대한 적절한 해결 방법을 제안합니다. Safety는 개발자 컴퓨터, CI/CD 파이프라인, 프로덕션 시스템에서 실행할 수 있습니다.

```bash
# Install
pip install safety
# Run
safety check
```

- [~~**Pyt**~~](https://github.com/python-security/pyt): 유지 관리가 중단되었습니다.

## .NET

```bash
# dnSpy
https://github.com/0xd4d/dnSpy

# .NET compilation
C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe test.cs
```

## Rust

안전하지 않은 코드 검토와 재현 가능한 Miri 검사에 대해서는 [Rust 기초](rust-basics.md#unsafe-code--memory-safety)를 참조하세요.

```bash
# Install
cargo install cargo-audit

# Run
cargo audit

#Update the Advisory Database
cargo audit fetch
```

## <span class="translation-source-anchor" id="java"></span>자바

```bash
# JD-Gui
https://github.com/java-decompiler/jd-gui

# Java compilation step-by-step
javac -source 1.8 -target 1.8 test.java
mkdir META-INF
echo "Main-Class: test" > META-INF/MANIFEST.MF
jar cmvf META-INF/MANIFEST.MF test.jar test.class
```

| 작업            | 명령                                                   |
| --------------- | --------------------------------------------------------- |
| JAR 실행     | java -jar \[JAR]                                          |
| JAR 압축 풀기       | unzip -d \[출력 디렉터리] \[JAR]                       |
| JAR 만들기      | jar -cmf META-INF/MANIFEST.MF \[출력 JAR] \*            |
| Base64 SHA256   | 아래 명령어를 사용하세요                                     |
| 서명 제거  | META-INF/_.SF META-INF/_.RSA META-INF/\*.DSA를 제거           |
| JAR에서 삭제 | zip -d \[JAR] \[삭제할 파일]                           |
| 클래스 디컴파일 | procyon -o . \[클래스 경로]                             |
| JAR 디컴파일   | procyon -jar \[JAR] -o \[출력 디렉터리]                |
| 클래스 컴파일   | javac \[.java 파일 경로]                               |

```bash
sha256sum [file] | cut -d' ' -f1 | xxd -r -p | base64
```

## <span class="translation-source-anchor" id="go"></span>이동

```bash
https://github.com/securego/gosec
```

## PHP

[Psalm](https://phpmagazine.net/2018/12/find-errors-in-your-php-applications-with-psalm.html) 및 [PHPStan](https://phpmagazine.net/2020/09/phpstan-pro-edition-launched.html).

### <span class="translation-source-anchor" id="wordpress-plugins"></span>WordPress 플러그인

[https://www.pluginvulnerabilities.com/plugin-security-checker/](https://www.pluginvulnerabilities.com/plugin-security-checker/)

## Solidity

- [https://www.npmjs.com/package/solium](https://www.npmjs.com/package/solium)

## JavaScript

### <span class="translation-source-anchor" id="discovery"></span>발견

1. Burp:
   - 콘텐츠 크롤링 및 검색
   - 사이트맵 > 필터
   - 사이트맵 > 도메인 우클릭 > 참여 도구 > 스크립트 찾기
2. [WaybackURLs](https://github.com/tomnomnom/waybackurls):
   - `waybackurls <domain> |grep -i "\.js" |sort -u`

### <span class="translation-source-anchor" id="static-analysis"></span>정적 분석

#### Unminimize/Beautify/Prettify

- [https://prettier.io/playground/](https://prettier.io/playground/)
- [https://beautifier.io/](https://beautifier.io/)
- [OlaJS JavaScript 코드 정리 도구](https://olajs.com/javascript-prettifier)<sup>[[14]](#references)</sup>
- 아래의 '난독화 해제/압축 해제'에 언급된 도구도 살펴보세요.

#### Deobfuscate/Unpack

**참고**: 완전히 난독화를 해제하지 못할 수도 있습니다.<sup>[[6]](#references)</sup>

1. .map 파일 찾기 및 사용:
   - .map 파일이 공개되어 있다면 이를 사용해 쉽게 난독화를 해제할 수 있습니다.
   - 일반적으로 foo.js.map은 foo.js에 대응합니다. 직접 찾아보세요.
   - [JS Miner](https://github.com/PortSwigger/js-miner)를 사용해 찾아보세요.
   - 활성 스캔이 수행되었는지 확인하세요.
   - '[팁/참고 사항](https://github.com/minamo7sen/burp-JS-Miner/wiki#tips--notes)' 읽기
   - 찾았다면 [Maximize](https://www.npmjs.com/package/maximize)를 사용해 난독화를 해제하세요.
   - webpack 청크 구조, 런타임 주입, React/Vue/Angular 내부 구조 및 DevTools 워크플로에 대해서는 webpack 리버스 엔지니어링 노트와 관련 JavaScript 연구용 gist를 참고하세요.<sup>[[11]](#references)[[12]](#references)</sup>
2. .map 파일이 없다면 JSnice를 사용해 보세요:
   - 참고 자료: [http://jsnice.org/](http://jsnice.org/) 및 [https://www.npmjs.com/package/jsnice](https://www.npmjs.com/package/jsnice)
   - Tips:
     - jsnice.org를 사용하는 경우, "Nicify JavaScript" 버튼 옆의 옵션 버튼을 클릭하고 "Infer types"를 선택 해제하여 주석으로 코드가 복잡해지는 것을 줄이세요.
     - 스크립트 앞에 빈 줄이 남아 있지 않도록 하세요. 빈 줄이 있으면 난독화 해제 과정에 영향을 주어 부정확한 결과가 나올 수 있습니다.
3. JSNice의 좀 더 현대적인 대안을 찾고 있다면 다음을 살펴보세요:

- [https://github.com/pionxzh/wakaru](https://github.com/pionxzh/wakaru)
  - > JavaScript 디컴파일러, 언패커 및 역난독화 툴킷인 Wakaru는 최신 프런트엔드를 위한 JavaScript 디컴파일러입니다. 번들링 및 트랜스파일된 소스에서 원래 코드를 복원합니다.
- [https://github.com/j4k0xb/webcrack](https://github.com/j4k0xb/webcrack)
  - > obfuscator.io 난독화 해제, JavaScript 역난독화 및 번들 언패킹
- [https://github.com/jehna/humanify](https://github.com/jehna/humanify)
  - > LLM을 사용해 JavaScript 코드를 역난독화하세요. 모델이 변수와 함수 이름을 제안하고, Babel이 구조적 변환을 수행해 동등한 코드가 유지되도록 합니다.
  - [https://thejunkland.com/blog/using-llms-to-reverse-javascript-minification.html](https://thejunkland.com/blog/using-llms-to-reverse-javascript-minification.html)
    - > LLM을 사용한 JavaScript 변수 이름 축약의 역변환

4. `console.log()`를 사용하세요:
   - 끝부분에서 반환 값을 찾아 `console.log(<packerReturnVariable>);`로 바꾸면, 난독화가 해제된 JavaScript가 실행되는 대신 출력됩니다.
   - 그런 다음 수정한(아직 난독화된) js를 [https://jsconsole.com/](https://jsconsole.com/)에 붙여 넣어 난독화가 해제된 js가 콘솔에 출력되는지 확인하세요.
   - 마지막으로 난독화가 해제된 출력을 [https://prettier.io/playground/](https://prettier.io/playground/)에 붙여 넣어 분석하기 좋게 서식을 정리하세요.
   - **참고**: 여전히 패킹된(하지만 이전과 다른) js가 표시된다면 재귀적으로 패킹되었을 수 있습니다. 이 과정을 반복하세요.

#### <span class="translation-source-anchor" id="tools"></span>도구

- [https://portswigger.net/burp/documentation/desktop/tools/dom-invader](https://portswigger.net/burp/documentation/desktop/tools/dom-invader)
- 동적 분석 안내: DAST JavaScript 동적 분석.<sup>[[8]](#references)</sup>
- Angular 관련 리뷰 배경 자료: 보관된 “Angular for Pentesters” 1부 및 2부.<sup>[[9]](#references)[[10]](#references)</sup>
- [CyberChef](https://cyberchef.org/)는 캡처한 번들 데이터를 디코딩, 압축 해제 및 변환하는 데 유용합니다.<sup>[[13]](#references)</sup>
- [JSHint](https://jshint.com/)와 소스 저장소는 가벼운 JavaScript 품질 검사 및 정적 검사 기능을 제공합니다.<sup>[[15]](#references)[[16]](#references)</sup>





## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [Trail of Bits 블로그: 새 테스트 핸드북 챕터로 C 및 C++ 마스터하기](https://blog.trailofbits.com/2026/04/09/master-c-and-c-with-our-new-testing-handbook-chapter/)
- [2] [Trail of Bits 테스트 핸드북: C/C++](https://appsec.guide/docs/languages/c-cpp/)
- [3] [DEVCORE: WorstFit - Windows ANSI의 숨겨진 변환기 공개](https://devco.re/blog/2025/01/09/worstfit-unveiling-hidden-transformers-in-windows-ansi/)
- [4] [Visa 취약점 에이전트 하네스](https://github.com/visa/visa-vulnerability-agentic-harness)
- [5] [VVAH 아키텍처](https://github.com/visa/visa-vulnerability-agentic-harness/blob/main/docs/architecture.md)
- [6] [devalias – 난독화된 웹 앱 코드의 난독화 해제 및 역난독화(GitHub Gist)](https://gist.github.com/0xdevalias/d8b743efb82c0e9406fc69da0d6c6581#deobfuscating--unminifying-obfuscated-web-app-code)
- [7] [Anthropic 프로젝트 글래스윙](https://www.anthropic.com/glasswing)
- [8] [YouTube: DAST - JavaScript 동적 분석](https://www.youtube.com/watch?v=_v8r_t4v6hQ)
- [9] [nVisium 블로그: Angular for Pentesters – 1부](https://web.archive.org/web/20221226054137/https://blog.nvisium.com/angular-for-pentesters-part-1)
- [10] [nVisium 블로그: 펜테스터를 위한 Angular – 2부](https://web.archive.org/web/20230204012439/https://blog.nvisium.com/angular-for-pentesters-part-2)
- [11] [devalias – Webpack 앱 리버스 엔지니어링(GitHub Gist)](https://gist.github.com/0xdevalias/8c621c5d09d780b1d321bfdb86d67cdd#reverse-engineering-webpack-apps)
- [12] [devalias – JavaScript 관련 추가 GitHub Gist(검색)](https://gist.github.com/search?q=user:0xdevalias+javascript)
- [13] [CyberChef](https://cyberchef.org/)
- [14] [OlaJS JavaScript 코드 정리 도구](https://olajs.com/javascript-prettifier)
- [15] [JSHint](https://jshint.com/)
- [16] [jshint(GitHub 저장소)](https://github.com/jshint/jshint/)
- [17] [Semgrep: 오염 분석 개요](https://docs.semgrep.dev/writing-rules/data-flow/taint-mode/overview)
- [18] [Flask: 빠른 시작](https://flask.palletsprojects.com/en/stable/quickstart/)
- [19] [Python: os.system](https://docs.python.org/3/library/os.html#os.system)
- [20] [Semgrep: 정적 분석 및 규칙 작성 용어집](https://docs.semgrep.dev/writing-rules/glossary)
- [21] [Snyk CLI: 코드 테스트](https://docs.snyk.io/developer-tools/snyk-cli/commands/code-test)
- [22] [Snyk CLI: 테스트](https://docs.snyk.io/developer-tools/snyk-cli/commands/test)
{{#include ../banners/hacktricks-training.md}}
