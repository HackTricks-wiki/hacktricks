# <span class="translation-source-anchor" id="fuzzing-methodology"></span>퍼징 방법론

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="mutational-grammar-fuzzing-coverage-vs-semantics"></span>변이 기반 문법 퍼징: 커버리지와 의미론

**변이 기반 문법 퍼징**에서는 입력을 **문법에 맞는 상태**로 유지하면서 변이합니다. 커버리지 기반 모드에서는 **새로운 커버리지**를 유발하는 샘플만 코퍼스 시드로 저장합니다. **언어 대상** (파서, 인터프리터, 엔진)의 경우, 한 구성 요소의 출력이 다른 구성 요소의 입력이 되는 **의미론적/데이터 흐름 체인**이 필요한 버그를 놓칠 수 있습니다.<sup>[[1]](#references)</sup>

**실패 양상:** 퍼저가 `document()`와 `generate-id()`(또는 유사한 기본 요소)를 각각 실행하는 시드는 찾지만, **연결된 데이터 흐름을 유지하지 못해** 버그에 더 가까운 샘플이 커버리지를 늘리지 않는다는 이유로 버려집니다. **서로 의존하는 단계가 3개 이상**이면 무작위 재조합에 많은 비용이 들고, 커버리지 피드백도 탐색을 이끌지 못합니다.<sup>[[1]](#references)</sup>

**시사점:** 의존성이 많은 문법에서는 **변이 단계와 생성 단계를 혼합**하거나, 커버리지만이 아니라 **함수 연결** 패턴에 더 큰 비중을 두는 방안을 고려하세요.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="corpus-diversity-pitfalls"></span>코퍼스 다양성의 함정

커버리지 기반 변이는 **탐욕적**입니다. 새로운 커버리지를 만드는 샘플을 즉시 저장하며, 이때 변경되지 않은 큰 영역이 그대로 남는 경우가 많습니다. 시간이 지나면 코퍼스는 구조적 다양성이 낮은 **거의 중복된 샘플**로 채워집니다. 지나치게 공격적인 최소화는 유용한 맥락을 제거할 수 있으므로, 실용적인 절충안은 **문법을 고려한 최소화**를 적용해 **최소 토큰 임계값에 도달하면 중단하는 것**입니다(노이즈를 줄이면서도 변이에 유리한 주변 구조를 충분히 유지).<sup>[[1]](#references)</sup>

변이 퍼징에서 실용적인 코퍼스 원칙은 다음과 같습니다. 많은 수의 거의 중복된 샘플보다 **커버리지를 최대화하는, 구조적으로 서로 다른 소수의 시드를 우선하세요** . 실제로는 대개 다음과 같은 방식입니다.<sup>[[1]](#references)[[3]](#references)</sup>

- **실제 샘플** (공개 코퍼스, 크롤링 데이터, 캡처한 트래픽, 대상 생태계의 파일 모음)에서 시작합니다.
- 유효한 샘플을 모두 보관하는 대신 **커버리지 기반 코퍼스 최소화**로 샘플을 추려냅니다.
- 변이가 무관한 바이트에 대부분의 실행 시간을 쓰지 않고 의미 있는 필드에 적용되도록 시드를 **충분히 작게** 유지합니다.
- 하니스나 계측을 크게 변경한 뒤에는 코퍼스 최소화를 다시 실행하세요. 도달 가능성이 달라지면 ‘최적’의 코퍼스도 바뀌기 때문입니다.

## <span class="translation-source-anchor" id="large-generated-programs-and-timeout-bias"></span>대규모 생성 프로그램과 타임아웃 편향

컴파일러와 인터프리터 퍼징에서는 입력이 새로운 파서 분기에 도달하는 대신 **생성 코드 크기 임계값**을 넘어야 할 수 있습니다. V8의 [예외 처리기 오프셋 사례](../binary-exploitation/chrome-exploiting.md#exception-handler-offsets-narrower-than-maximum-bytecode-size)에서는 잘린 예외 처리기 오프셋이 영향을 미치려면 유효한 테스트 케이스에 256MiB가 넘는 바이트코드가 필요했습니다. 반복되는 `yield*` 구성 요소로 이 경계에 도달할 수 있었지만, 디버그 빌드에서 테스트 케이스를 컴파일하는 데 몇 초가 걸렸습니다. 작은 입력을 선호하고 실행 타임아웃을 짧게 설정하면 문법 커버리지가 높더라도 이런 유형의 사례가 불리해질 수 있습니다. 패킹된 오프셋이나 길이에 민감한 다른 메타데이터를 감사할 때는 크기 임계값과 타임아웃 정책을 별도로 고려하세요. 이 캠페인 관련 조언은 보고된 실패 양상에서 추론한 것입니다.<sup>[[29]](#references)</sup>

## <span class="translation-source-anchor" id="comparison-aware-mutation-for-magic-values"></span>매직 값에 대한 비교 인식 변이

퍼저가 더 이상 진전하지 않는 흔한 이유는 구문이 아니라 **어려운 비교 연산**입니다. 매직 바이트, 길이 검사, 열거형 문자열, 체크섬, 파서 디스패치 값 등이 `memcmp`, 스위치 테이블 또는 연쇄 비교로 검사되는 경우가 이에 해당합니다. 순수한 무작위 변이는 바이트 단위로 이런 값을 추측하느라 사이클을 낭비합니다.

이런 대상을 퍼징할 때는 **비교 추적** (예: AFL++ `CMPLOG` / Redqueen 방식 워크플로)을 사용하면 퍼저가 실패한 비교 연산의 피연산자를 관찰하고, 이를 만족하는 값 쪽으로 변이를 유도할 수 있습니다.<sup>[[3]](#references)</sup>

```bash
./configure --cc=afl-clang-fast
make
cp ./target ./target.afl

make clean
AFL_LLVM_CMPLOG=1 ./configure --cc=afl-clang-fast
make
cp ./target ./target.cmplog

afl-fuzz -i in -o out -c ./target.cmplog -- ./target.afl @@
```

**실용적인 참고 사항:**

- 이 방법은 대상이 **파일 시그니처**, **프로토콜 동사**, **유형 태그** 또는 **버전에 따라 달라지는 기능 비트**로 심층 로직을 차단할 때 특히 유용합니다.
- 실제 샘플, 프로토콜 사양 또는 디버그 로그에서 추출한 **사전**과 함께 사용하세요. 문법 토큰, 청크 이름, 동사, 구분자를 포함한 작은 사전이 방대한 범용 단어 목록보다 더 유용한 경우가 많습니다.
- 대상이 순차 검사를 많이 수행한다면 가장 먼저 나오는 “매직” 비교부터 해결한 다음, 결과 코퍼스를 다시 최소화하세요. 그러면 이후 단계는 이미 유효한 접두부를 바탕으로 시작할 수 있습니다.

## <span class="translation-source-anchor" id="fuzzing-file-apis-that-hide-a-filename-language"></span>파일 API에 숨겨진 파일명 언어 퍼징하기

`filename`, `path` 또는 `URL`이라는 매개변수는 실제 파일을 조회하는 대신 인터프리터의 진입점일 수 있습니다. 예를 들어 CFITSIO 확장 파일명 구문(EFS)은 대괄호로 묶인 선택자, 행/픽셀 표현식, 계산 열, 히스토그램 및 변환을 평가한 뒤 열린 객체를 반환하며, 일부 형식은 임시 복사본도 만듭니다. 공격 표면을 매핑하는 동안 각 열기/가져오기 API를 **리터럴 경로** 또는 **해석되는 경로**로 분류한 다음, 애플리케이션이 실제로 호출하는 프로덕션 진입점을 퍼징하세요.<sup>[[20]](#references)[[22]](#references)</sup>

이로 인해 발생할 수 있는 SSRF, 파일 복사 및 프로토콜 핸들러 프리미티브와 더 안전한 리터럴 경로 API에 대해서는 [SSRF/파일 프리미티브로서의 파일명 미니 언어](../pentesting-web/ssrf-server-side-request-forgery/index.html#filename-mini-languages-as-ssrffile-primitives-cfitsio-efs)를 참조하세요.<sup>[[20]](#references)</sup>

### <span class="translation-source-anchor" id="keep-the-backing-object-separate-from-the-fuzzed-program"></span>기반 객체와 퍼징 대상 프로그램을 분리하세요

문법이 파일명 접미부에 들어 있는 경우, 참조된 파일의 바이트만 변이하면 파서를 놓치게 됩니다. 대신 간단한 하네스가 테스트케이스 하나를 문자열로 읽어 해석형 열기 API에 전달할 수 있습니다. CFITSIO 퍼징 캠페인에서는 읽기 전용 모드로 `fits_open_file()`을 호출해 대부분의 EFS 파서와 평가기에 도달했습니다. 유효한 기반 파일은 별도로 사용할 수 있게 유지하여 기본 경로를 계속 손상시키는 대신 선택자/표현식 언어에 변이를 집중하세요.<sup>[[22]](#references)</sup>

각각 다른 문법 계열에 도달하는 시드들을 사용한 다음, 사양과 렉서/파서 소스에서 간결한 사전을 구성하세요. 입력이 반복해서 동일한 구문 오류 경로에서 실패해 커버리지가 정체된다면, 무작위 변이 시간을 늘리기만 하기보다 유효한 접두부를 보존하고 구분자, 연산자, 키워드, 함수 이름 및 대표적인 필드 이름을 추가하세요.<sup>[[22]](#references)</sup>

예를 들어 문법 사전을 사용해 하네스를 실행하세요:<sup>[[3]](#references)[[22]](#references)</sup>

```bash
afl-fuzz -i filename-seeds -o out -x filename-language.dict -- ./filename-harness @@
```

### <span class="translation-source-anchor" id="contain-read-only-harness-side-effects"></span>“읽기 전용” 하네스의 부작용을 통제하세요

라이브러리의 읽기 전용 플래그가 테스트케이스에 부작용이 없음을 보장하지는 않습니다. 파일명 언어가 입력을 다시 쓰거나, 출력 파일을 만들거나, 임시 객체를 구체화할 수 있습니다. CFITSIO 퍼징 캠페인에서는 처음에 시드 파일이 삭제되고 파일 시스템 곳곳에 예상치 못한 파일이 남아 정리와 격리가 필요했습니다.<sup>[[22]](#references)</sup>

- 각 작업자에게 폐기 가능한 작업 디렉터리와 전용 임시 디렉터리를 제공하세요.
- 기준 기반 파일의 복사본을 노출하고, 대상이 코퍼스의 유일한 복사본을 변경하지 못하게 하세요.
- 원격 백엔드가 의도된 대상이 아니라면 네트워크 액세스를 비활성화하고, 컨테이너, 마운트 네임스페이스 또는 이에 준하는 샌드박스로 쓰기 가능한 경로를 제한하세요.
- 각 실행 또는 작업자 배치가 끝날 때마다 디렉터리를 초기화하고, 예상치 못한 파일 시스템 변경은 추가 발견 사항으로 처리하세요.

### <span class="translation-source-anchor" id="crash-to-patch-to-fuzz-loop"></span>크래시-패치-퍼징 루프

수리하기 전에 크래시를 클러스터링하여 아티팩트 수천 개가 패치 작업 수천 개로 이어지지 않게 하세요. CFITSIO 평가에서 AFLTriage는 초기 크래시 집합을 몇 가지 근본 원인으로 줄였습니다. 그 결과 작성된 권고문은 잘못된 대상 크기 검사, `realloc()` 이후의 오래된 포인터를 비롯한 서로 다른 오류를 보여 줍니다. 산술 오류, 안전하지 않은 파서 정리 경로도 포함됩니다.<sup>[[21]](#references)[[22]](#references)</sup>

1. 각 클러스터의 대표 입력을 최소화하고 AddressSanitizer에서 재현하세요.
2. 불변 조건이 거짓이 된 원인이 된 정확한 실패 접근, 소스 위치, 할당/해제 이력, 파서 상태를 기록하세요.
3. 범위를 좁힌 후보 패치를 하나 적용하고 동일한 커버리지 및 새니타이저 계측으로 다시 빌드하세요.
4. 원래 재현 입력 **과 해당 클러스터의 모든 입력**을 다시 실행하세요. 메모리 안전성 수정이 오류 경로의 소유권 처리를 망가뜨릴 수 있으므로 누수 탐지도 활성화하세요.
5. 실제 파일로 기능 테스트를 실행한 다음 누적된 큐에서 다시 시작하세요(또는 바이너리 변경 후 엔진에서 새 출력 디렉터리가 필요하다면 해당 큐를 다시 가져오세요).
6. 반복하세요. 처음의 얕은 크래시를 제거하면 기존 시드가 더 깊은 파서 상태까지 진행하는 경우가 많습니다.

크래시 입력, 새니타이저 보고서, 하네스, 관련 소스가 제공되면 LLM은 2단계를 앞당기고 3단계의 초안을 작성할 수 있지만, 그 패치는 여전히 신뢰할 수 없습니다. 수리를 승인할지는 모델의 설명이 아니라 새니타이저 재실행과 회귀 테스트 관문으로 결정하세요.<sup>[[22]](#references)</sup>

## <span class="translation-source-anchor" id="richer-feedback-when-edge-coverage-collapses-different-paths"></span>에지 커버리지가 서로 다른 경로를 구분하지 못할 때 더 풍부한 피드백

일반 에지 커버리지는 동일한 헬퍼를 서로 다른 호출자가 거쳐 실행하거나 함수 내부에서 서로 다른 분기 조합을 취하는 두 실행을 구분할 수 없습니다. 이는 에지에 도달하는 **경로**에 따라 활성 상태가 달라지는 공유 디코더, 프로토콜 디스패처, 인터프리터 헬퍼에서 중요합니다. 모든 호출 컨텍스트를 단순하게 추적하는 것도 위험합니다. 커버리지 맵과 큐가 급격히 커질 수 있습니다. 따라서 컨텍스트 민감 퍼징 연구에서는 전체 호출 그래프를 컨텍스트 민감하게 취급하는 대신 가능성이 높은 컨텍스트만 세분화할 것을 권장합니다.<sup>[[14]](#references)</sup>

최근 AFL++ 빌드는 일반 에지 커버리지에 더해 **함수별 Ball-Larus 경로 커버리지**를 제공합니다. 함수를 통과하는 각 비순환 경로에 피처를 할당합니다. 루프의 역방향 에지는 제거되므로 이 피드백은 분기 조합은 구분하지만 **루프 반복 횟수는 구분하지 않습니다**. 완화된 수준인 `1`부터 시작한 다음, 경로 수가 기하급수적으로 늘어날 수 있으므로 의심스러운 파서/상태 머신 코드에만 더 엄격한 모드를 적용하세요.<sup>[[13]](#references)</sup>

```bash
make clean
export CC=afl-clang-fast
export CXX=afl-clang-fast++
export AFL_LLVM_PATH=1                 # 1=relaxed, 2=restricted, 3=strict
./configure
make -j"$(nproc)"
afl-fuzz -i in -o out -- ./target @@
```

보안과 관련된 여러 지점에서 호출되는 헬퍼의 경우, LTO 모드는 각 함수 경로를 바로 바깥의 호출 지점과 결합할 수 있습니다:<sup>[[13]](#references)</sup>

```bash
make clean
export CC=afl-clang-lto
export CXX=afl-clang-lto++
export AFL_LLVM_LTO_CALLER=1
export AFL_LLVM_LTO_PATH=1
./configure
make -j"$(nproc)"
afl-fuzz -i in -o out -- ./target @@
```

**캠페인 지침:** 더 풍부한 피드백은 신중하게 적용하고 커버리지 맵/큐 비용을 모니터링하세요.<sup>[[13]](#references)[[14]](#references)</sup>

- 일반 에지 커버리지 인스턴스도 병렬로 실행하세요. 추가되는 큐/맵 비용 때문에 초당 실행 횟수가 줄어들지 않을 때만 더 풍부한 피드백이 유용합니다.
- 대형 템플릿 중심 라이브러리나 범용 유틸리티 코드가 맵의 대부분을 차지하는 경우, `AFL_LLVM_ALLOWLIST`를 사용해 경로/호출자 계측 범위를 제한하세요.
- 비순환 경로가 지나치게 많은 함수는 AFL++에서 건너뛸 수 있습니다. 컴파일 중 경고가 표시되면 대상에 allowlist를 적용하거나 더 엄격하지 않은 수준을 사용해야 한다는 뜻입니다.
- 호출자 + 경로 커버리지는 호출자 깊이를 하나만 지원합니다. 더 깊은 컨텍스트 스택과 함께 사용하지 마세요.
- 경로 ID는 LLVM 메이저 버전 간에 달라질 수 있습니다. 퍼징 캠페인 동안 툴체인을 고정하고, PATH 기반 코퍼스의 기능 ID가 빌드 간에 안정적이라고 가정해 동기화하지 마세요.
- 이 피드백은 `CMPLOG`를 보완합니다. 비교 추적은 **어떤 값이 가드를 통과하는지** 해결하고, 경로/호출자 피드백은 **어떤 경로와 분기 조합으로 해당 지점에 도달했는지** 보존합니다.

## <span class="translation-source-anchor" id="stateful-fuzzing-sequences-are-seeds"></span>상태 기반 퍼징: 시퀀스가 시드입니다

**프로토콜**, **인증된 워크플로**, **다단계 파서**에서는 흥미로운 단위가 단일 데이터 덩어리가 아니라 **메시지 시퀀스**인 경우가 많습니다. 전체 대화 기록을 하나의 파일로 합쳐 무작정 변이하는 방식은 대개 비효율적입니다. 취약한 상태에 도달하는 것이 후속 메시지뿐인 경우에도 퍼저가 모든 단계를 똑같이 변이하기 때문입니다.<sup>[[4]](#references)</sup>

더 효과적인 방법은 **시퀀스 자체를 시드로 취급**하고, **관찰 가능한 상태** (응답 코드, 프로토콜 상태, 파서 단계, 반환된 객체 유형)를 추가 피드백으로 사용하는 것입니다.<sup>[[4]](#references)</sup>

- **유효한 접두 메시지**는 그대로 유지하고 **상태 전이를 유도하는** 메시지에 변이를 집중하세요.
- 다음 단계에서 이전 응답의 값이 필요한 경우 캐시 식별자와 서버에서 생성한 값을 보관하세요.
- 직렬화된 대화 기록 전체를 불투명한 데이터 덩어리로 변이하기보다 메시지별 변이/접합을 우선하세요.
- 프로토콜에서 의미 있는 응답 코드를 제공한다면, 이를 **저비용 상태 오라클**로 활용해 더 깊은 단계까지 진행하는 시퀀스의 우선순위를 높이세요.

인증이 필요한 버그, 숨겨진 상태 전이, 또는 “핸드셰이크 후에만 발생하는” 파서 버그가 일반적인 파일 방식 퍼징에서 자주 발견되지 않는 이유도 같습니다. 퍼저는 구조뿐 아니라 **순서, 상태, 종속성**도 보존해야 합니다.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="android-binder-multi-client-driver-fuzzing"></span>Android Binder: 다중 클라이언트 드라이버 퍼징

엣지 커버리지가 높아도 IPC 드라이버 버그를 놓칠 수 있습니다. 커버리지는 **객체 소유권, 참조 횟수, 대기 중인 메시지, 정리 순서 또는 스레드 인터리빙**을 나타내지 않기 때문입니다. [Android Binder IPC 내부 구조](../binary-exploitation/linux-kernel-exploitation/android-binder-ipc-internals-kernel-vulnerability-research.md) 페이지에서는 드라이버의 객체 모델을 다룹니다. 이 예제는 퍼저 하네스에 초점을 맞춥니다. Android Binder는 유용한 모델입니다. 필요한 순서대로 여러 프로세스가 동일한 커널 객체에서 동작하도록 퍼저가 구성할 수 없다면 할당 경로와 해제 경로에 모두 도달하는 것만으로는 충분하지 않습니다.<sup>[[15]](#references)</sup>

#### <span class="translation-source-anchor" id="model-the-protocol-not-isolated-ioctl-buffers"></span>프로토콜을 모델링하세요. 분리된 `ioctl` 버퍼를 모델링하지 마세요.

테스트 케이스를 **클라이언트 ID + 작업 + 구조화된 인수**로 이루어진 순서 있는 문법으로 표현하세요. Binder LKL 퍼저는 protobuf와 `libprotobuf-mutator`를 사용하며, 영속적인 컨텍스트 관리자 클라이언트 하나와 일반 클라이언트 두 개를 둡니다. 그런 다음 의미론적 하네스가 무작위 바이트 변이로 파괴될 관계를 보존합니다.<sup>[[15]](#references)</sup>

- 이전 작업에서 반환된 값을 캐시하세요. 예를 들어 `BC_FREE_BUFFER`는 이전 `ioctl`에서 반환된 트랜잭션 버퍼 포인터를 재사용해야 합니다.
- 동기 트랜잭션을 완료하고 이후 작업에도 도달할 수 있도록 유효한 기본 응답을 생성하세요.
- 자기 자신을 대상으로 하는 트랜잭션이나 동일한 대상에 대기 중인 트랜잭션이 여러 개 있는 경우처럼 불가능한 상태 전이는 거부하세요.
- 싱글톤 부트스트랩 상태는 입력별 초기화 범위 밖에 두세요. Binder는 부팅할 때 `BINDER_SET_CONTEXT_MGR` 등록을 한 번만 허용하므로, 해당 클라이언트를 계속 제거하고 다시 만들면 이후 입력이 유효하지 않게 됩니다.

유용한 수명 경쟁 조건 템플릿은 클라이언트 하나가 객체를 전송하게 하고, 스레드 또는 프로세스 정리를 시작하는 동시에 수신 클라이언트가 트랜잭션 버퍼를 해제하게 하는 것입니다. CVE-2020-0423 사례에서는 `BINDER_TYPE_WEAK_BINDER` 전송 후 `BINDER_THREAD_EXIT`와 `BC_FREE_BUFFER`가 경합하면, 종료 중인 스레드의 정리 경로가 여전히 사용하는 임베디드 `binder_work`가 해제될 수 있었습니다.<sup>[[15]](#references)</sup>

#### <span class="translation-source-anchor" id="reintroduce-controlled-interleavings-in-a-userspace-kernel"></span>사용자 공간 커널에서 제어된 인터리빙 재현하기

[Linux Kernel Library(LKL)](https://github.com/lkl/linux)는 실제 커널 코드를 사용자 공간 하네스에 링크하고 시스템 호출 인터페이스를 `lkl_syscall`로 노출합니다. 이렇게 하면 프로토콜 버퍼 상태, 커버리지, KASAN을 하나의 프로세스에서 쉽게 조율할 수 있습니다. 하지만 LKL은 보통 다른 커널 스레드의 인터럽트 없이 시스템 호출을 실행합니다. 경쟁 조건 퍼징을 수행할 때는 선택한 잠금/잠금 해제 및 수명 경계 주변에 `schedule()` 지점을 삽입한 다음, 각 양보 지점에서 하네스가 다음 클라이언트를 무작위로 선택하게 하세요. 각 지점이 스케줄링 탐색 공간을 배가시키므로, 이 지점은 꼭 필요한 곳에만 두세요. 연구자들이 설명한 무작위 스케줄러는 업스트림 Binder 퍼저에 포함되어 **있지 않습니다** .<sup>[[15]](#references)</sup>

#### <span class="translation-source-anchor" id="build-and-replay-serialized-regression-seeds"></span>직렬화된 회귀 시드 빌드 및 재생

업스트림 하네스는 호환되는 `libprotobuf-mutator` 버전을 고정하고, `LKL_FUZZING=1`로 LKL 퍼징 계측과 KASAN을 활성화하며, Binder에 `MMU=1`을 사용해 `CONFIG_MMU`를 활성화합니다.<sup>[[16]](#references)</sup>

```bash
PROTOBUF_MUTATOR_DIR=/tmp/libprotobuf-mutator \
  tools/lkl/scripts/libprotobuf-mutator-build.sh

make -C tools/lkl LKL_FUZZING=1 MMU=1 \
  PROTOBUF_MUTATOR_DIR=/tmp/libprotobuf-mutator \
  clean-conf fuzzers -j"$(nproc)"
```

의도적으로 취약한 리비전을 체크아웃하거나 업스트림에 문서화된 롤백 패치를 적용한 뒤에는, 직렬화된 시드를 사용해 임시로 만든 C 개념 증명에서 상태를 재구성하지 않고도 전체 다중 클라이언트 상태 전이를 재현할 수 있습니다.<sup>[[16]](#references)</sup>

```bash
tools/lkl/fuzzers/binder/binder-fuzzer \
  tools/lkl/fuzzers/binder/seeds/CVE-2023-20938
```

그 결과로 나타나는 KASAN use-after-free는 시드가 취약한 수명 경로에 도달했음을 확인하는 것으로 간주하세요. 이것만으로는 커널 코드 실행이나 권한 상승에 필요한 후속 프리미티브가 입증**되지는 않습니다** .<sup>[[16]](#references)</sup>

## <span class="translation-source-anchor" id="single-machine-diversity-trick-jackalope-style"></span>단일 머신 다양성 기법(Jackalope 스타일)

**생성형 새로움**과 **커버리지 재사용**을 결합하는 실용적인 방법은 영구 서버에 대해 **수명이 짧은 워커를 재시작**하는 것입니다. 각 워커는 빈 코퍼스에서 시작하고, `T`초 후 동기화한 다음, 통합 코퍼스에서 다시 `T`초 동안 실행하고, 다시 동기화한 뒤 종료합니다. 이렇게 하면 축적된 커버리지를 활용하면서도 **각 세대에서 새로운 구조**를 얻을 수 있습니다.<sup>[[1]](#references)[[2]](#references)</sup>

**서버:**

```bash
/path/to/fuzzer -start_server 127.0.0.1:8337 -out serverout
```

**순차 워커(예제 루프):**

<details>
<summary>Jackalope 워커 재시작 루프</summary>

```python
import subprocess
import time

T = 3600

while True:
  subprocess.run(["rm", "-rf", "workerout"])
  p = subprocess.Popen([
      "/path/to/fuzzer",
      "-grammar", "grammar.txt",
      "-instrumentation", "sancov",
      "-in", "empty",
      "-out", "workerout",
      "-t", "1000",
      "-delivery", "shmem",
      "-iterations", "10000",
      "-mute_child",
      "-nthreads", "6",
      "-server", "127.0.0.1:8337",
      "-server_update_interval", str(T),
      "--", "./harness", "-m", "@@",
  ])
  time.sleep(T * 2)
  p.kill()
```

</details>

**참고:**

- `-in empty`는 각 세대에서 **새 코퍼스**를 사용하도록 합니다.
- `-server_update_interval T`는 **지연된 동기화** (먼저 새로움, 나중에 재사용)를 구현합니다.
- 문법 퍼징 모드에서는 **기본적으로 초기 서버 동기화를 건너뜁니다** (`-skip_initial_server_sync`가 필요하지 않습니다).
- 최적의 `T`는 **대상에 따라 다릅니다**. 작업자가 대부분의 “쉬운” 커버리지를 찾은 뒤 전환하는 것이 대체로 가장 효과적입니다.

## <span class="translation-source-anchor" id="snapshot-fuzzing-for-hard-to-harness-targets"></span>하네스 구성이 까다로운 대상을 위한 스냅샷 퍼징

테스트하려는 코드에 도달하려면 **초기 설정에 큰 비용이 드는 경우** (VM 부팅, 로그인 완료, 패킷 수신, 컨테이너 파싱, 서비스 초기화 등), 유용한 대안은 **스냅샷 퍼징**입니다: 준비된 프로세스 또는 VM 상태를 캡처하고, 각 테스트 케이스를 대상 입력 경로에 주입한 다음, 충돌/시간 초과가 발생할 때까지 실행하고 스냅샷을 복원합니다. 이 방법은 초기화나 프로토콜 접두부를 반복하는 일을 방지하며 **네트워크 서비스**, **펌웨어**, **인증 후 공격 표면**, **바이너리 전용 대상**에 유용합니다.<sup>[[9]](#references)[[10]](#references)</sup>

1. 관심 있는 상태가 준비될 때까지 대상을 실행합니다.
2. 그 시점의 **메모리 + 레지스터**를 스냅샷으로 저장합니다.
3. 각 테스트 케이스마다 변형된 입력을 관련 게스트/프로세스 버퍼에 직접 기록합니다.
4. 충돌/시간 초과/재설정이 발생할 때까지 실행합니다.
5. 스냅샷을 복원합니다. VM 대상에서는 지원되는 경우 **변경된 페이지**만 복원한 뒤 반복합니다.

스냅샷을 첫 번째 비용이 많이 드는 파싱/디스패치 단계에 최대한 가깝게 배치합니다. 예를 들어 `recv`/`read` 이후나 패킷 역직렬화 지점에 배치하고, 대상이 사용하는 입력 버퍼를 기록합니다. 이는 작업의 반복을 피하기 위해 스냅샷을 입력 처리의 더 깊은 단계로 이동하는 적응형 배치 원칙을 따릅니다.<sup>[[11]](#references)</sup>

### <span class="translation-source-anchor" id="incremental-snapshots-for-protocol-states"></span>프로토콜 상태를 위한 증분 스냅샷

고정 스냅샷은 설정 비용을 줄여 주지만, 여러 개의 유효한 메시지가 필요한 전이를 그 자체로 탐색하지는 못합니다. LibAFL-Qemu 하네스는 프로토콜 상태 필드에 대한 쓰기를 감시하고 상태가 바뀌면 새 스냅샷을 저장할 수 있습니다. [libslirp TCP 하네스](https://github.com/quarkslab/slirp_snapshots_stateful)에서는 `tcpcb.t_state`를 감시하고, 상태 및 응답 플래그의 해시를 사용해 중복 스냅샷을 제거한 뒤, 부모 스냅샷을 기준으로 변경된 페이지를 저장합니다. 다음 구조화된 메시지를 변형하기 전에 부모 체인을 따라 선택한 스냅샷을 복원합니다. 테스트 케이스에는 `SnapshotId`와 생성된 입력 바이트(`gen_bytes`)가 포함됩니다. 스냅샷 관리자는 재생에 필요한 부모 관계를 추적합니다.<sup>[[27]](#references)[[28]](#references)</sup>

LibAFL-Qemu의 사용자 모드 `SnapshotModule`은 메모리 매핑과 대상 메모리를 저장하지만 CPU 레지스터는 저장하지 않습니다. 필요할 때는 레지스터를 별도로 보존하세요. 설명된 관리자는 단일 루트 스냅샷 트리를 지원하며 작업자 간에 스냅샷 ID를 공유할 수 없습니다. 또한 다중 스냅샷 모드에서는 QASAN 섀도 상태를 직접 재사용할 수 없습니다. 오프라인 분류를 위해서는 별도의 계측 프로세스에서 입력 체인을 재구성합니다. `AsanHostModule` 및 `DrCovModule`을 사용할 때 `fuzzer.evaluate_input`은 필요한 `pre_exec`/`post_exec` 콜백을 실행하지만, `qemu.run`만으로는 실행되지 않습니다.<sup>[[27]](#references)[[28]](#references)</sup>

### <span class="translation-source-anchor" id="catch-logical-ring-buffer-overreads"></span>논리적 링 버퍼 초과 읽기 감지

버퍼의 *유효 데이터 개수*를 넘겨 읽어도 호스트 할당 영역 내부에 머물러 일반적인 ASAN을 회피할 수 있습니다. [libslirp 긴급 데이터 예제](../binary-exploitation/qemu-kvm-vm-escape-chains.md#tcp-urgent-pointer-vs-valid-ring-buffer-bytes)에서는 부호 없는 바이트 수도 언더플로됩니다. 소스 코드를 사용할 수 있다면 부호 있는/부호 없는 정수 오버플로 계측으로 이 부작용을 감지할 수 있습니다. 보고를 억제하기 전에 의도적인 TCP 시퀀스 번호 래핑과 구별하세요. 더 강력한 오라클로 제안된 방법은 사용자 정의 링 할당 영역에 포이즌을 설정하고, 내부 할당자가 진행할 때 유효한 범위만 포이즌을 해제한 다음, 해제된 범위에 다시 포이즌을 설정하는 것입니다. LibAFL-Qemu는 소스 계측이 현실적으로 어려운 대상에 사용할 수 있는 ASAN 포이즈닝 API를 제공합니다.<sup>[[27]](#references)</sup>

## <span class="translation-source-anchor" id="linux-kernel-race-exploration-with-maccconc"></span>MAccConc를 이용한 리눅스 커널 경쟁 상태 탐색

[MAccConc](https://github.com/googleprojectzero/MAccConc)는 타이밍에 민감한 리눅스 커널 경쟁 상태를 반복 가능한 메모리 접근 스케줄로 변환합니다. 두 컨텍스트의 **A-B-A** 실행을 자동으로 열거하거나, 분석자가 터미널 UI/GUI에서 순서 제약을 지정할 수 있습니다. 이는 완전한 동시성 퍼저가 아니라 실험적 연구 도구입니다. 현재 LLVM 23 이상과 프로젝트의 패치된 커널이 필요하고, 명령줄 도구는 두 개의 테스트 스레드를 지원하며, 제안된 사용자 공간 퍼징 계층은 구현되지 않았습니다.<sup>[[17]](#references)[[18]](#references)</sup>

### <span class="translation-source-anchor" id="collect-cross-context-communication-points"></span>컨텍스트 간 통신 지점 수집

KASAN 아웃라인 콜백 및 패치된 KCOV 메모리 기록 지원을 활성화해 계측된 커널을 빌드합니다. 프로젝트 README에서는 호출 스택을 활용할 수 있도록 형제 호출 최적화도 비활성화할 것을 권장합니다.<sup>[[17]](#references)[[18]](#references)</sup>

```text
CONFIG_KASAN=y
CONFIG_KASAN_OUTLINE=y
CONFIG_KCOV=y
CONFIG_KCOV_EXT_RECORDS=y
CONFIG_KCOV_MEMORY=y
CONFIG_KALLSYMS_ALL=y
CONFIG_DEBUG_INFO_DWARF5=y
CONFIG_PREEMPT=y
CONFIG_RANDOMIZE_BASE=n
```

```bash
export KCFLAGS="-fno-optimize-sibling-calls -mllvm -sanitizer-coverage-prune-blocks=false"
```

KASAN 아웃라인 모드(`asan-instrumentation-with-call-threshold=0`)는 계측된 접근을 헬퍼 호출로 변환합니다. MAccConc 커널 패치에서는 연속된 접근이 병합되지 않도록 `asan-opt-same-temp`를 비활성화합니다. 전역 변수 경쟁 상태도 확인해야 한다면 `asan-opt-globals` 최적화도 비활성화하세요. KCOV는 결과 레코드를 사용자 공간으로 전달합니다. 실행 컨텍스트가 서로 다른 접근을 비교하고, 바이트 범위가 겹치며 한쪽 이상이 쓰기인 쌍을 추립니다. 수명 전환도 후보가 되도록 `kfree()`를 쓰기로 모델링합니다.<sup>[[17]](#references)</sup>

패킷 처리나 RCU 콜백처럼 시작 작업에서 벗어나 실행되는 작업의 경우, 해당 하위 시스템은 KCOV 원격 커버리지 핸들을 전달해야 합니다. 업스트림 원격 KCOV는 명시적으로 활성화해야 하며 임의의 백그라운드 작업에 자동으로 사용할 수 없습니다. 따라서 전달이 누락되면 실제 상호작용이 보이지 않을 수 있습니다.<sup>[[17]](#references)[[19]](#references)</sup>

### <span class="translation-source-anchor" id="identify-the-same-dynamic-access-on-every-run"></span>모든 실행에서 동일한 동적 접근 식별

할당마다 바뀔 수 있는 실제 힙 주소를 기준으로 재생하지 마세요. 또한 `memcpy()`와 `spin_lock()` 같은 헬퍼 내부에서는 모호해지는 명령 주소만을 기준으로 해서도 안 됩니다. MAccConc는 **호출 횟수를 덧붙인 스택 트레이스**를 사용합니다. 각 프레임은 호출자 내에서의 호출 횟수와 피호출자를 식별하고, 마지막 요소는 메모리 접근 명령을 식별합니다. SanitizerCoverage 함수 진입/종료 레코드를 통해 사용자 공간에서 이 동적 식별자를 재구성할 수 있습니다. 이 식별자는 주소 변경이나 무관한 제어 흐름 노이즈에도 안정적입니다.<sup>[[17]](#references)</sup>

### <span class="translation-source-anchor" id="convert-candidate-pairs-into-forced-schedules"></span>후보 쌍을 강제 스케줄로 변환

패치된 `KCOV_SET_DI` ioctl은 카운트가 추가된 접근 식별자를 공유 플래그 동작과 연결합니다.<sup>[[17]](#references)</sup>

| 동작 | 의미 |
| --- | --- |
| `DI_STACK_WAKE_PRE` | 선택한 접근 직전에 플래그 *N*을 설정합니다. |
| `DI_STACK_WAIT` | 선택한 접근 전에 플래그 *N*이 설정되거나 구성된 제한 시간이 만료될 때까지 대기합니다. |
| `DI_STACK_WAKE_POST` | 선택한 접근 직후 플래그 *N*을 설정합니다. |

부분적인 **A-happens-before-B** 제약을 적용하려면, A에는 `DI_STACK_WAKE_POST`를, B에는 `DI_STACK_WAIT`를 동일한 플래그와 함께 연결합니다. 두 컨텍스트의 실행 순서를 완전히 지정하려면 B를 차단된 상태로 시작한 다음, 첫 번째 전환 지점에서 A가 B를 깨우고 대기하게 합니다. B는 다음 전환에서 역연산을 수행합니다. 후자는 결정론적 컨텍스트 전환처럼 동작하며 자동 A-B-A 탐색기가 사용하는 방식입니다.<sup>[[17]](#references)</sup>

최소한의 테스트 캠페인은 네 개의 훅으로 구성된 테스트 케이스(`test_setup`, 두 개의 스레드 함수, `test_end`)를 공유 라이브러리로 컴파일하고, 제약 없는 추적을 수집한 다음, A-B-A 후보를 열거하거나 의심스러운 접근 주변에 수동 제약을 추가하는 방식입니다.<sup>[[18]](#references)</sup>

```bash
cc -shared -fPIC -o testcase.so testcase.c
./kcov-autorace ./testcase.so
# or interactively:
./kcov-terminal ./testcase.so
```

시간 초과와 성공적인 순서 재배치를 구분해 해석해야 합니다. 잠금이나 초기화/공개 의존성 때문에 두 번째 컨텍스트가 삽입 지점에 도달하지 못해 요청한 순서가 불가능할 수 있습니다. 또한 KASAN의 사각지대도 염두에 두세요. 직접적인 스택 접근은 범위를 벗어날 가능성이 없는 한 대개 후킹되지 않고, 기본 최적화에서는 전역 변수가 제외되며, 현재 컴파일러는 ASAN 훅과 TSAN 훅을 동시에 생성할 수 없습니다. 마지막으로 프로토타입은 게스트 패닉 발생 시 KCOV 버퍼를 잃으므로, 별도의 크래시 콘솔/오라클을 보존하세요.<sup>[[17]](#references)</sup>

향후 동시성 유도 퍼징을 위해 입력 또는 시스템 호출별 메모리 접근 요약을 기록하고, 컨텍스트 간 통신 지점을 형성할 수 있는 연산 쌍을 찾은 다음, 해당 조합만 탐색하세요. VM 스냅샷은 전역 상태와 주소를 안정적으로 유지합니다. 스냅샷이 없다면 할당 지점 메타데이터를 사용해 실행 간 객체를 추상화할 수 있습니다. 이는 제안된 확장 기능이지, 현재 MAccConc 사용자 공간 도구의 기능은 아닙니다.<sup>[[17]](#references)</sup>

## <span class="translation-source-anchor" id="harness-introspection-find-shallow-fuzzers-early"></span>하네스 내부 살펴보기: 얕은 퍼저를 조기에 찾기

퍼징 캠페인이 정체될 때, 문제는 변이기가 아니라 **하네스**인 경우가 많습니다. **도달 가능성/커버리지 내부 살펴보기**를 사용해 퍼징 대상에서 정적으로 도달 가능하지만 동적으로는 거의 또는 전혀 커버되지 않는 함수를 찾으세요. 이러한 함수는 대개 세 가지 문제 중 하나를 가리킵니다.<sup>[[12]](#references)</sup>

- 하네스가 대상에 너무 늦게 또는 너무 일찍 진입합니다.
- 시드 코퍼스에 기능군 하나가 통째로 빠져 있습니다.
- 대상에는 지나치게 큰 ‘모든 것을 처리하는’ 하네스 하나가 아니라 **두 번째 하네스**가 실제로 필요합니다.

OSS-Fuzz / ClusterFuzz 스타일의 워크플로를 사용한다면, Fuzz Introspector로 정적 도달 가능성과 런타임 커버리지를 비교하고 시간 제한 실행이나 공개 코퍼스에서 보고서를 생성할 수 있습니다.<sup>[[12]](#references)</sup>

```bash
python3 infra/helper.py introspector libdwarf --seconds=30
python3 infra/helper.py introspector libdwarf --public-corpora
```

보고서를 활용해 테스트되지 않은 파서 경로에 새 하네스를 추가할지, 특정 기능의 코퍼스를 확장할지, 아니면 단일 하네스를 더 작은 진입점으로 분할할지 결정하세요.

## <span class="translation-source-anchor" id="graph-first-fuzz-target-selection-and-mutation-triage"></span>그래프 우선 퍼즈 타깃 선정 및 뮤테이션 분류

이미 **정적 분석 결과**, **뮤테이션 테스트 생존 항목**, **커버리지 보고서**가 있다면 이를 서로 독립된 목록으로 분류하지 마세요. 먼저 **호출 그래프**를 만들고, 노드에 **순환 복잡도**, **진입점/신뢰할 수 없는 입력으로부터의 도달 가능성**, 외부 분석 결과를 주석으로 표시한 다음 그래프를 살펴보세요.<sup>[[5]](#references)[[6]](#references)</sup>

- 복잡도가 높은 함수 중 신뢰할 수 없는 입력에서 도달 가능한 것은 무엇인가요?
- 파서/핸들러에서 보안상 중요한 코드로 이어지는 경로에 있는 뮤테이션 생존 항목은 무엇인가요?
- 이례적으로 **영향 범위**가 큰 아키텍처상 병목 지점인 함수는 무엇인가요?

이 방법은 보통 "커버리지가 가장 낮은 곳"만 살펴볼 때보다 더 나은 퍼즈 타깃을 찾아냅니다. **복잡도가 높고** **외부에서 도달할 수 있음이 확인된** 파서/디코더는 커버리지는 낮더라도 공격자가 제어할 수 있는 경로가 없는 고립된 내부 헬퍼보다 더 유력한 하네스 후보입니다.

### <span class="translation-source-anchor" id="practical-triage-workflow"></span>실용적인 분류 워크플로

1. 코드베이스에서 **코드 그래프**를 만들고 함수별 복잡도/분기 지표를 추출합니다.
2. 공격자가 제어하는 입력을 받는 **진입점**을 모두 파악합니다. 예를 들면 요청 핸들러, 디코더, 임포터, 프로토콜 파서, CLI/파일 리더가 있습니다.
3. 해당 진입점에서 후보 함수까지 **경로 질의**를 실행해 도달 가능한 공격 표면과 비활성/내부 전용 코드를 구분합니다.
4. 다음 조건을 함께 충족하는 노드의 우선순위를 높입니다.
   - 높은 **순환 복잡도**
   - **신뢰할 수 없는 입력으로부터의 도달 가능성**이 확인됨
   - 높은 **영향 범위** 또는 많은 하위 의존 요소
   - **SARIF** 분석 결과, 감사 메모, 뮤테이션 생존 항목 등 이를 뒷받침하는 증거
5. 점수가 가장 높은 노드부터 집중 하네스를 작성하세요. 특히 16진수/Base64/IP/메시지 디코더 같은 **파서/코덱**에 주목하세요.

### <span class="translation-source-anchor" id="mutation-survivors-equivalent-vs-actionable"></span>뮤테이션 생존 항목: 동등한 항목과 조치가 필요한 항목

뮤테이션 테스트에서는 잡음이 많은 생존 항목 목록이 나오는 경우가 많습니다. 모든 생존 항목을 보안 취약점으로 간주하기 전에 그래프를 활용해 다음을 확인하세요.

- 뮤테이션이 적용된 함수는 공격자가 제어하는 진입점에서 도달 가능한가요?
- 모든 호출 경로가 뮤테이션된 검사보다 더 강한 불변 조건으로 제한되나요?
- 해당 노드는 비활성 코드, 서식 지정 전용 로직, 또는 영향이 큰 산술/파서 경로에 있나요?

도달할 수 없거나 구조적으로 제약된 상태로 남는 생존 항목은 흔히 **동등한 뮤턴트**입니다. **도달 가능**한 상태로 남아 있고 **경계 조건**, **오버플로/캐리 경로** 또는 **보안에 중요한 산술 연산/파싱**과 관련된 생존 입력은 다음 항목으로 발전시켜야 합니다.

- 새 퍼즈 하네스
- 직접적인 속성/불변식 테스트
- 집중적인 엣지 케이스 벡터

### <span class="translation-source-anchor" id="correlate-external-findings-onto-the-graph"></span>외부 발견 사항을 그래프에 매핑하기

SAST 파이프라인에서 **SARIF**를 내보내는 경우, **파일 및 줄 범위**를 기준으로 발견 사항을 그래프 노드에 매핑하고 그래프를 활용해 영향을 확장합니다.<sup>[[6]](#references)</sup>

- 문제가 표시된 함수의 **영향 범위** 계산
- 해당 발견 사항이 진입점에서 이어지는 경로에 있는지 확인
- 같은 병목 지점으로 모이는 인접 발견 사항을 군집화

특정 함수에 퍼징 시간을 투입할지 결정할 때 유용합니다. **도달 가능**하고 **복잡**하며 이미 **SAST에서 발견된 문제**도 있는 노드는 공격자 경로가 없는 단순히 복잡한 노드보다 더 나은 대상인 경우가 많습니다.

Trailmark를 사용한 워크플로 예시입니다.<sup>[[6]](#references)</sup>

```bash
uv pip install trailmark
trailmark analyze --complexity 10 path/to/project
```

```python
from trailmark.query.api import QueryEngine

engine = QueryEngine.from_directory("path/to/project", language="c")
engine.preanalysis()
engine.complexity_hotspots(10)
engine.paths_between("handle_request", "parse_ipv6")
```

핵심 방법론은 **복잡성 x 노출도 x 영향도**의 교집합입니다. 그래프를 사용해 예상 보안 가치가 가장 높은 퍼즈 대상을 고른 다음, 변이된 입력 중 살아남은 항목을 바탕으로 하네스에서 집중적으로 테스트해야 할 경계와 불변식을 정합니다.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="differential-fuzzing-of-cryptographic-key-encodings"></span>암호화 키 인코딩의 차등 퍼징

유효하게 직렬화된 키나 표준 테스트 벡터에서 시작합니다. 가져오기 및 연산 경로에 도달하는 데 필요한 길이와 구조는 유지하면서 인코딩된 필드를 변이한 뒤, 같은 바이트를 서로 독립적인 구현에 입력합니다. 수락 여부와 오류를 비교합니다. 무작위 서명과 암호문은 바이트 단위 비교가 아니라 정확성 오라클이 필요합니다. 서명을 검증하거나 캡슐화/역캡슐화 왕복에서 공유 비밀을 비교하세요. 테스트 벡터는 알려진 사례에 대한 적합성을 확인하고, 차등 변이는 그 범위를 넘어 잘못된 인코딩을 탐색합니다.<sup>[[23]](#references)[[26]](#references)</sup>

이러한 키 형식에는 형식별 오라클을 사용하세요.<sup>[[24]](#references)[[25]](#references)[[26]](#references)</sup>

- **ML-DSA 확장 서명 키:** 키를 파싱할 수 있는 상태로 유지하면서 패킹된 `s1` 또는 `s2` 계수가 `[-η, η]` 범위를 벗어나도록 변경합니다. 가져오기 또는 서명 과정에서 이를 거부하는지, 그리고 생성된 서명이 검증되는지 확인합니다. FIPS 204는 추가적인 개인 키 검사를 의무화하지 않으므로, 수락 여부의 차이만으로 표준 위반이라고 볼 수는 없습니다. [조건부 누출 메커니즘](../crypto/public-key/#malformed-ml-dsa-signing-keys-and-rejection-sampling-leakage)을 참조하세요.
- **ML-KEM 키 쌍:** 필수 캡슐화 키 및 역캡슐화 입력 검사와 가져온 키 쌍에 대한 선택적 쌍별 일관성 검사(PCT)를 구분합니다. 공개 키로 캡슐화하고 개인 키로 역캡슐화한 뒤 공유 비밀을 비교합니다. 각 키가 개별 입력 검사를 통과하더라도 불일치가 있으면 암호화된 통신이 중단될 수 있습니다. API가 연산 과정에서 입력을 검증하는지 별도 호출로 검증하는지 확인합니다. libcrux에는 `validate_public_key(pk)`와 `validate_private_key(sk, ct)`가 있지만, 이는 PCT를 대체하지 않습니다.
- **XMSS/XMSSMT 원시 키:** 매개변수 세트별로 직렬화된 **서명 및 검증** 키의 왕복 변환을 테스트하세요. 메모리에 있는 키로 작업하는 것만 테스트해서는 안 됩니다. XMSS와 XMSSMT는 서로 별개의 4바이트 OID 네임스페이스를 사용하므로, XMSS를 먼저 시도하는 OID 전용 파서는 충돌하는 XMSSMT 키를 잘못 분류해 가져오기를 거부할 수 있습니다. 보고된 RustCrypto 파서 문제는 서명 위조가 아니라 상호 운용성 및 가용성 장애의 사례입니다.

## <span class="translation-source-anchor" id="go-fuzzing-with-gosentry-stronger-engine-typed-inputs-and-differential-checks"></span>gosentry를 이용한 Go 퍼징: 더 강력한 엔진, 타입 지정 입력, 차등 검사

Go 대상에 이미 네이티브 `testing.F` 하네스가 있다면, 실용적인 업그레이드 방법은 동일한 하네스를 [gosentry](https://github.com/trailofbits/gosentry)로 실행하는 것입니다. gosentry는 `go test -fuzz`를 유지하면서 백엔드를 **LibAFL**로 바꾸는 포크된 Go 툴체인입니다.<sup>[[7]](#references)[[8]](#references)</sup>

```bash
./bin/go test -fuzz=FuzzHarness --focus-on-new-code=false --catch-races=true --catch-leaks=true
```

네이티브 Go 퍼저가 **까다로운 비교**, **타입 지정 입력** 또는 **파서 의존도가 높은 형식**에서 멈출 때 유용합니다. 방법론은 그대로입니다:

- 시드에는 `f.Add(...)`를, 콜백에는 `f.Fuzz(...)`를 계속 사용하세요.
- 동일한 하네스를 재사용하되, 기본 툴체인 대신 gosentry의 `go` 바이너리로 실행하세요.
- 결과로 얻은 퍼징 캠페인은 일반적인 커버리지 유도 실행으로 간주하되, LibAFL의 스케줄링 및 변이 기능과 더 나은 주변 탐지기를 활용하세요.

### <span class="translation-source-anchor" id="turn-silent-failures-into-fuzz-findings"></span>조용히 묻히는 실패를 퍼징 결과로 포착하기

Go 보안 평가에서 반복적으로 나타나는 문제는 위험한 동작이 기본적으로 **크래시를 일으키지 않는다는** 것입니다. gosentry를 사용하면 여러 유형의 '문제지만 조용히 지나가는' 상태를 퍼징 결과로 포착할 수 있습니다.<sup>[[7]](#references)[[8]](#references)</sup>

- `--panic-on=pkg.Func,...`을 사용해 지정한 로깅/오류 처리 경로를 크래시처럼 동작하게 만드세요. (그렇지 않으면 로그만 남기고 계속 진행하는 `log.Fatal` 스타일의 코드 경로에 유용합니다.)
- `--catch-races=true`를 사용하면 새로 발견된 큐 항목을 Go 경쟁 상태 탐지기로 재실행합니다.
- `--catch-leaks=true`를 사용하면 새 큐 항목을 `goleak`으로 재실행하고 고루틴 누수가 발견되면 중지합니다.
- LibAFL의 멈춤 처리 기능을 이용하면 **무한 루프/매우 느린 입력**을 타임아웃으로 사라지게 두지 않고 퍼징 결과로 남길 수 있습니다.
- 기본적으로 산술 오버플로 검사가 내장되어 있으며, go-panikint 스타일의 계측을 통해 선택적으로 잘림 검사도 수행할 수 있습니다.

보안 영향이 메모리 손상이 아니라 **패닉을 일으키지 않는 파서 실패**, **동시성 버그** 또는 **DoS만 유발하는 멈춤**인 대상에서 특히 유용합니다.

### <span class="translation-source-anchor" id="struct-aware-fuzzing-for-typed-go-apis"></span>타입 지정 Go API를 위한 구조체 인식 퍼징

네이티브 Go 퍼징은 주로 `[]byte`, `string`, 숫자 같은 스칼라를 입력으로 사용합니다. 테스트 대상 코드가 타입이 지정된 객체를 사용한다면, gosentry는 바이트를 기반으로 계속 변이하면서도 **복합 값** (구조체, 슬라이스, 배열, 포인터)을 직접 퍼징할 수 있습니다.<sup>[[7]](#references)[[8]](#references)</sup>

```go
type Input struct {
    Data []byte
    S    string
    N    int
}

func FuzzStructInput(f *testing.F) {
    f.Add(Input{Data: []byte("hello"), S: "world", N: 42})
    f.Fuzz(func(t *testing.T, in Input) {
        Process(in)
    })
}
```

퍼징만을 위해 가짜 와이어 형식을 만들면 하네스 전용 파싱 코드에 로직 버그가 가려질 수 있는 경우 이 방식을 사용하세요. 차등 또는 문법 기반 캠페인에서는 하네스 입력을 단일 `[]byte` 또는 `string`으로 유지하고 콜백 내부에서 파싱하세요.

### <span class="translation-source-anchor" id="grammar-based-fuzzing-for-parsers-and-protocol-inputs"></span>파서 및 프로토콜 입력을 위한 문법 기반 퍼징

파서, 형식, 입력 언어의 경우 gosentry는 LibAFL 위에서 **Nautilus 문법 퍼징**을 실행할 수 있습니다. 문법은 생성 규칙의 JSON 배열이며, 하네스는 일반적으로 단일 `[]byte` 또는 `string` 인수를 받아야 합니다.<sup>[[7]](#references)[[8]](#references)</sup>

```bash
./bin/go test -fuzz=FuzzGrammarJSON --use-grammar --grammar=./testdata/JSON.json --focus-on-new-code=false
```

방법론 참고 사항:

- 바이트 단위 변이가 대부분 초기 구문 검사에서 걸러질 때는 문법 모드를 사용하세요.
- 언어/프로토콜의 전체 사양을 모델링하는 대신 **보안과 관련된 하위 집합**에 문법을 집중하세요.
- 터미널/비단말 기호에 큰 경계값을 사용해 정수, 길이, 상태 머신의 경계 조건을 스트레스 테스트하세요.
- 문법 모드는 입력을 문법적으로 유효하게 유지하지만, 대상에는 여전히 **바이트/문자열**이 전달되므로 파싱과 의미 검사는 하네스에 포함된 코드에서 계속 수행됩니다.

### <span class="translation-source-anchor" id="differential-fuzzing-compare-implementations-not-just-crashes"></span>차등 퍼징: 크래시뿐 아니라 구현을 비교하세요

Go 생태계에서 효과적인 패턴은 **문법 기반 차등 퍼징**입니다. 유효한 구조화 입력을 생성해 두 개의 파서, 클라이언트 또는 상태 전이 엔진에 전달합니다.<sup>[[7]](#references)[[8]](#references)</sup>

```go
f.Fuzz(func(t *testing.T, data []byte) {
    gotA, errA := ParseA(data)
    gotB, errB := ParseB(data)
    if (errA == nil) != (errB == nil) {
        t.Fatalf("parser disagreement: A=%v B=%v", errA, errB)
    }
    _ = gotA
    _ = gotB
})
```

다음 항목을 발견 사항으로 간주하세요:

- 한 구현은 패닉을 일으키지만 다른 구현은 정상적으로 거부함
- 입력을 수락하거나 거부하는 동작이 일치하지 않음
- 파스 트리 또는 디코딩된 객체가 다름
- 상태 전이, 논스, 잔액 또는 상태 루트가 서로 다름

이는 순수 크래시 퍼징으로는 놓치기 쉬운 **합의 불일치**, **파서 모호성**, **사양과 구현 간의 차이**를 찾는 실용적인 방법입니다.

{{#ref}}
proof-assistant-formal-verification-security.md
{{#endref}}

### <span class="translation-source-anchor" id="reuse-the-campaign-corpus-for-coverage-reporting"></span>캠페인 코퍼스를 재사용해 커버리지 보고서 생성하기

캠페인이 끝난 뒤 저장된 큐 코퍼스를 재생해 Go 커버리지 보고서를 생성하면, 별도의 코퍼스를 수동으로 내보낼 필요가 없습니다.<sup>[[7]](#references)[[8]](#references)</sup>

```bash
./bin/go test -fuzz=FuzzHarness --generate-coverage .
```

gosentry가 올바른 캐시된 캠페인 상태를 찾도록 **동일한 패키지**에서 **동일한 `-fuzz` 대상**으로 명령을 실행하세요.

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [변이 기반 문법 퍼징](https://projectzero.google/2026/03/mutational-grammar-fuzzing.html)
- [2] [Jackalope](https://github.com/googleprojectzero/Jackalope)
- [3] [AFL++ 퍼징 심층 분석](https://aflplus.plus/docs/fuzzing_in_depth/)
- [4] [AFLNet 5년 후: 커버리지 기반 프로토콜 퍼징에 관하여](https://arxiv.org/abs/2412.20324)
- [5] [Trailmark, 코드를 그래프로 변환하다](https://blog.trailofbits.com/2026/04/23/trailmark-turns-code-into-graphs/)
- [6] [trailofbits/trailmark](https://github.com/trailofbits/trailmark)
- [7] [Go 퍼징에는 도구가 절반밖에 없었습니다. 이를 바로잡기 위해 툴체인을 포크했습니다.](https://blog.trailofbits.com/2026/05/12/go-fuzzing-was-missing-half-the-toolkit.-we-forked-the-toolchain-to-fix-it./)
- [8] [trailofbits/gosentry](https://github.com/trailofbits/gosentry)
- [9] [SNPSFuzzer: 스냅샷을 사용한 상태 기반 네트워크 프로토콜용 고속 그레이박스 퍼저](https://arxiv.org/abs/2202.03643)
- [10] [문법이 없어도 괜찮아: 시스템 호출 설명 없이 리눅스 커널 퍼징하기](https://seclab.bu.edu/papers/FuzzNG-ndss2023.pdf)
- [11] [Snappy: 적응형 및 변경 가능한 스냅샷을 활용한 효율적인 퍼징](https://project-theseus.nl/publication/2022/snappy/)
- [12] [Fuzz 인트로스펙터](https://google.github.io/oss-fuzz/advanced-topics/fuzz-introspector/)
- [13] [AFL++ LLVM 계측: 경로 및 호출자 커버리지](https://github.com/AFLplusplus/AFLplusplus/blob/stable/instrumentation/README.llvm.md)
- [14] [예측형 컨텍스트 민감 퍼징](https://www.ndss-symposium.org/ndss-paper/predictive-context-sensitive-fuzzing/)
- [15] [Android Offensive Security 블로그 - Binder 퍼징](https://androidoffsec.withgoogle.com/posts/binder-fuzzing/)
- [16] [LKL Android Binder 퍼저 - 빌드 및 회귀 시드 문서](https://github.com/lkl/linux/blob/master/tools/lkl/fuzzers/binder/README.md)
- [17] [MAccConc: 제어된 메모리 액세스 인터리빙으로 Linux 커널 경쟁 조건 탐색](https://projectzero.google/2026/09/maccconc-race-condition.html)
- [18] [googleprojectzero/MAccConc](https://github.com/googleprojectzero/MAccConc)
- [19] [KCOV: 퍼징을 위한 코드 커버리지](https://docs.kernel.org/dev-tools/kcov.html)
- [20] [CFITSIO 확장 파일 이름 구문](https://heasarc.gsfc.nasa.gov/docs/software/fitsio/filters.html)
- [21] [Doyensec 보안 권고: CFITSIO 2025년 4분기](https://www.doyensec.com/resources/Doyensec_Advisory_CFITSIO_Q42025.pdf)
- [22] [CFITSIO 확장 파일 이름 구문 퍼징: 메모리 안전성 취약점 16건과 Codex 지원 분류](https://blog.doyensec.com/2026/04/20/cfitsio-fuzzing.html)
- [23] [암호학을 위한 차등 퍼징](https://blog.quarkslab.com/differential-fuzzing-for-cryptography.html)
- [24] [NIST FIPS 203: 모듈 격자 기반 키 캡슐화 메커니즘 표준](https://doi.org/10.6028/NIST.FIPS.203)
- [25] [XMSSMT OID 파싱 버그 - RustCrypto 이슈 #1442](https://github.com/RustCrypto/signatures/issues/1442)
- [26] [양자 내성 암호 구현 현황](http://blog.quarkslab.com/state-of-post-quantum-cryptography-implementations.html)
- [27] [CVE-2026-9539에 이르는 스냅샷 방식](http://blog.quarkslab.com/snapshotting-our-way-to-cve-2026-9539.html)
- [28] [Quarkslab slirp_snapshots_stateful](https://github.com/quarkslab/slirp_snapshots_stateful)
- [29] [Project Zero - 퍼저 대 AI: JavaScript 엔진에서 Fuzzilli와 BigSleep 비교](https://projectzero.google/2026/10/fuzzing-v-AI.html)

{{#include ../banners/hacktricks-training.md}}
