# <span class="translation-source-anchor" id="kernel-race-condition-exploitation-via-object-manager-slow-paths"></span>Object Manager 느린 경로를 통한 커널 경쟁 조건 악용

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="why-stretching-the-race-window-matters"></span>경쟁 구간을 늘리는 것이 중요한 이유

많은 Windows 커널 LPE는 전형적인 패턴을 따릅니다. `check_state(); NtOpenX("name"); privileged_action();`. 최신 하드웨어에서 콜드 `NtOpenEvent`/`NtOpenSection`은 짧은 이름을 ~2 µs 만에 확인하므로, 보안 작업이 수행되기 전에 검사된 상태를 바꿀 시간이 거의 없습니다. 2단계의 Object Manager Namespace(OMNS) 조회를 의도적으로 수십 마이크로초가 걸리도록 만들면, 공격자는 수천 번 시도하지 않고도 그렇지 않으면 불안정한 경쟁 조건에서 일관되게 승리할 만큼 충분한 시간을 확보합니다.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="object-manager-lookup-internals-in-a-nutshell"></span>Object Manager 조회 내부 구조 한눈에 보기

* **OMNS 구조** – `\BaseNamedObjects\Foo` 같은 이름은 디렉터리 단위로 확인됩니다. 각 구성 요소마다 커널은 *Object Directory*를 찾거나 열고 유니코드 문자열을 비교합니다. 경로를 따라 심볼릭 링크(예: 드라이브 문자)를 거칠 수도 있습니다.
* **UNICODE_STRING 제한** – OM 경로는 `UNICODE_STRING` 안에 저장되며, `Length`는 16비트 값입니다. 절대 한도는 65 535바이트(UTF-16 코드 포인트 32 767개)입니다. `\BaseNamedObjects\` 같은 접두사를 고려해도 공격자는 여전히 약 32,000자를 제어할 수 있습니다.
* **공격자 전제 조건** – 누구나 `\BaseNamedObjects` 같은 쓰기 가능한 디렉터리 아래에 개체를 만들 수 있습니다. 취약한 코드가 그 안의 이름을 사용하거나, 그곳으로 이어지는 심볼릭 링크를 따라가면 특별한 권한 없이도 공격자가 조회 성능을 제어할 수 있습니다.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="slowdown-primitive-1--single-maximal-component"></span>지연 유발 기법 #1 – 길이가 최대인 단일 구성 요소

커널은 부모 디렉터리의 모든 항목과 유니코드 비교를 수행해야 하므로, 구성 요소를 확인하는 비용은 대체로 그 길이에 비례합니다. 이름 길이가 32 kB인 이벤트를 만들면 Windows 11 24H2(Snapdragon X Elite 테스트 환경)에서 `NtOpenEvent` 지연 시간이 즉시 ~2 µs에서 ~35 µs로 늘어납니다.

```cpp
std::wstring path;
while (path.size() <= 32000) {
    auto result = RunTest(L"\\BaseNamedObjects\\A" + path, 1000);
    printf("%zu,%f\n", path.size(), result);
    path += std::wstring(500, 'A');
}
```

*실용적인 참고 사항*

- 이벤트, 섹션, 세마포어 등 이름이 있는 커널 개체라면 무엇이든 길이 제한까지 사용할 수 있습니다.
- 심볼릭 링크나 재분석 지점은 짧은 “피해자” 이름을 이 거대한 구성 요소로 연결해 지연을 투명하게 적용할 수 있습니다.
- 모든 것이 사용자가 쓸 수 있는 네임스페이스에 있으므로, 표준 사용자 무결성 수준에서도 페이로드가 작동합니다.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="slowdown-primitive-2--deep-recursive-directories"></span>지연 유발 기법 #2 – 깊은 재귀 디렉터리

더 공격적인 변형에서는 수천 개의 디렉터리로 이루어진 체인을 할당합니다(`\BaseNamedObjects\A\A\...\X`). 각 단계에서 디렉터리 확인 로직(ACL 검사, 해시 조회, 참조 횟수 계산)이 실행되므로 단계별 지연 시간은 단일 문자열 비교보다 깁니다. 약 16 000단계까지 만들면(동일한 `UNICODE_STRING` 크기 제한에 따름) 실측 시간이 긴 단일 구성 요소로 달성한 35 µs 장벽을 넘어섭니다.

```cpp
ScopedHandle base_dir = OpenDirectory(L"\\BaseNamedObjects");
HANDLE last_dir = base_dir.get();
std::vector<ScopedHandle> dirs;
for (int i = 0; i < 16000; i++) {
    dirs.emplace_back(CreateDirectory(L"A", last_dir));
    last_dir = dirs.back().get();
    if ((i % 500) == 0) {
        auto result = RunTest(GetName(last_dir) + L"\\X", iterations);
        printf("%d,%f\n", i + 1, result);
    }
}
```

Tips:

* 부모 디렉터리에서 중복을 거부하기 시작하면 단계마다 문자를 바꾸세요(`A/B/C/...`).
* 악용 후 네임스페이스를 어지럽히지 않도록 체인을 깔끔하게 삭제할 수 있게 핸들 배열을 유지하세요.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="slowdown-primitive-3--shadow-directories-hash-collisions--symlink-reparses-minutes-instead-of-microseconds"></span>지연 유발 기법 #3 – 섀도 디렉터리, 해시 충돌 및 심볼릭 링크 재분석(마이크로초가 아닌 분 단위)

개체 디렉터리는 **섀도 디렉터리** (대체 조회)와 항목용 버킷형 해시 테이블을 지원합니다. 두 기능을 모두 악용하고 64개 구성 요소 심볼릭 링크 재분석 제한을 이용하면 `UNICODE_STRING` 길이를 넘지 않고도 지연을 크게 늘릴 수 있습니다:

1. `\BaseNamedObjects` 아래에 두 개의 디렉터리를 만듭니다. 예를 들어 `A`(섀도 디렉터리)와 `A\A`(대상)입니다. 첫 번째 디렉터리를 섀도 디렉터리로 사용해 두 번째 디렉터리를 만듭니다(`NtCreateDirectoryObjectEx`). 그러면 `A`에서 조회에 실패하면 `A\A`로 넘어갑니다.
2. 각 디렉터리에 동일한 해시 버킷에 속하는 **충돌 이름**을 수천 개 채웁니다(예: 뒤에 붙는 숫자는 바꾸되 `RtlHashUnicodeString` 값은 동일하게 유지). 그러면 단일 디렉터리 내의 조회가 O(n) 선형 탐색으로 저하됩니다.
3. 약 63개의 **개체 관리자 심볼릭 링크**로 체인을 구성해 긴 `A\A\…` 접미사로 반복해서 재분석되도록 하여 재분석 예산을 소진시킵니다. 재분석될 때마다 파싱이 처음부터 다시 시작되어 충돌로 인한 비용이 배가됩니다.
4. 디렉터리마다 충돌 항목이 16,000개 있을 때 최종 구성 요소(`...\\0`)를 조회하는 데 Windows 11에서 **몇 분**이 걸리므로, 단발성 커널 LPE에서 사실상 확실한 레이스 승리를 얻을 수 있습니다.

```cpp
ScopedHandle shadow = CreateDirectory(L"\\BaseNamedObjects\\A");
ScopedHandle target = CreateDirectoryEx(L"A", shadow.get(), shadow.get());
CreateCollidingEntries(shadow, 16000, dirs);
CreateCollidingEntries(target, 16000, dirs);
CreateSymlinkChain(shadow, LongSuffix(L"\\A", 16000), 63);
printf("%f\n", RunTest(LongSuffix(L"\\A", 16000) + L"\\0", 1));
```

*중요한 이유*: 몇 분간의 지연으로 단발성 레이스 기반 LPE를 결정론적 익스플로잇으로 바꿀 수 있습니다.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="2025-retest-notes--ready-made-tooling"></span>2025년 재테스트 메모 및 바로 사용할 수 있는 도구

- James Forshaw는 Windows 11 24H2(ARM64)에서 측정한 최신 타이밍과 함께 이 기법을 다시 공개했습니다. 기준 열기 시간은 여전히 약 2 µs이고, 32 kB 구성 요소를 사용하면 약 35 µs로 늘어납니다. 섀도 디렉터리와 충돌, 63회 재분석 체인을 조합하면 여전히 약 3 분에 도달해 현재 빌드에서도 기본 기법이 유효함을 확인했습니다. 소스 코드와 성능 측정 하니스는 업데이트된 Project Zero 게시물에서 확인할 수 있습니다.<sup>[[1]](#references)</sup>
- 공개된 `symboliclink-testing-tools` 번들을 사용해 설정을 스크립트로 자동화할 수 있습니다. `CreateObjectDirectory.exe`로 섀도/대상 쌍을 만들고 `NativeSymlink.exe`를 반복 실행해 63단계 체인을 생성합니다. 이렇게 하면 직접 작성한 `NtCreate*` 래퍼가 필요 없고 ACL도 일관되게 유지됩니다.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="measuring-your-race-window"></span>레이스 윈도 측정하기

익스플로잇에 간단한 하니스를 넣어 피해자 하드웨어에서 윈도가 얼마나 커지는지 측정합니다. 아래 코드는 대상 개체를 `iterations`회 열고 `QueryPerformanceCounter`를 사용해 열기 1회당 평균 비용을 반환합니다.<sup>[[1]](#references)</sup>

```cpp
static double RunTest(const std::wstring name, int iterations,
        std::wstring create_name = L"", HANDLE root = nullptr) {
    if (create_name.empty()) {
        create_name = name;
    }
    ScopedHandle event_handle = CreateEvent(create_name, root);
    ObjectAttributes obja(name);
    std::vector<ScopedHandle> handles;
    Timer timer;
    for (int i = 0; i < iterations; ++i) {
        HANDLE open_handle;
        Check(NtOpenEvent(&open_handle, MAXIMUM_ALLOWED, &obja));
        handles.emplace_back(open_handle);
    }
    return timer.GetTime(iterations);
}
```

측정 결과는 레이스 조율 전략(예: 필요한 작업자 스레드 수, 대기 간격, 공유 상태를 얼마나 일찍 전환해야 하는지)에 바로 반영됩니다.

## <span class="translation-source-anchor" id="exploitation-workflow"></span>익스플로잇 워크플로

1. **취약한 열기 작업 찾기** – 심볼, ETW, 하이퍼바이저 추적 또는 리버싱을 통해 커널 경로를 추적하여, 공격자가 제어하는 이름이나 사용자 쓰기 가능 디렉터리의 심볼릭 링크를 순회하는 `NtOpen*`/`ObOpenObjectByName` 호출을 찾습니다.
2. **해당 이름을 느린 경로로 대체하기**
   - `\BaseNamedObjects`(또는 쓰기 가능한 다른 OM 루트) 아래에 긴 구성 요소 또는 디렉터리 체인을 만듭니다.
   - 커널이 예상하는 이름이 느린 경로로 확인되도록 심볼릭 링크를 만듭니다. 원래 대상을 건드리지 않고도 취약한 드라이버의 디렉터리 조회가 만든 구조를 가리키도록 할 수 있습니다.
3. **레이스 트리거하기**
   - 스레드 A(피해자)가 취약한 코드를 실행하고 느린 조회 중에 멈춥니다.
   - 스레드 A가 작업 중인 동안 스레드 B(공격자)가 보호된 상태를 전환합니다(예: 파일 핸들 교체, 심볼릭 링크 재작성, 개체 보안 설정 변경).
   - 스레드 A가 재개되어 권한이 필요한 작업을 수행하면 오래된 상태를 확인하고 공격자가 제어하는 작업을 실행합니다.
4. **정리** – 의심스러운 흔적을 남기거나 정상적인 IPC 사용자를 방해하지 않도록 디렉터리 체인과 심볼릭 링크를 삭제합니다.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="applied-chain-mutable-cloud-files-placeholders--object-manager-path-switching"></span>적용 사례 체인: 변경 가능한 Cloud Files 자리 표시자 + 개체 관리자 경로 전환

[ShieldBreak](https://github.com/MSNightmare/ShieldBreak)은 RoguePlanet(CVE-2026-50656)의 우회 수단으로 공개되었으며, 더 광범위한 악용 패턴을 보여 줍니다. 권한이 높은 스캐너가 논리 파일의 한 표현을 분류하게 한 다음, 복구 작업에서 해당 파일을 사용하기 전에 바이트와 네임스페이스 해석을 모두 바꾸는 것입니다. 그런 다음 복구 작업에서 해당 파일을 사용하기 전에 바이트와 네임스페이스 해석을 모두 바꿉니다. 이 PoC는 Cloud Files 수화 TOCTOU, Object Manager 섀도 디렉터리 폴백, CLFS 생성 이름 포착, 로컬 관리 공유 링크를 결합해 Defender 정리가 보호된 DLL 쓰기로 이어지게 합니다.<sup>[[3]](#references)[[4]](#references)</sup>

### <span class="translation-source-anchor" id="1-substitute-content-through-cloud-files-hydration"></span>1. Cloud Files 수화를 통해 콘텐츠 바꾸기

공격자가 쓸 수 있는 디렉터리를 Cloud Files 동기화 루트로 등록하고, `CF_CALLBACK_TYPE_FETCH_DATA` 콜백을 연결한 다음, EICAR ZIP 같은 결정적 탐지 트리거와 광고 크기가 일치하는 자리 표시자를 만듭니다. 첫 번째 가져오기에서는 트리거를 반환하고 콜백 상태를 바꾸며, 이후 가져오기에서는 페이로드를 반환합니다. 스캐너가 첫 번째 표현을 분류한 뒤 전송 키를 가져오고, 페이로드 크기의 메타데이터로 수화를 다시 시작한 다음 수화가 EOF에 도달하도록 강제합니다.<sup>[[4]](#references)</sup>

```cpp
CfRegisterSyncRoot(sync_root, &registration, &policies, flags);
CfConnectSyncRoot(sync_root, callbacks, &state, connect_flags, &connection);
CfCreatePlaceholders(sync_root, &placeholder, 1, 0, &created);
// First FETCH_DATA => detection trigger; later FETCH_DATA => payload.
CfGetTransferKey(placeholder_handle, &transfer_key);
opInfo.Type = CF_OPERATION_TYPE_RESTART_HYDRATION;
CfExecute(&opInfo, &restart_params);
CfHydratePlaceholder(placeholder_handle, {0}, CF_EOF, 0, NULL);
```

검사, 판정, 복구가 경로명이나 자리 표시자 식별자만 참조한다면 보안 경계는 무너집니다. 둘 중 어느 것도 이후 수화에서 검사한 바이트가 반환된다는 점을 보장하지 않기 때문입니다.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="2-switch-an-invariant-path-through-a-shadow-directory-fallback"></span>2. 섀도 디렉터리 폴백을 통해 불변 경로 전환하기

대상 Object Manager 디렉터리와 두 번째 디렉터리를 `NtCreateDirectoryObjectEx`로 만들고, 대상 핸들을 섀도/폴백 디렉터리로 전달합니다. 두 해석 계층 모두에 이름이 같은 `WD_SCAN` 항목을 둡니다. 표시되는 항목은 일반 작업 디렉터리를 가리키고, 폴백 항목은 `\CLFS\??\<working-directory>`를 가리킵니다. Defender에는 아래의 불변 경로만 전달합니다. 작업이 진행되는 동안 표시되는 링크를 삭제하면 같은 문자열이 CLFS 기반 항목으로 이어집니다.<sup>[[4]](#references)</sup>

```text
\\.\globalroot\BaseNamedObjects\Restricted\WD_SHADOW_<GUID>\WD_SCAN\BERLIN
```

이는 섀도 디렉터리를 검색 속도를 늦추는 용도로만 사용하는 것과 다릅니다. 공격자는 문자열을 바꾸지 않고도 이전에 승인된 경로의 **의미**를 바꿉니다.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="3-capture-the-generated-name-and-install-a-filename-specific-link"></span>3. 생성된 이름을 포착하고 파일명별 링크 설치하기

`ReadDirectoryChangesW`로 작업 디렉터리를 모니터링합니다. 첫 번째 `FILE_ACTION_ADDED`가 발생하면 표시되는 `WD_SCAN` 링크를 제거해 폴백 조회를 활성화합니다. 두 번째로 생성된 파일명을 포착해 CLFS 관련 파일을 열고, `LockFileEx`로 `0..MAXLONGLONG` 범위를 잠급니다. 권한이 높은 작업이 멈춰 있는 동안 표시되는 디렉터리의 `WD_SCAN`을 실제 Object Manager 디렉터리로 바꾸고, 관찰한 파일명으로 이름을 지정한 자식 심볼릭 링크를 만듭니다(PoC는 파일명의 마지막 네 문자를 제거합니다). 로컬 SMB를 통해 보호된 대상에 연결합니다.<sup>[[4]](#references)</sup>

```text
\??\UNC\127.0.0.1\C$\Windows\System32\phoneinfo.dll
```

권한이 없는 프로세스는 해당 대상에 직접 쓸 수 없지만, Defender의 SYSTEM 컨텍스트는 루프백 관리 공유를 통해 접근할 수 있습니다. 생성된 이름을 관찰하고 파일명별 Object Manager 링크를 결합하면 복구 아티팩트를 미리 예측할 필요가 없습니다.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="4-stabilize-the-cleanup-race-and-trigger-a-privileged-loader"></span>4. 정리 경쟁 상태를 안정화하고 권한이 높은 로더 실행하기

검사 전에 PoC는 유효한 PE(`ntdll.dll`)를 자리 표시자의 `:stream` NTFS 대체 데이터 스트림에 저장합니다. 리디렉션으로 보호된 기본 파일이 만들어진 뒤, 실행 권한으로 `phoneinfo.dll:stream`을 열고 정리가 재개되는 동안 `PAGE_EXECUTE_READ | SEC_IMAGE` 매핑을 유지합니다. 파일/섹션 객체가 살아 있는 상태로 유지되어 마지막 경쟁 상태에서 삭제나 교체가 제한됩니다. 다시 시작된 수화는 이제 EICAR 대신 페이로드 DLL을 반환하므로 보호된 기본 파일에 공격자가 제어하는 코드가 들어갑니다.<sup>[[4]](#references)</sup>

그런 다음 조작된 `Report.wer`를 `C:\ProgramData\Microsoft\Windows\WER\ReportQueue\...` 아래에 배치하고 작업 스케줄러 COM API를 통해 `\Microsoft\Windows\Windows Error Reporting\QueueReporting`을 호출하면, 보호된 쓰기가 SYSTEM 권한 실행으로 전환됩니다. 이 공격 흐름에서는 권한이 높은 WER 처리가 심어 둔 `C:\Windows\System32\phoneinfo.dll`을 로드하고, 명명된 파이프 연결을 페이로드 실행 신호로 사용합니다.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="detection-pivots"></span>탐지 단서

유용한 상관관계는 단일 임시 파일 이름보다 구체적이며, 이 공격 흐름의 모든 네임스페이스 전환을 포괄합니다.<sup>[[4]](#references)</sup>

- 새로 등록된 Cloud Files 공급자, 이어지는 EICAR 탐지, 그리고 동일한 자리 표시자에 대한 `CF_OPERATION_TYPE_RESTART_HYDRATION`.
- `WD_TARGET_*`, `WD_SHADOW_*` 또는 `WD_SCAN`이 포함된 Object Manager 경로. 특히 `\\.\globalroot\BaseNamedObjects\Restricted\` 아래의 검사 경로.
- CLFS 파일 생성 후 파일 전체에 대한 단독 잠금이 이어지고, 권한이 높은 보안 프로세스가 루프백을 통해 `\\127.0.0.1\C$\Windows\System32\*.dll`에 접근.
- System32 DLL과 함께 NTFS ADS 생성, 이어서 해당 스트림의 `SEC_IMAGE` 매핑.
- 공격자가 만든 WER 대기열 항목, 이어지는 `\Microsoft\Windows\Windows Error Reporting\QueueReporting`의 이례적인 수동 실행, 그리고 심어 둔 DLL의 이미지 로드.

## <span class="translation-source-anchor" id="applied-chain-oplock-gated-mount-point-switch-against-privileged-remediation"></span>적용된 공격 흐름: 권한이 높은 복구 작업을 겨냥한 oplock 기반 마운트 지점 전환

권한이 높은 스캐너가 공격자가 제어하는 파일을 확인한 뒤, 검증된 핸들을 계속 사용하는 대신 **경로명**을 다시 열어 복구할 때 재사용 가능한 LPE 패턴이 나타납니다. FalconFlank는 CrowdStrike Falcon의 Office 매크로 제거 워크플로를 표적으로 삼는 공개 사례입니다. 저장소에서는 관련 정책을 활성화한 상태로 Windows 11 25H2 및 Windows Server 2025에서 테스트했다고 주장하지만, CVE는 공개하지 않았으며 영향을 받는 빌드 범위, 공급업체 권고 또는 패치 상태도 공개하지 않았으므로 제품별 주장은 검증되지 않았으며 빌드에 따라 달라질 수 있는 것으로 간주하세요.<sup>[[5]](#references)[[6]](#references)</sup>

### <span class="translation-source-anchor" id="race-layout"></span>경쟁 조건 구성

1. 최종 상대 경로 이름이 의도한 대상 위치에서 유효하도록 쓰기 가능한 디렉터리 트리를 구성합니다. 예시에서는 `%TEMP%\\Flanker_{GUID}\\WindowsPowerShell\\v1.0\\bcrypt.dll`을 사용하지만, 처음에는 PE DLL이 아니라 OLE 매크로 문서를 `bcrypt.dll`에 씁니다. 콘텐츠 기반 탐지가 복구를 촉발하는 동안 공격자가 제어하는 기본 파일 이름은 이후 사이드로딩을 위해 유지됩니다.<sup>[[5]](#references)</sup>
2. 디렉터리를 넓은 공유 모드와 `FILE_OPEN_REPARSE_POINT`를 사용해 열고, 트리거 파일에 `FSCTL_REQUEST_OPLOCK`, `OPLOCK_LEVEL_CACHE_READ | OPLOCK_LEVEL_CACHE_HANDLE`, `REQUEST_OPLOCK_INPUT_FLAG_REQUEST`를 지정해 비동기 RH oplock을 요청합니다. 오버랩 이벤트를 기다린 뒤 완료를 경로 전환 신호로 사용합니다. RH oplock 중단 알림은 참고 신호일 뿐, 충돌하는 모든 작업이 차단되었다는 증거는 아닙니다. 따라서 악용 가능성은 여전히 피해자의 정확한 열기/복구 순서에 달려 있습니다.<sup>[[5]](#references)[[7]](#references)</sup>
3. 중단 후 삭제와 POSIX 의미 체계 플래그를 사용해 정보 클래스 64인 `FileDispositionInformationEx`로 리프 디렉터리를 제거하고, 해당 핸들을 닫은 뒤 비어 있는 상위 디렉터리에 `IO_REPARSE_TAG_MOUNT_POINT`를 `FSCTL_SET_REPARSE_POINT_EX`로 적용합니다. 마운트 지점은 변경되지 않은 접미 경로를 `\\SystemRoot\\System32\\WindowsPowerShell`과 같은 보호된 트리로 리디렉션합니다. 디렉터리가 비어 있지 않으면 재분석 지점 설정이 실패하므로 앞선 삭제 단계가 필요한 이유를 알 수 있습니다.<sup>[[5]](#references)[[8]](#references)</sup>
4. 권한이 높은 워크플로를 재개합니다. 디렉터리 체인과 최종 객체가 이전에 검사한 것과 동일하다는 점을 확인하지 않은 채 경로 문자열을 다시 해석하면, 이제 같은 논리 경로가 공격자가 선택한 보호 디렉터리에 도달합니다. 이 예시에서는 원래 프로세스에서 `C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\bcrypt.dll`을 읽기/쓰기 모드로 다시 열어 성공 여부를 확인합니다. 이렇게 하면 혼동된 대리자의 쓰기 프리미티브와 이후의 코드 실행 단계를 구분할 수 있습니다.<sup>[[5]](#references)</sup>
5. 생성된 파일을 실제 DLL로 교체하고 권한이 높은 로더를 활성화합니다. PoC는 `CreateTransaction` + `CreateFileTransacted`를 사용해 파일을 잘라 내고, DLL 크기의 대체 파일을 매핑한 다음 PE를 복사하고 커밋합니다. TxF는 파일 핸들과 이후의 핸들 기반 작업을 트랜잭션에 연결하지만, 이는 권한 경계 우회가 발생한 원인이 아니라 경쟁 상태 이후의 파일 교체 메커니즘입니다.<sup>[[5]](#references)[[9]](#references)</sup>
6. 마지막으로, 실행 파일이 심어 둔 인접 파일명을 탐색하는 기존의 권한 높은 예약 작업을 실행합니다. FalconFlank는 `\\Microsoft\\Windows\\Application Experience\\MareBackup`을 호출하고, DLL이 `\\??\\pipe\\FALCONFLANK`에 연결될 때까지 기다린 다음 심어 둔 파일을 삭제합니다. 작업 이름만으로 특정 토큰이 생성된다고 가정하지 마세요. 테스트한 빌드에서 실행된 프로세스, 모듈 경로, 무결성 수준 및 토큰을 확인하세요.<sup>[[5]](#references)</sup>

따라서 핵심 감사 질문은 “서비스가 원래 입력 경로를 검증하는가?”가 아니라 “모든 권한 작업이 검증된 파일 및 디렉터리 개체와 동일한, 열린 개체에 계속 연결되어 있는가?”입니다. 검사와 사용이 끝날 때까지 핸들을 유지하고, 신뢰할 수 있는 디렉터리 핸들을 기준으로 하위 개체를 열고, 예상치 못한 재분석 태그를 거부하며, 변경 전에 파일 식별 정보를 다시 검증하면 이러한 경로명 대체 버그 유형을 차단할 수 있습니다.<sup>[[1]](#references)[[8]](#references)</sup>

### <span class="translation-source-anchor" id="detection-and-poc-triage"></span>탐지 및 PoC 분류

높은 신뢰도의 탐지는 네임스페이스의 변화를 권한 높은 소비자와 연관 짓습니다. GUID 이름의 임시 트리에서 DLL 이름으로 된 파일에 OLE 헤더가 나타나는 것, oplock 해제, POSIX 방식으로 리프 디렉터리를 삭제하는 것, 보호된 Windows 디렉터리를 대상으로 하는 탑재 지점을 만들고, 해당 대상 아래에 같은 이름의 파일을 만들거나 수정하는 것입니다. 공개된 예에서는 `C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\bcrypt.dll`, `MareBackup`의 수동 실행, `FALCONFLANK` 명명된 파이프를 더 구체적인 탐지 지표로 추가하세요. 이 중 어느 하나만으로는 충분하지 않습니다.<sup>[[5]](#references)</sup>

PoC를 재현할 때는 공개된 소스의 신뢰성 결함 세 가지를 고려하세요. 파일 핸들 대신 내장된 바이트 배열 포인터를 인수로 `FlushFileBuffers`를 호출하고, `GetFolder` 다음에 오래된 `HRESULT`를 검사하며, `GetTask` 및 `Run` 다음에도 오래된 값을 검사하고 디렉터리 삭제, 재분석 지점 생성, oplock 이벤트 및 파이프 연결에 제한 없는 재시도/대기 루프를 사용합니다.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="operational-considerations"></span>운영상 고려 사항

- **원시 기법 결합** – 디렉터리 체인의 *각 단계마다* 긴 이름을 사용하면 지연 시간을 더욱 늘릴 수 있으며, `UNICODE_STRING` 크기 한계에 도달할 때까지 계속할 수 있습니다.
- **일회성 버그** – 확장된 시간 창(수십 마이크로초에서 수분)은 CPU 선호도 고정 또는 하이퍼바이저 지원 선점과 결합하면 “단일 트리거” 버그를 현실적으로 악용할 수 있게 합니다.
- **부작용** – 속도 저하는 악의적인 경로에만 영향을 미치므로 전체 시스템 성능은 영향을 받지 않습니다. 방어자가 네임스페이스 증가를 모니터링하지 않는 한 이를 알아차리는 경우는 드뭅니다.
- **정리** – 생성한 모든 디렉터리/개체의 핸들을 보관해 두었다가 나중에 `NtMakeTemporaryObject`/`NtClose`를 호출할 수 있도록 하세요. 그렇지 않으면 제한 없는 디렉터리 체인이 재부팅 후에도 남아 있을 수 있습니다.
- **파일 시스템 경쟁 상태** – 취약한 경로가 최종적으로 NTFS를 통해 확인되는 경우, OM 지연이 실행되는 동안 백업 파일에 Oplock(예: 같은 툴킷의 `SetOpLock.exe`)을 걸어 OM 그래프를 변경하지 않고 소비자를 추가로 몇 밀리초 동안 멈출 수 있습니다.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="defensive-notes"></span>방어를 위한 참고 사항

- 이름 있는 개체에 의존하는 커널 코드는 열기 *후에* 보안에 민감한 상태를 다시 검증하거나, 검사 전에 참조를 가져와야 합니다(TOCTOU 간극을 막기 위해서입니다).
- 사용자가 제어하는 이름을 역참조하기 전에 OM 경로 깊이/길이에 상한을 적용하세요. 지나치게 긴 이름을 거부하면 공격자는 마이크로초 단위의 시간 창을 다시 이용해야 합니다.
- 개체 관리자 네임스페이스의 증가를 계측해(ETW `Microsoft-Windows-Kernel-Object`) `\BaseNamedObjects` 아래에 구성 요소가 수천 개에 달하는 의심스러운 체인을 탐지하세요.

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [Project Zero – Windows 악용 기법: 경로 조회를 이용한 경쟁 조건 공략](https://projectzero.google/2025/12/windows-exploitation-techniques.html)
- [2] [googleprojectzero/symboliclink-testing-tools](https://github.com/googleprojectzero/symboliclink-testing-tools)
- [3] [MSNightmare/ShieldBreak](https://github.com/MSNightmare/ShieldBreak)
- [4] [ShieldBreak.cpp (커밋 be016d8)](https://github.com/MSNightmare/ShieldBreak/blob/be016d8c18c8355a12753286c1ce9d5a48a0dab4/ShieldBreak.cpp)
- [5] [FalconFlank.cpp (커밋 702b574)](https://github.com/MSNightmare/FalconFlank/blob/702b57477a9f0a99ddabef56e7ebe6c1e99c2435/FalconFlank.cpp)
- [6] [MSNightmare/FalconFlank](https://github.com/MSNightmare/FalconFlank)
- [7] [Microsoft Learn - FSCTL_REQUEST_OPLOCK](https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ni-winioctl-fsctl_request_oplock)
- [8] [Microsoft Learn - FSCTL_SET_REPARSE_POINT_EX](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/fsctl-set-reparse-point-ex)
- [9] [Microsoft Learn - 트랜잭션 NTFS 사용 방법](https://learn.microsoft.com/en-us/windows/win32/fileio/how-to-use-transactional-ntfs)

{{#include ../../banners/hacktricks-training.md}}
