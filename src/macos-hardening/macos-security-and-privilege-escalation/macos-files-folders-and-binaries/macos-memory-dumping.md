# <span class="translation-source-anchor" id="macos-memory-dumping"></span>macOS 메모리 덤프

{{#include ../../../banners/hacktricks-training.md}}

획득한 시스템 메모리 이미지나 소규모 크래시 덤프는 [크로스 플랫폼 메모리 분석 색인](../../../generic-methodologies-and-resources/basic-forensic-methodology/memory-dump-analysis/README.md#choose-by-evidence-or-task)을 사용하세요. 이 페이지에서는 macOS 수집과 프로세스/힙 검사를 함께 다룹니다.

## <span class="translation-source-anchor" id="memory-artifacts"></span>메모리 아티팩트

### <span class="translation-source-anchor" id="swap-files"></span>스왑 파일

`/private/var/vm/swapfile0` 같은 스왑 파일은 **물리 메모리가 가득 찼을 때 캐시 역할을 합니다**. 물리 메모리에 더 이상 공간이 없으면 데이터가 스왑 파일로 옮겨졌다가 필요할 때 물리 메모리로 다시 가져옵니다. swapfile0, swapfile1 등의 이름을 가진 스왑 파일이 여러 개 있을 수 있습니다.

### <span class="translation-source-anchor" id="hibernate-image"></span>최대 절전 모드 이미지

`/private/var/vm/sleepimage` 경로의 파일은 **최대 절전 모드** 중에 중요한 역할을 합니다. **OS X가 최대 절전 모드로 전환되면 메모리의 데이터가 이 파일에 저장됩니다**. 컴퓨터가 깨어나면 시스템은 이 파일에서 메모리 데이터를 가져와 사용자가 중단했던 작업을 이어서 할 수 있게 합니다.

최신 macOS 시스템에서는 이 파일이 일반적으로 암호화되어 있어 복구하기 어렵습니다.

- sleepimage의 암호화가 활성화되어 있는지 확인하려면 `sysctl vm.swapusage` 명령을 실행하면 됩니다. 이 명령으로 파일이 암호화되었는지 확인할 수 있습니다.

### <span class="translation-source-anchor" id="memory-pressure-logs"></span>메모리 압박 로그

macOS의 또 다른 메모리 관련 아티팩트는 **메모리 압박 로그**입니다. 이 로그에는 메모리 사용량 및 메모리 압박 이벤트에 대한 정보가 담겨 있어 시간이 지남에 따라 시스템이 메모리를 어떻게 관리했는지 파악하는 데 도움이 됩니다. 이전 버전에서는 관련 파일이 `/var/log` 아래에 저장될 수 있습니다. 최신 버전에서는 통합 로그와 진단 보고서를 통해 메모리 압박 정보를 확인할 수도 있습니다.

## <span class="translation-source-anchor" id="dumping-memory-with-osxpmem"></span>osxpmem으로 메모리 덤프하기

지원되는 이전 버전의 macOS에서 물리 메모리를 덤프하려면 [**osxpmem**](https://github.com/google/rekall/releases/download/v1.5.1/osxpmem-2.1.post4.zip)을 사용할 수 있습니다.

**참고**: 이제 이 방식은 대부분 **레거시 워크플로**입니다. `osxpmem`은 커널 확장 프로그램을 로드해야 하며, [Rekall](https://github.com/google/rekall) 프로젝트는 보관 처리되었습니다. 최신 릴리스는 **2017**년에 나왔으며, 배포된 바이너리는 **Intel Mac**을 대상으로 합니다. 현재 macOS 버전, 특히 **Apple Silicon**에서는 최신 커널 확장 프로그램 제한, SIP 및 플랫폼 서명 요구 사항으로 인해 kext 기반 전체 RAM 수집이 대개 차단됩니다. 실제로 최신 시스템에서는 전체 RAM 이미지를 만드는 대신 **프로세스 범위 덤프**를 수행하게 되는 경우가 더 많습니다.

```bash
#Dump raw format
sudo osxpmem.app/osxpmem --format raw -o /tmp/dump_mem

#Dump aff4 format
sudo osxpmem.app/osxpmem -o /tmp/dump_mem.aff4
```

이 오류가 표시되면 `osxpmem.app/MacPmem.kext failed to load - (libkern/kext) authentication failure (file ownership/permissions); check the system/kernel logs for errors or try kextutil(8)` 다음과 같이 해결할 수 있습니다.

```bash
sudo cp -r osxpmem.app/MacPmem.kext "/tmp/"
sudo kextutil "/tmp/MacPmem.kext"
#Allow the kext in "Security & Privacy --> General"
sudo osxpmem.app/osxpmem --format raw -o /tmp/dump_mem
```

**다른 오류**는 "보안 및 개인정보 보호 --> 일반"에서 **kext 로드를 허용**하면 해결될 수 있습니다. **허용**을 클릭하면 됩니다.

다음 **한 줄 명령**을 사용해 애플리케이션을 다운로드하고, kext를 로드한 다음 메모리를 덤프할 수도 있습니다.

```bash
sudo su
cd /tmp; wget https://github.com/google/rekall/releases/download/v1.5.1/osxpmem-2.1.post4.zip; unzip osxpmem-2.1.post4.zip; chown -R root:wheel osxpmem.app/MacPmem.kext; kextload osxpmem.app/MacPmem.kext; osxpmem.app/osxpmem --format raw -o /tmp/dump_mem
```

## <span class="translation-source-anchor" id="live-process-dumping-with-lldb"></span>LLDB로 실행 중인 프로세스 덤프하기

**최근 macOS 버전**에서는 전체 물리 메모리를 이미지화하려고 하기보다 **특정 프로세스**의 메모리를 덤프하는 것이 대개 가장 실용적인 방법입니다.

LLDB는 실행 중인 대상에서 Mach-O 코어 파일을 저장할 수 있습니다.

```bash
sudo lldb --attach-pid <pid>
(lldb) process save-core /tmp/target.core
```

기본 설정에서는 대개 **슬림 코어**가 생성됩니다. LLDB가 매핑된 프로세스 메모리를 모두 포함하도록 하려면:

```bash
sudo lldb --attach-pid <pid>
(lldb) process save-core /tmp/target-full.core --style full
```

덤프하기 전에 유용한 후속 명령:

```bash
# Show loaded images and main binary
(lldb) image list

# Inspect mapped regions and permissions
(lldb) memory region --all

# Dump only one interesting range
(lldb) memory read --force --outfile /tmp/region.bin --binary <start> <end>
```

다음 항목을 복구하려는 목적이라면 대개 이것으로 충분합니다.

- 복호화된 구성 블롭
- 메모리에 있는 토큰, 쿠키 또는 자격 증명
- 저장 상태에서만 보호되는 평문 비밀 정보
- 언패킹, JIT 또는 런타임 패치 후 복호화된 Mach-O 페이지

대상이 **강화된 런타임**으로 보호되거나 `taskgated`가 연결을 거부하는 경우, 일반적으로 다음 조건 중 하나가 필요합니다.

- 대상에 **`get-task-allow`** 가 설정되어 있음
- 디버거에 적절한 **디버거 권한**이 부여되어 서명되어 있음
- 사용자가 **root**이고 대상이 강화되지 않은 타사 프로세스임

태스크 포트를 얻는 방법과 이를 통해 할 수 있는 작업에 대한 자세한 내용:

{{#ref}}
../macos-proces-abuse/macos-ipc-inter-process-communication/macos-thread-injection-via-task-port.md
{{#endref}}

### <span class="translation-source-anchor" id="fast-pre-attach-checks"></span>빠른 연결 전 점검

LLDB/Frida를 사용하느라 시간을 들이기 전에 대상에서 실제로 **덤프를 추출할 수 있는지** 빠르게 확인하세요.

```bash
# Check entitlements that commonly decide whether an attach will work
codesign -d --entitlements - /Applications/Target.app 2>/dev/null | \
  egrep -A1 'get-task-allow|com.apple.security.cs.debugger'

# Quick view of hardened runtime / code-signing flags
codesign -dvvv /Applications/Target.app 2>&1 | egrep 'Runtime Version|flags='

# Inspect memory layout before deciding between a full core and a selective dump
vmmap <pid>
```

실제 작업에서는 대개 다음을 의미합니다.

- **`get-task-allow`가 설정된** 타사 앱은 LLDB로 직접 덤프할 수 있는 경우가 많으며, 결과 덤프에는 앱이 이미 접근한 TCC 보호 데이터가 노출될 수 있습니다.<sup>[[1]](#references)</sup>
- `get-task-allow`가 없는 **강화된** 대상은 관련 디버거 권한 또는 정책 경로를 제어하지 않는 한 `root` 권한으로도 연결을 거부하는 경우가 많습니다.
- 강화되지 않은 타사 프로세스는 여전히 `lldb`, `vmmap`, Frida 또는 사용자 지정 `task_for_pid`/`vm_read` 리더를 사용하기 가장 쉬운 대상입니다.

### <span class="translation-source-anchor" id="hunt-dumpable-nested-helpers"></span>덤프 가능한 중첩 헬퍼 찾기

공증된 macOS 앱에 관한 최근 연구에서는 주 GUI 바이너리보다 중첩 헬퍼에서 **`get-task-allow`가 발견되는 경우**가 계속 확인되고 있습니다. 최상위 앱이 강화된 것으로 보이면 포기하기 전에 **XPC 서비스**, **로그인 항목**, **헬퍼 도구** 및 번들된 CLI를 열거하세요.

```bash
find /Applications/Target.app -type f -perm -111 -print0 | while IFS= read -r -d '' bin; do
  codesign -d --entitlements - "$bin" 2>/dev/null | grep -q 'get-task-allow' && echo "$bin"
done
```

중첩된 실행 파일에 `get-task-allow`가 있으면 주 앱의 강화 수준이 더 높더라도 `lldb`로 연결하거나, 코어를 덤프하거나, 사용자 지정 `task_for_pid` 클라이언트로 메모리를 가져오기에 가장 쉬운 대상인 경우가 많습니다.

## <span class="translation-source-anchor" id="selective-dumps-with-frida-or-userland-readers"></span>Frida 또는 사용자 공간 도구를 이용한 선택적 덤프

전체 코어 덤프에 잡음이 너무 많다면, **관심 있는 읽기 가능 메모리 영역**만 덤프하는 편이 더 빠른 경우가 많습니다. Frida는 프로세스에 연결할 수 있을 때 **대상을 지정해 추출**하는 데 특히 유용합니다.

접근 방식 예시:

1. 읽기/쓰기 가능한 메모리 영역을 열거합니다
2. 모듈, 힙, 스택 또는 익명 메모리를 기준으로 필터링합니다
3. 후보 문자열, 키, protobuf, plist/XML 블롭 또는 복호화된 코드/데이터가 포함된 영역만 덤프합니다

읽기 가능한 모든 익명 메모리 영역을 덤프하는 최소한의 Frida 예시:

```javascript
Process.enumerateRanges({ protection: 'rw-', coalesce: true }).forEach(function (range) {
  try {
    if (range.file) return;
    var dump = range.base.readByteArray(range.size);
    var f = new File('/tmp/' + range.base + '.bin', 'wb');
    f.write(dump);
    f.close();
  } catch (e) {}
});
```

이는 거대한 코어 파일을 피하고 다음 항목만 수집하려는 경우에 유용합니다:

- 비밀 정보가 포함된 앱 힙 청크
- 커스텀 패커 또는 로더가 만든 익명 메모리 영역
- 보호 속성 변경 후의 JIT/언패킹된 코드 페이지

덤프하는 동안 대상이 계속 **할당/해제**한다면, 불안정한 메모리 영역에는 `readByteArray()`보다 Frida의 **`readVolatile()`** 프리미티브를 사용하는 편이 좋습니다. 속도는 느리지만, 읽기 도중 페이지를 읽을 수 없게 되더라도 대상 프로세스가 종료되는 것을 방지합니다. 대규모로 수집할 때는 대상 프로세스 안에 작은 파일을 수천 개 만드는 대신, `send(..., data)`로 청크를 전송하고 컨트롤러 측에서 압축하는 편이 더 깔끔할 수도 있습니다.

[`readmem`](https://github.com/gdbinit/readmem) 같은 오래된 사용자 공간 도구도 있지만, 주로 직접적인 `task_for_pid`/`vm_read` 방식의 덤프를 위한 **소스 참고 자료**로 유용하며, 최신 Apple Silicon 작업 흐름에 맞춰 잘 유지 관리되지는 않습니다.

## <span class="translation-source-anchor" id="heap--vm-snapshots-with-memgraph"></span>`.memgraph`를 이용한 힙/VM 스냅샷

주된 관심사가 **힙 객체**, **할당 출처**이거나 다른 컴퓨터로 옮길 수 있는 스냅샷이라면, 거대한 Mach-O 코어보다 `.memgraph`가 더 실용적인 경우가 많습니다. `leaks` 도구를 사용하면 실행 중인 프로세스에서 생성할 수 있습니다:<sup>[[2]](#references)</sup>

```bash
# Capture a memory graph from a live process
leaks <pid> -outputGraph /tmp/target.memgraph

# Include richer object content when you expect to inspect strings / heap data offline
leaks <pid> -outputGraph /tmp/target-full.memgraph -fullContent
```

그런 다음 표준 Apple 도구로 오프라인에서 분석합니다:

```bash
vmmap /tmp/target.memgraph
heap /tmp/target.memgraph
stringdups /tmp/target-full.memgraph
malloc_history /tmp/target.memgraph 0xADDR
```

메모리 콘텐츠를 설명하는 레이블은 최소 형식의 `.memgraph`에서 생략되므로, `stringdups`를 사용하려면 `-fullContent` 캡처를 보관하는 것이 핵심입니다.

다음과 같은 경우에 특히 유용합니다:

- 전체 코어 덤프 대신 **더 작고 공유하기 쉬운 스냅샷**을 원하는 경우
- `MallocStackLogging`이 활성화되어 있고 **할당 역추적 정보**를 원하는 경우
- 이미 **관심 있는 힙 주소**를 알고 있으며 `malloc_history`로 조사 범위를 넓히려는 경우
- 전체 덤프의 잡음이 감수할 만한지 판단하기 전에 빠르게 **VM/힙 분석 결과**가 필요한 경우

### <span class="translation-source-anchor" id="differential-memgraph-triage"></span>차등 memgraph 트리아지

대상 프로세스의 시작 방식을 제어할 수 있다면, 실행 전에 **과거 할당 로깅**을 활성화해 이후 스냅샷에 유용한 할당/해제 백트레이스가 보존되도록 하세요:

```bash
env MallocStackLoggingNoCompact=1 /path/to/TargetBinary
```

그런 다음 관심 있는 작업 전후에 스냅샷을 캡처하고 오프라인에서 비교하세요:

```bash
# Baseline before login / decrypt / unpack
leaks <pid> -outputGraph /tmp/pre.memgraph -fullContent -fullStackHistory

# Snapshot after the sensitive action
leaks <pid> -outputGraph /tmp/post.memgraph -fullContent -fullStackHistory

# Show only new leaks introduced after the baseline
leaks /tmp/post.memgraph -diffFrom=/tmp/pre.memgraph

# Walk from roots to one candidate allocation, or filter the whole tree by class / VM type
leaks /tmp/post.memgraph -traceTree 0xADDR
leaks /tmp/post.memgraph -referenceTree='CFData[50k+]'

# Pivot into the preserved stack history at the interesting high-water mark
malloc_history /tmp/post.memgraph -callTree -highWaterMark
```

이 방법은 암호 해독, 언패킹 또는 비밀 정보 검색 단계 후에만 나타나는 **인증 후 객체**, **대용량 `CFData` 버퍼** 또는 **익명 VM 영역**을 분리하는 데 실용적입니다.

## <span class="translation-source-anchor" id="swift-heavy-targets-swift-inspect"></span>Swift 비중이 높은 대상: `swift-inspect`

중요한 데이터가 **Swift 런타임 객체** 내부에 있는 애플리케이션의 경우, `swift-inspect`는 LLDB 또는 Frida를 보완하는 유용한 도구가 될 수 있습니다. 먼저 모든 것을 덤프하는 대신, 실행 중인 프로세스에서 특정 Swift 런타임 구조를 조회할 수 있습니다:

```bash
# Usually available from the Xcode / Swift toolchain
swift-inspect dump-raw-metadata <pid-or-name>
swift-inspect dump-arrays <pid-or-name>
swift-inspect dump-concurrency <pid-or-name> # Darwin-only
```

다음 항목을 식별하는 데 유용합니다:

- 관심 데이터를 버퍼링하는 대형 Swift 배열
- 런타임에 로드된 타입을 드러내는 메타데이터 할당
- 보다 표적화된 덤프를 수행하기 전의 Swift 동시성 상태(`Task`, 액터, 스레드 관계)

프로세스를 이미 검사할 수 있는 상태에서 객체 수준의 런타임 트리아지를 더 진행하려면 [메모리 내 객체 전용 페이지](../macos-apps-inspecting-debugging-and-fuzzing/objects-in-memory.md)를 확인하세요.

## <span class="translation-source-anchor" id="quick-triage-notes"></span>빠른 트리아지 참고 사항

- `sysctl vm.swapusage`는 **스왑 사용량**과 스왑 **암호화 여부**를 빠르게 확인하는 방법으로 여전히 유용합니다.
- `sleepimage`는 주로 **최대 절전/안전 잠자기** 상황에서 여전히 관련이 있지만, 최신 시스템에서는 일반적으로 이를 보호하므로 신뢰할 수 있는 수집 경로가 아니라 **확인할 아티팩트 소스**로 취급해야 합니다.
- 최근 macOS 릴리스에서는 부팅 정책, SIP 상태, kext 로딩을 제어할 수 있지 않은 한, 일반적으로 **전체 물리 메모리 이미징**보다 **프로세스 수준 덤프**가 현실적입니다.

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [get-task-allow를 허용할 것인가: macOS 보안 분석](https://afine.com/to-allow-or-not-to-get-task-allow-that-is-the-question)
- [2] [leaks(1) 매뉴얼 페이지](https://keith.github.io/xcode-man-pages/leaks.1.html)

{{#include ../../../banners/hacktricks-training.md}}
