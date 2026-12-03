# <span class="translation-source-anchor" id="macos-quick-look-generators"></span>macOS Quick Look 생성기

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>기본 정보

Quick Look은 macOS의 **파일 미리보기 프레임워크**입니다. 사용자가 Finder에서 파일을 선택하거나, 스페이스 바를 누르거나, 파일 위에 마우스를 올리거나, 축소판이 표시되도록 설정된 디렉터리를 보면 Quick Look이 **자동으로 생성기 플러그인을 불러와** 파일을 파싱하고 시각적 미리보기를 렌더링합니다.<sup>[[1]](#references)</sup>

Quick Look 생성기는 특정 **통합 유형 식별자(UTI)** 를 등록하는 **번들** (`.qlgenerator`)입니다. macOS에서 해당 UTI에 일치하는 파일의 미리보기가 필요하면 생성기를 샌드박스 처리된 보조 프로세스(`QuickLookSatellite` 또는 `qlmanage`)에 불러온 다음 생성기 함수를 호출합니다.

### <span class="translation-source-anchor" id="why-this-matters-for-security"></span>보안상 중요한 이유

> [!WARNING]
> Quick Look 생성기는 **파일을 선택하거나 보기만 해도** 실행됩니다. “열기” 작업은 필요하지 않습니다. 따라서 이는 강력한 **수동적 악용 경로**가 됩니다. 사용자는 악성 파일이 있는 디렉터리로 이동하기만 하면 됩니다.

**공격 표면:**
- 생성기는 디스크, 다운로드 항목, 이메일 첨부 파일 또는 네트워크 공유에서 **임의의 파일 콘텐츠를 파싱합니다**
- 특수하게 제작된 파일은 생성기 코드의 **파싱 취약점** (버퍼 오버플로, 형식 문자열, 유형 혼동)을 악용할 수 있습니다
- 미리보기 렌더링은 **자동으로** 이루어집니다. 악성 파일이 저장된 다운로드 폴더를 보기만 해도 충분합니다
- Quick Look은 **샌드박스 처리된 보조 프로세스**에서 실행되지만, 이 환경에서 샌드박스를 탈출하는 방법이 실제로 입증된 바 있습니다

## <span class="translation-source-anchor" id="architecture"></span>아키텍처

```
User selects file in Finder
        ↓
Finder → QuickLookSatellite (sandboxed helper)
        ↓
Generator plugin loaded (.qlgenerator bundle)
        ↓
Plugin parses file content → Returns preview image/HTML
        ↓
Preview displayed to user
```

## <span class="translation-source-anchor" id="enumeration"></span>열거

### <span class="translation-source-anchor" id="list-installed-generators"></span>설치된 생성기 목록 보기

```bash
# List all Quick Look generators with their UTI registrations
qlmanage -m plugins 2>&1

# Find generator bundles on the system
find / -name "*.qlgenerator" -type d 2>/dev/null

# Common locations
ls /Library/QuickLook/
ls ~/Library/QuickLook/
ls /System/Library/QuickLook/

# Check a generator's Info.plist for UTI registrations
defaults read /path/to/Generator.qlgenerator/Contents/Info.plist 2>/dev/null
```

### <span class="translation-source-anchor" id="using-the-scanner"></span>스캐너 사용하기

```bash
sqlite3 /tmp/executables.db "
SELECT e.path, h.handler_type, h.handler_metadata
FROM executables e
JOIN executable_handlers eh ON e.id = eh.executable_id
JOIN handlers h ON eh.handler_id = h.id
WHERE h.handler_type = 'quicklook_generator'
ORDER BY e.path;"
```

## <span class="translation-source-anchor" id="attack-scenarios"></span>공격 시나리오

### <span class="translation-source-anchor" id="file-based-exploitation"></span>파일 기반 악용

3D 모델, 과학 데이터, 아카이브 형식 등 복잡한 파일 형식을 파싱하는 타사 Quick Look 생성기는 주요 공격 대상입니다:

```bash
# 1. Identify a third-party generator and its UTI
qlmanage -m plugins 2>&1 | grep -v "com.apple" | head -20

# 2. Find what file types it handles
defaults read /Library/QuickLook/SomeGenerator.qlgenerator/Contents/Info.plist \
  CFBundleDocumentTypes 2>/dev/null

# 3. Craft a malicious file matching that UTI
# (fuzzer output or hand-crafted malformed file)

# 4. Place the file where the user will preview it
cp malicious.xyz ~/Downloads/

# 5. When user opens Downloads in Finder → preview triggers → exploit fires
```

### <span class="translation-source-anchor" id="drive-by-via-downloads"></span>다운로드를 통한 드라이브 바이 공격

```
1. Send crafted file via email/AirDrop/web download
2. File lands in ~/Downloads/
3. User opens Finder → navigates to Downloads
4. Finder requests thumbnail/preview → Quick Look loads generator
5. Generator parses malicious file → code execution in QuickLookSatellite
6. (Optional) Sandbox escape from QuickLookSatellite context
```

### <span class="translation-source-anchor" id="third-party-generator-replacement"></span>타사 생성기 교체

Quick Look 생성기 번들이 **사용자가 쓰기 가능한 위치** (`~/Library/QuickLook/`)에 설치되어 있다면 이를 교체할 수 있습니다:

```bash
# Check for user-writable generators
ls -la ~/Library/QuickLook/ 2>/dev/null

# Replace with a malicious generator that:
# 1. Executes payload when any matching file is previewed
# 2. Optionally still generates a valid preview to avoid suspicion
```

### <span class="translation-source-anchor" id="trigger-quick-look-remotely"></span>Quick Look 원격 트리거

```bash
# Force Quick Look preview generation (for testing)
qlmanage -p /path/to/malicious/file

# Generate thumbnail (triggers generator without full preview)
qlmanage -t /path/to/malicious/file

# Force thumbnail regeneration for a directory
qlmanage -r cache
```

## <span class="translation-source-anchor" id="sandbox-considerations"></span>샌드박스 고려 사항

Quick Look 생성기는 샌드박스 처리된 보조 프로세스 안에서 실행됩니다. 샌드박스 프로필은 다음을 제한합니다:
- 파일 시스템 접근(미리 보는 파일에 대해서는 대부분 읽기 전용)
- 네트워크 접근(제한됨)
- IPC(제한된 mach-lookup)

그러나 샌드박스에는 알려진 탈출 경로가 있습니다:

```bash
# Check the sandbox profile used by QuickLookSatellite
sandbox-exec -p '(version 1)(allow default)' /usr/bin/true 2>&1
# Compare with QuickLookSatellite's actual profile

# Quick Look processes may have mach-lookup exceptions to system services
# A sandbox escape chain: QLGenerator vuln → QuickLookSatellite → mach-lookup → system daemon
```

## <span class="translation-source-anchor" id="real-world-cves2"></span>실제 CVE 사례<sup>[[2]](#references)</sup>

| CVE | 설명 |
|---|---|
| CVE-2019-8741 | 조작된 파일로 인해 발생하는 Quick Look 미리보기 메모리 손상 |
| CVE-2018-4293 | Quick Look 생성기 샌드박스 탈출 |
| CVE-2020-9963 | Quick Look 미리보기 처리 중 정보 유출 |
| CVE-2021-30876 | 썸네일 생성 중 메모리 손상 |

## <span class="translation-source-anchor" id="fuzzing-quick-look-generators"></span>Quick Look 생성기 퍼징

```bash
# Basic fuzzing approach for a Quick Look generator:

# 1. Identify the target generator and its file format
qlmanage -m plugins 2>&1 | grep "target-uti"

# 2. Collect seed corpus of valid files
find / -name "*.targetext" -size -1M 2>/dev/null | head -100

# 3. Mutate files and trigger preview
for f in /tmp/fuzz_corpus/*; do
  # Mutate the file (using radamsa, honggfuzz, etc.)
  radamsa "$f" > /tmp/fuzz_input.targetext
  
  # Trigger Quick Look (with timeout to catch hangs)
  timeout 5 qlmanage -t /tmp/fuzz_input.targetext 2>&1
  
  # Check if QuickLookSatellite crashed
  log show --last 5s --predicate 'process == "QuickLookSatellite" AND eventMessage CONTAINS "crash"' 2>/dev/null
done
```

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [Apple 개발자 — Quick Look 프로그래밍 가이드](https://developer.apple.com/library/archive/documentation/UserExperience/Conceptual/Quicklook_Programming_Guide/Introduction/Introduction.html)
- [2] [Apple 보안 업데이트 — Quick Look CVE](https://support.apple.com/en-us/HT201222)

{{#include ../../../banners/hacktricks-training.md}}
