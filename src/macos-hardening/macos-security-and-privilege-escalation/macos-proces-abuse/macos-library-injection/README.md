# <span class="translation-source-anchor" id="macos-library-injection"></span>macOS 라이브러리 인젝션

{{#include ../../../../banners/hacktricks-training.md}}

> [!CAUTION]
> **dyld는 오픈 소스**이며 [https://opensource.apple.com/source/dyld/](https://opensource.apple.com/source/dyld/)에서 확인할 수 있고, **다음과 같은 URL**을 사용해 tar 파일로 다운로드할 수 있습니다. [https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz](https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz)

## <span class="translation-source-anchor" id="dyld-process"></span>**Dyld 프로세스**

Dyld가 바이너리 내부에서 라이브러리를 로드하는 방식을 살펴보세요:


{{#ref}}
macos-dyld-process.md
{{#endref}}

함께 보기: [Mach-O 리플렉티브 로딩](../reflective-mach-o-loading.md).

## **DYLD_INSERT_LIBRARIES**

이는 [**Linux의 LD_PRELOAD**](../../../../linux-hardening/linux-basics/linux-privilege-escalation/index.html#ld_preload)와 비슷합니다. 이 기능을 사용하면 실행할 프로세스에 경로에서 특정 라이브러리를 로드하도록 지정할 수 있습니다(환경 변수가 활성화된 경우).<sup>[[4]](#references)</sup>

이 기법은 **ASEP 기법으로도 사용**할 수 있습니다. 설치된 모든 애플리케이션에는 "Info.plist"라는 plist가 있으며, 이 파일에서 `LSEnvironmental`이라는 키를 사용해 **환경 변수를 지정**할 수 있습니다.

> [!TIP]
> 2012년 이후 **`DYLD_INSERT_LIBRARIES`** 의 권한을 **Apple은 크게 제한했습니다** . 다음 조건 중 하나라도 해당하면 프로세스는 **제한된 상태**로 간주되며, `dyld`는 환경 변수에서 모든 `DYLD_*` 변수를 삭제합니다:
>
> - 바이너리가 `setuid/setgid`로 설정되어 있음
> - Mach-O에 **`__RESTRICT/__restrict`** 섹션이 있음
> - 바이너리가 강화된 런타임으로 서명되어 있고 AMFI가 "경로/출력 변수" 권한을 허용하지 않음. 즉, [`com.apple.security.cs.allow-dyld-environment-variables`](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables)가 없음<sup>[[3]](#references)</sup>
>   - 다음 명령으로 바이너리의 **권한 설정**을 확인합니다: `codesign -dv --entitlements :- </path/to/bin>`
>
> 현재 `dyld`에서는 이 결정이 `dyld`에만 달려 있지 않습니다. `ProcessConfig::Security::Security()`가 `amfi_check_dyld_policy_self()`를 통해 **AMFI**에 확인한 다음 `pruneEnvVars()`를 호출합니다. 정확한 코드는 아래의 [`DYLD_*` 환경 변수 정리](#prune-dyld_-env-variables)에서 자세히 설명합니다.

### <span class="translation-source-anchor" id="library-validation"></span>라이브러리 검증

바이너리에서 **`DYLD_INSERT_LIBRARIES`** 환경 변수를 허용하더라도, 라이브러리 서명을 검증하는 경우 사용자 지정 라이브러리를 로드하지 않습니다.

사용자 지정 라이브러리를 로드하려면 바이너리에 **다음 권한 설정 중 하나가** 있어야 합니다:

- [`com.apple.security.cs.disable-library-validation`](../../macos-security-protections/macos-dangerous-entitlements.md#com.apple.security.cs.disable-library-validation)
- [`com.apple.private.security.clear-library-validation`](../../macos-security-protections/macos-dangerous-entitlements.md#com.apple.private.security.clear-library-validation)

또는 바이너리에 **강화된 런타임 플래그**나 **라이브러리 검증 플래그**가 **설정되어 있지 않아야** 합니다.

다음과 같이 **`CodeDirectory`** 에서 런타임 플래그를 확인하면 바이너리에 **강화된 런타임**이 적용되어 있는지 확인할 수 있습니다: `codesign --display --verbose <bin>`**`CodeDirectory v=20500 size=767 flags=0x10000(runtime) hashes=13+7 location=embedded`**

라이브러리가 **바이너리와 동일한 인증서로 서명된 경우**에도 로드할 수 있습니다.

이를 악용하는 방법과 제한 사항을 확인할 수 있는 예시는 다음에서 찾아보세요:


{{#ref}}
macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

## <span class="translation-source-anchor" id="dylib-hijacking"></span>Dylib 하이재킹

> [!CAUTION]
> Dylib 하이재킹 공격을 수행할 때에도 **이전 라이브러리 검증 제한이 적용된다**는 점을 기억하세요.

Windows와 마찬가지로 macOS에서도 **dylib를 하이재킹**해 **애플리케이션이 임의의 코드를 실행**하도록 할 수 있습니다. 일반 사용자 계정에서는 불가능할 수 있습니다. 라이브러리를 하이재킹하려면 `.app` 번들 내부에 파일을 쓰는 데 TCC 권한이 필요할 수 있기 때문입니다.\
하지만 **macOS** 애플리케이션이 라이브러리를 **로드**하는 방식은 Windows보다 **더 엄격하게 제한됩니다** . 멀웨어 개발자는 이 기법을 여전히 **은밀성**을 위해 사용할 수 있지만, 권한 상승을 위해 악용할 가능성은 훨씬 낮습니다.

우선, **더 흔한** 것은 **MacOS 바이너리에 로드할 라이브러리의 전체 경로가 지정되어 있는** 경우입니다. 둘째, **MacOS는 라이브러리를 찾을 때** **$PATH**에 지정된 폴더를 검색하지 않습니다.

이 기능과 관련된 **핵심** **코드**는 `ImageLoader.cpp`의 **`ImageLoader::recursiveLoadLibraries`** 에 있습니다.

macho 바이너리에서 라이브러리를 로드하는 데 사용할 수 있는 헤더 명령은 **4가지**입니다:

- **`LC_LOAD_DYLIB`** 명령은 dylib를 로드하는 데 사용하는 일반적인 명령입니다.
- **`LC_LOAD_WEAK_DYLIB`** 명령은 앞의 명령과 유사하지만, dylib를 찾을 수 없어도 오류 없이 실행을 계속합니다.
- **`LC_REEXPORT_DYLIB`** 명령은 다른 라이브러리의 심볼을 프록시하거나 다시 내보냅니다.
- **`LC_LOAD_UPWARD_DYLIB`** 명령은 두 라이브러리가 서로 의존할 때 사용됩니다(이를 _상향 의존성_ 이라고 합니다).

하지만 **dylib 하이재킹에는 두 가지 유형**이 있습니다:

- **누락된 약한 링크 라이브러리**: 이는 애플리케이션이 **LC_LOAD_WEAK_DYLIB**로 설정된 존재하지 않는 라이브러리를 로드하려 한다는 뜻입니다. 이때 **공격자가 예상된 위치에 dylib를 두면 해당 라이브러리가 로드됩니다**.
  - 링크가 "약한" 방식이라는 것은 라이브러리를 찾을 수 없어도 애플리케이션이 계속 실행된다는 뜻입니다.
  - 이와 **관련된 코드**는 `ImageLoaderMachO.cpp`의 `ImageLoaderMachO::doGetDependentLibraries` 함수에 있습니다. 여기서 `lib->required`는 `LC_LOAD_WEAK_DYLIB`가 참일 때만 `false`입니다.
  - 다음 명령어로 바이너리에서 **약한 링크 라이브러리 찾기** (하이재킹 라이브러리를 만드는 방법은 뒤에 예제가 나옵니다):
    - ```bash
      otool -l </path/to/bin> | grep LC_LOAD_WEAK_DYLIB -A 5 cmd LC_LOAD_WEAK_DYLIB
      cmdsize 56
      name /var/tmp/lib/libUtl.1.dylib (offset 24)
      time stamp 2 Wed Jun 21 12:23:31 1969
      current version 1.0.0
      compatibility version 1.0.0
      ```
- **@rpath로 구성됨**: Mach-O 바이너리에는 **`LC_RPATH`** 및 **`LC_LOAD_DYLIB`** 명령이 있을 수 있습니다. 이러한 명령의 **값**에 따라 **라이브러리**는 **서로 다른 디렉터리**에서 **로드**됩니다.
  - **`LC_RPATH`** 에는 바이너리가 라이브러리를 로드할 때 사용하는 폴더 경로가 들어 있습니다.
  - **`LC_LOAD_DYLIB`** 에는 로드할 특정 라이브러리의 경로가 들어 있습니다. 이 경로에는 **`@rpath`** 가 포함될 수 있으며, 이 값은 **`LC_RPATH`** 의 값으로 **대체됩니다** . **`LC_RPATH`** 에 여러 경로가 있으면 모두 로드할 라이브러리를 찾는 데 사용됩니다. 예:
    - **`LC_LOAD_DYLIB`** 에 `@rpath/library.dylib`가 있고 **`LC_RPATH`** 에 `/application/app.app/Contents/Framework/v1/` 및 `/application/app.app/Contents/Framework/v2/`가 있는 경우. 두 폴더 모두 `library.dylib`를 로드하는 데 사용됩니다. `[...]/v1/`에 라이브러리가 없고 공격자가 그 위치에 파일을 둘 수 있다면, **`LC_LOAD_DYLIB`** 의 경로 순서에 따라 `[...]/v2/`에 있는 라이브러리의 로드를 가로챌 수 있습니다.
  - 바이너리에서 **rpath 경로와 라이브러리 찾기** : `otool -l </path/to/binary> | grep -E "LC_RPATH|LC_LOAD_DYLIB" -A 5`

> [!NOTE] > **`@executable_path`**: **메인 실행 파일**이 있는 디렉터리의 **경로**입니다.
>
> **`@loader_path`**: 로드 명령이 포함된 **Mach-O 바이너리**가 있는 **디렉터리**의 **경로**입니다.
>
> - 실행 파일에서 사용되는 경우 **`@loader_path`** 는 사실상 **`@executable_path`** 와 **같습니다** .
> - **dylib**에서 사용되는 경우 **`@loader_path`** 는 해당 **dylib**의 **경로**를 나타냅니다.

이 기능을 악용해 **권한을 상승시키는** 방법은 드문 경우지만, **root** **가** 실행하는 **애플리케이션**이 **찾고 있는** 일부 **공격자가 쓰기 권한을 가진 폴더에 있는 라이브러리**.

> [!TIP]
> 애플리케이션에서 **누락된 라이브러리**를 찾는 유용한 **스캐너**로는 [**Dylib Hijack Scanner**](https://objective-see.com/products/dhs.html) 또는 [**CLI 버전**](https://github.com/pandazheng/DylibHijack)이 있습니다.\
> 이 기법에 대한 **기술적 세부 정보가 담긴 보고서**는 [**여기**](https://www.virusbulletin.com/virusbulletin/2015/03/dylib-hijacking-os-x)에서 확인할 수 있습니다.

**예시**


{{#ref}}
macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

### <span class="translation-source-anchor" id="symlinked-executable-and-app-translocation"></span>심볼릭 링크로 실행한 실행 파일과 앱 전환

다운로드한 디스크 이미지나 ZIP 파일에서 처음 실행하면, [앱 전환](../../macos-security-protections/macos-gatekeeper.md)은 일반적으로 임의의 읽기 전용 위치에서 앱을 실행합니다. 그러면 원래 번들을 기준으로 상대 경로로 지정된 외부 파일을 사용할 수 없습니다.<sup>[[6]](#references)</sup> macOS 26 시연에서는 `.app` 대신 **앱 실행 파일을 가리키는 심볼릭 링크**를 열어, 디스크 이미지의 원래 경로에서 앱을 실행했습니다. 이렇게 하면 정상적으로 가능한 하이재킹에서 외부 상대 dylib 위치에 계속 접근할 수 있습니다.<sup>[[5]](#references)</sup>

이 변형을 테스트하려면 먼저 상대 경로로 외부 dylib를 조회하는 신뢰할 수 있는 앱을 찾고 [라이브러리 검증](#library-validation) 조건을 확인합니다. 서명된 앱은 수정하지 않습니다. 로더가 먼저 검색할 경로에 후보 dylib를 배치한 다음, 테스트 컨테이너를 패키징하기 전에 앱의 `Contents/MacOS` 실행 파일을 가리키는 상대 심볼릭 링크를 만듭니다. 컨테이너를 다운로드하고 마운트한 뒤 Finder에서 해당 심볼릭 링크를 열고 프로세스 경로와 로드된 이미지를 확인합니다. 경로에 `AppTranslocation`이 포함되어 있으면 우회가 이루어지지 않은 것입니다. 라이브러리 버전과 익스포트를 일치시키려면 [하이재커 제작 예시](macos-dyld-hijacking-and-dyld_insert_libraries.md#dyld-hijacking-example)를 사용하세요.<sup>[[5]](#references)</sup>

```bash
STAGE=/path/to/staging-directory
BIN="$STAGE/Trusted.app/Contents/MacOS/Trusted"
otool -l "$BIN" | grep -A3 -E 'LC_RPATH|LC_LOAD_(WEAK_)?DYLIB'
codesign -dv --verbose=4 "$BIN" 2>&1 | grep -E 'flags=|TeamIdentifier='
codesign -d --entitlements :- "$BIN" 2>/dev/null | grep 'disable-library-validation'
ln -s 'Trusted.app/Contents/MacOS/Trusted' "$STAGE/Launch Trusted"
# After packaging/download, open the symlink in Finder and inspect its PID:
ps -p <pid> -o command=
lsof -p <pid> | grep '\.dylib'
```

이 방법은 전환 문제만 해결합니다. Gatekeeper 평가, 공증, 라이브러리 검증으로 인해 여전히 앱이나 dylib가 거부될 수 있습니다. `ps`에서 `AppTranslocation`이 보이지 않는다고 해서 하이재커가 로드되었다는 증거는 아닙니다.<sup>[[5]](#references)[[6]](#references)</sup>

## <span class="translation-source-anchor" id="dlopen-hijacking"></span>Dlopen 하이재킹

> [!CAUTION]
> Dlopen 하이재킹 공격을 수행할 때도 **앞서 설명한 라이브러리 검증 제한이 적용됨**을 기억하세요.

**`man dlopen`** 에서:

- 경로에 슬래시 문자가 **포함되지 않으면** (즉, 마지막 경로 요소만 있는 경우), **dlopen()은 검색을 수행합니다**. 실행 시 **`$DYLD_LIBRARY_PATH`** 가 설정되어 있었다면 dyld는 먼저 해당 **디렉터리를 살펴봅니**다. 그다음 호출하는 mach-o 파일 또는 주 실행 파일에 **`LC_RPATH`** 가 지정되어 있다면, dyld는 해당 디렉터리들을 **살펴봅니다** . 그다음 프로세스가 **제한되지 않은** 경우 dyld는 **현재 작업 디렉터리**를 검색합니다. 마지막으로 오래된 바이너리의 경우 dyld는 몇 가지 대체 경로를 시도합니다. 실행 시 **`$DYLD_FALLBACK_LIBRARY_PATH`** 가 설정되어 있었다면 dyld는 **해당 디렉터리들**을 검색하고, 그렇지 않으면 (프로세스가 제한되지 않은 경우) **`/usr/local/lib/`** 를 살펴본 다음, **`/usr/lib/`** 를 살펴봅니다(이 정보는 **`man dlopen`** 에서 가져왔습니다).
  1. `$DYLD_LIBRARY_PATH`
  2. `LC_RPATH`
  3. `CWD`(제한되지 않은 경우)
  4. `$DYLD_FALLBACK_LIBRARY_PATH`
  5. `/usr/local/lib/` (제한되지 않은 경우)
  6. `/usr/lib/`

> [!CAUTION]
> 이름에 슬래시가 없다면, 가로채는 방법은 두 가지입니다:
>
> - **`LC_RPATH`** 중 하나라도 **쓰기 가능**한 경우(단, 서명을 확인하므로 이 방법을 쓰려면 바이너리도 제한되지 않은 상태여야 합니다)
> - 바이너리가 **제한되지 않은** 경우 현재 작업 디렉터리에서 무언가를 불러올 수 있습니다(또는 언급한 환경 변수 중 하나를 악용할 수 있습니다).

- 경로가 **프레임워크 경로처럼 보이는** 경우(예: `/stuff/foo.framework/foo`), 실행 시 **`$DYLD_FRAMEWORK_PATH`** 가 설정되어 있었다면 dyld는 먼저 해당 디렉터리에서 **프레임워크 부분 경로** (예: `foo.framework/foo`)를 찾습니다. 그다음 dyld는 **제공된 경로를 있는 그대로** 시도합니다(상대 경로에는 현재 작업 디렉터리를 사용). 마지막으로 오래된 바이너리의 경우 dyld는 몇 가지 대체 경로를 시도합니다. 실행 시 **`$DYLD_FALLBACK_FRAMEWORK_PATH`** 가 설정되어 있었다면 dyld는 해당 디렉터리들을 검색합니다. 그렇지 않으면 **`/Library/Frameworks`** 를 검색하고(macOS에서 프로세스가 제한되지 않은 경우), 이어서 **`/System/Library/Frameworks`** 를 검색합니다.
  1. `$DYLD_FRAMEWORK_PATH`
  2. 제공된 경로(상대 경로에 현재 작업 디렉터리를 사용, 제한되지 않은 경우)
  3. `$DYLD_FALLBACK_FRAMEWORK_PATH`
  4. `/Library/Frameworks` (제한되지 않은 경우)
  5. `/System/Library/Frameworks`

> [!CAUTION]
> 프레임워크 경로를 가로채는 방법은 다음과 같습니다:
>
> - 프로세스가 **제한되지 않은** 경우, 언급한 환경 변수와 **현재 작업 디렉터리 기준 상대 경로**를 악용합니다(프로세스가 제한된 경우 환경 변수가 제거된다는 점은 문서에 명시되어 있지 않더라도 DYLD\_\*)

- 경로에 슬래시가 **포함되어 있지만 프레임워크 경로는 아닌** 경우(즉, dylib의 전체 경로 또는 부분 경로인 경우), dlopen()은 먼저 (설정되어 있다면) **`$DYLD_LIBRARY_PATH`** 에서 찾습니다(경로의 마지막 요소를 사용). 그다음 dyld는 **제공된 경로를 시도합니다** (상대 경로에는 현재 작업 디렉터리를 사용하지만, 제한되지 않은 프로세스에만 해당합니다). 마지막으로 오래된 바이너리의 경우 dyld는 대체 경로를 시도합니다. 실행 시 **`$DYLD_FALLBACK_LIBRARY_PATH`** 가 설정되어 있었다면 dyld는 해당 디렉터리들을 검색하고, 그렇지 않으면 (프로세스가 제한되지 않은 경우) **`/usr/local/lib/`** 를 살펴본 다음 **`/usr/lib/`** 를 살펴봅니다.
  1. `$DYLD_LIBRARY_PATH`
  2. 제공된 경로(상대 경로에 현재 작업 디렉터리를 사용, 제한되지 않은 경우)
  3. `$DYLD_FALLBACK_LIBRARY_PATH`
  4. `/usr/local/lib/` (제한이 없는 경우)
  5. `/usr/lib/`

> [!CAUTION]
> 이름에 슬래시가 있고 프레임워크가 아니라면, 하이재킹하는 방법은 다음과 같습니다:
>
> - 바이너리가 **제한되지 않은** 경우 CWD 또는 `/usr/local/lib`에서 항목을 로드할 수 있습니다(또는 앞서 언급한 환경 변수 중 하나를 악용할 수도 있습니다).

> [!TIP]
> 참고: **dlopen 검색을 제어하는** 구성 파일은 **없습니다** .
>
> 참고: setuid/setgid 실행 파일이나 AMFI가 제한된 것으로 취급하는 다른 프로세스에서는 모든 환경 변수가 아니라 **`DYLD_*` 변수가 제거됩니다**. 엔타이틀먼트만으로 이러한 제한이 적용되는 것은 아닙니다. [AMFI의 변수 제거](#prune-dyld_-env-variables)와 [라이브러리 검증](#library-validation)을 각각 확인하세요.<sup>[[1]](#references)</sup>
>
> 참고: Apple 플랫폼은 32비트와 64비트 라이브러리를 결합하기 위해 "유니버설" 파일을 사용합니다. 즉, **32비트와 64비트의 검색 경로가 따로 없습니다**.
>
> 참고: Apple 플랫폼에서는 대부분의 OS dylib가 **dyld 캐시에 통합되어** 디스크에 존재하지 않습니다. 따라서 OS dylib의 존재 여부를 사전에 확인하려고 **`stat()`** 을 호출해도 **작동하지 않습니다**. 하지만 **`dlopen_preflight()`** 은 호환되는 mach-o 파일을 찾을 때 **`dlopen()`** 과 동일한 단계를 사용합니다.

**경로 확인**

다음 코드로 모든 옵션을 확인해 보겠습니다:

```c
// gcc dlopentest.c -o dlopentest -Wl,-rpath,/tmp/test
#include <dlfcn.h>
#include <stdio.h>

int main(void)
{
    void* handle;

    fprintf("--- No slash ---\n");
    handle = dlopen("just_name_dlopentest.dylib",1);
    if (!handle) {
        fprintf(stderr, "Error loading: %s\n\n\n", dlerror());
    }

    fprintf("--- Relative framework ---\n");
    handle = dlopen("a/framework/rel_framework_dlopentest.dylib",1);
    if (!handle) {
        fprintf(stderr, "Error loading: %s\n\n\n", dlerror());
    }

    fprintf("--- Abs framework ---\n");
    handle = dlopen("/a/abs/framework/abs_framework_dlopentest.dylib",1);
    if (!handle) {
        fprintf(stderr, "Error loading: %s\n\n\n", dlerror());
    }

    fprintf("--- Relative Path ---\n");
    handle = dlopen("a/folder/rel_folder_dlopentest.dylib",1);
    if (!handle) {
        fprintf(stderr, "Error loading: %s\n\n\n", dlerror());
    }

    fprintf("--- Abs Path ---\n");
    handle = dlopen("/a/abs/folder/abs_folder_dlopentest.dylib",1);
    if (!handle) {
        fprintf(stderr, "Error loading: %s\n\n\n", dlerror());
    }

    return 0;
}
```

컴파일하고 실행하면 **각 라이브러리를 찾으려다 실패한 경로를 확인할 수 있습니다**. 또한 **FS 로그를 필터링**할 수도 있습니다:

```bash
sudo fs_usage | grep "dlopentest"
```

## <span class="translation-source-anchor" id="relative-path-hijacking"></span>상대 경로 하이재킹

**권한이 높은 바이너리/앱** (예: SUID 또는 강력한 엔타이틀먼트가 있는 바이너리)이 **상대 경로의** 라이브러리를 로드하고(예: `@executable_path` 또는 `@loader_path` 사용) **라이브러리 검증이 비활성화되어** 있다면, 공격자가 바이너리를 **상대 경로로 로드되는 라이브러리를 수정할 수 있는** 위치로 옮긴 다음, 이를 악용해 프로세스에 코드를 주입할 수 있습니다.

## <span class="translation-source-anchor" id="prune-dyld_-env-variables"></span>`DYLD_*` 환경 변수 제거

이전 `dyld` 릴리스(`dyld2.cpp`)에서는 `issetugid()`, `hasRestrictedSegment()`, `csops(CS_OPS_STATUS)`를 사용해 프로세스 내부에서 이를 결정했습니다. **현재 `dyld`에서는 AMFI에 결정 권한을 위임하며**, 코드는 `dyld/DyldProcessConfig.cpp`의 `ProcessConfig::Security::Security()`에 있습니다:<sup>[[1]](#references)</sup>

```cpp
    const uint64_t amfiFlags = getAMFI(process, syscall);
    this->allowAtPaths              = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_AT_PATH);
    this->allowEnvVarsPrint         = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_PRINT_VARS);
    this->allowEnvVarsPath          = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_PATH_VARS);
    this->allowEnvVarsSharedCache   = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_CUSTOM_SHARED_CACHE);
    this->allowClassicFallbackPaths = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_FALLBACK_PATHS);
    this->allowInsertFailures       = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_FAILED_LIBRARY_INSERTION);
    this->allowInterposing          = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_LIBRARY_INTERPOSING);
    this->allowEmbeddedVars         = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_EMBEDDED_VARS);
    this->allowDevelopmentVars      = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_DEVELOPMENT_VARS);
    this->allowLibSystemOverrides   = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_LIBSYSTEM_OVERRIDE);
    ...
    // env vars are only pruned on macOS
    switch ( process.platform.value() ) {
        case PLATFORM_MACOS:
        case PLATFORM_IOSMAC:
        case PLATFORM_DRIVERKIT:
            break;
        default:
            return;
    }

    // env vars are only pruned when process is restricted
    if ( this->allowEnvVarsPrint || this->allowEnvVarsPath || this->allowEnvVarsSharedCache )
        return;

    this->pruneEnvVars(process);
```

여기서 두 가지 주목할 점이 있습니다:

- 변수 제거는 **macOS / Mac Catalyst / DriverKit**에서만 이루어지며, AMFI가 `allowEnvVarsPrint`, `allowEnvVarsPath`, `allowEnvVarsSharedCache` 중 **어느 것도** 허용하지 않을 때만 적용됩니다.
- AMFI에 전달되는 조회 정보는 실행 파일 자체의 속성입니다:

```cpp
uint64_t amfiFlags = sys.amfiFlags(proc.mainExecutableHdr->isRestricted(),
                                   proc.mainExecutableHdr->isFairPlayEncrypted(fpTextOffset, fpSize));
```

여기서 `isRestricted()`는 문자 그대로 `__RESTRICT` 세그먼트 검사입니다(`mach_o/UnsafeHeader.cpp`):<sup>[[2]](#references)</sup>

```cpp
bool UnsafeHeader::isRestricted() const
{
    return this->hasSection("__RESTRICT", "__restrict");
}
```

그런 다음 `pruneEnvVars()`는 이름이 `DYLD_`로 시작하는 **모든** 변수를 제거하고 `apple[]` 매개변수를 앞으로 당깁니다. 따라서 제한된 프로세스의 자식 프로세스도 해당 변수를 상속하지 않습니다:

```cpp
    // For security, setuid programs ignore DYLD_* environment variables.
    // Additionally, the DYLD_* environment variables are removed
    // from the environment, so that any child processes doesn't see them.
    for ( const char* const* s = proc.envp; *s != NULL; s++ ) {
        if ( strncmp(*s, "DYLD_", 5) != 0 ) {
            *d++ = *s;
        }
        ...
```

> [!TIP]
> 실질적인 결과: 프로세스가 제한되면 **`DYLD_*`가 제거됩니다** — setuid/setgid, `__RESTRICT/__restrict` 섹션 또는 AMFI가 경로/출력 플래그를 허용하지 않는 강화 런타임/권한 부여 바이너리가 이에 해당합니다. 반면 프로세스에 **라이브러리 검증** (`CS_REQUIRE_LV`)만 적용된 경우 변수는 유지되지만 삽입되는 dylib는 **동일한 Team ID** (또는 Apple)로 서명되어야 합니다. 따라서 실제로 코드를 삽입하려면 라이브러리 검증을 비활성화하는 권한 중 하나가 필요합니다.

이제 결정권이 AMFI에 있으므로 특정 바이너리에 어떤 설정이 적용되는지 가장 빠르게 확인하려면 `dyld` 자체보다 AMFI가 참조하는 항목, 즉 권한과 서명 플래그를 살펴보세요:

```bash
BIN=/path/to/bin
codesign -d --entitlements :- "$BIN" 2>/dev/null | \
  egrep "allow-dyld-environment-variables|disable-library-validation|clear-library-validation"
codesign -dvvv "$BIN" 2>&1 | egrep "flags=|TeamIdentifier="
otool -l "$BIN" | grep -A2 __RESTRICT
```

## <span class="translation-source-anchor" id="check-restrictions"></span>제한 사항 확인

### <span class="translation-source-anchor" id="suid--sgid"></span>SUID 및 SGID

```bash
# Make it owned by root and suid
sudo chown root hello
sudo chmod +s hello
# Insert the library
DYLD_INSERT_LIBRARIES=inject.dylib ./hello

# Remove suid
sudo chmod -s hello
```

### <span class="translation-source-anchor" id="section-__restrict-with-segment-__restrict"></span>세그먼트 `__restrict`에 포함된 `__RESTRICT` 섹션

```bash
gcc -sectcreate __RESTRICT __restrict /dev/null hello.c -o hello-restrict
DYLD_INSERT_LIBRARIES=inject.dylib ./hello-restrict
```

### <span class="translation-source-anchor" id="hardened-runtime"></span>강화 런타임

키체인에서 새 인증서를 만든 다음 이를 사용해 바이너리에 서명합니다:

```bash
# Apply runtime protection
codesign -s <cert-name> --option=runtime ./hello
DYLD_INSERT_LIBRARIES=inject.dylib ./hello #Library won't be injected

# Apply library validation
codesign -f -s <cert-name> --option=library ./hello
DYLD_INSERT_LIBRARIES=inject.dylib ./hello-signed #Will throw an error because signature of binary and library aren't signed by same cert (signs must be from a valid Apple-signed developer certificate)

# Sign it
## If the signature is from an unverified developer the injection will still work
## If it's from a verified developer, it won't
codesign -f -s <cert-name> inject.dylib
DYLD_INSERT_LIBRARIES=inject.dylib ./hello-signed

# Apply CS_RESTRICT protection
codesign -f -s <cert-name> --option=restrict hello-signed
DYLD_INSERT_LIBRARIES=inject.dylib ./hello-signed # Won't work
```

> [!CAUTION]
> 플래그가 **`0x0(none)`** 인 바이너리라도 실행 시 동적으로 **`CS_RESTRICT`** 플래그가 설정될 수 있으므로, 이 방법이 작동하지 않을 수 있습니다.
>
> 프로세스에 이 플래그가 설정되어 있는지는 (여기서 [**csops**](https://github.com/axelexic/CSOps) 가져오기)를 사용해 확인할 수 있습니다:
>
> ```bash
> csops -status <pid>
> ```
>
> 그런 다음 플래그 0x800이 활성화되어 있는지 확인합니다.

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [dyld — `dyld/DyldProcessConfig.cpp` (`ProcessConfig::Security`, `getAMFI`, `pruneEnvVars`)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/DyldProcessConfig.cpp)
- [2] [dyld — `mach_o/UnsafeHeader.cpp` (`isRestricted()` / `__RESTRICT` 검사)](https://github.com/apple-oss-distributions/dyld/blob/main/mach_o/UnsafeHeader.cpp)
- [3] [Apple 개발자 — `com.apple.security.cs.allow-dyld-environment-variables`](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables)
- [4] [dyld — `dyld/dyldMain.cpp` (프로세스 시작 및 라이브러리 삽입)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/dyldMain.cpp)
- [5] [Patrick Wardle — macOS의 Dylib 하이재킹: 끝났는가, 여전히 유효한가?](https://speakerdeck.com/patrickwardle/dylib-hijacking-on-macos-dead-or-alive-66e98af6-a27a-4bcc-b749-fd0f22f7e2c6)
- [6] [Apple 개발자 — 배포용 Mac 소프트웨어 패키징](https://developer.apple.com/documentation/xcode/packaging-mac-software-for-distribution.md)

{{#include ../../../../banners/hacktricks-training.md}}
