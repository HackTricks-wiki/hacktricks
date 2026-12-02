# <span class="translation-source-anchor" id="macos-library-injection"></span>macOS 라이브러리 인젝션

{{#include ../../../../banners/hacktricks-training.md}}

> [!CAUTION]
> **dyld의 코드는 오픈 소스** 이며 [https://opensource.apple.com/source/dyld/](https://opensource.apple.com/source/dyld/)에서 찾을 수 있습니다. 또한 [https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz](https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz)와 **같은 URL** 을 사용해 tar 파일로 다운로드할 수 있습니다.

## <span class="translation-source-anchor" id="dyld-process"></span>**Dyld 프로세스**

Dyld가 바이너리 내부에서 라이브러리를 로드하는 방법은 다음을 살펴보세요:


{{#ref}}
macos-dyld-process.md
{{#endref}}

함께 참고하세요: [Reflective Mach-O 로딩](../reflective-mach-o-loading.md).

## **DYLD_INSERT_LIBRARIES**

이는 Linux의 [**LD_PRELOAD**](../../../../linux-hardening/linux-basics/linux-privilege-escalation/index.html#ld_preload)와 비슷합니다. 실행할 프로세스에 특정 경로의 라이브러리를 로드하도록 지정할 수 있습니다(환경 변수가 활성화된 경우)<sup>[[4]](#references)</sup>

이 기법은 **ASEP 기법으로도 사용** 할 수 있습니다. 설치된 모든 애플리케이션에는 `LSEnvironmental`라는 키를 사용해 **환경 변수를 할당** 할 수 있는 "Info.plist"라는 plist가 있기 때문입니다.

> [!TIP]
> 2012년부터 **Apple은** **`DYLD_INSERT_LIBRARIES`의** 효력을 대폭 제한했습니다. 다음 중 하나라도 해당하면 프로세스는 **제한된 상태** 로 간주되며, 이때 `dyld`는 환경에서 모든 `DYLD_*` 변수를 삭제합니다.
>
> - 바이너리가 `setuid/setgid`인 경우
> - Mach-O에 **`__RESTRICT/__restrict`** 섹션이 있는 경우
> - 바이너리가 hardened runtime으로 서명되어 있고 AMFI가 "path/print variables" 권한을 부여하지 않은 경우, 즉 [`com.apple.security.cs.allow-dyld-environment-variables`](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables)<sup>[[3]](#references)</sup>가 없는 경우
>   - 다음 명령으로 바이너리의 **entitlements** 를 확인하세요: `codesign -dv --entitlements :- </path/to/bin>`
>
> 현재 `dyld`에서는 더 이상 `dyld`만으로 이를 결정하지 않습니다. `ProcessConfig::Security::Security()`가 `amfi_check_dyld_policy_self()`를 통해 **AMFI** 에 확인한 뒤 `pruneEnvVars()`를 호출합니다. 정확한 코드 흐름은 아래 [`DYLD_*` 환경 변수 제거](#prune-dyld_-env-variables)에서 단계별로 설명합니다.

### <span class="translation-source-anchor" id="library-validation"></span>라이브러리 검증

바이너리가 **`DYLD_INSERT_LIBRARIES`** 환경 변수를 허용하더라도, 라이브러리의 서명을 검증한다면 사용자 지정 라이브러리는 로드하지 않습니다.

사용자 지정 라이브러리를 로드하려면 바이너리에 **다음 entitlements 중 하나** 가 있어야 합니다:

- [`com.apple.security.cs.disable-library-validation`](../../macos-security-protections/macos-dangerous-entitlements.md#com.apple.security.cs.disable-library-validation)
- [`com.apple.private.security.clear-library-validation`](../../macos-security-protections/macos-dangerous-entitlements.md#com.apple.private.security.clear-library-validation)

또는 바이너리에 **hardened runtime flag** 나 **library validation flag** 가 **없어야** 합니다.

바이너리에 **hardened runtime** 이 있는지는 다음 명령으로 확인할 수 있습니다. `codesign --display --verbose <bin>` flag runtime을 확인하는 위치는 **`CodeDirectory`** 예: **`CodeDirectory v=20500 size=767 flags=0x10000(runtime) hashes=13+7 location=embedded`**

라이브러리가 **바이너리와 동일한 인증서로 서명되어 있다면** 로드할 수도 있습니다.

이를 (악)용하는 예시와 제한 사항은 다음에서 확인하세요:


{{#ref}}
macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

## Dylib Hijacking

> [!CAUTION]
> Dylib hijacking 공격을 수행할 때는 **앞서 설명한 Library Validation 제한도 적용된다는 점을 기억하세요**.

Windows에서와 마찬가지로 macOS에서도 **dylib를 hijack** 하여 **애플리케이션이 임의의 코드를 실행하도록** 만들 수 있습니다. 일반 사용자 계정에서는 이것이 불가능할 수 있습니다. 왜냐하면 an 내부에 쓰기 `.app` 라이브러리를 하이재킹하기 위한 bundle에는 TCC 권한이 필요할 수 있습니다.\
하지만 **macOS** 애플리케이션이 라이브러리를 **로드하는** 방식은 Windows보다 **더 제한적입니다**. 악성코드 개발자는 여전히 이 기법을 **은밀한 활동** 에 사용할 수 있지만, 이를 악용해 권한을 상승시킬 가능성은 훨씬 낮습니다.

우선, **MacOS 바이너리가 로드할 라이브러리의 전체 경로를 지정하는 경우** 가 **더 흔합니다**. 둘째, **MacOS는 라이브러리를 찾을 때** **$PATH** 에 있는 폴더를 검색하지 않습니다.

이 기능과 관련된 **코드** 의 **핵심** 부분은 **`ImageLoader::recursiveLoadLibraries`** 안에 `ImageLoader.cpp`.

macho 바이너리가 라이브러리를 로드하는 데 사용할 수 있는 **4가지 서로 다른 헤더 명령** 이 있습니다:

- **`LC_LOAD_DYLIB`** 명령은 dylib를 로드하는 일반적인 명령입니다.
- **`LC_LOAD_WEAK_DYLIB`** 명령은 이전 명령처럼 작동하지만, dylib을 찾지 못해도 오류 없이 실행이 계속됩니다.
- **`LC_REEXPORT_DYLIB`** 명령은 다른 라이브러리의 심볼을 프록시하거나 다시 내보냅니다.
- **`LC_LOAD_UPWARD_DYLIB`** 명령은 두 라이브러리가 서로 의존할 때 사용됩니다(이를 _상향 의존성_ 이라고 합니다).

하지만 **dylib 하이재킹에는 2가지 유형** 이 있습니다:

- **누락된 약한 연결 라이브러리**: 이는 애플리케이션이 **LC_LOAD_WEAK_DYLIB** 으로 설정되어 있지만 존재하지 않는 라이브러리를 로드하려고 한다는 뜻입니다. 따라서 **공격자가 예상 경로에 dylib을 배치하면 해당 dylib이 로드됩니다**.
  - 연결이 "약한" 경우 라이브러리를 찾지 못해도 애플리케이션은 계속 실행됩니다.
  - 이와 **관련된 코드** 는 다음 함수에 있습니다 `ImageLoaderMachO::doGetDependentLibraries` 의 `ImageLoaderMachO.cpp` 어디 `lib->required` 에 불과하다 `false` 언제 `LC_LOAD_WEAK_DYLIB` 참입니다.
  - **약하게 링크된 라이브러리 찾기**: 바이너리에서 다음을 사용합니다(뒤에 하이재킹 라이브러리를 만드는 방법에 대한 예제가 나옵니다):
    - ```bash
      otool -l </path/to/bin> | grep LC_LOAD_WEAK_DYLIB -A 5 cmd LC_LOAD_WEAK_DYLIB
      cmdsize 56
      name /var/tmp/lib/libUtl.1.dylib (offset 24)
      time stamp 2 Wed Jun 21 12:23:31 1969
      current version 1.0.0
      compatibility version 1.0.0
      ```
- **@rpath로 구성됨**: Mach-O 바이너리에는 다음 명령이 있을 수 있습니다 **`LC_RPATH`** 그리고 **`LC_LOAD_DYLIB`**. 해당 명령의 **값** 에 따라 **라이브러리** 가 **로드** 되는 위치는 **서로 다른 디렉터리** 입니다.
  - **`LC_RPATH`** 에는 바이너리가 라이브러리를 로드하는 데 사용하는 일부 폴더의 경로가 포함되어 있습니다.
  - **`LC_LOAD_DYLIB`** 로드할 특정 라이브러리의 경로를 포함합니다. 이러한 경로에는 **`@rpath`**, 이는 **대체되며** 대체에 사용되는 값은 **`LC_RPATH`**. 경로가 여러 개 있는 경우 **`LC_RPATH`** 모두 로드할 라이브러리를 검색하는 데 사용됩니다. 예:
    - 다음과 같은 경우 **`LC_LOAD_DYLIB`** 포함합니다 `@rpath/library.dylib` 그리고 **`LC_RPATH`** 포함한다 `/application/app.app/Contents/Framework/v1/` 그리고 `/application/app.app/Contents/Framework/v2/`. 두 폴더 모두 로드하는 데 사용됩니다 `library.dylib`. 라이브러리가 해당 위치에 존재하지 않는다면 `[...]/v1/` 그리고 공격자는 그곳에 이를 배치하여 라이브러리가 다음 위치에서 로드되는 과정을 가로챌 수 있습니다 `[...]/v2/` 경로의 순서가 **`LC_LOAD_DYLIB`** 가 뒤따릅니다.
  - 바이너리에서 **rpath 경로와 라이브러리 찾기**: `otool -l </path/to/binary> | grep -E "LC_RPATH|LC_LOAD_DYLIB" -A 5`

> [!NOTE] > **`@executable_path`**: **경로** 는 **기본 실행 파일** 이 들어 있는 디렉터리를 가리킵니다.
>
> **`@loader_path`**: load command가 포함된 **Mach-O 바이너리** 가 있는 **디렉터리** 의 **경로** 입니다.
>
> - 실행 파일에서 **`@loader_path`는** 사실상 **`@executable_path`와** **동일합니다**.
> - **dylib** 에서 사용될 때, **`@loader_path`** 는 **dylib** 의 **경로** 를 지정합니다.

이 기능을 악용해 **권한을 상승시키는** 방법은 **root** 가 **실행하는** **애플리케이션** 이 **드물게** **공격자에게 쓰기 권한이 있는 폴더에서 라이브러리를 찾는** 드문 경우에 가능합니다.

> [!TIP]
> 애플리케이션에서 **누락된 라이브러리** 를 찾는 데 유용한 **스캐너** 는 [**Dylib Hijack Scanner**](https://objective-see.com/products/dhs.html) 또는 [**CLI 버전**](https://github.com/pandazheng/DylibHijack).\
> 이 기법에 관한 **기술적 세부 사항이 담긴 보고서** 는 [**여기** 에서 볼 수 있습니다.](https://www.virusbulletin.com/virusbulletin/2015/03/dylib-hijacking-os-x).

**예시**


{{#ref}}
macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

## <span class="translation-source-anchor" id="dlopen-hijacking"></span>Dlopen 하이재킹

> [!CAUTION]
> Dlopen 하이재킹 공격을 수행할 때는 **앞서 설명한 Library Validation 제한도 적용된다는 점** 을 기억하세요.

다음에서 **`man dlopen`**:

- 경로에 **슬래시 문자가 포함되지 않은 경우**(즉, 경로가 파일 이름만으로 이루어진 경우) **dlopen()은 검색을 수행합니다**. 실행 시 **`$DYLD_LIBRARY_PATH`** 이 설정되어 있었다면, dyld는 먼저 **해당 디렉터리** 를 탐색합니다. 다음으로, 호출하는 mach-o 파일이나 주 실행 파일에 **`LC_RPATH`** 이 지정되어 있다면 dyld는 **해당 디렉터리들** 을 탐색합니다. 그다음, 프로세스가 **unrestricted** 상태라면 dyld는 **현재 작업 디렉터리** 를 검색합니다. 마지막으로, 오래된 바이너리에 대해서는 dyld가 몇 가지 대체 경로를 시도합니다. 실행 시 **`$DYLD_FALLBACK_LIBRARY_PATH`** 가 설정되어 있었다면 dyld는 **해당 디렉터리들** 을 검색합니다. 그렇지 않으면 dyld는 **`/usr/local/lib/`** 을 탐색하고(프로세스가 unrestricted 상태인 경우), 이어서 **`/usr/lib/`** 를 탐색합니다(이 정보는 **`man dlopen`** 에서 가져왔습니다).
  1. `$DYLD_LIBRARY_PATH`
  2. `LC_RPATH`
  3. `CWD`(unrestricted 상태인 경우)
  4. `$DYLD_FALLBACK_LIBRARY_PATH`
  5. `/usr/local/lib/` (unrestricted 상태인 경우)
  6. `/usr/lib/`

> [!CAUTION]
> 이름에 슬래시가 없다면 하이재킹하는 방법은 두 가지입니다:
>
> - **`LC_RPATH`** 중 하나라도 **쓰기 가능한 경우**(하지만 서명이 검사되므로, 이 방법을 사용하려면 바이너리도 unrestricted 상태여야 합니다)
> - 바이너리가 **unrestricted** 상태여서 CWD에서 무언가를 로드할 수 있는 경우(또는 앞서 언급한 환경 변수 중 하나를 악용하는 경우)

- 경로가 **프레임워크 경로처럼 보이는 경우**(예: `/stuff/foo.framework/foo`), 실행 시 **`$DYLD_FRAMEWORK_PATH`** 가 설정되어 있었다면 dyld는 먼저 해당 디렉터리에서 **프레임워크 부분 경로**(예: `foo.framework/foo`)를 찾습니다. 다음으로 dyld는 **제공된 경로를 그대로** 시도합니다(상대 경로에는 현재 작업 디렉터리를 사용합니다). 마지막으로, 오래된 바이너리에 대해서는 dyld가 몇 가지 대체 경로를 시도합니다. 실행 시 **`$DYLD_FALLBACK_FRAMEWORK_PATH`** 가 설정되어 있었다면 dyld는 해당 디렉터리들을 검색합니다. 그렇지 않으면 **`/Library/Frameworks`** 을 검색하고(macOS에서 프로세스가 unrestricted 상태인 경우), 이어서 **`/System/Library/Frameworks`** 을 검색합니다.
  1. `$DYLD_FRAMEWORK_PATH`
  2. 제공된 경로(상대 경로인 경우 unrestricted 상태라면 현재 작업 디렉터리를 사용)
  3. `$DYLD_FALLBACK_FRAMEWORK_PATH`
  4. `/Library/Frameworks` (unrestricted 상태인 경우)
  5. `/System/Library/Frameworks`

> [!CAUTION]
> 프레임워크 경로라면 하이재킹하는 방법은 다음과 같습니다:
>
> - 프로세스가 **unrestricted** 상태인 경우, 앞서 언급한 환경 변수를 이용해 **CWD에서 시작하는 상대 경로** 를 악용합니다(문서에는 명시되어 있지 않지만, 프로세스가 restricted 상태이면 DYLD\_\* 환경 변수가 제거됩니다).

- 경로에 **슬래시가 포함되어 있지만 프레임워크 경로는 아닌 경우**(즉, dylib의 전체 경로나 부분 경로인 경우), dlopen()은 먼저 설정되어 있다면 **`$DYLD_LIBRARY_PATH`** 에서 찾습니다(경로의 마지막 구성 요소를 사용). 다음으로 dyld는 **제공된 경로를 시도합니다**(상대 경로에는 현재 작업 디렉터리를 사용하지만, 이는 제한되지 않은 프로세스에만 해당합니다). 마지막으로 오래된 바이너리의 경우 dyld는 대체 경로를 시도합니다. **`$DYLD_FALLBACK_LIBRARY_PATH`** 이 시작 시 설정되어 있었다면 dyld는 해당 디렉터리에서 검색합니다. 그렇지 않으면 dyld는 **`/usr/local/lib/`** 에서 검색하고(프로세스가 제한되지 않은 경우), 이어서 **`/usr/lib/`** 에서 검색합니다.
  1. `$DYLD_LIBRARY_PATH`
  2. 제공된 경로(제한되지 않은 경우 상대 경로에는 현재 작업 디렉터리를 사용)
  3. `$DYLD_FALLBACK_LIBRARY_PATH`
  4. `/usr/local/lib/`(제한되지 않은 경우)
  5. `/usr/lib/`

> [!CAUTION]
> 이름에 슬래시가 있지만 프레임워크가 아닌 경우, 이를 하이재킹하는 방법은 다음과 같습니다.
>
> - 바이너리가 **제한되지 않은 경우**, CWD 또는 `/usr/local/lib`에서 무언가를 로드할 수 있습니다(또는 앞서 언급한 환경 변수 중 하나를 악용할 수 있습니다).

> [!TIP]
> 참고: **dlopen 검색을 제어하는** 구성 파일은 **없습니다**.
>
> 참고: 주 실행 파일이 **set\[ug]id 바이너리이거나 entitlement가 포함된 코드 서명이 되어 있다면**, **모든 환경 변수가 무시되며**, 전체 경로만 사용할 수 있습니다(자세한 내용은 [DYLD_INSERT_LIBRARIES 제한 사항 확인](macos-dyld-hijacking-and-dyld_insert_libraries.md#check-dyld_insert_librery-restrictions)).
>
> 참고: Apple 플랫폼은 32비트와 64비트 라이브러리를 결합하기 위해 "universal" 파일을 사용합니다. 따라서 **32비트와 64비트 검색 경로가 따로 존재하지 않습니다**.
>
> 참고: Apple 플랫폼에서는 대부분의 OS dylib가 **dyld 캐시에 통합되어** 디스크에 존재하지 않습니다. 따라서 OS dylib의 존재 여부를 미리 확인하기 위해 **`stat()`** 을 호출해도 **작동하지 않습니다**. 하지만 **`dlopen_preflight()`** 은 호환되는 mach-o 파일을 찾을 때 **`dlopen()`** 와 동일한 단계를 사용합니다.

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

컴파일하고 실행하면 **각 라이브러리를 찾으려다 실패한 위치** 를 확인할 수 있습니다. 또한 **FS 로그를 필터링** 할 수도 있습니다:

```bash
sudo fs_usage | grep "dlopentest"
```

## <span class="translation-source-anchor" id="relative-path-hijacking"></span>상대 경로 하이재킹

**권한 있는 바이너리/앱**(SUID 또는 강력한 entitlement가 있는 바이너리 등)이 **상대 경로로 라이브러리를 로드** 하고(예: `@executable_path` 또는 `@loader_path` 사용) **Library Validation이 비활성화되어 있다면**, 공격자가 **상대 경로로 로드되는 라이브러리를 수정** 할 수 있는 위치로 바이너리를 옮긴 뒤 이를 악용해 해당 프로세스에 코드를 주입할 수 있습니다.

## <span class="translation-source-anchor" id="prune-dyld_-env-variables"></span>`DYLD_*` 환경 변수 제거

이전 `dyld` 릴리스(`dyld2.cpp`)에서는 `issetugid()`, `hasRestrictedSegment()` 및 `csops(CS_OPS_STATUS)`을 사용해 프로세스 내부에서 이 결정을 내렸습니다. **현재 `dyld`에서는 이 결정이 AMFI에 위임되며**, 관련 코드는 `ProcessConfig::Security::Security()`에 있고, 이는 `dyld/DyldProcessConfig.cpp` 내부에 있습니다:<sup>[[1]](#references)</sup>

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

여기서 주목할 점은 두 가지입니다.

- 프루닝은 **macOS / Mac Catalyst / DriverKit** 에서만 발생하며, AMFI가 `allowEnvVarsPrint`, `allowEnvVarsPath`, `allowEnvVarsSharedCache` 중 **어느 것도** 허용하지 않은 경우에만 발생합니다.
- AMFI 쿼리에는 실행 파일 자체의 속성이 전달됩니다:

```cpp
uint64_t amfiFlags = sys.amfiFlags(proc.mainExecutableHdr->isRestricted(),
                                   proc.mainExecutableHdr->isFairPlayEncrypted(fpTextOffset, fpSize));
```

여기서 `isRestricted()`은 문자 그대로 `__RESTRICT` 세그먼트 검사(`mach_o/UnsafeHeader.cpp`)를 뜻합니다:<sup>[[2]](#references)</sup>

```cpp
bool UnsafeHeader::isRestricted() const
{
    return this->hasSection("__RESTRICT", "__restrict");
}
```

`pruneEnvVars()`은 그런 다음 이름이 `DYLD_`로 시작하는 변수를 **모두** 제거하고 `apple[]` 매개변수를 아래로 밀어, 제한된 프로세스의 자식 프로세스도 해당 변수를 상속받지 않도록 합니다:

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
> 실제로는 **`DYLD_*`는 프로세스가 제한되면 제거됩니다** — setuid/setgid, `__RESTRICT/__restrict` 섹션, 또는 AMFI가 경로/출력 플래그 부여를 거부하는 강화된 런타임/권한이 부여된 바이너리가 이에 해당합니다. 반면 프로세스에 **라이브러리 검증** (`CS_REQUIRE_LV`)만 적용된다면 변수는 유지되지만, 삽입하는 dylib는 **동일한 Team ID**(또는 Apple)로 서명되어 있어야 합니다. 따라서 실제로 코드를 주입하려면 라이브러리 검증을 비활성화하는 entitlement 중 하나가 필요합니다.

이제 AMFI가 판단하므로, 특정 바이너리에 어떤 플래그가 부여될지 가장 빨리 알아보려면 `dyld` 자체보다 AMFI가 판단 근거로 삼는 항목 — entitlement와 서명 플래그 — 을 확인해야 합니다:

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

### <span class="translation-source-anchor" id="section-__restrict-with-segment-__restrict"></span>섹션 `__RESTRICT` 및 세그먼트 `__restrict`

```bash
gcc -sectcreate __RESTRICT __restrict /dev/null hello.c -o hello-restrict
DYLD_INSERT_LIBRARIES=inject.dylib ./hello-restrict
```

### <span class="translation-source-anchor" id="hardened-runtime"></span>강화된 런타임

Keychain에서 새 인증서를 만들고 이를 사용하여 바이너리에 서명합니다:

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
> **`0x0(none)`** 플래그로 서명된 바이너리라도 실행 시 **`CS_RESTRICT`** 플래그가 동적으로 부여될 수 있으므로, 해당 바이너리에서는 이 기법이 작동하지 않습니다.
>
> 프로세스에 이 플래그가 있는지는 다음과 같이 확인할 수 있습니다([**csops는 여기**](https://github.com/axelexic/CSOps)]에서 확인):
>
> ```bash
> csops -status <pid>
> ```
>
> 그런 다음 플래그 0x800이 활성화되어 있는지 확인합니다.

## <span class="translation-source-anchor" id="참고-자료"></span>References

- [1] [dyld — `dyld/DyldProcessConfig.cpp` (`ProcessConfig::Security`, `getAMFI`, `pruneEnvVars`)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/DyldProcessConfig.cpp)
- [2] [dyld — `mach_o/UnsafeHeader.cpp` (`isRestricted()` / `__RESTRICT` 검사)](https://github.com/apple-oss-distributions/dyld/blob/main/mach_o/UnsafeHeader.cpp)
- [3] [Apple Developer — `com.apple.security.cs.allow-dyld-environment-variables`](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables)
- [4] [dyld — `dyld/dyldMain.cpp` (프로세스 시작 및 라이브러리 삽입)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/dyldMain.cpp)

{{#include ../../../../banners/hacktricks-training.md}}
