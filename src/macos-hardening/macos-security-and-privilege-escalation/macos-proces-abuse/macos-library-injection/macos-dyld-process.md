# <span class="translation-source-anchor" id="macos-dyld-process"></span>macOS Dyld 프로세스

{{#include ../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>기본 정보

Mach-O 바이너리의 실제 **진입점**은 동적 링커이며, `LC_LOAD_DYLINKER`에 정의되어 있고 보통 `/usr/lib/dyld`입니다.<sup>[[3]](#references)</sup>

이 링커는 실행 파일에 필요한 모든 라이브러리를 찾아 메모리에 매핑하고, 지연 로드되지 않는 모든 라이브러리를 링크해야 합니다. 이 과정이 끝나야 바이너리의 진입점이 실행됩니다.

물론 **`dyld`** 자체에는 종속성이 없습니다(syscall과 libSystem 일부를 사용합니다).

> [!CAUTION]
> 이 링커에 취약점이 있다면, 어떤 바이너리(높은 권한을 가진 바이너리까지 포함)를 실행하기 전에 먼저 실행되므로 **권한 상승**이 가능할 수 있습니다.

### <span class="translation-source-anchor" id="flow"></span>흐름

Dyld는 **`dyldboostrap::start`** 에서 로드되며, 이 함수는 **스택 카나리**와 같은 항목도 로드합니다. 이는 이 함수의 **`apple`** 인자 벡터에 이 값과 기타 **민감한** **값**이 전달되기 때문입니다.<sup>[[1]](#references)</sup>

Dyld의 진입점인 **`dyls::_main()`** 의 첫 작업은 `configureProcessRestrictions()`를 실행하는 것입니다. 이 함수는 보통 다음에 설명된 **`DYLD_*`** 환경 변수를 제한합니다.<sup>[[2]](#references)</sup>


{{#ref}}
./
{{#endref}}

그런 다음 중요한 시스템 라이브러리를 미리 링크한 dyld 공유 캐시를 매핑하고, 바이너리가 의존하는 라이브러리를 매핑합니다. 필요한 라이브러리가 모두 로드될 때까지 이 과정을 재귀적으로 계속합니다. 따라서 로드 순서는 다음과 같습니다.

1. 허용된 경우 `DYLD_INSERT_LIBRARIES`로 삽입된 라이브러리를 먼저 로드합니다.
2. 그런 다음 공유 캐시에 포함된 라이브러리를 로드합니다.
3. 그런 다음 가져온 라이브러리를 로드합니다.
   1. 그런 다음 라이브러리를 재귀적으로 계속 가져옵니다.

모든 라이브러리가 로드되면 해당 라이브러리의 **초기화 함수**가 실행됩니다. 초기화 함수는 `LC_ROUTINES[_64]`에 정의된 **`__attribute__((constructor))`** (현재는 사용 중단됨)으로 작성하거나, `S_MOD_INIT_FUNC_POINTERS` 플래그가 지정된 섹션(보통 **`__DATA.__MOD_INIT_FUNC`**)의 포인터로 지정합니다.

종료 함수는 **`__attribute__((destructor))`** 로 작성하며, `S_MOD_TERM_FUNC_POINTERS` 플래그가 지정된 섹션(**`__DATA.__mod_term_func`**)에 위치합니다.

함께 보기: [Mach-O 리플렉티브 로딩](../reflective-mach-o-loading.md).

### <span class="translation-source-anchor" id="stubs"></span>스텁

macOS의 모든 바이너리는 동적으로 링크됩니다. 따라서 바이너리에는 여러 머신과 컨텍스트에서 올바른 코드로 점프할 수 있게 해 주는 스텁 섹션이 포함됩니다. 바이너리가 실행될 때 이러한 주소(적어도 지연 로드되지 않는 주소)를 확인하는 역할을 하는 것은 dyld입니다.

바이너리의 스텁 섹션에는 다음과 같은 것들이 있습니다.

- **`__TEXT.__[auth_]stubs`**: `__DATA` 섹션의 포인터
- **`__TEXT.__stub_helper`**: 호출할 함수에 대한 정보를 사용해 동적 링크를 수행하는 작은 코드
- **`__DATA.__[auth_]got`**: 전역 오프셋 테이블(Global Offset Table, 해결된 경우 가져온 함수의 주소를 저장하며, `S_NON_LAZY_SYMBOL_POINTERS` 플래그로 표시되어 로드 시점에 바인딩됨)
- **`__DATA.__nl_symbol_ptr`**: 비지연 심볼 포인터( `S_NON_LAZY_SYMBOL_POINTERS` 플래그로 표시되어 로드 시점에 바인딩됨)
- **`__DATA.__la_symbol_ptr`**: 지연 심볼 포인터(처음 액세스할 때 바인딩됨)

> [!WARNING]
> 접두사 "auth\_"가 붙은 포인터는 프로세스 내 암호화 키 하나를 사용해 보호한다는 점(PAC)에 유의하세요. 또한 arm64 명령어 `BLRA[A/B]`를 사용해 포인터를 따라가기 전에 검증할 수 있습니다. 그리고 RET 주소 대신 RETA\[A/B]를 사용할 수 있습니다.\
> 실제로는, **`__TEXT.__auth_stubs`** 의 코드는 포인터를 인증하기 위해 요청된 함수를 호출할 때 **`bl`** 대신 **`braa`** 를 사용합니다.
>
> 또한 현재 dyld 버전은 **모든 것을 비지연 방식으로 로드**한다는 점에 유의하세요.

### <span class="translation-source-anchor" id="finding-lazy-symbols"></span>지연 심볼 찾기

```c
//gcc load.c -o load
#include <stdio.h>
int main (int argc, char **argv, char **envp, char **apple)
{
    printf("Hi\n");
}
```

흥미로운 디스어셈블리 부분:

```armasm
; objdump -d ./load
100003f7c: 90000000    	adrp	x0, 0x100003000 <_main+0x1c>
100003f80: 913e9000    	add	x0, x0, #4004
100003f84: 94000005    	bl	0x100003f98 <_printf+0x100003f98>
```

printf를 호출하기 위한 점프가 **`__TEXT.__stubs`** 로 향하는 것을 볼 수 있습니다:

```bash
objdump --section-headers ./load

./load:	file format mach-o arm64

Sections:
Idx Name          Size     VMA              Type
  0 __text        00000038 0000000100003f60 TEXT
  1 __stubs       0000000c 0000000100003f98 TEXT
  2 __cstring     00000004 0000000100003fa4 DATA
  3 __unwind_info 00000058 0000000100003fa8 DATA
  4 __got         00000008 0000000100004000 DATA
```

**`__stubs`** 섹션을 디스어셈블하면:

```bash
objdump -d --section=__stubs ./load

./load:	file format mach-o arm64

Disassembly of section __TEXT,__stubs:

0000000100003f98 <__stubs>:
100003f98: b0000010    	adrp	x16, 0x100004000 <__stubs+0x4>
100003f9c: f9400210    	ldr	x16, [x16]
100003fa0: d61f0200    	br	x16
```

**GOT의 주소로 점프**하는 것을 볼 수 있습니다. 이 경우에는 비지연 방식으로 해결되므로 printf 함수의 주소가 들어 있습니다.

다른 경우에는 GOT로 직접 점프하는 대신 **`__DATA.__la_symbol_ptr`** 로 점프할 수 있습니다. 이곳에서 로드하려는 함수를 나타내는 값을 불러온 다음, **`__TEXT.__stub_helper`** 로 점프합니다. 이 코드는 함수 번호와 주소를 매개변수로 받는 **`dyld_stub_binder`** 의 주소가 들어 있는 **`__DATA.__nl_symbol_ptr`** 로 점프합니다.\
바인더는 심볼을 해결하고 해당 **`__DATA.__la_symbol_ptr`** 슬롯을 업데이트합니다. 이후 호출에서는 스텁이 해결된 포인터를 사용하며, `__TEXT.__stub_helper`에서 포인터를 다시 쓰지는 않습니다.<sup>[[5]](#references)</sup>

> [!TIP]
> 그러나 현재 dyld 버전은 모든 것을 비지연 방식으로 로드한다는 점에 유의하세요.

#### <span class="translation-source-anchor" id="dyld-opcodes"></span>Dyld 연산 코드

마지막으로 **`dyld_stub_binder`** 는 지정된 함수를 찾아 해당 주소에 기록해 다시 검색하지 않도록 해야 합니다. 이를 위해 dyld 내부의 연산 코드(유한 상태 기계)를 사용합니다.

## <span class="translation-source-anchor" id="apple-argument-vector"></span>apple\[] 인수 벡터

macOS에서 main 함수는 실제로 인수 3개가 아닌 4개를 받습니다. 네 번째 인수는 apple이라고 하며, 각 항목은 `key=value` 형식입니다. 예를 들면 다음과 같습니다:

```c
// gcc apple.c -o apple
#include <stdio.h>
int main (int argc, char **argv, char **envp, char **apple)
{
    for (int i=0; apple[i]; i++)
        printf("%d: %s\n", i, apple[i])
}
```

Result:

```
0: executable_path=./a
1:
2:
3:
4: ptr_munge=
5: main_stack=
6: executable_file=0x1a01000012,0x5105b6a
7: dyld_file=0x1a01000012,0xfffffff0009834a
8: executable_cdhash=757a1b08ab1a79c50a66610f3adbca86dfd3199b
9: executable_boothash=f32448504e788a2c5935e372d22b7b18372aa5aa
10: arm64e_abi=os
11: th_port=
```

> [!TIP]
> 이 값들이 main 함수에 도달할 때쯤이면 민감한 정보는 이미 제거된 상태입니다. 그렇지 않으면 정보 유출이 발생했을 것입니다.

main에 진입하기 전에 디버깅하여 이러한 흥미로운 값들을 모두 확인할 수 있습니다:

<pre><code>lldb ./apple

<strong>(lldb) target create "./a"
</strong>Current executable set to '/tmp/a' (arm64).
(lldb) process launch -s
[..]

<strong>(lldb) mem read $sp
</strong>0x16fdff510: 00 00 00 00 01 00 00 00 01 00 00 00 00 00 00 00  ................
0x16fdff520: d8 f6 df 6f 01 00 00 00 00 00 00 00 00 00 00 00  ...o............

<strong>(lldb) x/55s 0x016fdff6d8
</strong>[...]
0x16fdffd6a: "TERM_PROGRAM=WarpTerminal"
0x16fdffd84: "WARP_USE_SSH_WRAPPER=1"
0x16fdffd9b: "WARP_IS_LOCAL_SHELL_SESSION=1"
0x16fdffdb9: "SDKROOT=/Applications/Xcode.app/Contents/Developer/Platforms/MacOSX.platform/Developer/SDKs/MacOSX14.4.sdk"
0x16fdffe24: "NVM_DIR=/Users/carlospolop/.nvm"
0x16fdffe44: "CONDA_CHANGEPS1=false"
0x16fdffe5a: ""
0x16fdffe5b: ""
0x16fdffe5c: ""
0x16fdffe5d: ""
0x16fdffe5e: ""
0x16fdffe5f: ""
0x16fdffe60: "pfz=0xffeaf0000"
0x16fdffe70: "stack_guard=0x8af2b510e6b800b5"
0x16fdffe8f: "malloc_entropy=0xf2349fbdea53f1e4,0x3fd85d7dcf817101"
0x16fdffec4: "ptr_munge=0x983e2eebd2f3e746"
0x16fdffee1: "main_stack=0x16fe00000,0x7fc000,0x16be00000,0x4000000"
0x16fdfff17: "executable_file=0x1a01000012,0x5105b6a"
0x16fdfff3e: "dyld_file=0x1a01000012,0xfffffff0009834a"
0x16fdfff67: "executable_cdhash=757a1b08ab1a79c50a66610f3adbca86dfd3199b"
0x16fdfffa2: "executable_boothash=f32448504e788a2c5935e372d22b7b18372aa5aa"
0x16fdfffdf: "arm64e_abi=os"
0x16fdfffed: "th_port=0x103"
0x16fdffffb: ""
</code></pre>

## dyld_all_image_infos

dyld 상태에 관한 정보를 담은 이 구조체는 [**소스 코드**](https://github.com/apple-oss-distributions/dyld/blob/dyld-852.2/include/mach-o/dyld_images.h)에서 확인할 수 있으며, 버전 정보와 dyld_image_info 배열 및 dyld_image_notifier에 대한 포인터, 프로세스가 공유 캐시에서 분리되었는지 여부, libSystem 초기화 함수가 호출되었는지 여부, dyld 자체 Mach 헤더에 대한 포인터, dyld 버전 문자열에 대한 포인터 등의 정보가 들어 있습니다...<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="dyld-env-variables"></span>dyld 환경 변수

### <span class="translation-source-anchor" id="debug-dyld"></span>dyld 디버깅

dyld가 무엇을 하는지 파악하는 데 도움이 되는 흥미로운 환경 변수:

- **DYLD_PRINT_LIBRARIES**

로드되는 각 라이브러리를 확인합니다:

```
DYLD_PRINT_LIBRARIES=1 ./apple
dyld[19948]: <9F848759-9AB8-3BD2-96A1-C069DC1FFD43> /private/tmp/a
dyld[19948]: <F0A54B2D-8751-35F1-A3CF-F1A02F842211> /usr/lib/libSystem.B.dylib
dyld[19948]: <C683623C-1FF6-3133-9E28-28672FDBA4D3> /usr/lib/system/libcache.dylib
dyld[19948]: <BFDF8F55-D3DC-3A92-B8A1-8EF165A56F1B> /usr/lib/system/libcommonCrypto.dylib
dyld[19948]: <B29A99B2-7ADE-3371-A774-B690BEC3C406> /usr/lib/system/libcompiler_rt.dylib
dyld[19948]: <65612C42-C5E4-3821-B71D-DDE620FB014C> /usr/lib/system/libcopyfile.dylib
dyld[19948]: <B3AC12C0-8ED6-35A2-86C6-0BFA55BFF333> /usr/lib/system/libcorecrypto.dylib
dyld[19948]: <8790BA20-19EC-3A36-8975-E34382D9747C> /usr/lib/system/libdispatch.dylib
dyld[19948]: <4BB77515-DBA8-3EDF-9AF7-3C9EAE959EA6> /usr/lib/system/libdyld.dylib
dyld[19948]: <F7CE9486-FFF5-3CB8-B26F-75811EF4283A> /usr/lib/system/libkeymgr.dylib
dyld[19948]: <1A7038EC-EE49-35AE-8A3C-C311083795FB> /usr/lib/system/libmacho.dylib
[...]
```

- **DYLD_PRINT_SEGMENTS**

각 라이브러리가 어떻게 로드되는지 확인합니다:

```
DYLD_PRINT_SEGMENTS=1 ./apple
dyld[21147]: re-using existing shared cache (/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_arm64e):
dyld[21147]:         0x181944000->0x1D5D4BFFF init=5, max=5 __TEXT
dyld[21147]:         0x1D5D4C000->0x1D5EC3FFF init=1, max=3 __DATA_CONST
dyld[21147]:         0x1D7EC4000->0x1D8E23FFF init=3, max=3 __DATA
dyld[21147]:         0x1D8E24000->0x1DCEBFFFF init=3, max=3 __AUTH
dyld[21147]:         0x1DCEC0000->0x1E22BFFFF init=1, max=3 __AUTH_CONST
dyld[21147]:         0x1E42C0000->0x1E5457FFF init=1, max=1 __LINKEDIT
dyld[21147]:         0x1E5458000->0x22D173FFF init=5, max=5 __TEXT
dyld[21147]:         0x22D174000->0x22D9E3FFF init=1, max=3 __DATA_CONST
dyld[21147]:         0x22F9E4000->0x230F87FFF init=3, max=3 __DATA
dyld[21147]:         0x230F88000->0x234EC3FFF init=3, max=3 __AUTH
dyld[21147]:         0x234EC4000->0x237573FFF init=1, max=3 __AUTH_CONST
dyld[21147]:         0x239574000->0x270BE3FFF init=1, max=1 __LINKEDIT
dyld[21147]: Kernel mapped /private/tmp/a
dyld[21147]:     __PAGEZERO (...) 0x000000904000->0x000101208000
dyld[21147]:         __TEXT (r.x) 0x000100904000->0x000100908000
dyld[21147]:   __DATA_CONST (rw.) 0x000100908000->0x00010090C000
dyld[21147]:     __LINKEDIT (r..) 0x00010090C000->0x000100910000
dyld[21147]: Using mapping in dyld cache for /usr/lib/libSystem.B.dylib
dyld[21147]:         __TEXT (r.x) 0x00018E59D000->0x00018E59F000
dyld[21147]:   __DATA_CONST (rw.) 0x0001D5DFDB98->0x0001D5DFDBA8
dyld[21147]:   __AUTH_CONST (rw.) 0x0001DDE015A8->0x0001DDE01878
dyld[21147]:         __AUTH (rw.) 0x0001D9688650->0x0001D9688658
dyld[21147]:         __DATA (rw.) 0x0001D808AD60->0x0001D808AD68
dyld[21147]:     __LINKEDIT (r..) 0x000239574000->0x000270BE4000
dyld[21147]: Using mapping in dyld cache for /usr/lib/system/libcache.dylib
dyld[21147]:         __TEXT (r.x) 0x00018E597000->0x00018E59D000
dyld[21147]:   __DATA_CONST (rw.) 0x0001D5DFDAF0->0x0001D5DFDB98
dyld[21147]:   __AUTH_CONST (rw.) 0x0001DDE014D0->0x0001DDE015A8
dyld[21147]:     __LINKEDIT (r..) 0x000239574000->0x000270BE4000
[...]
```

- **DYLD_PRINT_INITIALIZERS**

각 라이브러리의 초기화 함수가 실행될 때 출력합니다:

```
DYLD_PRINT_INITIALIZERS=1 ./apple
dyld[21623]: running initializer 0x18e59e5c0 in /usr/lib/libSystem.B.dylib
[...]
```

### <span class="translation-source-anchor" id="trace-runtime-library-resolution"></span>런타임 라이브러리 해석 추적

실행을 제어할 수 있다면, 대체 dylib를 배치하기 전에 `@rpath` 또는 약한 라이브러리 후보를 추적하세요. `DYLD_PRINT_SEARCHING`은 dyld가 검토한 경로를 보고하고, `DYLD_PRINT_LIBRARIES`는 실제로 로드된 이미지를 보여 줍니다. `DYLD_PRINT_LOADERS`는 `JustInTimeLoader`와 `PrebuiltLoader`를 구분하고 사전 빌드된 로더 집합이 사용되었는지 보고합니다.<sup>[[6]](#references)</sup>

```bash
DYLD_PRINT_SEARCHING=1 DYLD_PRINT_LOADERS=1 DYLD_PRINT_LIBRARIES=1 /path/to/binary 2>&1 | tee /tmp/dyld-search.log
```

실행 경로를 제공한 이미지를 나타내는 `LC_RPATH` 행을 찾은 다음, `possible path(...)` 후보가 `found: dylib-from-disk`, `found: dylib-from-cache`로 이어지는지 또는 거부되는지 비교하세요. 후보 경로가 있다고 해서 dylib가 로드되었다는 **뜻은 아닙니다** . 예상 라이브러리 앞에 있는, 사용 가능한 첫 번째 디스크 경로를 대상으로 쓰기 권한과 [라이브러리 검증 제한](./#library-validation)을 확인하세요.<sup>[[7]](#references)</sup>

사전 빌드된 로더는 전체 경로 검색을 다시 수행하지 않고 기록된 종속성 정보를 재사용할 수 있습니다. 따라서 검색 결과가 드물다고 해서 이미지에 종속성이 없다는 뜻은 아닙니다. `otool -l`로 로드 명령을 확인하고 라이브러리 목록과 비교하세요.<sup>[[8]](#references)</sup> 또한 이러한 진단을 사용하려면 dyld의 출력 변수 권한이 필요합니다. 따라서 보호된 대상은 진단을 완전히 무시할 수 있습니다.<sup>[[2]](#references)</sup> 실제 대체 라이브러리 적용 요건은 [Dylib 하이재킹](./#dylib-hijacking)을 참조하세요.

### <span class="translation-source-anchor" id="others"></span>기타

아래 스위치 중 일부는 이전 dyld 릴리스에만 해당합니다. 모든 변수가 여전히 작동한다고 가정하지 말고 대상 버전에서 지원되는지 확인하세요.<sup>[[2]](#references)[[9]](#references)</sup>

- `DYLD_BIND_AT_LAUNCH`: 지연 바인딩을 비지연 바인딩과 함께 해석합니다
- `DYLD_DISABLE_PREFETCH`: \_\_DATA 및 \_\_LINKEDIT 콘텐츠의 프리페치를 비활성화합니다
- `DYLD_FORCE_FLAT_NAMESPACE`: 단일 수준 바인딩
- `DYLD_[FRAMEWORK/LIBRARY]_PATH | DYLD_FALLBACK_[FRAMEWORK/LIBRARY]_PATH | DYLD_VERSIONED_[FRAMEWORK/LIBRARY]_PATH`: 해석 경로
- `DYLD_INSERT_LIBRARIES`: 특정 라이브러리 로드
- `DYLD_PRINT_TO_FILE`: dyld 디버그 정보를 파일에 기록
- `DYLD_PRINT_APIS`: libdyld API 호출 출력
- `DYLD_PRINT_APIS_APP`: 메인 프로그램이 수행한 libdyld API 호출 출력
- `DYLD_PRINT_BINDINGS`: 바인딩될 때 심볼 출력
- `DYLD_PRINT_WEAK_BINDINGS` (dyld2): 약한 심볼 바인딩 출력
- `DYLD_PRINT_CODE_SIGNATURES`: 코드 서명 등록 작업 출력
- `DYLD_PRINT_DOFS`: 로드될 때 D-Trace 객체 형식 섹션 출력
- `DYLD_PRINT_ENV`: dyld가 확인한 환경 변수 출력
- `DYLD_PRINT_INTERPOSING`: 인터포징 작업 출력
- `DYLD_PRINT_LIBRARIES`: 로드된 라이브러리 출력
- `DYLD_PRINT_OPTS`: 로드 옵션 출력
- `DYLD_PRINT_REBASINGS` (dyld2): 심볼 리베이싱 작업 출력
- `DYLD_PRINT_RPATHS` (dyld2): `@rpath` 확장 결과 출력
- `DYLD_PRINT_SEGMENTS`: Mach-O 세그먼트 매핑 출력
- `DYLD_PRINT_STATISTICS`: 타이밍 통계 출력
- `DYLD_PRINT_STATISTICS_DETAILS`: 자세한 타이밍 통계 출력
- `DYLD_PRINT_WARNINGS`: 경고 메시지 출력
- `DYLD_SHARED_CACHE_DIR`: 공유 라이브러리 캐시에 사용할 경로
- `DYLD_SHARED_REGION`: "사용", "비공개", "회피"
- `DYLD_USE_CLOSURES`: 클로저 활성화

다음과 같은 방법으로 더 많은 항목을 찾을 수 있습니다.

```bash
strings /usr/lib/dyld | grep "^DYLD_" | sort -u
```

또는 [https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz](https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz)에서 dyld 프로젝트를 다운로드한 뒤 폴더 안에서 다음을 실행합니다.

```bash
find . -type f | xargs grep strcmp| grep key,\ \" | cut -d'"' -f2 | sort -u
```



## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [dyld — `dyld/dyldMain.cpp` (프로세스 시작 경로)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/dyldMain.cpp)
- [2] [dyld — `dyld/DyldProcessConfig.cpp` (프로세스/보안 구성)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/DyldProcessConfig.cpp)
- [3] [XNU — `bsd/kern/kern_exec.c` (`execve`의 커널 측 처리, dyld 로드)](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/kern_exec.c)
- [4] [dyld — `include/mach-o/dyld_images.h` (`dyld_all_image_infos` 구조체)](https://github.com/apple-oss-distributions/dyld/blob/dyld-852.2/include/mach-o/dyld_images.h)
- [5] [fishhook — 지연 및 비지연 심볼 포인터 바인딩](https://github.com/meta/fishhook)
- [6] [dyld(1) — 동적 링커 진단](https://github.com/apple-oss-distributions/dyld/blob/main/doc/man/man1/dyld.1)
- [7] [dyld — 런타임 라이브러리 경로 검색](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/Loader.cpp)
- [8] [dyld4 — 사전 빌드 및 JIT 로더](https://github.com/apple-oss-distributions/dyld/blob/main/doc/dyld4.md)
- [9] [dyld2 — 레거시 진단 변수 이름](https://github.com/apple-oss-distributions/dyld/blob/dyld-852.2/src/dyld2.cpp)
{{#include ../../../../banners/hacktricks-training.md}}
