# <span class="translation-source-anchor" id="windows-mdl-mapped-user-buffer-double-fetch"></span>Windows MDL 매핑 사용자 버퍼 이중 페치

{{#include ../../banners/hacktricks-training.md}}

Windows 커널 드라이버는 호출자가 제공한 페이지의 데이터를 검증한 뒤, 같은 페이지를 가리키는 포인터를 보안에 민감한 API에 전달하면 이중 페치를 일으킵니다. 페이지를 잠그고 매핑해도 그 내용이 불변이 되지는 않습니다. `cldflt.sys`의 CVE-2025-55680은 이러한 패턴을 보여 줍니다. 드라이버는 Cloud Files 자리 표시자의 상대 이름을 검증한 다음에도 호출자의 변경 가능한 버퍼를 참조한 채 개체를 만들었습니다.<sup>[[1]](#references)[[3]](#references)</sup>

`CfCreatePlaceholders()`는 등록된 Cloud Files 동기화 루트 아래에 파일이나 디렉터리를 만듭니다. 취약한 경로에서는 검증 후 이름을 변경하면 권한이 높은 생성 작업이 해당 루트 바깥으로 리디렉션될 수 있었습니다.<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="why-locking-the-pages-did-not-lock-the-data"></span>페이지를 잠가도 데이터가 잠기지 않은 이유

취약한 `HsmpOpCreatePlaceholders()` 경로는 호출자의 페이로드를 위한 MDL을 할당하고, `ProbeForRead()`와 `MmProbeAndLockPages()`를 호출한 뒤 해당 페이지를 커널 가상 주소 공간에 매핑했습니다. MDL은 물리 페이지를 설명하고 잠가 상주 상태를 유지합니다. 하지만 해당 페이지의 바이트를 **스냅샷**으로 저장하지는 않습니다. 따라서 사용자 모드는 드라이버가 시스템 매핑을 통해 읽는 동안에도 같은 물리 메모리를 수정할 수 있습니다.<sup>[[1]](#references)[[3]](#references)</sup>

관련 요청 및 사용 경로는 다음과 같습니다.<sup>[[1]](#references)</sup>

1. `cldapi.dll`은 Cloud Files 제어 코드 `0x903BC`, 태그 `IO_REPARSE_TAG_CLOUD`(`0x9000001A`), 그리고 자리 표시자 생성 작업 `0xC0000001`을 전송했습니다.
2. 각 페이로드 레코드에는 상대 이름과 파일 ID에 대한 16비트 오프셋/길이 쌍이 들어 있었습니다. 고정 필드 대부분은 스택 레코드에 복사되었지만, 가변 길이 이름은 매핑된 사용자 페이지에 그대로 남아 있었습니다.
3. 드라이버는 UTF-16 이름을 검색해 백슬래시나 콜론이 있는지 확인하고, 있으면 거부했습니다.
4. 그런 다음 `UNICODE_STRING`을 구성했습니다. 이때 `Buffer`는 여전히 매핑된 페이로드를 가리켰으며, 이를 `OBJECT_ATTRIBUTES.ObjectName`에 할당했습니다.
5. `FltCreateFileEx2()`는 해당 포인터를 다시 읽었습니다. 따라서 동시 실행 중인 쓰기 작업은 검증 시 읽은 문자열과 파일 생성 시 읽은 문자열을 서로 다르게 만들 수 있었습니다.

두 번의 읽기가 모두 커널 가상 주소를 사용하더라도 이는 **이중 페치**입니다. 보안 경계는 드라이버가 어떤 가상 매핑을 역참조하는지가 아니라, 그 뒤에 있는 저장소에 따라 달라지기 때문입니다.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="cloud-files-race-layout"></span>Cloud Files 경쟁 조건 구성

공개된 익스플로잇 전략은 반복 요청, 변경 스레드, 정션을 사용해 이중 페치를 경로 리디렉션으로 이어지게 했습니다.<sup>[[1]](#references)</sup>

1. 공격자가 제어하는 디렉터리를 `CfRegisterSyncRoot()`로 등록하고, 그 아래에 보호된 대상을 가리키는 정션으로 `JUSTASTRING`을 만듭니다.
2. 유효한 단일 구성 요소 이름인 `JUSTASTRINGDnewfile.dll`을 사용해 공유 자리 표시자 레코드를 준비합니다.
3. 변경 스레드가 UTF-16 `D` 코드 단위를 `D`와 `\` 사이에서 번갈아 바꾸도록 합니다. 두 번째 형태는 `JUSTASTRING\newfile.dll`입니다.
4. 이와 동시에 작업자 스레드가 같은 페이로드를 참조하는 자리 표시자 생성 요청을 반복해서 제출하고, 모니터가 보호된 대상을 확인하도록 합니다.
5. 성공하는 반복에서는 구분자가 없는 형태를 검증한 뒤, 나중의 생성 작업이 `\`가 포함된 형태를 읽을 때 정션을 따라갑니다.

이 기본 수단으로 가능한 것은 보호된 파일이나 디렉터리를 생성하는 것뿐입니다. 이를 코드 실행으로 이어가려면 생성된 파일의 내용과 적절한 DLL 사이드 로딩 대상과 같은 권한 있는 소비자를 제어해야 합니다. 원본 분석에서는 이 마지막 유형의 체인을 사용했지만 로더, 페이로드 또는 완전한 독립형 익스플로잇은 공개하지 않았습니다.<sup>[[1]](#references)</sup>

Windows 경로 조회 경쟁 조건을 의도적으로 확대하는 보완 기법은 [개체 관리자 느린 경로를 통한 커널 경쟁 조건 악용](kernel-race-condition-object-manager-slowdown.md)을 참조하세요.

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [Exodus Intelligence - Microsoft Windows Cloud Files 미니필터 TOCTOU 권한 상승](https://blog.exodusintel.com/2025/10/20/microsoft-windows-cloud-files-minifilter-toctou-privilege-escalation/)
- [2] [Microsoft Learn - CfCreatePlaceholders 함수](https://learn.microsoft.com/en-us/windows/win32/api/cfapi/nf-cfapi-cfcreateplaceholders)
- [3] [Microsoft Learn - MmProbeAndLockPages 함수](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-mmprobeandlockpages)

{{#include ../../banners/hacktricks-training.md}}
