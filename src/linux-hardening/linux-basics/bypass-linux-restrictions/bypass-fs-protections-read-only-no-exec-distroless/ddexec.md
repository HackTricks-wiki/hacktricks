# DDexec / EverythingExec

{{#include ../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="context"></span>컨텍스트

Linux는 일반적으로 디스크나 메모리에 저장된 실행 파일에서 프로그램을 실행합니다. 실행 파일은 경로명이나 파일 디스크립터로 식별할 수 있으므로, 일반적인 파일 시스템 경로명이 항상 필요한 것은 아닙니다.<sup>[[2]](#references)</sup>

DDexec / EverythingExec는 **이미 실행 중인 프로세스**의 메모리를 사용합니다. [Linux 파일리스 실행](../../../post-exploitation/linux-fileless-execution.md) 페이지에서는 익명 파일 실행과 관련된 탐지 및 포렌식 수집을 다룹니다. [메모리 우회 개요](index.html#memory-bypasses)에는 MemExec 및 Memdlopen 링크도 있습니다.<sup>[[1]](#references)</sup>

이 기법을 사용하면 **읽기 전용, noexec, 파일 이름 허용 목록, 해시 허용 목록과 같은 일반적인 보호 기법을 우회**할 수 있습니다.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="dependencies"></span>종속 항목

최종 스크립트가 작동하려면 다음 도구가 필요하며, 공격 대상 시스템에서 사용할 수 있어야 합니다(기본적으로 어디서나 모두 찾을 수 있습니다).

```
dd
bash | zsh | ash (busybox)
head
tail
cut
grep
od
readlink
wc
tr
base64
```

## <span class="translation-source-anchor" id="the-technique"></span>기법

프로세스의 메모리를 임의로 수정할 수 있다면 해당 프로세스를 장악할 수 있습니다. 이를 통해 이미 존재하는 프로세스를 탈취하고 다른 프로그램으로 대체할 수 있습니다. 이는 `ptrace()` 시스템 호출을 사용하거나(시스템 호출을 실행할 수 있거나 시스템에서 gdb를 사용할 수 있어야 함), 좀 더 흥미롭게는 `/proc/$pid/mem`에 쓰는 방식으로 구현할 수 있습니다.<sup>[[1]](#references)</sup>

`/proc/$pid/mem` 파일은 프로세스의 전체 주소 공간과 일대일로 대응합니다(_예를 들어_ , x86-64에서는 `0x0000000000000000`부터 `0x7ffffffffffff000`까지). 즉, 이 파일의 오프셋 `x`에서 읽거나 쓰는 것은 가상 주소 `x`의 내용을 읽거나 수정하는 것과 같습니다.

이제 해결해야 할 기본적인 문제는 네 가지입니다.

- 일반적으로 파일을 수정할 수 있는 것은 루트 사용자와 파일 소유자뿐입니다.
- ASLR.
- 프로그램의 주소 공간에 매핑되지 않은 주소를 읽거나 쓰려고 하면 I/O 오류가 발생합니다.

이 문제에는 완벽하지는 않지만 유용한 해결책이 있습니다.

- 대부분의 셸 인터프리터에서는 자식 프로세스가 상속할 파일 디스크립터를 만들 수 있습니다. 쓰기 권한이 있는 셸의 `mem` 파일을 가리키는 fd를 만들면... 해당 fd를 사용하는 자식 프로세스가 셸의 메모리를 수정할 수 있습니다.
- ASLR도 문제가 되지 않습니다. 셸의 `maps` 파일이나 procfs의 다른 파일을 확인하면 프로세스 주소 공간에 관한 정보를 얻을 수 있습니다.
- 따라서 파일에서 `lseek()`를 호출해야 합니다. 셸에서는 악명 높은 `dd`를 사용하지 않고는 이 작업을 할 수 없습니다.

### <span class="translation-source-anchor" id="in-more-detail"></span>자세히 살펴보기

단계는 비교적 간단하며 이해하는 데 특별한 전문 지식이 필요하지 않습니다.<sup>[[1]](#references)</sup>

- 실행하려는 바이너리와 로더를 분석해 필요한 매핑을 확인합니다. 그런 다음 커널이 `execve()`를 호출할 때마다 수행하는 것과 대체로 동일한 단계를 수행할 "셸" 코드를 작성합니다:
  - 해당 매핑을 생성합니다.
  - 바이너리를 해당 매핑에 읽어들입니다.
  - 권한을 설정합니다.
  - 마지막으로 프로그램 인수로 스택을 초기화하고 보조 벡터(로더에 필요함)를 배치합니다.
  - 로더로 이동해 나머지 작업(프로그램에 필요한 라이브러리 로드)을 맡깁니다.
- `syscall` 파일에서 프로세스가 실행 중인 시스템 호출이 끝난 뒤 반환할 주소를 가져옵니다.
- 실행 가능한 해당 위치를 셸코드로 덮어씁니다(`mem`을 통해 쓰기 금지된 페이지를 수정할 수 있습니다).
- 실행하려는 프로그램을 프로세스의 표준 입력으로 전달합니다(해당 "셸"코드가 `read()`로 읽습니다).
- 이제 필요한 라이브러리를 프로그램에 로드하고 프로그램으로 이동하는 것은 로더에 달려 있습니다.

**다음에서 도구를 확인해 보세요** [**https://github.com/arget13/DDexec**](https://github.com/arget13/DDexec).<sup>[[1]](#references)</sup>

## EverythingExec

`dd`를 대체할 수 있는 방법은 여러 가지가 있습니다. 그중 `tail`은 현재 `mem` 파일을 대상으로 `lseek()`를 수행하는 기본 프로그램입니다(`dd`를 사용한 유일한 목적이었습니다). 대안은 다음과 같습니다:<sup>[[1]](#references)</sup>

```bash
tail
hexdump
cmp
xxd
```

`SEEKER` 변수를 설정하면 사용할 탐색기를 바꿀 수 있습니다. _예:_

```bash
SEEKER=cmp bash ddexec.sh ls -l <<< $(base64 -w0 /bin/ls)
```

스크립트에 구현되지 않은 다른 유효한 탐색기를 찾았다면 `SEEKER_ARGS` 변수를 설정해 사용할 수 있습니다:

```bash
SEEKER=xxd SEEKER_ARGS='-s $offset' zsh ddexec.sh ls -l <<< $(base64 -w0 /bin/ls)
```

EDR, 이건 차단하세요.

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [DDexec: Linux에서 파일 없이 은밀하게 바이너리 파일을 실행하는 기법](https://github.com/arget13/DDexec)
- [2] [execveat(2) — Linux 매뉴얼 페이지](https://manpages.debian.org/trixie/manpages-dev/execveat.2.en.html)

{{#include ../../../../banners/hacktricks-training.md}}
