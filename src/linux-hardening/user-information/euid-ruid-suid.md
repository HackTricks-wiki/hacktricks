# <span class="translation-source-anchor" id="euid-ruid-suid"></span>유효 사용자 ID(euid), 실제 사용자 ID(ruid), 저장된 사용자 ID(suid)

{{#include ../../banners/hacktricks-training.md}}

### <span class="translation-source-anchor" id="user-identification-variables"></span>사용자 식별 변수

- **`ruid`**: **실제 사용자 ID**는 프로세스를 시작한 사용자를 나타냅니다.<sup>[[1]](#references)</sup>
- **`euid`**: **유효 사용자 ID**라고도 하며, 시스템이 프로세스 권한을 확인하는 데 사용하는 사용자 식별 정보입니다. 일반적으로 `euid`는 `ruid`와 같지만, SetUID 바이너리를 실행하는 경우( set-user-ID 전환이 적용되는 경우 등)에는 예외입니다. 이때 `euid`는 파일 소유자의 ID를 취하므로 특정 작업 권한이 부여됩니다.<sup>[[1]](#references)[[5]](#references)</sup>
- **`suid`**: 이 **저장된 사용자 ID**는 높은 권한을 가진 프로세스(일반적으로 root로 실행)가 특정 작업을 위해 일시적으로 권한을 내려놓았다가 나중에 원래의 높은 권한을 되찾아야 할 때 중요한 역할을 합니다.<sup>[[1]](#references)</sup>

#### <span class="translation-source-anchor" id="important-note"></span>중요 참고 사항

권한이 없는 프로세스는 `euid`를 현재 `ruid`, `euid` 또는 `suid`와 일치하도록만 변경할 수 있습니다.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="understanding-setuid-functions"></span>set\*uid 함수 이해하기

- **`setuid`**: 처음 예상과 달리 `setuid`는 호출 프로세스의 `euid`를 설정합니다. 권한이 있는 프로세스의 경우 지정된 사용자로 `ruid`와 `suid`도 설정합니다. 모든 ID를 root로 설정하고 나면 `setuid`를 사용해 이전 ID를 되찾을 수 없습니다. 자세한 내용은 [setuid 매뉴얼 페이지](https://man7.org/linux/man-pages/man2/setuid.2.html)를 참조하세요.<sup>[[2]](#references)</sup>
- **`setreuid`** 및 **`setresuid`**: `setreuid`는 `ruid`와 `euid`를 변경하고, `setresuid`는 세 ID를 모두 변경합니다. 권한이 없는 프로세스에서 `setresuid`는 각 대상 값을 현재 `ruid`, `euid` 또는 `suid`로 제한합니다. `setreuid`는 `euid`를 해당 값으로 제한하고, `ruid`를 현재 `ruid` 또는 `euid`로 제한합니다. `CAP_SETUID`가 있는 프로세스는 각 호출에서 지원하는 ID에 임의의 값을 지정할 수 있습니다. 자세한 내용은 [setresuid 매뉴얼 페이지](https://man7.org/linux/man-pages/man2/setresuid.2.html)와 [setreuid 매뉴얼 페이지](https://man7.org/linux/man-pages/man2/setreuid.2.html)를 참조하세요.<sup>[[3]](#references)[[4]](#references)</sup>

이러한 기능은 보안 메커니즘이 아니라, 프로그램이 유효 사용자 ID를 변경해 다른 사용자의 ID를 취하는 경우처럼 의도된 작업 흐름을 지원하기 위한 것입니다.<sup>[[1]](#references)[[3]](#references)[[4]](#references)</sup>

특히 권한이 있는 상태에서 호출한 `setuid`는 세 ID를 모두 설정할 수 있지만, `setreuid`와 `setresuid`는 서로 다른 제어 기능을 제공합니다. 사용자 ID 전환을 이해하려면 이 함수들을 구분하는 것이 중요합니다.<sup>[[1]](#references)[[2]](#references)[[3]](#references)[[4]](#references)</sup>

### <span class="translation-source-anchor" id="program-execution-mechanisms-in-linux"></span>Linux의 프로그램 실행 메커니즘

#### <span class="translation-source-anchor" id="execve-system-call"></span>**`execve` 시스템 호출**

- **기능**: `execve`는 첫 번째 인수로 지정된 프로그램을 시작합니다. 인수용 `argv`와 환경용 `envp`, 두 개의 배열 인수를 받습니다.<sup>[[5]](#references)</sup>
- **동작**: 호출자의 메모리 공간은 유지하지만 스택, 힙, 데이터 세그먼트를 새로 고칩니다. 프로그램의 코드는 새 프로그램으로 대체됩니다.<sup>[[5]](#references)</sup>
- **사용자 ID 유지**:
  - `ruid`와 보조 그룹 ID는 변경되지 않습니다.<sup>[[5]](#references)</sup>
  - `euid`는 일반적으로 변경되지 않지만 새 프로그램에 SetUID 비트가 설정되어 있으면 변경될 수 있습니다.<sup>[[5]](#references)</sup>
  - `suid`는 실행 후 `euid`에서 갱신됩니다.<sup>[[5]](#references)</sup>
- **문서**: 자세한 내용은 [`execve` 매뉴얼 페이지](https://man7.org/linux/man-pages/man2/execve.2.html)에서 확인할 수 있습니다.<sup>[[5]](#references)</sup>

#### <span class="translation-source-anchor" id="system-function"></span>**`system` 함수**

- **기능**: `execve`와 달리 `system`은 `fork`를 사용해 자식 프로세스를 만들고, 해당 자식 프로세스에서 `execl`을 사용해 명령을 실행하는 것처럼 동작합니다.<sup>[[6]](#references)</sup>
- **명령 실행**: `sh`를 통해 다음과 같이 명령을 실행합니다: `execl("/bin/sh", "sh", "-c", command, (char *) NULL);`.<sup>[[6]](#references)</sup>
- **동작**: `execl`은 `exec` 계열 호출이므로 `execve`와 유사하게 동작하지만, 새 자식 프로세스의 맥락에서 실행됩니다.<sup>[[1]](#references)[[5]](#references)[[6]](#references)</sup>
- **문서**: 자세한 내용은 [`system` 매뉴얼 페이지](https://man7.org/linux/man-pages/man3/system.3.html)에서 확인할 수 있습니다.<sup>[[6]](#references)</sup>

#### <span class="translation-source-anchor" id="behavior-of-bash-and-sh-with-suid"></span>**SUID 사용 시 `bash`와 `sh`의 동작**

- **`bash`**:
  - `-p` 옵션을 제공하며, 이 옵션은 `euid`와 `ruid`를 처리하는 방식에 영향을 줍니다.<sup>[[7]](#references)</sup>
  - `-p` 옵션이 없으면 `bash`는 처음에 서로 다른 경우 `euid`를 `ruid`로 설정합니다.<sup>[[7]](#references)</sup>
  - `-p` 옵션을 사용하면 초기 `euid`가 유지됩니다.<sup>[[7]](#references)</sup>
  - 자세한 내용은 [`bash` 매뉴얼 페이지](https://linux.die.net/man/1/bash)에서 확인할 수 있습니다.<sup>[[7]](#references)</sup>
- **`sh`**:
  - POSIX `sh`에는 Bash 스타일의 권한 보존 옵션인 `-p`가 정의되어 있지 않습니다.<sup>[[8]](#references)</sup>
  - POSIX 옵션 목록에는 대화형 모드를 선택하는 `-i`가 포함되어 있으며, 실제 ID와 유효 ID가 다르면 이 옵션이 거부될 수 있습니다.<sup>[[8]](#references)</sup>
  - 자세한 내용은 [`sh` 매뉴얼 페이지](https://man7.org/linux/man-pages/man1/sh.1p.html)에서 확인할 수 있습니다.<sup>[[8]](#references)</sup>

작동 방식은 서로 다르지만 이러한 메커니즘은 프로그램 실행과 전환을 위한 다양한 옵션을 제공하며, 사용자 ID를 관리하고 유지하는 방식에도 각각 고유한 특징이 있습니다.

### <span class="translation-source-anchor" id="testing-user-id-behaviors-in-executions"></span>실행 시 사용자 ID 동작 테스트

예제는 https://0xdf.gitlab.io/2022/05/31/setuid-rabbithole.html#testing-on-jail,에서 가져왔습니다. 자세한 내용은 해당 자료를 확인하세요.<sup>[[1]](#references)</sup>

#### <span class="translation-source-anchor" id="case-1-using-setuid-with-system"></span>사례 1: `setuid`와 `system` 사용

**목표**: `system` 및 `bash`를 `sh`로 사용하는 경우 `setuid`의 효과를 이해합니다.

**C 코드**:

```c
#define _GNU_SOURCE
#include <stdlib.h>
#include <unistd.h>

int main(void) {
    setuid(1000);
    system("id");
    return 0;
}
```

**컴파일 및 권한:**

```bash
oxdf@hacky$ gcc a.c -o /mnt/nfsshare/a;
oxdf@hacky$ chmod 4755 /mnt/nfsshare/a
```

```bash
bash-4.2$ $ ./a
uid=99(nobody) gid=99(nobody) groups=99(nobody) context=system_u:system_r:unconfined_service_t:s0
```

**분석:**

- `ruid`와 `euid`는 각각 99(nobody)와 1000(frank)으로 시작합니다.
- 권한이 없는 이 컨텍스트에서 `setuid(1000)`를 호출해도 `ruid`는 99로, `euid`는 1000으로 유지됩니다.<sup>[[1]](#references)</sup>
- `system`은 sh에서 bash로 연결된 심볼릭 링크 때문에 `/bin/bash -c id`를 실행합니다.
- `bash`는 `-p` 옵션이 없으면 `euid`를 `ruid`와 일치하도록 조정하므로, 둘 다 99(nobody)가 됩니다.<sup>[[1]](#references)</sup>

#### <span class="translation-source-anchor" id="case-2-using-setreuid-with-system"></span>사례 2: system과 함께 setreuid 사용

**C 코드**:

```c
#define _GNU_SOURCE
#include <stdlib.h>
#include <unistd.h>

int main(void) {
    setreuid(1000, 1000);
    system("id");
    return 0;
}
```

**컴파일 및 권한:**

```bash
oxdf@hacky$ gcc b.c -o /mnt/nfsshare/b; chmod 4755 /mnt/nfsshare/b
```

**실행 및 결과:**

```bash
bash-4.2$ $ ./b
uid=1000(frank) gid=99(nobody) groups=99(nobody) context=system_u:system_r:unconfined_service_t:s0
```

**분석:**

- `setreuid`는 ruid와 euid를 모두 1000으로 설정합니다.
- `system`은 bash를 실행합니다. 두 사용자 ID가 같으므로 bash는 이를 유지하고, 결과적으로 frank의 권한으로 동작합니다.<sup>[[1]](#references)</sup>

#### <span class="translation-source-anchor" id="case-3-using-setuid-with-execve"></span>사례 3: execve와 함께 setuid 사용

목표: setuid와 execve 간의 상호작용 살펴보기.

```bash
#define _GNU_SOURCE
#include <stdlib.h>
#include <unistd.h>

int main(void) {
    setuid(1000);
    execve("/usr/bin/id", NULL, NULL);
    return 0;
}
```

**실행 및 결과:**

```bash
bash-4.2$ $ ./c
uid=99(nobody) gid=99(nobody) euid=1000(frank) groups=99(nobody) context=system_u:system_r:unconfined_service_t:s0
```

**분석:**

- `ruid`는 99로 유지되지만, setuid의 효과에 따라 euid는 1000으로 설정됩니다.<sup>[[1]](#references)</sup>

**C 코드 예제 2(bash 호출):**

```bash
#define _GNU_SOURCE
#include <stdlib.h>
#include <unistd.h>

int main(void) {
    setuid(1000);
    execve("/bin/bash", NULL, NULL);
    return 0;
}
```

**실행 및 결과:**

```bash
bash-4.2$ $ ./d
bash-4.2$ $ id
uid=99(nobody) gid=99(nobody) groups=99(nobody) context=system_u:system_r:unconfined_service_t:s0
```

**분석:**

- `euid`로 `setuid`가 1000으로 설정되더라도, `bash`는 `ruid` 옵션이 없으므로 euid를 `-p`(99)로 재설정합니다.<sup>[[1]](#references)</sup>

**C 코드 예제 3(bash -p 사용):**

```bash
#define _GNU_SOURCE
#include <stdlib.h>
#include <unistd.h>

int main(void) {
    char *const paramList[10] = {"/bin/bash", "-p", NULL};
    setuid(1000);
    execve(paramList[0], paramList, NULL);
    return 0;
}
```

**실행 및 결과:**

```bash
bash-4.2$ $ ./e
bash-4.2$ $ id
uid=99(nobody) gid=99(nobody) euid=1000(frank)
```

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [SetUID의 미궁 - 0xdf](https://0xdf.gitlab.io/2022/05/31/setuid-rabbithole.html#testing-on-jail)
- [2] [man7.org - setuid 매뉴얼 페이지](https://man7.org/linux/man-pages/man2/setuid.2.html)
- [3] [man7.org - setresuid 매뉴얼 페이지](https://man7.org/linux/man-pages/man2/setresuid.2.html)
- [4] [man7.org - setreuid 매뉴얼 페이지](https://man7.org/linux/man-pages/man2/setreuid.2.html)
- [5] [man7.org - execve 매뉴얼 페이지](https://man7.org/linux/man-pages/man2/execve.2.html)
- [6] [man7.org - system 매뉴얼 페이지](https://man7.org/linux/man-pages/man3/system.3.html)
- [7] [man7.org - bash 매뉴얼 페이지](https://man7.org/linux/man-pages/man1/bash.1.html)
- [8] [man7.org - POSIX sh 매뉴얼 페이지](https://man7.org/linux/man-pages/man1/sh.1p.html)

{{#include ../../banners/hacktricks-training.md}}
