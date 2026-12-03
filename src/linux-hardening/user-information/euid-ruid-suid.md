# <span class="translation-source-anchor" id="euid-ruid-suid"></span>euid、ruid、suid

{{#include ../../banners/hacktricks-training.md}}

### <span class="translation-source-anchor" id="user-identification-variables"></span>用户标识变量

- **`ruid`**：**真实用户 ID**表示启动该进程的用户。<sup>[[1]](#references)</sup>
- **`euid`**：**有效用户 ID**表示系统用于确定进程权限的用户身份。通常，`euid`与`ruid`相同；但在执行 SetUID 二进制文件等情况下（且系统遵循 set-user-ID 转换规则），`euid`会变为文件所有者的身份，从而获得特定操作权限。<sup>[[1]](#references)[[5]](#references)</sup>
- **`suid`**：当高权限进程（通常以 root 身份运行）需要暂时放弃权限以执行某些任务，之后再恢复最初的高权限时，这个**保存的用户 ID**就至关重要。<sup>[[1]](#references)</sup>

#### <span class="translation-source-anchor" id="important-note"></span>重要说明

非特权进程只能将其`euid`修改为当前的`ruid`、`euid`或`suid`。<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="understanding-setuid-functions"></span>了解 set\*uid 函数

- **`setuid`**：与最初的理解相反，`setuid`会设置调用进程的`euid`。对于特权进程，它还会将`ruid`和`suid`设为指定用户；一旦所有 ID 都设为 root，进程就无法再通过`setuid`恢复先前的身份。详情请参阅[setuid 手册页](https://man7.org/linux/man-pages/man2/setuid.2.html)。<sup>[[2]](#references)</sup>
- **`setreuid`** 和 **`setresuid`**：`setreuid`会更改`ruid`和`euid`，而`setresuid`会更改全部三个 ID。对于非特权进程，`setresuid`会将每个目标值限制为当前的`ruid`、`euid`或`suid`；`setreuid`则将`euid`限制为这些值，并将`ruid`限制为当前的`ruid`或`euid`。具有`CAP_SETUID`权限的进程可以为每个调用所支持的 ID 指定任意值。更多信息请参阅[setresuid 手册页](https://man7.org/linux/man-pages/man2/setresuid.2.html)和[setreuid 手册页](https://man7.org/linux/man-pages/man2/setreuid.2.html)。<sup>[[3]](#references)[[4]](#references)</sup>

这些功能并非用于实现安全机制，而是为了便于按预期流程运行，例如程序通过更改有效用户 ID 来采用另一用户的身份。<sup>[[1]](#references)[[3]](#references)[[4]](#references)</sup>

值得注意的是，对特权进程调用`setuid`可以设置全部三个 ID，而`setreuid`和`setresuid`提供了不同的控制方式；理解这些函数之间的区别，对于理解用户 ID 的转换至关重要。<sup>[[1]](#references)[[2]](#references)[[3]](#references)[[4]](#references)</sup>

### <span class="translation-source-anchor" id="program-execution-mechanisms-in-linux"></span>Linux 中的程序执行机制

#### <span class="translation-source-anchor" id="execve-system-call"></span>**`execve` 系统调用**

- **功能**：`execve`会启动由第一个参数指定的程序。它接受两个数组参数：用于传递参数的`argv`和用于传递环境的`envp`。<sup>[[5]](#references)</sup>
- **行为**：它保留调用者的内存空间，但会刷新栈、堆和数据段。进程的代码会被新程序替换。<sup>[[5]](#references)</sup>
- **用户 ID 的保留**：
  - `ruid`和补充组 ID 保持不变。<sup>[[5]](#references)</sup>
  - `euid` 通常不会改变，但如果新程序设置了 SetUID 位，则可能会改变。<sup>[[5]](#references)</sup>
  - 执行后，`suid` 会根据 `euid` 更新。<sup>[[5]](#references)</sup>
- **文档**：详细信息请参阅 [`execve` 手册页](https://man7.org/linux/man-pages/man2/execve.2.html)。<sup>[[5]](#references)</sup>

#### <span class="translation-source-anchor" id="system-function"></span>**`system` 函数**

- **功能**：与 `execve` 不同，`system` 的行为类似于使用 `fork` 创建子进程，并在该子进程中使用 `execl` 执行命令。<sup>[[6]](#references)</sup>
- **命令执行**：通过 `sh` 执行命令，使用 `execl("/bin/sh", "sh", "-c", command, (char *) NULL);`。<sup>[[6]](#references)</sup>
- **行为**：由于 `execl` 是 `exec` 系列调用，它的运作方式与 `execve` 类似，但发生在新的子进程中。<sup>[[1]](#references)[[5]](#references)[[6]](#references)</sup>
- **文档**：更多信息请参阅 [`system` 手册页](https://man7.org/linux/man-pages/man3/system.3.html)。<sup>[[6]](#references)</sup>

#### <span class="translation-source-anchor" id="behavior-of-bash-and-sh-with-suid"></span>**`bash` 和 `sh` 在 SUID 下的行为**

- **`bash`**:
  - 提供一个 `-p` 选项，用于影响 `euid` 和 `ruid` 的处理方式。<sup>[[7]](#references)</sup>
  - 如果未使用 `-p`，且两者最初不同，`bash` 会将 `euid` 设为 `ruid`。<sup>[[7]](#references)</sup>
  - 使用 `-p` 时，会保留初始的 `euid`。<sup>[[7]](#references)</sup>
  - 更多详情请参阅 [`bash` 手册页](https://linux.die.net/man/1/bash)。<sup>[[7]](#references)</sup>
- **`sh`**:
  - POSIX `sh` 未定义类似 Bash 的 `-p` 权限保留选项。<sup>[[8]](#references)</sup>
  - 其 POSIX 选项列表包含 `-i`，该选项用于选择交互模式；当真实 ID 与有效 ID 不同时，该选项可能会被拒绝。<sup>[[8]](#references)</sup>
  - 更多信息请参阅 [`sh` 手册页](https://man7.org/linux/man-pages/man1/sh.1p.html)。<sup>[[8]](#references)</sup>

这些机制的运作方式各不相同，为程序的执行和切换提供了多种灵活选择，同时在用户 ID 的管理和保留方式上各有特点。

### <span class="translation-source-anchor" id="testing-user-id-behaviors-in-executions"></span>执行过程中的用户 ID 行为测试

示例摘自 https://0xdf.gitlab.io/2022/05/31/setuid-rabbithole.html#testing-on-jail,，请查看以了解更多信息。<sup>[[1]](#references)</sup>

#### <span class="translation-source-anchor" id="case-1-using-setuid-with-system"></span>案例 1：使用 `setuid` 与 `system`

**目标**：了解 `setuid` 与 `system` 及作为 `sh` 的 `bash` 结合使用时的效果。

**C 代码**：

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

**编译和权限：**

```bash
oxdf@hacky$ gcc a.c -o /mnt/nfsshare/a;
oxdf@hacky$ chmod 4755 /mnt/nfsshare/a
```

```bash
bash-4.2$ $ ./a
uid=99(nobody) gid=99(nobody) groups=99(nobody) context=system_u:system_r:unconfined_service_t:s0
```

**分析：**

- `ruid` 和 `euid` 起始值分别为 99（nobody）和 1000（frank）。
- 在此非特权上下文中，`setuid(1000)` 会使 `ruid` 保持为 99，而 `euid` 为 1000。<sup>[[1]](#references)</sup>
- 由于 sh 指向 bash 的符号链接，`system` 会执行 `/bin/bash -c id`。
- `bash` 在未使用 `-p` 的情况下，会调整 `euid` 使其与 `ruid` 一致，因此两者都变为 99（nobody）。<sup>[[1]](#references)</sup>

#### <span class="translation-source-anchor" id="case-2-using-setreuid-with-system"></span>情况 2：使用 setreuid 和 system

**C 代码**：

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

**编译和权限：**

```bash
oxdf@hacky$ gcc b.c -o /mnt/nfsshare/b; chmod 4755 /mnt/nfsshare/b
```

**执行和结果：**

```bash
bash-4.2$ $ ./b
uid=1000(frank) gid=99(nobody) groups=99(nobody) context=system_u:system_r:unconfined_service_t:s0
```

**分析：**

- `setreuid` 将 ruid 和 euid 都设置为 1000。
- `system` 会调用 bash；由于用户 ID 相同，bash 会保留这些 ID，因此实际上以 frank 的身份运行。<sup>[[1]](#references)</sup>

#### <span class="translation-source-anchor" id="case-3-using-setuid-with-execve"></span>情况 3：使用 setuid 和 execve

目标：探究 setuid 与 execve 之间的交互。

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

**执行和结果：**

```bash
bash-4.2$ $ ./c
uid=99(nobody) gid=99(nobody) euid=1000(frank) groups=99(nobody) context=system_u:system_r:unconfined_service_t:s0
```

**分析：**

- `ruid` 保持为 99，而 euid 被设置为 1000，这与 setuid 的作用一致。<sup>[[1]](#references)</sup>

**C 代码示例 2（调用 Bash）：**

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

**执行和结果：**

```bash
bash-4.2$ $ ./d
bash-4.2$ $ id
uid=99(nobody) gid=99(nobody) groups=99(nobody) context=system_u:system_r:unconfined_service_t:s0
```

**分析：**

- 虽然 `euid` 被 `setuid` 设置为 1000，但由于没有使用 `-p`，`bash` 会将 euid 重置为 `ruid`（99）。<sup>[[1]](#references)</sup>

**C 代码示例 3（使用 bash -p）：**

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

**执行和结果：**

```bash
bash-4.2$ $ ./e
bash-4.2$ $ id
uid=99(nobody) gid=99(nobody) euid=1000(frank)
```

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [SetUID 兔子洞 - 0xdf](https://0xdf.gitlab.io/2022/05/31/setuid-rabbithole.html#testing-on-jail)
- [2] [man7.org - setuid 手册页](https://man7.org/linux/man-pages/man2/setuid.2.html)
- [3] [man7.org - setresuid 手册页](https://man7.org/linux/man-pages/man2/setresuid.2.html)
- [4] [man7.org - setreuid 手册页](https://man7.org/linux/man-pages/man2/setreuid.2.html)
- [5] [man7.org - execve 手册页](https://man7.org/linux/man-pages/man2/execve.2.html)
- [6] [man7.org - system 手册页](https://man7.org/linux/man-pages/man3/system.3.html)
- [7] [man7.org - bash 手册页](https://man7.org/linux/man-pages/man1/bash.1.html)
- [8] [man7.org - POSIX sh 手册页](https://man7.org/linux/man-pages/man1/sh.1p.html)

{{#include ../../banners/hacktricks-training.md}}
