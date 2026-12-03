# DDexec / EverythingExec

{{#include ../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="context"></span>背景

Linux 通常会从存储在磁盘或内存中的可执行文件运行程序。它可以通过路径名或文件描述符识别可执行文件，因此不一定需要常规的文件系统路径名。<sup>[[2]](#references)</sup>

DDexec / EverythingExec 使用**已在运行的进程**的内存。[Linux 无文件执行](../../../post-exploitation/linux-fileless-execution.md)页面介绍了匿名文件执行以及相关的检测和取证收集；[内存绕过概览](index.html#memory-bypasses)还链接到了 MemExec 和 Memdlopen。<sup>[[1]](#references)</sup>

这种技术可以**绕过常见的防护措施，例如只读限制、noexec、文件名白名单和哈希白名单**。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="dependencies"></span>依赖项

最终脚本依赖以下工具才能运行；这些工具需要在你攻击的系统中可用（默认情况下，到处都能找到它们）：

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

## <span class="translation-source-anchor" id="the-technique"></span>技术原理

如果你能够任意修改某个进程的内存，就可以接管该进程。这可以用来劫持一个现有进程，并用另一个程序替换它。我们可以通过使用 `ptrace()` 系统调用来实现（这要求你能够执行系统调用，或者系统上有 gdb）；更有意思的是，也可以写入 `/proc/$pid/mem`。<sup>[[1]](#references)</sup>

文件 `/proc/$pid/mem` 与进程的整个地址空间一一对应（_例如_，在 x86-64 上，从 `0x0000000000000000` 到 `0x7ffffffffffff000`）。这意味着，在偏移量 `x` 处读取或写入该文件，相当于读取或修改虚拟地址 `x` 处的内容。

现在，我们需要解决四个基本问题：

- 通常，只有 root 和文件所有者才能修改它。
- ASLR.
- 如果我们尝试读取或写入程序地址空间中未映射的地址，就会遇到 I/O 错误。

这些问题都有解决办法，虽然并不完美，但效果不错：

- 大多数 shell 解释器都允许创建文件描述符，并由子进程继承。我们可以创建一个具有写权限、指向 shell 的 `mem` 文件的 fd……这样，使用该 fd 的子进程就能修改 shell 的内存。
- ASLR 根本不是问题；我们可以检查 shell 的 `maps` 文件，或 procfs 中的其他文件，以获取有关进程地址空间的信息。
- 因此，我们需要对文件使用 `lseek()`。在 shell 中，除非使用臭名昭著的 `dd`，否则无法做到这一点。

### <span class="translation-source-anchor" id="in-more-detail"></span>详细说明

这些步骤相对简单，无需任何专业知识就能理解：<sup>[[1]](#references)</sup>

- 解析我们想要运行的二进制文件和加载器，以确定它们需要哪些内存映射。然后编写一段“shell”代码，大致执行内核在每次调用 `execve()` 时所做的相同步骤：
  - 创建这些映射。
  - 将二进制文件读入其中。
  - 设置权限。
  - 最后，用程序的参数初始化栈，并放入辅助向量（加载器需要它）。
  - 跳转到加载器，让它完成剩余工作（加载程序所需的库）。
- 从 `syscall` 文件中获取进程执行完当前系统调用后将返回到的地址。
- 用我们的 shellcode 覆盖那个位置（该位置可执行；通过 `mem` 我们可以修改不可写页面）。
- 将要运行的程序传入进程的标准输入（上述“shell”code 会通过 `read()` 读取它）。
- 此时，就由加载器为我们的程序加载必要的库并跳转到程序中执行。

**在** [**https://github.com/arget13/DDexec**](https://github.com/arget13/DDexec)中查看此工具。<sup>[[1]](#references)</sup>

## EverythingExec

`dd` 有几种替代方案，其中一种是 `tail`，目前它是用于在 `mem` 文件中执行 `lseek()` 的默认程序（这正是使用 `dd` 的唯一目的）。这些替代方案包括：<sup>[[1]](#references)</sup>

```bash
tail
hexdump
cmp
xxd
```

设置变量 `SEEKER` 可更改所用的定位工具，_例如_：

```bash
SEEKER=cmp bash ddexec.sh ls -l <<< $(base64 -w0 /bin/ls)
```

如果你发现脚本尚未实现的其他有效定位工具，仍可通过设置 `SEEKER_ARGS` 变量来使用它：

```bash
SEEKER=xxd SEEKER_ARGS='-s $offset' zsh ddexec.sh ls -l <<< $(base64 -w0 /bin/ls)
```

拦住这个，EDR 们。

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [DDexec：一种在 Linux 上无文件、隐蔽地运行二进制文件的技术](https://github.com/arget13/DDexec)
- [2] [execveat(2) — Linux 手册页](https://manpages.debian.org/trixie/manpages-dev/execveat.2.en.html)

{{#include ../../../../banners/hacktricks-training.md}}
