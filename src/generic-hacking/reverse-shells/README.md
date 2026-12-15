# <span class="translation-source-anchor" id="reverse-shells"></span>反向 Shell

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="shells---linux"></span>[Shell - Linux](linux.md)

---

## <span class="translation-source-anchor" id="shells---windows"></span>[Shell - Windows](windows.md)

如果无法建立反向连接，但仍可执行命令，请参阅[通过现有 RCE 通道建立正向 Shell](../forward-shells-over-rce.md)。

## <span class="translation-source-anchor" id="virtualized-windows-payload-execution"></span>虚拟化 Windows 载荷执行

{{#ref}}
../../windows-hardening/virtualized-payload-execution.md
{{#endref}}

---

## <span class="translation-source-anchor" id="msfvenom---cheatsheet"></span>[MSFVenom - 速查表](msfvenom.md)

---

## <span class="translation-source-anchor" id="full-ttys"></span>[完整 TTY](full-ttys.md)

要让本地监听器可通过互联网访问，请参阅[公共 HTTP 和 TCP 隧道选项](../expose-local-to-the-internet.md)。

---

## <span class="translation-source-anchor" id="auto-generated-shell-tools"></span>自动生成 Shell 的工具

一些 Web 和命令行辅助工具可以为不同的解释器和操作系统生成绑定 Shell 和反向 Shell 载荷：

- **reverse-shell.sh** 和 **revshells.com** 提供基于浏览器的载荷生成器。<sup>[[1]](#references)[[2]](#references)</sup>
- **Shellerator**、**ShellPop**、**ShellReverse**、**Reverse Shell Generator**、**revshellgen**、和 **rsg** 可通过命令行或本地界面生成载荷。<sup>[[3]](#references)[[4]](#references)[[5]](#references)[[8]](#references)[[9]](#references)[[10]](#references)</sup>
- **xc** 是适用于 Linux 和 Windows 的小型跨平台反向 Shell。<sup>[[7]](#references)</sup>
- **pyminifier** 并非 Shell 生成器，但在需要时可对 Python 载荷进行缩小或混淆处理。<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [reverse-shell.sh - 反向 Shell 生成器](https://reverse-shell.sh/)
- [2] [revshells.com - 反向 Shell 生成器](https://www.revshells.com/)
- [3] [Shellerator - 用于生成多种语言的绑定 Shell 和反向 Shell 的 CLI 工具](https://github.com/ShutdownRepo/shellerator)
- [4] [ShellPop - 像高手一样弹出 Shell](https://github.com/0x00-0x00/ShellPop)
- [5] [ShellReverse - 适用于 Python、Perl、Ruby、Bash、Netcat、PHP、Java、PowerShell 等的反向 Shell 创建工具](https://github.com/cybervaca/ShellReverse)
- [6] [pyminifier - Python 代码缩小/混淆工具](https://liftoff.github.io/pyminifier/)
- [7] [xc - 适用于 Linux 和 Windows 的小型反向 Shell](https://github.com/xct/xc/)
- [8] [反向 Shell 生成器](https://weibell.github.io/reverse-shell-generator/)
- [9] [revshellgen - 使用 Python 3 编写的反向 Shell 生成器](https://github.com/t0thkr1s/revshellgen)
- [10] [rsg（ReverShellGenerator）- 用于生成各种反向 Shell 方式的工具](https://github.com/mthbernardes/rsg)

{{#include ../../banners/hacktricks-training.md}}
