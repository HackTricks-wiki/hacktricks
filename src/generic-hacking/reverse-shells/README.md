# Reverse Shells

{{#include ../../banners/hacktricks-training.md}}

## [Shells - Linux](linux.md)

---

## [Shells - Windows](windows.md)

If a reverse connection cannot be established but command execution remains available, see [forward shells over an existing RCE channel](../forward-shells-over-rce.md).

## Virtualized Windows payload execution

{{#ref}}
../../windows-hardening/virtualized-payload-execution.md
{{#endref}}

---

## [MSFVenom - CheatSheet](msfvenom.md)

---

## [Full TTYs](full-ttys.md)

To make a local listener reachable over the internet, see [public HTTP and TCP tunnel options](../expose-local-to-the-internet.md).

---

## Auto-generated shell tools

Several web and command-line helpers can generate bind- and reverse-shell payloads for different interpreters and operating systems:

- **reverse-shell.sh** and **revshells.com** provide browser-based payload generators.<sup>[[1]](#references)[[2]](#references)</sup>
- **Shellerator**, **ShellPop**, **ShellReverse**, **Reverse Shell Generator**, **revshellgen**, and **rsg** generate payloads from the command line or a local interface.<sup>[[3]](#references)[[4]](#references)[[5]](#references)[[8]](#references)[[9]](#references)[[10]](#references)</sup>
- **xc** is a small cross-platform reverse shell for Linux and Windows.<sup>[[7]](#references)</sup>
- **pyminifier** is not a shell generator, but can minify or obfuscate Python payloads when that transformation is useful.<sup>[[6]](#references)</sup>

## References

- [1] [reverse-shell.sh - Reverse shell generator](https://reverse-shell.sh/)
- [2] [revshells.com - Reverse shell generator](https://www.revshells.com/)
- [3] [Shellerator - CLI tool for the generation of bind and reverse shells in multiple languages](https://github.com/ShutdownRepo/shellerator)
- [4] [ShellPop - Pop shells like a master](https://github.com/0x00-0x00/ShellPop)
- [5] [ShellReverse - Shell reverse creator for python, perl, ruby, bash, netcat, php, java, powershell, etc.](https://github.com/cybervaca/ShellReverse)
- [6] [pyminifier - Python code minifier/obfuscator](https://liftoff.github.io/pyminifier/)
- [7] [xc - Small reverse shell for Linux & Windows](https://github.com/xct/xc/)
- [8] [Reverse Shell Generator](https://weibell.github.io/reverse-shell-generator/)
- [9] [revshellgen - Reverse shell generator written in Python 3](https://github.com/t0thkr1s/revshellgen)
- [10] [rsg (ReverShellGenerator) - Tool to generate various ways to do a reverse shell](https://github.com/mthbernardes/rsg)

{{#include ../../banners/hacktricks-training.md}}
