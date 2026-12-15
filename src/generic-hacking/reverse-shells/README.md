# <span class="translation-source-anchor" id="reverse-shells"></span>Omgekeerde skulpe

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="shells---linux"></span>[Skulpe - Linux](linux.md)

---

## <span class="translation-source-anchor" id="shells---windows"></span>[Skulpe - Windows](windows.md)

As ’n omgekeerde verbinding nie tot stand gebring kan word nie, maar opdraguitvoering steeds beskikbaar is, sien [voorwaartse skulpe oor ’n bestaande RCE-kanaal](../forward-shells-over-rce.md).

## <span class="translation-source-anchor" id="virtualized-windows-payload-execution"></span>Gevirtualiseerde Windows-loonvraguitvoering

{{#ref}}
../../windows-hardening/virtualized-payload-execution.md
{{#endref}}

---

## [MSFVenom - CheatSheet](msfvenom.md)

---

## <span class="translation-source-anchor" id="full-ttys"></span>[Volledige TTY’s](full-ttys.md)

Om ’n plaaslike luisteraar oor die internet bereikbaar te maak, sien [openbare HTTP- en TCP-tonnelopsies](../expose-local-to-the-internet.md).

---

## <span class="translation-source-anchor" id="auto-generated-shell-tools"></span>Outomaties gegenereerde skulpgereedskap

Verskeie web- en opdragreëlnutsmiddels kan bind- en omgekeerde skulploonvragte vir verskillende tolke en bedryfstelsels genereer:

- **reverse-shell.sh** en **revshells.com** bied blaaiergebaseerde loonvraggenerators.<sup>[[1]](#references)[[2]](#references)</sup>
- **Shellerator**, **ShellPop**, **ShellReverse**, **Omgekeerde shell-generator**, **revshellgen**, en **rsg** genereer loonvragte vanaf die opdragreël of ’n plaaslike koppelvlak.<sup>[[3]](#references)[[4]](#references)[[5]](#references)[[8]](#references)[[9]](#references)[[10]](#references)</sup>
- **xc** is ’n klein kruisplatform-omgekeerde dop vir Linux en Windows.<sup>[[7]](#references)</sup>
- **pyminifier** is nie ’n dopgenerator nie, maar kan Python-loonvragte verklein of verduister wanneer dié omskakeling nuttig is.<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [reverse-shell.sh - Generator vir omgekeerde skulpe](https://reverse-shell.sh/)
- [2] [revshells.com - Generator vir omgekeerde skulpe](https://www.revshells.com/)
- [3] [Shellerator - CLI-nutsmiddel vir die generering van bind- en omgekeerde skulpe in verskeie tale](https://github.com/ShutdownRepo/shellerator)
- [4] [ShellPop - Laat skulpe opspring soos ’n meester](https://github.com/0x00-0x00/ShellPop)
- [5] [ShellReverse - Skepper van omgekeerde skulpe vir python, perl, ruby, bash, netcat, php, java, powershell, ens.](https://github.com/cybervaca/ShellReverse)
- [6] [pyminifier - Python-kodeverkleiner/-verduisteraar](https://liftoff.github.io/pyminifier/)
- [7] [xc - Klein omgekeerde dop vir Linux en Windows](https://github.com/xct/xc/)
- [8] [Generator vir omgekeerde skulpe](https://weibell.github.io/reverse-shell-generator/)
- [9] [revshellgen - Generator vir omgekeerde skulpe, geskryf in Python 3](https://github.com/t0thkr1s/revshellgen)
- [10] [rsg (ReverShellGenerator) - Gereedskap om verskillende maniere te genereer om ’n terugwaartse dop te skep](https://github.com/mthbernardes/rsg)

{{#include ../../banners/hacktricks-training.md}}
