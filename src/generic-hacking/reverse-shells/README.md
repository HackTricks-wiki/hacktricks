# <span class="translation-source-anchor" id="reverse-shells"></span>Shells reversos

{{#include ../../banners/hacktricks-training.md}}

## [Shells - Linux](linux.md)

---

## [Shells - Windows](windows.md)

Se não for possível estabelecer uma conexão reversa, mas a execução de comandos continuar disponível, consulte [shells de encaminhamento por um canal RCE existente](../forward-shells-over-rce.md).

## <span class="translation-source-anchor" id="virtualized-windows-payload-execution"></span>Execução de payloads do Windows virtualizado

{{#ref}}
../../windows-hardening/virtualized-payload-execution.md
{{#endref}}

---

## <span class="translation-source-anchor" id="msfvenom---cheatsheet"></span>[MSFVenom - Folha de consulta](msfvenom.md)

---

## <span class="translation-source-anchor" id="full-ttys"></span>[TTYs completos](full-ttys.md)

Para tornar um listener local acessível pela internet, consulte [opções de túneis HTTP e TCP públicos](../expose-local-to-the-internet.md).

---

## <span class="translation-source-anchor" id="auto-generated-shell-tools"></span>Ferramentas de shell geradas automaticamente

Várias ferramentas web e de linha de comando podem gerar payloads de shells de bind e reversos para diferentes interpretadores e sistemas operacionais:

- **reverse-shell.sh** e **revshells.com** oferecem geradores de payloads baseados em navegador.<sup>[[1]](#references)[[2]](#references)</sup>
- **Shellerator**, **ShellPop**, **ShellReverse**, **Gerador de shell reverso**, **revshellgen**, e **rsg** geram payloads pela linha de comando ou por uma interface local.<sup>[[3]](#references)[[4]](#references)[[5]](#references)[[8]](#references)[[9]](#references)[[10]](#references)</sup>
- **xc** é um pequeno shell reverso multiplataforma para Linux e Windows.<sup>[[7]](#references)</sup>
- **pyminifier** não é um gerador de shell, mas pode minificar ou ofuscar payloads Python quando essa transformação é útil.<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [reverse-shell.sh - Gerador de shell reverso](https://reverse-shell.sh/)
- [2] [revshells.com - Gerador de shell reverso](https://www.revshells.com/)
- [3] [Shellerator - Ferramenta de linha de comando para gerar shells de bind e reversos em várias linguagens](https://github.com/ShutdownRepo/shellerator)
- [4] [ShellPop - Abra shells como um mestre](https://github.com/0x00-0x00/ShellPop)
- [5] [ShellReverse - Criador de shells reversos para python, perl, ruby, bash, netcat, php, java, powershell etc.](https://github.com/cybervaca/ShellReverse)
- [6] [pyminifier - Minificador/obfuscador de código Python](https://liftoff.github.io/pyminifier/)
- [7] [xc - Pequeno shell reverso para Linux e Windows](https://github.com/xct/xc/)
- [8] [Gerador de shell reverso](https://weibell.github.io/reverse-shell-generator/)
- [9] [revshellgen - Gerador de shell reverso escrito em Python 3](https://github.com/t0thkr1s/revshellgen)
- [10] [rsg (ReverShellGenerator) - Ferramenta para gerar várias formas de obter um shell reverso](https://github.com/mthbernardes/rsg)

{{#include ../../banners/hacktricks-training.md}}
