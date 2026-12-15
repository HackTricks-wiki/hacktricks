# <span class="translation-source-anchor" id="reverse-shells"></span>Shells inversas

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="shells---linux"></span>[Sistemas de shell - Linux](linux.md)

---

## <span class="translation-source-anchor" id="shells---windows"></span>[Sistemas de shell - Windows](windows.md)

Si no se puede establecer una conexión inversa, pero sigue siendo posible ejecutar comandos, consulta [shells de reenvío a través de un canal RCE existente](../forward-shells-over-rce.md).

## <span class="translation-source-anchor" id="virtualized-windows-payload-execution"></span>Ejecución de cargas útiles de Windows virtualizado

{{#ref}}
../../windows-hardening/virtualized-payload-execution.md
{{#endref}}

---

## <span class="translation-source-anchor" id="msfvenom---cheatsheet"></span>[MSFVenom - Hoja de referencia](msfvenom.md)

---

## <span class="translation-source-anchor" id="full-ttys"></span>[TTY completos](full-ttys.md)

Para hacer que un listener local sea accesible desde internet, consulta [las opciones de túnel HTTP y TCP públicos](../expose-local-to-the-internet.md).

---

## <span class="translation-source-anchor" id="auto-generated-shell-tools"></span>Herramientas de shell autogeneradas

Varias herramientas web y de línea de comandos pueden generar cargas útiles de shell de enlace e inversas para distintos intérpretes y sistemas operativos:

- **reverse-shell.sh** y **revshells.com** ofrecen generadores de cargas útiles en el navegador.<sup>[[1]](#references)[[2]](#references)</sup>
- **Shellerator**, **ShellPop**, **ShellReverse**, **Generador de shells inversas**, **revshellgen**, y **rsg** generan cargas útiles desde la línea de comandos o una interfaz local.<sup>[[3]](#references)[[4]](#references)[[5]](#references)[[8]](#references)[[9]](#references)[[10]](#references)</sup>
- **xc** es una pequeña shell inversa multiplataforma para Linux y Windows.<sup>[[7]](#references)</sup>
- **pyminifier** no es un generador de shells, pero puede minimizar u ofuscar cargas útiles de Python cuando esa transformación resulta útil.<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [reverse-shell.sh - Generador de shells inversas](https://reverse-shell.sh/)
- [2] [revshells.com - Generador de shells inversas](https://www.revshells.com/)
- [3] [Shellerator - Herramienta CLI para generar shells de enlace e inversas en varios lenguajes](https://github.com/ShutdownRepo/shellerator)
- [4] [ShellPop - Abre shells como un maestro](https://github.com/0x00-0x00/ShellPop)
- [5] [ShellReverse - Creador de shells inversas para Python, Perl, Ruby, Bash, Netcat, PHP, Java, PowerShell, etc.](https://github.com/cybervaca/ShellReverse)
- [6] [pyminifier - Minimizador/ofuscador de código Python](https://liftoff.github.io/pyminifier/)
- [7] [xc - Pequeña shell inversa para Linux y Windows](https://github.com/xct/xc/)
- [8] [Generador de shells inversas](https://weibell.github.io/reverse-shell-generator/)
- [9] [revshellgen - Generador de shells inversas escrito en Python 3](https://github.com/t0thkr1s/revshellgen)
- [10] [rsg (ReverShellGenerator): herramienta para generar diversas formas de obtener una shell inversa](https://github.com/mthbernardes/rsg)

{{#include ../../banners/hacktricks-training.md}}
