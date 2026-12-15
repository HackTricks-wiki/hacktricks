# Reverse-Shells

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="shells---linux"></span>[Shells – Linux](linux.md)

---

## <span class="translation-source-anchor" id="shells---windows"></span>[Shells – Windows](windows.md)

Wenn keine Reverse-Verbindung hergestellt werden kann, die Befehlsausführung aber weiterhin verfügbar ist, siehe [Forward-Shells über einen bestehenden RCE-Kanal](../forward-shells-over-rce.md).

## <span class="translation-source-anchor" id="virtualized-windows-payload-execution"></span>Ausführung von Windows-Payloads in virtualisierten Umgebungen

{{#ref}}
../../windows-hardening/virtualized-payload-execution.md
{{#endref}}

---

## <span class="translation-source-anchor" id="msfvenom---cheatsheet"></span>[MSFVenom – Spickzettel](msfvenom.md)

---

## <span class="translation-source-anchor" id="full-ttys"></span>[Vollständige TTYs](full-ttys.md)

Wie ein lokaler Listener über das Internet erreichbar gemacht werden kann, siehe [Optionen für öffentliche HTTP- und TCP-Tunnel](../expose-local-to-the-internet.md).

---

## <span class="translation-source-anchor" id="auto-generated-shell-tools"></span>Automatisch generierte Shell-Tools

Mit verschiedenen Web- und Kommandozeilen-Hilfsprogrammen lassen sich Bind- und Reverse-Shell-Payloads für unterschiedliche Interpreter und Betriebssysteme generieren:

- **reverse-shell.sh** und **revshells.com** bieten browserbasierte Payload-Generatoren.<sup>[[1]](#references)[[2]](#references)</sup>
- **Shellerator**, **ShellPop**, **ShellReverse**, **Generator für Reverse-Shells**, **revshellgen**, und **rsg** generieren Payloads über die Kommandozeile oder eine lokale Benutzeroberfläche.<sup>[[3]](#references)[[4]](#references)[[5]](#references)[[8]](#references)[[9]](#references)[[10]](#references)</sup>
- **xc** ist eine kleine, plattformübergreifende Reverse-Shell für Linux und Windows.<sup>[[7]](#references)</sup>
- **pyminifier** ist kein Shell-Generator, kann aber Python-Payloads verkleinern oder verschleiern, wenn eine solche Transformation sinnvoll ist.<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [reverse-shell.sh – Reverse-Shell-Generator](https://reverse-shell.sh/)
- [2] [revshells.com – Reverse-Shell-Generator](https://www.revshells.com/)
- [3] [Shellerator – CLI-Tool zum Generieren von Bind- und Reverse-Shells in mehreren Sprachen](https://github.com/ShutdownRepo/shellerator)
- [4] [ShellPop – Shells wie ein Profi starten](https://github.com/0x00-0x00/ShellPop)
- [5] [ShellReverse – Reverse-Shell-Ersteller für Python, Perl, Ruby, Bash, Netcat, PHP, Java, PowerShell usw.](https://github.com/cybervaca/ShellReverse)
- [6] [pyminifier – Python-Code-Minimierer und -Verschleierer](https://liftoff.github.io/pyminifier/)
- [7] [xc – Kleine Reverse-Shell für Linux und Windows](https://github.com/xct/xc/)
- [8] [Reverse-Shell-Generator](https://weibell.github.io/reverse-shell-generator/)
- [9] [revshellgen – In Python 3 geschriebener Reverse-Shell-Generator](https://github.com/t0thkr1s/revshellgen)
- [10] [rsg (ReverShellGenerator) – Tool zum Generieren verschiedener Methoden für eine Reverse Shell](https://github.com/mthbernardes/rsg)

{{#include ../../banners/hacktricks-training.md}}
