# <span class="translation-source-anchor" id="reverse-shells"></span>Shells inversés

{{#include ../../banners/hacktricks-training.md}}

## [Shells - Linux](linux.md)

---

## [Shells - Windows](windows.md)

Si une connexion inverse ne peut pas être établie, mais que l’exécution de commandes reste possible, consultez [les shells à connexion directe via un canal RCE existant](../forward-shells-over-rce.md).

## <span class="translation-source-anchor" id="virtualized-windows-payload-execution"></span>Exécution de charges utiles Windows virtualisées

{{#ref}}
../../windows-hardening/virtualized-payload-execution.md
{{#endref}}

---

## <span class="translation-source-anchor" id="msfvenom---cheatsheet"></span>[MSFVenom - aide-mémoire](msfvenom.md)

---

## <span class="translation-source-anchor" id="full-ttys"></span>[Terminaux TTY complets](full-ttys.md)

Pour rendre un écouteur local accessible depuis Internet, consultez [les options de tunnel HTTP et TCP publics](../expose-local-to-the-internet.md).

---

## <span class="translation-source-anchor" id="auto-generated-shell-tools"></span>Outils de shell générés automatiquement

Plusieurs outils Web et en ligne de commande peuvent générer des charges utiles de shell à connexion directe ou inverse pour différents interpréteurs et systèmes d’exploitation :

- **reverse-shell.sh** et **revshells.com** proposent des générateurs de charges utiles accessibles depuis un navigateur.<sup>[[1]](#references)[[2]](#references)</sup>
- **Shellerator**, **ShellPop**, **ShellReverse**, **Générateur de reverse shell**, **revshellgen**, et **rsg** génèrent des charges utiles en ligne de commande ou depuis une interface locale.<sup>[[3]](#references)[[4]](#references)[[5]](#references)[[8]](#references)[[9]](#references)[[10]](#references)</sup>
- **xc** est un petit shell inverse multiplateforme pour Linux et Windows.<sup>[[7]](#references)</sup>
- **pyminifier** n’est pas un générateur de shell, mais peut réduire ou obfusquer des charges utiles Python lorsque cette transformation est utile.<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Références

- [1] [reverse-shell.sh - Générateur de shell inverse](https://reverse-shell.sh/)
- [2] [revshells.com - Générateur de shell inverse](https://www.revshells.com/)
- [3] [Shellerator - Outil CLI pour générer des shells à connexion directe et inverse dans plusieurs langages](https://github.com/ShutdownRepo/shellerator)
- [4] [ShellPop - Faites apparaître des shells comme un pro](https://github.com/0x00-0x00/ShellPop)
- [5] [ShellReverse - Créateur de shells inverses pour Python, Perl, Ruby, Bash, Netcat, PHP, Java, PowerShell, etc.](https://github.com/cybervaca/ShellReverse)
- [6] [pyminifier - Réducteur et obfuscateur de code Python](https://liftoff.github.io/pyminifier/)
- [7] [xc - Petit shell inverse pour Linux et Windows](https://github.com/xct/xc/)
- [8] [Générateur de shell inversé](https://weibell.github.io/reverse-shell-generator/)
- [9] [revshellgen - Générateur de shell inverse écrit en Python 3](https://github.com/t0thkr1s/revshellgen)
- [10] [rsg (ReverShellGenerator) - Outil pour générer différentes méthodes de shell inversé](https://github.com/mthbernardes/rsg)

{{#include ../../banners/hacktricks-training.md}}
