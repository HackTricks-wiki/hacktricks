# <span class="translation-source-anchor" id="reverse-shells"></span>Реверс-шели

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="shells---linux"></span>[Шели — Linux](linux.md)

---

## <span class="translation-source-anchor" id="shells---windows"></span>[Шели — Windows](windows.md)

Якщо не вдається встановити зворотне з’єднання, але виконання команд доступне, див. [форвард-шели через наявний канал RCE](../forward-shells-over-rce.md).

## <span class="translation-source-anchor" id="virtualized-windows-payload-execution"></span>Виконання корисного навантаження у віртуалізованій Windows

{{#ref}}
../../windows-hardening/virtualized-payload-execution.md
{{#endref}}

---

## <span class="translation-source-anchor" id="msfvenom---cheatsheet"></span>[MSFVenom — шпаргалка](msfvenom.md)

---

## <span class="translation-source-anchor" id="full-ttys"></span>[Повноцінні TTY](full-ttys.md)

Щоб зробити локальний слухач доступним через інтернет, див. [варіанти тунелювання HTTP і TCP для публічного доступу](../expose-local-to-the-internet.md).

---

## <span class="translation-source-anchor" id="auto-generated-shell-tools"></span>Автоматично створювані інструменти для шелів

Деякі вебінструменти та утиліти командного рядка можуть створювати корисне навантаження bind- і reverse-shell для різних інтерпретаторів та операційних систем:

- **reverse-shell.sh** і **revshells.com** — вебгенератори корисного навантаження.<sup>[[1]](#references)[[2]](#references)</sup>
- **Shellerator**, **ShellPop**, **ShellReverse**, **Генератор реверс-шеллу**, **revshellgen**, і **rsg** створюють корисне навантаження з командного рядка або через локальний інтерфейс.<sup>[[3]](#references)[[4]](#references)[[5]](#references)[[8]](#references)[[9]](#references)[[10]](#references)</sup>
- **xc** — це невеликий кросплатформний reverse-shell для Linux і Windows.<sup>[[7]](#references)</sup>
- **pyminifier** — не генератор шелів, але може мінімізувати або обфускувати корисне навантаження Python, якщо таке перетворення доречне.<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [reverse-shell.sh — генератор reverse-shell](https://reverse-shell.sh/)
- [2] [revshells.com — генератор reverse-shell](https://www.revshells.com/)
- [3] [Shellerator — інструмент командного рядка для створення bind- і reverse-shell різними мовами](https://github.com/ShutdownRepo/shellerator)
- [4] [ShellPop — створюйте шели як профі](https://github.com/0x00-0x00/ShellPop)
- [5] [ShellReverse — генератор reverse-shell для Python, Perl, Ruby, Bash, Netcat, PHP, Java, PowerShell тощо](https://github.com/cybervaca/ShellReverse)
- [6] [pyminifier — мінімізатор/обфускатор коду Python](https://liftoff.github.io/pyminifier/)
- [7] [xc — невеликий reverse-shell для Linux і Windows](https://github.com/xct/xc/)
- [8] [Генератор зворотного шелу](https://weibell.github.io/reverse-shell-generator/)
- [9] [revshellgen — генератор reverse-shell, написаний на Python 3](https://github.com/t0thkr1s/revshellgen)
- [10] [rsg (ReverShellGenerator) — інструмент для створення різних способів отримання зворотної оболонки](https://github.com/mthbernardes/rsg)

{{#include ../../banners/hacktricks-training.md}}
