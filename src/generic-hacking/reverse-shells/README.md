# <span class="translation-source-anchor" id="reverse-shells"></span>Powłoki zwrotne

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="shells---linux"></span>[Powłoki — Linux](linux.md)

---

## <span class="translation-source-anchor" id="shells---windows"></span>[Powłoki — Windows](windows.md)

Jeśli nie można nawiązać połączenia zwrotnego, ale nadal możliwe jest wykonywanie poleceń, zobacz [powłoki przekierowujące ruch przez istniejący kanał RCE](../forward-shells-over-rce.md).

## <span class="translation-source-anchor" id="virtualized-windows-payload-execution"></span>Wykonywanie ładunków w zwirtualizowanym systemie Windows

{{#ref}}
../../windows-hardening/virtualized-payload-execution.md
{{#endref}}

---

## <span class="translation-source-anchor" id="msfvenom---cheatsheet"></span>[MSFVenom — ściągawka](msfvenom.md)

---

## <span class="translation-source-anchor" id="full-ttys"></span>[Pełne TTY](full-ttys.md)

Aby udostępnić lokalny nasłuchujący serwer w internecie, zobacz [opcje publicznych tuneli HTTP i TCP](../expose-local-to-the-internet.md).

---

## <span class="translation-source-anchor" id="auto-generated-shell-tools"></span>Automatycznie generowane narzędzia do powłok

Kilka narzędzi internetowych i wiersza poleceń może generować ładunki powłok wiążących i zwrotnych dla różnych interpreterów i systemów operacyjnych:

- **reverse-shell.sh** i **revshells.com** udostępniają generatory ładunków działające w przeglądarce.<sup>[[1]](#references)[[2]](#references)</sup>
- **Shellerator**, **ShellPop**, **ShellReverse**, **Generator powłoki zwrotnej**, **revshellgen**, i **rsg** generują ładunki z poziomu wiersza poleceń lub lokalnego interfejsu.<sup>[[3]](#references)[[4]](#references)[[5]](#references)[[8]](#references)[[9]](#references)[[10]](#references)</sup>
- **xc** to niewielka, wieloplatformowa powłoka zwrotna dla systemów Linux i Windows.<sup>[[7]](#references)</sup>
- **pyminifier** nie jest generatorem powłok, ale może minifikować lub zaciemniać ładunki Pythona, gdy takie przekształcenie jest przydatne.<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [reverse-shell.sh — generator powłok zwrotnych](https://reverse-shell.sh/)
- [2] [revshells.com — generator powłok zwrotnych](https://www.revshells.com/)
- [3] [Shellerator — narzędzie CLI do generowania powłok wiążących i zwrotnych w wielu językach](https://github.com/ShutdownRepo/shellerator)
- [4] [ShellPop — odpalaj powłoki jak zawodowiec](https://github.com/0x00-0x00/ShellPop)
- [5] [ShellReverse — generator powłok zwrotnych dla Pythona, Perla, Ruby, Basha, netcata, PHP, Javy, PowerShella itd.](https://github.com/cybervaca/ShellReverse)
- [6] [pyminifier — narzędzie do minifikacji i zaciemniania kodu Pythona](https://liftoff.github.io/pyminifier/)
- [7] [xc — niewielka powłoka zwrotna dla systemów Linux i Windows](https://github.com/xct/xc/)
- [8] [Generator reverse shell](https://weibell.github.io/reverse-shell-generator/)
- [9] [revshellgen — generator powłok zwrotnych napisany w Pythonie 3](https://github.com/t0thkr1s/revshellgen)
- [10] [rsg (ReverShellGenerator) — narzędzie do generowania różnych sposobów uzyskania powłoki zwrotnej](https://github.com/mthbernardes/rsg)

{{#include ../../banners/hacktricks-training.md}}
