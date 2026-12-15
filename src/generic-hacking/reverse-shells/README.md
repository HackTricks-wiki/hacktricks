# <span class="translation-source-anchor" id="reverse-shells"></span>Obrnute ljuske

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="shells---linux"></span>[Ljuske - Linux](linux.md)

---

## <span class="translation-source-anchor" id="shells---windows"></span>[Ljuske - Windows](windows.md)

Ako nije moguće uspostaviti obrnutu vezu, ali je izvršavanje komandi i dalje dostupno, pogledajte [prosleđene ljuske preko postojećeg RCE kanala](../forward-shells-over-rce.md).

## <span class="translation-source-anchor" id="virtualized-windows-payload-execution"></span>Izvršavanje virtuelizovanog Windows korisnog sadržaja

{{#ref}}
../../windows-hardening/virtualized-payload-execution.md
{{#endref}}

---

## <span class="translation-source-anchor" id="msfvenom---cheatsheet"></span>[MSFVenom - podsetnik](msfvenom.md)

---

## <span class="translation-source-anchor" id="full-ttys"></span>[Potpuni TTY-ji](full-ttys.md)

Da biste omogućili pristup lokalnom slušaocu preko interneta, pogledajte [opcije javnih HTTP i TCP tunela](../expose-local-to-the-internet.md).

---

## <span class="translation-source-anchor" id="auto-generated-shell-tools"></span>Automatski generisani alati za ljuske

Nekoliko veb-alata i pomoćnih programa komandne linije može da generiše korisni sadržaj za vezivanje i obrnute ljuske za različite interpretere i operativne sisteme:

- **reverse-shell.sh** i **revshells.com** nude generatore korisnog sadržaja koji rade u pregledaču.<sup>[[1]](#references)[[2]](#references)</sup>
- **Shellerator**, **ShellPop**, **ShellReverse**, **Generator reverse shell-a**, **revshellgen**, i **rsg** generišu korisni sadržaj iz komandne linije ili lokalnog interfejsa.<sup>[[3]](#references)[[4]](#references)[[5]](#references)[[8]](#references)[[9]](#references)[[10]](#references)</sup>
- **xc** je mala višeplatformska obrnuta ljuska za Linux i Windows.<sup>[[7]](#references)</sup>
- **pyminifier** nije generator ljuski, ali može da minimizuje ili zamagli Python korisni sadržaj kada je takva transformacija korisna.<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [reverse-shell.sh - Generator obrnutih ljuski](https://reverse-shell.sh/)
- [2] [revshells.com - Generator obrnutih ljuski](https://www.revshells.com/)
- [3] [Shellerator - CLI alat za generisanje ljuski za vezivanje i obrnutih ljuski na više jezika](https://github.com/ShutdownRepo/shellerator)
- [4] [ShellPop - Pokrenite ljuske kao majstor](https://github.com/0x00-0x00/ShellPop)
- [5] [ShellReverse - Kreator obrnutih ljuski za Python, Perl, Ruby, Bash, Netcat, PHP, Java, PowerShell itd.](https://github.com/cybervaca/ShellReverse)
- [6] [pyminifier - Minimizator/zamagljivač Python koda](https://liftoff.github.io/pyminifier/)
- [7] [xc - Mala obrnuta ljuska za Linux i Windows](https://github.com/xct/xc/)
- [8] [Generator obrnutih ljuski](https://weibell.github.io/reverse-shell-generator/)
- [9] [revshellgen - Generator obrnute ljuske napisan u Pythonu 3](https://github.com/t0thkr1s/revshellgen)
- [10] [rsg (ReverShellGenerator) - Алат за генерисање различитих начина за обрнуту љуску](https://github.com/mthbernardes/rsg)

{{#include ../../banners/hacktricks-training.md}}
