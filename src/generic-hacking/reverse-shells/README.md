# <span class="translation-source-anchor" id="reverse-shells"></span>Makombora ya Reverse Shell

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="shells---linux"></span>[Makombora ya Shell - Linux](linux.md)

---

## <span class="translation-source-anchor" id="shells---windows"></span>[Makombora ya Shell - Windows](windows.md)

Ikiwa muunganisho wa kurudi hauwezi kuanzishwa lakini utekelezaji wa amri bado unawezekana, angalia [makombora ya mbele kupitia njia iliyopo ya RCE](../forward-shells-over-rce.md).

## <span class="translation-source-anchor" id="virtualized-windows-payload-execution"></span>Utekelezaji wa payload ya Windows iliyovirtualishwa

{{#ref}}
../../windows-hardening/virtualized-payload-execution.md
{{#endref}}

---

## <span class="translation-source-anchor" id="msfvenom---cheatsheet"></span>[MSFVenom - Jedwali la Marejeo ya Haraka](msfvenom.md)

---

## <span class="translation-source-anchor" id="full-ttys"></span>[TTY kamili](full-ttys.md)

Ili kufanya kisikilizaji cha ndani kifikiwe kupitia intaneti, angalia [chaguo za handaki za HTTP na TCP za umma](../expose-local-to-the-internet.md).

---

## <span class="translation-source-anchor" id="auto-generated-shell-tools"></span>Zana za shell zinazozalishwa kiotomatiki

Vifaa kadhaa vya wavuti na mstari wa amri vinaweza kutengeneza payload za bind shell na reverse shell kwa wakalimani na mifumo tofauti ya uendeshaji:

- **reverse-shell.sh** na **revshells.com** hutoa jenereta za payload zinazotumia kivinjari.<sup>[[1]](#references)[[2]](#references)</sup>
- **Shellerator**, **ShellPop**, **ShellReverse**, **Jenereta ya Reverse Shell**, **revshellgen**, na **rsg** huzalisha payload kutoka kwenye mstari wa amri au kiolesura cha ndani.<sup>[[3]](#references)[[4]](#references)[[5]](#references)[[8]](#references)[[9]](#references)[[10]](#references)</sup>
- **xc** ni reverse shell ndogo ya mifumo mbalimbali ya Linux na Windows.<sup>[[7]](#references)</sup>
- **pyminifier** si jenereta ya shell, lakini inaweza kupunguza ukubwa au kuficha payload za Python pale mabadiliko hayo yanapofaa.<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [reverse-shell.sh - Jenereta ya reverse shell](https://reverse-shell.sh/)
- [2] [revshells.com - Jenereta ya reverse shell](https://www.revshells.com/)
- [3] [Shellerator - Zana ya CLI ya kutengeneza bind shell na reverse shell kwa lugha nyingi](https://github.com/ShutdownRepo/shellerator)
- [4] [ShellPop - Fungua shell kama bingwa](https://github.com/0x00-0x00/ShellPop)
- [5] [ShellReverse - Kitengeneza reverse shell kwa python, perl, ruby, bash, netcat, php, java, powershell, n.k.](https://github.com/cybervaca/ShellReverse)
- [6] [pyminifier - Kipunguza ukubwa/kifichaji cha msimbo wa Python](https://liftoff.github.io/pyminifier/)
- [7] [xc - Reverse shell ndogo ya Linux na Windows](https://github.com/xct/xc/)
- [8] [Kizalishaji cha Reverse Shell](https://weibell.github.io/reverse-shell-generator/)
- [9] [revshellgen - Jenereta ya reverse shell iliyoandikwa kwa Python 3](https://github.com/t0thkr1s/revshellgen)
- [10] [rsg (ReverShellGenerator) - Zana la kutengeneza njia mbalimbali za kupata reverse shell](https://github.com/mthbernardes/rsg)

{{#include ../../banners/hacktricks-training.md}}
