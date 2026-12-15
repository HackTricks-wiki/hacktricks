# <span class="translation-source-anchor" id="reverse-shells"></span>Ters Kabuklar

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="shells---linux"></span>[Kabuklar - Linux](linux.md)

---

## <span class="translation-source-anchor" id="shells---windows"></span>[Kabuklar - Windows](windows.md)

Ters bağlantı kurulamıyor ancak komut çalıştırma hâlâ mümkünse [mevcut bir RCE kanalı üzerinden ileri yönlü kabuklara](../forward-shells-over-rce.md) bakın.

## <span class="translation-source-anchor" id="virtualized-windows-payload-execution"></span>Sanallaştırılmış Windows yükü çalıştırma

{{#ref}}
../../windows-hardening/virtualized-payload-execution.md
{{#endref}}

---

## <span class="translation-source-anchor" id="msfvenom---cheatsheet"></span>[MSFVenom - Hile Sayfası](msfvenom.md)

---

## <span class="translation-source-anchor" id="full-ttys"></span>[Tam TTY'ler](full-ttys.md)

Yerel bir dinleyiciyi internet üzerinden erişilebilir kılmak için [genel HTTP ve TCP tüneli seçeneklerine](../expose-local-to-the-internet.md) bakın.

---

## <span class="translation-source-anchor" id="auto-generated-shell-tools"></span>Otomatik oluşturulan kabuk araçları

Çeşitli web ve komut satırı yardımcıları, farklı yorumlayıcılar ve işletim sistemleri için bağlama ve ters kabuk yükleri oluşturabilir:

- **reverse-shell.sh** ve **revshells.com** , tarayıcı tabanlı yük oluşturucular sunar.<sup>[[1]](#references)[[2]](#references)</sup>
- **Shellerator**, **ShellPop**, **ShellReverse**, **Ters Kabuk Oluşturucu**, **revshellgen**, ve **rsg** , komut satırından veya yerel bir arayüzden yükler oluşturur.<sup>[[3]](#references)[[4]](#references)[[5]](#references)[[8]](#references)[[9]](#references)[[10]](#references)</sup>
- **xc** , Linux ve Windows için küçük, platformlar arası bir ters kabuktur.<sup>[[7]](#references)</sup>
- **pyminifier** bir kabuk oluşturucu değildir; ancak bu dönüşümün yararlı olduğu durumlarda Python yüklerini küçültebilir veya gizleyebilir.<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [reverse-shell.sh - Ters kabuk oluşturucu](https://reverse-shell.sh/)
- [2] [revshells.com - Ters kabuk oluşturucu](https://www.revshells.com/)
- [3] [Shellerator - Birden çok dilde bağlama ve ters kabuklar oluşturmaya yönelik CLI aracı](https://github.com/ShutdownRepo/shellerator)
- [4] [ShellPop - Usta gibi kabukları patlatın](https://github.com/0x00-0x00/ShellPop)
- [5] [ShellReverse - Python, Perl, Ruby, Bash, Netcat, PHP, Java, PowerShell vb. için ters kabuk oluşturucu](https://github.com/cybervaca/ShellReverse)
- [6] [pyminifier - Python kodu küçültücü/gizleyici](https://liftoff.github.io/pyminifier/)
- [7] [xc - Linux ve Windows için küçük ters kabuk](https://github.com/xct/xc/)
- [8] [Ters Kabuk Oluşturucu](https://weibell.github.io/reverse-shell-generator/)
- [9] [revshellgen - Python 3 ile yazılmış ters kabuk oluşturucu](https://github.com/t0thkr1s/revshellgen)
- [10] [rsg (ReverShellGenerator) - Ters kabuk oluşturmanın çeşitli yollarını sağlayan araç](https://github.com/mthbernardes/rsg)

{{#include ../../banners/hacktricks-training.md}}
