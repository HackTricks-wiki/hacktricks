# <span class="translation-source-anchor" id="reverse-shells"></span>रिवर्स शेल

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="shells---linux"></span>[शेल - Linux](linux.md)

---

## <span class="translation-source-anchor" id="shells---windows"></span>[शेल - Windows](windows.md)

यदि रिवर्स कनेक्शन स्थापित नहीं हो सकता, लेकिन कमांड निष्पादन उपलब्ध है, तो [मौजूदा RCE चैनल पर फ़ॉरवर्ड शेल](../forward-shells-over-rce.md) देखें।

## <span class="translation-source-anchor" id="virtualized-windows-payload-execution"></span>वर्चुअलाइज़ किए गए Windows पेलोड का निष्पादन

{{#ref}}
../../windows-hardening/virtualized-payload-execution.md
{{#endref}}

---

## <span class="translation-source-anchor" id="msfvenom---cheatsheet"></span>[MSFVenom - चीटशीट](msfvenom.md)

---

## <span class="translation-source-anchor" id="full-ttys"></span>[पूर्ण TTY](full-ttys.md)

लोकल लिसनर को इंटरनेट से पहुँच योग्य बनाने के लिए, [सार्वजनिक HTTP और TCP टनल विकल्प](../expose-local-to-the-internet.md) देखें।

---

## <span class="translation-source-anchor" id="auto-generated-shell-tools"></span>स्वतः जनरेट किए गए शेल टूल

कई वेब और कमांड-लाइन हेल्पर अलग-अलग इंटरप्रेटर और ऑपरेटिंग सिस्टम के लिए बाइंड और रिवर्स शेल पेलोड जनरेट कर सकते हैं:

- **reverse-shell.sh** और **revshells.com** ब्राउज़र-आधारित पेलोड जनरेटर उपलब्ध कराते हैं।<sup>[[1]](#references)[[2]](#references)</sup>
- **Shellerator**, **ShellPop**, **ShellReverse**, **रिवर्स शेल जनरेटर**, **revshellgen**, और **rsg** कमांड लाइन या लोकल इंटरफ़ेस से पेलोड जनरेट करते हैं।<sup>[[3]](#references)[[4]](#references)[[5]](#references)[[8]](#references)[[9]](#references)[[10]](#references)</sup>
- **xc** Linux और Windows के लिए एक छोटा क्रॉस-प्लेटफ़ॉर्म रिवर्स शेल है।<sup>[[7]](#references)</sup>
- **pyminifier** शेल जनरेटर नहीं है, लेकिन उपयोगी होने पर Python पेलोड को छोटा या अस्पष्ट कर सकता है।<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [reverse-shell.sh - रिवर्स शेल जनरेटर](https://reverse-shell.sh/)
- [2] [revshells.com - रिवर्स शेल जनरेटर](https://www.revshells.com/)
- [3] [Shellerator - कई भाषाओं में बाइंड और रिवर्स शेल जनरेट करने का CLI टूल](https://github.com/ShutdownRepo/shellerator)
- [4] [ShellPop - माहिर की तरह शेल पॉप करें](https://github.com/0x00-0x00/ShellPop)
- [5] [ShellReverse - python, perl, ruby, bash, netcat, php, java, powershell आदि के लिए रिवर्स शेल क्रिएटर](https://github.com/cybervaca/ShellReverse)
- [6] [pyminifier - Python कोड छोटा करने/अस्पष्ट बनाने वाला टूल](https://liftoff.github.io/pyminifier/)
- [7] [xc - Linux और Windows के लिए छोटा रिवर्स शेल](https://github.com/xct/xc/)
- [8] [रिवर्स शेल जनरेटर](https://weibell.github.io/reverse-shell-generator/)
- [9] [revshellgen - Python 3 में लिखा रिवर्स शेल जनरेटर](https://github.com/t0thkr1s/revshellgen)
- [10] [rsg (ReverShellGenerator) - रिवर्स शेल बनाने के विभिन्न तरीके जनरेट करने का टूल](https://github.com/mthbernardes/rsg)

{{#include ../../banners/hacktricks-training.md}}
