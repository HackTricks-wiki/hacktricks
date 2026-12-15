# <span class="translation-source-anchor" id="reverse-shells"></span>리버스 셸

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="shells---linux"></span>[셸 - Linux](linux.md)

---

## <span class="translation-source-anchor" id="shells---windows"></span>[셸 - Windows](windows.md)

리버스 연결을 설정할 수 없지만 명령 실행은 가능한 경우, [기존 RCE 채널을 통한 포워드 셸](../forward-shells-over-rce.md)을 참조하세요.

## <span class="translation-source-anchor" id="virtualized-windows-payload-execution"></span>가상화된 Windows 페이로드 실행

{{#ref}}
../../windows-hardening/virtualized-payload-execution.md
{{#endref}}

---

## <span class="translation-source-anchor" id="msfvenom---cheatsheet"></span>[MSFVenom - 치트 시트](msfvenom.md)

---

## <span class="translation-source-anchor" id="full-ttys"></span>[완전한 TTY](full-ttys.md)

로컬 리스너를 인터넷에서 접근할 수 있게 하려면 [공개 HTTP 및 TCP 터널 옵션](../expose-local-to-the-internet.md)을 참조하세요.

---

## <span class="translation-source-anchor" id="auto-generated-shell-tools"></span>자동 생성 셸 도구

여러 웹 및 명령줄 도우미를 사용하면 다양한 인터프리터와 운영 체제용 바인드 및 리버스 셸 페이로드를 생성할 수 있습니다:

- **reverse-shell.sh**와 **revshells.com**은 브라우저 기반 페이로드 생성기를 제공합니다.<sup>[[1]](#references)[[2]](#references)</sup>
- **Shellerator**, **ShellPop**, **ShellReverse**, **리버스 셸 생성기**, **revshellgen**, 그리고 **rsg**는 명령줄이나 로컬 인터페이스에서 페이로드를 생성합니다.<sup>[[3]](#references)[[4]](#references)[[5]](#references)[[8]](#references)[[9]](#references)[[10]](#references)</sup>
- **xc**는 Linux와 Windows에서 사용할 수 있는 작고 크로스 플랫폼인 리버스 셸입니다.<sup>[[7]](#references)</sup>
- **pyminifier**는 셸 생성기가 아니지만, 이러한 변환이 유용할 때 Python 페이로드를 축소하거나 난독화할 수 있습니다.<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [reverse-shell.sh - 리버스 셸 생성기](https://reverse-shell.sh/)
- [2] [revshells.com - 리버스 셸 생성기](https://www.revshells.com/)
- [3] [Shellerator - 여러 언어로 바인드 및 리버스 셸을 생성하는 CLI 도구](https://github.com/ShutdownRepo/shellerator)
- [4] [ShellPop - 셸을 마스터처럼 띄우기](https://github.com/0x00-0x00/ShellPop)
- [5] [ShellReverse - Python, Perl, Ruby, Bash, netcat, PHP, Java, PowerShell 등을 위한 리버스 셸 생성기](https://github.com/cybervaca/ShellReverse)
- [6] [pyminifier - Python 코드 축소기/난독화 도구](https://liftoff.github.io/pyminifier/)
- [7] [xc - Linux 및 Windows용 소형 리버스 셸](https://github.com/xct/xc/)
- [8] [리버스 셸 생성기](https://weibell.github.io/reverse-shell-generator/)
- [9] [revshellgen - Python 3으로 작성된 리버스 셸 생성기](https://github.com/t0thkr1s/revshellgen)
- [10] [rsg (ReverShellGenerator) - 리버스 셸을 생성하는 다양한 방법을 제공하는 도구](https://github.com/mthbernardes/rsg)

{{#include ../../banners/hacktricks-training.md}}
