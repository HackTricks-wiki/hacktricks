# <span class="translation-source-anchor" id="reverse-shells"></span>Shell ngược

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="shells---linux"></span>[Shell - Linux](linux.md)

---

## <span class="translation-source-anchor" id="shells---windows"></span>[Shell - Windows](windows.md)

Nếu không thể thiết lập kết nối ngược nhưng vẫn thực thi được lệnh, hãy xem [các shell chuyển tiếp qua kênh RCE hiện có](../forward-shells-over-rce.md).

## <span class="translation-source-anchor" id="virtualized-windows-payload-execution"></span>Thực thi payload Windows ảo hóa

{{#ref}}
../../windows-hardening/virtualized-payload-execution.md
{{#endref}}

---

## <span class="translation-source-anchor" id="msfvenom---cheatsheet"></span>[Bảng hướng dẫn nhanh về MSFVenom](msfvenom.md)

---

## <span class="translation-source-anchor" id="full-ttys"></span>[TTY đầy đủ](full-ttys.md)

Để có thể truy cập trình lắng nghe cục bộ qua internet, hãy xem [các tùy chọn đường hầm HTTP và TCP công khai](../expose-local-to-the-internet.md).

---

## <span class="translation-source-anchor" id="auto-generated-shell-tools"></span>Công cụ shell tự động tạo

Một số công cụ web và dòng lệnh có thể tạo payload bind shell và reverse shell cho nhiều trình thông dịch và hệ điều hành khác nhau:

- **reverse-shell.sh** và **revshells.com** cung cấp trình tạo payload chạy trên trình duyệt.<sup>[[1]](#references)[[2]](#references)</sup>
- **Shellerator**, **ShellPop**, **ShellReverse**, **Trình tạo reverse shell**, **revshellgen**, và **rsg** tạo payload bằng dòng lệnh hoặc giao diện cục bộ.<sup>[[3]](#references)[[4]](#references)[[5]](#references)[[8]](#references)[[9]](#references)[[10]](#references)</sup>
- **xc** là một reverse shell nhỏ, đa nền tảng dành cho Linux và Windows.<sup>[[7]](#references)</sup>
- **pyminifier** không phải là công cụ tạo shell, nhưng có thể rút gọn hoặc làm rối mã các payload Python khi cần chuyển đổi như vậy.<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [reverse-shell.sh - Trình tạo reverse shell](https://reverse-shell.sh/)
- [2] [revshells.com - Trình tạo reverse shell](https://www.revshells.com/)
- [3] [Shellerator - Công cụ CLI tạo bind shell và reverse shell bằng nhiều ngôn ngữ](https://github.com/ShutdownRepo/shellerator)
- [4] [ShellPop - Tạo shell như bậc thầy](https://github.com/0x00-0x00/ShellPop)
- [5] [ShellReverse - Công cụ tạo reverse shell cho python, perl, ruby, bash, netcat, php, java, powershell, v.v.](https://github.com/cybervaca/ShellReverse)
- [6] [pyminifier - Công cụ rút gọn/làm rối mã Python](https://liftoff.github.io/pyminifier/)
- [7] [xc - Reverse shell nhỏ gọn cho Linux và Windows](https://github.com/xct/xc/)
- [8] [Trình tạo Reverse Shell](https://weibell.github.io/reverse-shell-generator/)
- [9] [revshellgen - Trình tạo reverse shell viết bằng Python 3](https://github.com/t0thkr1s/revshellgen)
- [10] [rsg (ReverShellGenerator) - Công cụ tạo nhiều cách khác nhau để tạo reverse shell](https://github.com/mthbernardes/rsg)

{{#include ../../banners/hacktricks-training.md}}
