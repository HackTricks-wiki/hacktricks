# <span class="translation-source-anchor" id="linux-privilege-escalation-checklist"></span>Danh sách kiểm tra leo thang đặc quyền Linux

{{#include ../../banners/hacktricks-training.md}}

# <span class="translation-source-anchor" id="checklist---linux-privilege-escalation"></span>Danh sách kiểm tra - Leo thang đặc quyền Linux



### <span class="translation-source-anchor" id="best-tool-to-look-for-linux-local-privilege-escalation-vectors-linpeas"></span>**Công cụ tốt nhất để tìm các vectơ leo thang đặc quyền cục bộ trên Linux:** [**LinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/linPEAS)

### <span class="translation-source-anchor" id="system-information"></span>[Thông tin hệ thống](../linux-basics/linux-privilege-escalation/index.html#system-information)

- [ ] Lấy **thông tin hệ điều hành**
- [ ] Kiểm tra [**PATH**](../linux-basics/linux-privilege-escalation/index.html#path), có **thư mục nào có thể ghi** không?
- [ ] Kiểm tra [**biến môi trường**](../linux-basics/linux-privilege-escalation/index.html#env-info), có thông tin nhạy cảm nào không?
- [ ] Tìm [**lỗ hổng khai thác kernel**](../linux-basics/linux-privilege-escalation/index.html#kernel-exploits) **bằng các tập lệnh** (DirtyCow?)
- [ ] Trước khi chạy PoC kernel, hãy xác minh **các điều kiện tiên quyết thực tế**, không chỉ `uname -r`: kiến trúc, các tùy chọn/mô-đun `CONFIG_*` bắt buộc, khả năng tạo namespace và các biện pháp giảm thiểu đang hoạt động. Ví dụ: kiểm tra khả năng sử dụng namespace người dùng/mạng bằng `unshare -Urn true`; các lỗ hổng khai thác netfilter hiện đại có thể yêu cầu `CONFIG_USER_NS`, namespace người dùng không đặc quyền và `CONFIG_NF_TABLES`.<sup>[[3]](#references)</sup>
- [ ] **Kiểm tra** xem [**phiên bản sudo** có dễ bị tấn công không](../linux-basics/linux-privilege-escalation/index.html#sudo-version)
- [ ] [**Dmesg** xác minh chữ ký thất bại](../linux-basics/linux-privilege-escalation/index.html#dmesg-signature-verification-failed)
- [ ] Xem xét [**các cấu hình sai về mô-đun kernel và việc tải mô-đun**](kernel-modules-and-modprobe.md#kernel-module-and-module-loading-misconfigurations): `insmod`, `modinfo`, `lsmod`, `dmesg`, thực thi chữ ký và `modules_disabled`.
- [ ] Kiểm tra [**các đường dẫn có thể bị lạm dụng kernel.modprobe / modprobe_path**](kernel-modules-and-modprobe.md#kernelmodprobe--modprobe_path-abuse-checks) nếu có thể sửa đổi hoặc kích hoạt đường dẫn trình trợ giúp.
- [ ] Kiểm tra [**các đường dẫn /lib/modules có quyền ghi**](kernel-modules-and-modprobe.md#writable-libmodules-review), bao gồm các tệp `.ko*` có thể ghi và siêu dữ liệu `modules.*`.
- [ ] Liệt kê thêm thông tin hệ thống ( [ngày giờ, thống kê hệ thống, thông tin CPU, máy in](../linux-basics/linux-privilege-escalation/index.html#more-system-enumeration))
- [ ] [Liệt kê thêm các cơ chế phòng vệ](../linux-basics/linux-privilege-escalation/index.html#enumerate-possible-defenses)

### <span class="translation-source-anchor" id="drives"></span>[Ổ đĩa](../linux-basics/linux-privilege-escalation/index.html#drives)

- [ ] **Liệt kê các ổ đĩa đã gắn kết**
- [ ] **Có ổ đĩa nào chưa được gắn kết không?**
- [ ] **Có thông tin đăng nhập nào trong fstab không?**

### <span class="translation-source-anchor" id="installed-software"></span>[**Phần mềm đã cài đặt**](../linux-basics/linux-privilege-escalation/index.html#installed-software)

- [ ] **Kiểm tra xem có**[ **phần mềm hữu ích**](../linux-basics/linux-privilege-escalation/index.html#useful-software) **được cài đặt**
- [ ] **Kiểm tra** [**phần mềm dễ bị tấn công**](../linux-basics/linux-privilege-escalation/index.html#vulnerable-software-installed) **đã cài đặt**
- [ ] Trên Debian/Ubuntu, hãy kiểm tra xem **quét trình thông dịch của needrestart** đã được cài đặt/bật chưa: `dpkg-query -W needrestart 2>/dev/null; grep -R interpscan /etc/needrestart 2>/dev/null`. Các bản dựng dễ bị tấn công đã vượt qua ranh giới đặc quyền bằng cách tái sử dụng `PYTHONPATH`/`RUBYLIB` do kẻ tấn công kiểm soát, chạy đua với `/proc/<pid>/exe`, hoặc quét các đường dẫn Perl do kẻ tấn công kiểm soát khi APT hoặc `unattended-upgrades` gọi needrestart với quyền root.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="processes"></span>[Tiến trình](../linux-basics/linux-privilege-escalation/index.html#processes)

- [ ] Có **phần mềm không xác định nào đang chạy** không?
- [ ] Có phần mềm nào đang chạy với **nhiều đặc quyền hơn mức cần thiết** không?
- [ ] Tìm **lỗ hổng khai thác được trong các tiến trình đang chạy** (đặc biệt là phiên bản đang chạy).
- [ ] Bạn có thể **sửa đổi tệp nhị phân** của tiến trình nào đang chạy không?
- [ ] **Giám sát các tiến trình** và kiểm tra xem có tiến trình đáng chú ý nào thường xuyên chạy không.
- [ ] Bạn có thể **đọc** một phần **bộ nhớ tiến trình** đáng chú ý nào không (nơi có thể lưu mật khẩu)?

### <span class="translation-source-anchor" id="scheduledcron-jobs"></span>[Tác vụ đã lên lịch/Cron?](../linux-basics/linux-privilege-escalation/index.html#scheduled-jobs)

- [ ] Có cron nào sửa đổi [**PATH** ](../linux-basics/linux-privilege-escalation/index.html#cron-path)và bạn có thể **ghi** vào đó không?
- [ ] Có [**ký tự đại diện** ](../linux-basics/linux-privilege-escalation/index.html#cron-using-a-script-with-a-wildcard-wildcard-injection)nào trong tác vụ cron không?
- [ ] Có [**tập lệnh có thể sửa đổi** ](../linux-basics/linux-privilege-escalation/index.html#cron-script-overwriting-and-symlink)nào đang được **thực thi** hoặc nằm trong **thư mục có thể sửa đổi** không?
- [ ] Bạn có phát hiện tập lệnh **nào** có thể hoặc đang được [**thực thi** rất **thường xuyên**](../linux-basics/linux-privilege-escalation/index.html#frequent-cron-jobs) không? (mỗi 1, 2 hoặc 5 phút)

### <span class="translation-source-anchor" id="services"></span>[Dịch vụ](../linux-basics/linux-privilege-escalation/index.html#services)

- [ ] Có tệp **.service có quyền ghi** nào không?
- [ ] Có **tệp nhị phân có quyền ghi** nào được **dịch vụ** thực thi không?
- [ ] Có **trợ giúp, cấu hình hoặc tệp môi trường có quyền ghi nào được một unit chạy với quyền root tham chiếu** không (`ExecStartPre=`, `ExecStartPost=`, `EnvironmentFile=`)? Kiểm tra unit đã hợp nhất bằng `systemctl cat <unit>` và xem xét [việc lạm dụng tệp dịch vụ/socket](../interesting-files-permissions/write-to-root.md).
- [ ] Một quy trình đặc quyền chạy theo yêu cầu có chạy trình trợ giúp trong thư mục có quyền ghi nhưng đặc quyền thấp hơn không? Kiểm tra cả trình trợ giúp lẫn thư mục cha của nó để tìm [việc thực thi bằng quyền root các đường dẫn có thể bị người dùng sửa đổi](../interesting-files-permissions/write-to-root.md#root-executing-user-writable-scriptsbinaries); các trình trợ giúp chạy trong thời gian ngắn có thể chỉ xuất hiện khi quy trình đang chạy.
- [ ] Có **thư mục có quyền ghi trong PATH của systemd** nào không?
- [ ] Có **tệp bổ sung của unit systemd có quyền ghi** nào trong `/etc/systemd/system/<unit>.d/*.conf` có thể ghi đè `ExecStart`/`User` không?<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="timers"></span>[Bộ hẹn giờ](../linux-basics/linux-privilege-escalation/index.html#timers)

- [ ] Có **bộ hẹn giờ có thể ghi** nào không?

### <span class="translation-source-anchor" id="sockets"></span>[Socket](../linux-basics/linux-privilege-escalation/index.html#sockets)

- [ ] Có tệp **.socket có thể ghi** nào không?
- [ ] Bạn có thể **giao tiếp với socket nào** không?
- [ ] Có **socket HTTP** nào chứa thông tin đáng chú ý không?
- [ ] Bạn có thể truy cập [**API của bộ chạy container hoặc tác nhân nút**](../containers-namespaces/container-security/runtime-api-and-daemon-exposure.md) nào như `docker.sock`, `containerd.sock`, `crio.sock`, `podman.sock`, `buildkitd.sock` hoặc điểm cuối kubelet không? Thử API HTTP/gRPC thô ngay cả khi không có CLI thường dùng.

### [D-Bus](../linux-basics/linux-privilege-escalation/index.html#d-bus)

- [ ] Bạn có thể **giao tiếp qua D-Bus nào** không?

### <span class="translation-source-anchor" id="network"></span>[Mạng](../linux-basics/linux-privilege-escalation/index.html#network)

- [ ] Liệt kê mạng để biết bạn đang ở đâu
- [ ] Có **cổng mở nào trước đây bạn không thể truy cập** trước khi mở shell bên trong máy không?
- [ ] Bạn có thể **nghe lén lưu lượng mạng** bằng `tcpdump` không?

### <span class="translation-source-anchor" id="users"></span>[Người dùng](../linux-basics/linux-privilege-escalation/index.html#users)

- [ ] **Liệt kê** người dùng/nhóm chung
- [ ] Bạn có **UID rất lớn** không? **Máy** có **lỗ hổng** không?
- [ ] Bạn có thể [**nâng cấp đặc quyền nhờ một nhóm**](../user-information/interesting-groups-linux-pe/index.html) mà bạn thuộc về không?
- [ ] Dữ liệu **bảng tạm** ?
- [ ] Chính sách mật khẩu?
- [ ] Hãy thử **dùng** mọi **mật khẩu đã biết** mà bạn đã phát hiện trước đó để đăng nhập **bằng từng** **người dùng** có thể. Cũng hãy thử đăng nhập mà không cần mật khẩu.

### <span class="translation-source-anchor" id="writable-path"></span>[PATH có thể ghi](../linux-basics/linux-privilege-escalation/index.html#writable-path-abuses)

- [ ] Nếu bạn có **quyền ghi vào một thư mục trong PATH** , bạn có thể nâng cấp đặc quyền

### <span class="translation-source-anchor" id="sudo-and-suid-commands"></span>[Lệnh SUDO và SUID](../linux-basics/linux-privilege-escalation/index.html#sudo-and-suid)

- [ ] Bạn có thể thực thi **bất kỳ lệnh nào bằng sudo** không? Bạn có thể dùng nó để ĐỌC, GHI hoặc THỰC THI bất cứ thứ gì với quyền root không? ([**GTFOBins**](https://gtfobins.github.io))
- [ ] Nếu `sudo -l` cho phép `sudoedit`, hãy kiểm tra **lỗi chèn tham số sudoedit** (CVE-2023-22809) qua `SUDO_EDITOR`/`VISUAL`/`EDITOR` để chỉnh sửa các tệp tùy ý trên những phiên bản dễ bị tấn công (`sudo -V` < 1.9.12p2). Ví dụ: `SUDO_EDITOR="vim -- /etc/sudoers" sudoedit /etc/hosts`.<sup>[[1]](#references)</sup>
- [ ] Có **tệp nhị phân SUID có thể khai thác** nào không? ([**GTFOBins**](https://gtfobins.github.io))
- [ ] Các lệnh [**sudo** có bị **giới hạn** theo **đường dẫn** không? Bạn có thể **vượt qua** các giới hạn đó](../linux-basics/linux-privilege-escalation/index.html#sudo-execution-bypassing-paths) không?
- [ ] [**Tệp nhị phân Sudo/SUID không chỉ định đường dẫn**](../linux-basics/linux-privilege-escalation/index.html#sudo-command-suid-binary-without-command-path)?
- [ ] [**Tệp nhị phân SUID có chỉ định đường dẫn**](../linux-basics/linux-privilege-escalation/index.html#suid-binary-with-command-path)? Vượt qua
- [ ] [**Lỗ hổng LD_PRELOAD**](../interesting-files-permissions/suid-shared-library-and-linker-abuse.md#ld_preload-ld_library_path-and-suid)
- [ ] [**Thiếu thư viện .so trong tệp nhị phân SUID**](../interesting-files-permissions/suid-shared-library-and-linker-abuse.md#missing-shared-object-injection) từ một thư mục có thể ghi?
- [ ] [**RPATH/RUNPATH của SUID hoặc đường dẫn thư viện có thể ghi**](../interesting-files-permissions/suid-shared-library-and-linker-abuse.md#rpath-and-runpath)?
- [ ] Có sẵn [**token SUDO**](../linux-basics/linux-privilege-escalation/index.html#reusing-sudo-tokens) nào không? [**Bạn có thể tạo token SUDO**](../linux-basics/linux-privilege-escalation/index.html#var-run-sudo-ts-less-than-username-greater-than) không?
- [ ] Bạn có thể [**đọc hoặc sửa đổi các tệp sudoers**](../linux-basics/linux-privilege-escalation/index.html#etc-sudoers-etc-sudoers-d) không?
- [ ] Bạn có thể [**sửa đổi /etc/ld.so.conf.d/**](../interesting-files-permissions/suid-shared-library-and-linker-abuse.md#linker-configuration) không?
- [ ] Lệnh [**DOAS của OpenBSD**](../linux-basics/linux-privilege-escalation/index.html#doas)

### <span class="translation-source-anchor" id="capabilities"></span>[Khả năng](../linux-basics/linux-privilege-escalation/index.html#capabilities)

- [ ] Có tệp nhị phân nào có **capability bất thường** không?

### <span class="translation-source-anchor" id="acls"></span>[ACL](../linux-basics/linux-privilege-escalation/index.html#acls)

- [ ] Có tệp nào có **ACL bất thường** không?

### <span class="translation-source-anchor" id="open-shell-sessions"></span>[Các phiên shell đang mở](../linux-basics/linux-privilege-escalation/index.html#open-shell-sessions)

- [ ] **màn hình**
- [ ] **tmux**

### [SSH](../linux-basics/linux-privilege-escalation/index.html#ssh)

- [ ] **Debian** [**PRNG OpenSSL có thể dự đoán - CVE-2008-0166**](../linux-basics/linux-privilege-escalation/index.html#debian-openssl-predictable-prng-cve-2008-0166)
- [ ] [**Các giá trị cấu hình SSH đáng chú ý**](../linux-basics/linux-privilege-escalation/index.html#ssh-interesting-configuration-values)

### <span class="translation-source-anchor" id="interesting-files"></span>[Tệp đáng chú ý](../linux-basics/linux-privilege-escalation/index.html#interesting-files)

- [ ] **Tệp hồ sơ** - Đọc dữ liệu nhạy cảm? Ghi để leo thang đặc quyền?
- [ ] **Tệp passwd/shadow** - Đọc dữ liệu nhạy cảm? Ghi để leo thang đặc quyền?
- [ ] **Kiểm tra các thư mục thường chứa nội dung đáng chú ý** để tìm dữ liệu nhạy cảm
- [ ] **Tệp ở vị trí bất thường/do bạn sở hữu,** bạn có thể truy cập hoặc chỉnh sửa các tệp thực thi này
- [ ] **Được sửa đổi** trong vài phút gần đây
- [ ] **Tệp cơ sở dữ liệu Sqlite**
- [ ] **Tệp ẩn**
- [ ] **Tập lệnh/tệp nhị phân trong PATH**
- [ ] **Tệp web** (mật khẩu?)
- [ ] **Bản sao lưu**?
- [ ] **Các tệp thường chứa mật khẩu đã biết**: Dùng **Linpeas** và **LaZagne**
- [ ] **Tìm kiếm chung**

### <span class="translation-source-anchor" id="writable-files"></span>[**Tệp có thể ghi**](../linux-basics/linux-privilege-escalation/index.html#writable-files)

- [ ] **Chỉnh sửa thư viện Python** để thực thi lệnh tùy ý?
- [ ] Bạn có thể **chỉnh sửa tệp nhật ký** không? Khai thác **Logtotten**
- [ ] Bạn có thể **chỉnh sửa /etc/sysconfig/network-scripts/** không? Khai thác trên Centos/Redhat
- [ ] Bạn có thể [**ghi vào các tệp ini, int.d, systemd hoặc rc.d**](../linux-basics/linux-privilege-escalation/index.html#init-init-d-systemd-and-rc-d) không?

### <span class="translation-source-anchor" id="other-tricks"></span>[**Mẹo khác**](../linux-basics/linux-privilege-escalation/index.html#other-tricks)

- [ ] Bạn có thể [**lợi dụng NFS để leo thang đặc quyền**](../linux-basics/linux-privilege-escalation/index.html#nfs-privilege-escalation) không?
- [ ] Bạn có cần [**thoát khỏi shell bị hạn chế**](../linux-basics/linux-privilege-escalation/index.html#escaping-from-restricted-shells) không?



## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [Khuyến cáo về Sudo: sudoedit cho phép chỉnh sửa tệp tùy ý](https://www.sudo.ws/security/advisories/sudoedit_any/)
- [2] [Tài liệu Oracle Linux: cấu hình drop-in của systemd](https://docs.oracle.com/en/operating-systems/oracle-linux/8/systemd/ModifyingsystemdConfigurationFiles.html)
- [3] [Notselwyn: yêu cầu khai thác và nghiên cứu CVE-2024-1086](https://github.com/Notselwyn/CVE-2024-1086)
- [4] [Thông báo bảo mật của Qualys: LPE trong needrestart](https://www.qualys.com/2024/11/19/needrestart/needrestart.txt)
{{#include ../../banners/hacktricks-training.md}}
