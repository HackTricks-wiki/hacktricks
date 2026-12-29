# <span class="translation-source-anchor" id="linux-log-analysis-syslog-journalctl-auditd"></span>Phân tích nhật ký Linux (syslog, journalctl, auditd)

{{#include ../../banners/hacktricks-training.md}}

Dùng chương này để xem nhật ký hệ thống và xác thực Linux, bản sao nhật ký systemd, bản ghi kiểm toán, lịch sử lệnh và lịch sử sự kiện USB. Để thu thập dữ liệu trực tiếp từ máy đang chạy, phân tích bộ nhớ, chứng cứ hệ thống tệp và tìm rootkit, hãy xem [Điều tra pháp chứng Linux](linux-forensics.md#initial-information-gathering).

## <span class="translation-source-anchor" id="system-and-authentication-log-files"></span>Tệp nhật ký hệ thống và xác thực

Hệ thống Linux theo dõi hoạt động của người dùng và các sự kiện hệ thống thông qua nhiều tệp nhật ký. Những nhật ký này đóng vai trò then chốt trong việc phát hiện truy cập trái phép, nhiễm phần mềm độc hại và các sự cố bảo mật khác.<sup>[[1]](#references)</sup> Các tệp nhật ký chính gồm:

- **/var/log/syslog** (Debian) hoặc **/var/log/messages** (RedHat): Ghi lại thông báo và hoạt động trên toàn hệ thống.
- **/var/log/auth.log** (Debian) hoặc **/var/log/secure** (RedHat): Ghi lại các lần xác thực, đăng nhập thành công và thất bại.
  - Dùng `grep -iE "session opened for|accepted password|new session|not in sudoers" /var/log/auth.log` để lọc các sự kiện xác thực có liên quan.
- **/var/log/boot.log**: Chứa thông báo khởi động hệ thống.
- **/var/log/maillog** hoặc **/var/log/mail.log**: Ghi nhật ký hoạt động của máy chủ email, hữu ích để theo dõi các dịch vụ liên quan đến email.
- **/var/log/kern.log**: Lưu thông báo của kernel, bao gồm lỗi và cảnh báo.
- **/var/log/dmesg**: Chứa thông báo của trình điều khiển thiết bị.
- **/var/log/faillog**: Ghi lại các lần đăng nhập thất bại, hỗ trợ điều tra vi phạm bảo mật.
- **/var/log/cron**: Ghi nhật ký các lần thực thi tác vụ cron.
- **/var/log/daemon.log**: Theo dõi hoạt động của các dịch vụ chạy nền.
- **/var/log/btmp**: Ghi lại các lần đăng nhập thất bại.
- **/var/log/httpd/**: Chứa nhật ký lỗi và truy cập của Apache HTTPD.
- **/var/log/mysqld.log** hoặc **/var/log/mysql.log**: Ghi nhật ký hoạt động của cơ sở dữ liệu MySQL.
- **/var/log/xferlog**: Ghi lại các lần truyền tệp FTP.
- **/var/log/**: Luôn kiểm tra xem có nhật ký bất thường nào ở đây không.

> [!TIP]
> Các nhật ký hệ thống Linux và hệ thống con kiểm toán có thể bị vô hiệu hóa hoặc xóa trong sự cố xâm nhập hay phần mềm độc hại. Vì nhật ký trên hệ thống Linux thường chứa một số thông tin hữu ích nhất về hoạt động độc hại, kẻ xâm nhập thường xuyên xóa chúng. Do đó, khi kiểm tra các tệp nhật ký hiện có, cần tìm những khoảng trống hoặc mục không theo thứ tự, vì đây có thể là dấu hiệu của việc xóa hoặc giả mạo.

## <span class="translation-source-anchor" id="systemd-journal-triage-journalctl"></span>Phân tích sơ bộ nhật ký systemd (`journalctl`)

Trên các máy chủ Linux hiện đại, **nhật ký systemd** thường là nguồn có giá trị cao nhất để tìm hiểu về **việc thực thi dịch vụ**, **sự kiện xác thực**, **hoạt động gói phần mềm** và **thông báo của kernel/khu vực người dùng**. Trong quá trình ứng phó trực tiếp, hãy cố gắng giữ lại cả nhật ký **lưu trữ lâu dài** (`/var/log/journal/`) và nhật ký **thời gian chạy** (`/run/log/journal/`) vì hoạt động ngắn hạn của kẻ tấn công có thể chỉ tồn tại trong nhật ký sau.<sup>[[2]](#references)</sup>

```bash
# List available boots and pivot around the suspicious one
journalctl --list-boots
journalctl -b -1

# Review a mounted image or copied journal directory offline
journalctl --directory /mnt/image/var/log/journal --list-boots
journalctl --directory /mnt/image/var/log/journal -b -1

# Inspect a single journal file and check integrity/corruption
journalctl --file system.journal --header
journalctl --file system.journal --verify

# High-signal filters
journalctl -u ssh.service
journalctl _SYSTEMD_UNIT=cron.service
journalctl _UID=0
journalctl _EXE=/usr/sbin/useradd
```

Các trường nhật ký hữu ích cho việc phân loại ban đầu gồm `_SYSTEMD_UNIT`, `_EXE`, `_COMM`, `_CMDLINE`, `_UID`, `_GID`, `_PID`, `_BOOT_ID` và `MESSAGE`. Nếu journald được cấu hình không dùng bộ nhớ lưu trữ lâu dài, hãy dự kiến chỉ có dữ liệu gần đây trong `/run/log/journal/`.

### <span class="translation-source-anchor" id="filtering-json-export-and-journal-size"></span>Lọc, xuất JSON và kích thước nhật ký

`journalctl` đọc các mục có cấu trúc từ `systemd-journald` và hỗ trợ lọc theo lần khởi động, mức độ ưu tiên, đơn vị, UID và thời gian tương đối. Kết hợp các bộ lọc đó với đầu ra JSON khi cần lưu giữ hoặc đối chiếu bằng chứng; chỉ lọc thôi không chứng minh được rằng nhật ký chưa bị giả mạo.<sup>[[4]](#references)[[5]](#references)</sup>

```bash
journalctl --list-boots                                #Enumerate boot IDs with timestamps
journalctl -b -1 -p err -o short-iso                   #Previous boot only, severity >= err
journalctl -u nginx.service --since="2025-06-01 01:00" --until="2025-06-01 02:00"
journalctl -u ssh.service -f | grep "Failed password"  #Live brute-force monitoring
journalctl _UID=0 --output=json-pretty --since "1 hour ago"
journalctl --disk-usage                               #Quickly show journal size
sudo journalctl --vacuum-size=1G --vacuum-time=7days   #Trim only after taking evidence
journalctl --no-pager --since="2025-06-01" --until="2025-06-10" > system_logs_2025-06-01_to_06-10.log
```

Thêm `--grep 'Invalid user' --case-sensitive` hoặc `-k` (chỉ thông báo kernel) khi cần bộ lọc chặt chẽ hơn; đồng thời lưu ý có thể kết hợp các tiêu chí `_PID`, `_SYSTEMD_UNIT`, `_HOSTNAME` và `_TRANSPORT` để truy tìm có mục tiêu.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="audit-framework-triage-auditd"></span>Phân loại ban đầu bằng khung kiểm toán (`auditd`)

Nếu đã bật `auditd`, hãy ưu tiên dùng công cụ này khi cần **quy nguồn tiến trình** cho các thay đổi tệp, thực thi lệnh, hoạt động đăng nhập hoặc cài đặt gói.<sup>[[3]](#references)</sup>

```bash
# Fast summaries
aureport --start today --summary -i
aureport --start today --login --failed -i
aureport --start today --executable -i

# Search raw events
ausearch --start today -m EXECVE -i
ausearch --start today -ua 1000 -m USER_CMD,EXECVE -i
ausearch --start today -m SERVICE_START,SERVICE_STOP -i

# Software installation/update events (especially useful on RHEL-like systems)
ausearch -m SOFTWARE_UPDATE -i
```

Khi các quy tắc được triển khai kèm khóa, hãy truy vấn dựa trên các khóa đó thay vì tìm kiếm trong nhật ký thô:

```bash
ausearch --start this-week -k <rule_key> --raw | aureport --file --summary -i
ausearch --start this-week -k <rule_key> --raw | aureport --user --summary -i
```

## <span class="translation-source-anchor" id="user-and-application-history"></span>Lịch sử người dùng và ứng dụng

**Linux lưu lịch sử lệnh riêng cho từng người dùng**, trong các tệp:

- \~/.bash_history
- \~/.zsh_history
- \~/.zsh_sessions/\*
- \~/.python_history
- \~/.\*\_lịch sử

Ngoài ra, lệnh `last -Faiwx` cung cấp danh sách các lần đăng nhập của người dùng. Hãy kiểm tra các lần đăng nhập không xác định hoặc bất thường.

Kiểm tra các tệp có thể cấp thêm đặc quyền:

- Rà soát `/etc/sudoers` để tìm các đặc quyền người dùng bất ngờ có thể đã được cấp.
- Rà soát `/etc/sudoers.d/` để tìm các đặc quyền người dùng bất ngờ có thể đã được cấp.
- Kiểm tra `/etc/groups` để xác định các tư cách thành viên nhóm hoặc quyền bất thường.
- Kiểm tra `/etc/passwd` để xác định các tư cách thành viên nhóm hoặc quyền bất thường.

Một số ứng dụng cũng tạo nhật ký riêng:

- **SSH**: Kiểm tra _\~/.ssh/authorized_keys_ và _\~/.ssh/known_hosts_ để phát hiện các kết nối từ xa trái phép.
- **Máy tính để bàn Gnome**: Kiểm tra _\~/.recently-used.xbel_ để xem các tệp được truy cập gần đây thông qua ứng dụng Gnome.
- **Firefox/Chrome**: Kiểm tra lịch sử duyệt web và nội dung tải xuống tại _\~/.mozilla/firefox_ hoặc _\~/.config/google-chrome_ để tìm hoạt động đáng ngờ.
- **VIM**: Xem lại _\~/.viminfo_ để biết chi tiết sử dụng, chẳng hạn như đường dẫn tệp đã truy cập và lịch sử tìm kiếm.
- **Open Office**: Kiểm tra các lần truy cập tài liệu gần đây có thể cho thấy tệp đã bị xâm phạm.
- **FTP/SFTP**: Xem lại nhật ký trong _\~/.ftp_history_ hoặc _\~/.sftp_history_ để tìm các lần truyền tệp có thể là trái phép.
- **MySQL**: Kiểm tra _\~/.mysql_history_ để xem các truy vấn MySQL đã thực thi, qua đó có thể phát hiện hoạt động cơ sở dữ liệu trái phép.
- **Less**: Phân tích _\~/.lesshst_ để xem lịch sử sử dụng, bao gồm các tệp đã xem và lệnh đã thực thi.
- **Git**: Kiểm tra _\~/.gitconfig_ và _.git/logs_ của dự án để tìm các thay đổi đối với kho lưu trữ.

## <span class="translation-source-anchor" id="usb-event-history-usbrip"></span>Lịch sử sự kiện USB (`usbrip`)

[**usbrip**](https://github.com/snovvcrash/usbrip) là một phần mềm nhỏ được viết hoàn toàn bằng Python 3, dùng để phân tích các tệp nhật ký Linux (`/var/log/syslog*` hoặc `/var/log/messages*`, tùy theo bản phân phối) nhằm tạo bảng lịch sử sự kiện USB.

Điều hữu ích là **biết tất cả các thiết bị USB đã được sử dụng** ; sẽ hữu ích hơn nữa nếu bạn có danh sách USB được phép để tìm các “sự kiện vi phạm” (việc sử dụng USB không có trong danh sách đó).

### <span class="translation-source-anchor" id="installation"></span>Cài đặt

```bash
pip3 install usbrip
usbrip ids download #Download USB ID database
```

### <span class="translation-source-anchor" id="examples"></span>Ví dụ

```bash
usbrip events history #Get USB history of your curent linux machine
usbrip events history --pid 0002 --vid 0e0f --user kali #Search by pid OR vid OR user
#Search for vid and/or pid
usbrip ids download #Downlaod database
usbrip ids search --pid 0002 --vid 0e0f #Search for pid AND vid
```

Xem thêm ví dụ và thông tin trên GitHub: [https://github.com/snovvcrash/usbrip](https://github.com/snovvcrash/usbrip)

## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [Giải thích về nhật ký Linux](https://www.plesk.com/blog/featured/linux-logs-explained/)
- [2] [Phân tích pháp chứng nhật ký Linux](https://stuxnet999.github.io/dfir/linux-journal-forensics/)
- [3] [Red Hat Enterprise Linux 9 - Kiểm tra hệ thống](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/security_hardening/auditing-the-system_security-hardening)
- [4] [Cách sử dụng lệnh journalctl để xem nhật ký Linux](https://www.hostinger.com/tutorials/journalctl-command)
- [5] [journalctl(1) — trang hướng dẫn Linux](https://man7.org/linux/man-pages/man1/journalctl.1.html)

{{#include ../../banners/hacktricks-training.md}}
