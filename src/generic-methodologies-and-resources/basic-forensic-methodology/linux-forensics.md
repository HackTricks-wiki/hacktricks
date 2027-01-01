# <span class="translation-source-anchor" id="linux-forensics"></span>Pháp chứng Linux

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="choose-by-evidence-or-task"></span>Chọn theo bằng chứng hoặc tác vụ

| Chứng cứ hoặc tác vụ | Bắt đầu tại đây |
| --- | --- |
| Máy chủ Linux đang chạy | [Thu thập thông tin ban đầu](#initial-information-gathering) |
| Các chương trình hoặc bản đồ BPF bất thường | [Giám sát eBPF và truy tìm rootkit](#ebpf-telemetry-and-rootkit-hunting) |
| Tệp nhật ký hệ thống hoặc xác thực | [Phân tích nhật ký Linux](linux-log-analysis.md#system-and-authentication-log-files) |
| Nhật ký systemd, trực tiếp hoặc đã sao chép | [Bảo toàn nhật ký và kiểm tra ngoại tuyến](linux-log-analysis.md#systemd-journal-triage-journalctl) |
| Bản ghi kiểm toán | [Quy kết bằng auditd và tìm kiếm theo khóa](linux-log-analysis.md#audit-framework-triage-auditd) |
| Dấu vết syscall của tiến trình | [Phân loại ban đầu bằng strace, SQLite và FTS5](#syscall-trace-triage-with-sqlite-and-fts5) |
| Ảnh đĩa | [Phân tích sơ bộ ảnh đĩa](#disk-image-pre-analysis) |

## <span class="translation-source-anchor" id="initial-information-gathering"></span>Thu thập thông tin ban đầu

### <span class="translation-source-anchor" id="basic-information"></span>Thông tin cơ bản

Trước hết, bạn nên chuẩn bị một **USB** chứa **các tệp nhị phân và thư viện đã biết là an toàn** (bạn có thể tải Ubuntu rồi sao chép các thư mục _/bin_, _/sbin_, _/lib,_ và _/lib64_), sau đó gắn USB, và sửa đổi các biến môi trường để sử dụng những tệp nhị phân đó:

```bash
export PATH=/mnt/usb/bin:/mnt/usb/sbin
export LD_LIBRARY_PATH=/mnt/usb/lib:/mnt/usb/lib64
```

Sau khi cấu hình hệ thống để sử dụng các tệp nhị phân đã biết là an toàn, bạn có thể bắt đầu **trích xuất một số thông tin cơ bản**:

```bash
date #Date and time (Clock may be skewed, Might be at a different timezone)
uname -a #OS info
ifconfig -a || ip a #Network interfaces (promiscuous mode?)
ps -ef #Running processes
netstat -anp #Proccess and ports
lsof -V #Open files
netstat -rn; route #Routing table
df; mount #Free space and mounted devices
free #Meam and swap space
w #Who is connected
last -Faiwx #Logins
lsmod #What is loaded
cat /etc/passwd #Unexpected data?
cat /etc/shadow #Unexpected data?
find /directory -type f -mtime -1 -print #Find modified files during the last minute in the directory
```

#### <span class="translation-source-anchor" id="suspicious-information"></span>Thông tin đáng ngờ

Trong khi thu thập thông tin cơ bản, bạn nên kiểm tra những điều bất thường như:

- **Các tiến trình root** thường chạy với PID thấp, vì vậy nếu tìm thấy một tiến trình root có PID lớn, bạn có thể nghi ngờ
- Kiểm tra **các tài khoản đăng nhập đã đăng ký** của người dùng không có shell trong `/etc/passwd`
- Kiểm tra **các giá trị băm mật khẩu** trong `/etc/shadow` của người dùng không có shell

### <span class="translation-source-anchor" id="memory-dump"></span>Kết xuất bộ nhớ

Để lấy nội dung bộ nhớ của hệ thống đang chạy, bạn nên dùng [**LiME**](https://github.com/504ensicsLabs/LiME).\
Để **biên dịch** công cụ này, bạn cần dùng **cùng phiên bản kernel** mà máy nạn nhân đang sử dụng.

> [!TIP]
> Hãy nhớ rằng bạn **không thể cài đặt LiME hay bất kỳ thứ gì khác** trên máy nạn nhân, vì việc đó sẽ tạo ra một số thay đổi trên máy

Vì vậy, nếu có phiên bản Ubuntu giống hệt, bạn có thể dùng `apt-get install lime-forensics-dkms`\
Trong các trường hợp khác, bạn cần tải [**LiME**](https://github.com/504ensicsLabs/LiME) từ GitHub và biên dịch với các tệp tiêu đề kernel phù hợp. Để **lấy chính xác các tệp tiêu đề kernel** của máy nạn nhân, bạn chỉ cần **sao chép thư mục** `/lib/modules/<kernel version>` sang máy của mình, rồi **biên dịch** LiME bằng các tệp đó:

```bash
make -C /lib/modules/<kernel version>/build M=$PWD
sudo insmod lime.ko "path=/home/sansforensics/Desktop/mem_dump.bin format=lime"
```

LiME hỗ trợ 3 **định dạng**:

- Thô (nối tất cả các đoạn lại với nhau)
- Có đệm (giống định dạng thô, nhưng thêm các bit 0 ở những vị trí cần thiết)
- Lime (định dạng được khuyến nghị, có siêu dữ liệu

LiME cũng có thể được dùng để **gửi bản kết xuất qua mạng** thay vì lưu trên hệ thống, bằng cách dùng tùy chọn như: `path=tcp:4444`

Để phân tích ảnh bộ nhớ hệ thống đã thu thập, hãy tiếp tục với [các ký hiệu và hồ sơ hệ điều hành của Volatility](memory-dump-analysis/volatility-cheatsheet.md#os-profiles).

### <span class="translation-source-anchor" id="disk-imaging"></span>Tạo ảnh đĩa

#### <span class="translation-source-anchor" id="shutting-down"></span>Tắt máy

Trước hết, bạn cần **tắt hệ thống**. Không phải lúc nào cũng có thể làm vậy, vì đôi khi hệ thống là máy chủ sản xuất mà công ty không thể để ngừng hoạt động.\
Có **2 cách** để tắt hệ thống: **tắt máy bình thường** và **tắt bằng cách rút phích cắm**. Cách thứ nhất cho phép **các tiến trình kết thúc như bình thường** và **hệ thống tệp** được **đồng bộ hóa**, nhưng cũng tạo cơ hội cho **mã độc** **phá hủy chứng cứ**. Cách “rút phích cắm” có thể gây ra **một số mất mát dữ liệu** (sẽ không mất nhiều thông tin vì chúng ta đã tạo ảnh bộ nhớ) và **mã độc sẽ không có cơ hội** làm gì để đối phó. Vì vậy, nếu bạn **nghi ngờ** có **mã độc**, chỉ cần chạy **`sync`** **lệnh** trên hệ thống rồi rút phích cắm.

#### <span class="translation-source-anchor" id="taking-an-image-of-the-disk"></span>Tạo ảnh đĩa

Điều quan trọng cần lưu ý là **trước khi kết nối máy tính của bạn với bất kỳ thiết bị nào liên quan đến vụ việc**, bạn cần bảo đảm rằng thiết bị sẽ được **gắn kết ở chế độ chỉ đọc** để tránh sửa đổi bất kỳ thông tin nào.

```bash
#Create a raw copy of the disk
dd if=<subject device> of=<image file> bs=512

#Raw copy with hashes along the way (more secure as it checks hashes while it's copying the data)
dcfldd if=<subject device> of=<image file> bs=512 hash=<algorithm> hashwindow=<chunk size> hashlog=<hash file>
dcfldd if=/dev/sdc of=/media/usb/pc.image hash=sha256 hashwindow=1M hashlog=/media/usb/pc.hashes
```

### <span class="translation-source-anchor" id="disk-image-pre-analysis"></span>Phân tích sơ bộ ảnh đĩa

Tạo ảnh đĩa từ ảnh đĩa không có thêm dữ liệu.

```bash
#Find out if it's a disk image using "file" command
file disk.img
disk.img: Linux rev 1.0 ext4 filesystem data, UUID=59e7a736-9c90-4fab-ae35-1d6a28e5de27 (extents) (64bit) (large files) (huge files)

#Check which type of disk image it's
img_stat -t evidence.img
raw
#You can list supported types with
img_stat -i list
Supported image format types:
        raw (Single or split raw file (dd))
        aff (Advanced Forensic Format)
        afd (AFF Multiple File)
        afm (AFF with external metadata)
        afflib (All AFFLIB image formats (including beta ones))
        ewf (Expert Witness Format (EnCase))

#Data of the image
fsstat -i raw -f ext4 disk.img
FILE SYSTEM INFORMATION
--------------------------------------------
File System Type: Ext4
Volume Name:
Volume ID: 162850f203fd75afab4f1e4736a7e776

Last Written at: 2020-02-06 06:22:48 (UTC)
Last Checked at: 2020-02-06 06:15:09 (UTC)

Last Mounted at: 2020-02-06 06:15:18 (UTC)
Unmounted properly
Last mounted on: /mnt/disk0

Source OS: Linux
[...]

#ls inside the image
fls -i raw -f ext4 disk.img
d/d 11: lost+found
d/d 12: Documents
d/d 8193:       folder1
d/d 8194:       folder2
V/V 65537:      $OrphanFiles

#ls inside folder
fls -i raw -f ext4 disk.img 12
r/r 16: secret.txt

#cat file inside image
icat -i raw -f ext4 disk.img 16
ThisisTheMasterSecret
```

## <span class="translation-source-anchor" id="search-for-known-malware"></span>Tìm kiếm phần mềm độc hại đã biết

### <span class="translation-source-anchor" id="modified-system-files"></span>Tệp hệ thống đã bị sửa đổi

Linux cung cấp các công cụ để bảo đảm tính toàn vẹn của các thành phần hệ thống, rất hữu ích trong việc phát hiện các tệp có khả năng gây vấn đề.<sup>[[1]](#references)</sup>

- **Hệ thống dựa trên RedHat**: Dùng `rpm -Va` để kiểm tra toàn diện.
- **Hệ thống dựa trên Debian**: Dùng `dpkg --verify` để xác minh ban đầu, sau đó dùng `debsums | grep -v "OK$"` (sau khi cài đặt `debsums` bằng `apt-get install debsums`) để xác định mọi vấn đề.

### <span class="translation-source-anchor" id="ebpf-telemetry-and-rootkit-hunting"></span>Đo từ xa eBPF và săn tìm rootkit

Nghiên cứu về rootkit đã ghi nhận cả implant dựa trên eBPF như TripleCross lẫn cửa hậu dựa trên BPF như các biến thể BPFDoor. Hãy xem các chương trình, điểm gắn kết hoặc map BPF bất ngờ là đầu mối điều tra chứ không phải bằng chứng bị xâm nhập.<sup>[[8]](#references)[[9]](#references)</sup> Thiết lập đường cơ sở cho các hệ thống được cấp phép bằng `bpftool` hoặc `eBPFmon`: `bpftool` có thể liệt kê các chương trình và map, kết xuất chỉ thị của chương trình và truy vấn các tính năng được hỗ trợ, trong khi eBPFmon trình bày thông tin đó trong giao diện TUI.<sup>[[7]](#references)[[10]](#references)[[11]](#references)</sup>

```bash
#Enumerate all eBPF programs, attach points, owning PIDs and map IDs
sudo bpftool prog

#Inspect suspicious bytecode + helper calls (replace 835 with the target program id)
sudo bpftool prog dump xlated id 835 | less

#List and dump program maps to reveal covert sockets/credentials (replace 104 accordingly)
sudo bpftool map show id 104
sudo bpftool map dump id 104 | hexdump -C

#Verify kernel feature support before loading/patching custom probes
sudo bpftool feature probe | less

#TUI wrapper that tracks program/map diffs in real time (wraps bpftool perf/net output)
sudo ebpfmon
```

Đối chiếu đầu ra của `bpftool` với các điểm gắn NIC/cgroup dự kiến; một chương trình `xdp` hoặc `kprobe` mới xuất hiện, thuộc sở hữu của PID chưa được phê duyệt, là đầu mối điều tra chứ không phải bằng chứng xác thực về payload được chèn vào.<sup>[[10]](#references)[[11]](#references)</sup>

### <span class="translation-source-anchor" id="malwarerootkit-detectors"></span>Công cụ phát hiện phần mềm độc hại/rootkit

Đọc trang sau để tìm hiểu về các công cụ hữu ích trong việc phát hiện phần mềm độc hại:


{{#ref}}
malware-analysis.md
{{#endref}}

## <span class="translation-source-anchor" id="search-installed-programs"></span>Tìm kiếm các chương trình đã cài đặt

Để tìm kiếm hiệu quả các chương trình đã cài đặt trên cả hệ thống Debian và RedHat, hãy tận dụng nhật ký và cơ sở dữ liệu hệ thống, đồng thời kiểm tra thủ công các thư mục phổ biến.<sup>[[1]](#references)</sup>

- Đối với Debian, hãy kiểm tra _**`/var/lib/dpkg/status`**_ và _**`/var/log/dpkg.log`**_ để lấy thông tin chi tiết về việc cài đặt gói , dùng `grep` để lọc thông tin cụ thể.
- Người dùng RedHat có thể truy vấn cơ sở dữ liệu RPM bằng `rpm -qa --root=/mntpath/var/lib/rpm` để liệt kê các gói đã cài đặt.

Để tìm phần mềm được cài đặt thủ công hoặc nằm ngoài các trình quản lý gói này, hãy kiểm tra các thư mục như _**`/usr/local`**_, _**`/opt`**_, _**`/usr/sbin`**_, _**`/usr/bin`**_, _**`/bin`**_ và _**`/sbin`**_. Kết hợp danh sách thư mục với các lệnh dành riêng cho từng hệ thống để xác định tệp thực thi không gắn với các gói đã biết, qua đó mở rộng việc tìm kiếm tất cả chương trình đã cài đặt.

```bash
# Debian package and log details
cat /var/lib/dpkg/status | grep -E "Package:|Status:"
cat /var/log/dpkg.log | grep installed
# RedHat RPM database query
rpm -qa --root=/mntpath/var/lib/rpm
# Listing directories for manual installations
ls /usr/sbin /usr/bin /bin /sbin
# Identifying non-package executables (Debian)
find /sbin/ -exec dpkg -S {} \; | grep "no path found"
# Identifying non-package executables (RedHat)
find /sbin/ –exec rpm -qf {} \; | grep "is not"
# Find exacuable files
find / -type f -executable | grep <something>
```

## <span class="translation-source-anchor" id="recover-deleted-running-binaries"></span>Khôi phục các tệp nhị phân đang chạy đã bị xóa

Hãy tưởng tượng một tiến trình được chạy từ /tmp/exec rồi bị xóa. Có thể trích xuất tiến trình đó

```bash
cd /proc/3746/ #PID with the exec file deleted
head -1 maps #Get address of the file. It was 08048000-08049000
dd if=mem bs=1 skip=08048000 count=1000 of=/tmp/exec2 #Recorver it
```

## <span class="translation-source-anchor" id="syscall-trace-triage-with-sqlite-and-fts5"></span>Phân tích dấu vết syscall bằng SQLite và FTS5

Khi tiến trình vẫn đang chạy hoặc có thể chạy lại trong môi trường thử nghiệm, **`strace`** có thể nhanh chóng cung cấp dấu vết hành vi mà không cần mô-đun kernel hay toàn bộ dữ liệu đo từ xa của EDR. Với dấu vết lớn, đừng đọc trực tiếp nhật ký thô hoặc dán vào LLM: hãy lưu vào cơ sở dữ liệu **SQLite** rồi chỉ truy vấn phần dữ liệu tối thiểu cần thiết.<sup>[[4]](#references)[[5]](#references)[[6]](#references)</sup>

> [!WARNING]
> Việc gắn `strace` làm thay đổi thời gian thực thi của tiến trình và có thể ảnh hưởng đến các điều kiện tranh chấp hoặc lỗi khó tái hiện khác. Nếu có thể, hãy ưu tiên tái hiện trên bản sao hoặc hệ thống thử nghiệm.

### <span class="translation-source-anchor" id="capture"></span>Thu thập

Đối với tiến trình mới:

```bash
strace -ff -ttt -yy -s 4096 -o /tmp/trace.log <command>
```

Đối với tiến trình đang chạy:

```bash
strace -ff -ttt -yy -s 4096 -o /tmp/trace.log -p <PID>
```

Các tùy chọn hữu ích:

- `-ff`: theo dõi tiến trình con/luồng và lưu đầu ra riêng cho từng tiến trình
- `-ttt`: dấu thời gian epoch để dễ đối chiếu dòng thời gian
- `-yy`: phân giải bộ mô tả tệp thành đường dẫn/t socket tương ứng khi có thể
- `-s 4096`: giữ nguyên các đối số đường dẫn và bộ đệm dài, tránh bị cắt ngắn

### <span class="translation-source-anchor" id="normalize"></span>Chuẩn hóa

Một lược đồ thực tế gồm một hàng cho mỗi syscall và một hàng cho mỗi đối số:

```sql
CREATE TABLE syscalls (
    id        INTEGER PRIMARY KEY,
    pid       INTEGER NOT NULL,
    timestamp REAL    NOT NULL,
    name      TEXT    NOT NULL,
    ret_val   INTEGER,
    errno     TEXT
);

CREATE TABLE syscall_args (
    id         INTEGER PRIMARY KEY,
    syscall_id INTEGER NOT NULL REFERENCES syscalls(id),
    position   INTEGER NOT NULL,
    raw        TEXT    NOT NULL,
    type       INTEGER NOT NULL
);
```

Cách này tránh việc cố làm phẳng các dòng syscall không đồng nhất vào một bảng rộng duy nhất và giúp các phép nối luôn dễ dự đoán trong quá trình phân tích.

### <span class="translation-source-anchor" id="index-text-heavy-arguments-with-fts5"></span>Lập chỉ mục các đối số nhiều văn bản bằng FTS5

Việc tìm đường dẫn đơn giản bằng `LIKE "%...%"` trở nên rất chậm với dấu vết lớn. Hãy tạo chỉ mục FTS5 cho văn bản đối số và tìm kiếm trên đó:

```sql
CREATE VIRTUAL TABLE syscall_args_fts
USING fts5(raw, content='syscall_args', content_rowid='id');

INSERT INTO syscall_args_fts(rowid, raw)
SELECT id, raw FROM syscall_args;
```

Ví dụ: truy xuất hoạt động tệp trong `/tmp` mà không cần quét từng hàng:

```sql
SELECT s.timestamp, s.pid, s.name, a.position, a.raw
FROM syscall_args_fts f
JOIN syscall_args a ON a.id = f.rowid
JOIN syscalls s ON s.id = a.syscall_id
WHERE syscall_args_fts MATCH 'tmp'
  AND s.name IN ('openat', 'stat', 'lstat', 'rename', 'unlink', 'execve')
ORDER BY s.timestamp;
```

### <span class="translation-source-anchor" id="high-signal-investigations"></span>Các hướng điều tra có giá trị cao

- **Chiếm quyền PATH / sudo giả**: tìm các thao tác ghi và hoạt động `chmod`/`rename` trong `~/.local/bin/`, rồi đối chiếu với các lần `execve` sau đó của những tên có vẻ đặc quyền như `sudo`.
- **Lỗi TOCTOU trên tệp tạm thời**: lần theo cùng một đường dẫn `/tmp/...` qua các syscall `stat`, `access`, `openat`, `rename`, `unlink`, `link`, `symlink` và `execve` để xác định khoảng hở giữa kiểm tra và sử dụng.
- **Nguyên nhân gốc rễ của sự cố**: đối chiếu thao tác `mmap` một tệp với việc tiến trình khác ghi hoặc cắt ngắn cùng inode/đường dẫn, rồi kiểm tra chuỗi tín hiệu/thoát tiến trình để tìm `SIGBUS`.
- **Khôi phục đích mạng**: lọc `connect`, `sendto`, `sendmsg`, `recvfrom` và các đối số liên quan đến socket để trích xuất IP và cổng của máy ngang hàng.

### <span class="translation-source-anchor" id="llm-assisted-trace-analysis"></span>Phân tích dấu vết có hỗ trợ LLM

Nếu muốn LLM hỗ trợ, hãy cung cấp một kết nối SQLite **chỉ đọc** và toàn bộ lược đồ cho nó. Hãy để nó chạy SQL thô thay vì bọc cơ sở dữ liệu bằng các hàm trợ giúp giới hạn. Cách này thường hiệu quả hơn với các phép JOIN, tương quan theo thời gian và truy vấn FTS.

Các quy tắc thực tế:

- Giữ cơ sở dữ liệu ở chế độ chỉ đọc, chẳng hạn bằng `sqlite3 'file:trace.db?mode=ro'`.
- Cung cấp cho mô hình ví dụ về các truy vấn `JOIN` và `FTS5 MATCH` hợp lệ.
- **Đừng** dán nhật ký `strace` thô có dung lượng nhiều GB vào lời nhắc.
- Đặt các câu hỏi cụ thể như:
  - "Liệt kê các tệp tồn tại lâu dài được chương trình này ghi."
  - "Nó có tạo hoặc thay thế tệp thực thi trong các thư mục PATH do người dùng kiểm soát không?"
  - "Giải thích vì sao dấu vết này kết thúc bằng SIGBUS."

## <span class="translation-source-anchor" id="inspect-autostart-locations"></span>Kiểm tra các vị trí tự khởi động

### <span class="translation-source-anchor" id="scheduled-tasks"></span>Tác vụ đã lên lịch

```bash
cat /var/spool/cron/crontabs/*  \
/var/spool/cron/atjobs \
/var/spool/anacron \
/etc/cron* \
/etc/at* \
/etc/anacrontab \
/etc/incron.d/* \
/var/spool/incron/* \

#MacOS
ls -l /usr/lib/cron/tabs/ /Library/LaunchAgents/ /Library/LaunchDaemons/ ~/Library/LaunchAgents/
```

#### <span class="translation-source-anchor" id="hunt-cronanacron-abuse-via-0anacron-and-suspicious-stubs"></span>Truy tìm: Lạm dụng Cron/Anacron qua 0anacron và các tệp sơ khai đáng ngờ
Kẻ tấn công thường chỉnh sửa tệp sơ khai 0anacron nằm trong từng thư mục /etc/cron.*/ để bảo đảm thực thi định kỳ.<sup>[[3]](#references)</sup>

```bash
# List 0anacron files and their timestamps/sizes
for d in /etc/cron.*; do [ -f "$d/0anacron" ] && stat -c '%n %y %s' "$d/0anacron"; done

# Look for obvious execution of shells or downloaders embedded in cron stubs
grep -R --line-number -E 'curl|wget|/bin/sh|python|bash -c' /etc/cron.*/* 2>/dev/null
```

#### <span class="translation-source-anchor" id="hunt-ssh-hardening-rollback-and-backdoor-shells"></span>Truy tìm: Hoàn tác các biện pháp tăng cường bảo mật SSH và shell cửa hậu
Các thay đổi đối với sshd_config và shell của tài khoản hệ thống thường được thực hiện sau khi khai thác để duy trì quyền truy cập.<sup>[[3]](#references)</sup>

```bash
# Root login enablement (flag "yes" or lax values)
grep -E '^\s*PermitRootLogin' /etc/ssh/sshd_config

# System accounts with interactive shells (e.g., games → /bin/sh)
awk -F: '($7 ~ /bin\/(sh|bash|zsh)/ && $1 ~ /^(games|lp|sync|shutdown|halt|mail|operator)$/) {print}' /etc/passwd
```

#### <span class="translation-source-anchor" id="hunt-cloud-c2-markers-dropboxcloudflare-tunnel"></span>Truy tìm: Dấu hiệu C2 trên đám mây (Dropbox/Cloudflare Tunnel)
- Beacon API của Dropbox thường dùng api.dropboxapi.com hoặc content.dropboxapi.com qua HTTPS với token Authorization: Bearer.
  - Tìm trong proxy/Zeek/NetFlow các kết nối đi ra Dropbox bất thường từ máy chủ.
- Cloudflare Tunnel (`cloudflared`) cung cấp kênh C2 dự phòng qua cổng 443 chiều ra ngoài.<sup>[[3]](#references)</sup>

```bash
ps aux | grep -E '[c]loudflared|trycloudflare'
systemctl list-units | grep -i cloudflared
```

### <span class="translation-source-anchor" id="services"></span>Dịch vụ

Các đường dẫn nơi phần mềm độc hại có thể được cài đặt dưới dạng dịch vụ:

- **/etc/inittab**: Gọi các tập lệnh khởi tạo như rc.sysinit, từ đó điều hướng tiếp đến các tập lệnh khởi động.
- **/etc/rc.d/** và **/etc/rc.boot/**: Chứa các tập lệnh khởi động dịch vụ; thư mục thứ hai xuất hiện trong các phiên bản Linux cũ.
- **/etc/init.d/**: Được một số phiên bản Linux như Debian sử dụng để lưu trữ các tập lệnh khởi động.
- Dịch vụ cũng có thể được kích hoạt thông qua **/etc/inetd.conf** hoặc **/etc/xinetd/**, tùy theo biến thể Linux.
- **/etc/systemd/system**: Thư mục chứa các tập lệnh quản lý hệ thống và dịch vụ.
- **/etc/systemd/system/multi-user.target.wants/**: Chứa các liên kết đến những dịch vụ cần khởi động ở mức chạy nhiều người dùng.
- **/usr/local/etc/rc.d/**: Dành cho các dịch vụ tùy chỉnh hoặc của bên thứ ba.
- **\~/.config/autostart/**: Dành cho các ứng dụng tự khởi động theo từng người dùng; đây có thể là nơi ẩn náu của phần mềm độc hại nhắm vào người dùng.
- **/lib/systemd/system/**: Các tệp đơn vị mặc định trên toàn hệ thống do những gói đã cài đặt cung cấp.

#### <span class="translation-source-anchor" id="hunt-systemd-timers-and-transient-units"></span>Truy tìm: bộ hẹn giờ systemd và các đơn vị tạm thời

Cơ chế duy trì quyền truy cập bằng systemd không chỉ giới hạn ở các tệp `.service`. Hãy điều tra các đơn vị `.timer`, đơn vị cấp người dùng và **đơn vị tạm thời** được tạo trong lúc chạy.

```bash
# Enumerate timers and inspect referenced services
systemctl list-timers --all
systemctl cat <name>.timer
systemctl cat <name>.service

# Search common system and user paths
find /etc/systemd/system /run/systemd/system /usr/lib/systemd/system -maxdepth 3 \( -name '*.service' -o -name '*.timer' \) -ls
find /home -path '*/.config/systemd/user/*' -type f \( -name '*.service' -o -name '*.timer' \) -ls

# Transient units created via systemd-run often land here
find /run/systemd/transient -maxdepth 2 -type f -ls 2>/dev/null

# Pull execution history for a suspicious unit
journalctl -u <name>.service
journalctl _SYSTEMD_UNIT=<name>.service
```

Các đơn vị tạm thời rất dễ bị bỏ sót vì `/run/systemd/transient/` **không tồn tại lâu dài**. Nếu đang thu thập ảnh hệ thống trực tiếp, hãy lấy thư mục này trước khi tắt máy.

### <span class="translation-source-anchor" id="kernel-modules"></span>Mô-đun nhân

Các mô-đun nhân Linux, thường được phần mềm độc hại sử dụng làm thành phần rootkit, được tải khi hệ thống khởi động. Các thư mục và tệp quan trọng đối với những mô-đun này gồm:

- **/lib/modules/$(uname -r)**: Chứa các mô-đun dành cho phiên bản nhân đang chạy.
- **/etc/modprobe.d**: Chứa các tệp cấu hình kiểm soát việc tải mô-đun.
- **/etc/modprobe** và **/etc/modprobe.conf**: Các tệp thiết lập cấu hình mô-đun toàn cục.

### <span class="translation-source-anchor" id="other-autostart-locations"></span>Các vị trí tự khởi động khác

Linux sử dụng nhiều tệp khác nhau để tự động chạy chương trình khi người dùng đăng nhập; các tệp này có thể chứa phần mềm độc hại:

- **/etc/profile.d/**\*, **/etc/profile** và **/etc/bash.bashrc**: Được thực thi khi bất kỳ người dùng nào đăng nhập.
- **\~/.bashrc**, **\~/.bash_profile**, **\~/.profile** và **\~/.config/autostart**: Các tệp riêng của người dùng, được chạy khi họ đăng nhập.
- **/etc/rc.local**: Chạy sau khi tất cả dịch vụ hệ thống đã khởi động, đánh dấu kết thúc quá trình chuyển sang môi trường nhiều người dùng.

## <span class="translation-source-anchor" id="examine-logs"></span>Kiểm tra nhật ký

Để xem nhật ký hệ thống và xác thực, journald, auditd, lịch sử lệnh và ứng dụng, cũng như lịch sử sự kiện USB, hãy dùng [phân tích nhật ký Linux](linux-log-analysis.md#system-and-authentication-log-files).

## <span class="translation-source-anchor" id="review-user-accounts-and-logon-activities"></span>Rà soát tài khoản người dùng và hoạt động đăng nhập

Kiểm tra _**/etc/passwd**_, _**/etc/shadow**_ và **nhật ký bảo mật** để tìm tên hoặc tài khoản bất thường được tạo và/hoặc sử dụng gần thời điểm xảy ra các sự kiện trái phép đã biết. Ngoài ra, hãy kiểm tra các cuộc tấn công dò mật khẩu sudo bằng brute-force có thể xảy ra.\
Đồng thời, kiểm tra các tệp như _**/etc/sudoers**_ và _**/etc/groups**_ để tìm các đặc quyền bất ngờ được cấp cho người dùng.\
Cuối cùng, hãy tìm các tài khoản **không có mật khẩu** hoặc có mật khẩu **dễ đoán** .<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="examine-file-system"></span>Kiểm tra hệ thống tệp

### <span class="translation-source-anchor" id="analyzing-file-system-structures-in-malware-investigation"></span>Phân tích cấu trúc hệ thống tệp khi điều tra phần mềm độc hại

Khi điều tra các sự cố phần mềm độc hại, cấu trúc hệ thống tệp là nguồn thông tin quan trọng, giúp tiết lộ cả trình tự sự kiện lẫn nội dung của phần mềm độc hại. Tuy nhiên, các tác giả phần mềm độc hại đang phát triển những kỹ thuật cản trở việc phân tích này, chẳng hạn như sửa đổi dấu thời gian của tệp hoặc tránh lưu trữ dữ liệu trong hệ thống tệp.<sup>[[1]](#references)</sup>

Để đối phó với các phương pháp chống điều tra số này, điều thiết yếu là:

- **Tiến hành phân tích dòng thời gian kỹ lưỡng** bằng các công cụ như **Autopsy** để trực quan hóa dòng thời gian sự kiện hoặc **Sleuth Kit** với `mactime` để có dữ liệu dòng thời gian chi tiết.
- **Điều tra các tập lệnh bất thường** trong $PATH của hệ thống, có thể bao gồm tập lệnh shell hoặc PHP do kẻ tấn công sử dụng.
- **Kiểm tra `/dev` để tìm các tệp khác thường**, vì thư mục này thường chứa các tệp đặc biệt nhưng cũng có thể lưu trữ các tệp liên quan đến phần mềm độc hại.
- **Tìm các tệp hoặc thư mục ẩn** có tên như ".. " (hai dấu chấm rồi đến dấu cách) hoặc "..^G" (hai dấu chấm rồi đến ký tự điều khiển-G), vì chúng có thể che giấu nội dung độc hại.
- **Xác định các tệp setuid root** bằng lệnh: `find / -user root -perm -04000 -print` Lệnh này tìm các tệp có quyền nâng cao, mà kẻ tấn công có thể lạm dụng.
- **Xem xét dấu thời gian xóa** trong bảng inode để phát hiện việc xóa hàng loạt tệp, có thể là dấu hiệu cho thấy rootkit hoặc trojan hiện diện.
- **Kiểm tra các inode liên tiếp** để tìm các tệp độc hại nằm gần đó sau khi xác định được một tệp, vì chúng có thể đã được đặt cùng nhau.
- **Kiểm tra các thư mục nhị phân phổ biến** (_/bin_, _/sbin_) để tìm các tệp mới được sửa đổi, vì phần mềm độc hại có thể đã thay đổi chúng.

````bash
# List recent files in a directory:
ls -laR --sort=time /bin```

# Sort files in a directory by inode:
ls -lai /bin | sort -n```
````

> [!TIP]
> Lưu ý rằng **kẻ tấn công** có thể **sửa đổi** **thời gian** để khiến **các tệp có vẻ** **hợp lệ**, nhưng hắn **không thể** sửa đổi **inode**. Nếu bạn thấy một **tệp** cho biết nó được tạo và sửa đổi vào **cùng thời điểm** với các tệp khác trong cùng thư mục, nhưng **inode** lại **lớn bất thường**, thì **dấu thời gian của tệp đó đã bị sửa đổi**.

### <span class="translation-source-anchor" id="inode-focused-quick-triage"></span>Sàng lọc nhanh tập trung vào inode

Nếu nghi ngờ có hành vi chống điều tra số, hãy sớm chạy các bước kiểm tra tập trung vào inode sau:

```bash
# Filesystem inode pressure (possible inode exhaustion DoS)
df -i

# Identify all names that point to one inode
find / -xdev -inum <inode_number> 2>/dev/null

# Find deleted files still open by running processes
lsof +L1
lsof | grep '(deleted)'
```

Khi inode đáng ngờ nằm trên ảnh/thiết bị hệ thống tệp EXT, hãy kiểm tra trực tiếp siêu dữ liệu inode:

```bash
sudo debugfs -R "stat <inode_number>" /dev/sdX
```

Các trường hữu ích:
- **Liên kết**: nếu là `0`, hiện không có mục thư mục nào tham chiếu đến inode này.
- **dtime**: dấu thời gian xóa được thiết lập khi inode bị hủy liên kết.
- **ctime/mtime**: giúp đối chiếu các thay đổi về siêu dữ liệu/nội dung với dòng thời gian sự cố.

### <span class="translation-source-anchor" id="capabilities-xattrs-and-preload-based-userland-rootkits"></span>Capabilities, xattrs và rootkit userland dựa trên preload

Cơ chế duy trì hiện diện trên Linux hiện đại thường tránh các tệp nhị phân `setuid` dễ nhận thấy, thay vào đó khai thác **capability của tệp**, **thuộc tính mở rộng** và bộ nạp động.

```bash
# Enumerate file capabilities (think cap_setuid, cap_sys_admin, cap_dac_override)
getcap -r / 2>/dev/null

# Inspect extended attributes on suspicious binaries and libraries
getfattr -d -m - /path/to/suspicious/file 2>/dev/null

# Global preload hook affecting every dynamically linked binary
cat /etc/ld.so.preload 2>/dev/null
stat /etc/ld.so.preload 2>/dev/null

# If a suspicious library is referenced, inspect its metadata and links
ls -lah /lib /lib64 /usr/lib /usr/lib64 /usr/local/lib 2>/dev/null | grep -E '\\.so(\\.|$)'
ldd /bin/ls
```

Đặc biệt chú ý đến các thư viện được tham chiếu từ những đường dẫn **có thể ghi** như `/tmp`, `/dev/shm`, `/var/tmp` hoặc các vị trí bất thường bên trong `/usr/local/lib`. Ngoài ra, hãy kiểm tra các tệp nhị phân có capability nằm ngoài phạm vi quản lý gói thông thường và đối chiếu chúng với kết quả xác minh gói (`rpm -Va`, `dpkg --verify`, `debsums`).

## <span class="translation-source-anchor" id="compare-files-of-different-filesystem-versions"></span>So sánh các phiên bản hệ thống tệp

### <span class="translation-source-anchor" id="filesystem-version-comparison-summary"></span>Tóm tắt so sánh phiên bản hệ thống tệp

Để so sánh các phiên bản hệ thống tệp và xác định chính xác những thay đổi, chúng ta sử dụng các lệnh `git diff` rút gọn:<sup>[[2]](#references)</sup>

- **Để tìm tệp mới**, hãy so sánh hai thư mục:

```bash
git diff --no-index --diff-filter=A path/to/old_version/ path/to/new_version/
```

- **Để tìm nội dung đã sửa đổi**, hãy liệt kê các thay đổi, bỏ qua những dòng cụ thể:

```bash
git diff --no-index --diff-filter=M path/to/old_version/ path/to/new_version/ | grep -E "^\+" | grep -v "Installed-Time"
```

- **Để phát hiện tệp đã bị xóa**:

```bash
git diff --no-index --diff-filter=D path/to/old_version/ path/to/new_version/
```

- **Các tùy chọn lọc** (`--diff-filter`) giúp thu hẹp kết quả vào những thay đổi cụ thể như tệp được thêm (`A`), bị xóa (`D`) hoặc được sửa đổi (`M`).
  - `A`: Tệp được thêm
  - `C`: Tệp được sao chép
  - `D`: Tệp đã xóa
  - `M`: Tệp đã sửa đổi
  - `R`: Tệp đã đổi tên
  - `T`: Thay đổi loại (ví dụ: tệp thành liên kết tượng trưng)
  - `U`: Tệp chưa được hợp nhất
  - `X`: Tệp không xác định
  - `B`: Tệp bị hỏng

## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [Cẩm nang thực hành điều tra pháp chứng mã độc cho hệ thống Linux: Cẩm nang thực hành pháp chứng số – Chương 3](https://cdn.ttgtmedia.com/rms/security/Malware%20Forensics%20Field%20Guide%20for%20Linux%20Systems_Ch3.pdf)
- [2] [git diff Documentation – --diff-filter option](https://git-scm.com/docs/git-diff#Documentation/git-diff.txt---diff-filterACDMRTUXB82308203)
- [3] [Red Canary – Vá lỗi để duy trì hiện diện: Phần mềm độc hại DripDropper trên Linux di chuyển qua đám mây như thế nào](https://redcanary.com/blog/threat-intelligence/dripdropper-linux-malware/)
- [4] [Chào Pike!](https://www.synacktiv.com/en/publications/say-hi-to-pike.html)
- [5] [strace](https://strace.io/)
- [6] [Tiện ích mở rộng SQLite FTS5](https://www.sqlite.org/fts5.html)
- [7] [eBPFmon: Công cụ mới để khám phá và tương tác với các ứng dụng eBPF](https://redcanary.com/blog/linux-security/ebpfmon/)
- [8] [h3xduck/TripleCross](https://github.com/h3xduck/TripleCross)
- [9] [Rapid7 Labs: BPFdoor trong các mạng viễn thông](https://www.rapid7.com/blog/post/tr-bpfdoor-telecom-networks-sleeper-cells-threat-research-report/)
- [10] [Tài liệu BPF — Tài liệu về nhân Linux](https://docs.kernel.org/bpf/)
- [11] [libbpf/bpftool](https://github.com/libbpf/bpftool)

{{#include ../../banners/hacktricks-training.md}}
