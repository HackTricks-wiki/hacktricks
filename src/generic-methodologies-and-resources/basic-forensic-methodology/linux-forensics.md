# <span class="translation-source-anchor" id="điều-tra-pháp-chứng-linux"></span><span class="translation-source-anchor" id="linux-forensics"></span>Điều tra số trên Linux

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="initial-information-gathering"></span>Thu thập thông tin ban đầu

### <span class="translation-source-anchor" id="basic-information"></span>Thông tin cơ bản

Trước tiên, bạn nên chuẩn bị một **USB** chứa **các tệp nhị phân và thư viện đã được xác minh là đáng tin cậy** (bạn có thể lấy chúng từ Ubuntu bằng cách sao chép các thư mục _/bin_, _/sbin_, _/lib,_ và _/lib64_), sau đó gắn kết USB và sửa các biến môi trường để sử dụng những tệp nhị phân đó:

```bash
export PATH=/mnt/usb/bin:/mnt/usb/sbin
export LD_LIBRARY_PATH=/mnt/usb/lib:/mnt/usb/lib64
```

Sau khi đã cấu hình hệ thống để sử dụng các tệp nhị phân đáng tin cậy và đã biết, bạn có thể bắt đầu **trích xuất một số thông tin cơ bản**:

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

Khi thu thập thông tin cơ bản, bạn nên kiểm tra những dấu hiệu bất thường như:

- **Các tiến trình root** thường chạy với PID thấp, vì vậy nếu thấy một tiến trình root có PID lớn, bạn có thể nghi ngờ tiến trình đó
- Kiểm tra **các lần đăng nhập được ghi nhận** của những người dùng không có shell trong `/etc/passwd`
- Kiểm tra **các hash mật khẩu** trong `/etc/shadow` của những người dùng không có shell

### <span class="translation-source-anchor" id="memory-dump"></span>Bản dump bộ nhớ

Để thu thập bộ nhớ của hệ thống đang chạy, bạn nên sử dụng [**LiME**](https://github.com/504ensicsLabs/LiME).\
Để **biên dịch** công cụ này, bạn cần sử dụng **cùng phiên bản kernel** mà máy nạn nhân đang sử dụng.

> [!TIP]
> Hãy nhớ rằng bạn **không được cài đặt LiME hoặc bất kỳ thứ gì khác** trên máy nạn nhân, vì việc đó sẽ gây ra nhiều thay đổi trên máy

Vì vậy, nếu có một phiên bản Ubuntu giống hệt, bạn có thể dùng `apt-get install lime-forensics-dkms`\
Trong các trường hợp khác, bạn cần tải [**LiME**](https://github.com/504ensicsLabs/LiME) từ GitHub và biên dịch công cụ này với các kernel header phù hợp. Để **lấy các kernel header chính xác** của máy nạn nhân, bạn chỉ cần **sao chép thư mục** `/lib/modules/<kernel version>` sang máy của mình, rồi **biên dịch** LiME bằng các header đó:

```bash
make -C /lib/modules/<kernel version>/build M=$PWD
sudo insmod lime.ko "path=/home/sansforensics/Desktop/mem_dump.bin format=lime"
```

LiME hỗ trợ 3 **định dạng**:

- Raw (mọi phân đoạn được nối lại với nhau)
- Padded (giống Raw, nhưng có thêm các byte 0 để lấp đầy phần còn thiếu)
- Lime (định dạng được khuyến nghị, có kèm siêu dữ liệu

LiME cũng có thể được dùng để **gửi bản dump qua mạng** thay vì lưu trên hệ thống, chẳng hạn bằng cách dùng: `path=tcp:4444`

### <span class="translation-source-anchor" id="disk-imaging"></span>Tạo ảnh đĩa

#### <span class="translation-source-anchor" id="tắt-máy"></span><span class="translation-source-anchor" id="shutting-down"></span>Tắt hệ thống

Trước hết, bạn sẽ cần **tắt hệ thống**. Điều này không phải lúc nào cũng khả thi, vì đôi khi hệ thống là một máy chủ đang hoạt động mà công ty không thể cho phép ngừng chạy.\
Có **2 cách** để tắt hệ thống: **tắt máy bình thường** và **tắt máy bằng cách “rút phích cắm”**. Cách thứ nhất cho phép **các tiến trình kết thúc như thường lệ** và **hệ thống tệp** được **đồng bộ hóa**, nhưng cũng cho **malware** cơ hội **phá hủy bằng chứng**. Cách “rút phích cắm” có thể gây **mất một ít thông tin** (không mất nhiều thông tin vì chúng ta đã tạo ảnh bộ nhớ), và **malware sẽ không có cơ hội** làm gì để đối phó. Vì vậy, nếu bạn **nghi ngờ** có thể có **malware**, chỉ cần chạy **`sync`** **(lệnh)** trên hệ thống rồi rút phích cắm.

#### <span class="translation-source-anchor" id="tạo-ảnh-đĩa-1"></span><span class="translation-source-anchor" id="taking-an-image-of-the-disk"></span>Tạo ảnh của đĩa

Điều quan trọng cần lưu ý là **trước khi kết nối máy tính của bạn với bất kỳ thứ gì liên quan đến vụ việc**, bạn cần chắc chắn rằng thiết bị đó sẽ được **gắn kết ở chế độ chỉ đọc** để tránh sửa đổi bất kỳ thông tin nào.

```bash
#Create a raw copy of the disk
dd if=<subject device> of=<image file> bs=512

#Raw copy with hashes along the way (more secure as it checks hashes while it's copying the data)
dcfldd if=<subject device> of=<image file> bs=512 hash=<algorithm> hashwindow=<chunk size> hashlog=<hash file>
dcfldd if=/dev/sdc of=/media/usb/pc.image hash=sha256 hashwindow=1M hashlog=/media/usb/pc.hashes
```

### <span class="translation-source-anchor" id="disk-image-pre-analysis"></span>Phân tích sơ bộ ảnh đĩa

Tạo ảnh từ một ảnh đĩa mà không có thêm dữ liệu.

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

## <span class="translation-source-anchor" id="search-for-known-malware"></span>Tìm kiếm malware đã biết

### <span class="translation-source-anchor" id="tệp-hệ-thống-bị-sửa-đổi"></span><span class="translation-source-anchor" id="modified-system-files"></span>Các tệp hệ thống bị sửa đổi

Linux cung cấp các công cụ để kiểm tra tính toàn vẹn của các thành phần hệ thống, điều này rất quan trọng để phát hiện các tệp có khả năng gây vấn đề.<sup>[[1]](#references)</sup>

- **Hệ thống dựa trên RedHat**: Dùng `rpm -Va` để kiểm tra toàn diện.
- **Hệ thống dựa trên Debian**: Dùng `dpkg --verify` để xác minh ban đầu, sau đó dùng `debsums | grep -v "OK$"` (sau khi cài đặt `debsums` bằng `apt-get install debsums`) để xác định mọi vấn đề.

### <span class="translation-source-anchor" id="malwarerootkit-detectors"></span>Công cụ phát hiện malware/rootkit

Đọc trang sau để tìm hiểu về các công cụ có thể hữu ích trong việc tìm malware:


{{#ref}}
malware-analysis.md
{{#endref}}

## <span class="translation-source-anchor" id="search-installed-programs"></span>Tìm kiếm các chương trình đã cài đặt

Để tìm kiếm hiệu quả các chương trình đã cài đặt trên cả hệ thống Debian và RedHat, hãy cân nhắc sử dụng log và cơ sở dữ liệu hệ thống, đồng thời kiểm tra thủ công trong các thư mục phổ biến.<sup>[[1]](#references)</sup>

- Đối với Debian, hãy kiểm tra _**`/var/lib/dpkg/status`**_ và _**`/var/log/dpkg.log`**_ để lấy thông tin chi tiết về các gói đã cài đặt, dùng `grep` để lọc thông tin cụ thể.
- Người dùng RedHat có thể truy vấn cơ sở dữ liệu RPM bằng `rpm -qa --root=/mntpath/var/lib/rpm` để liệt kê các gói đã cài đặt.

Để tìm phần mềm được cài đặt thủ công hoặc ngoài các trình quản lý gói này, hãy kiểm tra các thư mục như _**`/usr/local`**_, _**`/opt`**_, _**`/usr/sbin`**_, _**`/usr/bin`**_, _**`/bin`**_ và _**`/sbin`**_. Kết hợp danh sách nội dung thư mục với các lệnh dành riêng cho hệ thống để xác định các tệp thực thi không thuộc những gói đã biết, giúp tìm kiếm đầy đủ hơn các chương trình đã cài đặt.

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

## <span class="translation-source-anchor" id="khôi-phục-các-binary-đang-chạy-đã-bị-xóa"></span><span class="translation-source-anchor" id="recover-deleted-running-binaries"></span>Khôi phục các tệp nhị phân đang chạy đã bị xóa

Hãy tưởng tượng một tiến trình được chạy từ /tmp/exec, sau đó tệp thực thi bị xóa. Vẫn có thể trích xuất tệp đó

```bash
cd /proc/3746/ #PID with the exec file deleted
head -1 maps #Get address of the file. It was 08048000-08049000
dd if=mem bs=1 skip=08048000 count=1000 of=/tmp/exec2 #Recorver it
```

## <span class="translation-source-anchor" id="phân-loại-dấu-vết-syscall-bằng-sqlite-và-fts5"></span><span class="translation-source-anchor" id="syscall-trace-triage-with-sqlite-and-fts5"></span>Phân tích sơ bộ dấu vết syscall bằng SQLite và FTS5

Khi một tiến trình vẫn đang chạy hoặc có thể được thực thi lại trong môi trường thử nghiệm, **`strace`** có thể nhanh chóng cung cấp dấu vết hành vi mà không cần module kernel hay dữ liệu giám sát đầy đủ từ EDR. Với các dấu vết lớn, tránh đọc trực tiếp log thô hoặc dán nó vào LLM: hãy lưu dấu vết trong cơ sở dữ liệu **SQLite** và chỉ truy vấn tập dữ liệu con tối thiểu mà bạn cần.<sup>[[7]](#references)[[8]](#references)[[9]](#references)</sup>

> [!WARNING]
> Việc gắn `strace` vào tiến trình sẽ làm thay đổi thời điểm thực thi và có thể ảnh hưởng đến race condition hoặc các lỗi dễ bị tác động khác. Khi có thể, hãy ưu tiên tái hiện trên bản sao hoặc trong hệ thống thử nghiệm.

### <span class="translation-source-anchor" id="capture"></span>Thu thập

Đối với một tiến trình mới:

```bash
strace -ff -ttt -yy -s 4096 -o /tmp/trace.log <command>
```

Đối với một tiến trình đang chạy:

```bash
strace -ff -ttt -yy -s 4096 -o /tmp/trace.log -p <PID>
```

Các tùy chọn hữu ích:

- `-ff`: theo dõi các tiến trình con được tạo qua fork và các luồng, đồng thời lưu đầu ra riêng cho từng tiến trình
- `-ttt`: dùng dấu thời gian epoch để dễ đối chiếu dòng thời gian
- `-yy`: phân giải các file descriptor thành đường dẫn hoặc socket tương ứng khi có thể
- `-s 4096`: tránh cắt ngắn các đối số chứa đường dẫn dài hoặc bộ đệm dài

### <span class="translation-source-anchor" id="normalize"></span>Chuẩn hóa

Một lược đồ thực tiễn là dùng một hàng cho mỗi syscall và một hàng cho mỗi đối số:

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

Cách này tránh việc cố gắng ép các dòng syscall không đồng nhất vào một bảng rộng duy nhất và giúp việc nối dữ liệu trở nên dễ dự đoán trong quá trình phân loại ban đầu.

### <span class="translation-source-anchor" id="lập-chỉ-mục-các-đối-số-nhiều-văn-bản-bằng-fts5"></span><span class="translation-source-anchor" id="index-text-heavy-arguments-with-fts5"></span>Lập chỉ mục các đối số chứa nhiều văn bản bằng FTS5

Việc tìm kiếm đường dẫn theo cách đơn giản bằng `LIKE "%...%"` trở nên rất chậm trên các bản ghi vết lớn. Thay vào đó, hãy tạo một chỉ mục FTS5 cho văn bản đối số và tìm kiếm trên chỉ mục đó:

```sql
CREATE VIRTUAL TABLE syscall_args_fts
USING fts5(raw, content='syscall_args', content_rowid='id');

INSERT INTO syscall_args_fts(rowid, raw)
SELECT id, raw FROM syscall_args;
```

Ví dụ: khôi phục hoạt động liên quan đến tệp trong `/tmp` mà không cần quét từng hàng:

```sql
SELECT s.timestamp, s.pid, s.name, a.position, a.raw
FROM syscall_args_fts f
JOIN syscall_args a ON a.id = f.rowid
JOIN syscalls s ON s.id = a.syscall_id
WHERE syscall_args_fts MATCH 'tmp'
  AND s.name IN ('openat', 'stat', 'lstat', 'rename', 'unlink', 'execve')
ORDER BY s.timestamp;
```

### <span class="translation-source-anchor" id="điều-tra-có-tín-hiệu-cao"></span><span class="translation-source-anchor" id="high-signal-investigations"></span>Các hướng điều tra có tín hiệu rõ ràng

- **Chiếm quyền điều khiển PATH / sudo giả**: tìm các thao tác ghi và hoạt động `chmod`/`rename` trong `~/.local/bin/`, sau đó đối chiếu với các lệnh gọi `execve` xuất hiện sau đó đối với những tên có vẻ là lệnh đặc quyền, chẳng hạn như `sudo`.
- **TOCTOU trên tệp tạm thời**: lần theo cùng một đường dẫn `/tmp/...` qua `stat`, `access`, `openat`, `rename`, `unlink`, `link`, `symlink` và `execve` để xác định khoảng hở giữa bước kiểm tra và bước sử dụng.
- **Nguyên nhân gốc rễ của sự cố**: đối chiếu thao tác `mmap` trên một tệp với các thao tác ghi hoặc cắt ngắn cùng inode/đường dẫn do một tiến trình khác thực hiện, sau đó kiểm tra chuỗi tín hiệu và thoát tiến trình để tìm `SIGBUS`.
- **Khôi phục địa chỉ đích trên mạng**: lọc `connect`, `sendto`, `sendmsg`, `recvfrom` và các đối số liên quan đến socket để trích xuất địa chỉ IP và cổng của máy ngang hàng.

### <span class="translation-source-anchor" id="llm-assisted-trace-analysis"></span>Phân tích trace với sự hỗ trợ của LLM

Nếu muốn dùng LLM để hỗ trợ, hãy cung cấp cho nó một kết nối SQLite **chỉ đọc** và toàn bộ schema. Hãy để nó chạy SQL trực tiếp thay vì đặt cơ sở dữ liệu sau các hàm trợ giúp có phạm vi hẹp. Cách này thường hiệu quả hơn cho các phép nối bảng, đối chiếu theo thời gian và tra cứu FTS.

Các quy tắc thực hành:

- Giữ cơ sở dữ liệu ở chế độ chỉ đọc, ví dụ bằng `sqlite3 'file:trace.db?mode=ro'`.
- Cung cấp cho mô hình các ví dụ về truy vấn `JOIN` và `FTS5 MATCH` hợp lệ.
- **Không** dán các bản ghi `strace` thô có dung lượng nhiều GB vào prompt.
- Đặt các câu hỏi cụ thể, chẳng hạn như:
  - "Liệt kê các tệp được chương trình này ghi và vẫn tồn tại sau đó."
  - "Nó có tạo hoặc thay thế tệp thực thi trong các thư mục PATH do người dùng kiểm soát không?"
  - "Giải thích vì sao trace này kết thúc bằng SIGBUS."

## <span class="translation-source-anchor" id="inspect-autostart-locations"></span>Kiểm tra các vị trí tự khởi động

### <span class="translation-source-anchor" id="tác-vụ-theo-lịch-trình"></span><span class="translation-source-anchor" id="scheduled-tasks"></span>Tác vụ theo lịch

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

#### <span class="translation-source-anchor" id="truy-tìm-lạm-dụng-cronanacron-qua-stub-0anacron-và-các-stub-đáng-ngờ"></span><span class="translation-source-anchor" id="hunt-cronanacron-abuse-via-0anacron-and-suspicious-stubs"></span>Truy tìm: Lạm dụng Cron/Anacron thông qua 0anacron và các tệp stub đáng ngờ
Kẻ tấn công thường chỉnh sửa tệp stub 0anacron có trong mỗi thư mục /etc/cron.*/ để bảo đảm mã được thực thi định kỳ.<sup>[[4]](#references)</sup>

```bash
# List 0anacron files and their timestamps/sizes
for d in /etc/cron.*; do [ -f "$d/0anacron" ] && stat -c '%n %y %s' "$d/0anacron"; done

# Look for obvious execution of shells or downloaders embedded in cron stubs
grep -R --line-number -E 'curl|wget|/bin/sh|python|bash -c' /etc/cron.*/* 2>/dev/null
```

#### <span class="translation-source-anchor" id="săn-tìm-rollback-hardening-ssh-và-backdoor-shells"></span><span class="translation-source-anchor" id="hunt-ssh-hardening-rollback-and-backdoor-shells"></span>Truy tìm: Hoàn tác tăng cường bảo mật SSH và shell cửa hậu
Việc thay đổi sshd_config và shell của các tài khoản hệ thống là cách thường được dùng sau khi khai thác để duy trì quyền truy cập.<sup>[[4]](#references)</sup>

```bash
# Root login enablement (flag "yes" or lax values)
grep -E '^\s*PermitRootLogin' /etc/ssh/sshd_config

# System accounts with interactive shells (e.g., games → /bin/sh)
awk -F: '($7 ~ /bin\/(sh|bash|zsh)/ && $1 ~ /^(games|lp|sync|shutdown|halt|mail|operator)$/) {print}' /etc/passwd
```

#### <span class="translation-source-anchor" id="săn-tìm-dấu-hiệu-cloud-c2-dropboxcloudflare-tunnel"></span><span class="translation-source-anchor" id="hunt-cloud-c2-markers-dropboxcloudflare-tunnel"></span>Săn tìm: Dấu hiệu C2 trên đám mây (Dropbox/Cloudflare Tunnel)
- Các beacon sử dụng API Dropbox thường kết nối tới api.dropboxapi.com hoặc content.dropboxapi.com qua HTTPS bằng token Authorization: Bearer.
  - Tìm trong proxy/Zeek/NetFlow các kết nối đi ra Dropbox bất thường từ máy chủ.
- Cloudflare Tunnel (`cloudflared`) cung cấp kênh C2 dự phòng qua cổng 443 chiều đi ra.<sup>[[4]](#references)</sup>

```bash
ps aux | grep -E '[c]loudflared|trycloudflare'
systemctl list-units | grep -i cloudflared
```

### <span class="translation-source-anchor" id="services"></span>Dịch vụ

Các đường dẫn nơi malware có thể được cài đặt dưới dạng dịch vụ:

- **/etc/inittab**: Gọi các script khởi tạo như rc.sysinit, rồi chuyển tiếp đến các script khởi động.
- **/etc/rc.d/** và **/etc/rc.boot/**: Chứa các script khởi động dịch vụ; đường dẫn thứ hai có trong các phiên bản Linux cũ hơn.
- **/etc/init.d/**: Được dùng trong một số phiên bản Linux như Debian để lưu trữ các script khởi động.
- Dịch vụ cũng có thể được kích hoạt thông qua **/etc/inetd.conf** hoặc **/etc/xinetd/**, tùy thuộc vào biến thể Linux.
- **/etc/systemd/system**: Thư mục chứa các script dành cho trình quản lý hệ thống và dịch vụ.
- **/etc/systemd/system/multi-user.target.wants/**: Chứa các liên kết đến những dịch vụ cần được khởi động ở runlevel nhiều người dùng.
- **/usr/local/etc/rc.d/**: Dành cho các dịch vụ tùy chỉnh hoặc của bên thứ ba.
- **\~/.config/autostart/**: Dành cho các ứng dụng tự động khởi động của từng người dùng; đây có thể là nơi ẩn náu của malware nhắm vào người dùng.
- **/lib/systemd/system/**: Các tệp unit mặc định trên toàn hệ thống do các gói đã cài đặt cung cấp.

#### <span class="translation-source-anchor" id="săn-tìm-systemd-timers-và-transient-units"></span><span class="translation-source-anchor" id="hunt-systemd-timers-and-transient-units"></span>Truy tìm: systemd timer và transient unit

Khả năng duy trì hiện diện qua systemd không chỉ giới hạn ở các tệp `.service`. Hãy kiểm tra các unit `.timer`, unit ở cấp người dùng và **transient unit** được tạo trong lúc chạy.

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

Các unit tạm thời rất dễ bị bỏ sót vì `/run/systemd/transient/` **không được lưu giữ lâu dài**. Nếu đang thu thập ảnh hệ thống đang chạy, hãy thu thập thư mục này trước khi tắt máy.

### <span class="translation-source-anchor" id="kernel-modules"></span>Các module kernel

Các module kernel Linux, thường được malware sử dụng làm thành phần rootkit, được nạp khi hệ thống khởi động. Những thư mục và tệp quan trọng đối với các module này gồm:

- **/lib/modules/$(uname -r)**: Chứa các module cho phiên bản kernel đang chạy.
- **/etc/modprobe.d**: Chứa các tệp cấu hình để kiểm soát việc nạp module.
- **/etc/modprobe** và **/etc/modprobe.conf**: Các tệp thiết lập module trên toàn hệ thống.

### <span class="translation-source-anchor" id="other-autostart-locations"></span>Các vị trí tự khởi chạy khác

Linux sử dụng nhiều tệp để tự động thực thi chương trình khi người dùng đăng nhập; những tệp này có thể chứa malware:

- **/etc/profile.d/**\*, **/etc/profile** và **/etc/bash.bashrc**: Được thực thi khi bất kỳ người dùng nào đăng nhập.
- **\~/.bashrc**, **\~/.bash_profile**, **\~/.profile** và **\~/.config/autostart**: Các tệp dành riêng cho từng người dùng, chạy khi họ đăng nhập.
- **/etc/rc.local**: Chạy sau khi tất cả dịch vụ hệ thống đã khởi động, đánh dấu thời điểm kết thúc quá trình chuyển sang môi trường đa người dùng.

## <span class="translation-source-anchor" id="examine-logs"></span>Kiểm tra log

Hệ thống Linux theo dõi hoạt động của người dùng và các sự kiện hệ thống thông qua nhiều tệp log. Những log này đóng vai trò then chốt trong việc xác định truy cập trái phép, lây nhiễm malware và các sự cố bảo mật khác.<sup>[[2]](#references)</sup> Các tệp log quan trọng gồm:

- **/var/log/syslog** (Debian) hoặc **/var/log/messages** (RedHat): Ghi lại thông báo và hoạt động trên toàn hệ thống.
- **/var/log/auth.log** (Debian) hoặc **/var/log/secure** (RedHat): Ghi lại các lần thử xác thực, những lần đăng nhập thành công và thất bại.
  - Dùng `grep -iE "session opened for|accepted password|new session|not in sudoers" /var/log/auth.log` để lọc các sự kiện xác thực liên quan.
- **/var/log/boot.log**: Chứa các thông báo khởi động hệ thống.
- **/var/log/maillog** hoặc **/var/log/mail.log**: Ghi log hoạt động của máy chủ email, hữu ích cho việc theo dõi các dịch vụ liên quan đến email.
- **/var/log/kern.log**: Lưu trữ thông báo kernel, bao gồm lỗi và cảnh báo.
- **/var/log/dmesg**: Chứa thông báo từ trình điều khiển thiết bị.
- **/var/log/faillog**: Ghi lại các lần đăng nhập thất bại, hỗ trợ điều tra các vụ xâm phạm bảo mật.
- **/var/log/cron**: Ghi log việc thực thi các cron job.
- **/var/log/daemon.log**: Theo dõi hoạt động của các dịch vụ chạy nền.
- **/var/log/btmp**: Ghi nhận các lần đăng nhập thất bại.
- **/var/log/httpd/**: Chứa log lỗi và log truy cập của Apache HTTPD.
- **/var/log/mysqld.log** hoặc **/var/log/mysql.log**: Ghi log hoạt động của cơ sở dữ liệu MySQL.
- **/var/log/xferlog**: Ghi lại các lần truyền tệp qua FTP.
- **/var/log/**: Luôn kiểm tra xem có log bất thường nào ở đây không.

> [!TIP]
> Log hệ thống Linux và các hệ thống con kiểm toán có thể bị vô hiệu hóa hoặc xóa trong một vụ xâm nhập hoặc sự cố liên quan đến malware. Vì log trên hệ thống Linux thường chứa một số thông tin hữu ích nhất về hoạt động độc hại, kẻ xâm nhập thường xuyên xóa chúng. Do đó, khi kiểm tra các tệp log hiện có, điều quan trọng là tìm những khoảng trống hoặc mục ghi không theo đúng thứ tự, vì đó có thể là dấu hiệu của việc xóa hoặc can thiệp.

### <span class="translation-source-anchor" id="phân-loại-ban-đầu-journald-journalctl"></span><span class="translation-source-anchor" id="journald-triage-journalctl"></span>Kiểm tra sơ bộ Journald (`journalctl`)

Trên các máy Linux hiện đại, **systemd journal** thường là nguồn thông tin có giá trị nhất về **việc thực thi dịch vụ**, **các sự kiện xác thực**, **các thao tác với gói phần mềm** và **các thông báo từ kernel và không gian người dùng**. Trong quá trình ứng phó trên hệ thống đang chạy, hãy cố gắng bảo toàn cả journal **được lưu giữ lâu dài** (`/var/log/journal/`) lẫn journal **trong thời gian chạy** (`/run/log/journal/`), vì hoạt động tồn tại trong thời gian ngắn của kẻ tấn công có thể chỉ xuất hiện trong journal thứ hai.<sup>[[5]](#references)</sup>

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

Các trường journal hữu ích cho việc phân loại ban đầu gồm `_SYSTEMD_UNIT`, `_EXE`, `_COMM`, `_CMDLINE`, `_UID`, `_GID`, `_PID`, `_BOOT_ID` và `MESSAGE`. Nếu journald được cấu hình không lưu trữ lâu dài, chỉ nên kỳ vọng có dữ liệu gần đây trong `/run/log/journal/`.

### <span class="translation-source-anchor" id="triage-framework-audit-auditd"></span><span class="translation-source-anchor" id="audit-framework-triage-auditd"></span>Phân loại ban đầu bằng framework kiểm toán (`auditd`)

Nếu `auditd` được bật, hãy ưu tiên sử dụng nó bất cứ khi nào bạn cần **xác định tiến trình liên quan** đến các thay đổi tệp, việc thực thi lệnh, hoạt động đăng nhập hoặc cài đặt gói.<sup>[[6]](#references)</sup>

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

Khi các quy tắc được triển khai kèm theo các khóa, hãy dựa vào các khóa đó thay vì grep trực tiếp các log thô:

```bash
ausearch --start this-week -k <rule_key> --raw | aureport --file --summary -i
ausearch --start this-week -k <rule_key> --raw | aureport --user --summary -i
```

**Linux lưu lịch sử lệnh cho từng người dùng**, tại:

- \~/.bash_history
- \~/.zsh_history
- \~/.zsh_sessions/\*
- \~/.python_history
- \~/.\*\_history

Ngoài ra, lệnh `last -Faiwx` cung cấp danh sách các lần đăng nhập của người dùng. Hãy kiểm tra để tìm những lần đăng nhập không xác định hoặc ngoài dự kiến.

Kiểm tra các tệp có thể cấp thêm đặc quyền:

- Kiểm tra `/etc/sudoers` để tìm các đặc quyền được cấp cho người dùng ngoài dự kiến.
- Kiểm tra `/etc/sudoers.d/` để tìm các đặc quyền được cấp cho người dùng ngoài dự kiến.
- Kiểm tra `/etc/groups` để xác định tư cách thành viên nhóm hoặc quyền hạn bất thường.
- Kiểm tra `/etc/passwd` để xác định tư cách thành viên nhóm hoặc quyền hạn bất thường.

Một số ứng dụng cũng tạo nhật ký riêng:

- **SSH**: Kiểm tra _\~/.ssh/authorized_keys_ và _\~/.ssh/known_hosts_ để tìm các kết nối từ xa trái phép.
- **Gnome Desktop**: Xem _\~/.recently-used.xbel_ để tìm các tệp được truy cập gần đây qua ứng dụng Gnome.
- **Firefox/Chrome**: Kiểm tra lịch sử trình duyệt và các tệp tải xuống trong _\~/.mozilla/firefox_ hoặc _\~/.config/google-chrome_ để tìm hoạt động đáng ngờ.
- **VIM**: Xem _\~/.viminfo_ để biết chi tiết sử dụng, chẳng hạn như đường dẫn tệp đã truy cập và lịch sử tìm kiếm.
- **Open Office**: Kiểm tra các tài liệu được truy cập gần đây, vì điều đó có thể cho thấy các tệp đã bị xâm phạm.
- **FTP/SFTP**: Kiểm tra nhật ký trong _\~/.ftp_history_ hoặc _\~/.sftp_history_ để tìm các lần truyền tệp có thể chưa được cho phép.
- **MySQL**: Kiểm tra _\~/.mysql_history_ để tìm các truy vấn MySQL đã thực thi, có thể tiết lộ hoạt động trái phép trên cơ sở dữ liệu.
- **Less**: Phân tích _\~/.lesshst_ để tìm lịch sử sử dụng, bao gồm các tệp đã xem và các lệnh đã thực thi.
- **Git**: Kiểm tra _\~/.gitconfig_ và _.git/logs_ của dự án để tìm các thay đổi đối với kho lưu trữ.

### <span class="translation-source-anchor" id="usb-logs"></span>Nhật ký USB

[**usbrip**](https://github.com/snovvcrash/usbrip) là một phần mềm nhỏ được viết hoàn toàn bằng Python 3, phân tích các tệp nhật ký Linux (`/var/log/syslog*` hoặc `/var/log/messages*`, tùy bản phân phối) để tạo bảng lịch sử sự kiện USB.

Việc **biết tất cả các USB đã được sử dụng** rất hữu ích; sẽ còn hữu ích hơn nếu bạn có danh sách USB được phép để tìm các “sự kiện vi phạm” (việc sử dụng USB không có trong danh sách đó).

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

Thêm ví dụ và thông tin trong kho GitHub: [https://github.com/snovvcrash/usbrip](https://github.com/snovvcrash/usbrip)

## <span class="translation-source-anchor" id="kiểm-tra-tài-khoản-người-dùng-và-hoạt-động-đăng-nhập"></span><span class="translation-source-anchor" id="review-user-accounts-and-logon-activities"></span>Rà soát tài khoản người dùng và hoạt động đăng nhập

Kiểm tra _**/etc/passwd**_, _**/etc/shadow**_ và **nhật ký bảo mật** để tìm tên hoặc tài khoản bất thường được tạo và/hoặc sử dụng vào thời điểm gần với các sự kiện truy cập trái phép đã biết. Đồng thời, kiểm tra các cuộc tấn công brute-force nhắm vào sudo có thể đã xảy ra.\
Ngoài ra, kiểm tra các tệp như _**/etc/sudoers**_ và _**/etc/groups**_ để tìm những đặc quyền bất thường được cấp cho người dùng.\
Cuối cùng, tìm các tài khoản **không có mật khẩu** hoặc có mật khẩu **dễ đoán**.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="examine-file-system"></span>Kiểm tra hệ thống tệp

### <span class="translation-source-anchor" id="phân-tích-cấu-trúc-hệ-thống-tệp-trong-điều-tra-malware"></span><span class="translation-source-anchor" id="analyzing-file-system-structures-in-malware-investigation"></span>Phân tích cấu trúc hệ thống tệp khi điều tra mã độc

Khi điều tra các sự cố liên quan đến mã độc, cấu trúc hệ thống tệp là một nguồn thông tin quan trọng, cho thấy cả trình tự sự kiện lẫn nội dung của mã độc. Tuy nhiên, tác giả mã độc đang phát triển các kỹ thuật nhằm cản trở việc phân tích này, chẳng hạn như sửa đổi dấu thời gian của tệp hoặc tránh sử dụng hệ thống tệp để lưu trữ dữ liệu.<sup>[[1]](#references)</sup>

Để đối phó với các phương pháp chống điều tra số này, cần:

- **Phân tích dòng thời gian kỹ lưỡng** bằng các công cụ như **Autopsy** để trực quan hóa dòng thời gian sự kiện hoặc `mactime` của **Sleuth Kit** để lấy dữ liệu dòng thời gian chi tiết.
- **Điều tra các script bất thường** trong $PATH của hệ thống; chúng có thể bao gồm các shell script hoặc PHP script mà kẻ tấn công sử dụng.
- **Kiểm tra `/dev` để tìm các tệp không điển hình**, vì thư mục này thường chứa các tệp đặc biệt nhưng cũng có thể chứa các tệp liên quan đến mã độc.
- **Tìm các tệp hoặc thư mục ẩn** có tên như ".. " (hai dấu chấm và một dấu cách) hoặc "..^G" (hai dấu chấm và control-G), vì chúng có thể che giấu nội dung độc hại.
- **Xác định các tệp setuid root** bằng lệnh: `find / -user root -perm -04000 -print` Lệnh này tìm các tệp có quyền hạn nâng cao mà kẻ tấn công có thể lạm dụng.
- **Rà soát dấu thời gian xóa** trong các bảng inode để phát hiện việc xóa hàng loạt tệp, có thể cho thấy sự hiện diện của rootkit hoặc trojan.
- **Kiểm tra các inode liên tiếp** để tìm tệp độc hại nằm gần một tệp đã được xác định, vì chúng có thể đã được đặt cùng nhau.
- **Kiểm tra các thư mục chứa tệp nhị phân thường gặp** (_/bin_, _/sbin_) để tìm các tệp mới được sửa đổi, vì mã độc có thể đã thay đổi chúng.

````bash
# List recent files in a directory:
ls -laR --sort=time /bin```

# Sort files in a directory by inode:
ls -lai /bin | sort -n```
````

> [!TIP]
> Lưu ý rằng **kẻ tấn công** có thể **chỉnh sửa** **thời gian** để khiến **các tệp trông** **hợp lệ**, nhưng kẻ đó **không thể** chỉnh sửa **inode**. Nếu bạn thấy một **tệp** cho biết nó được tạo và sửa đổi vào **cùng thời điểm** với các tệp còn lại trong cùng thư mục, nhưng **inode** lại **lớn hơn một cách bất thường**, thì **dấu thời gian của tệp đó đã bị chỉnh sửa**.

### <span class="translation-source-anchor" id="phân-loại-nhanh-tập-trung-vào-inode"></span><span class="translation-source-anchor" id="inode-focused-quick-triage"></span>Kiểm tra nhanh tập trung vào inode

Nếu nghi ngờ có hành vi chống điều tra số, hãy thực hiện sớm các bước kiểm tra tập trung vào inode sau:

```bash
# Filesystem inode pressure (possible inode exhaustion DoS)
df -i

# Identify all names that point to one inode
find / -xdev -inum <inode_number> 2>/dev/null

# Find deleted files still open by running processes
lsof +L1
lsof | grep '(deleted)'
```

Khi một inode đáng ngờ nằm trên ảnh hệ thống tệp hoặc thiết bị EXT, hãy kiểm tra trực tiếp siêu dữ liệu của inode:

```bash
sudo debugfs -R "stat <inode_number>" /dev/sdX
```

Các trường hữu ích:
- **Links**: nếu là `0`, hiện không có mục thư mục nào tham chiếu đến inode.
- **dtime**: dấu thời gian xóa được đặt khi inode bị hủy liên kết.
- **ctime/mtime**: giúp đối chiếu các thay đổi về siêu dữ liệu/nội dung với dòng thời gian của sự cố.

### <span class="translation-source-anchor" id="capabilities-xattrs-và-rootkit-userland-dựa-trên-preload"></span><span class="translation-source-anchor" id="capabilities-xattrs-and-preload-based-userland-rootkits"></span>Capabilities, thuộc tính mở rộng và rootkit không gian người dùng dựa trên preload

Cơ chế duy trì quyền truy cập trên Linux hiện đại thường tránh các tệp thực thi `setuid` dễ nhận thấy, thay vào đó lạm dụng **file capabilities**, **thuộc tính mở rộng** và bộ nạp động.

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

Đặc biệt chú ý đến các thư viện được tham chiếu từ những đường dẫn **có thể ghi** như `/tmp`, `/dev/shm`, `/var/tmp`, hoặc các vị trí bất thường trong `/usr/local/lib`. Đồng thời kiểm tra các tệp nhị phân có capability nằm ngoài phạm vi sở hữu thông thường của các gói và đối chiếu chúng với kết quả xác minh gói (`rpm -Va`, `dpkg --verify`, `debsums`).

## <span class="translation-source-anchor" id="so-sánh-các-phiên-bản-filesystem"></span><span class="translation-source-anchor" id="compare-files-of-different-filesystem-versions"></span>So sánh các tệp giữa các phiên bản hệ thống tệp khác nhau

### <span class="translation-source-anchor" id="tóm-tắt-so-sánh-phiên-bản-filesystem"></span><span class="translation-source-anchor" id="filesystem-version-comparison-summary"></span>Tóm tắt cách so sánh các phiên bản hệ thống tệp

Để so sánh các phiên bản hệ thống tệp và xác định chính xác những thay đổi, chúng ta sử dụng các lệnh `git diff` đơn giản hóa:<sup>[[3]](#references)</sup>

- **Để tìm các tệp mới**, hãy so sánh hai thư mục:

```bash
git diff --no-index --diff-filter=A path/to/old_version/ path/to/new_version/
```

- **Đối với nội dung đã được sửa đổi**, liệt kê các thay đổi, bỏ qua các dòng cụ thể:

```bash
git diff --no-index --diff-filter=M path/to/old_version/ path/to/new_version/ | grep -E "^\+" | grep -v "Installed-Time"
```

- **Để phát hiện các tệp đã bị xóa**:

```bash
git diff --no-index --diff-filter=D path/to/old_version/ path/to/new_version/
```

- **Các tùy chọn lọc** (`--diff-filter`) giúp thu hẹp phạm vi về những thay đổi cụ thể, chẳng hạn như các tệp được thêm (`A`), bị xóa (`D`) hoặc được sửa đổi (`M`).
  - `A`: Tệp được thêm
  - `C`: Tệp được sao chép
  - `D`: Tệp bị xóa
  - `M`: Tệp được sửa đổi
  - `R`: Tệp được đổi tên
  - `T`: Thay đổi loại (ví dụ: từ tệp sang liên kết tượng trưng)
  - `U`: Tệp chưa được hợp nhất
  - `X`: Tệp không xác định
  - `B`: Tệp bị hỏng

## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [Cẩm nang điều tra mã độc trên hệ thống Linux: Cẩm nang điều tra số – Chương 3](https://cdn.ttgtmedia.com/rms/security/Malware%20Forensics%20Field%20Guide%20for%20Linux%20Systems_Ch3.pdf)
- [2] [Giải thích về log Linux](https://www.plesk.com/blog/featured/linux-logs-explained/)
- [3] [Tài liệu git diff – tùy chọn --diff-filter](https://git-scm.com/docs/git-diff#Documentation/git-diff.txt---diff-filterACDMRTUXB82308203)
- [4] [Red Canary – Vá lỗi để duy trì quyền truy cập: Cách mã độc DripDropper trên Linux di chuyển qua môi trường đám mây](https://redcanary.com/blog/threat-intelligence/dripdropper-linux-malware/)
- [5] [Phân tích pháp chứng các nhật ký journal của Linux](https://stuxnet999.github.io/dfir/linux-journal-forensics/)
- [6] [Red Hat Enterprise Linux 9 - Kiểm tra hệ thống](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/security_hardening/auditing-the-system_security-hardening)
- [7] [Chào Pike!](https://www.synacktiv.com/en/publications/say-hi-to-pike.html)
- [8] [strace](https://strace.io/)
- [9] [Tiện ích mở rộng SQLite FTS5](https://www.sqlite.org/fts5.html)

{{#include ../../banners/hacktricks-training.md}}
