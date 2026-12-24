# <span class="translation-source-anchor" id="file-integrity-monitoring"></span>Giám sát tính toàn vẹn tệp

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="baseline"></span>Đường cơ sở

Đường cơ sở được tạo bằng cách chụp nhanh một số phần nhất định của hệ thống để **so sánh với trạng thái trong tương lai nhằm làm nổi bật các thay đổi**.

Ví dụ: bạn có thể tính toán và lưu hàm băm của từng tệp trong hệ thống tệp để xác định những tệp nào đã bị sửa đổi.\
Bạn cũng có thể làm tương tự với các tài khoản người dùng đã tạo, tiến trình đang chạy, dịch vụ đang chạy và mọi thứ khác không nên thay đổi nhiều, hoặc hoàn toàn không nên thay đổi.

Một **đường cơ sở hữu ích** thường lưu trữ nhiều hơn chỉ một mã băm: cũng nên theo dõi quyền, chủ sở hữu, nhóm, dấu thời gian, inode, đích liên kết tượng trưng, ACL và một số thuộc tính mở rộng được chọn.<sup>[[4]](#references)</sup> Xét từ góc độ săn tìm kẻ tấn công, điều này giúp phát hiện **can thiệp chỉ nhằm thay đổi quyền**, **thay thế tệp nguyên tử** và **duy trì hiện diện thông qua các tệp dịch vụ/đơn vị đã sửa đổi** , ngay cả khi hàm băm nội dung không phải là thứ thay đổi đầu tiên.

### <span class="translation-source-anchor" id="file-integrity-monitoring-1"></span>Giám sát tính toàn vẹn tệp

Giám sát tính toàn vẹn tệp (FIM) là một kỹ thuật bảo mật thiết yếu, bảo vệ môi trường CNTT và dữ liệu bằng cách theo dõi các thay đổi trong tệp. Kỹ thuật này thường kết hợp:<sup>[[1]](#references)[[3]](#references)</sup>

1. **So sánh với đường cơ sở:** Lưu siêu dữ liệu và tổng kiểm tra mật mã (ưu tiên `SHA-256` trở lên) để so sánh trong tương lai.
2. **Thông báo theo thời gian thực:** Đăng ký nhận sự kiện tệp gốc của hệ điều hành để biết **tệp nào đã thay đổi, khi nào và lý tưởng nhất là tiến trình/người dùng nào đã thao tác với tệp đó**.
3. **Quét lại định kỳ:** Khôi phục độ tin cậy sau khi khởi động lại, bỏ lỡ sự kiện, tác nhân ngừng hoạt động hoặc xảy ra hoạt động chống pháp chứng có chủ đích.

Để săn tìm mối đe dọa, FIM thường hữu ích hơn khi tập trung vào các **đường dẫn có giá trị cao** như:

- `/etc`, `/boot`, `/usr/local/bin`, `/usr/local/sbin`
- Các đơn vị `systemd`, vị trí cron, dữ liệu SSH, mô-đun PAM, thư mục gốc web
- Các vị trí duy trì hiện diện của Windows, tệp nhị phân dịch vụ, tệp tác vụ đã lên lịch, thư mục khởi động
- Các lớp có thể ghi của vùng chứa và bí mật/cấu hình được gắn kết liên kết

## <span class="translation-source-anchor" id="real-time-backends--blind-spots"></span>Các hệ thống thu thập thời gian thực và điểm mù

### Linux

Hệ thống phụ trợ thu thập rất quan trọng:<sup>[[2]](#references)[[9]](#references)</sup>

- **`inotify` / `fsnotify`**: dễ dùng và phổ biến, nhưng có thể cạn giới hạn theo dõi và bỏ sót một số trường hợp đặc biệt.
- **`auditd` / khung kiểm toán**: phù hợp hơn khi bạn cần biết **ai đã thay đổi tệp** (UID đăng nhập, ID tiến trình và tên tiến trình).
- **`eBPF` / `kprobes`**: các tùy chọn mới hơn được các hệ thống FIM hiện đại sử dụng để bổ sung thông tin cho sự kiện và giảm bớt một số khó khăn vận hành của các triển khai `inotify` thuần túy.

Một số điểm cần lưu ý trong thực tế:<sup>[[1]](#references)[[5]](#references)</sup>

- Nếu một chương trình **thay thế** một tệp bằng `write temp -> rename`, việc theo dõi chính tệp đó có thể không còn hữu ích. **Hãy theo dõi thư mục cha**, không chỉ riêng tệp.
- Các trình thu thập dựa trên `inotify` có thể bỏ sót hoặc hoạt động kém trên **cây thư mục khổng lồ**, **hoạt động với liên kết cứng** hoặc sau khi **tệp đang được theo dõi bị xóa**.
- Các tập theo dõi đệ quy rất lớn có thể âm thầm ngừng hoạt động nếu `fs.inotify.max_user_watches`, `max_user_instances` hoặc `max_queued_events` quá thấp.
- Với tính năng giám sát dựa trên `inotify`, hệ thống tệp mạng là điểm mù vì các thay đổi từ xa không được báo cáo.

Ví dụ về cấu hình cơ sở và xác minh bằng AIDE:<sup>[[4]](#references)</sup>

```bash
aide --init
mv /var/lib/aide/aide.db.new /var/lib/aide/aide.db
aide --check
```

Ví dụ về cấu hình FIM `osquery` tập trung vào các đường dẫn duy trì quyền truy cập của kẻ tấn công:<sup>[[1]](#references)</sup>

```json
{
  "schedule": {
    "fim": {
      "query": "SELECT * FROM file_events;",
      "interval": 300,
      "removed": false
    }
  },
  "file_paths": {
    "etc": ["/etc/%%"],
    "systemd": ["/etc/systemd/system/%%", "/usr/lib/systemd/system/%%"],
    "ssh": ["/root/.ssh/%%", "/home/%/.ssh/%%"]
  }
}
```

Nếu cần **quy kết tiến trình** thay vì chỉ theo dõi thay đổi ở cấp đường dẫn, hãy ưu tiên dữ liệu đo từ xa dựa trên audit, chẳng hạn như `osquery` `process_file_events` hoặc chế độ `whodata` của Wazuh.<sup>[[1]](#references)[[3]](#references)[[9]](#references)</sup>

#### <span class="translation-source-anchor" id="io_uring-syscall-telemetry-is-not-fim"></span>`io_uring`: dữ liệu đo từ xa về syscall không phải là FIM

Trên Linux hiện đại, theo dõi `openat(2)`, `write(2)` hoặc các điểm vào syscall khác **không tương đương với việc giám sát thao tác hệ thống tệp thực sự diễn ra**. Bằng chứng khái niệm **Curing** năm 2025 đã đưa các yêu cầu về tệp và mạng vào hàng đợi thông qua `io_uring`, khiến các sản phẩm hoặc chính sách chỉ gắn với các điểm vào syscall tương ứng cho từng thao tác bị mất dữ liệu đo từ xa về tiến trình. Trong cùng các thử nghiệm, một thành phần FIM giới hạn theo đường dẫn vẫn phát hiện được các sửa đổi tệp, cho thấy đây là **điểm mù do vị trí hook**, chứ không phải cách vượt qua quyền hạn hay đánh bại mọi hệ thống FIM.<sup>[[10]](#references)</sup>

Khi xác thực cảm biến, hãy sửa đổi cùng một tệp canary qua nhiều đường: `write` thông thường, `mmap` + `msync`, `truncate`, `sendfile`/`copy_file_range`, thay thế nguyên tử và `io_uring`. Không chỉ kiểm tra xem có phát hiện độ lệch của giá trị băm cuối cùng hay không, mà còn phải kiểm tra sự kiện có lưu giữ thông tin về tiến trình chịu trách nhiệm, container/cgroup, đường dẫn hiển thị trong namespace, inode và cặp đổi tên hay không. Sự kiện thời gian thực bị thiếu, sau đó phát hiện sai lệch trong lần quét định kỳ, phải được xem là **mất dữ liệu đo từ xa**, chứ không phải thay đổi thường lệ chưa rõ nguyên nhân.<sup>[[10]](#references)[[11]](#references)</sup>

Với tính năng giám sát dựa trên eBPF, hãy ưu tiên các điểm thực thi phổ biến trong kernel thay vì danh sách các probe tại điểm vào syscall. Ví dụ, chính sách truy cập tệp của Tetragon sử dụng `security_file_permission` để bao quát I/O thông thường, `sendfile`, `copy_file_range`, AIO và `io_uring`; chính sách này cũng bao quát riêng các ánh xạ bộ nhớ bằng `security_mmap_file` và các thay đổi kích thước bằng `security_path_truncate`. Điều này cũng cho thấy vì sao chỉ một hook hiếm khi có thể bao quát đầy đủ.<sup>[[11]](#references)</sup>

### Windows

Trên Windows, FIM mạnh hơn khi kết hợp **nhật ký thay đổi** với **dữ liệu đo từ xa có tín hiệu cao về tiến trình/tệp**:<sup>[[6]](#references)[[7]](#references)</sup>

- **Nhật ký USN của NTFS** cung cấp nhật ký lưu trữ bền vững các thay đổi tệp theo từng ổ đĩa.
- **Sysmon Event ID 11** hữu ích để phát hiện việc tạo/ghi đè tệp.
- **Sysmon Event ID 2** giúp phát hiện **thao túng dấu thời gian**.
- **Sysmon Event ID 15** hữu ích để phát hiện **luồng dữ liệu thay thế có tên (ADS)** , chẳng hạn như `Zone.Identifier` hoặc các luồng chứa tải trọng ẩn.

Ví dụ phân loại nhanh USN:<sup>[[7]](#references)</sup>

```cmd
fsutil usn queryjournal C:
fsutil usn readjournal C:
fsutil usn readdata C:\Windows\Temp\sample.bin
```

Để tìm hiểu sâu hơn về các ý tưởng chống pháp chứng liên quan đến **thao túng dấu thời gian**, **lạm dụng ADS** và **can thiệp USN**, hãy xem [Các kỹ thuật chống pháp chứng](anti-forensic-techniques.md).

### <span class="translation-source-anchor" id="containers"></span>Container

FIM cho container thường bỏ sót đường dẫn ghi thực tế. Với Docker `overlay2`, hệ thống tệp của container kết hợp các lớp `lowerdir` chỉ đọc của image với một **lớp trên có thể ghi** (`upperdir`/`diff`), và các thao tác ghi vào tệp của image sẽ được sao chép lên lớp trên đó.<sup>[[8]](#references)</sup> Vì vậy:

- Chỉ giám sát các đường dẫn từ **bên trong** một container có thời gian tồn tại ngắn có thể khiến bạn bỏ lỡ những thay đổi sau khi container được tạo lại.
- Giám sát **đường dẫn trên máy chủ** làm nền cho lớp có thể ghi hoặc volume được gắn kết bind liên quan thường hữu ích hơn.
- FIM trên các lớp image khác với FIM trên hệ thống tệp của container đang chạy.

Để so sánh snapshot trong quá trình điều tra, hãy xem [Phân tích các sửa đổi đối với container và image Docker](docker-forensics.md#container-modification).

## <span class="translation-source-anchor" id="attacker-oriented-hunting-notes"></span>Ghi chú săn tìm theo góc nhìn của kẻ tấn công

- Theo dõi **định nghĩa dịch vụ** và **bộ lập lịch tác vụ** cẩn thận như các tệp nhị phân. Kẻ tấn công thường duy trì quyền truy cập bằng cách sửa đổi tệp unit, mục cron hoặc XML tác vụ thay vì vá `/bin/sshd`.
- Chỉ riêng mã băm nội dung là chưa đủ. Nhiều vụ xâm nhập lần đầu lộ diện qua **sự sai lệch về chủ sở hữu/chế độ/xattr/ACL**.
- Nếu nghi ngờ một cuộc xâm nhập tinh vi, hãy thực hiện cả hai: dùng **FIM thời gian thực** để phát hiện hoạt động mới và **so sánh baseline ngoại tuyến** từ phương tiện đáng tin cậy.
- Nếu kẻ tấn công có quyền root hoặc khả năng thực thi ở mức kernel, hãy coi tác nhân FIM và cơ sở dữ liệu của nó là không đáng tin cậy. Khi có thể, hãy lưu nhật ký và baseline từ xa hoặc trên phương tiện chỉ đọc.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="tools"></span>Công cụ

- [AIDE](https://aide.github.io/)
- [osquery](https://osquery.io/)
- [Wazuh FIM / Syscheck](https://documentation.wazuh.com/current/user-manual/capabilities/file-integrity/index.html).<sup>[[3]](#references)</sup>
- [Mô-đun toàn vẹn tệp Elastic Auditbeat](https://www.elastic.co/docs/reference/beats/auditbeat/auditbeat-module-file_integrity)
- [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)

## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [Giám sát tính toàn vẹn tệp bằng osquery](https://osquery.readthedocs.io/en/stable/deployment/file-integrity-monitoring/)
- [2] [Tracing Linux: Trường hợp sử dụng giám sát tính toàn vẹn tệp (Elastic)](https://www.elastic.co/blog/tracing-linux-file-integrity-monitoring-use-case)
- [3] [Giám sát tính toàn vẹn tệp của Wazuh (Syscheck và chế độ whodata)](https://documentation.wazuh.com/current/user-manual/capabilities/file-integrity/index.html)
- [4] [Hướng dẫn sử dụng AIDE phiên bản 0.16.2](https://aide.github.io/doc/)
- [5] [Trang hướng dẫn Linux inotify(7)](https://man7.org/linux/man-pages/man7/inotify.7.html)
- [6] [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
- [7] [fsutil usn](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/fsutil-usn)
- [8] [Trình điều khiển lưu trữ OverlayFS](https://docs.docker.com/engine/storage/drivers/overlayfs-driver/)
- [9] [Cài đặt nâng cao FIM của Wazuh](https://documentation.wazuh.com/current/user-manual/capabilities/file-integrity/advanced-settings.html)
- [10] [Rootkit io_uring né tránh các công cụ bảo mật Linux (ARMO)](https://www.armosec.io/blog/io_uring-rootkit-bypasses-linux-security/)
- [11] [Truy cập tệp theo tên: bao quát các đường dẫn đồng bộ, bất đồng bộ, được ánh xạ và cắt ngắn (Tetragon)](https://tetragon.io/docs/use-cases/filename-access/)

{{#include ../../banners/hacktricks-training.md}}
