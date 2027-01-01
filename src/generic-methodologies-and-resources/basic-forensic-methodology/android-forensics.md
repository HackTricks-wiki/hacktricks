# <span class="translation-source-anchor" id="android-forensics"></span>Pháp chứng Android

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="locked-device"></span>Thiết bị bị khóa

Ưu tiên các phương pháp thu thập bảo toàn trạng thái thiết bị và ghi lại mọi thao tác. Nếu thiết bị bị khóa, các lựa chọn khả dụng tùy thuộc vào kiểu máy, phiên bản Android, mức bản vá và việc quyền truy cập đã được thiết lập trước khi thu giữ hay chưa. NIST khuyến nghị chọn phương pháp phù hợp với thiết bị và thẩm quyền tiến hành kiểm tra.<sup>[[1]](#references)</sup>

- Kiểm tra xem tính năng gỡ lỗi USB đã được bật hay chưa và máy trạm thu thập dữ liệu đã được cấp quyền hay chưa. Thông thường, quyền truy cập ADB yêu cầu người dùng mở khóa thiết bị và xác nhận khóa RSA của máy trạm.<sup>[[3]](#references)</sup>
- Cân nhắc liệu quyền truy cập sinh trắc học có còn khả dụng theo các quy định pháp lý và thủ tục áp dụng hay không.
- **Tấn công bằng vết bẩn** có thể giúp suy đoán hình mở khóa từ dấu vết còn lại trên màn hình, mặc dù những lần chạm sau đó và việc lau màn hình làm giảm độ tin cậy của phương pháp này.<sup>[[2]](#references)</sup>
- Nếu công cụ được cấp phép hỗ trợ chính xác thiết bị và bản dựng phần mềm đó, công cụ có thể thử khôi phục hoặc dò vét mã PIN, mật khẩu hay hình mở khóa. Việc xác minh thông tin xác thực bằng phần cứng, độ trễ giữa các lần thử và chính sách xóa dữ liệu khiến phương pháp này phụ thuộc nhiều vào từng thiết bị; vì vậy, không dùng kỹ thuật hay kết quả trên iPhone thay cho bằng chứng cho thấy thiết bị Android được hỗ trợ.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="data-acquisition"></span>Thu thập dữ liệu

Trên các thiết bị đời cũ, [bản sao lưu ADB](../../mobile-pentesting/android-app-pentesting/adb-commands.md#legacy-adb-backup) cũ có thể tạo ra tệp `.backup` mà Android Backup Extractor có thể giải nén:<sup>[[6]](#references)</sup>

```bash
java -jar abe.jar unpack file.backup file.tar
```

Đừng cho rằng cách này thu thập được dữ liệu của mọi ứng dụng. ADB đánh dấu lệnh này là đã lỗi thời; Android 12 loại trừ dữ liệu của các ứng dụng nhắm đến API cấp 31 trở lên, trừ khi ứng dụng có thể gỡ lỗi.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="root-or-physical-debug-access"></span>Quyền root hoặc truy cập gỡ lỗi vật lý

Khi có quyền root trên thiết bị đang hoạt động, trước tiên hãy kiểm kê các phân vùng và điểm gắn kết; các lệnh dưới đây không áp dụng trực tiếp cho việc thu thập vật lý qua JTAG. Thiết bị khối chính xác tùy thuộc vào phần cứng, vì vậy đừng mặc định rằng nó luôn là `mmcblk0`. Chỉ tạo ảnh từ nguồn đã xác minh sang bộ nhớ riêng biệt:<sup>[[1]](#references)</sup>

Thay vào đó, thu thập qua JTAG sử dụng giao diện truy cập kiểm thử phần cứng của thiết bị và thiết bị thu thập tương thích để đọc bộ nhớ có thể truy cập. Sơ đồ chân, khả năng hỗ trợ chipset, trạng thái thiết bị và sự phân biệt giữa mục tiêu lưu trữ khả biến với bất biến đều tùy thuộc vào từng thiết bị; hãy ghi lại đường kết nối phần cứng và sử dụng quy trình đã được xác thực cho kiểu máy đó.<sup>[[1]](#references)</sup>

```bash
cat /proc/partitions
df /data
dd if=/dev/block/<verified-device> of=/sdcard/device.img bs=4096
```

Ví dụ, nếu kiểm kê phân vùng xác nhận `/dev/block/mmcblk0` là toàn bộ thiết bị lưu trữ flash và đích đến có đủ dung lượng, lệnh thu thập ban đầu sẽ là:<sup>[[1]](#references)</sup>

```bash
dd if=/dev/block/mmcblk0 of=/sdcard/blk0.img bs=4096
```

Ở đây, `df /data` giúp xác định `/data` thuộc hệ thống tệp nào đang được gắn kết; không nên xem đây là bằng chứng rằng `mmcblk0` là nguồn của toàn bộ thiết bị chính xác hoặc `4096` là kích thước khối `dd` hợp lệ duy nhất.

Tính giá trị băm của kết quả và ghi lại chính xác lệnh, mã định danh thiết bị, thời gian cũng như mọi thay đổi được thực hiện trong quá trình thu thập.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="memory"></span>Bộ nhớ

LiME có thể thu thập bộ nhớ vật lý từ Linux và một số thiết bị Android, nhưng mô-đun kernel của nó phải được xây dựng cho kernel mục tiêu và tải với đủ quyền. Việc ký mô-đun, khóa kernel và các biện pháp bảo vệ tăng cường trên Android hiện đại có thể ngăn mô-đun được tải.<sup>[[5]](#references)</sup>

Quy trình Android của dự án dùng ADB để đẩy mô-đun tương ứng, chuyển tiếp một cổng TCP, tải mô-đun từ shell root và thu luồng dữ liệu trên máy chủ phân tích:<sup>[[5]](#references)</sup>

```bash
adb push lime.ko /sdcard/lime.ko
adb forward tcp:4444 tcp:4444
adb shell
su
insmod /sdcard/lime.ko "path=tcp:4444 format=lime"
```

```bash
nc localhost 4444 > ram.lime
```

Thay vào đó, LiME có thể ghi vào bộ nhớ thiết bị bằng `path=/sdcard/ram.lime`, nhưng cách này làm thay đổi bộ nhớ của thiết bị và cần đủ dung lượng trống. Hãy ghi nhận tác động phụ đó và tính hàm băm của ảnh thu được.<sup>[[1]](#references)</sup><sup>[[5]](#references)</sup>

Để xem các điểm truy cập phân tích ảnh bộ nhớ và tệp kết xuất sự cố trong sách, hãy xem [Phân tích kết xuất bộ nhớ](memory-dump-analysis/README.md#choose-by-evidence-or-task).

## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [NIST SP 800-101 Rev. 1 - Hướng dẫn về pháp chứng thiết bị di động](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-101r1.pdf)
- [2] [USENIX WOOT 2010 - Tấn công Smudge trên màn hình cảm ứng điện thoại thông minh](https://www.usenix.org/legacy/event/woot10/tech/full_papers/Aviv.pdf)
- [3] [Android Developers - Cầu gỡ lỗi Android](https://developer.android.com/tools/adb)
- [4] [Android Developers - Hạn chế sao lưu ADB trên Android 12](https://developer.android.com/about/versions/12/behavior-changes-12#adb-backup-restrictions)
- [5] [504ensicsLabs - Trình trích xuất bộ nhớ Linux (LiME)](https://github.com/504ensicsLabs/LiME)
- [6] [Trình giải nén bản sao lưu Android](https://sourceforge.net/projects/adbextractor/)

{{#include ../../banners/hacktricks-training.md}}
