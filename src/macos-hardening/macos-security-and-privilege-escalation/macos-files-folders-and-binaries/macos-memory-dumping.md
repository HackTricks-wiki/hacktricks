# <span class="translation-source-anchor" id="macos-memory-dumping"></span>Trích xuất bộ nhớ macOS

{{#include ../../../banners/hacktricks-training.md}}

Đối với ảnh bộ nhớ hệ thống đã thu thập hoặc bản kết xuất sự cố nhỏ, hãy dùng [chỉ mục phân tích bộ nhớ đa nền tảng](../../../generic-methodologies-and-resources/basic-forensic-methodology/memory-dump-analysis/README.md#choose-by-evidence-or-task). Trang này tập hợp việc thu thập dữ liệu trên macOS cùng với kiểm tra tiến trình/heap.

## <span class="translation-source-anchor" id="memory-artifacts"></span>Hiện vật bộ nhớ

### <span class="translation-source-anchor" id="swap-files"></span>Tệp hoán đổi

Các tệp hoán đổi, chẳng hạn như `/private/var/vm/swapfile0`, đóng vai trò là **bộ nhớ đệm khi bộ nhớ vật lý đã đầy**. Khi bộ nhớ vật lý không còn chỗ trống, dữ liệu sẽ được chuyển sang tệp hoán đổi rồi được đưa trở lại bộ nhớ vật lý khi cần. Có thể có nhiều tệp hoán đổi, với tên như swapfile0, swapfile1, v.v.

### <span class="translation-source-anchor" id="hibernate-image"></span>Ảnh ngủ đông

Tệp nằm tại `/private/var/vm/sleepimage` đóng vai trò thiết yếu trong **chế độ ngủ đông**. **Dữ liệu trong bộ nhớ được lưu vào tệp này khi OS X chuyển sang chế độ ngủ đông**. Khi máy tính thức dậy, hệ thống lấy dữ liệu bộ nhớ từ tệp này, cho phép người dùng tiếp tục công việc còn dang dở.

Trên các hệ thống macOS hiện đại, tệp này thường được mã hóa, khiến việc khôi phục trở nên khó khăn.

- Để kiểm tra xem sleepimage có được mã hóa hay không, bạn có thể chạy lệnh `sysctl vm.swapusage`. Lệnh này sẽ cho biết tệp có được mã hóa hay không.

### <span class="translation-source-anchor" id="memory-pressure-logs"></span>Nhật ký áp lực bộ nhớ

Một hiện vật khác liên quan đến bộ nhớ trên macOS là **nhật ký áp lực bộ nhớ**. Các nhật ký này chứa thông tin về mức sử dụng bộ nhớ và các sự kiện áp lực bộ nhớ, đồng thời có thể giúp giải thích cách hệ thống quản lý bộ nhớ theo thời gian. Các phiên bản cũ có thể lưu những tệp liên quan trong `/var/log`; các phiên bản hiện tại cũng cung cấp thông tin về áp lực bộ nhớ thông qua nhật ký thống nhất và báo cáo chẩn đoán.

## <span class="translation-source-anchor" id="dumping-memory-with-osxpmem"></span>Trích xuất bộ nhớ bằng osxpmem

Để trích xuất bộ nhớ vật lý trên các phiên bản macOS cũ được hỗ trợ, bạn có thể dùng [**osxpmem**](https://github.com/google/rekall/releases/download/v1.5.1/osxpmem-2.1.post4.zip).

**Lưu ý**: Hiện nay, đây phần lớn là một **quy trình cũ** . `osxpmem` phụ thuộc vào việc tải một phần mở rộng nhân hệ điều hành, dự án [Rekall](https://github.com/google/rekall) đã bị lưu trữ, bản phát hành mới nhất là từ **năm 2017**, và tệp nhị phân được phát hành nhắm đến **máy Mac dùng chip Intel**. Trên các phiên bản macOS hiện tại, đặc biệt là trên **Apple Silicon**, việc thu thập toàn bộ RAM bằng kext thường bị chặn bởi các hạn chế hiện đại đối với phần mở rộng nhân, SIP và yêu cầu ký nền tảng. Trên thực tế, với các hệ thống hiện đại, bạn thường sẽ tạo **bản trích xuất phạm vi tiến trình** thay vì ảnh toàn bộ RAM.

```bash
#Dump raw format
sudo osxpmem.app/osxpmem --format raw -o /tmp/dump_mem

#Dump aff4 format
sudo osxpmem.app/osxpmem -o /tmp/dump_mem.aff4
```

Nếu gặp lỗi này: `osxpmem.app/MacPmem.kext failed to load - (libkern/kext) authentication failure (file ownership/permissions); check the system/kernel logs for errors or try kextutil(8)` Bạn có thể khắc phục bằng cách:

```bash
sudo cp -r osxpmem.app/MacPmem.kext "/tmp/"
sudo kextutil "/tmp/MacPmem.kext"
#Allow the kext in "Security & Privacy --> General"
sudo osxpmem.app/osxpmem --format raw -o /tmp/dump_mem
```

**Các lỗi khác** có thể được khắc phục bằng cách **cho phép tải kext** trong mục “Bảo mật & Quyền riêng tư --> Chung”, chỉ cần **cho phép** .

Bạn cũng có thể dùng **lệnh một dòng** này để tải ứng dụng, tải kext và trích xuất bộ nhớ:

```bash
sudo su
cd /tmp; wget https://github.com/google/rekall/releases/download/v1.5.1/osxpmem-2.1.post4.zip; unzip osxpmem-2.1.post4.zip; chown -R root:wheel osxpmem.app/MacPmem.kext; kextload osxpmem.app/MacPmem.kext; osxpmem.app/osxpmem --format raw -o /tmp/dump_mem
```

## <span class="translation-source-anchor" id="live-process-dumping-with-lldb"></span>Trích xuất tiến trình đang chạy bằng LLDB

Đối với **các phiên bản macOS gần đây**, cách thiết thực nhất thường là kết xuất bộ nhớ của một **tiến trình cụ thể** thay vì cố gắng tạo ảnh toàn bộ bộ nhớ vật lý.

LLDB có thể lưu tệp lõi Mach-O từ một mục tiêu đang chạy:

```bash
sudo lldb --attach-pid <pid>
(lldb) process save-core /tmp/target.core
```

Theo mặc định, thao tác này thường tạo ra một **tệp lõi dạng skinny**. Để buộc LLDB đưa vào toàn bộ bộ nhớ đã ánh xạ của tiến trình:

```bash
sudo lldb --attach-pid <pid>
(lldb) process save-core /tmp/target-full.core --style full
```

Các lệnh hữu ích nên chạy trước khi kết xuất:

```bash
# Show loaded images and main binary
(lldb) image list

# Inspect mapped regions and permissions
(lldb) memory region --all

# Dump only one interesting range
(lldb) memory read --force --outfile /tmp/region.bin --binary <start> <end>
```

Cách này thường là đủ khi mục tiêu là khôi phục:

- Các blob cấu hình đã giải mã
- Token, cookie hoặc thông tin xác thực trong bộ nhớ
- Thông tin bí mật dạng văn bản thuần chỉ được bảo vệ khi lưu trữ
- Các trang Mach-O đã giải mã sau khi giải nén / JIT / vá trong thời gian chạy

Nếu mục tiêu được bảo vệ bằng **môi trường chạy được tăng cường bảo mật**, hoặc nếu `taskgated` từ chối thao tác attach, thông thường bạn cần một trong các điều kiện sau:

- Mục tiêu có **`get-task-allow`**
- Trình gỡ lỗi của bạn được ký với **entitlement dành cho trình gỡ lỗi** phù hợp
- Bạn là **root** và mục tiêu là một tiến trình bên thứ ba không dùng môi trường chạy được tăng cường bảo mật

Để tìm hiểu thêm về cách lấy cổng tác vụ và những gì có thể thực hiện với nó:

{{#ref}}
../macos-proces-abuse/macos-ipc-inter-process-communication/macos-thread-injection-via-task-port.md
{{#endref}}

### <span class="translation-source-anchor" id="fast-pre-attach-checks"></span>Kiểm tra nhanh trước khi attach

Trước khi dành thời gian cho LLDB/Frida, hãy nhanh chóng xác minh xem mục tiêu có thực sự **có thể kết xuất** hay không:

```bash
# Check entitlements that commonly decide whether an attach will work
codesign -d --entitlements - /Applications/Target.app 2>/dev/null | \
  egrep -A1 'get-task-allow|com.apple.security.cs.debugger'

# Quick view of hardened runtime / code-signing flags
codesign -dvvv /Applications/Target.app 2>&1 | egrep 'Runtime Version|flags='

# Inspect memory layout before deciding between a full core and a selective dump
vmmap <pid>
```

Về mặt vận hành, điều này thường có nghĩa là:

- Một ứng dụng bên thứ ba được phát hành kèm **`get-task-allow`** thường có thể được kết xuất trực tiếp bằng LLDB; bản kết xuất thu được có thể làm lộ dữ liệu được TCC bảo vệ mà ứng dụng đã truy cập.<sup>[[1]](#references)</sup>
- Một mục tiêu **được tăng cường bảo mật** nhưng không có `get-task-allow` thường sẽ từ chối thao tác attach, ngay cả khi chạy với quyền `root`, trừ khi bạn kiểm soát các entitlement của trình gỡ lỗi liên quan / đường dẫn chính sách.
- Các tiến trình bên thứ ba không được tăng cường bảo mật vẫn là nơi dễ dàng nhất để dùng `lldb`, `vmmap`, Frida hoặc các công cụ đọc `task_for_pid`/`vm_read` tùy chỉnh.

### <span class="translation-source-anchor" id="hunt-dumpable-nested-helpers"></span>Tìm các tiến trình trợ giúp lồng nhau có thể kết xuất

Các nghiên cứu gần đây về ứng dụng macOS đã được công chứng liên tục phát hiện **`get-task-allow`** thay vì trong tệp nhị phân giao diện chính. Khi ứng dụng cấp cao nhất có vẻ được tăng cường bảo mật, hãy liệt kê các **dịch vụ XPC**, **mục đăng nhập**, **công cụ trợ giúp** và CLI đi kèm trước khi bỏ cuộc:

```bash
find /Applications/Target.app -type f -perm -111 -print0 | while IFS= read -r -d '' bin; do
  codesign -d --entitlements - "$bin" 2>/dev/null | grep -q 'get-task-allow' && echo "$bin"
done
```

Một tệp thực thi lồng nhau có `get-task-allow` thường là nơi dễ dàng nhất để attach bằng `lldb`, kết xuất tệp lõi hoặc lấy bộ nhớ bằng ứng dụng khách `task_for_pid` tùy chỉnh, ngay cả khi ứng dụng chính được tăng cường bảo mật tốt hơn.

## <span class="translation-source-anchor" id="selective-dumps-with-frida-or-userland-readers"></span>Trích xuất có chọn lọc bằng Frida hoặc công cụ đọc ở userland

Khi một bản core đầy đủ có quá nhiều dữ liệu nhiễu, chỉ trích xuất **các vùng có thể đọc đáng chú ý** thường nhanh hơn. Frida đặc biệt hữu ích vì hoạt động hiệu quả cho việc **trích xuất có mục tiêu** khi bạn có thể gắn vào tiến trình.

Cách tiếp cận ví dụ:

1. Liệt kê các vùng có quyền đọc/ghi
2. Lọc theo mô-đun, heap, stack hoặc bộ nhớ ẩn danh
3. Chỉ trích xuất các vùng chứa chuỗi, khóa, protobuf, dữ liệu plist/XML hoặc mã/dữ liệu đã giải mã tiềm năng

Ví dụ Frida tối giản để trích xuất tất cả các vùng ẩn danh có thể đọc:

```javascript
Process.enumerateRanges({ protection: 'rw-', coalesce: true }).forEach(function (range) {
  try {
    if (range.file) return;
    var dump = range.base.readByteArray(range.size);
    var f = new File('/tmp/' + range.base + '.bin', 'wb');
    f.write(dump);
    f.close();
  } catch (e) {}
});
```

Cách này hữu ích khi bạn muốn tránh các tệp core khổng lồ và chỉ thu thập:

- Các khối heap của ứng dụng chứa bí mật
- Các vùng ẩn danh do trình đóng gói hoặc trình nạp tùy chỉnh tạo ra
- Các trang mã JIT / đã giải nén sau khi thay đổi quyền truy cập

Khi mục tiêu liên tục **cấp phát / giải phóng** trong lúc bạn trích xuất, hãy ưu tiên primitive Frida **`readVolatile()`** thay cho `readByteArray()` đối với các vùng không ổn định. Cách này chậm hơn, nhưng tránh làm tiến trình mục tiêu bị dừng nếu một trang không còn đọc được giữa chừng. Với các lần thu thập lớn hơn, việc truyền các khối dữ liệu về bằng `send(..., data)` rồi nén chúng ở phía bộ điều khiển cũng gọn hơn so với việc tạo hàng nghìn tệp nhỏ bên trong mục tiêu.

Các công cụ userland cũ hơn như [`readmem`](https://github.com/gdbinit/readmem) cũng tồn tại, nhưng chủ yếu hữu ích làm **tài liệu tham khảo mã nguồn** cho cách trích xuất trực tiếp kiểu `task_for_pid`/`vm_read` và không được duy trì tốt để dùng trong quy trình hiện đại trên Apple Silicon.

## <span class="translation-source-anchor" id="heap--vm-snapshots-with-memgraph"></span>Ảnh chụp heap / VM bằng `.memgraph`

Nếu điều bạn quan tâm chủ yếu là **các đối tượng heap**, **nguồn gốc cấp phát** hoặc một ảnh chụp có thể chuyển sang máy khác, thì `.memgraph` thường thiết thực hơn một tệp core Mach-O khổng lồ. Công cụ `leaks` có thể tạo ảnh chụp từ một tiến trình đang chạy:<sup>[[2]](#references)</sup>

```bash
# Capture a memory graph from a live process
leaks <pid> -outputGraph /tmp/target.memgraph

# Include richer object content when you expect to inspect strings / heap data offline
leaks <pid> -outputGraph /tmp/target-full.memgraph -fullContent
```

Sau đó, phân tích sơ bộ ngoại tuyến bằng các công cụ tiêu chuẩn của Apple:

```bash
vmmap /tmp/target.memgraph
heap /tmp/target.memgraph
stringdups /tmp/target-full.memgraph
malloc_history /tmp/target.memgraph 0xADDR
```

`stringdups` là lý do chính để giữ lại bản chụp `-fullContent`, vì các nhãn mô tả nội dung bộ nhớ bị lược bỏ khỏi `.memgraph` tối giản.

Cách này đặc biệt hữu ích khi:

- Bạn muốn có một **ảnh chụp nhỏ hơn, dễ chia sẻ** thay vì một bản core đầy đủ
- `MallocStackLogging` đã được bật và bạn muốn xem **các dấu vết ngược của lệnh gọi cấp phát**
- Bạn đã biết một **địa chỉ heap đáng chú ý** và muốn truy vấn tiếp bằng `malloc_history`
- Bạn cần nhanh chóng **phân tích cấu trúc VM/heap** trước khi quyết định liệu một bản kết xuất đầy đủ có đáng để chấp nhận lượng dữ liệu nhiễu hay không

### <span class="translation-source-anchor" id="differential-memgraph-triage"></span>Phân tích nhanh memgraph dạng vi sai

Nếu bạn kiểm soát cách mục tiêu khởi chạy, hãy bật **ghi nhật ký cấp phát lịch sử** trước khi khởi chạy để các ảnh chụp nhanh sau này lưu lại dấu vết ngăn xếp hữu ích của thao tác cấp phát/giải phóng:

```bash
env MallocStackLoggingNoCompact=1 /path/to/TargetBinary
```

Sau đó, chụp ảnh nhanh quanh thao tác cần quan tâm và so sánh chúng ngoại tuyến:

```bash
# Baseline before login / decrypt / unpack
leaks <pid> -outputGraph /tmp/pre.memgraph -fullContent -fullStackHistory

# Snapshot after the sensitive action
leaks <pid> -outputGraph /tmp/post.memgraph -fullContent -fullStackHistory

# Show only new leaks introduced after the baseline
leaks /tmp/post.memgraph -diffFrom=/tmp/pre.memgraph

# Walk from roots to one candidate allocation, or filter the whole tree by class / VM type
leaks /tmp/post.memgraph -traceTree 0xADDR
leaks /tmp/post.memgraph -referenceTree='CFData[50k+]'

# Pivot into the preserved stack history at the interesting high-water mark
malloc_history /tmp/post.memgraph -callTree -highWaterMark
```

Đây là cách thực tế để cô lập **các đối tượng sau xác thực**, **các bộ đệm `CFData` lớn** hoặc **các vùng VM ẩn danh** chỉ xuất hiện sau giai đoạn giải mã, giải nén hoặc truy xuất bí mật.

## <span class="translation-source-anchor" id="swift-heavy-targets-swift-inspect"></span>Mục tiêu sử dụng nhiều Swift: `swift-inspect`

Đối với các ứng dụng lưu trữ dữ liệu có giá trị cao bên trong **các đối tượng thời gian chạy của Swift**, `swift-inspect` có thể là công cụ bổ trợ hữu ích cho LLDB hoặc Frida. Thay vì kết xuất mọi thứ ngay từ đầu, bạn có thể truy vấn các cấu trúc thời gian chạy cụ thể của Swift từ một tiến trình đang chạy:

```bash
# Usually available from the Xcode / Swift toolchain
swift-inspect dump-raw-metadata <pid-or-name>
swift-inspect dump-arrays <pid-or-name>
swift-inspect dump-concurrency <pid-or-name> # Darwin-only
```

Cách này hữu ích để xác định:

- Các mảng Swift lớn đang lưu đệm dữ liệu đáng chú ý
- Các vùng cấp phát siêu dữ liệu cho biết những kiểu nào được tải trong lúc chạy
- Trạng thái đồng thời của Swift (`Task`, mối quan hệ giữa tác tử và luồng) trước khi thực hiện kết xuất có mục tiêu hơn

Để phân tích nhanh các đối tượng ở cấp độ thời gian chạy sau khi đã có thể kiểm tra tiến trình, hãy xem [trang chuyên biệt về các đối tượng trong bộ nhớ](../macos-apps-inspecting-debugging-and-fuzzing/objects-in-memory.md).

## <span class="translation-source-anchor" id="quick-triage-notes"></span>Ghi chú phân tích nhanh

- `sysctl vm.swapusage` vẫn là cách nhanh để kiểm tra **mức sử dụng vùng hoán đổi** và liệu vùng hoán đổi có được **mã hóa** hay không.
- `sleepimage` vẫn chủ yếu liên quan đến các tình huống **ngủ đông/ngủ an toàn** , nhưng các hệ thống hiện đại thường bảo vệ tệp này, vì vậy nên xem đây là **nguồn hiện vật cần kiểm tra**, chứ không phải một phương thức thu thập đáng tin cậy.
- Trên các bản phát hành macOS gần đây, **kết xuất ở cấp tiến trình** thường thực tế hơn **tạo ảnh toàn bộ bộ nhớ vật lý** , trừ khi bạn kiểm soát chính sách khởi động, trạng thái SIP và việc tải kext.

## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [Cho phép hay không cho phép get-task-allow: Phân tích bảo mật macOS](https://afine.com/to-allow-or-not-to-get-task-allow-that-is-the-question)
- [2] [Trang hướng dẫn sử dụng leaks(1)](https://keith.github.io/xcode-man-pages/leaks.1.html)

{{#include ../../../banners/hacktricks-training.md}}
