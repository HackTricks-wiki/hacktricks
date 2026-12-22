# <span class="translation-source-anchor" id="cgroup-namespace"></span>Không gian tên cgroup

{{#include ../../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>Tổng quan

Không gian tên cgroup không thay thế cgroup và bản thân nó cũng không áp dụng giới hạn tài nguyên. Thay vào đó, nó thay đổi **cách phân cấp cgroup hiển thị** đối với tiến trình. Nói cách khác, nó ảo hóa thông tin đường dẫn cgroup hiển thị để workload thấy chế độ xem giới hạn trong container thay vì toàn bộ hệ thống phân cấp của máy chủ.

Đây chủ yếu là tính năng về khả năng hiển thị và giảm thiểu thông tin. Tính năng này giúp môi trường trông độc lập hơn và tiết lộ ít hơn về cấu trúc cgroup của máy chủ. Điều đó nghe có vẻ nhỏ nhặt, nhưng vẫn quan trọng vì khả năng quan sát cấu trúc máy chủ không cần thiết có thể hỗ trợ việc trinh sát và đơn giản hóa các chuỗi khai thác phụ thuộc vào môi trường.

## <span class="translation-source-anchor" id="operation"></span>Cách hoạt động

Nếu không có không gian tên cgroup riêng, một tiến trình có thể thấy các đường dẫn cgroup tương đối với máy chủ, qua đó để lộ nhiều hơn mức cần thiết về hệ thống phân cấp của máy. Khi có không gian tên cgroup riêng, `/proc/self/cgroup` và các thông tin quan sát liên quan sẽ được giới hạn hơn trong phạm vi chế độ xem riêng của container. Điều này đặc biệt hữu ích trong các ngăn xếp runtime hiện đại muốn workload có được môi trường gọn gàng hơn và ít để lộ thông tin về máy chủ hơn.

Việc ảo hóa cũng ảnh hưởng đến `/proc/<pid>/mountinfo`, chứ không chỉ `/proc/<pid>/cgroup`. Khi đọc một tiến trình khác từ góc nhìn của không gian tên cgroup khác, các đường dẫn nằm ngoài thư mục gốc của không gian tên bạn sẽ hiển thị với các thành phần `../` ở đầu; đây là dấu hiệu hữu ích cho biết bạn đang nhìn lên phía trên cây con được ủy quyền. Một điểm đáng lưu ý khi thực hành trong phòng lab và hậu khai thác là không gian tên cgroup mới tạo thường cần **gắn kết lại cgroupfs từ bên trong không gian tên đó** trước khi `mountinfo` phản ánh chính xác thư mục gốc mới. Nếu không, bạn vẫn có thể thấy thư mục gốc của điểm gắn kết như `/..`, nghĩa là điểm gắn kết được kế thừa vẫn hiển thị chế độ xem bắt đầu từ thư mục gốc của tổ tiên, dù bản thân không gian tên đã thay đổi.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="lab"></span>Thực hành

Bạn có thể kiểm tra không gian tên cgroup bằng lệnh:

```bash
sudo unshare --cgroup --mount --fork bash
cat /proc/self/cgroup
cat /proc/self/mountinfo | grep cgroup
ls -l /proc/self/ns/cgroup
```

Nếu muốn `mountinfo` hiển thị rõ hơn thư mục gốc mới của không gian tên cgroup, hãy gắn kết lại hệ thống tệp cgroup từ bên trong không gian tên mới rồi so sánh lại:

```bash
mount --make-rslave /
umount /sys/fs/cgroup 2>/dev/null
mount -t cgroup2 none /sys/fs/cgroup 2>/dev/null
cat /proc/self/mountinfo | grep cgroup
```

Và so sánh hành vi runtime bằng lệnh:

```bash
docker run --rm debian:stable-slim cat /proc/self/cgroup
docker run --rm --cgroupns=host debian:stable-slim cat /proc/self/cgroup
```

Thay đổi này chủ yếu liên quan đến những gì tiến trình có thể thấy, chứ không phải việc cơ chế thực thi cgroup có tồn tại hay không.

## <span class="translation-source-anchor" id="security-impact"></span>Tác động bảo mật

Không gian tên cgroup nên được hiểu là một **lớp tăng cường bảo vệ khả năng hiển thị**. Bản thân nó không ngăn được việc thoát khỏi container nếu container có các điểm gắn kết cgroup cho phép ghi, các capability quá rộng hoặc môi trường cgroup v1 nguy hiểm. Tuy nhiên, nếu không gian tên cgroup của máy chủ được chia sẻ, tiến trình sẽ biết thêm về cách hệ thống được tổ chức và có thể dễ dàng đối chiếu các đường dẫn cgroup tương đối với máy chủ với những thông tin quan sát khác.

Trên **cgroup v2**, không gian tên bắt đầu có ý nghĩa hơn đôi chút vì các quy tắc ủy quyền chặt chẽ hơn. Nếu hệ thống phân cấp được gắn kết với `nsdelegate`, kernel xem các namespace cgroup là ranh giới ủy quyền: các tệp điều khiển của tổ tiên không được để trong tầm với của bên được ủy quyền, và quyền ghi tại gốc namespace chỉ giới hạn ở các tệp an toàn cho việc ủy quyền, chẳng hạn như `cgroup.procs`, `cgroup.threads` và `cgroup.subtree_control`.<sup>[[2]](#references)</sup> Điều này vẫn không khiến namespace tự nó trở thành phương tiện thoát ra ngoài, nhưng làm thay đổi những gì một tải công việc bị xâm nhập có thể kiểm tra và nơi nó có thể an toàn tạo các cgroup con.

Vì vậy, dù namespace này thường không phải là trọng tâm trong các bài viết về thoát khỏi container, nó vẫn góp phần vào mục tiêu rộng hơn là giảm thiểu rò rỉ thông tin về máy chủ và hạn chế việc ủy quyền cgroup.

## <span class="translation-source-anchor" id="abuse"></span>Khai thác

Giá trị lạm dụng trước mắt chủ yếu là do thám. Nếu namespace cgroup của máy chủ được chia sẻ, hãy so sánh các đường dẫn hiển thị và tìm kiếm chi tiết về hệ thống phân cấp có thể tiết lộ thông tin máy chủ:

```bash
readlink /proc/self/ns/cgroup
cat /proc/self/cgroup
cat /proc/1/cgroup 2>/dev/null
cat /proc/self/mountinfo | grep cgroup
```

Nếu các đường dẫn cgroup có quyền ghi cũng bị lộ, hãy kết hợp khả năng quan sát đó với việc tìm kiếm các giao diện cũ nguy hiểm:

```bash
find /sys/fs/cgroup -maxdepth 3 -name release_agent 2>/dev/null -exec ls -l {} \;
find /sys/fs/cgroup -maxdepth 3 -writable 2>/dev/null | head -n 50
```

Bản thân namespace hiếm khi giúp thoát ra ngay lập tức, nhưng thường giúp dễ lập bản đồ môi trường hơn trước khi thử nghiệm các phương thức lạm dụng dựa trên cgroup.

Một bước kiểm tra nhanh tình hình thực tế của runtime cũng giúp ưu tiên hướng tấn công. Docker cung cấp `--cgroupns=host|private`, còn Podman hỗ trợ `host`, `private`, `container:<id>` và `ns:<path>`. Cụ thể với Podman, mặc định thường là **`host` trên cgroup v1** và **`private` trên cgroup v2**, vì vậy chỉ cần xác định phiên bản cgroup là đã có thể biết tư thế namespace nào có khả năng được dùng hơn, ngay cả trước khi kiểm tra toàn bộ cấu hình OCI.

### <span class="translation-source-anchor" id="modern-v2-recon-is-this-a-delegated-subtree"></span>Do thám v2 hiện đại: Đây có phải là cây con được ủy quyền?

Trên các máy chủ hiện đại, câu hỏi đáng quan tâm thường không phải là `release_agent`, mà là liệu tiến trình hiện tại có nằm trong một cây con **cgroup v2** được ủy quyền với đủ khả năng quan sát hoặc quyền ghi để tạo các nhóm lồng nhau hay không:

```bash
stat -fc %T /sys/fs/cgroup
cat /sys/fs/cgroup/cgroup.controllers 2>/dev/null
cat /sys/fs/cgroup/cgroup.subtree_control 2>/dev/null
cat /sys/fs/cgroup/cgroup.events 2>/dev/null
```

Cách diễn giải hữu ích:

- `cgroup2fs` nghĩa là bạn đang ở trong hệ thống phân cấp v2 hợp nhất, vì vậy không nên mặc định nghĩ đến các chuỗi `release_agent` chỉ có ở v1.
- `cgroup.controllers` cho biết những bộ điều khiển nào có sẵn từ nhóm cha, qua đó cho biết cây con hiện tại có thể phân nhánh tới các nhóm con nào.
- `cgroup.subtree_control` cho biết những bộ điều khiển nào thực sự được bật cho các nhóm hậu duệ.
- `cgroup.events` hiển thị `populated=0/1`, rất hữu ích để theo dõi xem một cây con đã trở nên rỗng hay chưa, nhưng đây **không phải** là phương tiện thực thi mã trên máy chủ như `release_agent` của v1.

Nếu bạn đã có đủ quyền để trực tiếp kiểm tra namespace của một tiến trình khác, hãy so sánh các góc nhìn bằng lệnh:

```bash
nsenter -t <pid> -C -- bash
readlink /proc/self/ns/cgroup
cat /proc/self/cgroup
```

### <span class="translation-source-anchor" id="inherited-cgroup-v2-migration-descriptors"></span>Các bộ mô tả di chuyển cgroup v2 được kế thừa

Một **bộ mô tả tệp `cgroup.procs` có quyền ghi, được mở bởi một tiến trình có đặc quyền cao hơn** , có thể giữ nguyên quyền di chuyển sau khi thông tin xác thực thay đổi; việc tạo một namespace cgroup riêng không thu hồi bộ mô tả đó. Hãy kiểm tra trường hợp này khi quản trị viên vào một namespace do kẻ tấn công kiểm soát bằng `nsenter --join-cgroup` rồi chạy chương trình trong đó: không giống `nsenter -C`, `--join-cgroup` cũng chuyển tiến trình mới vào cgroup của mục tiêu. Trên các phiên bản util-linux chưa được vá, bộ mô tả được mở với đặc quyền đó có thể vẫn khả dụng sau khi hạ quyền và thực thi chương trình mục tiêu. Kernel kiểm tra quyền di chuyển bằng thông tin xác thực của tiến trình mở được lưu cùng bộ mô tả đó, chứ không chỉ dựa vào UID hiện tại của tiến trình ghi.<sup>[[3]](#references)[[4]](#references)</sup>

Từ chương trình đã được thực thi, trước tiên hãy tìm một descriptor được kế thừa, sau đó thử với một **PID dùng một lần, hiển thị trong không gian tên PID của tiến trình ghi**. Ghi vào descriptor hiện có; mở lại `/proc/self/fd/N` hoặc đường dẫn cgroup sẽ dùng thông tin xác thực hiện tại và có thể thất bại ngay cả khi descriptor được kế thừa vẫn hoạt động.<sup>[[3]](#references)</sup>

```bash
for fd in /proc/$$/fd/*; do
  case "$(readlink "$fd" 2>/dev/null)" in
    */cgroup.procs) printf '%s -> %s\n' "${fd##*/}" "$(readlink "$fd")" ;;
  esac
done
# Set FD to an inherited writable cgroup.procs descriptor and PID to a test process.
python3 -c 'import os,sys; os.write(int(sys.argv[1]), (sys.argv[2]+"\n").encode())' "$FD" "$PID"
```

Nếu mục tiêu nằm ngoài không gian tên PID hiện tại, một tiến trình phía máy chủ phải nhận descriptor (ví dụ qua `SCM_RIGHTS`) và cung cấp một PID mà máy chủ có thể nhìn thấy. Việc di chuyển thành công có thể đặt một tiến trình máy chủ dưới các cơ chế kiểm soát tài nguyên hoặc đóng băng của cgroup đích; điều này **không** phải là thực thi mã trên máy chủ hay leo thang đặc quyền tự động. Việc này đòi hỏi một người vận hành có đặc quyền gọi một trình trợ giúp làm rò rỉ descriptor.<sup>[[3]](#references)</sup>

Với `nsdelegate`, cgroup v2 từ chối việc di chuyển qua ranh giới không gian tên cgroup từ bên trong không gian tên đó; cần có bộ chuyển tiếp phía máy chủ để tạo ra tác động vượt ranh giới như đã trình bày.<sup>[[2]](#references)[[3]](#references)</sup>

### <span class="translation-source-anchor" id="full-example-shared-cgroup-namespace--writable-cgroup-v1"></span>Ví dụ đầy đủ: Không gian tên cgroup dùng chung + cgroup v1 có quyền ghi

Chỉ riêng không gian tên cgroup thường không đủ để thoát. Việc leo thang trên thực tế xảy ra khi các đường dẫn cgroup làm lộ thông tin máy chủ được kết hợp với các giao diện cgroup v1 có quyền ghi:

```bash
cat /proc/self/cgroup
find /sys/fs/cgroup -maxdepth 3 -name release_agent 2>/dev/null
find /sys/fs/cgroup -maxdepth 3 -name notify_on_release 2>/dev/null | head
```

Nếu có thể truy cập và ghi vào các tệp đó, hãy chuyển ngay sang quy trình khai thác `release_agent` đầy đủ trong [cgroups.md](../cgroups.md). Tác động là thực thi mã trên máy chủ từ bên trong vùng chứa.

Nếu các giao diện cgroup không có quyền ghi, tác động thường chỉ giới hạn ở việc trinh sát.

## <span class="translation-source-anchor" id="checks"></span>Kiểm tra

Mục đích của các lệnh này là kiểm tra xem tiến trình có chế độ xem không gian tên cgroup riêng hay đang biết nhiều hơn mức cần thiết về hệ phân cấp của máy chủ.

```bash
readlink /proc/self/ns/cgroup       # Namespace identifier for cgroup view
cat /proc/self/cgroup               # Visible cgroup paths from inside the workload
cat /proc/self/mountinfo | grep cgroup
stat -fc %T /sys/fs/cgroup          # cgroup2fs -> v2 unified hierarchy
cat /sys/fs/cgroup/cgroup.controllers 2>/dev/null
mount | grep cgroup
```

Những điểm đáng chú ý ở đây:

- Nếu mã định danh không gian tên khớp với một tiến trình máy chủ mà bạn quan tâm, thì không gian tên cgroup có thể đang được dùng chung.
- Các đường dẫn làm lộ thông tin máy chủ trong `/proc/self/cgroup` hoặc các mục bắt nguồn từ thư mục gốc của tổ tiên trong `mountinfo` là thông tin trinh sát hữu ích, ngay cả khi chúng không thể bị khai thác trực tiếp.
- Nếu đang dùng `cgroup2fs`, hãy tập trung vào việc ủy quyền, các bộ điều khiển hiển thị được và các cây con có quyền ghi, thay vì cho rằng những cơ chế nguyên thủy cũ của v1 vẫn còn tồn tại.
- Nếu các điểm gắn cgroup cũng có quyền ghi, vấn đề về khả năng hiển thị trở nên quan trọng hơn nhiều.

Nên xem không gian tên cgroup là một lớp tăng cường bảo vệ khả năng hiển thị, chứ không phải cơ chế chính để ngăn chặn thoát khỏi vùng chứa. Việc để lộ cấu trúc cgroup của máy chủ một cách không cần thiết làm tăng giá trị trinh sát cho kẻ tấn công.



## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [cgroup_namespaces(7) — Trang hướng dẫn sử dụng Linux](https://man7.org/linux/man-pages/man7/cgroup_namespaces.7.html)
- [2] [Control Group v2 — Tài liệu về nhân Linux](https://docs.kernel.org/admin-guide/cgroup-v2.html)
- [3] [nsenter --join-cgroup làm rò rỉ quyền di chuyển cgroup gốc](https://github.com/util-linux/util-linux/security/advisories/GHSA-55fx-f4gg-cfhj)
- [4] [nsenter: đóng fd cgroup.procs sau khi tham gia để ngăn rò rỉ quyền](https://github.com/util-linux/util-linux/commit/286dd3ff41526b582ef48830de239dffbaa61f90)
{{#include ../../../../../banners/hacktricks-training.md}}
