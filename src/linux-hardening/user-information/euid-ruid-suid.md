# <span class="translation-source-anchor" id="euid-ruid-suid"></span>ID người dùng hiệu lực, ID người dùng thực, ID người dùng đã lưu

{{#include ../../banners/hacktricks-training.md}}

### <span class="translation-source-anchor" id="user-identification-variables"></span>Các biến định danh người dùng

- **`ruid`**: **ID người dùng thực** cho biết người dùng đã khởi chạy tiến trình.<sup>[[1]](#references)</sup>
- **`euid`**: Được gọi là **ID người dùng hiệu lực**, giá trị này đại diện cho danh tính người dùng mà hệ thống sử dụng để xác định quyền của tiến trình. Thông thường, `euid` trùng với `ruid`, ngoại trừ các trường hợp như thực thi tệp nhị phân SetUID (khi quá trình chuyển đổi set-user-ID được áp dụng), trong đó `euid` nhận danh tính của chủ sở hữu tệp, qua đó cấp các quyền cụ thể để thực hiện thao tác.<sup>[[1]](#references)[[5]](#references)</sup>
- **`suid`**: **ID người dùng được lưu** này đóng vai trò then chốt khi một tiến trình có đặc quyền cao (thường chạy với quyền root) cần tạm thời từ bỏ đặc quyền để thực hiện một số tác vụ, rồi sau đó khôi phục trạng thái đặc quyền ban đầu.<sup>[[1]](#references)</sup>

#### <span class="translation-source-anchor" id="important-note"></span>Lưu ý quan trọng

Một tiến trình không có đặc quyền chỉ có thể thay đổi `euid` để khớp với `ruid`, `euid` hoặc `suid` hiện tại.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="understanding-setuid-functions"></span>Tìm hiểu các hàm set\*uid

- **`setuid`**: Trái với suy nghĩ ban đầu, `setuid` đặt `euid` của tiến trình gọi hàm. Đối với tiến trình có đặc quyền, hàm này cũng đặt `ruid` và `suid` thành người dùng được chỉ định; sau khi tất cả ID được đặt thành root, tiến trình không thể dùng `setuid` để khôi phục danh tính trước đó. Bạn có thể tìm hiểu chi tiết trong [trang hướng dẫn về setuid](https://man7.org/linux/man-pages/man2/setuid.2.html).<sup>[[2]](#references)</sup>
- **`setreuid`** và **`setresuid`**: `setreuid` thay đổi `ruid` và `euid`, còn `setresuid` thay đổi cả ba ID. Đối với tiến trình không có đặc quyền, `setresuid` giới hạn mỗi giá trị đích ở `ruid`, `euid` hoặc `suid` hiện tại; `setreuid` giới hạn `euid` ở các giá trị đó và giới hạn `ruid` ở `ruid` hoặc `euid` hiện tại. Tiến trình có `CAP_SETUID` có thể gán giá trị tùy ý cho các ID được mỗi lệnh gọi hỗ trợ. Có thể xem thêm thông tin trong [trang hướng dẫn về setresuid](https://man7.org/linux/man-pages/man2/setresuid.2.html) và [trang hướng dẫn về setreuid](https://man7.org/linux/man-pages/man2/setreuid.2.html).<sup>[[3]](#references)[[4]](#references)</sup>

Các chức năng này được thiết kế không phải như một cơ chế bảo mật mà để hỗ trợ quy trình vận hành dự kiến, chẳng hạn như khi chương trình nhận danh tính của người dùng khác bằng cách thay đổi ID người dùng hiệu lực của mình.<sup>[[1]](#references)[[3]](#references)[[4]](#references)</sup>

Đáng chú ý, lệnh gọi `setuid` có đặc quyền có thể gán cả ba ID, trong khi `setreuid` và `setresuid` cung cấp các cơ chế điều khiển khác nhau; việc phân biệt các hàm này rất quan trọng để hiểu các quá trình chuyển đổi ID người dùng.<sup>[[1]](#references)[[2]](#references)[[3]](#references)[[4]](#references)</sup>

### <span class="translation-source-anchor" id="program-execution-mechanisms-in-linux"></span>Cơ chế thực thi chương trình trong Linux

#### <span class="translation-source-anchor" id="execve-system-call"></span>**Lệnh gọi hệ thống `execve`**

- **Chức năng**: `execve` khởi chạy một chương trình được xác định bởi đối số đầu tiên. Hàm này nhận hai đối số dạng mảng: `argv` chứa các đối số và `envp` chứa môi trường.<sup>[[5]](#references)</sup>
- **Hành vi**: Hàm giữ nguyên không gian bộ nhớ của tiến trình gọi, nhưng làm mới ngăn xếp, heap và các phân đoạn dữ liệu. Mã của chương trình được thay thế bằng chương trình mới.<sup>[[5]](#references)</sup>
- **Bảo toàn ID người dùng**:
  - `ruid` và các ID nhóm bổ sung không thay đổi.<sup>[[5]](#references)</sup>
  - `euid` thường không thay đổi nhưng có thể thay đổi nếu chương trình mới có bit SetUID.<sup>[[5]](#references)</sup>
  - `suid` được cập nhật từ `euid` sau khi thực thi.<sup>[[5]](#references)</sup>
- **Tài liệu**: Có thể tìm thấy thông tin chi tiết trên [trang man của `execve`](https://man7.org/linux/man-pages/man2/execve.2.html).<sup>[[5]](#references)</sup>

#### <span class="translation-source-anchor" id="system-function"></span>**Hàm `system`**

- **Chức năng**: Khác với `execve`, `system` hoạt động như thể tạo một tiến trình con bằng `fork` và thực thi lệnh trong tiến trình con đó bằng `execl`.<sup>[[6]](#references)</sup>
- **Thực thi lệnh**: Thực thi lệnh thông qua `sh` bằng `execl("/bin/sh", "sh", "-c", command, (char *) NULL);`.<sup>[[6]](#references)</sup>
- **Hành vi**: Vì `execl` là một lời gọi thuộc họ `exec`, nó hoạt động tương tự `execve` nhưng trong ngữ cảnh của một tiến trình con mới.<sup>[[1]](#references)[[5]](#references)[[6]](#references)</sup>
- **Tài liệu**: Có thể tìm hiểu thêm trên [trang man của `system`](https://man7.org/linux/man-pages/man3/system.3.html).<sup>[[6]](#references)</sup>

#### <span class="translation-source-anchor" id="behavior-of-bash-and-sh-with-suid"></span>**Hành vi của `bash` và `sh` với SUID**

- **`bash`**:
  - Có tùy chọn `-p` ảnh hưởng đến cách xử lý `euid` và `ruid`.<sup>[[7]](#references)</sup>
  - Nếu không có `-p`, `bash` đặt `euid` thành `ruid` nếu ban đầu chúng khác nhau.<sup>[[7]](#references)</sup>
  - Khi có `-p`, `euid` ban đầu được giữ nguyên.<sup>[[7]](#references)</sup>
  - Có thể tìm thêm chi tiết trên [trang man của `bash`](https://linux.die.net/man/1/bash).<sup>[[7]](#references)</sup>
- **`sh`**:
  - POSIX `sh` không định nghĩa tùy chọn bảo toàn đặc quyền `-p` theo kiểu Bash.<sup>[[8]](#references)</sup>
  - Danh sách tùy chọn POSIX của nó có `-i`, tùy chọn này bật chế độ tương tác và có thể bị từ chối khi ID thực và ID hiệu lực khác nhau.<sup>[[8]](#references)</sup>
  - Có thêm thông tin trên [trang man của `sh`](https://man7.org/linux/man-pages/man1/sh.1p.html).<sup>[[8]](#references)</sup>

Các cơ chế này, dù hoạt động khác nhau, cung cấp nhiều lựa chọn linh hoạt để thực thi và chuyển đổi giữa các chương trình, với những điểm khác biệt cụ thể trong cách quản lý và bảo toàn ID người dùng.

### <span class="translation-source-anchor" id="testing-user-id-behaviors-in-executions"></span>Kiểm tra hành vi của ID người dùng khi thực thi

Ví dụ được lấy từ https://0xdf.gitlab.io/2022/05/31/setuid-rabbithole.html#testing-on-jail, hãy xem để biết thêm thông tin.<sup>[[1]](#references)</sup>

#### <span class="translation-source-anchor" id="case-1-using-setuid-with-system"></span>Trường hợp 1: Dùng `setuid` với `system`

**Mục tiêu**: Tìm hiểu ảnh hưởng của `setuid` khi kết hợp với `system` và `bash` dưới tên `sh`.

**Mã C**:

```c
#define _GNU_SOURCE
#include <stdlib.h>
#include <unistd.h>

int main(void) {
    setuid(1000);
    system("id");
    return 0;
}
```

**Biên dịch và quyền:**

```bash
oxdf@hacky$ gcc a.c -o /mnt/nfsshare/a;
oxdf@hacky$ chmod 4755 /mnt/nfsshare/a
```

```bash
bash-4.2$ $ ./a
uid=99(nobody) gid=99(nobody) groups=99(nobody) context=system_u:system_r:unconfined_service_t:s0
```

**Phân tích:**

- `ruid` và `euid` lần lượt bắt đầu ở giá trị 99 (nobody) và 1000 (frank).
- Trong ngữ cảnh không đặc quyền này, `setuid(1000)` giữ `ruid` ở mức 99 và `euid` ở mức 1000.<sup>[[1]](#references)</sup>
- `system` thực thi `/bin/bash -c id` do liên kết tượng trưng từ sh đến bash.
- `bash`, khi không có `-p`, điều chỉnh `euid` để khớp với `ruid`, khiến cả hai đều là 99 (nobody).<sup>[[1]](#references)</sup>

#### <span class="translation-source-anchor" id="case-2-using-setreuid-with-system"></span>Trường hợp 2: Sử dụng setreuid với system

**Mã C**:

```c
#define _GNU_SOURCE
#include <stdlib.h>
#include <unistd.h>

int main(void) {
    setreuid(1000, 1000);
    system("id");
    return 0;
}
```

**Biên dịch và quyền:**

```bash
oxdf@hacky$ gcc b.c -o /mnt/nfsshare/b; chmod 4755 /mnt/nfsshare/b
```

**Thực thi và kết quả:**

```bash
bash-4.2$ $ ./b
uid=1000(frank) gid=99(nobody) groups=99(nobody) context=system_u:system_r:unconfined_service_t:s0
```

**Phân tích:**

- `setreuid` đặt cả ruid và euid thành 1000.
- `system` gọi bash, chương trình giữ nguyên các ID người dùng vì chúng bằng nhau, và trên thực tế hoạt động dưới danh tính frank.<sup>[[1]](#references)</sup>

#### <span class="translation-source-anchor" id="case-3-using-setuid-with-execve"></span>Trường hợp 3: Sử dụng setuid với execve

Mục tiêu: Khảo sát sự tương tác giữa setuid và execve.

```bash
#define _GNU_SOURCE
#include <stdlib.h>
#include <unistd.h>

int main(void) {
    setuid(1000);
    execve("/usr/bin/id", NULL, NULL);
    return 0;
}
```

**Thực thi và kết quả:**

```bash
bash-4.2$ $ ./c
uid=99(nobody) gid=99(nobody) euid=1000(frank) groups=99(nobody) context=system_u:system_r:unconfined_service_t:s0
```

**Phân tích:**

- `ruid` vẫn là 99, nhưng euid được đặt thành 1000, phù hợp với tác dụng của setuid.<sup>[[1]](#references)</sup>

**Ví dụ mã C 2 (Gọi Bash):**

```bash
#define _GNU_SOURCE
#include <stdlib.h>
#include <unistd.h>

int main(void) {
    setuid(1000);
    execve("/bin/bash", NULL, NULL);
    return 0;
}
```

**Thực thi và kết quả:**

```bash
bash-4.2$ $ ./d
bash-4.2$ $ id
uid=99(nobody) gid=99(nobody) groups=99(nobody) context=system_u:system_r:unconfined_service_t:s0
```

**Phân tích:**

- Mặc dù `euid` được `setuid` đặt thành 1000, `bash` đặt lại euid thành `ruid` (99) do thiếu `-p`.<sup>[[1]](#references)</sup>

**Ví dụ mã C 3 (Sử dụng bash -p):**

```bash
#define _GNU_SOURCE
#include <stdlib.h>
#include <unistd.h>

int main(void) {
    char *const paramList[10] = {"/bin/bash", "-p", NULL};
    setuid(1000);
    execve(paramList[0], paramList, NULL);
    return 0;
}
```

**Thực thi và kết quả:**

```bash
bash-4.2$ $ ./e
bash-4.2$ $ id
uid=99(nobody) gid=99(nobody) euid=1000(frank)
```

## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [Hố thỏ SetUID - 0xdf](https://0xdf.gitlab.io/2022/05/31/setuid-rabbithole.html#testing-on-jail)
- [2] [man7.org - trang hướng dẫn setuid](https://man7.org/linux/man-pages/man2/setuid.2.html)
- [3] [man7.org - trang hướng dẫn setresuid](https://man7.org/linux/man-pages/man2/setresuid.2.html)
- [4] [man7.org - trang hướng dẫn setreuid](https://man7.org/linux/man-pages/man2/setreuid.2.html)
- [5] [man7.org - trang hướng dẫn execve](https://man7.org/linux/man-pages/man2/execve.2.html)
- [6] [man7.org - trang man của hệ thống](https://man7.org/linux/man-pages/man3/system.3.html)
- [7] [man7.org - trang hướng dẫn bash](https://man7.org/linux/man-pages/man1/bash.1.html)
- [8] [man7.org - trang hướng dẫn POSIX sh](https://man7.org/linux/man-pages/man1/sh.1p.html)

{{#include ../../banners/hacktricks-training.md}}
