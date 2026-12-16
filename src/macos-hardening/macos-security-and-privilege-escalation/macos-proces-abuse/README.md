# <span class="translation-source-anchor" id="macos-process-abuse"></span>Lạm dụng tiến trình trên macOS

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="processes-basic-information"></span>Thông tin cơ bản về tiến trình

Tiến trình là một phiên bản của tệp thực thi đang chạy; tuy nhiên, tiến trình không chạy mã mà các luồng mới chạy mã. Vì vậy, **tiến trình chỉ là các vùng chứa cho những luồng đang chạy** , cung cấp bộ nhớ, bộ mô tả, cổng, quyền...

Theo cách truyền thống, các tiến trình được khởi chạy bên trong những tiến trình khác (ngoại trừ PID 1) bằng cách gọi **`fork`** , thao tác này tạo ra một bản sao chính xác của tiến trình hiện tại; sau đó, **tiến trình con** thường gọi **`execve`** để tải tệp thực thi mới và chạy tệp đó. Sau đó, **`vfork`** được giới thiệu để tăng tốc quá trình này mà không cần sao chép bộ nhớ.\
Tiếp theo, **`posix_spawn`** được giới thiệu, kết hợp **`vfork`** và **`execve`** trong một lệnh gọi và chấp nhận các cờ:

- `POSIX_SPAWN_RESETIDS`: Đặt lại ID hiệu lực thành ID thực
- `POSIX_SPAWN_SETPGROUP`: Thiết lập nhóm tiến trình
- `POSUX_SPAWN_SETSIGDEF`: Đặt hành vi mặc định của tín hiệu
- `POSIX_SPAWN_SETSIGMASK`: Đặt mặt nạ tín hiệu
- `POSIX_SPAWN_SETEXEC`: Thực thi trong cùng tiến trình (như `execve` với nhiều tùy chọn hơn)
- `POSIX_SPAWN_START_SUSPENDED`: Khởi chạy ở trạng thái tạm dừng
- `_POSIX_SPAWN_DISABLE_ASLR`: Khởi chạy mà không có ASLR
- `_POSIX_SPAWN_NANO_ALLOCATOR:` Sử dụng bộ cấp phát Nano của libmalloc
- `_POSIX_SPAWN_ALLOW_DATA_EXEC:` Cho phép `rwx` trên các phân đoạn dữ liệu
- `POSIX_SPAWN_CLOEXEC_DEFAULT`: Theo mặc định, đóng mọi mô tả tệp khi thực thi bằng exec(2)
- `_POSIX_SPAWN_HIGH_BITS_ASLR:` Ngẫu nhiên hóa các bit cao của độ lệch ASLR

Ngoài ra, `posix_spawn` chấp nhận các thiết lập **`posix_spawnattr`** để kiểm soát một số khía cạnh của tiến trình được tạo, cùng các mục **`posix_spawn_file_actions`** để sửa đổi bộ mô tả tệp.

Khi một tiến trình kết thúc, nó gửi **mã trả về cho tiến trình cha** (nếu tiến trình cha đã kết thúc thì tiến trình cha mới là PID 1) bằng tín hiệu `SIGCHLD`. Tiến trình cha cần lấy giá trị này bằng cách gọi `wait4()` hoặc `waitid()`; cho đến khi việc đó xảy ra, tiến trình con vẫn ở trạng thái zombie, nghĩa là nó vẫn được liệt kê nhưng không tiêu tốn tài nguyên.

### <span class="translation-source-anchor" id="pids"></span>PID

PID, tức mã định danh tiến trình, xác định một tiến trình duy nhất. Trong XNU, **PID** có độ dài **64 bit** , tăng đơn điệu và **không bao giờ quay vòng** (để tránh bị lạm dụng).

### <span class="translation-source-anchor" id="process-groups-sessions--coalations"></span>Nhóm tiến trình, phiên và liên minh

Có thể đưa **các tiến trình** vào **nhóm** để quản lý chúng dễ dàng hơn. Ví dụ, các lệnh trong một tập lệnh shell sẽ nằm trong cùng một nhóm tiến trình, vì vậy có thể **gửi tín hiệu cho chúng cùng lúc** , chẳng hạn bằng lệnh kill.\
Bạn cũng có thể **gom các tiến trình vào các phiên**. Khi một tiến trình bắt đầu một phiên (`setsid(2)`), các tiến trình con sẽ thuộc phiên đó, trừ khi chúng tự bắt đầu phiên riêng.

Coalition là một cách khác để nhóm các tiến trình trong Darwin. Một tiến trình tham gia coalition có thể truy cập tài nguyên dùng chung, chia sẻ sổ cái hoặc bị Jetsam xử lý. Coalition có các vai trò khác nhau: Leader, dịch vụ XPC và Extension.

### <span class="translation-source-anchor" id="credentials--personae"></span>Thông tin xác thực và persona

Mỗi tiến trình đều có **thông tin xác thực** để **xác định các đặc quyền của nó** trong hệ thống. Mỗi tiến trình có một `uid` chính và một `gid` chính (mặc dù có thể thuộc nhiều nhóm).\
Cũng có thể thay đổi ID người dùng và nhóm nếu tệp nhị phân có bit `setuid/setgid`.\
Có một số hàm để **đặt uid/gid mới**.

Lệnh gọi hệ thống **`persona`** cung cấp một bộ **thông tin xác thực** **thay thế**. Việc áp dụng một persona sẽ đồng thời nhận uid, gid và các nhóm thành viên của persona đó **cùng một lúc**. Trong [**mã nguồn**](https://github.com/apple/darwin-xnu/blob/main/bsd/sys/persona.h), bạn có thể tìm thấy cấu trúc:

```c
struct kpersona_info { uint32_t persona_info_version;
    uid_t    persona_id; /* overlaps with UID */
    int      persona_type;
    gid_t    persona_gid;
    uint32_t persona_ngroups;
    gid_t    persona_groups[NGROUPS];
    uid_t    persona_gmuid;
    char     persona_name[MAXLOGNAME + 1];

    /* TODO: MAC policies?! */
}
```

## <span class="translation-source-anchor" id="threads-basic-information"></span>Thông tin cơ bản về luồng

1. **Luồng POSIX (pthreads):** macOS hỗ trợ luồng POSIX (`pthreads`), một phần của API luồng tiêu chuẩn dành cho C/C++. Phần triển khai pthreads trong macOS nằm trong `/usr/lib/system/libsystem_pthread.dylib`, có nguồn gốc từ dự án `libpthread` được cung cấp công khai. Thư viện này cung cấp các hàm cần thiết để tạo và quản lý luồng.
2. **Tạo luồng:** Hàm `pthread_create()` được dùng để tạo luồng mới. Bên trong, hàm này gọi `bsdthread_create()`, một lệnh gọi hệ thống cấp thấp hơn dành riêng cho nhân XNU (nhân mà macOS dựa trên). Lệnh gọi hệ thống này nhận nhiều cờ khác nhau, bắt nguồn từ `pthread_attr` (các thuộc tính), dùng để chỉ định hành vi của luồng, bao gồm chính sách lập lịch và kích thước ngăn xếp.
   - **Kích thước ngăn xếp mặc định:** Kích thước ngăn xếp mặc định cho luồng mới là 512 KB, đủ cho các hoạt động thông thường nhưng có thể điều chỉnh thông qua thuộc tính luồng nếu cần thêm hoặc bớt dung lượng.
3. **Khởi tạo luồng:** Hàm `__pthread_init()` đóng vai trò thiết yếu trong quá trình thiết lập luồng, sử dụng đối số `env[]` để phân tích các biến môi trường, trong đó có thể bao gồm thông tin về vị trí và kích thước ngăn xếp.

#### <span class="translation-source-anchor" id="thread-termination-in-macos"></span>Kết thúc luồng trong macOS

1. **Thoát khỏi luồng:** Thông thường, luồng kết thúc bằng cách gọi `pthread_exit()`. Hàm này cho phép luồng thoát đúng cách, thực hiện các bước dọn dẹp cần thiết và gửi giá trị trả về cho các luồng đang chờ tham gia.
2. **Dọn dẹp luồng:** Khi gọi `pthread_exit()`, hàm `pthread_terminate()` sẽ được gọi để xử lý việc loại bỏ tất cả cấu trúc luồng liên quan. Hàm này giải phóng các cổng luồng Mach (Mach là hệ thống con truyền thông trong nhân XNU) và gọi `bsdthread_terminate`, một lệnh gọi hệ thống loại bỏ các cấu trúc ở cấp nhân gắn với luồng.

#### <span class="translation-source-anchor" id="synchronization-mechanisms"></span>Các cơ chế đồng bộ hóa

Để quản lý quyền truy cập vào tài nguyên dùng chung và tránh điều kiện tranh chấp, macOS cung cấp một số primitive đồng bộ hóa. Đây là những thành phần thiết yếu trong môi trường đa luồng, giúp đảm bảo tính toàn vẹn của dữ liệu và tính ổn định của hệ thống:

1. **Mutex:**
   - **Mutex thông thường (Chữ ký: 0x4D555458):** Mutex tiêu chuẩn có dung lượng bộ nhớ 60 byte (56 byte cho mutex và 4 byte cho chữ ký).
   - **Mutex nhanh (Chữ ký: 0x4d55545A):** Tương tự mutex thông thường nhưng được tối ưu để thao tác nhanh hơn, cũng có kích thước 60 byte.
2. **Biến điều kiện:**
   - Được dùng để chờ các điều kiện nhất định xảy ra, có kích thước 44 byte (40 byte cộng với chữ ký 4 byte).
   - **Thuộc tính biến điều kiện (Chữ ký: 0x434e4441):** Các thuộc tính cấu hình cho biến điều kiện, có kích thước 12 byte.
3. **Biến Once (Chữ ký: 0x4f4e4345):**
   - Đảm bảo một đoạn mã khởi tạo chỉ được thực thi một lần. Kích thước của nó là 12 byte.
4. **Khóa đọc-ghi:**
   - Cho phép nhiều luồng đọc hoặc một luồng ghi tại một thời điểm, giúp truy cập dữ liệu dùng chung hiệu quả.
   - **Khóa đọc-ghi (Chữ ký: 0x52574c4b):** Có kích thước 196 byte.
   - **Thuộc tính khóa đọc-ghi (Chữ ký: 0x52574c41):** Các thuộc tính dành cho khóa đọc-ghi, có kích thước 20 byte.

> [!TIP]
> 4 byte cuối cùng của các đối tượng đó được dùng để phát hiện tràn.

### <span class="translation-source-anchor" id="thread-local-variables-tlv"></span>Biến cục bộ theo luồng (TLV)

**Biến cục bộ theo luồng (TLV)** trong ngữ cảnh của tệp Mach-O (định dạng tệp thực thi trên macOS) được dùng để khai báo các biến chỉ dành riêng cho **từng luồng** trong một ứng dụng đa luồng. Điều này đảm bảo mỗi luồng có một phiên bản riêng của biến, giúp tránh xung đột và duy trì tính toàn vẹn của dữ liệu mà không cần các cơ chế đồng bộ hóa tường minh như mutex.

Trong C và các ngôn ngữ liên quan, bạn có thể khai báo biến cục bộ theo luồng bằng từ khóa **`__thread`** . Cách hoạt động trong ví dụ của bạn như sau:

```c
cCopy code__thread int tlv_var;

void main (int argc, char **argv){
    tlv_var = 10;
}
```

Đoạn mã này định nghĩa `tlv_var` là một biến cục bộ theo luồng. Mỗi luồng chạy đoạn mã này sẽ có `tlv_var` riêng, và những thay đổi mà một luồng thực hiện với `tlv_var` sẽ không ảnh hưởng đến `tlv_var` ở luồng khác.

Trong tệp nhị phân Mach-O, dữ liệu liên quan đến biến cục bộ theo luồng được sắp xếp thành các section cụ thể:

- **`__DATA.__thread_vars`**: Section này chứa siêu dữ liệu về các biến cục bộ theo luồng, chẳng hạn như kiểu và trạng thái khởi tạo của chúng.
- **`__DATA.__thread_bss`**: Section này được dùng cho các biến cục bộ theo luồng không được khởi tạo tường minh. Đây là một phần bộ nhớ dành riêng cho dữ liệu được khởi tạo bằng 0.

Mach-O cũng cung cấp một API chuyên biệt có tên **`tlv_atexit`** để quản lý các biến cục bộ theo luồng khi một luồng kết thúc. API này cho phép bạn **đăng ký hàm hủy**—các hàm đặc biệt dọn dẹp dữ liệu cục bộ theo luồng khi luồng chấm dứt.

### <span class="translation-source-anchor" id="threading-priorities"></span>Mức độ ưu tiên của luồng

Để hiểu mức độ ưu tiên của luồng, cần xem xét cách hệ điều hành quyết định luồng nào sẽ chạy và chạy vào thời điểm nào. Quyết định này chịu ảnh hưởng bởi mức ưu tiên được gán cho từng luồng. Trong macOS và các hệ thống tương tự Unix, việc này được xử lý thông qua các khái niệm như `nice`, `renice` và các lớp Chất lượng dịch vụ (QoS).

#### <span class="translation-source-anchor" id="nice-and-renice"></span>Nice và Renice

1. **Hay lắm:**
   - Giá trị `nice` của một tiến trình là một con số ảnh hưởng đến mức ưu tiên của tiến trình đó. Mỗi tiến trình có giá trị nice trong khoảng từ -20 (mức ưu tiên cao nhất) đến 19 (mức ưu tiên thấp nhất). Giá trị nice mặc định khi tạo tiến trình thường là 0.
   - Giá trị nice thấp hơn (gần -20 hơn) khiến tiến trình "ích kỷ" hơn, cho phép tiến trình sử dụng CPU nhiều hơn so với các tiến trình khác có giá trị nice cao hơn.
2. **Điều chỉnh lại mức ưu tiên:**
   - `renice` là lệnh dùng để thay đổi giá trị nice của một tiến trình đang chạy. Lệnh này có thể được dùng để điều chỉnh linh hoạt mức ưu tiên của tiến trình, tăng hoặc giảm phần thời gian CPU được cấp dựa trên các giá trị nice mới.
   - Ví dụ: nếu một tiến trình tạm thời cần thêm tài nguyên CPU, bạn có thể giảm giá trị nice của tiến trình đó bằng `renice`.

#### <span class="translation-source-anchor" id="quality-of-service-qos-classes"></span>Các lớp Chất lượng dịch vụ (QoS)

Các lớp QoS là phương pháp hiện đại hơn để xử lý mức độ ưu tiên của luồng, đặc biệt trong những hệ thống như macOS hỗ trợ **Grand Central Dispatch (GCD)**. Các lớp QoS cho phép nhà phát triển **phân loại** công việc thành các mức khác nhau dựa trên tầm quan trọng hoặc mức độ cấp thiết. macOS tự động quản lý mức độ ưu tiên của luồng dựa trên các lớp QoS này:

1. **Tương tác với người dùng:**
   - Lớp này dành cho các tác vụ đang tương tác với người dùng hoặc cần có kết quả ngay lập tức để mang lại trải nghiệm tốt. Các tác vụ này được ưu tiên cao nhất nhằm giữ cho giao diện luôn phản hồi nhanh (ví dụ: hoạt ảnh hoặc xử lý sự kiện).
2. **Do người dùng khởi chạy:**
   - Các tác vụ do người dùng khởi chạy và cần có kết quả ngay, chẳng hạn như mở tài liệu hoặc nhấp vào nút cần thực hiện tính toán. Những tác vụ này có mức ưu tiên cao, nhưng thấp hơn các tác vụ tương tác với người dùng.
3. **Tiện ích:**
   - Đây là các tác vụ chạy trong thời gian dài và thường hiển thị chỉ báo tiến trình (ví dụ: tải tệp xuống, nhập dữ liệu). Chúng có mức ưu tiên thấp hơn các tác vụ do người dùng khởi chạy và không cần hoàn tất ngay lập tức.
4. **Nền:**
   - Lớp này dành cho các tác vụ chạy nền và người dùng không nhìn thấy. Chẳng hạn như lập chỉ mục, đồng bộ hóa hoặc sao lưu. Chúng có mức ưu tiên thấp nhất và tác động tối thiểu đến hiệu năng hệ thống.

Khi sử dụng các lớp QoS, nhà phát triển không cần quản lý các con số mức ưu tiên cụ thể mà chỉ cần tập trung vào bản chất của tác vụ; hệ thống sẽ tối ưu hóa tài nguyên CPU cho phù hợp.

Ngoài ra, còn có các **chính sách lập lịch luồng** khác nhau cho phép chỉ định một tập hợp tham số lập lịch để bộ lập lịch cân nhắc. Có thể thực hiện việc này bằng `thread_policy_[set/get]`. Điều này có thể hữu ích trong các cuộc tấn công khai thác điều kiện tranh chấp.

## <span class="translation-source-anchor" id="macos-process-abuse-1"></span>Lạm dụng tiến trình trên macOS

macOS cung cấp nhiều cơ chế để **các tiến trình tương tác, giao tiếp và chia sẻ dữ liệu**. Dù những cơ chế này thiết yếu cho hoạt động bình thường của hệ thống, kẻ tấn công có thể lợi dụng chúng để chèn mã, thực thi mã hoặc truy cập dữ liệu.

### <span class="translation-source-anchor" id="library-injection"></span>Tiêm thư viện

Tiêm thư viện là kỹ thuật trong đó kẻ tấn công **buộc một tiến trình tải thư viện độc hại**. Sau khi được tiêm, thư viện chạy trong ngữ cảnh của tiến trình mục tiêu, giúp kẻ tấn công có cùng quyền và quyền truy cập như tiến trình đó.


{{#ref}}
macos-library-injection/
{{#endref}}

### <span class="translation-source-anchor" id="reflective-mach-o-loading"></span>Tải Mach-O phản chiếu

{{#ref}}
reflective-mach-o-loading.md
{{#endref}}

### <span class="translation-source-anchor" id="function-hooking"></span>Móc hàm

Móc hàm bao gồm việc **chặn các lệnh gọi hàm** hoặc thông điệp trong mã phần mềm. Bằng cách móc các hàm, kẻ tấn công có thể **thay đổi hành vi** của tiến trình, quan sát dữ liệu nhạy cảm hoặc thậm chí kiểm soát luồng thực thi.


{{#ref}}
macos-function-hooking.md
{{#endref}}

### <span class="translation-source-anchor" id="arm64arm64e-call-stack-spoofing"></span>Giả mạo ngăn xếp gọi ARM64/ARM64e

Trang này trình bày siêu dữ liệu unwind ARM64, các ràng buộc PAC của arm64e và chuỗi gọi tổng hợp.

{{#ref}}
arm64-arm64e-call-stack-spoofing.md
{{#endref}}

### <span class="translation-source-anchor" id="inter-process-communication"></span>Giao tiếp liên tiến trình

Giao tiếp liên tiến trình (IPC) là các phương thức khác nhau để những tiến trình riêng biệt **chia sẻ và trao đổi dữ liệu**. Dù IPC là nền tảng của nhiều ứng dụng hợp pháp, nó cũng có thể bị lợi dụng để phá vỡ sự cô lập giữa các tiến trình, làm rò rỉ thông tin nhạy cảm hoặc thực hiện các hành động trái phép.


{{#ref}}
macos-ipc-inter-process-communication/
{{#endref}}

### <span class="translation-source-anchor" id="electron-applications-injection"></span>Tiêm vào ứng dụng Electron

Các ứng dụng Electron chạy với một số biến môi trường nhất định có thể dễ bị tiêm mã vào tiến trình:


{{#ref}}
macos-electron-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="chromium-injection"></span>Tiêm mã vào Chromium

Có thể dùng các cờ `--load-extension` và `--use-fake-ui-for-media-stream` để thực hiện **tấn công trung gian trên trình duyệt** , cho phép đánh cắp thao tác gõ phím, lưu lượng mạng, cookie, chèn tập lệnh vào các trang...:


{{#ref}}
macos-chromium-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="dirty-nib"></span>NIB độc hại

Các tệp NIB **định nghĩa các thành phần giao diện người dùng (UI)** và cách chúng tương tác trong ứng dụng. Tuy nhiên, chúng có thể **thực thi các lệnh tùy ý** và **Gatekeeper không ngăn** một ứng dụng đã được thực thi chạy lại nếu **tệp NIB bị sửa đổi**. Do đó, chúng có thể được dùng để khiến các chương trình tùy ý thực thi lệnh tùy ý:


{{#ref}}
macos-dirty-nib.md
{{#endref}}

### <span class="translation-source-anchor" id="java-applications-injection"></span>Tiêm vào ứng dụng Java

Có thể tiêm các tùy chọn JVM thông qua **`_JAVA_OPTIONS`**, **`JAVA_TOOL_OPTIONS`** hoặc **`JDK_JAVA_OPTIONS`** rồi tải một tác tử Java hoặc gốc trước khi ứng dụng khởi chạy.


{{#ref}}
macos-java-apps-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="nodejs-injection"></span>Tiêm mã vào Node.js

**`NODE_OPTIONS`** nạp trước JavaScript của kẻ tấn công thông qua `--require` (tệp) hoặc `--import data:text/javascript,…` (không cần tệp, Node ≥ 20.6); **`NODE_REPL_EXTERNAL_MODULE`** nạp một mô-đun vào REPL tương tác, và **`ELECTRON_RUN_AS_NODE`** bật lại tất cả các khả năng này trên các tệp nhị phân Electron.

{{#ref}}
macos-nodejs-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="net-applications-injection"></span>Tiêm vào ứng dụng .Net

Có thể tiêm mã vào ứng dụng .NET thông qua **`DOTNET_STARTUP_HOOKS`** trước `Main`, hoặc lạm dụng chức năng gỡ lỗi .NET khi các điều kiện tiên quyết được đáp ứng.


{{#ref}}
macos-.net-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="shell-injection"></span>Chèn lệnh Shell

Bash không tương tác đọc **`BASH_ENV`**; các shell POSIX tương tác đọc **`ENV`**; zsh đọc **`$ZDOTDIR/.zshenv`**; và fish đọc cấu hình trong **`XDG_CONFIG_HOME`** hoặc **`XDG_DATA_DIRS`**. Mỗi biến đều có thể thực thi một tệp khởi động do kẻ tấn công kiểm soát trước khi chạy lệnh dự kiến. Bash cũng chạy phép thay thế lệnh được đặt trong **`PS4`** mỗi khi bật xtrace (ví dụ: **`SHELLOPTS=xtrace`** được kế thừa):

{{#ref}}
macos-bash-applications-injection.md
{{#endref}}

Nếu một dịch vụ có đặc quyền chèn đường dẫn sự kiện hệ thống tệp vào lệnh shell, hãy xem [đường dẫn hệ thống tệp được truyền cho shell root](../macos-privilege-escalation.md#filesystem-paths-passed-to-a-root-shell). Điều này khác với việc chèn mã vào tệp khởi động shell.

### <span class="translation-source-anchor" id="shell-stdin-command-smuggling"></span>Nhúng lệnh Shell vào stdin

Khởi chạy `/bin/zsh -s` khiến shell đọc chương trình từ đầu vào chuẩn. Do đó, nếu trình tải xuống chép một tài liệu có cấu trúc không đáng tin cậy vào stdin của tiến trình con mà không phân tích tài liệu trước, toàn bộ tài liệu sẽ trở thành mã nguồn shell. Một trình tải được ghi nhận đã truyền từng dòng của một tệp iCalendar công khai qua một đường ống ẩn danh. Siêu dữ liệu lịch không chạy được dưới dạng lệnh, nhưng zsh tiếp tục cho đến khi gặp các dòng có thể thực thi được đặt sau `DESCRIPTION:`. Các dòng đó tải xuống và khởi chạy gói ứng dụng tiếp theo. Loại nội dung dự kiến của dữ liệu và nơi lưu trữ đáng tin cậy không khiến cách làm này an toàn; ranh giới nguy hiểm nằm ở việc chuyển các byte của nó cho một trình thông dịch.<sup>[[5]](#references)</sup>

Các giai đoạn liên quan được trình bày trong [lớp phủ Mach-O](../macos-files-folders-and-binaries/universal-binaries-and-mach-o-format.md), [Gatekeeper và thuộc tính cách ly](../macos-security-protections/macos-gatekeeper.md), và [các vị trí tự khởi động của macOS](../../macos-auto-start-locations.md).

### <span class="translation-source-anchor" id="php-injection"></span>Chèn mã PHP

**`PHPRC`** hoặc **`PHP_INI_SCAN_DIR`** có thể tải cấu hình PHP do kẻ tấn công kiểm soát, trong đó **`auto_prepend_file`** thực thi trước tập lệnh đích.

[Chèn mã khi khởi động thông qua cấu hình PHP và `auto_prepend_file`](macos-interpreter-startup-file-injection.md#php-startup-configuration).

### <span class="translation-source-anchor" id="lua-injection"></span>Chèn mã Lua

Trình thông dịch Lua độc lập thực thi mã hoặc một `@file` từ **`LUA_INIT`** (hoặc biến thể dành riêng cho phiên bản) trước khi xử lý tập lệnh đích.

[Chèn mã khi khởi động Lua qua `LUA_INIT` (tệp và mã nội tuyến)](macos-interpreter-startup-file-injection.md#lua-startup-code).

### <span class="translation-source-anchor" id="r-injection"></span>Chèn mã R

**`R_PROFILE_USER`** và **`R_PROFILE`** chuyển hướng đến các hồ sơ khởi động chứa mã R. **`R_DEFAULT_PACKAGES`** / **`R_SCRIPT_DEFAULT_PACKAGES`** kết hợp với đường dẫn thư viện R có thể tự động tải một gói đã cài đặt.

[Hồ sơ khởi động R và tải gói](macos-interpreter-startup-file-injection.md#r-startup-profiles-and-package-loading)

### <span class="translation-source-anchor" id="julia-injection"></span>Chèn mã Julia

**`JULIA_DEPOT_PATH`** chuyển hướng kho lưu trữ có `config/startup.jl` được tự động thực thi.

[Chèn mã qua `JULIA_DEPOT_PATH` và `startup.jl` của Julia](macos-interpreter-startup-file-injection.md#julia-startup-depot).

### <span class="translation-source-anchor" id="erlang-and-elixir-injection"></span>Chèn mã vào Erlang và Elixir

**`ERL_AFLAGS`**, **`ERL_FLAGS`** hoặc **`ERL_ZFLAGS`** có thể chèn biểu thức **`-eval`** vào máy ảo Erlang mà không cần tệp tải trọng ; các khối lượng công việc Elixir thường khởi chạy cùng máy ảo này.

[Chèn cờ vào máy ảo Erlang/Elixir](macos-interpreter-startup-file-injection.md#erlang-and-elixir-vm-flags)

### <span class="translation-source-anchor" id="gnu-octave-injection"></span>Chèn mã vào GNU Octave

**`OCTAVE_SITE_INITFILE`** và **`OCTAVE_VERSION_INITFILE`** chuyển hướng các tập lệnh khởi động của Octave.

[Chèn mã qua tệp khởi động GNU Octave](macos-interpreter-startup-file-injection.md#gnu-octave-startup-files).

### <span class="translation-source-anchor" id="powershell-injection"></span>Chèn mã vào PowerShell

`pwsh` là ứng dụng .NET đa nền tảng, vì vậy một số biến môi trường cho phép thực thi trước lệnh: **`XDG_CONFIG_HOME`** chuyển hướng các tập lệnh hồ sơ chạy khi khởi động, **`PSModulePath`** chiếm quyền tự động tải mô-đun (tệp `.psm1` được cài cắm sẽ chạy khi nhập và có thể giả mạo các lệnh ghép sẵn), và các biến .NET **`CORECLR_PROFILER`**/**`COR_PROFILER`** cùng **`DOTNET_STARTUP_HOOKS`** nạp mã của kẻ tấn công vào tiến trình trước `Main`.

{{#ref}}
macos-powershell-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="perl-injection"></span>Chèn mã vào Perl

Kiểm tra các tùy chọn khác nhau để khiến tập lệnh Perl thực thi mã tùy ý trong:


{{#ref}}
macos-perl-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="ruby-injection"></span>Chèn mã vào Ruby

Cũng có thể lợi dụng các biến môi trường ruby (**`RUBYOPT`**, **`RUBYLIB`**) để khiến các tập lệnh tùy ý thực thi mã tùy ý:


[Tùy chọn bộ nạp `RUBYOPT`/`RUBYLIB` của Ruby](macos-interpreter-startup-file-injection.md#ruby-loader-options)

### <span class="translation-source-anchor" id="python-injection"></span>Chèn mã vào Python

Chuỗi kết hợp thư viện chuẩn **`PYTHONWARNINGS`** và **`BROWSER`** có thể thực thi lệnh trong quá trình phân tích bộ lọc cảnh báo. Một phương án thay thế dựa trên tệp đặt `sitecustomize.py` trên **`PYTHONPATH`** để quá trình khởi tạo thông thường của `site` nhập tệp này trước tập lệnh đích. **`PYTHONBREAKPOINT`** chạy một hàm có thể gọi/mô-đun được chọn khi mã đi đến `breakpoint()`.

Trên CPython 3.13 trở lên, **`PYTHONINSPECT`** cũng có thể chạy tệp **`PYTHONSTARTUP`** sau một tập lệnh khi PyREPL khởi chạy trong một thiết bị đầu cuối.<sup>[[6]](#references)</sup>

Lưu ý rằng các tệp thực thi được biên dịch bằng **`pyinstaller`** sẽ không sử dụng các biến môi trường này, ngay cả khi chúng đang chạy bằng Python nhúng.

{{#ref}}
macos-python-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="vimneovim-injection"></span>Chèn mã vào Vim/Neovim

**`VIMINIT`** (và phương án dự phòng `EXINIT` của nó) được thực thi dưới dạng lệnh Ex khi khởi động bình thường, vì vậy `:!cmd` / `:call system(...)` có thể thực thi mã khi nạn nhân mở Vim/Neovim trong một môi trường bị kiểm soát:

{{#ref}}
macos-vim-applications-injection.md
{{#endref}}

Ngoài ra, Homebrew thường cài Python trong `/opt/homebrew`, nơi các thành viên của nhóm `admin` cục bộ có thể thay thế trình khởi chạy. Đây là kiểu chiếm quyền bằng cách thay thế tệp nhị phân có quyền ghi, chứ không phải tiêm biến môi trường; hãy xác minh quyền sở hữu và ACL trước khi kết luận rằng lỗ hổng có thể bị khai thác.


## <span class="translation-source-anchor" id="detection"></span>Phát hiện

### <span class="translation-source-anchor" id="shield"></span>Lá chắn

[**Shield**](https://github.com/theevilbit/Shield) là một ứng dụng mã nguồn mở dựa trên **EndpointSecurity**, có khả năng phát hiện và chặn việc tiêm mã vào tiến trình. Đây là tài liệu tham khảo hữu ích về những tín hiệu có thể quan sát được thông qua Endpoint Security, vì ứng dụng cảnh báo về:<sup>[[1]](#references)</sup><sup>[[2]](#references)</sup>

- **Biến môi trường tiêm mã** khi thực thi tiến trình: `DYLD_INSERT_LIBRARIES`, `CFNETWORK_LIBRARY_PATH`, `RAWCAMERA_BUNDLE_PATH` và `ELECTRON_RUN_AS_NODE`.
- Lệnh gọi **`task_for_pid`** — một tiến trình yêu cầu cổng tác vụ của tiến trình khác, điều kiện tiên quyết để tiêm mã vào tiến trình đó.
- **Các đối số gỡ lỗi của Electron** — `--inspect`, `--inspect-brk` và `--remote-debugging-port`, dùng để khởi chạy ứng dụng Electron ở chế độ gỡ lỗi, cho phép bất kỳ ai kết nối và chạy mã bên trong ứng dụng đó.<sup>[[3]](#references)</sup>
- **Tạo liên kết tượng trưng/liên kết cứng giữa các cấp đặc quyền** — thủ thuật kinh điển: “tạo liên kết bằng tài khoản người dùng thông thường, rồi trỏ liên kết đó đến một vị trí đặc quyền”. Lưu ý rằng **có thể phát hiện liên kết tượng trưng nhưng không thể chặn chúng**: EndpointSecurity không cung cấp đích đến của liên kết trước khi liên kết được tạo.

### <span class="translation-source-anchor" id="calls-made-by-other-processes"></span>Các lệnh gọi do tiến trình khác thực hiện

Trong [**bài viết blog này**](https://knight.sc/reverse%20engineering/2019/04/15/detecting-task-modifications.html), bạn có thể tìm hiểu cách sử dụng hàm **`task_name_for_pid`** để lấy thông tin về các **tiến trình tiêm mã vào một tiến trình khác** , rồi lấy thông tin về tiến trình kia.<sup>[[4]](#references)</sup>

Lưu ý rằng để gọi hàm này, bạn cần có **cùng UID** với người dùng đang chạy tiến trình đó hoặc là **root** (hàm này trả về thông tin về tiến trình, chứ không cung cấp cách tiêm mã).

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [Shield — ứng dụng mã nguồn mở phát hiện việc tiêm mã vào tiến trình trên macOS (GitHub)](https://github.com/theevilbit/Shield)
- [2] [Apple Developer — khung EndpointSecurity](https://developer.apple.com/documentation/endpointsecurity)
- [3] [Metnew - Vì sao ứng dụng Electron không thể lưu giữ bí mật của bạn một cách an toàn: tùy chọn --inspect](https://medium.com/@metnew/why-electron-apps-cant-store-your-secrets-confidentially-inspect-option-a49950d6d51f)
- [4] [Scott Knight - Phát hiện các sửa đổi tác vụ](https://knight.sc/reverse%20engineering/2019/04/15/detecting-task-modifications.html)
- [5] [Kaspersky Securelist - Phiên bản mới của phần mềm đánh cắp dữ liệu MacSync trên macOS nhắm đến những người đam mê tiền mã hóa và nhà phát triển](https://securelist.com/macsync-new-version/121383/)
- [6] [Dòng lệnh và môi trường Python — `PYTHONINSPECT`](https://docs.python.org/3/using/cmdline.html#envvar-PYTHONINSPECT)
