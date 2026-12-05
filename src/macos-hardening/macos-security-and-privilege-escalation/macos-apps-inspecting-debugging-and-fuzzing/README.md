# <span class="translation-source-anchor" id="macos-apps---inspecting-debugging-and-fuzzing"></span>Ứng dụng macOS - Kiểm tra, gỡ lỗi và fuzzing

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="static-analysis"></span>Phân tích tĩnh

### <span class="translation-source-anchor" id="otool--objdump--nm"></span>otool, objdump và nm

```bash
otool -L /bin/ls #List dynamically linked libraries
otool -tv /bin/ps #Decompile application
```

```bash
objdump -m --dylibs-used /bin/ls #List dynamically linked libraries
objdump -m -h /bin/ls # Get headers information
objdump -m --syms /bin/ls # Check if the symbol table exists to get function names
objdump -m --full-contents /bin/ls # Dump every section
objdump -d /bin/ls # Dissasemble the binary
objdump --disassemble-symbols=_hello --x86-asm-syntax=intel toolsdemo #Disassemble a function using intel flavour
```

```bash
nm -m ./tccd # List of symbols
```

### <span class="translation-source-anchor" id="disarm-old-jtool2"></span>Disarm (jtool2 phiên bản cũ)

Bạn có thể [**tải disarm tại đây**](https://newosxbook.com/tools/disarm.html).

> [!TIP]
> Lưu ý rằng **`disarm`** cũng có thể xử lý các tệp IM4P đã nén (chẳng hạn như `kernelcache`) và chỉ trích xuất những phần cần thiết, hoặc thậm chí phân tích phần cần thiết mà không cần trích xuất.

```bash
export JCOLOR=1
ARCH=arm64e disarm -c -i -I --signature /path/bin # Get bin info and signature
ARCH=arm64e disarm -c -l /path/bin # Get binary sections
ARCH=arm64e disarm -c -L /path/bin # Get binary commands (dependencies included)
ARCH=arm64e disarm -c -S /path/bin # Get symbols (func names, strings...)
ARCH=arm64e disarm -c -d /path/bin # Get disasembled

disarm -e filesets kernelcache.release.d23 # Extract filesets from kernelcache
JDEBUG=1 disarm -e filesets kernelcache.release.d23 # Extract filesets from kernelcache with debug info
disarm -r "code signature" /bin/ps # Check code signature of a binary
disarm -e "code signature" /bin/ps # Extract code signature of a binary
```


### <span class="translation-source-anchor" id="codesign--ldid"></span>Ký mã / ldid

> [!TIP]
> **`Codesign`** có trên **macOS** , còn **`ldid`** có trên **iOS**

```bash
# Get signer
codesign -vv -d /bin/ls 2>&1 | grep -E "Authority|TeamIdentifier"

# Check if the app’s contents have been modified
codesign --verify --verbose /Applications/Safari.app

# Get entitlements from the binary
codesign -d --entitlements :- /System/Applications/Automator.app # Check the TCC perms

# Check if the signature is valid
spctl --assess --verbose /Applications/Safari.app

# Sign a binary
codesign -s <cert-name-keychain> toolsdemo

# Get signature info
ldid -h <binary>

# Get entitlements
ldid -e <binary>

# Change entilements
## /tmp/entl.xml is a XML file with the new entitlements to add
ldid -S/tmp/entl.xml <binary>
```

### <span class="translation-source-anchor" id="suspiciouspackage"></span>Gói đáng ngờ

[**SuspiciousPackage**](https://mothersruin.com/software/SuspiciousPackage/get.html) là công cụ hữu ích để kiểm tra các tệp **.pkg** (trình cài đặt) và xem bên trong có gì trước khi cài đặt.\
Các trình cài đặt này có các tập lệnh bash `preinstall` và `postinstall` mà các tác giả phần mềm độc hại thường lợi dụng để **duy trì** **sự hiện diện của** **mã độc**.

### hdiutil

Công cụ này **gắn kết** các tệp ảnh đĩa của Apple (`.dmg`) để có thể kiểm tra trước khi chạy bất cứ thứ gì:

```bash
hdiutil attach ~/Downloads/Firefox\ 58.0.2.dmg
```

Tệp sẽ được gắn kết tại `/Volumes`

### <span class="translation-source-anchor" id="packed-binaries"></span>Tệp nhị phân được đóng gói

- Kiểm tra entropy cao
- Kiểm tra các chuỗi (nếu hầu như không có chuỗi nào dễ hiểu thì có thể tệp đã được đóng gói)
- Trình đóng gói UPX dành cho macOS tạo ra một phần có tên `__XHDR`.

## <span class="translation-source-anchor" id="static-objective-c-analysis"></span>Phân tích tĩnh Objective-C

### <span class="translation-source-anchor" id="metadata"></span>Siêu dữ liệu

> [!CAUTION]
> Lưu ý rằng các chương trình viết bằng Objective-C **giữ lại** các khai báo lớp **khi** được **biên dịch** thành [tệp nhị phân Mach-O](../macos-files-folders-and-binaries/universal-binaries-and-mach-o-format.md). Các khai báo lớp như vậy **bao gồm** tên và kiểu của:

- Các giao diện được định nghĩa
- Các phương thức giao diện
- Các biến thể hiện của giao diện
- Các giao thức được định nghĩa

Lưu ý rằng các tên này có thể bị làm rối để khiến việc dịch ngược tệp nhị phân khó khăn hơn.

### <span class="translation-source-anchor" id="function-calling"></span>Lời gọi hàm

Khi một hàm được gọi trong tệp nhị phân sử dụng Objective-C, thay vì gọi trực tiếp hàm đó, mã đã biên dịch sẽ gọi **`objc_msgSend`**. Hàm này sẽ gọi hàm cuối cùng:

![Siêu dữ liệu - Lời gọi hàm: Khi một hàm được gọi trong tệp nhị phân sử dụng Objective-C, thay vì gọi trực tiếp hàm đó, mã đã biên dịch sẽ gọi objc msgSend . Hàm này sẽ...](<../../../images/image (305).png>)

Các tham số mà hàm này yêu cầu là:

- Tham số đầu tiên (**self**) là “một con trỏ trỏ đến **thể hiện của lớp sẽ nhận thông điệp**”. Nói đơn giản hơn, đó là đối tượng mà phương thức được gọi trên đó. Nếu phương thức là phương thức lớp, thì đây sẽ là một thể hiện của đối tượng lớp (xét tổng thể); còn với phương thức thể hiện, self sẽ trỏ đến một thể hiện đã được khởi tạo của lớp dưới dạng một đối tượng.
- Tham số thứ hai (**op**) là “bộ chọn của phương thức xử lý thông điệp”. Nói đơn giản hơn, đây chính là **tên của phương thức.**
- Các tham số còn lại là mọi **giá trị mà phương thức yêu cầu** (op).

Xem cách **dễ dàng lấy thông tin này bằng `lldb` trong ARM64** trên trang này:


{{#ref}}
arm64-basic-assembly.md
{{#endref}}

x64:

| **Đối số**      | **Thanh ghi**                                                    | **(dành cho) objc_msgSend**                                 |
| ----------------- | --------------------------------------------------------------- | ------------------------------------------------------ |
| **Đối số thứ nhất**  | **rdi**                                                         | **self: đối tượng mà phương thức được gọi trên đó** |
| **Đối số thứ hai**  | **rsi**                                                         | **op: tên phương thức**                             |
| **Đối số thứ ba**  | **rdx**                                                         | **Đối số thứ nhất của phương thức**                         |
| **Đối số thứ 4**  | **rcx**                                                         | **Đối số thứ 2 của phương thức**                         |
| **Đối số thứ 5**  | **r8**                                                          | **Đối số thứ 3 của phương thức**                         |
| **Đối số thứ 6**  | **r9**                                                          | **Đối số thứ 4 của phương thức**                         |
| **Đối số thứ 7 trở đi** | <p><strong>rsp+</strong><br><strong>(trên ngăn xếp)</strong></p> | **Đối số thứ 5 trở đi của phương thức**                        |

### <span class="translation-source-anchor" id="dump-objectivec-metadata"></span>Kết xuất siêu dữ liệu Objective-C

### Dynadump

[**Dynadump**](https://github.com/DerekSelander/dynadump) là một công cụ kết xuất lớp của các tệp nhị phân Objective-C. GitHub đề cập đến dylib, nhưng công cụ này cũng hoạt động với các tệp thực thi.

```bash
./dynadump dump /path/to/bin
```

Vào thời điểm viết bài, đây **hiện là công cụ hoạt động tốt nhất**.

#### <span class="translation-source-anchor" id="regular-tools"></span>Các công cụ thông thường

```bash
nm --dyldinfo-only /path/to/bin
otool -ov /path/to/bin
objdump --macho --objc-meta-data /path/to/bin
```

#### class-dump

[**class-dump**](https://github.com/nygard/class-dump/) là công cụ ban đầu tạo các khai báo cho lớp, danh mục và giao thức trong mã có định dạng Objective-C.

Công cụ này đã cũ và không còn được duy trì, nên có thể sẽ không hoạt động chính xác.

#### ICDump

[**iCDump**](https://github.com/romainthomas/iCDump) là công cụ kết xuất lớp Objective-C hiện đại, đa nền tảng. So với các công cụ hiện có, iCDump có thể chạy độc lập với hệ sinh thái Apple và cung cấp các liên kết Python.

```python
import icdump
metadata = icdump.objc.parse("/path/to/bin")

print(metadata.to_decl())
```

## <span class="translation-source-anchor" id="static-swift-analysis"></span>Phân tích Swift tĩnh

Với các tệp nhị phân Swift, do có khả năng tương thích với Objective-C, đôi khi bạn có thể trích xuất các khai báo bằng [class-dump](https://github.com/nygard/class-dump/), nhưng không phải lúc nào cũng được.

Với các dòng lệnh **`jtool -l`** hoặc **`otool -l`** , bạn có thể tìm thấy một số section bắt đầu bằng tiền tố **`__swift5`** :

```bash
jtool2 -l /Applications/Stocks.app/Contents/MacOS/Stocks
LC 00: LC_SEGMENT_64              Mem: 0x000000000-0x100000000    __PAGEZERO
LC 01: LC_SEGMENT_64              Mem: 0x100000000-0x100028000    __TEXT
    [...]
    Mem: 0x100026630-0x100026d54        __TEXT.__swift5_typeref
    Mem: 0x100026d60-0x100027061        __TEXT.__swift5_reflstr
    Mem: 0x100027064-0x1000274cc        __TEXT.__swift5_fieldmd
    Mem: 0x1000274cc-0x100027608        __TEXT.__swift5_capture
    [...]
```

Bạn có thể tìm thêm thông tin về [**thông tin được lưu trữ trong các section này trong bài đăng blog này**](https://knight.sc/reverse%20engineering/2019/07/17/swift-metadata.html).<sup>[[5]](#references)</sup>

Ngoài ra, **các tệp nhị phân Swift có thể chứa các symbol** (ví dụ: thư viện cần lưu trữ symbol để có thể gọi các hàm). **Các symbol thường chứa thông tin về tên hàm** và thuộc tính theo cách khó đọc, vì vậy chúng rất hữu ích; có các “**bộ giải tên symbol”** có thể khôi phục tên ban đầu:

```bash
# Ghidra plugin
https://github.com/ghidraninja/ghidra_scripts/blob/master/swift_demangler.py

# Swift cli
swift demangle
```

## <span class="translation-source-anchor" id="dynamic-analysis"></span>Phân tích động

> [!WARNING]
> **Không nên mặc định tắt SIP khi bắt đầu gỡ lỗi.** Có thể gỡ lỗi các bản dựng phát triển có `com.apple.security.get-task-allow` khi SIP đang bật. Kiểm tra mục tiêu bằng `codesign -d --entitlements :- /path/to/binary` trước khi thử dùng LLDB. Chỉ có quyền debugger không đủ để truy cập các mục tiêu được SIP bảo vệ.<sup>[[15]](#references)</sup>
>
> Ứng dụng được phân phối, thường chạy với hardened runtime, thường không có `get-task-allow` và chặn việc gắn debugger. Nếu có thể, hãy dùng bản dựng gỡ lỗi do nhà phát triển cung cấp; ký lại một bản sao dùng tạm có thể làm thay đổi hành vi đang được kiểm tra. Nếu mục tiêu được bảo vệ yêu cầu tắt SIP, hãy dùng máy thử nghiệm hoặc máy ảo chuyên dụng thay vì máy bạn phụ thuộc vào.<sup>[[16]](#references)</sup>
>
> Hướng dẫn trước đây về mục tiêu được bảo vệ trong môi trường thử nghiệm biệt lập đã liệt kê các phương án sau:
>
> Lưu ý rằng để gỡ lỗi các tệp nhị phân, cần tắt SIP (`csrutil disable` hoặc `csrutil enable --without debug`) hoặc sao chép các tệp nhị phân vào thư mục tạm thời rồi xóa chữ ký bằng `codesign --remove-signature <binary-path>` hoặc cho phép gỡ lỗi tệp nhị phân (bạn có thể dùng [tập lệnh này](https://gist.github.com/carlospolop/a66b8d72bb8f43913c4b5ae45672578b))
>
> Đây không phải là yêu cầu chung của SIP: hãy ưu tiên dùng bản dựng gỡ lỗi và lưu ý rằng việc sao chép hoặc thay đổi chữ ký có thể làm thay đổi hành vi đang được kiểm tra.

> [!WARNING]
> Lưu ý rằng để **chèn thiết bị đo đạc vào các tệp nhị phân hệ thống** (chẳng hạn như `cloudconfigurationd`) trên macOS, **phải tắt SIP** (chỉ xóa chữ ký sẽ không có tác dụng).

### <span class="translation-source-anchor" id="apis"></span>API

macOS cung cấp một số API thú vị cho biết thông tin về các tiến trình:

- `proc_info`: Đây là API chính, cung cấp nhiều thông tin về từng tiến trình. Bạn cần có quyền root để lấy thông tin về các tiến trình khác, nhưng không cần quyền đặc biệt hay cổng mach.
- `libsysmon.dylib`: Cung cấp thông tin tiến trình thông qua các hàm XPC, nhưng bên gọi cần có quyền `com.apple.sysmond.client`.

### <span class="translation-source-anchor" id="stackshot--microstackshots"></span>Stackshot và microstackshot

**Chụp stackshot** là kỹ thuật dùng để ghi lại trạng thái của các tiến trình, bao gồm ngăn xếp lời gọi của tất cả các luồng đang chạy. Kỹ thuật này đặc biệt hữu ích cho việc gỡ lỗi, phân tích hiệu năng và tìm hiểu hành vi của hệ thống tại một thời điểm cụ thể. Trên iOS và macOS, có thể chụp stackshot bằng một số công cụ và phương pháp, chẳng hạn như các công cụ **`sample`** và **`spindump`**.

### Sysdiagnose

Công cụ này (`/usr/bini/ysdiagnose`) về cơ bản thu thập rất nhiều thông tin từ máy tính của bạn bằng cách thực thi hàng chục lệnh khác nhau như `ps`, `zprint`...

Công cụ phải được chạy với quyền **root** và daemon `/usr/libexec/sysdiagnosed` có các quyền entitlement rất đáng chú ý như `com.apple.system-task-ports` và `get-task-allow`.

Tệp plist của nó nằm tại `/System/Library/LaunchDaemons/com.apple.sysdiagnose.plist`, khai báo 3 MachService:

- `com.apple.sysdiagnose.CacheDelete`: Xóa các kho lưu trữ cũ trong /var/rmp
- `com.apple.sysdiagnose.kernel.ipc`: Cổng đặc biệt 23 (kernel)
- `com.apple.sysdiagnose.service.xpc`: Giao diện chế độ người dùng thông qua lớp Obj-C `Libsysdiagnose`. Có thể truyền ba đối số trong một dict (`compress`, `display`, `run`)

### <span class="translation-source-anchor" id="unified-logs"></span>Nhật ký hợp nhất

macOS tạo ra lượng nhật ký đồ sộ, hữu ích khi phân tích hành vi của ứng dụng.

Một số trường trong nhật ký có chứa thẻ `<private>` để ẩn thông tin nhận dạng người dùng hoặc thiết bị. Các hướng dẫn cũ đôi khi mô tả việc cài đặt chứng chỉ để hiển thị những trường này; hướng dẫn gỡ lỗi hiện nay thay vào đó sử dụng hồ sơ cấu hình được giới hạn phạm vi rõ ràng với `Enable-Private-Data`, hoặc `OSLogPreferences` cho từng ứng dụng, và hành vi có thể khác nhau tùy theo phân hệ và phiên bản macOS. Phần thảo luận cũ về chứng chỉ/hồ sơ vẫn được giữ lại trong các tài liệu tham khảo. <sup>[[8]](#references)</sup><sup>[[9]](#references)</sup>

### Hopper

#### <span class="translation-source-anchor" id="left-panel"></span>Bảng bên trái

Trong bảng bên trái của Hopper, bạn có thể xem các ký hiệu (**Nhãn**) của tệp nhị phân, danh sách thủ tục và hàm (**Proc**) cùng các chuỗi (**Str**). Đó không phải là tất cả các chuỗi, mà là những chuỗi được định nghĩa ở một số phần của tệp Mach-O (chẳng hạn _cstring hoặc_ `objc_methname`).

#### <span class="translation-source-anchor" id="middle-panel"></span>Bảng giữa

Trong bảng giữa, bạn có thể xem **mã đã dịch ngược**. Bạn cũng có thể xem mã dưới dạng **thô** , **đồ thị**, **đã dịch ngược thành mã giả** và **nhị phân** bằng cách nhấp vào biểu tượng tương ứng:

<figure><img src="../../../images/image (343).png" alt=""><figcaption></figcaption></figure>

Nhấp chuột phải vào một đối tượng mã, bạn có thể xem **các tham chiếu đến/từ đối tượng đó** hoặc thậm chí đổi tên đối tượng (cách này không hoạt động với mã giả đã dịch ngược):

<figure><img src="../../../images/image (1117).png" alt=""><figcaption></figcaption></figure>

Ngoài ra, **bạn có thể nhập lệnh Python ở phần dưới của bảng giữa**.

#### <span class="translation-source-anchor" id="right-panel"></span>Bảng bên phải

Trong bảng bên phải, bạn có thể xem thông tin hữu ích như **lịch sử điều hướng** (để biết bạn đã đến vị trí hiện tại bằng cách nào), **đồ thị lời gọi** cho biết tất cả **các hàm gọi hàm này** và tất cả các hàm mà **hàm này gọi**, cùng thông tin về **các biến cục bộ** .

### dtrace

Nó cho phép người dùng truy cập các ứng dụng ở **cấp độ thấp** đáng kể và cung cấp cách để người dùng **theo dõi** **các chương trình** , thậm chí thay đổi luồng thực thi của chúng. Dtrace sử dụng các **điểm thăm dò** được **đặt khắp kernel** , tại những vị trí như điểm bắt đầu và kết thúc của các lệnh gọi hệ thống.

DTrace sử dụng hàm **`dtrace_probe_create`** để tạo một điểm thăm dò cho mỗi lệnh gọi hệ thống. Các điểm thăm dò này có thể được kích hoạt tại **điểm vào và điểm thoát của mỗi lệnh gọi hệ thống**. DTrace tương tác thông qua /dev/dtrace, chỉ người dùng root mới có thể truy cập.<sup>[[1]](#references)</sup>

> [!TIP]
> Để bật Dtrace mà không tắt hoàn toàn tính năng bảo vệ SIP, bạn có thể thực hiện trong chế độ khôi phục: `csrutil enable --without dtrace`
>
> Bạn cũng có thể dùng **`dtrace`** hoặc **`dtruss`** để theo dõi các tệp nhị phân mà **bạn đã biên dịch**.

Có thể lấy danh sách các điểm thăm dò hiện có của dtrace bằng lệnh:

```bash
dtrace -l | head
   ID   PROVIDER            MODULE                          FUNCTION NAME
    1     dtrace                                                     BEGIN
    2     dtrace                                                     END
    3     dtrace                                                     ERROR
   43    profile                                                     profile-97
   44    profile                                                     profile-199
```

Tên điểm thăm dò gồm bốn phần: nhà cung cấp, mô-đun, hàm và tên (`fbt:mach_kernel:ptrace:entry`). Nếu bạn không chỉ định một phần nào đó, Dtrace sẽ dùng ký tự đại diện cho phần đó.

Để cấu hình DTrace kích hoạt các điểm thăm dò và chỉ định những hành động cần thực hiện khi chúng được kích hoạt, chúng ta cần sử dụng ngôn ngữ D.

Có thể tìm thấy phần giải thích chi tiết hơn cùng nhiều ví dụ khác tại [https://illumos.org/books/dtrace/chp-intro.html](https://illumos.org/books/dtrace/chp-intro.html)

#### <span class="translation-source-anchor" id="examples"></span>Ví dụ

Chạy `man -k dtrace` để liệt kê **các tập lệnh DTrace hiện có**. Ví dụ: `sudo dtruss -n binary`

- Trực tiếp

```bash
#Count the number of syscalls of each running process
sudo dtrace -n 'syscall:::entry {@[execname] = count()}'
```

- tập lệnh

```bash
syscall:::entry
/pid == $1/
{
}

#Log every syscall of a PID
sudo dtrace -s script.d 1234
```

```bash
syscall::open:entry
{
    printf("%s(%s)", probefunc, copyinstr(arg0));
}
syscall::close:entry
{
        printf("%s(%d)\n", probefunc, arg0);
}

#Log files opened and closed by a process
sudo dtrace -s b.d -c "cat /etc/hosts"
```

```bash
syscall:::entry
{
        ;
}
syscall:::return
{
        printf("=%d\n", arg1);
}

#Log sys calls with values
sudo dtrace -s syscalls_info.d -c "cat /etc/hosts"
```

### dtruss

```bash
dtruss -c ls #Get syscalls of ls
dtruss -c -p 1000 #get syscalls of PID 1000
```

### kdebug

Đây là một tiện ích theo dõi kernel. Các mã được tài liệu hóa có thể tìm thấy trong **`/usr/share/misc/trace.codes`**.

Các công cụ như `latency`, `sc_usage`, `fs_usage` và `trace` sử dụng nó bên trong.

Để tương tác với `kdebug`, người ta sử dụng `sysctl` thông qua không gian tên `kern.kdebug`; các MIB cần dùng có thể tìm thấy trong `sys/sysctl.h`, còn các hàm được triển khai trong `bsd/kern/kdebug.c`.

Để tương tác với kdebug bằng một ứng dụng khách tùy chỉnh, thông thường cần thực hiện các bước sau:

- Xóa các thiết lập hiện có bằng KERN_KDSETREMOVE
- Thiết lập dấu vết bằng KERN_KDSETBUF và KERN_KDSETUP
- Dùng KERN_KDGETBUF để lấy số lượng mục trong bộ đệm
- Loại ứng dụng khách của mình khỏi dấu vết bằng KERN_KDPINDEX
- Bật tính năng ghi dấu vết bằng KERN_KDENABLE
- Đọc bộ đệm bằng cách gọi KERN_KDREADTR
- Để ghép từng luồng với tiến trình của nó, hãy gọi KERN_KDTHRMAP.

Để lấy thông tin này, bạn có thể sử dụng công cụ của Apple **`trace`** hoặc công cụ tùy chỉnh [kDebugView (kdv)](https://newosxbook.com/tools/kdv.html).

**Lưu ý rằng mỗi lần chỉ có 1 khách hàng có thể sử dụng Kdebug.** Vì vậy, mỗi lần chỉ có thể chạy một công cụ sử dụng k-debug.

### ktrace

Các API `ktrace_*` đến từ `libktrace.dylib`, thư viện bao bọc các API của `Kdebug`. Sau đó, ứng dụng khách chỉ cần gọi `ktrace_session_create` và `ktrace_events_[single/class]` để thiết lập các hàm callback cho những mã cụ thể, rồi khởi chạy bằng `ktrace_start`.

Bạn có thể sử dụng công cụ này ngay cả khi **SIP được bật**

Bạn có thể dùng tiện ích `ktrace` làm ứng dụng khách:

```bash
ktrace trace -s -S -t c -c ls | grep "ls("
```

Hoặc `tailspin`.

### kperf

Công cụ này dùng để lập hồ sơ ở cấp kernel và được xây dựng bằng các lệnh gọi lại của `Kdebug`.

Về cơ bản, biến toàn cục `kernel_debug_active` được kiểm tra; nếu được đặt, biến này sẽ gọi `kperf_kdebug_handler` cùng với mã `Kdebug` và địa chỉ của khung kernel đang gọi. Nếu mã `Kdebug` khớp với một mã đã chọn, công cụ sẽ lấy các “hành động” được cấu hình dưới dạng bitmap (xem `osfmk/kperf/action.h` để biết các tùy chọn).

Kperf cũng có bảng MIB sysctl: (với quyền root) `sysctl kperf`. Có thể tìm thấy mã này trong `osfmk/kperf/kperfbsd.c`.

Ngoài ra, một phần chức năng của Kperf nằm trong `kpc`, cung cấp thông tin về các bộ đếm hiệu năng của máy.

### ProcessMonitor

[**ProcessMonitor**](https://objective-see.com/products/utilities.html#ProcessMonitor) là một công cụ rất hữu ích để kiểm tra các hoạt động liên quan đến tiến trình mà một tiến trình đang thực hiện (ví dụ: theo dõi những tiến trình mới mà một tiến trình tạo ra).

### SpriteTree

[**SpriteTree**](https://themittenmac.com/tools/) là công cụ in ra mối quan hệ giữa các tiến trình.\
Bạn cần giám sát máy Mac của mình bằng một lệnh như **`sudo eslogger fork exec rename create > cap.json`** (thiết bị đầu cuối chạy lệnh này cần có FDA). Sau đó, bạn có thể tải tệp JSON vào công cụ này để xem tất cả các mối quan hệ:

<figure><img src="../../../images/image (1182).png" alt="" width="375"><figcaption></figcaption></figure>

### FileMonitor

[**FileMonitor**](https://objective-see.com/products/utilities.html#FileMonitor) giám sát các sự kiện tệp như tạo, sửa đổi và xóa.

### Crescendo

[**Crescendo**](https://github.com/SuprHackerSteve/Crescendo) là một công cụ giao diện đồ họa có giao diện và cách sử dụng quen thuộc với người dùng Windows nhờ Microsoft Sysinternals’ _Procmon_. Công cụ này cho phép bắt đầu và dừng ghi lại nhiều loại sự kiện, lọc các sự kiện theo danh mục như tệp, tiến trình, mạng, v.v. và lưu các sự kiện đã ghi dưới định dạng JSON.

### Apple Instruments

[**Apple Instruments**](https://developer.apple.com/library/archive/documentation/Performance/Conceptual/CellularBestPractices/Appendix/Appendix.html) là một phần trong bộ công cụ dành cho nhà phát triển của Xcode – dùng để giám sát hiệu năng ứng dụng, xác định rò rỉ bộ nhớ và theo dõi hoạt động của hệ thống tệp.

![Crescendo - Apple Instruments: Apple Instruments là một phần trong bộ công cụ dành cho nhà phát triển của Xcode – dùng để giám sát hiệu năng ứng dụng, xác định rò rỉ bộ nhớ và theo dõi hoạt động của hệ thống tệp](<../../../images/image (1138).png>)

### fs_usage

Cho phép theo dõi các hành động do tiến trình thực hiện:

```bash
fs_usage -w -f filesys ls #This tracks filesystem actions of proccess names containing ls
fs_usage -w -f network curl #This tracks network actions
```

### TaskExplorer

[**Taskexplorer**](https://objective-see.com/products/taskexplorer.html) hữu ích để xem các **thư viện** mà một tệp nhị phân sử dụng, các **tệp** mà nó đang dùng và các kết nối **mạng** .\
Công cụ này cũng kiểm tra các tiến trình của tệp nhị phân bằng **virustotal** và hiển thị thông tin về tệp nhị phân đó.

## PT_DENY_ATTACH <a href="#page-title" id="page-title"></a>

Trong [**bài đăng blog này**](https://knight.sc/debugging/2019/06/03/debugging-apple-binaries-that-use-pt-deny-attach.html), bạn có thể xem ví dụ về cách **gỡ lỗi một daemon đang chạy** sử dụng **`PT_DENY_ATTACH`** để ngăn gỡ lỗi ngay cả khi SIP đã bị vô hiệu hóa.<sup>[[6]](#references)</sup>

`PT_DENY_ATTACH` là một yêu cầu `ptrace(2)` riêng của Darwin, có giá trị **31** (`0x1f`); các đối số khác bị bỏ qua. Một tiến trình có thể gọi yêu cầu này trực tiếp, không cần fork, để từ chối việc tiến trình cha theo dõi nó về sau.<sup>[[10]](#references)[[12]](#references)</sup>

```c
#include <sys/ptrace.h>

if (ptrace(PT_DENY_ATTACH, 0, 0, 0) == -1) {
    /* A debugger may already be present. */
}
```

### <span class="translation-source-anchor" id="xnu-state-and-call-ordering"></span>Trạng thái XNU và thứ tự gọi

Kết quả phụ thuộc vào yêu cầu `ptrace` nào đến XNU trước:<sup>[[11]](#references)[[12]](#references)</sup>

- **LLDB gắn vào trước:** `debugserver` sử dụng `PT_ATTACHEXC`; XNU chuyển nó thành `PT_ATTACH`, thực hiện bước xác thực `KAUTH_PROCESS_CANTRACE` và đặt `P_LTRACED` trên tiến trình đích. Lệnh `PT_DENY_ATTACH` tiếp theo nhận thấy cờ đó và kết thúc tiến trình đích bằng `W_EXITCODE(ENOTSUP, 0)`, thường được LLDB hiển thị với mã trạng thái **45** (`0x2d`).
- **Tiến trình đích từ chối trước:** XNU đặt `P_LNOATTACH`. Lần gắn vào sau đó bị từ chối trong quá trình xác thực theo dõi tiến trình; đường xử lý lỗi khi gắn vào nhận thấy `P_LNOATTACH` và gửi `SIGSEGV` đến tiến trình đang gắn vào, khiến kết nối `debugserver` có thể bị ngắt trong LLDB.

Để phân biệt các trường hợp này, hãy bật ghi nhật ký `debugserver` trước khi khởi chạy hoặc gắn vào, rồi kiểm tra các yêu cầu `ptrace` của nó:<sup>[[12]](#references)</sup>

```bash
export LLDB_DEBUGSERVER_LOG_FILE=./debugserver.log
lldb ./target                 # or: lldb -p <pid>
grep ptrace ./debugserver.log
```

### <span class="translation-source-anchor" id="arm64-static-identification-and-bypass"></span>Nhận diện tĩnh và vô hiệu hóa cơ chế trên ARM64

Với tệp Mach-O ARM64 không bị làm rối mã, hãy tìm stub nhập `_ptrace` và kiểm tra các vị trí gọi. Đối số số nguyên đầu tiên được truyền qua `w0`, vì vậy chuỗi lệnh này cho thấy trực tiếp yêu cầu chống gỡ lỗi. Không tìm thấy mục nhập không đồng nghĩa với việc chắc chắn không có, vì mã có thể phân giải `ptrace` một cách động. Một `_sysctl` được nhập cũng có thể cho thấy có kiểm tra chống gỡ lỗi, dù hàm này cũng có thể được phân giải động.<sup>[[7]](#references)[[10]](#references)[[12]](#references)</sup>

```armasm
movz    w0, #0x1f            ; PT_DENY_ATTACH
bl      imp___stubs__ptrace
```

Trong mẫu minh họa, sửa giá trị tức thời từ `0x1f` thành `0x0` sẽ đổi yêu cầu thành `PT_TRACE_ME` và cho phép chương trình tiếp tục chạy dưới LLDB. Đây là một **cách né tránh chỉ áp dụng cho mẫu này**, không phải thao tác không làm gì có thể áp dụng chung: hãy kiểm tra các bước kiểm tra giá trị trả về và luồng điều khiển của hàm gọi trước khi quyết định đổi yêu cầu, bỏ qua lời gọi hay buộc hàm trả về thành công.<sup>[[10]](#references)[[12]](#references)</sup>

```armasm
movz    w0, #0x0             ; PT_TRACE_ME
bl      imp___stubs__ptrace
```

### lldb

**lldb** là **công cụ được dùng rộng rãi** để **gỡ lỗi** tệp nhị phân trên **macOS**.

```bash
lldb ./malware.bin
lldb -p 1122
lldb -n malware.bin
lldb -n malware.bin --waitfor
```

Bạn có thể đặt hương vị intel khi dùng lldb bằng cách tạo một tệp tên là **`.lldbinit`** trong thư mục chính của mình, với dòng sau:

```bash
settings set target.x86-disassembly-flavor intel
```

> [!WARNING]
> Trong lldb, kết xuất tiến trình bằng `process save-core`

<table data-header-hidden>
<thead><tr><th width="225"></th><th></th></tr></thead>
<tbody>
<tr><td><strong>(lldb) Lệnh</strong></td><td><strong>Mô tả</strong></td></tr>
<tr><td><strong><code>run (r)</code></strong></td><td>Bắt đầu thực thi; quá trình sẽ tiếp tục cho đến khi gặp điểm dừng hoặc tiến trình kết thúc.</td></tr>
<tr><td><strong><code>process launch --stop-at-entry</code></strong></td><td>Bắt đầu thực thi và dừng tại điểm vào.</td></tr>
<tr><td><strong><code>continue (c)</code></strong></td><td>Tiếp tục thực thi tiến trình đang được gỡ lỗi.</td></tr>
<tr><td><strong><code>nexti (n / ni)</code></strong></td><td>Thực thi lệnh tiếp theo. Lệnh này bỏ qua các lời gọi hàm.</td></tr>
<tr><td><strong><code>stepi (s / si)</code></strong></td><td>Thực thi lệnh tiếp theo. Không giống lệnh <code>nexti</code>, lệnh này đi vào bên trong các lời gọi hàm.</td></tr>
<tr><td><strong><code>finish (f)</code></strong></td><td>Thực thi các lệnh còn lại trong hàm hiện tại (khung), trả về và dừng.</td></tr>
<tr><td><strong><code>control + c</code></strong></td><td>Tạm dừng thực thi. Nếu tiến trình đã được chạy (<code>r</code>) hoặc tiếp tục (<code>c</code>), lệnh này sẽ khiến tiến trình dừng tại vị trí hiện đang thực thi.</td></tr>
<tr><td><strong><code>breakpoint (b)</code></strong></td><td>
<p><code>b main</code> # Bất kỳ hàm nào có tên main</p>
<p><code>b &lt;binname&gt;`main</code> # Hàm main của tệp nhị phân</p>
<p><code>b set -n main --shlib &lt;lib_name&gt;</code> # Hàm main của tệp nhị phân được chỉ định tệp nhị phân</p>
<p><code>breakpoint set -r '\[NSFileManager .*\]$'</code> # Bất kỳ phương thức NSFileManager nào</p>
<p><code>breakpoint set -r '\[NSFileManager contentsOfDirectoryAtPath:.*\]$'</code></p>
<p><code>break set -r . -s libobjc.A.dylib</code> # Dừng tại tất cả các hàm của thư viện đó</p>
<p><code>b -a 0x0000000100004bd9</code></p>
<p><code>br l</code> # Danh sách điểm dừng</p>
<p><code>br e/dis &lt;num&gt;</code> # Bật/tắt điểm dừng</p>
<p><code>breakpoint delete &lt;num&gt;</code></p>
</td></tr>
<tr><td><strong><code>help</code></strong></td><td>
<p><code>help breakpoint</code> # Nhận trợ giúp về lệnh điểm dừng</p>
<p><code>help memory write</code> # Nhận trợ giúp về cách ghi vào bộ nhớ</p>
</td></tr>
<tr><td><strong><code>reg</code></strong></td><td>
<p><code>reg read</code></p>
<p><code>reg read $rax</code></p>
<p><code>reg read $rax --format &lt;<a href="https://lldb.llvm.org/use/variable.html#type-format">format</a>&gt;</code></p>
<p><code>reg write $rip 0x100035cc0</code></p>
</td></tr>
<tr><td><strong><code>x/s &lt;register/memory address&gt;</code></strong></td><td>Hiển thị bộ nhớ dưới dạng chuỗi kết thúc bằng ký tự null.</td></tr>
<tr><td><strong><code>x/i &lt;register/memory address&gt;</code></strong></td><td>Hiển thị bộ nhớ dưới dạng lệnh hợp ngữ.</td></tr>
<tr><td><strong><code>x/b &lt;register/memory address&gt;</code></strong></td><td>Hiển thị bộ nhớ dưới dạng byte.</td></tr>
<tr><td><strong><code>print object (po)</code></strong></td><td>
<p>Lệnh này in đối tượng được tham chiếu bởi tham số.</p>
<p><code>po $raw</code></p>
<p><code>{</code></p>
<p><code>dnsChanger = {</code></p>
<p><code>"affiliate" = "";</code></p>
<p><code>"blacklist_dns" = ();</code></p>
<p>Phần lớn API hoặc phương thức Objective-C của Apple trả về đối tượng, vì vậy nên hiển thị chúng bằng lệnh “in đối tượng” (<code>po</code>) Nếu <code>po</code> không tạo ra kết quả có ý nghĩa, hãy dùng <code>x/b</code>.</p>
</td></tr>
<tr><td><strong><code>memory</code></strong></td><td>
<code>memory read 0x000....</code><br>
<code>memory read $x0+0xf2a</code><br>
<code>memory write 0x100600000 -s 4 0x41414141</code> # Ghi AAAA tại địa chỉ đó<br>
<code>memory write -f s $rip+0x11f+7 "AAAA"</code> # Ghi AAAA tại địa chỉ
</td></tr>
<tr><td><strong><code>disassembly</code></strong></td><td>
<p><code>dis</code> # Giải dịch mã hàm hiện tại</p>
<p><code>dis -n &lt;funcname&gt;</code> # Giải dịch mã một hàm</p>
<p><code>dis -n &lt;funcname&gt; -b &lt;basename&gt;</code> # Giải dịch mã một hàm<br>
<code>dis -c 6</code> # Giải dịch mã sáu dòng<br>
<code>dis -c 0x100003764 -e 0x100003768</code> # Giải dịch mã từ địa chỉ này đến địa chỉ khác<br>
<code>dis -p -c 4</code> # Bắt đầu giải dịch mã tại địa chỉ hiện tại</p>
</td></tr>
<tr><td><strong><code>parray</code></strong></td><td><code>parray 3 (char **)$x1</code> # Kiểm tra mảng gồm ba thành phần trong thanh ghi <code>x1</code></td></tr>
<tr><td><strong><code>image dump sections</code></strong></td><td>In sơ đồ bộ nhớ của tiến trình hiện tại.</td></tr>
<tr><td><strong><code>image dump symtab &lt;library&gt;</code></strong></td><td><code>image dump symtab CoreNLP</code> # Lấy địa chỉ của mọi ký hiệu từ CoreNLP</td></tr>
</tbody>
</table>

> [!TIP]
> Khi gọi hàm **`objc_sendMsg`** , thanh ghi **rsi** chứa **tên phương thức** dưới dạng chuỗi kết thúc bằng ký tự null (“C”). Để in tên này bằng lldb, hãy dùng:
>
> `(lldb) x/s $rsi: 0x1000f1576: "startMiningWithPort:password:coreCount:slowMemory:currency:"`
>
> `(lldb) print (char*)$rsi:`\
> `(char *) $1 = 0x00000001000f1576 "startMiningWithPort:password:coreCount:slowMemory:currency:"`
>
> `(lldb) reg read $rsi: rsi = 0x00000001000f1576 "startMiningWithPort:password:coreCount:slowMemory:currency:"`

### <span class="translation-source-anchor" id="anti-dynamic-analysis"></span>Phân tích chống động

#### <span class="translation-source-anchor" id="vm-detection"></span>Phát hiện máy ảo

- Lệnh **`sysctl hw.model`** thường trả về mã định danh kiểu máy Mac trên phần cứng vật lý và có thể trả về giá trị khác trong máy ảo.<sup>[[3]](#references)</sup>
- Một số phần mềm độc hại thử thay đổi các giá trị **`hw.logicalcpu`** và **`hw.physicalcpu`** để phát hiện máy ảo.<sup>[[4]](#references)</sup>
- Khi kiểm tra máy ảo trước khi giải nén giai đoạn tiếp theo, trình nạp cũng có thể truy vấn `kern.hv_vmm_present` và `machdep.cpu.brand_string` thông qua `sysctl`. Các bước kiểm tra này bổ sung cho, chứ không thay thế, bước kiểm tra trình gỡ lỗi đính kèm được mô tả bên dưới.<sup>[[20]](#references)</sup>
- Một số phần mềm độc hại cũng có thể **phát hiện** máy đang chạy trên **VMware** dựa vào địa chỉ MAC (00:50:56).
- Cũng có thể kiểm tra **một tiến trình có đang bị gỡ lỗi hay không** bằng đoạn mã đơn giản như sau:
  - `if(P_TRACED == (info.kp_proc.p_flag & P_TRACED)){ //process being debugged }`
- Nó cũng có thể gọi lệnh gọi hệ thống `ptrace` với cờ `PT_DENY_ATTACH`. Thao tác này ngăn trình gỡ lỗi đính kèm và theo dõi tiến trình. Xem [mục PT_DENY_ATTACH](#page-title) để biết hành vi của XNU phụ thuộc vào thứ tự gọi, nhật ký `debugserver` và quy trình vá ARM64.<sup>[[7]](#references)[[12]](#references)</sup>
- Nó cũng có thể gọi lệnh gọi hệ thống **`ptrace`** với cờ **`PT_DENY_ATTACH`** . Xem [mục PT_DENY_ATTACH](#page-title) để biết hành vi của XNU phụ thuộc vào thứ tự gọi, nhật ký `debugserver` và quy trình vá ARM64.<sup>[[7]](#references)[[12]](#references)</sup>
  - Bạn có thể kiểm tra xem hàm **`sysctl`** hay **`ptrace`** có được **nhập** hay không (nhưng phần mềm độc hại có thể nhập hàm này một cách động)
  - Như đã lưu ý trong bài phân tích này, “[Đánh bại các kỹ thuật chống gỡ lỗi: các biến thể macOS của ptrace](https://alexomara.com/blog/defeating-anti-debug-techniques-macos-ptrace-variants/)” :<sup>[[7]](#references)</sup>\
    “_Thông báo Process # exited with **status = 45 (0x0000002d)** thường là dấu hiệu rõ ràng cho thấy mục tiêu gỡ lỗi đang dùng **PT_DENY_ATTACH**_”
#### <span class="translation-source-anchor" id="fork-process-handoff"></span>Chuyển giao tiến trình `fork()`

Một tiến trình có thể né trình gỡ lỗi vẫn đính kèm với PID ban đầu bằng cách gọi `fork()` gần lúc khởi động, chấm dứt tiến trình cha (lệnh gọi `fork()` trả về PID con dương) và chỉ tiếp tục logic được bảo vệ trong tiến trình con (lệnh gọi `fork()` trả về `0`). Phân giải `fork` bằng `dlsym(RTLD_DEFAULT, "fork")` cũng loại bỏ vị trí gọi trực tiếp `_fork`, nhưng đây chỉ là một trở ngại đối với phân tích: chuỗi tên ký hiệu và luồng dữ liệu phân giải động vẫn hiển thị trong tệp nhị phân Mach-O.<sup>[[13]](#references)[[14]](#references)</sup>

Trên arm64, hãy nhận diện mẫu này bằng cách theo dõi luồng dữ liệu thay vì địa chỉ cố định: hai đối số đầu tiên của `dlsym` được truyền qua `x0` và `x1`, `RTLD_DEFAULT` có thể xuất hiện dưới dạng `-2` (ví dụ: `movn x0, #1`), và một cặp `adrp`/`add` thường tạo địa chỉ của chuỗi `"fork"`. Sau lệnh `bl` gọi stub `dlsym`, hãy lần theo con trỏ trả về từ `x0` qua bước kiểm tra null và lưu trữ đến một lệnh `blr` gián tiếp ở phía sau. Sau đó, hãy theo dõi kết quả của `fork()` trong `w0`: giá trị 0 chọn nhánh tiếp tục của tiến trình con, còn các giá trị dương và `-1` chọn đường đi của tiến trình cha/lỗi.<sup>[[13]](#references)[[14]](#references)</sup>

Một cách bỏ qua tĩnh là vô hiệu hóa lời gọi gián tiếp và buộc bước kiểm tra kết quả hiện có đi theo nhánh tiến trình con. Ví dụ, nếu trình biên dịch tạo ra chuỗi lệnh bên dưới, hãy sửa lệnh `blr` và lệnh lưu kết quả thành `nop`, cung cấp kết quả 0 giả lập và giữ nguyên logic so sánh/rẽ nhánh. Sau đó, ứng dụng tiếp tục chạy với PID ban đầu mà không tạo tiến trình con; cần điều chỉnh các thanh ghi lệnh và đích nhánh cho phù hợp với bản dựng đã phân tích.<sup>[[13]](#references)[[14]](#references)</sup>

```armasm
ldr  x8, [sp, #0x10]
nop                              ; patched blr x8
nop                              ; patched str w0, [sp, #0xc]
mov  w8, #0                      ; patched ldr w8, [sp, #0xc]
subs w8, w8, #0
cset w8, eq
tbnz w8, #0, child_continuation
```

## <span class="translation-source-anchor" id="core-dumps"></span>Tệp kết xuất lõi

Tệp kết xuất lõi được tạo nếu:

- sysctl `kern.coredump` được đặt thành 1 (mặc định)
- Tiến trình không có bit suid/sgid hoặc `kern.sugid_coredump` là 1 (mặc định là 0)
- Giới hạn `AS_CORE` cho phép thao tác này. Có thể ngăn tạo tệp kết xuất lõi bằng cách gọi `ulimit -c 0` và bật lại bằng `ulimit -c unlimited`.

Trong những trường hợp đó, tệp kết xuất lõi được tạo theo sysctl `kern.corefile` và thường được lưu tại `/cores/core/.%P`.

## <span class="translation-source-anchor" id="fuzzing"></span>Kiểm thử fuzz

### [ReportCrash](https://ss64.com/osx/reportcrash.html)

ReportCrash **phân tích các tiến trình bị lỗi và lưu báo cáo sự cố vào đĩa**. Báo cáo sự cố chứa thông tin có thể **giúp nhà phát triển chẩn đoán** nguyên nhân sự cố.\
Đối với ứng dụng và các tiến trình khác **chạy trong ngữ cảnh launchd của từng người dùng**, ReportCrash chạy dưới dạng LaunchAgent và lưu báo cáo sự cố trong thư mục `~/Library/Logs/DiagnosticReports/` của người dùng.\
Đối với daemon, các tiến trình khác **chạy trong ngữ cảnh launchd của hệ thống** và các tiến trình có đặc quyền khác, ReportCrash chạy dưới dạng LaunchDaemon và lưu báo cáo sự cố trong thư mục `/Library/Logs/DiagnosticReports` của hệ thống.

Nếu lo ngại báo cáo sự cố **được gửi cho Apple** , bạn có thể tắt tính năng này. Nếu không, báo cáo sự cố có thể hữu ích để **tìm hiểu nguyên nhân máy chủ bị lỗi**.

```bash
#To disable crash reporting:
launchctl unload -w /System/Library/LaunchAgents/com.apple.ReportCrash.plist
sudo launchctl unload -w /System/Library/LaunchDaemons/com.apple.ReportCrash.Root.plist

#To re-enable crash reporting:
launchctl load -w /System/Library/LaunchAgents/com.apple.ReportCrash.plist
sudo launchctl load -w /System/Library/LaunchDaemons/com.apple.ReportCrash.Root.plist
```

### <span class="translation-source-anchor" id="sleep"></span>Chế độ ngủ

Khi fuzzing trên macOS, hãy ngăn máy Mac chuyển sang chế độ ngủ:

- systemsetup -setsleep Không bao giờ
- pmset, Tùy chọn hệ thống
- [Giữ máy luôn thức](https://github.com/newmarcel/KeepingYouAwake)

#### <span class="translation-source-anchor" id="ssh-disconnect"></span>Ngắt kết nối SSH

Nếu bạn fuzz qua kết nối SSH, điều quan trọng là phải đảm bảo phiên kết nối không bị ngắt. Vì vậy, hãy sửa tệp sshd_config như sau:

- TCPKeepAlive Có
- Khoảng thời gian ClientAlive 0
- Số lượng ClientAlive tối đa 0

```bash
sudo launchctl unload /System/Library/LaunchDaemons/ssh.plist
sudo launchctl load -w /System/Library/LaunchDaemons/ssh.plist
```

### <span class="translation-source-anchor" id="internal-handlers"></span>Trình xử lý nội bộ

**Tham khảo trang sau** để tìm hiểu cách xác định ứng dụng nào chịu trách nhiệm **xử lý lược đồ hoặc giao thức được chỉ định:**


{{#ref}}
../macos-file-extension-apps.md
{{#endref}}

### <span class="translation-source-anchor" id="enumerating-network-processes"></span>Liệt kê các tiến trình mạng

Cách này hữu ích để tìm các tiến trình đang quản lý dữ liệu mạng:

```bash
dtrace -n 'syscall::recv*:entry { printf("-> %s (pid=%d)", execname, pid); }' >> recv.log
#wait some time
sort -u recv.log > procs.txt
cat procs.txt
```

Hoặc dùng `netstat` hoặc `lsof`

### Libgmalloc

<figure><img src="../../../images/Pasted Graphic 14.png" alt=""><figcaption></figcaption></figure>

```bash
lldb -o "target create `which some-binary`" -o "settings set target.env-vars DYLD_INSERT_LIBRARIES=/usr/lib/libgmalloc.dylib" -o "run arg1 arg2" -o "bt" -o "reg read" -o "dis -s \$pc-32 -c 24 -m -F intel" -o "quit"
```

### <span class="translation-source-anchor" id="stateful-mach-ipc-fuzzing"></span>Fuzz Mach IPC có trạng thái

Các dịch vụ Mach do daemon có đặc quyền cung cấp là mục tiêu fuzz hữu ích khi một ứng dụng khách không có đặc quyền hoặc bị sandbox có thể lấy được quyền gửi. Bắt đầu từ mục `MachServices` của daemon trong launchd và dùng [quy trình phân tích MIG](../macos-proces-abuse/macos-ipc-inter-process-communication/macos-mig-mach-interface-generator.md) để ánh xạ ID thông điệp tới các trình xử lý. Trước khi thay đổi byte, hãy đặt breakpoint tại quy trình máy chủ MIG khi một ứng dụng khách thông thường sử dụng dịch vụ, rồi lưu các thông điệp yêu cầu hợp lệ làm đầu vào hạt giống. Giữ nguyên các trường tiêu đề bắt buộc, kích thước thông điệp và bố cục descriptor để các thay đổi đi tới trình xử lý thay vì bị từ chối ngay khi phân phối.<sup>[[17]](#references)</sup>

Nhiều trình xử lý phụ thuộc vào các lời gọi trước đó. Hãy để harness khởi tạo trạng thái dịch vụ, rồi xử lý mỗi đầu vào fuzz dưới dạng một chuỗi **thao tác cùng đối số**: gửi các yêu cầu thiết lập (chẳng hạn như mở hoặc tạo), giữ lại các mã định danh được trả về và dùng chúng trong những yêu cầu tiếp theo. Nhờ vậy, phản hồi độ bao phủ có thể khám phá các chuyển đổi trạng thái thay vì liên tục gặp kiểm tra đối tượng chưa được khởi tạo.<sup>[[17]](#references)</sup>

Với mục tiêu mã nguồn đóng, có thể đo đạc một harness chạy trong tiến trình gọi quy trình phân phối MIG bằng Jackalope/TinyInst. [Harness CoreAudioFuzz](https://github.com/googleprojectzero/p0tools/tree/master/CoreAudioFuzz) là một cách triển khai cụ thể, không phải harness có thể dùng ngay cho các dịch vụ khác.<sup>[[17]](#references)[[18]](#references)[[19]](#references)</sup>

**Xác thực mọi sự cố bằng đường IPC thực tế.** Harness gọi trực tiếp quy trình phân phối bỏ qua bước kernel xác thực thông điệp Mach và có thể tạo ra kết quả dương tính giả, đặc biệt khi nó cung cấp bộ nhớ ngoài luồng (OOL) hoặc descriptor cổng không hợp lệ. Cấp phát bộ nhớ nền OOL hợp lệ trong harness, rồi phát lại testcase đã rút gọn qua `mach_msg` từ một ứng dụng khách có quyền truy cập dịch vụ ban đầu và xác minh rằng daemon vẫn gặp sự cố.<sup>[[17]](#references)</sup>

### <span class="translation-source-anchor" id="fuzzers"></span>Trình fuzz

#### [AFL++](https://github.com/AFLplusplus/AFLplusplus)

Hoạt động với các công cụ CLI

#### [Litefuzz](https://github.com/sec-tools/litefuzz)

Công cụ này “**chỉ việc chạy là được**” với nhiều công cụ GUI trên macOS. Một số ứng dụng có yêu cầu bổ sung, chẳng hạn như tên tệp duy nhất, phần mở rộng cụ thể hoặc đọc tệp từ vùng chứa sandbox của chúng (`~/Library/Containers/com.apple.Safari/Data`).

Một số ví dụ:

```bash
# iBooks
litefuzz -l -c "/System/Applications/Books.app/Contents/MacOS/Books FUZZ" -i files/epub -o crashes/ibooks -t /Users/test/Library/Containers/com.apple.iBooksX/Data/tmp -x 10 -n 100000 -ez

# -l : Local
# -c : cmdline with FUZZ word (if not stdin is used)
# -i : input directory or file
# -o : Dir to output crashes
# -t : Dir to output runtime fuzzing artifacts
# -x : Tmeout for the run (default is 1)
# -n : Num of fuzzing iterations (default is 1)
# -e : enable second round fuzzing where any crashes found are reused as inputs
# -z : enable malloc debug helpers

# Font Book
litefuzz -l -c "/System/Applications/Font Book.app/Contents/MacOS/Font Book FUZZ" -i input/fonts -o crashes/font-book -x 2 -n 500000 -ez

# smbutil (using pcap capture)
litefuzz -lk -c "smbutil view smb://localhost:4455" -a tcp://localhost:4455 -i input/mac-smb-resp -p -n 100000 -z

# screensharingd (using pcap capture)
litefuzz -s -a tcp://localhost:5900 -i input/screenshared-session --reportcrash screensharingd -p -n 100000
```

### <span class="translation-source-anchor" id="more-macos-fuzzing-information"></span>Thông tin khác về fuzzing trên macOS

- [https://www.youtube.com/watch?v=T5xfL9tEg44](https://www.youtube.com/watch?v=T5xfL9tEg44) <sup>[[2]](#references)</sup>
- [https://github.com/bnagy/slides/blob/master/OSXScale.pdf](https://github.com/bnagy/slides/blob/master/OSXScale.pdf)
- [https://github.com/bnagy/francis/tree/master/exploitaben](https://github.com/bnagy/francis/tree/master/exploitaben)
- [https://github.com/ant4g0nist/crashwrangler](https://github.com/ant4g0nist/crashwrangler)

## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [Ứng phó sự cố trên OS X: Lập trình kịch bản và phân tích](https://www.amazon.com/OS-Incident-Response-Scripting-Analysis-ebook/dp/B01FHOHHVS)
- [2] [Jeremy Brown - Mùa hè fuzz: MacOS - DEF CON 29 AppSec Village](https://www.youtube.com/watch?v=T5xfL9tEg44)
- [3] [Nghệ thuật mã độc Mac, Tập I: Phân tích](https://taomm.org/)
- [4] [No Starch Press - Nghệ thuật mã độc Mac: Hướng dẫn phân tích phần mềm độc hại](https://nostarch.com/art-mac-malware)
- [5] [knight.sc - thông tin được lưu trong các phần này của bài đăng trên blog](https://knight.sc/reverse%20engineering/2019/07/17/swift-metadata.html)
- [6] [knight.sc - Gỡ lỗi các tệp nhị phân của Apple sử dụng Pt Deny Attach](https://knight.sc/debugging/2019/06/03/debugging-apple-binaries-that-use-pt-deny-attach.html)
- [7] [alexomara.com - Vượt qua kỹ thuật chống gỡ lỗi: các biến thể ptrace trên macOS](https://alexomara.com/blog/defeating-anti-debug-techniques-macos-ptrace-variants)
- [8] [Diễn đàn nhà phát triển Apple - Nhật ký có cấu trúc của Xcode và `Enable-Private-Data`](https://developer.apple.com/forums/thread/738648)
- [9] [Super User - Hiển thị dữ liệu riêng tư trong nhật ký hợp nhất của macOS](https://superuser.com/questions/1532031/how-to-show-private-data-in-macos-unified-log)
- [10] [Định nghĩa yêu cầu `ptrace.h` của Apple XNU](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/ptrace.h)
- [11] [Triển khai `ptrace` của Apple XNU trong `mach_process.c`](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/mach_process.c)
- [12] [Reverse Society - Nội bộ ptrace: Cách ngăn trình gỡ lỗi đính kèm](https://blog.reversesociety.co/blog/2024/anti-debugging-using-ptrace)
- [13] [tony-go/antidebug-examples - ví dụ về fork](https://github.com/tony-go/antidebug-examples/tree/main/fork)
- [14] [Reverse Society - Kỹ thuật chống gỡ lỗi bằng dlsym và fork](https://blog.reversesociety.co/blog/2024/anti-debugging-detection-with-fork)
- [15] [Apple - Quyền dành cho công cụ gỡ lỗi](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.security.cs.debugger)
- [16] [Diễn đàn nhà phát triển Apple - Gỡ lỗi ứng dụng bên thứ ba được bảo vệ nghiêm ngặt](https://developer.apple.com/forums/thread/776503)
- [17] [Project Zero - Phá vỡ rào cản âm thanh Phần I: Fuzzing CoreAudio bằng thông điệp Mach](https://projectzero.google/2025/05/breaking-sound-barrier-part-i-fuzzing.html)
- [18] [Project Zero - Bộ kiểm thử CoreAudioFuzz](https://github.com/googleprojectzero/p0tools/tree/master/CoreAudioFuzz)
- [19] [Project Zero - Bộ kiểm thử mờ Jackalope](https://github.com/googleprojectzero/Jackalope)
- [20] [Kaspersky Securelist - Phiên bản mới của phần mềm đánh cắp dữ liệu MacSync trên macOS nhắm đến những người đam mê tiền mã hóa và nhà phát triển](https://securelist.com/macsync-new-version/121383/)

{{#include ../../../banners/hacktricks-training.md}}
