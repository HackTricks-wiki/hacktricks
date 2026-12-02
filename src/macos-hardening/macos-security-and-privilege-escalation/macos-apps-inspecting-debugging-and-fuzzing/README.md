# <span class="translation-source-anchor" id="macos-apps---inspecting-debugging-and-fuzzing"></span>Ứng dụng macOS - Kiểm tra, gỡ lỗi và fuzzing

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="static-analysis"></span>Phân tích tĩnh

### otool & objdump & nm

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

### <span class="translation-source-anchor" id="disarm-old-jtool2"></span>Disarm (jtool2 cũ)

Bạn có thể [**tải disarm xuống tại đây**](https://newosxbook.com/tools/disarm.html).

> [!TIP]
> Lưu ý rằng **`disarm`** cũng có thể hoạt động với các tệp IM4P được nén (như `kernelcache`) và chỉ trích xuất những phần cần thiết, hoặc thậm chí phân tích phần cần thiết mà không cần trích xuất.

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


### Codesign / ldid

> [!TIP]
> **`Codesign`** có thể được tìm thấy trong **macOS**, còn **`ldid`** có thể được tìm thấy trong **iOS**.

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

### SuspiciousPackage

[**SuspiciousPackage**](https://mothersruin.com/software/SuspiciousPackage/get.html) là một công cụ hữu ích để kiểm tra các tệp **.pkg** (trình cài đặt) và xem bên trong có gì trước khi cài đặt.\
Các trình cài đặt này có các tập lệnh bash `preinstall` và `postinstall` mà tác giả phần mềm độc hại thường lạm dụng để **duy trì** **sự** **tồn tại** **của** **phần mềm độc hại**.

### hdiutil

Công cụ này **gắn kết** các tệp ảnh đĩa Apple (`.dmg`) để có thể kiểm tra chúng trước khi chạy bất cứ thứ gì:

```bash
hdiutil attach ~/Downloads/Firefox\ 58.0.2.dmg
```

Nó sẽ được gắn tại `/Volumes`

### <span class="translation-source-anchor" id="binary-được-đóng-gói"></span><span class="translation-source-anchor" id="packed-binaries"></span>Các tệp nhị phân được đóng gói

- Kiểm tra entropy cao
- Kiểm tra các chuỗi (nếu hầu như không có chuỗi nào có thể hiểu được thì tệp đã được đóng gói)
- Trình đóng gói UPX dành cho macOS tạo ra một section có tên `__XHDR`.

## <span class="translation-source-anchor" id="static-objective-c-analysis"></span>Phân tích Objective-C tĩnh

### Metadata

> [!CAUTION]
> Lưu ý rằng các chương trình được viết bằng Objective-C **giữ lại** các khai báo lớp **khi** được **biên dịch** thành [tệp nhị phân Mach-O](../macos-files-folders-and-binaries/universal-binaries-and-mach-o-format.md). Các khai báo lớp này **bao gồm** tên và kiểu của:

- Các giao diện được định nghĩa
- Các phương thức giao diện
- Các biến thực thể của giao diện
- Các giao thức được định nghĩa

Lưu ý rằng những tên này có thể bị làm rối để khiến việc dịch ngược tệp nhị phân khó khăn hơn.

### <span class="translation-source-anchor" id="function-calling"></span>Gọi hàm

Khi một hàm được gọi trong tệp nhị phân sử dụng Objective-C, thay vì gọi hàm đó, mã đã biên dịch sẽ gọi **`objc_msgSend`**. Hàm này sẽ gọi hàm cuối cùng:

![Metadata - Gọi hàm: Khi một hàm được gọi trong tệp nhị phân sử dụng Objective-C, thay vì gọi hàm đó, mã đã biên dịch sẽ gọi objc msgSend . Hàm này sẽ...](<../../../images/image (305).png>)

Các tham số mà hàm này yêu cầu là:

- Tham số đầu tiên (**self**) là “một con trỏ trỏ đến **thực thể của lớp sẽ nhận thông điệp**”. Nói đơn giản hơn, đó là đối tượng mà phương thức được gọi trên đó. Nếu phương thức là phương thức lớp, thì đây sẽ là một thực thể của đối tượng lớp (toàn bộ lớp); còn với phương thức thực thể, self sẽ trỏ đến một thực thể đã được khởi tạo của lớp dưới dạng một đối tượng.
- Tham số thứ hai (**op**) là “selector của phương thức xử lý thông điệp”. Nói đơn giản hơn, đây chỉ là **tên của phương thức.**
- Các tham số còn lại là mọi **giá trị mà phương thức yêu cầu** (op).

Xem cách **lấy thông tin này dễ dàng bằng `lldb` trên ARM64** tại trang này:


{{#ref}}
arm64-basic-assembly.md
{{#endref}}

x64:

| **Đối số**          | **Thanh ghi**                                                    | **(dành cho) objc_msgSend**                            |
| ------------------- | --------------------------------------------------------------- | ------------------------------------------------------ |
| **Đối số thứ 1**    | **rdi**                                                         | **self: đối tượng mà phương thức được gọi trên đó**    |
| **Đối số thứ 2**    | **rsi**                                                         | **op: tên của phương thức**                            |
| **Đối số thứ 3**    | **rdx**                                                         | **đối số thứ 1 của phương thức**                       |
| **Đối số thứ 4**    | **rcx**                                                         | **đối số thứ 2 của phương thức**                       |
| **Đối số thứ 5**    | **r8**                                                          | **đối số thứ 3 của phương thức**                       |
| **Đối số thứ 6**    | **r9**                                                          | **đối số thứ 4 của phương thức**                       |
| **Đối số thứ 7 trở đi** | <p><strong>rsp+</strong><br><strong>(trên ngăn xếp)</strong></p> | **đối số thứ 5 trở đi của phương thức**                |

### <span class="translation-source-anchor" id="dump-objectivec-metadata"></span>Trích xuất metadata Objective-C

### Dynadump

[**Dynadump**](https://github.com/DerekSelander/dynadump) là một công cụ class-dump các tệp nhị phân Objective-C. GitHub ghi rằng công cụ này dành cho dylib, nhưng nó cũng hoạt động với các tệp thực thi.

```bash
./dynadump dump /path/to/bin
```

Tại thời điểm viết bài, đây **hiện là công cụ hoạt động tốt nhất**.

#### <span class="translation-source-anchor" id="regular-tools"></span>Công cụ thông thường

```bash
nm --dyldinfo-only /path/to/bin
otool -ov /path/to/bin
objdump --macho --objc-meta-data /path/to/bin
```

#### class-dump

[**class-dump**](https://github.com/nygard/class-dump/) là công cụ gốc tạo các khai báo cho các lớp, category và protocol trong mã được định dạng theo Objective-C.

Công cụ này đã cũ và không còn được duy trì, vì vậy có thể nó sẽ không hoạt động đúng cách.

#### ICDump

[**iCDump**](https://github.com/romainthomas/iCDump) là công cụ dump lớp Objective-C hiện đại và đa nền tảng. So với các công cụ hiện có, iCDump có thể chạy độc lập với hệ sinh thái Apple và cung cấp các liên kết Python.

```python
import icdump
metadata = icdump.objc.parse("/path/to/bin")

print(metadata.to_decl())
```

## <span class="translation-source-anchor" id="phân-tích-swift-tĩnh"></span><span class="translation-source-anchor" id="static-swift-analysis"></span>Phân tích tĩnh Swift

Với các binary Swift, do có khả năng tương thích với Objective-C, đôi khi bạn có thể trích xuất các khai báo bằng [class-dump](https://github.com/nygard/class-dump/) nhưng không phải lúc nào cũng được.

Với các dòng lệnh **`jtool -l`** hoặc **`otool -l`**, bạn có thể tìm thấy một số section bắt đầu bằng tiền tố **`__swift5`**:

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

Bạn có thể tìm thêm thông tin về [**thông tin được lưu trữ trong các phần này trong bài đăng blog này**](https://knight.sc/reverse%20engineering/2019/07/17/swift-metadata.html).<sup>[[5]](#references)</sup>

Ngoài ra, **các tệp nhị phân Swift có thể chứa symbols** (ví dụ: các thư viện cần lưu trữ symbols để có thể gọi các hàm của chúng). **Các symbols thường chứa thông tin về tên hàm** và thuộc tính theo cách rất khó đọc, vì vậy chúng rất hữu ích và có các "**demanglers"** có thể khôi phục tên gốc:

```bash
# Ghidra plugin
https://github.com/ghidraninja/ghidra_scripts/blob/master/swift_demangler.py

# Swift cli
swift demangle
```

## <span class="translation-source-anchor" id="dynamic-analysis"></span>Phân tích động

> [!WARNING]
> **Đừng mặc định tắt SIP như một bước gỡ lỗi.** Có thể gỡ lỗi các bản dựng phát triển có `com.apple.security.get-task-allow` khi SIP đang bật. Kiểm tra mục tiêu bằng `codesign -d --entitlements :- /path/to/binary` trước khi thử LLDB. Chỉ riêng quyền debugger không cấp quyền truy cập vào các mục tiêu được SIP bảo vệ.<sup>[[15]](#references)</sup>
>
> Ứng dụng được phân phối có hardened runtime thường không có `get-task-allow` và chặn việc đính kèm. Nếu có thể, hãy dùng bản dựng gỡ lỗi do nhà phát triển cung cấp; việc ký lại một bản sao dùng một lần có thể làm thay đổi hành vi đang được kiểm tra. Nếu một mục tiêu được bảo vệ yêu cầu tắt SIP, hãy dùng máy kiểm thử chuyên dụng hoặc máy ảo thay vì máy mà bạn phụ thuộc vào.<sup>[[16]](#references)</sup>
>
> Hướng dẫn trước đây dành cho một mục tiêu được bảo vệ trong môi trường kiểm thử cô lập liệt kê các phương án thay thế sau:
>
> Lưu ý rằng để gỡ lỗi các tệp nhị phân, cần tắt SIP (`csrutil disable` hoặc `csrutil enable --without debug`), hoặc sao chép các tệp nhị phân vào một thư mục tạm thời rồi xóa chữ ký bằng `codesign --remove-signature <binary-path>`, hoặc cho phép gỡ lỗi tệp nhị phân (bạn có thể dùng [tập lệnh này](https://gist.github.com/carlospolop/a66b8d72bb8f43913c4b5ae45672578b))
>
> Đây không phải là yêu cầu chung đối với SIP: hãy ưu tiên dùng bản dựng gỡ lỗi, đồng thời lưu ý rằng việc sao chép hoặc thay đổi chữ ký có thể làm thay đổi hành vi đang được kiểm tra.

> [!WARNING]
> Lưu ý rằng để **instrument các tệp nhị phân hệ thống** (chẳng hạn như `cloudconfigurationd`) trên macOS, **phải tắt SIP** (chỉ xóa chữ ký sẽ không có tác dụng).

### <span class="translation-source-anchor" id="apis"></span>API

macOS cung cấp một số API thú vị có thể cung cấp thông tin về các tiến trình:

- `proc_info`: Đây là API chính, cung cấp nhiều thông tin về từng tiến trình. Bạn cần có quyền root để lấy thông tin về các tiến trình khác, nhưng không cần quyền đặc biệt hay cổng mach.
- `libsysmon.dylib`: Cung cấp thông tin tiến trình thông qua các hàm XPC, nhưng bên gọi cần có quyền `com.apple.sysmond.client`.

### <span class="translation-source-anchor" id="stackshot--microstackshots"></span>Stackshot và microstackshot

**Chụp stack** là kỹ thuật dùng để ghi lại trạng thái của các tiến trình, bao gồm cả call stack của mọi luồng đang chạy. Kỹ thuật này đặc biệt hữu ích cho việc gỡ lỗi, phân tích hiệu năng và tìm hiểu hành vi của hệ thống tại một thời điểm cụ thể. Trên iOS và macOS, có thể thực hiện chụp stack bằng một số công cụ và phương pháp, chẳng hạn như các công cụ **`sample`** và **`spindump`**.

### Sysdiagnose

Công cụ này (`/usr/bini/ysdiagnose`) về cơ bản thu thập rất nhiều thông tin từ máy tính của bạn bằng cách thực thi hàng chục lệnh khác nhau như `ps`, `zprint`...

Công cụ này phải được chạy với quyền **root** và daemon `/usr/libexec/sysdiagnosed` có các quyền rất đáng chú ý như `com.apple.system-task-ports` và `get-task-allow`.

Tệp plist của nó nằm tại `/System/Library/LaunchDaemons/com.apple.sysdiagnose.plist`, khai báo 3 MachServices:

- `com.apple.sysdiagnose.CacheDelete`: Xóa các kho lưu trữ cũ trong /var/rmp
- `com.apple.sysdiagnose.kernel.ipc`: Cổng đặc biệt 23 (kernel)
- `com.apple.sysdiagnose.service.xpc`: Giao diện chế độ người dùng thông qua lớp Obj-C `Libsysdiagnose`. Có thể truyền ba đối số trong một dict (`compress`, `display`, `run`)

### <span class="translation-source-anchor" id="unified-logs"></span>Nhật ký thống nhất

macOS tạo ra lượng nhật ký phong phú, hữu ích khi phân tích hành vi của một ứng dụng.

Một số trường nhật ký chứa thẻ `<private>` để ẩn thông tin có thể nhận dạng người dùng hoặc thiết bị. Các hướng dẫn cũ đôi khi mô tả việc cài đặt chứng chỉ để hiển thị những trường này; hướng dẫn gỡ lỗi hiện tại thay vào đó sử dụng cấu hình profile có phạm vi rõ ràng với `Enable-Private-Data`, hoặc `OSLogPreferences` dành riêng cho từng ứng dụng; hành vi có thể khác nhau tùy subsystem và phiên bản macOS. Phần thảo luận cũ về chứng chỉ/profile được giữ lại trong tài liệu tham khảo. <sup>[[8]](#references)</sup><sup>[[9]](#references)</sup>

### Hopper

#### <span class="translation-source-anchor" id="left-panel"></span>Bảng bên trái

Trong bảng bên trái của Hopper, bạn có thể xem các symbol (**Labels**) của tệp nhị phân, danh sách các thủ tục và hàm (**Proc**) cùng các chuỗi (**Str**). Đây không phải là tất cả các chuỗi mà là những chuỗi được định nghĩa trong một số phần của tệp Mac-O (chẳng hạn như _cstring hoặc_ `objc_methname`).

#### <span class="translation-source-anchor" id="middle-panel"></span>Bảng giữa

Trong bảng giữa, bạn có thể xem **mã đã disassemble**. Bạn có thể xem mã disassemble ở dạng **thô**, dạng **đồ thị**, dạng **decompile** và dạng **nhị phân** bằng cách nhấp vào biểu tượng tương ứng:

<figure><img src="../../../images/image (343).png" alt=""><figcaption></figcaption></figure>

Khi nhấp chuột phải vào một đối tượng mã, bạn có thể xem **các tham chiếu đến/từ đối tượng đó** hoặc thậm chí đổi tên đối tượng (tính năng này không hoạt động trong mã giả đã decompile):

<figure><img src="../../../images/image (1117).png" alt=""><figcaption></figcaption></figure>

Ngoài ra, bạn có thể **viết lệnh python ở phần dưới của bảng giữa**.

#### <span class="translation-source-anchor" id="right-panel"></span>Bảng bên phải

Trong bảng bên phải, bạn có thể xem những thông tin hữu ích như **lịch sử điều hướng** (để biết bạn đã đến tình trạng hiện tại như thế nào), **đồ thị lời gọi** cho biết tất cả **các hàm gọi hàm này** và tất cả các hàm mà **hàm này gọi**, cùng thông tin về **biến cục bộ**.

### dtrace

Công cụ này cho phép người dùng truy cập các ứng dụng ở **cấp độ rất thấp**, đồng thời cung cấp cách để người dùng **trace** **các chương trình** và thậm chí thay đổi luồng thực thi của chúng. Dtrace sử dụng các **probe** được **đặt khắp kernel** tại những vị trí như đầu và cuối của các system call.

DTrace sử dụng hàm **`dtrace_probe_create`** để tạo một probe cho mỗi system call. Các probe này có thể được kích hoạt tại **điểm vào và điểm thoát của từng system call**. Tương tác với DTrace diễn ra thông qua /dev/dtrace, chỉ người dùng root mới có thể truy cập.<sup>[[1]](#references)</sup>

> [!TIP]
> Để bật Dtrace mà không tắt hoàn toàn tính năng bảo vệ SIP, bạn có thể thực thi lệnh sau trong chế độ khôi phục: `csrutil enable --without dtrace`
>
> Bạn cũng có thể dùng **`dtrace`** hoặc **`dtruss`** với các tệp nhị phân **do bạn biên dịch**.

Có thể lấy danh sách các probe dtrace hiện có bằng lệnh sau:

```bash
dtrace -l | head
   ID   PROVIDER            MODULE                          FUNCTION NAME
    1     dtrace                                                     BEGIN
    2     dtrace                                                     END
    3     dtrace                                                     ERROR
   43    profile                                                     profile-97
   44    profile                                                     profile-199
```

Tên probe gồm bốn phần: provider, module, function và name (`fbt:mach_kernel:ptrace:entry`). Nếu bạn không chỉ định một phần nào đó của tên, Dtrace sẽ coi phần đó là ký tự đại diện.

Để cấu hình DTrace kích hoạt các probe và chỉ định những hành động cần thực hiện khi chúng được kích hoạt, chúng ta cần sử dụng ngôn ngữ D.

Bạn có thể tìm thấy phần giải thích chi tiết hơn và nhiều ví dụ hơn tại [https://illumos.org/books/dtrace/chp-intro.html](https://illumos.org/books/dtrace/chp-intro.html)

#### <span class="translation-source-anchor" id="examples"></span>Ví dụ

Chạy `man -k dtrace` để liệt kê **các script DTrace hiện có**. Ví dụ: `sudo dtruss -n binary`

- Trực tiếp trên dòng lệnh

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

Đây là một tiện ích theo dõi kernel. Có thể tìm thấy các mã được tài liệu hóa trong **`/usr/share/misc/trace.codes`**.

Các công cụ như `latency`, `sc_usage`, `fs_usage` và `trace` sử dụng tiện ích này bên trong.

Để giao tiếp với `kdebug`, người ta dùng `sysctl` thông qua namespace `kern.kdebug`; các MIB cần dùng có thể tìm thấy trong `sys/sysctl.h`, với các hàm được triển khai trong `bsd/kern/kdebug.c`.

Để tương tác với kdebug bằng một client tùy chỉnh, các bước thường là:

- Xóa các thiết lập hiện có bằng KERN_KDSETREMOVE
- Thiết lập trace bằng KERN_KDSETBUF và KERN_KDSETUP
- Dùng KERN_KDGETBUF để lấy số lượng mục trong bộ đệm
- Lấy client của chính mình ra khỏi trace bằng KERN_KDPINDEX
- Bật tính năng theo dõi bằng KERN_KDENABLE
- Đọc bộ đệm bằng cách gọi KERN_KDREADTR
- Để ghép từng thread với process tương ứng, gọi KERN_KDTHRMAP.

Để lấy thông tin này, có thể dùng công cụ của Apple **`trace`** hoặc công cụ tùy chỉnh [kDebugView (kdv)](https://newosxbook.com/tools/kdv.html)**.**

**Lưu ý rằng Kdebug chỉ khả dụng cho 1 khách hàng tại một thời điểm.** Vì vậy, mỗi lần chỉ có thể chạy một công cụ sử dụng k-debug.

### ktrace

Các API `ktrace_*` đến từ `libktrace.dylib`, thư viện này bao bọc các API của `Kdebug`. Sau đó, client chỉ cần gọi `ktrace_session_create` và `ktrace_events_[single/class]` để thiết lập callback trên các mã cụ thể rồi khởi chạy bằng `ktrace_start`.

Bạn có thể sử dụng công cụ này ngay cả khi **SIP đang được kích hoạt**

Bạn có thể dùng tiện ích `ktrace` làm client:

```bash
ktrace trace -s -S -t c -c ls | grep "ls("
```

Hoặc `tailspin`.

### kperf

Công cụ này được dùng để lập hồ sơ ở cấp kernel và được xây dựng bằng các điểm gọi `Kdebug`.

Về cơ bản, biến toàn cục `kernel_debug_active` được kiểm tra; nếu được đặt, nó sẽ gọi `kperf_kdebug_handler` với mã `Kdebug` và địa chỉ của khung kernel đang gọi. Nếu mã `Kdebug` khớp với một mã đã chọn, nó sẽ nhận các “hành động” được cấu hình dưới dạng bitmap (xem `osfmk/kperf/action.h` để biết các tùy chọn).

Kperf cũng có một bảng MIB sysctl: (với quyền root) `sysctl kperf`. Có thể tìm thấy mã này trong `osfmk/kperf/kperfbsd.c`.

Ngoài ra, một tập hợp con chức năng của Kperf nằm trong `kpc`, công cụ cung cấp thông tin về các bộ đếm hiệu năng của máy.

### ProcessMonitor

[**ProcessMonitor**](https://objective-see.com/products/utilities.html#ProcessMonitor) là một công cụ rất hữu ích để kiểm tra các hành động liên quan đến tiến trình mà một tiến trình đang thực hiện (ví dụ: giám sát các tiến trình mới mà một tiến trình tạo ra).

### SpriteTree

[**SpriteTree**](https://themittenmac.com/tools/) là một công cụ in ra các mối quan hệ giữa các tiến trình.\
Bạn cần giám sát máy Mac của mình bằng một lệnh như **`sudo eslogger fork exec rename create > cap.json`** (Terminal khởi chạy lệnh này cần có FDA). Sau đó, bạn có thể tải tệp json vào công cụ này để xem tất cả các mối quan hệ:

<figure><img src="../../../images/image (1182).png" alt="" width="375"><figcaption></figcaption></figure>

### FileMonitor

[**FileMonitor**](https://objective-see.com/products/utilities.html#FileMonitor) giám sát các sự kiện tệp như tạo, sửa đổi và xóa.

### Crescendo

[**Crescendo**](https://github.com/SuprHackerSteve/Crescendo) là một công cụ GUI có giao diện và cảm giác sử dụng mà người dùng Windows có thể biết đến từ _Procmon_ của Microsoft Sysinternals. Công cụ này cho phép bắt đầu và dừng ghi lại nhiều loại sự kiện khác nhau, lọc các sự kiện này theo các danh mục như tệp, tiến trình, mạng, v.v., đồng thời cung cấp chức năng lưu các sự kiện đã ghi ở định dạng json.

### Apple Instruments

[**Apple Instruments**](https://developer.apple.com/library/archive/documentation/Performance/Conceptual/CellularBestPractices/Appendix/Appendix.html) là một phần trong bộ công cụ Developer của Xcode – được dùng để giám sát hiệu năng ứng dụng, xác định rò rỉ bộ nhớ và theo dõi hoạt động của hệ thống tệp.

![Crescendo - Apple Instruments: Apple Instruments là một phần trong bộ công cụ Developer của Xcode – được dùng để giám sát hiệu năng ứng dụng, xác định rò rỉ bộ nhớ và theo dõi hoạt động của hệ thống tệp](<../../../images/image (1138).png>)

### fs_usage

Cho phép theo dõi các hành động do tiến trình thực hiện:

```bash
fs_usage -w -f filesys ls #This tracks filesystem actions of proccess names containing ls
fs_usage -w -f network curl #This tracks network actions
```

### TaskExplorer

[**Taskexplorer**](https://objective-see.com/products/taskexplorer.html) hữu ích để xem các **thư viện** mà một tệp nhị phân sử dụng, các **tệp** mà nó đang dùng và các kết nối **mạng**.\
Nó cũng kiểm tra các tiến trình tệp nhị phân với **virustotal** và hiển thị thông tin về tệp nhị phân đó.

## PT_DENY_ATTACH <a href="#page-title" id="page-title"></a>

Trong [**bài đăng blog này**](https://knight.sc/debugging/2019/06/03/debugging-apple-binaries-that-use-pt-deny-attach.html), bạn có thể tìm thấy một ví dụ về cách **gỡ lỗi một daemon đang chạy** sử dụng **`PT_DENY_ATTACH`** để ngăn việc gỡ lỗi ngay cả khi SIP đã bị tắt.<sup>[[6]](#references)</sup>

`PT_DENY_ATTACH` là một yêu cầu `ptrace(2)` đặc thù của Darwin có giá trị **31** (`0x1f`); các đối số khác bị bỏ qua. Một tiến trình có thể gọi trực tiếp yêu cầu này mà không cần fork, để từ chối việc theo dõi sau đó của tiến trình cha.<sup>[[10]](#references)[[12]](#references)</sup>

```c
#include <sys/ptrace.h>

if (ptrace(PT_DENY_ATTACH, 0, 0, 0) == -1) {
    /* A debugger may already be present. */
}
```

### <span class="translation-source-anchor" id="xnu-state-and-call-ordering"></span>Trạng thái XNU và thứ tự gọi

Kết quả phụ thuộc vào yêu cầu `ptrace` nào đến XNU trước:<sup>[[11]](#references)[[12]](#references)</sup>

- **LLDB attach trước:** `debugserver` sử dụng `PT_ATTACHEXC`; XNU chuyển đổi yêu cầu này thành `PT_ATTACH`, thực hiện kiểm tra ủy quyền `KAUTH_PROCESS_CANTRACE` và đặt `P_LTRACED` trên tiến trình đích. Một yêu cầu `PT_DENY_ATTACH` tiếp theo sẽ thấy cờ đó và chấm dứt tiến trình đích bằng `W_EXITCODE(ENOTSUP, 0)`, thường được LLDB hiển thị dưới dạng trạng thái **45** (`0x2d`).
- **Tiến trình đích từ chối trước:** XNU đặt `P_LNOATTACH`. Một lần attach sau đó bị từ chối bởi quá trình kiểm tra ủy quyền theo dõi tiến trình; đường xử lý lỗi attach thấy `P_LNOATTACH` và gửi `SIGSEGV` đến tiến trình đang attach, điều này có thể hiển thị trong LLDB dưới dạng mất kết nối `debugserver`.

Để phân biệt các đường xử lý này, hãy bật ghi nhật ký `debugserver` trước khi khởi chạy hoặc attach, rồi kiểm tra các yêu cầu `ptrace` của nó:<sup>[[12]](#references)</sup>

```bash
export LLDB_DEBUGSERVER_LOG_FILE=./debugserver.log
lldb ./target                 # or: lldb -p <pid>
grep ptrace ./debugserver.log
```

### <span class="translation-source-anchor" id="nhận-diện-tĩnh-và-bypass-trên-arm64"></span><span class="translation-source-anchor" id="arm64-static-identification-and-bypass"></span>Nhận diện tĩnh và vô hiệu hóa trên ARM64

Đối với Mach-O ARM64 không bị làm rối mã, hãy tìm stub của `_ptrace` được nhập và kiểm tra các vị trí gọi. Đối số nguyên đầu tiên được truyền qua `w0`, vì vậy chuỗi lệnh này cho thấy trực tiếp yêu cầu chống gỡ lỗi. Việc không có import này không phải là bằng chứng kết luận, vì mã có thể phân giải `ptrace` một cách động. `_sysctl` được nhập cũng có thể cho thấy có các kiểm tra chống gỡ lỗi, dù hàm này cũng có thể được phân giải động.<sup>[[7]](#references)[[10]](#references)[[12]](#references)</sup>

```armasm
movz    w0, #0x1f            ; PT_DENY_ATTACH
bl      imp___stubs__ptrace
```

Trong mẫu được minh họa, việc vá giá trị immediate từ `0x1f` thành `0x0` sẽ đổi yêu cầu thành `PT_TRACE_ME` và cho phép chương trình tiếp tục chạy trong LLDB. Đây là một **cách bypass chỉ áp dụng cho mẫu cụ thể**, không phải một thao tác no-op tổng quát: hãy kiểm tra các bước kiểm tra giá trị trả về và luồng điều khiển của hàm gọi trước khi quyết định đổi yêu cầu, bỏ qua lời gọi hay buộc trả về thành công.<sup>[[10]](#references)[[12]](#references)</sup>

```armasm
movz    w0, #0x0             ; PT_TRACE_ME
bl      imp___stubs__ptrace
```

### lldb

**lldb** là **công cụ gỡ lỗi** **trên thực tế** dành cho các binary **macOS**.

```bash
lldb ./malware.bin
lldb -p 1122
lldb -n malware.bin
lldb -n malware.bin --waitfor
```

Bạn có thể đặt kiểu Intel khi sử dụng lldb bằng cách tạo một tệp có tên **`.lldbinit`** trong thư mục home của bạn với dòng sau:

```bash
settings set target.x86-disassembly-flavor intel
```

> [!WARNING]
> Trong lldb, kết xuất một tiến trình bằng `process save-core`

<table data-header-hidden>
<thead><tr><th width="225"></th><th></th></tr></thead>
<tbody>
<tr><td><strong>(lldb) Lệnh</strong></td><td><strong>Mô tả</strong></td></tr>
<tr><td><strong>run (r)</strong></td><td>Bắt đầu thực thi. Tiến trình sẽ tiếp tục cho đến khi gặp điểm dừng hoặc kết thúc.</td></tr>
<tr><td><strong>process launch --stop-at-entry</strong></td><td>Bắt đầu thực thi và dừng tại điểm vào.</td></tr>
<tr><td><strong>continue (c)</strong></td><td>Tiếp tục thực thi tiến trình đang được gỡ lỗi.</td></tr>
<tr><td><strong>nexti (n / ni)</strong></td><td>Thực thi lệnh kế tiếp. Lệnh này bỏ qua các lệnh gọi hàm.</td></tr>
<tr><td><strong>stepi (s / si)</strong></td><td>Thực thi lệnh kế tiếp. Không giống lệnh <code>nexti</code>, lệnh này bước vào các lệnh gọi hàm.</td></tr>
<tr><td><strong>finish (f)</strong></td><td>Thực thi các lệnh còn lại trong hàm (khung) hiện tại, quay về và dừng lại.</td></tr>
<tr><td><strong>control + c</strong></td><td>Tạm dừng thực thi. Nếu tiến trình đã được chạy (<code>r</code>) hoặc tiếp tục (<code>c</code>), lệnh này sẽ khiến tiến trình dừng tại vị trí nó đang thực thi.</td></tr>
<tr><td><strong>breakpoint (b)</strong></td><td>
<p><code>b main</code> # Bất kỳ hàm nào có tên main</p>
<p><code>b &lt;binname&gt;`main</code> # Hàm main của binary</p>
<p><code>b set -n main --shlib &lt;lib_name&gt;</code> # Hàm main của binary được chỉ định</p>
<p><code>breakpoint set -r '\[NSFileManager .*\]$'</code> # Bất kỳ phương thức NSFileManager nào</p>
<p><code>breakpoint set -r '\[NSFileManager contentsOfDirectoryAtPath:.*\]$'</code></p>
<p><code>break set -r . -s libobjc.A.dylib</code> # Đặt điểm dừng trong tất cả các hàm của thư viện đó</p>
<p><code>b -a 0x0000000100004bd9</code></p>
<p><code>br l</code> # Danh sách điểm dừng</p>
<p><code>br e/dis &lt;num&gt;</code> # Bật/tắt điểm dừng</p>
<p><code>breakpoint delete &lt;num&gt;</code></p>
</td></tr>
<tr><td><strong>help</strong></td><td>
<p><code>help breakpoint</code> # Xem trợ giúp về lệnh breakpoint</p>
<p><code>help memory write</code> # Xem trợ giúp về cách ghi vào bộ nhớ</p>
</td></tr>
<tr><td><strong>reg</strong></td><td>
<p><code>reg read</code></p>
<p><code>reg read $rax</code></p>
<p><code>reg read $rax --format &lt;<a href="https://lldb.llvm.org/use/variable.html#type-format">format</a>&gt;</code></p>
<p><code>reg write $rip 0x100035cc0</code></p>
</td></tr>
<tr><td><strong>x/s &lt;register/memory address&gt;</strong></td><td>Hiển thị bộ nhớ dưới dạng chuỗi kết thúc bằng null.</td></tr>
<tr><td><strong>x/i &lt;register/memory address&gt;</strong></td><td>Hiển thị bộ nhớ dưới dạng lệnh assembly.</td></tr>
<tr><td><strong>x/b &lt;register/memory address&gt;</strong></td><td>Hiển thị bộ nhớ dưới dạng một byte.</td></tr>
<tr><td><strong>print object (po)</strong></td><td>
<p>Lệnh này in ra đối tượng được tham chiếu bởi tham số.</p>
<p><code>po $raw</code></p>
<p><code>{</code></p>
<p><code>dnsChanger = {</code></p>
<p><code>"affiliate" = "";</code></p>
<p><code>"blacklist_dns" = ();</code></p>
<p>Hầu hết API hoặc phương thức Objective-C của Apple đều trả về đối tượng, vì vậy nên hiển thị chúng bằng lệnh “print object” (<code>po</code>). Nếu <code>po</code> không tạo ra kết quả có ý nghĩa, hãy dùng <code>x/b</code>.</p>
</td></tr>
<tr><td><strong>memory</strong></td><td>
<code>memory read 0x000....</code><br>
<code>memory read $x0+0xf2a</code><br>
<code>memory write 0x100600000 -s 4 0x41414141</code> # Ghi AAAA tại địa chỉ đó<br>
<code>memory write -f s $rip+0x11f+7 "AAAA"</code> # Ghi AAAA tại địa chỉ đó
</td></tr>
<tr><td><strong>disassembly</strong></td><td>
<p><code>dis</code> # Giải mã ngược hàm hiện tại</p>
<p><code>dis -n &lt;funcname&gt;</code> # Giải mã ngược một hàm</p>
<p><code>dis -n &lt;funcname&gt; -b &lt;basename&gt;</code> # Giải mã ngược một hàm<br>
<code>dis -c 6</code> # Giải mã ngược sáu dòng<br>
<code>dis -c 0x100003764 -e 0x100003768</code> # Giải mã ngược từ địa chỉ này đến địa chỉ kia<br>
<code>dis -p -c 4</code> # Bắt đầu giải mã ngược tại địa chỉ hiện tại</p>
</td></tr>
<tr><td><strong>parray</strong></td><td><code>parray 3 (char **)$x1</code> # Kiểm tra một mảng gồm ba thành phần trong thanh ghi <code>x1</code></td></tr>
<tr><td><strong>image dump sections</strong></td><td>In bản đồ bộ nhớ của tiến trình hiện tại.</td></tr>
<tr><td><strong>image dump symtab &lt;library&gt;</strong></td><td><code>image dump symtab CoreNLP</code> # Lấy địa chỉ của mọi ký hiệu từ CoreNLP</td></tr>
</tbody>
</table>

> [!TIP]
> Khi gọi hàm **`objc_sendMsg`**, thanh ghi **rsi** chứa **tên phương thức** dưới dạng chuỗi kết thúc bằng null (“C”). Để in tên này bằng lldb, hãy chạy:
>
> `(lldb) x/s $rsi: 0x1000f1576: "startMiningWithPort:password:coreCount:slowMemory:currency:"`
>
> `(lldb) print (char*)$rsi:`\
> `(char *) $1 = 0x00000001000f1576 "startMiningWithPort:password:coreCount:slowMemory:currency:"`
>
> `(lldb) reg read $rsi: rsi = 0x00000001000f1576 "startMiningWithPort:password:coreCount:slowMemory:currency:"`

### <span class="translation-source-anchor" id="chống-phân-tích-động"></span><span class="translation-source-anchor" id="anti-dynamic-analysis"></span>Phân tích chống phân tích động

#### <span class="translation-source-anchor" id="vm-detection"></span>Phát hiện VM

- Lệnh **`sysctl hw.model`** thường trả về mã định danh kiểu máy Mac trên phần cứng vật lý và có thể trả về giá trị khác trong VM.<sup>[[3]](#references)</sup>
- Một số malware thử thay đổi các giá trị **`hw.logicalcpu`** và **`hw.physicalcpu`** để phát hiện xem có phải đang chạy trong VM hay không.<sup>[[4]](#references)</sup>
- Trước khi giải nén giai đoạn tiếp theo, loader cũng có thể truy vấn `kern.hv_vmm_present` và `machdep.cpu.brand_string` qua `sysctl` để kiểm tra xem có đang chạy trong VM hay không. Các bước kiểm tra này bổ sung, chứ không thay thế, bước kiểm tra trình gỡ lỗi được gắn vào như mô tả bên dưới.<sup>[[20]](#references)</sup>
- Một số malware cũng có thể **phát hiện** máy đang chạy **VMware** dựa trên địa chỉ MAC (00:50:56).
- Cũng có thể **kiểm tra xem một tiến trình có đang bị gỡ lỗi hay không** bằng đoạn mã đơn giản như sau:
  - `if(P_TRACED == (info.kp_proc.p_flag & P_TRACED)){ //process being debugged }`
- Tiến trình cũng có thể gọi system call `ptrace` với cờ `PT_DENY_ATTACH`. Điều này ngăn trình gỡ lỗi gắn vào và theo dõi tiến trình. Xem [phần PT_DENY_ATTACH](#page-title) để biết về hành vi phụ thuộc vào thứ tự của XNU, việc ghi log của `debugserver` và quy trình vá ARM64.<sup>[[7]](#references)[[12]](#references)</sup>
- Tiến trình cũng có thể gọi system call **`ptrace`** với cờ **`PT_DENY_ATTACH`**. Xem [phần PT_DENY_ATTACH](#page-title) để biết về hành vi phụ thuộc vào thứ tự của XNU, việc ghi log của `debugserver` và quy trình vá ARM64.<sup>[[7]](#references)[[12]](#references)</sup>
  - Bạn có thể kiểm tra xem hàm **`sysctl`** hoặc **`ptrace`** có được **import** hay không (nhưng malware có thể import hàm đó một cách động)
  - Như được đề cập trong bài viết này, “[Đánh bại các kỹ thuật chống gỡ lỗi: các biến thể ptrace trên macOS](https://alexomara.com/blog/defeating-anti-debug-techniques-macos-ptrace-variants/)” :<sup>[[7]](#references)</sup>\
    “_Thông báo Process # exited with **status = 45 (0x0000002d)** thường là dấu hiệu cho thấy mục tiêu gỡ lỗi đang sử dụng **PT_DENY_ATTACH**_”
#### <span class="translation-source-anchor" id="chuyển-giao-process-bằng-fork"></span><span class="translation-source-anchor" id="fork-process-handoff"></span>Bàn giao tiến trình `fork()`

Một tiến trình có thể né trình gỡ lỗi vẫn đang gắn với PID ban đầu bằng cách gọi `fork()` gần thời điểm khởi chạy, kết thúc tiến trình cha (`fork()` trả về PID con dương) và chỉ tiếp tục logic được bảo vệ trong tiến trình con (`fork()` trả về `0`). Việc phân giải `fork` bằng `dlsym(RTLD_DEFAULT, "fork")` cũng loại bỏ vị trí gọi `_fork` trực tiếp, nhưng đây chỉ là một trở ngại chống phân tích: chuỗi tên ký hiệu và luồng dữ liệu phân giải động vẫn hiển thị trong binary Mach-O.<sup>[[13]](#references)[[14]](#references)</sup>

Trên arm64, hãy phát hiện mẫu này bằng cách lần theo luồng dữ liệu thay vì các địa chỉ cố định: hai đối số đầu tiên của `dlsym` được truyền trong `x0` và `x1`, `RTLD_DEFAULT` có thể xuất hiện dưới dạng `-2` (ví dụ: `movn x0, #1`), và một cặp `adrp`/`add` thường dùng để tạo địa chỉ của chuỗi `"fork"`. Sau lệnh `bl` gọi stub `dlsym`, hãy lần theo con trỏ trả về từ `x0` qua bước kiểm tra null và thao tác lưu trữ đến lệnh `blr` gián tiếp về sau. Tiếp theo, lần theo kết quả `fork()` trong `w0`: giá trị không sẽ chuyển sang luồng tiếp tục của tiến trình con, trong khi các giá trị dương và `-1` sẽ chuyển sang đường đi của tiến trình cha/lỗi.<sup>[[13]](#references)[[14]](#references)</sup>

Một cách bypass tĩnh là ngăn lời gọi gián tiếp và buộc bước kiểm tra kết quả hiện có đi theo đường của tiến trình con. Ví dụ, nếu trình biên dịch tạo ra chuỗi lệnh bên dưới, hãy vá `blr` và lệnh lưu kết quả thành `nop`, cung cấp kết quả không giả lập và giữ nguyên logic so sánh/nhánh. Khi đó, ứng dụng sẽ tiếp tục chạy dưới PID ban đầu mà không tạo tiến trình con; cần điều chỉnh các thanh ghi lệnh và đích nhánh cho phù hợp với bản dựng đang phân tích.<sup>[[13]](#references)[[14]](#references)</sup>

```armasm
ldr  x8, [sp, #0x10]
nop                              ; patched blr x8
nop                              ; patched str w0, [sp, #0xc]
mov  w8, #0                      ; patched ldr w8, [sp, #0xc]
subs w8, w8, #0
cset w8, eq
tbnz w8, #0, child_continuation
```

## <span class="translation-source-anchor" id="core-dumps"></span>Kết xuất lõi

Kết xuất lõi được tạo nếu:

- sysctl `kern.coredump` được đặt thành 1 (mặc định)
- Nếu tiến trình không phải là suid/sgid hoặc `kern.sugid_coredump` là 1 (mặc định là 0)
- Giới hạn `AS_CORE` cho phép thao tác này. Có thể ngăn việc tạo kết xuất lõi bằng cách gọi `ulimit -c 0` và bật lại chúng bằng `ulimit -c unlimited`.

Trong những trường hợp đó, kết xuất lõi được tạo theo sysctl `kern.corefile` và thường được lưu trong `/cores/core/.%P`.

## Fuzzing

### [ReportCrash](https://ss64.com/osx/reportcrash.html)

ReportCrash **phân tích các tiến trình gặp sự cố và lưu báo cáo sự cố vào đĩa**. Báo cáo sự cố chứa thông tin có thể **giúp nhà phát triển chẩn đoán** nguyên nhân gây ra sự cố.\
Đối với các ứng dụng và tiến trình khác **chạy trong ngữ cảnh launchd của từng người dùng**, ReportCrash chạy dưới dạng LaunchAgent và lưu báo cáo sự cố trong `~/Library/Logs/DiagnosticReports/` của người dùng\
Đối với daemon, các tiến trình khác **chạy trong ngữ cảnh launchd của hệ thống** và các tiến trình có đặc quyền khác, ReportCrash chạy dưới dạng LaunchDaemon và lưu báo cáo sự cố trong `/Library/Logs/DiagnosticReports` của hệ thống

Nếu bạn lo ngại các báo cáo sự cố **được gửi đến Apple**, bạn có thể tắt chúng. Nếu không, báo cáo sự cố có thể hữu ích để **tìm hiểu cách máy chủ gặp sự cố**.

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

- systemsetup -setsleep Never
- pmset, Tùy chọn hệ thống
- [KeepingYouAwake](https://github.com/newmarcel/KeepingYouAwake)

#### <span class="translation-source-anchor" id="ssh-disconnect"></span>Ngắt kết nối SSH

Nếu bạn đang fuzzing qua kết nối SSH, điều quan trọng là phải đảm bảo phiên không bị ngắt. Vì vậy, hãy thay đổi tệp sshd_config như sau:

- TCPKeepAlive Yes
- ClientAliveInterval 0
- ClientAliveCountMax 0

```bash
sudo launchctl unload /System/Library/LaunchDaemons/ssh.plist
sudo launchctl load -w /System/Library/LaunchDaemons/ssh.plist
```

### <span class="translation-source-anchor" id="bộ-xử-lý-nội-bộ"></span><span class="translation-source-anchor" id="internal-handlers"></span>Trình xử lý nội bộ

**Hãy xem trang sau** để tìm hiểu cách xác định ứng dụng nào chịu trách nhiệm **xử lý lược đồ hoặc giao thức được chỉ định:**


{{#ref}}
../macos-file-extension-apps.md
{{#endref}}

### <span class="translation-source-anchor" id="enumerating-network-processes"></span>Liệt kê các tiến trình mạng

Điều này hữu ích để tìm các tiến trình đang quản lý dữ liệu mạng:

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

### <span class="translation-source-anchor" id="stateful-mach-ipc-fuzzing"></span>Fuzzing Mach IPC có trạng thái

Các dịch vụ Mach do daemon có đặc quyền cung cấp là mục tiêu fuzzing hữu ích khi một client không có đặc quyền hoặc bị sandbox có thể lấy được quyền gửi. Bắt đầu từ mục `MachServices` trong launchd của daemon và dùng [quy trình phân tích MIG](../macos-proces-abuse/macos-ipc-inter-process-communication/macos-mig-mach-interface-generator.md) để ánh xạ ID thông điệp tới các trình xử lý. Trước khi thay đổi byte, hãy đặt breakpoint tại routine máy chủ MIG trong khi một client thông thường sử dụng dịch vụ, rồi lưu các thông điệp yêu cầu hợp lệ làm đầu vào seed. Giữ nguyên các trường header bắt buộc, kích thước thông điệp và bố cục descriptor để các thay đổi đến được trình xử lý thay vì bị từ chối ngay trong quá trình dispatch.<sup>[[17]](#references)</sup>

Nhiều trình xử lý phụ thuộc vào các lệnh gọi trước đó. Hãy để harness khởi tạo trạng thái dịch vụ, sau đó xử lý mỗi đầu vào fuzz thành một chuỗi **thao tác cùng đối số**: gửi các yêu cầu thiết lập (chẳng hạn như mở hoặc tạo), giữ lại các định danh được trả về và dùng chúng trong các yêu cầu sau. Cách này cho phép phản hồi độ phủ khám phá các chuyển trạng thái thay vì liên tục vướng vào bước kiểm tra đối tượng chưa được khởi tạo.<sup>[[17]](#references)</sup>

Đối với mục tiêu mã nguồn đóng, có thể dùng Jackalope/TinyInst để instrument một harness chạy trong tiến trình và gọi routine dispatch MIG. [Harness CoreAudioFuzz](https://github.com/googleprojectzero/p0tools/tree/master/CoreAudioFuzz) là một triển khai cụ thể, không phải harness có thể dùng ngay cho các dịch vụ khác.<sup>[[17]](#references)[[18]](#references)[[19]](#references)</sup>

**Xác thực mọi sự cố crash qua đường IPC thực tế.** Harness dispatch trực tiếp bỏ qua bước xác thực thông điệp Mach của kernel và có thể tạo ra kết quả dương tính giả, đặc biệt khi nó cung cấp bộ nhớ ngoài luồng (OOL) hoặc descriptor cổng không hợp lệ. Hãy cấp phát bộ nhớ nền OOL hợp lệ trong harness, sau đó phát lại testcase đã rút gọn qua `mach_msg` từ một client có quyền truy cập dịch vụ ban đầu và xác minh rằng daemon vẫn crash.<sup>[[17]](#references)</sup>

### <span class="translation-source-anchor" id="fuzzers"></span>Fuzzer

#### [AFL++](https://github.com/AFLplusplus/AFLplusplus)

Hoạt động với các công cụ dòng lệnh

#### [Litefuzz](https://github.com/sec-tools/litefuzz)

Nó "**hoạt động ngay**" với nhiều công cụ GUI trên macOS. Một số ứng dụng có thêm yêu cầu, chẳng hạn như tên tệp duy nhất, phần mở rộng cụ thể hoặc đọc tệp từ container sandbox của chúng (`~/Library/Containers/com.apple.Safari/Data`).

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

### <span class="translation-source-anchor" id="thông-tin-bổ-sung-về-fuzzing-macos"></span><span class="translation-source-anchor" id="more-macos-fuzzing-information"></span>Thêm thông tin về fuzzing trên macOS

- [https://www.youtube.com/watch?v=T5xfL9tEg44](https://www.youtube.com/watch?v=T5xfL9tEg44) <sup>[[2]](#references)</sup>
- [https://github.com/bnagy/slides/blob/master/OSXScale.pdf](https://github.com/bnagy/slides/blob/master/OSXScale.pdf)
- [https://github.com/bnagy/francis/tree/master/exploitaben](https://github.com/bnagy/francis/tree/master/exploitaben)
- [https://github.com/ant4g0nist/crashwrangler](https://github.com/ant4g0nist/crashwrangler)

## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [Ứng phó sự cố OS X: Viết script và phân tích](https://www.amazon.com/OS-Incident-Response-Scripting-Analysis-ebook/dp/B01FHOHHVS)
- [2] [Jeremy Brown - Mùa hè của fuzz: macOS - Làng AppSec DEF CON 29](https://www.youtube.com/watch?v=T5xfL9tEg44)
- [3] [Nghệ thuật mã độc Mac, Tập I: Phân tích](https://taomm.org/)
- [4] [No Starch Press - Nghệ thuật mã độc Mac: Hướng dẫn phân tích phần mềm độc hại](https://nostarch.com/art-mac-malware)
- [5] [knight.sc - thông tin được lưu trữ trong các section này trong bài đăng blog](https://knight.sc/reverse%20engineering/2019/07/17/swift-metadata.html)
- [6] [knight.sc - Gỡ lỗi các binary của Apple sử dụng Pt Deny Attach](https://knight.sc/debugging/2019/06/03/debugging-apple-binaries-that-use-pt-deny-attach.html)
- [7] [alexomara.com - Vô hiệu hóa các kỹ thuật chống gỡ lỗi: các biến thể ptrace trên macOS](https://alexomara.com/blog/defeating-anti-debug-techniques-macos-ptrace-variants)
- [8] [Diễn đàn Nhà phát triển Apple - log có cấu trúc của Xcode và `Enable-Private-Data`](https://developer.apple.com/forums/thread/738648)
- [9] [Super User - Hiển thị dữ liệu riêng tư trong unified log của macOS](https://superuser.com/questions/1532031/how-to-show-private-data-in-macos-unified-log)
- [10] [Các định nghĩa request của Apple XNU `ptrace.h`](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/ptrace.h)
- [11] [Triển khai `ptrace` của Apple XNU trong `mach_process.c`](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/mach_process.c)
- [12] [Reverse Society - Cơ chế bên trong của ptrace: Cách nó ngăn trình gỡ lỗi gắn vào](https://blog.reversesociety.co/blog/2024/anti-debugging-using-ptrace)
- [13] [tony-go/antidebug-examples - các ví dụ về fork](https://github.com/tony-go/antidebug-examples/tree/main/fork)
- [14] [Reverse Society - Kỹ thuật chống gỡ lỗi sử dụng dlsym và fork](https://blog.reversesociety.co/blog/2024/anti-debugging-detection-with-fork)
- [15] [Apple - Entitlement cho công cụ gỡ lỗi](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.security.cs.debugger)
- [16] [Diễn đàn Nhà phát triển Apple - Gỡ lỗi ứng dụng bên thứ ba được bảo vệ nghiêm ngặt](https://developer.apple.com/forums/thread/776503)
- [17] [Project Zero - Phá vỡ rào cản âm thanh Phần I: Fuzzing CoreAudio bằng Mach Messages](https://projectzero.google/2025/05/breaking-sound-barrier-part-i-fuzzing.html)
- [18] [Project Zero - Bộ harness CoreAudioFuzz](https://github.com/googleprojectzero/p0tools/tree/master/CoreAudioFuzz)
- [19] [Project Zero - Fuzzer Jackalope](https://github.com/googleprojectzero/Jackalope)
- [20] [Kaspersky Securelist - Phiên bản mới của trình đánh cắp dữ liệu MacSync trên macOS nhắm đến những người đam mê tiền mã hóa và nhà phát triển](https://securelist.com/macsync-new-version/121383/)

{{#include ../../../banners/hacktricks-training.md}}
