# macOS IOKit

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Thông tin cơ bản

I/O Kit là một **khuôn khổ trình điều khiển thiết bị** hướng đối tượng, mã nguồn mở trong nhân XNU, xử lý **các trình điều khiển thiết bị được tải động**. Nó cho phép bổ sung mã mô-đun vào nhân ngay khi cần, hỗ trợ nhiều loại phần cứng.

Các trình điều khiển IOKit về cơ bản sẽ **xuất các hàm từ nhân**. **Kiểu** tham số của các hàm này được **định nghĩa trước** và được xác thực. Hơn nữa, tương tự XPC, IOKit chỉ là một lớp khác **nằm trên các thông điệp Mach**.

**Mã nhân XNU của IOKit** được Apple công khai mã nguồn tại [https://github.com/apple-oss-distributions/xnu/tree/main/iokit](https://github.com/apple-oss-distributions/xnu/tree/main/iokit). Hơn nữa, các thành phần IOKit trong không gian người dùng cũng có mã nguồn mở [https://github.com/opensource-apple/IOKitUser](https://github.com/opensource-apple/IOKitUser).

Tuy nhiên, **không có trình điều khiển IOKit nào** có mã nguồn mở. Dù vậy, đôi khi một bản phát hành trình điều khiển có thể đi kèm các ký hiệu giúp việc gỡ lỗi dễ dàng hơn. Xem cách [**lấy phần mở rộng trình điều khiển từ chương trình cơ sở tại đây**](macos-kernel-extensions.md#download).

Nó được viết bằng **C++**. Bạn có thể lấy các ký hiệu C++ đã phân giải tên bằng:

```bash
# Get demangled symbols
nm -C com.apple.driver.AppleJPEGDriver

# Demangled symbols from stdin
c++filt
__ZN16IOUserClient202222dispatchExternalMethodEjP31IOExternalMethodArgumentsOpaquePK28IOExternalMethodDispatch2022mP8OSObjectPv
IOUserClient2022::dispatchExternalMethod(unsigned int, IOExternalMethodArgumentsOpaque*, IOExternalMethodDispatch2022 const*, unsigned long, OSObject*, void*)
```

> [!CAUTION]
> Các **hàm được IOKit cung cấp** có thể thực hiện **các bước kiểm tra bảo mật bổ sung** khi một ứng dụng khách gọi hàm, nhưng lưu ý rằng các ứng dụng thường bị **giới hạn** bởi **hộp cát** đối với những hàm IOKit mà chúng có thể tương tác.

## <span class="translation-source-anchor" id="drivers"></span>Trình điều khiển

Trong macOS, chúng nằm tại:

- **`/System/Library/Extensions`**
  - Các tệp KEXT được tích hợp trong hệ điều hành OS X.
- **`/Library/Extensions`**
  - Các tệp KEXT được cài đặt bởi phần mềm bên thứ ba

Trong iOS, chúng nằm tại:

- **`/System/Library/Extensions`**

```bash
#Use kextstat to print the loaded drivers
kextstat
Executing: /usr/bin/kmutil showloaded
No variant specified, falling back to release
Index Refs Address            Size       Wired      Name (Version) UUID <Linked Against>
    1  142 0                  0          0          com.apple.kpi.bsd (20.5.0) 52A1E876-863E-38E3-AC80-09BBAB13B752 <>
    2   11 0                  0          0          com.apple.kpi.dsep (20.5.0) 52A1E876-863E-38E3-AC80-09BBAB13B752 <>
    3  170 0                  0          0          com.apple.kpi.iokit (20.5.0) 52A1E876-863E-38E3-AC80-09BBAB13B752 <>
    4    0 0                  0          0          com.apple.kpi.kasan (20.5.0) 52A1E876-863E-38E3-AC80-09BBAB13B752 <>
    5  175 0                  0          0          com.apple.kpi.libkern (20.5.0) 52A1E876-863E-38E3-AC80-09BBAB13B752 <>
    6  154 0                  0          0          com.apple.kpi.mach (20.5.0) 52A1E876-863E-38E3-AC80-09BBAB13B752 <>
    7   88 0                  0          0          com.apple.kpi.private (20.5.0) 52A1E876-863E-38E3-AC80-09BBAB13B752 <>
    8  106 0                  0          0          com.apple.kpi.unsupported (20.5.0) 52A1E876-863E-38E3-AC80-09BBAB13B752 <>
    9    2 0xffffff8003317000 0xe000     0xe000     com.apple.kec.Libm (1) 6C1342CC-1D74-3D0F-BC43-97D5AD38200A <5>
   10   12 0xffffff8003544000 0x92000    0x92000    com.apple.kec.corecrypto (11.1) F5F1255F-6552-3CF4-A9DB-D60EFDEB4A9A <8 7 6 5 3 1>
```

Cho đến mục số 9, các trình điều khiển được liệt kê **được tải tại địa chỉ 0**. Điều này có nghĩa là chúng không phải là trình điều khiển thực sự mà là **một phần của nhân và không thể được gỡ tải**.

Để tìm các phần mở rộng cụ thể, bạn có thể dùng:

```bash
kextfind -bundle-id com.apple.iokit.IOReportFamily #Search by full bundle-id
kextfind -bundle-id -substring IOR #Search by substring in bundle-id
```

Để tải và gỡ tải phần mở rộng nhân, hãy dùng:

```bash
kextload com.apple.iokit.IOReportFamily
kextunload com.apple.iokit.IOReportFamily
```

## IORegistry

**IORegistry** là một phần thiết yếu của khuôn khổ IOKit trong macOS và iOS, đóng vai trò là cơ sở dữ liệu biểu diễn cấu hình và trạng thái phần cứng của hệ thống. Đây là một **tập hợp phân cấp các đối tượng đại diện cho toàn bộ phần cứng và trình điều khiển** được tải trên hệ thống, cùng mối quan hệ giữa chúng.

Bạn có thể dùng CLI **`ioreg`** để xem IORegistry từ bảng điều khiển (đặc biệt hữu ích trên iOS).

```bash
ioreg -l #List all
ioreg -w 0 #Not cut lines
ioreg -p <plane> #Check other plane
```

Bạn có thể tải **`IORegistryExplorer`** từ **Công cụ bổ sung Xcode** tại [**https://developer.apple.com/download/all/**](https://developer.apple.com/download/all/) và kiểm tra **IORegistry của macOS** thông qua giao diện **đồ họa** .

<figure><img src="../../../images/image (1167).png" alt="" width="563"><figcaption></figcaption></figure>

Trong IORegistryExplorer, "mặt phẳng" được dùng để sắp xếp và hiển thị mối quan hệ giữa các đối tượng khác nhau trong IORegistry. Mỗi mặt phẳng biểu thị một loại mối quan hệ cụ thể hoặc một chế độ xem riêng về cấu hình phần cứng và trình điều khiển của hệ thống. Dưới đây là một số plane phổ biến bạn có thể gặp trong IORegistryExplorer:

1. **IOService Plane**: Đây là plane tổng quát nhất, hiển thị các đối tượng dịch vụ đại diện cho driver và nub (kênh giao tiếp giữa các driver). Plane này cho thấy mối quan hệ provider-client giữa các đối tượng đó.
2. **IODeviceTree Plane**: Plane này thể hiện các kết nối vật lý giữa những thiết bị được gắn vào hệ thống. Plane này thường được dùng để trực quan hóa hệ thống phân cấp của các thiết bị kết nối qua những bus như USB hoặc PCI.
3. **IOPower Plane**: Hiển thị các đối tượng và mối quan hệ giữa chúng theo khía cạnh quản lý nguồn điện. Plane này có thể cho biết đối tượng nào đang ảnh hưởng đến trạng thái nguồn điện của đối tượng khác, hữu ích khi gỡ lỗi các vấn đề liên quan đến nguồn điện.
4. **IOUSB Plane**: Tập trung cụ thể vào các thiết bị USB và mối quan hệ giữa chúng, hiển thị hệ thống phân cấp của các hub USB và thiết bị được kết nối.
5. **IOAudio Plane**: Plane này dùng để biểu diễn các thiết bị âm thanh và mối quan hệ giữa chúng trong hệ thống.
6. ...

## <span class="translation-source-anchor" id="driver-comm-code-example"></span>Ví dụ mã giao tiếp với driver

Đoạn mã sau kết nối với dịch vụ IOKit `YourServiceNameHere` và gọi selector 0:

- Đầu tiên, đoạn mã gọi **`IOServiceMatching`** và **`IOServiceGetMatchingServices`** để lấy dịch vụ.
- Sau đó, đoạn mã thiết lập kết nối bằng cách gọi **`IOServiceOpen`**.
- Cuối cùng, đoạn mã gọi một hàm bằng **`IOConnectCallScalarMethod`** , chỉ định selector 0 (selector là số được gán cho hàm bạn muốn gọi).

<details>
<summary>Ví dụ về lời gọi từ không gian người dùng đến selector của driver</summary>

```objectivec
#import <Foundation/Foundation.h>
#import <IOKit/IOKitLib.h>

int main(int argc, const char * argv[]) {
    @autoreleasepool {
        // Get a reference to the service using its name
        CFMutableDictionaryRef matchingDict = IOServiceMatching("YourServiceNameHere");
        if (matchingDict == NULL) {
            NSLog(@"Failed to create matching dictionary");
            return -1;
        }

        // Obtain an iterator over all matching services
        io_iterator_t iter;
        kern_return_t kr = IOServiceGetMatchingServices(kIOMasterPortDefault, matchingDict, &iter);
        if (kr != KERN_SUCCESS) {
            NSLog(@"Failed to get matching services");
            return -1;
        }

        // Get a reference to the first service (assuming it exists)
        io_service_t service = IOIteratorNext(iter);
        if (!service) {
            NSLog(@"No matching service found");
            IOObjectRelease(iter);
            return -1;
        }

        // Open a connection to the service
        io_connect_t connect;
        kr = IOServiceOpen(service, mach_task_self(), 0, &connect);
        if (kr != KERN_SUCCESS) {
            NSLog(@"Failed to open service");
            IOObjectRelease(service);
            IOObjectRelease(iter);
            return -1;
        }

        // Call a method on the service
        // Assume the method has a selector of 0, and takes no arguments
        kr = IOConnectCallScalarMethod(connect, 0, NULL, 0, NULL, NULL);
        if (kr != KERN_SUCCESS) {
            NSLog(@"Failed to call method");
        }

        // Cleanup
        IOServiceClose(connect);
        IOObjectRelease(service);
        IOObjectRelease(iter);
    }
    return 0;
}
```

</details>

Có **những** hàm **`IOConnectCallScalarMethod`** có thể dùng để gọi các hàm IOKit, ngoài IOConnectCallScalarMethod, chẳng hạn như **`IOConnectCallMethod`**, **`IOConnectCallStructMethod`**...

## <span class="translation-source-anchor" id="reversing-driver-entrypoint"></span>Đảo ngược hàm entrypoint của driver

Bạn có thể lấy các tệp này, chẳng hạn từ [**ảnh firmware (ipsw)**](macos-kernel-extensions.md#download). Sau đó, tải tệp đó vào trình dịch ngược yêu thích của bạn.

Bạn có thể bắt đầu dịch ngược hàm **`externalMethod`** , vì đây là hàm của driver nhận lời gọi và gọi hàm phù hợp:

<figure><img src="../../../images/image (1168).png" alt="" width="315"><figcaption></figcaption></figure>

<figure><img src="../../../images/image (1169).png" alt=""><figcaption></figcaption></figure>

Lời gọi bị làm rối tên khó hiểu đó có nghĩa là:

```cpp
IOUserClient2022::dispatchExternalMethod(unsigned int, IOExternalMethodArgumentsOpaque*, IOExternalMethodDispatch2022 const*, unsigned long, OSObject*, void*)
```

Lưu ý rằng trong định nghĩa trước đó bị thiếu tham số **`self`** ; định nghĩa đúng sẽ là:

```cpp
IOUserClient2022::dispatchExternalMethod(self, unsigned int, IOExternalMethodArgumentsOpaque*, IOExternalMethodDispatch2022 const*, unsigned long, OSObject*, void*)
```

Thực ra, bạn có thể tìm thấy định nghĩa thực trong [https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/Kernel/IOUserClient.cpp#L6388](https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/Kernel/IOUserClient.cpp#L6388):

```cpp
IOUserClient2022::dispatchExternalMethod(uint32_t selector, IOExternalMethodArgumentsOpaque *arguments,
    const IOExternalMethodDispatch2022 dispatchArray[], size_t dispatchArrayCount,
    OSObject * target, void * reference)
```

Với thông tin này, bạn có thể nhấn Ctrl+Right -> `Edit function signature` để viết lại và đặt các kiểu đã biết:

<figure><img src="../../../images/image (1174).png" alt=""><figcaption></figcaption></figure>

Mã được dịch ngược mới sẽ trông như sau:

<figure><img src="../../../images/image (1175).png" alt=""><figcaption></figcaption></figure>

Ở bước tiếp theo, chúng ta cần định nghĩa struct **`IOExternalMethodDispatch2022`** . Mã nguồn mở có tại [https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/IOKit/IOUserClient.h#L168-L176](https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/IOKit/IOUserClient.h#L168-L176), bạn có thể định nghĩa struct này:

<figure><img src="../../../images/image (1170).png" alt=""><figcaption></figcaption></figure>

Giờ đây, theo `(IOExternalMethodDispatch2022 *)&sIOExternalMethodArray`, bạn có thể thấy rất nhiều dữ liệu:

<figure><img src="../../../images/image (1176).png" alt="" width="563"><figcaption></figcaption></figure>

Thay đổi Kiểu dữ liệu thành **`IOExternalMethodDispatch2022:`**

<figure><img src="../../../images/image (1177).png" alt="" width="375"><figcaption></figcaption></figure>

sau khi thay đổi:

<figure><img src="../../../images/image (1179).png" alt="" width="563"><figcaption></figcaption></figure>

Và như bạn thấy, giờ ở đó có một **mảng gồm 7 phần tử** (kiểm tra mã đã dịch ngược cuối cùng), hãy nhấp để tạo một mảng gồm 7 phần tử:

<figure><img src="../../../images/image (1180).png" alt="" width="563"><figcaption></figcaption></figure>

Sau khi tạo mảng, bạn có thể thấy tất cả các hàm được xuất:

<figure><img src="../../../images/image (1181).png" alt=""><figcaption></figcaption></figure>

> [!TIP]
> Nếu bạn còn nhớ, để **gọi** một hàm **được xuất** từ không gian người dùng, chúng ta không cần gọi tên hàm mà cần dùng **số bộ chọn**. Ở đây bạn có thể thấy bộ chọn **0** là hàm **`initializeDecoder`**, bộ chọn **1** là **`startDecoder`**, bộ chọn **2** là **`initializeEncoder`**...

## <span class="translation-source-anchor" id="recent-iokit-attack-surface-20232025"></span>Bề mặt tấn công IOKit gần đây (2023–2025)

- **Thu thập thao tác gõ phím qua IOHIDFamily** – CVE-2024-27799 (14.5) cho thấy một ứng dụng khách `IOHIDSystem` được cấp quyền quá rộng có thể lấy các sự kiện HID ngay cả khi bật chế độ nhập liệu an toàn; hãy đảm bảo các trình xử lý `externalMethod` kiểm tra quyền hạn thay vì chỉ dựa vào loại ứng dụng khách người dùng.<sup>[[2]](#references)</sup>
- **Lỗi hỏng bộ nhớ trong IOGPUFamily** – CVE-2024-44197 và CVE-2025-24257 đã khắc phục các thao tác ghi vượt giới hạn có thể bị khai thác từ ứng dụng trong sandbox truyền dữ liệu có độ dài thay đổi không hợp lệ đến ứng dụng khách GPU; lỗi thường gặp là kiểm tra giới hạn kém đối với các đối số `IOConnectCallStructMethod`.<sup>[[1]](#references)</sup>
- **Theo dõi thao tác gõ phím kiểu cũ** – CVE-2023-42891 (14.2) xác nhận các ứng dụng khách người dùng HID vẫn là một phương thức thoát sandbox; hãy fuzz mọi trình điều khiển cung cấp hàng đợi bàn phím/sự kiện.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="quick-triage--fuzzing-tips"></span>Mẹo phân loại nhanh và fuzzing

- Liệt kê tất cả phương thức bên ngoài của một ứng dụng khách người dùng từ không gian người dùng để làm dữ liệu đầu vào cho fuzzer:

```bash
# list selectors for a service
python3 - <<'PY'
from ioreg import IORegistry
svc = 'IOHIDSystem'
reg = IORegistry()
obj = reg.get_service(svc)
for sel, name in obj.external_methods():
    print(f"{sel:02d} {name}")
PY
```

- Khi phân tích ngược, hãy chú ý đến số lượng `IOExternalMethodDispatch2022`. Một mẫu lỗi phổ biến trong các CVE gần đây là `structureInputSize`/`structureOutputSize` không nhất quán với độ dài `copyin` thực tế, dẫn đến lỗi đọc/ghi ngoài vùng nhớ heap trong `IOConnectCallStructMethod`.
- Khả năng tiếp cận từ sandbox vẫn phụ thuộc vào quyền hạn. Trước khi dành thời gian cho mục tiêu, hãy kiểm tra xem ứng dụng khách có được phép hoạt động từ một ứng dụng của bên thứ ba hay không:

```bash
strings /System/Library/Extensions/IOHIDFamily.kext/Contents/MacOS/IOHIDFamily | \
  grep -E "^com\.apple\.(driver|private)"
```

- Với các lỗi GPU/iomfb, truyền các mảng quá lớn qua `IOConnectCallMethod` thường là đủ để kích hoạt lỗi kiểm tra giới hạn. Bộ khung kiểm thử tối giản (bộ chọn X) để kích hoạt nhầm lẫn về kích thước:

```c
uint8_t buf[0x1000];
size_t outSz = sizeof(buf);
IOConnectCallStructMethod(conn, X, buf, sizeof(buf), buf, &outSz);
```



## <span class="translation-source-anchor" id="driverkit--user-space-drivers"></span>DriverKit — Trình điều khiển trong không gian người dùng

### <span class="translation-source-anchor" id="driverkit-basics"></span>Kiến thức cơ bản về DriverKit

**DriverKit** là giải pháp thay thế trong không gian người dùng của Apple cho các phần mở rộng kernel (kext), được giới thiệu trong macOS 10.15. Các tệp nhị phân DriverKit (gói `.dext`) chạy dưới dạng tiến trình trong không gian người dùng nhưng giao tiếp trực tiếp với kernel thông qua giao diện IOKit có đặc quyền.<sup>[[4]](#references)</sup>

Các phần mở rộng DriverKit quản lý phần cứng:
- Bộ điều khiển và thiết bị **USB**
- Thiết bị **Thunderbolt** / PCIe
- **HID** (bàn phím, chuột, bộ điều khiển trò chơi)
- Phần cứng **âm thanh**
- Giao diện **mạng**
- Thiết bị **nối tiếp** và **lưu trữ khối**

Không giống như kext (yêu cầu khởi động khi tắt SIP hoặc được công chứng), phần mở rộng DriverKit được cài đặt thông qua `SystemExtensions.framework` và chỉ cần **người dùng phê duyệt một lần**.<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="discovery--enumeration"></span>Khám phá và liệt kê

```bash
# List all installed system extensions (includes DriverKit)
systemextensionsctl list

# Find all DriverKit extension bundles
find / -name "*.dext" -type d 2>/dev/null

# Check a binary's DriverKit entitlements
codesign -d --entitlements - /path/to/binary.dext/binary 2>&1 | grep driverkit

# Common DriverKit entitlements:
# com.apple.developer.driverkit                    — Base DriverKit
# com.apple.developer.driverkit.transport.usb      — USB device access
# com.apple.developer.driverkit.transport.hid      — HID device access
# com.apple.developer.driverkit.transport.pci      — PCIe device access
# com.apple.developer.driverkit.transport.serial   — Serial port access
# com.apple.developer.driverkit.family.networking  — Network interface
# com.apple.developer.driverkit.family.audio       — Audio device
```

### <span class="translation-source-anchor" id="security-implications"></span>Ảnh hưởng đến bảo mật

> [!WARNING]
> Các tệp nhị phân DriverKit có **kênh giao tiếp trực tiếp với nhân**. Việc gửi thông điệp không đúng định dạng qua kênh này có thể kích hoạt các lỗ hổng trong nhân. Mỗi trình điều khiển đăng ký các lớp user-client cụ thể, và các lệnh gọi `IOConnectCallMethod` không đúng định dạng có thể gây hỏng bộ nhớ nhân.

**Bề mặt tấn công:**
1. **Fuzzing thông điệp IOKit của nhân** — Mỗi user-client của DriverKit cung cấp các bộ chọn có thể được gọi từ không gian người dùng. Đối số không đúng định dạng sẽ kích hoạt lỗi trong nhân.
2. **Giả mạo thiết bị USB** — Tệp nhị phân DriverKit USB bị xâm nhập có thể giả dạng hồ sơ thiết bị USB độc hại (ví dụ: mô phỏng bàn phím để chèn lệnh qua HID).
3. **Tấn công DMA** — Các phần mở rộng DriverKit PCIe/Thunderbolt có khả năng truy cập DMA vào bộ nhớ vật lý.
4. **Duy trì hiện diện** — Sau khi được cài đặt dưới dạng phần mở rộng hệ thống, các tệp nhị phân DriverKit vẫn tồn tại qua các lần khởi động lại và cập nhật ứng dụng.

### <span class="translation-source-anchor" id="driverkit-iokit-user-client-fuzzing"></span>Fuzzing user-client IOKit của DriverKit

```bash
# Enumerate DriverKit user-client classes from entitlements
codesign -d --entitlements - /path/to/binary.dext/binary 2>&1 \
  | grep -A5 "com.apple.developer.driverkit.transport"

# List IOService matching for DriverKit drivers
ioreg -l | grep -i "UserClientClass" | sort -u

# Check if the driver's user-client is reachable from a sandboxed app
ioreg -c IOService -r -d 1 | grep -E '"IOClass"|"CFBundleIdentifier"' | head -40

# Minimal fuzzing harness for a DriverKit selector:
```

```c
#include <IOKit/IOKitLib.h>

io_connect_t conn;
// ... open connection to the DriverKit service ...

// Fuzz selector X with oversized struct input
uint8_t buf[0x2000];
memset(buf, 'A', sizeof(buf));
size_t outSz = sizeof(buf);
kern_return_t kr = IOConnectCallStructMethod(conn, X, buf, sizeof(buf), buf, &outSz);
// If the driver doesn't validate structureInputSize, this causes kernel OOB
```

### <span class="translation-source-anchor" id="driverkit-cves"></span>Các CVE của DriverKit

| CVE | Mô tả |
|---|---|
| CVE-2022-26766 | Lỗ hổng trong ngăn xếp USB của DriverKit — thực thi mã trong nhân |
| CVE-2021-30838 | Nhầm lẫn kiểu user-client IOKit trong trình điều khiển đồ họa |
| CVE-2024-44197 | Ghi ngoài giới hạn (OOB) vào IOGPUFamily thông qua đối số DriverKit không đúng định dạng |

## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [Các bản cập nhật bảo mật của Apple – macOS Sequoia 15.1 / Sonoma 14.7.1 (IOGPUFamily)](https://support.apple.com/en-us/121564)
- [2] [Rapid7 – Tóm tắt IOHIDFamily CVE-2024-27799](https://www.rapid7.com/db/vulnerabilities/apple-osx-iohidfamily-cve-2024-27799/)
- [3] [Các bản cập nhật bảo mật của Apple - macOS Sonoma 14.2 (CVE-2023-42891 IOKit)](https://support.apple.com/en-us/120879)
- [4] [Apple Developer — DriverKit](https://developer.apple.com/documentation/driverkit)
- [5] [Apple Developer — Phần mở rộng hệ thống](https://developer.apple.com/documentation/systemextensions)

{{#include ../../../banners/hacktricks-training.md}}
