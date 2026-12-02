# macOS IOKit

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>基本信息

I/O Kit 是 XNU 内核中一个开源、面向对象的**设备驱动程序框架**，负责处理**动态加载的设备驱动程序**。它允许在运行时向内核添加模块化代码，以支持各种硬件。

IOKit 驱动程序基本上会**从内核导出函数**。这些函数的参数**类型**是**预先定义的**，并且会经过验证。此外，与 XPC 类似，IOKit 也只是构建在 **Mach 消息之上的另一层**。

**IOKit 的 XNU 内核代码**由 Apple 开源，位于 [https://github.com/apple-oss-distributions/xnu/tree/main/iokit](https://github.com/apple-oss-distributions/xnu/tree/main/iokit)。此外，用户空间的 IOKit 组件也已开源，位于 [https://github.com/opensource-apple/IOKitUser](https://github.com/opensource-apple/IOKitUser)。

然而，**没有任何 IOKit 驱动程序**是开源的。不过，驱动程序的某些版本有时可能附带符号，使调试更加容易。请查看如何[**在此处从固件中获取驱动程序扩展**](macos-kernel-extensions.md#download)**。**

它使用 **C++** 编写。你可以通过以下方式获取经过名称还原的 C++ 符号：

```bash
# Get demangled symbols
nm -C com.apple.driver.AppleJPEGDriver

# Demangled symbols from stdin
c++filt
__ZN16IOUserClient202222dispatchExternalMethodEjP31IOExternalMethodArgumentsOpaquePK28IOExternalMethodDispatch2022mP8OSObjectPv
IOUserClient2022::dispatchExternalMethod(unsigned int, IOExternalMethodArgumentsOpaque*, IOExternalMethodDispatch2022 const*, unsigned long, OSObject*, void*)
```

> [!CAUTION]
> 当客户端尝试调用某个函数时，IOKit 的**对外暴露的函数**可能会执行**额外的安全检查**，但请注意，应用通常会受到**沙箱**的**限制**，只能与特定的 IOKit 函数交互。

## <span class="translation-source-anchor" id="drivers"></span>驱动程序

在 macOS 中，它们位于：

- **`/System/Library/Extensions`**
  - 内置于 OS X 操作系统的 KEXT 文件。
- **`/Library/Extensions`**
  - 由第三方软件安装的 KEXT 文件。

在 iOS 中，它们位于：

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

直到编号 9，列出的驱动程序都**加载在地址 0**。这意味着它们并不是真正的驱动程序，而是**内核的一部分，且无法被卸载**。

要查找特定的扩展，可以使用：

```bash
kextfind -bundle-id com.apple.iokit.IOReportFamily #Search by full bundle-id
kextfind -bundle-id -substring IOR #Search by substring in bundle-id
```

要加载和卸载内核扩展，请执行以下操作：

```bash
kextload com.apple.iokit.IOReportFamily
kextunload com.apple.iokit.IOReportFamily
```

## IORegistry

**IORegistry** 是 macOS 和 iOS 中 IOKit 框架的重要组成部分，用作记录系统硬件配置和状态的数据库。它是一个**由对象组成的层次结构，表示系统上加载的所有硬件和驱动程序**，以及它们之间的关系。

你可以使用命令行工具 **`ioreg`** 获取 IORegistry，并在控制台中查看它（对 iOS 尤其有用）。

```bash
ioreg -l #List all
ioreg -w 0 #Not cut lines
ioreg -p <plane> #Check other plane
```

你可以下载 **`IORegistryExplorer`** 来自 **Xcode Additional Tools**，下载地址为 [**https://developer.apple.com/download/all/**](https://developer.apple.com/download/all/) 并通过**图形化**界面查看 **macOS IORegistry**。

<figure><img src="../../../images/image (1167).png" alt="" width="563"><figcaption></figcaption></figure>

在 IORegistryExplorer 中，“planes”（平面）用于组织和显示 IORegistry 中不同对象之间的关系。每个平面代表一种特定的关系，或系统硬件与驱动程序配置的一个特定视图。以下是你在 IORegistryExplorer 中可能遇到的一些常见平面：

1. **IOService 平面**：这是最通用的平面，显示代表驱动程序和 nub（驱动程序之间的通信通道）的服务对象。它展示这些对象之间的提供者与客户端关系。
2. **IODeviceTree 平面**：这个平面表示设备连接到系统时的物理连接关系。它通常用于可视化通过 USB 或 PCI 等总线连接的设备层次结构。
3. **IOPower 平面**：从电源管理的角度显示对象及其关系。它可以显示哪些对象会影响其他对象的电源状态，有助于调试电源相关问题。
4. **IOUSB 平面**：专门关注 USB 设备及其关系，显示 USB 集线器和已连接设备的层次结构。
5. **IOAudio 平面**：这个平面用于表示系统中的音频设备及其关系。
6. ...

## <span class="translation-source-anchor" id="driver-comm-code-example"></span>驱动程序通信代码示例

以下代码连接到 IOKit 服务 `YourServiceNameHere` 并调用选择器 0：

- 它首先调用 **`IOServiceMatching`** 和 **`IOServiceGetMatchingServices`** 以获取该服务。
- 随后，它通过调用 **`IOServiceOpen`** 建立连接。
- 最后，它调用一个带有 **`IOConnectCallScalarMethod`** 表示选择器 0（选择器是分配给你想调用的函数的编号）。

<details>
<summary>从用户空间调用驱动程序选择器的示例</summary>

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

除了 **`IOConnectCallScalarMethod`** 之外，还有 **其他** 函数可用于调用 IOKit 函数，例如 **`IOConnectCallMethod`**、**`IOConnectCallStructMethod`**……

## <span class="translation-source-anchor" id="reversing-driver-entrypoint"></span>逆向分析驱动程序入口点

例如，你可以从 [**固件镜像 (ipsw)**](macos-kernel-extensions.md#download) 获取这些文件。然后，将其加载到你常用的反编译器中。

你可以从反编译 **`externalMethod`** 函数开始，因为这是接收调用并调用相应函数的驱动程序函数：

<figure><img src="../../../images/image (1168).png" alt="" width="315"><figcaption></figcaption></figure>

<figure><img src="../../../images/image (1169).png" alt=""><figcaption></figcaption></figure>

对那个糟糕的调用进行符号名还原后，其含义是：

```cpp
IOUserClient2022::dispatchExternalMethod(unsigned int, IOExternalMethodArgumentsOpaque*, IOExternalMethodDispatch2022 const*, unsigned long, OSObject*, void*)
```

请注意，前面的定义遗漏了 **`self`** 参数；正确的定义应为：

```cpp
IOUserClient2022::dispatchExternalMethod(self, unsigned int, IOExternalMethodArgumentsOpaque*, IOExternalMethodDispatch2022 const*, unsigned long, OSObject*, void*)
```

实际上，你可以在 [https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/Kernel/IOUserClient.cpp#L6388](https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/Kernel/IOUserClient.cpp#L6388) 找到真正的定义：

```cpp
IOUserClient2022::dispatchExternalMethod(uint32_t selector, IOExternalMethodArgumentsOpaque *arguments,
    const IOExternalMethodDispatch2022 dispatchArray[], size_t dispatchArrayCount,
    OSObject * target, void * reference)
```

有了这些信息，你可以将 Ctrl+Right 改写为 `Edit function signature`，并设置已知类型：

<figure><img src="../../../images/image (1174).png" alt=""><figcaption></figcaption></figure>

新反编译出的代码将如下所示：

<figure><img src="../../../images/image (1175).png" alt=""><figcaption></figcaption></figure>

下一步，我们需要定义 **`IOExternalMethodDispatch2022`** 结构体。它的源码可在 [https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/IOKit/IOUserClient.h#L168-L176](https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/IOKit/IOUserClient.h#L168-L176) 中找到，你可以这样定义它：

<figure><img src="../../../images/image (1170).png" alt=""><figcaption></figcaption></figure>

现在，沿着 `(IOExternalMethodDispatch2022 *)&sIOExternalMethodArray` 查看，你可以看到大量数据：

<figure><img src="../../../images/image (1176).png" alt="" width="563"><figcaption></figcaption></figure>

将 Data Type 更改为 **`IOExternalMethodDispatch2022:`**

<figure><img src="../../../images/image (1177).png" alt="" width="375"><figcaption></figcaption></figure>

更改后：

<figure><img src="../../../images/image (1179).png" alt="" width="563"><figcaption></figcaption></figure>

我们现在知道这里有一个**包含 7 个元素的数组**（查看最终反编译出的代码），因此点击以创建一个包含 7 个元素的数组：

<figure><img src="../../../images/image (1180).png" alt="" width="563"><figcaption></figcaption></figure>

创建数组后，你可以看到所有导出的函数：

<figure><img src="../../../images/image (1181).png" alt=""><figcaption></figcaption></figure>

> [!TIP]
> 如果你还记得，要从用户空间**调用**一个**导出的**函数，我们不需要使用函数名调用它，而是使用**选择器编号**。在这里你可以看到，选择器 **0** 对应函数 **`initializeDecoder`**，选择器 **1** 对应 **`startDecoder`**，选择器 **2** 对应 **`initializeEncoder`**……

## <span class="translation-source-anchor" id="recent-iokit-attack-surface-20232025"></span>近期 IOKit 攻击面（2023–2025）

- **通过 IOHIDFamily 捕获按键** – CVE-2024-27799（14.5）表明，即使启用了安全输入，权限控制宽松的 `IOHIDSystem` 客户端仍可获取 HID 事件；应确保 `externalMethod` 处理程序强制检查授权，而不是只检查用户客户端类型。<sup>[[2]](#references)</sup>
- **IOGPUFamily 内存损坏** – CVE-2024-44197 和 CVE-2025-24257 修复了可由沙箱内应用触发的越界写入：这些应用向 GPU 用户客户端传递格式错误的可变长度数据；常见的缺陷是对 `IOConnectCallStructMethod` 参数的边界检查不足。<sup>[[1]](#references)</sup>
- **旧有的按键监控问题** – CVE-2023-42891（14.2）证实 HID 用户客户端仍是逃逸沙箱的途径；应对所有暴露键盘或事件队列的驱动程序进行模糊测试。<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="quick-triage--fuzzing-tips"></span>快速排查与模糊测试技巧

- 从用户态枚举某个用户客户端的所有外部方法，为模糊测试器提供初始输入：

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

- 进行逆向分析时，注意 `IOExternalMethodDispatch2022` 的计数。近期 CVE 中一种常见的漏洞模式是：`structureInputSize`/`structureOutputSize` 与实际的 `copyin` 长度不一致，导致 `IOConnectCallStructMethod` 中发生堆越界访问。
- 能否从沙箱访问目标仍取决于授权。在花时间分析目标之前，先检查第三方应用是否获准使用该客户端：

```bash
strings /System/Library/Extensions/IOHIDFamily.kext/Contents/MacOS/IOHIDFamily | \
  grep -E "^com\.apple\.(driver|private)"
```

- 对于 GPU/iomfb 漏洞，通过 `IOConnectCallMethod` 传入过大的数组通常足以触发边界检查错误。用于触发大小混淆的最小测试程序（selector X）：

```c
uint8_t buf[0x1000];
size_t outSz = sizeof(buf);
IOConnectCallStructMethod(conn, X, buf, sizeof(buf), buf, &outSz);
```



## <span class="translation-source-anchor" id="driverkit--user-space-drivers"></span>DriverKit — 用户空间驱动程序

### <span class="translation-source-anchor" id="driverkit-basics"></span>DriverKit 基础知识

**DriverKit** 是 Apple 推出的内核扩展（kext）用户空间替代方案，于 macOS 10.15 中引入。DriverKit 二进制文件（`.dext` 包）作为用户空间进程运行，但通过特权 IOKit 接口直接与内核通信。<sup>[[4]](#references)</sup>

DriverKit 扩展负责管理硬件：
- **USB** 控制器和设备
- **Thunderbolt** / PCIe 设备
- **HID**（键盘、鼠标、游戏控制器）
- **音频** 硬件
- **网络** 接口
- **串行** 和 **块存储** 设备

与 kext（需要在禁用 SIP 的情况下启动或经过公证）不同，DriverKit 扩展通过 `SystemExtensions.framework` 安装，并且只需要**用户批准一次**。<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="discovery--enumeration"></span>发现与枚举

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

### <span class="translation-source-anchor" id="security-implications"></span>安全影响

> [!WARNING]
> DriverKit 二进制文件拥有与内核**直接通信的通道**。通过此通道发送格式错误的消息可能触发内核漏洞。每个驱动程序都会注册特定的 user-client 类，而格式错误的 `IOConnectCallMethod` 调用可能导致内核内存损坏。

**攻击面：**
1. **内核 IOKit 消息模糊测试** — 每个 DriverKit user-client 都会暴露可从用户空间调用的 selector。格式错误的参数会触发内核缺陷。
2. **USB 设备伪装** — 已被攻陷的 USB DriverKit 二进制文件可以呈现恶意 USB 设备配置文件（例如，模拟键盘以进行 HID 注入）。
3. **DMA 攻击** — PCIe/Thunderbolt DriverKit 扩展可能拥有对物理内存的 DMA 访问权限。
4. **持久化** — DriverKit 二进制文件一旦作为系统扩展安装，就会在重启和应用更新后继续存在。

### <span class="translation-source-anchor" id="driverkit-iokit-user-client-fuzzing"></span>DriverKit IOKit User-Client 模糊测试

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

### <span class="translation-source-anchor" id="driverkit-cves"></span>DriverKit CVE

| CVE | 描述 |
|---|---|
| CVE-2022-26766 | DriverKit USB 栈漏洞——内核代码执行 |
| CVE-2021-30838 | 图形驱动程序中的 IOKit 用户客户端类型混淆 |
| CVE-2024-44197 | 通过格式错误的 DriverKit 参数触发 IOGPUFamily 越界写入 |

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [Apple 安全更新——macOS Sequoia 15.1 / Sonoma 14.7.1 (IOGPUFamily)](https://support.apple.com/en-us/121564)
- [2] [Rapid7——IOHIDFamily CVE-2024-27799 概述](https://www.rapid7.com/db/vulnerabilities/apple-osx-iohidfamily-cve-2024-27799/)
- [3] [Apple 安全更新——macOS Sonoma 14.2 (CVE-2023-42891 IOKit)](https://support.apple.com/en-us/120879)
- [4] [Apple 开发者文档——DriverKit](https://developer.apple.com/documentation/driverkit)
- [5] [Apple 开发者文档——系统扩展](https://developer.apple.com/documentation/systemextensions)

{{#include ../../../banners/hacktricks-training.md}}
