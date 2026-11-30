# <span class="translation-source-anchor" id="macos-kernel--system-extensions"></span>macOS 内核与系统扩展

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="xnu-kernel"></span>XNU 内核

**macOS 的核心是 XNU**，名称取自“X is Not Unix”。这是一种混合内核，结合了 Mach、BSD 组件和用 C++ 编写的 I/O Kit 驱动框架。Apple 发布了 XNU 的源代码树，其中包括 `osfmk`、`bsd` 和 `iokit` 子系统。<sup>[[1]](#references)</sup><sup>[[5]](#references)</sup><sup>[[6]](#references)</sup>

从安全研究人员或 Unix 开发者的角度看，**macOS** 与 **FreeBSD** 系统颇为**相似**，同时提供了精致的图形界面和大量专用应用。macOS 自带 Unix 用户熟悉的命令行工具，所以大多数为 BSD 开发的应用无需修改就能在 macOS 上编译和运行。不过，由于 XNU 内核集成了 Mach，macOS 与传统类 Unix 系统存在一些重要差异。这些差异可能带来问题，也可能提供独特的优势。

可以从 Apple 的官方发布仓库获取 XNU 的开源版本。<sup>[[1]](#references)</sup>

### Mach

Mach 是一种**微内核**，设计目标之一是**兼容 UNIX**。其核心设计原则之一是**尽量减少**在**内核**空间中运行的**代码**，让文件系统、网络和 I/O 等常见的内核功能**以用户态任务的形式运行**。

在 XNU 中，Mach **负责许多通常由内核处理的关键底层操作**，例如处理器调度、多任务处理和虚拟内存管理。

### BSD

XNU **内核**还**集成了**大量来自 **FreeBSD** 项目的代码。这些代码**与 Mach 一同作为内核的一部分运行**，位于同一个地址空间。为与 Mach 兼容，XNU 中的 FreeBSD 代码经过了修改，与原版 FreeBSD 的代码可能有较大差异。FreeBSD 为内核提供了多项功能：

- 进程管理
- 信号处理
- 基本安全机制，包括用户和组管理
- 系统调用基础设施
- TCP/IP 协议栈和套接字
- 防火墙和数据包过滤

BSD 与 Mach 使用不同的概念模型，因此两者的交互并不直观。例如，BSD 以进程为基本执行单位，而 Mach 以线程为基础。XNU **将每个 BSD 进程关联到一个 Mach 任务**，该任务恰好包含一个 Mach 线程。调用 BSD 的 fork() 系统调用时，内核中的 BSD 代码会利用 Mach 函数创建任务和线程结构。

此外，**Mach 和 BSD 采用不同的安全模型**。Mach 的安全模型基于端口权限；BSD 则考虑进程凭据和归属关系。过去，这两种模型交界处的差异曾为本地提权创造机会。用户空间通过 Mach 陷阱和 BSD 系统调用与这些层交互。这些部分共同构成了 macOS 内核的混合架构。<sup>[[1]](#references)</sup><sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="io-kit---drivers"></span>I/O Kit 驱动

I/O Kit 是 XNU 的开源面向对象设备驱动框架。传统的内核扩展借助它将模块化驱动代码动态加载到内核中。现代 macOS 越来越多地将受支持的驱动迁移到在用户空间运行的 DriverKit 扩展。I/O Kit 也提供用户客户端接口，进程可通过其与驱动通信。专题页面介绍了 I/O Kit 的注册表、匹配模型、用户客户端和攻击面。<sup>[[1]](#references)</sup><sup>[[3]](#references)</sup>


{{#ref}}
macos-iokit.md
{{#endref}}

### <span class="translation-source-anchor" id="coprocessors-and-dedicated-security-hardware"></span><span class="translation-source-anchor" id="macos-architecture-中的-coprocessors"></span>协处理器与专用安全硬件

配备 Apple 芯片或 T2 芯片的 Mac 包含 **Secure Enclave**，配有独立的启动 ROM 和 AES 引擎。它支持密钥的安全生成与存储、生物识别处理，以及数据保护功能使用的密钥层次结构。Apple 平台还利用其他协处理器，将延迟敏感的工作从主 CPU 核心卸载，并隔离安全关键功能。这些协处理器的职责和接口因机型和系统版本而异。底层固件和邮箱通信的细节需要针对具体设备确认。<sup>[[2]](#references)</sup>

在安全评估中，macOS 的攻击面不止包括普通用户进程和 XNU 内核。驱动、固件解析器、共享内存接口以及 I/O Kit 或 DriverKit 的用户客户端都可能介导对专用硬件的访问。评估漏洞利用的影响前，先确认组件、硬件代际和信任边界。

下表列出了值得核查的底层线索，具体适用情况因 Mac 机型而异。Apple 记录了 Secure Enclave 及其硬件安全边界。Asahi Linux 和 `m1n1` 提供与 Apple 芯片设备及其协处理器通信有关的逆向工程资料。<sup>[[2]](#references)</sup><sup>[[7]](#references)</sup><sup>[[8]](#references)</sup>

| 组件 | 需要在目标设备上核查的架构及攻击面线索 | 受损后可能产生的影响 |
| --- | --- | --- |
| **Secure Enclave Processor (SEP)** | 专用 ARM 处理器，拥有自己的微内核、启动 ROM 和安全启动链。它通常被描述为在独立的安全环境中运行，确切的异常级别取决于 SoC。检查 SEP 固件更新、macOS 中与邮箱通信的驱动，以及 `seputil` 和 `securityd` 等用户空间代理。 | 长期密钥材料泄露、生物识别策略被绕过，或 FileVault 与 Apple Pay 的安全保护被削弱。 |
| **System Management Controller (SMC)** | 私有固件运行在独立于应用处理器常规 ARM 异常级别模型的控制器上。macOS 通过平台驱动和 I/O Kit 驱动访问其服务。检查 USB-C 电源输入、风扇和电池管理、传感器接口及固件更新机制。 | 温度上限被绕过、电源遭操纵、传感器数据被伪造、拒绝服务，或在固件或 NVRAM 中获得持久性。 |
| **T1/T2 安全芯片** | 独立的 Apple SoC，运行 bridgeOS，具备自己的 ARM 执行环境和安全启动流程。它们通过通常被描述为类似 PCIe 或 USB 的设备通道与 macOS 通信，由 I/O Kit 驱动介导。检查 DFU 和恢复流程、与 `tccd` 有关的 IPC、经过桥接的媒体处理流程以及输入服务。 | 安全启动被削弱、SSD 密钥泄露、摄像头或麦克风访问控制遭滥用，或 HID 输入被模拟。 |
| **Display Coprocessor (DCP)** | 逆向工程资料显示，显示固件运行在隔离环境中，使用共享描述符缓冲区和 DCP 服务接口，并由 DART IOMMU 保护。关注与 `DCPAVService` 有关的接口及固件镜像解析器。判定具体异常级别前，先确认 SoC。 | 注入任意画面帧、帧缓冲区内容泄露，或显示处理流程遭受拒绝服务。 |
| **Apple Neural Engine (ANE)** | 专用机器学习集群，有别于通用 ARM 核心。macOS 通过 Core ML、`ANECompilerService` 等编译服务、编译后的 `.ane` 模型、I/O Kit 接口以及固件加载器访问它。 | 模型或经处理的音视频数据泄露、推理结果被篡改，或通过解析器或驱动缺陷实现提权。 |
| **AGX GPU** | 固件在带有独立调度器的定制 GPU 核心上运行。EL0 应用通过内核验证的接口提交 Metal 命令和共享缓冲区，这些接口涉及 `com.apple.AGXFirmware` 等 AGX 驱动与固件组件。 | 可通过 DMA 访问的内存泄露、经 GPU 驱动逃逸沙箱，或固件持续受损。 |
| **Apple Video Encoder 和媒体引擎** | 逆向工程资料表明，媒体固件在类似 EL1 的隔离环境中运行。编解码器码流、参数集、用户控制的缓冲区、VideoToolbox，以及 `AppleAVE2` 等驱动系列是评估解析器的重要线索。 | 未压缩图像帧泄露、DRM 被绕过，或执行可访问 DMA 引擎的代码。 |
| **Image Signal Processor (ISP)** | 摄像头的安全处理固件与媒体引擎集群相关联，而 macOS 摄像头驱动在应用处理器上运行。应检查摄像头 HAL、原始帧描述符、ISP 配置队列、I/O Kit 接口和固件更新。 | 静默采集原始图像、绕过隐私指示器、伪造图像，或危及驱动或固件。 |
| **AMX 矩阵单元** | 这些类似协处理器的单元可通过架构专用指令访问，生成的用户态或内核代码均可使用这些指令。检查内核如何虚拟化 AMX 状态，以及上下文切换、`thread_set_state` 和用户空间代码生成。 | 跨进程泄露矩阵寄存器内容、识别工作负载，或因内核状态管理遭破坏而出现提权。 |

这些协处理器参与平台的信任链。Apple 记录了 T2 芯片和 Secure Enclave 各自的安全启动流程、Apple 签名软件更新的授权，以及协处理器固件的完整性保护。通过逆向工程研究的组件也可能使用经过认证的邮箱或驱动协议。若有资料声称存在质询应答握手，应针对具体硬件和固件验证，因为实现可能不同。<sup>[[2]](#references)</sup><sup>[[10]](#references)</sup><sup>[[11]](#references)</sup>

### <span class="translation-source-anchor" id="ipc---inter-process-communication"></span>IPC：进程间通信

{{#ref}}
../macos-proces-abuse/macos-ipc-inter-process-communication/
{{#endref}}

## <span class="translation-source-anchor" id="macos-kernel-extensions"></span>macOS 内核扩展

由于相关代码会以高权限运行，macOS **严格限制加载内核扩展**（.kext）。默认情况下，只要这些限制有效，内核扩展就几乎无法加载。

下一页还介绍了如何恢复 macOS 已加载到 **内核缓存** 中的 `.kext`：

{{#ref}}
macos-kernel-extensions.md
{{#endref}}

### <span class="translation-source-anchor" id="macos-system-extensions"></span>macOS 系统扩展

macOS 提供系统扩展和 DriverKit，使许多安全组件、网络组件和驱动可以在用户空间运行，而无需在内核中运行。如果这些机制满足功能需求，Apple 建议使用它们。<sup>[[3]](#references)</sup>

{{#ref}}
macos-system-extensions.md
{{#endref}}


### <span class="translation-source-anchor" id="cryptexes-and-rapid-security-responses"></span><span class="translation-source-anchor" id="rapid-security-response-rsr"></span><span class="translation-source-anchor" id="cryptexes--rsr-rapid-security-response"></span>Cryptex 与快速安全响应

**Cryptex**（密码学密封扩展）是一种密封磁盘镜像。Apple 借此将选定的操作系统内容与密封系统宗卷分开交付和挂载。快速安全响应（Rapid Security Responses，RSR）曾使用此机制，在受支持系统的两次完整更新之间提供重要修复。Cryptex 的具体布局、与启动流程的集成方式，以及快速安全响应是否可用，都取决于系统版本。请在目标系统上确认这些细节，再判断某个历史布局是否适用。<sup>[[4]](#references)</sup><sup>[[9]](#references)</sup>

支持 RSR 的 Apple 操作系统已公开的实现细节包括：

- 符合快速安全响应条件的框架、共享库和应用被移入 Preboot 宗卷中经优化且采用密码学密封的磁盘镜像。
- RSR 可以修补承载 cryptex 的镜像，无需重新密封整个系统宗卷。
- Cryptex 内容在内核之后初始化。文件系统密封信息、度量值和信任缓存记录在单独的 Image4 票据中。
- 运行时，经过验证的 cryptex 内容会挂载或接入操作系统的命名空间，使应用可以找到 cryptex 提供的版本。启动流程的技术资料还记录了在所有系统服务可用前验证清单和根哈希的过程。
- 安装 RSR 时，设备会向 Apple 的签名服务请求与设备绑定的 Cryptex1 Image4 清单。应用处理器原有的启动票据会保留。
- 在 macOS 上，Safari 等应用的部分修补组件可以在重新启动应用后生效，无需重启整个系统。
- Apple 可以撤下存在问题的快速安全响应。用户也可以在受支持的系统上卸载 RSR，再重新应用。
- 早期 RSR 的技术资料将回滚组件称为 **antipatch**。它会将 cryptex 内容恢复为基础操作系统中的形式。
- RSR 下载通常比完整系统更新更小。早期版本的安装条件也较宽松，例如所需的最低电池电量更低。这些条件可能变化。


## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [Apple Open Source - XNU](https://github.com/apple-oss-distributions/xnu)
- [2] [Apple 平台安全性 - 硬件安全性概览](https://support.apple.com/guide/security/hardware-security-overview-secf020d1074/web)
- [3] [Apple Developer - 系统扩展](https://developer.apple.com/documentation/systemextensions)
- [4] [Apple 支持 - 快速安全响应](https://support.apple.com/en-us/102657)
- [5] [The Mac Hacker's Handbook](https://www.amazon.com/-/es/Charlie-Miller-ebook-dp-B004U7MUMU/dp/B004U7MUMU/)
- [6] [The Art of Mac Malware, Vol. 1 - Analysis](https://taomm.org/)
- [7] [Asahi Linux - Apple 芯片平台文档](https://asahilinux.org/docs/)
- [8] [Asahi Linux - Apple 芯片实验工具 `m1n1`](https://github.com/AsahiLinux/m1n1)
- [9] [Apple 平台安全性 - Apple 操作系统中的快速安全响应](https://support.apple.com/guide/security/sec87fc038c2/web)
- [10] [Apple 平台安全性 - 安全软件更新](https://support.apple.com/guide/security/secure-software-updates-secf683e0b36/web)
- [11] [Apple 平台安全性 - 操作系统完整性](https://support.apple.com/guide/security/sec8b776536b/web)

{{#include ../../../banners/hacktricks-training.md}}
