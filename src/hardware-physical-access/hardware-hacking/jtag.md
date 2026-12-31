# <span class="translation-source-anchor" id="jtag-and-swd"></span>JTAG 和 SWD

{{#include ../../banners/hacktricks-training.md}}


## <span class="translation-source-anchor" id="jtag-and-boundary-scan"></span>JTAG 与边界扫描

JTAG（IEEE 1149.1）通过放置在器件 I/O 引脚周围的单元支持边界扫描测试。许多处理器也通过同一个测试访问端口（TAP）提供厂商专属的调试功能；边界扫描和 CPU 调试是 JTAG 的相关用途，但并非同义词。<sup>[[7]](#references)</sup>

JTAG 标准定义了**用于执行边界扫描的特定命令**，包括以下命令：

- **BYPASS**选择一个 1 位旁路寄存器，使扫描链中的其他器件能够以最小开销被访问。
- **SAMPLE/PRELOAD**在正常运行期间捕获引脚值，并可在执行另一条指令前预加载边界扫描寄存器。
- **EXTEST**设置并读取引脚状态。

它还支持其他命令，例如：

- **IDCODE**，用于识别器件
- **INTEST**，用于器件内部测试

使用 JTAGulator 之类的工具时，可能会遇到这些指令。

### <span class="translation-source-anchor" id="the-test-access-port"></span>测试访问端口

**测试访问端口（TAP）** 可访问组件的 JTAG 测试逻辑。需要四个信号，`TRST`则为可选信号：<sup>[[7]](#references)</sup>

- 测试时钟输入（**TCK**）TCK 是**时钟**，用于定义 TAP 控制器多久执行一次操作（换句话说，就是跳转到状态机的下一个状态）。
- 测试模式选择（**TMS**）输入 TMS 控制**有限状态机**。每个时钟周期，设备的 JTAG TAP 控制器都会检查 TMS 引脚上的电压。如果电压低于某个阈值，则信号被视为低电平并解释为 0；如果电压高于某个阈值，则信号被视为高电平并解释为 1。
- 测试数据输入（**TDI**）将串行指令或测试数据移入选定的 TAP 寄存器。IEEE 1149.1 定义了 TAP 的传输行为，而厂商则定义可选指令和调试寄存器。
- 测试数据输出（**TDO**）TDO 是用于将**数据从芯片输出**的引脚。
- 测试复位（**TRST**）输入 可选的 TRST 可将有限状态机复位**到已知的正常状态**。或者，如果 TMS 连续五个时钟周期保持为 1，也会触发复位，效果与 TRST 引脚相同，因此 TRST 是可选的。

有时你可以在 PCB 上找到标记出来的这些引脚。在其他情况下，你可能需要**找出它们**。

## <span class="translation-source-anchor" id="serial-wire-debug-swd"></span>串行线调试（SWD）

SWD 是 Arm 的双引脚、基于数据包的调试接口。<sup>[[10]](#references)</sup>

该接口使用双向**SWDIO**传输数据，并使用**SWCLK**传输时钟信号。许多器件实现了**串行线/JTAG 调试端口（SWJ-DP）**，可通过共用引脚在 SWD 和 JTAG 之间进行选择。<sup>[[10]](#references)</sup>

## <span class="translation-source-anchor" id="safer-pin-hunting-and-hardware-setup"></span>更安全地查找引脚并进行硬件设置

- 先用万用表识别 Vtref 和 GND。许多适配器需要 Vtref 来设定 I/O 电压。
- 电平转换：优先使用专为推挽信号设计的双向电平转换器（JTAG 线路不是开漏的）。避免将用于 I2C 的自动方向电平转换器用于 JTAG。
- 实用适配器：FT2232H/FT232H 开发板（如 Tigard）、CMSIS‑DAP、J‑Link、ST‑LINK（厂商专用）、ESP‑USB‑JTAG（适用于 ESP32‑Sx）。至少连接 TCK、TMS、TDI、TDO、GND 和 Vtref；TRST 和 SRST 为可选。

对于没有文档说明的排针，通过测量其与已知接地平面的通断来识别 GND，**并确保目标设备未通电**。切换到电压模式并给设备通电后，不要把所有高电平引脚都判断为 Vtref：数字输入高电平在万用表上的读数可能很相似。将候选电源轨追踪至附近的去耦电容，并用示波器比较它们上电和断电时的波形。电容式的缓慢上升或下降是电源/参考网络的迹象，但在连接经电平转换的探头前，务必确认电压和接线。在 PiFex 上，可以通过 `VCCA_IN` 选择外部较低电压的目标参考电压，而不是使用默认的 3.3 V 设置。<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="identifying-jtag-pins"></span>识别 JTAG 引脚

检测 JTAG 端口的一种快速、专用但相对昂贵的方法是使用 **JTAGulator**，它也能识别 UART 引脚排列。<sup>[[8]](#references)</sup>

它有 **24 个通道**，可连接到电路板上的测试点。它会使用 **IDCODE** 和 **BYPASS** 扫描枚举候选引脚组合，并报告与检测到的 JTAG 信号对应的通道。

一种成本较低但速度慢得多的 JTAG 引脚排列识别方法，是在兼容 Arduino 的微控制器上运行 [**JTAGenum**](https://github.com/cyphunk/JTAGenum/)。

使用 **JTAGenum** 时，先定义用于枚举的探测微控制器引脚。查阅其引脚排列图，然后将这些引脚连接到目标电路板上的候选测试点。<sup>[[9]](#references)</sup>

识别 JTAG 引脚的**第三种方法**是**检查 PCB**，寻找已知的封装焊盘。有些电路板提供 **Tag-Connect** 焊盘，尽管 Tag-Connect 是一种可承载 JTAG、SWD、UART 或其他接口的连接器系统；它本身并不能证明这些引脚就是 JTAG。之后可通过元器件数据手册和通断测量来识别实际信号。<sup>[[11]](#references)</sup>

### JTAGenum

**JTAGenum** 是一种可加载到兼容 Arduino 的 MCU 上，或通过实验加载到 Raspberry Pi 上的工具，用于穷举未知的 JTAG 引脚排列并枚举指令寄存器。<sup>[[3]](#references)</sup>

- Arduino：将数字引脚 D2–D11 连接到最多 10 个疑似 JTAG 焊盘/测试点，并将 Arduino 的 GND 连接到目标设备的 GND。除非确认电源轨安全，否则应单独为目标设备供电。优先使用 3.3 V 逻辑（例如 Arduino Due）；探测 1.8–3.3 V 目标设备时，则使用电平转换器或串联电阻。
- Raspberry Pi：Pi 版本可用的 GPIO 较少（因此扫描速度较慢）；请查看代码仓库，了解当前的引脚映射和限制。

刷写完成后，以 115200 波特率打开串口监视器，并发送 `h` 获取帮助。典型流程：

- `l` 查找回环，避免误报
- `r` 根据需要切换内部上拉
- `s` 扫描 TCK/TMS/TDI/TDO（有时也包括 TRST/SRST）
- `y` 暴力枚举 IR，以发现未公开的操作码
- `x` 边界扫描捕获引脚状态

![JTAG - JTAGenum：x 边界扫描捕获引脚状态](<../../images/image (939).png>)

![JTAG - JTAGenum：x 边界扫描捕获引脚状态](<../../images/image (578).png>)

![JTAG - JTAGenum：x 边界扫描捕获引脚状态](<../../images/image (774).png>)



如果找到有效的 TAP，你会看到以 `FOUND!` 开头的行，其中显示发现的引脚。

#### <span class="translation-source-anchor" id="jtagenum-safety-tips"></span>JTAGenum 安全提示

- 务必共地，切勿向未知引脚施加高于目标 Vtref 的电压。如有疑虑，可在候选引脚上串联 100–470 Ω 电阻。
- 如果设备使用 SWD/SWJ 而不是 4 线 JTAG，JTAGenum 可能无法检测到它；请尝试 SWD 工具或支持 SWJ-DP 的适配器。

### <span class="translation-source-anchor" id="gpio-pin-discovery-with-go-jtagenum"></span>使用 go-jtagenum 发现 GPIO 引脚

在已上电、确认共地且 I/O 电压兼容的目标设备上，`go-jtagenum` 可以从 Raspberry Pi GPIO 引脚中枚举候选 JTAG 信号。`-pins` JSON 将标签映射到 **GPIO 编号**，而非物理排针位置。<sup>[[5]](#references)</sup>在 SSD 示例中，首次 IDCODE 扫描还报告了一串长得不合理、不断变化的值：候选 TDO 线路单独出现变化，并不能证明存在有效的 TAP。通过 BYPASS 扫描重新核验合理的结果：该扫描会将已知位模式从 TDI 移入，经过一位旁路寄存器，再从 TDO 移出。<sup>[[4]](#references)</sup>

```bash
PINS='{ "pin2": 2, "pin3": 3, "pin9": 9, "pin10": 10, "pin14": 14, "pin15": 15 }'
go-jtagenum -pins "$PINS" -command scan_idcode -delay-tck 50
go-jtagenum -pins "$PINS" -command scan_bypass -delay-tck 50
```

对于该电路板，BYPASS 确认了 `TCK=10`、`TMS=14`、`TDI=9` 和 `TDO=15`；额外引脚只是**可能的** nTRST 候选引脚。如果候选引脚返回的全是零或模式不一致，请检查接触情况、目标设备电源、上拉电阻， 以及时钟/复位延迟，再为其指定信号。<sup>[[4]](#references)[[5]](#references)</sup>该工具还支持将 `-known-pins` 与 `test_bypass` 配合使用，以重新测试已恢复的引脚映射。<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="characterize-an-undocumented-tap-with-urjtag"></span>使用 UrJTAG 分析未公开的 TAP

发现引脚排列并不能确定调试所需的指令寄存器（IR）操作码或数据寄存器（DR）宽度。使用支持 Raspberry Pi GPIO 线缆的 UrJTAG 构建版本，设置恢复的引脚映射，然后依次运行 `idcode`、`detect` 和 `discover`。SSD 示例检测到一个 TAP、一个四位 IR，以及不同 IR 值对应的不同 DR 宽度。DR 长度为 `-1` 或出现“TDO 固定为 0”，都不能作为可用的寄存器定义；请检查时序、布线和所选指令，而不是为其指定宽度。<sup>[[4]](#references)</sup>

```text
jtag> cable gpio tck=10 tdi=9 tms=14 tdo=15
jtag> idcode
jtag> detect
jtag> discover
```

这是 TAP 初步探查，并非自动识别 CPU：请将所得 IDCODE 与设备文档及受支持的 OpenOCD 目标进行比对。UrJTAG 的本地制造商数据库可能会将有效 ID 标记为未知。<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="first-contact-with-openocd-scan-and-idcode"></span>首次使用 OpenOCD（扫描和 IDCODE）

OpenOCD 是 JTAG/SWD 领域事实上的开源软件。有了受支持的适配器，就可以扫描链并读取 IDCODE：<sup>[[1]](#references)</sup>

- 使用 J-Link 的通用示例：
```
openocd -f interface/jlink.cfg -c "transport select jtag; adapter speed 1000" \
  -c "init; scan_chain; shutdown"
```
- ESP32-S3 内置 USB-JTAG（无需外部探针）：<sup>[[2]](#references)</sup>
```
openocd -f board/esp32s3-builtin.cfg -c "init; scan_chain; shutdown"
```
### <span class="translation-source-anchor" id="notes"></span>备注

- 如果 IDCODE 显示“全 1/全 0”，请检查接线、电源、Vtref，以及端口是否被熔丝/选项字节锁定。
- 在调试未知链时，可查看 OpenOCD 的底层 `irscan`/`drscan`，以手动与 TAP 交互。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="bring-an-undocumented-target-into-openocd"></span>将未记录的目标设备接入 OpenOCD

确定 TAP ID 和 IR 长度后，检查 OpenOCD 的 `cpu/`、`target/` 和 `board/` 脚本，寻找**匹配的 CPU 架构**， 然后分别配置适配器和目标设备。<sup>[[4]](#references)[[6]](#references)</sup>以下 Raspberry Pi GPIO 映射和 ARCv2 目标配置是经过测试的 SSD 示例，并非通用的 JTAG 配置。ARC 目标的选择和调试设置是针对这台设备验证成功的假设；在其他开发板上，请替换为目标设备实测的 ID、IR 长度、架构和 GPIO 编号。<sup>[[4]](#references)</sup>

```tcl
# raspberrypi-io.cfg
source [find interface/raspberrypi-native.cfg]
transport select jtag
adapter gpio tck -chip 0 10
adapter gpio tms -chip 0 14
adapter gpio tdi -chip 0 9
adapter gpio tdo -chip 0 15
adapter speed 100
```

```tcl
# target.cfg: ARCv2 example only
source [find cpu/arc/hs.tcl]
set _CHIPNAME arc-em
set _TARGETNAME $_CHIPNAME.cpu
jtag newtap $_CHIPNAME cpu -irlen 4 -ircapture 0x1 -expected-id 0x100434b1
target create $_TARGETNAME arcv2 -chain-position $_TARGETNAME
$_TARGETNAME configure -coreid 0
$_TARGETNAME configure -dbgbase 0
$_TARGETNAME configure -event reset-assert "arc_hs_reset $_TARGETNAME"
arc_hs_init_regs
$_TARGETNAME arc cache l2 auto 1
```

运行 `openocd -f raspberrypi-io.cfg -f target.cfg`，并在读取内存前确认 TAP 检查成功。该示例在端口 `4444` 上开启了 Telnet，并在 `3333` 上开启了 GDB 服务器；仅识别出 IDCODE 并不能证明所选 CPU 目标可以检查或调试。<sup>[[4]](#references)</sup>如果适配器支持 `adapter gpio` 重映射，Raspberry Pi GPIO 就不一定要连接到扩展板上标为 JTAG 的引脚。<sup>[[4]](#references)[[6]](#references)</sup>

## <span class="translation-source-anchor" id="halting-the-cpu-and-dumping-memoryflash"></span>暂停 CPU 并转储内存/闪存

识别出 TAP 并选定目标脚本后，就可以暂停核心，并转储内存区域或内部闪存。示例（请调整目标、基地址和大小）：<sup>[[1]](#references)</sup>

- 初始化后的通用目标：
```
openocd -f interface/jlink.cfg -f target/stm32f1x.cfg \
  -c "init; reset halt; mdw 0x08000000 4; dump_image flash.bin 0x08000000 0x00100000; shutdown"
```
- RISC-V SoC（如果可用，优先使用 SBA）：
```
openocd -f interface/ftdi/ft232h.cfg -f target/riscv.cfg \
  -c "init; riscv set_prefer_sba on; halt; dump_image sram.bin 0x80000000 0x20000; shutdown"
```
- ESP32-S3：通过 OpenOCD 辅助程序编程或读取：<sup>[[2]](#references)</sup>
```
openocd -f board/esp32s3-builtin.cfg \
  -c "program_esp app.bin 0x10000 verify exit"
```

### <span class="translation-source-anchor" id="memory-dumping-tips"></span>内存转储技巧

- 长时间转储前，使用 `mdw/mdh/mdb` 对内存进行基本检查。
- 对于多设备链，可在非目标设备上设置 BYPASS，或使用定义了所有 TAP 的板级配置文件。

对于未记录的内存映射，SSD 研究先检查了 1 MiB 转储，寻找可识别的控制器字符串；随后通过 OpenOCD 使用支持该架构的 GDB 检查 `$pc`、反汇编结果和寄存器。这些实时地址为第二个区域转储提供了线索，并通过支持 ARC 的 Ghidra 版本与匹配的指令进行了核对。字符串只能用于合理性检查，不能证明映像完整或映射正确。<sup>[[4]](#references)</sup> 更多静态分析步骤请参阅[固件分析](../firmware-analysis/)。

## <span class="translation-source-anchor" id="boundaryscan-tricks-extestsample"></span>边界扫描技巧（EXTEST/SAMPLE）

即使 CPU 调试访问已锁定，边界扫描仍可能处于开放状态。使用 UrJTAG/OpenOCD 可以：<sup>[[1]](#references)</sup>
- 使用 SAMPLE 在系统运行时捕获引脚状态（查找总线活动、确认引脚映射）。
- 使用 EXTEST 驱动引脚（例如，在电路板布线允许的情况下，通过 MCU 对外部 SPI 闪存线路进行位操作，以便离线读取）。

使用 FT2232x 适配器的 UrJTAG 基本流程：
```
jtag> cable ft2232 vid=0x0403 pid=0x6010 interface=1
jtag> frequency 100000
jtag> detect
jtag> bsdl path /path/to/bsdl/files
jtag> instruction EXTEST
jtag> shift ir
jtag> dr  <bit pattern for boundary register>
```
你需要设备的 BSDL 文件来确定边界寄存器的位顺序。请注意，某些厂商会在量产设备中锁定边界扫描单元。

## <span class="translation-source-anchor" id="modern-targets-and-notes"></span>现代目标设备与注意事项

- ESP32‑S3/C3 内置原生 USB‑JTAG 桥接器；OpenOCD 可通过 USB 直接通信，无需外部探针。这对初步排查和转储非常方便。<sup>[[2]](#references)</sup>
- OpenOCD 广泛支持 RISC‑V 调试（v0.13+）；当无法安全暂停内核时，进行内存访问优先使用 SBA。
- 许多 MCU 都实现了调试身份验证和生命周期状态。如果 JTAG 没有响应但供电正常，设备可能已通过熔丝设置为关闭状态，或需要经过身份验证的探针。

## <span class="translation-source-anchor" id="defenses-and-hardening-what-to-expect-on-real-devices"></span>防护与加固（真实设备上的常见情况）

- 在量产时永久禁用或锁定 JTAG/SWD（例如 STM32 RDP 级别 2、禁用 PAD JTAG 的 ESP eFuse、NXP/Nordic APPROTECT/DPAP）。
- 要求经过身份验证的调试（ARMv8.2‑A ADIv6 调试身份验证、OEM 管理的质询—响应），同时保留制造访问权限。
- 不要布设容易接触的测试焊盘；将测试过孔埋入板内，移除或装配电阻以隔离 TAP，并使用带防呆设计的连接器或弹簧针夹具。
- 上电时锁定调试：通过早期 ROM 将 TAP 置于安全启动机制的保护之下。

有关其他电路板接口和信号分析任务，请参阅[硬件黑客概览](README.md)。

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [OpenOCD 用户指南 – JTAG 命令与配置](https://openocd.org/doc-release/html/JTAG-Commands.html)
- [2] [Espressif ESP32‑S3 JTAG 调试（USB‑JTAG、OpenOCD 用法）](https://docs.espressif.com/projects/esp-idf/en/latest/esp32s3/api-guides/jtag-debugging/)
- [3] [JTAGenum – 基于 Arduino 的 JTAG 引脚扫描器](https://github.com/cyphunk/JTAGenum)
- [4] [VoidStar Security — 使用 Raspberry Pi 进行 JTAG 黑客攻击](https://voidstarsec.com/blog/jtag-pifex)
- [5] [gremwell/go-jtagenum — GPIO JTAG 枚举](https://github.com/gremwell/go-jtagenum)
- [6] [OpenOCD 用户指南 — 调试适配器配置](https://openocd.org/doc-release/html/Debug-Adapter-Configuration.html)
- [7] [IEEE 1149.1 工作组 — JTAG 与边界扫描](https://sagroups.ieee.org/1149/1/)
- [8] [JTAGulator 文档](https://github.com/grandideastudio/jtagulator/wiki)
- [9] [JTAGenum — Arduino JTAG 引脚枚举](https://github.com/cyphunk/JTAGenum/)
- [10] [Arm — 多设备系统的低引脚数调试接口](https://developer.arm.com/-/media/Arm%20Developer%20Community/PDF/Low_Pin-Count_Debug_Interfaces_for_Multi-device_Systems.pdf)
- [11] [Tag-Connect — 调试和编程线缆焊盘布局](https://www.tag-connect.com/info/)

{{#include ../../banners/hacktricks-training.md}}
