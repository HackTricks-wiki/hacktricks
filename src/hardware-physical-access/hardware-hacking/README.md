# <span class="translation-source-anchor" id="hardware-hacking"></span>硬件攻防

{{#include ../../banners/hacktricks-training.md}}

对于可进行物理接触的设备，先从其电路板或信号引出的接口入手：[UART 串行控制台](uart.md)、[JTAG 边界扫描和 TAP 信号](jtag.md#jtag-and-boundary-scan)、[SWD 调试访问](jtag.md#serial-wire-debug-swd)、[CoreSight 指令跟踪](arm-coresight-instruction-tracing.md)、[I²C](i2c.md) 和 [SPI 闪存](spi.md)总线。[侧信道分析](side_channel_analysis.md)和[故障注入](fault_injection_attacks.md)用于不同的测量和毛刺任务；[无线电信号分析](radio.md)涵盖无线入口。有关 RFID/NFC、亚 GHz、红外、BLE、LoRaWAN 和 iButton 的特定目标操作流程，请参阅[无线电攻防与近距离接口](../radio-hacking/README.md)。连接工具前，请检查目标设备的电平以及相关章节中提到的限制。

{{#include ../../banners/hacktricks-training.md}}
