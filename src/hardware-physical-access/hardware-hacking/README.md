# Hardware Hacking

{{#include ../../banners/hacktricks-training.md}}

For a device with physical access, start with the interface exposed by its board or signals: [UART serial consoles](uart.md), [JTAG boundary scan and TAP signals](jtag.md#jtag-and-boundary-scan), [SWD debug access](jtag.md#serial-wire-debug-swd), [CoreSight instruction tracing](arm-coresight-instruction-tracing.md), [I²C](i2c.md) and [SPI flash](spi.md) buses. [Side-channel analysis](side_channel_analysis.md) and [fault injection](fault_injection_attacks.md) address different measurement and glitching tasks; [radio signal analysis](radio.md) covers an over-the-air entry point. For target-specific RFID/NFC, sub-GHz, infrared, BLE, LoRaWAN, and iButton procedures, use [Radio Hacking and Proximity Interfaces](../radio-hacking/README.md). Check the target's electrical levels and the limitations in the relevant chapter before attaching tools.

{{#include ../../banners/hacktricks-training.md}}
