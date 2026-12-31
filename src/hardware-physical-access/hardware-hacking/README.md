# <span class="translation-source-anchor" id="hardware-hacking"></span>하드웨어 해킹

{{#include ../../banners/hacktricks-training.md}}

물리적으로 접근할 수 있는 장치라면 보드나 신호에 노출된 인터페이스부터 살펴보세요: [UART 직렬 콘솔](uart.md), [JTAG 경계 스캔 및 TAP 신호](jtag.md#jtag-and-boundary-scan), [SWD 디버그 액세스](jtag.md#serial-wire-debug-swd), [CoreSight 명령 추적](arm-coresight-instruction-tracing.md), [I²C](i2c.md) 및 [SPI 플래시](spi.md) 버스입니다. [부채널 분석](side_channel_analysis.md)과 [결함 주입](fault_injection_attacks.md)은 서로 다른 측정 및 글리칭 작업을 다루며, [무선 신호 분석](radio.md)은 무선 통신을 통한 진입점을 다룹니다. 대상에 특화된 RFID/NFC, 서브 GHz, 적외선, BLE, LoRaWAN 및 iButton 절차는 [무선 해킹 및 근접 인터페이스](../radio-hacking/README.md)를 참조하세요. 도구를 연결하기 전에 대상의 전기적 레벨과 해당 장의 제한 사항을 확인하세요.

{{#include ../../banners/hacktricks-training.md}}
