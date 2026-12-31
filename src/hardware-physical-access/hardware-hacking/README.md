# <span class="translation-source-anchor" id="hardware-hacking"></span>Hacking de hardware

{{#include ../../banners/hacktricks-training.md}}

Para un dispositivo al que se tiene acceso físico, empieza por las interfaces expuestas en su placa o mediante sus señales: [consolas serie UART](uart.md), [señales JTAG de boundary scan y TAP](jtag.md#jtag-and-boundary-scan), [acceso de depuración SWD](jtag.md#serial-wire-debug-swd), [trazado de instrucciones CoreSight](arm-coresight-instruction-tracing.md), buses [I²C](i2c.md) y [de memoria flash SPI](spi.md). El [análisis de canales laterales](side_channel_analysis.md) y la [inyección de fallos](fault_injection_attacks.md) abordan distintas tareas de medición y generación de glitches; el [análisis de señales de radio](radio.md) cubre los puntos de entrada inalámbricos. Para procedimientos específicos del objetivo relacionados con RFID/NFC, sub-GHz, infrarrojos, BLE, LoRaWAN e iButton, consulta [Hacking de radio e interfaces de proximidad](../radio-hacking/README.md). Comprueba los niveles eléctricos del objetivo y las limitaciones indicadas en el capítulo correspondiente antes de conectar herramientas.

{{#include ../../banners/hacktricks-training.md}}
