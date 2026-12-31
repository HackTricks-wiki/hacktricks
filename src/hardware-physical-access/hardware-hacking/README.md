# <span class="translation-source-anchor" id="hardware-hacking"></span>Invasão de hardware

{{#include ../../banners/hacktricks-training.md}}

Para um dispositivo com acesso físico, comece pelas interfaces expostas pela placa ou pelos sinais: [consoles seriais UART](uart.md), [varredura de contorno JTAG e sinais TAP](jtag.md#jtag-and-boundary-scan), [acesso de depuração SWD](jtag.md#serial-wire-debug-swd), [rastreamento de instruções CoreSight](arm-coresight-instruction-tracing.md), [I²C](i2c.md) e barramentos de [memória flash SPI](spi.md). A [análise de canal lateral](side_channel_analysis.md) e a [injeção de falhas](fault_injection_attacks.md) abrangem diferentes tarefas de medição e geração de glitches; a [análise de sinais de rádio](radio.md) cobre um ponto de entrada sem fio. Para procedimentos específicos de RFID/NFC, sub-GHz, infravermelho, BLE, LoRaWAN e iButton, consulte [Invasão de rádio e interfaces de proximidade](../radio-hacking/README.md). Verifique os níveis elétricos do alvo e as limitações descritas no capítulo pertinente antes de conectar ferramentas.

{{#include ../../banners/hacktricks-training.md}}
