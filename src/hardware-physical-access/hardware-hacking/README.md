# <span class="translation-source-anchor" id="hardware-hacking"></span>Hacking hardware

{{#include ../../banners/hacktricks-training.md}}

Per un dispositivo a cui si ha accesso fisico, inizia dalle interfacce esposte dalla scheda o dai segnali: [console seriali UART](uart.md), [boundary scan JTAG e segnali TAP](jtag.md#jtag-and-boundary-scan), [accesso debug SWD](jtag.md#serial-wire-debug-swd), [tracing delle istruzioni CoreSight](arm-coresight-instruction-tracing.md), bus [I²C](i2c.md) e [flash SPI](spi.md). [analisi side-channel](side_channel_analysis.md) e [iniezione di guasti](fault_injection_attacks.md) riguardano diverse attività di misurazione e glitching; [l’analisi dei segnali radio](radio.md) copre un punto d’ingresso via etere. Per procedure specifiche per il target relative a RFID/NFC, sub-GHz, infrarossi, BLE, LoRaWAN e iButton, consulta [Hacking radio e interfacce di prossimità](../radio-hacking/README.md). Prima di collegare gli strumenti, verifica i livelli elettrici del target e le limitazioni indicate nel capitolo pertinente.

{{#include ../../banners/hacktricks-training.md}}
