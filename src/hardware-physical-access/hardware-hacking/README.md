# <span class="translation-source-anchor" id="hardware-hacking"></span>Hakovanje hardvera

{{#include ../../banners/hacktricks-training.md}}

Za uređaj kojem imate fizički pristup, počnite od interfejsa dostupnog na ploči ili signalima: [UART serijske konzole](uart.md), [JTAG skeniranje granica i TAP signali](jtag.md#jtag-and-boundary-scan), [SWD pristup za otklanjanje grešaka](jtag.md#serial-wire-debug-swd), [CoreSight praćenje instrukcija](arm-coresight-instruction-tracing.md), [I²C](i2c.md) i [SPI fleš](spi.md) magistrale. [Analiza bočnih kanala](side_channel_analysis.md) i [ubrizgavanje grešaka](fault_injection_attacks.md) služe za različite zadatke merenja i izazivanja smetnji; [analiza radio-signala](radio.md) obuhvata bežičnu ulaznu tačku. Za postupke specifične za cilj koji se odnose na RFID/NFC, opseg ispod 1 GHz, infracrvenu vezu, BLE, LoRaWAN i iButton, koristite [Hakovanje radija i interfejsi blizine](../radio-hacking/README.md). Pre povezivanja alata proverite električne nivoe cilja i ograničenja navedena u odgovarajućem poglavlju.

{{#include ../../banners/hacktricks-training.md}}
