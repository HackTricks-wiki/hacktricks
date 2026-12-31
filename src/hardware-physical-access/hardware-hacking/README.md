# <span class="translation-source-anchor" id="hardware-hacking"></span>Апаратний хакинг

{{#include ../../banners/hacktricks-training.md}}

Для пристрою з фізичним доступом почніть з інтерфейсів, доступних на платі або через сигнали: [послідовні консолі UART](uart.md), [граничне сканування JTAG і сигнали TAP](jtag.md#jtag-and-boundary-scan), [налагоджувальний доступ SWD](jtag.md#serial-wire-debug-swd), [трасування інструкцій CoreSight](arm-coresight-instruction-tracing.md), шини [I²C](i2c.md) і [флешпам’яті SPI](spi.md). [Аналіз побічних каналів](side_channel_analysis.md) і [внесення збоїв](fault_injection_attacks.md) призначені для різних завдань вимірювання та глітчингу; [аналіз радіосигналів](radio.md) охоплює точки входу через радіоефір. Для процедур, специфічних для цільового пристрою, з RFID/NFC, субгігагерцовим зв’язком, інфрачервоним зв’язком, BLE, LoRaWAN та iButton скористайтеся розділом [Радіохакінг і інтерфейси близької дії](../radio-hacking/README.md). Перш ніж під’єднувати інструменти, перевірте рівні напруги цільового пристрою та обмеження, зазначені у відповідному розділі.

{{#include ../../banners/hacktricks-training.md}}
