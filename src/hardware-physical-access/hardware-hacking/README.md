# <span class="translation-source-anchor" id="hardware-hacking"></span>Piratage matériel

{{#include ../../banners/hacktricks-training.md}}

Pour un appareil auquel vous avez un accès physique, commencez par les interfaces exposées par sa carte ou ses signaux : [consoles série UART](uart.md), [signaux JTAG de boundary scan et TAP](jtag.md#jtag-and-boundary-scan), [accès de débogage SWD](jtag.md#serial-wire-debug-swd), [traçage d’instructions CoreSight](arm-coresight-instruction-tracing.md), bus [I²C](i2c.md) et [mémoire flash SPI](spi.md). L’[analyse par canal auxiliaire](side_channel_analysis.md) et l’[injection de fautes](fault_injection_attacks.md) répondent à des tâches différentes de mesure et de perturbation ; l’[analyse des signaux radio](radio.md) couvre un point d’entrée sans fil. Pour les procédures propres à la cible concernant la RFID/NFC, les bandes sub-GHz, l’infrarouge, le BLE, LoRaWAN et iButton, consultez [Piratage radio et interfaces de proximité](../radio-hacking/README.md). Vérifiez les niveaux électriques de la cible et les limitations indiquées dans le chapitre correspondant avant de brancher des outils.

{{#include ../../banners/hacktricks-training.md}}
