# <span class="translation-source-anchor" id="hardware-hacking"></span>Παραβίαση υλικού

{{#include ../../banners/hacktricks-training.md}}

Για μια συσκευή στην οποία έχετε φυσική πρόσβαση, ξεκινήστε από τις διεπαφές που παρέχει η πλακέτα ή τα σήματά της: [σειριακές κονσόλες UART](uart.md), [σήματα JTAG boundary scan και TAP](jtag.md#jtag-and-boundary-scan), [πρόσβαση εντοπισμού σφαλμάτων SWD](jtag.md#serial-wire-debug-swd), [ανίχνευση εντολών CoreSight](arm-coresight-instruction-tracing.md), δίαυλοι [I²C](i2c.md) και [μνήμης flash SPI](spi.md). Η [ανάλυση πλευρικών καναλιών](side_channel_analysis.md) και η [έγχυση σφαλμάτων](fault_injection_attacks.md) αφορούν διαφορετικές εργασίες μέτρησης και πρόκλησης δυσλειτουργιών· η [ανάλυση ραδιοσημάτων](radio.md) καλύπτει ένα σημείο εισόδου μέσω ασύρματης μετάδοσης. Για διαδικασίες ειδικά για τον στόχο που αφορούν RFID/NFC, συχνότητες κάτω του 1 GHz, υπέρυθρες, BLE, LoRaWAN και iButton, ανατρέξτε στην ενότητα [Παραβίαση ραδιοεπικοινωνιών και διεπαφές εγγύτητας](../radio-hacking/README.md). Ελέγξτε τις ηλεκτρικές στάθμες του στόχου και τους περιορισμούς του σχετικού κεφαλαίου προτού συνδέσετε εργαλεία.

{{#include ../../banners/hacktricks-training.md}}
