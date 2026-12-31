# <span class="translation-source-anchor" id="hardware-hacking"></span>Hakowanie sprzętu

{{#include ../../banners/hacktricks-training.md}}

W przypadku urządzenia, do którego masz fizyczny dostęp, zacznij od interfejsów udostępnionych przez jego płytkę lub sygnały: [konsol szeregowych UART](uart.md), [skanowania granicznego JTAG i sygnałów TAP](jtag.md#jtag-and-boundary-scan), [dostępu debugowania SWD](jtag.md#serial-wire-debug-swd), [śledzenia instrukcji CoreSight](arm-coresight-instruction-tracing.md), magistral [I²C](i2c.md) i [pamięci flash SPI](spi.md). [Analiza bocznych kanałów](side_channel_analysis.md) i [wstrzykiwanie błędów](fault_injection_attacks.md) służą do różnych zadań pomiarowych i zakłócania pracy; [analiza sygnałów radiowych](radio.md) obejmuje dostęp z wykorzystaniem transmisji bezprzewodowej. Procedury dotyczące konkretnych celów wykorzystujących RFID/NFC, pasmo sub-GHz, podczerwień, BLE, LoRaWAN i iButton znajdziesz w sekcji [Hakowanie radiowe i interfejsy zbliżeniowe](../radio-hacking/README.md). Przed podłączeniem narzędzi sprawdź poziomy napięć celu oraz ograniczenia opisane w odpowiednim rozdziale.

{{#include ../../banners/hacktricks-training.md}}
