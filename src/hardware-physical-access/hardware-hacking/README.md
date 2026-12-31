# <span class="translation-source-anchor" id="hardware-hacking"></span>Donanım Hacking

{{#include ../../banners/hacktricks-training.md}}

Fiziksel erişimi olan bir cihazda, kartının veya sinyallerinin sunduğu arayüzlerden başlayın: [UART seri konsolları](uart.md), [JTAG sınır taraması ve TAP sinyalleri](jtag.md#jtag-and-boundary-scan), [SWD hata ayıklama erişimi](jtag.md#serial-wire-debug-swd), [CoreSight komut izleme](arm-coresight-instruction-tracing.md), [I²C](i2c.md) ve [SPI flash](spi.md) veri yolları. [Yan kanal analizi](side_channel_analysis.md) ve [hata enjeksiyonu](fault_injection_attacks.md) farklı ölçüm ve sinyal bozma görevlerini ele alır; [radyo sinyali analizi](radio.md) ise kablosuz bir giriş noktasını kapsar. Hedefe özel RFID/NFC, sub-GHz, kızılötesi, BLE, LoRaWAN ve iButton işlemleri için [Radyo Hacking ve Yakınlık Arayüzleri](../radio-hacking/README.md) bölümüne bakın. Araçları bağlamadan önce hedefin elektrik seviyelerini ve ilgili bölümdeki sınırlamaları kontrol edin.

{{#include ../../banners/hacktricks-training.md}}
