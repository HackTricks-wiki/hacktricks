# <span class="translation-source-anchor" id="hardware-hacking"></span>ハードウェアハッキング

{{#include ../../banners/hacktricks-training.md}}

物理的にアクセスできるデバイスでは、まず基板や信号に露出しているインターフェースを確認します。[UARTシリアルコンソール](uart.md)、[JTAGバウンダリスキャンとTAP信号](jtag.md#jtag-and-boundary-scan)、[SWDデバッグアクセス](jtag.md#serial-wire-debug-swd)、[CoreSight命令トレース](arm-coresight-instruction-tracing.md)、[I²C](i2c.md)および[SPIフラッシュ](spi.md)バスなどです。[サイドチャネル解析](side_channel_analysis.md)と[フォールトインジェクション](fault_injection_attacks.md)は、それぞれ異なる測定やグリッチングの課題に対応します。また、[無線信号解析](radio.md)では、無線経由の侵入経路を扱います。対象機器に固有のRFID/NFC、サブGHz、赤外線、BLE、LoRaWAN、iButtonの手順については、[無線ハッキングと近接インターフェース](../radio-hacking/README.md)を参照してください。ツールを接続する前に、対象機器の電圧レベルと該当する章に記載された制限を確認してください。

{{#include ../../banners/hacktricks-training.md}}
