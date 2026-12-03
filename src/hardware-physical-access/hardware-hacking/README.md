# <span class="translation-source-anchor" id="hardware-hacking"></span>Donanım Hacking

{{#include ../../banners/hacktricks-training.md}}

Fiziksel erişiminiz olan bir cihaz için, kartında veya sinyallerinde sunulan arayüzlerle başlayın: [UART seri konsolları](uart.md), [JTAG/SWD hata ayıklama erişimi](jtag.md), [CoreSight komut izleme](arm-coresight-instruction-tracing.md), [I²C](i2c.md) ve [SPI flash](spi.md) veriyolları. [Yan kanal analizi](side_channel_analysis.md) ve [hata enjeksiyonu](fault_injection_attacks.md) farklı ölçüm ve sinyal bozma görevlerini ele alır; [radyo sinyali analizi](radio.md) kablosuz bir giriş noktasını kapsar. Hedefe özel RFID/NFC, sub-GHz, kızılötesi, BLE, LoRaWAN ve iButton işlemleri için [Radyo Hacking ve Yakınlık Arayüzleri](../radio-hacking/README.md) bölümüne bakın. Araçları bağlamadan önce hedefin elektrik seviyelerini ve ilgili bölümdeki sınırlamaları kontrol edin.

## JTAG

JTAG (IEEE 1149.1), bir cihazın G/Ç pinlerinin çevresine yerleştirilmiş hücreler aracılığıyla sınır taraması testini destekler. Pek çok işlemci, aynı Test Erişim Bağlantı Noktası (TAP) üzerinden üreticiye özgü hata ayıklama işlevleri de sunar; sınır taraması ve CPU hata ayıklaması, JTAG'ın birbiriyle ilişkili kullanımlarıdır, eş anlamlı değildir.<sup>[[1]](#references)</sup>

JTAG standardı, aşağıdakiler de dahil olmak üzere **sınır taraması gerçekleştirmek için belirli komutları** tanımlar:

- **BYPASS** , tarama zincirindeki diğer cihazlara en az ek yükle erişilebilmesi için tek bitlik bir baypas kaydını seçer.
- **SAMPLE/PRELOAD** , normal çalışma sırasında pin değerlerini yakalar ve başka bir talimattan önce sınır tarama kaydına önceden değer yükleyebilir.
- **EXTEST** , pin durumlarını ayarlar ve okur.

Şu gibi başka komutları da destekleyebilir:

- Bir cihazı tanımlamak için **IDCODE**
- Cihazın dahili testi için **INTEST**

JTAGulator gibi bir araç kullandığınızda bu talimatlarla karşılaşabilirsiniz.

### <span class="translation-source-anchor" id="the-test-access-port"></span>Test Erişim Bağlantı Noktası

**Test Erişim Bağlantı Noktası (TAP)** , bir bileşenin JTAG test mantığına erişim sağlar. Dört sinyal gereklidir; `TRST` ise isteğe bağlıdır:<sup>[[1]](#references)</sup>

- Test saat girişi (**TCK**) TCK, TAP denetleyicisinin tek bir eylemi ne sıklıkta gerçekleştireceğini (başka bir deyişle, durum makinesindeki bir sonraki duruma geçeceğini) belirleyen **saat sinyalidir** .
- Test modu seçme (**TMS**) girişi TMS, **sonlu durum makinesini** denetler. Her saat darbesinde cihazın JTAG TAP denetleyicisi TMS pinindeki gerilimi kontrol eder. Gerilim belirli bir eşiğin altındaysa sinyal düşük kabul edilir ve 0 olarak yorumlanır; belirli bir eşiğin üzerindeyse yüksek kabul edilir ve 1 olarak yorumlanır.
- Test veri girişi (**TDI**), seri talimatları veya test verilerini seçili TAP kaydına kaydırarak aktarır. IEEE 1149.1, TAP aktarım davranışını tanımlarken isteğe bağlı talimatları ve hata ayıklama kayıtlarını üreticiler tanımlar.
- Test veri çıkışı (**TDO**) TDO, **yongadan veri gönderen** pindir.
- Test sıfırlama (**TRST**) girişi İsteğe bağlı TRST, sonlu durum makinesini **bilinen ve düzgün bir duruma** sıfırlar. Alternatif olarak, TMS beş ardışık saat döngüsü boyunca 1'de tutulursa sıfırlama gerçekleşir; bu, TRST pininin yaptığı işlemin aynısıdır ve bu nedenle TRST isteğe bağlıdır.

Bazen bu pinlerin PCB üzerinde işaretlendiğini görebilirsiniz. Diğer durumlarda onları **bulmanız** gerekebilir.

### <span class="translation-source-anchor" id="identifying-jtag-pins"></span>JTAG pinlerini belirleme

JTAG bağlantı noktalarını tespit etmek için hızlı ve bu işe özel, ancak görece pahalı bir seçenek olan **JTAGulator**, UART pin dizilimlerini de belirleyebilir.<sup>[[2]](#references)</sup>

Kart üzerindeki test noktalarına bağlanabilen **24 kanalı** vardır. **IDCODE** ve **BYPASS** taramalarını kullanarak olası pin kombinasyonlarını sıralar ve algılanan JTAG sinyallerine karşılık gelen kanalları bildirir.

JTAG pin dizilimlerini belirlemenin daha ucuz ama çok daha yavaş bir yolu, Arduino uyumlu bir mikrodenetleyiciye yüklenen [**JTAGenum**](https://github.com/cyphunk/JTAGenum/) aracını kullanmaktır.

**JTAGenum** ile önce, sıralama için kullanılacak sorgulama mikrodenetleyicisi pinlerini tanımlayın. Pin dizilimine bakın, ardından bu pinleri hedef karttaki olası test noktalarına bağlayın.<sup>[[3]](#references)</sup>

JTAG pinlerini belirlemenin **üçüncü bir yolu** , bilinen bir ayak izini bulmak için **PCB'yi incelemektir** . Bazı kartlarda **Tag-Connect** ayak izi bulunur. Ancak Tag-Connect, JTAG, SWD, UART veya başka bir arayüz taşıyabilen bir konektör sistemidir; tek başına pinlerin JTAG olduğunu kanıtlamaz. Ardından bileşen veri sayfaları ve süreklilik ölçümleri gerçek sinyalleri belirleyebilir.<sup>[[5]](#references)</sup>

## SDW

SWD, Arm'ın iki pinli, paket tabanlı hata ayıklama arayüzüdür.<sup>[[4]](#references)</sup>

Arayüz, veri için çift yönlü **SWDIO** ve saat için **SWCLK** kullanır. Birçok cihaz, paylaşılan pinlerde SWD ile JTAG arasında seçim yapılmasına olanak tanıyan bir **Serial Wire/JTAG Debug Port (SWJ-DP)** uygular.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [IEEE 1149.1 çalışma grubu — JTAG ve sınır taraması](https://sagroups.ieee.org/1149/1/)
- [2] [JTAGulator belgeleri](https://github.com/grandideastudio/jtagulator/wiki)
- [3] [JTAGenum — Arduino JTAG pinlerinin sıralanması](https://github.com/cyphunk/JTAGenum/)
- [4] [Arm — Çok aygıtlı sistemler için az pinli hata ayıklama arayüzleri](https://developer.arm.com/-/media/Arm%20Developer%20Community/PDF/Low_Pin-Count_Debug_Interfaces_for_Multi-device_Systems.pdf)
- [5] [Tag-Connect — Hata ayıklama ve programlama kablosu ayak izleri](https://www.tag-connect.com/info/)

{{#include ../../banners/hacktricks-training.md}}
