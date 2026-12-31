# <span class="translation-source-anchor" id="jtag-and-swd"></span>JTAG ve SWD

{{#include ../../banners/hacktricks-training.md}}


## <span class="translation-source-anchor" id="jtag-and-boundary-scan"></span>JTAG ve sınır tarama

JTAG (IEEE 1149.1), bir aygıtın G/Ç pinlerinin çevresine yerleştirilen hücreler aracılığıyla sınır tarama testini destekler. Birçok işlemci, aynı Test Erişim Bağlantı Noktası (TAP) üzerinden üreticiye özgü hata ayıklama işlevleri de sunar; sınır tarama ve CPU hata ayıklama, JTAG’in birbiriyle ilişkili kullanımlarıdır, eş anlamlıları değildir.<sup>[[7]](#references)</sup>

JTAG standardı, aşağıdakiler de dahil olmak üzere **sınır taraması gerçekleştirmek için belirli komutları** tanımlar:

- **BYPASS** , tarama zincirindeki diğer cihazlara en az ek yükle erişilebilmesi için tek bitlik bir baypas kaydını seçer.
- **SAMPLE/PRELOAD** , normal çalışma sırasında pin değerlerini yakalar ve başka bir talimattan önce sınır tarama kaydına önceden değer yükleyebilir.
- **EXTEST** , pin durumlarını ayarlar ve okur.

Şu gibi başka komutları da destekleyebilir:

- Bir cihazı tanımlamak için **IDCODE**
- Cihazın dahili testi için **INTEST**

JTAGulator gibi bir araç kullandığınızda bu talimatlarla karşılaşabilirsiniz.

### <span class="translation-source-anchor" id="the-test-access-port"></span>Test Erişim Bağlantı Noktası

**Test Erişim Bağlantı Noktası (TAP)** , bir bileşenin JTAG test mantığına erişim sağlar. Dört sinyal gereklidir; `TRST` isteğe bağlıdır:<sup>[[7]](#references)</sup>

- Test saat girişi (**TCK**) TCK, TAP denetleyicisinin tek bir eylemi ne sıklıkta gerçekleştireceğini (başka bir deyişle, durum makinesindeki bir sonraki duruma geçeceğini) belirleyen **saat sinyalidir** .
- Test modu seçme (**TMS**) girişi TMS, **sonlu durum makinesini** denetler. Her saat darbesinde cihazın JTAG TAP denetleyicisi TMS pinindeki gerilimi kontrol eder. Gerilim belirli bir eşiğin altındaysa sinyal düşük kabul edilir ve 0 olarak yorumlanır; belirli bir eşiğin üzerindeyse yüksek kabul edilir ve 1 olarak yorumlanır.
- Test veri girişi (**TDI**), seri talimatları veya test verilerini seçili TAP kaydına kaydırarak aktarır. IEEE 1149.1, TAP aktarım davranışını tanımlarken isteğe bağlı talimatları ve hata ayıklama kayıtlarını üreticiler tanımlar.
- Test veri çıkışı (**TDO**) TDO, **yongadan veri gönderen** pindir.
- Test sıfırlama (**TRST**) girişi İsteğe bağlı TRST, sonlu durum makinesini **bilinen ve düzgün bir duruma** sıfırlar. Alternatif olarak, TMS beş ardışık saat döngüsü boyunca 1'de tutulursa sıfırlama gerçekleşir; bu, TRST pininin yaptığı işlemin aynısıdır ve bu nedenle TRST isteğe bağlıdır.

Bazen bu pinlerin PCB üzerinde işaretlendiğini görebilirsiniz. Diğer durumlarda onları **bulmanız** gerekebilir.

## <span class="translation-source-anchor" id="serial-wire-debug-swd"></span>Seri Tel Hata Ayıklama (SWD)

SWD, Arm'ın iki pinli, paket tabanlı hata ayıklama arabirimidir.<sup>[[10]](#references)</sup>

Arabirim, veri için çift yönlü **SWDIO** ve saat için **SWCLK** kullanır. Birçok aygıtta, ortak pinlerde SWD ile JTAG arasında seçim yapılmasına olanak tanıyan bir **Seri Tel/JTAG Hata Ayıklama Bağlantı Noktası (SWJ-DP)** bulunur.<sup>[[10]](#references)</sup>

## <span class="translation-source-anchor" id="safer-pin-hunting-and-hardware-setup"></span>Daha güvenli pin bulma ve donanım kurulumu

- Önce bir multimetreyle Vtref ve GND’yi belirleyin. Pek çok adaptör, G/Ç gerilimini ayarlamak için Vtref’e ihtiyaç duyar.
- Seviye dönüştürme: push-pull sinyalleri için tasarlanmış çift yönlü seviye dönüştürücüleri tercih edin (JTAG hatları açık drenajlı değildir). JTAG için otomatik yön algılamalı I2C dönüştürücülerinden kaçının.
- Kullanışlı adaptörler: FT2232H/FT232H kartları (ör. Tigard), CMSIS-DAP, J-Link, ST-LINK (üreticiye özel), ESP-USB-JTAG (ESP32-Sx üzerinde). En azından TCK, TMS, TDI, TDO, GND ve Vtref’i bağlayın; isteğe bağlı olarak TRST ve SRST’yi de bağlayın.

Belgelenmemiş bir başlıkta, bilinen bir toprak düzlemine süreklilik ölçümü yaparak GND'yi belirleyin**hedefe güç verilmemişken**. Gerilim moduna geçip hedefe güç verdikten sonra, yüksek seviyedeki her pini Vtref olarak sınıflandırmayın: yüksek dijital girişler multimetrede benzer görünebilir. Aday güç hatlarını yakındaki dekuplaj kapasitörlerine kadar izleyin ve osiloskopta açılış/kapanış dalga biçimlerini karşılaştırın. Kapasitörlere özgü daha yavaş bir yükseliş veya düşüş, bunun bir güç/referans hattı olduğuna dair kanıttır; ancak seviye dönüştürülmüş bir prob bağlamadan önce gerilimi ve kablolamayı doğrulayın. PiFex’te, varsayılan 3.3 V ayarı yerine `VCCA_IN` üzerinden harici ve daha düşük gerilimli bir hedef referansı seçilebilir.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="identifying-jtag-pins"></span>JTAG pinlerini belirleme

JTAG portlarını tespit etmek için hızlı ve bu amaca özel olarak tasarlanmış, ancak görece pahalı bir seçenek olan **JTAGulator**, UART pin dizilimlerini de belirleyebilir.<sup>[[8]](#references)</sup>

Kart üzerindeki test noktalarına bağlanabilen **24 kanalı** vardır. **IDCODE** ve **BYPASS** taramalarını kullanarak olası pin kombinasyonlarını sıralar ve algılanan JTAG sinyallerine karşılık gelen kanalları bildirir.

JTAG pin dizilimlerini belirlemenin daha ucuz ama çok daha yavaş bir yolu, Arduino uyumlu bir mikrodenetleyiciye yüklenen [**JTAGenum**](https://github.com/cyphunk/JTAGenum/) aracını kullanmaktır.

**JTAGenum** ile önce tarama için kullanılacak mikrodenetleyici pinlerini belirleyin. Pin dizilimine bakın, ardından bu pinleri hedef karttaki olası test noktalarına bağlayın.<sup>[[9]](#references)</sup>

JTAG pinlerini belirlemenin **üçüncü bir yolu** , bilinen bir ayak izini bulmak için **PCB'yi incelemektir** . Bazı kartlarda **Tag-Connect** ayak izi bulunur. Ancak Tag-Connect, JTAG, SWD, UART veya başka bir arayüz taşıyabilen bir konektör sistemidir; tek başına pinlerin JTAG olduğunu kanıtlamaz. Ardından bileşen veri sayfaları ve süreklilik ölçümleri gerçek sinyalleri belirlemeye yardımcı olabilir.<sup>[[11]](#references)</sup>

### JTAGenum

**JTAGenum** , bilinmeyen JTAG pin dizilimlerini kaba kuvvetle taramak ve komut yazmaçlarını numaralandırmak için Arduino uyumlu bir MCU’ya veya deneysel olarak Raspberry Pi’ye yükleyebileceğiniz bir araçtır.<sup>[[3]](#references)</sup>

- Arduino: D2–D11 dijital pinlerini şüpheli JTAG pedlerine/test noktalarına (en fazla 10 adet) ve Arduino GND’yi hedefin GND’sine bağlayın. Güç hattının güvenli olduğundan emin değilseniz hedefe ayrı bir güç kaynağı kullanın. 3.3 V mantık seviyesini tercih edin (ör. Arduino Due) veya 1.8–3.3 V hedefleri yoklarken seviye dönüştürücü/seri direnç kullanın.
- Raspberry Pi: Pi derlemesi kullanılabilir GPIO sayısını sınırlar (bu nedenle taramalar daha yavaştır); güncel pin eşlemesi ve kısıtlamalar için depoyu kontrol edin.

Yazılımı yükledikten sonra 115200 baud hızında seri monitörü açın ve yardım için `h` gönderin. Tipik iş akışı:

- `l` yanlış pozitifleri önlemek için döngü bağlantılarını bulur
- `r` gerekirse dahili pull-up dirençlerini açıp kapatır
- `s` TCK/TMS/TDI/TDO’yu (bazen TRST/SRST’yi de) tarar
- `y` belgelenmemiş işlem kodlarını bulmak için IR’ı kaba kuvvetle tarar
- `x` pin durumlarının boundary-scan anlık görüntüsünü alır

![JTAG - JTAGenum: x pin durumlarının boundary-scan anlık görüntüsünü alır](<../../images/image (939).png>)

![JTAG - JTAGenum: x pin durumlarının boundary-scan anlık görüntüsünü alır](<../../images/image (578).png>)

![JTAG - JTAGenum: x pin durumlarının boundary-scan anlık görüntüsünü alır](<../../images/image (774).png>)



Geçerli bir TAP bulunursa, bulunan pinleri belirten ve `FOUND!` ile başlayan satırlar görürsünüz.

#### <span class="translation-source-anchor" id="jtagenum-safety-tips"></span>JTAGenum güvenlik ipuçları

- Toprak bağlantısını her zaman ortak kullanın ve bilinmeyen pinlere hedef Vtref değerinin üzerinde gerilim uygulamayın. Emin değilseniz aday pinlere seri olarak 100–470 Ω direnç ekleyin.
- Cihaz 4 telli JTAG yerine SWD/SWJ kullanıyorsa JTAGenum bunu algılayamayabilir; SWD araçlarını veya SWJ-DP destekleyen bir adaptörü deneyin.

### <span class="translation-source-anchor" id="gpio-pin-discovery-with-go-jtagenum"></span>go-jtagenum ile GPIO pini keşfi

Beslemesi açık, ortak toprak bağlantısı doğrulanmış ve G/Ç gerilimi uyumlu bir hedefte `go-jtagenum`, Raspberry Pi GPIO pinlerinden olası JTAG sinyallerini sıralayabilir. `-pins` JSON'u etiketleri **GPIO numaralarına** eşler; fiziksel başlık konumlarına değil.<sup>[[5]](#references)</sup> SSD örneğinde, ilk IDCODE taraması ayrıca değerleri sürekli değişen ve gerçekçi olmayan uzunlukta bir zincir bildirdi: TDO için aday bir hattaki değişim tek başına geçerli bir TAP olduğunu kanıtlamaz. Olası sonucu, bilinen bir bit desenini TDI'dan tek bitlik BYPASS yazmacı üzerinden TDO'ya kaydıran BYPASS taramasıyla yeniden doğrulayın.<sup>[[4]](#references)</sup>

```bash
PINS='{ "pin2": 2, "pin3": 3, "pin9": 9, "pin10": 10, "pin14": 14, "pin15": 15 }'
go-jtagenum -pins "$PINS" -command scan_idcode -delay-tck 50
go-jtagenum -pins "$PINS" -command scan_bypass -delay-tck 50
```

Bu kartta BYPASS, `TCK=10`, `TMS=14`, `TDI=9` ve `TDO=15` değerlerini doğruladı; ek pinler yalnızca olası **nTRST** adaylarıydı. Bir aday tüm sıfırları veya tutarsız bir desen döndürüyorsa bağlantıyı, hedefin beslemesini ve pull-up dirençlerini kontrol edin, ve pine sinyal atamadan önce saat/sıfırlama gecikmelerini kontrol edin.<sup>[[4]](#references)[[5]](#references)</sup> Araç, bulunan eşlemeyi yeniden sınamak için `-known-pins` seçeneğini `test_bypass` ile birlikte de kabul eder.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="characterize-an-undocumented-tap-with-urjtag"></span>Belgelenmemiş bir TAP'i UrJTAG ile karakterize etme

Keşfedilen pin dizilimi, hata ayıklama için gereken komut yazmacı (IR) işlem kodlarını veya veri yazmacı (DR) genişliklerini belirlemez. Raspberry Pi GPIO kablosunu destekleyen bir UrJTAG derlemesinde, bulunan eşlemeyi ayarlayın ve sırasıyla `idcode`, `detect` ve ardından `discover` komutlarını çalıştırın. SSD örneği bir TAP, dört bitlik bir IR ve farklı IR değerleri için farklı DR genişlikleri döndürdü. `-1` DR uzunluğu veya “TDO 0'da takılı kaldı” sonucu kullanılabilir bir yazmaç tanımı değildir; genişlik atamak yerine zamanlamayı, kablolamayı ve seçili komutu inceleyin.<sup>[[4]](#references)</sup>

```text
jtag> cable gpio tck=10 tdi=9 tms=14 tdo=15
jtag> idcode
jtag> detect
jtag> discover
```

Bu, TAP keşif çalışmasıdır; otomatik CPU tanımlama değildir: elde edilen IDCODE değerini cihaz belgeleriyle ve desteklenen OpenOCD hedefleriyle karşılaştırın. UrJTAG'in yerel üretici veritabanı, geçerli bir kimliği bilinmiyor olarak etiketleyebilir.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="first-contact-with-openocd-scan-and-idcode"></span>OpenOCD ile ilk bağlantı (tarama ve IDCODE)

OpenOCD, JTAG/SWD için fiilî açık kaynaklı yazılımdır. Desteklenen bir adaptörle zinciri tarayabilir ve IDCODE değerlerini okuyabilirsiniz:<sup>[[1]](#references)</sup>

- J-Link ile genel bir örnek:
```
openocd -f interface/jlink.cfg -c "transport select jtag; adapter speed 1000" \
  -c "init; scan_chain; shutdown"
```
- Yerleşik USB-JTAG'li ESP32-S3 (harici hata ayıklama probu gerekmez):<sup>[[2]](#references)</sup>
```
openocd -f board/esp32s3-builtin.cfg -c "init; scan_chain; shutdown"
```
### <span class="translation-source-anchor" id="notes"></span>Notlar

- IDCODE sonucu "tümü bir/tümü sıfır" ise kablolamayı, beslemeyi, Vtref'i ve bağlantı noktasının sigortalar/seçenek baytları tarafından kilitlenmediğini kontrol edin.
- Bilinmeyen zincirleri başlatırken TAP ile elle etkileşim kurmak için OpenOCD'nin düşük seviyeli `irscan`/`drscan` komutlarına bakın.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="bring-an-undocumented-target-into-openocd"></span>Belgelenmemiş bir hedefi OpenOCD'ye ekleme

TAP kimliği ve IR uzunluğu bilindiğinde, OpenOCD'nin `cpu/`, `target/` ve `board/` betiklerinde **eşleşen bir CPU mimarisi** arayın, ardından bağdaştırıcı ve hedef için ayrı yapılandırmalar oluşturun.<sup>[[4]](#references)[[6]](#references)</sup> Aşağıdaki Pi GPIO eşlemesi ve ARCv2 hedefi, test edilmiş SSD örneğidir; evrensel bir JTAG yapılandırması değildir. ARC hedefi seçimi ve hata ayıklama ayarları bu aygıtta başarılı olan varsayımlardı; başka bir kartta hedefin ölçülen kimliğini, IR uzunluğunu, mimarisini ve GPIO numaralarını kullanın.<sup>[[4]](#references)</sup>

```tcl
# raspberrypi-io.cfg
source [find interface/raspberrypi-native.cfg]
transport select jtag
adapter gpio tck -chip 0 10
adapter gpio tms -chip 0 14
adapter gpio tdi -chip 0 9
adapter gpio tdo -chip 0 15
adapter speed 100
```

```tcl
# target.cfg: ARCv2 example only
source [find cpu/arc/hs.tcl]
set _CHIPNAME arc-em
set _TARGETNAME $_CHIPNAME.cpu
jtag newtap $_CHIPNAME cpu -irlen 4 -ircapture 0x1 -expected-id 0x100434b1
target create $_TARGETNAME arcv2 -chain-position $_TARGETNAME
$_TARGETNAME configure -coreid 0
$_TARGETNAME configure -dbgbase 0
$_TARGETNAME configure -event reset-assert "arc_hs_reset $_TARGETNAME"
arc_hs_init_regs
$_TARGETNAME arc cache l2 auto 1
```

`openocd -f raspberrypi-io.cfg -f target.cfg` komutunu çalıştırın ve belleği okumadan önce TAP incelemesinin başarılı olduğunu doğrulayın. Örnek, `4444` numaralı bağlantı noktasında Telnet'i, `3333` numaralı bağlantı noktasında ise GDB sunucusunu açtı; tek başına tanınan bir IDCODE, seçilen CPU hedefinin incelenebileceğini veya hata ayıklanabileceğini kanıtlamaz.<sup>[[4]](#references)</sup> Bağdaştırıcı, yeniden eşlemeye `adapter gpio` izin veriyorsa, Raspberry Pi GPIO'larının bir çıkış kartında JTAG olarak etiketlenmiş pinlerle aynı olması gerekmez.<sup>[[4]](#references)[[6]](#references)</sup>

## <span class="translation-source-anchor" id="halting-the-cpu-and-dumping-memoryflash"></span>CPU'yu durdurma ve bellek/flash dökümü alma

TAP tanındıktan ve bir hedef betiği seçildikten sonra çekirdeği durdurabilir, bellek bölgelerinin veya dahili flash'ın dökümünü alabilirsiniz. Örnekler (hedefi, taban adreslerini ve boyutları ayarlayın):<sup>[[1]](#references)</sup>

- Başlatma sonrasında genel hedef:
```
openocd -f interface/jlink.cfg -f target/stm32f1x.cfg \
  -c "init; reset halt; mdw 0x08000000 4; dump_image flash.bin 0x08000000 0x00100000; shutdown"
```
- RISC‑V SoC (varsa SBA'yı tercih edin):
```
openocd -f interface/ftdi/ft232h.cfg -f target/riscv.cfg \
  -c "init; riscv set_prefer_sba on; halt; dump_image sram.bin 0x80000000 0x20000; shutdown"
```
- ESP32‑S3, OpenOCD yardımcı işlevi üzerinden programlama veya okuma:<sup>[[2]](#references)</sup>
```
openocd -f board/esp32s3-builtin.cfg \
  -c "program_esp app.bin 0x10000 verify exit"
```

### <span class="translation-source-anchor" id="memory-dumping-tips"></span>Bellek Dökümü İpuçları

- Uzun dökümler almadan önce belleği hızlıca kontrol etmek için `mdw/mdh/mdb` kullanın.
- Çok aygıtlı zincirlerde hedef olmayan aygıtları BYPASS olarak ayarlayın veya tüm TAP'leri tanımlayan bir kart dosyası kullanın.

Belgelenmemiş bir bellek eşlemesi için SSD araştırmasında, tanınabilir denetleyici dizelerini bulmak amacıyla 1 MiB'lık bir döküm incelendi; ardından OpenOCD üzerinden mimari destekli bir GDB kullanılarak `$pc`, ayrıştırma ve yazmaçlar incelendi. Bu canlı adresler, ikinci bir bölgenin dökümünün alınmasına yön verdi; döküm, ARC destekli bir Ghidra derlemesindeki eşleşen talimatlarla karşılaştırılarak kontrol edildi. Dizeler tek başına yalnızca makullük kontrolüdür; görüntünün eksiksiz olduğunu veya doğru eşlendiğini kanıtlamaz.<sup>[[4]](#references)</sup> Daha kapsamlı statik analiz adımları için [aygıt yazılımı analizi](../firmware-analysis/) bölümüne bakın.

## <span class="translation-source-anchor" id="boundaryscan-tricks-extestsample"></span>Sınır tarama püf noktaları (EXTEST/SAMPLE)

CPU hata ayıklama erişimi kilitli olsa bile sınır tarama hâlâ kullanılabilir olabilir. UrJTAG/OpenOCD ile şunları yapabilirsiniz:<sup>[[1]](#references)</sup>
- Sistem çalışırken pin durumlarının anlık görüntüsünü almak için SAMPLE kullanın (veri yolu etkinliğini bulun, pin eşlemesini doğrulayın).
- Pinleri sürmek için EXTEST kullanın (ör. kart bağlantıları elveriyorsa, çevrimdışı okumak üzere harici SPI flash hatlarını MCU üzerinden bit-bang yöntemiyle sürün).

FT2232x bağdaştırıcısıyla temel UrJTAG akışı:
```
jtag> cable ft2232 vid=0x0403 pid=0x6010 interface=1
jtag> frequency 100000
jtag> detect
jtag> bsdl path /path/to/bsdl/files
jtag> instruction EXTEST
jtag> shift ir
jtag> dr  <bit pattern for boundary register>
```
Sınır yazmacındaki bit sıralamasını öğrenmek için aygıtın BSDL dosyası gerekir. Bazı üreticilerin üretim aşamasında sınır tarama hücrelerini kilitlediğini unutmayın.

## <span class="translation-source-anchor" id="modern-targets-and-notes"></span>Modern hedefler ve notlar

- ESP32‑S3/C3 yerleşik bir USB‑JTAG köprüsü içerir; OpenOCD harici bir prob olmadan doğrudan USB üzerinden iletişim kurabilir. Sorun giderme ve dökümler için oldukça kullanışlıdır.<sup>[[2]](#references)</sup>
- RISC‑V hata ayıklama (v0.13+) OpenOCD tarafından yaygın biçimde desteklenir; çekirdek güvenli şekilde durdurulamıyorsa belleğe erişmek için SBA’yı tercih edin.
- Birçok MCU hata ayıklama kimlik doğrulaması ve yaşam döngüsü durumları uygular. Güç doğru olduğu hâlde JTAG çalışmıyor gibi görünüyorsa cihaz kapalı duruma geçecek şekilde kalıcı olarak yapılandırılmış olabilir veya kimliği doğrulanmış bir prob gerektiriyor olabilir.

## <span class="translation-source-anchor" id="defenses-and-hardening-what-to-expect-on-real-devices"></span>Savunma ve sağlamlaştırma (gerçek cihazlarda karşılaşılabilecekler)

- Üretimde JTAG/SWD’yi kalıcı olarak devre dışı bırakın veya kilitleyin (ör. STM32 RDP düzey 2, PAD JTAG’yi devre dışı bırakan ESP eFuse’ları, NXP/Nordic APPROTECT/DPAP).
- Üretim erişimini korurken kimliği doğrulanmış hata ayıklama gerektirin (ARMv8.2‑A ADIv6 Hata Ayıklama Kimlik Doğrulaması, OEM tarafından yönetilen sorgu-yanıt).
- Kolay erişilebilir test pedlerini yönlendirmeyin; test via’larını kartın içine gömün, TAP’ı yalıtmak için dirençleri sökün/takın, anahtarlı konektörler veya pogo pinli fikstürler kullanın.
- Açılışta hata ayıklama kilidi: TAP’ı güvenli önyüklemeyi zorunlu kılan erken ROM aşamasının arkasında tutun.

Diğer kart arayüzleri ve sinyal analizi görevleri için [Donanım Hackleme genel bakışına](README.md) göz atın.

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [OpenOCD Kullanım Kılavuzu – JTAG komutları ve yapılandırma](https://openocd.org/doc-release/html/JTAG-Commands.html)
- [2] [Espressif ESP32‑S3 JTAG hata ayıklama (USB‑JTAG, OpenOCD kullanımı)](https://docs.espressif.com/projects/esp-idf/en/latest/esp32s3/api-guides/jtag-debugging/)
- [3] [JTAGenum – Arduino tabanlı JTAG pin dizilimi tarayıcısı](https://github.com/cyphunk/JTAGenum)
- [4] [VoidStar Security — Raspberry Pi ile JTAG korsanlığı](https://voidstarsec.com/blog/jtag-pifex)
- [5] [gremwell/go-jtagenum — GPIO JTAG numaralandırma](https://github.com/gremwell/go-jtagenum)
- [6] [OpenOCD Kullanım Kılavuzu — Hata Ayıklama Adaptörü Yapılandırması](https://openocd.org/doc-release/html/Debug-Adapter-Configuration.html)
- [7] [IEEE 1149.1 çalışma grubu — JTAG ve sınır taraması](https://sagroups.ieee.org/1149/1/)
- [8] [JTAGulator belgeleri](https://github.com/grandideastudio/jtagulator/wiki)
- [9] [JTAGenum — Arduino JTAG pinlerinin numaralandırılması](https://github.com/cyphunk/JTAGenum/)
- [10] [Arm — Çok aygıtlı sistemler için düşük pin sayılı hata ayıklama arayüzleri](https://developer.arm.com/-/media/Arm%20Developer%20Community/PDF/Low_Pin-Count_Debug_Interfaces_for_Multi-device_Systems.pdf)
- [11] [Tag-Connect — Hata ayıklama ve programlama kablosu ayak izleri](https://www.tag-connect.com/info/)

{{#include ../../banners/hacktricks-training.md}}
