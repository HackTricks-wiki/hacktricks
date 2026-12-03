# <span class="translation-source-anchor" id="side-channel-analysis-attacks"></span>Yan Kanal Analizi Saldırıları

{{#include ../../banners/hacktricks-training.md}}

Yan kanal saldırıları, cihazın mantıksal arayüzünün bir parçası *olmayan* , ancak dahili durumla *ilişkili* fiziksel veya mikro mimari "sızıntıları" gözlemleyerek sırları ortaya çıkarır.  Örnekler, bir akıllı kartın çektiği anlık akımı ölçmekten ağ üzerinden CPU güç yönetimi etkilerini kötüye kullanmaya kadar uzanır.

Erişilebilir ARM hata ayıklama donanımına sahip bir hedefte [SWO üzerinden CoreSight ETM izleme](arm-coresight-instruction-tracing.md), güç veya EM kayıtlarının yanında bir yürütme yolu referansı sağlayabilir; bu bir hata ayıklama izidir, sızıntı kanalı değildir.<sup>[[17]](#references)</sup>

---

## <span class="translation-source-anchor" id="main-leakage-channels"></span>Başlıca Sızıntı Kanalları

| Kanal | Tipik Hedef | Ölçüm Araçları |
|---------|---------------|-----------------|
| Güç tüketimi | Akıllı kartlar, IoT MCU'ları, FPGA'lar | Osiloskop ve şönt direnç veya diferansiyel prob; CW503, problar/LNA'lar için bir güç kaynağıdır, kendisi bir prob değildir<sup>[[11]](#references)</sup> |
| Elektromanyetik alan (EM) | CPU'lar, RFID, AES hızlandırıcıları | H-alan/yakın alan probu ve düşük gürültülü yükselteç ile osiloskop veya RTL-SDR gibi bir SDR alıcısı<sup>[[13]](#references)</sup> |
| Yürütme süresi / önbellekler | Masaüstü ve bulut CPU'ları | Yüksek hassasiyetli zamanlayıcılar (`rdtsc`/`rdtscp`) veya uzaktan uçuş süresi ölçümü |
| Akustik / mekanik | Klavyeler, 3B yazıcılar, yazıcılar, röleler ve CPU voltaj regülatörleri | MEMS mikrofonu veya lazer vibrometresi<sup>[[6]](#references)[[9]](#references)[[14]](#references)[[15]](#references)</sup> |
| Optik ve termal | Durum LED'leri, ekranlar, DRAM ve termal olarak bağlantılı cihazlar | Fotodiyot, yüksek hızlı kamera veya IR kamera<sup>[[7]](#references)[[16]](#references)</sup> |
| Hata enjeksiyonu | ASIC/MCU kriptografisi | Saat/gerilim hatası, EMFI veya lazer enjeksiyonu |

---

## <span class="translation-source-anchor" id="power-analysis"></span>Güç Analizi

### <span class="translation-source-anchor" id="simple-power-analysis-spa"></span>Basit Güç Analizi (SPA)
*Tek* bir izleme kaydını gözlemleyin ve dallanmalar, modüler çarpma veya farklı komut dizileri gibi işlemlerle görünür özellikleri ilişkilendirin.<sup>[[1]](#references)</sup>

Kesin kurulum hedefe özgüdür. Aşağıda, osiloskop ve hedef bağlanıp yapılandırıldıktan sonra güncel üst düzey ChipWhisperer yakalama API'si kullanılmıştır:<sup>[[1]](#references)</sup>

```python
import chipwhisperer as cw

scope = cw.scope()
scope.default_setup()
target = cw.target(scope)
ktp = cw.ktp.Basic()
key, plaintext = ktp.next()
trace = cw.capture_trace(scope, target, plaintext, key)
if trace is not None:
    print(trace.wave)  # NumPy array of power samples
```

### <span class="translation-source-anchor" id="differentialcorrelation-power-analysis-dpacpa"></span>Diferansiyel/İlişkisel Güç Analizi (DPA/CPA)
Birden fazla izleme kaydı alın, `k` anahtar baytına ilişkin bir hipotez oluşturun, Hamming ağırlığı (HW) veya Hamming uzaklığı (HD) sızıntı modeli hesaplayın ve bunu her örnekle ilişkilendirin. Gerekli izleme kaydı sayısı hedefe, gürültüye, hizalamaya, karşı önlemlere ve sızıntı modeline bağlıdır; sabit bir eşik değildir.
```python
import numpy as np
corr = np.corrcoef(leakage_model(k), traces[:,sample])
```
CPA standart bir başlangıç yöntemidir. Sızıntının doğrusal olmadığı veya izleme kayıtlarının kötü hizalandığı durumlarda şablon saldırıları, karşılıklı bilgi analizi ve makine öğrenimi yaklaşımları yararlı olabilir.

---

## <span class="translation-source-anchor" id="electromagnetic-analysis-ema"></span>Elektromanyetik Analiz (EMA)
Yakın alan EM analizi, besleme hattına şönt yerleştirmeden veriye bağlı etkinliği gözlemleyebilir. Bu yöntem mutlaka güç izindeki sinyalin aynısını ortaya çıkarmaz: probun konumu, yönü, bant genişliği, ön uç kazancı, tetikleme kalitesi ve mesafe önem taşır.

---

## <span class="translation-source-anchor" id="timing--micro-architectural-attacks"></span>Zamanlama ve Mikro Mimari Saldırıları
Modern CPU'lar, paylaşılan kaynaklar üzerinden sırları sızdırır:
* **Hertzbleed (2022)** – Veriye bağlı dinamik gerilim ve frekans ölçeklendirmesi, uzaktan zamanlama kanalı oluşturur. Uçtan uca ilk anahtar kurtarma gösterimi SIKE'yi hedef almıştır; sonraki çalışmalar başka ilkeleri de ele almaktadır.<sup>[[2]](#references)</sup>
* **Downfall / Gather Data Sampling (Intel, 2023)** – Geçici yürütme, vektör gather komutlarının kullandığı verileri güvenlik sınırları arasından açığa çıkarabilir.<sup>[[3]](#references)</sup>
* **Zenbleed (AMD, 2023)** – Spekülatif vektör yazmaç durumunun yanlış işlenmesi, aynı fiziksel çekirdekteki verileri açığa çıkarabilir.<sup>[[4]](#references)</sup>
* **Inception (AMD, 2023)** – Geçici yürütme saldırısı, saldırganın kontrolündeki yanlış tahmin gadget'ları oluşturmak için hayalet yürütmeyi geçici yürütme sırasında eğitimle birleştirir.<sup>[[5]](#references)</sup>

---

## <span class="translation-source-anchor" id="acoustic--optical-attacks"></span>Akustik ve Optik Saldırılar
Kontrollü bir deneyde, yakındaki bir cep telefonunun mikrofonu da kullanılarak dizüstü bilgisayar sesinden RSA anahtarları kurtarmak için akustik sızıntıdan yararlanılmıştır, yakındaki bir cep telefonunun mikrofonu da kullanılarak.<sup>[[6]](#references)</sup> 2023'te yapılan ayrı bir klavye çalışmasında, yakındaki bir telefondan alınan kayıtlarla eğitildiğinde tuş vuruşları %95, Zoom ses kayıtlarıyla eğitildiğinde ise %93 doğrulukla sınıflandırılmıştır; bu rakamlar, makalede ele alınan eğitilmiş cihaz deneyimini tanımlar; rastgele bir klavyeye veya kurbana genellenemez.<sup>[[9]](#references)</sup> Durum LED'lerinden yayılan optik sinyaller de işlenen verilerle ilişkilendirilebilir. Bu sonuçlar hedefe ve kuruluma özgüdür; menzillerini veya başarı oranlarını ilgisiz cihazlar için genellemeyin.<sup>[[7]](#references)</sup>

---

## <span class="translation-source-anchor" id="fault-injection--differential-fault-analysis-dfa"></span>Hata Enjeksiyonu ve Diferansiyel Hata Analizi (DFA)
Kontrollü hataları yan kanal gözlemleriyle birleştirmek, bazı algoritmalar ve uygulamalar için anahtar arama alanını daraltabilir. Yaygın laboratuvar platformları arasında ChipWhisperer'ın voltaj/saat darbeleri oluşturma özellikleri ve ChipSHOUTER veya PicoEMP gibi özel EM hata enjeksiyon araçları yer alır. Önceki taslaktaki “1 ns'nin altında” açıklaması bir teknik özellik olarak kullanılmamalıdır: ChipSHOUTER'ın yayımlanmış kılavuzunda, 1 mm uçla **15–80 ns** ve 4 mm uçla **24–480 ns** tipik enjekte edilen darbe genişlikleri listelenir (tetikleme/darbe titreşimi pikosaniye cinsinden belirtilmiş olsa da). Gerekli zamanlama çözünürlüğü, probun yerleştirilmesi ve hatalı çıktıların sayısı hedefe ve hata modeline bağlıdır.<sup>[[1]](#references)[[10]](#references)</sup>

## <span class="translation-source-anchor" id="unverified-research-leads-retained-from-the-earlier-draft"></span>Önceki Taslaktan Korunan Doğrulanmamış Araştırma İpuçları

Önceki taslakta ayrıca şunlar iddia edilmişti: RTL-SDR kullanarak **500 MHz–3 GHz** EM düzeneğiyle **10 cm** 'den daha uzaktan bir STM32 anahtarının kurtarılması; “Black Hat 2023”te bir dakikadan kısa sürede AES tur anahtarını açığa çıkaran bir DDR4 etkinlik LED'i; ve **GlitchKit-R5** adlı, 2025'te geliştirilmiş açık kaynaklı bir RISC-V hata enjeksiyon platformu. Bu denetim sırasında eşleşen birincil makale, konferans materyali veya proje deposu bulunamadı. Bu kesin ayrıntılar, doğrulanmış sonuçlar veya araç önerileri olarak değil, arama/tekrarlama ipuçları olarak korunmuştur.

---

## <span class="translation-source-anchor" id="typical-attack-workflow"></span>Tipik Saldırı İş Akışı
1. Sızıntı kanalını ve bağlantı noktasını belirleyin (VCC pini, dekuplaj kondansatörü, yakın alan noktası).
2. Tetikleyici ekleyin (GPIO veya örüntü tabanlı).  
3. Seçilen istatistiksel test için yeterli sayıda iz toplayın; açık metni/şifreli metni ve diğer üst verileri kaydedin.
4. Ön işleme uygulayın (hizalama, ortalamayı çıkarma, alçak/yüksek geçiren filtre, dalgacık, PCA).
5. İstatistiksel veya makine öğrenmesiyle anahtar kurtarma (CPA, MIA, DL-SCA).
6. Aykırı değerleri doğrulayın ve yineleyin.

---

## <span class="translation-source-anchor" id="defences--hardening"></span>Savunmalar ve Güçlendirme
* **Sabit zamanlı** uygulamalar ve bellek açısından zorlayıcı algoritmalar.
* **Maskeleme/karıştırma** – sırları rastgele paylara bölün; birinci derece direnç TVLA ile sertifikalandırılır.
* **Gizleme** – yonga üzeri voltaj regülatörleri, rastgeleleştirilmiş saat, çift raylı mantık, EM kalkanları.
* **Hata tespiti** – yedekli hesaplama, eşik imzaları.
* **Operasyonel** – kripto çekirdeklerinde DVFS/turbo'yu devre dışı bırakın, SMT'yi yalıtın, çok kiracılı bulutlarda aynı makinede birlikte barındırmayı yasaklayın.

---

## <span class="translation-source-anchor" id="tools--frameworks"></span>Araçlar ve Çerçeveler
* **ChipWhisperer-Husky** (2024) – 500 MS/s osiloskop + Cortex-M tetikleyicisi; yukarıdaki gibi Python API'si.<sup>[[1]](#references)</sup>
* **Riscure Inspector ve hata enjeksiyon ürünleri** – ticari analiz ve otomatik test araçları.
* **scaaml** – TensorFlow tabanlı derin öğrenme SCA araçları ve veri kümeleri.<sup>[[12]](#references)</sup>
* **pyecsca** – kara kutu ECC uygulamalarını yan kanal analizleriyle tersine mühendislik için açık kaynaklı araç takımı.<sup>[[8]](#references)</sup>

---

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [ChipWhisperer Belgeleri](https://chipwhisperer.readthedocs.io/en/latest/)
- [2] [Hertzbleed Saldırı Makalesi](https://www.hertzbleed.com/)
- [3] [Downfall: Spekülatif Veri Toplamadan Yararlanma](https://downfall.page/)
- [4] [Zenbleed](https://lock.cmpxchg8b.com/zenbleed.html)
- [5] [Inception: Geçici Yürütmede Eğitimle Yeni Saldırı Yüzeylerini Ortaya Çıkarma](https://comsec.ethz.ch/research/microarch/inception/)
- [6] [Düşük Bant Genişlikli Akustik Kriptanalizle RSA Anahtarının Çıkarılması](https://eprint.iacr.org/2013/857.pdf)
- [7] [Optik Yayılımlardan Bilgi Sızıntısı](https://ora.ox.ac.uk/objects/uuid%3A4fe94cf8-052a-4025-a312-4a62f58fffac)
- [8] [pyecsca yapıt belgeleri](https://artifacts.iacr.org/tches/2024/a26/readme.html)
- [9] [Klavyelere Yönelik Pratik, Derin Öğrenme Tabanlı Akustik Yan Kanal Saldırısı](https://arxiv.org/abs/2308.01074)
- [10] [NewAE - ChipSHOUTER kullanım kılavuzu](https://media.newae.com/manuals/ChipSHOUTER_PRESS_1.3.pdf)
- [11] [ChipWhisperer belgeleri — CW503 prob güç kaynağı](https://chipwhisperer.readthedocs.io/en/latest/Tools/CW503%20Probe%20Power%20Supply.html)
- [12] [Google SCAAML belgeleri](https://google.github.io/scaaml/)
- [13] [FOSDEM — RTL-SDR kullanarak düşük maliyetli elektromanyetik yan kanal saldırıları gerçekleştirme](https://archive.fosdem.org/2019/schedule/event/sdr_em_sidechannel_attacks/attachments/slides/2931/export/events/attachments/sdr_em_sidechannel_attacks/slides/2931/robyns2019fosdem.pdf)
- [14] [Fikrî Mülkiyetin Şifresini Çözmek: 3B Yazıcıya Yönelik Akustik ve Manyetik Yan Kanal Saldırısı](https://arxiv.org/abs/2411.10887)
- [15] [USENIX Security — Yazıcılara Yönelik Akustik Yan Kanal Saldırıları](https://www.usenix.org/conference/usenixsecurity10/acoustic-side-channel-attacks-printers)
- [16] [DRAM Kullanarak Sıcaklığı Gözetlemek](https://bearhw.ece.vt.edu/content/dam/bearhw_ece_vt_edu/publications/caslab/xiong2019spying.pdf)
- [17] [Talimatları İzlemek: ETM, ITM ve TPIU ile Canlı ARM İzleme](https://voidstarsec.com/blog/arm-tracing-etm-itm)

{{#include ../../banners/hacktricks-training.md}}
