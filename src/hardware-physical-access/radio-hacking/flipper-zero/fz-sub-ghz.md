# FZ - Sub-GHz

{{#include ../../../banners/hacktricks-training.md}}

## Giriş <a href="#introduction" id="introduction"></a>

Flipper Zero, yerleşik modülüyle **300-928 MHz aralığındaki radyo frekanslarını alıp iletebilir** ; bu, yapılandırılan bölgeye ilişkin frekans kısıtlamalarına tabidir. Kapılar, bariyerler, radyo kilitleri, anahtarlar, kablosuz kapı zilleri, akıllı ışıklar ve diğer cihazlarda kullanılan uyumlu uzaktan kumandaları okuyabilir, kaydedebilir ve taklit edebilir.<sup>[[1]](#references)</sup>

<figure><img src="../../../images/image (714).png" alt=""><figcaption></figcaption></figure>

## Sub-GHz Donanımı <a href="#sub-ghz-hardware" id="sub-ghz-hardware"></a>

Flipper Zero, CC1101 alıcı-vericisine ve bir radyo antenine dayalı, yerleşik bir 1 GHz altı modüle sahiptir. Gerçek menzil; frekansa, antene, ortama ve vericiye bağlıdır. Flipper, elverişli koşullarda yaklaşık 50 metreye kadar menzil belirtir. Donanım 300-348 MHz, 387-464 MHz ve 779-928 MHz aralıklarını kapsarken, ürün yazılımı ve bölgesel kurallar iletim için ek kısıtlamalar getirir.<sup>[[1]](#references)[[2]](#references)</sup>

<figure><img src="../../../images/image (923).png" alt=""><figcaption></figcaption></figure>

## <span class="translation-source-anchor" id="actions"></span>İşlemler

### <span class="translation-source-anchor" id="frequency-analyser"></span>Frekans Analizörü

> [!TIP]
> Uzaktan kumandanın hangi frekansı kullandığını bulma

Analiz sırasında Flipper Zero, frekans yapılandırmasında kullanılabilen tüm frekanslardaki sinyal gücünü (RSSI) tarar. Flipper Zero, RSSI değeri en yüksek olan ve sinyal gücü -90 [dBm](https://en.wikipedia.org/wiki/DBm)'den yüksek frekansı görüntüler.<sup>[[1]](#references)</sup>

Uzaktan kumandanın frekansını belirlemek için şu adımları izleyin:

1. Uzaktan kumandayı Flipper Zero'nun sol tarafına, çok yakınına yerleştirin.
2. **Ana Menü** **→ Sub-GHz** bölümüne gidin.
3. **Frekans Analizörü**'nü seçin, ardından analiz etmek istediğiniz uzaktan kumandanın düğmesini basılı tutun.
4. Ekrandaki frekans değerini kontrol edin.

### <span class="translation-source-anchor" id="read"></span>Oku

> [!TIP]
> Kullanılan frekans hakkında bilgi bulma (kullanılan frekansı bulmanın başka bir yolu)

**Oku** seçeneği, yapılandırılmış frekansı ve modülasyonu dinler (varsayılan olarak 433,92 MHz AM). Desteklenen bir sinyali tanıdığında, ekranda kaydedilip daha sonra yeniden oynatılabilecek bilgiler görüntülenir.<sup>[[1]](#references)</sup>

Oku kullanılırken **sol düğmeye** basarak **yapılandırma yapmak** mümkündür.\
Şu anda **4 modülasyonu** (AM270, AM650, FM328 ve FM476) ve kayıtlı **birkaç önemli frekansı** vardır:

<figure><img src="../../../images/image (947).png" alt=""><figcaption></figcaption></figure>

İzin verilen herhangi bir frekansı seçebilirsiniz. Uzaktan kumandanın hangi frekansı kullandığından emin değilseniz **Frekans Atlama'yı AÇIK** konumuna getirin (varsayılan olarak kapalıdır); ardından Flipper sinyali yakalayıp frekansı bildirene kadar uzaktan kumandanın düğmesine birkaç kez basın.

> [!CAUTION]
> Frekanslar arasında geçiş yapmak zaman alır; bu nedenle geçiş sırasında iletilen sinyaller kaçırılabilir. Sinyali daha iyi almak için Frekans Analizörü ile belirlediğiniz sabit bir frekansı ayarlayın.

### <span class="translation-source-anchor" id="read-raw"></span>**Ham Okuma**

> [!TIP]
> Yapılandırılmış frekanstaki sinyali ele geçir (ve yeniden oynat)

**Ham Okuma** seçeneği, seçilen frekansta gönderilen sinyalleri kaydeder. Bu özellik, yetkili testler sırasında bir sinyali yakalamak ve yeniden oynatmak için kullanılabilir.<sup>[[1]](#references)</sup>

Varsayılan olarak **Ham Okuma da 433.92 MHz ve AM650 kullanır**. Okuma seçeneği farklı bir frekansta veya modülasyonda sinyal bulduysa, bu ayarları değiştirmek için Ham Okuma ekranında Sol tuşuna basın.

### <span class="translation-source-anchor" id="brute-force"></span>Kaba Kuvvet

Garaj kapısı gibi bir cihazın kullandığı protokolü biliyorsanız, **aday kodlar oluşturup bunları Flipper Zero ile göndermek** mümkün olabilir. `flipperzero-bruteforce` projesi, yaygın birkaç sabit kod protokolünü destekler.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="add-manually"></span>Manuel Ekle

> [!TIP]
> Yapılandırılmış protokol listesinden sinyal ekleyin

#### <span class="translation-source-anchor" id="list-of-supported-protocols"></span>Desteklenen protokollerin listesi <a href="#id-3iglu" id="id-3iglu"></a>

Manuel Ekle menüsü, Flipper Zero belgelerinde açıklanan protokol ön ayarlarını sunar.<sup>[[4]](#references)</sup>

| Princeton_433 (çoğu sabit kodlu sistemle çalışır) | 433.92 | Sabit  |
| -------------------------------------------------------------- | ------ | ------- |
| Güzel Flo 12bit_433                                             | 433.92 | Sabit  |
| Güzel Flo 24bit_433                                             | 433.92 | Sabit  |
| CAME 12bit_433                                                 | 433.92 | Sabit  |
| CAME 24bit_433                                                 | 433.92 | Sabit  |
| Linear_300                                                     | 300.00 | Sabit  |
| CAME TWEE                                                      | 433.92 | Sabit  |
| Gate TX_433                                                    | 433.92 | Statik  |
| DoorHan_315                                                    | 315.00 | Dinamik |
| DoorHan_433                                                    | 433.92 | Dinamik |
| LiftMaster_315                                                 | 315.00 | Dinamik |
| LiftMaster_390                                                 | 390.00 | Dinamik |
| Security+2.0_310                                               | 310.00 | Dinamik |
| Security+2.0_315                                               | 315.00 | Dinamik |
| Security+2.0_390                                               | 390.00 | Dinamik |

### <span class="translation-source-anchor" id="supported-sub-ghz-vendors"></span>Desteklenen Sub-GHz sağlayıcıları

Flipper Zero'nun desteklenen sağlayıcılar listesini kontrol edin.<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="supported-frequencies-by-region"></span>Bölgelere göre desteklenen frekanslar

İletim yapmadan önce resmi bölgesel frekans listesini kontrol edin.<sup>[[6]](#references)</sup>

### Test

> [!TIP]
> Kaydedilmiş frekansların dBm değerlerini al

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [Sub-GHz - Flipper Zero Kullanıcı Belgeleri](https://docs.flipperzero.one/sub-ghz)
- [2] [Texas Instruments CC1101 veri sayfası](https://www.ti.com/lit/ds/symlink/cc1101.pdf)
- [3] [tobiabocchi/flipperzero-bruteforce](https://github.com/tobiabocchi/flipperzero-bruteforce)
- [4] [Flipper Zero - Elle oluşturulmuş bir uzaktan kumanda ekleme](https://docs.flipperzero.one/sub-ghz/add-new-remote)
- [5] [Flipper Zero - Desteklenen Sub-GHz sağlayıcıları](https://docs.flipperzero.one/sub-ghz/supported-vendors)
- [6] [Flipper Zero - Bölgesel Sub-GHz frekansları](https://docs.flipperzero.one/sub-ghz/frequencies)

{{#include ../../../banners/hacktricks-training.md}}
