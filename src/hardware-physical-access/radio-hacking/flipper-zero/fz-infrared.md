# <span class="translation-source-anchor" id="fz---infrared"></span>FZ - Kızılötesi

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="intro"></span>Giriş <a href="#ir-signal-receiver-in-flipper-zero" id="ir-signal-receiver-in-flipper-zero"></a>

Kızılötesinin nasıl çalıştığı hakkında daha fazla bilgi için şuraya bakın:


{{#ref}}
../infrared.md
{{#endref}}

## Flipper Zero'daki IR sinyal alıcısı <a href="#ir-signal-receiver-in-flipper-zero" id="ir-signal-receiver-in-flipper-zero"></a>

Flipper Zero, yaygın IR uzaktan kumandalarından gelen sinyalleri yakalamak için demodüle edici bir IR alıcısı kullanır. Bazı telefonlarda, belirli Xiaomi modelleri de dahil olmak üzere, IR vericisi bulunur; ancak çoğu telefon uzaktan kumanda sinyallerini alamaz ve kodlarını çözemez.<sup>[[1]](#references)</sup>

Flipper'ın kızılötesi **alıcısı oldukça hassastır**. Hatta kumandayla TV'nin **arasında bir yerde** dururken bile **sinyali yakalayabilirsiniz** . Kumandayı doğrudan Flipper'ın IR bağlantı noktasına doğrultmanız gerekmez. Bu özellik, biri TV'nin yakınında dururken kanalları değiştirdiğinde ve hem siz hem de Flipper uzaktayken işe yarar.

Protokol kod çözme işlemi yazılımda gerçekleşir. Tanınan protokoller, kodu çözülmüş komutlar olarak saklanabilir; desteklenmeyen protokoller ise donanımın taşıyıcı frekansı ve zamanlama sınırlarına tabi olarak ham zamanlama verisi biçiminde yakalanıp yeniden oynatılabilir.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="actions"></span>İşlemler

### <span class="translation-source-anchor" id="universal-remotes"></span>Evrensel Kumandalar

Flipper Zero'nun evrensel kumanda modu, desteklenen TV'ler, ses ekipmanları, projektörler ve klimalar için kızılötesi veritabanındaki bilinen komutları sırayla dener. Her cihazı kontrol edebileceği garanti edilmez; yalnızca sahibi olduğunuz veya test etme izniniz bulunan ekipmanlarda kullanılmalıdır.<sup>[[1]](#references)</sup>

Evrensel Kumanda modundayken güç düğmesine basmanız yeterlidir; Flipper, bildiği tüm TV'lere art arda **"Gücü Kapat" komutlarını** gönderir: Sony, Samsung, Panasonic... ve diğerleri. TV sinyali aldığında tepki verir ve kapanır.

Bu tür kaba kuvvet denemeleri zaman alır. Sözlük ne kadar büyükse tamamlanması da o kadar uzun sürer. TV'den geri bildirim gelmediği için TV'nin tam olarak hangi sinyali tanıdığını öğrenmek mümkün değildir.

### <span class="translation-source-anchor" id="learn-new-remote"></span>Yeni Kumanda Öğren

Flipper Zero **bir kızılötesi sinyali yakalayabilir**. Protokolü ve komutu tanırsa kodu çözülmüş bir temsilini saklar; aksi takdirde daha sonra yeniden oynatmak için ham zamanlama verisini kaydedebilir.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [Flipper Zero Kızılötesi Bağlantı Noktasıyla TV'lerin Kontrolünü Ele Geçirme](https://blog.flipperzero.one/infrared/)

{{#include ../../../banners/hacktricks-training.md}}
