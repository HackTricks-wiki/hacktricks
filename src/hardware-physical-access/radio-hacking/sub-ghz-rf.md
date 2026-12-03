# Sub-GHz RF

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="garage-doors"></span>Garaj Kapıları

Garaj kapısı uzaktan kumandaları, bölgeye ve ürüne özgü çeşitli sub-GHz bantlarını kullanır. 300, 310, 315, 390 ve 433,92 MHz gibi frekanslarla karşılaşılır; ancak garaj kapıları için evrensel bir “300–190 MHz” bandı yoktur. İletim yapmadan önce hedefin etiketini, mevzuat bölgesini ve gözlemlenen sinyali belirleyin.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="car-doors"></span>Araç Kapıları

Birçok araç anahtarlığı **315 MHz veya 433,92 MHz** kullanır; seçimde bölgesel kurallar ve araç tasarımı etkilidir. Frekans tek başına 433 MHz'in 315 MHz'den daha uzun menzilli olmasını sağlamaz: iletim gücü, anten verimliliği, modülasyon, alıcı hassasiyeti, yayılım ve yerel düzenlemelerin tümü önemlidir. Avrupa'da genellikle 433,92 MHz, Kuzey Amerika ve Japonya'da ise yaygın olarak 315 MHz kullanılır.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="brute-force-attack"></span>**Kaba Kuvvet Saldırısı**

<figure><img src="../../images/image (1084).png" alt=""><figcaption></figcaption></figure>

Gösterilen sabit kodlu sistemde, her kodu beş kez yerine bir kez göndermek tahmini süreyi altı dakikaya indirir:

<figure><img src="../../images/image (622).png" alt=""><figcaption></figcaption></figure>

Sinyaller arasındaki 2 ms'lik beklemeyi kaldırmak, bu gösterimdeki süreyi yaklaşık üç dakikaya indirir.

Aday bit dizilerini üst üste bindirmek için De Bruijn dizisi kullanıldığında, alıcının gerekli bir başlangıç dizisi veya çerçeve sıfırlaması olmadan kesintisiz diziyi kabul etmesi koşuluyla, gösterilen saldırı yaklaşık sekiz saniyeye iner.<sup>[[3]](#references)</sup>

<figure><img src="../../images/image (583).png" alt=""><figcaption></figcaption></figure>

OpenSesame, bu saldırıyı uyumlu sabit kodlu sistemlere karşı uygular.<sup>[[5]](#references)</sup>

**Bir başlangıç dizisi gerektirmek De Bruijn Dizisi** optimizasyonunu önler ve **kayan kodlar bu saldırıyı engeller** (kodun kaba kuvvetle kırılamayacak kadar uzun olduğu varsayımıyla).

## <span class="translation-source-anchor" id="sub-ghz-attack"></span>Sub-GHz Saldırısı

Bu sinyallere Flipper Zero ile saldırmak için şunları kontrol edin:


{{#ref}}
flipper-zero/fz-sub-ghz.md
{{#endref}}

## <span class="translation-source-anchor" id="rolling-codes-protection"></span>Kayan Kod Koruması

Otomatik garaj kapısı açıcıları, garaj kapısını açıp kapatmak için genellikle kablosuz bir uzaktan kumanda kullanır. Uzaktan kumanda, motoru etkinleştirerek kapıyı açıp kapatan garaj kapısı açıcısına **bir radyo frekansı (RF) sinyali gönderir** .

Birinin kod yakalayıcı olarak bilinen bir cihazı kullanarak RF sinyalini ele geçirmesi ve daha sonra kullanmak üzere kaydetmesi mümkündür. Buna **yeniden oynatma saldırısı** denir. Bu tür bir saldırıyı önlemek için birçok modern garaj kapısı açıcısı, **kayan kod** sistemi olarak bilinen daha güvenli bir şifreleme yöntemi kullanır.

**RF sinyali genellikle kayan kod kullanılarak iletilir**; bu, kodun her kullanımda değiştiği anlamına gelir. Bu, birinin sinyali **ele geçirmesini** ve garaja **yetkisiz** erişim sağlamak için **kullanmasını** **zorlaştırır** .

Kayan kod sisteminde uzaktan kumanda ile garaj kapısı açıcısı, uzaktan kumanda her kullanıldığında **yeni bir kod üreten** **ortak bir algoritmaya** sahiptir. Garaj kapısı açıcı yalnızca **doğru koda** yanıt verir; bu da birinin yalnızca bir kodu yakalayarak garaja yetkisiz erişim sağlamasını çok daha zorlaştırır.

### <span class="translation-source-anchor" id="missing-link-attack"></span>**Eksik Bağlantı Saldırısı**

Temel olarak, düğmeye basılmasını dinler ve uzaktan kumanda cihazın (örneğin aracın veya garajın) menzili dışındayken **sinyali yakalarsınız** . Ardından cihaza yaklaşır ve **yakalanan kodu kullanarak kilidi açarsınız**.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="full-link-jamming-attack"></span>Tam Bağlantı Karıştırma Saldırısı

> [!CAUTION]
> Kasıtlı RF paraziti birçok yargı bölgesinde yasa dışıdır ve güvenlik açısından önemli sistemleri aksatabilir. Karıştırma testlerini yalnızca yalıtımlı, yetkili bir laboratuvarda ve geçerli radyo düzenlemelerine uygun olarak gerçekleştirin.<sup>[[6]](#references)</sup>

Bir saldırgan, alıcının kodu çözmesini engellemek için **aracın veya alıcının yakınındaki sinyali karıştırabilir** , engellenen iletimi ayrı olarak yakalayabilir, karıştırmayı durdurabilir ve ardından yakalanan kodu yeniden gönderebilir.<sup>[[2]](#references)</sup>

Kurban bir noktada **arabayı kilitlemek için anahtarları** kullanır, ancak saldırı bu sırada kapıyı açmak için yeniden gönderilebilecek kadar çok "kapıyı kilitle" kodunu **kaydetmiş** olur (bir **frekans değişikliği gerekebilir** çünkü bazı arabalar kilitleme ve kilit açma için aynı kodları kullanır, ancak iki komutu farklı frekanslarda dinler).

> [!WARNING]
> **Karıştırma işe yarar**, ancak fark edilebilir; çünkü **arabayı kilitleyen kişi kapıların kilitli olduğundan emin olmak için kapıları kontrol ederse** arabanın kilidinin açık olduğunu fark eder. Ayrıca, bu tür saldırılardan haberdarlarsa, ‘kilitle’ düğmesine bastıklarında kapıların kilit **sesi** çıkarmadığını veya arabanın **ışıklarının** yanıp sönmediğini de fark edebilirler.

### <span class="translation-source-anchor" id="code-grabbing-attack--aka-rolljam-"></span>**Kod Yakalama Saldırısı (diğer adıyla ‘RollJam’)**

Bu, daha **gizli bir karıştırma tekniğidir**. Saldırgan sinyali karıştırır; böylece kurban kapıyı kilitlemeye çalıştığında işlem başarısız olur, ancak saldırgan **bu kodu kaydeder**. Ardından kurban düğmeye basarak **arabayı tekrar kilitlemeye çalışır** ve araba **bu ikinci kodu kaydeder**.<sup>[[2]](#references)</sup><sup>[[4]](#references)</sup>\
Hemen ardından **saldırgan ilk kodu gönderebilir** ve **araba kilitlenir** (kurban ikinci basışın arabayı kilitlediğini sanır). Ardından saldırgan, arabayı açmak için **çalınan ikinci kodu gönderebilir** (**"arabayı kilitle" kodunun arabayı açmak için de kullanılabildiği** varsayımıyla). Frekans değişikliği gerekebilir (çünkü bazı arabalar kilitleme ve kilit açma için aynı kodları kullanır, ancak iki komutu farklı frekanslarda dinler).

Bir RollJam uygulaması, alıcı bant genişliğinden yararlanır: karıştırıcı, aracın daha geniş bantlı alıcısının hassasiyetini düşürmek için uzaktan kumandanın taşıyıcı frekansına yeterince yakın bir frekansta yayın yaparken saldırganın daha dar bantlı alıcısı uzaktan kumandanın frekansına ayarlı kalır ve sinyali kaydetmeye devam edebilir. Kesin frekans farkı ve bant genişliği hedef donanıma bağlıdır.<sup>[[2]](#references)</sup>

> [!WARNING]
> Teknik özelliklerde görülen diğer uygulamalar, **kayan kodun gönderilen toplam kodun bir parçası** olduğunu gösteriyor. Yani gönderilen kod, ilk **12 biti kayan kod** , **sonraki 8 biti komut** (kilitleme veya kilit açma gibi) ve son 4 biti **sağlama toplamı** olan **24 bitlik bir anahtardır** . Bu türü uygulayan araçlar da doğal olarak saldırıya açıktır; çünkü saldırganın **her iki frekansta da herhangi bir kayan kodu kullanabilmesi** için yalnızca kayan kod bölümünü değiştirmesi yeterlidir.

> [!CAUTION]
> Saldırgan ilk kodu gönderirken kurban üçüncü bir kod gönderirse ilk ve ikinci kodun geçersiz hâle geleceğini unutmayın.

### <span class="translation-source-anchor" id="alarm-sounding-jamming-attack"></span>Alarmı Çaldıran Karıştırma Saldırısı

Bir araca takılmış satış sonrası kayan kod sistemi üzerinde yapılan testte, **aynı kodun iki kez gönderilmesi** alarmı ve immobilizer'ı hemen **etkinleştirerek** benzersiz bir **hizmet engelleme** fırsatı sağladı. İronik olan, alarmı **devre dışı bırakmanın** ve immobilizer'ı devre dışı bırakmanın yolunun **uzaktan kumandaya** **basmak** olmasıydı; bu da saldırgana **sürekli DoS saldırısı gerçekleştirme** olanağı sağlıyordu. Ya da kurban saldırıyı bir an önce durdurmak isteyeceğinden, daha fazla kod elde etmek için bu saldırıyı **önceki saldırıyla birleştirin** .<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [Flipper Zero belgeleri - bölgesel Sub-GHz frekansları](https://docs.flipper.net/zero/sub-ghz/frequencies)
- [2] [Değişken Kod Sistemlerini Atlatma - Andrew Mohawk](https://www.andrewmohawk.com/2016/02/05/bypassing-rolling-code-systems/)
- [3] [Samy Kamkar - DEF CON 23: Hacklediğiniz Gibi Sürün (OpenSesame)](https://samy.pl/defcon2015/)
- [4] [Bir Arabaya Nasıl Sızılır - YARD Stick One / RTL-SDR ile RollJam'in yeniden oluşturulması](https://hackaday.io/project/164566-how-to-hack-a-car/details)
- [5] [OpenSesame kaynak kodu](https://github.com/samyk/opensesame)
- [6] [FCC Uygulama Uyarısı - Sinyal Karıştırıcıların Denetimi](https://www.fcc.gov/document/jammer-enforcement)

{{#include ../../banners/hacktricks-training.md}}
