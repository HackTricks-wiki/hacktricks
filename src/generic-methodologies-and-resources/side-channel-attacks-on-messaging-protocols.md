# <span class="translation-source-anchor" id="delivery-receipt-side-channel-attacks-in-e2ee-messengers"></span>E2EE Mesajlaşma Uygulamalarında İletim Makburu Yan Kanal Saldırıları

{{#include ../banners/hacktricks-training.md}}

İletim makbuzları, modern uçtan uca şifreli (E2EE) mesajlaşma uygulamalarında zorunludur; çünkü istemcilerin, ratchet durumunu ve geçici anahtarları silebilmeleri için bir şifreli metnin ne zaman çözüldüğünü bilmeleri gerekir. Sunucu opak blob’ları iletir; bu nedenle cihaz onayları (çift tik), başarılı şifre çözme işleminin ardından alıcı tarafından gönderilir. Saldırgan tarafından tetiklenen bir eylem ile buna karşılık gelen iletim makburu arasındaki gidiş-dönüş süresini (RTT) ölçmek; cihaz durumunu, çevrimiçi varlığı açığa çıkaran ve gizli DoS saldırıları için kötüye kullanılabilen yüksek çözünürlüklü bir zamanlama kanalı oluşturur. Çok cihazlı “istemciye dağıtım” (client-fanout) kurulumları, kayıtlı her cihazın yoklama mesajının şifresini çözüp kendi makbuzunu göndermesi nedeniyle sızıntıyı artırır.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="delivery-receipt-sources-vs-user-visible-signals"></span>İletim makburu kaynakları ve kullanıcıya görünen sinyaller

Her zaman iletim makburu oluşturan, ancak kurbanda arayüzde iz bırakmayan mesaj türlerini seçin. Aşağıdaki tablo, deneysel olarak doğrulanmış davranışları özetler:<sup>[[1]](#references)</sup>

| Mesajlaşma uygulaması | Eylem | İletim makburu | Kurbana bildirim | Notlar |
|-----------|--------|------------------|---------------------|-------|
| **WhatsApp** | Metin mesajı | ● | ● | Her zaman fark edilir → yalnızca başlangıç durumunu belirlemek için kullanışlıdır. |
| | Tepki | ● | ◐ (yalnızca kurbanın mesajına tepki verildiğinde) | Kişinin kendi mesajlarına verdiği tepkiler ve tepkileri kaldırma sessiz kalır. |
| | Düzenleme | ● | Platforma bağlı sessiz anlık bildirim | Düzenleme süresi ≈20 dk; süre dolduktan sonra da onay gönderilir. |
| | Herkes için sil | ● | ○ | Arayüz yaklaşık 60 saat izin verir, ancak daha sonraki paketlere de onay gönderilir. |
| **Signal** | Metin mesajı | ● | ● | WhatsApp ile aynı sınırlamalar. |
| | Tepki | ● | ◐ | Kurbanın kendi tepkileri görünmez. |
| | Edit/Delete | ● | ○ | Sunucu yaklaşık 48 saatlik bir pencere uygular ve en fazla 10 düzenlemeye izin verir; ancak geç gelen paketler yine de onaylanır. |
| **Threema** | Metin mesajı | ● | ● | Çoklu cihaz alındıları birleştirilir; bu nedenle her yoklama için yalnızca bir RTT görünür. |

Gösterge: ● = her zaman, ◐ = koşullu, ○ = hiçbir zaman. Platforma bağlı arayüz davranışları metin içinde belirtilmiştir. Gerekirse okundu bilgilerini kapatın; ancak WhatsApp veya Signal'da teslim bilgileri kapatılamaz.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="attacker-goals-and-models"></span>Saldırganın amaçları ve modelleri

* **G1 – Cihaz parmak izi çıkarma:** Her yoklamada kaç alındı geldiğini sayın, işletim sistemini/istemciyi (Android, iOS veya masaüstü) çıkarsamak için RTT'leri kümelendirin ve çevrimiçi/çevrimdışı geçişleri izleyin.
* **G2 – Davranış izleme:** Yüksek frekanslı RTT serisini (yaklaşık 1 Hz kararlıdır) bir zaman serisi olarak ele alın ve ekranın açık/kapalı olmasını, uygulamanın ön planda/arka planda olmasını, işe gidiş geliş saatlerini, çalışma saatlerini vb. çıkarımlayın.
* **G3 – Kaynakları tüketme:** Hiç bitmeyen sessiz yoklamalar göndererek kurbanın her cihazındaki radyo ve CPU'ları uyanık tutun; böylece pil ve veri tüketilir, görüntülü arama kalitesi düşer.<sup>[[1]](#references)</sup>

Kötüye kullanım alanını tanımlamak için iki tehdit aktörü yeterlidir:<sup>[[1]](#references)</sup>

1. **Tüyler ürpertici tanıdık:** Kurbanla zaten bir sohbeti vardır ve mevcut mesaj kimliklerine bağlı kendi tepkilerini, tepki kaldırma işlemlerini veya tekrarlanan düzenleme/silme işlemlerini kötüye kullanır.
2. **Tekinsiz yabancı:** Tek kullanımlık bir hesap açar ve yerel konuşmada hiç var olmamış mesaj kimliklerine başvuran tepkiler gönderir; WhatsApp ve Signal, arayüz durum değişikliğini yok saysa bile bunların şifresini çözer ve alındı gönderir, dolayısıyla önceden bir konuşma olması gerekmez.

## <span class="translation-source-anchor" id="tooling-for-raw-protocol-access"></span>Ham protokol erişimi için araçlar

Kullanıcı arayüzü kısıtlamalarının dışında desteklenen paketleri oluşturup kesin zaman damgalarını kaydetmek için, temel E2EE protokolünün yeterli bölümünü açığa çıkaran istemcilerden yararlanın; rastgele mesaj kimliklerinin kullanılıp kullanılamayacağını her uygulama için kontrol edin:

* **WhatsApp:** [whatsmeow](https://github.com/tulir/whatsmeow) (Go, WhatsApp Web çoklu cihaz API'si) teslim alındılarını gönderip almayı belgeliyor; [Cobalt](https://github.com/Auties00/Cobalt) (resmî olmayan Java/Kotlin Web ve mobil API'si) tepki verme, düzenleme ve silme gibi mesaj işlemlerini belgeliyor. Her dahili çerçevenin açığa çıkarıldığını varsaymak yerine belgelenmiş API'lerini kullanın.<sup>[[3]](#references)[[4]](#references)</sup>
* **Signal:** [signal-cli](https://github.com/AsamK/signal-cli) CLI, JSON-RPC ve D-Bus arayüzleri sunar, [libsignal-service-java](https://github.com/signalapp/libsignal-service-java) ise Signal ile iletişim kurmak için kullanılan bir Java kitaplığıdır.<sup>[[5]](#references)[[7]](#references)</sup> Güncel `signal-cli` sözdizimi şöyledir: `sendReaction RECIPIENT --target-author --target-timestamp`; protokol güncellemelerinin işlenmeye devam etmesi için `receive` veya `daemon` çalışır durumda tutun.<sup>[[6]](#references)</sup> Kendi tepkisini değiştirme örneği:
  ```bash
  signal-cli -a +12025550100 sendReaction +12025550123 --target-author +12025550100 \
      --target-timestamp 1712345678901 --emoji "👍"
  signal-cli -a +12025550100 sendReaction +12025550123 --target-author +12025550100 \
      --target-timestamp 1712345678901 --remove
  ```
* **Threema:** Careless Whisper makalesindeki ölçümler, teslim alındı bildirimlerinin cihazlar arasında eşitlendiğini ve bu nedenle çok cihazlı kurulumlarda bile mesaj başına yalnızca tek bir bildirimin açığa çıktığını gösterdi.<sup>[[1]](#references)</sup>
* **Kullanıma hazır PoC’ler:** [device-activity-tracker](https://github.com/gommzystudio/device-activity-tracker), WhatsApp/Signal arka uçları sunar ve varsayılan olarak sessiz silme yoklamaları yapar, ve kayan medyan eşiğiyle (`RTT < 0.9 * median`) `active` ile `standby` durumlarını etiketler.<sup>[[8]](#references)</sup> [careless-whisper-python](https://github.com/ctrlsam/careless-whisper-python), `--delay` seçeneğine sahip, WhatsApp’ı önceleyen daha hafif bir CLI’dır; `--concurrent` seçeneği, CSV/Prometheus dışa aktarıcıları ve Grafana uyumlu çıktı sunar.<sup>[[9]](#references)</sup> Her ikisini de protokol referansı olarak değil, keşif yardımcıları olarak değerlendirin; önemli nokta, ham istemci erişimi varsa ne kadar az kod gerektiğidir.

Özel araçlar kullanılamadığında, resmî istemciler veya tarayıcı geliştirici araçları yine de sessiz eylemleri tetikleyebilir ve şifrelenmiş trafiğin zamanlamasını açığa çıkarabilir; ham API’ler arayüz gecikmelerini ortadan kaldırır ve geçersiz işlemlere izin verir.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="creepy-companion-silent-sampling-loop"></span>Tekinsiz yol arkadaşı: sessiz örnekleme döngüsü

1. Sohbette yazdığınız geçmiş mesajlardan herhangi birini seçin; böylece kurban "tepki" balonlarının değiştiğini asla görmez.
2. Görünür bir emoji ile boş bir tepki yükü (`""` olarak kodlanır WhatsApp protobuf’larında veya `--remove` olarak signal-cli’da) arasında dönüşümlü geçiş yapın. Kurbanın arayüzünde hiçbir değişiklik olmasa da her gönderim bir cihaz onayı üretir.
3. Gönderim zamanını ve her teslim alındı bildiriminin gelişini kaydedin. Aşağıdaki gibi 1 Hz’lik bir döngü, süresiz olarak cihaz başına RTT izleri sağlar:
   ```python
   while True:
       send_reaction(msg_id, "👍")
       log_receipts()
       send_reaction(msg_id, "")  # removal
       log_receipts()
       time.sleep(0.5)
   ```
4. WhatsApp/Signal sınırsız tepki güncellemesini kabul ettiğinden saldırganın yeni sohbet içeriği paylaşması veya düzenleme süreleri konusunda endişelenmesi gerekmez.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="spooky-stranger-probing-arbitrary-phone-numbers"></span>Ürkütücü yabancı: rastgele telefon numaralarını yoklama

1. Yeni bir WhatsApp/Signal hesabı oluşturun ve hedef numaranın herkese açık kimlik anahtarlarını alın (oturum kurulumu sırasında otomatik olarak yapılır).
2. Taraflardan hiçbirinin görmediği rastgele bir `message_id` değerine başvuran bir tepki paketi oluşturun; makale, hem WhatsApp’ın hem Signal’ın bu tür tepkileri kabul ettiğini ve yine de teslim alındı bildirimi oluşturduğunu bildiriyor.<sup>[[1]](#references)</sup>
3. Herhangi bir sohbet dizisi bulunmasa bile paketi gönderin. Kurbanın cihazları paketin şifresini çözer, temel mesajla eşleşme bulamaz ve durum değişikliğini atar; ancak gelen şifreli içeriği yine de onaylayıp cihaz teslim alındı bildirimlerini saldırgana gönderir.
4. Önceden bir sohbet olmadan veya görünür bir bildirim oluşturmadan RTT serileri oluşturmak için bunu sürekli tekrarlayın.<sup>[[1]](#references)</sup>

Önce hangi numaraların kayıtlı olduğunu belirlemeniz veya çok sayıda cihaz envanterini önceden oluşturmanız gerekiyorsa, rastgele E.164 aralıklarını elle tahmin etmek yerine bunu [kişi keşfi / kayıt oracle’ları](../pentesting-web/registration-vulnerabilities.md) ile zincirleyin.

Yayımlanmış kişi keşfi çalışmaları, bunun operasyonel açıdan neden önemli olduğunu gösterdi: doğru telefon öneki tabloları ve makul kaynaklarla, araştırmacılar hedefli yoklamaya geçmeden önce WhatsApp’ta ABD cep telefonu numaralarının yaklaşık `10%`’unu, Signal’da ise `100%`’ünü sorgulayabildi.<sup>[[11]](#references)</sup> Uygulamada, etkin hesapları önceden filtrelemek, sessiz yoklama bütçenizi yalnızca paketlerin şifresini gerçekten çözecek numaralara ayırmanızı sağlar.

WhatsApp’ın yeni sürümleri ayrıca `Settings -> Privacy -> Advanced -> Block unknown account messages` ayarını da sunuyor.<sup>[[10]](#references)</sup> Bunu bir aktarım hızı sınırlayıcısı olarak değerlendirin: izleyici belgelerine göre WhatsApp, bilinmeyen hesaplardan gelen yüksek hacimli mesajları engelliyor ancak eşiği açıklamıyor; dolayısıyla tepki yoklamalarını tamamen önlemiyor.<sup>[[8]](#references)</sup>

## <span class="translation-source-anchor" id="recycling-edits-and-deletes-as-covert-triggers"></span>Düzenleme ve silme işlemlerini gizli tetikleyiciler olarak yeniden kullanma

* **Tekrarlanan silmeler:** Bir mesaj herkes için bir kez silindikten sonra, aynı `message_id` değerine başvuran sonraki silme paketlerinin arayüzde hiçbir etkisi olmaz; ancak her cihaz bunların şifresini çözmeye ve onaylamaya devam eder.
* **Süre penceresi dışındaki işlemler:** WhatsApp, arayüzde silme için yaklaşık 60 saatlik, düzenleme için yaklaşık 20 dakikalık süre pencereleri uygular; Signal ise yaklaşık 48 saat uygular. Bu pencerelerin dışındaki özel olarak oluşturulmuş protokol mesajları kurbanın cihazında sessizce yok sayılır, ancak teslim alındı bildirimleri gönderilir; böylece saldırganlar sohbet sona erdikten çok sonra bile süresiz olarak yoklama yapabilir.
* **Geçersiz yükler:** Makale, geçersiz iletilerin yine de onaylanabildiğini bildiriyor; hatalı gövdeler veya temizlenmiş kimlikler için kesin davranış uygulamaya bağlıdır, bu nedenle buna güvenmeden önce test edin.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="multi-device-amplification--fingerprinting"></span>Çoklu cihaz çoğaltması ve parmak izi çıkarma

* WhatsApp ve Signal'de ilişkili her cihaz (telefon, masaüstü uygulaması, tarayıcı eşlikçisi) yoklama iletisini bağımsız olarak çözer ve kendi onayını gönderir. Her yoklama için alındıları saymak, cihaz sayısını tam olarak ortaya çıkarır.<sup>[[1]](#references)</sup>
* Bir cihaz çevrimdışıyken alındısı kuyruğa alınır ve yeniden bağlandığında gönderilir. Dolayısıyla aralardaki boşluklar, çevrimiçi/çevrimdışı döngülerini, hatta işe gidiş geliş düzenlerini açığa çıkarır (ör. seyahat sırasında masaüstü alındıları kesilir).
* İşletim sistemi, model, istemci ve ağ koşulları zamanlamayı etkilediğinden RTT dağılımları platforma ve ortama göre farklılık gösterir. RTT'leri kümelendirerek (ör. medyan/varyans özelliklerine k-means uygulayarak) “Android telefon”, “iOS telefon”, “Electron masaüstü” vb. olarak etiketleyin.
* Gönderenin şifreleme işleminden önce alıcının anahtar envanterini alması gerektiğinden saldırgan, yeni cihazların ne zaman eşleştirildiğini de izleyebilir; cihaz sayısındaki ani artış veya yeni bir RTT kümesi güçlü bir göstergedir.<sup>[[1]](#references)</sup>

**Kuyruğa alınmış alındılardan parmak izi çıkarma:** Hedef cihaz çevrimdışıyken farklı ileti kimliklerine sahip birkaç yoklama gönderin. Yeniden bağlandığında, dönen teslim alındılarındaki kimlikleri eşleştirin ve bunların ayrı ayrı mı yoksa tek bir alındıda birleştirilmiş olarak mı geldiğini; birleştirilmiş kimliklerin gönderim sırasını koruyup korumadığını ya da tersine çevirip çevirmediğini kontrol edin. Test edilen istemcilerde WhatsApp Android/iOS ayrı teslim alındıları döndürürken Web, Windows ve macOS bunları birleştirdi; macOS birleştirilmiş sırayı tersine çevirdi. Signal Desktop, mobil istemcilerinin aksine alındıları birleştirdi. Bu yöntem, RTT dağılımları örtüşse bile yeniden bağlanan istemcinin sınıflandırılmasını sağlayabilir. Teslim alındılarını, birleştirme kuralları farklı olan okundu alındılarıyla karıştırmayın.<sup>[[1]](#references)</sup>

İleti teslim etmeden **sunucu tarafındaki ön anahtar yenilemelerini** okuyan ayrı bir WhatsApp yoklaması için [Ön Anahtar Paketi Tüketimi ve Yenilenmesi Yan Kanalı](whatsapp-prekey-bundle-side-channel.md) bölümüne bakın.

## <span class="translation-source-anchor" id="sampling-cadence-queueing-and-stacked-receipts"></span>Örnekleme sıklığı, kuyruklama ve birleştirilmiş alındılar

* **WhatsApp'ın ani yoğunluğa dayanımı:** Yayımlanan ölçümlere göre WhatsApp, sunucu tarafında belirgin bir kuyruklama olmaksızın her `50 ms`'de bir yoklama kadar hızlı, sessiz tepki dizilerini kabul etti. Bu, kısa kalibrasyon dizileri, hızlı cihaz sayımı veya bir tüketim saldırısını hızla artırmak için kullanışlıdır.
* **Signal'de uzun süreli kuyruklama:** Signal kısa süreli ani yoğunlukları tolere etti, ancak saniyede birden fazla yoklamanın sürekli gönderilmesi durumunda kuyruklama başladı. Uzun süreli izleme için sıklığı yaklaşık `1 Hz` (veya daha düşük) tutun; böylece her alındı, birikmiş iletilerin boşaltılması yerine cihazın o anki durumunu yansıtır.
* **Yeniden bağlanma kalıntıları:** Bir cihaz yeniden çevrimiçi olduğunda bazı istemciler birden fazla gecikmiş alındıyı toplu olarak veya hızla gönderir. Bu alındı yığınlarını bağımsız RTT örnekleri olarak değil, durum geçişi işareti olarak değerlendirin; aksi takdirde kümeleme / `active` ve `idle` sınıflandırıcınız yeniden bağlanma gürültüsüne aşırı uyum sağlar.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="behaviour-inference-from-rtt-traces"></span>RTT izlerinden davranış çıkarımı

1. İşletim sistemi zamanlama etkilerini yakalamak için ≥1 Hz sıklıkta örnek alın. iOS'taki WhatsApp'ta <1 sn RTT'ler ekranın açık/uygulamanın ön planda olmasıyla, >1 sn RTT'ler ise ekranın kapalı/arka plan kısıtlamasıyla güçlü biçimde ilişkilidir.
2. Her RTT'yi "aktif" veya "boşta" olarak etiketleyen basit sınıflandırıcılar (eşik belirleme veya iki kümeli k-means) oluşturun. Yatma saatlerini, işe gidiş gelişleri, çalışma saatlerini veya masaüstü eşlikçisinin etkin olduğu zamanları çıkarmak için etiketleri kesintisiz dönemler halinde birleştirin.
3. Kullanıcıların mobilden masaüstüne ne zaman geçtiğini, eşlikçi cihazların ne zaman çevrimdışı olduğunu ve uygulamanın anlık bildirimle mi yoksa kalıcı soketle mi hız sınırlamasına takıldığını görmek için tüm cihazlara aynı anda yöneltilen yoklamaları ilişkilendirin.
4. Gerçek ağlarda, kod içine sabitlenmiş tek bir `1 s` eşiği kullanmaktan kaçının. Her cihazı kısa bir ısınma aralığıyla başlatın ve kayan bir temel değer tutun (örneğin, device-activity-tracker PoC'si `threshold = 0.9 * median RTT` kullanır); böylece Wi-Fi/hücresel ağ değişimleri sınıflandırıcınızın performansını bozmaz.<sup>[[1]](#references)[[8]](#references)</sup>

## <span class="translation-source-anchor" id="location-inference-from-delivery-rtt"></span>Teslim RTT'sinden konum çıkarımı

Aynı zamanlama ilkeli, alıcının yalnızca etkin olup olmadığını değil, nerede bulunduğunu çıkarmak için de kullanılabilir. `Hope of Delivery` çalışması, bilinen alıcı konumlarına ait RTT dağılımlarıyla eğitim yapmanın, saldırganın daha sonra yalnızca teslim onaylarından kurbanın konumunu sınıflandırmasını sağladığını gösterdi:<sup>[[2]](#references)</sup>

* Aynı hedef farklı bilinen konumlardayken (ev, ofis, kampüs, A ülkesi ile B ülkesi vb.) bir temel profil oluşturun.
* Her konum için çok sayıda olağan mesaj RTT'si toplayın ve medyan, varyans veya yüzdelik dilim grupları gibi basit özellikleri çıkarın.
* Gerçek saldırı sırasında yeni yoklama dizisini eğitilmiş kümelerle karşılaştırın. Makale, aynı şehirdeki konumların bile çoğu zaman birbirinden ayırt edilebildiğini ve 3 konumlu bir senaryoda doğruluk oranının `>80%` olduğunu bildiriyor.
* Bu yöntem, saldırgan gönderen ortamını kontrol ettiğinde ve benzer ağ koşullarında yoklama yaptığında en iyi sonucu verir; çünkü ölçülen yol alıcının erişim ağını, uyanma gecikmesini ve mesajlaşma altyapısını kapsar.<sup>[[2]](#references)</sup>

Yukarıda anlatılan sessiz tepki/düzenleme/silme saldırılarının aksine, konum çıkarımı geçersiz mesaj kimlikleri veya gizlice gönderilen, durumu değiştiren paketler gerektirmez. Normal teslim onaylarına sahip sıradan mesajlar yeterlidir; dolayısıyla gizlilikten ödün verilse de daha fazla mesajlaşma uygulamasında uygulanabilir.

## <span class="translation-source-anchor" id="stealthy-resource-exhaustion"></span>Gizli kaynak tüketimi

Her sessiz yoklamanın şifresinin çözülmesi ve onaylanması gerektiğinden, sürekli olarak tepki değişiklikleri, geçersiz düzenlemeler veya herkesten silme paketleri göndermek uygulama katmanında bir hizmet engelleme saldırısına yol açar:<sup>[[1]](#references)</sup>

* Radyo/modemi her saniye gönderim/alım yapmaya zorlar → özellikle boşta duran telefonlarda fark edilir pil tüketimine neden olur.
* Mobil veri paketlerini tüketen ve görüntülü arama gibi gecikmeye duyarlı özelliklerle çekişmeye yol açabilen yukarı/aşağı yönlü trafik oluşturur.<sup>[[1]](#references)</sup>
* Büyük geçersiz yükler ek işlem gerektirir, ancak makale kriptografinin pil maliyetindeki payının ihmal edilebilir olduğunu bildiriyor.<sup>[[1]](#references)</sup>
* WhatsApp'ta geçersiz tepkiler, normal bir emojinin düşündürdüğünden çok daha fazla veri kabul eder: yayımlanan ölçümlerde sunucu tarafında tepki başına yaklaşık `1 MB`'a kadar kabul görüldü.
* Gövdesi yaklaşık `30 bytes`'ı aşan çok büyük tepkiler artık güvenilir teslim alındıları üretmez, ancak atılmadan önce yine de iletilir ve işlenir. ACK'lere ihtiyacınız varsa tepki gövdelerini küçük tutun; bunları yalnızca amaç tamamen tüketim yaratmak veya gizli, tek yönlü aktarım yapmak olduğunda büyütün.
* Kamuya açık ölçümlerde bu modda kurban trafiği yaklaşık `3.7 MB/s` (`~13.3 GB/h`) düzeyine ulaştı.



## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [Careless Whisper: Mobil Anlık Mesajlaşma Uygulamalarında Kullanıcıları İzlemek için Sessiz Teslim Alındılarından Yararlanma](https://arxiv.org/html/2411.11194v4)
- [2] [Hope of Delivery: Mobil Anlık Mesajlaşma Uygulamalarından Kullanıcı Konumlarını Çıkarma](https://www.ndss-symposium.org/wp-content/uploads/2023-188-paper.pdf)
- [3] [whatsmeow](https://github.com/tulir/whatsmeow)
- [4] [Cobalt](https://github.com/Auties00/Cobalt)
- [5] [signal-cli](https://github.com/AsamK/signal-cli)
- [6] [signal-cli kılavuz sayfası](https://github.com/AsamK/signal-cli/blob/master/man/signal-cli.1.adoc)
- [7] [libsignal-service-java](https://github.com/signalapp/libsignal-service-java)
- [8] [device-activity-tracker](https://github.com/gommzystudio/device-activity-tracker)
- [9] [careless-whisper-python](https://github.com/ctrlsam/careless-whisper-python)
- [10] [Bilinmeyen mesajların yüksek hacimlerini engelleme | WhatsApp Yardım Merkezi](https://faq.whatsapp.com/3379690015658337)
- [11] [Tüm Numaralar ABD'li: Mobil Mesajlaşma Uygulamalarında Kişi Bulma Özelliğinin Büyük Ölçekli Kötüye Kullanımı](https://www.ndss-symposium.org/ndss-paper/all-the-numbers-are-us-large-scale-abuse-of-contact-discovery-in-mobile-messengers/)
{{#include ../banners/hacktricks-training.md}}
