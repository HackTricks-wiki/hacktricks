# <span class="translation-source-anchor" id="privacy-preserving-communications-and-sharing"></span>Gizliliği Koruyan İletişim ve Paylaşım

{{#include ../banners/hacktricks-training.md}}

Uçtan uca şifreleme içeriği korur. Hesabı, telefon numarasını, kişi ağını, IP adresini, anlık bildirim belirtecini, bildirim önizlemesini, zamanlamayı, dosya üst verilerini veya alıcının davranışlarını otomatik olarak gizlemez. Bir aracı, kaldırdığı üst verilere ve ortaya çıkardığı gözlemcilere göre seçin.

Mesajlaşmaya özgü üst veri sızıntıları için [teslim alındı bildirimi zamanlaması](../generic-methodologies-and-resources/side-channel-attacks-on-messaging-protocols.md), WhatsApp, Signal ve Threema'da istemci etkinliği ile konum çıkarımını kapsar; [WhatsApp ön anahtar paketinin tükenmesi](../generic-methodologies-and-resources/whatsapp-prekey-bundle-side-channel.md) ise teslim edilmiş mesaj gerektirmeyen, sunucu tarafında ayrı bir yeniden doldurma oracle'ıdır.

## <span class="translation-source-anchor" id="compare-communication-models"></span>İletişim modellerini karşılaştırın

| Tool/model | Yararlı özellik | Geriye kalan gözlemciler ve sınırlamalar |
|---|---|---|
| Sinyal | Gelişmiş uçtan uca şifreleme; kullanıcı adları telefon numarasını paylaşmadan iletişim başlatmayı sağlar; mühürlü gönderen, hizmet üst verilerini azaltır | Kayıt için telefon numarası gerekir; hizmet, anlık bildirim sağlayıcısı, kişiler ve uç noktalar bazı gözlemleri saklar |
| SimpleX | Küresel kullanıcı tanımlayıcısı yok; her kişi için ayrı kuyruklar; isteğe bağlı Tor aktarımı | Aktarma zamanlaması/taşıması, anlık bildirim hizmeti, davetler ve uç noktalar; daha yeni/küçük bir ekosistem |
| Briar | Doğrudan eşitleme; çevrimiçiyken Tor; çevrimdışıyken Bluetooth/Wi-Fi; merkezi mesaj deposu yok | Kişiler ve uç noktalar; yerel radyo gözlemcileri; Android odaklı; her iki tarafın da erişilebilir olması veya Posta Kutusu'nun kullanılması gerekir |
| OnionShare | Geçici bir onion hizmeti üzerinden doğrudan dosya gönderme/alma, sohbet ve site barındırma; depolama sağlayıcısı yok | Gönderenin bilgisayarı hizmeti sunar; bağlantıya sahip olan erişimi öğrenir; zamanlama ve uç noktalar görünür kalır |
| `age` şifreli dosya | Aktarımdan bağımsız, alıcının anahtarını kullanan basit şifreleme | Aktarım katmanı göndereni/alıcıyı/zamanlamayı/boyutu görür; dosya adları/arşiv üst verileri ve uç noktalar görünür kalır |
| Sıradan e-posta + TLS | Sunucular arası kanal şifrelemesi | Her iki e-posta sağlayıcısı da içeriği normalde okuyabilir ve yönlendirme/hesap üst verilerini saklayabilir |

## <span class="translation-source-anchor" id="signal-private-contact-without-number-disclosure"></span>Signal: numarayı açıklamadan özel iletişim

Signal kullanıcı adları, kullanıcının telefon numarasını yeni kişiye açıklamadan sohbet başlatmayı sağlar; ancak kayıt için telefon numarası gerekir.<sup>[[1]](#references)</sup> Sealed Sender, tüm IP/zamanlama korelasyonlarına karşı koruma değil, üst veriler için ek bir korumadır.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="workflow"></span>İş akışı

1. Signal'ı resmî uygulama mağazasından/projesinden yükleyin ve önce işletim sistemini güncelleyin.
2. Yasal olarak kullanma hakkına sahip olduğunuz bir numarayla kaydolun. Kiralık SMS aktivasyonları, başka birinin numarasını veya sahte kimlikle edinilmiş bir sağlayıcı hesabını kullanmayın.
3. **Ayarlar → Gizlilik → Telefon Numarası** bölümünde, tehdit modelinize göre numarayı kimlerin görebileceğini ve hesabı numarayla kimlerin bulabileceğini belirleyin.
4. Yeni kişilerin sizi bulabilmesi için bir kullanıcı adı oluşturun. Tam bağlantıyı/QR kodunu önceden kimliği doğrulanmış bir kanal üzerinden paylaşın; kullanıcı adları değiştirilebilir ve profil adı değildir.
5. Kolaylık, bağlantı kurulması riskine değmiyorsa kişileri yükleme/izinlerini devre dışı bırakın ve platformun desteklediği yerlerde kişileri elle ekleyin.
6. Hassas içerik göndermeden önce kişinin ayrıntılarını açın ve güvenlik numarasını/QR kodunu ikinci bir kanaldan veya yüz yüze karşılaştırın.
7. Bağlı cihazları, kayıt kilidini/PIN'i, bildirim önizlemelerini, ekran güvenliğini, aramaların aktarılmasını, kaybolan mesaj varsayılanlarını ve yedekleme davranışını gözden geçirin.
8. Hassas olmayan bir test mesajı gönderin ve arama yapın. Her iki tarafta da kilit ekranı, masaüstü, giyilebilir cihaz ve bulut bildirimi izlerini inceleyin.
9. Değişen bir güvenlik numarasını veya beklenmedik bir bağlı cihazı, otomatik olarak göz ardı edilecek bir uyarı değil, araştırılması gereken bir olay olarak ele alın.

Takma adlı bir profil fotoğrafını, biyografiyi, grup üyeliğini veya programı kimliğinizi açığa çıkaran bir Signal bağlamıyla karıştırmayın.

## <span class="translation-source-anchor" id="simplex-per-contact-connections-without-a-global-identifier"></span>SimpleX: genel bir tanımlayıcı olmadan, kişi başına bağlantılar

SimpleX, mesajları tek yönlü kuyruklar üzerinden yönlendirir ve ağ genelinde kullanılan bir kullanıcı tanımlayıcısı atamaz. Kendi politikası yine de aktarım oturumlarını, geçici sunucu verilerini, anlık bildirim ödünleşimlerini ve uç nokta sorumluluğunu belgeliyor.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="workflow-1"></span>İş akışı

1. Bakımı sürdürülen bir istemciyi resmî projeden/mağazadan indirin ve yayıncıyı doğrulayın. Kimliklerin birbirine karışmaması gerekiyorsa özel bir işletim sistemi/uygulama profili kullanın.
2. Bağlama özel bir görünen ad ve görselle **yerel** bir profil oluşturun. Yedek almadan uygulamayı silmek, profilin ve bağlantıların kaybolmasına neden olabilir.
3. İlk açılışta bildirim modunu bilinçli olarak seçin. Anında mobil anlık bildirim, Apple/Google altyapısına ek üst veriler açığa çıkarabilir.
4. Tek bir kişi için tek kullanımlık bir davet bağlantısı oluşturun. Bunu kimliği doğrulanmış bir kanal üzerinden iletin; etkin bir davetiye edinen herkes onu kullanmayı deneyebilir.
5. Bağlandıktan sonra kişinin ayrıntılarını açın ve güvenlik kodunu yüz yüze veya bağımsız, doğrulanmış bir kanal üzerinden karşılaştırın.<sup>[[4]](#references)</sup>
6. Desteklendiği durumlarda, aynı profili birbiriyle ilgisiz gruplarda yeniden kullanmak yerine her grup için gizli bir profil kullanın.
7. Yerel ağın/sunucunun doğrudan IP'yi görmemesi gerekiyorsa istemcinin desteklediği Tor aktarımını yapılandırın. Değişiklikten sonra bağlantıyı doğrulayın; desteklenmeyen bir sistem proxy'sini zorla kullanmayın.
8. Teslim alındı bildirimlerini, bağlantı önizlemelerini, aramaları, otomatik indirmeleri ve veritabanı dışa aktarma/yedekleme işlemlerini gözden geçirin. Bunların her biri meta verileri veya uç noktanın maruz kalma düzeyini değiştirir.
9. Eşzamanlı kopyaların konuşmaları aksatabileceği konusunda proje uyarıyor; yinelenen canlı profil durumunu çalıştırmadan, yalıtılmış yedek bir cihazda kurtarmayı test edin.

Küresel bir tanımlayıcının bulunmaması, bir kişinin içerik, profilin yeniden kullanımı, davet iletimi, zamanlama veya sosyal ağ üzerinden kullanıcıyı tanımlamasını engellemez.

## <span class="translation-source-anchor" id="briar-direct-and-disruption-resistant-messaging"></span>Briar: doğrudan ve kesintilere dayanıklı mesajlaşma

Briar, çevrimiçiyken Tor üzerinden, yerel kesintiler sırasında ise Bluetooth/Wi-Fi üzerinden cihazlar arasında doğrudan eşitlenir. Resmî tehdit modeli, kısa menzilli radyo iletişiminin yalnızca sınırlı ölçüde düşmanca izlenmesini varsayar; bu nedenle yerel kablosuz iletişim görünmez değildir.<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="workflow-2"></span>İş akışı

1. Resmî Briar dağıtımını yükleyin ve paket kaynağını doğrulayın. Güncel güvenlik güncellemelerine sahip, desteklenen bir Android cihaz kullanın.
2. Benzersiz, bağlama uygun bir takma ad ve güçlü bir parola kullanarak yerel bir hesap oluşturun. Parola sıfırlama yolu yoktur; kilit açma parolasının kurtarılabilir olduğundan emin olun.
3. Mümkün olduğunda birbirinizin QR kodlarını tarayarak yüz yüze kişi ekleyin. Bu, kişinin kimliğini doğrular ve ilişkilendirilebilecek bir kanal üzerinden bağlantı göndermekten kaçınmanızı sağlar.
4. Bağlantı ayarlarında yalnızca gereken aktarım yöntemlerini etkinleştirin: Tor/İnternet, Wi-Fi ve/veya Bluetooth. Gerekli olmadığında yerel radyoları devre dışı bırakın.
5. Eşzamansız iletim için, özel ve sürekli açık bir cihazda Briar Mailbox kullanmayı değerlendirin; envanterini tutun ve fiziksel olarak bir mesaj sunucusu gibi koruyun.
6. İnternet varken zararsız bir test mesajı gönderin, ardından sahibinin izin verdiği bir konumda İnternet'i devre dışı bırakarak planlanan kesinti senaryosunu test edin.
7. Android yedeklerini, bildirim önizlemelerini, ekran görüntülerini ve dışa aktarılan içerikleri inceleyin. Uç noktanın kilidi açıldığında veya cihaz ele geçirildiğinde, yerel şifreli depolama alanı açığa çıkar.
8. Kişinin fiziksel denetimi veya hesap parolası tehlikeye girerse kaybolan kişileri/cihazları kaldırın ve ilgili bağlamın tamamını kullanımdan kaldırın.

## <span class="translation-source-anchor" id="onionshare-direct-temporary-transfer"></span>OnionShare: doğrudan ve geçici aktarım

OnionShare, gönderenin/alıcıların bilgisayarında bir onion hizmeti çalıştırır; dosyalar bir depolama sağlayıcısına yüklenmez ve Tor içindeki trafik uçtan uca şifrelenir.<sup>[[6]](#references)</sup> Onion URL'sinin tamamı, elinde bulunduranın erişim sağlayabileceği bir yetkidir ve korunmalıdır.

### <span class="translation-source-anchor" id="gui-file-sharing-workflow"></span>GUI üzerinden dosya paylaşımı iş akışı

1. OnionShare'i resmî imzalı dağıtımından, alıcı tarafına da Tor Browser'ı yükleyin.
2. Dosyaların **arıtılmış kopyalarını** özel bir hazırlık dizinine koyun. OnionShare'i kişisel ana dizininize yönlendirmeyin.
3. **Dosyaları Paylaş** seçeneğini açın, yalnızca hazırlanan dosyaları ekleyin, özel anahtar/erişim korumasını etkin bırakın ve tek bir alıcı için **Dosyalar gönderildikten sonra paylaşımı durdur** seçeneğini etkin tutun.
4. Paylaşımı başlatın ve onion URL'sinin tamamını önceden kimliği doğrulanmış bir E2EE kanalı üzerinden gönderin. URL'yi e-postaya, sorun takip sistemlerine veya herkese açık sohbetlere yapıştırmayın.
5. Alıcı URL'yi Tor Browser'da açar, beklenen dosya adlarını/boyutunu gönderenle doğrular ve indirir.
6. Dosyanın kendisi güvenlik sınırını oluşturuyorsa, bütünlük için her iki taraf da önceden kararlaştırılmış veya ayrı bir kanaldan iletilmiş SHA-256 özetini karşılaştırır.
7. İndirme sonrasında OnionShare'in durduğunu doğrulayın; durmadıysa elle durdurup uygulamayı kapatın.
8. Retansiyon politikasına göre hazırlanan kopyayı silin ve OnionShare geçmişi/günlük ayarlarını inceleyerek dosya adlarının istenmeden ifşa edilip edilmediğini kontrol edin.

### <span class="translation-source-anchor" id="cli-workflow"></span>CLI iş akışı

Resmî CLI, dosyaları konumsal bağımsız değişken olarak kabul eder ve varsayılan olarak tek bir paylaşım tamamlandıktan sonra durur. Resmî CLI/Tor'un yüklü olduğu bir makinede:

```bash
# Inspect the installed version and options first
onionshare-cli --help

# Share one sanitized file; stop after one hour even if unused
onionshare-cli --auto-stop-timer 3600 ./staging/report-clean.pdf
```

Ortaya çıkan tam URL'yi güvenli bir şekilde iletin. Tehdit modeli, bunun yol açacağı ifşayı açıkça gerektirmediği sürece `--public`, `--no-autostop-sharing`, ayrıntılı dosya adı kaydı veya kalıcılık seçeneklerini eklemeyin.<sup>[[7]](#references)</sup>

Alınan belgeleri kötü amaçlı kabul edin. Kimliğinizi ortaya koyan makinede açmak yerine, geçici bir VM'de/Dangerzone benzeri bir görüntüleyicide açın.

## <span class="translation-source-anchor" id="encrypt-a-file-independently-with-age"></span>Bir dosyayı `age` ile bağımsız olarak şifreleyin

Aktarımdan bağımsız şifreleme, depolama/e-posta sağlayıcısının dosyayı görebileceği durumlarda yararlıdır. Göndereni, alıcıyı, boyutu, zamanlamayı veya dosya adını gizlemez; bunlar ayrıca ele alınmalıdır.

### <span class="translation-source-anchor" id="recipient-setup"></span>Alıcı kurulumu

```bash
# Creates a secret identity file; protect its permissions and backup
age-keygen -o recipient-identity.txt

# Derive a public recipient file safe to share
age-keygen -y recipient-identity.txt > recipient-public.txt
```

Alıcının herkese açık dizesini ikinci bir kanal üzerinden doğrulayın. Ardından gönderen şu komutu çalıştırır:

```bash
age -R recipient-public.txt -o package.tar.age package.tar
```

Alıcı, şifreyi yeni bir konuma çözer:

```bash
age --decrypt -i recipient-identity.txt -o package-restored.tar package.tar.age
```

Resmî CLI, `-o` seçeneğinin mevcut bir çıktının üzerine yazdığı konusunda uyarır; bu nedenle yeni bir dizin kullanın ve dosyayı taşımadan önce özeti/içeriği doğrulayın.<sup>[[8]](#references)</sup> Kimlik dosyasını şifreli dosyayla asla göndermeyin.

## <span class="translation-source-anchor" id="reproducible-file-sanitization-pipeline"></span>Tekrarlanabilir dosya temizleme hattı

Üst verileri kaldırma işlemi biçime özeldir. Özgün dosyanın özgünlüğü, adli inceleme veya delil zinciri açısından önemli olduğu durumlarda şifrelenmiş hâlini saklayın; bir kopya üzerinde çalışın.

### <span class="translation-source-anchor" id="jpeg-example"></span>JPEG örneği

```bash
mkdir -p ./clean

# Inventory embedded metadata
exiftool -a -u -g1 ./original/photo.jpg

# Write a new JPEG while retaining color-profile/color-space information
exiftool -all= --icc_profile:all -tagsfromfile @ -colorspacetags \
  -o ./clean/photo.jpg ./original/photo.jpg

# Re-inspect the output
exiftool -a -u -g1 ./clean/photo.jpg
```

Bu yöntem, ExifTool'un JPEG için daha güvenli önerilerini izler: tüm etiketleri gelişigüzel kaldırmak renk bilgilerini de silebilir.<sup>[[9]](#references)</sup> Ardından görüntüyü inceleyerek yüzleri, yansımaları, ekranları, simge yapıları ve özgün hasar/gürültü örüntülerini kontrol edin.

### <span class="translation-source-anchor" id="officepdf-workflow"></span>Office/PDF iş akışı

1. Düzenlenebilir özgün dosyayı şifreli tutun ve yayımlama ortamından ayrı, çevrimdışı saklayın.
2. Yazım uygulamasında yorumları, izlenen değişiklikleri, gizli slaytları/çalışma sayfalarını, gömülü dosyaları, kişisel şablonları ve belge özelliklerini kaldırın.
3. Yeni PDF'yi özel, temiz bir profilden dışa aktarın; bulut yazıcısına “yazdırmayın”.
4. Hem biçimi tanıyan araçlarla hem de geçici bir görsel görüntüleyiciyle inceleyin:

```bash
exiftool -a -u -g1 ./clean/report.pdf
pdfinfo ./clean/report.pdf
```

5. Oluşturulan çıktıda adları, yolları, e-posta adreslerini ve revizyon metinlerini arayın. Rasterleştirme etkin yapıları kaldırabilir; ancak erişilebilirliği/aranabilirliği azaltır ve görünür içeriği veya yazım tarzını ortadan kaldırmaz.
6. Son dosyanın özetini alın ve yayımlama bölmesi üzerinden **yalnızca** bu kopyayı aktarın.

## <span class="translation-source-anchor" id="privacy-pass-anonymous-authorization-for-service-designers"></span>Privacy Pass: hizmet tasarımcıları için anonim yetkilendirme

Privacy Pass, belirteç **verme** işlemini **kullanma** işleminden ayırır. Bir kaynak, istemcinin veren tarafından onaylanmış bir belirtece sahip olduğunu öğrenebilir; ancak istemcinin belirteç edinme sürecindeki etkileşiminin ayrıntılarını öğrenemez. Belirtecin yeniden kullanılması, benzersiz üst veriler, zamanlama veya tarafların iş birliği bağlantı kurulmasını yeniden mümkün kılabilir.<sup>[[10]](#references)</sup>

Güvenli dağıtım modeli:

1. Gizli bir genel kimliği değil, token’ın neyi kanıtladığını (örneğin, hız sınırı uygunluğunu) tanımlayın.
2. Standartlaştırılmış mimariyi ve düzenleme protokollerini kullanın; kör imza kriptografisini sıfırdan uygulamayın.
3. İstenen özellik bunu gerektiriyorsa düzenleyici/kanıtlayıcı ile kaynak yönetimini birbirinden ayırın.
4. Herkese açık ve özel token meta verilerini en aza indirin ve anonimlik kümelerinin yeterince büyük olmasını sağlayın.
5. Desteklendiği durumlarda, düzenleme zamanının kullanım zamanıyla kolayca eşleştirilememesi için token gruplarını kullanımdan önce düzenleyin.
6. Her token’ı yalnızca bir kez kullanın, kaynağa bağlı sorgulamayı doğrulayın ve süresi dolmuş token durumunu silin.
7. Çerezlerin, IP kayıtlarının ve uygulama hesaplarının token’ın gizlilik özelliğini fark ettirmeden boşa çıkarmamasını sağlayın.
8. Düzenleyici ve kaynak günlüklerinin zamanlama, meta veriler veya benzersiz hatalar kullanarak denetimli bir düzenleme ve kullanım olayını ilişkilendirip ilişkilendiremeyeceğini test edin.

Privacy Pass bir uygulama özelliğidir; kullanıcının istediği bir hesaba ekleyebileceği bir şey değildir.

## <span class="translation-source-anchor" id="communications-verification-checklist"></span>İletişim doğrulama kontrol listesi

- [ ] İletişim bilgisi/davet/anahtar bağımsız olarak doğrulandı.
- [ ] Telefon numarası, kullanıcı adı, profil, grup ve yüklenen kişiler bilgilerinin açığa çıkma riski anlaşıldı.
- [ ] Doğrudan IP, aktarıcı, Tor, anlık bildirim sağlayıcısı ve yerel radyo ağı gözlemcileri belirlendi.
- [ ] Bildirim önizlemeleri, giyilebilir cihazlar, bağlı masaüstü bilgisayarlar ve yedeklemeler test edildi.
- [ ] Dosyalar temizlendi, gerekiyorsa şifrelendi ve geçici bir ortamda açıldı.
- [ ] Kurtarma işlemi, ilgisiz kimlikleri birbirine bağlamadan çalışıyor.
- [ ] Günlükler, geçmiş ve geçici paylaşım hizmetleri için kapatma/saklama kuralı belirlendi.

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [Signal — Telefon Numarası Gizliliği ve Kullanıcı Adları](https://support.signal.org/hc/en-us/articles/6829998083994-Phone-Number-Privacy-and-Usernames-Deeper-Dive)
- [2] [Signal — Mühürlü Gönderici](https://signal.org/blog/sealed-sender/)
- [3] [SimpleX — Gizlilik Politikası ve Kullanım Koşulları](https://simplex.chat/privacy/) ve [Protokol tasarımı](https://simplex.chat/docs/simplex.html)
- [4] [SimpleX — Gizlilik ve güvenlik kılavuzu](https://simplex.chat/docs/guide/privacy-security.html)
- [5] [Briar — Nasıl çalışır?](https://briarproject.org/how-it-works/) ve [Hızlı Başlangıç](https://briarproject.org/quick-start/)
- [6] [OnionShare — Güvenlik Tasarımı](https://docs.onionshare.org/2.6/en/security.html)
- [7] [OnionShare 2.6.3 — İleri Düzey Kullanım ve CLI](https://docs.onionshare.org/2.6.3/en/advanced.html)
- [8] [`age` — resmî CLI ve kullanımı](https://github.com/FiloSottile/age)
- [9] [ExifTool SSS — Meta verileri güvenli şekilde kaldırma](https://exiftool.org/faq.html#Q32)
- [10] [RFC 9576 — Privacy Pass Mimarisi](https://www.rfc-editor.org/rfc/rfc9576.html), [RFC 9577 — HTTP Kimlik Doğrulaması](https://www.rfc-editor.org/rfc/rfc9577.html), ve [RFC 9578 — Verme Protokolleri](https://www.rfc-editor.org/rfc/rfc9578.html)
{{#include ../banners/hacktricks-training.md}}
