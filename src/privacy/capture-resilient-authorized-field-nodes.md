# <span class="translation-source-anchor" id="capture-resilient-authorized-field-nodes"></span>Ele Geçirmeye Dayanıklı Yetkili Saha Düğümleri

{{#include ../banners/hacktricks-training.md}}

Sahaya yerleştirilen bir Raspberry Pi, mini bilgisayar, seyahat yönlendiricisi veya hücresel cihaz, yetkili bir kırmızı ekibe kalıcı bir erişim noktası sağlayabilir. Aynı zamanda bulunma, çalınma ve kiminle ilişkilendirilme olasılığı da yüksektir. Bu nedenle doğru tasarım hedefi, iz bırakmayan bir implant değil, **saha düğümünde çok az yetkiyle istikrarlı ve denetimli erişim** sağlamaktır.

Bu kılavuz yalnızca saha sahibinin yazılı izniyle yerleştirilen ekipmanlar için geçerlidir. Bir kafenin, komşunun, otelin veya ortak kullanılan bir binanın ağına erişilebiliyor olması, bu yerleri kapsam içine sokmaz. Donanımı rıza göstermeyen bir mekânda saklamayın, captive portalı aşmayın, başkasının kimlik bilgilerini kullanmayın, izlemeyi aksatmayın veya cihaz bulunduktan sonra kanıtları silmeye çalışmayın.

{% hint style="warning" %}
Güvenilir bir “hiç iz bırakmama” ayarı yoktur. Radyo bağlantısı, DHCP/NAT, operatör, kamera, satın alma, cihaz, hizmet sağlayıcı, denetleyici ve hedef kayıtları cihazdan sonra da varlığını sürdürebilir. Bunun yerine hesap verebilir bir kırmızı ekip, düğümdeki **kişisel ve ilgisiz sırları** kaldırır, denetleyici tarafındaki korumalı ilişkilendirme bilgilerini saklar ve cihazın ele geçirilmesini kolayca kontrol altına alır.
{% endhint %}

## <span class="translation-source-anchor" id="pros-and-cons"></span>Artılar ve eksiler

**Artılar:** Gerçekçi bir iç ağ veya hedefe yakın kaynak; istikrarlı ve yüksek hızlı test; NAC, çıkış trafiği, fiziksel envanter ve SOC kapsamını doğrular; operatör adresi değişikliklerine rağmen çalışmaya devam edebilir; sınırlandırılmış erişim merkezi olarak iptal edilebilir.

**Eksiler:** Fiziksel yerleştirme güçlü kanıt oluşturur; kaybolması cihaz kimlik bilgilerini, ağ profillerini ve toplanan verileri açığa çıkarabilir; tekrarlanan denetim trafiği tespit edilebilir; güç, portallar ve radyo değişiklikleri güvenilirliği düşürür; geniş kapsamlı bir tünel denetimsiz bir sıçrama noktasına dönüşebilir.

## <span class="translation-source-anchor" id="threat-model-and-design-invariants"></span>Tehdit modeli ve tasarım değişmezleri

Cihazı bulan kişinin depolamayı çıkarabileceğini, aygıt yazılımını inceleyebileceğini, yazılımda tutulan tüm sırları kopyalayabileceğini, sonraki ağ davranışlarını gözlemleyebileceğini ve cihazı müşteriye veya kolluk kuvvetlerine teslim edebileceğini varsayın. Tam disk şifrelemesi, kapalı bir cihazı yalnızca belirtilen tehdit modeli kapsamında korur; çalışır durumdaki, kilidi açılmış bir düğüm ile belleğe yüklenen anahtarlar farklı durumlardır.

| Değişmez | Pratik sonucu |
|---|---|
| Operatör ile düğüm arasında doğrudan kimlik bağı yok | Operatör kurum ağ geçidinde oturum açar; düğümün ayrı bir cihaz kimliği vardır |
| Kişisel iş istasyonu materyali yok | Kişisel SSH anahtarı, tarayıcı profili, e-posta, parola yöneticisi, telefon eşleştirmesi veya bulut CLI önbelleği yok |
| Denetleyici ana sırrı yok | Bir düğüm başka bir düğümü kaydedemez, politikayı değiştiremez veya başka görevlerdeki verilerin şifresini çözemez |
| Yalnızca dışarı yönlü ve dar kapsamlı | Saha ağı hiçbir yönetim dinleyicisini kabul etmez; düğüm yalnızca adı belirtilmiş buluşma noktası, güncelleme ve zaman hizmetlerine ulaşır |
| Kısa ömürlü, kapsamı sınırlı yetki | Her kimlik bilgisi tek bir cihaza, hedef kitleye ve hizmete bağlıdır; bir sona erme süresi ve anında iptal yolu vardır |
| Asgari düzeyde yerel veri | Sonuçlar denetleyiciye aktarılır; önbellekler şifrelenir, boyut ve TTL sınırlarına tabidir ve yetkili kaynak değildir |
| Denetleyici hesap verebilirliği ele geçirilme durumunda da sürer | Varlık-etkileşim eşlemesi, onaylar, operatör erişimi ve komutlar merkezi olarak saklanır ve erişim denetimine tabidir |
| Kayıp, çalışmayı durdurur | Keşfedilme veya açıklanamayan durum değişikliği; uzaktan imha değil, durdurma, iptal etme, bildirimde bulunma ve kanıtları koruma işlemlerini tetikler |

NIST'in IoT temel çerçevesi; cihaz tanımlama, yapılandırma, veri koruma, mantıksal erişim, güvenli yazılım güncellemesi ve siber güvenlik durumu farkındalığını temel yetenekler olarak gruplandırır. Durum farkındalığını ve cihaz dışındaki olay kayıtlarını, güvenlik ihlallerinin soruşturulmasına özel olarak destek olarak değerlendirir.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="reference-architecture"></span>Referans mimari

```text
operator workstation
  |  phishing-resistant MFA; named user; no field-device key
  v
organization access gateway ----> immutable audit / alerting
  |  per-engagement authorization          ^
  v                                        |
rendezvous/broker <==== outbound mTLS or WireGuard ==== field node
  |                                                     |-- approved site Wi-Fi/Ethernet
  +---- allowlisted owned test services                 +-- organization cellular fallback
```

Ağ geçidi, hangi adlı operatörün hangi adlı cihaza eriştiğini bilmelidir. Saha düğümünün buluşma noktası için yalnızca bir cihaz kimlik bilgisine ihtiyacı vardır. Operatörün kaynak adresini veya kimlik doğrulama sırrını hiçbir zaman öğrenmez; operatör de özel bir yönetim anahtarını ona kopyalamaz. Bu, tatbikat hesap verebilirliğini ortadan kaldırmadan, **saha depolama alanından** kurtarılabilecek kişisel bağlantıyı azaltır.

Daha büyük bir filo için iş yükü kimliği sistemi, kısa ömürlü X.509 kimlikleri verebilir ve anahtarları otomatik olarak yenileyebilir. SPIFFE, mümkün olduğunda X.509 SVID'lerin kullanılmasını önerir; kısa ömürlerin ve sık anahtar yenilemenin, anahtarın ele geçirilmesi durumundaki maruziyeti sınırladığını açıklar.<sup>[[2]](#references)</sup> Küçük bir ekip, özel bir CA ve otomatik olarak verilen cihaz başına sertifikalarla aynı özellikleri uygulayabilir; yalnızca bu örüntüyü karşılamak için SPIRE kurulması gerekmez.

## <span class="translation-source-anchor" id="step-1-authorize-and-register-the-placement"></span>1\. Adım: yerleştirmeyi yetkilendirin ve kaydedin

1. Sahibi, konumu, izin verilen kesin yerleştirme bölgesini, izin verilen ağları, değerlendirme süresini, izin verilen hedefleri/eylemleri ve acil durum irtibat kişilerini kaydedin.
2. Modeli, seri numarasını, depolama birimi seri numarasını, kablolu/kablosuz MAC adreslerini, modem IMEI/eSIM veya SIM ICCID bilgisini, güç kaynağını ve güncel bir fotoğrafı kaydedin.
3. Cihaza kişisel olmayan bir etkileşim kimliği verin; örneğin `E2026-014-DROP03`. İstemci adını yayınlanan ana makine adlarına veya SSID'lere kodlamayın.
4. Tatbikat denetleyicisine ve gerekli olan en küçük fiziksel güvenlik/SOC koordinasyon grubuna, bu testte “kayıp”, “taşınmış” ve “keşfedilmiş” ifadelerinin ne anlama geldiğini bildirin.
5. Kimin cihazı alabileceğini ve bulan kişinin nasıl bildirimde bulunabileceğini önceden kararlaştırın. Güvenlik etiketi, kontrollü bir geri arama olanağı sunarken hassas müşteri ayrıntılarını içermeyebilir.
6. Yetkilendirmenin otomatik olarak sona ereceği bir süre belirleyin. Kapsam sona erdikten sonra bağlantının sürmesi, izni uzatmamalıdır.

## <span class="translation-source-anchor" id="step-2-build-a-minimal-recoverable-image"></span>2\. Adım: kurtarılabilir, asgari bir imaj oluşturun

Desteklenen bir işletim sistemi imajı kullanın; imzanın sağlama toplamını satıcının belgelediği kanal üzerinden doğrulayın, güvenlik güncellemelerini yükleyin ve yeniden üretilebilir bir derleme manifestosu tutun. Yazılımın izin verdiği durumlarda, küçük ve yazılabilir bir veri bölümü bulunan salt okunur veya değiştirilemez bir temel tercih edin.

1. Varsayılan hesapları, demo hizmetlerini, derleyicileri ve yetkilendirilmiş iş yükü için gerekmeyen paketleri kaldırın.
2. Alıştırma açıkça gerektirmediği sürece yerel grafik kullanıcı arayüzünü, Bluetooth'u, keşif protokollerini, dosya paylaşımını, Wi-Fi P2P'yi ve gelen yönetim erişimini devre dışı bırakın.
3. Donanım gerçekten destekliyorsa güvenli önyüklemeyi ve ölçümlü önyüklemeyi/TPM destekli anahtar serbest bırakmayı etkinleştirin; tam modeli doğrulamadan Raspberry Pi yapılandırmasının PC sınıfı ölçümlü önyüklemeyi desteklediğini iddia etmeyin.
4. Yerel yazılabilir durumu şifreleyin ve kesin bir azami boyut ile saklama süresi belirleyin. Şifreleme, geciktirme ve sınırlama kontrolüdür; çalışan bir düğümün hiçbir şey açığa çıkarmadığının kanıtı değildir.
5. Önemli günlükleri cihaz dışına gönderin. Depolama alanının tükenmesini önlemek için yerel günlükleri sınırlayın; ancak günlükleri silmeyi veya adli incelemeyi engelleyecek biçimde silmeyi yapılandırmayın.
6. İmaj manifestosunu, paket sürümlerini, yapılandırma özetini ve kurtarma talimatlarını denetleyicide saklayın.
7. Manifestodan yedek bir cihazı yeniden imajlayın ve aynı sistem durumu testini çalıştırın. Yalnızca imajı oluşturan kişinin kurtarabildiği bir tasarım sahaya hazır değildir.

## <span class="translation-source-anchor" id="step-3-issue-identities-with-one-way-trust"></span>3\. Adım: tek yönlü güven ilişkisiyle kimlikler oluşturun

Üç farklı kimlik oluşturun:

- yalnızca bu cihaz için buluşma noktası tarafından kabul edilen bir **cihaz kimliği**;
- kurum ağ geçidi tarafından kabul edilen ve kimlik avına dayanıklı MFA ile korunan bir **operatör kimliği**; ve
- onaylanmış işleri veya yapılandırmaları imzalamak için kullanılan, hem operatörden hem de saha düğümünden ayrı tutulan bir **denetleyici/dağıtım kimliği**.

Düğümde imzalı işleri doğrulamak için gereken açık anahtar bulunmalı, imzalama anahtarı asla bulunmamalıdır. Ele geçirilmiş bir cihaz kimlik bilgisi; bulut konsollarında, kaynak kod depolarında, ödeme hesaplarında, diğer düğümlerde veya müşterinin üretim ortamında kimlik doğrulaması yapamamalıdır.

Otomatik yenilemenin güvenilir olduğu durumlarda kısa sertifika ömürleri kullanın. Uzun ömürlü bir WireGuard anahtarı operasyonel açıdan gerekliyse açık anahtarını iptal tanıtıcısı olarak değerlendirin ve eşe özgü tünel adresi, güvenlik duvarı politikası ve aracı yetkilendirmesiyle kısıtlayın. Bu eşi derhal kaldıran, test edilmiş bir denetleyici işlemi bulundurun.

## <span class="translation-source-anchor" id="step-4-stable-outbound-rendezvous"></span>4\. Adım: kararlı giden bağlantı buluşma noktası

Aşağıdaki sahip olunan laboratuvar düzeni, gelen bir hizmeti dışarıya açmadan NAT arkasında kararlı yönetim bağlantısı sağlar. Bu, sıradan WireGuard ağıdır; gizli bir ters kabuk değildir. Belgeleme amacıyla ayrılmış adresleri kullanın ve bunları yalnızca kuruma ait uç noktalarla değiştirin.

Kurumun buluşma noktasında `10.77.0.1/32` adresini atayın; saha düğümüne `10.77.0.20/32` adresini atayın. Ağ geçidindeki eş girdisi yalnızca düğümün tek adresini kabul etmelidir:

```ini
# rendezvous: /etc/wireguard/wg-field.conf (relevant peer only)
[Peer]
PublicKey = <DROP03_PUBLIC_KEY>
AllowedIPs = 10.77.0.20/32
```

Düğüm, giden bağlantıyı buluşma noktasına yönlendirir ve NAT eşlemesini yalnızca gerektiğinde açık tutar:

```ini
# field node: /etc/wireguard/wg-field.conf
[Interface]
Address = 10.77.0.20/32
PrivateKey = <DROP03_PRIVATE_KEY>

[Peer]
PublicKey = <RENDEZVOUS_PUBLIC_KEY>
Endpoint = vpn.redteam.example:51820
AllowedIPs = 10.77.0.1/32
PersistentKeepalive = 25
```

WireGuard, süreklilik gerektiğinde birçok NAT/güvenlik duvarı uygulamasında 25 saniyeyi makul bir keepalive aralığı olarak belgeler; gerekli değilse devre dışı bırakmak tercih edilir.<sup>[[3]](#references)</sup> `AllowedIPs = 10.77.0.1/32` ayarı, bunun varsayılan rota geçişi değil, bilinçli olarak bir yönetim yolu olmasını sağlar.

Ardından WireGuard dışında denetimler uygulayın:

1. `vpn.redteam.example` adresini onaylı önyükleme DNS yolu üzerinden çözümleyin ve beklenen kuruluş uç noktasını dağıtım kayıtlarına sabitleyin.
2. Düğümde, giden DHCP/RA trafiğine, gerekli DNS/NTP trafiğine, buluşma noktasına ve onaylanmış asgari güncelleme yoluna izin verin. Tüm yukarı bağlantılardaki istenmeyen gelen trafiği engelleyin.
3. Buluşma noktasında, `10.77.0.20` adresinin yalnızca çalışma için gerekli aracı/bütünlük denetimi hizmetine erişmesine izin verin. Bu adresi genel olarak bir istemci ağına yönlendirmeyin.
4. Etkileşimli operatör erişimini kuruluş ağ geçidinin arkasına alın. İmzalı bir çekme işi arayüzü değerlendirme gereksinimini karşılıyorsa düğümden tünel üzerinden SSH erişimini açmaktan kaçının.
5. Hizmet yöneticisini, ağı yapılandırdıktan sonra tüneli başlatacak, arıza durumunda sınırlı geri çekilme aralıklarıyla yeniden başlatacak ve yinelenen arızalarda uyarı verecek şekilde yapılandırın. Yeniden başlatma döngüsü mekânı aşırı yüklememeli veya temel arızayı gizlememelidir.
6. Eşin en son el sıkışmasını doğrulayın; ancak “el sıkışması mevcut” bilgisini cihazın güvenliğinin ihlal edilmediğinin kanıtı olarak kullanmayın.

TURN, amaca özel bir WebRTC kontrol düzlemi için yalnızca aktarıcı üzerinden erişim sağlayabilir; bir ileti kuyruğu da kesintili hizmet koşullarına dayanabilir. TURN, NAT arkasındaki istemciye açık bir aktarıcı adresi sağlar; sunucusu ise gözlemci olmaya devam eder.<sup>[[4]](#references)</sup> Belirtilmiş bir gözlemci veya güvenilirlik avantajı olmadan tünelleri üst üste eklemek yerine tek bir kontrol mimarisi seçin.

## <span class="translation-source-anchor" id="step-5-uplink-stability-without-personal-links"></span>Adım 5: kişisel bağlantılar olmadan yukarı bağlantı kararlılığı

Yetkili bir mekân düğümü için şu sırayı tercih edin:

1. istemcinin sağladığı kablolu bağlantı veya özel test VLAN'ı;
2. sahibinin onayladığı kurumsal/misafir Wi-Fi profili;
3. kuruluşun sözleşme yaptığı hücresel/özel APN yedek bağlantısı.

Düğüme asla kişisel telefon erişim noktası, ev SSID'si, kişisel eSIM, kişisel Apple/Google hesabı veya günlük kullanılan bir dizüstü bilgisayardan dışa aktarılmış Wi-Fi profili tanımlamayın. Yakalama işleminde bağlanacak veriler tam da bunlardır.

Onaylı her yukarı bağlantı için:

- SSID/BSSID'yi veya anahtar/VLAN bilgilerini ve beklenen portal davranışını kaydedin;
- belirleyici öncelik sırası ve sahip olduğunuz bir uç noktaya yönelik sağlık denetimi ayarlayın;
- yedek bağlantıya geçiş yalnızca alt katmandaki bağlantıyı değiştirsin; cihaz ve operatör kimlikleri aracıda kalır;
- geçiş sırasında DNS, IPv6 ve uygulama trafiğinin buluşma noktasını atlamadığından emin olun;
- bilinmeyen SSID/BSSID, SIM değişikliği, yeni varsayılan ağ geçidi, genel IP/ASN değişikliği veya eşzamanlı yukarı bağlantılar için uyarı verin;
- Dağıtımdan önce güç kaybını, DHCP yenilemesini, erişim noktası yeniden başlatmasını, genel IP değişikliğini, 24 saatlik boşta kalma durumunu, tünel kaybını ve birincil-ikincil-birincil bağlantı kurtarma sürecini test edin.

Özel MAC adresi kullanımı, ağlar arası gelişigüzel izlemeyi azaltabilir; ancak yetkili NAC için çoğu zaman ağ başına sabit bir MAC gerekir. Seçilen işletim sisteminin gerçekte nasıl davrandığını kaydedin ve sahibin erişim denetimini aşmak için adresi değiştirmeyin.

## <span class="translation-source-anchor" id="step-6-constrain-work-and-data"></span>6\. adım: işleri ve verileri kısıtlama

Güvenli bir saha düğümü, posta kutusundan gelen rastgele kabuk metinlerini kabul etmemelidir. `health`, `fetch-owned-url`, `capture-approved-interface-for-60s` gibi imzalı iş türleri veya angajman kurallarında açıkça belirtilen başka bir eylem tanımlayın. Hedefi, süreyi, hızı, çıktı boyutunu ve kapsamı düğümde yeniden doğrulayın.

1. Her işe benzersiz bir kimlik, cihaz hedef kitlesi, düzenlenme zamanı, sona erme zamanı, kapsam referansı ve azami çıktı boyutu verin.
2. Denetleyici/dağıtım kimliğiyle imzalayın.
3. Bilinmeyen alanları, süresi dolmuş veya yeniden oynatılmış işleri ve başka bir cihaza yönelik işleri reddedin.
4. Sonuçları sahip olduğunuz bir toplayıcıya aktarın; kaçınılmaz yerel arabelleği şifreleyin ve TTL uygulayın.
5. Kabul edilen/reddedilen iş kimliğini ve sonuç karmasını denetleyicide kaydedin. Hassas komut parametrelerini herkese açık bir izleme kanalına koymayın.
6. Yetkilendirme sona erdiğinde, kimlik rotasyonu başarısız olduğunda veya denetleyici cihazı karantinaya aldığında işlemeyi durdurun.

## <span class="translation-source-anchor" id="monitoring-for-discovery-loss-or-compromise"></span>Keşif, kayıp veya ihlal izleme

İzleme, gözlemlenen durumun değiştiğini denetleyiciye bildirebilir. “Araştırmacıların cihazı bulduğunu” güvenilir biçimde kanıtlayamaz; müdahale ekiplerini gözetlemeye veya sistemlerini araştırmaya çalışmak yetkili bir değerlendirmenin kapsamını aşar.

### <span class="translation-source-anchor" id="collect-off-device-state"></span>Cihaz dışındaki durumu toplayın

Denetleyiciye, rastgele belirlenmiş ancak sınırlandırılmış bir çalışma aralığında, düşük hacimli ve imzalı bir sağlık kaydı gönderin. Yalnızca denetleyicinin ihtiyaç duyduğu bilgileri ekleyin:

- cihaz kimliği, önyükleme kimliği/sayacı ve monoton çalışma süresi;
- yapılandırma/görüntü karması ve yazılım sürümü;
- cihaz sertifikası seri numarası ve yenileme durumu;
- izin verildiği ölçüde yukarı bağlantı sınıfı, arayüz, BSSID veya anahtar bağlamı, varsayılan ağ geçidi karması ve sahip olunan bir hizmetin gözlemlediği genel IP/ASN;
- tünel el sıkışmasının yaşı, paket sayaçları ve kuyruk derinliği;
- sahibin sensörü onaylaması durumunda muhafaza anahtarının veya donanım kurcalama durumunun bilgisi;
- disk doluluğu, sıcaklık, saat kayması tahmini ve son başarılı iş kimliği;
- yeniden oynatma veya boşlukları ortaya çıkarmak için sıra numarası ve imza.

Ağ geçidi kimlik doğrulamasını, ilke kararlarını, operatör erişimini, iş gönderimini, sonuç karmalarını, sağlayıcı denetim olaylarını ve uyarıları merkezi olarak saklayın. CISA; günlüklerin merkezileştirilmesini, silinmeye karşı korunmasını, olağan etkinliğin temel çizgisinin oluşturulmasını ve olay müdahale irtibat kişilerinin belirlenmesini önerir.<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="discoverycompromise-indicators"></span>Keşif/ihlal göstergeleri

| Sinyal | Olası açıklamalar | Denetleyici eylemi |
|---|---|---|
| Kalp atışı yok | güç/ağ arızası, portal değişikliği, hasar, kasıtlı engelleme veya kaldırma | sağlayıcı/saha durumunu doğrulayın; onaylanmamış bir yol üzerinden yeniden bağlanmayın |
| Önyükleme sayacı beklenmedik şekilde değişti | güç kesintisi, çökme, kaldırma veya bakım | işleri karantinaya alın; zamanı ve saha olaylarını karşılaştırın |
| Yapılandırma/görüntü karması değişti | güncelleme hatası, depolama arızası veya kurcalama | işi durdurun; denetleyici tarafından onaylanmış bir sürüm değilse erişimi iptal edin |
| Yeni uplink/BSSID/ağ geçidi/ASN | AP değişimi, dolaşım, taşınmış cihaz veya araya girme | onaylı envanteri karşılaştırın; açıklanamayan geçişi karantinaya alın |
| Tekrarlanan reddedilmiş iş/imza | bozulma, yeniden oynatma veya yetkisiz denetleyici | işlemeyi durdurun ve ağ geçidi/denetleyici günlüklerini inceleyin |
| Cihaz kimlik bilgisi iki kez veya uyumsuz yollardan kullanıldı | klonlanmış anahtar, anlık görüntünün yeniden kullanımı veya ağ geçişi | hemen iptal edin; her iki oturum kaydını da saklayın |
| Beklenmeyen yerel oturum açma, arayüz, işlem veya ayrıcalık olayı | bakım veya güvenlik ihlali | aracı ilkesi üzerinden yalıtın; kanıtları koruyun |
| Muhafaza anahtarı/durum geçişi | servis, hareket veya keşif | bildirilen saha iletişim kişisine haber ver; yıkıcı eylem başlatma |
| Sağlayıcı kötüye kullanım bildirimi/hesap sorgusu veya SOC uyarısı | tespit, yanlış yapılandırma veya kapsam dışı trafik | faaliyeti durdur ve çakışmayı giderme/olay sürecini başlat |
| Sentinel kimlik bilgisi kullanıldı | birisi, yalnızca bu düğüme özgü ve hiçbir ayrıcalık vermeyen bir tuzak sırrı okudu | gerçek cihaz kimliğini iptal et ve uyarı kayıtlarını koru |

Bir sentinel kimlik bilgisi **hiçbir erişim** sağlamamalı, yalnızca kuruluşa ait bir uyarı hizmetini çağırmalı ve angajman kurallarında açıklanmalıdır. Bu, yetkisiz okumayı tespit etmeye yönelik bir tuzaktır; ekipmanı bulan kişiyi izlemek için bir işaret fişeği değildir.

### <span class="translation-source-anchor" id="alert-thresholds"></span>Uyarı eşikleri

Tek bir çarpıcı “yakalandı” alarmı yerine durum bilgili kurallar kullanın:

- **uyarı:** tek bir kaçırılan aralık, olağan adres değişikliği veya kuyrukta büyüme;
- **bozulmuş:** art arda üç kaçırma, yenileme gecikmesi, birincil uplink kaybı veya tekrarlanan yeniden başlatma;
- **karantinaya al:** onaylanmamış karma/önyükleme/uplink değişikliği, yinelenen kimlik bilgisi, sentinel kullanımı veya beklenmeyen ayrıcalıklı olay;
- **doğrulanmış keşif/kayıp:** saha denetleyicisi bildirimi, fiziksel envanter uyuşmazlığı, planlanmamış bir tarafın cihazı kurtarması veya doğrulanmış sağlayıcı/SOC yükseltmesi.

Uyarıların saha düğümünden bağımsız bir kanal üzerinden iletilmesini test edin. Hassas istemci/cihaz ayrıntılarını kişisel mesajlaşma veya tüketici anlık bildirim hesaplarına göndermekten kaçının.

## <span class="translation-source-anchor" id="suspected-discovery-or-capture-runbook"></span>Şüpheli keşif veya ele geçirilme müdahale kılavuzu

1. **Durdur:** yeni işleri ve operatör oturumlarını askıya alın. İzlenip izlenmediğinizi “kontrol etmek” için bir yoklama göndermeyin.
2. **Karantinaya al:** mevcut günlükleri koruyarak aracının cihaz kimliğini ve rotalarını reddetmesini sağlayın.
3. **İptal et:** cihaz sertifikasını/anahtarını, kuyruk belirtecini, güncelleme kimlik bilgisini ve tek amaçlı tüm hizmet belirteçlerini iptal edin. Fiziksel kayıp olasılığı varsa kuruluşa ait SIM’i askıya alın.
4. **Koru:** denetleyici, ağ geçidi, sağlayıcı ve uyarı kayıtlarının anlık görüntüsünü alın; güvenilir zamanı, işlemi kimin yaptığını ve bilinen son yapılandırmayı kaydedin. Düğümün kayıtlarını silmeyin veya düğümü uzaktan temizlemeyin.
5. **Bildir:** yetkilendirmede tanımlanan tatbikat denetleyicisiyle, istemcinin olay iletişim kişisiyle ve hukuk/gizlilik iletişim kişileriyle irtibata geçin. Cihazı üçüncü bir taraf bulduysa önceden kararlaştırılmış kurtarma sürecini kullanın.
6. **Değerlendir:** düğümdeki tüm sırların ve önbelleğe alınmış sonuçların açığa çıktığını varsayın. Her sırrın tam olarak nelere erişebildiğini ve şüpheli olaydan sonra kullanılıp kullanılmadığını belirleyin.
7. **Sonraki sistemlerde etkileri sınırla:** etkilenen hizmet kimlik bilgilerini yenileyin, bekleyen işleri geçersiz kılın ve beklenmedik davranışlar için size ait hedef/sağlayıcı günlüklerini inceleyin.
8. **Güvenli şekilde kurtar:** cihazı yalnızca yetkili bir kişi aracılığıyla geri alın; fotoğrafını çekin/paketleyin, muhafaza zincirini kaydedin ve istemcinin talimatlarına göre adli inceleme kanıtı toplayın.
9. **Yeni bir kimlikle devam edin:** ele geçirilen kimlik bilgisini asla sessizce yeniden etkinleştirmeyin. Bilinen manifestten yeniden oluşturun, denetim hatasını giderin ve açık onay alın.

NIST’in güncel olay müdahale kılavuzu; hazırlık, tespit, müdahale ve kurtarma süreçlerini kurum çapındaki siber güvenlik risk yönetimine entegre eder. Önce kanıtları koruyun; böylece müşteri ne olduğunu belirleyebilir ve uygun müdahaleyi seçebilir.<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="capture-drill-before-deployment"></span>Dağıtım öncesi ele geçirme tatbikatı

Kilitleri açılmış bir test cihazını veya depolama biriminin kopyasını bağımsız bir incelemeciye verin ve aşağıdakileri listelemesini isteyin:

1. cihaz/saha/çalışma kimlik bilgileri;
2. operatör adları, kişisel hesaplar, ev/iş istasyonu ağları ve kurtarma iletişim bilgileri;
3. denetleyici/aracı hedefleri ve kimlik bilgileri;
4. müşteri ağ profilleri ve önbelleğe alınmış sonuçlar;
5. her bir gizli bilgiyle erişilebilen diğer cihazlar/projeler;
6. değer veya ödeme kimlik bilgileri;
7. denetleyicinin neleri ve ne kadar hızlı iptal edebileceği;
8. merkezi günlüklerden hangi etkinliklerin kime atfedilebileceği.

Başarı ölçütleri: kişisel hesap veya iş istasyonu anahtarı sıfır; çalışmalar arası yetki veya kayıt yetkisi sıfır; ödeme kimlik bilgisi yok; kapsamı sınırlı, şifrelenmiş önbellek; belgelenmiş tek bir cihaz iptali işlemi; denetleyici tarafında eksiksiz hesap verebilirlik. Beklenmedik herhangi bir kişisel bağlantıyı veya yanal hareket olanağını yayına çıkışı engelleyen bir sorun olarak değerlendirin.

## <span class="translation-source-anchor" id="closeout"></span>Çalışma sonu

1. Kapsam süresi sona erdiğinde işleri durdurun ve aracı rotasını devre dışı bırakın.
2. Envanterin tamamını geri alın ve mutabakatını yapın; eksik olanları bildirin.
3. Günlükleri/sonuçları ve gerekiyorsa adli bilişim görüntüsünü, çalışma saklama planına uygun olarak koruyun.
4. Donanım geri alınmış olsa bile cihaz, SIM, kuyruk, güncelleme ve hizmet kimliklerini iptal edin.
5. Yalnızca koruma/kabul işlemlerinden sonra, sahibinin onaylı veri imha sürecini kullanarak ortamları güvenli biçimde temizleyin veya imha edin ve tamamlandığını kaydedin. Bu, yaşam döngüsü yönetimidir; gizleme değildir.
6. Mekânın NAC/DHCP rezervasyonlarını, aracı rotalarını, DNS kayıtlarını, bulut rollerini, uyarı kurallarını ve geçici iletişim bilgilerini kaldırın.
7. Gözlemlenen tespitleri, kaçırılan telemetriyi, karantinaya alma süresini ve ele geçirmenin açığa çıkardığı her türlü öğeyi belgeleyin.

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [NIST — IoT Cihazı Siber Güvenlik Yetenekleri Kataloğu](https://pages.nist.gov/IoT-Device-Cybersecurity-Requirement-Catalogs/) ve [NIST — Siber Güvenlik Olay Farkındalığı](https://pages.nist.gov/FederalProfile-8259A/technical/event/)
- [2] [SPIFFE — Kavramlar ve kısa ömürlü iş yükü kimlikleri](https://spiffe.io/docs/latest/spiffe/concepts/)
- [3] [WireGuard — Hızlı Başlangıç: Kalıcı Keepalive](https://www.wireguard.com/quickstart/)
- [4] [RFC 8656 — NAT Çevresinde Aktarıcı Kullanımı (TURN)](https://www.rfc-editor.org/rfc/rfc8656.html)
- [5] [CISA — İş Sistemlerinde Günlük Kaydı Kullanımı](https://www.cisa.gov/audiences/small-and-medium-businesses/secure-your-business/use-logging-on-business-systems)
- [6] [NIST SP 800-61 Rev. 3 — Olay Müdahalesi Önerileri ve Dikkat Edilmesi Gerekenler](https://csrc.nist.gov/pubs/sp/800/61/r3/final)
{{#include ../banners/hacktricks-training.md}}
