# <span class="translation-source-anchor" id="reconnaissance-and-threat-intelligence-apis"></span>Keşif ve Tehdit İstihbaratı API'leri

{{#include ../../banners/hacktricks-training.md}}

Bu hizmetler keşif, itibar, veri ihlali veya zenginleştirme iş akışlarını destekler. API'leri, kotaları, fiyatlandırmaları ve izin verilen kullanımları sık sık değişir; müşteri tanımlayıcılarını veya hassas verileri göndermeden önce güncel satıcı belgelerini ve çalışma yetkisini doğrulayın. Varlık keşif dizisi için [Harici Keşif Metodolojisi](README.md) bölümüne bakın.

## <span class="translation-source-anchor" id="project-honey-pot-1"></span>[Bal Küpü Projesi](https://www.projecthoneypot.org/) <sup>[[1]](#references)</sup>

Bir IP adresinin şüpheli veya kötü amaçlı etkinliklerle ilişkilendirilip ilişkilendirilmediğini sorgulayın. Erişim için hesap veya API anahtarı gerekebilir.

## [**BotScout**](https://botscout.com/api.htm) <sup>[[2]](#references)</sup>

Bir IP adresinin, kullanıcı adının veya e-posta adresinin otomatik hesap kaydı ya da bildirilen başka bot etkinlikleriyle ilişkilendirilip ilişkilendirilmediğini kontrol edin.

## [Hunter](https://hunter.io/) <sup>[[3]](#references)</sup>

Profesyonel e-posta adreslerini ve alan adıyla ilişkili iletişim kalıplarını bulun ve doğrulayın. İstek sınırları ile izin verilen kullanımları güncel plandan kontrol edin.

## [AlienVault OTX](https://otx.alienvault.com/api) <sup>[[4]](#references)</sup>

IP adresleri ve alan adlarıyla ilişkili tehdit istihbaratı göstergelerini ve etkinlikleri arayın.

## [Clearbit](https://dashboard.clearbit.com/) <sup>[[5]](#references)</sup>

Bir e-posta adresini, alan adını veya şirketi mevcut işletme/profil verileriyle zenginleştirin. Kapsam, erişim ve gizlilik kısıtlamaları mevcut ürüne ve plana bağlıdır.

## [BuiltWith](https://builtwith.com/) <sup>[[6]](#references)</sup>

Web sitelerinde kullanılan teknolojileri belirleyin ve seçilen planın izin verdiği durumlarda geçmişe dönük veya ilişki verilerini alın.

## [FraudGuard](https://fraudguard.io/) <sup>[[7]](#references)</sup>

Bir IP adresinin şüpheli veya kötü amaçlı etkinliklerle ilişkili olup olmadığını kontrol edin. Güncel API planlarını ve sınırlarını doğrulayın.

## [FortiGuard](https://fortiguard.com/) <sup>[[8]](#references)</sup>

Alan adları, URL'ler veya IP adresleri için FortiGuard sınıflandırma bilgilerine ve tehdit istihbaratına bakın. Kullanılabilirlik hizmete göre değişir.

## [SpamCop](https://www.spamcop.net/) <sup>[[9]](#references)</sup>

Bir IP adresinin bildirilen spam etkinlikleri nedeniyle listeye alınıp alınmadığını kontrol edin.

## [myWOT](https://www.mywot.com/) <sup>[[10]](#references)</sup>

Bir alan adının itibarını, hizmetin topluluk verilerine ve diğer sinyallere dayanarak alın.

## [IPinfo](https://ipinfo.io/) <sup>[[11]](#references)</sup>

Bir IP adresi için coğrafi konum, ASN, kuruluş ve ilgili meta verileri edinin. Kota bilgileri için mevcut planı kontrol edin.

## [SecurityTrails](https://securitytrails.com/app/account) <sup>[[12]](#references)</sup>

Bu platform; geçmiş DNS çözümlemeleri, IP adresleri veya ad sunucularıyla ilişkili alan adları ve ilgili kayıtlar gibi DNS ve altyapı istihbaratı sağlar. Geçmiş DNS kayıtları önceki bir kaynak adresini ortaya çıkarabilir; ancak CDN'yi güvenilir biçimde atlatmaz ve doğrulanmalıdır.

## [FullContact](https://www.fullcontact.com/) <sup>[[13]](#references)</sup>

Bir e-posta adresini, alan adını veya şirket adını mevcut kimlik ve işletme özellikleriyle zenginleştirin. Kişisel verileri yetkilendirme ve gizlilik gerekliliklerine uygun şekilde işleyin.

## <span class="translation-source-anchor" id="riskiq--microsoft-defender-threat-intelligence-legacy-transition-14"></span>RiskIQ / Microsoft Defender Threat Intelligence (eski ürün geçişi) <sup>[[14]](#references)</sup>

RiskIQ'nun PassiveTotal özellikleri Microsoft Defender Threat Intelligence'a taşındı. Ürün erişimi, API'ler ve korunan işlevler değiştiğinden, eski PassiveTotal varsayımlarına değil Microsoft'un güncel belgelerine başvurun.

## [Intelligence X](https://intelx.io/) <sup>[[15]](#references)</sup>

Hizmetin erişim denetimlerine tabi olarak alan adlarında, IP adreslerinde, e-posta adreslerinde ve dizine eklenmiş geçmiş veya sızdırılmış verilerde arama yapın.

## <span class="translation-source-anchor" id="ibm-x-force-exchange-16"></span>[IBM X-Force Değişim](https://exchange.xforce.ibmcloud.com/) <sup>[[16]](#references)</sup>

Tehdit istihbaratı ve itibar verileri için IP adreslerini ve diğer göstergeleri arayın.

## [GreyNoise](https://viz.greynoise.io/) <sup>[[17]](#references)</sup>

İnternet tarama gözlemleri ve yaygın hizmet etkinlikleri için IP adreslerini veya aralıklarını arayın. Güncel deneme ve topluluk erişimi koşullarını kontrol edin.

## [Shodan](https://www.shodan.io/) <sup>[[18]](#references)</sup>

Bir IP adresi, ana makine veya arama sorgusu için internet taraması ve hizmet bilgilerini alın. API erişimi hesap planına bağlıdır.

## [Censys](https://censys.io/) <sup>[[19]](#references)</sup>

Ana makine, sertifika, alan adı ve internet hizmeti veri kümelerinde arama yapın; veri modeli ve kapsamı Shodan'ınkinden farklıdır.

## <span class="translation-source-anchor" id="grayhatwarfare-bucket-search-20"></span>[GrayHatWarfare bucket araması](https://buckets.grayhatwarfare.com/) <sup>[[20]](#references)</sup>

Sağlayıcının herkese açık olduğu gözlemlenen bulut depolama nesneleri ve bucket'lar dizininde anahtar kelimeyle arama yapın.

## [DeHashed](https://www.dehashed.com/data) <sup>[[21]](#references)</sup>

E-posta adresleri, kullanıcı adları, alan adları ve ilgili kayıtlar için dizine eklenmiş ihlal verilerinde arama yapın. Yalnızca yetkiniz varsa kullanın ve ihlal verilerinin gereksiz yere açığa çıkmasını önleyin.

## [psbdmp](https://psbdmp.ws/) <sup>[[22]](#references)</sup>

Bir e-posta adresinin veya başka bir terimin geçtiği yerler için dizine eklenmiş yapıştırma içeriğinde arama yapın. Entegrasyon yapmadan önce hizmetin hâlâ kullanılabilir olduğunu doğrulayın.

## [EmailRep](https://emailrep.io/key) <sup>[[23]](#references)</sup>

Bir e-posta adresi için itibar ve risk sinyallerini alın.

## <span class="translation-source-anchor" id="ghostproject-historical-24"></span>GhostProject (geçmişte) <sup>[[24]](#references)</sup>

Geçmişte sızdırılmış e-posta/parola verilerinde arama olanağı sundu. Hizmeti yüksek riskli bir üçüncü taraf veri işleme hizmeti olarak değerlendirin ve kullanmadan önce kullanılabilirliğini, yasallığını ve yetkilendirmeyi doğrulayın.

## <span class="translation-source-anchor" id="binaryedge-discontinued-25"></span>BinaryEdge (hizmet dışı) <sup>[[25]](#references)</sup>

IP adresleri ve ilişkili varlıklar için internet tarama, ifşa ve tehdit istihbaratı verileri sunuyordu. Sitesi artık bir Coalition geçiş bildirimine yönlendiriyor ve API istekleri reddediyor; bu nedenle kullanılamaz olduğunu varsayın.

## <span class="translation-source-anchor" id="have-i-been-pwned-26"></span>[Hacklendim mi](https://haveibeenpwned.com/) <sup>[[26]](#references)</sup>

Bir e-posta adresinin veya doğrulanmış bir alan adının bilinen veri ihlallerinde yer alıp almadığını kontrol edin. Ayrı Pwned Passwords hizmeti, parola karmalarını öneklerine göre kontrol eder; düz metin parolaları **göstermez** .

## <span class="translation-source-anchor" id="have-i-been-ransomed-33"></span>[Şantaj Yazılımına Maruz Kaldım mı?](https://haveibeenransom.com/) <sup>[[33]](#references)</sup>

Bir e-posta adresinin, telefon numarasının, kullanıcı adının veya alan adının fidye yazılımı sızıntı verilerinde, bilgi hırsızı günlüklerinde ya da veri ihlallerinde yer alıp almadığını kontrol edin. API için ücretli planla birlikte verilen kişisel token gerekir ve bu token `Authorization: Bearer <token>` olarak gönderilir.

## <span class="translation-source-anchor" id="breach-house-34"></span>[Veri Evi](https://breach.house/) <sup>[[34]](#references)</sup>

Sızıntı sitelerinden toplanan fidye yazılımı ve veri ihlali gönderilerini, her gönderinin kaynağı ve keşfedilme tarihiyle birlikte arayın. API erişimi Professional planıyla sunulur; token, `Authorization: Bearer <token>` içine veya `X-API-Key` başlığına eklenir.

### [IP2Location.io](https://www.ip2location.io/) <sup>[[27]](#references)</sup>

IP coğrafi konumu, veri merkezi, ASN, proxy/VPN ve ilgili zenginleştirme alanlarını alın. Kotalar mevcut plana bağlıdır.

### [IPQuery.io](https://www.ipquery.io/) <sup>[[28]](#references)</sup>
Seçilmiş veri noktalarıyla IP coğrafi konumu ve OSINT odaklı zenginleştirme. Ticari kullanıma ilişkin güncel koşulları kontrol edin.

### [NetAPI](https://netapi.com/) <sup>[[32]](#references)</sup>
Bir alan adını (kayıt kuruluşu, kayıt ve sona erme tarihleri, ad sunucuları, barındırma IP'si ve ülke) veya bir IP adresini (bu adreste barındırılan diğer alan adları) sorgulayın ve bir alan adının ya da IP'nin ücretsiz güvenliği ihlal edilmiş listelerinde olup olmadığını kontrol edin: oltalanma ve sinkhole'a yönlendirilmiş kötü amaçlı yazılım alan adları ile son 48 saat içinde bal küpü sensörlerine saldıran adresler. Web sorgulamaları ve güvenliği ihlal edilmiş öğe kontrol API'si hesap gerektirmez; sorgulamalara API erişimi ücretli plan gerektirir.


[DNSDumpster](https://dnsdumpster.com/), DNS keşif sonuçları sunar.<sup>[[29]](#references)</sup>

[Netcraft](https://www.netcraft.com/), site, barındırma ve internet altyapısı istihbaratı sunar.<sup>[[30]](#references)</sup>

[NMMapper](https://www.nmmapper.com/sys/tools/subdomainfinder/), çevrimiçi alt alan adı keşif arayüzü sunar.<sup>[[31]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [Bal Küpü Projesi](https://www.projecthoneypot.org/)
- [2] [BotScout API](https://botscout.com/api.htm)
- [3] [Hunter API](https://hunter.io/api-documentation)
- [4] [AlienVault OTX API'si](https://otx.alienvault.com/api)
- [5] [Clearbit](https://dashboard.clearbit.com/)
- [6] [BuiltWith](https://builtwith.com/)
- [7] [FraudGuard](https://fraudguard.io/)
- [8] [FortiGuard Labs](https://www.fortiguard.com/)
- [9] [SpamCop](https://www.spamcop.net/)
- [10] [Güven Ağı](https://www.mywot.com/)
- [11] [IPinfo](https://ipinfo.io/)
- [12] [SecurityTrails](https://securitytrails.com/)
- [13] [FullContact](https://www.fullcontact.com/)
- [14] [Microsoft Defender Tehdit İstihbaratı](https://learn.microsoft.com/en-us/defender/threat-intelligence/what-is-microsoft-defender-threat-intelligence-defender-ti)
- [15] [Intelligence X](https://intelx.io/)
- [16] [IBM X-Force Paylaşım Platformu](https://exchange.xforce.ibmcloud.com/)
- [17] [GreyNoise](https://www.greynoise.io/)
- [18] [Shodan](https://www.shodan.io/)
- [19] [Censys](https://censys.com/)
- [20] [GrayHatWarfare](https://buckets.grayhatwarfare.com/)
- [21] [DeHashed](https://www.dehashed.com/)
- [22] [psbdmp](https://psbdmp.ws/)
- [23] [EmailRep](https://emailrep.io/)
- [24] [Cornell araştırması — İhlal edilmiş kimlik bilgilerini kontrol etme protokolleri (GhostProject'i içerir)](https://rist.tech.cornell.edu/papers/c3.pdf)
- [25] [BinaryEdge](https://www.binaryedge.io/)
- [26] [Have I Been Pwned API'si](https://haveibeenpwned.com/API/v3)
- [27] [IP2Location.io](https://www.ip2location.io/)
- [28] [IPQuery](https://www.ipquery.io/)
- [29] [DNSDumpster](https://dnsdumpster.com/)
- [30] [Netcraft](https://www.netcraft.com/)
- [31] [NMMapper Alt Alan Adı Bulucu](https://www.nmmapper.com/sys/tools/subdomainfinder/)
- [32] [NetAPI API belgeleri](https://netapi.com/help/api/)
- [33] [Fidye Yazılımla Saldırıya Uğradım mı? API](https://haveibeenransom.com/howapi)
- [34] [Breach House API belgeleri](https://breach.house/docs)

{{#include ../../banners/hacktricks-training.md}}
