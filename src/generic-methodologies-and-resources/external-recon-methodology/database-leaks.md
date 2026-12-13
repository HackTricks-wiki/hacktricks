# <span class="translation-source-anchor" id="database-leaks"></span>Veritabanı sızıntıları

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="data-breach-search-engines"></span>Veri İhlali Arama Motorları

İhlal veya itibar verilerini ararken API erişimi ve hizmete özgü uyarılar için [Keşif ve Tehdit İstihbaratı API'leri kataloğuna](reconnaissance-and-threat-intelligence-apis.md) bakın.

- [GreyNoise Visualizer](https://viz.greynoise.io/) - IP'leri ve CIDR'leri arayın; tarayıcı etkinliğini etiketlere, CVE'lere ve meta verilere göre sorgulayın.<sup>[[1]](#references)</sup>
- [DeHashed](https://www.dehashed.com/) - Açığa çıkmış verileri kullanıcı adlarına, e-posta adreslerine, IP adreslerine ve diğer ölçütlere göre arayın; izleme ve API de sunulur.<sup>[[2]](#references)</sup>
- [Have I Been Pwned?](https://haveibeenpwned.com/) - Bir e-posta adresinin bilinen veri ihlallerinde veya yapıştırma kayıtlarında yer alıp almadığını kontrol edin; bildirimler ve API de sunulur.<sup>[[3]](#references)</sup>
- [ScamSearch](https://scamsearch.io/) - Bildirilen dolandırıcı kayıtlarında profil fotoğrafı, e-posta, kullanıcı adı, telefon numarası, kripto adresi veya web sitesiyle arama yapın.<sup>[[4]](#references)</sup>
- [Intelligence X](https://intelx.io/) - E-posta adresleri, alan adları, URL'ler, IP'ler ve CIDR'ler gibi ölçütleri dizinlenmiş kaynaklarda arayın.<sup>[[5]](#references)</sup>
- [SpyCloud](https://spycloud.com/check-your-exposure/) - Bir iş e-postasının veya alan adının açığa çıkmış kimlik bilgilerini, bilgi hırsızlığı yazılımıyla enfekte olmuş kimlikleri ve çalınmış oturum çerezlerini kontrol edin.<sup>[[6]](#references)</sup>
- [WeLeakInfo](https://weleakinfo.io/) - Alan adları, adlar, e-postalar, kimlikler, telefonlar, IP'ler, URL'ler veya karmaları kullanarak sızdırılmış veritabanlarında arama yapın.<sup>[[7]](#references)</sup>
- [BreachDirectory](https://breachdirectory.org/) - E-posta adresinizin veya kullanıcı adınızın ele geçirilip geçirilmediğini kontrol edin.
- [LeakCheck](https://leakcheck.io/) - Açığa çıkmış e-posta, kullanıcı adı, telefon, karma veya alan adı verilerini arayın ve yeni kayıtları izleyin.<sup>[[8]](#references)</sup>
- [Findemail.io](https://findemail.io/) - Belirli bir şirketin e-posta adreslerini bulun.
- [Library of Leaks](https://search.libraryofleaks.org/) - Sızıntı veri kümeleri de dahil olmak üzere kamuya açık belgeleri, şirketleri ve kişileri arayın.<sup>[[9]](#references)</sup>
- [LeakRadar](https://leakradar.io/) - Sızdırılmış kimlik bilgilerini e-posta, alan adı veya ham metne göre arayın ve yeni ifşaları izleyin.<sup>[[10]](#references)</sup>
- [InfoStealers](https://infostealers.info/en/info) - Enfekte cihazlardan alınan bilgi hırsızlığı günlüklerinde arama yapın ve yeni verileri izleyin.<sup>[[11]](#references)</sup>
- [Leak-Lookup](https://leak-lookup.com/) - Veri ihlallerinde arama yapın ve kimlik bilgilerinin açığa çıkmasını izleyin.<sup>[[12]](#references)</sup>
- [Scylla.so](https://scylla.so/) - Topluluk tarafından yürütülen veritabanı ihlali arama motoru.
- [Leaked.domains](https://leaked.domains/) - Sızdırılmış kimlik bilgilerini ve ilgili kayıtları alan adına, e-postaya, kullanıcı adına, parolaya, IP'ye ve diğer ölçütlere göre arayın.<sup>[[13]](#references)</sup>
- [WhiteIntel](https://whiteintel.io/) - Karanlık ağ etkinliklerini, kimlik bilgisi sızıntılarını, bilgi hırsızlığı verilerini ve marka bahislerini izleyin.<sup>[[14]](#references)</sup>
- [PSBDMP](https://psbdmp.ws/) - Pastebin dökümleri için arama ve izleme platformu.
- [Have I Been Ransomed?](https://haveibeenransom.com/) - Bir e-posta adresinin, telefon numarasının, kullanıcı adının veya alan adının fidye yazılımı sızıntı verilerinde, bilgi hırsızlığı günlüklerinde ya da veri ihlallerinde yer alıp almadığını kontrol edin; API de sunulur.<sup>[[16]](#references)</sup>
- [Breach House](https://breach.house/) - Sızıntı sitelerinden derlenen fidye yazılımı ve veri ihlali gönderilerini, her gönderinin kaynağı ve keşfedilme tarihiyle birlikte arayın; API de sunulur.<sup>[[17]](#references)</sup>

## <span class="translation-source-anchor" id="tools-to-enumerate-data-leaks"></span>Veri sızıntılarını listelemeye yönelik araçlar

- [Sızıntı bulucu](https://github.com/vflame6/leaker) - E-posta, kullanıcı adı, alan adı, anahtar kelime veya telefon numarasına göre birden fazla çevrimiçi kaynağı tarayarak sızıntıları pasif biçimde keşfeden CLI.<sup>[[15]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [GreyNoise Görselleştiricisini Kullanma](https://docs.greynoise.io/docs/using-the-greynoise-visualizer)
- [2] [DeHashed](https://www.dehashed.com/)
- [3] [Bilgilerim Ele Geçirildi mi?](https://haveibeenpwned.com/)
- [4] [Küresel Dolandırıcı Veritabanı - ScamSearch](https://scamsearch.io/)
- [5] [Intelligence X](https://intelx.io/)
- [6] [Maruz Kalma Durumunuzu Kontrol Edin - SpyCloud](https://spycloud.com/check-your-exposure/)
- [7] [WeLeakInfo](https://weleakinfo.io/)
- [8] [Veri İhlali Arama Motoru - LeakCheck](https://leakcheck.io/)
- [9] [Sızıntı Kütüphanesi](https://search.libraryofleaks.org/)
- [10] [LeakRadar](https://leakradar.io/)
- [11] [OSINT InfoStealers.Info](https://infostealers.info/en/info)
- [12] [Leak-Lookup - Veri İhlali Arama Motoru](https://leak-lookup.com/)
- [13] [Leaked.Domains - Evrensel Arama](https://leaked.domains/)
- [14] [WhiteIntel - Dark Web İstihbarat ve İzleme Platformu](https://whiteintel.io/)
- [15] [vflame6/leaker](https://github.com/vflame6/leaker)
- [16] [Fidye Yazılımı Saldırısına Uğradım mı? API](https://haveibeenransom.com/howapi)
- [17] [Breach House API belgeleri](https://breach.house/docs)

{{#include ../../banners/hacktricks-training.md}}
