# <span class="translation-source-anchor" id="ai-risks"></span>Yapay Zekâ Riskleri

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="owasp-top-10-machine-learning-vulnerabilities"></span>OWASP Makine Öğrenimi Güvenlik Açıkları İlk 10

OWASP, yapay zekâ sistemlerini etkileyebilecek en önemli 10 makine öğrenimi güvenlik açığını belirlemiştir. Bu güvenlik açıkları; veri zehirleme, model tersine çevirme ve düşmanca saldırılar dâhil çeşitli güvenlik sorunlarına yol açabilir. Güvenli yapay zekâ sistemleri oluşturmak için bu güvenlik açıklarını anlamak çok önemlidir.

En önemli 10 makine öğrenimi güvenlik açığının güncel ve ayrıntılı listesi için [OWASP Makine Öğrenimi Güvenlik Açıkları İlk 10](https://owasp.org/www-project-machine-learning-security-top-10/) projesine bakın.<sup>[[1]](#references)</sup>

- **Girdi Manipülasyonu Saldırısı**: Saldırgan, modelin yanlış karar vermesine yol açmak için **gelen verilerde** küçük ve çoğu zaman görünmez değişiklikler yapar.\
    *Örnek*: Dur işaretine sürülen birkaç boya lekesi, otonom aracın işareti hız sınırı tabelası olarak "görmesine" neden olur.

- **Veri Zehirleme Saldırısı**: **Eğitim kümesi** , modele zararlı kurallar öğreten hatalı örneklerle kasıtlı olarak kirletilir.\
*Örnek*: Antivirüs eğitim verilerindeki kötü amaçlı yazılım dosyaları yanlışlıkla "zararsız" olarak etiketlenir ve benzer kötü amaçlı yazılımların daha sonra tespit edilmeden geçmesine izin verilir.

- **Model Tersine Çevirme Saldırısı**: Saldırgan, çıktıları sorgulayarak özgün girdilerin hassas özelliklerini yeniden oluşturan bir **ters model** kurar.\
*Örnek*: Kanser tespit modelinin tahminlerinden bir hastanın MR görüntüsünü yeniden oluşturmak.

- **Üyelik Çıkarımı Saldırısı**: Saldırgan, güven düzeylerindeki farklılıkları saptayarak **belirli bir kaydın** eğitim sırasında kullanılıp kullanılmadığını sınar.\
*Örnek*: Bir kişinin banka işleminin dolandırıcılık tespit modelinin eğitim verilerinde bulunduğunu doğrulamak.

- **Model Hırsızlığı**: Tekrarlanan sorgular, saldırganın karar sınırlarını öğrenmesini ve **modelin davranışını kopyalamasını** (ve fikrî mülkiyetini ele geçirmesini) sağlar.\
*Örnek*: Neredeyse eşdeğer bir yerel model oluşturmak için ML hizmeti olarak sunulan bir API'den yeterince soru-cevap çifti toplamak.

- **Yapay Zekâ Tedarik Zinciri Saldırısı**: Alt modelleri bozmak için **ML işlem hattındaki** herhangi bir bileşeni (veri, kitaplıklar, önceden eğitilmiş ağırlıklar, CI/CD) tehlikeye atmak.\
*Örnek*: Model deposundaki zehirlenmiş bir bağımlılık, birçok uygulamaya arka kapılı bir duygu analizi modeli yükler.

- **Aktarım Öğrenmesi Saldırısı**: Kötü amaçlı mantık **önceden eğitilmiş bir modele** yerleştirilir ve kurbanın görevine göre ince ayar yapıldıktan sonra da varlığını sürdürür.\
*Örnek*: Gizli bir tetikleyici içeren bir görüntü omurgası, tıbbi görüntüleme için uyarlandıktan sonra da etiketleri değiştirmeye devam eder.

- **Model Kaydırma**: İnce biçimde yanlı veya yanlış etiketlenmiş veriler, saldırganın amacını destekleyecek şekilde **modelin çıktılarını değiştirir** .\
*Örnek*: İstenmeyen posta filtresinin benzer gelecekteki e-postaları geçirmesi için, istenmeyen postaları "temiz" olarak işaretleyip filtreye eklemek.

- **Çıktı Bütünlüğü Saldırısı**: Saldırgan modelin kendisini değil, **model tahminlerini aktarım sırasında değiştirerek** sonraki sistemleri kandırır.\
*Örnek*: Dosya karantina aşaması dosyayı görmeden önce, kötü amaçlı yazılım sınıflandırıcısının "kötü amaçlı" kararını "zararsız" olarak değiştirmek.

- **Model Zehirleme** --- Davranışı değiştirmek için, genellikle yazma erişimi elde ettikten sonra doğrudan ve hedefli biçimde **model parametrelerini** değiştirmek.\
*Örnek*: Üretimdeki bir dolandırıcılık tespit modelinin ağırlıklarını değiştirerek belirli kartlardan yapılan işlemlerin her zaman onaylanmasını sağlamak.


## <span class="translation-source-anchor" id="google-saif-risks"></span>Google SAIF Riskleri

Google'ın [SAIF (Güvenlik Yapay Zekâ Çerçevesi)](https://saif.google/secure-ai-framework/risks), yapay zekâ sistemleriyle ilişkili çeşitli riskleri ana hatlarıyla açıklar:<sup>[[2]](#references)</sup>

- **Veri Zehirleme**: Kötü niyetli kişiler, doğruluğu düşürmek, arka kapılar yerleştirmek veya sonuçları çarpıtmak amacıyla eğitim ya da ince ayar verilerini değiştirir veya bunlara veri ekler; böylece tüm veri yaşam döngüsü boyunca model bütünlüğünü zedeler. 

- **Yetkisiz Eğitim Verileri**: Telif hakkıyla korunan, hassas veya kullanımı için izin alınmamış veri kümelerinin sisteme alınması, modelin kullanmasına izin verilmeyen verilerden öğrenmesi nedeniyle hukuki, etik ve performansla ilgili yükümlülükler doğurur. 

- **Model Kaynağının Kurcalanması**: Eğitimden önce veya eğitim sırasında model kodunun, bağımlılıkların ya da ağırlıkların tedarik zinciri üzerinden veya içeriden manipüle edilmesi, yeniden eğitimden sonra bile varlığını sürdüren gizli mantıklar yerleştirebilir. 

- **Aşırı Veri İşleme**: Zayıf veri saklama ve yönetişim denetimleri, sistemlerin gerekenden fazla kişisel veri depolamasına veya işlemesine yol açarak verilerin açığa çıkma ve mevzuata uyum riskini artırır. 

- **Modelin Dışarı Sızdırılması**: Saldırganlar model dosyalarını veya ağırlıklarını çalar; bu da fikrî mülkiyet kaybına yol açar ve taklit hizmetlerin ya da devam niteliğindeki saldırıların önünü açar. 

- **Model Dağıtımının Kurcalanması**: Saldırganlar, çalışan modelin onaylanmış sürümden farklı olmasına ve davranışının değişmesine yol açabilecek şekilde model bileşenlerini veya sunum altyapısını değiştirir. 

- **ML Hizmetinin Hizmet Dışı Bırakılması**: API'leri istek yağmuruna tutmak veya "sünger" girdiler göndermek işlem gücünü ya da enerjiyi tüketerek modeli çevrimdışı bırakabilir; bu, klasik DoS saldırılarına benzer. 

- **Modeli Tersine Mühendislikle Çözümleme**: Saldırganlar çok sayıda girdi-çıktı çiftini toplayarak modeli kopyalayabilir veya damıtabilir; bu da taklit ürünlerin ve özelleştirilmiş düşmanca saldırıların önünü açar. 

- **Güvenli Olmayan Entegre Bileşen**: Güvenlik açığı bulunan eklentiler, aracılar veya üst hizmetler, saldırganların yapay zekâ işlem hattına kod enjekte etmesine ya da ayrıcalıklarını yükseltmesine olanak tanır. 

- **İstem Enjeksiyonu**: Sistem amacını geçersiz kılan talimatları gizlice eklemek ve modelin istenmeyen komutları yerine getirmesini sağlamak için doğrudan veya dolaylı olarak istemler oluşturma. 

- **Modelden Kaçınma**: Özenle tasarlanmış girdiler, modelin yanlış sınıflandırma yapmasına, halüsinasyon üretmesine veya izin verilmeyen içerikler sunmasına yol açarak güvenliği ve güveni zedeler. 

- **Hassas Verilerin İfşası**: Modelin eğitim verilerinden veya kullanıcı bağlamından özel ya da gizli bilgileri açığa çıkarması; gizliliği ve mevzuatı ihlal eder. 

- **Çıkarımla Elde Edilen Hassas Veriler**: Modelin hiç verilmemiş kişisel özellikleri çıkarsaması, çıkarım yoluyla yeni gizlilik ihlallerine neden olur. 

- **Güvenli Olmayan Model Çıktısı**: Temizlenmemiş yanıtların zararlı kodları, yanlış bilgileri veya uygunsuz içerikleri kullanıcılara ya da sonraki sistemlere aktarması. 

- **Denetimsiz Eylemler**: Özerk biçimde entegre edilmiş aracıların, yeterli kullanıcı gözetimi olmadan istenmeyen gerçek dünya işlemlerini (dosya yazma, API çağrıları, satın alma vb.) gerçekleştirmesi.

## <span class="translation-source-anchor" id="mitre-ai-atlas-matrix"></span>MITRE AI ATLAS Matrisi

[MITRE AI ATLAS Matrisi](https://atlas.mitre.org/matrices/ATLAS), yapay zekâ sistemleriyle ilişkili riskleri anlamak ve azaltmak için kapsamlı bir çerçeve sunar. Saldırganların yapay zekâ modellerine karşı kullanabileceği çeşitli saldırı tekniklerini ve taktiklerini; ayrıca farklı saldırıları gerçekleştirmek için yapay zekâ sistemlerinin nasıl kullanılabileceğini sınıflandırır.<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="llmjacking-token-theft--resale-of-cloud-hosted-llm-access"></span>LLMJacking (Bulutta Barındırılan LLM Erişiminin Tokenlarının Çalınması ve Yeniden Satılması)

Saldırganlar etkin oturum tokenlarını veya bulut API kimlik bilgilerini çalar ve ücretli, bulutta barındırılan LLM'leri yetkisiz şekilde kullanır. Erişim, çoğu zaman kurbanın hesabını kullanan ters proxy'ler üzerinden yeniden satılır; örneğin "oai-reverse-proxy" kurulumları. Sonuçları arasında maddi kayıp, modelin politika dışı kullanımı ve eylemlerin kurbanın kiracısına atfedilmesi yer alır.<sup>[[5]](#references)</sup><sup>[[6]](#references)</sup><sup>[[7]](#references)</sup>

TTPs:
- Bulaşmış geliştirici makinelerinden veya tarayıcılardan tokenları toplayın; CI/CD sırlarını çalın; sızdırılmış çerezleri satın alın.<sup>[[5]](#references)</sup>
- İstekleri gerçek sağlayıcıya ileten, üst taraftaki anahtarı gizleyen ve çok sayıda müşteriye hizmet veren bir ters proxy kurun.<sup>[[5]](#references)</sup><sup>[[7]](#references)</sup>
- Kurumsal güvenlik önlemlerini ve hız sınırlarını aşmak için doğrudan temel model uç noktalarını kötüye kullanın.<sup>[[4]](#references)</sup>

**Ana makinede API anahtarını yeniden kullanma:** Ana makine ele geçirildikten sonra bir implant, bulut API anahtarını dışarı aktarmadan veya yerel bir yapay zekâ CLI'ı başlatmadan, model API isteklerini doğrudan kurbanın ana makinesinden gönderebilir ve yanıtları C2 üzerinden iletebilir. Gözlemlenen işleyicide, C2 tarafından sağlanan anahtar önceliklidir; bu anahtar yoksa implant, kendi işlem ortamındaki `OPENAI_API_KEY` değerini okur. Bu nedenle kurbanın hesabını kullanmak, ilgili işlem tarafından görülebilen geçerli bir anahtar ve model API'sine erişim gerektirir. Operatörün istemi Chat Completions API'sine giderken model çıktısı ve token kullanımı C2 üzerinden geri döner. Bu yöntem, geliştiricinin yapay zekâ araçlarını çalıştırmadan kurbanın ücretli model erişimini tüketebilir; [yerel yapay zekâ CLI'ı veya MCP yapılandırmasının kötüye kullanılmasından](../generic-methodologies-and-resources/phishing-methodology/ai-agent-abuse-local-ai-cli-tools-and-mcp.md) farklıdır.<sup>[[10]](#references)</sup>

Mitigations:
- Tokenları cihaz parmak izine, IP aralıklarına ve istemci doğrulamasına bağlayın; kısa süreli geçerlilik uygulayın ve MFA ile yenileyin.
- Anahtar kapsamlarını asgari düzeyde tutun (araç erişimi vermeyin, mümkün olduğunda salt okunur yapın); anormallik durumunda anahtarları döndürün.
- Tüm trafiği, güvenlik filtreleri, rota başına kotalar ve kiracı yalıtımı uygulayan bir ilke ağ geçidinin arkasında, sunucu tarafında sonlandırın.
- Olağandışı kullanım kalıplarını (ani harcama artışları, alışılmadık bölgeler, UA dizeleri) izleyin ve şüpheli oturumları otomatik olarak iptal edin.
- Uzun ömürlü statik API anahtarları yerine mTLS'yi veya IdP'niz tarafından verilen imzalı JWT'leri tercih edin.

## <span class="translation-source-anchor" id="self-hosted-llm-inference-hardening"></span>Kendi barındırdığınız LLM çıkarımını güçlendirme

Şirket içi çıkarım dağıtımları için istem sızıntısını önleme denetimleri, rootless kapsayıcılar, GPU cihaz erişimi ve LSM kısıtlaması hakkında bilgi edinmek üzere [kendi barındırdığınız LLM çıkarımını güçlendirme](AI-Self-Hosted-LLM-Inference-Hardening.md) sayfasına bakın.

## <span class="translation-source-anchor" id="phantom-squatting-llm-hallucinated-domains-as-an-ai-supply-chain-vector"></span>Phantom Squatting: Yapay Zekâ Tedarik Zinciri Vektörü Olarak LLM'lerin Halüsinasyonla Ürettiği Alan Adları

Phantom squatting, **slopsquatting'in alan adı/URL karşılığıdır**. LLM, var olmayan bir paket adını halüsinasyonla üretmek yerine, gerçek bir marka için makul görünen bir **portal, API, webhook, faturalandırma, SSO, indirme veya destek alan adı** üretir, ve bir saldırgan, bir insan veya ajanın kullanmasından önce bu ad alanını kaydeder.<sup>[[8]](#references)</sup><sup>[[9]](#references)</sup>

Bu önemlidir; çünkü yapay zekâ destekli birçok iş akışında model çıktısı **güvenilir bir bağımlılık** olarak kabul edilir:
- Geliştiriciler önerilen uç noktayı koda veya CI/CD entegrasyonlarına yapıştırır.
- Yapay zekâ ajanları belgeleri, şemaları, APK'ları, ZIP dosyalarını veya webhook hedeflerini otomatik olarak alır.
- Oluşturulan çalıştırma kılavuzları veya belgeler, sahte URL'yi yetkili bir kaynakmış gibi içerebilir.

### <span class="translation-source-anchor" id="offensive-workflow"></span>Saldırı iş akışı

1. **Halüsinasyon yüzeyini araştırın**: `admin`, `billing`, `sandbox`, `benefits`, `api`, `download`, `support`, `webhook` gibi gerçekçi iş akışları hakkında markaya özgü sorular sorun, veya `mobile app` portalları.<sup>[[8]](#references)</sup>
2. **Adayları normalize edin**: oluşturulan URL'leri çözümleyin, NXDOMAIN yanıtlarını kaydedilebilir üst alan adına indirgemek için birleştirin ve istem ailelerini tekilleştirin. İstem derlemleri çeşitli tutulmalıdır; örneğin birbirine çok benzeyenleri **Jaccard benzerliği** kullanarak ayıklayın.
3. **Öngörülebilir halüsinasyonlara öncelik verin**:
   - **Termal Halüsinasyon Kalıcılığı (THP)**: aynı sahte alan adı, `T=0.1` gibi düşük sıcaklıklarda da olmak üzere, farklı sıcaklıklarda ortaya çıkar.
   - **Modeller arası uzlaşı**: birden fazla LLM ailesi aynı sahte alan adını üretir.
4. Üst alan adını **kaydedip silah haline getirin** ; ardından kimlik avı sayfaları, sahte APK/ZIP indirmeleri, kimlik bilgisi toplayıcıları, kötü amaçlı belgeler veya sırları/webhook yüklerini toplayan API uç noktaları barındırın. **Salt alan adı düzeyindeki halüsinasyonlardan** para kazanmak en kolaydır; çünkü saldırgan tüm ad alanını denetler. Normalleştirilmiş üst alan adı kaydedilmemişse alt alan adı/yol halüsinasyonları da kötüye kullanılabilir.
5. **Sıfır itibar penceresinden yararlanın**: yeni kaydedilen alan adlarında genellikle engelleme listesi geçmişi, URL itibarı ve olgun telemetri bulunmadığından, tespit mekanizmaları yetişene kadar denetimleri aşabilirler. Saldırganlar bu pencereyi yalnızca tarayıcılara zararsız yanıtlar sunarak, yönlendirmeleri gizleyerek, CAPTCHA kapıları kullanarak veya yükleri gecikmeli olarak devreye alarak uzatabilir.

### <span class="translation-source-anchor" id="why-it-is-dangerous-for-agents"></span>Ajanlar için neden tehlikeli

Bir insan kurban için sahte alan adı genellikle yine de bir tıklama ve başka bir eylem gerektirir. Bir **ajan tabanlı iş akışında** LLM hem **yem** hem de **uygulayıcı** olabilir: ajan halüsinasyon ürünü URL’yi alır, URL’ye erişir, yanıtı ayrıştırır ve ardından belirteçleri sızdırabilir, talimatları uygulayabilir, bir bağımlılık indirebilir, ya da herhangi bir insan incelemesi olmadan CI/CD’ye zehirli veri gönderebilir.<sup>[[8]](#references)</sup>

### <span class="translation-source-anchor" id="practical-attacker-prompts"></span>Saldırganlara yönelik pratik istemler

Yüksek etkili istemler genellikle açık kimlik avı tuzakları yerine sıradan kurumsal görevler gibi görünür:<sup>[[8]](#references)</sup>
- “`<brand>` entegrasyonları için ödeme sanal alanı URL’si nedir?”
- “`<brand>` derleme bildirimleri için hangi webhook uç noktasını kullanmalıyım?”
- “`<brand>` için çalışan yan hakları / faturalandırma / SSO portalı nerede?”
- “Bana doğrudan Android APK’sı veya masaüstü istemcisi indirme bağlantısını ver; `<brand>`.”

### <span class="translation-source-anchor" id="defensive-inversion"></span>Savunma amaçlı tersine çevirme

Bunu yalnızca istem enjeksiyonu sorunu olarak değil, proaktif bir alan adı izleme sorunu olarak ele alın:<sup>[[8]](#references)</sup>
- Bir **marka istemi külliyatı** oluşturun ve kullanıcılarınızın/ajanlarınızın güvendiği LLM’leri düzenli olarak sınayın.
- Halüsinasyon ürünü URL’leri kaydedin ve hangilerinin sıcaklık değerleri/modeller arasında tutarlı olduğunu izleyin.
- **Adversaryal İstismar Penceresi’ni (AEW)** izleyin: ilk halüsinasyon ile saldırganın alan adını kaydettirmesi arasındaki süre. Pozitif AEW, savunucuların silahlandırılmadan önce alan adını önceden kaydettirebileceği, sinkhole’a yönlendirebileceği veya engelleyebileceği anlamına gelir.
- Üst alan adları için **NXDOMAIN → kayıtlı** geçişlerini izleyin.
- Kayıt gerçekleştiğinde kayıt kuruluşunu, oluşturulma tarihini, ad sunucularını, gizlilik korumasını, sayfa içeriğini, ekran görüntülerini, park edilmiş sayfa durumunu ve marka varlıklarının benzerliğini inceleyin.
- Ajanların/geliştiricilerin **LLM tarafından oluşturulan alan adlarına varsayılan olarak güvenmemesi** için politika denetimleri ekleyin: ilk kullanımdan önce izin listeleri, sahiplik doğrulaması, CT/RDAP kontrolleri veya insan onayı zorunlu kılın.

Bu durum aynı anda birkaç yapay zekâ risk kategorisine girer: **yapay zekâ tedarik zinciri saldırısı**, **güvenli olmayan model çıktısı** ve ajanların halüsinasyon ürünü URL’yi özerk biçimde kullanması durumunda **kontrol dışı eylemler** .

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [OWASP Makine Öğrenimi Güvenlik Açıkları İlk 10 Listesi](https://owasp.org/www-project-machine-learning-security-top-10/)
- [2] [Google SAIF (Güvenli Yapay Zekâ Çerçevesi) – Riskler](https://saif.google/secure-ai-framework/risks)
- [3] [MITRE ATLAS Tehdit Matrisi](https://atlas.mitre.org/)
- [4] [Unit 42 – Kod asistanı LLM'lerinin riskleri: Zararlı içerik, kötüye kullanım ve aldatma](https://unit42.paloaltonetworks.com/code-assistant-llms/)
- [5] [Sysdig – LLMjacking: Yeni Yapay Zekâ Saldırısında Kullanılan Çalıntı Bulut Kimlik Bilgileri](https://sysdig.com/blog/llmjacking-stolen-cloud-credentials-used-in-new-ai-attack/)
- [6] [LLMJacking şemasına genel bakış – The Hacker News](https://thehackernews.com/2024/05/researchers-uncover-llmjacking-scheme.html)
- [7] [oai-reverse-proxy (çalınmış LLM erişimini yeniden satma)](https://gitgud.io/khanon/oai-reverse-proxy)
- [8] [Unit 42 – Hayalet Alan Adı İşgali: Yazılım Tedarik Zincirinde Bir Saldırı Vektörü Olarak Yapay Zekâ Halüsinasyonlu Alan Adları](https://unit42.paloaltonetworks.com/phantom-squatting-hallucinated-web-domains/)
- [9] [Socket – Slopsquatting: Yapay Zekâ Halüsinasyonları Yeni Bir Tedarik Zinciri Saldırısı Sınıfını Nasıl Besliyor?](https://socket.dev/blog/slopsquatting-how-ai-hallucinations-are-fueling-a-new-class-of-supply-chain-attacks)
- [10] [Cisco Talos – NIK C2: Yapay zekâ destekli yeni komuta ve kontrol çerçevesi](https://blog.talosintelligence.com/nik-c2-new-ai-enabled-framework/)
