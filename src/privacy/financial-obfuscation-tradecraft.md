# <span class="translation-source-anchor" id="financial-obfuscation-tradecraft"></span>Finansal İz Gizleme Taktikleri

{{#include ../banners/hacktricks-training.md}}

Ödeme gizliliği, ödeme markasıyla değil atıfla ilgili bir sorundur. Değer edinildiğinde, taşındığında, dönüştürüldüğünde, harcandığında ve teslim edildiğinde bir operasyon iz bırakır. Herkese açık bir zincirdeki adres takma adlı olabilir; ancak bir borsa, kartı veren kuruluş, satıcı, mobil cihaz veya kargo kamerası, arkasındaki kişiyi belirleyebilir.

Bu sayfa, savunma ekiplerinin tanıyabilmesi için siber suçlarda ve devlet bağlantılı operasyonlarda kullanılan finansal iz gizleme örüntülerini açıklar. **Para aklama, yaptırımlardan kaçınma, sahte kimlik kullanma veya KYC kontrollerini aşma prosedürü** sunmaz.

## <span class="translation-source-anchor" id="the-end-to-end-value-graph"></span>Uçtan uca değer grafiği

```text
funding source -> acquisition -> transfer/layering -> conversion -> merchant/host -> delivery/use
      |              |                |                 |             |
 bank/account     KYC/P2P          blockchain         VASP/OTC    service + device
```

Bir aktör, hiçbir gözlemcinin her iki ucu da görmesini engellemeye çalışır. Soruşturmacılar bunun tersini yapar: her sınırdaki kayıtları korur, zaman/değer/ücret bilgilerini standartlaştırır ve farklı kimliklerin aynı aracı kişiyi, cihazı, hesabı, satıcıyı veya hedefi yeniden kullandığı **yeniden birleşme noktasını** belirler.

## <span class="translation-source-anchor" id="instruments-and-their-real-observers"></span>Araçlar ve onları gerçekte kimlerin gözlemleyebildiği

| Araç | Satıcıdan/kamuoyundan gizli olan | Hâlâ görebilenler |
|---|---|---|
| Kartı veren kuruluşun sanal kartı/belirteci | asıl kart numarası | kartı veren kuruluş, ağ/belirteç sağlayıcısı, cüzdan, satıcı hesabı ve teslimat sistemleri |
| Ön ödemeli değer/hediye kartı | olağan bir alışverişte bazen yasal ad | perakendeci/ödeme ağı, etkinleştirme/kullanım hizmeti, kameralar, cihaz ve teslimat |
| Nakit | herkese açık defter ve uzaktaki kartı veren kuruluş | karşı taraflar, kameralar, varsa para çekme/banknot seri numarası kontrolleri, fiziksel arama |
| Bitcoin/yeni adres | doğrudan yasal ad | her blokzincir gözlemcisi; cüzdan/ağ eşleri; edinim/bozdurma hizmetleri |
| CoinJoin/PayJoin | basit ortak girdi/ödeme sezgiselleri | herkese açık işlem, koordinatör/eş/ağ meta verileri ve sonraki harcama davranışı |
| Gizlilik odaklı kripto para | protokole bağlı olarak herkese açık gönderen/alıcı/tutar | edinim/çıkış noktası, cüzdan uç noktası, ağ gözlemcisi ve karşı taraf |
| Merkezi mikser | doğrudan yatırma-çekme bağlantısı | mikser operatörü/kayıtları, blok zinciri giriş/çıkış kümeleri ve karşı taraflar |
| Zincirler arası köprü/takas | tek zincirde süreklilik | her iki zincir, köprü/takas hizmeti, zamanlama/değer ve likidite kısıtları |
| OTC/P2P aracısı | bazı durumlarda doğrudan borsa hesabı | aracı, iletişimler, banka/nakit hareketi, karşı taraflar ve cihazlar |

## <span class="translation-source-anchor" id="cards-prepaid-value-nominees-and-mules"></span>Kartlar, ön ödemeli değer, vekil kişiler ve para kuryeleri

### <span class="translation-source-anchor" id="virtual-and-masked-cards"></span>Sanal ve maskelenmiş kartlar

Bir kart çıkaran kuruluş, belirli bir iş yeriyle sınırlı veya tek kullanımlık bir kart numarası oluşturabilir. Bu, iş yerinin maruz kaldığı riski ve numaranın farklı iş yerlerinde tekrar kullanılmasını azaltır. Ancak kartı çıkaran kuruluş numarayı yine müşteriye, fonlama hesabına, cihaza, IP adresine ve işleme bağlayabilir. Ekstre açıklamaları, iş yeri hesabı, teslimat adresi ve tarayıcı verileri ilişkilendirilebilir durumda kalır.

“İsimsiz” kart reklamları, ödemenin anonim olarak sonuçlandırıldığı anlamına gelmez. Düzenlemeye tabi kart çıkaran kuruluşlar ve dağıtımcılar kimlik kontrolü yapabilir, kayıtları saklayabilir, coğrafi/tutar sınırlamaları uygulayabilir ve yasal taleplere yanıt verebilir. Çalıntı kimlikle edinilen bir kart kimlik hırsızlığına yol açar; kartı çıkaran kuruluşun/cihazın/iş yerinin telemetrisini ortadan kaldırmaz.

### <span class="translation-source-anchor" id="prepaid-and-gift-value"></span>Ön ödemeli ve hediye değerleri

Ön ödemeli kartlar ve hediye kodları, sonraki bir kullanımı ilk ödeme aracından ayırır; ancak satın alma, etkinleştirme, bakiye sorgulama ve kullanma olayları bulunan numaralı bir nesne oluşturur. Önem taşıyan örüntüler arasında toplu satın almalar, kontrollerin hemen altında kalan tutarların tekrar tekrar alınması, uzak bir yerde hızla kullanma, tek bir cihazdan çok sayıda bakiyeyi kontrol etme veya çok sayıda kartın tek bir iş yerine/hesaba yönelmesi yer alır.

### <span class="translation-source-anchor" id="nominees-money-mules-and-merchant-fronts"></span>Vekil kişiler, para kuryeleri ve paravan iş yerleri

Bir vekil kişi veya kurye, operatörle bir hizmet arasına giren bir hesap ve yasal kimlik sağlar. Ağlarda işe alım yapan kişiler, hesap sahipleri, ödeme işlemcileri, paravan iş yerleri ve nakde çevirme aracıları katmanlar hâlinde yer alabilir. Bu, mesafe yaratır; ancak her katılımcı iletişim kayıtları, ücretler, davranışsal tutarsızlıklar ve iş birliği yapabilecek potansiyel bir tanık ekler. Paravan şirketler; kuruluş, vergi, bankacılık, yönetici, fatura, barındırma ve sevkiyat kayıtları oluşturur.

Savunma ekipleri; paylaşılan cihazları/IP adreslerini, aynı lehtarın tekrar kullanılmasını, çelişkili coğrafi konumları, hesap geçmişiyle tutarsız işlem hızını, döngüsel transferleri, tek noktada birleşen birbiriyle ilgisiz birden fazla göndericiyi ve hemen ardından yapılan aktarımları araştırmalıdır. Adı belirtilen hesap sahibinin kontrolü elinde bulunduran taraf olduğunu varsaymayın; rolü belirlenmesi gereken bir düğüm olarak ele alın.

## <span class="translation-source-anchor" id="public-chain-transaction-obfuscation-patterns"></span>Herkese açık zincirlerde işlem gizleme örüntüleri

### <span class="translation-source-anchor" id="address-rotation-and-coin-control"></span>Adres rotasyonu ve coin kontrolü

Her para alımında yeni bir adres oluşturmak, adreslerin basitçe yeniden kullanılmasını önler; ancak işlemler ortak girdiler, para üstü tespiti, tutar ve zamanlama benzerliği ve sonradan konsolidasyon yoluyla yine aynı sahiplikle ilişkilendirilebilir. **Coin kontrolü** , cüzdanın hangi çıktıları harcayacağını seçmesine ve farklı bölümlerin birbiriyle ilişkilendirilmesini önlemesine olanak tanır. Bu, işlem gizliliğini iyileştirir; herkese açık hâle gelmiş bir bağlantıyı ortadan kaldıramaz.

### <span class="translation-source-anchor" id="peel-chains"></span>Soyma zincirleri

Bir soyma zincirinde, büyük bir bakiye tekrar tekrar harcanır; daha küçük bir tutar dışarı gönderilir ve geri kalan tutar yeni bir adrese döner:

```text
100 -> payment 3 + change 97
 97 -> payment 4 + change 93
 93 -> payment 2 + change 91 -> ...
```

Adres her adımda değişir; ancak değer sürekliliği, işlem sıklığı ve işlem yapısı çoğu zaman tanınabilir bir zincir oluşturur. Meşru borsa sıcak cüzdanları da benzer davranabileceğinden, ilişkilendirme için hizmete ve bağlama ilişkin kanıt gerekir. ABD Adalet Bakanlığı (DOJ), Kuzey Kore Halk Cumhuriyeti (DPRK) bağlantılı müsadere davalarında soyma zinciri analizini kullandı.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="structuring-and-fan-outfan-in"></span>Parçalama ve çoklu dağıtım/toplama

- **Çoklu dağıtım:** Tek bir kaynak, inceleme iş yükünü artırmak veya paralel dönüştürmeye hazırlık yapmak amacıyla fonları birçok adrese böler.
- **Çoklu toplama:** Birçok kaynak tek bir toplayıcıda birleşerek ortak kontrolü veya bir hizmeti açığa çıkarır.
- **Parçalama:** Tekrarlanan küçük transferler, inceleme eşiklerinden kaçınmayı veya olağan işlem hacmine karışmayı hedefler.
- **Fonların karıştırılması:** Yasa dışı fonlar ve bunlarla ilgisi olmayan fonlar aynı cüzdanları, havuzları veya hizmetleri paylaşır; bu da basit oransal çıkarımları güvensiz kılar.

Grafiğin biçimi bir ipucudur, kanıt değil. Analistler; ücretleri, UTXO/hesap modelini, hizmet davranışını ve para üstü uygulamalarını hesaba katmalıdır.

### <span class="translation-source-anchor" id="coinjoin-and-payjoin"></span>CoinJoin ve PayJoin

Tipik bir CoinJoin işleminde, birkaç katılımcı ortak bir işleme girdi sağlar ve genellikle eşit tutarlı çıktılar alır. Bu, bir işlemdeki her girdinin ve çıktının tek bir sahibi olduğu varsayımını bozar. Anonimlik kümesi, katılımcı sayısı ve sonraki davranışlarla sınırlıdır: eşit olmayan para üstü, riskli para üstü, konsolidasyon veya bilinen bir hizmetle etkileşim bağlantıları yeniden ortaya çıkarabilir.

PayJoin, hem ödeyenin hem de alacaklının girdi sağladığı sıradan bir ödemeyi değiştirerek, o işlem için ortak girdi sahipliği sezgisini doğrudan geçersiz kılar. Bu, öncelikle bir ödeme gizliliği protokolüdür; toplu kara para aklama hizmeti değildir. Tespit sırasında tüm girdilerin aynı kişiye ait olduğu ilan edilmemeli; yanlış bir küme oluşturmaya zorlamak yerine belirsizlik ifade edilmelidir.

### <span class="translation-source-anchor" id="centralized-mixers-and-tumblers"></span>Merkezî mikserler ve tumbler’lar

Merkezî bir mikser, yatırılan varlıkları kabul eder ve daha sonra genellikle ücretler ve gecikmeler sonrasında, ortak bir rezervden farklı coin’ler öder. Gizlilik düzeyi; havuzun büyüklüğüne, çekim politikasına, kayıtlara, operatörün dürüstlüğüne ve el koymaya karşı direncine bağlıdır. Giriş ve çıkış zamanlaması/değeri analizi, yatırma adresleri, hizmet cüzdanı kümelendirmesi ve kayıtlar olasılık kümesini daraltabilir. Operatörler fonları çalabilir veya tüm eşleştirme kayıtlarını ellerinde tutabilir.

Hukuki risk kayda değerdir ve yargı bölgesine göre değişir. ChipMixer, Samourai Wallet ve Tornado Cash geliştiricileri/operatörlerine karşı DOJ davaları ile değişen yaptırım davaları; protokol, saklama, kontrol ve para transferine ilişkin olguların önemli olduğunu; “merkeziyetsiz” gibi bir nitelemenin hukuki bir sonuç teşkil etmediğini gösteriyor.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="cross-chain-hopping-swaps-and-bridges"></span>Zincirler arası geçiş, takaslar ve köprüler

Zincirler arasında geçiş, bir varlığı başka bir varlığa dönüştürür veya bir köprü üzerinden taşır; böylece tek bir defterdeki sorgu kesintiye uğrar ancak ekonomik süreklilik ortadan kalkmaz:

```text
chain A deposit -> bridge/swap event -> chain B issuance/withdrawal
        t0, amount A                    t1, amount B - fees
```

Analistler; köprü sözleşmelerini/hizmet yatırma adreslerini, işlem sırasını, zaman aralığını, döviz kurunu, ücretleri, likiditeyi ve benzersiz tutarları ilişkilendirir. Tekrarlanan takaslar belirsizliği artırabilirken sağlayıcı/API/cüzdan telemetrisi de ekleyebilir. FATF, şüpheli bağlamla birlikte ele alındıklarında zincirler arası geçişi, mikserleri, eşler arası hizmetleri ve anonimliği artırılmış para birimlerini özellikle risk göstergeleri olarak tanımlar.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="nfts-gambling-and-merchant-purchases"></span>NFT’ler, kumar ve satıcı alışverişleri

Kişinin kendi kendisiyle yaptığı veya danışıklı NFT işlemleri, fonlara görünürde bir satış öyküsü kazandırabilir; kumar, yatırılan parayı çekimlere dönüştürebilir; mallar ise dijital değeri yeniden satılabilir envantere çevirebilir. Bu yollar; pazaryeri hesapları, içerik üreticisi/telif hakkı bağlantıları, yapay işlem grafikleri, bahis/oyun geçmişi, cihaz kayıtları, teslimat ve yeniden satış kanıtları bırakır. Bir kayıp veya ücret, fonların kaynağının artık izlenemediğini kanıtlamaz.

## <span class="translation-source-anchor" id="privacy-preserving-cryptocurrencies"></span>Gizliliği koruyan kripto para birimleri

Gizlilik protokolleri teknik açıdan farklılık gösterir:

- **Monero** , tek kullanımlık adresler, halka imzaları ve gizli tutarlar kullanarak gönderici/alıcı/tutar bilgilerinin herkese açık görünürlüğünü azaltır. Ağ gözlemi, cüzdanın ele geçirilmesi, edinim/bozdurma kanalları ve karşı taraf kayıtları bu zincir üstü korumaların dışında kalır.
- **Zcash’in korumalı havuzları** , korumalı işlemler kullanıldığında göndericiyi, alıcıyı ve tutarı gizleyebilir; şeffaf adresler ve havuzlar arasındaki geçişler herkese açık kalır ve kullanım örüntüleri etkin anonimlik kümesini etkiler.
- **Bitcoin** varsayılan olarak şeffaftır. Yeni adresler, CoinJoin, PayJoin ve Lightning belirli bağlantı varsayımlarını değiştirir ancak tüm katmanları gizli hâle getirmez.

Gizlilik teknolojisinin meşru güvenlik ve ticari kullanım alanları vardır. Soruşturma açısından, defter daha az bilgi sağladığında uç nokta, hizmet, ağ ve insan kaynaklı kanıtlar daha önemli hâle gelir. Yalnızca gizliliği koruyan bir protokolün seçilmesinden asla suçluluk sonucu çıkarmayın.

## <span class="translation-source-anchor" id="dprk-multi-layer-case-model"></span>DPRK çok katmanlı vaka modeli

Kamuya açık DOJ iddiaları ve müsadere işlemleri, tek bir numarayı değil, bir araya getirilmiş bir süreci anlatır:<sup>[[4]](#references)</sup><sup>[[5]](#references)</sup>

1. çalışanlar uzaktan iş bulmak için sahte/çalınmış kimlik bilgileri ve VPN’ler kullandı;
2. işverenler, sabit coinler de dâhil olmak üzere kripto para ödedi;
3. fonlar daha küçük miktarlara bölündü, zincirler veya token’lar arasında aktarıldı, NFT satın almak için kullanıldı ya da başka fonlarla birleştirildi;
4. çalınmış diğer fonlar mikserlere aktarıldı;
5. OTC yatırımcıları ve paravan şirketler, değeri itibari para ödemelerine veya mallara dönüştürdü;
6. tekrarlanan aracı kişiler, hesaplar ve blok zinciri yolları, araştırmacıların katmanları yeniden birbirine bağlamasını sağladı.

Hazine Bakanlığı, Lazarus’un Axie Infinity/Ronin hırsızlığının bir bölümünü işlemek için Blender.io’yu kullandığını belirtti. FBI ise adresleri yayımlayarak köprüleri, borsaları, RPC operatörlerini ve analiz şirketlerini daha sonraki TraderTraitor hırsızlıklarıyla bağlantılı fonları engellemeye çağırdı.<sup>[[6]](#references)</sup><sup>[[7]](#references)</sup>

Buradan çıkarılacak ders iki yönlüdür: devlet aktörleri sıradan ticari ve suç amaçlı hizmetleri kullanır; herkese açık blok zincirleri ise isimler başlangıçta bilinmese bile savunma ekiplerinin değer hareketlerini izlemesine olanak tanır.

## <span class="translation-source-anchor" id="detection-workflow"></span>Tespit iş akışı

1. **Ham işlem tanımlayıcılarını ve kayıtlarını koruyun.** Ekran görüntüleri ve yuvarlanmış itibari para değerleri yeterli değildir.
2. **Varlıkları ve zamanı standartlaştırın.** Zinciri, token sözleşmesini, birimleri, blok zamanını, hizmetin saat dilimini, ücretleri ve döviz kuru kaynağını kaydedin.
3. **Kanıtın güven düzeyini belirtin.** Bir hizmet tarafından yayımlanmış adresi; deterministik sözleşme olayından, kümeleme sezgisinden ve harici istihbarattan ayırın.
4. **Her iki yönde de iz sürün.** Fonların kaynağını, ilk dağıtımı, yeniden birleşmesini, köprü çıkışlarını, hizmet yatırma işlemlerini ve harcama/teslimat aşamalarını belirleyin.
5. **Zincir dışı kanıtları birleştirin.** Hesap KYC bilgileri, cihaz, IP, destek talepleri, API anahtarları, banka/ödeme, gönderim ve iletişim kayıtları çoğu zaman belirsizliği giderir.
6. **Alternatif açıklamaları sınayın.** Borsalar, saklama hizmeti sunan kuruluşlar, bordro sistemleri ve gizlilik protokolleri, ortak gerçek faydalanıcı sahipliği olmadan fonların tek bir adreste toplanmasına/dağıtılmasına veya ortak harcamalara yol açabilir.
7. **İncelemeyi erken sonlandırmak yerine izlemeyi sürdürün.** Hareketsiz bir çıktı, daha sonra bir hizmete ulaştığında belirli bir kişi ya da kuruluşla ilişkilendirilebilir.
8. **Güncel yaptırım/AML yükümlülüklerini hukuk danışmanıyla birlikte uygulayın.** Kurallar ve yaptırım listeleri değişir; geçmişteki ilişkilendirmeler güncel hukuki incelemenin yerini tutmaz.

## <span class="translation-source-anchor" id="safe-red-team-procurement-model"></span>Güvenli kırmızı takım tedarik modeli

Yetkili bir ekibin, görev denetleyicisi hesap verebilirliği korurken hedef SOC’nin barındırma ödemesini fark etmemesini sağlaması gerekebilir:

- göreve özel bir kurumsal kart veya belgelenmiş bir kurumsal cüzdan kullanın;
- faturalandırma, vergi ve sağlayıcı kayıtlarını doğru tutun;
- operatörü tedarik görevlerinden ayırın ve ilişkilendirme haritasına erişimi sınırlayın;
- hiçbir zaman aracı olarak kullanılan bir kişi, sahte kimlik, çalıntı kart, yaptırımları aşma yöntemi veya lisanssız döviz bürosu kullanmayın;
- varlığı, tutarı, sahibini, hizmeti, tarihi, iade yolunu ve söküm kanıtlarını kaydedin;
- tatbikatın ardından ilgili ödeme/sağlayıcı göstergelerini kontrolöre açıklayın.

Bu, **tatbikata katılan kişinin haberdar olmamasını** sağlar; hukuktan, sağlayıcıdan veya yönetişimden habersiz olmasını değil.

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [ABD Adalet Bakanlığı — Kripto Para Birimleri Uygulama Çerçevesi (peel-chain örneği ve DPRK soruşturmaları)](https://www.justice.gov/archives/ag/page/file/1326061/dl?inline=)
- [2] [ABD Adalet Bakanlığı — ChipMixer operasyonu](https://www.justice.gov/archives/opa/pr/justice-department-investigation-leads-takedown-darknet-cryptocurrency-mixer-processed-over-3)
- [3] [FATF — Sanal Varlıklar için Kırmızı Bayrak Göstergeleri](https://www.fatf-gafi.org/en/publications/Methodsandtrends/Virtual-assets-red-flag-indicators.html)
- [4] [ABD Adalet Bakanlığı — DPRK Dış Ticaret Bankası temsilcisi, kripto para aklama komplolarıyla suçlandı](https://www.justice.gov/archives/opa/pr/north-korean-foreign-trade-bank-representative-charged-crypto-laundering-conspiracies)
- [5] [ABD Adalet Bakanlığı — DPRK için aklandığı iddia edilen 7,74 milyon dolara ilişkin müsadere şikâyeti](https://www.justice.gov/usao-dc/pr/department-files-civil-forfeiture-complaint-against-more-774-million-laundered-behalf-0)
- [6] [ABD Hazine Bakanlığı — Blender.io yaptırımları ve Lazarus fonları](https://home.treasury.gov/news/press-releases/jy0768)
- [7] [FBI — 2025 Bybit hırsızlığının sorumlusu Kuzey Kore](https://www.fbi.gov/investigate/cyber/alerts/2025/north-korea-responsible-for-1-5-billion-bybit-hack)
- [8] [FinCEN — Düzenlemelerin sanal para birimi kullanıcılarına, yöneticilerine ve takas hizmeti sunanlara uygulanması](https://www.fincen.gov/resources/statutes-regulations/guidance/application-fincens-regulations-persons-administering)
{{#include ../banners/hacktricks-training.md}}
