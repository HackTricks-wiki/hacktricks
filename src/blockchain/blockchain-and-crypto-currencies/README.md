# <span class="translation-source-anchor" id="blockchain-and-crypto-currencies"></span>Blokzincir ve Kripto Para Birimleri

{{#include ../../banners/hacktricks-training.md}}

Bu bölüm, blokzincir kavramlarını ve zincir üstü güvenliği ele alır. İnternete açık bir Bitcoin eş düğümü için [Bitcoin P2P hizmeti numaralandırma](../../network-services-pentesting/8333-18333-38333-18444-pentesting-bitcoin.md) ile başlayın; bir tarayıcı ön yüzü, cüzdan bağlantısı veya zincir dışı arka uç için [DApp sızma testi](../../pentesting-web/dapps-DecentralizedApplications.md) yapın. Kripto para gizliliği işlemleri ve bunların sınırları için [kripto para gizliliği bölümüne](../../privacy/cryptocurrency-privacy.md) başvurun.

## <span class="translation-source-anchor" id="basic-concepts"></span>Temel Kavramlar

- **Akıllı sözleşmeler** , belirli koşullar karşılandığında blokzincir üzerinde çalışan ve aracı olmadan anlaşmaların yürütülmesini otomatikleştiren programlar olarak tanımlanır.
- **Merkeziyetsiz uygulamalar (dApp'ler)** , kullanıcı dostu bir ön yüz ve şeffaf, denetlenebilir bir arka uçla akıllı sözleşmeler üzerine kurulur.
- **Tokenlar ve coin'ler** arasındaki fark, coin'lerin dijital para işlevi görmesi; tokenların ise belirli bağlamlarda değeri veya mülkiyeti temsil etmesidir.
  - **Fayda tokenları** hizmetlere erişim sağlar; **menkul kıymet tokenları** ise varlık sahipliğini ifade eder.
- **DeFi** , Merkeziyetsiz Finans anlamına gelir ve merkezi otoriteler olmadan finansal hizmetler sunar.
- **DEX** ve **DAO'lar** , sırasıyla Merkeziyetsiz Borsa Platformlarını ve Merkeziyetsiz Otonom Organizasyonları ifade eder.

Kripto piyasalarında kullanılan spot emirler, vadeli işlemler, kaldıraç ve opsiyon terimleri için [Yatırım Terimleri](investment-terms.md) bölümüne bakın. Sürekli vadeli işlem protokollerindeki fonlama oranı suistimali için [Sürekli Vadeli İşlem Fonlama Oranı İstismarı](perpetual-funding-rate-exploitation.md) bölümüne bakın.

## <span class="translation-source-anchor" id="consensus-mechanisms"></span>Konsensüs Mekanizmaları

Konsensüs mekanizmaları, blokzincirde işlemlerin güvenli biçimde doğrulanmasını ve bu doğrulama üzerinde uzlaşılmasını sağlar:

- **İş İspatı (PoW)** , işlem doğrulaması için hesaplama gücüne dayanır.
- **Hisse İspatı (PoS)** , doğrulayıcıların belirli miktarda token bulundurmasını gerektirir ve PoW'a kıyasla enerji tüketimini azaltır.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="bitcoin-essentials"></span>Bitcoin'in Temelleri

### <span class="translation-source-anchor" id="transactions"></span>İşlemler

Bitcoin işlemleri, adresler arasında fon aktarımını içerir. İşlemler dijital imzalar aracılığıyla doğrulanır; böylece yalnızca özel anahtarın sahibi transfer başlatabilir.<sup>[[2]](#references)</sup>

#### <span class="translation-source-anchor" id="key-components"></span>Temel Bileşenler:

- **Çoklu imza işlemleri** , bir işlemin yetkilendirilmesi için birden fazla imza gerektirir.<sup>[[3]](#references)</sup>
- İşlemler; **girdilerden** (fon kaynağı), **çıktılardan** (hedef), **ücretlerden** (madencilere ödenir) ve **betiklerden** (işlem kuralları) oluşur.

### Lightning Network

Bir kanal içinde birden fazla işleme izin vererek ve yalnızca son durumu blok zincirine yayınlayarak Bitcoin'in ölçeklenebilirliğini artırmayı amaçlar.

## <span class="translation-source-anchor" id="bitcoin-privacy-concerns"></span>Bitcoin Gizliliğine İlişkin Endişeler

**Ortak Girdi Sahipliği** ve **UTXO Para Üstü Adresi Tespiti** gibi gizlilik saldırıları, işlem örüntülerinden yararlanır. **Karıştırıcılar** ve **CoinJoin** gibi stratejiler, kullanıcılar arasındaki işlem bağlantılarını gizleyerek anonimliği artırır.

## <span class="translation-source-anchor" id="acquiring-bitcoins-anonymously"></span>Bitcoin'leri Anonim Olarak Edinme

Yöntemler arasında nakit alım satım, madencilik ve karıştırıcı kullanımı yer alır. **CoinJoin** , iz sürmeyi zorlaştırmak için birden fazla işlemi karıştırırken, **PayJoin** daha fazla gizlilik sağlamak amacıyla CoinJoin işlemlerini sıradan işlemler gibi gösterir.

# <span class="translation-source-anchor" id="summary-of-bitcoin-privacy-attacks"></span>Bitcoin Gizliliğine Yönelik Saldırıların Özeti

Bitcoin dünyasında işlemlerin gizliliği ve kullanıcıların anonimliği sıklıkla endişe konusu olur. İşte saldırganların Bitcoin gizliliğini tehlikeye atabileceği yaygın yöntemlerden birkaçına ilişkin basitleştirilmiş bir genel bakış.<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="common-input-ownership-assumption"></span>**Ortak Girdi Sahipliği Varsayımı**

İşlemin karmaşıklığı nedeniyle, farklı kullanıcılara ait girdilerin tek bir işlemde birleştirilmesi genellikle nadirdir. Bu nedenle, **aynı işlemdeki iki girdi adresinin çoğunlukla aynı sahibine ait olduğu varsayılır**.

## <span class="translation-source-anchor" id="utxo-change-address-detection"></span>**UTXO Para Üstü Adresi Tespiti**

Bir UTXO, yani **Harcanmamış İşlem Çıktısı**, bir işlemde tamamen harcanmalıdır. Bunun yalnızca bir kısmı başka bir adrese gönderilirse geri kalanı yeni bir para üstü adresine gider. Gözlemciler bu yeni adresin gönderene ait olduğunu varsayabilir; bu da gizliliği tehlikeye atar.

### <span class="translation-source-anchor" id="example"></span>Örnek

Bunu önlemek için karıştırma hizmetleri kullanmak veya birden fazla adres kullanmak sahipliği gizlemeye yardımcı olabilir.

## <span class="translation-source-anchor" id="social-networks--forums-exposure"></span>**Sosyal Ağlarda ve Forumlarda İfşa**

Kullanıcılar bazen Bitcoin adreslerini çevrimiçi paylaşır; bu da **adresi sahibiyle ilişkilendirmeyi kolaylaştırır**.

## <span class="translation-source-anchor" id="transaction-graph-analysis"></span>**İşlem Grafiği Analizi**

İşlemler grafik olarak görselleştirilebilir ve fon akışına dayanarak kullanıcılar arasındaki olası bağlantılar ortaya çıkarılabilir.

## <span class="translation-source-anchor" id="unnecessary-input-heuristic-optimal-change-heuristic"></span>**Gereksiz Girdi Sezgiseli (Optimal Para Üstü Sezgiseli)**

Bu sezgisel yöntem, gönderene geri dönen para üstünün hangi çıktı olduğunu tahmin etmek için birden fazla girdisi ve çıktısı olan işlemleri analiz etmeye dayanır.

### <span class="translation-source-anchor" id="example-1"></span>Örnek

```bash
2 btc --> 4 btc
3 btc     1 btc
```

Daha fazla girdi eklemek para üstü çıktısını herhangi bir tekil girdiden büyük hâle getirirse, bu durum sezgisel yöntemin kafasını karıştırabilir.

## <span class="translation-source-anchor" id="forced-address-reuse"></span>**Zorunlu Adres Yeniden Kullanımı**

Saldırganlar, alıcının bu tutarları gelecekteki işlemlerinde başka girdilerle birleştirmesi ve böylece adresleri birbirine bağlaması umuduyla daha önce kullanılmış adreslere küçük miktarlar gönderebilir.

### <span class="translation-source-anchor" id="correct-wallet-behavior"></span>Cüzdanın Doğru Davranışı

Cüzdanlar, bu gizlilik sızıntısını önlemek için daha önce kullanılmış boş adreslere gelen coinleri kullanmaktan kaçınmalıdır.

## <span class="translation-source-anchor" id="other-blockchain-analysis-techniques"></span>**Diğer Blok Zinciri Analiz Teknikleri**

- **Kesin Ödeme Tutarları:** Para üstü içermeyen işlemler, büyük olasılıkla aynı kullanıcıya ait iki adres arasında gerçekleşmiştir.
- **Yuvarlak Tutarlar:** Bir işlemdeki yuvarlak tutar, bunun bir ödeme olduğunu; yuvarlak olmayan çıktının ise muhtemelen para üstü olduğunu düşündürür.
- **Cüzdan Parmak İzi:** Farklı cüzdanların kendilerine özgü işlem oluşturma biçimleri vardır. Bu sayede analistler kullanılan yazılımı ve muhtemelen para üstü adresini belirleyebilir.
- **Tutar ve Zamanlama Korelasyonları:** İşlem zamanlarını veya tutarlarını açıklamak, işlemlerin izlenebilir hâle gelmesine neden olabilir.

## <span class="translation-source-anchor" id="traffic-analysis"></span>**Trafik Analizi**

Ağ trafiğini izleyen saldırganlar, işlemleri veya blokları IP adresleriyle ilişkilendirerek kullanıcı gizliliğini tehlikeye atabilir. Bu durum, özellikle bir kuruluş çok sayıda Bitcoin düğümü işletiyorsa geçerlidir; bu da işlemleri izleme kapasitesini artırır.

## <span class="translation-source-anchor" id="more"></span>Daha fazla

Gizlilik saldırıları ve savunmalarının kapsamlı bir listesi için [Bitcoin Wiki'deki Bitcoin Gizliliği](https://en.bitcoin.it/wiki/Privacy) sayfasını ziyaret edin.

# <span class="translation-source-anchor" id="anonymous-bitcoin-transactions"></span>Anonim Bitcoin İşlemleri

## <span class="translation-source-anchor" id="ways-to-get-bitcoins-anonymously"></span>Anonim Olarak Bitcoin Edinme Yolları

- **Nakit İşlemler**: Bitcoin'i nakit kullanarak edinme.
- **Nakit Alternatifleri**: Hediye kartları satın alıp çevrimiçi olarak bitcoin karşılığında takas etme.
- **Madencilik**: Bitcoin kazanmanın en gizli yöntemi madenciliktir; özellikle tek başına yapıldığında, çünkü madencilik havuzları madencinin IP adresini biliyor olabilir. [Madencilik Havuzları Hakkında Bilgi](https://en.bitcoin.it/wiki/Pooled_mining)
- **Hırsızlık**: Teorik olarak bitcoin çalmak, anonim olarak bitcoin edinmenin başka bir yolu olabilir; ancak bu yasa dışıdır ve önerilmez.

## <span class="translation-source-anchor" id="mixing-services"></span>Karıştırma Hizmetleri

Bir karıştırma hizmeti kullanarak kullanıcı **bitcoin gönderip** karşılığında **farklı bitcoinler alabilir**; bu da asıl sahibin izini sürmeyi zorlaştırır. Ancak bunun için hizmetin kayıt tutmayacağına ve bitcoinleri gerçekten geri göndereceğine güvenmek gerekir. Alternatif karıştırma seçenekleri arasında Bitcoin kumarhaneleri de bulunur.

## CoinJoin

**CoinJoin** , farklı kullanıcılara ait birden fazla işlemi tek bir işlemde birleştirerek girdileri çıktılarla eşleştirmeye çalışanların işini zorlaştırır. Etkili olmasına rağmen, girdi ve çıktı boyutları benzersiz olan işlemlerin izini sürmek yine de mümkün olabilir.

CoinJoin kullanmış olabilecek örnek işlemler: `402d3e1df685d1fdf82f36b220079c1bf44db227df2d676625ebcbee3f6cb22a` ve `85378815f6ee170aa8c26694ee2df42b99cff7fa9357f073c1192fff1f540238`.

Daha fazla bilgi için [CoinJoin](https://coinjoin.io/en) sayfasını ziyaret edin. Yatırma işlemlerini daha sonraki çekimlerden ayıran bir Ethereum akıllı sözleşme karıştırıcısı için [Tornado Cash](https://tornado.cash) sayfasına bakın.

## PayJoin

CoinJoin'in bir türü olan **PayJoin** (veya P2EP), iki taraf arasındaki (ör. müşteri ve satıcı) işlemi, CoinJoin'in ayırt edici özelliği olan eşit çıktılar olmadan sıradan bir işlem gibi gösterir. Bu, tespit etmeyi son derece zorlaştırır ve işlem gözetimi kuruluşlarının kullandığı ortak girdi sahipliği sezgisini geçersiz kılabilir.

```plaintext
2 btc --> 3 btc
5 btc     4 btc
```

Yukarıdakilere benzer işlemler PayJoin olabilir; standart bitcoin işlemlerinden ayırt edilemez kalırken gizliliği artırır.

**PayJoin’in kullanılması, geleneksel gözetim yöntemlerini önemli ölçüde sekteye uğratabilir** ve işlem gizliliği arayışında umut verici bir gelişme olabilir.

# <span class="translation-source-anchor" id="best-practices-for-privacy-in-cryptocurrencies"></span>Kripto Para Birimlerinde Gizlilik İçin En İyi Uygulamalar

## <span class="translation-source-anchor" id="wallet-synchronization-techniques"></span>**Cüzdan Senkronizasyonu Teknikleri**

Gizliliği ve güvenliği korumak için cüzdanları blok zinciriyle senkronize etmek çok önemlidir. Öne çıkan iki yöntem vardır:

- **Tam düğüm**: Tüm blok zincirini indirerek tam düğüm, azami gizliliği sağlar. Şimdiye kadar yapılmış tüm işlemler yerel olarak saklanır; böylece kötü niyetli kişilerin kullanıcının hangi işlemlerle veya adreslerle ilgilendiğini belirlemesi imkânsız hâle gelir.
- **İstemci tarafında blok filtreleme**: Bu yöntemde, blok zincirindeki her blok için filtreler oluşturulur. Böylece cüzdanlar, belirli ilgi alanlarını ağ gözlemcilerine ifşa etmeden ilgili işlemleri belirleyebilir. Hafif cüzdanlar bu filtreleri indirir ve yalnızca kullanıcının adresleriyle eşleşme bulunduğunda tam blokları alır.

## <span class="translation-source-anchor" id="utilizing-tor-for-anonymity"></span>**Anonimlik için Tor Kullanımı**

Bitcoin eşler arası bir ağ üzerinden çalıştığından, IP adresinizi gizlemek ve ağla etkileşim kurarken gizliliğinizi artırmak için Tor kullanmanız önerilir.

## <span class="translation-source-anchor" id="preventing-address-reuse"></span>**Adreslerin Yeniden Kullanılmasını Önleme**

Gizliliği korumak için her işlemde yeni bir adres kullanmak hayati önem taşır. Adresleri yeniden kullanmak, işlemleri aynı varlıkla ilişkilendirerek gizliliği tehlikeye atabilir. Modern cüzdanlar, tasarımlarıyla adreslerin yeniden kullanılmasını caydırır.

## <span class="translation-source-anchor" id="strategies-for-transaction-privacy"></span>**İşlem Gizliliği Stratejileri**

- **Birden fazla işlem**: Bir ödemeyi birden fazla işleme bölmek, işlem tutarını belirsizleştirerek gizliliğe yönelik saldırıları engelleyebilir.
- **Para üstünden kaçınma**: Para üstü çıktısı gerektirmeyen işlemleri tercih etmek, para üstü tespit yöntemlerini sekteye uğratarak gizliliği artırır.
- **Birden fazla para üstü çıktısı**: Para üstünden kaçınmak mümkün değilse, birden fazla para üstü çıktısı oluşturmak yine de gizliliği artırabilir.

# <span class="translation-source-anchor" id="monero-a-beacon-of-anonymity"></span>**Monero: Anonimliğin Işığı**

Monero, işlem gizliliğine öncelik verecek şekilde tasarlanmıştır.

# <span class="translation-source-anchor" id="ethereum-gas-and-transactions"></span>**Ethereum: Gas ve İşlemler**

## <span class="translation-source-anchor" id="understanding-gas"></span>**Gas’ı Anlamak**

Gas, Ethereum üzerinde işlemleri yürütmek için gereken hesaplama çabasını ölçer ve **gwei** cinsinden fiyatlandırılır. Örneğin, 2.310.000 gwei (veya 0,00231 ETH) tutarındaki bir işlemde gas limiti ve taban ücret bulunur; doğrulayıcıların işlemi dahil etmesini teşvik etmek için ayrıca öncelik ücreti ödenir. Kullanıcılar fazla ödeme yapmamak için bir azami ücret belirleyebilir; artan tutar iade edilir.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="executing-transactions"></span>**İşlemleri Gerçekleştirme**

Ethereum'daki işlemlerde gönderici ve alıcı bulunur; bunlar kullanıcı adresleri veya akıllı sözleşme adresleri olabilir. İşlemler ücret gerektirir ve bir bloğa dahil edilmelidir. Bir işlemin temel bilgileri arasında alıcı, göndericinin imzası, değer, isteğe bağlı veriler, gas limiti ve ücretler bulunur. Özellikle, göndericinin adresi imzadan çıkarılır; bu nedenle işlem verilerinde yer alması gerekmez.<sup>[[4]](#references)</sup>

Bu uygulamalar ve mekanizmalar, gizlilik ve güvenliğe öncelik verirken kripto para birimleriyle etkileşim kurmak isteyen herkes için temel oluşturur.

## <span class="translation-source-anchor" id="value-centric-web3-red-teaming"></span>Değer Odaklı Web3 Kırmızı Takım Testleri

- Fonları kimin ve nasıl aktarabileceğini anlamak için değer taşıyan bileşenlerin (imzalayıcılar, oracle'lar, köprüler, otomasyon) envanterini çıkarın.
- Yetki yükseltme yollarını ortaya çıkarmak için her bileşeni ilgili MITRE AADAPT taktikleriyle eşleştirin.
- Etkiyi doğrulamak ve istismar edilebilir ön koşulları belgelemek için flash loan/oracle/kimlik bilgisi zincirler arası saldırı zincirlerini prova edin.

{{#ref}}
value-centric-web3-red-teaming.md
{{#endref}}

## <span class="translation-source-anchor" id="web3-signing-workflow-compromise"></span>Web3 İmzalama İş Akışının Ele Geçirilmesi

- Cüzdan arayüzlerinin tedarik zincirinde kurcalanması, imzalama işleminden hemen önce EIP-712 yüklerini değiştirebilir ve delegatecall tabanlı proxy ele geçirmeleri için geçerli imzaları toplayabilir (ör. Safe'in masterCopy'sinin 0 numaralı yuvanın üzerine yazılması).

{{#ref}}
web3-signing-workflow-compromise-safe-delegatecall-proxy-takeover.md
{{#endref}}

## <span class="translation-source-anchor" id="account-abstraction-erc-4337"></span>Hesap Soyutlaması (ERC-4337)

- Akıllı hesaplarda sık görülen hata türleri arasında `EntryPoint` erişim denetimini atlatma, imzasız gas alanları, durum bilgili doğrulama, ERC-1271 tekrar saldırıları ve doğrulama sonrasında geri alma yoluyla ücretleri tüketme yer alır.

{{#ref}}
erc-4337-smart-account-security-pitfalls.md
{{#endref}}

## <span class="translation-source-anchor" id="smart-contract-security"></span>Akıllı Sözleşme Güvenliği

- Test paketlerindeki kör noktaları bulmak için mutasyon testi:

{{#ref}}
../smart-contract-security/mutation-testing-with-slither.md
{{#endref}}

## <span class="translation-source-anchor" id="zk-proof--zkvm-guest-integrity"></span>ZK Kanıtı / zkVM Konuk Bütünlüğü

Bir kanıtlayıcı, bir iddiayı doğrulamak için **zkVM** veya uygulamaya özgü bir kanıt devresi kullandığında, doğrulayıcı yalnızca **konuk programın yazıldığı şekilde çalıştığını** öğrenir. Konuk programda **güvenli olmayan serileştirme çözme**, **tanımsız davranış** veya **eksik anlamsal kısıtlar** varsa kötü niyetli bir kanıtlayıcı, **genel metrikler veya iddia edilen değişmez yanlış olduğu hâlde** doğrulamadan geçen bir kanıt üretebilir.<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="unsafe-deserialization-inside-proof-guests"></span>Kanıt konuklarının içinde güvenli olmayan serileştirme çözme

- Kanıtla gizlenmiş olsalar bile özel tanık/devre baytlarını **güvenilmeyen saldırgan girdisi** olarak kabul edin.
- Baytlar başka bir yerde önceden doğrulanmadıysa `rkyv::access_unchecked` gibi denetimsiz yardımcılarla serileştirme çözme işlemi yapmaktan kaçının.
- Güvenilmeyen serileştirilmiş verilerden yüklenen enum ayırt edicileri, göreli işaretçiler, uzunluklar ve dizinler; kontrol akışını veya bellek erişimini etkilemeden önce doğrulanmalıdır.

Uygulamalı denetim yöntemi:

```rust
let private_circuit_bytes = sp1_zkvm::io::read_vec();
let ops = unsafe {
    rkyv::access_unchecked::<rkyv::Archived<Vec<Op>>>(&private_circuit_bytes)
};
```

`op.kind` gibi bir alan enum türündeyse ve saldırgan **aralık dışı bir ayırt edici** enjekte edebiliyorsa, bu değer üzerindeki tüm alt akış `match` ifadeleri şüpheli hâle gelir.

### <span class="translation-source-anchor" id="jump-table--ub-counter-bypass"></span>Atlama tablosu / tanımsız davranış sayacı atlatma

Rust, büyük bir `match` ifadesini **atlama tablosuna** dönüştürürse geçersiz bir enum ayırıcısı **tanımsız denetim akışına** yol açabilir. Tehlikeli bir örüntü şöyledir:<sup>[[7]](#references)[[9]](#references)</sup>

1. Bir `match`, **güvenlik açısından kritik sayaçları/kısıtları** günceller.
2. İkinci bir `match`, **gerçek talimat semantiğini** uygular.
3. Aralık dışı bir ayırıcı, ilk atlama tablosunun ötesindeki bir konumu indeksler ve ikinci tabloyla ilişkili bir kod parçasına ulaşır.

Sonuç: işlem yine de yürütülür, ancak muhasebe yolu atlanır. Bir zkVM'de bu, mümkün olmayan ölçümleri (ör. daha az kapı, daha az maliyetli işlem veya sınırlandırılmış diğer kaynakların yanlış beyanı) bildiren sahte kanıtların oluşturulmasına olanak tanıyabilir.

İnceleme kontrol listesi:

- Tanık/özel girdiden serileştirilmiş, saldırganın denetleyebildiği enum'ları arayın.
- Aynı işlem kodu/tür alanı üzerinde yinelenen `match` ifadelerini inceleyin.
- `unsafe` + denetimsiz serileştirme kaldırma + büyük işlem kodu yönlendirmesini yüksek riskli bir bileşim olarak değerlendirin.
- Gerektiğinde derlenmiş ikiliyi tersine mühendislikle inceleyin; atlama tablosunun düzeni kaynak koddan daha önemli olabilir.

### <span class="translation-source-anchor" id="missing-semantic-constraints-in-reversiblespecialized-interpreters"></span>Tersinir/özelleşmiş yorumlayıcılarda eksik semantik kısıtlar

Yalnızca bellek güvenliğini doğrulamayın; kanıtın uygulatması gereken **semantik kuralları** da doğrulayın.

Tersinir/kuantum benzeri talimat kümelerinde, farklı olması gereken işlenenlerin gerçekten farklı olmasının kısıtlandığından emin olun. Şu şekilde uygulanan Toffoli/CCX benzeri bir işlem:<sup>[[7]](#references)[[8]](#references)</sup>

```rust
let v = cond & self.qubit(op.q_control1) & self.qubit(op.q_control2);
*self.qubit_mut(op.q_target) ^= v;
```

konuk program şunu reddetmezse güvenli olmaktan çıkar:

```text
op.q_control1 == op.q_control2 == op.q_target
```

Bu durumda geçiş şu hâle indirgenir:

```text
q = q ^ (q & q) = 0
```

Bu, **deterministik bir sıfırlama ilkel işlemi** oluşturur; tersinirlik varsayımlarını bozar ve amaçlanmayan hesaplamaların daha düşük maliyetle yapılmasına olanak tanır. Kaynak kullanımını doğrulayan kanıt sistemlerinde saldırganların işlevsel denetimleri geçerken doğrulayıcının uygulandığını sandığı maliyet modelini atlatmasına yol açabilir.

### <span class="translation-source-anchor" id="underconstrained-prover-advice-and-modular-arithmetic"></span>Eksik kısıtlanmış kanıtlayıcı tavsiyesi ve modüler aritmetik

**Tavsiye/tanık yığınından yüklenen değerler, önceden hesaplanmış bölüm, kalan, ters veya ipucu olarak tanımlansalar bile kanıtlayıcının denetimindedir**. Bir kanıt yalnızca tanığın uygulanmış kısıtları karşıladığını gösterir; bu kısıtlar tür, aralık veya kanonik biçim denetimini içermiyorsa amaçlanan hesaplamanın yapıldığını göstermez.<sup>[[13]](#references)</sup>

Bir indirgeme veya Öklid bölmesi yardımcı işlevini incelerken yalnızca son çıkarma ya da çarpma işlemini değil, tam sayı bağıntısının tamamını denetleyin. `q` ve `r`'nin her bir basamağı, tanımlanan bit genişliğiyle kısıtlanmalıdır; yeniden oluşturma işlemi `x = q * m + r`, amaçlanan tam sayı gösteriminde sağlanmalı ve kanonik sınır `0 <= r < m` uygulanmalıdır. Daha dar bir `u32`/`u64` talimatına geçirmeden **önce** değeri doğrulayın; dar bir işlem, özgün alan elemanının veya çok basamaklı değerin beklenen türde olduğunu geriye dönük olarak kanıtlamaz.<sup>[[12]](#references)[[13]](#references)</sup>

```text
prover advice (q, r)
    -> limb/type assertions
    -> x = q * m + r
    -> 0 <= r < m
    -> consume q/r in narrow arithmetic
```

Miden'deki `mod_12289` hatası, istismar örüntüsünü gösterir: bölüm iki basamaklı, 64 bitlik bir değer olarak denetlenmişti; ancak tavsiye girdisiyle sağlanan kalan, eşdeğer doğrulama yapılmadan `u32overflowing_sub` işlemine ulaşıyordu. Kötü niyetli bir kanıtlayıcı, uygulanan çıkarma kısıtları yine de sağlanırken yordamın matematiksel olmayan bir kalan döndürmesine yol açacak şekilde geçersiz bölüm/kalan değerlerini eşgüdümleyebilirdi. Bu sonuç Falcon doğrulamasında kullanıldığından, seslilik hatası yalnızca yanlış bir aritmetik sonuç üretmekle kalmayıp sahte yetkilendirme imzalarına da dönüştürülebilirdi.<sup>[[13]](#references)</sup>

### <span class="translation-source-anchor" id="auditing-implicit-stack-cryptographic-vms"></span>Örtük yığınlı kriptografik sanal makineleri denetleme

Yığın dilleri işlenenleri gizler; bu nedenle önce talimatları, tüketilen ve üretilen her yığın değerinin köken bilgisine sahip bir ifade olduğu bir ara gösterime (IR) yükseltin. Ardından temkinli bir analiz hattı şunları yapabilir:<sup>[[10]](#references)[[11]](#references)[[12]](#references)[[13]](#references)</sup>

1. Çağrı grafiğini oluşturup yordamların yığın giriş/çıkış etkilerini çıkarabilir.
2. Desteklenen talimatları sembolik olarak çalıştırıp kontrol akışını SSA/yapılandırılmış ifadelere yükseltebilir.
3. Sabit noktaya ulaşılana kadar `Unknown`, `ProvenU32`, `Bool` gibi soyut olguları, değer kökenini ve yerel başlatma durumunu yayabilir.
4. Tavsiye kaynaklı değerlerin, **her** gelen yolda bir temizleyici olmadan türlenmiş aritmetik işlemlere veya sıfır olmayan değer gerektiren noktalara ulaştığını işaretleyebilir.
5. Beyan edilen ve çıkarılan imzaları karşılaştırıp her çıkışın çağırana ait yığın değerlerini koruduğunu doğrulayabilir.

Bilinmeyen bir imzayı veya desteklenmeyen bir yapıyı temiz sonuç olarak değil, bir **analiz boşluğu** olarak ele alabilir. Dinamik çağrılar, yığın bakımından nötr olmayan döngüler ve farklı yığın etkilerine sahip dallar, yığın yuvalarının güvenilir biçimde izlenmesini olanaksız hâle getirebilir; daha güvenli bir derleyici, makul görünen ancak hatalı sözde kod üretmek yerine bu durumları reddeder veya işaretler.<sup>[[10]](#references)[[13]](#references)</sup>

Kontrol akışı birleşimlerinde bir özelliği yalnızca tüm öncüllerde geçerliyse koruyun (örneğin, `ProvenU32 join Unknown = Unknown`). Ayrıca sabit noktaya yakınsamayı yineleme sınırına ulaşmaktan ayırın: yalnızca yakınsamış, sağlam bir üst yaklaşım, tanılamanın bulunmamasını temsil edilen tüm yürütmelerin özelliği sağladığının kanıtı saymayı haklı kılabilir.<sup>[[11]](#references)</sup>

### <span class="translation-source-anchor" id="use-proof-obligations-to-expose-hidden-preconditions"></span>Gizli önkoşulları ortaya çıkarmak için kanıt yükümlülüklerini kullanın

Küçük talimat kümelerinde yordamları çalıştırılabilir biçimsel bir sanal makine modeline dönüştürüp hem sonucu hem de yığının tam dönüşümünü kanıtlayın. Teorem; sonlanmayı, türlenmiş girdileri, beklenen çıktı önekini ve değiştirilmemiş çağıran yığınının korunmasını kapsamalıdır. Teorem ifadesini kanıt kadar dikkatle denetleyin: çekirdek, istemeden zayıflatılmış bir iddianın kanıtını doğrulayabilir.<sup>[[12]](#references)[[13]](#references)</sup>

Beklenmedik varsayımlar yararlı bulgulardır. Miden incelemesinde, 64 bit sağa döndürme için `shift mod 32 != 0` koşulunu gerektiren bir kanıt, kaydırma miktarının 32'nin katı olduğu büyük girdilerde bir sınır durumu hatasını ortaya çıkardı; başka bir kanıt, 256 bitlik `wrapping_mul` işleminin çağırana ait yığın değerlerini attığını buldu. Bulunan sınır durumunu testlere ekleyin; ardından ek varsayımı sessizce kabul etmek yerine uygulamayı düzeltin veya herkese açık önkoşulu bilinçli olarak güçlendirin.<sup>[[12]](#references)[[13]](#references)</sup>

### <span class="translation-source-anchor" id="what-to-test-in-zk-systems"></span>ZK sistemlerinde neler test edilmeli

- Tüm konuk ayrıştırıcılarını hatalı tanık/özel girdi kodlamalarıyla fuzz testine tabi tutun.
- İşlem kodu dağıtımından önce enum aralık doğrulamasının yapıldığını doğrulayın.
- Operand takma adlandırması ve diğer geçersiz komut biçimleri için anlamsal denetimler ekleyin.
- Her öğüt/tanık kaynağını türlenmiş aritmetik hedefine kadar izleyin ve her yol üzerinde doğrulama yapılmasını zorunlu kılın.<sup>[[11]](#references)[[13]](#references)</sup>
- Aritmetik yardımcılarını kanonik olmayan limb'lerle, aralık dışı kalanlarla ve sınır kaydırma sayılarıyla test edin.<sup>[[12]](#references)[[13]](#references)</sup>
- Her dönüşte yığın yüksekliğini ve yordamın bildirilmiş argümanlarının altındaki değerlerin korunduğunu doğrulayın.<sup>[[10]](#references)[[12]](#references)[[13]](#references)</sup>
- Bildirilen/genel sayaçları bağımsız bir referans uygulamasıyla karşılaştırın.
- Konuk program hatalıysa geçerli bir kanıtın yine de **yanlış ifadeyi** kanıtlayabileceğini unutmayın.

## <span class="translation-source-anchor" id="state-dependent-authorization"></span>Duruma Bağlı Yetkilendirme

{{#ref}}
state-divergence-default-value-authorization-bypasses.md
{{#endref}}

## <span class="translation-source-anchor" id="defiamm-exploitation"></span>DeFi/AMM İstismarı

DEX'lerin ve AMM'lerin pratikte istismar edilmesi üzerine araştırma yapıyorsanız (Uniswap v4 kancaları, yuvarlama/hassasiyet suistimali, flaş krediyle büyütülmüş eşik aşan takaslar), şunlara göz atın:

{{#ref}}
defi-amm-hook-precision.md
{{#endref}}

Sanal bakiyeleri önbelleğe alan ve `supply == 0` olduğunda zehirlenebilen çok varlıklı ağırlıklı havuzlar için şunu inceleyin:

{{#ref}}
defi-amm-virtual-balance-cache-exploitation.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [Hisse ispatı - Vikipedi](https://en.wikipedia.org/wiki/Proof_of_stake)
- [2] [Açık Anahtar ve Özel Anahtar Açıklaması - Mycryptopedia](https://www.mycryptopedia.com/public-key-private-key-explained/)
- [3] [Çoklu imza işlemleri nedir? - Bitcoin Stack Exchange](https://bitcoin.stackexchange.com/questions/3718/what-are-multi-signature-transactions)
- [4] [İşlemler | ethereum.org](https://ethereum.org/en/developers/docs/transactions/)
- [5] [Gas ve ücretler | ethereum.org](https://ethereum.org/en/developers/docs/gas/)
- [6] [Gizlilik - Bitcoin Wiki](https://en.bitcoin.it/wiki/Privacy#Forced_address_reuse)
- [7] [Trail of Bits - Google'ın kuantum kriptanalizine yönelik sıfır bilgi kanıtını çürüttük](https://blog.trailofbits.com/2026/04/17/we-beat-googles-zero-knowledge-proof-of-quantum-cryptanalysis/)
- [8] [Kuantum Güvenlik Açıklarına Karşı Eliptik Eğri Kripto Paralarını Güvence Altına Alma: Kaynak Tahminleri ve Azaltma Yöntemleri (düzeltilmiş sürüm)](https://arxiv.org/abs/2603.28846v2)
- [9] [Trail of Bits kavram kanıtlama deposu](https://github.com/trailofbits/quantum-zk-proof-poc)
- [10] [MASM ters derleyici mimarisi](https://github.com/trailofbits/masm-decompiler/blob/main/ARCHITECTURE.md)
- [11] [MASM statik analiz motoru](https://github.com/trailofbits/masm-lsp/tree/main/crates/masm-analysis)
- [12] [MASM'den Lean'e model ve doğruluk kanıtları](https://github.com/trailofbits/masm-lean)
- [13] [(yeterince iyi) yapay zekâ çağında denetim](https://blog.trailofbits.com/2026/09/18/auditing-in-the-age-of-good-enough-ai/)

{{#include ../../banners/hacktricks-training.md}}
