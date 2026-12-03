# <span class="translation-source-anchor" id="defiamm-exploitation-uniswap-v4-hook-precisionrounding-abuse"></span>DeFi/AMM istismarı: Uniswap v4 kancalarında hassasiyet/yuvarlama suistimali

{{#include ../../banners/hacktricks-training.md}}

Bu sayfa, çekirdek matematiği özel kancalarla genişleten Uniswap v4 tarzı DEX'lere yönelik bir DeFi/AMM istismar tekniği sınıfını belgeliyor. Bunni V2 olayı, ilişkili bir hatayı gözler önüne seriyor: para çekme muhasebesindeki yuvarlama yönü hatası, etkin likiditeyi olduğundan düşük hesapladı ve sonraki bir takas, kârlı bir sandwich saldırısıyla bu eksik hesaplamayı açığa çıkardı.<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup>

Temel fikir: Bir kanca sabit noktalı matematiğe, tick yuvarlamasına ve eşik mantığına bağlı ek muhasebe uyguluyorsa saldırgan, belirli eşikleri aşacak şekilde kesin girişli takaslar tasarlayarak yuvarlama farklarının kendi lehine birikmesini sağlayabilir. Bu düzeni tekrarlayıp ardından şişirilmiş bakiyeyi çekmek kâr sağlar; bu işlem çoğu zaman bir flash loan ile finanse edilir.

## <span class="translation-source-anchor" id="background-uniswap-v4-hooks-and-swap-flow"></span>Arka plan: Uniswap v4 kancaları ve takas akışı

- Kancalar, PoolManager'ın belirli yaşam döngüsü noktalarında çağırdığı sözleşmelerdir (ör. beforeSwap/afterSwap, beforeAddLiquidity/afterAddLiquidity, beforeRemoveLiquidity/afterRemoveLiquidity, beforeInitialize/afterInitialize, beforeDonate/afterDonate).<sup>[[4]](#references)</sup>
- Havuzlar, kanca sözleşmesini içeren bir PoolKey ile başlatılır. Sıfır olmayan bir kanca adresi, o havuz için seçilen geri çağrıları etkinleştirir.<sup>[[4]](#references)[[14]](#references)</sup>
- Kancalar, bir takasın veya likidite işleminin nihai bakiye değişikliklerini etkileyen **özel delta değerleri** döndürebilir (özel muhasebe). Bu deltalar çağrının sonunda net bakiyeler olarak mahsuplaşılır; dolayısıyla kanca matematiğindeki tüm yuvarlama hataları mahsuplaşmadan önce birikir.<sup>[[4]](#references)</sup>
- Çekirdek matematik, sqrtPriceX96 için Q64.96 gibi sabit noktalı biçimler ve 1.0001^tick kullanan tick aritmetiği kullanır. Üzerine eklenen tüm özel matematik, değişmezlerde kaymayı önlemek için yuvarlama kurallarını dikkatle eşleştirmelidir.<sup>[[12]](#references)[[13]](#references)</sup>
- Takaslar exactInput veya exactOutput olabilir. v3/v4'te fiyat tick'ler boyunca hareket eder; bir tick sınırının aşılması aralık likiditesini etkinleştirebilir/devre dışı bırakabilir. Kancalar, eşik/tick geçişlerinde ek mantık uygulayabilir.<sup>[[9]](#references)[[11]](#references)</sup>

## <span class="translation-source-anchor" id="vulnerability-archetype-thresholdcrossing-precisionrounding-drift"></span>Güvenlik açığı türü: eşik aşımında hassasiyet/yuvarlama kayması

Özel kancalardaki tipik bir güvenlik açığı örüntüsü:

1. Kanca, her takas başına likidite veya bakiye deltalarını tamsayı bölme, mulDiv ya da sabit noktalı dönüşümler (ör. sqrtPrice ve tick aralıkları kullanarak token ↔ likidite dönüşümü) ile hesaplar.
2. Eşik mantığı (ör. yeniden dengeleme, kademeli yeniden dağıtım veya aralık başına etkinleştirme), takas boyutu ya da fiyat hareketi dahili bir sınırı aştığında devreye girer.
3. Yuvarlama, ileri hesaplama ile mahsuplaşma yolu arasında tutarsız biçimde uygulanır (ör. sıfıra doğru kesme, aşağı veya yukarı yuvarlama). Küçük farklar birbirini götürmek yerine çağrıyı yapan tarafın alacağına yazılır.
4. Bu sınırları aşacak şekilde hassasça boyutlandırılmış kesin girişli takaslar, pozitif yuvarlama bakiyesini tekrar tekrar toplar. Saldırgan daha sonra biriken krediyi çeker.

Saldırı ön koşulları
- Her takasta ek matematik işlemleri yapan (ör. bir LDF/yeniden dengeleyici) özel bir v4 kancası kullanan havuz. 
- Eşik geçişlerinde yuvarlamanın takası başlatan tarafın yararına olduğu en az bir yürütme yolu.
- Birçok takası atomik olarak tekrarlama olanağı (geçici sermaye sağlamak ve gas maliyetini paylaştırmak için flash loan'lar idealdir). 

## <span class="translation-source-anchor" id="practical-attack-methodology"></span>Uygulanabilir saldırı yöntemi

1) Kancalı olası havuzları belirleyin
- v4 havuzlarını listeleyip PoolKey.hooks != address(0) koşulunu kontrol edin.
- Geri çağrılar için hook bayt kodunu/ABI’sini inceleyin: beforeSwap/afterSwap ve özel yeniden dengeleme yöntemleri.
- Şunları yapan matematiksel işlemleri arayın: likiditeye bölme, token miktarları ile likidite arasında dönüşüm veya BalanceDelta değerlerini yuvarlamayla toplama.

2) Hook’un matematiğini ve eşiklerini modelleyin
- Hook’un likidite/yeniden dağıtım formülünü yeniden oluşturun: girdiler genellikle sqrtPriceX96, tickLower/Upper, currentTick, ücret kademesi ve net likiditeyi içerir.
- Eşik/adım fonksiyonlarını haritalayın: tick’ler, kova sınırları veya LDF kırılma noktaları. Delta’nın her sınırın hangi tarafına yuvarlandığını belirleyin.
- Dönüşümlerin uint256/int256 arasında tür dönüşümü yaptığı, SafeCast kullandığı veya açıkça belirtilmemiş aşağı yuvarlamayla mulDiv’e dayandığı yerleri belirleyin.

3) Sınırları aşacak tam girişli swap’leri ayarlayın
- Fiyatı sınırın hemen ötesine taşıyıp hook’un dalını tetiklemek için gereken minimum Δin miktarını hesaplamak üzere Foundry/Hardhat simülasyonları kullanın.
- afterSwap mutabakatının arayana maliyetten daha fazlasını alacak şekilde kredi verdiğini ve hook’un muhasebesinde pozitif bir BalanceDelta veya kredi bıraktığını doğrulayın.
- Kredi biriktirmek için swap’leri tekrarlayın; ardından hook’un para çekme/mutabakat yolunu çağırın.

v4’te swap döngüsü bir PoolManager kilit açma geri çağrısından çalıştırılmalıdır; negatif `amountSpecified` tam girişi belirtir ve `sqrtPriceLimitX96` geçerli aralığın kesinlikle içinde olmalıdır. Sıfır fiyat sınırı işlemi geri döndürür; bu nedenle aşağıdaki sözde kod, zero-for-one swap’i için alt sınırı kullanır.<sup>[[9]](#references)[[10]](#references)[[11]](#references)</sup>

Foundry tarzı test düzeneği örneği (sözde kod)
```solidity
function test_precision_rounding_abuse() public {
    // 1) Arrange: set up pool with hook
    PoolKey memory key = PoolKey({
        currency0: USDC,
        currency1: USDT,
        fee: 500, // 0.05%
        tickSpacing: 10,
        hooks: IHooks(address(bunniHook))
    });
    pm.initialize(key, initialSqrtPriceX96);

    // 2) Determine a boundary‑crossing exactInput
    uint256 exactIn = calibrateToCrossThreshold(key, targetTickBoundary);

    // 3) Loop swaps to accrue rounding credit
    // This loop runs inside the PoolManager unlockCallback.
    for (uint i; i < N; ++i) {
        pm.swap(
            key,
            SwapParams({
                zeroForOne: true,
                amountSpecified: -int256(exactIn), // exactInput
                sqrtPriceLimitX96: TickMath.MIN_SQRT_PRICE + 1 // allow movement to the lower bound
            }),
            ""
        );
    }

    // 4) Realize inflated credit via hook‑exposed withdrawal
    bunniHook.withdrawCredits(msg.sender);
}
```

exactInput değerini ayarlama
- Hedefi core TickMath ile hesaplayın: gerçek değerlerle sqrtP_next = sqrtP_current × 1.0001^(Δtick); Q64.96 sonucu TickMath tarafından yuvarlanır.<sup>[[13]](#references)</sup>
- Q64.96 uyumlu formülü kullanarak yaklaşık token0 (zero-for-one) girişi hesaplayın: Δx ≈ L × |ΔsqrtP| × 2^96 / (sqrtP_next × sqrtP_current). Core yordamının yöne özgü yuvarlamasıyla eşleşmesini sağlayın.<sup>[[12]](#references)</sup>
- Hook’un sizin lehinize yuvarladığı dalı bulmak için Δin değerini sınırın çevresinde ±1 wei ayarlayın.

4) Flash loan’larla büyütün
- Birçok yinelemeyi atomik olarak gerçekleştirmek için yüksek tutarlı bir miktar (ör. 3M USDT veya 2000 WETH) ödünç alın.<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup>
- Ayarlanmış swap döngüsünü çalıştırın, ardından flash loan geri çağrısı içinde para çekip borcu geri ödeyin.

Aave V3 flash loan iskeleti
```solidity
function executeOperation(
    address[] calldata assets,
    uint256[] calldata amounts,
    uint256[] calldata premiums,
    address initiator,
    bytes calldata params
) external returns (bool) {
    // run threshold‑crossing swap loop here
    for (uint i; i < N; ++i) {
        _exactInBoundaryCrossingSwap();
    }
    // realize credits / withdraw inflated balances
    bunniHook.withdrawCredits(address(this));
    // repay
    for (uint j; j < assets.length; ++j) {
        IERC20(assets[j]).approve(address(POOL), amounts[j] + premiums[j]);
    }
    return true;
}
```

5) Çıkış ve zincirler arası çoğaltma
- Hook’lar birden fazla zincirde dağıtılmışsa aynı ayarlamayı her zincirde tekrarlayın.
- Bunni olayında flash loan likiditesi ve köprü rotaları zincire göre farklılık gösteriyordu; bu nedenle analizi yeniden oluştururken zincire özgü bu kısıtları hesaba katın.<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="common-root-causes-in-hook-math"></span>Hook matematiğinde yaygın temel nedenler

- Tutarsız yuvarlama semantiği: mulDiv aşağı yuvarlarken sonraki yollar fiilen yukarı yuvarlar veya token/likidite dönüşümlerinde farklı yuvarlama yöntemleri kullanılır.
- Tick hizalama hataları: bir yolda yuvarlanmamış tick’lerin, başka bir yolda ise tick aralığına göre yuvarlamanın kullanılması.
- Uzlaşma sırasında int256 ile uint256 arasında dönüşüm yapılırken BalanceDelta işaret/taşma sorunları.
- Q64.96 dönüşümlerindeki (sqrtPriceX96) hassasiyet kaybının ters eşlemede yansıtılmaması.
- Birikim yolları: takas başına kalan tutarların yakılmak/sıfır toplamlı olmak yerine çağıranın çekebileceği krediler olarak izlenmesi.

## <span class="translation-source-anchor" id="custom-accounting--delta-amplification"></span>Özel muhasebe ve delta büyütme

- Uniswap v4’te özel muhasebe, hook’ların çağıranın borçlu olduğu veya alacağı tutarı doğrudan değiştiren deltalar döndürmesine olanak tanır. Hook kredileri dahili olarak izliyorsa, yuvarlama artıkları son uzlaşma gerçekleşmeden **önce** çok sayıda küçük işlem boyunca birikebilir.<sup>[[4]](#references)</sup>
- Hook uyumlu bir çekim yolu sunuyorsa saldırgan, aynı PoolManager kilit açma geri çağrısı içinde `swap → withdraw → swap` işlemlerini dönüşümlü olarak yapabilir. Böylece bakiyeler kilit açma işlemi uzlaşana kadar beklemede kalırken hook’u deltaları biraz farklı bir durum üzerinden yeniden hesaplamaya zorlar.<sup>[[4]](#references)[[10]](#references)</sup>
- Hook’ları incelerken BalanceDelta/HookDelta’nın nasıl üretildiğini ve uzlaştırıldığını daima takip edin. Tek bir daldaki küçük bir yanlı yuvarlama bile deltalar tekrar tekrar hesaplandığında birikerek krediye dönüşebilir.

## <span class="translation-source-anchor" id="defensive-guidance"></span>Savunma önerileri

- Farklılaştırmalı test: Hook’un matematiğini yüksek hassasiyetli rasyonel aritmetik kullanan bir referans uygulamayla karşılaştırın; eşitlik veya her zaman saldırganın lehine olan (çağıranın lehine olmayan) sınırlı bir hata olduğunu doğrulayın.
- Değişmezlik/özellik testleri:
  - Takas yolları ve hook ayarlamaları boyunca deltaların toplamı (tokenlar, likidite), ücretler dışında değeri korumalıdır.
  - Hiçbir yol, yinelenen exactInput işlemleri boyunca takası başlatan kişiye pozitif net kredi oluşturmamalıdır.
  - Hem exactInput hem de exactOutput için ±1 wei girdi çevresindeki eşik/tick sınırı testleri.
- Yuvarlama politikası: her zaman kullanıcı aleyhine yuvarlayan yardımcı işlevleri merkezîleştirin; tutarsız tür dönüşümlerini ve örtük aşağı yuvarlamaları ortadan kaldırın.
- Uzlaşma hedefleri: kaçınılmaz yuvarlama artıklarını protokol hazinesinde biriktirin veya yakın; bunları asla msg.sender’a atfetmeyin.
- Hız sınırları/korumalar: yeniden dengeleme tetikleyicileri için asgari takas büyüklükleri belirleyin; deltalar wei altındaysa yeniden dengelemeyi devre dışı bırakın; deltaların beklenen aralıklarda olduğunu doğrulayın.
- Hook geri çağrılarını bütünsel olarak inceleyin: beforeSwap/afterSwap ve likidite değişikliklerinden önceki/sonraki işlemler, tick hizalaması ve delta yuvarlaması konusunda tutarlı olmalıdır.

## <span class="translation-source-anchor" id="case-study-bunni-v2-20250902"></span>Vaka incelemesi: Bunni V2 (2025-09-02)

- Protokol: Token yoğunluğunu ve toplam likidite tahminlerini hesaplamak için Likidite Yoğunluğu Fonksiyonu (LDF) kullanan bir Uniswap v4 hook’u olan Bunni V2.<sup>[[1]](#references)[[2]](#references)</sup>
- Etkilenen havuzlar: Ethereum’daki USDC/USDT ve Unichain’deki weETH/ETH; toplam değer yaklaşık 8,4 milyon dolar.<sup>[[1]](#references)</sup>
- 1\. Adım (fiyatı itme): saldırgan yaklaşık 3 milyon USDT’yi flash borç aldı ve tick’i yaklaşık 5000’e çıkarmak için takas yaptı; böylece **aktif** USDC bakiyesi yaklaşık 28 wei’ye düştü.<sup>[[1]](#references)</sup>
- Adım 2 (yuvarlama yoluyla bakiyeyi azaltma): 44 küçük çekim, `BunniHubLogic::withdraw()` içindeki aşağı yuvarlamadan yararlanarak aktif USDC bakiyesini yalnızca çok küçük bir LP payı yakılırken 28 wei’den 4 wei’ye (-%85,7) düşürdü. Toplam likidite yaklaşık %84,4 azaldı.<sup>[[1]](#references)[[2]](#references)</sup>
- Adım 3 (likidite toparlanmasıyla sandviç saldırısı): büyük bir takas, tick’i yaklaşık 839.189’a taşıdı (1 USDC ≈ 2.77e36 USDT). Likidite tahminleri tersine döndü ve yaklaşık %16,8 arttı. Böylece saldırganın şişirilmiş fiyattan geri takas yapıp kârla çıkmasını sağlayan bir sandviç saldırısı mümkün oldu.<sup>[[1]](#references)</sup>
- Ölüm sonrası incelemede belirlenen düzeltme: yinelenen mikro çekimlerin havuzun aktif bakiyesini kademeli olarak düşürmesini önlemek için atıl bakiye güncellemesinde **yukarı** yuvarlama yapın.<sup>[[1]](#references)</sup>

Basitleştirilmiş güvenlik açığı içeren satır (ve ölüm sonrası incelemede önerilen düzeltme).<sup>[[1]](#references)</sup>
```solidity
// BunniHubLogic::withdraw() idle balance update (simplified)
uint256 newBalance = balance - balance.mulDiv(shares, currentTotalSupply);
// Fix: round up to avoid cumulative underestimation
uint256 newBalance = balance - balance.mulDivUp(shares, currentTotalSupply);
```

## <span class="translation-source-anchor" id="hunting-checklist"></span>İnceleme kontrol listesi

- Havuz sıfır olmayan bir hook adresi kullanıyor mu? Hangi geri çağrılar etkin?
- Özel matematik kullanan takas başına yeniden dağıtım veya yeniden dengeleme var mı? Tick/eşik mantığı mevcut mu?
- Bölme, mulDiv, Q64.96 dönüşümleri veya SafeCast nerelerde kullanılıyor? Yuvarlama kuralları genel olarak tutarlı mı?
- Bir sınırı zar zor aşan ve elverişli bir yuvarlama dalı oluşturan Δin değeri belirleyebilir misiniz? Her iki yönü ve hem exactInput hem de exactOutput durumlarını test edin.
- Hook, daha sonra çekilebilen arayan başına kredileri veya farkları izliyor mu? Kalan miktarın etkisiz hâle getirildiğinden emin olun.

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [Bunni Saldırısı Ölüm Sonrası İncelemesi (Eylül 2025)](https://blog.bunni.xyz/posts/exploit-post-mortem/)
- [2] [Bunni V2 Saldırısı: Tam Saldırı Analizi](https://www.quillaudits.com/blog/hack-analysis/bunni-v2-exploit)
- [3] [Bunni V2 Saldırısı: Likidite Kusuru Nedeniyle 8,3 Milyon Dolar Boşaltıldı (özet)](https://quillaudits.medium.com/bunni-v2-exploit-8-3m-drained-50acbdcd9e7b)
- [4] [Uniswap v4 Temel Teknik Raporu](https://app.uniswap.org/whitepaper-v4.pdf)
- [5] [Uniswap v4 hakkında temel bilgiler (QuillAudits araştırması)](https://www.quillaudits.com/research/uniswap-development)
- [6] [Uniswap v4 çekirdeğinde likidite mekanikleri](https://www.quillaudits.com/research/uniswap-development/uniswap-v4/liquidity-mechanics-in-uniswap-v4-core)
- [7] [Uniswap v4 çekirdeğinde takas mekanikleri](https://www.quillaudits.com/research/uniswap-development/uniswap-v4/swap-mechanics-in-uniswap-v4-core)
- [8] [Uniswap v4 Hook’ları ve Güvenlik Hususları](https://www.quillaudits.com/research/uniswap-development/uniswap-v4/uniswap-v4-hooks-and-security)
- [9] [Uniswap v4 çekirdeği Pool.sol](https://github.com/Uniswap/v4-core/blob/main/src/libraries/Pool.sol)
- [10] [Uniswap v4 çekirdeği PoolManager.sol](https://github.com/Uniswap/v4-core/blob/main/src/PoolManager.sol)
- [11] [Uniswap v4 takas parametreleri](https://github.com/Uniswap/v4-core/blob/main/src/types/PoolOperation.sol)
- [12] [Uniswap v4 çekirdeği SqrtPriceMath.sol](https://github.com/Uniswap/v4-core/blob/main/src/libraries/SqrtPriceMath.sol)
- [13] [Uniswap v4 çekirdeği TickMath.sol](https://github.com/Uniswap/v4-core/blob/main/src/libraries/TickMath.sol)
- [14] [Uniswap v4 havuz anahtarı](https://github.com/Uniswap/v4-core/blob/main/src/types/PoolKey.sol)

{{#include ../../banners/hacktricks-training.md}}
