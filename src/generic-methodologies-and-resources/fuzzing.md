# <span class="translation-source-anchor" id="fuzzing-methodology"></span>Fuzzing Metodolojisi

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="mutational-grammar-fuzzing-coverage-vs-semantics"></span>Mutasyonel Dilbilgisi Fuzzing’i: Kapsama Alanı ve Anlambilim

**Mutasyonel dilbilgisi fuzzing’inde** girdiler, **dilbilgisi kurallarına uygun** kalacak şekilde mutasyona uğratılır. Kapsama alanı rehberli modda, yalnızca **yeni kapsama alanını** tetikleyen örnekler derlem çekirdeği olarak kaydedilir. **Dil hedeflerinde** (ayrıştırıcılar, yorumlayıcılar, motorlar) bu yaklaşım, bir yapının çıktısının diğerinin girdisi hâline geldiği **anlamsal/veri akışı zincirleri** gerektiren hataları gözden kaçırabilir.<sup>[[1]](#references)</sup>

**Hata biçimi:** Fuzzer, `document()` ve `generate-id()` (veya benzer temel öğeleri) ayrı ayrı çalıştıran tohumlar bulur, ancak **zincirleme veri akışını koruyamaz**; bu nedenle “hataya daha yakın” örnek kapsama alanını artırmadığı için elenir. **3 veya daha fazla bağımlı adımda** rastgele yeniden birleştirme maliyetli hâle gelir ve kapsama alanı geri bildirimi aramaya yön vermez.<sup>[[1]](#references)</sup>

**Çıkarım:** Bağımlılık ağırlıklı dilbilgileri için **mutasyonel ve üretken aşamaları hibritleştirmeyi** veya üretimi yalnızca kapsama alanına değil, **işlev zincirleme** örüntülerine göre yönlendirmeyi değerlendirin.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="corpus-diversity-pitfalls"></span>Derlem Çeşitliliği Tuzakları

Kapsama alanı rehberli mutasyon **açgözlüdür**: yeni kapsama alanı sağlayan bir örnek hemen kaydedilir ve çoğu zaman değiştirilmemiş büyük bölümler korunur. Zamanla derlemler, yapısal çeşitliliği düşük **neredeyse yinelenen** örneklerle dolar. Aşırı küçültme yararlı bağlamı ortadan kaldırabilir; bu nedenle uygulanabilir bir uzlaşma, **dilbilgisi farkındalıklı küçültme** kullanarak **asgari belirteç eşiğine ulaşıldığında durmaktır** (gürültüyü azaltırken, mutasyona elverişliliği koruyacak kadar çevre yapıyı muhafaza etmek).<sup>[[1]](#references)</sup>

Mutasyonel fuzzing için uygulanabilir bir derlem kuralı: büyük bir yığın neredeyse yinelenen örnek yerine, kapsama alanını en üst düzeye çıkaran yapısal olarak farklı az sayıda tohumu **tercih edin** . Uygulamada bu genellikle şunları ifade eder.<sup>[[1]](#references)[[3]](#references)</sup>

- **Gerçek dünyadaki örneklerle** başlayın (kamuya açık derlemler, tarama yoluyla toplanan veriler, yakalanan trafik, hedef ekosistemden dosya kümeleri).
- Geçerli her örneği tutmak yerine, bunları **kapsama alanı tabanlı derlem küçültme** ile özlü hâle getirin.
- Tohumları, mutasyonların çoğu döngüyü ilgisiz baytlarla harcamak yerine anlamlı alanlara denk gelmesini sağlayacak kadar **küçük tutun** .
- Ana donanım veya enstrümantasyon üzerinde önemli değişikliklerden sonra derlem küçültmeyi yeniden çalıştırın; erişilebilirlik değiştiğinde “en iyi” derlem de değişir.

## <span class="translation-source-anchor" id="large-generated-programs-and-timeout-bias"></span>Büyük üretilmiş programlar ve zaman aşımı yanlılığı

Derleyici ve yorumlayıcı fuzzing’inde bir girdinin, yeni bir ayrıştırıcı dalını değil, **üretilen kod boyutu eşiğini** aşması gerekebilir. V8’deki [istisna işleyicisi ofseti örneğinde](../binary-exploitation/chrome-exploiting.md#exception-handler-offsets-narrower-than-maximum-bytecode-size), kesilmiş işleyici ofsetinin önem kazanmasından önce geçerli bir test senaryosunun 256 MiB’tan fazla bayt kodu içermesi gerekiyordu. Tekrarlanan `yield*` yapıları bu sınıra ulaşabiliyordu, ancak test senaryosunun derlenmesi hata ayıklama derlemesinde saniyeler sürüyordu. Küçük girdileri tercih etmek ve kısa yürütme zaman aşımları, dilbilgisi kapsamı yüksek olsa bile bu sınıfı dezavantajlı kılabilir. Paketlenmiş ofsetleri veya uzunluğa duyarlı diğer meta verileri denetlerken boyut eşiklerini ve zaman aşımı politikasını ayrı ayrı değerlendirin; kampanyaya yönelik bu öneri, bildirilen hata biçiminden çıkarılmıştır.<sup>[[29]](#references)</sup>

## <span class="translation-source-anchor" id="comparison-aware-mutation-for-magic-values"></span>Sihirli Değerler İçin Karşılaştırma Farkındalıklı Mutasyon

Fuzzer’ların ilerlemesinin durmasının yaygın bir nedeni sözdizimi değil, **zor karşılaştırmalardır**: sihirli baytlar, uzunluk denetimleri, enum dizeleri, sağlama toplamları veya `memcmp`, switch tabloları ya da art arda yapılan karşılaştırmalarla korunan ayrıştırıcı yönlendirme değerleri. Yalnızca rastgele mutasyon yapmak, bu değerleri bayt bayt tahmin etmeye çalışırken döngüleri boşa harcar.

Bu hedefler için **karşılaştırma izleme** (örneğin AFL++ `CMPLOG` / Redqueen tarzı iş akışları) kullanın; böylece fuzzer başarısız karşılaştırmalardaki işlenenleri gözlemleyebilir ve mutasyonları bu karşılaştırmaları sağlayan değerlere yöneltebilir.<sup>[[3]](#references)</sup>

```bash
./configure --cc=afl-clang-fast
make
cp ./target ./target.afl

make clean
AFL_LLVM_CMPLOG=1 ./configure --cc=afl-clang-fast
make
cp ./target ./target.cmplog

afl-fuzz -i in -o out -c ./target.cmplog -- ./target.afl @@
```

**Uygulamaya yönelik notlar:**

- Bu, özellikle hedef derin mantığı **dosya imzalarının**, **protokol fiillerinin**, **tür etiketlerinin** veya **sürüme bağlı özellik bitlerinin** arkasında tuttuğunda yararlıdır.
- Bunu gerçek örneklerden, protokol belirtimlerinden veya hata ayıklama günlüklerinden çıkarılan **sözlüklerle** birlikte kullanın. Dilbilgisi belirteçleri, parça adları, fiiller ve ayraçlar içeren küçük bir sözlük, çoğu zaman devasa ve genel amaçlı bir sözcük listesinden daha değerlidir.
- Hedef art arda birçok denetim gerçekleştiriyorsa önce en baştaki “sihirli” karşılaştırmaları çözün, ardından sonraki aşamaların geçerli öneklerle başlaması için ortaya çıkan derlemi yeniden küçültün.

## <span class="translation-source-anchor" id="fuzzing-file-apis-that-hide-a-filename-language"></span>Dosya Adı Dilini Gizleyen Dosya API’lerini Fuzz Etme

`filename`, `path` veya `URL` adlı bir parametre, gerçek bir dosya araması yerine yorumlayıcı için bir giriş noktası olabilir. Örneğin CFITSIO Extended Filename Syntax (EFS), açılan nesneyi döndürmeden önce köşeli parantez içindeki seçicileri, satır/piksel ifadelerini, hesaplanan sütunları, histogramları ve dönüşümleri değerlendirir; bazı biçimler ayrıca geçici kopyalar oluşturur. Saldırı yüzeyini haritalarken her açma/içe aktarma API’sini **gerçek yol** veya **yorumlanan yol** olarak sınıflandırın; ardından uygulamaların gerçekten çağırdığı üretim giriş noktasını fuzz edin.<sup>[[20]](#references)[[22]](#references)</sup>

Ortaya çıkan SSRF, dosya kopyalama ve protokol işleyici temel işlevleri ile daha güvenli gerçek-yol API’leri için [SSRF/dosya temel işlevleri olarak dosya adı mini dilleri](../pentesting-web/ssrf-server-side-request-forgery/index.html#filename-mini-languages-as-ssrffile-primitives-cfitsio-efs) bölümüne bakın.<sup>[[20]](#references)</sup>

### <span class="translation-source-anchor" id="keep-the-backing-object-separate-from-the-fuzzed-program"></span>Destekleyici nesneyi fuzz edilen programdan ayrı tutun

Dilbilgisi bir dosya adı sonekinde yer alıyorsa yalnızca başvurulan dosyanın baytlarını değiştirmek ayrıştırıcıyı gözden kaçırır. Bunun yerine küçük bir harness, bir test vakasını dize olarak okuyup yorumlanan açma API’sine iletebilir; CFITSIO kampanyası salt okunur kipte `fits_open_file()` çağırarak EFS ayrıştırıcılarının ve değerlendiricilerinin çoğuna ulaştı. Geçerli destek dosyalarını ayrı olarak hazır bulundurun; böylece mutasyonlar temel yolu sürekli bozmak yerine seçici/ifade diline odaklanabilir.<sup>[[22]](#references)</sup>

Her biri farklı bir dilbilgisi ailesine ulaşan tohumlar kullanın; ardından hem belirtimden hem de sözcük çözümleyici/ayrıştırıcı kaynak kodundan derli toplu bir sözlük çıkarın. Girdiler aynı sözdizimi hatası yolunda tekrar tekrar başarısız olurken kapsam artışı duraklıyorsa, geçerli önekleri koruyun ve yalnızca rastgele mutasyon süresini artırmak yerine ayraçlar, işleçler, anahtar sözcükler, işlev adları ve temsili alan adları ekleyin.<sup>[[22]](#references)</sup>

Harness’i dilbilgisi sözlüğüyle çalıştırın; örneğin:<sup>[[3]](#references)[[22]](#references)</sup>

```bash
afl-fuzz -i filename-seeds -o out -x filename-language.dict -- ./filename-harness @@
```

### <span class="translation-source-anchor" id="contain-read-only-harness-side-effects"></span>“Salt okunur” harness yan etkilerini sınırlandırın

Bir kitaplıkta salt okunur bayrağının bulunması, test vakasının yan etkisiz olacağını garanti etmez: dosya adı dili girdiyi yeniden yazabilir, çıktı dosyaları oluşturabilir veya geçici nesneleri belleğe alabilir. CFITSIO kampanyası başlangıçta tohum dosyalarını yok etti ve dosya sisteminin çeşitli yerlerinde beklenmedik dosyalar bıraktı; bu nedenle temizlik ve yalıtım gerekti.<sup>[[22]](#references)</sup>

- Her çalışan için kullan-at bir çalışma dizini ve özel bir geçici dizin sağlayın.
- Kanonik destek dosyalarının kopyalarını kullanıma sunun; hedefin derlemdeki tek kopyayı değiştirmesine asla izin vermeyin.
- Uzak arka uçlar hedeflenmiyorsa ağ erişimini devre dışı bırakın; yazılabilir yolları bir kapsayıcı, bağlama ad alanı veya eşdeğer bir korumalı alanla kısıtlayın.
- Her yürütme veya çalışan grubu sonrasında dizini sıfırlayın ve beklenmeyen dosya sistemi değişikliklerini ek bulgular olarak değerlendirin.

### <span class="translation-source-anchor" id="crash-to-patch-to-fuzz-loop"></span>Çökmeden yamaya, yamadan fuzza döngüsü

Onarım öncesinde çökmeleri kümelere ayırın; böylece binlerce yapıt binlerce yama görevine dönüşmez. CFITSIO değerlendirmesinde AFLTriage, başlangıçtaki çökme kümesini birkaç kök nedene indirdi; ortaya çıkan güvenlik duyurusu, hatalı hedef boyutu denetimleri, `realloc()` sonrasında kalan eski işaretçiler, aritmetik hatalar ve güvenli olmayan ayrıştırıcı temizleme yolları gibi farklı arızaları gösteriyor.<sup>[[21]](#references)[[22]](#references)</sup>

1. Her küme için temsili bir girdiyi küçültün ve AddressSanitizer altında yeniden üretin.
2. Değişmezin neden bozulduğunu gösteren hatalı erişimi, kaynak konumunu, ayırma/serbest bırakma geçmişini ve ayrıştırıcı durumunu tam olarak kaydedin.
3. Dar kapsamlı tek bir aday yama uygulayın ve aynı kapsam ile bellek denetleyicisi araçlarını kullanarak yeniden derleyin.
4. Özgün yeniden üreticiyi **ve kümesindeki her girdiyi** yeniden oynatın; ayrıca bellek sızıntısı algılamayı etkinleştirin, çünkü bellek güvenliği düzeltmesi bir hata yolundaki sahipliği bozabilir.
5. Gerçek dosyalarla işlevsel testler çalıştırın, ardından birikmiş kuyruktan devam edin (veya ikili dosya değişikliğinden sonra motor yeni bir çıktı dizini gerektiriyorsa bu kuyruğu yeniden içe aktarın).
6. Yineleyin: ilk yüzeysel çökme ortadan kaldırıldığında, mevcut tohumlar çoğu zaman daha derin bir ayrıştırıcı durumuna ilerleyebilir.

Bir LLM, çökmeye neden olan girdi, bellek denetleyicisi raporu, donanım düzeni ve ilgili kaynak kodu sağlandığında 2. adımı hızlandırabilir ve 3. adım için taslak hazırlayabilir; ancak yaması güvenilmez olmaya devam eder. Onarımın kabul edilip edilmeyeceğine modelin açıklaması değil, bellek denetleyicisiyle yeniden oynatma ve regresyon kontrolleri karar verir.<sup>[[22]](#references)</sup>

## <span class="translation-source-anchor" id="richer-feedback-when-edge-coverage-collapses-different-paths"></span>Kenar Kapsamı Farklı Yolları Tek Bir Yola İndirdiğinde Daha Zengin Geri Bildirim

Normal kenar kapsamı, aynı yardımcı işlevden farklı çağıranlar aracılığıyla geçen veya bir işlev içindeki farklı dallanma birleşimlerini izleyen iki yürütmeyi ayırt edemez. Bu durum, bir kenara giden **rotanın** etkin durumu belirlediği paylaşımlı çözücülerde, protokol dağıtıcılarında ve yorumlayıcı yardımcı işlevlerinde önemlidir. Her çağrı bağlamını gelişigüzel izlemek de tehlikelidir: kapsam haritası ve kuyruk aşırı büyüyebilir. Bu nedenle bağlama duyarlı fuzzing araştırmaları, tüm çağrı grafiğini bağlama duyarlı kabul etmek yerine yalnızca umut vadeden bağlamların ayrıntılandırılmasını önerir.<sup>[[14]](#references)</sup>

Yeni AFL++ derlemeleri, normal kenar kapsamına ek olarak **Ball-Larus işlev başına yol kapsamı** sunar. Bir işlevdeki her döngüsüz yola bir özellik atar; döngü geri kenarları kaldırılır, dolayısıyla bu geri bildirim dallanma birleşimlerini ayırt eder ancak **döngü yineleme sayılarını** ayırt etmez. Gevşek `1` düzeyiyle başlayın, ardından daha katı kipleri şüpheli ayrıştırıcı/durum makinesi koduyla sınırlayın; çünkü yol sayısı üstel olarak artabilir.<sup>[[13]](#references)</sup>

```bash
make clean
export CC=afl-clang-fast
export CXX=afl-clang-fast++
export AFL_LLVM_PATH=1                 # 1=relaxed, 2=restricted, 3=strict
./configure
make -j"$(nproc)"
afl-fuzz -i in -o out -- ./target @@
```

Güvenlikle ilgili birçok noktadan çağrılan bir yardımcı işlev için LTO kipi, her işlev yolunu hemen üstündeki çağrı noktasıyla birleştirebilir:<sup>[[13]](#references)</sup>

```bash
make clean
export CC=afl-clang-lto
export CXX=afl-clang-lto++
export AFL_LLVM_LTO_CALLER=1
export AFL_LLVM_LTO_PATH=1
./configure
make -j"$(nproc)"
afl-fuzz -i in -o out -- ./target @@
```

**Kampanya yönergesi:** daha zengin geri bildirimi temkinli biçimde uygulayın ve bunun kapsam haritası/kuyruk maliyetini izleyin.<sup>[[13]](#references)[[14]](#references)</sup>

- Sıradan kenar kapsamı kullanan bir örneği paralel çalıştırın; daha zengin geri bildirim ancak ek kuyruk/harita maliyeti saniyedeki yürütme sayısını düşürmüyorsa yararlıdır.
- Büyük şablon ağırlıklı kitaplıklar veya genel amaçlı yardımcı kod haritaya hâkim olduğunda yol/çağıran araçlandırmasını kısıtlamak için `AFL_LLVM_ALLOWLIST` kullanın.
- Aşırı sayıda çevrimsiz yolu olan işlevler AFL++ tarafından atlanabilir; derleme sırasında çıkan uyarılar, hedefin izin listesine alınması veya daha az katı bir düzey kullanılması gerektiğini gösterir.
- Çağıran + yol kapsamı yalnızca tek çağıran derinliğini destekler. Bunu daha derin bağlam yığınlarıyla birleştirmeyin.
- Yol kimlikleri, LLVM ana sürümleri arasında değişebilir. Bir kampanya boyunca araç zincirini sabit tutun ve PATH tabanlı külliyatları, özellik kimlikleri derlemeler arasında kararlıymış gibi eşitlemeyin.
- Bu geri bildirim `CMPLOG`'u tamamlar: karşılaştırma izleme, bir denetimden **hangi değerin geçtiğini** çözerken yol/çağıran geri bildirimi **hangi rotanın ve dal birleşiminin o noktaya ulaştığını** korur.

## <span class="translation-source-anchor" id="stateful-fuzzing-sequences-are-seeds"></span>Durum Bilgili Fuzzing: Diziler Seed'dir

**Protokoller**, **kimliği doğrulanmış iş akışları** ve **çok aşamalı ayrıştırıcılar** için ilginç birim çoğu zaman tek bir veri bloğu değil, bir **ileti dizisidir**. Tüm dökümü tek bir dosyada birleştirip gelişigüzel değiştirmek genellikle verimsizdir; çünkü yalnızca sonraki ileti hassas duruma ulaşsa bile fuzzer her adımı eşit şekilde değiştirir.<sup>[[4]](#references)</sup>

Daha etkili bir yaklaşım, **dizinin kendisini seed olarak ele almak** ve ek geri bildirim olarak **gözlemlenebilir durumu** (yanıt kodları, protokol durumları, ayrıştırıcı aşamaları, döndürülen nesne türleri) kullanmaktır.<sup>[[4]](#references)</sup>

- **Geçerli önek iletilerini** sabit tutun ve değişiklikleri **geçişi yönlendiren** iletiye odaklayın.
- Sonraki adım önceki yanıtlara bağlı olduğunda, önbelleğe alınmış tanımlayıcıları ve sunucunun ürettiği değerleri kullanın.
- Serileştirilmiş dökümün tamamını opak bir veri bloğu olarak değiştirmek yerine ileti başına değiştirme/birleştirme yöntemini tercih edin.
- Protokol anlamlı yanıt kodları sunuyorsa, daha derine ilerleyen dizilere öncelik vermek için bunları **ucuz bir durum göstergesi** olarak kullanın.

Kimlik doğrulamalı hataların, gizli geçişlerin veya “yalnızca el sıkışmadan sonra” ortaya çıkan ayrıştırıcı hatalarının sıradan dosya tarzı fuzzing ile çoğu zaman gözden kaçmasının nedeni de budur: fuzzer yalnızca yapıyı değil, **sırayı, durumu ve bağımlılıkları** da korumalıdır.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="android-binder-multi-client-driver-fuzzing"></span>Android Binder: Çok istemcili sürücü fuzzing'i

Yüksek kenar kapsamı, IPC sürücüsü hatalarını yine de gözden kaçırabilir; çünkü kapsam, **nesne sahipliğini, başvuru sayaçlarını, bekleyen iletileri, temizleme sırasını veya iş parçacıklarının iç içe geçişlerini** açıklamaz. [Android Binder IPC iç yapısı](../binary-exploitation/linux-kernel-exploitation/android-binder-ipc-internals-kernel-vulnerability-research.md) sayfasında sürücünün nesne modeli ele alınır; bu örnek ise fuzzer donanımına odaklanır. Android Binder yararlı bir modeldir: fuzzer birden çok sürecin aynı çekirdek nesnesi üzerinde gereken sırayla işlem yapmasını sağlayamıyorsa, ayırma ve serbest bırakma yollarına ulaşmak yeterli değildir.<sup>[[15]](#references)</sup>

#### <span class="translation-source-anchor" id="model-the-protocol-not-isolated-ioctl-buffers"></span>Yalıtılmış `ioctl` arabelleklerini değil, protokolü modelleyin

Bir test senaryosunu **istemci kimliği + işlem + yapılandırılmış bağımsız değişkenler** içeren sıralı bir dil bilgisi olarak temsil edin. Binder LKL fuzzer'ı, kalıcı bir bağlam yöneticisi istemcisi ve iki sıradan istemciyle birlikte protobuf ve `libprotobuf-mutator` kullanır. Ardından anlamsal bir donanım, kör bayt değiştirmenin bozacağı ilişkileri korur.<sup>[[15]](#references)</sup>

- Önceki işlemlerden döndürülen değerleri önbelleğe alın. Örneğin `BC_FREE_BUFFER`, önceki bir `ioctl` çağrısının döndürdüğü işlem arabelleği işaretçisini yeniden kullanmalıdır.
- Eşzamanlı işlemlerin tamamlanabilmesi ve sonraki işlemlere de erişilebilmesi için geçerli varsayılan yanıtlar üretin.
- Kendi kendine işlem veya aynı hedefe yönelik birden fazla bekleyen işlem gibi olanaksız geçişleri reddedin.
- Tekil önyükleme durumunu giriş başına sıfırlamanın dışında tutun. Binder, her önyüklemede yalnızca bir `BINDER_SET_CONTEXT_MGR` kaydına izin verir; bu nedenle istemciyi tekrar tekrar yok edip yeniden oluşturmak sonraki girişleri geçersiz kılar.

Kullanışlı bir yaşam süresi yarışı şablonu, bir istemcinin nesne aktarmasını, iş parçacığı veya süreç temizliğini başlatmasını ve alıcı istemcinin işlem arabelleğini eşzamanlı olarak serbest bırakmasını sağlamaktır. CVE-2020-0423 örneğinde, bir `BINDER_TYPE_WEAK_BINDER` aktarımının ardından `BINDER_THREAD_EXIT` işleminin `BC_FREE_BUFFER` ile yarışması, çıkan iş parçacığının temizleme yolu hâlâ kullanırken gömülü bir `binder_work` öğesini serbest bırakabilirdi.<sup>[[15]](#references)</sup>

#### <span class="translation-source-anchor" id="reintroduce-controlled-interleavings-in-a-userspace-kernel"></span>Kullanıcı alanındaki bir çekirdekte denetimli eşzamanlı işlemleri yeniden oluşturun

[Linux Kernel Library (LKL)](https://github.com/lkl/linux), gerçek çekirdek kodunu bir kullanıcı alanı test düzeneğine bağlar ve sistem çağrısı arayüzünü `lkl_syscall` üzerinden sunar. Bu sayede protobuf durumu, kapsam ve KASAN tek bir süreçte kolayca eşgüdümlenebilir. Ancak LKL, normalde bir sistem çağrısını başka bir çekirdek iş parçacığı tarafından kesintiye uğratılmadan çalıştırır. Yarış kampanyaları için seçili kilitleme/kilidi açma ve yaşam süresi sınırlarının çevresine `schedule()` noktaları ekleyin; ardından her verim noktasında sıradaki istemciyi test düzeneğinin rastgele seçmesini sağlayın. Her nokta zamanlama arama uzayını genişlettiğinden bu noktaları hedefli tutun. Araştırmacıların tanımladığı rastgeleleştirilmiş zamanlayıcı, upstream Binder fuzzer'ının **parçası değildir** .<sup>[[15]](#references)</sup>

#### <span class="translation-source-anchor" id="build-and-replay-serialized-regression-seeds"></span>Serileştirilmiş regresyon tohumlarını derleyin ve yeniden oynatın

Upstream test düzeneği, uyumlu bir `libprotobuf-mutator` sürümünü sabitler, `LKL_FUZZING=1` ile LKL fuzzing enstrümantasyonunu ve KASAN'ı etkinleştirir, ayrıca Binder için `MMU=1` ile `CONFIG_MMU`'yu etkinleştirir.<sup>[[16]](#references)</sup>

```bash
PROTOBUF_MUTATOR_DIR=/tmp/libprotobuf-mutator \
  tools/lkl/scripts/libprotobuf-mutator-build.sh

make -C tools/lkl LKL_FUZZING=1 MMU=1 \
  PROTOBUF_MUTATOR_DIR=/tmp/libprotobuf-mutator \
  clean-conf fuzzers -j"$(nproc)"
```

Bilerek güvenlik açığı içeren bir revizyonu aldıktan veya upstream belgelerinde açıklanan geri alma yamalarını uyguladıktan sonra, serileştirilmiş bir tohum tüm çok istemcili durum geçişini, bunu gelişigüzel yazılmış bir C kavram kanıtında yeniden oluşturmaya gerek kalmadan tekrarlayabilir:<sup>[[16]](#references)</sup>

```bash
tools/lkl/fuzzers/binder/binder-fuzzer \
  tools/lkl/fuzzers/binder/seeds/CVE-2023-20938
```

Ortaya çıkan KASAN use-after-free hatasını, tohumun güvenlik açığı içeren yaşam süresi yoluna ulaştığının doğrulanması olarak değerlendirin. Bu, çekirdek kodu yürütme veya ayrıcalık yükseltme için gereken sonraki ilkelleri **kanıtlamaz** .<sup>[[16]](#references)</sup>

## <span class="translation-source-anchor" id="single-machine-diversity-trick-jackalope-style"></span>Tek Makinede Çeşitlilik Hilesi (Jackalope Tarzı)

**Üretken yeniliği** **kapsamın yeniden kullanımıyla** harmanlamanın pratik bir yolu, kalıcı bir sunucuya karşı **kısa ömürlü çalışanları yeniden başlatmaktır** . Her çalışan boş bir corpus ile başlar, `T` saniye sonra eşitleme yapar, birleştirilmiş corpus üzerinde `T` saniye daha çalışır, tekrar eşitleme yapar ve ardından çıkar. Böylece biriken kapsamdan yararlanırken **her nesilde yeni yapılar** elde edilir.<sup>[[1]](#references)[[2]](#references)</sup>

**Sunucu:**

```bash
/path/to/fuzzer -start_server 127.0.0.1:8337 -out serverout
```

**Sıralı çalışanlar (örnek döngü):**

<details>
<summary>Jackalope çalışan yeniden başlatma döngüsü</summary>

```python
import subprocess
import time

T = 3600

while True:
  subprocess.run(["rm", "-rf", "workerout"])
  p = subprocess.Popen([
      "/path/to/fuzzer",
      "-grammar", "grammar.txt",
      "-instrumentation", "sancov",
      "-in", "empty",
      "-out", "workerout",
      "-t", "1000",
      "-delivery", "shmem",
      "-iterations", "10000",
      "-mute_child",
      "-nthreads", "6",
      "-server", "127.0.0.1:8337",
      "-server_update_interval", str(T),
      "--", "./harness", "-m", "@@",
  ])
  time.sleep(T * 2)
  p.kill()
```

</details>

**Notlar:**

- `-in empty`, her nesilde **yeni bir corpus** kullanılmasını zorunlu kılar.
- `-server_update_interval T`, **gecikmeli eşitlemeyi** (önce yenilik, sonra yeniden kullanım) yaklaşık olarak sağlar.
- Dilbilgisi fuzzing modunda, **ilk sunucu senkronizasyonu varsayılan olarak atlanır** (`-skip_initial_server_sync` gerekmez).
- En uygun `T` **hedefe bağlıdır**; çalışan çoğu “kolay” kapsamı bulduktan sonra geçiş yapmak genellikle en iyi sonucu verir.

## <span class="translation-source-anchor" id="snapshot-fuzzing-for-hard-to-harness-targets"></span>Zor Hazırlanan Hedefler İçin Anlık Görüntü Fuzzing’i

Test etmek istediğiniz koda ancak **büyük bir hazırlık maliyetinden sonra** (bir sanal makineyi başlatma, oturum açmayı tamamlama, paket alma, kapsayıcıyı ayrıştırma, hizmeti başlatma) erişilebiliyorsa, yararlı bir alternatif **anlık görüntü fuzzing’idir**: hazır süreç veya sanal makine durumunu yakalayın, her test vakasını hedef giriş yoluna enjekte edin, çökme/zaman aşımına kadar çalıştırın ve anlık görüntüyü geri yükleyin. Bu, başlatma veya protokol öneklerini tekrar etmeyi önler ve **ağ hizmetleri**, **donanım yazılımları**, **kimlik doğrulaması sonrası saldırı yüzeyleri** ve **yalnızca ikili dosya biçimindeki hedefler** için yararlıdır.<sup>[[9]](#references)[[10]](#references)</sup>

1. İlgi çekici durum hazır olana kadar hedefi çalıştırın.
2. Bu noktada **belleğin + yazmaçların** anlık görüntüsünü alın.
3. Her test vakası için değiştirilmiş girdiyi doğrudan ilgili konuk/süreç arabelleğine yazın.
4. Çökme/zaman aşımı/sıfırlamaya kadar çalıştırın.
5. Anlık görüntüyü geri yükleyin; sanal makine hedeflerinde destekleniyorsa yalnızca **değiştirilen sayfaları** geri yükleyin ve yineleyin.

Anlık görüntüyü, `recv`/`read` sonrasındaki veya paket serileştirmesinin kaldırıldığı nokta gibi, maliyetli ilk ayrıştırma/yönlendirme adımına olabildiğince yakın yerleştirin ve hedefin kullandığı giriş arabelleğini kaydedin. Bu, tekrarlanan işi önlemek için anlık görüntüyü girdi işleme sürecinde daha ileriye taşıyan uyarlanabilir yerleştirme ilkesini izler.<sup>[[11]](#references)</sup>

### <span class="translation-source-anchor" id="incremental-snapshots-for-protocol-states"></span>Protokol durumları için artımlı anlık görüntüler

Sabit bir anlık görüntü hazırlık maliyetini önler, ancak tek başına birkaç geçerli ileti gerektiren geçişleri keşfetmez. LibAFL-Qemu donanımı, bir protokol durumu alanına yapılan yazmaları izleyebilir ve durum değiştiğinde yeni bir anlık görüntü kaydedebilir. [libslirp TCP donanımında](https://github.com/quarkslab/slirp_snapshots_stateful) `tcpcb.t_state` izlenir, anlık görüntüleri tekilleştirmek için durum ve yanıt bayrakları karma değerine dönüştürülür ve değiştirilen sayfalar bir üst anlık görüntüye göre saklanır. Bir sonraki yapılandırılmış ileti değiştirilmeden önce, seçilen anlık görüntü üst zinciri üzerinden geri yüklenir. Test vakası bir `SnapshotId` ve oluşturulan giriş baytlarını (`gen_bytes`) tutar; anlık görüntü yöneticisi yeniden oynatma için gereken üst-alt ilişkisini izler.<sup>[[27]](#references)[[28]](#references)</sup>

LibAFL-Qemu'nun kullanıcı modu `SnapshotModule`'ü eşlemeleri ve hedef belleğini kaydeder, ancak CPU yazmaçlarını kaydetmez; gerektiğinde bunları ayrıca koruyun. Açıklanan yönetici tek bir kök anlık görüntü ağacını destekler ve anlık görüntü kimliklerini çalışanlar arasında paylaşamaz. Çoklu anlık görüntü modu da QASAN gölge durumunu doğrudan yeniden kullanamaz. Çevrimdışı ön inceleme için giriş zincirini ayrı bir enstrümante edilmiş süreçte yeniden oluşturun. `AsanHostModule` ve `DrCovModule` kullanıldığında, `fuzzer.evaluate_input` gerekli `pre_exec`/`post_exec` geri çağrılarını çalıştırır; yalnızca `qemu.run` bunu yapmaz.<sup>[[27]](#references)[[28]](#references)</sup>

### <span class="translation-source-anchor" id="catch-logical-ring-buffer-overreads"></span>Mantıksal halka tamponu taşmalarını yakalayın

Bir arabelleğin *geçerli veri sayısının* ötesinden yapılan okuma, ana bellek ayırma alanının içinde kalıp sıradan ASAN'den kaçabilir. [libslirp acil veri örneği](../binary-exploitation/qemu-kvm-vm-escape-chains.md#tcp-urgent-pointer-vs-valid-ring-buffer-bytes) ayrıca işaretsiz bir bayt sayısını alt sınırın altına düşürüyor. Kaynak kodu mevcutsa işaretli/işaretsiz tamsayı taşması enstrümantasyonu bu yan etkiyi saptayabilir; raporları susturmadan önce kasıtlı TCP sıra numarası taşmasını ayırt edin. Önerilen daha güçlü bir test oracle'ı, özel halka ayırma alanını zehirlemek, dahili ayırıcı ilerledikçe yalnızca geçerli aralıkların zehrini kaldırmak ve serbest bırakılan aralıkları yeniden zehirlemektir. LibAFL-Qemu, kaynak kodu enstrümantasyonunun pratik olmadığı hedefler için ASAN zehirleme API'si sunar.<sup>[[27]](#references)</sup>

## <span class="translation-source-anchor" id="linux-kernel-race-exploration-with-maccconc"></span>MAccConc ile Linux Çekirdeğinde Yarış Durumlarını Keşfetme

[MAccConc](https://github.com/googleprojectzero/MAccConc), zamanlamaya duyarlı Linux çekirdeği yarış durumlarını tekrarlanabilir bellek erişim çizelgelerine dönüştürür. İki bağlamlı **A-B-A** yürütmelerini otomatik olarak sıralayabilir veya bir analistin terminal kullanıcı arayüzünde/GUI'de sıra kısıtlamaları belirlemesine olanak tanır. Bu, tam kapsamlı bir eşzamanlılık fuzzer'ı değil, deneysel bir araştırma aracıdır: şu anda LLVM 23+ ve projenin yamalanmış çekirdeğini gerektirir; komut satırı araçları iki test iş parçacığını destekler, ve önerilen kullanıcı alanı fuzzing katmanı henüz uygulanmamıştır.<sup>[[17]](#references)[[18]](#references)</sup>

### <span class="translation-source-anchor" id="collect-cross-context-communication-points"></span>Bağlamlar arası iletişim noktalarını toplayın

Enstrümante edilmiş çekirdeği KASAN outline geri çağrıları ve yamalanmış KCOV bellek kaydı desteğiyle derleyin. Projenin README dosyası, çağrı yığınlarının kullanılabilir kalması için kardeş çağrı optimizasyonunu devre dışı bırakmayı da öneriyor.<sup>[[17]](#references)[[18]](#references)</sup>

```text
CONFIG_KASAN=y
CONFIG_KASAN_OUTLINE=y
CONFIG_KCOV=y
CONFIG_KCOV_EXT_RECORDS=y
CONFIG_KCOV_MEMORY=y
CONFIG_KALLSYMS_ALL=y
CONFIG_DEBUG_INFO_DWARF5=y
CONFIG_PREEMPT=y
CONFIG_RANDOMIZE_BASE=n
```

```bash
export KCFLAGS="-fno-optimize-sibling-calls -mllvm -sanitizer-coverage-prune-blocks=false"
```

KASAN outline modu (`asan-instrumentation-with-call-threshold=0`), enstrümante edilmiş erişimleri yardımcı işlev çağrılarına dönüştürür. MAccConc çekirdek yamaları, ardışık erişimlerin birleştirilmemesi için `asan-opt-same-temp` özelliğini devre dışı bırakır; genel değişken yarışlarının görünür olması gerektiğinde `asan-opt-globals` optimizasyonunu da devre dışı bırakın. KCOV, ortaya çıkan kayıtları kullanıcı alanına taşır. Farklı yürütme bağlamlarındaki erişimleri karşılaştırın ve bayt aralıkları çakışan, taraflardan en az birinin yazdığı çiftleri tutun; yaşam süresi geçişlerini de aday hâline getirmek için `kfree()` işlemini yazma olarak modelleyin.<sup>[[17]](#references)</sup>

Başlatıcı görevden ayrılan işler (ör. paket işleme veya RCU geri çağrıları) için alt sistemin bir KCOV uzaktan kapsam tutamacı aktarması gerekir. Yukarı akıştaki uzaktan KCOV isteğe bağlıdır ve rastgele arka plan işleri için otomatik olarak kullanılamaz; bu nedenle aktarımın eksik olması gerçek bir etkileşimi görünmez kılabilir.<sup>[[17]](#references)[[19]](#references)</sup>

### <span class="translation-source-anchor" id="identify-the-same-dynamic-access-on-every-run"></span>Her çalıştırmada aynı dinamik erişimi belirleyin

Her ayırmadan sonra değişebilen somut bir yığın adresine göre veya `memcpy()` ve `spin_lock()` gibi yardımcıların içinde belirsiz olan yalnızca bir komut adresine göre yeniden oynatmayın. MAccConc, **sayaç eklenmiş bir çağrı yığını** kullanır: her çerçeve, çağrılan işlevi ve çağıranındaki çağrı sayısını tanımlar; son öğe ise bellek erişimi komutunu tanımlar. SanitizerCoverage işlev giriş/çıkış kayıtları, kullanıcı alanının bu dinamik tanımlayıcıyı yeniden oluşturmasını sağlar; tanımlayıcı adres değişikliklerine ve ilgisiz kontrol akışı gürültüsüne rağmen kararlı kalır.<sup>[[17]](#references)</sup>

### <span class="translation-source-anchor" id="convert-candidate-pairs-into-forced-schedules"></span>Aday çiftleri zorunlu yürütme çizelgelerine dönüştürün

Yamalı `KCOV_SET_DI` ioctl'u, sayaçla genişletilmiş bir erişim tanımlayıcısını paylaşılan bayrak eylemiyle ilişkilendirir.<sup>[[17]](#references)</sup>

| Eylem | Anlambilim |
| --- | --- |
| `DI_STACK_WAKE_PRE` | Seçilen erişimden hemen önce *N* bayrağını ayarla. |
| `DI_STACK_WAIT` | Seçilen erişimden önce, *N* bayrağı ayarlanana veya yapılandırılmış sınır dolana kadar bekle. |
| `DI_STACK_WAKE_POST` | Seçilen erişimden hemen sonra *N* bayrağını ayarla. |

Kısmi bir **A-happens-before-B** kısıtı için aynı bayrağı kullanarak A'ya `DI_STACK_WAKE_POST`, B'ye ise `DI_STACK_WAIT` ekleyin. Tam olarak belirlenmiş iki bağlamlı bir zamanlama için B'yi engellenmiş durumda başlatın; ardından A, ilk aktarım noktasında B'yi uyandırsın ve beklesin. B, sonraki aktarımda bunun tersini yapsın. İkincisi deterministik bağlam değiştirme gibi çalışır ve otomatik A-B-A gezgininin kullandığı yöntemdir.<sup>[[17]](#references)</sup>

Asgari bir kampanya için dört kancalı test senaryosunu (`test_setup`, iki iş parçacığı işlevi ve `test_end`) paylaşılan kitaplık olarak derleyin, kısıtlamasız bir iz toplayın ve ardından A-B-A adaylarını sıralayın ya da şüpheli erişimlerin çevresine elle kısıtlamalar ekleyin.<sup>[[18]](#references)</sup>

```bash
cc -shared -fPIC -o testcase.so testcase.c
./kcov-autorace ./testcase.so
# or interactively:
./kcov-terminal ./testcase.so
```

Zaman aşımlarını başarılı yeniden sıralamalardan ayrı değerlendirin: bir kilit veya başlatma/yayımlama bağımlılığı ikinci bağlamın enjeksiyon noktasına ulaşmasını engellediğinden istenen sıra mümkün olmayabilir. Ayrıca KASAN'ın kör noktalarını göz önünde bulundurun: yığın üzerindeki doğrudan erişimler, sınırların dışına çıkma ihtimalleri yoksa genellikle kancalanmaz; varsayılan optimizasyonla global değişkenler kapsam dışı kalır ve mevcut derleyiciler ASAN ile TSAN kancalarını aynı anda üretemez. Son olarak, konuk sistem çöktüğünde prototip KCOV arabelleğini kaybeder; bu nedenle bağımsız bir çökme konsolunu/kontrol aracını koruyun.<sup>[[17]](#references)</sup>

Gelecekte eşzamanlılık odaklı fuzzing için her girdi veya sistem çağrısı başına bellek erişimi özetlerini kaydedin, bağlamlar arası iletişim noktaları oluşturabilecek işlemleri eşleştirin ve yalnızca bu birleşimleri araştırın. VM anlık görüntüleri genel durumu ve adresleri sabitler; anlık görüntüler olmadan, ayırma noktası meta verileri nesneleri çalıştırmalar arasında soyutlayabilir. Bu, önerilen bir genişletmedir; mevcut MAccConc kullanıcı alanı araçlarının bir özelliği değildir.<sup>[[17]](#references)</sup>

## <span class="translation-source-anchor" id="harness-introspection-find-shallow-fuzzers-early"></span>Düzeyli Fuzzer'ları Erken Bulmak için Harness İncelemesi

Bir kampanya durakladığında sorun genellikle mutatörde değil, **harness**'tadır. Fuzz hedefinizden statik olarak erişilebilen ancak dinamik olarak nadiren kapsanan veya hiç kapsanmayan işlevleri bulmak için **erişilebilirlik/kapsama incelemesini** kullanın. Bu işlevler genellikle üç sorundan birine işaret eder.<sup>[[12]](#references)</sup>

- Harness hedefe çok geç veya çok erken giriyor.
- Başlangıç korpusunda bir özellik ailesinin tamamı eksik.
- Hedefin, aşırı büyük ve “her şeyi yapan” tek bir harness yerine gerçekten **ikinci bir harness** 'e ihtiyacı var.

OSS-Fuzz / ClusterFuzz tarzı iş akışları kullanıyorsanız Fuzz Introspector, statik erişilebilirliği çalışma zamanı kapsamıyla karşılaştırabilir ve süre sınırlı bir çalıştırmadan veya herkese açık bir korpustan raporlar oluşturabilir.<sup>[[12]](#references)</sup>

```bash
python3 infra/helper.py introspector libdwarf --seconds=30
python3 infra/helper.py introspector libdwarf --public-corpora
```

Raporu kullanarak test edilmemiş bir ayrıştırıcı yolu için yeni bir harness eklemeye, belirli bir özellik için korpusu genişletmeye veya monolitik bir harness'i daha küçük giriş noktalarına bölmeye karar verin.

## <span class="translation-source-anchor" id="graph-first-fuzz-target-selection-and-mutation-triage"></span>Önce Graf Yaklaşımıyla Fuzz Hedefi Seçimi ve Mutasyon Triyajı

Elinizde zaten **statik analiz bulguları**, **mutasyon testi sağ kalanları** ve **kapsama raporları** varsa bunları birbirinden bağımsız listeler olarak triyaj etmeyin. Önce bir **çağrı grafiği** oluşturun, düğümlere **döngüsel karmaşıklık**, **giriş noktası/güvenilmeyen girdiye erişilebilirlik** ve harici bulgularla ilgili açıklamalar ekleyin, ardından grafikle ilgili sorular sorun.<sup>[[5]](#references)[[6]](#references)</sup>

- Karmaşıklığı yüksek hangi işlevlere güvenilmeyen girdilerden erişilebilir?
- Hangi mutasyon testi sağ kalanları, ayrıştırıcılardan/işleyicilerden güvenlik açısından kritik koda giden yollarda yer alıyor?
- Hangi işlevler, alışılmadık derecede geniş **etki alanına** sahip mimari darboğazlardır?

Bu yaklaşım genellikle tek başına "en düşük kapsama" ölçütünden daha iyi fuzz hedefleri ortaya çıkarır. **Yüksek karmaşıklığa** sahip ve **dışarıdan erişilebilirliği** doğrulanmış bir ayrıştırıcı/kod çözücü; kapsaması düşük olsa da saldırganın denetimindeki bir yoldan erişilemeyen, yalıtılmış bir dahili yardımcı işlevden daha güçlü bir harness adayıdır.

### <span class="translation-source-anchor" id="practical-triage-workflow"></span>Uygulamalı triyaj iş akışı

1. Kod tabanından bir **kod grafiği** oluşturun ve her işlev için karmaşıklık/dallanma ölçümlerini çıkarın.
2. Saldırganın denetimindeki girdileri kabul eden **giriş noktalarını** listeleyin: istek işleyicileri, kod çözücüler, içe aktarıcılar, protokol ayrıştırıcıları, CLI/dosya okuyucuları.
3. Erişilebilir saldırı yüzeyini ölü/dahili koddan ayırmak için bu giriş noktalarından aday işlevlere yönelik **yol sorguları** çalıştırın.
4. Şu özellikleri bir arada taşıyan düğümlere öncelik verin:
   - yüksek **döngüsel karmaşıklık**
   - **Güvenilmeyen girdilerden erişilebilirliğin** doğrulanmış olması
   - geniş **etki alanı** veya çok sayıda alt bağımlı
   - **SARIF** bulguları, denetim notları veya mutasyon testi sağ kalanları gibi destekleyici kanıtlar
5. Özellikle hex/Base64/IP/ileti kod çözücüleri gibi **ayrıştırıcılar/kodlayıcılar** olmak üzere, en yüksek puanlı düğümler için önce odaklı harness'ler yazın.

### <span class="translation-source-anchor" id="mutation-survivors-equivalent-vs-actionable"></span>Mutasyon testi sağ kalanları: eşdeğer mi, işleme değer mi?

Mutasyon testi çoğu zaman gürültülü bir sağ kalanlar listesi üretir. Her sağ kalanı bir güvenlik açığı olarak değerlendirmeden önce, grafiği kullanarak şu soruları sorun:

- Mutasyona uğratılan işleve, saldırganın denetimindeki bir giriş noktasından erişilebiliyor mu?
- Tüm çağrı yolları, mutasyona uğratılan denetimden daha güçlü değişmezlerle kısıtlanmış mı?
- Düğüm ölü kodda, yalnızca biçimlendirme yapan bir mantıkta mı, yoksa etkisi yüksek bir aritmetik/ayrıştırma yolunda mı yer alıyor?

Erişilemez kalan veya yapısal olarak kısıtlanmış sağ kalanlar genellikle **eşdeğer mutantlardır**. **erişilebilir** kalan ve **sınır koşullarına**, **taşma/elde yollarına** veya **güvenlik açısından kritik aritmetik/ayrıştırma işlemlerine** dokunan hayatta kalan girdiler şu kategorilere yükseltilmelidir:

- yeni fuzz test düzenekleri
- doğrudan özellik/değişmez testleri
- hedeflenmiş uç durum vektörleri

### <span class="translation-source-anchor" id="correlate-external-findings-onto-the-graph"></span>Harici bulguları graf üzerine eşleyin

SAST işlem hattınız **SARIF** dışa aktarıyorsa, bulguları **dosya + satır aralığına** göre graf düğümlerine yansıtın ve etki alanını genişletmek için grafı kullanın.<sup>[[6]](#references)</sup>

- işaretlenen işlevin **etki alanını** hesaplayın
- bulgunun bir giriş noktasından başlayan herhangi bir yol üzerinde olup olmadığını kontrol edin
- aynı darboğaz noktasında birleşen yakındaki bulguları kümelendirin

Bu yaklaşım, belirli bir işlev üzerinde fuzzing'e zaman ayırıp ayırmamaya karar verirken işe yarar: **erişilebilir**, **karmaşık** ve zaten **SAST bulguları** bulunan bir düğüm, saldırganın izleyebileceği bir yolu olmayan, yalnızca karmaşık bir düğümden genellikle daha iyi bir hedeftir.

Trailmark ile örnek iş akışı.<sup>[[6]](#references)</sup>

```bash
uv pip install trailmark
trailmark analyze --complexity 10 path/to/project
```

```python
from trailmark.query.api import QueryEngine

engine = QueryEngine.from_directory("path/to/project", language="c")
engine.preanalysis()
engine.complexity_hotspots(10)
engine.paths_between("handle_request", "parse_ipv6")
```

Önemli yöntem, kesişimdir: **karmaşıklık x maruziyet x etki**. Beklenen güvenlik değeri en yüksek fuzz hedeflerini seçmek için grafı kullanın; ardından düzeltme mutasyonlarından sağ çıkan girdilerle, test düzeneğinizin hangi sınırları ve değişmezleri zorlaması gerektiğini belirleyin.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="differential-fuzzing-of-cryptographic-key-encodings"></span>Kriptografik anahtar kodlamalarında diferansiyel fuzzing

Geçerli serileştirilmiş anahtarlardan veya standart test vektörlerinden başlayın. İçe aktarma ve işlem yollarına ulaşmak için gereken uzunluğu ve yapıyı bozmadan kodlanmış alanlarda mutasyon yapın, ardından aynı baytları bağımsız uygulamalara gönderin. Kabulü ve hataları karşılaştırın. Rastgeleleştirilmiş imzalar ve şifreli metinler için bayt bayt karşılaştırma değil, doğruluk oracle'ları gerekir: imzaları doğrulayın veya kapsülleme/kapsül açma gidiş dönüşünden elde edilen paylaşılan sırları karşılaştırın. Test vektörleri bilinen durumlara uygunluğu ortaya koyar; diferansiyel mutasyon ise bunların ötesindeki hatalı kodlamaları araştırır.<sup>[[23]](#references)[[26]](#references)</sup>

Bu anahtar biçimleri için biçime özgü oracle'lar kullanın:<sup>[[24]](#references)[[25]](#references)[[26]](#references)</sup>

- **ML-DSA genişletilmiş imzalama anahtarları:** anahtarın ayrıştırılabilir kalmasını sağlarken paketlenmiş `s1` veya `s2` katsayılarını `[-η, η]` aralığının dışına çıkarın. İçe aktarma veya imzalama işleminin anahtarı reddedip reddetmediğini ve ortaya çıkan imzaların doğrulanıp doğrulanmadığını kontrol edin. Yalnızca kabul farklılıkları standart ihlali sayılmaz; çünkü FIPS 204 ek özel anahtar kontrolleri zorunlu kılmaz. [Koşullu sızıntı mekanizmasına](../crypto/public-key/#malformed-ml-dsa-signing-keys-and-rejection-sampling-leakage) bakın.
- **ML-KEM anahtar çiftleri:** zorunlu kapsülleme anahtarı ve kapsül açma girdisi kontrollerini, içe aktarılan bir çift üzerindeki isteğe bağlı çift tutarlılığı kontrolünden (PCT) ayırın. Açık anahtarıyla kapsülleme, özel anahtarıyla kapsül açma işlemi yapın ve paylaşılan sırları karşılaştırın; anahtarların her biri girdi kontrollerini geçse bile uyuşmazlık şifreli iletişimi bozabilir. API'nin girdileri işlem sırasında mı yoksa ayrı bir çağrıyla mı doğruladığını kontrol edin; libcrux, `validate_public_key(pk)` ve `validate_private_key(sk, ct)` işlevlerini sunar; bunlar PCT'nin yerini tutmaz.
- **XMSS/XMSSMT ham anahtarları:** yalnızca bellekteki anahtarlarla yapılan işlemleri değil, parametre kümeleri genelinde serileştirilmiş **imzalama ve doğrulama** anahtarı gidiş-dönüşlerini de test edin. XMSS ve XMSSMT'nin ayrı dört baytlık OID ad alanları vardır; bu nedenle önce XMSS'yi deneyen yalnızca OID'ye dayalı bir ayrıştırıcı, çakışan bir XMSSMT anahtarını yanlış sınıflandırıp içe aktarmayı reddedebilir. Bildirilen RustCrypto ayrıştırıcısı, imza sahteciliğini değil, birlikte çalışabilirlik/kullanılabilirlik hatasını ortaya koyuyor.

## <span class="translation-source-anchor" id="go-fuzzing-with-gosentry-stronger-engine-typed-inputs-and-differential-checks"></span>gosentry ile Go fuzzing: daha güçlü motor, türlenmiş girdiler ve diferansiyel denetimler

Bir Go hedefinde zaten yerel bir `testing.F` test düzeneği varsa, aynı düzeneği [gosentry](https://github.com/trailofbits/gosentry) ile çalıştırmak pratik bir yükseltme yoludur. gosentry, `go test -fuzz` özelliğini koruyan, ancak arka ucu **LibAFL** ile değiştiren çatallanmış bir Go araç zinciridir.<sup>[[7]](#references)[[8]](#references)</sup>

```bash
./bin/go test -fuzz=FuzzHarness --focus-on-new-code=false --catch-races=true --catch-leaks=true
```

Bu, yerel Go fuzz aracı **zor karşılaştırmalarda**, **türlenmiş girdilerde** veya **ayrıştırıcı ağırlıklı biçimlerde** takılıp kaldığında işe yarar. Yöntem aynı kalır:

- Tohumlar için `f.Add(...)`, geri çağırım için de `f.Fuzz(...)` kullanmaya devam edin.
- Aynı test düzeneğini kullanın, ancak stok araç zinciri yerine gosentry'nin `go` ikilisiyle çalıştırın.
- Ortaya çıkan kampanyayı normal, kapsama güdümlü bir çalışma olarak ele alın; ancak LibAFL'ın zamanlamasını/mutasyonunu ve daha iyi çevresel algılayıcıları kullanın.

### <span class="translation-source-anchor" id="turn-silent-failures-into-fuzz-findings"></span>Sessiz hataları fuzz bulgularına dönüştürün

Go güvenlik değerlendirmelerinde yinelenen bir sorun, tehlikeli davranışların varsayılan olarak çoğu zaman **çökmemesidir** . gosentry ile çeşitli “kötü ama sessiz” durumları bulguya dönüştürebilirsiniz.<sup>[[7]](#references)[[8]](#references)</sup>

- Seçili günlükleme/hata yollarının çökme gibi davranmasını sağlamak için `--panic-on=pkg.Func,...` kullanın (aksi hâlde yalnızca günlüğe yazıp devam eden `log.Fatal` tarzı kod yolları için yararlıdır).
- Yeni keşfedilen kuyruk girdilerini Go yarış algılayıcısıyla yeniden çalıştırmak için `--catch-races=true` kullanın.
- Yeni kuyruk girdilerini `goleak` ile yeniden çalıştırmak ve goroutine sızıntılarında durmak için `--catch-leaks=true` kullanın.
- Zaman aşımı olarak kaybolmalarına izin vermek yerine **sonsuz döngüleri / çok yavaş girdileri** fuzz bulguları olarak ele almak için LibAFL'ın takılma yönetimini kullanın.
- Varsayılan olarak yerleşik aritmetik taşma denetimleri; ayrıca go-panikint tarzı enstrümantasyonla isteğe bağlı kesilme denetimleri.

Bu, güvenlik etkisinin bellek bozulmasından ziyade **panik oluşturmayan bir ayrıştırıcı hatası**, **eşzamanlılık hatası** veya yalnızca **DoS'a yol açan bir takılma** olduğu hedefler için özellikle değerlidir.

### <span class="translation-source-anchor" id="struct-aware-fuzzing-for-typed-go-apis"></span>Türlenmiş Go API'leri için yapı farkındalıklı fuzzing

Yerel Go fuzzing'i çoğunlukla `[]byte`, `string` ve sayılar gibi skaler türleri bekler. Test edilen kod türlenmiş nesneler tüketiyorsa, gosentry temel baytları değiştirmeye devam ederken doğrudan **bileşik değerleri** (yapılar, dilimler, diziler, işaretçiler) fuzz edebilir.<sup>[[7]](#references)[[8]](#references)</sup>

```go
type Input struct {
    Data []byte
    S    string
    N    int
}

func FuzzStructInput(f *testing.F) {
    f.Add(Input{Data: []byte("hello"), S: "world", N: 42})
    f.Fuzz(func(t *testing.T, in Input) {
        Process(in)
    })
}
```

Fuzzing için sahte bir tel biçimi oluşturmanın mantık hatalarını yalnızca test düzeneğine özgü ayrıştırma kodunun arkasında gizleyeceği durumlarda bunu kullanın. Diferansiyel veya dilbilgisi tabanlı kampanyalarda, test düzeneği girdisini tek bir `[]byte` ya da `string` olarak tutun ve bunun yerine geri çağırım içinde ayrıştırın.

### <span class="translation-source-anchor" id="grammar-based-fuzzing-for-parsers-and-protocol-inputs"></span>Ayrıştırıcılar ve protokol girdileri için dilbilgisi tabanlı fuzzing

Ayrıştırıcılar, biçimler ve girdi dilleri için gosentry, LibAFL üzerinde **Nautilus dilbilgisi fuzzing'i** çalıştırabilir. Dilbilgisi, üretim kurallarından oluşan bir JSON dizisidir ve test düzeneği genellikle tek bir `[]byte` veya `string` bağımsız değişkeni almalıdır.<sup>[[7]](#references)[[8]](#references)</sup>

```bash
./bin/go test -fuzz=FuzzGrammarJSON --use-grammar --grammar=./testdata/JSON.json --focus-on-new-code=false
```

Yöntem notları:

- Bayt düzeyindeki mutasyonlar çoğunlukla erken sözdizimi denetimlerinde eleniyorsa dilbilgisi kipini kullanın.
- Dilbilgisini, belirtimin tamamını modellemek yerine dilin/protokolün **güvenlikle ilgili alt kümesine** odaklayın.
- Tamsayı, uzunluk ve durum makinesi sınırlarını zorlamak için terminallerde/terminal olmayanlarda büyük sınır değerleri kullanın.
- Dilbilgisi modu girdileri dilbilgisine uygun tutar; ancak hedef yine de **baytları/dizeleri** alır, dolayısıyla ayrıştırma ve anlamsal denetimler hâlâ denetim altındaki kodda gerçekleşir.

### <span class="translation-source-anchor" id="differential-fuzzing-compare-implementations-not-just-crashes"></span>Diferansiyel fuzzing: yalnızca çökmeleri değil, uygulamaları karşılaştırın

Go ekosistemleri için güçlü bir yöntem, **dilbilgisi tabanlı diferansiyel fuzzing** uygulamaktır: yapılandırılmış, geçerli girdiler üretin ve bunları iki ayrıştırıcıya, istemciye veya durum geçişi motoruna verin.<sup>[[7]](#references)[[8]](#references)</sup>

```go
f.Fuzz(func(t *testing.T, data []byte) {
    gotA, errA := ParseA(data)
    gotB, errB := ParseB(data)
    if (errA == nil) != (errB == nil) {
        t.Fatalf("parser disagreement: A=%v B=%v", errA, errB)
    }
    _ = gotA
    _ = gotB
})
```

Aşağıdakileri bulgu olarak değerlendirin:

- bir uygulama paniğe yol açarken diğeri düzgün biçimde reddediyor
- girdinin kabul edilmesi/reddedilmesi konusunda uyumsuzluklar
- farklı ayrıştırma ağaçları veya çözümlenmiş nesneler
- durum geçişlerinde, nonce değerlerinde, bakiyelerde veya durum köklerinde farklılıklar

Bu yöntem, yalnızca çökme arayan fuzzing'in çoğu zaman gözden kaçırdığı **mutabakat uyumsuzluklarını**, **ayrıştırıcı belirsizliklerini** ve **belirtim ile uygulama arasındaki sapmaları** bulmanın pratik bir yoludur.

{{#ref}}
proof-assistant-formal-verification-security.md
{{#endref}}

### <span class="translation-source-anchor" id="reuse-the-campaign-corpus-for-coverage-reporting"></span>Kapsam raporlaması için kampanya derlemini yeniden kullanın

Bir kampanyadan sonra, ayrı bir derlemi elle dışa aktarmadan Go kapsam raporu oluşturmak için kaydedilmiş kuyruk derlemini yeniden oynatın.<sup>[[7]](#references)[[8]](#references)</sup>

```bash
./bin/go test -fuzz=FuzzHarness --generate-coverage .
```

gosentry'nin doğru önbelleğe alınmış kampanya durumunu bulabilmesi için komutu **aynı paketten** ve **aynı `-fuzz` hedefiyle** çalıştırın.

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [Mutasyonlu dilbilgisi fuzzing'i](https://projectzero.google/2026/03/mutational-grammar-fuzzing.html)
- [2] [Jackalope](https://github.com/googleprojectzero/Jackalope)
- [3] [AFL++ ile Derinlemesine Fuzzing](https://aflplus.plus/docs/fuzzing_in_depth/)
- [4] [AFLNet'ten Beş Yıl Sonra: Kapsama Güdümlü Protokol Fuzzing'i](https://arxiv.org/abs/2412.20324)
- [5] [Trailmark kodu grafiklere dönüştürüyor](https://blog.trailofbits.com/2026/04/23/trailmark-turns-code-into-graphs/)
- [6] [trailofbits/trailmark](https://github.com/trailofbits/trailmark)
- [7] [Go fuzzing araç setinin yarısından yoksundu. Bunu düzeltmek için araç zincirini çatalladık.](https://blog.trailofbits.com/2026/05/12/go-fuzzing-was-missing-half-the-toolkit.-we-forked-the-toolchain-to-fix-it./)
- [8] [trailofbits/gosentry](https://github.com/trailofbits/gosentry)
- [9] [SNPSFuzzer: Anlık Görüntülerle Durum Bilgili Ağ Protokolleri için Hızlı Bir Greybox Fuzzer](https://arxiv.org/abs/2202.03643)
- [10] [Dilbilgisi Yok, Sorun Yok: Sistem Çağrısı Tanımları Olmadan Linux Çekirdeğini Fuzzing'e Doğru](https://seclab.bu.edu/papers/FuzzNG-ndss2023.pdf)
- [11] [Snappy: Uyarlanabilir ve Değiştirilebilir Anlık Görüntülerle Verimli Fuzzing](https://project-theseus.nl/publication/2022/snappy/)
- [12] [Fuzz Introspector](https://google.github.io/oss-fuzz/advanced-topics/fuzz-introspector/)
- [13] [AFL++ LLVM enstrümantasyonu: yol ve çağıran kapsamı](https://github.com/AFLplusplus/AFLplusplus/blob/stable/instrumentation/README.llvm.md)
- [14] [Öngörülü Bağlama Duyarlı Fuzzing](https://www.ndss-symposium.org/ndss-paper/predictive-context-sensitive-fuzzing/)
- [15] [Android Ofansif Güvenlik Blogu - Binder Fuzz Testi](https://androidoffsec.withgoogle.com/posts/binder-fuzzing/)
- [16] [LKL Android Binder fuzzer'ı - derleme ve regresyon tohumu belgeleri](https://github.com/lkl/linux/blob/master/tools/lkl/fuzzers/binder/README.md)
- [17] [MAccConc: Kontrollü Bellek Erişimi Araya Girişimleriyle Linux Çekirdeği Yarış Koşullarını İnceleme](https://projectzero.google/2026/09/maccconc-race-condition.html)
- [18] [googleprojectzero/MAccConc](https://github.com/googleprojectzero/MAccConc)
- [19] [KCOV: fuzzing için kod kapsamı](https://docs.kernel.org/dev-tools/kcov.html)
- [20] [CFITSIO Genişletilmiş Dosya Adı Sözdizimi](https://heasarc.gsfc.nasa.gov/docs/software/fitsio/filters.html)
- [21] [Doyensec Güvenlik Duyurusu: CFITSIO 2025'in 4. Çeyreği](https://www.doyensec.com/resources/Doyensec_Advisory_CFITSIO_Q42025.pdf)
- [22] [CFITSIO Genişletilmiş Dosya Adı Sözdiziminin Fuzzing'i: 16 Bellek Güvenliği Açığı ve Codex Destekli Triage](https://blog.doyensec.com/2026/04/20/cfitsio-fuzzing.html)
- [23] [Kriptografi için diferansiyel fuzzing](https://blog.quarkslab.com/differential-fuzzing-for-cryptography.html)
- [24] [NIST FIPS 203: Modül Kafesine Dayalı Anahtar Kapsülleme Mekanizması Standardı](https://doi.org/10.6028/NIST.FIPS.203)
- [25] [XMSSMT OID ayrıştırma hatası - RustCrypto sorunu #1442](https://github.com/RustCrypto/signatures/issues/1442)
- [26] [Kuantum Sonrası Kriptografi Uygulamalarının Durumu](http://blog.quarkslab.com/state-of-post-quantum-cryptography-implementations.html)
- [27] [CVE-2026-9539'a Anlık Görüntüleme Yoluyla Ulaşmak](http://blog.quarkslab.com/snapshotting-our-way-to-cve-2026-9539.html)
- [28] [Quarkslab slirp_snapshots_stateful](https://github.com/quarkslab/slirp_snapshots_stateful)
- [29] [Project Zero - Fuzzer'lar ve Yapay Zekâ: JavaScript Motorlarında Fuzzilli ve BigSleep Karşılaştırması](https://projectzero.google/2026/10/fuzzing-v-AI.html)

{{#include ../banners/hacktricks-training.md}}
