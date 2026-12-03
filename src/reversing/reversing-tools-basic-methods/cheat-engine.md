# Cheat Engine

{{#include ../../banners/hacktricks-training.md}}

[**Cheat Engine**](https://www.cheatengine.org/downloads.php), çalışan bir oyunun belleğinde önemli değerlerin nerede saklandığını bulmak ve bunları değiştirmek için kullanışlı bir programdır.\
İndirip çalıştırdığınızda, aracı nasıl kullanacağınıza dair bir **eğitim** **sunulur** . Aracı nasıl kullanacağınızı öğrenmek istiyorsanız eğitimi tamamlamanız şiddetle önerilir.

## <span class="translation-source-anchor" id="what-are-you-searching"></span>Neyi arıyorsunuz?

![Cheat Engine - Neyi arıyorsunuz?: Neyi arıyorsunuz?](<../../images/image (762).png>)

Bu araç, bir programın belleğinde **bir değerin (genellikle bir sayının) nerede** **saklandığını** bulmak için çok kullanışlıdır.\
**Sayılar genellikle** **4 bayt** biçiminde saklanır; ancak bunları **double** veya **float** biçimlerinde de bulabilir ya da **sayı olmayan bir şey** aramak isteyebilirsiniz. Bu nedenle, neyi **aramak istediğinizi** **seçtiğinizden** emin olmanız gerekir:

![Cheat Engine - Neyi arıyorsunuz?: Sayılar genellikle 4 bayt biçiminde saklanır; ancak bunları double veya float biçimlerinde de bulabilir ya da sayı olmayan bir şey aramak isteyebilirsiniz...](<../../images/image (324).png>)

Ayrıca **farklı** **arama** türlerini de belirtebilirsiniz:

![Cheat Engine - Neyi arıyorsunuz?: Ayrıca farklı arama türleri de belirtebilirsiniz](<../../images/image (311).png>)

Belleği tararken **oyunu durdur** kutusunu da işaretleyebilirsiniz:

![Cheat Engine - Neyi arıyorsunuz?: Belleği tararken oyunu durdur kutusunu da işaretleyebilirsiniz](<../../images/image (1052).png>)

### <span class="translation-source-anchor" id="hotkeys"></span>Kısayol tuşları

_**Edit --> Settings --> Hotkeys**_ bölümünde, **oyunu** **durdurmak** gibi farklı amaçlar için farklı **kısayol tuşları** ayarlayabilirsiniz (bu, belleği taramak istediğinizde oldukça kullanışlıdır). Başka seçenekler de mevcuttur:

![Neyi arıyorsunuz? - Kısayol tuşları: Edit -- Settings -- Hotkeys bölümünde oyunu durdurmak gibi farklı amaçlar için farklı kısayol tuşları ayarlayabilirsiniz (bu, bir noktada belleği taramak istediğinizde oldukça kullanışlıdır)...](<../../images/image (864).png>)

## <span class="translation-source-anchor" id="modifying-the-value"></span>Değeri değiştirme

**Aradığınız** **değerin** nerede olduğunu **bulduktan** sonra (bununla ilgili daha fazla bilgi sonraki adımlarda), üzerine çift tıklayıp ardından değerine çift tıklayarak **değiştirebilirsiniz** :

![Kısayol tuşları - Değeri değiştirme: Aradığınız değerin nerede olduğunu bulduktan sonra (bununla ilgili daha fazla bilgi sonraki adımlarda), değere çift tıklayıp ardından değerine çift tıklayarak değiştirebilirsiniz...](<../../images/image (563).png>)

Son olarak, bellekteki değişikliği uygulamak için **onay kutusunu işaretleyin** :

![Kısayol tuşları - Değeri değiştirme: Son olarak, bellekteki değişikliği uygulamak için onay kutusunu işaretleyin](<../../images/image (385).png>)

Bellekteki **değişiklik** **belleğe** hemen **uygulanır** (oyun bu değeri yeniden kullanana kadar değerin **oyunda güncellenmeyeceğini** unutmayın).

## <span class="translation-source-anchor" id="searching-the-value"></span>Değeri arama

Yani, iyileştirmek istediğiniz önemli bir değer (kullanıcınızın hayatı gibi) olduğunu ve bu değeri bellekte aradığınızı varsayalım)

### <span class="translation-source-anchor" id="through-a-known-change"></span>Bilinen bir değişiklikle

100 değerini aradığınızı varsayalım; bu değeri aramak için **bir tarama yapın** ve birçok eşleşme bulursunuz:

![Değeri arama - Bilinen bir değişiklikle: 100 değerini aradığınızı varsayalım; bu değeri aramak için bir tarama yapın ve birçok eşleşme bulursunuz](<../../images/image (108).png>)

Ardından, **değerin değişmesini** sağlayacak bir şey yapın, oyunu **durdurun** ve **yeni bir** **tarama yapın**:

![Değeri arama - Bilinen bir değişiklikle: Ardından, değerin değişmesini sağlayacak bir şey yapın, oyunu durdurun ve yeni bir tarama yapın](<../../images/image (684).png>)

Cheat Engine, **100'den yeni değere geçen** **değerleri** arar. Tebrikler, aradığınız değerin **adresini** **buldunuz** ; artık bu adresi değiştirebilirsiniz.\
_Hâlâ birden fazla değer varsa, değeri tekrar değiştirecek bir şey yapın ve adresleri filtrelemek için bir kez daha "yeni tarama" gerçekleştirin._

### <span class="translation-source-anchor" id="unknown-value-known-change"></span>Bilinmeyen Değer, bilinen değişiklik

**Değeri bilmiyorsanız** ancak **nasıl değişeceğini** (hatta değişimin değerini bile) biliyorsanız, aradığınız sayıyı bulabilirsiniz.

Öyleyse, önce "**Başlangıç değeri bilinmiyor**" türünde bir tarama yapın:

![Bilinen bir değişiklikle - Bilinmeyen Değer, bilinen değişiklik: Öyleyse, önce " Başlangıç değeri bilinmiyor " türünde bir tarama yapın](<../../images/image (890).png>)

Ardından, değerin değişmesini sağlayın, **değerin** **nasıl** **değiştiğini** belirtin (benim durumumda 1 azaldı) ve **yeni bir tarama yapın**:

![Bilinen bir değişiklikle - Bilinmeyen Değer, bilinen değişiklik: Ardından, değerin değişmesini sağlayın, değerin nasıl değiştiğini belirtin (benim durumumda 1 azaldı) ve yeni bir tarama yapın](<../../images/image (371).png>)

**Seçilen şekilde değiştirilmiş tüm değerler** gösterilir:

![Bilinen bir değişiklikle - Bilinmeyen Değer, bilinen değişiklik: Seçilen şekilde değiştirilmiş tüm değerler gösterilir](<../../images/image (569).png>)

Değerinizi bulduğunuzda, onu değiştirebilirsiniz.

Unutmayın, **pek çok olası değişiklik** vardır ve sonuçları filtrelemek için bu **adımları istediğiniz kadar** uygulayabilirsiniz:

![Bilinen bir değişiklikle - Bilinmeyen Değer, bilinen değişiklik: Unutmayın, pek çok olası değişiklik vardır ve sonuçları filtrelemek için bu adımları istediğiniz kadar uygulayabilirsiniz](<../../images/image (574).png>)

### <span class="translation-source-anchor" id="random-memory-address---finding-the-code"></span>Rastgele Bellek Adresi - Kodu bulma

Şimdiye kadar bir değerin saklandığı adresi bulmayı öğrendik, ancak **oyunun farklı çalıştırmalarında bu adresin belleğin farklı yerlerinde bulunması** çok olası. Öyleyse, bu adresi her zaman nasıl bulabileceğimizi öğrenelim.

Bahsedilen yöntemlerden bazılarını kullanarak, oyununuzun önemli değeri şu anda sakladığı adresi bulun. Ardından (isterseniz oyunu durdurduktan sonra) bulunan **adrese** **sağ tıklayın** ve "**Bu adrese neyin eriştiğini bul**" veya "**Bu adrese neyin yazdığını bul**" seçeneğini belirleyin:

![Bilinmeyen Değer, bilinen değişiklik - Rastgele Bellek Adresi - Kodu bulma: Bahsedilen yöntemlerden bazılarını kullanarak, oyununuzun önemli değeri şu anda sakladığı adresi bulun. Ardından...](<../../images/image (1067).png>)

**İlk seçenek** , hangi **kod** **bölümlerinin** bu **adresi** **kullandığını** öğrenmek için yararlıdır (bu, örneğin **oyun kodunu nerede değiştirebileceğinizi öğrenmek** gibi başka konularda da işe yarar).\
**İkinci seçenek** daha **özeldir** ve bu durumda **bu değerin nereden yazıldığını** öğrenmek istediğimiz için daha faydalı olacaktır.

Bu seçeneklerden birini seçtiğinizde **hata ayıklayıcı** programa **bağlanır** ve yeni bir **boş pencere** açılır. Şimdi **oyunu** **oynatın** ve oyunu yeniden başlatmadan bu **değeri** **değiştirin** . **Değeri** **değiştiren** **adresler** şimdi **pencerede** **listelenmelidir** :

![Bilinmeyen Değer, bilinen değişiklik - Rastgele Bellek Adresi - Kodu bulma: Bu seçeneklerden birini seçtiğinizde hata ayıklayıcı programa bağlanır ve yeni bir boş pencere açılır...](<../../images/image (91).png>)

Artık değeri değiştiren adresi bulduğunuza göre, **kodu istediğiniz gibi değiştirebilirsiniz** (Cheat Engine, kodu NOP'larla çok hızlı değiştirmenize olanak tanır):

![Bilinmeyen Değer, bilinen değişiklik - Rastgele Bellek Adresi - Kodu bulma: Artık değeri değiştiren adresi bulduğunuza göre, kodu istediğiniz gibi değiştirebilirsiniz (Cheat Engine...](<../../images/image (1057).png>)

Böylece kodu, sayınızı etkilemeyecek ya da her zaman olumlu yönde etkileyecek şekilde değiştirebilirsiniz.

### <span class="translation-source-anchor" id="random-memory-address---finding-the-pointer"></span>Rastgele Bellek Adresi - İşaretçiyi bulma

Önceki adımları izleyerek ilgilendiğiniz değerin nerede olduğunu bulun. Ardından, "**Bu adrese neyin yazdığını bul**" seçeneğini kullanarak bu değeri hangi adresin yazdığını bulun ve ayrıştırma görünümünü açmak için üzerine çift tıklayın:

![Rastgele Bellek Adresi - Kodu bulma - Rastgele Bellek Adresi - İşaretçiyi bulma: Önceki adımları izleyerek ilgilendiğiniz değerin nerede olduğunu bulun. Ardından, "Bu adrese neyin yazdığını bul..." seçeneğini kullanın](<../../images/image (1039).png>)

Ardından, "\[]" arasındaki onaltılık değeri **arayarak** yeni bir tarama yapın (bu durumda $edx'in değeri):

![Rastgele Bellek Adresi - Kodu bulma - Rastgele Bellek Adresi - İşaretçiyi bulma: Ardından, " ()" arasındaki onaltılık değeri arayarak yeni bir tarama yapın (bu durumda $edx'in değeri)](<../../images/image (994).png>)

(_Birden fazla sonuç çıkarsa genellikle en küçük adrese sahip olanı seçmeniz gerekir_)\
Şimdi, ilgilendiğimiz değeri değiştirecek işaretçiyi b**ulduk**.

"**Adresi Elle Ekle**" seçeneğine tıklayın:

![Rastgele Bellek Adresi - Kodu bulma - Rastgele Bellek Adresi - İşaretçiyi bulma: "Adresi Elle Ekle" seçeneğine tıklayın](<../../images/image (990).png>)

Şimdi "Pointer" onay kutusuna tıklayın ve bulunan adresi metin kutusuna ekleyin (bu örnekte, önceki görselde bulunan adres "Tutorial-i386.exe"+2426B0 idi):

![Rastgele Bellek Adresi - Kodu bulma - Rastgele Bellek Adresi - İşaretçiyi bulma: Şimdi "Pointer" onay kutusuna tıklayın ve bulunan adresi metin kutusuna ekleyin (bu örnekte,...](<../../images/image (392).png>)

(İlk "Address" alanının, girdiğiniz işaretçi adresinden otomatik olarak doldurulduğuna dikkat edin.)

Tamam'a tıklayın; yeni bir işaretçi oluşturulacaktır:

![Rastgele Bellek Adresi - Kodu bulma - Rastgele Bellek Adresi - İşaretçiyi bulma: Tamam'a tıklayın; yeni bir işaretçi oluşturulacaktır](<../../images/image (308).png>)

Artık bu değeri her değiştirdiğinizde, değerin bulunduğu bellek adresi farklı olsa bile **önemli değeri değiştirirsiniz.**

### <span class="translation-source-anchor" id="code-injection"></span>Kod Enjeksiyonu

Kod enjeksiyonu, hedef sürece bir kod parçası enjekte edip kodun yürütülmesini kendi yazdığınız koddan geçecek şekilde yeniden yönlendirme tekniğidir (örneğin, can puanlarınızı azaltmak yerine artırmak).

Öyleyse oyuncunuzun canını 1 azaltan adresi bulduğunuzu varsayalım:

![Rastgele Bellek Adresi - İşaretçiyi bulma - Kod Enjeksiyonu: Öyleyse oyuncunuzun canını 1 azaltan adresi bulduğunuzu varsayalım](<../../images/image (203).png>)

**Makine diline çevrilmiş kodu** görmek için Disassembler'ı Göster'e tıklayın.\
Ardından Auto Assemble penceresini açmak için **CTRL+a** tuşlarına basın ve _**Template --> Code Injection**_ seçeneğini belirleyin

![Rastgele Bellek Adresi - İşaretçiyi bulma - Kod Enjeksiyonu: Ardından Auto Assemble penceresini açmak için CTRL+a tuşlarına basın ve Template -- Code Injection seçeneğini belirleyin](<../../images/image (902).png>)

**Değiştirmek istediğiniz talimatın adresini** girin (bu alan genellikle otomatik doldurulur):

![Rastgele Bellek Adresi - İşaretçiyi bulma - Kod Enjeksiyonu: Değiştirmek istediğiniz talimatın adresini girin (bu alan genellikle otomatik doldurulur)](<../../images/image (744).png>)

Bir şablon oluşturulur:

![Rastgele Bellek Adresi - İşaretçiyi bulma - Kod Enjeksiyonu: Bir şablon oluşturulur](<../../images/image (944).png>)

Yeni assembly kodunuzu "**newmem**" bölümüne ekleyin. Orijinal kodun çalıştırılmasını istemiyorsanız "**originalcode**" bölümünden kaldırın. Bu örnekte enjekte edilen kod, 1 çıkarmak yerine 2 puan ekleyecek:

![Rastgele Bellek Adresi - İşaretçiyi bulma - Kod Enjeksiyonu: Yeni assembly kodunuzu " newmem " bölümüne ekleyin. Orijinal kodun çalıştırılmasını istemiyorsanız " originalcode " bölümünden kaldırın. Bu örnekte enjekte edilen kod 1 çıkarmak yerine 2...](<../../images/image (521).png>)

**Yürüt'e tıklayın ve diğer adımları tamamlayın; kodunuz programa enjekte edilerek işlevin davranışı değiştirilmelidir!**

## <span class="translation-source-anchor" id="relocation-safe-code-injection-with-aob-signatures"></span>AOB imzalarıyla yer değiştirmeye dayanıklı kod enjeksiyonu

`game.exe+123456` adresine kanca ekleyen bir komut dosyası, ASLR'den veya bir yazılım güncellemesinden sonra çalışmayabilir. **Bayt Dizisi (AOB) imzası** bunun yerine talimatı çevresindeki makine kodunu kullanarak bulur. Aramayı tek bir modülle sınırlamak için `aobscanmodule` kullanın. İmzanın yalnızca bir eşleşme döndürecek kadar uzun olduğundan emin olun. Yer değiştirme baytlarını, adresleri ve değişebilecek diğer baytları joker karakter olarak belirtin. Geri yüklemeniz gereken talimatın tamamını joker karakter olarak belirtmeyin.<sup>[[4]](#references)</sup>

Memory View'da talimatı seçin ve **Tools → Auto Assemble → Template → AOB Injection** yolunu izleyin. Oluşturulan `[DISABLE]` bloğu önemlidir. Üzerine yazılan her baytı geri yüklemeli ve ayrılan belleği serbest bırakmalıdır.<sup>[[4]](#references)</sup>

<details>
<summary>Minimal x64 AOB enjeksiyon iskeleti</summary>

```asm
[ENABLE]
aobscanmodule(INJECT,game.exe,F3 0F 11 83 A0 00 00 00 48 8B)
alloc(newmem,1024,INJECT)
label(return)
registersymbol(INJECT)
newmem:
  movss [rbx+000000A0],xmm0
  jmp return
INJECT:
  jmp newmem
  nop
  nop
  nop
return:
[DISABLE]
INJECT:
  db F3 0F 11 83 A0 00 00 00
unregistersymbol(INJECT)
dealloc(newmem)
```

</details>

Komut dosyasını etkinleştirmeden önce şunları doğrulayın:

1. AOB, **tek** bir adres döndürüyor olmalı. Birden fazla adres döndürüyorsa her iki tarafa da kararlı talimatlar ekleyin.
2. Atlama, talimatların tamamını değiştirir. Bir talimatı asla bölmeyin.
3. Ayrılan bellek bölgesine oluşturulan atlama komutuyla erişilebilir. x64'te uzak bir bellek ayırma işlemi 14 baytlık bir atlama komutu gerektirebilir.
4. Enjekte edilen kod, özgün işlevin beklediği yazmaçları, bayrakları ve yığın hizalamasını korur.
5. Devre dışı bırakma bloğu, özgün baytları tam olarak geri yükler. Tabloyu kaydetmeden önce etkinleştirme ve devre dışı bırakma işlemlerini birkaç kez test edin.

## <span class="translation-source-anchor" id="reliable-pointer-workflow"></span>Güvenilir işaretçi iş akışı

Bir çalıştırmada bulunan işaretçi yalnızca bir adaydır. Birkaç yeni çalıştırmada işaretçi haritaları oluşturun ve hepsine göre yeniden tarama yapın. ASLR ve yığın bellek ayırmalarının değişmesi için her yakalama arasında hedefi yeniden başlatın. Temeli bir modül veya başka bir kararlı simge olan yolları tercih edin. Yalnızca tek bir kayıt, bölüm veya nesne örneğinde çalışan yolları eleyin.

**İşaretçi belirli ofsetlerle bitmeli** filtresi ve sapma seçeneği, yakındaki bir alan yapılar arasında değiştiğinde yararlı yolları koruyabilir. 7.5 sürümünde bu sapma denetimi de eklendi. Bu bir filtredir; işaretçi zincirinin kararlı olduğunun kanıtı değildir.<sup>[[1]](#references)</sup>

Bir yapı işaretçi taramasını engelleyecek kadar sık yer değiştiriyorsa, yapıya erişen talimatı kancalayın. Canlı nesne işaretçisini bir yazmaçtan ayrılmış bir simgeye alın. Bu yöntem, varlık listeleri ve yönetilen nesneler için çoğu zaman daha güvenilirdir.

## <span class="translation-source-anchor" id="tracing-code-instead-of-scanning-values"></span>Değerleri taramak yerine kodu izleme

Değer doğrudan değiştirildiğinde **Bu adrese ne yazdığını bul** seçeneğini kullanın. Sahip nesneyi bulmanız gerektiğinde veya yazma işlemi kopyalanmış veriler üzerinden gerçekleştiğinde **Bu adrese neyin eriştiğini bul** seçeneğini kullanın. Hedefte yalnızca tek bir eylemi tetikleyin. Ardından isabet sayısını ve yazmaç durumunu karşılaştırın.

**Ultimap 2** , desteklenen Intel işlemcilerde Intel Processor Trace'i kullanır. Her talimatı adım adım yürütmeye kıyasla daha az kesintiyle yürütülen denetim akışını kaydeder. İlgilendiğiniz eylem sırasında yürütülen kodu filtreleyin ve boşta yakalama sırasında da yürütülen kodu kaldırın. Intel PT bir gizlenme özelliği değildir. Hedef, izlemeyi, zamanlama değişikliklerini veya Cheat Engine'in kendisini hâlâ tespit edebilir.<sup>[[1]](#references)</sup>

Cheat Engine 7.5, Windows'un sağladığı Intel PT arayüzünü de ekledi. DBVM destekli eski Ultimap modu ile Intel PT modunun donanım ve işletim sistemi gereksinimleri farklıdır. DBVM'yi destekleyen bir işlemcinin Intel PT'yi de desteklediğini varsaymayın.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="debugger-and-breakpoint-selection"></span>Hata ayıklayıcı ve kesme noktası seçimi

İşe yarayan en az müdahaleci hata ayıklayıcıyı seçin:

- **Windows hata ayıklayıcısı** basittir ancak normal hata ayıklama olayları oluşturur. Hata ayıklama önleme denetimleri bunu tespit edebilir.
- **VEH hata ayıklayıcısı** , kesme noktalarını vektörlenmiş bir özel durum işleyicisi aracılığıyla yönetir. Bazı temel hata ayıklayıcı denetimlerini atlatır, ancak görünmez değildir.
- **Donanım kesme noktaları** talimat baytlarını yamalamaz, ancak x86/x64'te yalnızca sınırlı sayıda hata ayıklama yazmaç yuvası bulunur.
- **Yazılım kesme noktaları** bir baytı `INT3` ile değiştirir. Kolayca tespit edilebilirler ve bütünlük denetimleriyle çakışabilirler.
- **DBVM hata ayıklayıcısı** bazı işlemleri konuk işletim sisteminin alt katmanına taşır. Çok daha yüksek ayrıcalıklara sahiptir ve yanlış yapılandırılırsa ana makineyi çökertebilir.

Cheat Engine 7.5, normal bir göreli atlama için yeterli yer olmadığında istisna işleyicisine ve `INT3`'e dayalı tek baytlık bir atlama kullanabilir. Bunu bir yazılım kesme noktası gibi değerlendirin. İstisna akışını doğrulayın ve kurcalama önleme denetimlerini atlattığını varsaymayın.<sup>[[1]](#references)</sup>

DBVM bir hipervizördür; genel amaçlı bir görünmezlik anahtarı değildir. Yalnızca geçici bir laboratuvar ortamında kullanın. Denetim arayüzünü güvenilmeyen koda açmayın. Çekirdek düzeyindeki hile önleme ve uç nokta ürünleri sürücüyü, hipervizör durumunu veya değiştirilmiş belleği yine de algılayabilir.

## <span class="translation-source-anchor" id="managed-runtimes-and-recent-7677-features"></span>Yönetilen çalışma zamanları ve 7.6/7.7 sürümlerindeki yeni özellikler

Mono, IL2CPP, .NET ve Java hedeflerinde, kullanılabiliyorsa gelişigüzel taramalar yerine çalışma zamanı meta verilerini tercih edin. **Mono → Mono özelliklerini etkinleştir** seçeneğini veya ilgili çalışma zamanı bilgileri penceresini açın. Önce sınıfı, alanı veya yöntemi bulun. Ardından, yönetilen yöntem JIT ile derlendiğinde yerel kod çözümlemesini kullanın.

7.6 serisi, yalnızca yürütülebilir bellek imzaları için `AOBSCANEX`'i, bir `gdbserver` hata ayıklayıcı arayüzünü, Java meta verisi incelemesini, daha hızlı IL2CPP numaralandırmasını ve ARM bellek etiketlemesinde kullanılan üst işaretçi baytını yok sayan bir işaretçi tarama seçeneğini ekledi. 7.7 serisi yerel Linux derlemelerini, `HOOK`/`UNHOOK`'u, `aobscanfunction`'ı, daha iyi genel Mono yöntemi aramasını, geliştirilmiş PDB yapı desteğini ve temel Unreal Engine yapı çözümlemesini ekledi.<sup>[[3]](#references)</sup>

Bu eklemeler kullanışlı bir iş akışı sağlar:

1. Meta verilerden yönetilen bir yöntemi veya statik alanı bulun.
2. Bu yöntem için üretilen yerel kodun izini sürün veya kodunu çözümleyin.
3. Kararlı bir yürütülebilir imzayı bulmak için `AOBSCANEX` veya `aobscanfunction` kullanın.
4. Geri alınabilir bir kanca oluşturun. Özgün talimatları koruyun ve devre dışı bırakma yolunu doğrulayın.
5. Her hedef güncellemesinden sonra imzayı yeniden kontrol edin. Eşleşmenin başarılı olması, çevresindeki mantığın hâlâ aynı anlama geldiğini garanti etmez.

## <span class="translation-source-anchor" id="remote-targets-with-ceserver"></span>`ceserver` ile uzak hedefler

`ceserver`, Cheat Engine GUI'sine işlem numaralandırma, belleğe erişim ve hata ayıklama olanağı sağlar. Resmî derlemeler Linux ve Android'i destekler. Hedefte uygun mimariyi çalıştırın ve **Ağ** sekmesinden bağlanın. Android'de varsayılan bağlantı noktasını yönlendirmek, bu bağlantı noktasının ağda dışarıya açılmasını önler:<sup>[[3]](#references)</sup>

```bash
adb push ceserver_arm64 /data/local/tmp/ceserver
adb shell 'su -c "chmod 700 /data/local/tmp/ceserver && /data/local/tmp/ceserver"'
adb forward tcp:52736 tcp:52736
```

Üçüncü taraf `frida-ceserver` köprüsü, iOS hedefleri için Cheat Engine uyumlu bir arayüz sağlayabilir. Bu, resmî `ceserver` değildir ve desteklediği işlemler farklılık gösterebilir.<sup>[[2]](#references)</sup>

Protokolün hata ayıklayıcı düzeyinde erişim sağladığını varsayın. Yalnızca geri döngü arayüzüne bağlayın veya SSH/ADB tünelinin arkasına yerleştirin. TCP 52736'yı asla güvenilmeyen bir ağa açmayın. Oturum sona erdiğinde sunucuyu durdurun.

## <span class="translation-source-anchor" id="operational-safety"></span>Kullanım güvenliği

Yalnızca sahibi olduğunuz veya test etme yetkinizin bulunduğu yazılımlara bağlanın. Çevrimiçi bir oyunun ya da üretim ortamındaki bir uç noktanın yanında Cheat Engine çalıştırmayın. Belleğe yazma, kod enjekte etme, sürücüler ve DBVM hedefin çökmesine veya bozulmasına yol açabilir.<sup>[[3]](#references)</sup>

Derlemeleri resmî siteden indirin veya yayımlanmış kaynak kodunu derleyin. Güvenlik ürünleri, bellek düzenleyicileri, hata ayıklayıcıları ve bunların sürücülerini sıklıkla hile araçları olarak sınıflandırır. Ana makinenin korumasını genel olarak devre dışı bırakmayın. Özel bir sanal makine veya laboratuvar ana makinesi kullanın ve çalıştırmadan önce dosyanın doğruluğunu kontrol edin.<sup>[[3]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [Cheat Engine 7.5 sürüm notları](https://github.com/cheat-engine/cheat-engine/releases/tag/7.5)
- [2] [Uzak hedefler için frida-ceserver köprüsü](https://github.com/gmh5225/frida-ceserver)
- [3] [Cheat Engine resmi sürüm haberleri](https://www.cheatengine.org/)
- [4] [Cheat Engine Wiki: Auto Assembler AOB'leri](https://wiki.cheatengine.org/index.php?title=Tutorials:AOBs)
{{#include ../../banners/hacktricks-training.md}}
