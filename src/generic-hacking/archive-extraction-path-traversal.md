# <span class="translation-source-anchor" id="archive-extraction-path-traversal-zip-slip"></span>Arşiv Açma Yol Geçişi ("Zip-Slip")

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>Genel bakış

Birçok arşiv biçimi (ZIP, RAR, TAR, 7-ZIP vb.), her girdinin kendi **iç yolunu** taşımasına izin verir. Bir arşiv açma aracı bu yolu sorgulamadan kullandığında, `..` veya **mutlak yol** (ör. `C:\Windows\System32\`) içeren hazırlanmış bir dosya adı, kullanıcının seçtiği dizinin dışına yazılır.  
Bu güvenlik açığı sınıfı yaygın olarak *Zip-Slip* veya **arşiv açma yol geçişi** olarak bilinir.<sup>[[6]](#references)</sup>

Sonuçlar, rastgele dosyaların üzerine yazılmasından, yükün Windows *Başlangıç* klasörü gibi bir **otomatik çalıştırma** konumuna bırakılmasıyla doğrudan **uzaktan kod yürütmeye (RCE)** kadar uzanabilir.

## <span class="translation-source-anchor" id="root-cause"></span>Kök Neden

1. Saldırgan, bir veya daha fazla dosya başlığında şu öğelerin bulunduğu bir arşiv oluşturur:
   * Göreli yol geçiş dizileri (`..\..\..\Users\\victim\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\payload.exe`)
   * Mutlak yollar (`C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\StartUp\\payload.exe`)
   * Ya da hedef dizinin dışına çözümlenen hazırlanmış **sembolik bağlantılar** (*nix* sistemlerinde ZIP/TAR arşivlerinde yaygındır). 
2. Kurban, arşivi gömülü yola güvenen (veya sembolik bağlantıları izleyen), yolu temizlemeyen ya da açma işlemini seçilen dizinin altında zorunlu kılmayan güvenlik açığı bulunan bir araçla açar.
3. Dosya, saldırganın denetimindeki konuma yazılır ve sistem veya kullanıcı bu yolu bir sonraki kez tetiklediğinde yürütülür/yüklenir.

### <span class="translation-source-anchor" id="net-pathcombine--ziparchive-traversal"></span>.NET `Path.Combine` + `ZipArchive` yol geçişi

Yaygın bir .NET karşıt örüntüsü, hedeflenen konumu **kullanıcı denetimindeki** `ZipArchiveEntry.FullName` ile birleştirip yolu normalleştirmeden açmaktır:<sup>[[4]](#references)[[8]](#references)</sup>

```csharp
using (var zip = ZipFile.OpenRead(zipPath))
{
    foreach (var entry in zip.Entries)
    {
        var dest = Path.Combine(@"C:\samples\queue\", entry.FullName); // drops base if FullName is absolute
        entry.ExtractToFile(dest);
    }
}
```

- `entry.FullName` `..\\` ile başlıyorsa üst dizinlere geçer; **mutlak yol** ise sol taraftaki bileşen tamamen atılır ve açma işleminin bağlamında **rastgele bir dosyaya yazma** imkânı doğar.
- Zamanlanmış bir tarayıcının izlediği yan yana bir `app` dizinine yazan kavram kanıtlama arşivi:

```python
import zipfile
with zipfile.ZipFile("slip.zip", "w") as z:
    z.writestr("../app/0xdf.txt", "ABCD")
```

Bu ZIP'in izlenen gelen kutusuna bırakılması `C:\samples\app\0xdf.txt` dosyasının oluşturulmasıyla sonuçlanır; bu, `C:\samples\queue\` dışına yol geçişini kanıtlar ve sonraki aşamalarda kullanılabilecek yöntemleri (ör. DLL ele geçirme) mümkün kılar.

### <span class="translation-source-anchor" id="user-controlled-extraction-root"></span>Kullanıcı denetimindeki açma kök dizini

Yalnızca arşiv üyelerinin adlarını değil, **arşiv açıcıya geçirilen dizini** de test edin. Uygulama bu dizini bir başlıktan, proje adından veya başka bir istek alanından türetebilir. `../../../../app/module` gibi bir değer, arşiv açıcı herhangi bir üyeyi işlemeden önce açma kök dizinini yükleme alanının dışına taşıyabilir. Bu durumda yalnızca güvenli temel ad `api.py` içeren bir arşiv bile uygulama kodunun üzerine yazabilir.<sup>[[14]](#references)[[15]](#references)</sup>

```python
# Vulnerable pattern: the ZIP entries themselves need no ../ components.
extract_root = os.path.join(site_root, "public", "files", user_title)
archive.extractall(extract_root)
```

Bu, klasik Zip-Slip'ten ayrı bir kapsama sınırıdır. Hem çözümlenen açma kök dizinini hem de çözümlenen her üye yolunu doğrulayın. Kök denetimi, dize öneki yerine yol bileşenlerini kullanabilir:<sup>[[14]](#references)</sup>

```python
base = Path(site_root, "public", "files").resolve()
dest = (base / user_title).resolve()
if not dest.is_relative_to(base):
    raise ValueError("extraction root escapes its base")
```

Güvenli bir test için, tek bir kanarya dosyası içeren geçerli bir arşiv yükleyin ve çıkarma dizinini seçebilecek her alana dizin geçişi dizileri yerleştirin. Hem hedeflenen dizini hem de kullan-at bir dış yolu izleyin. Hedef, içe aktarılmış bir modüle ulaşabiliyorsa üzerine yazılması, çalışanlar yeniden yüklendiğinde kod yürütülmesine yol açabilir; bu yeniden yükleme sırasında HTTP 500 hatası veya bağlantının sıfırlanması, yazma işleminin başarısız olduğunu kanıtlamaz.<sup>[[14]](#references)[[15]](#references)</sup> Ayrıca daha kapsamlı [dosya yükleme metodolojisine](../pentesting-web/file-upload/) bakın.

## <span class="translation-source-anchor" id="advanced-archive-breakout-primitives"></span>Gelişmiş Arşivden Kaçış Teknikleri

Çıkarmayı, birbirinden bağımsız dosya adı denetimleri olarak değil, bir dosya sistemi değişiklikleri dizisi olarak ele alın. Ayrıştırıldığında güvenli olan bir girdi, önceki bir üye bağlantı oluşturduktan veya değiştirdikten sonra güvensiz hâle gelebilir; aynı sorun, bir çıkarıcının bir dizini güvenli olarak önbelleğe alıp daha sonra türünü değiştirmesiyle de ortaya çıkar.<sup>[[11]](#references)</sup>

### <span class="translation-source-anchor" id="link-pivots-and-entry-collisions"></span>Bağlantı yönlendirmeleri ve girdi çakışmaları

* **Sembolik bağlantı üzerinden yazma**: `pivot -> /tmp` oluşturun, ardından normal bir üyeyi `pivot/PWNED.txt` olarak çıkarın. Çıkarıcı ikinci üyeyi işlerken ilk üyeyi izlerse, ikinci adında `..` olmadan yazma hedef dışına taşar.
* **Dizin önbelleği/TOCTOU çakışması**: `d/sub/` dizinini ekleyin, `d/sub` öğesini `/tmp` hedefine giden bir sembolik bağlantıyla değiştirin, ardından `d/sub/PWNED.txt` öğesini ekleyin. Bu yöntem, dizini bir kez doğrulayan veya önbelleğe alan ve son yazma işleminden önce yeniden denetlemeyen çıkarıcıları hedefler.
* **Sabit bağlantı üzerinden okuma/yazma**: TAR ve RAR sabit bağlantıları temsil edebilir. Mevcut bir ana bilgisayar dosyasına verilen sabit bağlantı, çıkarılan adı daha sonra başka bir bileşen sunarsa dosyanın içeriğini açığa çıkarabilir; çakışan normal bir girdi ise bağlantılı inode'un üzerine yazabilir. Bu durum, aynı dosya sistemi ve işletim sisteminin sabit bağlantı izin kurallarıyla sınırlıdır.
* **Önceden var olan veya arşivler arası yönlendirme**: boş olmayan bir hedefle yeniden deneyin. Her arşiv durum bilgisi tutmayan bir başlık adı denetimini geçse bile, bir arşiv bağlantı yerleştirebilir ve sonraki bir çıkarma işlemi bu bağlantı üzerinden yazabilir.<sup>[[11]](#references)</sup>

### <span class="translation-source-anchor" id="filesystem-equivalence-collisions"></span>Dosya sistemi eşdeğerliği çakışmaları

Adları, onları alacak dosya sisteminin anlam kurallarına göre karşılaştırın. Yararlı karşılaştırma örnekleri arasında büyük/küçük harfe duyarsız dosya sistemlerinde `LINK` ile `link`, NFC ile NFD Unicode yazımları, `ﬁle` ile `file` gibi uyumluluk açısından eşdeğer adlar, bir yolu dizinden sembolik bağlantıya dönüştüren yinelenen üyeler, ve yalnızca Windows'ta ayırıcı olarak yorumlanan ters eğik çizgiler bulunur. NTFS'de ADS içeren adları da test edin. Bu örnekler, doğrulayıcının iki yol gördüğü hâlde dosya sisteminin tek bir yolu çözümlemesine neden olabilir.<sup>[[5]](#references)[[11]](#references)</sup>

Bu nedenle kısa bir test derlemi, **dizin → sembolik bağlantı → alt öğe**, **sembolik bağlantı → çakışan normal dosya**, **sabit bağlantı → çakışan normal dosya** sıralı birleşimlerini, karışık `/` ve `\` ayırıcılarını, mutlak/kök dizinli adları ve `.tar.gz` gibi sıkıştırılmış sarmalayıcıları test etmelidir. Testi yalnızca kullan-at bir sanal makinede/konteynerde çalıştırın ve hem hedefi hem de amaçlanan dış kanarya yolunu izleyin.<sup>[[11]](#references)</sup>

ZIP'e özgü yapısal belirsizlik, ön taramanın ve gerçek çıkarıcının farklı girdi adları veya ağaçları görmesine neden olabilir. Yalnızca tek bir ZIP kitaplığının çıktısına güvenmek yerine [Yerel başlık ile merkezi dizin ayrıştırıcısının karıştırılması](../generic-methodologies-and-resources/basic-forensic-methodology/specific-software-file-type-tricks/zips-tricks.md#local-header-vs-central-directory-parser-confusion) konusuna bakın yalnızca tek bir ZIP kitaplığının çıktısına güvenmek yerine.

## <span class="translation-source-anchor" id="real-world-example--winrar--712-cve-2025-8088"></span>Gerçek Dünya Örneği – WinRAR ≤ 7.12 (CVE-2025-8088)

Windows için WinRAR ve Windows RAR/UnRAR bileşenleri, çıkarma sırasında dosya adlarını doğrulayamadı. Bu güvenlik açığı, seçilen çıkarma yolunu atlayıp dosyaları amaçlanmayan konumlara yazmak için NTFS alternatif veri akışlarını (ADS) kullandı.<sup>[[5]](#references)</sup>
Şu tür bir girdi içeren kötü amaçlı bir RAR arşivi:

```text
..\..\..\Users\victim\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\payload.lnk
```

sonunda seçilen çıktı dizininin **dışında** ve kullanıcının *Başlangıç* klasörünün içinde kalır. ESET, burada açılan ve kullanıcı oturum açtığında çalıştırılan, kalıcılık sağlayıp RCE'ye giden bir yol sunan kötü amaçlı LNK dosyaları gözlemledi.<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="crafting-a-poc-archive-linuxmac"></span>PoC Arşivi Oluşturma (Linux/Mac)

CVE-2025-8088, ADS adında bir yol geçişi kullandığından RAR dosyasını oluşturmak için amaca özel bir üretici kullanın; ardından çıkarma işlemini yalnızca savunmasız bir WinRAR derlemesi bulunan yalıtılmış bir laboratuvarda test edin.<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="observed-exploitation-in-the-wild"></span>Gerçek Dünyada Gözlemlenen İstismar

ESET, RomCom'un (Storm-0978/UNC2596) CVE-2025-8088'i kötüye kullanan RAR arşivlerini ekleyerek özelleştirilmiş arka kapılar dağıttığı ve fidye yazılımı operasyonlarını kolaylaştırdığı hedefli kimlik avı kampanyaları bildirdi.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="newer-cases-20242026"></span>Daha Yeni Vakalar (2024–2026)

### <span class="translation-source-anchor" id="7-zip-zip-symlink-traversal--rce-cve-2025-11001--zdi-25-949"></span>7-Zip ZIP sembolik bağlantı yol geçişi → RCE (CVE-2025-11001 / ZDI-25-949)
* **Hata**: **Sembolik bağlantı** olan ZIP girdilerinin başvuruları çıkarma sırasında çözümleniyordu; bu da saldırganların hedef dizinin dışına çıkıp istedikleri yolların üzerine yazmasına olanak tanıyordu. Kullanıcı etkileşimi yalnızca arşivi *açmak/çıkarmak* tan ibaretti.<sup>[[1]](#references)</sup>
* **Etkilenen**: **25.00** öncesindeki 7-Zip derlemeleri. Sembolik bağlantı işleme hatası **25.00** sürümünde (Temmuz 2025) ve sonrasında giderildi.<sup>[[1]](#references)[[10]](#references)</sup>
* **Etki yolu**: `Start Menu/Programs/Startup` veya hizmetlerin çalıştırıldığı konumların üzerine yazma → sonraki oturum açılışında veya hizmet yeniden başlatıldığında kod çalışır.
* **Hızlı sembolik bağlantı işleme test düzeneği (Linux)**:
  ```bash
  mkdir -p /tmp/archive-slip-test /tmp/archive-slip-outside
  ln -s /tmp/archive-slip-outside /tmp/archive-slip-test/evil
  cd /tmp/archive-slip-test
  zip -y exploit.zip evil   # -y preserves symlinks
  7z x exploit.zip -o/tmp/archive-slip-target
  ```
  Bu arşiv, çıkarma dizininin dışını gösteren bir sembolik bağlantı girdisi içerir; geçici bir hedef kullanın ve çıkarıcının bu bağlantıyı izlemediğini doğrulayın. Yazma işleminin bağlantı üzerinden gerçekleşip gerçekleşmediğini sınamak için sembolik bağlantının altında normal bir dosya girdisi de gerekir.

### <span class="translation-source-anchor" id="go-mholtarchiver-unarchive-symlink-collision-cve-2025-3445"></span>Go mholt/archiver `Unarchive()` sembolik bağlantı çakışması (CVE-2025-3445)
* **Hata**: `archiver.Unarchive()`, bir ZIP sembolik bağlantısını çıkarıp daha sonra aynı ada sahip normal bir üye geldiğinde bu bağlantıyı çözümleyebilir; böylece kök dizin içinde görünürde gerçekleşen bir yazma işlemi, kök dizin dışına yazmaya dönüşür.<sup>[[2]](#references)</sup>
* **Etkilenen**: `github.com/mholt/archiver` ≤ 3.5.1 (proje artık kullanımdan kaldırılmıştır).<sup>[[2]](#references)</sup>
* **Düzeltme**: `mholt/archives` ≥ 0.1.0 sürümüne geçin ya da bağlantıları reddedip her hedefi açmadan hemen önce yolunu yeniden çözümleyin.<sup>[[2]](#references)</sup>
* **En basit çakışma üreticisi** (ardından `archiver.Unarchive("exploit.zip", "/tmp/safe")` çağrısını yapın):<sup>[[2]](#references)</sup>
  ```python
  import zipfile

  with zipfile.ZipFile("exploit.zip", "w") as z:
      link = zipfile.ZipInfo("./x")
      link.create_system = 3
      link.external_attr = 0o120777 << 16
      z.writestr(link, "../../../tmp/PWNED")
      z.writestr("./x", b"owned\n")
  ```

### <span class="translation-source-anchor" id="cpython-filtered-tar-extraction-bypass-cve-2026-11940"></span>CPython filtreli TAR çıkarma korumasının aşılması (CVE-2026-11940)

`tarfile.extractall(filter="data")` ve `filter="tar"` bile bağlantı sırası kullanılarak aşılmıştır. Bu vakada bir sabit bağlantı, daha derin bir yolda arşivlenmiş sembolik bağlantıya başvuruyordu; geri dönüş çıkarma yöntemi, göreli sembolik bağlantıyı o derin konumda doğruladı ancak onu sabit bağlantının daha üst konumunda yeniden oluşturdu. Aynı göreli hedef bu konumdan dışarı çıkıyordu. Bu, genel olarak yararlı bir testtir: doğrulama ve oluşturma aşamalarının taban dizini ya da son üye türü konusunda uyuşmazlığa düşmesini sağlayın.<sup>[[12]](#references)</sup>

### <span class="translation-source-anchor" id="node-tar-hardlink-target-escape-through-a-symlink-chain-ghsa-83g3-92jg-28cx"></span>Node `tar` sembolik bağlantı zinciri üzerinden sabit bağlantı hedefinin dışarı çıkması (GHSA-83g3-92jg-28cx)

Node.js `tar` paketinin `tar.extract()` işlevi, hedefi sözdizimsel olarak kök dizin içinde görünmesine rağmen önceki iki sembolik bağlantı üzerinden çıkarma kökünün dışına çözümlenen bir sabit bağlantıyı kabul etti. Saldırı, varsayılan çıkarma seçenekleriyle çalışır: hedef üst dizin denetimleri sabit bağlantının kök dizin içindeki adını kapsarken, sabit bağlantı hedefi, zincirin tamamının kök dizin içinde kalıp kalmadığı çözümlenmeden dosya sistemine iletiliyordu. `tar` ≤ 7.5.7 sürümleri etkilenmiştir; 7.5.8 sorunu giderir.<sup>[[13]](#references)</sup>

Önemli test fikstürü, bu gerçek adlar değil, üyeler arasındaki **sıralı ilişkidir** :<sup>[[13]](#references)</sup>

```text
a/b/c/up     -> ../..                          (symlink)
a/b/escape   -> c/up/../..                     (symlink)
exfil        => a/b/escape/<path-from-parent>  (hardlink)
```

Çıkarma başarılı olursa `exfil`, çıktı ağacının içinde görünür durumda kalır ancak seçilen dış dosyayla aynı inode'u paylaşır; bu dosyayı okumak içeriğini sızdırır, yazmak ise özgün dosyayı değiştirir. Bu atlatma yöntemi, yalnızca son yol adını denetlemenin, mutlak önekleri kaldırmanın veya hardlink başlığındaki `..` ifadesini engellemenin neden yetersiz olduğunu gösterir: bağlantı hedeflerini, daha önce çıkarılmış tüm dosya sistemi durumunu uyguladıktan sonra doğrulayın.<sup>[[13]](#references)</sup>

## <span class="translation-source-anchor" id="detection-tips"></span>Tespit İpuçları

* **Statik inceleme** – Hem üye adlarını hem bağlantı hedeflerini listeleyin. `../`, `..\\`, mutlak/kök tabanlı yolları, sembolik bağlantıları, hardlink'leri, özel dosyaları, yinelenen adları, tür değişikliklerini ve büyük/küçük harf ya da Unicode açısından eşdeğer çakışmaları işaretleyin. İnceleme sırasında giriş sırasını koruyun; çünkü istismar daha önceki üyelere bağlı olabilir.<sup>[[11]](#references)</sup>

  ```bash
  bsdtar -tvf suspect.tar       # ordered TAR members, types and link targets
  7z l -slt suspect.7z          # technical metadata, one field per line
  zipinfo -v suspect.zip        # ZIP central-directory metadata and offsets
  ```

* **Kanonikleştirme** – Çözümlenmiş üst dizin ile son temel adın, çözümlenmiş hedef dizinin altında kaldığından emin olun (ham bir dize önekiyle değil, yol bileşenlerini karşılaştırın). Her önceki üyeden sonra yeniden denetleyin; tek seferlik bir `realpath(join(dest, name))` testi, bağlantının değiştirilmesine karşı savunmasızdır ve henüz oluşturulmamış bir yaprak için başarısız olabilir.<sup>[[3]](#references)[[11]](#references)</sup>
* **Korumalı alanda çıkarma** – Arşivi, yol/sembolik bağlantı denetimleri olan bir çıkarıcı kullanarak yeni ve geçici bir dizine açın (örneğin, bsdtar'ın varsayılan güvenli denetimleri veya 7-Zip ≥ 25.00) ve ardından ortaya çıkan ağaçta dışarıya yönelen bağlantı olmadığını doğrulayın. Yalıtım, önceden tetiklenmiş bir kaçışın ana makine yollarına ulaşmasını engellemelidir.<sup>[[1]](#references)[[9]](#references)</sup>
* **Sonraki okumalar önemlidir** – Çıkarma işlemi dışarıda dosya oluşturmamış olsa bile, geride kalan bir sembolik bağlantı veya hardlink; önizleyici, CDN, dosya tarayıcısı ya da paket işleme hattı çıkarılan adı daha sonra açtığında veya sunduğunda rastgele dosya okuma olanağına dönüşebilir.<sup>[[11]](#references)</sup>
* **Uç nokta izleme** – WinRAR/7-Zip vb. bir arşivi açtıktan kısa süre sonra `Startup`/`Run`/`cron` konumlarına yazılan yeni yürütülebilir dosyalar için uyarı verin.

## <span class="translation-source-anchor" id="mitigation--hardening"></span>Azaltma ve Güçlendirme

1. **Çıkarıcıyı güncelleyin** – WinRAR 7.13+, 7-Zip 25.00+ ve Node `tar` 7.5.8+, belirtilen yol/sembolik bağlantı/bağlantı hedefi sorunlarına yönelik düzeltmeler içerir.<sup>[[1]](#references)[[5]](#references)[[13]](#references)</sup>
2. Mümkünse arşivleri “**Yolları çıkarma**” / “**Yolları yoksay**” seçenekleriyle çıkarın. Güvenilmeyen girdilerde, uygulamanın bunlara açıkça ihtiyaç duymadığı durumlarda sembolik bağlantıları, hardlink'leri, aygıtları ve FIFO'ları reddedin.<sup>[[9]](#references)[[11]](#references)</sup>
3. Arşivi **yeni ve boş bir dizine** çıkarın. Güvenilmeyen üyeleri, saldırganın değiştirebileceği yollar içeren bir ağaçla birleştirmeyin ve daha önceki bir arşivin hazırladığı dizini yeniden kullanmayın.<sup>[[11]](#references)</sup>
4. Unix'te ayrıcalıkları düşürün ve hedefi bir **chroot/mount ad alanında** yalıtın; Windows'ta **AppContainer** veya bir korumalı alan kullanın. Kaçan bir yazma taramadan önce gerçekleşeceğinden, yalnızca çıkarma sonrası tarama yeterli değildir.<sup>[[11]](#references)</sup>
5. Özel kodda hedef işletim sisteminin ayraç/büyük-küçük harf/Unicode kurallarını uygulayın ve hem üyeyi hem de bağlantı hedefini doğrulayın. Hedefi bağlantıları izlemeksizin çözümleyip açın; kapsama denetimini daha sonraki oluşturma/değiştirme işleminden ayrı yapmayın. Doğrulayıcı, yazma yoluyla tamamen aynı tabanı ve bağlantı öykünme kurallarını kullanmalıdır.<sup>[[11]](#references)[[12]](#references)</sup>

## <span class="translation-source-anchor" id="additional-affected--historical-cases"></span>Etkilenen Diğer Vakalar / Geçmiş Vakalar

* 2018 – Snyk tarafından yayımlanan ve çok sayıda Java/Go/JS kütüphanesini etkileyen kapsamlı *Zip-Slip* güvenlik duyurusu.<sup>[[6]](#references)</sup>
* 2025 – HashiCorp `go-slug` (CVE-2025-0377): slug'larda TAR çıkarma sırasında yol geçişi (v0.16.3'te düzeltildi).<sup>[[7]](#references)</sup>
* Başlık dizelerini doğrulayan ancak bağlantı hedeflerini ve her yazma işlemi için kullanılan son dosya sistemi yolunu doğrulamayan tüm özel çıkarma mantıkları.<sup>[[11]](#references)[[12]](#references)</sup>





## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [Trend Micro ZDI-25-949 – 7-Zip sembolik bağlantı ZIP geçişi (CVE-2025-11001)](https://www.zerodayinitiative.com/advisories/ZDI-25-949/)
- [2] [JFrog Araştırması – mholt/archiver Zip-Slip (CVE-2025-3445)](https://research.jfrog.com/vulnerabilities/archiver-zip-slip/)
- [3] [Meziantou – .NET'te Zip Slip'i önleme](https://www.meziantou.net/prevent-zip-slip-in-dotnet.htm)
- [4] [0xdf – HTB Bruno ZipSlip → DLL ele geçirme zinciri](https://0xdf.gitlab.io/2026/02/24/htb-bruno.html)
- [5] [ESET Research – WinRAR araçlarını şimdi güncelleyin: RomCom ve diğerleri sıfır gün güvenlik açığından yararlanıyor (CVE-2025-8088)](https://www.welivesecurity.com/en/eset-research/update-winrar-tools-now-romcom-and-others-exploiting-zero-day-vulnerability/)
- [6] [Snyk – Kritik Bir Keyfi Dosya Üzerine Yazma Güvenlik Açığının Kamuya Açıklanması: Zip Slip](https://snyk.io/blog/zip-slip-vulnerability/)
- [7] [HashiCorp – HCSEC-2025-01: go-slug, Zip Slip saldırısına karşı savunmasız (CVE-2025-0377)](https://discuss.hashicorp.com/t/hcsec-2025-01-hashicorp-go-slug-vulnerable-to-zip-slip-attack/72719)
- [8] [Microsoft Learn – Path.Combine yöntemi](https://learn.microsoft.com/en-us/dotnet/api/system.io.path.combine?view=net-7.0)
- [9] [libarchive – bsdtar güvenli çıkarma bayrakları](https://github.com/libarchive/libarchive/blob/master/tar/bsdtar.c)
- [10] [NHS England Digital – 7-Zip'te CVE-2025-11001 için kavram kanıtı istismarı bildirildi](https://digital.nhs.uk/cyber-alerts/2025/cc-4719)
- [11] [Joshua Rogers – zip-slip'ler, tar-slip'ler, sembolik bağlantılar, sabit bağlantılar, çakışmalar ve daha fazlasıyla eğlenceli hack çalışmaları](https://joshua.hu/tarslip-zipslip-symlink-hardlink-generator)
- [12] [Python Security Announce – CVE-2026-11940 tarfile çıkarma filtresini atlatma](https://mail.python.org/archives/list/security-announce@python.org/thread/LD6QIISNQFQYOIEPJNEUIPV7S3V76FZH/)
- [13] [GitHub Security Advisory – node-tar sabit bağlantı hedefinin sembolik bağlantı zinciri üzerinden kaçışı](https://github.com/isaacs/node-tar/security/advisories/GHSA-83g3-92jg-28cx)
- [14] [Rhino Security Labs CVE PoC – kullanıcı denetimindeki SCORM çıkarma kök dizini](https://raw.githubusercontent.com/RhinoSecurityLabs/CVEs/master/CVE-2026-39405/README.md)
- [15] [Rhino Security Labs – Frappe LMS'te Uzaktan Kod Yürütülmesine Yol Açan Birden Fazla Güvenlik Açığı](https://rhinosecuritylabs.com/research/multiple-vulnerabilities-in-frappe-lms-leading-to-remote-code-execution/)
{{#include ../banners/hacktricks-training.md}}
