# <span class="translation-source-anchor" id="macos-security--privilege-escalation"></span>macOS Güvenliği ve Ayrıcalık Yükseltme

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-macos"></span>macOS Temelleri

macOS'a aşina değilseniz aşağıda listelenen temel bilgilerle, olay müdahalesi, kötü amaçlı yazılım analizi ve komut referanslarıyla başlayın.<sup>[[1]](#references)</sup><sup>[[2]](#references)</sup><sup>[[3]](#references)</sup><sup>[[4]](#references)</sup>

- Özel macOS **dosyaları ve izinleri:**


{{#ref}}
macos-files-folders-and-binaries/
{{#endref}}

- Yaygın macOS **kullanıcıları**


{{#ref}}
macos-users.md
{{#endref}}

- **AppleFS**


{{#ref}}
macos-applefs.md
{{#endref}}

- **Çekirdeğin** **mimarisi**


{{#ref}}
mac-os-architecture/
{{#endref}}

- Yaygın macOS **ağ hizmetleri ve protokolleri**


{{#ref}}
macos-protocols.md
{{#endref}}

- **Açık kaynak macOS:** [Apple Açık Kaynak](https://opensource.apple.com/), yayımlanmış işletim sistemi bileşenlerine [Sürümler kataloğu](https://opensource.apple.com/releases/) üzerinden bağlantı verir. Kaynak koduna göz atmak için eski `/source/...` URL'leri yerine katalogdaki GitHub bağlantılarını kullanın.<sup>[[6]](#references)</sup>
  - [distribution-macOS](https://github.com/apple-oss-distributions/distribution-macOS) içinde macOS sürüm etiketini seçin ve o sürüm için yayımlanmış kaynağı incelemek üzere bileşenin sabitlenmiş alt modülünü izleyin; bileşenin `main` dalının bu sürümle eşleştiğini varsaymayın.<sup>[[7]](#references)</sup>
  - [dyld](https://github.com/apple-oss-distributions/dyld) gibi tek tek bileşenlerde, bir sürüm seçmek için **Etiketler** 'i kullanın ve **tar.gz** veya **zip** anlık görüntüsünü indirin (örneğin, [dyld-852.2 kaynak arşivi](https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz)).<sup>[[8]](#references)[[9]](#references)</sup> Ayrıca bkz. [XNU çekirdek mimarisi](mac-os-architecture/).

### macOS MDM

Kurumsal ortamlarda macOS sistemleri genellikle mobil cihaz yönetimi (MDM) ile yönetilir. Bu nedenle, bir saldırganın bakış açısından MDM'nin nasıl çalıştığını anlamak faydalıdır:


{{#ref}}
../macos-red-teaming/macos-mdm/
{{#endref}}

### <span class="translation-source-anchor" id="macos---inspecting-debugging-and-fuzzing"></span>macOS - İnceleme, Hata Ayıklama ve Bulanık Test


{{#ref}}
macos-apps-inspecting-debugging-and-fuzzing/
{{#endref}}

## <span class="translation-source-anchor" id="macos-security-protections"></span>macOS Güvenlik Korumaları


{{#ref}}
macos-security-protections/
{{#endref}}

## <span class="translation-source-anchor" id="attack-surface"></span>Saldırı Yüzeyi

### <span class="translation-source-anchor" id="file-permissions"></span>Dosya İzinleri

**Root olarak çalışan bir işlem** , kullanıcı tarafından denetlenebilen bir dosyaya yazarsa kullanıcı bunu **ayrıcalıklarını yükseltmek** için kötüye kullanabilir.\
Bu, aşağıdaki durumlarda gerçekleşebilir:

- Kullanılan dosya daha önce bir kullanıcı tarafından oluşturulmuştur (dosyanın sahibi kullanıcıdır)
- Kullanılan dosya, bir grup nedeniyle kullanıcı tarafından yazılabilir durumdadır
- Kullanılan dosya, kullanıcıya ait bir dizinin içindedir (kullanıcı dosyayı oluşturabilir)
- Kullanılan dosya root'a ait bir dizinin içindedir ancak kullanıcı, bir grup nedeniyle dizine yazma erişimine sahiptir (kullanıcı dosyayı oluşturabilir)

**Root tarafından kullanılacak** bir **dosya oluşturabilmek** , kullanıcının **dosyanın içeriğinden yararlanmasına** ve hatta dosyayı başka bir yere yönlendirmek için **sembolik/sert bağlantılar** oluşturmasına olanak tanır.

Bu tür güvenlik açıklarında **güvenlik açığı bulunan `.pkg` yükleyicilerini denetlemeyi** unutmayın:


{{#ref}}
macos-files-folders-and-binaries/macos-installers-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="file-extension--url-scheme-app-handlers"></span>Dosya Uzantısı ve URL Şeması Uygulama İşleyicileri

Dosya uzantıları veya URL şemaları için beklenmedik uygulamaların kaydedilmiş olması, yararlı saldırı yüzeyleri veya işleyici ele geçirme fırsatları sunabilir.


{{#ref}}
macos-file-extension-apps.md
{{#endref}}

## <span class="translation-source-anchor" id="macos-tcc--sip-privilege-escalation"></span>macOS TCC / SIP Ayrıcalık Yükseltme

macOS'te **uygulamalar ve ikili dosyalar,** bazı klasörlere veya ayarlara erişme izinlerine sahip olabilir; bu da onları diğerlerinden daha ayrıcalıklı kılar.

Bu nedenle, bir macOS makinesini başarıyla ele geçirmek isteyen bir saldırganın **TCC ayrıcalıklarını yükseltmesi** (ihtiyaçlarına bağlı olarak **SIP'yi atlatması** bile) gerekir.

Bu ayrıcalıklar genellikle kod imzalama **yetkileri** aracılığıyla veya **TCC veritabanlarında** kaydedilen, kullanıcı tarafından onaylanmış erişim yoluyla verilir. Koruma ve yürütme zincirine bağlı olarak bazı ayrıcalıklar üst süreçten de devralınabilir.<sup>[[5]](#references)</sup>

[**TCC ayrıcalıklarını yükseltme**](macos-security-protections/macos-tcc/index.html#tcc-privesc-and-bypasses), [**TCC'yi atlatma**](macos-security-protections/macos-tcc/macos-tcc-bypasses/index.html) yolları için bu bağlantıları izleyin ve geçmişte [**SIP'nin nasıl atlatıldığını**](macos-security-protections/macos-sip.md#sip-bypasses) öğrenin.

## <span class="translation-source-anchor" id="macos-traditional-privilege-escalation"></span>macOS'te Geleneksel Ayrıcalık Yükseltme

Kırmızı takım perspektifinden bakıldığında, kök kullanıcıya ayrıcalık yükseltmek de önemli bir hedeftir. Aşağıdaki sayfada yaygın yaklaşımlar ele alınmaktadır:


{{#ref}}
macos-privilege-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="macos-compliance"></span>macOS Uyumluluğu

- [https://github.com/usnistgov/macos_security](https://github.com/usnistgov/macos_security)

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [OS X Olay Müdahalesi: Betik Yazımı ve Analiz](https://www.amazon.com/OS-Incident-Response-Scripting-Analysis-ebook/dp/B01FHOHHVS)
- [2] [Mac Kötü Amaçlı Yazılımlarının Sanatı, Cilt 1 - Analiz](https://taomm.org/)
- [3] [NicolasGrimonpont/Cheatsheet - macOS/Linux/Windows komutları ve güvenlik araçları](https://github.com/NicolasGrimonpont/Cheatsheet)
- [4] [SentinelOne - macOS Güvenlik Kaynağı](https://assets.sentinelone.com/c/sentinal-one-mac-os-?x=FvGtLJ)
- [5] [2022 - macOS yerel güvenliği: korumalı alandan çıkma ve TCC'yi atlatma (YouTube)](https://www.youtube.com/watch?v=vMGiplQtjTY)
- [6] [Apple Açık Kaynak - Sürümler](https://opensource.apple.com/releases/)
- [7] [Apple Açık Kaynak - macOS dağıtımı](https://github.com/apple-oss-distributions/distribution-macOS)
- [8] [Apple Açık Kaynak - dyld](https://github.com/apple-oss-distributions/dyld)
- [9] [GitHub Belgeleri - Kaynak kodu arşivlerini indirme](https://docs.github.com/en/repositories/working-with-files/using-files/downloading-source-code-archives)

{{#include ../../banners/hacktricks-training.md}}
