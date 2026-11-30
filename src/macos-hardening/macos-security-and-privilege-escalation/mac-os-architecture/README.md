# <span class="translation-source-anchor" id="macos-kernel-ve-system-extensions"></span><span class="translation-source-anchor" id="macos-kernel--system-extensions"></span>macOS çekirdeği ve sistem uzantıları

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="xnu-kernel"></span>XNU çekirdeği

**macOS'un çekirdeği XNU'dur**. Adı, “X is Not Unix” ifadesinden gelir. XNU, Mach'ı, BSD bileşenlerini ve C++ ile yazılmış I/O Kit sürücü çerçevesini birleştiren hibrit bir çekirdektir. Apple, `osfmk`, `bsd` ve `iokit` alt sistemleri dahil olmak üzere XNU kaynak ağacını yayımlar. <sup>[[1]](#references)</sup><sup>[[5]](#references)</sup><sup>[[6]](#references)</sup>

Bir güvenlik araştırmacısı veya Unix geliştiricisi açısından **macOS**, şık bir grafik arayüze ve çok sayıda özel uygulamaya sahip bir **FreeBSD** sistemine oldukça **benzer** görünebilir. Unix kullanıcılarının alıştığı komut satırı araçları macOS'ta da bulunduğu için BSD için geliştirilmiş çoğu uygulama, değiştirilmeden macOS'ta derlenip çalıştırılabilir. Ancak XNU, Mach'ı içerdiği için macOS ile geleneksel Unix benzeri sistemler arasında önemli farklar vardır. Bu farklar sorunlara yol açabilir veya kendine özgü avantajlar sağlayabilir.

XNU'nun açık kaynak sürümlerine Apple'ın resmî dağıtım deposundan ulaşılabilir. <sup>[[1]](#references)</sup>

### Mach

Mach, **UNIX uyumlu** olacak şekilde tasarlanmış bir **mikro çekirdektir**. Temel tasarım ilkelerinden biri, **çekirdek** alanında çalışan **kod** miktarını **en aza indirmek** ve dosya sistemi, ağ ve G/Ç gibi yaygın çekirdek işlevlerinin **kullanıcı alanı görevleri olarak çalışmasını sağlamaktı**.

XNU'da Mach, işlemci zamanlama, çoklu görev ve sanal bellek yönetimi gibi, genellikle çekirdeğin yürüttüğü **birçok kritik düşük seviyeli işlemden sorumludur**.

### BSD

XNU **çekirdeği**, **FreeBSD** projesinden türetilmiş önemli miktarda kodu da **içerir**. Bu kod, aynı adres alanında **Mach ile birlikte çekirdeğin bir parçası olarak çalışır**. Mach ile uyumluluk için değişiklikler yapıldığından XNU'daki FreeBSD kodu özgün FreeBSD kodundan önemli ölçüde farklı olabilir. FreeBSD aşağıdakiler dahil birçok çekirdek işlevine katkıda bulunur:

- Süreç yönetimi
- Sinyal işleme
- Kullanıcı ve grup yönetimi dahil temel güvenlik mekanizmaları
- Sistem çağrısı altyapısı
- TCP/IP yığını ve soketler
- Güvenlik duvarı ve paket filtreleme

BSD ile Mach farklı modellere dayandığından aralarındaki etkileşimi anlamak zor olabilir. BSD temel yürütme birimi olarak süreçleri kullanırken Mach iş parçacıklarını esas alır. XNU bu farkı, **her BSD sürecini tam olarak bir Mach iş parçacığı içeren bir Mach göreviyle eşleştirerek** giderir. BSD'nin fork() sistem çağrısı kullanıldığında çekirdekteki BSD kodu, bir görev ve iş parçacığı yapısı oluşturmak için Mach işlevlerini çağırır.

Ayrıca **Mach ile BSD farklı güvenlik modelleri kullanır**. Mach modeli port haklarına dayanır. BSD modeli ise süreç kimlik bilgilerini ve sahipliğini dikkate alır. Bu modellerin sınırındaki farklılıklar geçmişte yerel yetki yükseltmeye olanak vermiştir. Kullanıcı alanı, Mach trap'leri ve BSD sistem çağrıları üzerinden bu katmanlarla etkileşir. Bu öğeler macOS çekirdeğinin hibrit mimarisini oluşturur.<sup>[[1]](#references)</sup><sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="io-kit---drivers"></span>I/O Kit ve sürücüler

I/O Kit, XNU'nun açık kaynaklı ve nesne yönelimli aygıt sürücüsü çerçevesidir. Geçmişte çekirdek uzantıları bunu modüler sürücü kodunu dinamik olarak çekirdeğe yüklemek için kullanıyordu. Modern macOS sürümlerinde, desteklenen sürücülerin giderek daha çoğu kullanıcı alanındaki DriverKit uzantılarına taşınıyor. I/O Kit ayrıca, süreçlerin sürücülerle iletişim kurmasını sağlayan kullanıcı istemcisi arayüzleri sunar. Ayrı sayfada I/O Kit kayıt dizini, eşleştirme modeli, kullanıcı istemcileri ve saldırı yüzeyi açıklanır.<sup>[[1]](#references)</sup><sup>[[3]](#references)</sup>


{{#ref}}
macos-iokit.md
{{#endref}}

### <span class="translation-source-anchor" id="macos-architecture-içindeki-coprocessorlar"></span><span class="translation-source-anchor" id="coprocessors-and-dedicated-security-hardware"></span>Yardımcı işlemciler ve özel güvenlik donanımı

Apple Silicon veya T2 çipli Mac'ler, kendi Boot ROM'u ve AES motoru bulunan bir **Secure Enclave** içerir. Secure Enclave güvenli anahtar üretimini ve saklamayı, biyometrik işlemeyi ve veri koruma özelliklerinin kullandığı anahtar hiyerarşisini destekler. Apple platformları, gecikmeye duyarlı işleri ana CPU çekirdeklerinden almak ve güvenlik açısından kritik işlevleri yalıtmak için başka yardımcı işlemciler de kullanır. Görevler ve arayüzler, modele ve işletim sistemi sürümüne göre değişir. Düşük seviyeli firmware ve mesaj kutusu ayrıntıları uygulamaya bağlı olduğundan bunları ilgili aygıtta doğrulayın. <sup>[[2]](#references)</sup>

Bir güvenlik incelemesinde macOS'un saldırı yüzeyinin sıradan kullanıcı süreçlerinin ve XNU çekirdeğinin ötesine uzandığını göz önünde bulundurun. Sürücüler, firmware ayrıştırıcıları, paylaşımlı bellek arayüzleri ve I/O Kit ya da DriverKit kullanıcı istemcileri özel donanıma erişime aracılık edebilir. Bir açığın kullanılmasının etkisini değerlendirmeden önce bileşeni, donanım neslini ve güven sınırını doğrulayın.

Aşağıdaki tablo, Mac modeline göre geçerliliği değişen düşük seviyeli inceleme noktalarını bir araya getirir. Apple, Secure Enclave'i ve donanım güvenlik sınırını belgeler. Asahi Linux ve `m1n1`, Apple Silicon aygıtları ve bu aygıtların yardımcı işlemcileriyle iletişim konusunda tersine mühendislik kaynakları sunar. <sup>[[2]](#references)</sup><sup>[[7]](#references)</sup><sup>[[8]](#references)</sup>

| Bileşen | Aygıtta doğrulanacak mimari özellikler ve saldırı yüzeyi | Ele geçirilmenin olası etkileri |
| --- | --- | --- |
| **Secure Enclave Processor (SEP)** | Kendi mikro çekirdeğine, Boot ROM'una ve güvenli önyükleme zincirine sahip özel ARM işlemcisi. Genellikle ayrı, güvenli bir ortamda çalıştığı belirtilir. Kullanılan istisna seviyeleri SoC'ye göre değişir. SEP firmware güncellemelerini, macOS'ta mesaj kutularıyla iletişim kuran sürücüleri ve `seputil` ile `securityd` gibi kullanıcı alanı aracılarını inceleyin. | Uzun ömürlü anahtar malzemesinin açığa çıkması, biyometrik politikaların atlatılması veya FileVault ve Apple Pay korumalarının zayıflaması. |
| **System Management Controller (SMC)** | Uygulama işlemcisinin olağan ARM istisna seviyesi modelinin dışında kalan bir denetleyicide çalışan kapalı kaynaklı firmware. macOS, platform ve I/O Kit sürücüleri üzerinden hizmetlerine erişir. USB-C güç girişini, fan ve pil yönetimini, sensör arayüzlerini ve firmware güncelleme yollarını inceleyin. | Isı sınırlarının atlatılması, güç beslemesinin değiştirilmesi, sahte sensör verileri, hizmet reddi veya firmware ya da NVRAM üzerinde kalıcılık. |
| **T1/T2 güvenlik çipleri** | bridgeOS çalıştıran, kendi ARM yürütme ortamlarına ve güvenli önyükleme yollarına sahip ayrı Apple SoC'leri. macOS ile genellikle PCIe veya USB benzeri olarak tanımlanan ve I/O Kit sürücülerinin aracılık ettiği aygıt kanalları üzerinden iletişim kurarlar. DFU ve geri yükleme yollarını, `tccd` ile ilişkili IPC'yi, köprü üzerinden geçen medya işleme akışlarını ve giriş hizmetlerini inceleyin. | Güvenli önyüklemenin zayıflaması, SSD anahtarlarının açığa çıkması, kamera ya da mikrofon erişim denetimlerinin kötüye kullanılması veya HID girdisinin taklit edilmesi. |
| **Display Coprocessor (DCP)** | Tersine mühendislik çalışmalarında görüntü firmware'inin, paylaşılan tanımlayıcı tamponları, DCP hizmet arayüzleri ve DART IOMMU koruması bulunan yalıtılmış bir ortamda çalıştığı belirtilir. `DCPAVService` ile ilişkili arayüzlere ve firmware görüntüsü ayrıştırıcılarına bakın. Belirli bir istisna seviyesi çıkarsamadan önce SoC'yi doğrulayın. | İstenen görüntü karelerinin eklenmesi, kare tamponunun açığa çıkması veya görüntü işleme akışında hizmet reddi. |
| **Apple Neural Engine (ANE)** | Genel amaçlı ARM çekirdeğinden ayrı, makine öğrenimine ayrılmış bir küme. macOS bu kümeye Core ML, `ANECompilerService` gibi derleyici hizmetleri, derlenmiş `.ane` modelleri, I/O Kit arayüzleri ve firmware yükleyicileri üzerinden erişir. | Modellerin veya işlenmiş ses ve görüntü verilerinin açığa çıkması, çıkarım sonuçlarının değiştirilmesi veya bir ayrıştırıcı ya da sürücü hatası üzerinden yetki yükseltme. |
| **AGX GPU** | Firmware, kendi zamanlayıcısı olan özel GPU çekirdeklerinde çalışır. EL0 uygulamaları, `com.apple.AGXFirmware` gibi AGX sürücü ve firmware bileşenlerini de içeren, çekirdeğin doğruladığı arayüzlerden Metal komutları ve paylaşımlı tamponlar gönderir. | DMA üzerinden erişilebilen belleğin açığa çıkması, GPU sürücüsü üzerinden sandbox'tan kaçış veya firmware'in kalıcı olarak ele geçirilmesi. |
| **Apple Video Encoder ve medya motorları** | Tersine mühendislik kaynakları, medya firmware'inin EL1 benzeri yalıtılmış bir ortamda çalıştığını belirtir. Codec bit akışları, parametre kümeleri, kullanıcı denetimindeki tamponlar, VideoToolbox ve `AppleAVE2` gibi sürücü aileleri, ayrıştırıcı incelemesinde önemli noktalardır. | Sıkıştırılmamış karelerin açığa çıkması, DRM'nin atlatılması veya DMA motorlarına erişebilen kod çalıştırma. |
| **Image Signal Processor (ISP)** | Güvenli kamera işleme firmware'i medya motoru kümesiyle ilişkilidir. macOS kamera sürücüleri ise uygulama işlemcisinde çalışır. Kamera HAL'leri, ham kare tanımlayıcıları, ISP yapılandırma kuyrukları, I/O Kit arayüzleri ve firmware güncellemeleri incelenebilecek başlıca alanlardır. | Ham görüntülerin fark edilmeden alınması, gizlilik göstergelerinin atlatılması, sahte görüntü üretimi veya sürücü ya da firmware'in ele geçirilmesi. |
| **AMX matris birimleri** | Yardımcı işlemcilere benzeyen bu birimlere, üretilmiş kullanıcı alanı veya çekirdek kodunun kullanabildiği mimariye özgü komutlarla erişilir. Çekirdeğin AMX durumunu sanallaştırmasını, bağlam geçişlerini, `thread_set_state` işlevini ve kullanıcı alanında kod üretimini inceleyin. | Matris yazmaçlarının süreçler arasında sızması, iş yüklerinin ayırt edilmesi veya çekirdeğin durum yönetiminin bozulması üzerinden yetki yükseltme. |

Bu yardımcı işlemciler, platformun güven zincirinin parçasıdır. Apple, T2 çipi ve Secure Enclave için ayrı güvenli önyükleme süreçlerini, Apple imzalı yazılım güncellemelerinin yetkilendirilmesini ve yardımcı işlemci firmware bütünlüğünün korunmasını belgeler. Tersine mühendislikle incelenen bileşenler ayrıca kimlik doğrulamalı mesaj kutusu veya sürücü protokolleri kullanabilir. Bir sorgu-yanıt el sıkışmasının varlığı öne sürülüyorsa bunu ilgili donanım ve firmware üzerinde doğrulayın. Uygulama bileşene göre değişebilir. <sup>[[2]](#references)</sup><sup>[[10]](#references)</sup><sup>[[11]](#references)</sup>

### <span class="translation-source-anchor" id="ipc---inter-process-communication"></span>IPC ve süreçler arası iletişim

{{#ref}}
../macos-proces-abuse/macos-ipc-inter-process-communication/
{{#endref}}

## <span class="translation-source-anchor" id="macos-kernel-extensions"></span>macOS çekirdek uzantıları

macOS, bu kodun yüksek yetkilerle çalışması nedeniyle **çekirdek uzantılarının yüklenmesini ciddi biçimde kısıtlar** (.kext). Varsayılan ayarlarda bu kısıtlamalar aşılmadıkça yükleme neredeyse imkânsızdır.

Sonraki sayfa, macOS'un **çekirdek önbelleğine** yüklediği `.kext` dosyalarının nasıl çıkarılacağını da açıklar:

{{#ref}}
macos-kernel-extensions.md
{{#endref}}

### <span class="translation-source-anchor" id="macos-system-extensions"></span>macOS sistem uzantıları

macOS, birçok güvenlik ve ağ bileşeninin ve sürücünün çekirdek yerine kullanıcı alanında çalışabilmesi için sistem uzantıları ve DriverKit sunar. Apple, gerekli işlevleri sağladıklarında bu mekanizmaların kullanılmasını önerir. <sup>[[3]](#references)</sup>

{{#ref}}
macos-system-extensions.md
{{#endref}}


### <span class="translation-source-anchor" id="rapid-security-response-rsr"></span><span class="translation-source-anchor" id="cryptexes-ve-rsr-rapid-security-response"></span><span class="translation-source-anchor" id="cryptexes-and-rapid-security-responses"></span>Cryptex ve Hızlı Güvenlik Yanıtları

**Cryptex** (kriptografik olarak mühürlenmiş uzantı), Apple'ın seçili işletim sistemi bileşenlerini mühürlü sistem biriminden ayrı olarak dağıtıp bağlamasını sağlayan mühürlü bir disk görüntüsüdür. Hızlı Güvenlik Yanıtları (Rapid Security Responses, RSR), desteklenen işletim sistemi sürümlerine tam güncellemeler arasında önemli düzeltmeler dağıtmak için bu mekanizmayı kullanıyordu. Cryptex'in düzeni, önyüklemeye nasıl bağlandığı ve yanıtların sunulup sunulmadığı sürüme bağlıdır. Eski bir düzeni temel almadan önce bu ayrıntıları ilgili sistemde doğrulayın. <sup>[[4]](#references)</sup><sup>[[9]](#references)</sup>

Apple'ın RSR destekleyen işletim sistemleri için belgelenmiş uygulama ayrıntıları şunlardır:

- Hızlı Güvenlik Yanıtı almaya uygun çerçeveler, paylaşımlı kitaplıklar ve uygulamalar, Preboot birimindeki optimize edilmiş ve kriptografik olarak mühürlenmiş disk görüntülerine taşındı.
- Bir RSR, tüm sistem birimini yeniden mühürlemeden cryptex'i barındıran görüntüyü yamalayabilir.
- Cryptex içeriği, çekirdekten sonra başlatılır. Dosya sistemi mühürleri, ölçümler ve güven önbellekleri ayrı bir Image4 biletinde temsil edilir.
- Çalışma sırasında doğrulanmış cryptex içeriği, işletim sisteminin ad alanına bağlanır veya dahil edilir. Böylece uygulamalar cryptex'in sunduğu sürümleri bulabilir. Teknik önyükleme açıklamaları, tüm sistem hizmetleri kullanılabilir olmadan önce manifestonun ve kök hash değerinin doğrulanmasını da kaydeder.
- Bir RSR kurulurken aygıt, Apple'ın imzalama hizmetinden aygıta bağlı bir Cryptex1 Image4 manifestosu ister. Uygulama işlemcisinin mevcut önyükleme bileti korunur.
- macOS'ta Safari'nin bileşenleri gibi bazı yamalanmış uygulama öğeleri, sistemin tamamı yeniden başlatılmadan, yalnızca uygulama yeniden açıldığında etkin olabilir.
- Apple sorunlu bir yanıtı geri çekebilir. Kullanıcı da desteklenen bir sistemde RSR'yi kaldırıp daha sonra yeniden uygulayabilir.
- İlk RSR sürümlerinin teknik açıklamaları, geri alma bileşenini **antipatch** olarak adlandırır. Bu bileşen, cryptex içeriğini işletim sisteminin temel sürümündeki biçimine döndürür.
- RSR indirmeleri genellikle tam sistem güncellemelerinden daha küçüktür. Geçmişte daha düşük asgari pil düzeyi gibi daha esnek kurulum koşulları vardı. Bu koşullar değişebilir.


## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [Apple Open Source - XNU](https://github.com/apple-oss-distributions/xnu)
- [2] [Apple Platform Security - Hardware security overview](https://support.apple.com/guide/security/hardware-security-overview-secf020d1074/web)
- [3] [Apple Developer - System Extensions](https://developer.apple.com/documentation/systemextensions)
- [4] [Apple Support - Rapid Security Responses](https://support.apple.com/en-us/102657)
- [5] [The Mac Hacker's Handbook](https://www.amazon.com/-/es/Charlie-Miller-ebook-dp-B004U7MUMU/dp/B004U7MUMU/)
- [6] [The Art of Mac Malware, Vol. 1 - Analysis](https://taomm.org/)
- [7] [Asahi Linux - Apple-silicon platform documentation](https://asahilinux.org/docs/)
- [8] [Asahi Linux - `m1n1` Apple-silicon experimentation tools](https://github.com/AsahiLinux/m1n1)
- [9] [Apple Platform Security - Rapid Security Responses in Apple operating systems](https://support.apple.com/guide/security/sec87fc038c2/web)
- [10] [Apple Platform Security - Secure software updates](https://support.apple.com/guide/security/secure-software-updates-secf683e0b36/web)
- [11] [Apple Platform Security - Operating system integrity](https://support.apple.com/guide/security/sec8b776536b/web)

{{#include ../../../banners/hacktricks-training.md}}
