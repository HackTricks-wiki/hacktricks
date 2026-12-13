# <span class="translation-source-anchor" id="mythic"></span>Mitik

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="what-is-mythic"></span>Mythic nedir?

Mythic, red team çalışmaları için tasarlanmış açık kaynaklı, modüler ve iş birliğine dayalı bir komuta ve kontrol (C2) çerçevesidir. Operatörlerin Windows, Linux ve macOS dahil olmak üzere farklı işletim sistemlerinde ajanları (payload'ları) yönetmesine ve dağıtmasına olanak tanır. Mythic; birden fazla operatörün görev yönetimi, dosya işlemleri, SOCKS/rpfwd yönetimi ve payload oluşturma için bir tarayıcı arayüzü sunar.

Monolitik çerçevelerin aksine, Mythic deposu payload türlerini veya C2 profillerini **içermez** . Ajanlar, sarmalayıcılar ve C2 profilleri genellikle harici bileşenler olarak yüklenir ve Mythic çekirdeğinden bağımsız olarak güncellenebilir.

### <span class="translation-source-anchor" id="installation"></span>Kurulum

Mythic'i yüklemek için resmi **[Mythic deposundaki](https://github.com/its-a-feature/Mythic)** talimatları izleyin. Mythic dizininden yaygın bir başlangıç komutu şöyledir:

```bash
sudo make
sudo ./mythic-cli start
```

Mythic zaten çalışıyorsa, `./mythic-cli install github ...` komutuyla genellikle yeni bir ajan veya profil ekleyebilir, ardından Mythic'i yeniden başlatabilir ya da yalnızca yeni bileşeni doğrudan başlatabilirsiniz.

### <span class="translation-source-anchor" id="agents"></span>Ajanlar

Mythic, **ele geçirilmiş sistemlerde görevleri yerine getiren payload'lar** olan birden fazla ajanı destekler. Her ajan belirli ihtiyaçlara göre uyarlanabilir ve farklı işletim sistemlerinde çalışabilir.

Mythic varsayılan olarak yüklü hiçbir ajanla gelmez. Açık kaynak topluluk ajanları [**https://github.com/MythicAgents**](https://github.com/MythicAgents) adresinde bulunur, ve [**topluluk özellik matrisi**](https://mythicmeta.github.io/overview/agent_matrix.html) desteklenen işletim sistemlerini, payload biçimlerini, sarmalayıcıları ve C2 profillerini hızlıca kontrol etmek için kullanışlıdır.<sup>[[1]](#references)</sup>

Bu kuruluştan bir ajan yüklemek için şunu çalıştırabilirsiniz:

```bash
sudo ./mythic-cli install github https://github.com/MythicAgents/<agent-name>
sudo ./mythic-cli install github https://github.com/MythicAgents/Apollo.git
sudo -E ./mythic-cli install github https://github.com/MythicAgents/Apollo.git
```

Kök olmayan bir ortamdan yükleme yaparken `sudo -E` biçimi kullanışlıdır. Mythic zaten çalışıyor olsa bile önceki komutla yeni ajanlar ekleyebilirsiniz.

### <span class="translation-source-anchor" id="c2-profiles"></span>C2 Profilleri

Mythic'teki C2 profilleri, **ajanların Mythic sunucusuyla nasıl iletişim kurduğunu** tanımlar. İletişim protokolünü, şifreleme yöntemlerini ve diğer ayarları belirtir. C2 profillerini Mythic web arayüzünden oluşturabilir ve yönetebilirsiniz.

Mythic varsayılan olarak hiçbir profil yüklü olmadan kurulur; ancak şu komutu çalıştırarak depodan bazı profilleri indirmek mümkündür: [**https://github.com/MythicC2Profiles**](https://github.com/MythicC2Profiles)

```bash
sudo ./mythic-cli install github https://github.com/MythicC2Profiles/<c2-profile>
sudo ./mythic-cli install github https://github.com/MythicC2Profiles/http
```

Operatörler için göz önünde bulundurulması gereken güncel profiller:

- [`http`](https://github.com/MythicC2Profiles/http): temel eşzamansız GET/POST trafiği.
- [`httpx`](https://github.com/MythicC2Profiles/httpx): birden fazla geri çağrı etki alanı, yük devretme/döngüsel sıralı rotasyon, özel üstbilgiler/sorgu parametreleri ve çerezlere, üstbilgilere, sorgu parametrelerine veya gövdeye yerleştirilen ileti dönüşümleriyle (`base64`, `base64url`, `xor`, `netbios`, `prepend`, `append`) daha esnek HTTP trafiği.
- [`dynamichttp`](https://github.com/MythicC2Profiles/dynamichttp): statik `http` profili çok kolay tanınıyorsa JSON/TOML ile yönlendirilen HTTP ileti biçimlendirmesi.

### <span class="translation-source-anchor" id="current-platform-notes"></span>Güncel platform notları

- Birçok genel kullanıma açık ajan ve profil artık önceden oluşturulmuş uzak kapsayıcı görüntüleriyle yükleniyor.
  Bir bileşeni forklayıp yerel olarak yamalarsanız ve Mythic eski
  davranışı sürdürürse, oluşturulan `.env` girdilerindeki `*_REMOTE_IMAGE`,
  `*_USE_BUILD_CONTEXT` ve `*_USE_VOLUME` değerlerini inceleyin; 
  `*_USE_BUILD_CONTEXT="true"` değerini etkinleştirmek, Mythic'in uzak görüntüyü sessizce yeniden kullanmak yerine genellikle yerel Docker bağlamınızdan yeniden derleme yapmasını sağlar.
  
- Tarayıcı betikleri, operatörler için Mythic'in en değerli kullanım kolaylığı özelliklerinden biridir
  : ham komut çıktısını tablolara, ekran görüntüsü
  görüntüleyicilerine, indirme bağlantılarına, arama bağlantılarına ve doğrudan kullanıcı arayüzünden sonraki görevleri veren düğmelere dönüştürebilirler. Güncel Mythic derlemeleri, her operatörün kendi betiklerini tutmasına
  , bunları genel olarak veya görev bazında açıp kapatmasına olanak tanır; ajanlar düz metin yerine yapılandırılmış JSON döndürdüğünde
  en iyi sonuçları verir. Bu, yinelenen `ls`, `ps`, triyaj ve dosya tarayıcısı iş akışlarında özellikle
  kullanışlıdır.<sup>[[4]](#references)[[6]](#references)</sup>
- Daha yeni Mythic derlemeleri, PTY/SOCKS/rpfwd ağırlıklı
  işlemler sırasında `sleep 0` yoklaması ihtiyacını azaltan etkileşimli görev verme ve Push C2 kalıplarını da destekler. Bir ajan/profil desteklediğinde, etkileşimli bir
  kanalı kullanılabilir tutmak için sunucuyu sürekli yoklamalarla zorlamaya kıyasla bu yöntem genellikle daha az kaynak tüketir
  .<sup>[[3]](#references)</sup>
- Güncel 3.4 dönemi Mythic derleyicileri, eski yazıların
  ima ettiğinden daha fazla bağlamı dikkate alır: derleme parametreleri seçilen işletim sistemine
  veya diğer derleme seçeneklerine göre gruplanabilir ya da gizlenebilir; yük türleri, birden çok C2 profili veya tek bir derlemede aynı C2'nin birden çok örneğini destekleyip desteklemediklerini belirtebilir ve
  birden çok C2 profilini veya tek bir derlemede aynı C2'nin birden çok örneğini destekleyip desteklemediklerini belirtebilir; C2 parametre sapmaları, bir ajanın gerçekte
  uygulamadığı alanları gizlemesine olanak tanır. Bu, `http`, `httpx`, `smb`,
  `tcp` ve `websocket` arasında geçiş yaparken önemlidir; çünkü güvenli/geçerli derleme seçenekleri artık
  sabit ve değişmez bir formdan ibaret değildir.<sup>[[5]](#references)</sup>
- Özel bir ajan/profil çifti oluşturuyorsanız ve Mythic'in
  JSON ileti biçimini veya kablo üzerindeki varsayılan şifrelemesini kullanmak istemiyorsanız,
  `translation_container` kullanın: Mythic UUID'yi çıkarır, şifrelenmiş veriyi ve
  anahtar materyalini gRPC üzerinden çeviriciye iletir ve karşılığında ajana özgü baytlar
  bekler. İkili protokolleri, özel çerçevelemeyi veya
  sunucunun tamamını yeniden yazmadan ajan tarafında şifrelemeyi desteklemenin en düzgün yolu budur.
- Bağlantılı/P2P geri çağrılarının yalnızca görevleri aktarmadığını unutmayın. Mythic'in
  `get_tasking` akışı; yanıtların yanı sıra `delegates`, `socks`,
  `rpfwd` ve `interactive` verilerini de taşıyabilir. Uygulamada, tek bir dışa çıkış geri çağrısı aynı yoklama döngüsünde
  iç geri çağrılara ve pivot kanallarına hizmet edebilir; alt
  ajanlar kendi düzenli yoklamalarını yapıyorsa, `get_delegate_tasks=false` ayarı
  üst ajanın iç geri çağrının kuyruğa alınmış işlerini yanlışlıkla tüketmesini önler.

### <span class="translation-source-anchor" id="wrapper-payloads"></span>Sarmalayıcı yükler

Sarmalayıcı yükler, teslim edilen veya kalıcı olarak kaydedilen disk üzerindeki gösterimi değiştirirken aynı ajan mantığını korumanızı sağlar.

- `service_wrapper`: başka bir yükü Windows hizmeti yürütülebilir dosyasına dönüştürür; yürütme yolu geçerli bir hizmet ikilisi gerektirdiğinde kullanışlıdır.
- `scarecrow_wrapper`: uyumlu kabuk kodunu ScareCrow yükleyicisiyle sararak EXE/DLL/CPL gibi yükleyici destekli çıktılar oluşturur.

## <span class="translation-source-anchor" id="apollo-agent"></span>[Apollo Ajanı](https://github.com/MythicAgents/Apollo)

Apollo, SpecterOps eğitim programlarında kullanılmak üzere tasarlanmış, 4.0 .NET Framework kullanan C# ile yazılmış bir Windows ajanıdır.<sup>[[2]](#references)</sup>

Şu komutla yükleyin:

```bash
./mythic-cli install github https://github.com/MythicAgents/Apollo.git
```

### <span class="translation-source-anchor" id="current-buildprofile-notes"></span>Geçerli derleme/profil notları

- Apollo şu anda `WinExe`, `Shellcode`, `Service` ve `Source` yükleri üretebilir.
- Sık kullanılan Apollo profilleri `http`, `httpx`, `smb`, `tcp` ve `websocket` şeklindedir.
- Etki alanı rotasyonu, proxy desteği, özel mesaj yerleşimi ve mesaj dönüşümleri gerektiğinde `httpx`, eski statik `http` profiline kıyasla genellikle daha esnek bir seçenektir.
- Apollo, özellikleri en kapsamlı topluluk ajanlarından biridir ve şu anda tarayıcı betikleri, dosya/süreç tarayıcı görünümleri, ekran görüntüleri, tuş kaydı, SOCKS, rpfwd, Push C2 ve P2P yönlendirme gibi Mythic tarafı entegrasyonları sunar.
- Apollo, `service_wrapper` ve `scarecrow_wrapper` gibi sarmalayıcı yükleri destekler.
- Apollo dinamik komut yüklemeyi destekler; böylece ilk yükü küçük tutabilir, derleme sonrası tüm yetenekleri ilk derlemeye dahil etmek yerine daha sonra ek komutlar veya Forge modülleri yükleyebilirsiniz.
- Shellcode çıktısı oluştururken Apollo'nun mevcut derleyicisi Donut biçimi seçeneklerini de sunar (`Binary`, `Base64`, `C`, `Ruby`, `Python`, `Powershell`, `C#`, `Hex`) ve Donut atlatma davranışlarını da sunar (`None`, `Abort on fail`, `Continue on fail`). Shellcode'u `service_wrapper`, `scarecrow_wrapper` veya özel bir yükleyiciyle yeniden sarmalamak istiyorsanız bu kullanışlıdır.
- `register_file` ve `register_assembly`, `execute_assembly`, `execute_pe`, `inline_assembly`, `execute_coff`, `powershell_import` ve `powerpick` için hazırlama temel öğeleridir. Mevcut Apollo derlemelerinde bu hazırlanan dosyalar istemci tarafında DPAPI korumalı AES256 blob'ları olarak önbelleğe alınır.
- `ls` ve `ps` sonuçları Mythic'in tarayıcı betikleri ve dosya/süreç tarayıcısıyla özellikle iyi bütünleşir; bu da işbirliğine dayalı operasyonlarda operatörlerin ön incelemesini belirgin biçimde hızlandırır.
- Apollo'nun çatallama ve çalıştırma işleri, kurban süreç ayarlarını
  `spawnto_x86` / `spawnto_x64` değerlerinden devralır, üst süreç seçimini `ppid` değerinden devralır ve
  ardından o anda seçili olan enjeksiyon yöntemini kullanır. Uygulamada bu, bir komut için yaptığınız OPSEC ayarlarının çoğu zaman aynı anda`execute_assembly`,
  `powerpick`, `mimikatz`, `pth`, `dcsync`, `execute_pe` ve `spawn` komutlarını da etkilediği
  anlamına gelir.
- Apollo için belgelenmiş mevcut enjeksiyon arka uçları arasında `CreateRemoteThread`,
  `QueueUserAPC` (erken kuş tarzı) ve sistem çağrıları aracılığıyla `NtCreateThreadEx` bulunur. Gürültülü işlem sonrası faaliyetlerden önce
  `get_injection_techniques` komutunu kullanın; hedefle veya çalıştırmak istediğiniz komutla
  çakışan bir yöntemden geçiş yapmanız gerekiyorsa
  `set_injection_technique` komutunu kullanın.
- `blockdlls` yalnızca işlem sonrası işler için oluşturulan kurban süreçleri etkiler.
  Bunu, varsayılan yalın`rundll32.exe` yerine daha az şüpheli bir `spawnto_x64` hedefiyle birleştirmek, assembly/PowerShell ağırlıklı görevleri çalıştırmadan
  önce Apollo tarafında yapılabilecek en kolay değişikliklerden biridir.

### <span class="translation-source-anchor" id="detection-aware-net-agent-build-pipeline"></span>Tespit odaklı .NET ajanı derleme hattı

Tespit odaklı bir Apollo çatalı, son aşamada uygulanan bir `obfuscate.exe` işlemi olarak değil, **derleme sisteminin bütününü ilgilendiren bir sorun** olarak ele alınmalıdır. Bu vaka çalışması, genel [AV atlatma metodolojisini](av-bypass.md) ve [.NET inceleme araçlarını](../reversing/reversing-tools-basic-methods/README.md) tamamlar: hat üzerindeki tanımlayıcıların, IL meta verilerinin ve bağımlılık paketlemesinin değiştirilmesi, yansıtma ve dinamik olarak derlenen görevlerle birlikte tek bir uyumluluk sınırı oluşturur.<sup>[[8]](#references)</sup>

#### <span class="translation-source-anchor" id="yara-aware-protocol-mutation"></span>YARA'yı dikkate alan protokol değişikliği

Kodu değiştirmeden önce herkese açık dosya/bellek kurallarını denetleyin. Örneğin Elastic'in `Multi_Trojan_Mythic_4beb7e17` kuralı, `task_id`, `post_response`, `c2_profile`, `get_tasking` ve `get_delegate_tasks` dahil olmak üzere Mythic JSON/eylem dizelerinden herhangi **7 tanesi** mevcutsa eşleşir. Yeterli sayıda alanı yeniden adlandırmak bu eşiği aşabilir; ancak bunlar kozmetik semboller değil, protokol değerleridir: ajan ve buna karşılık gelen sunucu/profil uygulaması birlikte değiştirilmelidir.<sup>[[7]](#references)[[8]](#references)</sup>

Bu, yalnızca tek bir statik özellik kümesini ortadan kaldırır. Yoklama sıklığı, mesaj biçimi, görev/yanıt akışı ve çalışma zamanında dizelerin yeniden oluşturulması davranışsal veya bellek göstergeleri olarak varlığını sürdürebilir; dolayısıyla, temiz bir dize taramasını başarı saymak yerine hem derlenmiş yapıyı hem de çalıştırılmış bir geri aramayı doğrulayın.<sup>[[8]](#references)</sup>

#### <span class="translation-source-anchor" id="merge-before-applying-global-transforms"></span>Genel dönüşümleri uygulamadan önce birleştirin

Costura gibi araçlarla kaynaklara gömme işlemi, yardımcı derlemeleri sıkıştırılmış kaynaklar olarak bırakır. Bu nedenle yalnızca dış modülü inceleyen bir gizleyici, bunların tür adlarını ve meta verilerini gözden kaçırır; her DLL'yi bağımsız olarak gizlemek ise derlemeler arası sözleşmelere uyumsuz adlar atanmasına yol açabilir. Önce derleme çıktılarını IL düzeyinde birleştirin (örneğin [ILRepack](https://github.com/gluck/il-repack) ile), ardından ortaya çıkan modüle tek bir yeniden adlandırma eşlemesi uygulayın.<sup>[[8]](#references)</sup>

```text
agent.exe + dependency DLLs
          -> ILRepack -> merged.exe
          -> dnlib IL/metadata transforms
          -> AsmResolver PE/resource patching
          -> final payload
```

Özel bir geçiş, yönetilen IL/meta veri dönüşümleri için [dnlib](https://github.com/0xd4d/dnlib)'i, yazma sonrası PE/kaynak yamalama içinse [AsmResolver](https://github.com/Washi1337/AsmResolver)'ı kullanabilir. Vaka çalışmasında, uygun `ldstr` talimatları, yeni oluşturulmuş 16 baytlık döngüsel XOR anahtarıyla desteklenen tamsayı belirteci/şifre çözücü çağrılarına dönüştürülürken; semboller ve ad alanları kısa, sıralı tanımlayıcılar yerine kurumsal tarza uygun inandırıcı adlarla eşleştirildi. Diğer geçişler, seçili derleyici/hata ayıklayıcı özniteliklerini kaldırdı, birleştirme/gömme başvurularını temizledi, kaynakları yeniden adlandırdı ve sürüm bilgilerini yamaladı. Her bağımsız derleme için adları, ölü kodu ve şifreleme malzemesini yeniden üretin: şifreli metni değiştirmek sabit baytları ortadan kaldırır, ancak sabit bir şifre çözücü ya da tanınabilir bir dönüşüm örüntüsü başlı başına bir imzadır.<sup>[[8]](#references)</sup>

#### <span class="translation-source-anchor" id="keep-dynamic-tasks-synchronized-with-the-payload"></span>Dinamik görevleri yükle eşzamanlı tutun

Apollo, görev kaynak kodunu sunucu tarafında derleyebilir, DLL baytlarını gönderebilir ve bunları `Assembly.Load()` ile yükleyebilir. Temel aracının herkese açık türleri yeniden adlandırıldığında, özgün API'ye göre derlenen sonraki görevler artık çözümlenemez. Dışa aktarılan yeniden adlandırma eşlemesini yüke özgü bir ABI öğesi olarak ele alın:<sup>[[8]](#references)</sup>

1. Eşlemeyi ve tür bağlamını tam yük/derleme tanımlayıcısına bağlayın.
2. Her görev derlemesinde bu eşlemeyi alın ve geçici bir kaynak ağacını yeniden yazın.
3. Yalnızca çözümlenmiş ad alanı, tür, iç içe/genel tür, alan ve özellik başvurularını yeniden yazın; ardından gizlenmiş birleştirilmiş derlemeye göre derleyin.
4. Görev tesliminden önce eksik veya eşleşmeyen eşlemeleri reddedin ve derlemeden sonra bir başlatma testi çalıştırın.

Körlemesine genel değiştirme güvenli değildir; çünkü bir tanımlayıcı dizede, yerel bildirimde, üye erişiminde, çerçeve türünde ya da ilgisiz bir ad alanında da bulunabilir. Metin/regex yeniden yazıcısı kullanılmaya devam edilecekse bu bağlamları açıkça koruyun ve eşleme şeması veya bir yeniden adlandırma geçişi her değiştiğinde regresyon testleri çalıştırın.<sup>[[8]](#references)</sup>

#### <span class="translation-source-anchor" id="make-reflection-contracts-namespace-independent"></span>Yansıma sözleşmelerini ad alanından bağımsız hâle getirin

`t.FullName.StartsWith("Tasks.")` denetimini kullanan keşif kodu, ad alanını kritik hâle getirir ve ad alanı eşlemesi değiştirildikten sonra başarısız olur. Bunun yerine kararlı bir tür ilişkisine göre keşif yapın; dağıtım hâlâ `t.Name` kullanıyorsa komut sınıfı adlarını koruyun:<sup>[[8]](#references)</sup>

```csharp
foreach (Type t in _tasksAsm.GetExportedTypes())
{
    if (t.IsSubclassOf(typeof(Tasking)) && !t.IsAbstract)
        _loadedTaskTypes[t.Name] = t;
}
```

Yeniden adlandırılmaması gereken, yansımanın görünür kıldığı adlar, serileştirici alanları, giriş noktaları ve derlemeler arası API'ler için açık bir izin listesi tutun. Son olarak sonucu ILSpy/dnSpy ile tersine derleyin, hem dosya hem de bellek gösterimlerini tarayın ve her komut/yükleyici yolunu bir EDR laboratuvarında deneyin; başarıyla başlayan bir derlemede bile yeniden adlandırma nedeniyle bozulan görevler veya yalnızca çalıştırıldıktan sonra tespit edilen davranışlar bulunabilir.<sup>[[8]](#references)</sup>

Bu aracının çok sayıda komutu var; bu açıdan bazı ek özellikleriyle Cobalt Strike'ın Beacon aracına oldukça benziyor. Desteklediği komutlardan bazıları:

### <span class="translation-source-anchor" id="common-actions"></span>Yaygın işlemler

- `cat`: Bir dosyanın içeriğini yazdırır
- `cd`: Geçerli çalışma dizinini değiştirir
- `cp`: Bir dosyayı bir konumdan diğerine kopyala
- `ls`: Geçerli dizindeki veya belirtilen yoldaki dosya ve dizinleri listeler
- `ifconfig`: Ağ bağdaştırıcılarını ve arayüzlerini görüntüler
- `netstat`: TCP ve UDP bağlantı bilgilerini görüntüler
- `pwd`: Geçerli çalışma dizinini yazdırır
- `ps`: Hedef sistemde çalışan süreçleri listeler (ek bilgilerle birlikte)
- `jobs`: Uzun süre çalışan görevlerle ilişkili tüm çalışan işleri listeler
- `download`: Hedef sistemden yerel makineye bir dosya indir
- `upload`: Yerel makinedeki bir dosyayı hedef sisteme yükler
- `reg_query`: Hedef sistemdeki kayıt defteri anahtarlarını ve değerlerini sorgular
- `reg_write_value`: Belirtilen bir kayıt defteri anahtarına yeni bir değer yazar
- `sleep`: Aracının uyku aralığını değiştirir; bu aralık, Mythic sunucusuna ne sıklıkta bağlanacağını belirler
- Kullanılabilir komutların tam listesini görmek için `help` komutunu kullanın. Daha pek çok komut vardır.

### <span class="translation-source-anchor" id="privilege-escalation"></span>Yetki yükseltme

- `getprivs`: Geçerli iş parçacığı belirtecinde mümkün olduğunca çok ayrıcalığı etkinleştirir
- `getsystem`: winlogon'a bir tanıtıcı açar ve belirteci çoğaltır; böylece ayrıcalıkları SYSTEM düzeyine yükseltir
- `make_token`: Yeni bir oturum açma oturumu oluşturup aracıya uygular ve başka bir kullanıcının kimliğine bürünmeyi sağlar
- `steal_token`: Başka bir süreçten birincil belirteç çalar ve aracının o sürecin kullanıcısının kimliğine bürünmesini sağlar
- `pth`: Pass-the-Hash saldırısı; aracının, açık metin parolasına ihtiyaç duymadan kullanıcının NTLM karmasını kullanarak kimlik doğrulaması yapmasını sağlar
- `mimikatz`: Bellekten veya SAM veritabanından kimlik bilgilerini, karmaları ve diğer hassas bilgileri çıkarmak için Mimikatz komutlarını çalıştırır
- `rev2self`: Aracının belirtecini birincil belirtecine döndürür ve ayrıcalıkları ilk düzeyine indirir
- `ppid`: Yeni bir üst süreç kimliği belirterek, istismar sonrası işler için üst süreci değiştirir ve iş yürütme bağlamı üzerinde daha iyi denetim sağlar
- `printspoofer`: Yazdırma biriktiricisi güvenlik önlemlerini atlamak ve ayrıcalıkları yükseltmek ya da kod çalıştırmak için PrintSpoofer komutlarını yürütür
- `dcsync`: Kullanıcının Kerberos anahtarlarını yerel makineyle eşitleyerek çevrimdışı parola kırma veya başka saldırılar yapılmasını sağlar
- `ticket_cache_add`: Kerberos biletini geçerli oturum açma oturumuna veya belirtilen bir oturuma ekleyerek biletin yeniden kullanılmasını ya da kimliğe bürünülmesini sağlar

### <span class="translation-source-anchor" id="process-execution"></span>Süreç yürütme

- `assembly_inject`: Uzak bir işleme .NET derleme yükleyicisi enjekte etmeyi sağlar
- `blockdlls`: Microsoft tarafından imzalanmamış DLL'lerin istismar sonrası görevler için yüklenmesini engeller
- `execute_assembly`: Bir .NET derlemesini aracının bağlamında yürütür
- `execute_coff`: Bir COFF dosyasını bellekte yürütür ve derlenmiş kodun bellek içi yürütülmesini sağlar
- `execute_pe`: Yönetilmeyen bir yürütülebilir dosyayı (PE) çalıştırır
- `keylog_inject`: Başka bir işleme tuş kaydedici enjekte eder ve tuş vuruşlarını Mythic'in tuş kaydı görünümüne aktarır
- `screenshot` / `screenshot_inject`: Geçerli masaüstünün görüntüsünü doğrudan yakalar veya
  hedef bir işlem/oturuma ekran görüntüsü derlemesi enjekte ederek yakalar
- `get_injection_techniques`: Kullanılabilir enjeksiyon tekniklerini ve şu anda seçili olanı gösterir
- `inline_assembly`: Bir .NET derlemesini atılabilir bir AppDomain içinde çalıştırarak aracının ana işlemini etkilemeden kodun geçici olarak yürütülmesini sağlar
- `register_assembly`: Daha sonra yürütülmek üzere bir .NET derlemesini kaydeder
- `register_file`: Daha sonra `execute_*` veya PowerShell görevlendirmesi için aracının önbelleğine bir dosya kaydeder
- `run`: Yürütülebilir dosyayı bulmak için sistemin PATH değişkenini kullanarak hedef sistemde bir ikili dosya çalıştırır
- `set_injection_technique`: İstismar sonrası görevler tarafından kullanılan enjeksiyon ilkelini değiştirir
- `shinject`: Uzak bir işleme kabuk kodu enjekte ederek rastgele kodun bellek içinde yürütülmesini sağlar
- `inject`: Aracının kabuk kodunu uzak bir işleme enjekte ederek aracının kodunun bellek içinde yürütülmesini sağlar
- `spawn`: Belirtilen yürütülebilir dosyada yeni bir aracı oturumu başlatarak kabuk kodunun yeni bir işlemde yürütülmesini sağlar
- `spawnto_x64` ve `spawnto_x86`: İstismar sonrası görevlerde kullanılan varsayılan ikili dosyayı, parametresiz kullanıldığında çok fazla iz bırakan `rundll32.exe` yerine belirtilen bir yolla değiştirir.

### <span class="translation-source-anchor" id="mythic-forge"></span>Mitik Forge

Bu özellik, hedef sistemde yürütülebilen önceden derlenmiş yük ve araçlardan oluşan bir depo olan Mythic Forge'dan **COFF/BOF dosyaları yüklemenizi** sağlar. Yüklenebilen tüm komutlarla, bunları BOF olarak geçerli aracı işleminde yürüterek yaygın işlemleri gerçekleştirmek mümkün olacaktır (genellikle ayrı bir işlem başlatmaya kıyasla daha iyi OPSEC sağlar).

Yüklemeye şununla başlayın:

```bash
./mythic-cli install github https://github.com/MythicAgents/forge.git
```

Ardından, Mythic Forge'daki COFF/BOF modüllerini görüntülemek ve seçip yürütülmek üzere aracının belleğine yüklemek için `forge_collections` komutunu kullanın. Varsayılan olarak Apollo'ya şu 2 koleksiyon eklenir:

- `forge_collections {"collectionName":"SharpCollection"}`
- `forge_collections {"collectionName":"SliverArmory"}`

Bir modül yüklendikten sonra, listede `forge_bof_sa-whoami` veya `forge_bof_sa-netuser` gibi başka bir komut olarak görünür.

BOF'lar için Forge'un Apollo'ya yalnızca tek bir düz argüman dizgesi **aktarmadığını** 
 unutmayın. BOF parametrelerini Mythic'in türlendirilmiş dizi biçimine eşler ve ardından Apollo'nun `execute_coff` akışına
 iletir. Forge ile yüklenen bir BOF
 beklenmedik davranıyorsa, yalnızca
 yazdığınız komut satırına değil, beklenen BOF argüman türlerine ve giriş noktasına bakın. Ayrıca Apollo'nun daha yeni BOF yükleyicisinin
 argüman işleme biçimini çok daha eski, 2.3.1 dönemi derlemelerine kıyasla değiştirdiğini unutmayın; dolayısıyla eski BOF'lar veya
 koleksiyonlar yalnızca sıralama beklentileri değiştiği için başarısız olabilir.

### <span class="translation-source-anchor" id="powershell--scripting-execution"></span>PowerShell ve betik yürütme

- `powershell_import`: Daha sonra yürütülmek üzere yeni bir PowerShell betiğini (.ps1) aracının önbelleğine aktarır
- `powershell`: Aracının bağlamında bir PowerShell komutu yürütür; gelişmiş betik oluşturma ve otomasyona olanak tanır
- `powerpick`: Fedakâr bir sürece PowerShell yükleyici derlemesi enjekte eder ve PowerShell günlüğü tutulmadan bir PowerShell komutu yürütür.
- `psinject`: Belirtilen bir süreçte PowerShell çalıştırarak betiklerin başka bir sürecin bağlamında hedefli biçimde yürütülmesini sağlar
- `shell`: cmd.exe'de komut çalıştırmaya benzer şekilde, aracının bağlamında bir kabuk komutu yürütür

### <span class="translation-source-anchor" id="lateral-movement"></span>Yanal Hareket

- `jump_psexec`: Önce Apollo aracı yürütülebilir dosyasını (apollo.exe) kopyalayıp çalıştırarak PsExec tekniğiyle yeni bir ana bilgisayara yanal hareket eder.
- `jump_wmi`: Önce Apollo aracı yürütülebilir dosyasını (apollo.exe) kopyalayıp çalıştırarak WMI tekniğiyle yeni bir ana bilgisayara yanal hareket eder.
- `link` ve `unlink`: Geri çağrılar arasında P2P bağlantıları (örneğin SMB/TCP üzerinden) kurar ve sonlandırır.
- `wmiexecute`: Kimliğe bürünme için isteğe bağlı kimlik bilgileri kullanarak WMI üzerinden yerel veya belirtilen uzak sistemde bir komut yürütür.
- `net_dclist`: Belirtilen etki alanının etki alanı denetleyicilerinin listesini alır; yanal hareket için olası hedefleri belirlemede kullanışlıdır.
- `net_localgroup`: Bilgisayar belirtilmezse varsayılan olarak localhost'u kullanarak belirtilen bilgisayardaki yerel grupları listeler.
- `net_localgroup_member`: Yerel veya uzak bilgisayarda belirtilen bir grubun üyelerini alarak belirli gruplardaki kullanıcıların listelenmesini sağlar.
- `net_shares`: Belirtilen bilgisayardaki uzak paylaşımları ve bunlara erişilebilirliği listeler; yanal hareket için olası hedefleri belirlemede kullanışlıdır.
- `socks`: Hedef ağda SOCKS 5 uyumlu bir vekil sunucu etkinleştirerek trafiğin ele geçirilmiş ana bilgisayar üzerinden tünellenmesini sağlar. proxychains gibi araçlarla uyumludur.
- `rpfwd`: Hedef ana bilgisayarda belirtilen bir bağlantı noktasını dinlemeye başlar ve trafiği Mythic üzerinden uzak bir IP adresine ve bağlantı noktasına ileterek hedef ağdaki hizmetlere uzaktan erişim sağlar.
- `listpipes`: Yerel sistemdeki tüm adlandırılmış kanalları listeler; IPC mekanizmalarıyla etkileşim kurarak yanal hareket veya ayrıcalık yükseltme için kullanışlı olabilir.

`jump_wmi` veya `wmiexecute` altında kullanılan daha düşük seviyeli WMI yürütme ilkelleri için [WmiExec](lateral-movement/wmiexec.md) sayfasına bakın. Daha kapsamlı pivot oluşturma yöntemleri için [Tünelleme ve Bağlantı Noktası Yönlendirme](../generic-hacking/tunneling-and-port-forwarding.md) sayfasına bakın.

### <span class="translation-source-anchor" id="miscellaneous-commands"></span>Çeşitli Komutlar
- `help`: Belirli komutlar hakkında ayrıntılı bilgi veya aracıdaki kullanılabilir tüm komutlar hakkında genel bilgi görüntüler.
- `clear`: Görevleri 'cleared' olarak işaretler; böylece aracılar tarafından alınamazlar. Tüm görevleri temizlemek için `all`, belirli bir görevi temizlemek için `task Num` belirtebilirsiniz.  


## <span class="translation-source-anchor" id="poseidon-agent"></span>[Poseidon Aracısı](https://github.com/MythicAgents/poseidon)

Poseidon, **Linux ve macOS** yürütülebilir dosyaları olarak derlenen bir Golang aracısıdır.

```bash
./mythic-cli install github https://github.com/MythicAgents/poseidon.git
```

### <span class="translation-source-anchor" id="current-buildprofile-notes-1"></span>Geçerli derleme/profil notları

- Geçerli Poseidon derlemeleri, hem `x86_64` hem de `arm64` mimarilerinde Linux ve macOS'u hedefler.
- Desteklenen çıktı biçimleri arasında yerel yürütülebilir dosyaların yanı sıra `dylib` ve `so` gibi paylaşımlı kitaplık tarzı çıktılar bulunur.
- Poseidon `http`, `websocket`, `tcp` ve `dynamichttp` protokollerini destekler; mevcut derleyiciler ayrıca `egress_order` ve yük devretme eşikleri gibi çoklu çıkış ayarları sunar.
- Poseidon'ın geçerli yetenek meta verileri ayrıca tarayıcı betiklerini, dosya/süreç tarayıcı entegrasyonunu, etkileşimli görev yürütmeyi, tuş kaydını, ekran görüntülerini, Push C2'yi, SOCKS'u, rpfwd'yi ve P2P'yi listeler. Bu sayede Poseidon, basit bir uzak kabuk olmaktan öte, gerçek bir Linux/macOS pivot düğümü olarak çalışabilir.
- Daha temiz ağ davranışına veya Go ikili dosyalarında ek gizlemeye ihtiyaç duyduğunuzda `proxy_bypass` ve `garble` gibi derleme zamanı seçeneklerini incelemeye değer.
- `pty`, Linux/macOS
  işlemleri için kullanışlı yeni iyileştirmelerden biridir; etkileşimli bir PTY açar ve eski `sleep 0` SOCKS geçici çözümüne başvurmadan daha kapsamlı terminal etkileşimi için Mythic tarafında bir bağlantı noktası açabilir.
  + SOCKS geçici çözümü.
- Poseidon'ın güncel belgeleri, özellikle macOS ağırlıklı
  operasyonel teknikler açısından ilgi çekicidir: `jxa`, JavaScript for Automation'ı bellek içinde çalıştırır,
  `screencapture` oturum açmış kullanıcının masaüstünün görüntüsünü alır, `clipboard_monitor` pano değişikliklerini akış halinde iletir
  `execute_library` yerel bir dylib yükler ve içindeki bir
  işlevi çağırır; `libinject` ise uzak bir sürecin diskteki bir dylib'i yüklemesini zorlar.
- Uzun süre çalışan işler için Poseidon'ın istismar sonrası çalışmaları
  zorla sonlandırılabilen değil, işbirlikçi goroutine'ler/iş parçacıkları içinde yürüttüğünü unutmayın. Belgeler
  ayrıca şu anda yerleşik bir aracı
  gizleme özelliği olmadığını açıkça belirtiyor; bu nedenle derleme/profil düzeyindeki teknikler, yoğun biçimde
  gizlenmiş ticari implantlara kıyasla daha önemlidir.

Mythic destekli operasyonlar, JAMF'nin kötüye kullanımı veya C2 olarak MDM fikirleriyle ilgili macOS'a özgü teknikler için [macOS Red Teaming](../macos-hardening/macos-red-teaming/README.md) sayfasına bakın.

Linux veya macOS'ta kullanıldığında bazı ilginç komutları vardır:

### <span class="translation-source-anchor" id="common-actions-1"></span>Yaygın işlemler

- `cat`: Bir dosyanın içeriğini yazdırır
- `cd`: Geçerli çalışma dizinini değiştirir
- `chmod`: Bir dosyanın izinlerini değiştirir
- `config`: Mevcut yapılandırmayı ve ana bilgisayar bilgilerini görüntüle
- `cp`: Bir dosyayı bir konumdan diğerine kopyala
- `curl`: İsteğe bağlı başlıklar ve yöntemle tek bir web isteği yürüt
- `upload`: Hedefe bir dosya yükle
- `download`: Hedef sistemden yerel makineye bir dosya indir
- Ve daha fazlası

### <span class="translation-source-anchor" id="search-sensitive-information"></span>Hassas Bilgileri Ara

- `triagedirectory`: Hassas dosyalar veya kimlik bilgileri gibi ilgi çekici dosyaları bir ana bilgisayardaki dizinde bul.
- `getenv`: Mevcut tüm ortam değişkenlerini al.

### <span class="translation-source-anchor" id="macos-specific-tradecraft"></span>macOS'a özgü tradecraft

- `jxa`: `OSAScript` aracılığıyla bellekte JavaScript for Automation çalıştır; bu, ayrı betik dosyaları bırakmadan yerel macOS üzerinde istismar sonrası işlemler için kullanışlıdır.
- `clipboard_monitor`: Panoyu düzenli aralıklarla kontrol edip değişiklikleri Mythic'e bildir; kopyala/yapıştır işlemlerine dayanan kimlik bilgisi veya belirteç hırsızlığı iş akışlarında kullanışlıdır.
- `screencapture`: macOS'ta kullanıcının masaüstünü yakala.
- `execute_library`: Diskten bir dylib yükle ve belirli bir dışa aktarılmış işlevi çağır.
- `libinject`: Başka bir macOS sürecini diskten dylib yüklemeye zorlayan bir kabuk kodu taslağı enjekte et.
- `persist_launchd`: Doğrudan aracıdan LaunchAgent / LaunchDaemon kalıcılığı oluştur.

### <span class="translation-source-anchor" id="move-laterally"></span>Yanal hareket et

- `ssh`: Belirlenen kimlik bilgilerini kullanarak ana bilgisayara SSH ile bağlan ve ssh sürecini başlatmadan bir PTY aç.
- `sshauth`: Belirlenen kimlik bilgilerini kullanarak belirtilen ana bilgisayarlara SSH ile bağlan. Bunu ayrıca SSH üzerinden uzak ana bilgisayarlarda belirli bir komut yürütmek veya SCP ile dosya kopyalamak için de kullanabilirsin.
- `link_tcp`: TCP üzerinden başka bir aracıya bağlanarak aracılar arasında doğrudan iletişim kurulmasını sağlar.
- `link_webshell`: Webshell P2P profiliyle bir aracıya bağlanarak aracının web arayüzüne uzaktan erişim sağlar.
- `rpfwd`: Ters bağlantı noktası yönlendirmesini başlat veya durdur; hedef ağdaki hizmetlere uzaktan erişim sağlar.
- `socks`: Hedef ağda bir SOCKS5 proxy'si başlat veya durdur; trafiğin güvenliği ihlal edilmiş ana bilgisayar üzerinden tünellenmesini sağlar. Proxychains gibi araçlarla uyumludur.
- `portscan`: Açık bağlantı noktalarını bulmak için ana bilgisayarları tara; yanal hareket veya daha ileri saldırılar için olası hedefleri belirlemede kullanışlıdır.

### <span class="translation-source-anchor" id="process-execution-1"></span>Süreç yürütme

- `shell`: Hedef sistemde komutları doğrudan yürütmeye olanak tanıyarak /bin/sh aracılığıyla tek bir kabuk komutu yürütür.
- `run`: Hedef sistemde ikili dosyaların veya betiklerin yürütülmesine olanak tanıyarak diskten bir komutu bağımsız değişkenleriyle birlikte yürütür.
- `pty`: Hedef sistemdeki kabukla doğrudan etkileşime olanak tanıyan etkileşimli bir PTY açar.

## <span class="translation-source-anchor" id="sage-supervised-tasking-through-mythic"></span>Sage: Mythic üzerinden denetimli görev yürütme

[Sage](https://github.com/MythicAgents/sage), bir Mythic sohbet kapsayıcısıdır; implant veya ilk erişim aracı değildir. Mythic v4.0.15 veya sonraki bir sürümün yanı sıra model sağlayıcısı kimlik bilgileri ya da OpenAI uyumlu bir uç nokta gerektirir. Hedefte işlem yapmak için ayrıca etkin bir payload geri çağrısı gerekir. Sage'i Mythic dizininden yükleyin, `Sage` modeliyle bir sohbet kanalı oluşturun ve modelini ve kimlik bilgilerini yapılandırın. Salt okunur `conversation` modunda başlayın; görev yürütülmesini onaylamaya hazır olduğunuzda `supervised` moduna geçin.<sup>[[9]](#references)[[10]](#references)</sup>

```bash
sudo ./mythic-cli install github https://github.com/MythicAgents/sage
```

Yetkili ve hedef odaklı bir AD işlemi için şu iş akışını kullanın:<sup>[[9]](#references)[[10]](#references)[[11]](#references)</sup>

1. Amaçlanan geri çağrının etkin olduğunu doğrulayın. Sage'in [saldırı yollarını](active-directory-methodology/bloodhound.md) sorgulaması gerekiyorsa BloodHound'u bağlayın; denetimli sohbet onsuz da çalışabilir. `collect-graph` yeteneği, bir geri çağrı üzerinden dizin verilerini toplar ve BloodHound'a aktarır; ancak otomatik toplama, desteklenen bir payload profili gerektirir. Belgelenmiş profiller Apollo ve Merlin'dir; yalnızca Apollo'nun canlı ortamda çalıştığı doğrulanmıştır.
2. Kanalı `supervised` olarak ayarlayın ve istekler arasında bir hedefi korumak için `/goal <scoped objective>` kullanın. Doğrudan bir görev için Mythic onay kartındaki geri çağrıyı, komutu ve bağımsız değişkenleri inceleyin. Bir yetenek kartı, temelindeki birden fazla Mythic görevini onaylayabilir; bu nedenle kabul etmeden önce kapsamını inceleyin. Reddet seçeneği bu eylemi atlar; Yanıtla seçeneği ise yeni bir öneri için yönlendirme sağlar.
3. Her adımın ardından `/state` çıktısını inceleyin. Sage, bir doğrulayıcı bunu Mythic görev çıktısına, dosyalara, kimlik bilgilerine veya geri çağrı kayıtlarına ya da payload tarafından toplanan BloodHound verilerine bağlayabildiğinde bir yeteneğin tamamlandığını kaydeder. Beklemedeki bir satır, sonraki bir yeteneğin ön koşulunu karşılamaz. Onaylanan bir görev, doğrulanmış çıktı olmadan bekleme süresini aşarsa yeniden denemeyi onaylamadan önce Mythic görev kimliğini inceleyin; sonuç hâlâ bilinmiyor.

Sage, doğrudan görevler için sabit bir payload gerektirmek yerine yüklü ajanları ve komut şemalarını Mythic'ten keşfeder. Önerilen komutu, geri çağrının yüklenmiş komutlarına ve parametre şemasına göre denetler. Otomatik yetenekler yine de payload'a özgü bağdaştırıcılara bağlıdır; bir komutun keşfedilmesi, her yeteneğin bu ajanla çalıştığını kanıtlamaz.<sup>[[9]](#references)[[10]](#references)</sup> Değişen bir şema veya kayıtlı dosya bağlaması, doğrudan görevi yeni bir onay alınana kadar durdurur. Kanal belirtecinin ayrıca eşleşen Mythic kapsamına da sahip olması gerekir (örneğin görev gönderme için `task.write`); aksi takdirde korumalı araç devre dışı kalır.<sup>[[9]](#references)[[11]](#references)</sup>

Sage'in yetenek katmanı, gözlemlenen Mythic ve BloodHound durumuna göre eylemleri seçer ve etkileri yalnızca doğrulama sonrasında kaydeder. `gpo-controlled-system-exec`, `adcs-esc-certificate-enroll` ve `dcsync-account` yetenekleri yine ilgili erişimi gerektirir; bunlar temel [GPO kötüye kullanımının](active-directory-methodology/acl-persistence-abuse/#sharpgpoabuse---abuse-gpo) yerini almaz, [AD CS](active-directory-methodology/ad-certificates.md) veya [DCSync](active-directory-methodology/dcsync.md) ön koşullarını da ortadan kaldırmaz.<sup>[[9]](#references)[[11]](#references)</sup>

Araç destekli eylemler için onaylı bir ikili dosyayı Sage'in `Payload_Type/sage/tools/` bırakma alanına yerleştirin. `/tools staged`, kullanılabilir dosyaları listeler. Denetimli modda Sage, ayrı bir onay kartı olmadan `file.write` ile eksik bir dosyayı Mythic'in operasyon dosya deposuna ekleyebilir; bu, dosyayı bir geri aramaya yüklemez veya bir hedefte çalıştırmaz. Daha sonraki bir geri arama görevi onay gerektirir.<sup>[[9]](#references)[[11]](#references)</sup>

`auto` modu, her eylem için alınan onay gerekliliğini kaldırır ve yalnızca bir GOAD laboratuvarında denenmiştir. `supervised` modundaki bir kanal hedefi onay gerekliliklerini **kaldırmaz** .<sup>[[9]](#references)[[10]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [Mythic Topluluk Aracısı Özellik Matrisi](https://mythicmeta.github.io/overview/agent_matrix.html)
- [2] [Apollo README dosyası](https://github.com/MythicAgents/Apollo/blob/master/README.md)
- [3] [Mythic v3.2 Öne Çıkanlar: Etkileşimli Görev Atama, Push C2 ve Dinamik Dosya Tarayıcısı](https://posts.specterops.io/mythic-v3-2-highlights-interactive-tasking-push-c2-and-dynamic-file-browser-7035065e2b3d)
- [4] [Tarayıcı Betikleri - Mythic Belgeleri](https://docs.mythic-c2.net/operational-pieces/browser-scripts)
- [5] [Mythic 3.3->3.4 Güncellemeleri](https://docs.mythic-c2.net/updating/mythic-3.3-greater-than-3.4-updates)
- [6] [Mythic'in Gizli Mücevherleriyle Kırmızı Takım Operasyonlarını Dönüştürmek: Tarayıcı Betikleme](https://specterops.io/blog/2025/08/21/transforming-red-team-ops-with-mythics-hidden-gems-browser-scripting/)
- [7] [Elastic koruma-artifaktları: Multi_Trojan_Mythic YARA kuralları](https://github.com/elastic/protections-artifacts/blob/main/yara/rules/Multi_Trojan_Mythic.yar)
- [8] [Çatallamadan Çerçeveye: Apollo'yu Değiştirmek Bize Aracı Sızması Hakkında Ne Öğretti?](https://bishopfox.com/blog/from-fork-to-framework-what-modifying-apollo-taught-us-about-agent-invasion)
- [9] [Sage README](https://github.com/MythicAgents/sage)
- [10] [Sage: Mythic'e Entegre Edilmiş, Varsayılan İhlal Operasyonları için Yapay Zekâ](https://specterops.io/blog/2026/11/10/sage-ai-for-assumed-breach-operations-built-into-mythic/)
- [11] [Sage araçları ve yetenekleri başvuru kaynağı](https://github.com/MythicAgents/sage/blob/main/docs/reference/TOOLS_AND_CAPABILITIES.md)
