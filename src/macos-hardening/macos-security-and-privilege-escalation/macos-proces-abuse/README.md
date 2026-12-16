# <span class="translation-source-anchor" id="macos-process-abuse"></span>macOS İşlem İstismarı

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="processes-basic-information"></span>Süreçler: Temel Bilgiler

Bir süreç, çalışan bir yürütülebilir dosyanın örneğidir; ancak süreçler kod çalıştırmaz, bunu iş parçacıkları yapar. Bu nedenle **süreçler, çalışan iş parçacıklarını barındıran** ve onlara bellek, tanımlayıcılar, bağlantı noktaları, izinler vb. sağlayan yapılardır...

Geleneksel olarak süreçler, **`fork`** çağrısıyla başka süreçlerin (PID 1 hariç) içinde başlatılırdı. Bu çağrı mevcut sürecin tam bir kopyasını oluştururdu; ardından **alt süreç** genellikle yeni yürütülebilir dosyayı yükleyip çalıştırmak için **`execve`** çağrısı yapardı. Daha sonra, bellek kopyalama işlemi yapmadan bu süreci hızlandırmak için **`vfork`** kullanıma sunuldu.\
Ardından, **`posix_spawn`** kullanıma sunuldu; **`vfork`** ile **`execve`** işlemlerini tek bir çağrıda birleştiriyor ve şu bayrakları kabul ediyordu:

- `POSIX_SPAWN_RESETIDS`: Etkin kimlikleri gerçek kimliklere sıfırla
- `POSIX_SPAWN_SETPGROUP`: Süreç grubu üyeliğini ayarla
- `POSUX_SPAWN_SETSIGDEF`: Sinyal varsayılan davranışını ayarla
- `POSIX_SPAWN_SETSIGMASK`: Sinyal maskesini ayarla
- `POSIX_SPAWN_SETEXEC`: Aynı süreçte exec çalıştır (`execve` gibi, ancak daha fazla seçenekle)
- `POSIX_SPAWN_START_SUSPENDED`: Askıya alınmış olarak başlat
- `_POSIX_SPAWN_DISABLE_ASLR`: ASLR devre dışıyken başlat
- `_POSIX_SPAWN_NANO_ALLOCATOR:` libmalloc'ın Nano ayırıcısını kullan
- `_POSIX_SPAWN_ALLOW_DATA_EXEC:` Veri segmentlerinde `rwx` iznine izin ver
- `POSIX_SPAWN_CLOEXEC_DEFAULT`: Varsayılan olarak exec(2) sırasında tüm dosya tanımlayıcılarını kapat
- `_POSIX_SPAWN_HIGH_BITS_ASLR:` ASLR kaymasının üst bitlerini rastgeleleştir

Ayrıca `posix_spawn`, başlatılan sürecin özelliklerini denetleyen **`posix_spawnattr`** ayarlarını ve dosya tanımlayıcılarını değiştiren **`posix_spawn_file_actions`** girdilerini kabul eder.

Bir süreç sona erdiğinde **ebeveyn sürece dönüş kodunu** `SIGCHLD` sinyaliyle gönderir (ebeveyn sona ermişse yeni ebeveyn PID 1 olur). Ebeveynin bu değeri almak için `wait4()` veya `waitid()` çağrısı yapması gerekir; bu gerçekleşene kadar alt süreç, listede görünmeye devam ettiği ancak kaynak tüketmediği zombi durumunda kalır.

### <span class="translation-source-anchor" id="pids"></span>PID'ler

PID'ler, yani süreç tanımlayıcıları, benzersiz bir süreci tanımlar. XNU'da **PID'ler** **64 bittir** , monotonik olarak artar ve (kötüye kullanımı önlemek için) **asla başa sarmaz** .

### <span class="translation-source-anchor" id="process-groups-sessions--coalations"></span>Süreç Grupları, Oturumlar ve Birleşimler

**Süreçler** , yönetilmelerini kolaylaştırmak için **gruplara** eklenebilir. Örneğin, bir kabuk betiğindeki komutlar aynı işlem grubunda yer alır; bu nedenle örneğin kill kullanarak **hepsine birlikte sinyal göndermek** mümkündür.\
İşlemleri **oturumlar içinde gruplamak** da mümkündür. Bir işlem bir oturum başlattığında (`setsid(2)`), kendi oturumlarını başlatmadıkları sürece alt işlemleri bu oturuma dahil edilir.

Darwin'de işlemleri gruplamanın bir başka yolu da koalisyonlardır. Bir koalisyona katılan işlem, havuz kaynaklarına erişebilir, bir defter paylaşabilir veya Jetsam'a maruz kalabilir. Koalisyonların farklı rolleri vardır: Lider, XPC hizmeti ve Uzantı.

### <span class="translation-source-anchor" id="credentials--personae"></span>Kimlik Bilgileri ve Personalar

Her işlem, sistemdeki **ayrıcalıklarını tanımlayan** **kimlik bilgilerine** sahiptir. Her işlemin bir birincil `uid` ve bir birincil `gid` değeri vardır (ancak birden çok gruba üye olabilir).\
İkili dosyada `setuid/setgid` biti varsa kullanıcı ve grup kimliğini değiştirmek de mümkündür.\
**Yeni uid/gid değerleri ayarlamak** için çeşitli işlevler vardır.

**`persona`** sistem çağrısı, **alternatif** bir **kimlik bilgileri** kümesi sağlar. Bir persona benimsemek, onun uid, gid ve grup üyeliklerini **aynı anda** devralmak anlamına gelir. [**Kaynak kodunda**](https://github.com/apple/darwin-xnu/blob/main/bsd/sys/persona.h) şu yapıyı bulmak mümkündür:

```c
struct kpersona_info { uint32_t persona_info_version;
    uid_t    persona_id; /* overlaps with UID */
    int      persona_type;
    gid_t    persona_gid;
    uint32_t persona_ngroups;
    gid_t    persona_groups[NGROUPS];
    uid_t    persona_gmuid;
    char     persona_name[MAXLOGNAME + 1];

    /* TODO: MAC policies?! */
}
```

## <span class="translation-source-anchor" id="threads-basic-information"></span>İş Parçacıklarının Temel Bilgileri

1. **POSIX iş parçacıkları (pthreads):** macOS, C/C++ için standart iş parçacığı API'sinin bir parçası olan POSIX iş parçacıklarını (`pthreads`) destekler. macOS'taki pthreads uygulaması, herkese açık `libpthread` projesinden gelen `/usr/lib/system/libsystem_pthread.dylib` dosyasında bulunur. Bu kitaplık, iş parçacıklarını oluşturmak ve yönetmek için gereken işlevleri sağlar.
2. **İş Parçacıkları Oluşturma:** Yeni iş parçacıkları oluşturmak için `pthread_create()` işlevi kullanılır. Dahili olarak bu işlev, XNU çekirdeğine (macOS'un temel aldığı çekirdeğe) özgü daha alt düzey bir sistem çağrısı olan `bsdthread_create()` işlevini çağırır. Bu sistem çağrısı, zamanlama ilkeleri ve yığın boyutu da dahil olmak üzere iş parçacığı davranışını belirten, `pthread_attr` (öznitelikler) öğesinden türetilen çeşitli bayrakları alır.
   - **Varsayılan Yığın Boyutu:** Yeni iş parçacıkları için varsayılan yığın boyutu 512 KB'tır. Bu boyut tipik işlemler için yeterlidir; ancak daha fazla veya daha az alana ihtiyaç duyulursa iş parçacığı öznitelikleri aracılığıyla ayarlanabilir.
3. **İş Parçacığı Başlatma:** İş parçacığı kurulumu sırasında kritik öneme sahip olan `__pthread_init()` işlevi, yığının konumu ve boyutu gibi bilgileri içerebilen ortam değişkenlerini ayrıştırmak için `env[]` bağımsız değişkenini kullanır.

#### <span class="translation-source-anchor" id="thread-termination-in-macos"></span>macOS'ta İş Parçacıklarının Sonlandırılması

1. **İş Parçacıklarından Çıkma:** İş parçacıkları genellikle `pthread_exit()` çağrılarak sonlandırılır. Bu işlev, iş parçacığının düzgün biçimde çıkmasını sağlar; gerekli temizliği yapar ve iş parçacığının katılmasını bekleyenlere bir dönüş değeri göndermesine olanak tanır.
2. **İş Parçacığı Temizliği:** `pthread_exit()` çağrıldığında, ilişkili tüm iş parçacığı yapılarını kaldıran `pthread_terminate()` işlevi çağrılır. Mach iş parçacığı portlarını serbest bırakır (Mach, XNU çekirdeğindeki iletişim alt sistemidir) ve iş parçacığıyla ilişkili çekirdek düzeyindeki yapıları kaldıran `bsdthread_terminate` sistem çağrısını yapar.

#### <span class="translation-source-anchor" id="synchronization-mechanisms"></span>Eşzamanlama Mekanizmaları

Paylaşılan kaynaklara erişimi yönetmek ve yarış koşullarını önlemek için macOS çeşitli eşzamanlama ilkelleri sunar. Bunlar, veri bütünlüğünü ve sistem kararlılığını sağlamak açısından çok iş parçacıklı ortamlarda kritik öneme sahiptir:

1. **Mutex’ler:**
   - **Normal Mutex (İmza: 0x4D555458):** 60 bayt bellek alanı kullanan standart bir mutex (mutex için 56 bayt, imza için 4 bayt).
   - **Hızlı Mutex (İmza: 0x4d55545A):** Normal mutex’e benzer, ancak daha hızlı işlemler için optimize edilmiştir ve yine 60 bayt boyutundadır.
2. **Koşul Değişkenleri:**
   - Belirli koşulların gerçekleşmesini beklemek için kullanılır; boyutu 44 bayttır (40 bayt ve 4 baytlık imza).
   - **Koşul Değişkeni Nitelikleri (İmza: 0x434e4441):** Koşul değişkenlerinin yapılandırma nitelikleri; boyutu 12 bayttır.
3. **Bir Kez Değişkeni (İmza: 0x4f4e4345):**
   - Bir başlatma kodu parçasının yalnızca bir kez yürütülmesini sağlar. Boyutu 12 bayttır.
4. **Okuma-Yazma Kilitleri:**
   - Birden çok okuyucuya veya aynı anda tek bir yazıcıya izin vererek paylaşılan verilere verimli erişim sağlar.
   - **Okuma-Yazma Kilidi (İmza: 0x52574c4b):** Boyutu 196 bayttır.
   - **Okuma-Yazma Kilidi Nitelikleri (İmza: 0x52574c41):** Okuma-yazma kilitlerinin nitelikleridir; boyutu 20 bayttır.

> [!TIP]
> Bu nesnelerin son 4 baytı taşmaları algılamak için kullanılır.

### <span class="translation-source-anchor" id="thread-local-variables-tlv"></span>İş Parçacığı Yerel Değişkenleri (TLV)

Mach-O dosyaları (macOS çalıştırılabilir dosyalarının biçimi) bağlamında **İş Parçacığı Yerel Değişkenleri (TLV)** , çok iş parçacıklı bir uygulamada **her iş parçacığına** özgü değişkenleri bildirmek için kullanılır. Bu sayede her iş parçacığının bir değişkene ait ayrı bir örneği olur; böylece mutex gibi açık eşzamanlama mekanizmalarına gerek kalmadan çakışmalar önlenir ve veri bütünlüğü korunur.

C ve ilgili dillerde, iş parçacığına yerel bir değişkeni **`__thread`** anahtar sözcüğünü kullanarak bildirebilirsiniz. Örneğinizde şöyle çalışır:

```c
cCopy code__thread int tlv_var;

void main (int argc, char **argv){
    tlv_var = 10;
}
```

Bu kod parçacığı, `tlv_var` değişkenini iş parçacığına yerel olarak tanımlar. Bu kodu çalıştıran her iş parçacığının kendine ait bir `tlv_var` değişkeni olur ve bir iş parçacığının `tlv_var` üzerinde yaptığı değişiklikler başka bir iş parçacığındaki `tlv_var` değişkenini etkilemez.

Mach-O ikili dosyasında iş parçacığına yerel değişkenlerle ilgili veriler belirli bölümlerde düzenlenir:

- **`__DATA.__thread_vars`**: Bu bölüm, iş parçacığına yerel değişkenlerin türleri ve başlatma durumları gibi meta verilerini içerir.
- **`__DATA.__thread_bss`**: Bu bölüm, açıkça başlatılmayan iş parçacığına yerel değişkenler için kullanılır. Sıfırla başlatılan veriler için ayrılmış belleğin bir parçasıdır.

Mach-O, bir iş parçacığı sona erdiğinde iş parçacığına yerel değişkenleri yönetmek için **`tlv_atexit`** adlı özel bir API de sunar. Bu API, iş parçacığı sonlandığında iş parçacığına yerel verileri temizleyen özel işlevler olan **yıkıcıları kaydetmenize** olanak tanır.

### <span class="translation-source-anchor" id="threading-priorities"></span>İş Parçacığı Öncelikleri

İş parçacığı önceliklerini anlamak, işletim sisteminin hangi iş parçacıklarını ne zaman çalıştıracağına nasıl karar verdiğine bakmayı gerektirir. Bu karar, her iş parçacığına atanan öncelik düzeyinden etkilenir. macOS ve Unix benzeri sistemlerde bu işlem `nice`, `renice` ve Hizmet Kalitesi (QoS) sınıfları gibi kavramlarla yürütülür.

#### <span class="translation-source-anchor" id="nice-and-renice"></span>Nice ve Renice

1. **Güzel:**
   - Bir işlemin `nice` değeri, önceliğini etkileyen bir sayıdır. Her işlemin -20 (en yüksek öncelik) ile 19 (en düşük öncelik) arasında bir nice değeri vardır. Bir işlem oluşturulduğunda varsayılan nice değeri genellikle 0'dır.
   - Daha düşük bir nice değeri (-20'ye daha yakın), işlemi daha "bencil" kılar ve nice değeri daha yüksek olan diğer işlemlere kıyasla ona daha fazla CPU süresi sağlar.
2. **Önceliği yeniden ayarla:**
   - `renice`, hâlihazırda çalışan bir işlemin nice değerini değiştirmek için kullanılan bir komuttur. Yeni nice değerlerine göre CPU süresi tahsisini artırıp azaltarak işlemlerin önceliğini dinamik olarak ayarlamak için kullanılabilir.
   - Örneğin, bir işlemin geçici olarak daha fazla CPU kaynağına ihtiyacı varsa, `renice` kullanarak nice değerini düşürebilirsiniz.

#### <span class="translation-source-anchor" id="quality-of-service-qos-classes"></span>Hizmet Kalitesi (QoS) Sınıfları

QoS sınıfları, özellikle **Grand Central Dispatch (GCD)**'i destekleyen macOS gibi sistemlerde, iş parçacığı önceliklerini ele almanın daha modern bir yoludur. QoS sınıfları, geliştiricilerin işleri önem veya aciliyet düzeylerine göre farklı seviyelerde **sınıflandırmasına** olanak tanır. macOS, iş parçacıklarının önceliklerini bu QoS sınıflarına göre otomatik olarak yönetir:

1. **Kullanıcı Etkileşimli:**
   - Bu sınıf, kullanıcıyla o anda etkileşim hâlinde olan veya iyi bir kullanıcı deneyimi sunmak için anında sonuç gerektiren görevler içindir. Arayüzün duyarlı kalması için bu görevlere en yüksek öncelik verilir (ör. animasyonlar veya olay işleme).
2. **Kullanıcı Tarafından Başlatılan:**
   - Bunlar, kullanıcının başlattığı ve bir belgeyi açmak veya hesaplama gerektiren bir düğmeye tıklamak gibi anında sonuç beklediği görevlerdir. Öncelikleri yüksektir ancak kullanıcı etkileşimli görevlerin altındadır.
3. **Yardımcı:**
   - Bu görevler uzun süre çalışır ve genellikle bir ilerleme göstergesi sunar (ör. dosya indirme, veri içe aktarma). Öncelikleri kullanıcı tarafından başlatılan görevlerden düşüktür ve hemen tamamlanmaları gerekmez.
4. **Arka Plan:**
   - Bu sınıf, arka planda çalışan ve kullanıcı tarafından görülmeyen görevler içindir. Dizin oluşturma, eşitleme veya yedekleme gibi görevler buna örnek verilebilir. Bu görevlerin önceliği en düşüktür ve sistem performansını çok az etkilerler.

QoS sınıflarını kullanırken geliştiricilerin kesin öncelik sayılarını yönetmesi gerekmez; bunun yerine görevin niteliğine odaklanabilirler. Sistem de CPU kaynaklarını buna göre en iyi şekilde kullanır.

Ayrıca, zamanlayıcının dikkate alacağı bir dizi zamanlama parametresini belirtmek için kullanılan farklı **iş parçacığı zamanlama ilkeleri** de vardır. Bu, `thread_policy_[set/get]` kullanılarak yapılabilir. Bu, yarış durumu saldırılarında yararlı olabilir.

## <span class="translation-source-anchor" id="macos-process-abuse-1"></span>macOS İşlem İstismarı

macOS, **işlemlerin etkileşim kurması, iletişim kurması ve veri paylaşması** için birçok mekanizma sağlar. Bu mekanizmalar normal sistem işleyişi için gerekli olsa da saldırganlar bunları kod enjeksiyonu, kod yürütme veya verilere erişim amacıyla kötüye kullanabilir.

### <span class="translation-source-anchor" id="library-injection"></span>Kitaplık Enjeksiyonu

Kitaplık Enjeksiyonu, saldırganın **bir işlemi kötü amaçlı bir kitaplık yüklemeye zorladığı** bir tekniktir. Enjekte edildikten sonra kitaplık, hedef işlemin bağlamında çalışır ve saldırgana işlemle aynı izinleri ve erişimi sağlar.


{{#ref}}
macos-library-injection/
{{#endref}}

### <span class="translation-source-anchor" id="reflective-mach-o-loading"></span>Yansıtmalı Mach-O Yükleme

{{#ref}}
reflective-mach-o-loading.md
{{#endref}}

### <span class="translation-source-anchor" id="function-hooking"></span>İşlev Kancalama

İşlev Kancalama, yazılım kodundaki işlev çağrılarını veya iletileri **araya girerek yakalamayı** içerir. Saldırgan, işlevleri kancalayarak bir işlemin davranışını **değiştirebilir** , hassas verileri gözlemleyebilir veya yürütme akışını kontrol altına alabilir.


{{#ref}}
macos-function-hooking.md
{{#endref}}

### <span class="translation-source-anchor" id="arm64arm64e-call-stack-spoofing"></span>ARM64/ARM64e Çağrı Yığını Sahteciliği

Bu sayfada ARM64 unwind meta verileri, arm64e PAC kısıtlamaları ve sentetik çağrı zincirleri ele alınmaktadır.

{{#ref}}
arm64-arm64e-call-stack-spoofing.md
{{#endref}}

### <span class="translation-source-anchor" id="inter-process-communication"></span>İşlemler Arası İletişim

İşlemler Arası İletişim (IPC), ayrı işlemlerin **verileri paylaşma ve alışverişinde bulunma** yöntemlerini ifade eder. IPC birçok meşru uygulama için temel olsa da işlem yalıtımını aşmak, hassas bilgileri sızdırmak veya yetkisiz eylemlerde bulunmak için de kötüye kullanılabilir.


{{#ref}}
macos-ipc-inter-process-communication/
{{#endref}}

### <span class="translation-source-anchor" id="electron-applications-injection"></span>Electron Uygulamalarına Enjeksiyon

Belirli ortam değişkenleriyle çalıştırılan Electron uygulamaları işlem enjeksiyonuna karşı savunmasız olabilir:


{{#ref}}
macos-electron-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="chromium-injection"></span>Chromium Enjeksiyonu

Tuş vuruşlarını ve trafiği çalmanın, çerezleri ele geçirmenin ve sayfalara betikler enjekte etmenin mümkün olduğu bir **tarayıcı ortasında adam saldırısı** gerçekleştirmek için `--load-extension` ve `--use-fake-ui-for-media-stream` işaretlerini kullanmak mümkündür:


{{#ref}}
macos-chromium-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="dirty-nib"></span>Kirli NIB

NIB dosyaları, bir uygulamadaki kullanıcı arayüzü (UI) öğelerini ve bunların etkileşimlerini **tanımlar** . Ancak, bu dosyalar **keyfi komutlar çalıştırabilir** ve **Gatekeeper,** **NIB dosyası değiştirilmiş** olsa bile daha önce çalıştırılmış bir uygulamanın yeniden çalıştırılmasını engellemez. Bu nedenle, keyfi programların keyfi komutlar çalıştırmasını sağlamak için kullanılabilirler:


{{#ref}}
macos-dirty-nib.md
{{#endref}}

### <span class="translation-source-anchor" id="java-applications-injection"></span>Java Uygulamalarına Enjeksiyon

Uygulama başlamadan önce **`_JAVA_OPTIONS`**, **`JAVA_TOOL_OPTIONS`** veya **`JDK_JAVA_OPTIONS`** aracılığıyla JVM seçeneklerini enjekte etmek ve bir Java ya da yerel aracı yüklemek mümkündür.


{{#ref}}
macos-java-apps-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="nodejs-injection"></span>Node.js Enjeksiyonu

**`NODE_OPTIONS`** , `--require` (dosya) veya `--import data:text/javascript,…` (dosyasız, Node ≥ 20.6) aracılığıyla saldırganın JavaScript kodunu önceden yükler; **`NODE_REPL_EXTERNAL_MODULE`** ise etkileşimli bir REPL'e modül yükler, ve **`ELECTRON_RUN_AS_NODE`** , Electron ikili dosyalarında tüm bunları yeniden etkinleştirir.

{{#ref}}
macos-nodejs-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="net-applications-injection"></span>.Net Uygulamalarına Enjeksiyon

**`DOTNET_STARTUP_HOOKS`** aracılığıyla `Main` çalışmadan önce veya ön koşullar mevcutsa .NET hata ayıklama işlevini kötüye kullanarak .NET uygulamalarına kod enjekte etmek mümkündür.


{{#ref}}
macos-.net-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="shell-injection"></span>Kabuk Enjeksiyonu

Etkileşimsiz Bash **`BASH_ENV`** dosyasını; etkileşimli POSIX kabukları **`ENV`** dosyasını; zsh **`$ZDOTDIR/.zshenv`** dosyasını okur; fish ise **`XDG_CONFIG_HOME`** veya **`XDG_DATA_DIRS`** altındaki yapılandırmaları okur. Her biri, amaçlanan komuttan önce denetimli bir başlangıç dosyasını çalıştırabilir. Bash ayrıca, xtrace etkinleştirildiğinde (ör. devralınan **`SHELLOPTS=xtrace`** ayarıyla) **`PS4`** içine yerleştirilmiş bir komut ikamesini çalıştırır:

{{#ref}}
macos-bash-applications-injection.md
{{#endref}}

Ayrıcalıklı bir hizmet, dosya sistemi olayı yolunu bir kabuk komutuna ekliyorsa [kök kabuğa aktarılan dosya sistemi yolları](../macos-privilege-escalation.md#filesystem-paths-passed-to-a-root-shell) konusuna bakın. Bu, kabuk başlangıç dosyası enjeksiyonundan farklıdır.

### <span class="translation-source-anchor" id="shell-stdin-command-smuggling"></span>Kabuk stdin'i üzerinden komut sokuşturma

`/bin/zsh -s` başlatıldığında kabuk, standart girdiden bir program okur. Bu nedenle, güvenilmeyen yapılandırılmış bir belgeyi önce ayrıştırmadan çocuğun stdin'ine kopyalayan bir indirme aracı, belgenin tamamını kabuk kaynak koduna dönüştürmüş olur. Gözlemlenen bir yükleyici, herkese açık bir iCalendar dosyasını anonim bir boru hattı üzerinden satır satır aktardı. Takvim üstverileri komut olarak başarısız oldu, ancak zsh `DESCRIPTION:` sonrasına yerleştirilmiş çalıştırılabilir satırlara ulaşana kadar devam etti. Bu satırlar, sonraki uygulama paketini indirip başlattı. Taşıyıcının beklenen içerik türüne sahip olması ve güvenilir bir yerde barındırılması bunu güvenli kılmadı; tehlikeli sınır, baytlarının bir yorumlayıcıya aktarılmasıydı.<sup>[[5]](#references)</sup>

İlgili aşamalar [Mach-O katmanları](../macos-files-folders-and-binaries/universal-binaries-and-mach-o-format.md), [Gatekeeper ve karantina](../macos-security-protections/macos-gatekeeper.md) ve [macOS otomatik başlatma konumları](../../macos-auto-start-locations.md) bölümlerinde ele alınmaktadır.

### <span class="translation-source-anchor" id="php-injection"></span>PHP Enjeksiyonu

**`PHPRC`** veya **`PHP_INI_SCAN_DIR`** , hedef betikten önce çalışan **`auto_prepend_file`** yönergesini içeren denetimli bir PHP yapılandırmasını yükleyebilir.

[PHP yapılandırması ve `auto_prepend_file` başlangıç enjeksiyonu](macos-interpreter-startup-file-injection.md#php-startup-configuration).

### <span class="translation-source-anchor" id="lua-injection"></span>Lua Enjeksiyonu

Tek başına çalışan Lua yorumlayıcısı, hedef betiği işlemeden önce **`LUA_INIT`** (veya sürüme özgü karşılığı) içindeki kodu ya da bir `@file` dosyasını çalıştırır.

[Lua `LUA_INIT` başlangıç enjeksiyonu (dosya ve satır içi kod)](macos-interpreter-startup-file-injection.md#lua-startup-code).

### <span class="translation-source-anchor" id="r-injection"></span>R Enjeksiyonu

**`R_PROFILE_USER`** ve **`R_PROFILE`** , R kodu içeren başlangıç profillerini başka konumlara yönlendirir. **`R_DEFAULT_PACKAGES`** / **`R_SCRIPT_DEFAULT_PACKAGES`** ile bir R kitaplık yolu kullanılarak, bunun yerine yüklü bir paket otomatik olarak yüklenebilir.

[R başlangıç profilleri ve paket yükleme](macos-interpreter-startup-file-injection.md#r-startup-profiles-and-package-loading)

### <span class="translation-source-anchor" id="julia-injection"></span>Julia Enjeksiyonu

**`JULIA_DEPOT_PATH`** , `config/startup.jl` dosyası otomatik olarak çalıştırılan depot'u yönlendirir.

[Julia `JULIA_DEPOT_PATH` ve `startup.jl` enjeksiyonu](macos-interpreter-startup-file-injection.md#julia-startup-depot).

### <span class="translation-source-anchor" id="erlang-and-elixir-injection"></span>Erlang ve Elixir Enjeksiyonu

**`ERL_AFLAGS`**, **`ERL_FLAGS`** veya **`ERL_ZFLAGS`** , bir yük gerektirmeden Erlang VM'sine **`-eval`** ifadesi enjekte edebilir dosyası; Elixir iş yükleri genellikle aynı VM'yi başlatır.

[Erlang/Elixir VM bayrak enjeksiyonu](macos-interpreter-startup-file-injection.md#erlang-and-elixir-vm-flags)

### <span class="translation-source-anchor" id="gnu-octave-injection"></span>GNU Octave Enjeksiyonu

**`OCTAVE_SITE_INITFILE`** ve **`OCTAVE_VERSION_INITFILE`** , Octave başlangıç betiklerini yönlendirir.

[GNU Octave başlangıç dosyası enjeksiyonu](macos-interpreter-startup-file-injection.md#gnu-octave-startup-files).

### <span class="translation-source-anchor" id="powershell-injection"></span>PowerShell Enjeksiyonu

`pwsh` platformlar arası bir .NET uygulamasıdır; bu nedenle birkaç ortam değişkeni komut öncesinde kod yürütülmesini sağlar: **`XDG_CONFIG_HOME`** , başlangıçta çalıştırılan profil betiklerini yönlendirir, **`PSModulePath`** modüllerin otomatik yüklenmesini ele geçirir (yerleştirilen bir `.psm1` içe aktarma sırasında çalışır ve yerleşik cmdlet'leri gölgeleyebilir), ve .NET **`CORECLR_PROFILER`**/**`COR_PROFILER`** ile **`DOTNET_STARTUP_HOOKS`** değişkenleri, saldırganın kodunu `Main` çalışmadan önce sürece yükler.

{{#ref}}
macos-powershell-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="perl-injection"></span>Perl Enjeksiyonu

Bir Perl betiğinin aşağıdaki konumlarda rastgele kod çalıştırmasını sağlamak için farklı seçenekleri inceleyin:


{{#ref}}
macos-perl-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="ruby-injection"></span>Ruby Enjeksiyonu

Rastgele betiklerin rastgele kod çalıştırmasını sağlamak için Ruby ortam değişkenlerinden (**`RUBYOPT`**, **`RUBYLIB`**) yararlanmak da mümkündür:


[Ruby `RUBYOPT`/`RUBYLIB` yükleyici seçenekleri](macos-interpreter-startup-file-injection.md#ruby-loader-options)

### <span class="translation-source-anchor" id="python-injection"></span>Python Enjeksiyonu

**`PYTHONWARNINGS`** ve standart kitaplıktaki **`BROWSER`** zinciri, uyarı filtresi ayrıştırılırken bir komut çalıştırabilir. Dosya tabanlı bir alternatifte, normal `site` başlatmasının hedef betikten önce içe aktarması için `sitecustomize.py` dosyası **`PYTHONPATH`** üzerine yerleştirilir. **`PYTHONBREAKPOINT`** , kod `breakpoint()` noktasına ulaştığında seçilen bir çağrılabilir öğeyi/modülü çalıştırır.

CPython 3.13 ve üzeri sürümlerde **`PYTHONINSPECT`** , PyREPL'si bir terminalde başlatıldığında betikten sonra **`PYTHONSTARTUP`** dosyasını da çalıştırabilir.<sup>[[6]](#references)</sup>

**`pyinstaller`** ile derlenen yürütülebilir dosyaların, gömülü Python kullanarak çalışsalar bile bu ortam değişkenlerini kullanmayacağını unutmayın.

{{#ref}}
macos-python-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="vimneovim-injection"></span>Vim/Neovim Enjeksiyonu

**`VIMINIT`** (ve yedek `EXINIT` değişkeni), normal bir başlangıçta Ex komutları olarak çalıştırılır; bu nedenle kurban Vim/Neovim'i denetlenen bir ortamla açtığında `:!cmd` / `:call system(...)` kod çalıştırılmasına olanak tanır:

{{#ref}}
macos-vim-applications-injection.md
{{#endref}}

Ayrıca Homebrew, Python'ı çoğunlukla `/opt/homebrew` dizininin altına yükler; burada yerel `admin` grubunun üyeleri başlatıcıyı değiştirebilir. Bu, ortam değişkeni enjeksiyonu değil, yazılabilir ikili dosyanın ele geçirilmesidir; istismar edilebilir olduğunu varsaymadan önce sahipliği ve ACL'leri doğrulayın.


## <span class="translation-source-anchor" id="detection"></span>Tespit

### <span class="translation-source-anchor" id="shield"></span>Kalkan

[**Shield**](https://github.com/theevilbit/Shield), süreç enjeksiyonunu tespit edip engelleyen, açık kaynaklı ve **EndpointSecurity** tabanlı bir uygulamadır. Endpoint Security üzerinden hangi sinyallerin gözlemlenebildiğine dair iyi bir örnektir; şu durumlarda uyarı verir:<sup>[[1]](#references)</sup><sup>[[2]](#references)</sup>

- Süreç çalıştırılırken görülen **enjeksiyon ortam değişkenleri** : `DYLD_INSERT_LIBRARIES`, `CFNETWORK_LIBRARY_PATH`, `RAWCAMERA_BUNDLE_PATH` ve `ELECTRON_RUN_AS_NODE`.
- **`task_for_pid`** çağrıları — bir sürecin başka bir sürecin görev bağlantı noktasını istemesi; bu, o sürece enjeksiyon yapmanın ön koşuludur.
- **Electron hata ayıklama bağımsız değişkenleri** — `--inspect`, `--inspect-brk` ve `--remote-debugging-port`; bunlar bir Electron uygulamasını hata ayıklama kipinde başlatır ve herkesin uygulamaya bağlanıp içinde kod çalıştırmasına olanak tanır.<sup>[[3]](#references)</sup>
- **Ayrıcalık düzeyleri arasında sembolik/katı bağlantı oluşturma** — klasik "normal kullanıcı olarak bir bağlantı oluşturup ayrıcalıklı bir konumu hedef göstermek" yöntemi. **Sembolik bağlantılar için uyarı verilebilir, ancak bunlar engellenemez**: EndpointSecurity, bağlantı oluşturulmadan önce hedefi sunmaz.

### <span class="translation-source-anchor" id="calls-made-by-other-processes"></span>Diğer süreçlerin yaptığı çağrılar

[**Bu blog yazısında**](https://knight.sc/reverse%20engineering/2019/04/15/detecting-task-modifications.html), **`task_name_for_pid`** işlevini kullanarak diğer **bir sürece kod enjekte eden süreçler** hakkında bilgi edinmenin ve ardından söz konusu süreçle ilgili bilgi almanın nasıl mümkün olduğunu bulabilirsiniz.<sup>[[4]](#references)</sup>

Bu işlevi çağırmak için süreci çalıştıranla **aynı uid'ye** veya **root** yetkisine sahip olmanız gerektiğini unutmayın (işlev kod enjekte etme yolu değil, süreç hakkında bilgi döndürür).

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [Shield — açık kaynaklı macOS süreç enjeksiyonu tespiti (GitHub)](https://github.com/theevilbit/Shield)
- [2] [Apple Developer — EndpointSecurity çerçevesi](https://developer.apple.com/documentation/endpointsecurity)
- [3] [Metnew - Electron uygulamaları sırlarınızı neden gizli tutamaz: --inspect seçeneği](https://medium.com/@metnew/why-electron-apps-cant-store-your-secrets-confidentially-inspect-option-a49950d6d51f)
- [4] [Scott Knight - Görev değişikliklerini tespit etme](https://knight.sc/reverse%20engineering/2019/04/15/detecting-task-modifications.html)
- [5] [Kaspersky Securelist - MacSync macOS bilgi hırsızının yeni sürümü, kripto meraklılarını ve geliştiricileri hedef alıyor](https://securelist.com/macsync-new-version/121383/)
- [6] [Python komut satırı ve ortamı — `PYTHONINSPECT`](https://docs.python.org/3/using/cmdline.html#envvar-PYTHONINSPECT)
