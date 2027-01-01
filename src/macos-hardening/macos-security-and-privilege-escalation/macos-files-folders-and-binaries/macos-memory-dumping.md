# <span class="translation-source-anchor" id="macos-memory-dumping"></span>macOS Bellek Dökümü

{{#include ../../../banners/hacktricks-training.md}}

Edinilmiş sistem belleği görüntüleri veya küçük çökme dökümleri için [platformlar arası bellek analizi dizinini](../../../generic-methodologies-and-resources/basic-forensic-methodology/memory-dump-analysis/README.md#choose-by-evidence-or-task) kullanın. Bu sayfada macOS edinimi ile süreç/yığın incelemesi bir arada bulunur.

## <span class="translation-source-anchor" id="memory-artifacts"></span>Bellek Kalıntıları

### <span class="translation-source-anchor" id="swap-files"></span>Takas Dosyaları

`/private/var/vm/swapfile0` gibi takas dosyaları, **fiziksel bellek dolduğunda önbellek görevi görür**. Fiziksel bellekte yer kalmadığında, veriler bir takas dosyasına aktarılır ve gerektiğinde yeniden fiziksel belleğe getirilir. swapfile0, swapfile1 vb. adlara sahip birden fazla takas dosyası bulunabilir.

### <span class="translation-source-anchor" id="hibernate-image"></span>Hazırda Bekletme Görüntüsü

`/private/var/vm/sleepimage` konumundaki dosya, **hazırda bekletme modunda** kritik öneme sahiptir. **OS X hazırda bekletme moduna geçtiğinde bellekteki veriler bu dosyada saklanır**. Bilgisayar uyandırıldığında sistem, bellek verilerini bu dosyadan alarak kullanıcının kaldığı yerden devam etmesini sağlar.

Modern macOS sistemlerinde bu dosya genellikle şifrelenir ve kurtarılması zorlaşır.

- sleepimage dosyası için şifrelemenin etkin olup olmadığını denetlemek üzere `sysctl vm.swapusage` komutu çalıştırılabilir. Bu komut, dosyanın şifrelenip şifrelenmediğini gösterir.

### <span class="translation-source-anchor" id="memory-pressure-logs"></span>Bellek Baskısı Günlükleri

macOS'taki bellekle ilgili bir diğer kalıntı da **bellek baskısı günlüğüdür**. Bu günlükler bellek kullanımı ve baskı olayları hakkında bilgi içerir; sistemin belleği zaman içinde nasıl yönettiğini açıklamaya yardımcı olabilir. Eski sürümlerde ilgili dosyalar `/var/log` altında saklanabilir; güncel sürümlerde bellek baskısı bilgilerine birleşik günlük ve tanılama raporları üzerinden de erişilebilir.

## <span class="translation-source-anchor" id="dumping-memory-with-osxpmem"></span>osxpmem ile Bellek Dökümü Alma

Desteklenen eski macOS sürümlerinde fiziksel belleğin dökümünü almak için [**osxpmem**](https://github.com/google/rekall/releases/download/v1.5.1/osxpmem-2.1.post4.zip) kullanabilirsiniz.

**Not**: Bu artık büyük ölçüde **eski bir iş akışıdır** . `osxpmem` bir kernel uzantısının yüklenmesine dayanır; [Rekall](https://github.com/google/rekall) projesi arşivlenmiştir, en son sürümü **2017** tarihlidir ve yayımlanan ikili dosya **Intel Mac'leri** hedefler. Güncel macOS sürümlerinde, özellikle **Apple Silicon** sistemlerde, kext tabanlı tam RAM edinimi genellikle modern kernel uzantısı kısıtlamaları, SIP ve platform imzalama gereksinimleri nedeniyle engellenir. Uygulamada, modern sistemlerde genellikle tüm RAM'in görüntüsü yerine **süreç kapsamlı bir döküm** almanız gerekir.

```bash
#Dump raw format
sudo osxpmem.app/osxpmem --format raw -o /tmp/dump_mem

#Dump aff4 format
sudo osxpmem.app/osxpmem -o /tmp/dump_mem.aff4
```

Bu hatayla karşılaşırsanız: `osxpmem.app/MacPmem.kext failed to load - (libkern/kext) authentication failure (file ownership/permissions); check the system/kernel logs for errors or try kextutil(8)` Şunu yaparak düzeltebilirsiniz:

```bash
sudo cp -r osxpmem.app/MacPmem.kext "/tmp/"
sudo kextutil "/tmp/MacPmem.kext"
#Allow the kext in "Security & Privacy --> General"
sudo osxpmem.app/osxpmem --format raw -o /tmp/dump_mem
```

**Diğer hatalar** , "Güvenlik ve Gizlilik --> Genel" bölümünde **kext'in yüklenmesine izin verilerek** düzeltilebilir; yalnızca **İzin ver** seçeneğine tıklayın.

Uygulamayı indirmek, kext'i yüklemek ve belleğin dökümünü almak için bu **tek satırlık komutu** da kullanabilirsiniz:

```bash
sudo su
cd /tmp; wget https://github.com/google/rekall/releases/download/v1.5.1/osxpmem-2.1.post4.zip; unzip osxpmem-2.1.post4.zip; chown -R root:wheel osxpmem.app/MacPmem.kext; kextload osxpmem.app/MacPmem.kext; osxpmem.app/osxpmem --format raw -o /tmp/dump_mem
```

## <span class="translation-source-anchor" id="live-process-dumping-with-lldb"></span>LLDB ile Çalışan Süreçlerin Bellek Dökümünü Alma

**Yeni macOS sürümlerinde**, genellikle en pratik yöntem tüm fiziksel belleğin imajını almaya çalışmak yerine **belirli bir işlemin** belleğini dökmektir.

LLDB, çalışan bir hedeften Mach-O çekirdek dosyası kaydedebilir:

```bash
sudo lldb --attach-pid <pid>
(lldb) process save-core /tmp/target.core
```

Bu, genellikle varsayılan olarak bir **ince çekirdek dosyası** oluşturur. LLDB'nin eşlenmiş tüm işlem belleğini eklemesini zorlamak için:

```bash
sudo lldb --attach-pid <pid>
(lldb) process save-core /tmp/target-full.core --style full
```

Döküm almadan önce kullanılabilecek yararlı ek komutlar:

```bash
# Show loaded images and main binary
(lldb) image list

# Inspect mapped regions and permissions
(lldb) memory region --all

# Dump only one interesting range
(lldb) memory read --force --outfile /tmp/region.bin --binary <start> <end>
```

Amaç aşağıdakileri kurtarmaksa bu genellikle yeterlidir:

- Şifresi çözülmüş yapılandırma blob'ları
- Bellekteki belirteçler, çerezler veya kimlik bilgileri
- Yalnızca bekleme sırasında korunan açık metin sırlar
- Açma / JIT / çalışma zamanı yamalaması sonrasında şifresi çözülmüş Mach-O sayfaları

Hedef **güçlendirilmiş çalışma zamanı** tarafından korunuyorsa veya `taskgated` bağlanmayı reddediyorsa genellikle şu koşullardan biri gerekir:

- Hedefte **`get-task-allow`** bulunur
- Hata ayıklayıcınız uygun **hata ayıklayıcı yetkisiyle** imzalanmıştır
- **root** kullanıcısısınız ve hedef, güçlendirilmemiş üçüncü taraf bir işlemdir

Görev bağlantı noktası edinme ve bununla neler yapılabileceği hakkında daha fazla bilgi:

{{#ref}}
../macos-proces-abuse/macos-ipc-inter-process-communication/macos-thread-injection-via-task-port.md
{{#endref}}

### <span class="translation-source-anchor" id="fast-pre-attach-checks"></span>Hızlı bağlanma öncesi kontroller

LLDB/Frida ile uğraşmadan önce hedefin gerçekçi olarak **dökümünün alınıp alınamayacağını** hızlıca doğrulayın:

```bash
# Check entitlements that commonly decide whether an attach will work
codesign -d --entitlements - /Applications/Target.app 2>/dev/null | \
  egrep -A1 'get-task-allow|com.apple.security.cs.debugger'

# Quick view of hardened runtime / code-signing flags
codesign -dvvv /Applications/Target.app 2>&1 | egrep 'Runtime Version|flags='

# Inspect memory layout before deciding between a full core and a selective dump
vmmap <pid>
```

Uygulamada bu genellikle şu anlama gelir:

- **`get-task-allow`** ile yayımlanmış bir üçüncü taraf uygulamanın dökümü genellikle doğrudan LLDB ile alınabilir ve ortaya çıkan döküm, uygulamanın zaten eriştiği TCC korumalı verileri açığa çıkarabilir.<sup>[[1]](#references)</sup>
- `get-task-allow` özelliği olmayan **güçlendirilmiş** bir hedef, ilgili hata ayıklayıcı yetkilerini / ilke yolunu denetlemediğiniz sürece, `root` olsanız bile genellikle bağlantı girişimlerini reddeder.
- Güçlendirilmemiş üçüncü taraf işlemler, `lldb`, `vmmap`, Frida veya özel `task_for_pid`/`vm_read` okuyucularını kullanmak için hâlâ en kolay hedeflerdir.

### <span class="translation-source-anchor" id="hunt-dumpable-nested-helpers"></span>Dökümü alınabilir iç içe yardımcıları arayın

Noter onaylı macOS uygulamaları üzerine yapılan yakın tarihli araştırmalarda, ana GUI ikili dosyası yerine iç içe yardımcı programlarda **`get-task-allow` bulunduğu** görülmeye devam ediyor. Üst düzey bir uygulama güçlendirilmiş görünüyorsa, vazgeçmeden önce uygulamanın **XPC hizmetlerini**, **giriş öğelerini**, **yardımcı araçlarını** ve birlikte gelen CLI araçlarını listeleyin:

```bash
find /Applications/Target.app -type f -perm -111 -print0 | while IFS= read -r -d '' bin; do
  codesign -d --entitlements - "$bin" 2>/dev/null | grep -q 'get-task-allow' && echo "$bin"
done
```

`get-task-allow` içeren iç içe bir yürütülebilir dosya, ana uygulamanın koruması daha güçlü olsa bile, çoğu zaman `lldb` ile bağlanmak, çekirdek dökümü almak veya özel bir `task_for_pid` istemcisiyle belleği çekmek için en kolay yerdir.

## <span class="translation-source-anchor" id="selective-dumps-with-frida-or-userland-readers"></span>Frida veya kullanıcı alanı okuyucularıyla seçmeli dökümler

Tam bir core dökümü fazla gürültülü olduğunda, yalnızca **ilgi çekici okunabilir aralıkları** dökmek çoğu zaman daha hızlıdır. Sürece bağlandıktan sonra **hedefli çıkarma** işlemlerinde iyi çalıştığı için Frida özellikle kullanışlıdır.

Örnek yaklaşım:

1. Okunabilir/yazılabilir aralıkları numaralandırın
2. Modüle, heap'e, yığına veya anonim belleğe göre filtreleyin
3. Yalnızca aday dizeleri, anahtarları, protobuf'ları, plist/XML verilerini veya şifresi çözülmüş kodu/veriyi içeren bölgeleri dökün

Okunabilir tüm anonim aralıkları dökmek için minimal Frida örneği:

```javascript
Process.enumerateRanges({ protection: 'rw-', coalesce: true }).forEach(function (range) {
  try {
    if (range.file) return;
    var dump = range.base.readByteArray(range.size);
    var f = new File('/tmp/' + range.base + '.bin', 'wb');
    f.write(dump);
    f.close();
  } catch (e) {}
});
```

Devasa core dosyalarından kaçınmak ve yalnızca şunları toplamak istediğinizde bu yöntem kullanışlıdır:

- Gizli bilgiler içeren uygulama heap parçaları
- Özel paketleyiciler veya yükleyiciler tarafından oluşturulan anonim bölgeler
- Koruma izinleri değiştirildikten sonraki JIT / paketi açılmış kod sayfaları

Döküm alırken hedef **ayırma / serbest bırakma** işlemlerini sürdürüyorsa, kararsız aralıklar için `readByteArray()` yerine Frida'nın **`readVolatile()`** ilkelini tercih edin. Daha yavaştır, ancak okuma sırasında bir sayfa okunamaz hâle gelirse hedefin sonlandırılmasını önler. Daha büyük edinimler için, hedef içinde binlerce küçük dosya oluşturmak yerine parçaları `send(..., data)` ile geri akıtmak ve denetleyici tarafında sıkıştırmak da daha temiz bir yöntem olabilir.

[`readmem`](https://github.com/gdbinit/readmem) gibi eski kullanıcı alanı araçları da vardır; ancak bunlar çoğunlukla doğrudan `task_for_pid`/`vm_read` tarzı dökümler için **kaynak referansı** olarak kullanışlıdır ve modern Apple Silicon iş akışları için iyi bakımlı değildir.

## <span class="translation-source-anchor" id="heap--vm-snapshots-with-memgraph"></span>`.memgraph` ile heap / VM anlık görüntüleri

Önceliğiniz **heap nesneleri**, **ayırma kökeni** veya başka bir makineye aktarılabilen bir anlık görüntüyse, `.memgraph` çoğu zaman devasa bir Mach-O core dökümünden daha pratiktir. `leaks` araçları çalışan bir süreçten böyle bir dosya oluşturabilir:<sup>[[2]](#references)</sup>

```bash
# Capture a memory graph from a live process
leaks <pid> -outputGraph /tmp/target.memgraph

# Include richer object content when you expect to inspect strings / heap data offline
leaks <pid> -outputGraph /tmp/target-full.memgraph -fullContent
```

Ardından standart Apple araçlarıyla çevrimdışı inceleyin:

```bash
vmmap /tmp/target.memgraph
heap /tmp/target.memgraph
stringdups /tmp/target-full.memgraph
malloc_history /tmp/target.memgraph 0xADDR
```

`stringdups`, `.memgraph` dosyasının minimal biçiminde bellek içeriğini açıklayan etiketler bulunmadığından, `-fullContent` yakalamasını saklamak için başlıca nedendir.

Bu özellikle şu durumlarda kullanışlıdır:

- Tam bir core dökümü yerine **daha küçük, paylaşılabilir bir anlık görüntü** istiyorsanız
- `MallocStackLogging` etkinleştirilmişse ve **ayırma çağrı yığınlarını** görmek istiyorsanız
- Zaten **ilgi çekici bir heap adresi** biliyorsanız ve `malloc_history` ile iz sürmek istiyorsanız
- Tam dökümün yarattığı gürültüye değip değmeyeceğine karar vermeden önce hızlı bir **VM/heap dökümüne** ihtiyacınız varsa

### <span class="translation-source-anchor" id="differential-memgraph-triage"></span>Diferansiyel memgraph triyajı

Hedefin nasıl başlatılacağını kontrol ediyorsanız, sonraki anlık görüntülerde kullanışlı ayırma/serbest bırakma geri izlerinin korunması için başlatmadan önce **geçmişe dönük ayırma günlük kaydını** etkinleştirin:

```bash
env MallocStackLoggingNoCompact=1 /path/to/TargetBinary
```

Ardından ilgi çekici işlemin öncesinde ve sonrasında anlık görüntüler alın ve bunları çevrimdışı olarak karşılaştırın:

```bash
# Baseline before login / decrypt / unpack
leaks <pid> -outputGraph /tmp/pre.memgraph -fullContent -fullStackHistory

# Snapshot after the sensitive action
leaks <pid> -outputGraph /tmp/post.memgraph -fullContent -fullStackHistory

# Show only new leaks introduced after the baseline
leaks /tmp/post.memgraph -diffFrom=/tmp/pre.memgraph

# Walk from roots to one candidate allocation, or filter the whole tree by class / VM type
leaks /tmp/post.memgraph -traceTree 0xADDR
leaks /tmp/post.memgraph -referenceTree='CFData[50k+]'

# Pivot into the preserved stack history at the interesting high-water mark
malloc_history /tmp/post.memgraph -callTree -highWaterMark
```

Bu, yalnızca şifre çözme, paketten çıkarma veya gizli bilgi alma aşamasından sonra ortaya çıkan **kimlik doğrulama sonrası nesneleri**, **büyük `CFData` arabelleklerini** ya da **anonim VM bölgelerini** ayıklamak için pratik bir yöntemdir.

## <span class="translation-source-anchor" id="swift-heavy-targets-swift-inspect"></span>Swift ağırlıklı hedefler: `swift-inspect`

Önemli verileri **Swift çalışma zamanı nesnelerinin** içinde tutan uygulamalarda `swift-inspect`, LLDB veya Frida'yı iyi tamamlayabilir. Önce her şeyi dökmek yerine, çalışan bir süreçte belirli Swift çalışma zamanı yapılarını sorgulayabilirsiniz:

```bash
# Usually available from the Xcode / Swift toolchain
swift-inspect dump-raw-metadata <pid-or-name>
swift-inspect dump-arrays <pid-or-name>
swift-inspect dump-concurrency <pid-or-name> # Darwin-only
```

Şunları belirlemek için kullanışlıdır:

- İlgi çekici verileri arabelleğe alan büyük Swift dizileri
- Çalışma zamanında yüklenen türleri ortaya çıkaran meta veri ayırmaları
- Daha hedefli bir döküm almadan önce Swift eşzamanlılık durumu (`Task`, aktör, iş parçacığı ilişkileri)

Süreci inceleyebilir duruma geldikten sonra nesne düzeyinde çalışma zamanı triyajı hakkında daha fazla bilgi için [bellekteki nesneler hakkındaki özel sayfaya](../macos-apps-inspecting-debugging-and-fuzzing/objects-in-memory.md) bakın.

## <span class="translation-source-anchor" id="quick-triage-notes"></span>Hızlı triyaj notları

- `sysctl vm.swapusage`, **takas alanı kullanımını** ve takas alanının **şifrelenip şifrelenmediğini** kontrol etmenin hâlâ hızlı bir yoludur.
- `sleepimage` çoğunlukla **hazırda bekletme/güvenli uyku** senaryolarında önemini korur; ancak modern sistemler genellikle bu dosyayı korur. Bu nedenle güvenilir bir edinim yöntemi olarak değil, **kontrol edilmesi gereken bir kaynak** olarak değerlendirilmelidir.
- Yakın tarihli macOS sürümlerinde, önyükleme politikasını, SIP durumunu ve kext yüklemesini kontrol etmiyorsanız, **fiziksel belleğin tamamının görüntüsünü almaktansa** genellikle **süreç düzeyinde döküm almak** daha gerçekçidir.

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [İzin vermeli mi, vermemeli mi: get-task-allow: macOS Güvenlik Analizi](https://afine.com/to-allow-or-not-to-get-task-allow-that-is-the-question)
- [2] [leaks(1) kılavuz sayfası](https://keith.github.io/xcode-man-pages/leaks.1.html)

{{#include ../../../banners/hacktricks-training.md}}
