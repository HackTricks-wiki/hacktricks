# <span class="translation-source-anchor" id="cgroup-namespace"></span>cgroup Ad Alanı

{{#include ../../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>Genel Bakış

cgroup ad alanı cgroup’ların yerini almaz ve kaynak sınırlarını kendi başına uygulamaz. Bunun yerine, süreç için **cgroup hiyerarşisinin nasıl göründüğünü** değiştirir. Başka bir deyişle, görünür cgroup yolu bilgilerini sanallaştırır; böylece iş yükü, ana makinenin tüm hiyerarşisi yerine kapsayıcıya özel bir görünüm görür.

Bu özellik temel olarak görünürlüğü ve bilgi miktarını azaltmaya yöneliktir. Ortamın kendi başına yeterli görünmesine yardımcı olur ve ana makinenin cgroup düzeni hakkında daha az bilgi açığa çıkarır. Bu kulağa önemsiz gelebilir, ancak ana makinenin yapısına gereksiz görünürlük sağlamak keşif çalışmalarına yardımcı olabileceği ve ortama bağlı istismar zincirlerini basitleştirebileceği için yine de önemlidir.

## <span class="translation-source-anchor" id="operation"></span>İşleyiş

Özel bir cgroup ad alanı olmadığında süreç, makinenin hiyerarşisinin gerekenden daha fazlasını açığa çıkaran, ana makineye göre tanımlanmış cgroup yollarını görebilir. Özel bir cgroup ad alanı kullanıldığında, `/proc/self/cgroup` ve benzeri gözlemler kapsayıcının kendi görünümüyle daha sınırlı hâle gelir. Bu, özellikle iş yüküne ana makine hakkında daha az bilgi veren, daha temiz bir ortam sunmak isteyen modern çalışma zamanı yığınlarında kullanışlıdır.

Sanallaştırma yalnızca `/proc/<pid>/mountinfo` öğesini değil, `/proc/<pid>/cgroup` öğesini de etkiler. Başka bir cgroup ad alanı perspektifinden farklı bir süreci okuduğunuzda, ad alanı kökünüzün dışındaki yollar başlarında `../` bileşenleriyle gösterilir. Bu, yetkilendirilen alt ağacınızın üzerindeki bir yere baktığınızı anlamak için kullanışlı bir ipucudur. Laboratuvar çalışmaları ve istismar sonrası analizler için önemli bir ayrıntı: yeni oluşturulan bir cgroup ad alanında, `mountinfo` yeni kökü düzgün biçimde yansıtmadan önce genellikle **bu ad alanının içinden cgroupfs dosya sistemini yeniden bağlamak** gerekir. Aksi hâlde `/..` gibi bir bağlama kökü görmeye devam edebilirsiniz. Bu, ad alanının kendisi zaten değişmiş olsa bile devralınan bağlamanın hâlâ bir ata köküne dayalı görünümü açığa çıkardığı anlamına gelir.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="lab"></span>Laboratuvar

Bir cgroup ad alanını şu komutla inceleyebilirsiniz:

```bash
sudo unshare --cgroup --mount --fork bash
cat /proc/self/cgroup
cat /proc/self/mountinfo | grep cgroup
ls -l /proc/self/ns/cgroup
```

`mountinfo` yeni cgroup ad alanı kökünü daha net göstersin istiyorsanız, yeni ad alanının içinden cgroup dosya sistemini yeniden bağlayın ve tekrar karşılaştırın:

```bash
mount --make-rslave /
umount /sys/fs/cgroup 2>/dev/null
mount -t cgroup2 none /sys/fs/cgroup 2>/dev/null
cat /proc/self/mountinfo | grep cgroup
```

Çalışma zamanı davranışını da şu komutla karşılaştırın:

```bash
docker run --rm debian:stable-slim cat /proc/self/cgroup
docker run --rm --cgroupns=host debian:stable-slim cat /proc/self/cgroup
```

Değişiklik, cgroup kısıtlamalarının uygulanıp uygulanmamasından çok sürecin neleri görebildiğiyle ilgilidir.

## <span class="translation-source-anchor" id="security-impact"></span>Güvenlik Etkisi

cgroup ad alanını en iyi **görünürlüğü güçlendiren bir katman** olarak anlayabilirsiniz. Kapsayıcıda yazılabilir cgroup bağlamaları, geniş yetkiler veya riskli bir cgroup v1 ortamı varsa bu özellik tek başına kapsayıcıdan kaçışı engellemez. Ancak ana makinenin cgroup ad alanı paylaşılıyorsa süreç, sistemin nasıl düzenlendiği hakkında daha fazla bilgi edinir ve ana makineye göre tanımlanmış cgroup yollarını diğer gözlemlerle eşleştirmeyi daha kolay bulabilir.

**cgroup v2** üzerinde, yetkilendirme kuralları daha sıkı olduğundan ad alanı biraz daha önem kazanmaya başlar. Hiyerarşi `nsdelegate` ile bağlanmışsa çekirdek, cgroup ad alanlarını yetki devri sınırları olarak ele alır: üst denetim dosyalarının, yetkiyi devralanın erişemeyeceği yerde kalması beklenir, ve ad alanı kökündeki yazma işlemleri `cgroup.procs`, `cgroup.threads` ve `cgroup.subtree_control` gibi yetki devrine uygun dosyalarla sınırlandırılır.<sup>[[2]](#references)</sup> Bu, ad alanını tek başına bir kaçış aracına dönüştürmez, ancak ele geçirilmiş bir iş yükünün neleri inceleyebileceğini ve alt cgroup'ları güvenli biçimde nerede oluşturabileceğini değiştirir.

Bu nedenle bu ad alanı, kapsayıcıdan kaçış yazılarında genellikle başrolde olmasa da ana makineden bilgi sızıntısını en aza indirme ve cgroup yetki devrini kısıtlama yönündeki daha geniş amaca katkıda bulunur.

## <span class="translation-source-anchor" id="abuse"></span>Kötüye Kullanım

Kötüye kullanım açısından ilk elde edilen değer çoğunlukla keşiftir. Ana makinenin cgroup ad alanı paylaşılıyorsa görünür yolları karşılaştırın ve ana makineyi açığa çıkaran hiyerarşi ayrıntılarını arayın:

```bash
readlink /proc/self/ns/cgroup
cat /proc/self/cgroup
cat /proc/1/cgroup 2>/dev/null
cat /proc/self/mountinfo | grep cgroup
```

Yazılabilir cgroup yolları da açıksa, bu görünürlüğü tehlikeli eski arayüzleri aramakla birleştirin:

```bash
find /sys/fs/cgroup -maxdepth 3 -name release_agent 2>/dev/null -exec ls -l {} \;
find /sys/fs/cgroup -maxdepth 3 -writable 2>/dev/null | head -n 50
```

Ad alanı tek başına nadiren anında kaçış sağlar, ancak cgroup tabanlı kötüye kullanım yöntemlerini denemeden önce ortamın haritasını çıkarmayı çoğu zaman kolaylaştırır.

Saldırı yoluna öncelik vermek için çalışma zamanı yapılandırmasını hızlıca kontrol etmek de yararlıdır. Docker, `--cgroupns=host|private` seçeneğini sunarken Podman `host`, `private`, `container:<id>` ve `ns:<path>` değerlerini destekler. Özellikle Podman'da varsayılan genellikle cgroup v1'de **`host`** , cgroup v2'de ise **`private`** olur; dolayısıyla yalnızca cgroup sürümünü belirlemek bile OCI yapılandırmasının tamamını incelemeden önce hangi ad alanı yapılandırmasının daha olası olduğunu gösterir.

### <span class="translation-source-anchor" id="modern-v2-recon-is-this-a-delegated-subtree"></span>Modern v2 Keşfi: Bu, Yetki Devredilmiş Bir Alt Ağaç mı?

Modern ana makinelerde asıl soru çoğu zaman `release_agent` değil, geçerli sürecin, iç içe gruplar oluşturmak için yeterli görünürlüğe veya yazma erişimine sahip, yetki devredilmiş bir **cgroup v2** alt ağacında bulunup bulunmadığıdır:

```bash
stat -fc %T /sys/fs/cgroup
cat /sys/fs/cgroup/cgroup.controllers 2>/dev/null
cat /sys/fs/cgroup/cgroup.subtree_control 2>/dev/null
cat /sys/fs/cgroup/cgroup.events 2>/dev/null
```

Yararlı yorumlama:

- `cgroup2fs`, birleşik v2 hiyerarşisinde olduğunuz anlamına gelir; bu nedenle yalnızca v1'de bulunan klasik `release_agent` zincirlerini ilk olasılık olarak değerlendirmeyi bırakmalısınız.
- `cgroup.controllers`, üst öğeden hangi denetleyicilerin kullanılabildiğini ve dolayısıyla geçerli alt ağacın çocuklarına neleri aktarabileceğini gösterir.
- `cgroup.subtree_control`, alt öğeler için gerçekte hangi denetleyicilerin etkinleştirildiğini gösterir.
- `cgroup.events`, bir alt ağacın boşalıp boşalmadığını izlemeye yarayan `populated=0/1` bilgisini sunar; ancak v1'deki `release_agent` gibi ana makinede kod yürütme sağlayan bir yöntem **değildir** .

Başka bir sürecin ad alanını doğrudan incelemeye yetecek ayrıcalığınız zaten varsa görünümleri şu komutla karşılaştırın:

```bash
nsenter -t <pid> -C -- bash
readlink /proc/self/ns/cgroup
cat /proc/self/cgroup
```

### <span class="translation-source-anchor" id="inherited-cgroup-v2-migration-descriptors"></span>Üst Süreçten Devralınan cgroup v2 Taşıma Tanımlayıcıları

**Daha ayrıcalıklı bir süreç tarafından açılmış yazılabilir bir `cgroup.procs` dosya tanımlayıcısı** , kimlik bilgileri değiştikten sonra da taşıma yetkisini koruyabilir; özel bir cgroup ad alanı oluşturmak bu tanımlayıcıyı geçersiz kılmaz. Yönetici, saldırganın denetimindeki bir ad alanına `nsenter --join-cgroup` ile girip orada bir program çalıştırdığında bunu göz önünde bulundurun: `nsenter -C` komutundan farklı olarak `--join-cgroup`, yeni süreci hedefin cgroup'una da taşır. Düzeltme uygulanmamış util-linux sürümlerinde, ayrıcalıklı olarak açılmış bu tanımlayıcı, kimlik bilgileri düşürülüp hedef program çalıştırıldıktan sonra da kullanılabilir durumda kalabilir. Çekirdek, taşıma işlemini yalnızca yazanın geçerli UID'sine göre değil, tanımlayıcıyla birlikte saklanan açan sürecin kimlik bilgilerine göre denetler.<sup>[[3]](#references)[[4]](#references)</sup>

Çalıştırılan programdan başlayarak önce devralınmış bir tanımlayıcı arayın, ardından **yazıcının PID ad alanında görünen, atılabilir bir PID** ile deneyin. Mevcut tanımlayıcıya yazın; `/proc/self/fd/N` yolunu veya cgroup yolunu yeniden açmak, geçerli kimlik bilgilerini kullanır ve devralınmış tanımlayıcı çalışsa bile başarısız olabilir.<sup>[[3]](#references)</sup>

```bash
for fd in /proc/$$/fd/*; do
  case "$(readlink "$fd" 2>/dev/null)" in
    */cgroup.procs) printf '%s -> %s\n' "${fd##*/}" "$(readlink "$fd")" ;;
  esac
done
# Set FD to an inherited writable cgroup.procs descriptor and PID to a test process.
python3 -c 'import os,sys; os.write(int(sys.argv[1]), (sys.argv[2]+"\n").encode())' "$FD" "$PID"
```

Hedef geçerli PID ad alanının dışındaysa, ana makine tarafındaki bir süreç tanımlayıcıyı almalı (örneğin `SCM_RIGHTS` aracılığıyla) ve ana makinede görülebilen bir PID sağlamalıdır. Başarılı bir geçiş, ana makine sürecini hedef cgroup'un kaynak veya dondurma denetimlerine tabi tutabilir; bu, ana makine kodunun yürütülmesi ya da kendiliğinden gerçekleşen bir ayrıcalık yükseltme **değildir** . Bunun için ayrıcalıklı bir operatörün, tanımlayıcıyı sızdıran bir yardımcı programı çalıştırması gerekir.<sup>[[3]](#references)</sup>

`nsdelegate` etkin olduğunda cgroup v2, bu ad alanının içinden ad alanı sınırını aşan geçişleri reddeder; gösterilen sınır ötesi etkinin gerçekleşmesi için ana makine tarafında bir aracı gerekir.<sup>[[2]](#references)[[3]](#references)</sup>

### <span class="translation-source-anchor" id="full-example-shared-cgroup-namespace--writable-cgroup-v1"></span>Tam Örnek: Paylaşılan cgroup Ad Alanı + Yazılabilir cgroup v1

cgroup ad alanı tek başına genellikle kaçış için yeterli değildir. Pratikte ayrıcalık yükseltme, ana makineyi açığa çıkaran cgroup yolları yazılabilir cgroup v1 arayüzleriyle birleştirildiğinde gerçekleşir:

```bash
cat /proc/self/cgroup
find /sys/fs/cgroup -maxdepth 3 -name release_agent 2>/dev/null
find /sys/fs/cgroup -maxdepth 3 -name notify_on_release 2>/dev/null | head
```

Bu dosyalara erişilebiliyor ve yazılabiliyorsa, hemen [cgroups.md](../cgroups.md) içindeki tam `release_agent` istismar akışına geçin. Etkisi, kapsayıcının içinden ana makinede kod yürütülmesidir.

Yazılabilir cgroup arayüzleri yoksa, etki genellikle keşifle sınırlı kalır.

## <span class="translation-source-anchor" id="checks"></span>Kontroller

Bu komutların amacı, sürecin özel bir cgroup ad alanı görünümüne sahip olup olmadığını veya ana makine hiyerarşisi hakkında gerekenden fazlasını öğrenip öğrenmediğini görmektir.

```bash
readlink /proc/self/ns/cgroup       # Namespace identifier for cgroup view
cat /proc/self/cgroup               # Visible cgroup paths from inside the workload
cat /proc/self/mountinfo | grep cgroup
stat -fc %T /sys/fs/cgroup          # cgroup2fs -> v2 unified hierarchy
cat /sys/fs/cgroup/cgroup.controllers 2>/dev/null
mount | grep cgroup
```

Burada dikkat edilmesi gerekenler:

- Ad alanı tanımlayıcısı önem verdiğiniz bir ana makine süreciyle eşleşiyorsa cgroup ad alanı paylaşılmış olabilir.
- `/proc/self/cgroup` içindeki ana makineyi açığa çıkaran yollar veya `mountinfo` içindeki ata köküne dayalı girdiler, doğrudan istismar edilebilir olmasalar bile keşif açısından faydalıdır.
- `cgroup2fs` kullanılıyorsa eski v1 ilkelerinin hâlâ mevcut olduğunu varsaymak yerine yetki devrine, görünür denetleyicilere ve yazılabilir alt ağaçlara odaklanın.
- Cgroup bağlamaları da yazılabilirse görünürlük sorusu çok daha önemli hâle gelir.

Cgroup ad alanı, birincil bir kaçış önleme mekanizması olarak değil, görünürlüğü güçlendiren bir katman olarak ele alınmalıdır. Ana makinenin cgroup yapısını gereksiz yere açığa çıkarmak, saldırgana keşif açısından değer sağlar.



## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [cgroup_namespaces(7) — Linux kılavuz sayfası](https://man7.org/linux/man-pages/man7/cgroup_namespaces.7.html)
- [2] [Denetim Grubu v2 — Linux Çekirdeği belgeleri](https://docs.kernel.org/admin-guide/cgroup-v2.html)
- [3] [nsenter --join-cgroup kök cgroup geçiş yetkisini sızdırıyor](https://github.com/util-linux/util-linux/security/advisories/GHSA-55fx-f4gg-cfhj)
- [4] [nsenter: yetki sızıntısını önlemek için katılımdan sonra cgroup.procs fd'sini kapat](https://github.com/util-linux/util-linux/commit/286dd3ff41526b582ef48830de239dffbaa61f90)
{{#include ../../../../../banners/hacktricks-training.md}}
