# seccomp

{{#include ../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>Genel bakış

**seccomp** , çekirdeğin bir sürecin çağırabileceği sistem çağrılarına filtre uygulamasını sağlayan mekanizmadır. Konteynerleştirilmiş ortamlarda seccomp genellikle filtre modunda kullanılır; böylece süreç yalnızca belirsiz bir anlamda "kısıtlanmış" olarak işaretlenmez, bunun yerine somut bir sistem çağrısı politikasına tabi olur. Bu önemlidir; çünkü konteynerden kaçış saldırılarının çoğu, çekirdeğin çok belirli arayüzlerine erişmeyi gerektirir. Süreç ilgili sistem çağrılarını başarıyla yapamıyorsa, ad alanları veya yeteneklerle ilgili ayrıntılar önem kazanmadan önce büyük bir saldırı sınıfı ortadan kalkar.

Temel zihinsel model basittir: ad alanları **sürecin neleri görebileceğini**, yetenekler **sürecin sözde hangi ayrıcalıklı eylemleri denemeye yetkili olduğunu** belirler, seccomp ise **çekirdeğin, denen eyleme ait sistem çağrısı giriş noktasını kabul edip etmeyeceğini** belirler. Bu nedenle seccomp, yalnızca yeteneklere bakıldığında mümkün gibi görünen saldırıları çoğu zaman önler.

## <span class="translation-source-anchor" id="security-impact"></span>Güvenlik Etkisi

Çekirdeğin tehlikeli işlevlerinin büyük bölümüne yalnızca görece az sayıda sistem çağrısı üzerinden erişilebilir. Konteyner güvenliğinin sağlamlaştırılmasında tekrar tekrar önem kazanan örnekler arasında `mount`, `unshare`, belirli bayraklarla kullanılan `clone` veya `clone3`, `bpf`, `ptrace`, `keyctl` ve `perf_event_open` bulunur. Bu sistem çağrılarına erişebilen bir saldırgan yeni ad alanları oluşturabilir, çekirdek alt sistemlerini manipüle edebilir veya normal bir uygulama konteynerinin hiç ihtiyaç duymadığı saldırı yüzeyleriyle etkileşime girebilir.

Varsayılan çalışma zamanı seccomp profillerinin bu kadar önemli olmasının nedeni budur. Bunlar yalnızca "ekstra koruma" değildir. Birçok ortamda, çekirdek işlevlerinin geniş bir bölümünü kullanabilen bir konteyner ile yalnızca uygulamanın gerçekten ihtiyaç duyduğu sistem çağrılarına daha yakın bir yüzeyle kısıtlanmış bir konteyner arasındaki farkı belirler.

## <span class="translation-source-anchor" id="modes-and-filter-construction"></span>Modlar ve filtre oluşturma

seccomp'nin geçmişte yalnızca çok küçük bir sistem çağrısı kümesinin kullanılabildiği bir katı modu vardı; ancak modern konteyner çalışma zamanları açısından önemli olan mod, genellikle **seccomp-bpf** olarak adlandırılan seccomp filtre modudur. Bu modelde çekirdek, bir sistem çağrısına izin verilip verilmeyeceğine, bir errno ile reddedilip reddedilmeyeceğine, tuzağa düşürülüp düşürülmeyeceğine, günlüğe kaydedilip kaydedilmeyeceğine veya sürecin sonlandırılıp sonlandırılmayacağına karar veren bir filtre programını değerlendirir.<sup>[[1]](#references)</sup> Konteyner çalışma zamanları bu mekanizmayı kullanır; çünkü normal uygulama davranışına izin verirken tehlikeli sistem çağrılarının geniş sınıflarını engelleyecek kadar ifade gücüne sahiptir.

Mekanizmayı gizemli olmaktan çıkarıp somutlaştırdıkları için düşük seviyeli iki örnek yararlıdır. Katı mod, eski "yalnızca asgari bir sistem çağrısı kümesi kullanılabilir" modelini gösterir:

```c
#include <fcntl.h>
#include <linux/seccomp.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <unistd.h>

int main(void) {
  int output = open("output.txt", O_WRONLY);
  const char *val = "test";
  prctl(PR_SET_SECCOMP, SECCOMP_MODE_STRICT);
  write(output, val, strlen(val) + 1);
  open("output.txt", O_RDONLY);
}
```

Son `open`, katı modun asgari kümesinde bulunmadığı için sürecin sonlandırılmasına neden olur.

libseccomp filtre örneği, modern ilke modelini daha açık biçimde gösterir:

```c
#include <errno.h>
#include <seccomp.h>
#include <stdio.h>
#include <unistd.h>

int main(void) {
  scmp_filter_ctx ctx = seccomp_init(SCMP_ACT_KILL);
  seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(exit_group), 0);
  seccomp_rule_add(ctx, SCMP_ACT_ERRNO(EBADF), SCMP_SYS(getpid), 0);
  seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(brk), 0);
  seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(write), 2,
    SCMP_A0(SCMP_CMP_EQ, 1),
    SCMP_A2(SCMP_CMP_LE, 512));
  seccomp_rule_add(ctx, SCMP_ACT_ERRNO(EBADF), SCMP_SYS(write), 1,
    SCMP_A0(SCMP_CMP_NE, 1));
  seccomp_load(ctx);
  seccomp_release(ctx);
  printf("pid=%d\n", getpid());
}
```

Çalışma zamanı seccomp profilleri denince çoğu okuyucunun gözünde canlanması gereken ilke biçimi budur.

## <span class="translation-source-anchor" id="lab"></span>Laboratuvar

Bir konteynerde seccomp'nin etkin olduğunu doğrulamanın basit bir yolu şudur:

```bash
docker run --rm debian:stable-slim sh -c 'grep Seccomp /proc/self/status'
docker run --rm --security-opt seccomp=unconfined debian:stable-slim sh -c 'grep Seccomp /proc/self/status'
```

Varsayılan profillerin genellikle kısıtladığı bir işlemi de deneyebilirsiniz:

```bash
docker run --rm debian:stable-slim sh -c 'apt-get update >/dev/null 2>&1 && apt-get install -y util-linux >/dev/null 2>&1 && unshare -Ur true'
```

Kapsayıcı normal bir varsayılan seccomp profiliyle çalışıyorsa, `unshare` tarzı işlemler genellikle engellenir. Bu, kullanıcı alanı aracı imajın içinde bulunsa bile ihtiyaç duyduğu çekirdek yolunun kullanılamayabileceğini göstermesi bakımından yararlı bir örnektir.
Kapsayıcı normal bir varsayılan seccomp profiliyle çalışıyorsa, Kullanıcı alanı aracı imajın içinde bulunsa bile `unshare` tarzı işlemler genellikle engellenir.

İşlem durumunu daha genel olarak incelemek için şunu çalıştırın:

```bash
grep -E 'Seccomp|NoNewPrivs' /proc/self/status
```

## <span class="translation-source-anchor" id="runtime-kullanımı"></span><span class="translation-source-anchor" id="runtime-usage"></span>Çalışma Zamanı Kullanımı

Docker hem varsayılan hem de özel seccomp profillerini destekler ve yöneticilerin bunları `--security-opt seccomp=unconfined` ile devre dışı bırakmasına olanak tanır.<sup>[[2]](#references)</sup> Podman da benzer desteğe sahiptir ve seccomp'u çoğu zaman oldukça makul bir varsayılan güvenlik yaklaşımıyla, root olmayan yürütmeyle birlikte kullanır. Kubernetes, seccomp yapılandırmasını iş yükü yapılandırması üzerinden sunar; burada `RuntimeDefault` genellikle makul bir temel ayardır, `Unconfined` ise kolaylık sağlayan bir seçenek değil, gerekçelendirilmesi gereken bir istisna olarak değerlendirilmelidir.<sup>[[3]](#references)</sup>

containerd ve CRI-O tabanlı ortamlarda izlenecek yol daha katmanlıdır, ancak ilke aynıdır: üst düzey motor veya düzenleyici ne yapılacağına karar verir, ardından çalışma zamanı kapsayıcı süreci için ortaya çıkan seccomp politikasını yükler. Sonuç yine de çekirdeğe ulaşan nihai çalışma zamanı yapılandırmasına bağlıdır.

### <span class="translation-source-anchor" id="özel-policy-örneği"></span><span class="translation-source-anchor" id="custom-policy-example"></span>Özel Politika Örneği

Docker ve benzeri motorlar, özel bir seccomp profilini JSON biçiminde yükleyebilir. Her şeye izin verirken `chmod` çağrısını engelleyen basit bir örnek şöyledir:

```json
{
  "defaultAction": "SCMP_ACT_ALLOW",
  "syscalls": [
    {
      "name": "chmod",
      "action": "SCMP_ACT_ERRNO"
    }
  ]
}
```

Şununla uygulandığında:

```bash
docker run --rm -it --security-opt seccomp=/path/to/profile.json busybox chmod 400 /etc/hosts
```

Komut `Operation not permitted` hatasıyla başarısız olur; bu da kısıtlamanın yalnızca sıradan dosya izinlerinden değil, sistem çağrısı politikasından kaynaklandığını gösterir. Gerçek dünyadaki güvenlik sıkılaştırma çalışmalarında izin listeleri, küçük bir kara listeye sahip esnek varsayılanlardan genellikle daha güçlüdür.

## <span class="translation-source-anchor" id="misconfigurations"></span>Yanlış Yapılandırmalar

En kaba hata, bir uygulama varsayılan politika altında çalışmadığı için seccomp'u **unconfined** olarak ayarlamaktır. Bu, sorun giderme sırasında sıkça yapılır ve kalıcı bir çözüm olarak çok tehlikelidir. Filtre kaldırıldığında, özellikle güçlü yetenekler veya ana bilgisayar ad alanı paylaşımı da mevcutsa, sistem çağrılarını temel alan birçok kaçış yöntemi yeniden kullanılabilir hâle gelir.

Bir diğer yaygın sorun, dikkatlice incelenmeden bir blogdan veya kurum içi geçici çözümden kopyalanmış **aşırı izin verici özel bir profil** kullanılmasıdır. Ekipler bazen profili "uygulamanın bozulmasını önle" yaklaşımıyla oluşturdukları, "uygulamanın gerçekten ihtiyaç duyduğu izinleri ver" yaklaşımını benimsemedikleri için neredeyse tüm tehlikeli sistem çağrılarına izin vermeyi sürdürür. Bir diğer yanlış kanı da root olmayan kapsayıcılarda seccomp'un daha az önemli olduğunu varsaymaktır. Gerçekte, süreç UID 0 olmasa bile çekirdeğin saldırı yüzeyinin büyük bir bölümü önemini korur.

## <span class="translation-source-anchor" id="abuse"></span>Kötüye Kullanım

seccomp eksikse veya ciddi ölçüde zayıflatılmışsa saldırgan ad alanı oluşturma sistem çağrılarını kullanabilir, `bpf` ya da `perf_event_open` üzerinden erişilebilir çekirdek saldırı yüzeyini genişletebilir, `keyctl`'i kötüye kullanabilir, ya da bu sistem çağrısı yollarını `CAP_SYS_ADMIN` gibi tehlikeli yeteneklerle birleştirebilir. Gerçek saldırıların çoğunda eksik olan tek denetim seccomp değildir; ancak yokluğu, geri kalan ayrıcalık modeli devreye girmeden önce riskli bir sistem çağrısını durdurabilen az sayıdaki savunmadan birini ortadan kaldırdığı için istismar yolunu önemli ölçüde kısaltır.

En yararlı pratik test, varsayılan profillerin genellikle engellediği sistem çağrısı ailelerini doğrudan denemektir. Bu çağrılar birdenbire çalışıyorsa kapsayıcının güvenlik duruşu ciddi ölçüde değişmiştir:

```bash
grep Seccomp /proc/self/status
unshare -Ur true 2>/dev/null && echo "unshare works"
unshare -m true 2>/dev/null && echo "mount namespace creation works"
```

`CAP_SYS_ADMIN` veya başka bir güçlü yetenek varsa, bağlama dayalı kötüye kullanıma karşı eksik tek bariyerin seccomp olup olmadığını sınayın:

```bash
capsh --print | grep cap_sys_admin
mkdir -p /tmp/m
mount -t tmpfs tmpfs /tmp/m 2>/dev/null && echo "tmpfs mount works"
mount -t proc proc /tmp/m 2>/dev/null && echo "proc mount works"
```

Bazı hedeflerde doğrudan amaç tam bir kaçış değil, bilgi toplamak ve çekirdek saldırı yüzeyini genişletmektir. Bu komutlar, özellikle hassas sistem çağrısı yollarına erişilip erişilemediğini belirlemeye yardımcı olur:

```bash
which unshare nsenter strace 2>/dev/null
strace -e bpf,perf_event_open,keyctl true 2>&1 | tail
```

seccomp yoksa ve kapsayıcı başka açılardan da ayrıcalıklıysa, eski kapsayıcı kaçış sayfalarında belgelenmiş daha özgül kaçış tekniklerine geçmek anlamlı hale gelir.

### <span class="translation-source-anchor" id="tam-örnek-unshare-işlemini-engelleyen-tek-şey-seccompdu"></span><span class="translation-source-anchor" id="full-example-seccomp-was-the-only-thing-blocking-unshare"></span>Tam Örnek: `unshare`'ü Engelleyen Tek Şey seccomp'tu

Birçok hedefte seccomp'u kaldırmanın pratik sonucu, ad alanı oluşturma veya bağlama sistem çağrılarının birdenbire çalışmaya başlamasıdır. Kapsayıcıda ayrıca `CAP_SYS_ADMIN` varsa aşağıdaki adımlar mümkün hale gelebilir:

```bash
grep Seccomp /proc/self/status
capsh --print | grep cap_sys_admin
mkdir -p /tmp/nsroot
unshare -m sh -c '
  mount -t tmpfs tmpfs /tmp/nsroot &&
  mkdir -p /tmp/nsroot/proc &&
  mount -t proc proc /tmp/nsroot/proc &&
  mount | grep /tmp/nsroot
'
```

Bu tek başına ana makineden kaçış anlamına gelmez; ancak bağlama ile ilgili istismarı engelleyen bariyerin seccomp olduğunu gösterir.

### <span class="translation-source-anchor" id="full-example-seccomp-disabled--cgroup-v1-release_agent"></span>Tam Örnek: seccomp Devre Dışı + cgroup v1 `release_agent`

seccomp devre dışıysa ve kapsayıcı cgroup v1 hiyerarşilerini bağlayabiliyorsa, cgroups bölümündeki `release_agent` tekniği erişilebilir hale gelir:

```bash
grep Seccomp /proc/self/status
mount | grep cgroup
unshare -UrCm sh -c '
  mkdir /tmp/c
  mount -t cgroup -o memory none /tmp/c
  echo 1 > /tmp/c/notify_on_release
  echo /proc/self/exe > /tmp/c/release_agent
  (sleep 1; echo 0 > /tmp/c/cgroup.procs) &
  while true; do sleep 1; done
'
```

Bu, yalnızca seccomp'a dayanan bir istismar değildir. Önemli olan, seccomp kısıtlamasız hale geldiğinde daha önce engellenen, sistem çağrılarına yoğun biçimde dayanan kaçış zincirlerinin yazıldığı gibi çalışmaya başlayabilmesidir.

## <span class="translation-source-anchor" id="checks"></span>Kontroller

Bu kontrollerin amacı seccomp'un etkin olup olmadığını, yanında `no_new_privs` bulunup bulunmadığını ve çalışma zamanı yapılandırmasında seccomp'un açıkça devre dışı bırakıldığının gösterilip gösterilmediğini belirlemektir.

```bash
grep Seccomp /proc/self/status                               # Current seccomp mode from the kernel
cat /proc/self/status | grep NoNewPrivs                      # Whether exec-time privilege gain is also blocked
docker inspect <container> | jq '.[0].HostConfig.SecurityOpt'   # Runtime security options, including seccomp overrides
```

Burada dikkat edilmesi gerekenler:

- Sıfırdan farklı bir `Seccomp` değeri filtrelemenin etkin olduğu anlamına gelir; `0` ise genellikle seccomp koruması olmadığı anlamına gelir.
- Çalışma zamanının güvenlik seçeneklerinde `seccomp=unconfined` yer alıyorsa iş yükü, sistem çağrısı düzeyindeki en yararlı savunmalarından birini kaybetmiştir.
- `NoNewPrivs` seccomp'un kendisi değildir; ancak ikisini bir arada görmek genellikle hiçbirini görmemeye kıyasla daha dikkatli bir güçlendirme yaklaşımına işaret eder.

Bir kapsayıcıda zaten şüpheli bağlamalar, geniş kapsamlı yetenekler veya ana makineyle paylaşılan ad alanları varsa ve seccomp da kısıtlamasız durumdaysa, bu birleşim ciddi bir ayrıcalık yükseltme sinyali olarak değerlendirilmelidir. Kapsayıcıdan kaçış hâlâ kolay olmayabilir; ancak saldırganın kullanabildiği çekirdek giriş noktalarının sayısı keskin biçimde artmıştır.

## <span class="translation-source-anchor" id="runtime-defaults"></span>Çalışma Zamanı Varsayılanları

| Çalışma zamanı / platform | Varsayılan durum | Varsayılan davranış | Yaygın manuel zayıflatma yöntemleri |
| --- | --- | --- | --- |
| Docker Engine | Genellikle varsayılan olarak etkindir | Üzerine yazılmadığı sürece Docker'ın yerleşik varsayılan seccomp profilini kullanır | `--security-opt seccomp=unconfined`, `--security-opt seccomp=/path/profile.json`, `--privileged` |
| Podman | Genellikle varsayılan olarak etkindir | Üzerine yazılmadığı sürece çalışma zamanı varsayılan seccomp profilini uygular | `--security-opt seccomp=unconfined`, `--security-opt seccomp=profile.json`, `--seccomp-policy=image`, `--privileged` |
| Kubernetes | **Varsayılan olarak garanti edilmez** | `securityContext.seccompProfile` ayarlanmamışsa varsayılan değer `Unconfined` olur; ancak kubelet `--seccomp-default` seçeneğini etkinleştirmişse bu geçerli değildir. Aksi takdirde `RuntimeDefault` veya `Localhost` açıkça ayarlanmalıdır. | `securityContext.seccompProfile.type: Unconfined`; `seccompDefault` olmayan kümelerde seccomp'u ayarlamadan bırakmak; `privileged: true` |
| Kubernetes altında containerd / CRI-O | Kubernetes düğüm ve Pod ayarlarını izler | Kubernetes `RuntimeDefault` istediğinde veya kubelet'in seccomp varsayılan ayarı etkin olduğunda çalışma zamanı profili kullanılır | Kubernetes satırıyla aynıdır; doğrudan CRI/OCI yapılandırmasında seccomp tamamen atlanabilir |

Operatörleri en sık şaşırtan Kubernetes davranışıdır. Pek çok kümede Pod seccomp'u istemedikçe veya kubelet varsayılanı `RuntimeDefault` olarak ayarlanmadıkça seccomp hâlâ devre dışıdır.<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [Linux çekirdeği belgeleri: Seccomp BPF (filtrelerle güvenli hesaplama)](https://docs.kernel.org/userspace-api/seccomp_filter.html)
- [2] [Docker Docs: Seccomp security profiles for Docker](https://docs.docker.com/engine/security/seccomp/)
- [3] [Kubernetes Belgeleri: seccomp ile bir kapsayıcının sistem çağrılarını kısıtlama](https://kubernetes.io/docs/tutorials/security/seccomp/)

{{#include ../../../../banners/hacktricks-training.md}}
