# <span class="translation-source-anchor" id="container-protections-overview"></span>Kapsayıcı Korumasına Genel Bakış

{{#include ../../../../banners/hacktricks-training.md}}

Kapsayıcıları güçlendirmedeki en önemli fikir, “kapsayıcı güvenliği” denen tek bir denetimin olmadığıdır. İnsanların kapsayıcı yalıtımı dediği şey, aslında birlikte çalışan çeşitli Linux güvenlik ve kaynak yönetimi mekanizmalarının sonucudur. Belgeler bunlardan yalnızca birini açıklarsa okuyucular onun gücünü olduğundan fazla tahmin etme eğiliminde olur. Belgeler hepsini, nasıl etkileşim kurduklarını açıklamadan sıralarsa okuyucular gerçek bir model yerine adlar kataloğuyla baş başa kalır. Bu bölüm her iki hatadan da kaçınmaya çalışır.

Modelin merkezinde, iş yükünün neleri görebileceğini yalıtan **ad alanları** bulunur. Bunlar sürece dosya sistemi bağlamaları, PID’ler, ağ iletişimi, IPC nesneleri, ana bilgisayar adları, kullanıcı/grup eşlemeleri, cgroup yolları ve bazı saatler için özel veya kısmen özel bir görünüm sağlar. Ancak ad alanları tek başına bir sürecin neler yapmasına izin verildiğini belirlemez. İşte burada sonraki katmanlar devreye girer. <sup>[[1]](#references)</sup>

**cgroups** kaynak kullanımını yönetir. Bunlar, bağlama veya PID ad alanlarıyla aynı anlamda öncelikli olarak bir yalıtım sınırı değildir; ancak bellek, CPU, PID’ler, G/Ç ve aygıt erişimini kısıtladıkları için operasyonel açıdan kritik öneme sahiptir. Ayrıca tarihsel kaçış teknikleri, özellikle cgroup v1 ortamlarında, yazılabilir cgroup özelliklerini kötüye kullandığından güvenlik açısından da önem taşırlar. <sup>[[2]](#references)</sup>

**Yetenekler**, eskiden her şeye gücü yeten root modelini daha küçük ayrıcalık birimlerine böler. Bu, kapsayıcılar açısından temel önem taşır çünkü birçok iş yükü hâlâ kapsayıcının içinde UID 0 olarak çalışır. Dolayısıyla soru yalnızca “süreç root mu?” değil, “hangi yetenekler, hangi ad alanları içinde, hangi seccomp ve MAC kısıtlamaları altında korundu?” sorusudur. Bu nedenle bir kapsayıcıdaki root süreci görece kısıtlı olabilirken başka bir kapsayıcıdaki root süreci uygulamada ana makinedeki root’tan neredeyse ayırt edilemez olabilir. <sup>[[3]](#references)</sup>

**seccomp**, sistem çağrılarını filtreler ve iş yükünün erişebildiği çekirdek saldırı yüzeyini azaltır. Bu, etkin profilin `unshare`, `mount`, `keyctl` gibi tehlikeli çağrıları ve kaçış zincirlerinde kullanılan diğer sistem çağrılarını engellediği durumlarda, söz konusu çağrıları engelleyen mekanizmadır. Bir süreçte normal koşullarda bir işleme izin verecek bir yetenek bulunsa bile seccomp, çekirdek bu işlemi bütünüyle ele almadan önce sistem çağrısı yolunu hâlâ engelleyebilir. <sup>[[4]](#references)</sup>

**AppArmor** ve **SELinux**, normal dosya sistemi ve ayrıcalık denetimlerinin üzerine Zorunlu Erişim Denetimi ekler. Bunlar özellikle önemlidir çünkü bir kapsayıcıda olması gerekenden fazla yetenek bulunsa bile etkili olmaya devam ederler. Bir iş yükü, bir eylemi denemek için teorik ayrıcalığa sahip olabilir; ancak etiketi veya profili ilgili yola, nesneye ya da işleme erişimi yasakladığı için yine de bunu gerçekleştirmesi engellenebilir.

Son olarak, daha az ilgi görmelerine rağmen gerçek saldırılarda düzenli olarak önem taşıyan ek güçlendirme katmanları vardır: `no_new_privs`, maskelenmiş procfs yolları, salt okunur sistem yolları, salt okunur kök dosya sistemleri ve dikkatle belirlenmiş çalışma zamanı varsayılanları. Bu mekanizmalar, özellikle saldırgan kod yürütmeyi daha geniş bir ayrıcalık artışına dönüştürmeye çalıştığında, çoğu zaman ele geçirmenin “son aşamasını” durdurur.

Bu klasörün geri kalanı, çekirdek ilkelinin gerçekte ne yaptığını, yerel olarak nasıl gözlemlenebileceğini, yaygın çalışma zamanlarının bunu nasıl kullandığını ve operatörlerin bunu yanlışlıkla nasıl zayıflattığını da kapsayarak bu mekanizmaların her birini daha ayrıntılı açıklar.

## <span class="translation-source-anchor" id="read-next"></span>Sonraki Okumalar

{{#ref}}
namespaces/
{{#endref}}

{{#ref}}
cgroups.md
{{#endref}}

{{#ref}}
capabilities.md
{{#endref}}

{{#ref}}
seccomp.md
{{#endref}}

{{#ref}}
apparmor.md
{{#endref}}

{{#ref}}
selinux.md
{{#endref}}

{{#ref}}
no-new-privileges.md
{{#endref}}

{{#ref}}
masked-paths.md
{{#endref}}

{{#ref}}
read-only-paths.md
{{#endref}}

Gerçek dünyadaki birçok kaçış, iş yüküne hangi ana makine içeriğinin bağlandığına da bağlıdır. Bu nedenle temel korumaları okuduktan sonra şu bölümle devam etmek faydalı olacaktır:

{{#ref}}
../sensitive-host-mounts.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [namespaces(7) - Linux kılavuz sayfası](https://man7.org/linux/man-pages/man7/namespaces.7.html)
- [2] [Denetim Grubu v2 - Linux çekirdek belgeleri](https://docs.kernel.org/admin-guide/cgroup-v2.html)
- [3] [capabilities(7) - Linux kılavuz sayfası](https://man7.org/linux/man-pages/man7/capabilities.7.html)
- [4] [Seccomp BPF - Linux çekirdek belgeleri](https://docs.kernel.org/userspace-api/seccomp_filter.html)

{{#include ../../../../banners/hacktricks-training.md}}
