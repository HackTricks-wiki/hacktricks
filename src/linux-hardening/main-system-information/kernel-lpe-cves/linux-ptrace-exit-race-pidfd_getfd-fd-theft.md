# <span class="translation-source-anchor" id="linux-ptrace-exit-race-pidfd_getfd-fd-theft"></span>Linux ptrace çıkış yarışı `pidfd_getfd()` FD hırsızlığı

{{#include ../../../banners/hacktricks-training.md}}

İşe yarar bir **Linux çekirdeği ayrıcalık yükseltme örüntüsü** , **ptrace yetkilendirme hatasını** ayrıcalıklı bir süreçten **dosya tanımlayıcısı çalmaya** dönüştürmektir.

Qualys'in `__ptrace_may_access()` vaka incelemesinde (CVE-2026-46333), saldırgan **çıkmakta olan veya kimlik bilgilerini düşürmekte olan ayrıcalıklı bir süreçle yarışır** ve saldırgan sürecine bir FD'yi kopyalamak için `pidfd_getfd()` kullanır.<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="core-idea"></span>Temel fikir

`pidfd_getfd()`, başka bir süreçten dosya tanımlayıcısı kopyalar; ancak önce hedefe karşı ptrace tarzı izinleri denetler.<sup>[[3]](#references)</sup> Bu yetkilendirme bir **sonlandırma aralığında** yanlışlıkla verilirse, ayrıcalıksız bir saldırgan şunları kopyalayabilir:

- Ayrıcalıklı bir yardımcı programın önceden açmış olduğu **hassas dosyaların** FD'leri
- Kök kullanıcı olarak önceden yetkilendirilmiş **kimliği doğrulanmış IPC kanallarının** FD'leri

Bu, çekirdek tarafındaki bir yetkilendirme hatasını son derece pratik bir kullanıcı alanı ilkel işlemine dönüştürür.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="why-the-primitive-is-dangerous"></span>Bu ilkel işlem neden tehlikeli

Saldırının, ayrıcalıklı yardımcı programın kendisinde bir hata **olması gerekmez** . Yardımcı programın yalnızca geçici olarak değerli bir şeyi açık tutması yeterlidir:

- `/etc/shadow`
- `/etc/ssh/*_key`
- ayrıcalıklı bir D-Bus / systemd bağlantısı
- önceden açılmış başka bir gizli bilgi veya yetkilendirilmiş kanal

Saldırgan sürecine kopyalandıktan sonra kopya aynı açık dosya tanımına işaret eder; bu nedenle sonraki okuma veya IPC istekleri, özgün yol adını yeniden açmak ya da yeni bir kimlik doğrulama akışı başlatmak yerine önceden açılmış FD'yi kullanır.<sup>[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="exploitation-pattern"></span>İstismar örüntüsü

1. Hassas dosyaları açan veya kullanışlı IPC bağlantılarını açık tutan bir **setuid / setgid / dosya yetenekli ikilisi** ya da **root arka plan programı** belirleyin.<sup>[[2]](#references)</sup>
2. Hedef yol için ilgili ptrace ilke denetimlerini karşılayan bir ilişki kurun (örneğin, izin verici YAMA ayarları altında başlatılmış ayrıcalıklı bir alt sürecin **ebeveyni** olun).<sup>[[2]](#references)[[4]](#references)</sup>
3. Süreci **çıkarken**, **kimlik bilgilerini düşürürken** veya ptrace erişiminin artık kullanılamaz hâle gelmesi gereken başka bir duruma girerken yarıştırın.<sup>[[2]](#references)</sup>
4. Dar yetkilendirme aralığında hedef FD'yi kopyalamak için `pidfd_open()` + `pidfd_getfd()` kullanın.<sup>[[2]](#references)[[3]](#references)[[5]](#references)</sup>
5. Çalınan FD'yi ayrıcalıksız bağlamdan yeniden kullanın.<sup>[[2]](#references)</sup>
   - Ayrıcalıklı bir dosya tanımlayıcısından sırları `read()` ile okuyun
   - **root tarafındaki işlemleri** gerçekleştirmek için çalınmış, kimliği doğrulanmış bir IPC kanalı üzerinden istek gönderin

En temel ilkel işlem biçimi.<sup>[[1]](#references)[[3]](#references)[[5]](#references)</sup>

```c
int p = pidfd_open(victim_pid, 0);
int stolen = pidfd_getfd(p, victim_fd, 0);
/* use stolen with read()/write()/sendmsg()/ioctl() depending on target */
```

## <span class="translation-source-anchor" id="practical-targets-to-audit"></span>Denetlenecek pratik hedefler

Kısa süreliğine bile olsa aşağıdakilerden birini yapan ikililere ve arka plan programlarına öncelik verin:<sup>[[1]](#references)[[2]](#references)</sup>

- yetki geçişleri tamamlanmadan önce yalnızca root tarafından erişilebilen dosyaları açmak
- **sistem veri yoluna** bağlanmak ve önceden yetkilendirilmiş bir kanalı açık tutmak
- yardımcı süreç sınırları boyunca ayrıcalıklı FD'leri aktarmak
- `do_exit()` yakınındaki sonlandırma sırasında güvenlik açısından hassas işler yapmak

İyi av adayları:<sup>[[1]](#references)</sup>

- parola / hesap yönetimi yardımcı programları
- SSH yardımcı programları
- PolicyKit / D-Bus aracılığıyla yetkilendirilen yardımcı programlar
- D-Bus yöntemleri sunan root masaüstü arka plan süreçleri

## <span class="translation-source-anchor" id="yama-as-an-exploit-gate"></span>İstismar engeli olarak YAMA

`kernel.yama.ptrace_scope`, ptrace ailesinin kötüye kullanılmasını pratikte engelleyen önemli bir eşiktir:<sup>[[3]](#references)[[4]](#references)</sup>

- `0`: klasik, aynı UID'ye sahip süreçlerin ptrace davranışı
- `1`: genellikle üst sürecin alt süreci izlemesine izin verir; bu da bazı herkese açık istismar yollarını kullanılabilir tutabilir
- `2`: attach türü erişim için `CAP_SYS_PTRACE` gerekir ve bu yoldaki ayrıcalıksız `pidfd_getfd()` kötüye kullanımını engeller
- `3`: yeniden başlatılana kadar ptrace ile attach işlemini tamamen devre dışı bırakır

Bu teknik açısından `ptrace_scope=2`, ayrıcalıksız kullanıcılar için herkese açık `pidfd_getfd()` istismar yolunu `-EPERM` hatasıyla kestiğinden güçlü bir **geçici önlemdir** .<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="detection--review-ideas"></span>Tespit / inceleme önerileri

Ayrıcalıklı Linux yazılımlarını denetlerken şu bileşimleri arayın:

- **ayrıcalıklı alt süreç** + **saldırganın denetimindeki üst süreç**.<sup>[[2]](#references)[[4]](#references)</sup>
- **değerli açık dosyalara** geçici erişim
- **kimliği doğrulanmış D-Bus/systemd kanallarına** geçici erişim.<sup>[[2]](#references)</sup>
- klasik `ptrace(2)` dışında **ptrace tarzı yetkilendirmeyi** yeniden kullanan güvenlik kararları
- mevcut ayrıcalıklı FD'leri **çoğaltabilen, devralabilen veya yeniden dışa aktarabilen** çekirdek API'leri

Çekirdeği denetlerken, **görev sonlandırma** sırasında **ptrace eşdeğeri yetkilendirme** yapan her yolu yüksek riskli kabul edin; özellikle de başarılı olduğunda `task->files` veya önceden yetkilendirilmiş diğer süreç kaynaklarına doğrudan erişim sağlanıyorsa.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [CVE-2026-46333: Linux Kernel ptrace Yolunda Yerel Kök Yetkisi Yükseltme ve Kimlik Bilgilerinin Açığa Çıkması (Qualys)](https://blog.qualys.com/vulnerabilities-threat-research/2026/05/20/cve-2026-46333-local-root-privilege-escalation-and-credential-disclosure-in-the-linux-kernel-ptrace-path)
- [2] [Qualys danışma metni (TXT)](https://cdn2.qualys.com/advisory/2026/05/20/cve-2026-46333-ptrace.txt)
- [3] [pidfd_getfd(2) kılavuz sayfası](https://man7.org/linux/man-pages/man2/pidfd_getfd.2.html)
- [4] [Linux kernel Yama belgeleri](https://www.kernel.org/doc/html/latest/admin-guide/LSM/Yama.html)
- [5] [pidfd_open(2) kılavuz sayfası](https://man7.org/linux/man-pages/man2/pidfd_open.2.html)

{{#include ../../../banners/hacktricks-training.md}}
