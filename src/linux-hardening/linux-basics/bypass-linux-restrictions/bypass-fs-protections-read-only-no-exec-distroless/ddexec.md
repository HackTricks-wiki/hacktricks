# DDexec / EverythingExec

{{#include ../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="context"></span>Bağlam

Linux normalde programları diskte veya bellekte saklanan çalıştırılabilir dosyalardan yürütür. Çalıştırılabilir bir dosyayı yol adı veya dosya tanımlayıcısıyla belirleyebilir; bu nedenle normal bir dosya sistemi yol adı her zaman gerekli değildir.<sup>[[2]](#references)</sup>

DDexec / EverythingExec, **zaten çalışan bir sürecin** belleğini kullanır. [Linux'ta Dosyasız Yürütme](../../../post-exploitation/linux-fileless-execution.md) sayfası, anonim dosyaların yürütülmesini ve bununla ilişkili tespit ve adli inceleme için veri toplamayı ele alır; [Bellek Atlatmaları genel bakışı](index.html#memory-bypasses) da MemExec ve Memdlopen'a bağlantı verir.<sup>[[1]](#references)</sup>

Bu teknik, **salt okunur, noexec, dosya adı beyaz listeye alma ve karma beyaz listeye alma gibi yaygın koruma tekniklerini atlatmanıza** olanak tanır.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="dependencies"></span>Bağımlılıklar

Son betiğin çalışması için aşağıdaki araçlara bağlıdır; saldırdığınız sistemde bunlara erişilebilmesi gerekir (varsayılan olarak hepsini her yerde bulabilirsiniz):

```
dd
bash | zsh | ash (busybox)
head
tail
cut
grep
od
readlink
wc
tr
base64
```

## <span class="translation-source-anchor" id="the-technique"></span>Teknik

Bir sürecin belleğini istediğiniz gibi değiştirebiliyorsanız o sürecin kontrolünü ele geçirebilirsiniz. Bu, zaten var olan bir süreci ele geçirip başka bir programla değiştirmenizi sağlar. Bunu `ptrace()` sistem çağrısını kullanarak (sistem çağrılarını yürütme yeteneğine sahip olmanız veya sistemde gdb'nin bulunması gerekir) ya da daha ilginç bir şekilde `/proc/$pid/mem` dosyasına yazarak gerçekleştirebiliriz.<sup>[[1]](#references)</sup>

`/proc/$pid/mem` dosyası, bir sürecin tüm adres alanının bire bir eşlemesidir (_ör._ x86-64'te `0x0000000000000000` ile `0x7ffffffffffff000` arası). Bu, bu dosyada `x` ofsetinden okumanın veya bu ofsete yazmanın, `x` sanal adresindeki içeriği okumak veya değiştirmekle aynı olduğu anlamına gelir.

Şimdi, çözmemiz gereken dört temel sorun var:

- Genel olarak, dosyayı yalnızca root ve programın sahibi değiştirebilir.
- ASLR.
- Programın adres alanında eşlenmemiş bir adresten okumaya veya bu adrese yazmaya çalışırsak G/Ç hatası alırız.

Bu sorunların mükemmel olmasalar da işe yarayan çözümleri var:

- Çoğu kabuk yorumlayıcısı, daha sonra alt süreçlere devredilecek dosya tanımlayıcıları oluşturulmasına izin verir. Yazma izinleriyle kabuğun `mem` dosyasına işaret eden bir fd oluşturabiliriz... böylece bu fd'yi kullanan alt süreçler kabuğun belleğini değiştirebilir.
- ASLR sorun bile değil; sürecin adres alanı hakkında bilgi edinmek için kabuğun `maps` dosyasını veya procfs'deki başka herhangi bir dosyayı kontrol edebiliriz.
- Bu nedenle dosyada `lseek()` kullanmamız gerekiyor. Kabuktan bunu, namıdiğer `dd`'yi kullanmadan yapmak mümkün değil.

### <span class="translation-source-anchor" id="in-more-detail"></span>Ayrıntılı açıklama

Adımlar görece kolaydır ve anlamak için herhangi bir uzmanlık gerektirmez:<sup>[[1]](#references)</sup>

- Çalıştırmak istediğimiz ikili dosyayı ve yükleyiciyi ayrıştırarak ihtiyaç duydukları eşlemeleri bulun. Ardından, genel olarak her `execve()` çağrısında çekirdeğin yaptığı adımların aynısını gerçekleştirecek bir "kabuk" kodu hazırlayın:
  - Söz konusu eşlemeleri oluşturun.
  - İkili dosyaları bu eşlemelere okuyun.
  - İzinleri ayarlayın.
  - Son olarak, yığını programın argümanlarıyla başlatın ve yardımcı vektörü (yükleyicinin ihtiyaç duyduğu) yerleştirin.
  - Yükleyiciye atlayın ve gerisini onun yapmasına izin verin (programın ihtiyaç duyduğu kitaplıkları yüklesin).
- İşlem yürüttüğü sistem çağrısından sonra hangi adrese dönecekse bu adresi `syscall` dosyasından alın.
- Yürütülebilir olan bu konumun üzerine kabuk kodumuzu yazın (`mem` aracılığıyla yazılamayan sayfaları değiştirebiliriz).
- Çalıştırmak istediğimiz programı işlemin standart girdisine aktarın (söz konusu "kabuk" kodu tarafından `read()` ile okunacaktır).
- Bu noktada gerekli kitaplıkları programımız için yüklemek ve programa atlamak yükleyiciye kalır.

**Araca** [**https://github.com/arget13/DDexec**](https://github.com/arget13/DDexec) adresinden göz atın.<sup>[[1]](#references)</sup>

## EverythingExec

`dd` için birkaç alternatif vardır. Bunlardan biri olan `tail`, şu anda `mem` dosyasında `lseek()` işlemi yapmak için kullanılan varsayılan programdır (`dd` kullanmanın tek amacı da buydu). Bu alternatifler şunlardır:<sup>[[1]](#references)</sup>

```bash
tail
hexdump
cmp
xxd
```

`SEEKER` değişkenini ayarlayarak kullanılan arayıcıyı değiştirebilirsiniz; _ör._:

```bash
SEEKER=cmp bash ddexec.sh ls -l <<< $(base64 -w0 /bin/ls)
```

Betikte uygulanmamış başka bir geçerli arayıcı bulursanız, `SEEKER_ARGS` değişkenini ayarlayarak yine de kullanabilirsiniz:

```bash
SEEKER=xxd SEEKER_ARGS='-s $offset' zsh ddexec.sh ls -l <<< $(base64 -w0 /bin/ls)
```

Bunu engelleyin, EDR'ler.

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [DDexec: Linux'ta ikili dosyaları dosyasız ve gizlice çalıştırma tekniği](https://github.com/arget13/DDexec)
- [2] [execveat(2) — Linux kılavuz sayfası](https://manpages.debian.org/trixie/manpages-dev/execveat.2.en.html)

{{#include ../../../../banners/hacktricks-training.md}}
