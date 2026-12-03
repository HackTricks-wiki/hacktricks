# <span class="translation-source-anchor" id="euid-ruid-suid"></span>etkin kullanıcı kimliği, gerçek kullanıcı kimliği, kaydedilmiş kullanıcı kimliği

{{#include ../../banners/hacktricks-training.md}}

### <span class="translation-source-anchor" id="user-identification-variables"></span>Kullanıcı Kimliği Değişkenleri

- **`ruid`**: **Gerçek kullanıcı kimliği** , süreci başlatan kullanıcıyı belirtir.<sup>[[1]](#references)</sup>
- **`euid`**: **Etkin kullanıcı kimliği** olarak bilinir ve sistemin süreç ayrıcalıklarını belirlemek için kullandığı kullanıcı kimliğini temsil eder. Genellikle `euid`, `ruid` ile aynıdır. Ancak SetUID ikili dosyasının çalıştırılması gibi durumlarda (set-user-ID geçişinin uygulandığı durumlarda) `euid`, dosya sahibinin kimliğini alır ve böylece belirli işlemler için izinler sağlar.<sup>[[1]](#references)[[5]](#references)</sup>
- **`suid`**: Bu **kaydedilmiş kullanıcı kimliği** , yüksek ayrıcalıklı bir sürecin (genellikle root olarak çalışan) belirli görevleri yerine getirmek için ayrıcalıklarından geçici olarak vazgeçmesi ve daha sonra başlangıçtaki yüksek ayrıcalıklı durumunu geri alması gerektiğinde önemli rol oynar.<sup>[[1]](#references)</sup>

#### <span class="translation-source-anchor" id="important-note"></span>Önemli Not

Ayrıcalıksız bir süreç, `euid` değerini yalnızca geçerli `ruid`, `euid` veya `suid` değeriyle eşleşecek şekilde değiştirebilir.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="understanding-setuid-functions"></span>set\*uid İşlevlerini Anlamak

- **`setuid`**: İlk varsayımların aksine, `setuid` çağrıyı yapan sürecin `euid` değerini ayarlar. Ayrıcalıklı bir süreçte, belirtilen kullanıcı için `ruid` ve `suid` değerlerini de ayarlar; tüm kimlikler root olarak ayarlandıktan sonra süreç, `setuid` kullanarak önceki kimliğini geri alamaz. Ayrıntılı bilgi için [setuid man sayfasına](https://man7.org/linux/man-pages/man2/setuid.2.html) bakabilirsiniz.<sup>[[2]](#references)</sup>
- **`setreuid`** ve **`setresuid`**: `setreuid`, `ruid` ve `euid` değerlerini değiştirirken `setresuid` üç kimliğin tümünü değiştirir. Ayrıcalıksız bir süreçte `setresuid`, hedef değerlerin her birini geçerli `ruid`, `euid` veya `suid` değerleriyle sınırlar; `setreuid` ise `euid` değerini bu değerlerle, `ruid` değerini de geçerli `ruid` veya `euid` değeriyle sınırlar. `CAP_SETUID` yetkisine sahip bir süreç, her çağrının desteklediği kimliklere rastgele değerler atayabilir. Daha fazla bilgi için [setresuid man sayfasına](https://man7.org/linux/man-pages/man2/setresuid.2.html) ve [setreuid man sayfasına](https://man7.org/linux/man-pages/man2/setreuid.2.html) bakabilirsiniz.<sup>[[3]](#references)[[4]](#references)</sup>

Bu işlevler bir güvenlik mekanizması olarak değil, bir programın etkin kullanıcı kimliğini değiştirerek başka bir kullanıcının kimliğine bürünmesi gibi amaçlanan işleyişi kolaylaştırmak için tasarlanmıştır.<sup>[[1]](#references)[[3]](#references)[[4]](#references)</sup>

Özellikle, ayrıcalıklı bir `setuid` çağrısı üç kimliğin tümünü atayabilirken `setreuid` ve `setresuid` farklı denetim olanakları sunar; bu işlevleri birbirinden ayırmak, kullanıcı kimliği geçişlerini anlamak açısından çok önemlidir.<sup>[[1]](#references)[[2]](#references)[[3]](#references)[[4]](#references)</sup>

### <span class="translation-source-anchor" id="program-execution-mechanisms-in-linux"></span>Linux'ta Program Çalıştırma Mekanizmaları

#### <span class="translation-source-anchor" id="execve-system-call"></span>**`execve` Sistem Çağrısı**

- **İşlev**: `execve`, ilk bağımsız değişkenle belirtilen bir programı başlatır. İki dizi bağımsız değişkeni alır: bağımsız değişkenler için `argv`, ortam için `envp`.<sup>[[5]](#references)</sup>
- **Davranış**: Çağıranın bellek alanını korur, ancak yığın, öbek ve veri bölümlerini yeniler. Programın kodu yeni programla değiştirilir.<sup>[[5]](#references)</sup>
- **Kullanıcı Kimliğinin Korunması**:
  - `ruid` ve ek grup kimlikleri değişmeden kalır.<sup>[[5]](#references)</sup>
  - `euid` genellikle değişmez, ancak yeni programda SetUID biti ayarlanmışsa değişebilir.<sup>[[5]](#references)</sup>
  - `suid`, yürütme sonrasında `euid` değerinden güncellenir.<sup>[[5]](#references)</sup>
- **Belgelendirme**: Ayrıntılı bilgi [`execve` kılavuz sayfasında](https://man7.org/linux/man-pages/man2/execve.2.html) bulunabilir.<sup>[[5]](#references)</sup>

#### <span class="translation-source-anchor" id="system-function"></span>**`system` işlevi**

- **İşlevsellik**: `execve`'den farklı olarak `system`, `fork` kullanarak bir alt süreç oluşturup komutu bu alt süreçte `execl` ile çalıştırıyormuş gibi davranır.<sup>[[6]](#references)</sup>
- **Komut yürütme**: Komutu `sh` aracılığıyla `execl("/bin/sh", "sh", "-c", command, (char *) NULL);` ile çalıştırır.<sup>[[6]](#references)</sup>
- **Davranış**: `execl`, `exec` ailesinden bir çağrı olduğundan `execve` ile benzer şekilde, ancak yeni bir alt süreç bağlamında çalışır.<sup>[[1]](#references)[[5]](#references)[[6]](#references)</sup>
- **Belgelendirme**: Daha fazla bilgi [`system` kılavuz sayfasında](https://man7.org/linux/man-pages/man3/system.3.html) bulunabilir.<sup>[[6]](#references)</sup>

#### <span class="translation-source-anchor" id="behavior-of-bash-and-sh-with-suid"></span>**SUID ile `bash` ve `sh` davranışları**

- **`bash`**:
  - `-p` seçeneği, `euid` ve `ruid` değerlerinin nasıl ele alınacağını etkiler.<sup>[[7]](#references)</sup>
  - `-p` olmadan `bash`, başlangıçta farklı olmaları durumunda `euid` değerini `ruid` olarak ayarlar.<sup>[[7]](#references)</sup>
  - `-p` ile başlangıçtaki `euid` korunur.<sup>[[7]](#references)</sup>
  - Daha fazla bilgi [`bash` kılavuz sayfasında](https://linux.die.net/man/1/bash) bulunabilir.<sup>[[7]](#references)</sup>
- **`sh`**:
  - POSIX `sh`, Bash'teki gibi ayrıcalıkları koruyan bir `-p` seçeneği tanımlamaz.<sup>[[8]](#references)</sup>
  - POSIX seçenek listesinde etkileşimli modu seçen ve gerçek kimliklerle etkin kimlikler farklı olduğunda reddedilebilen `-i` seçeneği bulunur.<sup>[[8]](#references)</sup>
  - Ek bilgi [`sh` kılavuz sayfasında](https://man7.org/linux/man-pages/man1/sh.1p.html) bulunabilir.<sup>[[8]](#references)</sup>

İşleyişleri birbirinden farklı olan bu mekanizmalar, programları çalıştırma ve programlar arasında geçiş yapma konusunda, kullanıcı kimliklerinin yönetilmesi ve korunmasına ilişkin özgün ayrıntılarla birlikte, çok yönlü seçenekler sunar.

### <span class="translation-source-anchor" id="testing-user-id-behaviors-in-executions"></span>Yürütmelerde Kullanıcı Kimliği Davranışlarını Test Etme

Örnekler https://0xdf.gitlab.io/2022/05/31/setuid-rabbithole.html#testing-on-jail, kaynağından alınmıştır; daha fazla bilgi için inceleyin.<sup>[[1]](#references)</sup>

#### <span class="translation-source-anchor" id="case-1-using-setuid-with-system"></span>Örnek 1: `setuid` ile `system` kullanımı

**Amaç**: `setuid` işlevinin, `sh` olarak çalışan `bash` ile `system` birlikte kullanıldığında etkisini anlamak.

**C kodu**:

```c
#define _GNU_SOURCE
#include <stdlib.h>
#include <unistd.h>

int main(void) {
    setuid(1000);
    system("id");
    return 0;
}
```

**Derleme ve izinler:**

```bash
oxdf@hacky$ gcc a.c -o /mnt/nfsshare/a;
oxdf@hacky$ chmod 4755 /mnt/nfsshare/a
```

```bash
bash-4.2$ $ ./a
uid=99(nobody) gid=99(nobody) groups=99(nobody) context=system_u:system_r:unconfined_service_t:s0
```

**Analiz:**

- `ruid` ve `euid` sırasıyla 99 (nobody) ve 1000 (frank) olarak başlar.
- Bu ayrıcalıksız bağlamda `setuid(1000)`, `ruid` değerini 99'da, `euid` değerini ise 1000'de bırakır.<sup>[[1]](#references)</sup>
- sh'den bash'e olan sembolik bağlantı nedeniyle `system`, `/bin/bash -c id` komutunu çalıştırır.
- `bash`, `-p` olmadan `euid` değerini `ruid` ile eşleşecek şekilde ayarlar; bunun sonucunda ikisi de 99 (nobody) olur.<sup>[[1]](#references)</sup>

#### <span class="translation-source-anchor" id="case-2-using-setreuid-with-system"></span>Durum 2: system ile setreuid kullanımı

**C Kodu**:

```c
#define _GNU_SOURCE
#include <stdlib.h>
#include <unistd.h>

int main(void) {
    setreuid(1000, 1000);
    system("id");
    return 0;
}
```

**Derleme ve İzinler:**

```bash
oxdf@hacky$ gcc b.c -o /mnt/nfsshare/b; chmod 4755 /mnt/nfsshare/b
```

**Çalıştırma ve Sonuç:**

```bash
bash-4.2$ $ ./b
uid=1000(frank) gid=99(nobody) groups=99(nobody) context=system_u:system_r:unconfined_service_t:s0
```

**Analiz:**

- `setreuid`, hem ruid hem de euid değerini 1000 olarak ayarlar.
- `system`, kullanıcı kimliklerini eşit oldukları için koruyan bash'i çağırır ve böylece işlem frank kullanıcısı olarak gerçekleştirilir.<sup>[[1]](#references)</sup>

#### <span class="translation-source-anchor" id="case-3-using-setuid-with-execve"></span>Durum 3: execve ile setuid kullanımı

Amaç: setuid ile execve arasındaki etkileşimi incelemek.

```bash
#define _GNU_SOURCE
#include <stdlib.h>
#include <unistd.h>

int main(void) {
    setuid(1000);
    execve("/usr/bin/id", NULL, NULL);
    return 0;
}
```

**Çalıştırma ve Sonuç:**

```bash
bash-4.2$ $ ./c
uid=99(nobody) gid=99(nobody) euid=1000(frank) groups=99(nobody) context=system_u:system_r:unconfined_service_t:s0
```

**Analiz:**

- `ruid` 99 olarak kalırken, setuid'nin etkisiyle euid 1000 olarak ayarlanır.<sup>[[1]](#references)</sup>

**C Kodu Örneği 2 (Bash Çağırma):**

```bash
#define _GNU_SOURCE
#include <stdlib.h>
#include <unistd.h>

int main(void) {
    setuid(1000);
    execve("/bin/bash", NULL, NULL);
    return 0;
}
```

**Çalıştırma ve Sonuç:**

```bash
bash-4.2$ $ ./d
bash-4.2$ $ id
uid=99(nobody) gid=99(nobody) groups=99(nobody) context=system_u:system_r:unconfined_service_t:s0
```

**Analiz:**

- `euid`, `setuid` tarafından 1000 olarak ayarlansa da `bash`, `-p` seçeneği olmadığından euid değerini `ruid` (99) olarak sıfırlar.<sup>[[1]](#references)</sup>

**C Kodu Örneği 3 (bash -p Kullanımı):**

```bash
#define _GNU_SOURCE
#include <stdlib.h>
#include <unistd.h>

int main(void) {
    char *const paramList[10] = {"/bin/bash", "-p", NULL};
    setuid(1000);
    execve(paramList[0], paramList, NULL);
    return 0;
}
```

**Çalıştırma ve Sonuç:**

```bash
bash-4.2$ $ ./e
bash-4.2$ $ id
uid=99(nobody) gid=99(nobody) euid=1000(frank)
```

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [SetUID Tavşan Deliği - 0xdf](https://0xdf.gitlab.io/2022/05/31/setuid-rabbithole.html#testing-on-jail)
- [2] [man7.org - setuid kılavuz sayfası](https://man7.org/linux/man-pages/man2/setuid.2.html)
- [3] [man7.org - setresuid kılavuz sayfası](https://man7.org/linux/man-pages/man2/setresuid.2.html)
- [4] [man7.org - setreuid kılavuz sayfası](https://man7.org/linux/man-pages/man2/setreuid.2.html)
- [5] [man7.org - execve kılavuz sayfası](https://man7.org/linux/man-pages/man2/execve.2.html)
- [6] [man7.org - system kılavuz sayfası](https://man7.org/linux/man-pages/man3/system.3.html)
- [7] [man7.org - bash kılavuz sayfası](https://man7.org/linux/man-pages/man1/bash.1.html)
- [8] [man7.org - POSIX sh kılavuz sayfası](https://man7.org/linux/man-pages/man1/sh.1p.html)

{{#include ../../banners/hacktricks-training.md}}
