# <span class="translation-source-anchor" id="linux-forensics"></span>Linux Adli Bilişim

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="choose-by-evidence-or-task"></span>Kanıta veya göreve göre seçin

| Kanıt veya görev | Buradan başlayın |
| --- | --- |
| Çalışan Linux ana makinesi | [İlk bilgi toplama](#initial-information-gathering) |
| Beklenmeyen BPF programları veya eşlemeleri | [eBPF telemetrisi ve rootkit avı](#ebpf-telemetry-and-rootkit-hunting) |
| Sistem veya kimlik doğrulama günlük dosyaları | [Linux günlük analizi](linux-log-analysis.md#system-and-authentication-log-files) |
| Canlı veya kopyalanmış systemd günlükleri | [Günlükleri koruma ve çevrimdışı inceleme](linux-log-analysis.md#systemd-journal-triage-journalctl) |
| Denetim kayıtları | [auditd ilişkilendirmesi ve anahtarlı aramalar](linux-log-analysis.md#audit-framework-triage-auditd) |
| İşlem sistem çağrısı izi | [strace, SQLite ve FTS5 ile triyaj](#syscall-trace-triage-with-sqlite-and-fts5) |
| Disk imajı | [Disk imajı ön analizi](#disk-image-pre-analysis) |

## <span class="translation-source-anchor" id="initial-information-gathering"></span>İlk Bilgi Toplama

### <span class="translation-source-anchor" id="basic-information"></span>Temel Bilgiler

Öncelikle, üzerinde **USB** bulunan, **güvenilir olduğu bilinen ikili dosyalar ve kitaplıklar içeren bir bellek kullanmanız önerilir** (Ubuntu'yu indirip _/bin_, _/sbin_, _/lib,_ ve _/lib64_ klasörlerini kopyalayabilirsiniz); ardından USB belleği bağlayın, ve bu ikili dosyaları kullanmak için ortam değişkenlerini düzenleyin:

```bash
export PATH=/mnt/usb/bin:/mnt/usb/sbin
export LD_LIBRARY_PATH=/mnt/usb/lib:/mnt/usb/lib64
```

Sistemi güvenilir olduğu bilinen ikili dosyaları kullanacak şekilde yapılandırdıktan sonra **bazı temel bilgileri toplamaya** başlayabilirsiniz:

```bash
date #Date and time (Clock may be skewed, Might be at a different timezone)
uname -a #OS info
ifconfig -a || ip a #Network interfaces (promiscuous mode?)
ps -ef #Running processes
netstat -anp #Proccess and ports
lsof -V #Open files
netstat -rn; route #Routing table
df; mount #Free space and mounted devices
free #Meam and swap space
w #Who is connected
last -Faiwx #Logins
lsmod #What is loaded
cat /etc/passwd #Unexpected data?
cat /etc/shadow #Unexpected data?
find /directory -type f -mtime -1 -print #Find modified files during the last minute in the directory
```

#### <span class="translation-source-anchor" id="suspicious-information"></span>Şüpheli bilgiler

Temel bilgileri toplarken şu tür gariplikleri kontrol etmelisiniz:

- **Root işlemleri** genellikle düşük PID'lerle çalışır; bu nedenle yüksek PID'li bir root işlemi bulursanız şüphelenebilirsiniz
- Kabuğu olmayan kullanıcıların `/etc/passwd` dosyasındaki **kayıtlı oturum açma bilgilerini** kontrol edin
- Kabuğu olmayan kullanıcıların `/etc/shadow` dosyasındaki **parola özetlerini** kontrol edin

### <span class="translation-source-anchor" id="memory-dump"></span>Bellek Dökümü

Çalışan sistemin belleğini almak için [**LiME**](https://github.com/504ensicsLabs/LiME) kullanılması önerilir.\
**Derlemek** için kurban makinenin kullandığı **aynı çekirdeği** kullanmanız gerekir.

> [!TIP]
> Kurban makineye LiME veya başka bir şey **yükleyemeyeceğinizi** unutmayın; çünkü bu, makinede çeşitli değişikliklere neden olur.

Bu nedenle, Ubuntu'nun aynı sürümüne sahipseniz `apt-get install lime-forensics-dkms` kullanabilirsiniz.\
Diğer durumlarda [**LiME**](https://github.com/504ensicsLabs/LiME)'ı GitHub'dan indirmeniz ve doğru çekirdek başlıklarıyla derlemeniz gerekir. Kurban makinenin **tam çekirdek başlıklarını edinmek** için `/lib/modules/<kernel version>` dizinini makinenize **kopyalamanız** ve ardından bu başlıkları kullanarak LiME'ı **derlemeniz** yeterlidir:

```bash
make -C /lib/modules/<kernel version>/build M=$PWD
sudo insmod lime.ko "path=/home/sansforensics/Desktop/mem_dump.bin format=lime"
```

LiME 3 **biçimi** destekler:

- Ham (tüm parçalar birleştirilir)
- Doldurulmuş (ham biçimle aynı, ancak uygun bitlerde sıfırlarla)
- Lime (meta veriler içeren önerilen biçim

LiME, `path=tcp:4444` gibi bir yöntem kullanarak dökümü sistemde depolamak yerine **ağ üzerinden göndermek** için de kullanılabilir.

Edinilen sistem belleği görüntüsünün analizi için [Volatility işletim sistemi sembolleri ve profilleri](memory-dump-analysis/volatility-cheatsheet.md#os-profiles) ile devam edin.

### <span class="translation-source-anchor" id="disk-imaging"></span>Disk Görüntüsü Alma

#### <span class="translation-source-anchor" id="shutting-down"></span>Kapatma

Öncelikle **sistemi kapatmanız** gerekir. Bu her zaman mümkün olmayabilir; çünkü bazen sistem, şirketin kapatmayı göze alamayacağı bir üretim sunucusu olabilir.\
Sistemi kapatmanın **2 yolu** vardır: **normal kapatma** ve **"fişi çekerek" kapatma**. İlk yöntem, **işlemlerin olağan şekilde sonlanmasını** ve **dosya sisteminin** **eşitlenmesini** sağlar; ancak olası **kötü amaçlı yazılımlara** **kanıtları yok etme** fırsatı da verir. "Fişi çekme" yöntemi **bazı bilgilerin kaybolmasına** yol açabilir (belleğin görüntüsünü zaten aldığımız için fazla bilgi kaybolmayacaktır) ve **kötü amaçlı yazılımın** herhangi bir şey yapma fırsatı olmaz. Bu nedenle, **kötü amaçlı yazılım** olabileceğinden **şüpheleniyorsanız** , sistemde **`sync`** **komutunu** çalıştırın ve fişi çekin.

#### <span class="translation-source-anchor" id="taking-an-image-of-the-disk"></span>Diskin görüntüsünü alma

Herhangi bir bilgiyi değiştirmemek için, **bilgisayarınızı vakayla ilgili herhangi bir şeye bağlamadan önce**, onun **salt okunur olarak bağlanacağından** emin olmanız önemlidir.

```bash
#Create a raw copy of the disk
dd if=<subject device> of=<image file> bs=512

#Raw copy with hashes along the way (more secure as it checks hashes while it's copying the data)
dcfldd if=<subject device> of=<image file> bs=512 hash=<algorithm> hashwindow=<chunk size> hashlog=<hash file>
dcfldd if=/dev/sdc of=/media/usb/pc.image hash=sha256 hashwindow=1M hashlog=/media/usb/pc.hashes
```

### <span class="translation-source-anchor" id="disk-image-pre-analysis"></span>Disk imajı ön analizi

Daha fazla veri içermeyen bir disk imajının görüntüsünü alma.

```bash
#Find out if it's a disk image using "file" command
file disk.img
disk.img: Linux rev 1.0 ext4 filesystem data, UUID=59e7a736-9c90-4fab-ae35-1d6a28e5de27 (extents) (64bit) (large files) (huge files)

#Check which type of disk image it's
img_stat -t evidence.img
raw
#You can list supported types with
img_stat -i list
Supported image format types:
        raw (Single or split raw file (dd))
        aff (Advanced Forensic Format)
        afd (AFF Multiple File)
        afm (AFF with external metadata)
        afflib (All AFFLIB image formats (including beta ones))
        ewf (Expert Witness Format (EnCase))

#Data of the image
fsstat -i raw -f ext4 disk.img
FILE SYSTEM INFORMATION
--------------------------------------------
File System Type: Ext4
Volume Name:
Volume ID: 162850f203fd75afab4f1e4736a7e776

Last Written at: 2020-02-06 06:22:48 (UTC)
Last Checked at: 2020-02-06 06:15:09 (UTC)

Last Mounted at: 2020-02-06 06:15:18 (UTC)
Unmounted properly
Last mounted on: /mnt/disk0

Source OS: Linux
[...]

#ls inside the image
fls -i raw -f ext4 disk.img
d/d 11: lost+found
d/d 12: Documents
d/d 8193:       folder1
d/d 8194:       folder2
V/V 65537:      $OrphanFiles

#ls inside folder
fls -i raw -f ext4 disk.img 12
r/r 16: secret.txt

#cat file inside image
icat -i raw -f ext4 disk.img 16
ThisisTheMasterSecret
```

## <span class="translation-source-anchor" id="search-for-known-malware"></span>Bilinen kötü amaçlı yazılımları ara

### <span class="translation-source-anchor" id="modified-system-files"></span>Değiştirilmiş sistem dosyaları

Linux, olası sorunlu dosyaları tespit etmek açısından kritik önem taşıyan sistem bileşenlerinin bütünlüğünü doğrulamaya yönelik araçlar sunar.<sup>[[1]](#references)</sup>

- **RedHat tabanlı sistemler**: Kapsamlı bir denetim için `rpm -Va` komutunu kullanın.
- **Debian tabanlı sistemler**: İlk doğrulama için `dpkg --verify` komutunu, ardından sorunları belirlemek için (`debsums` paketini `apt-get install debsums` komutuyla yükledikten sonra) `debsums | grep -v "OK$"` komutunu kullanın.

### <span class="translation-source-anchor" id="ebpf-telemetry-and-rootkit-hunting"></span>eBPF telemetrisi ve rootkit avı

Rootkit araştırmaları, TripleCross gibi eBPF tabanlı implantların ve BPFDoor varyantları gibi BPF tabanlı arka kapıların varlığını ortaya koymuştur. Beklenmeyen BPF programlarını, eklerini veya eşlemelerini, sistemin ele geçirildiğinin kanıtı olarak değil, inceleme ipuçları olarak değerlendirin.<sup>[[8]](#references)[[9]](#references)</sup> Yetkili sistemlerde `bpftool` veya `eBPFmon` kullanarak temel durum kaydı alın: `bpftool`, programları ve eşlemeleri listeleyebilir, program talimatlarını dökebilir ve desteklenen özellikleri sorgulayabilir; eBPFmon ise bu bilgileri bir TUI'de sunar.<sup>[[7]](#references)[[10]](#references)[[11]](#references)</sup>

```bash
#Enumerate all eBPF programs, attach points, owning PIDs and map IDs
sudo bpftool prog

#Inspect suspicious bytecode + helper calls (replace 835 with the target program id)
sudo bpftool prog dump xlated id 835 | less

#List and dump program maps to reveal covert sockets/credentials (replace 104 accordingly)
sudo bpftool map show id 104
sudo bpftool map dump id 104 | hexdump -C

#Verify kernel feature support before loading/patching custom probes
sudo bpftool feature probe | less

#TUI wrapper that tracks program/map diffs in real time (wraps bpftool perf/net output)
sudo ebpfmon
```

`bpftool` çıktısını beklenen NIC/cgroup ekleriyle karşılaştırın; onaylanmamış bir PID'ye ait beklenmedik bir `xdp` veya `kprobe` programı, enjekte edilmiş bir yükün kesin kanıtı değil, inceleme ipucudur.<sup>[[10]](#references)[[11]](#references)</sup>

### <span class="translation-source-anchor" id="malwarerootkit-detectors"></span>Kötü amaçlı yazılım/rootkit tespit araçları

Kötü amaçlı yazılımları bulmaya yarayabilecek araçlar hakkında bilgi edinmek için aşağıdaki sayfayı okuyun:


{{#ref}}
malware-analysis.md
{{#endref}}

## <span class="translation-source-anchor" id="search-installed-programs"></span>Yüklü programları ara

Hem Debian hem de RedHat sistemlerinde yüklü programları etkili bir şekilde aramak için yaygın dizinlerdeki manuel denetimlerin yanı sıra sistem günlüklerinden ve veritabanlarından da yararlanmayı düşünün.<sup>[[1]](#references)</sup>

- Debian'da, paket yüklemeleriyle ilgili ayrıntıları almak için _**`/var/lib/dpkg/status`**_ ve _**`/var/log/dpkg.log`**_ dosyalarını inceleyin; belirli bilgileri filtrelemek için `grep` komutunu kullanın.
- RedHat kullanıcıları, yüklü paketleri listelemek için RPM veritabanını `rpm -qa --root=/mntpath/var/lib/rpm` komutuyla sorgulayabilir.

Manuel olarak veya bu paket yöneticilerinin dışında yüklenmiş yazılımları bulmak için _**`/usr/local`**_, _**`/opt`**_, _**`/usr/sbin`**_, _**`/usr/bin`**_, _**`/bin`**_ ve _**`/sbin`**_ gibi dizinleri inceleyin. Bilinen paketlerle ilişkilendirilmemiş yürütülebilir dosyaları belirlemek ve yüklü tüm programları aramanızı kapsamlı hâle getirmek için dizin listelemelerini sisteme özgü komutlarla birleştirin.

```bash
# Debian package and log details
cat /var/lib/dpkg/status | grep -E "Package:|Status:"
cat /var/log/dpkg.log | grep installed
# RedHat RPM database query
rpm -qa --root=/mntpath/var/lib/rpm
# Listing directories for manual installations
ls /usr/sbin /usr/bin /bin /sbin
# Identifying non-package executables (Debian)
find /sbin/ -exec dpkg -S {} \; | grep "no path found"
# Identifying non-package executables (RedHat)
find /sbin/ –exec rpm -qf {} \; | grep "is not"
# Find exacuable files
find / -type f -executable | grep <something>
```

## <span class="translation-source-anchor" id="recover-deleted-running-binaries"></span>Silinmiş çalışan ikili dosyaları kurtarma

/tmp/exec konumundan çalıştırılıp ardından silinen bir süreç düşünün. Onu çıkarmak mümkündür

```bash
cd /proc/3746/ #PID with the exec file deleted
head -1 maps #Get address of the file. It was 08048000-08049000
dd if=mem bs=1 skip=08048000 count=1000 of=/tmp/exec2 #Recorver it
```

## <span class="translation-source-anchor" id="syscall-trace-triage-with-sqlite-and-fts5"></span>SQLite ve FTS5 ile Sistem Çağrısı İzlerini Önceliklendirme

Bir süreç hâlâ çalışıyorsa veya bir laboratuvar ortamında yeniden çalıştırılabiliyorsa, **`strace`** çekirdek modüllerine ya da kapsamlı EDR telemetrisine ihtiyaç duymadan hızlı bir davranış izi sağlayabilir. Büyük izlerde ham günlüğü doğrudan okumaktan veya bir LLM'ye yapıştırmaktan kaçının: günlüğü bir **SQLite** veritabanında saklayın ve yalnızca ihtiyacınız olan en küçük alt kümeyi sorgulayın.<sup>[[4]](#references)[[5]](#references)[[6]](#references)</sup>

> [!WARNING]
> İzlemeyi `strace` ile başlatmak süreç zamanlamasını değiştirir ve yarış koşullarını ya da diğer hassas hataları etkileyebilir. Mümkün olduğunda bir kopyada/laboratuvar sisteminde yeniden üretmeyi tercih edin.

### <span class="translation-source-anchor" id="capture"></span>Yakalama

Yeni bir süreç için:

```bash
strace -ff -ttt -yy -s 4096 -o /tmp/trace.log <command>
```

Çalışan bir süreç için:

```bash
strace -ff -ttt -yy -s 4096 -o /tmp/trace.log -p <PID>
```

Yararlı seçenekler:

- `-ff`: fork/thread işlemlerini izler ve süreç başına ayrı çıktılar tutar
- `-ttt`: zaman çizelgesinde kolay ilişkilendirme için epoch zaman damgaları
- `-yy`: mümkün olduğunda dosya tanımlayıcılarını bağlı oldukları yollarla/soketlerle eşler
- `-s 4096`: uzun yol ve arabellek bağımsız değişkenlerinin kesilmesini önler

### <span class="translation-source-anchor" id="normalize"></span>Normalleştirme

Kullanışlı bir şema, her sistem çağrısı ve her bağımsız değişken için birer satır içerir:

```sql
CREATE TABLE syscalls (
    id        INTEGER PRIMARY KEY,
    pid       INTEGER NOT NULL,
    timestamp REAL    NOT NULL,
    name      TEXT    NOT NULL,
    ret_val   INTEGER,
    errno     TEXT
);

CREATE TABLE syscall_args (
    id         INTEGER PRIMARY KEY,
    syscall_id INTEGER NOT NULL REFERENCES syscalls(id),
    position   INTEGER NOT NULL,
    raw        TEXT    NOT NULL,
    type       INTEGER NOT NULL
);
```

Bu yaklaşım, farklı sistem çağrısı satırlarını tek bir geniş tabloda düzleştirme gereğini ortadan kaldırır ve önceliklendirme sırasında birleştirmeleri öngörülebilir kılar.

### <span class="translation-source-anchor" id="index-text-heavy-arguments-with-fts5"></span>Metin ağırlıklı bağımsız değişkenleri FTS5 ile dizinleyin

`LIKE "%...%"` ile gelişigüzel yol araması, büyük izlerde çok yavaşlar. Bağımsız değişken metni için bir FTS5 dizini oluşturup onun yerine bu dizinde arama yapın:

```sql
CREATE VIRTUAL TABLE syscall_args_fts
USING fts5(raw, content='syscall_args', content_rowid='id');

INSERT INTO syscall_args_fts(rowid, raw)
SELECT id, raw FROM syscall_args;
```

Örnek: her satırı taramadan `/tmp` altındaki dosya etkinliğini bulma:

```sql
SELECT s.timestamp, s.pid, s.name, a.position, a.raw
FROM syscall_args_fts f
JOIN syscall_args a ON a.id = f.rowid
JOIN syscalls s ON s.id = a.syscall_id
WHERE syscall_args_fts MATCH 'tmp'
  AND s.name IN ('openat', 'stat', 'lstat', 'rename', 'unlink', 'execve')
ORDER BY s.timestamp;
```

### <span class="translation-source-anchor" id="high-signal-investigations"></span>Yüksek sinyalli incelemeler

- **PATH ele geçirme / sahte sudo**: `~/.local/bin/` altında yazma ve `chmod`/`rename` etkinliklerini arayın; ardından `sudo` gibi ayrıcalıklı görünen adlarla yapılan sonraki `execve` çağrılarıyla ilişkilendirin.
- **Geçici dosyalarda TOCTOU**: denetleme/kullanma boşluklarını belirlemek için aynı `/tmp/...` yolunu `stat`, `access`, `openat`, `rename`, `unlink`, `link`, `symlink` ve `execve` genelinde izleyin.
- **Çökme nedeninin kökünü bulma**: bir dosyanın `mmap` işlemini, başka bir süreç tarafından aynı inode/yola yapılan yazma veya kesme işlemleriyle ilişkilendirin; ardından `SIGBUS` için sinyal/çıkış sırasını inceleyin.
- **Ağ hedefini kurtarma**: eş IP'lerini ve bağlantı noktalarını çıkarmak için `connect`, `sendto`, `sendmsg`, `recvfrom` çağrılarını ve soketle ilgili bağımsız değişkenleri filtreleyin.

### <span class="translation-source-anchor" id="llm-assisted-trace-analysis"></span>LLM destekli iz analizi

Bir LLM'den yardım almasını istiyorsanız, **salt okunur** bir SQLite bağlantısı sunun ve şemanın tamamını verin. Veritabanını dar kapsamlı yardımcı işlevlerin arkasına gizlemek yerine doğrudan SQL sorguları çalıştırmasına izin verin. Bu yaklaşım genellikle birleştirmeler, zamansal korelasyon ve FTS aramaları için daha iyi sonuç verir.

Uygulamaya dönük kurallar:

- Örneğin `sqlite3 'file:trace.db?mode=ro'` kullanarak veritabanını salt okunur tutun.
- Modele geçerli `JOIN` ve `FTS5 MATCH` sorgularına örnekler verin.
- Ham, çok GB boyutundaki `strace` günlüklerini isteme **yapıştırmayın** .
- Şu gibi odaklı sorular sorun:
  - "Bu programın yazdığı kalıcı dosyaları listele."
  - "Kullanıcının denetimindeki PATH dizinlerinde çalıştırılabilir dosyalar oluşturdu veya değiştirdi mi?"
  - "Bu izin neden SIGBUS ile sona erdiğini açıkla."

## <span class="translation-source-anchor" id="inspect-autostart-locations"></span>Otomatik başlatma konumlarını inceleyin

### <span class="translation-source-anchor" id="scheduled-tasks"></span>Zamanlanmış görevler

```bash
cat /var/spool/cron/crontabs/*  \
/var/spool/cron/atjobs \
/var/spool/anacron \
/etc/cron* \
/etc/at* \
/etc/anacrontab \
/etc/incron.d/* \
/var/spool/incron/* \

#MacOS
ls -l /usr/lib/cron/tabs/ /Library/LaunchAgents/ /Library/LaunchDaemons/ ~/Library/LaunchAgents/
```

#### <span class="translation-source-anchor" id="hunt-cronanacron-abuse-via-0anacron-and-suspicious-stubs"></span>Araştırın: 0anacron ve şüpheli yardımcı dosyalar üzerinden Cron/Anacron kötüye kullanımı
Saldırganlar, düzenli çalıştırmayı güvence altına almak için genellikle her /etc/cron.*/ dizininin altındaki 0anacron yardımcı dosyasını düzenler.<sup>[[3]](#references)</sup>

```bash
# List 0anacron files and their timestamps/sizes
for d in /etc/cron.*; do [ -f "$d/0anacron" ] && stat -c '%n %y %s' "$d/0anacron"; done

# Look for obvious execution of shells or downloaders embedded in cron stubs
grep -R --line-number -E 'curl|wget|/bin/sh|python|bash -c' /etc/cron.*/* 2>/dev/null
```

#### <span class="translation-source-anchor" id="hunt-ssh-hardening-rollback-and-backdoor-shells"></span>Araştırın: SSH güvenlik ayarlarının geri alınması ve arka kapı kabukları
sshd_config dosyasında ve sistem hesaplarının kabuklarında yapılan değişiklikler, erişimi korumak amacıyla istismar sonrası sıkça görülür.<sup>[[3]](#references)</sup>

```bash
# Root login enablement (flag "yes" or lax values)
grep -E '^\s*PermitRootLogin' /etc/ssh/sshd_config

# System accounts with interactive shells (e.g., games → /bin/sh)
awk -F: '($7 ~ /bin\/(sh|bash|zsh)/ && $1 ~ /^(games|lp|sync|shutdown|halt|mail|operator)$/) {print}' /etc/passwd
```

#### <span class="translation-source-anchor" id="hunt-cloud-c2-markers-dropboxcloudflare-tunnel"></span>Araştırın: Bulut C2 işaretleri (Dropbox/Cloudflare Tunnel)
- Dropbox API işaret sinyalleri genellikle HTTPS üzerinden api.dropboxapi.com veya content.dropboxapi.com adreslerini ve Authorization: Bearer belirteçlerini kullanır.
  - Sunuculardan beklenmeyen Dropbox çıkış trafiği için proxy/Zeek/NetFlow kayıtlarını araştırın.
- Cloudflare Tunnel (`cloudflared`), dışarı giden 443 bağlantısı üzerinden yedek C2 sağlar.<sup>[[3]](#references)</sup>

```bash
ps aux | grep -E '[c]loudflared|trycloudflare'
systemctl list-units | grep -i cloudflared
```

### <span class="translation-source-anchor" id="services"></span>Hizmetler

Kötü amaçlı yazılımın hizmet olarak yüklenebileceği yollar:

- **/etc/inittab**: rc.sysinit gibi başlatma betiklerini çağırır ve ardından diğer başlangıç betiklerini çalıştırır.
- **/etc/rc.d/** ve **/etc/rc.boot/**: Hizmet başlatma betiklerini içerir; ikincisi Linux'un eski sürümlerinde bulunur.
- **/etc/init.d/**: Debian gibi bazı Linux sürümlerinde başlatma betiklerini depolamak için kullanılır.
- Linux varyantına bağlı olarak hizmetler **/etc/inetd.conf** veya **/etc/xinetd/** aracılığıyla da etkinleştirilebilir.
- **/etc/systemd/system**: Sistem ve hizmet yöneticisi betikleri için bir dizin.
- **/etc/systemd/system/multi-user.target.wants/**: Çok kullanıcılı çalışma düzeyinde başlatılması gereken hizmetlere ait bağlantıları içerir.
- **/usr/local/etc/rc.d/**: Özel veya üçüncü taraf hizmetleri için.
- **\~/.config/autostart/**: Kullanıcıya özgü otomatik başlatma uygulamaları içindir; kullanıcıları hedef alan kötü amaçlı yazılımlar burayı saklanma yeri olarak kullanabilir.
- **/lib/systemd/system/**: Yüklü paketlerin sağladığı, sistem genelinde kullanılan varsayılan birim dosyaları.

#### <span class="translation-source-anchor" id="hunt-systemd-timers-and-transient-units"></span>Araştırın: systemd zamanlayıcıları ve geçici birimler

Systemd kalıcılığı `.service` dosyalarıyla sınırlı değildir. `.timer` birimlerini, kullanıcı düzeyindeki birimleri ve çalışma sırasında oluşturulan **geçici birimleri** inceleyin.

```bash
# Enumerate timers and inspect referenced services
systemctl list-timers --all
systemctl cat <name>.timer
systemctl cat <name>.service

# Search common system and user paths
find /etc/systemd/system /run/systemd/system /usr/lib/systemd/system -maxdepth 3 \( -name '*.service' -o -name '*.timer' \) -ls
find /home -path '*/.config/systemd/user/*' -type f \( -name '*.service' -o -name '*.timer' \) -ls

# Transient units created via systemd-run often land here
find /run/systemd/transient -maxdepth 2 -type f -ls 2>/dev/null

# Pull execution history for a suspicious unit
journalctl -u <name>.service
journalctl _SYSTEMD_UNIT=<name>.service
```

Geçici birimler kolayca gözden kaçabilir; çünkü `/run/systemd/transient/` **kalıcı değildir**. Canlı sistem imajı topluyorsanız kapatmadan önce bu dizinin kopyasını alın.

### <span class="translation-source-anchor" id="kernel-modules"></span>Çekirdek Modülleri

Kötü amaçlı yazılımlar tarafından rootkit bileşenleri olarak sıkça kullanılan Linux çekirdek modülleri, sistem açılışında yüklenir. Bu modüller için kritik önem taşıyan dizin ve dosyalar şunlardır:

- **/lib/modules/$(uname -r)**: Çalışan çekirdek sürümüne ait modülleri barındırır.
- **/etc/modprobe.d**: Modül yüklemesini denetleyen yapılandırma dosyalarını içerir.
- **/etc/modprobe** ve **/etc/modprobe.conf**: Genel modül ayarlarına yönelik dosyalar.

### <span class="translation-source-anchor" id="other-autostart-locations"></span>Diğer Otomatik Başlatma Konumları

Linux, kullanıcı oturum açtığında programları otomatik olarak çalıştırmak için çeşitli dosyalardan yararlanır; bu dosyalar kötü amaçlı yazılım barındırabilir:

- **/etc/profile.d/**\*, **/etc/profile** ve **/etc/bash.bashrc**: Herhangi bir kullanıcı oturum açtığında çalıştırılır.
- **\~/.bashrc**, **\~/.bash_profile**, **\~/.profile** ve **\~/.config/autostart**: Kullanıcı oturum açtığında çalışan, kullanıcıya özgü dosyalardır.
- **/etc/rc.local**: Tüm sistem hizmetleri başlatıldıktan sonra çalışır ve çok kullanıcılı ortama geçişin sonunu işaret eder.

## <span class="translation-source-anchor" id="examine-logs"></span>Günlükleri İnceleyin

Sistem ve kimlik doğrulama günlükleri, journald, auditd, komut ve uygulama geçmişleri ile USB olay geçmişi için [Linux günlük analizi](linux-log-analysis.md#system-and-authentication-log-files) sayfasına bakın.

## <span class="translation-source-anchor" id="review-user-accounts-and-logon-activities"></span>Kullanıcı Hesaplarını ve Oturum Açma Etkinliklerini İnceleyin

Olağandışı adlar veya bilinen yetkisiz olaylarla yakın zamanlarda oluşturulmuş ve/veya kullanılmış hesaplar için _**/etc/passwd**_, _**/etc/shadow**_ ve **güvenlik günlüklerini** inceleyin. Ayrıca olası sudo kaba kuvvet saldırılarını kontrol edin.\
Bunun yanı sıra, kullanıcılara beklenmedik ayrıcalıklar verilmiş olup olmadığını görmek için _**/etc/sudoers**_ ve _**/etc/groups**_ gibi dosyaları kontrol edin.\
Son olarak, **parolası olmayan** veya **kolay tahmin edilebilen** parolalara sahip hesapları arayın.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="examine-file-system"></span>Dosya Sistemini İnceleme

### <span class="translation-source-anchor" id="analyzing-file-system-structures-in-malware-investigation"></span>Kötü Amaçlı Yazılım Soruşturmasında Dosya Sistemi Yapılarını Analiz Etme

Kötü amaçlı yazılım olaylarını soruştururken dosya sisteminin yapısı, hem olayların sırasını hem de kötü amaçlı yazılımın içeriğini ortaya çıkaran önemli bir bilgi kaynağıdır. Ancak kötü amaçlı yazılım yazarları, dosya zaman damgalarını değiştirmek veya veri depolamak için dosya sistemini kullanmaktan kaçınmak gibi bu analizi zorlaştıran teknikler geliştiriyor.<sup>[[1]](#references)</sup>

Bu adli bilişim karşıtı yöntemlere karşı koymak için şunları yapmak gerekir:

- Olay zaman çizelgelerini görselleştirmek için **Autopsy** veya ayrıntılı zaman çizelgesi verileri için **Sleuth Kit'in** `mactime` aracı gibi araçları kullanarak **kapsamlı bir zaman çizelgesi analizi yapın** .
- Sistemin $PATH değişkenindeki, saldırganlar tarafından kullanılabilecek kabuk veya PHP betiklerini içerebilen **beklenmeyen betikleri araştırın** .
- Geleneksel olarak özel dosyalar içerse de kötü amaçlı yazılımla ilgili dosyaları barındırabilecek `/dev` dizinindeki **alışılmadık dosyaları inceleyin**.
- Kötü amaçlı içeriği gizleyebilecek ".. " (nokta nokta boşluk) veya "..^G" (nokta nokta kontrol-G) gibi adlara sahip **gizli dosya veya dizinleri arayın** .
- Şu komutu kullanarak **setuid root dosyalarını belirleyin** : `find / -user root -perm -04000 -print` Bu komut, saldırganlar tarafından kötüye kullanılabilecek, yükseltilmiş izinlere sahip dosyaları bulur.
- Olası rootkit veya truva atı varlığına işaret edebilecek toplu dosya silmelerini tespit etmek için inode tablolarındaki **silinme zaman damgalarını inceleyin** .
- Şüpheli bir dosya belirledikten sonra, yakındaki kötü amaçlı dosyaların birlikte yerleştirilmiş olma ihtimaline karşı **ardışık inode'ları inceleyin** .
- Kötü amaçlı yazılımlar tarafından değiştirilmiş olabileceklerinden, yeni değiştirilmiş dosyalar için **yaygın ikili dosya dizinlerini** (_/bin_, _/sbin_) kontrol edin.

````bash
# List recent files in a directory:
ls -laR --sort=time /bin```

# Sort files in a directory by inode:
ls -lai /bin | sort -n```
````

> [!TIP]
> Bir **saldırganın** **zamanı** , **dosyaların görünmesini** sağlamak için **değiştirebileceğini** **meşru**, ancak **inode'u** **değiştiremez** . Bir **dosyanın** oluşturulma ve değiştirilme zamanının aynı klasördeki diğer dosyalarla **aynı** olduğunu, ancak **inode'unun** **beklenmedik ölçüde büyük** olduğunu görürseniz, o dosyanın **zaman damgaları değiştirilmiştir**.

### <span class="translation-source-anchor" id="inode-focused-quick-triage"></span>Inode Odaklı Hızlı İlk İnceleme

Adli bilişim karşıtı yöntemlerden şüpheleniyorsanız, şu inode odaklı kontrolleri erken aşamada çalıştırın:

```bash
# Filesystem inode pressure (possible inode exhaustion DoS)
df -i

# Identify all names that point to one inode
find / -xdev -inum <inode_number> 2>/dev/null

# Find deleted files still open by running processes
lsof +L1
lsof | grep '(deleted)'
```

Şüpheli bir inode EXT dosya sistemi imajında/aygıtındaysa inode meta verilerini doğrudan inceleyin:

```bash
sudo debugfs -R "stat <inode_number>" /dev/sdX
```

Yararlı alanlar:
- **Bağlantılar**: `0` ise hiçbir dizin girdisi şu anda inode'a başvurmuyor demektir.
- **dtime**: inode’un bağlantısı kaldırıldığında ayarlanan silinme zaman damgası.
- **ctime/mtime**: meta veri/içerik değişikliklerini olay zaman çizelgesiyle ilişkilendirmeye yardımcı olur.

### <span class="translation-source-anchor" id="capabilities-xattrs-and-preload-based-userland-rootkits"></span>Capabilities, xattr’lar ve preload tabanlı kullanıcı alanı rootkit’leri

Modern Linux kalıcılık yöntemleri genellikle bariz `setuid` ikililerinden kaçınır; bunun yerine **dosya yeteneklerini**, **genişletilmiş öznitelikleri** ve dinamik yükleyiciyi kötüye kullanır.

```bash
# Enumerate file capabilities (think cap_setuid, cap_sys_admin, cap_dac_override)
getcap -r / 2>/dev/null

# Inspect extended attributes on suspicious binaries and libraries
getfattr -d -m - /path/to/suspicious/file 2>/dev/null

# Global preload hook affecting every dynamically linked binary
cat /etc/ld.so.preload 2>/dev/null
stat /etc/ld.so.preload 2>/dev/null

# If a suspicious library is referenced, inspect its metadata and links
ls -lah /lib /lib64 /usr/lib /usr/lib64 /usr/local/lib 2>/dev/null | grep -E '\\.so(\\.|$)'
ldd /bin/ls
```

`/tmp`, `/dev/shm`, `/var/tmp` gibi **yazılabilir** yollardan veya `/usr/local/lib` altındaki olağandışı konumlardan başvurulan kitaplıklara özellikle dikkat edin. Ayrıca normal paket sahipliği dışında kalan, yetenek taşıyan ikilileri kontrol edin ve bunları paket doğrulama sonuçlarıyla ilişkilendirin (`rpm -Va`, `dpkg --verify`, `debsums`).

## <span class="translation-source-anchor" id="compare-files-of-different-filesystem-versions"></span>Farklı dosya sistemi sürümlerindeki dosyaları karşılaştırma

### <span class="translation-source-anchor" id="filesystem-version-comparison-summary"></span>Dosya Sistemi Sürümü Karşılaştırma Özeti

Dosya sistemi sürümlerini karşılaştırıp değişiklikleri belirlemek için basitleştirilmiş `git diff` komutlarını kullanıyoruz:<sup>[[2]](#references)</sup>

- **Yeni dosyaları bulmak için** iki dizini karşılaştırın:

```bash
git diff --no-index --diff-filter=A path/to/old_version/ path/to/new_version/
```

- **Değiştirilmiş içerik için**, belirli satırları yok sayarak değişiklikleri listeleyin:

```bash
git diff --no-index --diff-filter=M path/to/old_version/ path/to/new_version/ | grep -E "^\+" | grep -v "Installed-Time"
```

- **Silinen dosyaları tespit etmek için**:

```bash
git diff --no-index --diff-filter=D path/to/old_version/ path/to/new_version/
```

- **Filtre seçenekleri** (`--diff-filter`), eklenen (`A`), silinen (`D`) veya değiştirilmiş (`M`) dosyalar gibi belirli değişikliklere odaklanmaya yardımcı olur.
  - `A`: Eklenen dosyalar
  - `C`: Kopyalanan dosyalar
  - `D`: Silinen dosyalar
  - `M`: Değiştirilen dosyalar
  - `R`: Yeniden adlandırılan dosyalar
  - `T`: Tür değişiklikleri (ör. dosyadan sembolik bağlantıya)
  - `U`: Birleştirilmemiş dosyalar
  - `X`: Bilinmeyen dosyalar
  - `B`: Bozuk dosyalar

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [Linux Sistemleri için Zararlı Yazılım Adli Bilişim Saha Rehberi: Dijital Adli Bilişim Saha Rehberleri – 3. Bölüm](https://cdn.ttgtmedia.com/rms/security/Malware%20Forensics%20Field%20Guide%20for%20Linux%20Systems_Ch3.pdf)
- [2] [git diff Documentation – --diff-filter option](https://git-scm.com/docs/git-diff#Documentation/git-diff.txt---diff-filterACDMRTUXB82308203)
- [3] [Red Canary – Kalıcılık için yama uygulama: DripDropper Linux kötü amaçlı yazılımının bulutta yayılması](https://redcanary.com/blog/threat-intelligence/dripdropper-linux-malware/)
- [4] [Pike’a merhaba deyin!](https://www.synacktiv.com/en/publications/say-hi-to-pike.html)
- [5] [strace](https://strace.io/)
- [6] [SQLite FTS5 Eklentisi](https://www.sqlite.org/fts5.html)
- [7] [eBPFmon: eBPF uygulamalarını keşfetmek ve onlarla etkileşim kurmak için yeni bir araç](https://redcanary.com/blog/linux-security/ebpfmon/)
- [8] [h3xduck/TripleCross](https://github.com/h3xduck/TripleCross)
- [9] [Rapid7 Labs: Telekom ağlarında BPFdoor](https://www.rapid7.com/blog/post/tr-bpfdoor-telecom-networks-sleeper-cells-threat-research-report/)
- [10] [BPF Belgeleri — Linux Çekirdeği belgeleri](https://docs.kernel.org/bpf/)
- [11] [libbpf/bpftool](https://github.com/libbpf/bpftool)

{{#include ../../banners/hacktricks-training.md}}
