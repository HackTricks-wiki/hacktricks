# <span class="translation-source-anchor" id="linux-privilege-escalation-checklist"></span>Linux Yetki Yükseltme Kontrol Listesi

{{#include ../../banners/hacktricks-training.md}}

# <span class="translation-source-anchor" id="checklist---linux-privilege-escalation"></span>Kontrol Listesi - Linux Yetki Yükseltme



### <span class="translation-source-anchor" id="best-tool-to-look-for-linux-local-privilege-escalation-vectors-linpeas"></span>**Linux yerel ayrıcalık yükseltme vektörlerini bulmak için en iyi araç:** [**LinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/linPEAS)

### <span class="translation-source-anchor" id="system-information"></span>[Sistem Bilgileri](../linux-basics/linux-privilege-escalation/index.html#system-information)

- [ ] **İşletim sistemi bilgilerini** alın
- [ ] [**PATH**](../linux-basics/linux-privilege-escalation/index.html#path) değişkenini kontrol edin; **yazılabilir bir klasör** var mı?
- [ ] [**ortam değişkenlerini**](../linux-basics/linux-privilege-escalation/index.html#env-info) kontrol edin; hassas bir bilgi var mı?
- [ ] [**çekirdek açıklarından yararlanan kodları**](../linux-basics/linux-privilege-escalation/index.html#kernel-exploits) **betikler kullanarak** arayın (DirtyCow?)
- [ ] Çekirdek PoC'sini çalıştırmadan önce yalnızca `uname -r` çıktısını değil, **gerçek önkoşulları** doğrulayın: mimari, gerekli `CONFIG_*` seçenekleri/modülleri, ad alanı oluşturma ve etkin azaltımlar. Örneğin, `unshare -Urn true` ile kullanıcı/ağ ad alanlarının kullanılabilirliğini test edin; modern netfilter açıklarından yararlanan kodlar `CONFIG_USER_NS`, ayrıcalıksız kullanıcı ad alanları ve `CONFIG_NF_TABLES` gerektirebilir.<sup>[[3]](#references)</sup>
- [ ] [**sudo sürümünün** güvenlik açığı içerip içermediğini](../linux-basics/linux-privilege-escalation/index.html#sudo-version) **kontrol edin**
- [ ] [**Dmesg** imza doğrulaması başarısız oldu](../linux-basics/linux-privilege-escalation/index.html#dmesg-signature-verification-failed)
- [ ] [**çekirdek modülü ve modül yükleme yapılandırma hatalarını**](kernel-modules-and-modprobe.md#kernel-module-and-module-loading-misconfigurations) inceleyin: `insmod`, `modinfo`, `lsmod`, `dmesg`, imza zorlaması ve `modules_disabled`.
- [ ] Yardımcı programın yolu değiştirilebiliyor veya tetiklenebiliyorsa [**kernel.modprobe / modprobe_path kötüye kullanım yollarını**](kernel-modules-and-modprobe.md#kernelmodprobe--modprobe_path-abuse-checks) kontrol edin.
- [ ] [**yazılabilir /lib/modules yollarını**](kernel-modules-and-modprobe.md#writable-libmodules-review) kontrol edin; yazılabilir `.ko*` dosyaları ve `modules.*` üst verileri de dahil.
- [ ] Daha fazla sistem bilgisi sayımı ([tarih, sistem istatistikleri, işlemci bilgileri, yazıcılar](../linux-basics/linux-privilege-escalation/index.html#more-system-enumeration))
- [ ] [Daha fazla savunma mekanizmasını sayın](../linux-basics/linux-privilege-escalation/index.html#enumerate-possible-defenses)

### <span class="translation-source-anchor" id="drives"></span>[Sürücüler](../linux-basics/linux-privilege-escalation/index.html#drives)

- [ ] Bağlı sürücüleri **listeleyin**
- [ ] **Bağlı olmayan bir sürücü var mı?**
- [ ] **fstab dosyasında kimlik bilgileri var mı?**

### <span class="translation-source-anchor" id="installed-software"></span>[**Yüklü Yazılımlar**](../linux-basics/linux-privilege-escalation/index.html#installed-software)

- [ ] **Yüklü** [ **yararlı yazılım**](../linux-basics/linux-privilege-escalation/index.html#useful-software) **olup olmadığını kontrol edin**
- [ ] **Kontrol edin:** [**güvenlik açığı bulunan yazılımlar**](../linux-basics/linux-privilege-escalation/index.html#vulnerable-software-installed) **yüklü mü**
- [ ] Debian/Ubuntu'da **needrestart yorumlayıcı taraması** yüklü mü/etkin mi kontrol edin: `dpkg-query -W needrestart 2>/dev/null; grep -R interpscan /etc/needrestart 2>/dev/null`. Güvenlik açığı bulunan derlemeler, APT veya `unattended-upgrades` root olarak needrestart'ı çalıştırdığında saldırganın denetimindeki `PYTHONPATH`/`RUBYLIB` değişkenlerini yeniden kullanarak, `/proc/<pid>/exe` koşullarını yarıştırarak veya saldırganın denetimindeki Perl yollarını tarayarak ayrıcalık sınırını aştı.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="processes"></span>[Süreçler](../linux-basics/linux-privilege-escalation/index.html#processes)

- [ ] **Bilinmeyen bir yazılım çalışıyor mu**?
- [ ] Herhangi bir yazılım **olması gerekenden daha fazla ayrıcalıkla** mı çalışıyor?
- [ ] **Çalışan süreçlerdeki istismarları** (özellikle çalışan sürümü) araştırın.
- [ ] Çalışan herhangi bir sürecin **ikili dosyasını değiştirebilir** misiniz?
- [ ] **Süreçleri izleyin** ve ilgi çekici bir sürecin sık sık çalışıp çalışmadığını kontrol edin.
- [ ] İlgi çekici **süreç belleğinin** bir kısmını **okuyabilir** misiniz (parolalar burada saklanabilir)?

### <span class="translation-source-anchor" id="scheduledcron-jobs"></span>[Zamanlanmış/Cron işleri?](../linux-basics/linux-privilege-escalation/index.html#scheduled-jobs)

- [ ] [**PATH** ](../linux-basics/linux-privilege-escalation/index.html#cron-path)bir cron işi tarafından değiştiriliyor ve içine **yazabiliyor** musunuz?
- [ ] Bir cron işinde [**joker karakter** ](../linux-basics/linux-privilege-escalation/index.html#cron-using-a-script-with-a-wildcard-wildcard-injection)var mı?
- [ ] [**Değiştirilebilir bir betik** ](../linux-basics/linux-privilege-escalation/index.html#cron-script-overwriting-and-symlink) **çalıştırılıyor** mu veya **değiştirilebilir bir klasörün** içinde mi?
- [ ] Bir **betiğin** çok [**sık** **çalıştırılabileceğini** veya çalıştırıldığını](../linux-basics/linux-privilege-escalation/index.html#frequent-cron-jobs) tespit ettiniz mi? (her 1, 2 veya 5 dakikada bir)

### <span class="translation-source-anchor" id="services"></span>[Hizmetler](../linux-basics/linux-privilege-escalation/index.html#services)

- [ ] Yazılabilir bir **.service dosyası** var mı?
- [ ] Bir **hizmet** tarafından çalıştırılan yazılabilir bir **ikili dosya** var mı?
- [ ] Root biriminin başvurduğu yazılabilir bir **yardımcı dosya, yapılandırma dosyası veya ortam dosyası** var mı (`ExecStartPre=`, `ExecStartPost=`, `EnvironmentFile=`)? Birleştirilmiş birimi `systemctl cat <unit>` ile inceleyin ve [hizmet/soket dosyalarının kötüye kullanımını](../interesting-files-permissions/write-to-root.md) gözden geçirin.
- [ ] İsteğe bağlı, ayrıcalıklı bir iş akışı; daha düşük ayrıcalıklı ve yazılabilir bir dizinin altındaki yardımcı programı çalıştırıyor mu? Hem yardımcı programı hem de üst dizinini [kullanıcı tarafından değiştirilebilir yolların root olarak çalıştırılması](../interesting-files-permissions/write-to-root.md#root-executing-user-writable-scriptsbinaries) açısından kontrol edin; kısa süreli yardımcı programlar yalnızca iş akışı çalışırken görünebilir.
- [ ] systemd PATH içinde yazılabilir bir **klasör** var mı?
- [ ] `/etc/systemd/system/<unit>.d/*.conf` içinde `ExecStart`/`User` ayarlarını geçersiz kılabilecek yazılabilir bir **systemd birim ek yapılandırma dosyası** var mı?<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="timers"></span>[Zamanlayıcılar](../linux-basics/linux-privilege-escalation/index.html#timers)

- [ ] Herhangi bir **yazılabilir zamanlayıcı** var mı?

### <span class="translation-source-anchor" id="sockets"></span>[Soketler](../linux-basics/linux-privilege-escalation/index.html#sockets)

- [ ] Herhangi bir **yazılabilir .socket** dosyası var mı?
- [ ] Herhangi bir soketle **iletişim kurabilir** misiniz?
- [ ] İlginç bilgiler içeren **HTTP soketleri** var mı?
- [ ] [**container-runtime veya node-agent API'sine**](../containers-namespaces/container-security/runtime-api-and-daemon-exposure.md) erişebilir misiniz; örneğin `docker.sock`, `containerd.sock`, `crio.sock`, `podman.sock`, `buildkitd.sock` veya bir kubelet uç noktası? Her zamanki CLI aracı mevcut olmasa bile ham HTTP/gRPC API'sini test edin.

### [D-Bus](../linux-basics/linux-privilege-escalation/index.html#d-bus)

- [ ] Herhangi bir D-Bus ile **iletişim kurabilir** misiniz?

### <span class="translation-source-anchor" id="network"></span>[Ağ](../linux-basics/linux-privilege-escalation/index.html#network)

- [ ] Nerede olduğunuzu öğrenmek için ağı numaralandırın
- [ ] Makinenin içinde bir kabuk elde ettikten sonra daha önce erişemediğiniz **açık bağlantı noktaları** var mı?
- [ ] `tcpdump` kullanarak trafiği **dinleyebilir** misiniz?

### <span class="translation-source-anchor" id="users"></span>[Kullanıcılar](../linux-basics/linux-privilege-escalation/index.html#users)

- [ ] Genel kullanıcı/grup **numaralandırması**
- [ ] **Çok büyük bir UID** değeriniz var mı? **Makine** **savunmasız mı**?
- [ ] Üyesi olduğunuz bir grup sayesinde [**yetkilerinizi yükseltebilir**](../user-information/interesting-groups-linux-pe/index.html) misiniz?
- [ ] **Pano** verileri?
- [ ] Parola ilkesi?
- [ ] Giriş yapmak için daha önce keşfettiğiniz **bilinen tüm parolaları** olası her **kullanıcıyla** **kullanmayı** deneyin; her biriyle **ayrı ayrı** giriş yapmayı deneyin. Parola girmeden giriş yapmayı da deneyin.

### <span class="translation-source-anchor" id="writable-path"></span>[Yazılabilir PATH](../linux-basics/linux-privilege-escalation/index.html#writable-path-abuses)

- [ ] PATH içindeki herhangi bir klasör üzerinde **yazma izniniz** varsa, yetkilerinizi yükseltebilirsiniz.

### <span class="translation-source-anchor" id="sudo-and-suid-commands"></span>[SUDO ve SUID komutları](../linux-basics/linux-privilege-escalation/index.html#sudo-and-suid)

- [ ] **sudo ile herhangi bir komutu** çalıştırabilir misiniz? Root olarak herhangi bir şeyi OKUYABİLİR, YAZABİLİR veya ÇALIŞTIRABİLİR misiniz? ([**GTFOBins**](https://gtfobins.github.io))
- [ ] `sudo -l` çıktısı `sudoedit` kullanımına izin veriyorsa, savunmasız sürümlerde (`sudo -V` < 1.9.12p2) herhangi bir dosyayı düzenlemek için `SUDO_EDITOR`/`VISUAL`/`EDITOR` üzerinden **sudoedit argüman enjeksiyonunu** (CVE-2023-22809) kontrol edin. Örnek: `SUDO_EDITOR="vim -- /etc/sudoers" sudoedit /etc/hosts`.<sup>[[1]](#references)</sup>
- [ ] **İstismar edilebilir bir SUID ikilisi** var mı? ([**GTFOBins**](https://gtfobins.github.io))
- [ ] Acaba [**sudo** komutları **yol** bakımından **sınırlı** mı? Kısıtlamaları **aşabilir** misiniz](../linux-basics/linux-privilege-escalation/index.html#sudo-execution-bypassing-paths)?
- [ ] [**Yolu belirtilmemiş Sudo/SUID ikilisi**](../linux-basics/linux-privilege-escalation/index.html#sudo-command-suid-binary-without-command-path)?
- [ ] [**Yolu belirtilmiş SUID ikilisi**](../linux-basics/linux-privilege-escalation/index.html#suid-binary-with-command-path)? Aşma
- [ ] [**LD_PRELOAD güvenlik açığı**](../interesting-files-permissions/suid-shared-library-and-linker-abuse.md#ld_preload-ld_library_path-and-suid)
- [ ] [**SUID ikilisinde .so kitaplığının bulunmaması**](../interesting-files-permissions/suid-shared-library-and-linker-abuse.md#missing-shared-object-injection), yazılabilir bir klasörden mi kaynaklanıyor?
- [ ] [**SUID RPATH/RUNPATH veya yazılabilir kitaplık yolu**](../interesting-files-permissions/suid-shared-library-and-linker-abuse.md#rpath-and-runpath)?
- [ ] [**Kullanılabilir SUDO belirteçleri**](../linux-basics/linux-privilege-escalation/index.html#reusing-sudo-tokens) var mı? [**Bir SUDO belirteci oluşturabilir misiniz**](../linux-basics/linux-privilege-escalation/index.html#var-run-sudo-ts-less-than-username-greater-than)?
- [ ] [**sudoers dosyalarını okuyabilir veya değiştirebilir**](../linux-basics/linux-privilege-escalation/index.html#etc-sudoers-etc-sudoers-d) misiniz?
- [ ] [**/etc/ld.so.conf.d/ dizinini değiştirebilir**](../interesting-files-permissions/suid-shared-library-and-linker-abuse.md#linker-configuration) misiniz?
- [ ] [**OpenBSD DOAS**](../linux-basics/linux-privilege-escalation/index.html#doas) komutu

### <span class="translation-source-anchor" id="capabilities"></span>[Yetenekler](../linux-basics/linux-privilege-escalation/index.html#capabilities)

- [ ] Herhangi bir ikilinin **beklenmedik bir yeteneği** var mı?

### <span class="translation-source-anchor" id="acls"></span>[ACL'ler](../linux-basics/linux-privilege-escalation/index.html#acls)

- [ ] Herhangi bir dosyada **beklenmedik bir ACL** var mı?

### <span class="translation-source-anchor" id="open-shell-sessions"></span>[Açık kabuk oturumları](../linux-basics/linux-privilege-escalation/index.html#open-shell-sessions)

- [ ] **ekran**
- [ ] **tmux**

### [SSH](../linux-basics/linux-privilege-escalation/index.html#ssh)

- [ ] **Debian** [**OpenSSL tahmin edilebilir PRNG - CVE-2008-0166**](../linux-basics/linux-privilege-escalation/index.html#debian-openssl-predictable-prng-cve-2008-0166)
- [ ] [**İlgi çekici SSH yapılandırma değerleri**](../linux-basics/linux-privilege-escalation/index.html#ssh-interesting-configuration-values)

### <span class="translation-source-anchor" id="interesting-files"></span>[İlgi Çekici Dosyalar](../linux-basics/linux-privilege-escalation/index.html#interesting-files)

- [ ] **Profil dosyaları** - Hassas verileri okuyabilir misiniz? Yetki yükseltmek için yazabilir misiniz?
- [ ] **passwd/shadow dosyaları** - Hassas verileri okuyabilir misiniz? Yetki yükseltmek için yazabilir misiniz?
- [ ] Hassas veriler için **genellikle ilgi çekici klasörleri** kontrol edin
- [ ] Erişebileceğiniz veya değiştirerek çalıştırılabilir dosyaları etkileyebileceğiniz **alışılmadık konumlardaki/sahip olduğunuz dosyalar**
- [ ] Son dakikalarda **değiştirilmiş**
- [ ] **SQLite veritabanı dosyaları**
- [ ] **Gizli dosyalar**
- [ ] **PATH içindeki betikler/ikili dosyalar**
- [ ] **Web dosyaları** (parolalar?)
- [ ] **Yedekler**?
- [ ] **Parola içeren bilinen dosyalar**: **Linpeas** ve **LaZagne** kullanın
- [ ] **Genel arama**

### <span class="translation-source-anchor" id="writable-files"></span>[**Yazılabilir Dosyalar**](../linux-basics/linux-privilege-escalation/index.html#writable-files)

- [ ] Keyfi komutlar çalıştırmak için **Python kitaplığını değiştirebilir misiniz** ?
- [ ] **Günlük dosyalarını değiştirebilir misiniz**? **Logtotten** açığı
- [ ] **/etc/sysconfig/network-scripts/ dizinini değiştirebilir misiniz**? CentOS/Red Hat açığı
- [ ] Mümkün mü [**ini, int.d, systemd veya rc.d dosyalarına yazmak**](../linux-basics/linux-privilege-escalation/index.html#init-init-d-systemd-and-rc-d)?

### <span class="translation-source-anchor" id="other-tricks"></span>[**Diğer yöntemler**](../linux-basics/linux-privilege-escalation/index.html#other-tricks)

- [ ] Mümkün mü [**NFS'yi kötüye kullanarak yetkileri yükseltmek**](../linux-basics/linux-privilege-escalation/index.html#nfs-privilege-escalation)?
- [ ] [**Kısıtlayıcı bir kabuktan kaçmak**](../linux-basics/linux-privilege-escalation/index.html#escaping-from-restricted-shells) mı gerekiyor?



## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [Sudo güvenlik duyurusu: sudoedit ile keyfi dosya düzenleme](https://www.sudo.ws/security/advisories/sudoedit_any/)
- [2] [Oracle Linux belgeleri: systemd ek yapılandırması](https://docs.oracle.com/en/operating-systems/oracle-linux/8/systemd/ModifyingsystemdConfigurationFiles.html)
- [3] [Notselwyn: CVE-2024-1086 istismar gereksinimleri ve araştırması](https://github.com/Notselwyn/CVE-2024-1086)
- [4] [Qualys Güvenlik Danışma Notu: needrestart'teki yerel ayrıcalık yükseltme açıkları](https://www.qualys.com/2024/11/19/needrestart/needrestart.txt)
{{#include ../../banners/hacktricks-training.md}}
