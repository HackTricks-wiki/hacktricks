# <span class="translation-source-anchor" id="linux-hardening"></span>Linux Güçlendirme

{{#include ../banners/hacktricks-training.md}}

Linux ana makinelerini incelemek, ayrıcalık sınırlarını anlamak ve yerel erişimi kısıtlayan denetimleri gözden geçirmek için bu bölümü kullanın. Genel bir değerlendirme için [Linux temelleri](linux-basics/README.md) ve [ayrıcalık yükseltme kontrol listesi](main-system-information/linux-privilege-escalation-checklist.md) ile başlayın, ardından aşağıdaki ilgili konuyu inceleyin.

- [Linux temelleri](linux-basics/README.md): ayrıcalık yükseltme metodolojisi, kullanışlı komutlar, ortam değişkenleri ve kısıtlamaları aşma yöntemleri.
- [Ana sistem bilgileri](main-system-information/README.md): çekirdek, modüller, sudo, dosya sistemi davranışı, kısıtlı ortamlar ve ayrıcalık yükseltme kontrol listesi.
- [Kullanıcı bilgileri](user-information/README.md): Linux kimlikleri, gruplar, SSH aracısı yönlendirmesi ve Active Directory entegrasyonu.
- [İlginç dosyalar ve izinler](interesting-files-permissions/README.md): yazılabilir yollar, yetenekler, SUID davranışı, NFS, joker karakter genişletmesi ve SELinux.
- [Ağ bilgileri](network-information/README.md): yerel hizmetler, soketler ve ağla ilgili istismar örnekleri.
- [Yazılım bilgileri](software-information/README.md): kimlik doğrulama modülleri ve uygulamaya özgü saldırı yüzeyleri.
- [Süreçler, crontab, systemd ve D-Bus](processes-crontab-systemd-dbus/README.md): zamanlanmış çalıştırma ve süreçler arası iletişim.
- [Konteynerler ve ad alanları](containers-namespaces/README.md): çalışma zamanları, yalıtım sınırları ve konteynerleri güçlendirme.
- [AppArmor ilke denetimi dosyasının kötüye kullanılması](containers-namespaces/container-security/protections/apparmor.md#policy-control-files-as-a-privileged-write-primitive): ayrıcalıklı bir yardımcı programın, yerel bir kullanıcı tarafından açılmış bir AppArmor denetim dosyasına yazıp yazamayacağını değerlendirin.
- [Sömürü sonrası](post-exploitation/README.md): kimlik bilgilerini bulma, kalıcılık sağlama ve ana makine düzeyinde sonraki adım teknikleri.

Etkilenen çekirdeklerde, securityfs içindeki bir AppArmor ilke denetimi dosyasını ayrıcalıksız bir kullanıcı olarak açmak, doğrudan yazma işlemi reddedilse bile başarılı olabilir. Ayrıcalıklı bir yardımcı program bu dosyayı stdout olarak devralırsa yaptığı yazma işlemi yüklü ilkeyi değiştirebilir; bu, zayıf bir konteyner profili bulmaktan farklı bir yerel saldırı yoludur. Test etmeden önce üreticiye ait çekirdek ve yardımcı program düzeltmelerini kontrol edin.<sup>[[1]](#references)[[2]](#references)</sup>



## <span class="translation-source-anchor" id="incident-response"></span>Olay müdahalesi

Canlı ana makineden veri toplama, dosya sistemi kanıtları ve sistem çağrısı izlerini önceliklendirme için [Linux Adli İnceleme](../generic-methodologies-and-resources/basic-forensic-methodology/linux-forensics.md#choose-by-evidence-or-task) bölümünü kullanın. [eBPF telemetrisi ve rootkit avı](../generic-methodologies-and-resources/basic-forensic-methodology/linux-forensics.md#ebpf-telemetry-and-rootkit-hunting) bölümü BPF programlarını ve eşlemelerini kapsar. Syslog, günlükler, auditd, komut geçmişleri ve USB olay geçmişi için [Linux günlük analizi](../generic-methodologies-and-resources/basic-forensic-methodology/linux-log-analysis.md#system-and-authentication-log-files) bölümünü kullanın.

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [Qualys CrackArmor teknik bilgilendirmesi](https://cdn2.qualys.com/advisory/2026/03/10/crack-armor.txt)
- [2] [Ubuntu CrackArmor güvenlik açığı bilgi bankası](https://ubuntu.com/security/vulnerabilities/crackarmor)
{{#include ../banners/hacktricks-training.md}}
