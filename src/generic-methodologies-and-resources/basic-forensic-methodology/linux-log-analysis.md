# <span class="translation-source-anchor" id="linux-log-analysis-syslog-journalctl-auditd"></span>Linux Günlük Analizi (syslog, journalctl, auditd)

{{#include ../../banners/hacktricks-training.md}}

Linux sistem ve kimlik doğrulama günlükleri, kopyalanmış systemd günlükleri, denetim kayıtları, komut geçmişleri ve USB olay geçmişi için bu bölümü kullanın. Canlı ana bilgisayardan edinim, bellek, dosya sistemi kanıtları ve rootkit avı için [Linux Adli Bilişim](linux-forensics.md#initial-information-gathering) bölümünü kullanın.

## <span class="translation-source-anchor" id="system-and-authentication-log-files"></span>Sistem ve kimlik doğrulama günlük dosyaları

Linux sistemleri, kullanıcı etkinliklerini ve sistem olaylarını çeşitli günlük dosyaları aracılığıyla izler. Bu günlükler, yetkisiz erişimi, kötü amaçlı yazılım bulaşmalarını ve diğer güvenlik olaylarını belirlemek açısından kritik önem taşır.<sup>[[1]](#references)</sup> Önemli günlük dosyaları şunlardır:

- **/var/log/syslog** (Debian) veya **/var/log/messages** (RedHat): Sistem genelindeki iletileri ve etkinlikleri kaydeder.
- **/var/log/auth.log** (Debian) veya **/var/log/secure** (RedHat): Başarılı ve başarısız oturum açma işlemleri dâhil kimlik doğrulama girişimlerini kaydeder.
  - İlgili kimlik doğrulama olaylarını filtrelemek için `grep -iE "session opened for|accepted password|new session|not in sudoers" /var/log/auth.log` kullanın.
- **/var/log/boot.log**: Sistem başlangıç iletilerini içerir.
- **/var/log/maillog** veya **/var/log/mail.log**: E-posta sunucusu etkinliklerini kaydeder; e-postayla ilgili hizmetleri izlemek için yararlıdır.
- **/var/log/kern.log**: Hatalar ve uyarılar dâhil çekirdek iletilerini saklar.
- **/var/log/dmesg**: Aygıt sürücüsü iletilerini içerir.
- **/var/log/faillog**: Başarısız oturum açma girişimlerini kaydederek güvenlik ihlali soruşturmalarına yardımcı olur.
- **/var/log/cron**: Cron işlerinin yürütülmesini kaydeder.
- **/var/log/daemon.log**: Arka plan hizmetlerinin etkinliklerini izler.
- **/var/log/btmp**: Başarısız oturum açma girişimlerini kaydeder.
- **/var/log/httpd/**: Apache HTTPD hata ve erişim günlüklerini içerir.
- **/var/log/mysqld.log** veya **/var/log/mysql.log**: MySQL veritabanı etkinliklerini kaydeder.
- **/var/log/xferlog**: FTP dosya aktarımlarını kaydeder.
- **/var/log/**: Beklenmeyen günlük dosyaları olup olmadığını mutlaka kontrol edin.

> [!TIP]
> Linux sistem günlükleri ve denetim alt sistemleri, bir izinsiz giriş veya kötü amaçlı yazılım olayı sırasında devre dışı bırakılmış ya da silinmiş olabilir. Linux sistemlerindeki günlükler genellikle kötü amaçlı etkinliklerle ilgili en yararlı bilgilerin bir kısmını içerdiğinden, izinsiz girenler bunları düzenli olarak siler. Bu nedenle, mevcut günlük dosyalarını incelerken silinmiş veya kurcalanmış olabileceklerini gösteren boşluklara ya da sırası bozulmuş kayıtlara bakmak önemlidir.

## <span class="translation-source-anchor" id="systemd-journal-triage-journalctl"></span>Systemd günlük triyajı (`journalctl`)

Modern Linux ana bilgisayarlarında **systemd günlüğü** , genellikle **hizmet yürütme**, **kimlik doğrulama olayları**, **paket işlemleri** ve **çekirdek/kullanıcı alanı iletileri** için en değerli kaynaktır. Canlı müdahale sırasında hem **kalıcı** günlüğü (`/var/log/journal/`) hem de **çalışma zamanı** günlüğünü (`/run/log/journal/`) korumaya çalışın; çünkü kısa süreli saldırgan etkinliği yalnızca ikincisinde bulunabilir.<sup>[[2]](#references)</sup>

```bash
# List available boots and pivot around the suspicious one
journalctl --list-boots
journalctl -b -1

# Review a mounted image or copied journal directory offline
journalctl --directory /mnt/image/var/log/journal --list-boots
journalctl --directory /mnt/image/var/log/journal -b -1

# Inspect a single journal file and check integrity/corruption
journalctl --file system.journal --header
journalctl --file system.journal --verify

# High-signal filters
journalctl -u ssh.service
journalctl _SYSTEMD_UNIT=cron.service
journalctl _UID=0
journalctl _EXE=/usr/sbin/useradd
```

Ön değerlendirmede yararlı günlük alanları arasında `_SYSTEMD_UNIT`, `_EXE`, `_COMM`, `_CMDLINE`, `_UID`, `_GID`, `_PID`, `_BOOT_ID` ve `MESSAGE` bulunur. journald kalıcı depolama olmadan yapılandırılmışsa `/run/log/journal/` altında yalnızca yakın zamana ait veriler bulunmasını bekleyin.

### <span class="translation-source-anchor" id="filtering-json-export-and-journal-size"></span>Filtreleme, JSON dışa aktarımı ve günlük boyutu

`journalctl`, `systemd-journald` içinden yapılandırılmış kayıtları okur ve önyükleme, öncelik, birim, UID ve göreli zamana göre filtrelemeyi destekler. Kanıtları korumanız veya karşılaştırmanız gerektiğinde bu filtreleri JSON çıktısıyla birlikte kullanın; tek başına filtreleme, günlüklerin kurcalanmadığını kanıtlamaz.<sup>[[4]](#references)[[5]](#references)</sup>

```bash
journalctl --list-boots                                #Enumerate boot IDs with timestamps
journalctl -b -1 -p err -o short-iso                   #Previous boot only, severity >= err
journalctl -u nginx.service --since="2025-06-01 01:00" --until="2025-06-01 02:00"
journalctl -u ssh.service -f | grep "Failed password"  #Live brute-force monitoring
journalctl _UID=0 --output=json-pretty --since "1 hour ago"
journalctl --disk-usage                               #Quickly show journal size
sudo journalctl --vacuum-size=1G --vacuum-time=7days   #Trim only after taking evidence
journalctl --no-pager --since="2025-06-01" --until="2025-06-10" > system_logs_2025-06-01_to_06-10.log
```

Daha dar filtrelere ihtiyaç duyduğunuzda `--grep 'Invalid user' --case-sensitive` veya `-k` (yalnızca çekirdek iletileri) seçeneğini ekleyin; ayrıca hedefli araştırmalar için `_PID`, `_SYSTEMD_UNIT`, `_HOSTNAME` ve `_TRANSPORT` seçicilerinin birlikte kullanılabileceğini unutmayın.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="audit-framework-triage-auditd"></span>Denetim çerçevesinde ön değerlendirme (`auditd`)

`auditd` etkinse dosya değişiklikleri, komut yürütme, oturum açma etkinliği veya paket kurulumu için **süreci ilişkilendirme** gerektiğinde öncelikle onu kullanın.<sup>[[3]](#references)</sup>

```bash
# Fast summaries
aureport --start today --summary -i
aureport --start today --login --failed -i
aureport --start today --executable -i

# Search raw events
ausearch --start today -m EXECVE -i
ausearch --start today -ua 1000 -m USER_CMD,EXECVE -i
ausearch --start today -m SERVICE_START,SERVICE_STOP -i

# Software installation/update events (especially useful on RHEL-like systems)
ausearch -m SOFTWARE_UPDATE -i
```

Kurallar anahtarlarla dağıtılmışsa ham günlüklerde grep yapmak yerine bu anahtarları temel alarak araştırmayı sürdürün:

```bash
ausearch --start this-week -k <rule_key> --raw | aureport --file --summary -i
ausearch --start this-week -k <rule_key> --raw | aureport --user --summary -i
```

## <span class="translation-source-anchor" id="user-and-application-history"></span>Kullanıcı ve uygulama geçmişi

**Linux, her kullanıcı için bir komut geçmişi tutar**; bu geçmiş şu konumlarda saklanır:

- \~/.bash_history
- \~/.zsh_history
- \~/.zsh_sessions/\*
- \~/.python_history
- \~/.\*\_geçmiş

Ayrıca `last -Faiwx` komutu kullanıcı oturum açma kayıtlarının listesini verir. Bilinmeyen veya beklenmedik oturum açma kayıtları olup olmadığını kontrol edin.

Ek ayrıcalıklar verebilecek dosyaları kontrol edin:

- Verilmiş olabilecek beklenmedik kullanıcı ayrıcalıkları için `/etc/sudoers` dosyasını inceleyin.
- Verilmiş olabilecek beklenmedik kullanıcı ayrıcalıkları için `/etc/sudoers.d/` dizinini inceleyin.
- Olağandışı grup üyeliklerini veya izinleri belirlemek için `/etc/groups` dosyasını inceleyin.
- Olağandışı grup üyeliklerini veya izinleri belirlemek için `/etc/passwd` dosyasını inceleyin.

Bazı uygulamalar da kendi günlüklerini oluşturur:

- **SSH**: Yetkisiz uzak bağlantılar için _\~/.ssh/authorized_keys_ ve _\~/.ssh/known_hosts_ dosyalarını inceleyin.
- **Gnome Masaüstü**: Gnome uygulamaları aracılığıyla yakın zamanda erişilen dosyalar için _\~/.recently-used.xbel_ dosyasını inceleyin.
- **Firefox/Chrome**: Şüpheli etkinlikler için tarayıcı geçmişini ve indirmeleri _\~/.mozilla/firefox_ veya _\~/.config/google-chrome_ konumlarında kontrol edin.
- **VIM**: Erişilen dosya yolları ve arama geçmişi gibi kullanım ayrıntıları için _\~/.viminfo_ dosyasını gözden geçirin.
- **Open Office**: Ele geçirilmiş dosyalara işaret edebilecek son belge erişimlerini kontrol edin.
- **FTP/SFTP**: Yetkisiz olabilecek dosya aktarımları için _\~/.ftp_history_ veya _\~/.sftp_history_ konumlarındaki günlükleri gözden geçirin.
- **MySQL**: Yetkisiz veritabanı etkinliklerini açığa çıkarabilecek çalıştırılmış MySQL sorguları için _\~/.mysql_history_ dosyasını araştırın.
- **Less**: Görüntülenen dosyalar ve çalıştırılan komutlar da dahil olmak üzere kullanım geçmişi için _\~/.lesshst_ dosyasını inceleyin.
- **Git**: Depolarda yapılan değişiklikler için _\~/.gitconfig_ dosyasını ve proje _.git/logs_ kayıtlarını inceleyin.

## <span class="translation-source-anchor" id="usb-event-history-usbrip"></span>USB olay geçmişi (`usbrip`)

[**usbrip**](https://github.com/snovvcrash/usbrip), USB olay geçmişi tabloları oluşturmak için Linux günlük dosyalarını (dağıtıma bağlı olarak `/var/log/syslog*` veya `/var/log/messages*`) ayrıştıran, saf Python 3 ile yazılmış küçük bir yazılımdır.

Kullanılmış tüm USB'leri **bilmek ilginçtir** ve "ihlal olaylarını" (listede yer almayan USB'lerin kullanımını) tespit etmek için elinizde yetkili USB'lerden oluşan bir liste varsa bu daha da faydalı olur.

### <span class="translation-source-anchor" id="installation"></span>Kurulum

```bash
pip3 install usbrip
usbrip ids download #Download USB ID database
```

### <span class="translation-source-anchor" id="examples"></span>Örnekler

```bash
usbrip events history #Get USB history of your curent linux machine
usbrip events history --pid 0002 --vid 0e0f --user kali #Search by pid OR vid OR user
#Search for vid and/or pid
usbrip ids download #Downlaod database
usbrip ids search --pid 0002 --vid 0e0f #Search for pid AND vid
```

GitHub'da daha fazla örnek ve bilgi: [https://github.com/snovvcrash/usbrip](https://github.com/snovvcrash/usbrip)

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [Linux Günlükleri Açıklaması](https://www.plesk.com/blog/featured/linux-logs-explained/)
- [2] [Linux Günlüklerinin Adli İncelemesi](https://stuxnet999.github.io/dfir/linux-journal-forensics/)
- [3] [Red Hat Enterprise Linux 9 - Sistemin denetlenmesi](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/security_hardening/auditing-the-system_security-hardening)
- [4] [Linux günlüklerini görüntülemek için journalctl komutu nasıl kullanılır](https://www.hostinger.com/tutorials/journalctl-command)
- [5] [journalctl(1) — Linux kılavuz sayfası](https://man7.org/linux/man-pages/man1/journalctl.1.html)

{{#include ../../banners/hacktricks-training.md}}
