# <span class="translation-source-anchor" id="file-integrity-monitoring"></span>Dosya Bütünlüğü İzleme

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="baseline"></span>Temel Çizgi

Temel çizgi, değişiklikleri vurgulamak için bir sistemin belirli bölümlerinin anlık görüntüsünü alıp gelecekteki bir durumla **karşılaştırmaktan** oluşur.

Örneğin, hangi dosyaların değiştirildiğini bulabilmek için dosya sistemindeki her dosyanın karmasını hesaplayıp saklayabilirsiniz.\
Bu işlem, oluşturulan kullanıcı hesapları, çalışan süreçler, çalışan hizmetler ve fazla ya da hiç değişmemesi gereken diğer her şey için de yapılabilir.

**İşlevsel bir temel çizgi** genellikle yalnızca bir özeti saklamaktan fazlasını yapar: izinler, sahip, grup, zaman damgaları, inode, sembolik bağlantı hedefi, ACL'ler ve seçilmiş genişletilmiş öznitelikler de izlenmeye değerdir.<sup>[[4]](#references)</sup> Saldırgan avcılığı açısından, bu, içerik karması ilk değişen şey olmasa bile **yalnızca izinleri hedef alan müdahaleleri**, **atomik dosya değiştirmeyi** ve **değiştirilmiş hizmet/birim dosyaları yoluyla kalıcılığı** tespit etmeye yardımcı olur.

### <span class="translation-source-anchor" id="file-integrity-monitoring-1"></span>Dosya Bütünlüğü İzleme

Dosya Bütünlüğü İzleme (FIM), dosyalardaki değişiklikleri izleyerek BT ortamlarını ve verileri koruyan kritik bir güvenlik tekniğidir. Genellikle şunları bir araya getirir:<sup>[[1]](#references)[[3]](#references)</sup>

1. **Temel çizgi karşılaştırması:** Gelecekteki karşılaştırmalar için meta verileri ve kriptografik sağlama toplamlarını (tercihen `SHA-256` veya daha iyisini) saklayın.
2. **Gerçek zamanlı bildirimler:** **Hangi dosyanın, ne zaman ve tercihen hangi süreç/kullanıcı tarafından değiştirildiğini** öğrenmek için işletim sistemine özgü dosya olaylarına abone olun.
3. **Düzenli yeniden tarama:** Yeniden başlatmalar, kaçırılan olaylar, aracı kesintileri veya kasıtlı adli incelemeyi engelleme faaliyetlerinden sonra güveni yeniden tesis edin.

Tehdit avcılığı için FIM, genellikle aşağıdaki gibi **yüksek değerli yollara** odaklandığında daha yararlıdır:

- `/etc`, `/boot`, `/usr/local/bin`, `/usr/local/sbin`
- `systemd` birimleri, cron konumları, SSH materyalleri, PAM modülleri, web kök dizinleri
- Windows kalıcılık konumları, hizmet ikilileri, zamanlanmış görev dosyaları, başlangıç klasörleri
- Kapsayıcıların yazılabilir katmanları ve bağlama noktasıyla bağlanmış sırlar/yapılandırmalar

## <span class="translation-source-anchor" id="real-time-backends--blind-spots"></span>Gerçek Zamanlı Arka Uçlar ve Kör Noktalar

### Linux

Toplama arka ucu önemlidir:<sup>[[2]](#references)[[9]](#references)</sup>

- **`inotify` / `fsnotify`**: kullanımı kolay ve yaygındır; ancak izleme sınırları aşılabilir ve bazı uç durumlar gözden kaçabilir.
- **`auditd` / denetim çerçevesi**: **dosyayı kimin değiştirdiğini** (oturum açma UID'si, süreç kimliği ve süreç adı) bilmeniz gerektiğinde daha iyidir.
- **`eBPF` / `kprobes`**: modern FIM yığınlarının olayları zenginleştirmek ve yalın `inotify` dağıtımlarının bazı operasyonel zorluklarını azaltmak için kullandığı daha yeni seçeneklerdir.

Dikkat edilmesi gereken bazı pratik noktalar:<sup>[[1]](#references)[[5]](#references)</sup>

- Bir program bir dosyayı `write temp -> rename` ile **değiştirirse** , dosyanın kendisini izlemek artık işe yaramayabilir. Yalnızca dosyayı değil, **üst dizini izleyin**.
- `inotify` tabanlı toplayıcılar, **çok büyük dizin ağaçlarında**, **sabit bağlantı etkinliğinde** veya **izlenen bir dosya silindikten** sonra olayları kaçırabilir ya da performansları düşebilir.
- `fs.inotify.max_user_watches`, `max_user_instances` veya `max_queued_events` değerleri çok düşükse, çok büyük özyinelemeli izleme kümeleri sessizce başarısız olabilir.
- `inotify` tabanlı izleme için ağ dosya sistemleri kör noktadır; çünkü uzaktaki değişiklikler bildirilmez.

AIDE ile örnek temel yapılandırma + doğrulama:<sup>[[4]](#references)</sup>

```bash
aide --init
mv /var/lib/aide/aide.db.new /var/lib/aide/aide.db
aide --check
```

Saldırganın kalıcılık yollarına odaklanan örnek `osquery` FIM yapılandırması:<sup>[[1]](#references)</sup>

```json
{
  "schedule": {
    "fim": {
      "query": "SELECT * FROM file_events;",
      "interval": 300,
      "removed": false
    }
  },
  "file_paths": {
    "etc": ["/etc/%%"],
    "systemd": ["/etc/systemd/system/%%", "/usr/lib/systemd/system/%%"],
    "ssh": ["/root/.ssh/%%", "/home/%/.ssh/%%"]
  }
}
```

Yalnızca yol düzeyindeki değişiklikler yerine **sürecin kaynağını belirlemeniz** gerekiyorsa `osquery` `process_file_events` veya Wazuh `whodata` modu gibi denetim destekli telemetriyi tercih edin.<sup>[[1]](#references)[[3]](#references)[[9]](#references)</sup>

#### <span class="translation-source-anchor" id="io_uring-syscall-telemetry-is-not-fim"></span>`io_uring`: sistem çağrısı telemetrisi, FIM değildir

Modern Linux'ta `openat(2)`, `write(2)` veya diğer sistem çağrısı giriş noktalarını izlemek, **sonuçta gerçekleşen dosya sistemi işlemini izlemekle eşdeğer değildir**. 2025 tarihli **Curing** kavram kanıtı, dosya ve ağ isteklerini `io_uring` üzerinden sıraya alıyordu; bu nedenle yalnızca karşılık gelen işlem başına sistem çağrısı girişlerine bağlanan ürünler veya ilkeler süreç telemetrisini kaybediyordu. Aynı testlerde, yol kapsamlı bir FIM bileşeni dosya değişikliklerini yine de gözlemledi. Bu, bunun bir **kanca yerleşimi kör noktası** olduğunu; bir izin atlatma ya da her FIM arka ucunu etkisiz kılma yöntemi olmadığını gösteriyor.<sup>[[10]](#references)</sup>

Bir sensörü doğrularken aynı kanarya dosyasını birkaç farklı yoldan değiştirin: normal `write`, `mmap` + `msync`, `truncate`, `sendfile`/`copy_file_range`, atomik değiştirme ve `io_uring`. Yalnızca son karma değerindeki sapmanın tespit edilip edilmediğini değil, olayın sorumlu süreci, kapsayıcıyı/cgroup'u, ad alanında görünen yolu, inode'u ve yeniden adlandırma çiftini koruyup korumadığını da denetleyin. Gerçek zamanlı bir olayın eksik olup ardından periyodik taramada uyuşmazlık görülmesi, rutin ve açıklanamayan bir değişiklik olarak değil, **telemetri kaybı** olarak ele alınmalıdır.<sup>[[10]](#references)[[11]](#references)</sup>

eBPF tabanlı izleme için sistem çağrısı giriş noktası problarının listesi yerine yaygın çekirdek uygulama noktalarını tercih edin. Örneğin Tetragon'ın dosya erişimi ilkesi; sıradan G/Ç, `sendfile`, `copy_file_range`, AIO ve `io_uring`'i kapsamak için `security_file_permission` kullanır; bellek eşlemelerini `security_mmap_file` ve boyut değişikliklerini `security_path_truncate` ile ayrıca kapsar. Bu, tek bir kancanın neden nadiren tam kapsam sağladığını da gösterir.<sup>[[11]](#references)</sup>

### Windows

Windows'ta FIM, **değişiklik günlüklerini** **yüksek sinyalli süreç/dosya telemetrisiyle** birleştirdiğinizde daha güçlüdür:<sup>[[6]](#references)[[7]](#references)</sup>

- **NTFS USN Journal** , birim başına dosya değişikliklerinin kalıcı günlüğünü tutar.
- **Sysmon Event ID 11** , dosya oluşturma ve üzerine yazma işlemlerini izlemek için kullanışlıdır.
- **Sysmon Event ID 2** , **zaman damgası manipülasyonunu** tespit etmeye yardımcı olur.
- **Sysmon Event ID 15** , `Zone.Identifier` gibi **adlandırılmış alternatif veri akışlarını (ADS)** veya gizli yük akışlarını izlemek için kullanışlıdır.

USN hızlı triyaj örnekleri:<sup>[[7]](#references)</sup>

```cmd
fsutil usn queryjournal C:
fsutil usn readjournal C:
fsutil usn readdata C:\Windows\Temp\sample.bin
```

**zaman damgası manipülasyonu**, **ADS'nin kötüye kullanımı** ve **USN kurcalaması** hakkındaki daha kapsamlı adli inceleme atlatma fikirleri için [Adli İnceleme Atlatma Teknikleri](anti-forensic-techniques.md) sayfasına göz atın.

### <span class="translation-source-anchor" id="containers"></span>Kapsayıcılar

Konteyner FIM'i çoğu zaman gerçek yazma yolunu gözden kaçırır. Docker `overlay2` kullanırken, konteyner dosya sistemi salt okunur imajın `lowerdir` katmanlarını yazılabilir bir **üst katmanla** (`upperdir`/`diff`) birleştirir ve imaj dosyalarına yapılan yazmalar bu üst katmana kopyalanır.<sup>[[8]](#references)</sup> Bu nedenle:

- Kısa ömürlü bir konteynerin **içindeki** yolları izlemek, konteyner yeniden oluşturulduktan sonraki değişiklikleri gözden kaçırabilir.
- Yazılabilir katmanı destekleyen **ana makine yolunu** veya ilgili bağlama noktası olarak bağlanan birimi izlemek genellikle daha yararlıdır.
- İmaj katmanlarındaki FIM, çalışan konteyner dosya sistemindeki FIM'den farklıdır.

Bir inceleme sırasında anlık görüntüleri karşılaştırmak için [Docker konteyneri ve imajı değişiklik analizi](docker-forensics.md#container-modification) başlıklı içeriğe bakın.

## <span class="translation-source-anchor" id="attacker-oriented-hunting-notes"></span>Saldırgan Odaklı Avlanma Notları

- **Hizmet tanımlarını** ve **görev zamanlayıcılarını** ikili dosyalar kadar dikkatle izleyin. Saldırganlar kalıcılık sağlamak için çoğu zaman `/bin/sshd` dosyasına yama uygulamak yerine bir birim dosyasını, cron girdisini veya görev XML'ini değiştirir.
- Tek başına içerik karması yeterli değildir. Birçok ihlal ilk olarak **sahip/kip/xattr/ACL sapması** şeklinde ortaya çıkar.
- Gelişmiş bir saldırıdan şüpheleniyorsanız ikisini de yapın: yeni etkinlikler için **gerçek zamanlı FIM** ve güvenilir bir ortamdan **çevrimdışı temel çizgi karşılaştırması** .
- Saldırganın root veya çekirdek düzeyinde kod yürütme erişimi varsa FIM aracısını ve veritabanını güvenilmeyen kabul edin. Mümkün olduğunda günlükleri ve temel çizgileri uzaktan ya da salt okunur ortamlarda saklayın.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="tools"></span>Araçlar

- [AIDE](https://aide.github.io/)
- [osquery](https://osquery.io/)
- [Wazuh Dosya Bütünlüğü İzleme / Syscheck](https://documentation.wazuh.com/current/user-manual/capabilities/file-integrity/index.html).<sup>[[3]](#references)</sup>
- [Elastic Auditbeat Dosya Bütünlüğü Modülü](https://www.elastic.co/docs/reference/beats/auditbeat/auditbeat-module-file_integrity)
- [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [osquery ile Dosya Bütünlüğü İzleme](https://osquery.readthedocs.io/en/stable/deployment/file-integrity-monitoring/)
- [2] [Linux'u İzleme: Dosya bütünlüğü izleme kullanım örneği (Elastic)](https://www.elastic.co/blog/tracing-linux-file-integrity-monitoring-use-case)
- [3] [Wazuh Dosya Bütünlüğü İzleme (Syscheck ve whodata modu)](https://documentation.wazuh.com/current/user-manual/capabilities/file-integrity/index.html)
- [4] [AIDE Kılavuzu, 0.16.2 Sürümü](https://aide.github.io/doc/)
- [5] [inotify(7) Linux kılavuz sayfası](https://man7.org/linux/man-pages/man7/inotify.7.html)
- [6] [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
- [7] [fsutil usn](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/fsutil-usn)
- [8] [OverlayFS depolama sürücüsü](https://docs.docker.com/engine/storage/drivers/overlayfs-driver/)
- [9] [Wazuh FIM gelişmiş ayarları](https://documentation.wazuh.com/current/user-manual/capabilities/file-integrity/advanced-settings.html)
- [10] [io_uring Rootkit'i Linux Güvenlik Araçlarını Atlatıyor (ARMO)](https://www.armosec.io/blog/io_uring-rootkit-bypasses-linux-security/)
- [11] [Dosya adı erişimi: eşzamanlı, eşzamansız, eşlemeli ve kesme yollarının kapsamı (Tetragon)](https://tetragon.io/docs/use-cases/filename-access/)

{{#include ../../banners/hacktricks-training.md}}
