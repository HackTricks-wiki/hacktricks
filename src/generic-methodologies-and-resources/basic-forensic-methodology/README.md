# <span class="translation-source-anchor" id="basic-forensic-methodology"></span>Temel Adli Bilişim Metodolojisi

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="choose-by-evidence-type"></span>Kanıt türüne göre seçin

Kitap gezinmesindeki **Dijital Adli Bilişim** bölümünü kullanın veya elinizdeki kanıt için bir başlangıç noktası seçin. Aşağıdaki bölümler ayrıca platforma özgü artefaktlara ve kötü amaçlı yazılım analizine bağlantılar içerir.

| Kanıt veya görev | Buradan başlayın |
| --- | --- |
| Alınacak cihaz veya disk imajı | [İmaj alma ve doğrulama](image-acquisition-and-mount.md#acquisition) |
| İnceleme için bağlanacak imaj | [İmajları bağlama ve güvenilmeyen dosya sistemlerini işleme](image-acquisition-and-mount.md#mount) |
| Canlı sistem belleğini edinme | [Platforma göre bellek edinme giriş noktaları](memory-dump-analysis/README.md#choose-by-evidence-or-task) |
| Bellek imajı | [Bellek dökümü analizi ve Volatility](memory-dump-analysis/README.md#volatility) |
| Küçük çökme dökümü | [Minidump çökme raporunu inceleme](memory-dump-analysis/README.md#mini-dump-crash-report) |
| Ağ yakalaması | [PCAP inceleme ve bilgi çıkarma](pcap-inspection/README.md#extract-information) |
| Zeek günlükleri | [Zeek bağlantı ve DNS günlük analizi](network-log-analysis.md#connection-durations-counts-and-beacons) |
| Windows dosya sistemi, uygulama veya kayıt defteri kanıtları | [Windows bulgu kataloğu](windows-forensics/README.md#choose-by-evidence-type) |
| Windows olay günlükleri (EVTX) | [Günlük konumları, görüntüleyiciler ve olay analizi](windows-forensics/windows-event-logs.md#log-locations-and-viewers) |
| Linux sistem/kimlik doğrulama günlükleri ve geçmiş kayıtları | [Linux günlük dosyaları ve geçmiş kalıntıları](linux-log-analysis.md#system-and-authentication-log-files) |
| Linux systemd günlükleri veya denetim kayıtları | [Günlüklerin korunması, çevrimdışı incelenmesi ve filtrelenmesi](linux-log-analysis.md#systemd-journal-triage-journalctl); [auditd ilişkilendirmesi ve anahtar sözcüklerle arama](linux-log-analysis.md#audit-framework-triage-auditd) |
| Dosya değişiklikleri veya temel çizgiden sapma | [Dosya bütünlüğü izleme (FIM) ve temel çizgi karşılaştırması](file-integrity-monitoring.md#baseline) |
| Kurtarılmış uygulama veya dosya biçimi artefaktı | [Yazılıma ve dosya türüne özgü inceleme](specific-software-file-type-tricks/README.md) |

## <span class="translation-source-anchor" id="creating-and-mounting-an-image"></span>İmaj Oluşturma ve Bağlama


{{#ref}}
../../generic-methodologies-and-resources/basic-forensic-methodology/image-acquisition-and-mount.md
{{#endref}}

## <span class="translation-source-anchor" id="malware-analysis"></span>Kötü Amaçlı Yazılım Analizi

İmajı edindikten sonra uygulamanız gereken ilk adım **bu olmak zorunda değil**. Ancak bir dosyanız, dosya sistemi imajınız, bellek imajınız, pcap'iniz varsa bu kötü amaçlı yazılım analiz tekniklerini bağımsız olarak kullanabilirsiniz... bu nedenle **bu işlemleri aklınızda tutmanız** faydalı olacaktır:


{{#ref}}
malware-analysis.md
{{#endref}}

## <span class="translation-source-anchor" id="inspecting-an-image"></span>İmajı İnceleme

Bir cihazın **adli bilişim imajı** size verildiyse, kullanılan **bölümleri ve dosya sistemini analiz etmeye** ve potansiyel olarak **ilgi çekici dosyaları** (silinmiş olanlar da dahil) **kurtarmaya** başlayabilirsiniz. Nasıl yapılacağını şuradan öğrenin:


{{#ref}}
partitions-file-systems-carving/
{{#endref}}

Kullanılan işletim sistemlerine ve hatta platforma bağlı olarak aranması gereken farklı ilgi çekici bulgular vardır:


{{#ref}}
windows-forensics/
{{#endref}}


{{#ref}}
linux-forensics.md
{{#endref}}


{{#ref}}
docker-forensics.md
{{#endref}}


{{#ref}}
ios-backup-forensics.md
{{#endref}}

Kilitli bir Android cihazı, edinim yöntemleri ve bellek imajı alma hakkında bilgi için [Android adli bilişimi](android-forensics.md) sayfasına bakın.

## <span class="translation-source-anchor" id="deep-inspection-of-specific-file-types-and-software"></span>Belirli Dosya Türlerini ve Yazılımları Derinlemesine İnceleme

Elinizde çok **şüpheli** bir **dosya** varsa, dosya türüne ve onu oluşturan yazılıma **bağlı olarak** çeşitli **yöntemler** işinize yarayabilir.\
İlginç yöntemler öğrenmek için aşağıdaki sayfayı okuyun:


{{#ref}}
specific-software-file-type-tricks/
{{#endref}}

Veri gizliyor olabilecek bir görsel, ses, belge veya kurtarılmış başka bir dosya için biçime özgü çıkarım işleminden önce [steganografi triyajı iş akışını](../../stego/workflow/README.md#quick-triage-checklist) kullanın.

Şu sayfaya özellikle dikkat çekmek istiyorum:


{{#ref}}
specific-software-file-type-tricks/browser-artifacts.md
{{#endref}}

## <span class="translation-source-anchor" id="memory-dump-inspection"></span>Bellek Dökümünü İnceleme


{{#ref}}
memory-dump-analysis/
{{#endref}}

## <span class="translation-source-anchor" id="pcap-inspection"></span>Pcap İncelemesi


{{#ref}}
pcap-inspection/
{{#endref}}

## <span class="translation-source-anchor" id="anti-forensic-techniques"></span>**Adli Bilişim Karşıtı Teknikler**

Adli bilişim karşıtı tekniklerin kullanılma ihtimalini göz önünde bulundurun:


{{#ref}}
anti-forensic-techniques.md
{{#endref}}

## <span class="translation-source-anchor" id="file-integrity-monitoring-and-baselines"></span>Dosya Bütünlüğü İzleme ve Temel Değerler


{{#ref}}
file-integrity-monitoring.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

{{#include ../../banners/hacktricks-training.md}}
