# <span class="translation-source-anchor" id="memory-dump-analysis"></span>Bellek dökümü analizi

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="choose-by-evidence-or-task"></span>Kanıta veya göreve göre seçin

Elinizdeki kanıtlar için bir analiz yolu seçin veya platforma özgü edinim bağlantılarını izleyin. Toplama ön koşulları ve sınırlamalar her iş akışında belirtilmiştir.

| Kanıt veya görev | Buradan başlayın |
| --- | --- |
| Edinilmiş sistem belleği imajı | [Volatility'ye genel bakış](#volatility) ve [İşletim sistemi sembolleri ve profilleri](volatility-cheatsheet.md#os-profiles) |
| Küçük çökme dökümü | [Minidump çökme raporunu inceleme](#mini-dump-crash-report) |
| Çalışan bir Linux sisteminden bellek edinme | [LiME ile edinim, eşleşen çekirdek başlık dosyaları ve çıktı biçimleri](../linux-forensics.md#memory-dump) |
| Android fiziksel belleğini edinme | [LiME ile edinim ve cihaz/çekirdek ön koşulları](../android-forensics.md#memory) |
| Desteklenen eski bir Intel Mac'ten fiziksel bellek edinme | [osxpmem iş akışı ve modern macOS sınırlamaları](../../../macos-hardening/macos-security-and-privilege-escalation/macos-files-folders-and-binaries/macos-memory-dumping.md#dumping-memory-with-osxpmem) |
| macOS işlem çekirdek dökümü alma | [LLDB ile işlem dökümü alma ve ekleme ön koşulları](../../../macos-hardening/macos-security-and-privilege-escalation/macos-files-folders-and-binaries/macos-memory-dumping.md#live-process-dumping-with-lldb) |
| macOS yığın/VM anlık görüntüsü alma veya inceleme | [`.memgraph` yakalama, çevrimdışı inceleme ve farklara dayalı önceliklendirme](../../../macos-hardening/macos-security-and-privilege-escalation/macos-files-folders-and-binaries/macos-memory-dumping.md#heap--vm-snapshots-with-memgraph) |

## [Volatility](volatility-cheatsheet.md)

**Volatility, bellek dökümü analizi için açık kaynaklı bir çerçevedir**. Bu Python aracı, harici kaynaklardan veya VMware sanal makinelerinden alınan dökümleri analiz ederek dökümün işletim sistemi profiline göre süreçler ve parolalar gibi verileri belirler. Eklentilerle genişletilebilir olması, onu adli incelemeler için son derece çok yönlü kılar.<sup>[[1]](#references)[[2]](#references)</sup>

[**Burada bir kısa başvuru kılavuzu bulun**](volatility-cheatsheet.md)

## <span class="translation-source-anchor" id="mini-dump-crash-report"></span>Mini döküm çökme raporu

Döküm küçük olduğunda (yalnızca birkaç KB, belki birkaç MB), tam bellek dökümü yerine mini döküm çökme raporu olabilir.<sup>[[3]](#references)</sup>

![Volatility - Mini döküm çökme raporu: Mini DuMP çökme raporu olarak tanımlanan küçük bir döküm dosyası](<../../../images/image (532).png>)

Visual Studio yüklüyse işlem adı, mimari, özel durum ayrıntıları ve yüklenen modüller gibi temel bilgileri görüntülemek için bu dosyayı açabilirsiniz:<sup>[[4]](#references)</sup>

![Volatility - Mini döküm çökme raporu: Visual Studio yüklüyse bu dosyayı açıp işlem adı, mimari, özel durum bilgileri ve... gibi bazı temel bilgileri alabilirsiniz](<../../../images/image (263).png>)

Ayrıca özel durumu inceleyebilir ve modülün assembly kodunu görüntüleyebilirsiniz.<sup>[[4]](#references)</sup>

![Yerel hata ayıklama ve sembol yollarını ayarlama seçeneklerini içeren Visual Studio mini döküm Eylemler paneli](<../../../images/image (142).png>)

![Mini döküm özel durumundaki yönergelerin Visual Studio'da assembly kodu görünümü](<../../../images/image (610).png>)

Her neyse, dökümü derinlemesine analiz etmek için Visual Studio en iyi araç değildir.

Daha **derinlemesine** incelemek için **IDA** veya **Radare** kullanarak **açın** .

## <span class="translation-source-anchor" id="related-pcap-evidence"></span>İlgili PCAP kanıtları

PCAP içinde **kötü amaçlı yazılım** **aramaya** başlayın. [**Kötü Amaçlı Yazılım Analizi**](../malware-analysis.md) bölümünde belirtilen **araçları** kullanın.

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [Volatility Framework](https://github.com/volatilityfoundation/volatility)
- [2] [Volatility Kullanımı](https://github.com/volatilityfoundation/volatility/wiki/volatility-usage)
- [3] [Mini döküm dosyaları](https://learn.microsoft.com/en-us/windows/win32/debug/minidump-files)
- [4] [Visual Studio hata ayıklayıcısında döküm dosyalarını kullanma](https://learn.microsoft.com/en-us/visualstudio/debugger/using-dump-files?view=visualstudio)

{{#include ../../../banners/hacktricks-training.md}}
