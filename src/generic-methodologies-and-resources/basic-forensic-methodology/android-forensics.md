# <span class="translation-source-anchor" id="android-forensics"></span>Android Adli Bilişim

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="locked-device"></span>Kilitli Cihaz

Cihazın durumunu koruyan edinim yöntemlerini tercih edin ve her işlemi belgeleyin. Cihaz kilitliyse kullanılabilir seçenekler; modele, Android sürümüne, yama düzeyine ve erişimin el koymadan önce yapılandırılıp yapılandırılmadığına bağlıdır. NIST, incelemenin cihazına ve yetkisine göre bir yöntem seçilmesini önerir.<sup>[[1]](#references)</sup>

- USB hata ayıklamanın etkin olup olmadığını ve edinim iş istasyonunun önceden yetkilendirilip yetkilendirilmediğini kontrol edin. ADB erişimi normalde kullanıcının cihazın kilidini açmasını ve iş istasyonunun RSA anahtarını onaylamasını gerektirir.<sup>[[3]](#references)</sup>
- Biyometrik erişimin geçerli yasal ve usule ilişkin kurallar çerçevesinde hâlâ kullanılabilir olup olmadığını değerlendirin.
- Bir **parmak izi lekesi saldırısı** , ekrandaki kalıntılardan grafik kilit desenini ortaya çıkarabilir; ancak sonraki dokunuşlar ve temizlik bu yöntemin güvenilirliğini azaltır.<sup>[[2]](#references)</sup>
- Yetkili araçlar tam cihazı ve yazılım derlemesini destekliyorsa PIN, parola veya desen kurtarma ya da kaba kuvvet denemesi yapabilir. Donanım destekli kimlik bilgisi doğrulaması, yeniden deneme gecikmeleri ve silme ilkeleri nedeniyle bu işlem cihaza son derece özeldir; bu nedenle Android cihazın desteklendiğine dair kanıt yerine iPhone tekniğini veya sonucunu kullanmayın.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="data-acquisition"></span>Veri edinimi

Eski cihazlarda eski bir [ADB yedeklemesi](../../mobile-pentesting/android-app-pentesting/adb-commands.md#legacy-adb-backup), Android Backup Extractor ile açılabilen bir `.backup` dosyası oluşturabilir:<sup>[[6]](#references)</sup>

```bash
java -jar abe.jar unpack file.backup file.tar
```

Bunun her uygulamadaki verileri alacağını varsaymayın. ADB, komutu kullanımdan kaldırılmış olarak işaretler; Android 12 ise hata ayıklama özelliği etkin değilse API düzeyi 31 veya üzerini hedefleyen uygulamaların verilerini yedeklemenin dışında tutar.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="root-or-physical-debug-access"></span>Root veya fiziksel hata ayıklama erişimi

Canlı bir cihazda root erişimi varsa öncelikle bölümleri ve bağlama noktalarını envanterleyin; aşağıdaki komutlar doğrudan fiziksel JTAG edinimi için geçerli değildir. Doğru blok aygıtı donanıma bağlıdır; bu nedenle her zaman `mmcblk0` olduğunu varsaymayın. Yalnızca doğrulanmış kaynağın imajını ayrı bir depolama alanına alın:<sup>[[1]](#references)</sup>

JTAG ediniminde ise erişilebilir belleği okumak için cihazın donanımsal test erişim arayüzü ve uyumlu edinim ekipmanı kullanılır. Pin dizilimi, yonga kümesi desteği, cihaz durumu ve uçucu ile kalıcı hedefler arasındaki ayrım cihaza özeldir; donanım yolunu belgeleyin ve söz konusu model için doğrulanmış bir prosedür kullanın.<sup>[[1]](#references)</sup>

```bash
cat /proc/partitions
df /data
dd if=/dev/block/<verified-device> of=/sdcard/device.img bs=4096
```

Örneğin, bölüm envanteri `/dev/block/mmcblk0` aygıtının tüm flash depolama olduğunu doğrularsa ve hedefte yeterli alan varsa, özgün edinim komutu şöyle olur:<sup>[[1]](#references)</sup>

```bash
dd if=/dev/block/mmcblk0 of=/sdcard/blk0.img bs=4096
```

Burada `df /data`, `/data` dizinini bağlanmış dosya sistemiyle ilişkilendirmeye yardımcı olur; ancak `mmcblk0` aygıtının doğru tüm-aygıt kaynağı veya `4096` değerinin geçerli tek `dd` blok boyutu olduğunu kanıtlamaz.

Sonucun karmasını hesaplayın; tam komutu, aygıt tanımlayıcılarını, saati ve edinim sırasında yapılan değişiklikleri kaydedin.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="memory"></span>Bellek

LiME, Linux ve bazı Android cihazlardan fiziksel bellek edinebilir; ancak çekirdek modülü hedef çekirdek için derlenmeli ve yeterli ayrıcalıklarla yüklenmelidir. Modül imzalama, çekirdek kilitleme ve modern Android güvenlik önlemleri modülün yüklenmesini engelleyebilir.<sup>[[5]](#references)</sup>

Projenin Android iş akışı, eşleşen modülü ADB ile gönderir, bir TCP bağlantı noktasını yönlendirir, modülü root kabuğundan yükler ve akışı inceleme ana makinesinde yakalar:<sup>[[5]](#references)</sup>

```bash
adb push lime.ko /sdcard/lime.ko
adb forward tcp:4444 tcp:4444
adb shell
su
insmod /sdcard/lime.ko "path=tcp:4444 format=lime"
```

```bash
nc localhost 4444 > ram.lime
```

LiME bunun yerine `path=/sdcard/ram.lime` ile cihaz depolama alanına yazabilir; ancak bu, cihazın depolama alanını değiştirir ve yeterli boş alan gerektirir. Bu yan etkiyi kaydedin ve elde edilen imajın karmasını hesaplayın.<sup>[[1]](#references)</sup><sup>[[5]](#references)</sup>

Kitabın bellek imajı analizi ve çökme dökümü başlangıç noktaları için [Bellek dökümü analizi](memory-dump-analysis/README.md#choose-by-evidence-or-task) bölümüne bakın.

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [NIST SP 800-101 Rev. 1 - Mobil Cihaz Adli İncelemesi Kılavuzu](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-101r1.pdf)
- [2] [USENIX WOOT 2010 - Akıllı Telefon Dokunmatik Ekranlarında Leke Saldırıları](https://www.usenix.org/legacy/event/woot10/tech/full_papers/Aviv.pdf)
- [3] [Android Developers - Android Hata Ayıklama Köprüsü](https://developer.android.com/tools/adb)
- [4] [Android Developers - Android 12 ADB yedekleme kısıtlaması](https://developer.android.com/about/versions/12/behavior-changes-12#adb-backup-restrictions)
- [5] [504ensicsLabs - Linux Bellek Çıkarıcısı (LiME)](https://github.com/504ensicsLabs/LiME)
- [6] [Android Yedekleme Çıkarıcısı](https://sourceforge.net/projects/adbextractor/)

{{#include ../../banners/hacktricks-training.md}}
