# <span class="translation-source-anchor" id="uefi-ifr-and-nvram-security-setting-patching"></span>UEFI IFR ve NVRAM Güvenlik Ayarlarının Yamalanması

{{#include ../../banners/hacktricks-training.md}}

Bir kurulum parolası, ürün yazılımı kullanıcı arayüzünü korur; ancak SPI flash'ta depolanan yapılandırma baytlarının kimliğini doğrulamaz. Fiziksel yazma erişimiyle bir değerlendirici, gizli veya kilitli bir UEFI ayarını **Human Interface Infrastructure (HII) Internal Forms Representation (IFR)** gösteriminden onu destekleyen NVRAM değişkenine eşleyebilir, bu değeri çevrimdışı yamalayabilir ve yeniden flash'layabilir. Etkilenen bir Dell sisteminde bu işlem, grafiksel kurulum ekranında DMA koruması etkin görünmeye devam ederken önyükleme öncesi IOMMU durumunu değiştirdi.<sup>[[3]](#references)</sup>

> [!CAUTION]
> Ürün yazılımına yazma işlemleri hedef cihazı kalıcı olarak kullanılamaz hâle getirebilir. Yetkili olduğunuz, kurtarılabilir bir test cihazında çalışın; özgün imajı saklayın ve herhangi bir değişiklik yapmadan önce kriptografik özetleri eşleşen en az üç bağımsız okuma alın.<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="acquire-the-firmware-image"></span>Ürün yazılımı imajını edinme

Intel flash tanımlayıcısı ana bilgisayar erişimine izin verdiğinde yalnızca BIOS bölgesini okuyun veya gerilimi doğru ayarlanmış bir harici programlayıcı ve devre içi klips kullanın. Artık önyükleme yapmayan bir makineyi geri yüklemek için genellikle harici bir programlayıcı gerekir.<sup>[[3]](#references)[[9]](#references)</sup>

```bash
flashrom -p internal -r dump.bin --ifd -i bios
sha256sum dump*.bin
```

Üretici güncelleme kapsülünün yonga içeriğiyle eşdeğer olduğunu varsaymayın: kapsül NVRAM'i içermeyebilir, kapsülleme içerebilir veya şifrelenmiş olabilir. [UEFITool](https://github.com/LongSoft/UEFITool), ham bir UEFI imajını ürün yazılımı birimlerine, dosyalara ve bölümlere ayrıştırabilir.<sup>[[7]](#references)</sup>

## <span class="translation-source-anchor" id="map-an-ifr-question-to-nvram"></span>IFR sorusunu NVRAM'e eşleme

[IFRExtractor-RS](https://github.com/LongSoft/IFRExtractor-RS), HII form paketlerini metne dönüştürür ve üretici grafik arayüzünün gizlediği, yeniden adlandırdığı veya bastırdığı ayarları ortaya çıkarır. Çıktısı; soruyu, değişken deposunu, bayt uzaklığını, depolama genişliğini, geçerli değerleri ve koşullu görünürlüğü belirleyebilir.<sup>[[8]](#references)</sup>

1. Dökümü UEFITool'da açın, `Setup` adlı ürün yazılımı dosyasını arayın, PE32 imaj bölümüne kadar genişletin ve **Gövdeyi çıkar** seçeneğini kullanın.
2. Çıkarılan EFI/PE32 gövdesinde IFRExtractor-RS'yi çalıştırın, ardından oluşturulan metinde `DMA`, `IOMMU`, `VT-d`, `Secure Boot` gibi denetimleri veya üretici arayüzündeki etiketi arayın.
3. `VarStoreId`, `VarOffset`, `Size`, geçerli seçenekleri ve soru kimliğini kaydedin. Yalnızca `Flags` değerine bakarak değerlerin anlamını çıkarsamayın.
4. Eşleşen `VarStore`/`VarStoreEfi` bildirimini bulun ve sayısal depo kimliğini değişkenin **adı ve GUID'siyle** eşleyin.
5. İlgili NVRAM nesnesine ulaşana kadar bu GUID'yi UEFITool'da arayın. **Gövde hex görünümünü** açın ve `VarOffset` değerine, tüm flash imajına göre değil, değişken gövdesine göre gidin.<sup>[[3]](#references)</sup>

```bash
./ifrextractor Section_PE32_image_Setup_body.efi
rg -i 'dma|iommu|vt-d|secure boot' *.ifr.txt
```

Örneğin, bir Dell imajında ilgili soru `Control Iommu Pre-boot Behavior` olarak açıklanmış; `VarStoreId: 0x1`, `VarOffset: 0x975` ve 8 bitlik bir alan belirtilmişti. `0x1` deposu, `Setup` değişkenine ve `EC87D643-EBA4-4BB5-A1E5-3F3E36B20DA9` GUID'sine eşlenmişti; fark dökümleri, bu ürün yazılımında `01` değerinin etkin, `00` değerinin devre dışı olduğunu ortaya koydu.<sup>[[3]](#references)</sup>

> [!WARNING]
> GUID'ler, uzaklıklar, yapı düzenleri, yinelenen değişken örnekleri ve değer kodlamaları modeller ve ürün yazılımı sürümleri arasında değişebilir. Örnek uzaklığı tüm Dell sistemlerinde geçerliymiş gibi asla kullanmayın.

## <span class="translation-source-anchor" id="validate-with-differential-dumps"></span>Fark dökümleriyle doğrulama

Eşdeğer bir test biriminde kurulum arayüzüne erişilebiliyorsa, seçenek etkinken bir döküm, devre dışıyken de başka bir döküm oluşturun. IFR'den çıkarılan değişken gövdesini karşılaştırın ve yalnızca beklenen alanın değiştiğini doğrulayın. Bu, gerçek kodlamayı belirler ve etkin bir değişkeni eski/varsayılan/kurtarma kopyalarından ayırt eder. Doğrulanmış özgün imajın bir kopyasını yamalayın, UEFITool'da yeniden açın ve yeniden flash'lamadan önce düzenlemenin kimliği doğrulanan veya ölçülen kod aralıklarının dışında olduğunu doğrulayın.<sup>[[3]](#references)[[4]](#references)</sup>

Hedefe yönelik bir düzenleme, bir ürün yazılımı parolasını temizlemekten daha az yan etkiye yol açabilir; parola temizleme sistemi fabrika durumuna döndürebilir, cihaza özgü verilerin yeniden girilmesini gerektirebilir veya TPM PCR ölçümlerini değiştirebilir. Ancak hedefe yönelik çevrimdışı bir düzenleme, tehlikeli bir **görüntülenen durum/etkin durum uyuşmazlığı** da oluşturabilir: kullanıcı arayüzü ve yönetim araçları eski değeri gösterirken ilk aşamadaki ürün yazılımı yamalanmış baytı kullanabilir. Gösterilen değişiklik BitLocker kurtarma isteği oluşturmadı ve değiştirilmiş NVRAM durumunu koruduğu için bir üretici BIOS güncellemesinden sonra da varlığını sürdürdü.<sup>[[3]](#references)</sup>

Yazarın [Dell UEFI Patcher](https://github.com/craigsblackie/Dell_UEFI_Patcher) aracı, Intel Boot Guard Initial Boot Block aralıklarını bulan ve bu aralıklara normal yazma işlemlerini reddeden, modele özgü bir yama aracını örneklemektedir. `--apply` öncesinde analiz modunu kullanın, olası eşleşmelerin her birini inceleyin ve varsayılanları taşınabilir ofsetler yerine örnekler olarak değerlendirin.<sup>[[4]](#references)</sup>

```bash
python3 dell_bios_patcher.py bios_dump.bin
python3 dell_bios_patcher.py bios_dump.bin patched.bin --apply
```

## <span class="translation-source-anchor" id="automate-the-mapping-with-nvramap"></span>Eşlemeyi NVRAMap ile otomatikleştirin

[NVRAMap](https://github.com/PN-Tester/NVRAMap), IFR çıkarımını otomatikleştirir, bir sorunun `VarStoreId` değerini NVRAM GUID/adı ile eşleştirir, geçerli seçenek değerlerini görüntüler ve seçilen alanı düzenleyebilir. Araç, tam bir ürün yazılımı dökümünden veya ayrı ayrı çıkarılmış EFI ve NVRAM blob'larından çalışabilir.<sup>[[5]](#references)</sup>

```bash
# EFI question -> backing NVRAM value
python3 NVRAMap.py -mode 1 -firmware dump.bin -terms DMA,IOMMU --dump-ifr ifr.txt

# Interactive editor after reviewing the mapping
python3 NVRAMap.py -mode 1 -firmware dump.bin -terms DMA,IOMMU --modify
```

Otomasyon; eşleşen dökümlere, kurtarma donanımına, bölge bütünlüğü denetimlerine veya flaşlama sonrası doğrulamaya duyulan ihtiyacı ortadan kaldırmaz.

## <span class="translation-source-anchor" id="chaining-a-pre-boot-iommu-downgrade-into-windows-dma-access"></span>Önyükleme öncesi IOMMU düşürmesini Windows DMA erişimine zincirleme

Yamalanmış değer, ExitBootServices öncesinde PCIe DMA'ya izin veriyorsa [DMAReaper](https://github.com/PN-Tester/DMAReaper), EFI Sistem Tablosu'ndan başlayarak ACPI kök tablolarında ilerleyebilir, `DMAR` tablosunu bulabilir ve Windows tabloyu ayrıştırmadan önce üzerine yazabilir. Kullanılabilir DMAR verisi olmadığında Windows, IOMMU destekli Çekirdek DMA Koruması'nı başlatamayabilir. DMAReaper tek başına VBS/HVCI'yi **devre dışı bırakmaz** .<sup>[[1]](#references)</sup>

Gösterilen zincirde hedef daha sonra, VBS'nin geriye kalan engelini kaldırmak için Güvenli Mod'da başlatıldı ve [PCILeech](https://github.com/ufrisk/pcileech), fiziksel belleğe bir Yapışkan Tuşlar imzası yazdı:<sup>[[2]](#references)[[3]](#references)</sup>

```bash
sudo ./pcileech patch -sig stickykeys_cmd_win
```

Başarılı ve derlemeyle uyumlu bir yamadan sonra, Windows oturum açma ekranında Yapışkan Tuşlar'ı çalıştırmak, `NT AUTHORITY\SYSTEM` olarak bir komut istemi açtı. İmzalar ve erişilebilir bellek aralıkları hedefe/derlemeye/donanıma bağlıdır; bildirilen bir eşleşme, Windows'un her sürümünün istismar edilebilir olduğunun kanıtı değildir.<sup>[[2]](#references)[[3]](#references)</sup>

Doğrulama için ürün yazılımı menüsüne güvenmeyin. **Sistem Bilgileri (`msinfo32.exe`) → Çekirdek DMA Koruması** bölümünü kontrol edin, VBS'yi ayrıca doğrulayın, işletim sisteminin geçerli bir DMAR tablosu alıp almadığını inceleyin ve gerçek DMA erişilebilirliğini test edin. Windows, Çekirdek DMA Koruması'nı yalnızca platform ve ürün yazılımı gerekli IOMMU yapılandırmasını desteklediğinde bildirir.<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [DMAReaper - Önyükleme öncesi DMAR üzerine yazma yoluyla Çekirdek DMA Koruması'nı devre dışı bırakma](https://github.com/PN-Tester/DMAReaper)
- [2] [PCILeech - Doğrudan Bellek Erişimi saldırı yazılımı](https://github.com/ufrisk/pcileech)
- [3] [MDSec - Kilitli BIOS'ta Güvenlik Özelliklerini Devre Dışı Bırakma](https://mdsec.co.uk/2026/03/disabling-security-features-in-a-locked-bios)
- [4] [Dell UEFI Patcher - IBB uyumlu NVRAM yama aracı](https://github.com/craigsblackie/Dell_UEFI_Patcher)
- [5] [NVRAMap - EFI ayarlarını NVRAM değerleriyle eşleme](https://github.com/PN-Tester/NVRAMap)
- [6] [Microsoft Learn - Çekirdek DMA Koruması](https://learn.microsoft.com/en-us/windows/security/hardware-security/kernel-dma-protection-for-thunderbolt)
- [7] [UEFITool - UEFI ürün yazılımı görüntüleyicisi ve ayrıştırıcısı](https://github.com/LongSoft/UEFITool)
- [8] [IFRExtractor-RS - UEFI IFR'yi insanlar tarafından okunabilir metne çıkarma](https://github.com/LongSoft/IFRExtractor-RS)
- [9] [flashrom kılavuzu - programlayıcılar ve okuma/yazma işlemleri](https://flashrom.org/classic_cli_manpage.html)

{{#include ../../banners/hacktricks-training.md}}
