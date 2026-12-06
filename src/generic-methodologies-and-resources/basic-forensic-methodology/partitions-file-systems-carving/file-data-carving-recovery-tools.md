# <span class="translation-source-anchor" id="filedata-carving--recovery-tools"></span>Dosya/Veri Oyma ve Kurtarma Araçları

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="carving--recovery-tools"></span>Oyma ve Kurtarma araçları

Her zaman orijinal cihazı değil, **doğrulanmış bir kopyayı** kullanarak oyma yapın. Salt okunur edinim ve özetleme iş akışları için [Görüntü Edinme ve Bağlama](../image-acquisition-and-mount.md) sayfasına bakın.

[https://github.com/Claudio-C/awesome-datarecovery](https://github.com/Claudio-C/awesome-datarecovery) bölümünde daha fazla araç

### <span class="translation-source-anchor" id="autopsy"></span>Otopsi

Adli bilişimde görüntülerden dosya çıkarmak için en yaygın kullanılan araç [**Autopsy**](https://www.autopsy.com/download/)'dir. Aracı indirin, yükleyin ve "gizli" dosyaları bulması için dosyayı içe aktarmasını sağlayın. Autopsy'nin disk görüntülerini ve diğer görüntü türlerini destekleyecek şekilde tasarlandığını, ancak basit dosyaları desteklemediğini unutmayın.

### Binwalk <a href="#binwalk" id="binwalk"></a>

**Binwalk** , ikili dosyaların içindeki gömülü içeriği bulmak üzere analiz edilmesini sağlayan bir araçtır. **Binwalk v3** , otomatik çıkarma (`-e`), bilinen ve bilinmeyen nesnelerin ham olarak oyulması (`-c`), özyinelemeli/Matruşka taraması (`-M`) ve yapılandırılabilir çalışan iş parçacıkları sunan, Rust ile yeniden yazılmış sürümdür. Tüm harici çıkarıcıların gerektiği durumlarda proje, Docker derlemesini önerir; `cargo install binwalk` Rust CLI'ı yükler, ancak bu harici bağımlılıkları yüklemez.<sup>[[11]](#references)</sup>

**Yararlı v3 komutları**:

```bash
cargo install binwalk                 # CLI only; install extractors separately
binwalk firmware.bin                  # Identify embedded content
binwalk -e firmware.bin               # Extract recognised objects
binwalk -c -d carved firmware.bin     # Carve known and unknown objects
binwalk -Me -d extracted firmware.bin # Extract and recursively scan results
binwalk -e -l results.json firmware.bin
```

Eski v2 `--dd='.*'` tarifi, v3'te `-c` seçeneğinin **eşdeğeri değildir** ; eski CTF/yazı komutlarını kullanırken önce `binwalk --version` ile sürümü kontrol edin.<sup>[[11]](#references)</sup>

⚠️  **Güvenlik notu** – **2.1.2b ile 2.3.3** arasındaki sürümler bir **Yol Geçişi** güvenlik açığından (CVE-2022-4510) etkilenmektedir; güvenlik duyurusunda yamalı bir pip sürümü belirtilmemiştir. Etkilenen sürümlerle güvenilmeyen örnekleri çıkarmaktan kaçının veya aracı bir kapsayıcıda/ayrıcalıksız bir UID ile yalıtın.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="foremost"></span>En Önemliler

Gizli dosyaları bulmak için kullanılan diğer yaygın araç **foremost**'tur. foremost yapılandırma dosyasını `/etc/foremost.conf` konumunda bulabilirsiniz. Yalnızca belirli dosyaları aramak istiyorsanız, ilgili satırların yorum işaretlerini kaldırın. Hiçbir satırın yorum işaretini kaldırmazsanız foremost, varsayılan olarak yapılandırılmış dosya türlerini arar.

```bash
sudo apt-get install foremost
foremost -v -i file.img -o output
# Discovered files will appear inside the folder "output"
```

### <span class="translation-source-anchor" id="scalpel"></span>**Neşter**

**Scalpel** , **bir dosyanın içine gömülü dosyaları** bulmak ve çıkarmak için kullanılabilecek başka bir araçtır. Bu durumda, çıkarmasını istediğiniz dosya türlerinin yapılandırma dosyasındaki (_/etc/scalpel/scalpel.conf_) yorum işaretlerini kaldırmanız gerekir.

```bash
sudo apt-get install scalpel
scalpel file.img -o output
```

### <span class="translation-source-anchor" id="scalpel3-fragmented-carving"></span>Scalpel3 parçalı oyma

Meta veriyi önceleyen kurtarma ve bitişik bloklarla çalışan oyma araçları bölünmüş dosyaları eksik bıraktığında, **Scalpel3** dosya/blok doğrulayıcıları kullanarak desteklenen biçimleri yeniden birleştirebilir. Bu, yukarıdaki eski `scalpel` komutundan farklı bir kod tabanıdır. Önce, oyma işleminde kullanılan **aynı blok boyutunu** kullanarak gerekli blok eşlemesini oluşturun; biliniyorsa `fsstat` ile dosya sistemi küme boyutunu öğrenin, aksi takdirde bölüm görüntüsünü taramadan önce gerekçelendirilebilir bir değer belirleyin. Yalnızca doğrulanmış bir kopya üzerinde çalıştırın ve çıktıyı ayrı bir birime kaydedin.<sup>[[13]](#references)[[14]](#references)[[15]](#references)</sup>

```bash
git clone https://github.com/nolaforensix/scalpel3-release.git
cd scalpel3-release && ./init_scalpel3.sh && cd src
./crblockmap -q 4096 /evidence/partition.img /analysis/partition.blockmap
./scalpel3 -Y cpu -q 4096 -w -b -o /analysis/scalpel3 \
  /evidence/partition.img /analysis/partition.blockmap
```

`4096` değerini seçilen blok boyutuyla değiştirin. `-w`, doğrulanmış olanların yanı sıra **PROMISING** adaylarını da korur; `-b` ise yeniden oluşturulan düzenleri denetlemeye yardımcı olması için blok vektörleri yazar. PROMISING durumundaki veya tanıdık bir uzantıya sahip bir dosya, kurtarmanın eksiksiz olduğunun kanıtı değildir; kullanmadan önce içeriği doğrulayın.<sup>[[13]](#references)[[14]](#references)</sup> Oyma işleminden önce silinmiş bölümleri veya boşlukları bulmak için [Bölüm listesinde görünmeyen verileri bulma](./#finding-data-outside-listed-partitions) sayfasına bakın.

### Bulk Extractor 2.x   

Bu araç Kali'nin içinde gelir, ancak burada bulabilirsiniz: <https://github.com/simsong/bulk_extractor>

Bulk Extractor, bir kanıt imajını tarayabilir ve **pcap parçalarını**, **izleri (URL'ler, alan adları, IP'ler, MAC'ler, e-postalar)** ve diğer birçok nesneyi **birden fazla tarayıcı kullanarak paralel biçimde** çıkarabilir.

v2.1.1 sürümünde, Autotools derlemesi ve bitişik tüm JPEG'leri çıkarmak için `-S jpeg_carve_mode=2` ayarı belgelenmiştir.<sup>[[2]](#references)</sup>

```bash
# Build from source – v2.1.1 (April 2024) requires C++17
git clone --branch v2.1.1 --recurse-submodules https://github.com/simsong/bulk_extractor.git
cd bulk_extractor
./bootstrap.sh
./configure
make -j"$(nproc)"
sudo make install

# Scan an image and carve contiguous JPEGs
bulk_extractor -o out_folder -S jpeg_carve_mode=2 /evidence/disk.img
```

Birlikte gelen `bulk_diff.py` aracı, bulk_extractor'ın iki çalıştırmasını karşılaştırırken `bulk_extractor_reader.py` rapor ve özellik dosyalarını okur.<sup>[[3]](#references)</sup>

### PhotoRec

<https://www.cgsecurity.org/wiki/TestDisk_Download> içinde bulabilirsiniz.

GUI ve CLI sürümleriyle birlikte gelir. PhotoRec'in aramasını istediğiniz **dosya türlerini** seçebilirsiniz.

![Tüm tarayıcıları çalıştırın, JPEG'leri agresif biçimde çıkarın ve bir bodyfile oluşturun - PhotoRec: GUI ve CLI sürümleriyle birlikte gelir. PhotoRec'in aramasını istediğiniz dosya türlerini seçebilirsiniz](<../../../images/image (242).png>)

### <span class="translation-source-anchor" id="the-sleuth-kit-tsk_recover-metadata-first"></span>The Sleuth Kit `tsk_recover` (önce meta veriler)

Ham imza çıkarma işleminden önce, birimin meta verileri hâlâ çözümlenebiliyorsa dosya sistemini dikkate alan kurtarma yöntemini deneyin. `tsk_recover` varsayılan olarak yalnızca ayrılmamış dosyaları dışa aktarır; `-a` ayrılmış dosyaları, `-e` ise her ikisini de dışa aktarır. Tüm diskin imajı için `mmls` çıktısındaki bölümün **başlangıç sektörünü** `-o` seçeneğine verin (bayta dönüştürmeyin). Girdi zaten bir bölüm imajıysa `-o` seçeneğini kullanmayın.<sup>[[12]](#references)</sup>

```bash
sudo apt install sleuthkit
mmls disk.img                         # Note the partition start sector, e.g. 2048
mkdir recovered-deleted recovered-all
tsk_recover -o 2048 disk.img recovered-deleted/
tsk_recover -e -o 2048 disk.img recovered-all/
```

Bu geçiş, dosya sistemi meta verilerinden elde edilen adları ve yolları koruyabilir; üstbilgi/altbilgi tabanlı çıkarma bunu yapamaz. Meta verileri eksik veya kullanılamaz olan girdiler için sonrasında Foremost, Scalpel veya PhotoRec çalıştırın.<sup>[[12]](#references)</sup>

### <span class="translation-source-anchor" id="ddrescue--ddrescueview-imaging-failing-drives"></span>ddrescue + ddrescueview (arızalı sürücülerin imajını alma)

Fiziksel bir sürücü kararsızsa, en iyi uygulama önce **imajını almaktır** ; çıkarma araçlarını yalnızca imaj üzerinde çalıştırın. GNU projesi olan `ddrescue`, okunamayan sektörlerin kaydını tutarken arızalı diskleri güvenilir biçimde kopyalamaya odaklanır.

```bash
sudo apt install gddrescue ddrescueview   # On Debian-based systems
# First pass – try to get as much data as possible without retries
sudo ddrescue -f -n /dev/sdX suspect.img suspect.log
# Second pass – aggressive, 3 retries on the remaining bad areas
sudo ddrescue -d -r3 /dev/sdX suspect.img suspect.log

# Visualise the status map (green=good, red=bad)
 ddrescueview suspect.log
```

**`--cluster-size`** seçeneği, bir seferde kaç sektör kopyalanacağını belirler; daha küçük değerler yavaş sürücülerde yardımcı olabilir.<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="extundelete--ext4magic-ext-34-undelete"></span>Extundelete / Ext4magic (EXT 3/4 silinen dosyaları kurtarma)

Kaynak dosya sistemi Linux EXT tabanlıysa, yakın zamanda silinen dosyaları **tam kapsamlı çıkarma yapmadan** kurtarabilirsiniz; günlük tabanlı bu araçlar, bağlanmamış bir dosya sisteminde veya salt okunur bir imajda çalışır.<sup>[[8]](#references)[[9]](#references)</sup>

```bash
# Attempt journal-based undelete (metadata must still be present)
extundelete disk.img --restore-all

# Multi-stage recovery from an ext4 image
ext4magic disk.img -M -d ./recovered
```

> **Uyumluluk notu** – ext4magic artık geliştirilmiyor; proje sayfasında güncel dosya sistemlerinin artık bu araçla uyumlu olmadığı uyarısı yer alıyor.<sup>[[10]](#references)</sup>

> 🛈 Dosya sistemi silme işleminden sonra bağlandıysa veri blokları çoktan yeniden kullanılmış olabilir. Bu durumda uygun veri çıkarma (Foremost/Scalpel) yine gereklidir.

### binvis

[koda](https://code.google.com/archive/p/binvis/) ve [web sayfası aracına](https://binvis.io/#/) göz atın.

#### <span class="translation-source-anchor" id="features-of-binvis"></span>BinVis'in özellikleri

- Görsel ve etkileşimli **yapı görüntüleyici**
- Farklı odak noktaları için birden fazla grafik
- Bir örneğin belirli bölümlerine odaklanma
- Örneğin PE veya ELF yürütülebilir dosyalarındaki **dizeleri ve kaynakları görme**
- Dosyalarda kriptanaliz için **örüntüler elde etme**
- Paketleyici veya kodlayıcı algoritmalarını **saptama**
- Steganografiyi örüntülerle **belirleme**
- **Görsel** ikili karşılaştırma

BinVis, kara kutu analizinde bilinmeyen bir hedefi tanımaya başlamak için harika bir **başlangıç noktasıdır** .

Şüpheli bir dosyayı kurtardıktan sonra, gömülü dosyaları veya sona eklenmiş baytları içerik düzeyinde gizlemeden ayırt etmek için [steganografi triyaj iş akışını](../../../stego/workflow/README.md#quick-triage-checklist) izleyin.

## <span class="translation-source-anchor" id="specific-data-carving-tools"></span>Özel Veri Oyma Araçları

### FindAES

AES anahtarlarını, anahtar çizelgelerini arayarak bulur. TrueCrypt ve BitLocker tarafından kullanılanlar gibi 128, 192 ve 256 bit anahtarları bulabilir.

[Buradan](https://sourceforge.net/projects/findaes/) indirin.

### <span class="translation-source-anchor" id="yara-x-triaging-carved-artefacts"></span>YARA-X (oyulmuş yapıtların triyajı)

[YARA-X](https://github.com/VirusTotal/yara-x), 2024'te tanıtılan YARA'nın Rust ile yeniden yazılmış sürümüdür; VirusTotal, bazı düzenli ifade ve karmaşık döngü kurallarının önemli ölçüde daha hızlı çalışabildiğini bildiriyor.<sup>[[5]](#references)</sup> Komut satırı arayüzünün adı `yr`, ve `scan` komutu özyinelemeli taramaları, iş parçacığı sayısını ve meta veri çıktısını destekler.<sup>[[6]](#references)</sup>

```bash
# Scan every carved object produced by bulk_extractor
yr scan --recursive --threads 8 --print-meta rules/index.yar out_folder/
```

## <span class="translation-source-anchor" id="complementary-tools"></span>Tamamlayıcı araçlar

Terminaldeki görüntüleri görmek için [**viu** ](https://github.com/atanunq/viu)kullanabilirsiniz. \
Bir PDF'yi metne dönüştürüp okumak için Linux komut satırı aracı **pdftotext** 'i kullanabilirsiniz.







## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [Autopsy 4.21 sürüm notları](https://github.com/sleuthkit/autopsy/releases/tag/autopsy-4.21.0)
- [2] [bulk_extractor v2.1.1 README dosyası](https://github.com/simsong/bulk_extractor/blob/v2.1.1/README.md)
- [3] [bulk_extractor Python araçları README dosyası](https://raw.githubusercontent.com/simsong/bulk_extractor/v2.1.1/python/README.txt)
- [4] [binwalk'ta yol geçişi (CVE-2022-4510) - GitHub Güvenlik Önerileri Veritabanı](https://github.com/advisories/GHSA-3cm8-v4mc-gppg)
- [5] [YARA öldü, yaşasın YARA-X - VirusTotal Blogu](https://blog.virustotal.com/2024/05/yara-is-dead-long-live-yara-x.html)
- [6] [YARA-X CLI komutları](https://virustotal.github.io/yara-x/docs/cli/commands/)
- [7] [GNU ddrescue kılavuzu](https://www.gnu.org/software/ddrescue/manual/ddrescue_manual.html)
- [8] [extundelete](https://extundelete.sourceforge.net/)
- [9] [ext4magic kılavuzu](https://ext4magic.sourceforge.net/manpage_en.html)
- [10] [ext4magic proje durumu](https://sourceforge.net/projects/ext4magic/)
- [11] [Binwalk v3 README dosyası](https://github.com/ReFirmLabs/binwalk/blob/master/README.md)
- [12] [The Sleuth Kit: tsk_recover kılavuzu](https://sleuthkit.org/sleuthkit/man/tsk_recover.html)
- [13] [Scalpel3 README dosyası](https://github.com/nolaforensix/scalpel3-release/blob/main/README.md)
- [14] [Scalpel3 kılavuzu](https://github.com/nolaforensix/scalpel3-release/blob/main/man/scalpel3.1)
- [15] [Scalpel3 test iş akışı](https://github.com/nolaforensix/scalpel3-release/blob/main/src/TESTS/cmdline.test)
{{#include ../../../banners/hacktricks-training.md}}
