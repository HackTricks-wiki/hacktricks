# <span class="translation-source-anchor" id="partitionsfile-systemscarving"></span>Bölümler/Dosya Sistemleri/Kurtarma

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="partitions"></span>Bölümler

Bir disk birden fazla **bölüm** içerebilir: bunlar fiziksel olarak ayrı depolama alanları değil, mantıksal blok aralıklarıdır. Bölüm başlangıçları ve uzunlukları **mantıksal sektörlerle** ölçülür; her imajın 512 baytlık sektörler kullandığını varsaymayın, çünkü 4096 baytlık mantıksal sektörler de vardır.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="mbr-master-boot-record"></span>MBR (Ana Önyükleme Kaydı)

MBR, ilk mantıksal sektörü (LBA 0) kaplar; 16 baytlık dört bölüm girdisi 446. baytta başlar. Önceki alan önyükleme kodunu içerir ve bir disk imzası da içerebilir.<sup>[[4]](#references)</sup>\
En fazla **4 bölüme** izin verir (bunlardan en fazla **yalnızca 1'i** etkin/**önyüklenebilir** olabilir). Ancak daha fazla bölüme ihtiyacınız varsa **genişletilmiş bölümler** kullanabilirsiniz. 512 baytlık MBR'nin son **iki baytı** önyükleme imzasıdır: **0x55 0xAA**. Yalnızca bir bölüm etkin olarak işaretlenebilir.\
512 baytlık mantıksal sektörlerde, MBR'nin 32 bitlik sektör alanları adreslenebilirliği yaklaşık **2 TiB** (2,2 TB) ile sınırlar.<sup>[[4]](#references)</sup>

![Bölümler - MBR (Ana Önyükleme Kaydı): MBR en fazla 2,2 TB'ye izin verir](<../../../images/image (350).png>)

![Bölümler - MBR (Ana Önyükleme Kaydı): MBR en fazla 2,2 TB'ye izin verir](<../../../images/image (304).png>)

MBR'nin **440 ile 443. baytları** arasında **Windows Disk İmzası** bulunur (Windows kullanılıyorsa). Sabit diskin mantıksal sürücü harfi, Windows Disk İmzası'na bağlıdır. Bu imzanın değiştirilmesi Windows'un önyüklenmesini engelleyebilir (araç: [**Active Disk Editor**](https://www.disk-editor.org/index.html)).

![Bölümler - MBR (Ana Önyükleme Kaydı): MBR'nin 440 ile 443. baytları arasında Windows Disk İmzası bulunur (Windows kullanılıyorsa). Sabit diskin mantıksal sürücü harfi...](<../../../images/image (310).png>)

**Biçim**

| Ofset      | Uzunluk     | Öğe                |
| ----------- | ---------- | ------------------- |
| 0 (0x00)    | 446(0x1BE) | Önyükleme kodu           |
| 446 (0x1BE) | 16 (0x10)  | Birinci Bölüm     |
| 462 (0x1CE) | 16 (0x10)  | İkinci Bölüm    |
| 478 (0x1DE) | 16 (0x10)  | Üçüncü Bölüm     |
| 494 (0x1EE) | 16 (0x10)  | Dördüncü Bölüm    |
| 510 (0x1FE) | 2 (0x2)    | İmza 0x55 0xAA |

**Bölüm Kaydı Biçimi**

| Ofset    | Uzunluk   | Öğe                                                   |
| --------- | -------- | ------------------------------------------------------ |
| 0 (0x00)  | 1 (0x01) | Etkin bayrak (0x80 = önyüklenebilir)                          |
| 1 (0x01)  | 1 (0x01) | Başlangıç kafası                                             |
| 2 (0x02)  | 1 (0x01) | Başlangıç sektörü (0-5 bitleri); silindirin üst bitleri (6-7) |
| 3 (0x03)  | 1 (0x01) | Başlangıç silindirinin en düşük 8 biti                           |
| 4 (0x04)  | 1 (0x01) | Bölüm türü kodu (0x83 = Linux)                     |
| 5 (0x05)  | 1 (0x01) | Bitiş kafası                                               |
| 6 (0x06)  | 1 (0x01) | Bitiş sektörü (0-5 bitleri); silindirin üst bitleri (6-7)   |
| 7 (0x07)  | 1 (0x01) | Bitiş silindirinin en düşük 8 biti                             |
| 8 (0x08)  | 4 (0x04) | Bölümden önceki sektörler (little endian)            |
| 12 (0x0C) | 4 (0x04) | Bölümdeki sektör sayısı                                   |

Tüm diski kapsayan bir MBR imajındaki bölümü incelemek için önce başlangıç LBA’sını ve mantıksal sektör boyutunu belirleyin. `mount`, LBA değil **bayt cinsinden bir ofset** alır; aşağıdaki örnek yalnızca sektör boyutu 512 bayt olan ve bölümü LBA 63’te başlayan bir imaj için geçerlidir. Güvenilmeyen imajlar veya günlük tutan dosya sistemleri için bunun yerine [İmaj Alma ve Bağlama](../image-acquisition-and-mount.md) bölümündeki yalıtılmış, salt okunur iş akışını kullanın.<sup>[[5]](#references)[[11]](#references)</sup>

![Bölümler - MBR (Ana Önyükleme Kaydı): Linux’ta bir MBR’yi bağlamak için önce başlangıç ofsetini bulmanız gerekir (fdisk’i ve p komutunu kullanabilirsiniz)](<../../../images/image (413) (3) (3) (3) (2) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1).png>)

```bash
mmls -b 512 /path/to/image.dd  # Confirm the start LBA from this image
sudo mount -o ro,loop,offset=$((63 * 512)),noatime /path/to/image.dd /media/part/
```

**LBA (Mantıksal blok adresleme)**

**Mantıksal blok adresleme** (**LBA**), bilgisayar depolama aygıtlarında, genellikle sabit disk sürücüleri gibi ikincil depolama sistemlerinde saklanan verilerin **bloklarının konumunu belirtmek** için kullanılan yaygın bir şemadır. LBA, özellikle basit bir doğrusal adresleme şemasıdır; **bloklar tamsayı bir dizinle konumlandırılır**; ilk blok LBA 0, ikincisi LBA 1 olarak adlandırılır ve bu şekilde devam eder.

### <span class="translation-source-anchor" id="gpt-guid-partition-table"></span>GPT (GUID Bölüm Tablosu)

GUID Bölüm Tablosu (GPT), her bölüm için benzersiz bir GUID saklar ve birincil ve yedek meta verileri kullanır. Düzeni MBR’den şu yönleriyle farklıdır:<sup>[[4]](#references)</sup>

- **Konum ve Boyut**: LBA 0, **koruyucu bir MBR** içerir. Birincil GPT başlığı LBA 1’dedir; bölüm girdileri dizisi bunu izler, yedek dizi ve başlık ise diskin sonundadır. GPT 64 bitlik LBA alanları kullanırken MBR bölüm girdileri 32 bitlik LBA alanları kullanır.
- **Bölüm Sınırları**: Yaygın olarak kullanılan 16 KiB’lık bir girdi dizisi **128 baytlık 128 girdi** içerir; ancak girdi sayısı GPT tarafından sabitlenmez, başlıkta kaydedilir. Adreslenebilir boyut mantıksal sektör boyutuna da bağlıdır (512 baytlık sektörlerle yaklaşık **9,4 ZB** ).<sup>[[4]](#references)</sup>
- **Bölüm Adları**: Bölümlere en fazla 36 Unicode karakteriyle ad verme olanağı sunar.

**Veri Dayanıklılığı ve Kurtarma**:

- **Yedeklilik**: MBR’nin aksine GPT, bölümleme ve önyükleme verilerini tek bir konumla sınırlamaz. Bu verileri disk boyunca çoğaltarak veri bütünlüğünü ve dayanıklılığını artırır.
- **Döngüsel Artıklık Denetimi (CRC)**: Başlıkta ve bölüm girdileri dizisinde ayrı ayrı birer CRC32 bulunur. CRC tutarsızlıkları algılar; diski sürekli izlemez veya kendi başına onarmaz. Birincil kopya geçersizse çalışan bir kopyada herhangi bir kurtarma işlemine başlamadan önce son LBA’daki yedek kopyayı doğrulayın.<sup>[[4]](#references)</sup>

**Koruyucu MBR (LBA 0)**:

- GPT, koruyucu bir MBR aracılığıyla geriye dönük uyumluluğu sürdürür. Bu özellik eski MBR alanında bulunur, ancak eski MBR tabanlı yardımcı programların GPT disklerinin üzerine yanlışlıkla yazmasını önlemek ve böylece GPT biçimli disklerde veri bütünlüğünü korumak üzere tasarlanmıştır.

![Koruyucu MBR’yi, birincil bölüm tablosunu ve diskin sonundaki yedek tabloyu gösteren GPT disk düzeni](<../../../images/image (1062).png>)

Kbolino / Scorpiuss · [Wikimedia Commons](https://commons.wikimedia.org/wiki/File:GUID_Partition_Table_Scheme.svg) · [CC BY-SA 2.5](https://creativecommons.org/licenses/by-sa/2.5/) · PNG, 240 × 330 piksel.

**Hibrit MBR (LBA 0 + GPT)**

[Wikipedia’dan](https://en.wikipedia.org/wiki/GUID_Partition_Table).<sup>[[1]](#references)</sup>

EFI yerine **BIOS hizmetleri üzerinden GPT tabanlı önyüklemeyi** destekleyen işletim sistemlerinde, ilk sektör **önyükleyici** kodunun ilk aşamasını depolamak için kullanılmaya devam edebilir; ancak **GPT** **bölümlerini** tanıyacak şekilde **değiştirilmiş** olmalıdır. MBR’deki önyükleyici, sektör boyutunun 512 bayt olduğunu varsaymamalıdır.

**Bölüm tablosu başlığı (LBA 1)**

[Wikipedia’dan](https://en.wikipedia.org/wiki/GUID_Partition_Table).<sup>[[1]](#references)</sup>

Bölüm tablosu başlığı, diskte kullanılabilir blokları tanımlar. Ayrıca bölüm tablosunu oluşturan bölüm girdilerinin sayısını ve boyutunu da tanımlar (tablodaki 80 ve 84 numaralı ofsetler).

| Ofset    | Uzunluk   | İçerik                                                                                                                                                                     |
| --------- | -------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 0 (0x00)  | 8 bayt  | İmza ("EFI PART", 45h 46h 49h 20h 50h 41h 52h 54h veya little-endian makinelerde 0x5452415020494645ULL[ ](https://en.wikipedia.org/wiki/GUID_Partition_Table#cite_note-8)) |
| 8 (0x08)  | 4 bayt  | UEFI 2.8 için Revizyon 1.0 (00h 00h 01h 00h)                                                                                                                                  |
| 12 (0x0C) | 4 bayt  | Little-endian biçiminde başlık boyutu (bayt cinsinden; genellikle 5Ch 00h 00h 00h veya 92 bayt)                                                                                                 |
| 16 (0x10) | 4 bayt  | Başlığın [CRC32](https://en.wikipedia.org/wiki/CRC32) değeri (ofset +0'dan başlık boyutuna kadar), little-endian biçiminde; hesaplama sırasında bu alan sıfırlanır                             |
| 20 (0x14) | 4 bayt  | Ayrılmıştır; sıfır olmalıdır                                                                                                                                                       |
| 24 (0x18) | 8 bayt  | Geçerli LBA (bu başlık kopyasının konumu)                                                                                                                                   |
| 32 (0x20) | 8 bayt  | Yedek LBA (diğer başlık kopyasının konumu)                                                                                                                               |
| 40 (0x28) | 8 bayt  | Bölümler için kullanılabilir ilk LBA (birincil bölüm tablosunun son LBA değeri + 1)                                                                                                       |
| 48 (0x30) | 8 bayt  | Kullanılabilir son LBA (ikincil bölüm tablosunun ilk LBA değeri − 1)                                                                                                                    |
| 56 (0x38) | 16 bayt | Karma endian biçiminde disk GUID'si                                                                                                                                                    |
| 72 (0x48) | 8 bayt  | Bölüm girdileri dizisinin başlangıç LBA'sı (birincil kopyada her zaman 2)                                                                                                     |
| 80 (0x50) | 4 bayt  | Dizideki bölüm girdisi sayısı                                                                                                                                         |
| 84 (0x54) | 4 bayt  | Tek bir bölüm girdisinin boyutu (genellikle 80h veya 128)                                                                                                                        |
| 88 (0x58) | 4 bayt  | Küçük endian biçiminde bölüm girdileri dizisinin CRC32 değeri                                                                                                                            |
| 92 (0x5C) | \*       | Ayrılmış; bloğun geri kalan kısmı sıfır olmalıdır (512 bayt sektör boyutunda 420 bayt; ancak daha büyük sektör boyutlarında daha fazla olabilir)                                      |

**Bölüm girdileri (LBA 2–33)**

| GUID bölüm girdisi biçimi |          |                                                                                                               |
| --------------------------- | -------- | ------------------------------------------------------------------------------------------------------------- |
| Ofset                      | Uzunluk   | İçerik                                                                                                      |
| 0 (0x00)                    | 16 bayt | [Bölüm türü GUID'si](https://en.wikipedia.org/wiki/GUID_Partition_Table#Partition_type_GUIDs) (karma endian) |
| 16 (0x10)                   | 16 bayt | Benzersiz bölüm GUID'si (karma endian)                                                                          |
| 32 (0x20)                   | 8 bayt  | İlk LBA ([little endian](https://en.wikipedia.org/wiki/Little_endian))                                      |
| 40 (0x28)                   | 8 bayt  | Son LBA (dahil, genellikle tek)                                                                             |
| 48 (0x30)                   | 8 bayt  | Öznitelik bayrakları (ör. 60. bit salt okunur olduğunu belirtir)                                                               |
| 56 (0x38)                   | 72 bayt | Bölüm adı (36 [UTF-16](https://en.wikipedia.org/wiki/UTF-16)LE kod birimi)                               |

**Bölüm Türleri**

![MBR (Ana Önyükleme Kaydı) - GPT (GUID Bölüm Tablosu): 56 (0x38) | 72 bayt | Bölüm adı (36 UTF-16LE kod birimi)](<../../../images/image (83).png>)

Daha fazla bölüm türü için [https://en.wikipedia.org/wiki/GUID_Partition_Table](https://en.wikipedia.org/wiki/GUID_Partition_Table).<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="inspecting"></span>İnceleme

Adli inceleme imajını [**ArsenalImageMounter**](https://arsenalrecon.com/downloads/) ile bağladıktan sonra, ilk sektörü Windows aracı [**Active Disk Editor**](https://www.disk-editor.org/index.html) ile inceleyebilirsiniz. Aşağıdaki görüntüde **MBR** , **0. sektör** üzerinde algılandı ve yorumlandı:

![GPT (GUID Bölüm Tablosu) - İnceleme: Adli inceleme imajını ArsenalImageMounter ile bağladıktan sonra, ilk sektörü Windows aracı Active Disk Editor ile inceleyebilirsiniz. ...](<../../../images/image (354).png>)

GPT için, **LBA 1** konumundaki birincil başlıkta _EFI PART_ imzasını arayın; LBA 0 hâlâ koruyucu MBR'yi içerir.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="finding-data-outside-listed-partitions"></span>Listelenen bölümlerin dışındaki verileri bulma

Silinmiş bir bölüm girdisi veya bilerek kullanılmayan bir boşluk, dosya sisteminin geçerli bölüm eşlemesinin dışında kalmasına neden olabilir. **Doğrulanmış bir ham çalışma kopyası** üzerinde ayrılmamış aralıkları listeleyin, ardından aday başlangıç LBA'sını bir dosya sistemi olarak sınayın. `mmls` ve `fsstat`, **sektör ofsetleri** kullanır; her ikisine de gerçek mantıksal sektör boyutunu verin. GPT meta veri sektörlerini gizli bir birim sanmayın.<sup>[[5]](#references)[[6]](#references)</sup>

```bash
mmls -b 512 -A disk.img                # Unallocated ranges: Start and Length
fsstat -b 512 -o 2048 disk.img       # Replace 2048 with a candidate Start LBA
```

`fsstat` boşluğun başlangıcında bir dosya sistemi tanımlayamazsa TestDisk'te **Analyse → Quick Search** seçeneğini, gerekirse ardından **Deeper Search** seçeneğini kullanın. Dosyaları incelemek için adayın üzerinde `P` tuşuna basın; kanıt üzerinde **Write** seçeneğini kullanmayın. GPT imajlarında `sgdisk --verify disk.img`, CRC'leri ve ana/yedek uyumunu denetler; ancak bölümleme yeniden yapıldıktan sonra yedek başlık güncelliğini yitirmiş olabilir, bu nedenle kurtarma işleminden önce aday sınırlarını dosya sistemi yapılarıyla doğrulayın.<sup>[[9]](#references)[[10]](#references)[[4]](#references)</sup>

## <span class="translation-source-anchor" id="file-systems"></span>Dosya sistemleri

### <span class="translation-source-anchor" id="windows-file-systems-list"></span>Windows dosya sistemleri listesi

- **FAT12/16**: MSDOS, WIN95/98/NT/200
- **FAT32**: 95/2000/XP/2003/VISTA/7/8/10
- **ExFAT**: 2008/2012/2016/VISTA/7/8/10
- **NTFS**: XP/2003/2008/2012/VISTA/7/8/10
- **ReFS**: 2012/2016

### FAT

**FAT (Dosya Ayırma Tablosu)** dosya sistemi, birimin başlangıcında bulunan temel bileşeni olan dosya ayırma tablosu etrafında tasarlanmıştır. Bir birimde genellikle **iki FAT kopyası** bulunur; ancak BPB, bir kopyaya da izin verir. FAT12/16’da kök dizin sabit bir bölgede bulunur; FAT32’de ise kök dizin, `BPB_RootClus` ile belirtilen kümede veri alanında saklanır.<sup>[[7]](#references)</sup>

Ayırma birimi bir **kümedir**: `BPB_BytsPerSec × BPB_SecPerClus`; bu değer her zaman 512 bayt olmak zorunda değildir. FAT türü, önyükleme sektöründeki sürüm dizgesine göre değil, veri kümelerinin sayısına göre belirlenir. Küme sayısı sınırları şöyledir:<sup>[[7]](#references)</sup>

- **FAT12**: 4.085’ten az veri kümesi.
- **FAT16**: 4.085–65.524 veri kümesi.
- **FAT32**: en az 65.525 veri kümesi; her 32 bitlik FAT girdisinin yalnızca 28 biti küme numarası için kullanılır.

32 bitlik dosya boyutu alanı, normal bir dosyayı **2³²−1 baytla** (4 GiB’nin biraz altında) sınırlar.<sup>[[7]](#references)</sup>

Kök dizinin temel bileşenleri, özellikle FAT12 ve FAT16’da, şunlardır:

- **Dosya/Klasör Adı** (en fazla 8 karakter)
- **Öznitelikler**
- **Oluşturulma, Değiştirilme ve Son Erişim Tarihleri**
- **FAT Tablosu Adresi** (dosyanın başlangıç kümesini belirtir)
- **Dosya Boyutu**

### EXT

**Ext2** , önyükleme bölümü gibi **günlükleme yapmayan** (**çok değişmeyen bölümler**) bölümler için en yaygın dosya sistemidir. **Ext3/4** **günlükleme yapar** ve genellikle **diğer bölümlerde** kullanılır.

## <span class="translation-source-anchor" id="metadata"></span>**Üst veriler**

Bazı dosyalar üst veri içerir. Bu bilgiler dosyanın içeriği hakkındadır ve dosya türüne bağlı olarak bazen bir analist için ilgi çekici olabilir; örneğin şu bilgileri içerebilir:

- Başlık
- Kullanılan MS Office sürümü
- Yazar
- Oluşturulma ve son değiştirilme tarihleri
- Kamera modeli
- GPS koordinatları
- Görüntü bilgileri

Bir dosyanın meta verilerini almak için [**exiftool**](https://exiftool.org) ve [**Metadiver**](https://www.easymetadata.com/metadiver-2/) gibi araçları kullanabilirsiniz.

## <span class="translation-source-anchor" id="deleted-files-recovery"></span>**Silinen Dosyaları Kurtarma**

### <span class="translation-source-anchor" id="logged-deleted-files"></span>Günlüğe Kaydedilmiş Silinen Dosyalar

Daha önce görüldüğü gibi, dosya “silindikten” sonra bile hâlâ kaydedildiği birkaç yer vardır. Bunun nedeni, dosya sisteminde bir dosyanın silinmesinin genellikle yalnızca dosyayı silinmiş olarak işaretlemesi, verilerin ise değiştirilmemesidir. Ardından dosya kayıtlarını (MFT gibi) inceleyip silinmiş dosyaları bulmak mümkündür.<sup>[[2]](#references)</sup>

Ayrıca işletim sistemi genellikle dosya sistemi değişiklikleri ve yedeklemeler hakkında pek çok bilgiyi kaydeder; bu nedenle dosyayı veya mümkün olduğunca fazla bilgiyi kurtarmak için bunlardan yararlanmayı deneyebilirsiniz.


{{#ref}}
file-data-carving-recovery-tools.md
{{#endref}}

### <span class="translation-source-anchor" id="file-carving"></span>**Dosya Oyma**

**Dosya oyma** , **veri yığınındaki dosyaları bulmaya** çalışan bir tekniktir. Bu tür araçlar üç temel yöntemle çalışır: **dosya türü başlıkları ve sonlandırıcılarına** göre, dosya türlerinin **yapılarına** göre ve doğrudan **içeriğe** göre.

Basit başlık/sonlandırıcı tabanlı oyma, blokların bitişik olduğunu varsayar ve dosya bölünmüşse yalnızca bir parçasını döndürebilir. Bu kesin bir sınır değildir: PhotoRec, parçalanmış bazı JPEG dosyaları için işlemciyi yoğun kullanan **Paranoid → bruteforce** seçeneğine sahiptir; biçim farkındalığına dayalı parça birleştirme ise desteklenen diğer türleri kurtarabilir. Güncel bir parça birleştirme iş akışı için [dosya oyma ve kurtarma araçları](file-data-carving-recovery-tools.md#scalpel3-fragmented-carving) bölümüne bakın.<sup>[[8]](#references)</sup>

Dosya oyma için, aramak istediğiniz dosya türlerini belirterek kullanabileceğiniz çeşitli araçlar vardır.


{{#ref}}
file-data-carving-recovery-tools.md
{{#endref}}

### <span class="translation-source-anchor" id="data-stream-carving"></span>Veri Akışı **O**yması

Veri Akışı Oyma, Dosya Oyma'ya benzer; ancak **tam dosyaları aramak yerine, ilgi çekici bilgi parçalarını** arar.\
Örneğin, kaydedilmiş URL'leri içeren tam bir dosyayı aramak yerine bu teknik URL'leri arar.


{{#ref}}
file-data-carving-recovery-tools.md
{{#endref}}

### <span class="translation-source-anchor" id="secure-deletion"></span>Güvenli Silme

Elbette dosyaları ve bunlarla ilgili günlüklerin bir bölümünü **“güvenli” şekilde silmenin** yolları vardır. Örneğin, bir dosyanın **içeriğinin üzerine** birkaç kez anlamsız veriler yazmak, ardından dosyayla ilgili **günlükleri** **silmek** ve **$MFT** ile **$LOGFILE** kayıtlarından kaldırmak mümkündür; ve **Birim Gölge Kopyalarını kaldırmak** mümkündür.<sup>[[3]](#references)</sup>\
Bu işlemi yaptıktan sonra bile dosyanın varlığının **hâlâ günlüğe kaydedildiği başka yerler** olabileceğini fark edebilirsiniz; bu doğrudur ve bunları bulmak adli bilişim uzmanının işinin bir parçasıdır.



## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [GUID Bölümleme Tablosu - Wikipedia](https://en.wikipedia.org/wiki/GUID_Partition_Table)
- [2] [Silinmiş dosyalara ilişkin kanıtları bulmak için NTFS $I30 (dizin) girdileri nasıl taranır?](https://www.osforensics.com/faqs-and-tutorials/how-to-scan-ntfs-i30-entries-deleted-files.html)
- [3] [Birim Gölge Kopyası Hizmeti (VSS)](https://docs.microsoft.com/en-us/windows-server/storage/file-server/volume-shadow-copy-service)
- [4] [UEFI belirtimi: GPT disk düzeni](https://uefi.org/specs/UEFI/2.9_A/05_GUID_Partition_Table_Format.html)
- [5] [The Sleuth Kit mmls kılavuzu](https://sleuthkit.org/sleuthkit/man/mmls.html)
- [6] [The Sleuth Kit fsstat kılavuzu](https://www.sleuthkit.org/sleuthkit/man/fsstat.html)
- [7] [Microsoft FAT belirtimi](https://academy.cba.mit.edu/classes/networking_communications/SD/FAT.pdf)
- [8] [PhotoRec kurtarma seçenekleri](https://www.cgsecurity.org/testdisk_doc/photorec.html)
- [9] [TestDisk silinmiş bölüm kurtarma](https://www.cgsecurity.org/testdisk_doc/partition_recovery.html)
- [10] [sgdisk kılavuzu](https://manpages.debian.org/trixie/gdisk/sgdisk.8.en.html)
- [11] [mount(8) kılavuzu](https://man7.org/linux/man-pages/man8/mount.8.html)
{{#include ../../../banners/hacktricks-training.md}}
