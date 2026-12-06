# <span class="translation-source-anchor" id="stego-workflow"></span>Stego İş Akışı

{{#include ../../banners/hacktricks-training.md}}

Çoğu stego sorunu, rastgele araçlar denemek yerine sistematik bir ön incelemeyle daha hızlı çözülür.

## <span class="translation-source-anchor" id="core-flow"></span>Temel akış

### <span class="translation-source-anchor" id="quick-triage-checklist"></span>Hızlı ön inceleme kontrol listesi

Amaç, iki soruyu verimli biçimde yanıtlamaktır:

1. Gerçek kapsayıcı/biçim nedir?
2. Yük; meta verilerde, dosyanın sonuna eklenmiş baytlarda, gömülü dosyalarda mı yoksa içerik düzeyinde stego tekniğiyle mi saklı?

#### <span class="translation-source-anchor" id="1-identify-the-container"></span>1) Kapsayıcıyı belirleyin

```bash
file target
ls -lah target
```

`file` komutu ile dosya uzantısı uyuşmuyorsa uzantıya güvenmek yerine imzayı inceleyin. `file` komutu da sezgiseldir ve bozuk ya da poliglot girdilerle yanıltılabilir. Uygun olduğunda yaygın biçimleri kapsayıcı olarak değerlendirin (örneğin, OOXML belgeleri ZIP paketleridir).<sup>[[2]](#references)</sup>

#### <span class="translation-source-anchor" id="2-look-for-metadata-and-obvious-strings"></span>2) Meta verileri ve belirgin dizeleri arayın

```bash
exiftool target
strings -n 6 target | head
strings -n 6 target | tail
```

Birden fazla kodlamayı deneyin:

```bash
strings -e l -n 6 target | head
strings -e b -n 6 target | head
```

#### <span class="translation-source-anchor" id="3-check-for-appended-data--embedded-files"></span>3) Dosyanın sonuna eklenmiş verileri / gömülü dosyaları kontrol edin

```bash
binwalk target
binwalk -e target
```

Çıkarma başarısız olur ancak imzalar bulunursa ofsetleri `dd` ile elle ayıklayın ve ayıklanan bölge üzerinde `file` komutunu yeniden çalıştırın.

Başlangıç noktası kurtarılmış bir dosya değil de bir disk imajıysa, önce aday dosyaları kurtarmak için [adli dosya ayıklama ve kurtarma araçlarını](../../generic-methodologies-and-resources/basic-forensic-methodology/partitions-file-systems-carving/file-data-carving-recovery-tools.md) kullanın; ardından bu iş akışını her dosya üzerinde sürdürün.

#### <span class="translation-source-anchor" id="4-if-image"></span>4) Görsel söz konusuysa

- Anormallikleri inceleyin: `magick identify -verbose file`
- PNG/BMP ise bit düzlemlerini/LSB'yi listeleyin: `zsteg -a file.png`
- PNG yapısını doğrulayın: `pngcheck -v file.png`
- İçerik kanal/düzlem dönüşümleriyle ortaya çıkabilecekse görsel filtreler kullanın (Stegsolve / StegoVeritas).

#### <span class="translation-source-anchor" id="5-if-audio"></span>5) Ses söz konusuysa

- Önce spektrogramı inceleyin (Sonic Visualiser).
- Akışların kodunu çözün/akışları inceleyin: `ffmpeg -v info -i file -f null -`
- Ses yapılandırılmış tonlara benziyorsa DTMF kod çözümünü deneyin.

### <span class="translation-source-anchor" id="bread-and-butter-tools"></span>Temel araçlar

Bunlar, sık karşılaşılan kapsayıcı düzeyindeki durumları yakalar: meta veri yükleri, sona eklenmiş baytlar ve uzantısıyla gizlenmiş gömülü dosyalar.<sup>[[1]](#references)[[3]](#references)</sup>

#### Binwalk

```bash
binwalk file
binwalk -e file
binwalk --dd '.*' file
```

Depo: https://github.com/ReFirmLabs/binwalk

#### Foremost

```bash
foremost -i file
```

Proje deposu: `korczis/foremost`.<sup>[[4]](#references)</sup>

#### Exiftool / Exiv2

```bash
exiftool file
exiv2 file
```

#### file / strings

```bash
file file
strings -n 6 file
```

#### cmp

```bash
cmp original.jpg stego.jpg -b -l
```

### <span class="translation-source-anchor" id="containers-appended-data-and-polyglot-tricks"></span>Kapsayıcılar, sona eklenmiş veriler ve poliglot numaraları

Birçok steganografi bulmacasında, geçerli bir dosyanın sonuna eklenmiş fazladan baytlar veya uzantısıyla gizlenmiş gömülü arşivler bulunur.

#### <span class="translation-source-anchor" id="appended-payloads"></span>Sona eklenmiş yükler

Birçok biçim, sondaki baytları yok sayar. Bir ZIP/PDF/betik, bir görüntü/ses kapsayıcısına eklenebilir.

Hızlı kontroller:

```bash
binwalk file
tail -c 200 file | xxd
```

Ofseti biliyorsanız `dd` ile ayıklayın:

```bash
dd if=file of=carved.bin bs=1 skip=<offset>
file carved.bin
```

#### <span class="translation-source-anchor" id="magic-bytes"></span>Sihirli baytlar

`file` kararsız kaldığında, `xxd` ile sihirli baytları arayın ve bilinen imzalarla karşılaştırın:

```bash
xxd -g 1 -l 32 file
```

#### <span class="translation-source-anchor" id="zip-in-disguise"></span>Kılık değiştirmiş ZIP

Uzantısı ZIP olduğunu belirtmese bile `7z` ve `unzip` komutlarını deneyin:

```bash
7z l file
unzip -l file
```

### <span class="translation-source-anchor" id="near-stego-oddities"></span>Steganografi benzeri tuhaflıklar

Steganografiyle birlikte sıkça karşılaşılan kalıplar için hızlı bağlantılar (ikili veriden QR kodu, Braille vb.).

#### <span class="translation-source-anchor" id="qr-codes-from-binary"></span>İkili veriden QR kodları

Bir veri bloğunun uzunluğu tam kareyse görüntü/QR için ham piksel verisi olabilir.

```python
import math
math.isqrt(2500)  # 50
```

İkili veriden görüntü oluşturmaya yardımcı araç:

- dCode ikili görüntü yardımcısı.<sup>[[5]](#references)</sup>

#### Braille

- Branah Braille çevirmeni.<sup>[[6]](#references)</sup>

Daha kapsamlı steganografi araç koleksiyonları ve tekniğe özel kaynaklar için stego-toolkit paketine ve 0xRick'in seçtiği listeye bakın.<sup>[[1]](#references)[[7]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [DominicBreuker/stego-toolkit - En popüler steganografi araçlarını bir araya getiren Docker imajı](https://github.com/DominicBreuker/stego-toolkit)
- [2] [Daston ve diğerleri — ECMA-376 Açık Paketleme Kuralları](https://ecma-international.org/publications-and-standards/standards/ecma-376/)
- [3] [ReFirmLabs/binwalk](https://github.com/ReFirmLabs/binwalk)
- [4] [korczis/foremost](https://github.com/korczis/foremost)
- [5] [dCode — İkili Görüntü](https://www.dcode.fr/binary-image)
- [6] [Branah — Braille Çevirmeni](https://www.branah.com/braille-translator)
- [7] [0xRick - Steganografi Kaynakları](https://0xrick.github.io/lists/stego/)

{{#include ../../banners/hacktricks-training.md}}
