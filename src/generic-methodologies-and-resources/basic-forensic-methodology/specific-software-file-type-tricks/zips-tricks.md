# <span class="translation-source-anchor" id="zips-tricks"></span>ZIP hileleri

{{#include ../../../banners/hacktricks-training.md}}

**Komut satırı araçları** , **zip dosyalarını** yönetmek için zip dosyalarının teşhis edilmesi, onarılması ve şifrelerinin kırılması açısından vazgeçilmezdir. Önemli araçlardan bazıları şunlardır:<sup>[[1]](#references)</sup>

- **`unzip`**: Bir zip dosyasının neden açılamadığını gösterir.
- **`zipdetails -v`**: Zip dosyası biçim alanlarının ayrıntılı analizini sunar.<sup>[[3]](#references)</sup>
- **`zipinfo`**: Bir zip dosyasının içeriğini dosyaları çıkarmadan listeler.
- **`zip -F input.zip --out output.zip`** ve **`zip -FF input.zip --out output.zip`**: Bozulmuş zip dosyalarını onarmayı dener.
- **[fcrackzip](https://github.com/hyc/fcrackzip)**: ZIP parolalarına yönelik sözlük ve kaba kuvvet saldırıları için bir araçtır; uygulanabilirliği parola arama uzayına bağlıdır.<sup>[[15]](#references)</sup>

[Zip dosyası biçimi belirtimi](https://pkware.cachefly.net/webdocs/casestudies/APPNOTE.TXT), zip dosyalarının yapısı ve standartları hakkında kapsamlı ayrıntılar sunar.<sup>[[4]](#references)</sup>

Geleneksel parola korumalı ZIP dosyalarında, RAR ve 7z'nin desteklediği başlık şifreleme kiplerinin aksine, dosya adları ve boyutları genellikle görünür kalır. ZipCrypto bilinen açık metin saldırısı **dahili şifreleme anahtarlarını** kurtarır; özgün parolayı kurtarması şart değildir. Bu anahtarlar, aynı parolayla şifrelenmiş girdilerin şifresini çözmek için yeterlidir.<sup>[[13]](#references)</sup> Saldırı, akışın **şifreleme öncesindeki** bilinen baytlarını gerektirir: sıkıştırılmadan depolanan bir üye için bunlar özgün dosyanın baytlarıdır; DEFLATE üyesi içinse sıkıştırılmış baytlardır; bu da sıkıştırma çıktısının aynısının yeniden oluşturulmasını gerektirebilir.<sup>[[13]](#references)[[14]](#references)</sup> Uygulamalı bir iş akışı için [Bilinen açık metin ZIP saldırısı](../../../generic-hacking/brute-force.md#known-plaintext-zip-attack) konusuna bakın. Kriptanaliz hakkında arka plan bilgisi için [makaleye](https://math.ucr.edu/~mike/zipattacks.pdf) ve [adım adım açıklamaya](https://www.hackthissite.org/articles/read/793) bakın.<sup>[[11]](#references)[[12]](#references)</sup> Bu ZipCrypto saldırısı, AES ile şifrelenmiş ZIP girdileri için geçerli değildir.<sup>[[13]](#references)</sup>

---

## <span class="translation-source-anchor" id="anti-reversing-tricks-in-apks-using-manipulated-zip-headers"></span>Değiştirilmiş ZIP başlıkları kullanan APK'lerde tersine mühendislik karşıtı hileler

Modern Android kötü amaçlı yazılım yükleyicileri, APK'nin cihazda yüklenebilir kalmasını sağlarken statik araçları (jadx/apktool/unzip) devre dışı bırakmak için bozuk ZIP meta verileri kullanır. En yaygın hileler şunlardır:<sup>[[2]](#references)</sup>

- ZIP Genel Amaçlı Bit Bayrağı'nın (GPBF) 0. bitini ayarlayarak sahte şifreleme oluşturma
- Ayrıştırıcıların kafasını karıştırmak için büyük/özel Ek alanlarını kötüye kullanma
- Gerçek bileşenleri gizlemek için dosya/dizin adı çakışmalarından yararlanma (ör. gerçek `classes.dex` dosyasının yanında `classes.dex/` adlı bir dizin bulunması)

### <span class="translation-source-anchor" id="1-fake-encryption-gpbf-bit-0-set-without-real-crypto"></span>1) Gerçek şifreleme olmadan sahte şifreleme (GPBF 0. biti ayarlı)

Symptoms:
- `jadx-gui` şu tür hatalar verir:
  
  ```
  java.util.zip.ZipException: invalid CEN header (encrypted entry)
  ```
- `unzip`, geçerli bir APK'de `classes*.dex`, `resources.arsc` veya `AndroidManifest.xml` dosyaları şifrelenemeyeceği hâlde temel APK dosyaları için parola ister:
  
  ```bash
  unzip sample.apk
  [sample.apk] classes3.dex password:
    skipping: classes3.dex                          incorrect password
    skipping: AndroidManifest.xml/res/vhpng-xhdpi/mxirm.png  incorrect password
    skipping: resources.arsc/res/domeo/eqmvo.xml            incorrect password
    skipping: classes2.dex                          incorrect password
  ```

zipdetails ile tespit:

```bash
zipdetails -v sample.apk | less
```

Yerel ve merkezi başlıklardaki Genel Amaçlı Bit Bayrağına bakın. Şüphe uyandıran bir değer, temel girdilerde bile 0. bitin (Şifreleme) ayarlı olmasıdır:

```
Extract Zip Spec      2D '4.5'
General Purpose Flag  0A09
  [Bit 0]   1 'Encryption'
  [Bits 1-2] 1 'Maximum Compression'
  [Bit 3]   1 'Streamed'
  [Bit 11]  1 'Language Encoding'
```

Sezgisel kural: Bir APK cihaza yüklenip çalışıyor ancak temel girdiler araçlarda "şifrelenmiş" görünüyorsa GPBF üzerinde oynanmıştır.

Düzeltmek için hem Yerel Dosya Başlıkları'ndaki (LFH) hem de Merkezi Dizin (CD) girdilerindeki GPBF bit 0'ı temizleyin. Minimal bayt düzelticisi:

<details>
<summary>Minimal GPBF bit temizleme düzelticisi</summary>

```python
# gpbf_clear.py – clear encryption bit (bit 0) in ZIP local+central headers
import struct, sys

SIG_LFH = b"\x50\x4b\x03\x04"  # Local File Header
SIG_CDH = b"\x50\x4b\x01\x02"  # Central Directory Header

def patch_flags(buf: bytes, sig: bytes, flag_off: int):
    out = bytearray(buf)
    i = 0
    patched = 0
    while True:
        i = out.find(sig, i)
        if i == -1:
            break
        flags, = struct.unpack_from('<H', out, i + flag_off)
        if flags & 1:  # encryption bit set
            struct.pack_into('<H', out, i + flag_off, flags & 0xFFFE)
            patched += 1
        i += 4  # move past signature to continue search
    return bytes(out), patched

if __name__ == '__main__':
    inp, outp = sys.argv[1], sys.argv[2]
    data = open(inp, 'rb').read()
    data, p_lfh = patch_flags(data, SIG_LFH, 6)  # LFH flag at +6
    data, p_cdh = patch_flags(data, SIG_CDH, 8)  # CDH flag at +8
    open(outp, 'wb').write(data)
    print(f'Patched: LFH={p_lfh}, CDH={p_cdh}')
```

</details>

Usage:

```bash
python3 gpbf_clear.py obfuscated.apk normalized.apk
zipdetails -v normalized.apk | grep -A2 "General Purpose Flag"
```

Yalnızca bit 0 değişmelidir: örneğin `0A09`, `0A08` olur; `0000` olmaz. Bu minimal düzeltici, ham baytlarda başlık imzalarını tarar; bu nedenle dosya verilerinin içindeki imzaya benzeyen baytlar yanlış eşleşmelere yol açabilir. Bir kopya üzerinde çalışın ve çıktıyı kullanmadan önce oluşan girdi listesini ve başlıkları doğrulayın.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="2-largecustom-extra-fields-to-break-parsers"></span>2) Ayrıştırıcıları bozmak için büyük/özel Extra alanları

Saldırganlar, ayrıştırıcıları şaşırtmak için başlıklara aşırı büyük Extra alanları ve alışılmadık kimlikler ekler. Gerçek saldırılarda, bu alanlara gömülmüş özel işaretleyicilerle (ör. `JADXBLOCK` gibi dizelerle) karşılaşabilirsiniz.

Inspection:

```bash
zipdetails -v sample.apk | sed -n '/Extra ID/,+4p' | head -n 50
```

Gözlemlenen örnekler: büyük yükler taşıyan, `0xCAFE` ("Java Executable") veya `0x414A` ("JA:") gibi bilinmeyen kimlikler.<sup>[[2]](#references)</sup>

DFIR sezgisel kuralları:
- Temel girdilerde (`classes*.dex`, `AndroidManifest.xml`, `resources.arsc`) Extra alanları olağandışı derecede büyükse uyarı verin.
- Bu girdilerdeki bilinmeyen Extra kimliklerini şüpheli kabul edin.

Pratik önlem: Arşivi yeniden oluşturmak (ör. çıkarılan dosyaları yeniden ZIP'lemek) kötü amaçlı Extra alanlarını temizler. Araçlar sahte şifreleme nedeniyle dosyaları çıkaramıyorsa önce yukarıda anlatıldığı gibi GPBF bit 0'ı temizleyin, ardından yeniden paketleyin:

```bash
mkdir /tmp/apk
unzip -qq normalized.apk -d /tmp/apk
(cd /tmp/apk && zip -qr ../clean.apk .)
```

### <span class="translation-source-anchor" id="3-filedirectory-name-collisions-hiding-real-artifacts"></span>3) Dosya/dizin adı çakışmaları (gerçek öğeleri gizleme)

Bir ZIP hem `X` adlı bir dosya hem de `X/` adlı bir dizin içerebilir. Bazı çıkarıcılar ve decompiler'lar karışıklık yaşayabilir; dizin girdisi gerçek dosyanın üzerine yazabilir veya onu gizleyebilir. Bunun `classes.dex` gibi temel APK adlarıyla çakışan girdilerde görüldüğü gözlemlenmiştir.

Ön inceleme ve güvenli çıkarma:

```bash
# List potential collisions (names that differ only by trailing slash)
zipinfo -1 sample.apk | awk '{n=$0; sub(/\/$/,"",n); print n}' | sort | uniq -d

# Extract while preserving the real files by renaming on conflict
unzip normalized.apk -d outdir
# When prompted:
# replace outdir/classes.dex? [y]es/[n]o/[A]ll/[N]one/[r]ename: r
# new name: unk_classes.dex
```

Düzeltme sonrası programatik tespit:

```python
from zipfile import ZipFile
from collections import defaultdict

with ZipFile('normalized.apk') as z:
    names = z.namelist()

collisions = defaultdict(list)
for n in names:
    base = n[:-1] if n.endswith('/') else n
    collisions[base].append(n)

for base, variants in collisions.items():
    if len(variants) > 1:
        print('COLLISION', base, '->', variants)
```

Mavi ekipler için tespit fikirleri:
- Yerel başlıklarında şifreleme işaretli olduğu (GPBF bit 0 = 1) hâlde yüklenen/çalışan APK'ları işaretleyin.
- Temel girdilerdeki büyük/bilinmeyen Extra alanlarını işaretleyin (`JADXBLOCK` gibi işaretleyicileri arayın).
- Özellikle `AndroidManifest.xml`, `resources.arsc` ve `classes*.dex` için yol çakışmalarını (`X` ve `X/`) işaretleyin.

---

## <span class="translation-source-anchor" id="other-malicious-zip-tricks-20242026"></span>Diğer kötü amaçlı ZIP hileleri (2024–2026)

### <span class="translation-source-anchor" id="concatenated-central-directories-multi-eocd-evasion"></span>Birleştirilmiş merkezi dizinler (çoklu EOCD ile kaçınma)

2024'teki bir kimlik avı kampanyasında saldırganlar, aslında **birleştirilmiş iki ZIP dosyasından** oluşan tek bir veri bloğu gönderdi. Her birinin kendi Merkezi Dizin Sonu (EOCD) kaydı ve merkezi dizini vardı. Farklı çıkarıcılar farklı dizinleri ayrıştırdı (7-Zip ilkini, WinRAR ise sonuncusunu okudu); bu da saldırganların yalnızca bazı araçların gösterdiği yükleri gizlemesine olanak tanıdı. Yalnızca tek bir dizini inceleyen tarayıcılar, arşivin diğer kısmını gözden kaçırabilir.<sup>[[5]](#references)[[6]](#references)</sup>

**İlk inceleme komutları**

```bash
# Count EOCD signatures
binwalk -R "PK\x05\x06" suspect.zip
# Show EOCD records and their central-directory offsets
zipdetails --scan -v suspect.zip | grep -ni -A2 "end central"
```

Birden fazla EOCD görünüyorsa veya "yükten sonra veri" uyarıları varsa, ikili veriyi bölüp her parçayı inceleyin:

```bash
# Recover the second archive from its first local-file-header offset.
binwalk -R "PK\x03\x04" suspect.zip
# Adjust OFF to the second archive's local-header offset from that output.
OFF=123456
dd if=suspect.zip bs=1 skip="$OFF" of=tail.zip
7z l tail.zip   # list hidden content
```

### <span class="translation-source-anchor" id="quoted-overlap--overlapping-entry-bombs-non-recursive"></span>Tırnaklı örtüşme / örtüşen girdi bombaları (özyinelemeli olmayan)

Tırnaklı örtüşme ZIP bombaları, küçük bir **çekirdek** (yüksek oranda sıkıştırılmış bir DEFLATE bloğu) oluşturur ve bunu örtüşen girdiler arasında yeniden kullanır. Tam örtüşme varyantlarında birden çok merkezi dizin girdisi tek bir yerel başlığa işaret ederken, tırnaklı örtüşme varyantlarında yerel başlıklar DEFLATE akışlarının içine alınır; yayımlanan yöntem, iç içe arşivler kullanmadan 28M:1'in üzerinde sıkıştırma oranına ulaşır.<sup>[[7]](#references)</sup>

**Hızlı tespit (yinelenen LFH ofsetleri)**

```python
# detect full-overlap variants by identical relative offsets
import struct, sys
buf=open(sys.argv[1],'rb').read()
off=0; seen=set()
while True:
    i = buf.find(b'PK\x01\x02', off)
    if i<0: break
    rel = struct.unpack_from('<I', buf, i+42)[0]
    if rel in seen:
        print('OVERLAP at offset', rel)
        break
    seen.add(rel); off = i+4
```

**İşleme**
- Deneme amaçlı bir tarama yapın: `zipdetails -v file.zip | grep -n "Local Header Offset"` ve başvurulan yerel başlık ofsetleriyle sıkıştırılmış veri aralıklarını karşılaştırın; yinelenen ofsetler tam örtüşme varyantlarına işaret eder.<sup>[[7]](#references)[[8]](#references)</sup>
- Ayrıştırıcı kullanarak, çıkarmadan önce kabul edilen toplam açılmış boyuta ve girdi sayısına sınır koyun; `zipinfo -t file.zip` toplamları bildirir, ancak bir güvenlik sınırı uygulamaz.<sup>[[8]](#references)</sup>
- Çıkarma yapmanız gerekiyorsa, bunu CPU ve disk sınırları olan bir cgroup/VM içinde gerçekleştirin (sınırsız açmanın yol açabileceği çökmeleri önleyin).<sup>[[8]](#references)</sup>

---

### <span class="translation-source-anchor" id="local-header-vs-central-directory-parser-confusion"></span>Yerel başlık ile merkezi dizin ayrıştırıcıları arasındaki uyuşmazlık

Yakın tarihli farklılaştırmalı ayrıştırıcı araştırmaları, ZIP belirsizliklerinin modern araç zincirlerinde hâlâ istismar edilebildiğini gösterdi. Temel fikir basittir: Bazı yazılımlar **Yerel Dosya Başlığına (LFH)** , diğerleri ise **Merkezi Dizine (CD)** güvenir; bu nedenle tek bir arşiv farklı araçlara farklı dosya adları, yollar, yorumlar, ofsetler veya girdi kümeleri sunabilir.<sup>[[9]](#references)</sup>

Pratik saldırı amaçlı kullanımlar:
- Yükleme filtresine, antivirüs ön taramasına veya paket doğrulayıcıya CD'de zararsız bir dosya gösterirken, çıkarıcının farklı bir LFH adı/yolu kullanmasını sağlayın.
- Farklı ayrıştırıcıların farklı dosya ağaçları oluşturmasını sağlamak için yinelenen adlardan, yalnızca tek bir yapıda bulunan girdilerden veya belirsiz Unicode yol meta verilerinden (örneğin Info-ZIP Unicode Path Extra Field `0x7075`) yararlanın.
- Bunu yol geçişiyle birleştirerek, "zararsız" görünen bir arşiv görünümünü çıkarma sırasında dosya yazma olanağına dönüştürün. Çıkarma tarafı için bkz. [Arşiv Çıkarma Yol Geçişi](../../../generic-hacking/archive-extraction-path-traversal.md).

DFIR ilk incelemesi:

```python
# compare Central Directory names against the referenced Local File Header names
import struct, sys
b = open(sys.argv[1], 'rb').read()
lfh = {}
i = 0
while (i := b.find(b'PK\x03\x04', i)) != -1:
    n, e = struct.unpack_from('<HH', b, i + 26)
    lfh[i] = b[i + 30:i + 30 + n].decode('utf-8', 'replace')
    i += 4
i = 0
while (i := b.find(b'PK\x01\x02', i)) != -1:
    n = struct.unpack_from('<H', b, i + 28)[0]
    off = struct.unpack_from('<I', b, i + 42)[0]
    cd = b[i + 46:i + 46 + n].decode('utf-8', 'replace')
    if off in lfh and cd != lfh[off]:
        print(f'NAME_MISMATCH off={off} cd={cd!r} lfh={lfh[off]!r}')
    i += 4
```

Bunu şunlarla tamamlayın:

```bash
zipdetails -v suspect.zip | less
zipinfo -v suspect.zip | grep -E "file name|offset|comment"
```

Heuristics:
- Güvenlik açısından hassas veri alımlarında, LFH/CD adları uyuşmayan, yinelenen dosya adları içeren, birden fazla EOCD kaydı bulunan veya son EOCD'den sonra fazladan baytlar içeren arşivleri reddedin ya da yalıtın.<sup>[[9]](#references)[[10]](#references)</sup>
- Farklı araçlar çıkarılan dosya ağacı konusunda anlaşamıyorsa, olağandışı Unicode yol ek alanları kullanan veya tutarsız yorumlar içeren ZIP dosyalarını şüpheli kabul edin.<sup>[[4]](#references)[[9]](#references)</sup>
- Özgün baytları korumaktan çok analiz önemliyse, korumalı alanda çıkarma işleminden sonra arşivi katı bir ayrıştırıcıyla yeniden paketleyin ve ortaya çıkan dosya listesini özgün meta verilerle karşılaştırın.

Bu konu paket ekosistemlerinin ötesinde de önem taşır: Aynı belirsizlik sınıfı, arşivi başka bir çıkarıcı işlemeden önce ZIP içeriğine "göz atan" e-posta ağ geçitlerinden, statik tarayıcılardan ve özel veri alım işlem hatlarından yükleri gizleyebilir.<sup>[[9]](#references)</sup>

---





## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [CTF Adli Bilişim Saha Rehberi (Mike'ın Blogu, CTF kategorisi)](https://michael-myers.github.io/blog/categories/ctf/)
- [2] [GodFather – Bölüm 1 – Çok aşamalı bir dropper (APK ZIP tersine mühendislik önleme)](https://shindan.io/blog/godfather-part-1-a-multistage-dropper)
- [3] [zipdetails (IO::Compress betiği)](https://metacpan.org/dist/IO-Compress/view/bin/zipdetails)
- [4] [ZIP Dosya Biçimi Belirtimi (PKWARE APPNOTE.TXT)](https://pkware.cachefly.net/webdocs/casestudies/APPNOTE.TXT)
- [5] [Algılanmadan Kötü Amaçlı Yazılım Gizlemek İçin Kullanılan ZIP Arşivlerinin Esnek Yapısı (Perception Point)](https://perception-point.io/news/flexible-structure-of-zip-archives-exploited-to-hide-malware-undetected/)
- [6] [Bilgisayar korsanları yeni ZIP dosyası saldırısında kötü amaçlı yazılımı gizliyor — birleştirilmiş ZIP merkez dizinleri](https://www.tomshardware.com/tech-industry/cyber-security/hackers-bury-malware-in-new-zip-file-attack-combining-multiple-zips-into-one-bypasses-antivirus-protections)
- [7] [Daha iyi bir zip bombası (David Fifield, USENIX WOOT 2019)](https://www.usenix.org/system/files/woot19-paper_fifield_0.pdf)
- [8] [Zip bombalarını anlama: örtüşen/alınan örtüşme çekirdeği oluşturma](https://ubos.tech/news/understanding-zip-bombs-construction-risks-and-mitigation-2/)
- [9] [Benim ZIP'im senin ZIP'in değil: ZIP ayrıştırıcıları arasındaki anlamsal boşlukları belirleme ve bunlardan yararlanma (USENIX Security 2025)](https://www.usenix.org/conference/usenixsecurity25/presentation/you)
- [10] [Python paket yükleyicilerine yönelik ZIP ayrıştırıcı karmaşası saldırılarını önleme](https://blog.pypi.org/posts/2025-08-07-wheel-archive-confusion-attacks/)
- [11] [Bilinen Açık Metin Gereksinimi Azaltılmış ZIP Saldırıları (Michael Stay, AccessData Corporation)](https://math.ucr.edu/~mike/zipattacks.pdf)
- [12] [Hack This Site: Gerçekçi Web Görevi, Seviye 15 (bilinen açık metin ZIP saldırısı)](https://www.hackthissite.org/articles/read/793)
- [13] [bkcrack kullanımı](https://github.com/kimci86/bkcrack/blob/master/readme.md)
- [14] [bkcrack bilinen açık metin öğreticisi](https://github.com/kimci86/bkcrack/blob/master/example/tutorial.md)
- [15] [fcrackzip deposu](https://github.com/hyc/fcrackzip)
{{#include ../../../banners/hacktricks-training.md}}
