# <span class="translation-source-anchor" id="synology-patspk-encrypted-archive-decryption"></span>Synology PAT/SPK Şifreli Arşivlerinin Şifresini Çözme

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>Genel Bakış

Bazı Synology cihazları (DSM/BSM NAS, BeeStation, …) firmware’lerini ve uygulama paketlerini **şifreli PAT / SPK arşivleri** olarak dağıtır. Bu arşivler, resmi çıkarma kütüphanelerinin içine gömülü sabit kodlanmış anahtarlar sayesinde, yalnızca herkese açık indirme dosyaları kullanılarak *çevrimdışı* şifreleri çözülerek açılabilir.

Bu sayfa, şifreli biçimin nasıl çalıştığını ve her paketin içindeki açık metin **TAR** dosyasının nasıl tamamen kurtarılacağını adım adım açıklar. Prosedür, Synacktiv’in Pwn2Own Ireland 2024 sırasında yaptığı araştırmaya dayanır ve açık kaynaklı [`synodecrypt`](https://github.com/synacktiv/synodecrypt) aracında uygulanmıştır.<sup>[[1]](#references)</sup><sup>[[2]](#references)</sup>

> ⚠️  Biçim, hem `*.pat` (sistem güncellemesi) hem de `*.spk` (uygulama) arşivleri için tamamen aynıdır – bunlar yalnızca seçilen sabit kodlanmış anahtar çiftinde farklılık gösterir.

---

## <span class="translation-source-anchor" id="1-grab-the-archive"></span>1. Arşivi edinin

Firmware/uygulama güncellemesi normalde Synology’nin herkese açık portalından indirilebilir:

```bash
$ wget https://archive.synology.com/download/Os/BSM/BSM_BST150-4T_65374.pat
```

## <span class="translation-source-anchor" id="2-pat-yapısını-dump-et-isteğe-bağlı"></span><span class="translation-source-anchor" id="2-dump-the-pat-structure-optional"></span>2. PAT yapısını dökme (isteğe bağlı)

`*.pat` kalıpları, birkaç dosya (önyükleyici, çekirdek, kök dosya sistemi, paketler…) içeren bir **cpio paketi**dir. Ücretsiz [`patology`](https://github.com/sud0woodo/patology) aracı, bu kapsayıcıyı incelemek için kullanışlıdır:<sup>[[3]](#references)</sup>

```bash
$ python3 patology.py --dump -i BSM_BST150-4T_65374.pat
[…]
$ ls
DiskCompatibilityDB.tar  hda1.tgz  rd.bin  packages/  …
```

`*.spk` dosyaları için doğrudan 3. adıma geçebilirsiniz.

## <span class="translation-source-anchor" id="3-synology-extraction-kütüphanelerini-çıkarma"></span><span class="translation-source-anchor" id="3-extract-the-synology-extraction-libraries"></span>3. Synology çıkarma kitaplıklarını çıkarın

Asıl şifre çözme mantığı şurada bulunur:

* `/usr/syno/sbin/synoarchive`               → ana CLI sarmalayıcısı
* `/usr/lib/libsynopkg.so.1`                 → DSM kullanıcı arayüzünden sarmalayıcıyı çağırır
* `libsynocodesign.so`                       → **kriptografik uygulamayı içerir**

Her iki ikili dosya da sistem kök dosya sisteminde (`hda1.tgz`) **ve** sıkıştırılmış init-rd'de (`rd.bin`) bulunur. Yalnızca PAT dosyanız varsa, bunları şu şekilde alabilirsiniz:

```bash
# rd.bin is LZMA-compressed CPIO
$ lzcat rd.bin | cpio -id 2>/dev/null
$ file usr/lib/libsynocodesign.so
usr/lib/libsynocodesign.so: ELF 64-bit LSB shared object, ARM aarch64, …
```

## <span class="translation-source-anchor" id="4-hard-coded-anahtarları-kurtarma-get_keys"></span><span class="translation-source-anchor" id="4-recover-the-hard-coded-keys-get_keys"></span>4. Sabit kodlanmış anahtarları kurtarın (`get_keys`)

`libsynocodesign.so` içinde `get_keys(int keytype)` işlevi, istenen arşiv ailesi için iki adet 128 bitlik global değişkeni basitçe döndürür:<sup>[[1]](#references)</sup>

```c
case 0:            // PAT (system)
case 10:
case 11:
  signature_key = qword_23A40;
  master_key    = qword_23A68;
  break;

case 3:            // SPK (applications)
  signature_key = qword_23AE0;
  master_key    = qword_23B08;
  break;
```

* **signature_key** → Arşiv başlığını doğrulamak için kullanılan Ed25519 genel anahtarı.
* **master_key**    → Arşive özgü şifreleme anahtarını türetmek için kullanılan kök anahtar.

Bu iki sabiti her DSM ana sürümü için yalnızca bir kez dökmeniz yeterlidir.

## <span class="translation-source-anchor" id="5-header-yapısı-ve-signature-verification"></span><span class="translation-source-anchor" id="5-header-structure--signature-verification"></span>5. Başlık yapısı ve imza doğrulama

`synoarchive_open()` → `support_format_synoarchive()` → `archive_read_support_format_synoarchive()` aşağıdakileri gerçekleştirir:<sup>[[1]](#references)</sup>

1. Sihirli değeri (3 bayt) `0xBFBAAD` **veya** `0xADBEEF` olarak oku.
2. Little-endian 32 bitlik `header_len` değerini oku.
3. `header_len` bayt + sonraki **0x40 baytlık Ed25519 imzasını** oku.
4. `crypto_sign_verify_detached()` başarılı olana kadar gömülü tüm genel anahtarları sırayla dene.
5. Başlığı **MessagePack** ile çözerek şunları elde et:

```python
[
  data: bytes,
  entries: [ [size: int, sha256: bytes], … ],
  archive_description: bytes,
  serial_number: [bytes],
  not_valid_before: int
]
```

`entries` daha sonra libarchive'ın her dosyayı şifresi çözülürken bütünlük denetiminden geçirmesini sağlar.

## <span class="translation-source-anchor" id="6-derive-the-per-archive-sub-key"></span>6. Arşiv başına alt anahtarı türetme

MessagePack başlığında bulunan `data` blob'undan:

* `subkey_id`  = 0x10 konumundaki little-endian `uint64`
* `ctx`        = 0x18 konumundaki 7 bayt

32 baytlık **akış anahtarı**, libsodium kullanılarak elde edilir:

```c
crypto_kdf_derive_from_key(kdf_subkey, 32, subkey_id, ctx, master_key);
```

## <span class="translation-source-anchor" id="7-synologynin-özel-libarchive-backendi"></span><span class="translation-source-anchor" id="7-synologys-custom-libarchive-backend"></span>7. Synology’nin özel **libarchive** arka ucu

Synology, magic değeri `0xADBEEF` olduğunda sahte bir "tar" biçimi kaydeden yamalanmış bir libarchive sürümünü pakete dahil eder:<sup>[[1]](#references)</sup>

```c
register_format(
   "tar", spk_bid, spk_options,
   spk_read_header, spk_read_data, spk_read_data_skip,
   NULL, spk_cleanup, NULL, NULL);
```

### spk_read_header()

```
- Read 0x200 bytes
- nonce  = buf[0:0x18]
- cipher = buf[0x18:0x18+0x193]
- crypto_secretstream_xchacha20poly1305_init_pull(state, nonce, kdf_subkey)
- crypto_secretstream_xchacha20poly1305_pull(state, tar_hdr, …, cipher, 0x193)
```

Şifresi çözülmüş `tar_hdr`, **klasik bir POSIX TAR başlığıdır**.

### spk_read_data()

```
while (remaining > 0):
    chunk_len = min(0x400000, remaining) + 0x11   # +tag
    buf   = archive_read_ahead(chunk_len)
    crypto_secretstream_xchacha20poly1305_pull(state, out, …, buf, chunk_len)
    remaining -= chunk_len - 0x11
```

Her **0x18 baytlık nonce**, şifrelenmiş parçanın başına eklenir.

Tüm girdiler işlendikten sonra libarchive, herhangi bir standart araçla açılabilen tamamen geçerli bir **`.tar`** dosyası oluşturur.

## <span class="translation-source-anchor" id="8-her-şeyi-synodecrypt-ile-decrypt-edin"></span><span class="translation-source-anchor" id="8-decrypt-everything-with-synodecrypt"></span>8. synodecrypt ile her şeyin şifresini çözme

```bash
$ python3 synodecrypt.py SynologyPhotos-rtd1619b-1.7.0-0794.spk
[+] found matching keys (SPK)
[+] header signature verified
[+] 104 entries
[+] archive successfully decrypted → SynologyPhotos-rtd1619b-1.7.0-0794.tar

$ tar xf SynologyPhotos-rtd1619b-1.7.0-0794.tar
```

`synodecrypt` PAT/SPK’yi otomatik olarak algılar, doğru anahtarları yükler ve yukarıda açıklanan zincirin tamamını uygular.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="9-yaygın-tuzaklar"></span><span class="translation-source-anchor" id="9-common-pitfalls"></span>9. Yaygın hatalar

* `signature_key` ile `master_key` değerlerini **kesinlikle** yer değiştirmeyin – farklı amaçlara hizmet ederler.
* Her blokta (başlık ve veri) **nonce**, şifreli metinden *önce* gelir.
* Şifrelenmiş parçanın maksimum boyutu **0x400000 + 0x11**’dir (libsodium etiketi).
* Bir DSM nesli için oluşturulan arşivlerde, sonraki sürümde farklı sabit kodlanmış anahtarlara geçilebilir.

## <span class="translation-source-anchor" id="10-additional-tooling"></span>10. Ek araçlar

* [`patology`](https://github.com/sud0woodo/patology) – PAT arşivlerini ayrıştırır/dökümünü alır.<sup>[[3]](#references)</sup>
* [`synodecrypt`](https://github.com/synacktiv/synodecrypt) – PAT/SPK/diğerlerini şifrelerini çözer.<sup>[[2]](#references)</sup>
* [`libsodium`](https://github.com/jedisct1/libsodium) – XChaCha20-Poly1305 secretstream’in referans uygulaması.
* [`msgpack`](https://msgpack.org/) – başlık serileştirmesi.

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [Synology şifreli arşivlerinin çıkarılması – Synacktiv (Pwn2Own IE 2024)](https://www.synacktiv.com/publications/extraction-des-archives-chiffrees-synology-pwn2own-irlande-2024.html)
- [2] [GitHub’da synodecrypt](https://github.com/synacktiv/synodecrypt)
- [3] [GitHub’da patology](https://github.com/sud0woodo/patology)

{{#include ../../banners/hacktricks-training.md}}