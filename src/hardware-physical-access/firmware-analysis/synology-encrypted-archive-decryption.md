# <span class="translation-source-anchor" id="synology-patspk-encrypted-archive-decryption"></span>Розшифрування зашифрованих архівів Synology PAT/SPK

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>Огляд

Кілька пристроїв Synology (NAS на DSM/BSM, BeeStation, …) поширюють свої прошивки та пакети програм у **зашифрованих архівах PAT / SPK**. Ці архіви можна розшифрувати *офлайн*, використовуючи лише загальнодоступні файли для завантаження, завдяки жорстко закодованим ключам, вбудованим в офіційні бібліотеки для розпакування.

На цій сторінці покроково описано, як працює зашифрований формат і як повністю відновити відкритий **TAR**, що міститься в кожному пакеті. Процедура ґрунтується на дослідженні Synacktiv, виконаному під час Pwn2Own Ireland 2024, і реалізована у відкритому інструменті [`synodecrypt`](https://github.com/synacktiv/synodecrypt).<sup>[[1]](#references)</sup><sup>[[2]](#references)</sup>

> ⚠️ Формат абсолютно однаковий для архівів `*.pat` (оновлення системи) і `*.spk` (програма) — відрізняється лише пара вибраних жорстко закодованих ключів.

---

## <span class="translation-source-anchor" id="1-завантаження-архіву"></span><span class="translation-source-anchor" id="1-grab-the-archive"></span>1. Завантажте архів

Оновлення прошивки/програми зазвичай можна завантажити з загальнодоступного порталу Synology:

```bash
$ wget https://archive.synology.com/download/Os/BSM/BSM_BST150-4T_65374.pat
```

## <span class="translation-source-anchor" id="2-збереження-структури-pat-необовязково"></span><span class="translation-source-anchor" id="2-dump-the-pat-structure-optional"></span>2. Створити дамп структури PAT (необов’язково)

Образи `*.pat` самі є **пакетом cpio**, що містить кілька файлів (завантажувач, ядро, rootfs, пакети…). Безкоштовна утиліта [`patology`](https://github.com/sud0woodo/patology) зручна для перегляду цієї оболонки:<sup>[[3]](#references)</sup>

```bash
$ python3 patology.py --dump -i BSM_BST150-4T_65374.pat
[…]
$ ls
DiskCompatibilityDB.tar  hda1.tgz  rd.bin  packages/  …
```

Для `*.spk` можна одразу перейти до кроку 3.

## <span class="translation-source-anchor" id="3-витягування-бібліотек-розпакування-synology"></span><span class="translation-source-anchor" id="3-extract-the-synology-extraction-libraries"></span>3. Витягніть бібліотеки Synology для розпакування

Справжня логіка розшифрування міститься в:

* `/usr/syno/sbin/synoarchive`               → основна оболонка CLI
* `/usr/lib/libsynopkg.so.1`                 → викликає оболонку з інтерфейсу DSM
* `libsynocodesign.so`                       → **містить криптографічну реалізацію**

Обидва двійкові файли є в системному rootfs (`hda1.tgz`) **і** в стисненому init-rd (`rd.bin`). Якщо у вас є лише PAT, отримати їх можна так:

```bash
# rd.bin is LZMA-compressed CPIO
$ lzcat rd.bin | cpio -id 2>/dev/null
$ file usr/lib/libsynocodesign.so
usr/lib/libsynocodesign.so: ELF 64-bit LSB shared object, ARM aarch64, …
```

## <span class="translation-source-anchor" id="4-відновлення-жорстко-закодованих-ключів-get_keys"></span><span class="translation-source-anchor" id="4-recover-the-hard-coded-keys-get_keys"></span>4. Відновлення жорстко заданих ключів (`get_keys`)

У `libsynocodesign.so` функція `get_keys(int keytype)` просто повертає дві 128-бітні глобальні змінні для запитуваного сімейства архівів:<sup>[[1]](#references)</sup>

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

* **signature_key** → Відкритий ключ Ed25519, який використовується для перевірки заголовка архіву.
* **master_key**    → Кореневий ключ, який використовується для отримання ключа шифрування для кожного архіву.

Вам потрібно зняти дамп лише цих двох констант один раз для кожної основної версії DSM.

## <span class="translation-source-anchor" id="5-header-structure--signature-verification"></span>5. Структура заголовка та перевірка підпису

`synoarchive_open()` → `support_format_synoarchive()` → `archive_read_support_format_synoarchive()` виконує такі дії:<sup>[[1]](#references)</sup>

1. Зчитує магічне значення (3 байти) `0xBFBAAD` **або** `0xADBEEF`.
2. Зчитує 32-бітне значення `header_len` у форматі little-endian.
3. Зчитує `header_len` байтів і наступний **підпис Ed25519 розміром 0x40 байтів**.
4. Перебирає всі вбудовані відкриті ключі, доки `crypto_sign_verify_detached()` не завершиться успішно.
5. Декодує заголовок за допомогою **MessagePack**, отримуючи:

```python
[
  data: bytes,
  entries: [ [size: int, sha256: bytes], … ],
  archive_description: bytes,
  serial_number: [bytes],
  not_valid_before: int
]
```

`entries` надалі дає змогу libarchive перевіряти цілісність кожного файла під час його розшифрування.

## <span class="translation-source-anchor" id="6-отримання-sub-key-для-кожного-archive"></span><span class="translation-source-anchor" id="6-derive-the-per-archive-sub-key"></span>6. Отримання підключа для кожного архіву

З блоба `data`, що міститься в заголовку MessagePack:

* `subkey_id`  = little-endian `uint64` за зміщенням 0x10
* `ctx`        = 7 байтів за зміщенням 0x18

32-байтовий **ключ потоку** отримують за допомогою libsodium:

```c
crypto_kdf_derive_from_key(kdf_subkey, 32, subkey_id, ctx, master_key);
```

## <span class="translation-source-anchor" id="7-кастомний-backend-libarchive-synology"></span><span class="translation-source-anchor" id="7-synologys-custom-libarchive-backend"></span>7. Кастомний бекенд **libarchive** від Synology

Synology постачає пропатчений libarchive, який реєструє фейковий формат «tar», коли magic має значення `0xADBEEF`:<sup>[[1]](#references)</sup>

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

The decrypted `tar_hdr` is **класичний заголовок POSIX TAR**.

### spk_read_data()

```
while (remaining > 0):
    chunk_len = min(0x400000, remaining) + 0x11   # +tag
    buf   = archive_read_ahead(chunk_len)
    crypto_secretstream_xchacha20poly1305_pull(state, out, …, buf, chunk_len)
    remaining -= chunk_len - 0x11
```

Кожен **нанс довжиною 0x18 байтів** додається на початок зашифрованого фрагмента.

Після обробки всіх записів libarchive створює цілком коректний **`.tar`**, який можна розпакувати будь-яким стандартним інструментом.

## <span class="translation-source-anchor" id="8-decrypt-everything-with-synodecrypt"></span>8. Розшифрувати все за допомогою synodecrypt

```bash
$ python3 synodecrypt.py SynologyPhotos-rtd1619b-1.7.0-0794.spk
[+] found matching keys (SPK)
[+] header signature verified
[+] 104 entries
[+] archive successfully decrypted → SynologyPhotos-rtd1619b-1.7.0-0794.tar

$ tar xf SynologyPhotos-rtd1619b-1.7.0-0794.tar
```

`synodecrypt` автоматично визначає PAT/SPK, завантажує відповідні ключі та застосовує весь описаний вище ланцюжок.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="9-common-pitfalls"></span>9. Типові помилки

* **Не** міняйте місцями `signature_key` і `master_key` — вони виконують різні функції.
* **Nonce** для кожного блоку (заголовка та даних) іде *перед* шифротекстом.
* Максимальний розмір зашифрованого фрагмента — **0x400000 + 0x11** (тег libsodium).
* Архіви, створені для одного покоління DSM, у наступному випуску можуть переключитися на інші жорстко задані ключі.

## <span class="translation-source-anchor" id="10-additional-tooling"></span>10. Додаткові інструменти

* [`patology`](https://github.com/sud0woodo/patology) – розбір/дамп архівів PAT.<sup>[[3]](#references)</sup>
* [`synodecrypt`](https://github.com/synacktiv/synodecrypt) – розшифрування PAT/SPK/інших форматів.<sup>[[2]](#references)</sup>
* [`libsodium`](https://github.com/jedisct1/libsodium) – еталонна реалізація secretstream на основі XChaCha20-Poly1305.
* [`msgpack`](https://msgpack.org/) – серіалізація заголовка.

## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [Вилучення зашифрованих архівів Synology – Synacktiv (Pwn2Own IE 2024)](https://www.synacktiv.com/publications/extraction-des-archives-chiffrees-synology-pwn2own-irlande-2024.html)
- [2] [synodecrypt на GitHub](https://github.com/synacktiv/synodecrypt)
- [3] [patology на GitHub](https://github.com/sud0woodo/patology)

{{#include ../../banners/hacktricks-training.md}}