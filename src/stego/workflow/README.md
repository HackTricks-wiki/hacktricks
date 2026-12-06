# <span class="translation-source-anchor" id="stego-workflow"></span>Робочий процес стеганографічного аналізу

{{#include ../../banners/hacktricks-training.md}}

Більшість завдань зі стеганографії розв’язуються швидше завдяки систематичному аналізу, а не випадковому перебору інструментів.

## <span class="translation-source-anchor" id="core-flow"></span>Основний алгоритм

### <span class="translation-source-anchor" id="quick-triage-checklist"></span>Короткий контрольний список для первинного аналізу

Мета — швидко відповісти на два запитання:

1. Який насправді контейнер або формат?
2. Де міститься корисне навантаження: у метаданих, доданих байтах, вбудованих файлах чи стеганографічному вмісті?

#### <span class="translation-source-anchor" id="1-identify-the-container"></span>1) Визначте контейнер

```bash
file target
ls -lah target
```

Якщо `file` і розширення не збігаються, перевірте сигнатуру, а не покладайтеся на суфікс. `file` також використовує евристики, тому його можуть збити з пантелику некоректні або поліглотні дані. За потреби розглядайте поширені формати як контейнери (наприклад, документи OOXML є ZIP-пакетами).<sup>[[2]](#references)</sup>

#### <span class="translation-source-anchor" id="2-look-for-metadata-and-obvious-strings"></span>2) Перевірте метадані й очевидні рядки

```bash
exiftool target
strings -n 6 target | head
strings -n 6 target | tail
```

Спробуйте кілька кодувань:

```bash
strings -e l -n 6 target | head
strings -e b -n 6 target | head
```

#### <span class="translation-source-anchor" id="3-check-for-appended-data--embedded-files"></span>3) Перевірте, чи є додані дані або вбудовані файли

```bash
binwalk target
binwalk -e target
```

Якщо вилучення не вдалося, але виявлено сигнатури, вручну виріжте дані за зсувами за допомогою `dd` і повторно запустіть `file` для вирізаного фрагмента.

Якщо початковий матеріал — образ диска, а не відновлений файл, спершу скористайтеся [криміналістичними інструментами для вирізання та відновлення файлів](../../generic-methodologies-and-resources/basic-forensic-methodology/partitions-file-systems-carving/file-data-carving-recovery-tools.md), щоб відновити файли-кандидати; потім продовжте цей робочий процес для кожного файлу.

#### <span class="translation-source-anchor" id="4-if-image"></span>4) Якщо це зображення

- Перевірте аномалії: `magick identify -verbose file`
- Для PNG/BMP перегляньте бітові площини та молодші біти (LSB): `zsteg -a file.png`
- Перевірте структуру PNG: `pngcheck -v file.png`
- Якщо вміст може виявитися після перетворення каналів або площин, застосуйте візуальні фільтри (Stegsolve / StegoVeritas).

#### <span class="translation-source-anchor" id="5-if-audio"></span>5) Якщо це аудіо

- Спершу перегляньте спектрограму (Sonic Visualiser).
- Декодуйте потоки або перевірте їх: `ffmpeg -v info -i file -f null -`
- Якщо аудіо нагадує структуровані тони, спробуйте декодувати DTMF.

### <span class="translation-source-anchor" id="bread-and-butter-tools"></span>Основні інструменти

Вони допомагають виявляти найпоширеніші випадки на рівні контейнерів: метадані, дописані байти та вбудовані файли, замасковані розширенням.<sup>[[1]](#references)[[3]](#references)</sup>

#### Binwalk

```bash
binwalk file
binwalk -e file
binwalk --dd '.*' file
```

Репозиторій: https://github.com/ReFirmLabs/binwalk

#### Foremost

```bash
foremost -i file
```

Репозиторій проєкту: `korczis/foremost`.<sup>[[4]](#references)</sup>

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

### <span class="translation-source-anchor" id="containers-appended-data-and-polyglot-tricks"></span>Контейнери, дописані дані та поліглотні трюки

У багатьох стеганографічних завданнях трапляються зайві байти після коректного файла або вбудовані архіви, замасковані розширенням.

#### <span class="translation-source-anchor" id="appended-payloads"></span>Дописані дані

Багато форматів ігнорують кінцеві байти. До контейнера зображення чи аудіо можна дописати ZIP, PDF або скрипт.

Швидкі перевірки:

```bash
binwalk file
tail -c 200 file | xxd
```

Якщо відоме зміщення, витягніть дані за допомогою `dd`:

```bash
dd if=file of=carved.bin bs=1 skip=<offset>
file carved.bin
```

#### <span class="translation-source-anchor" id="magic-bytes"></span>Сигнатурні байти

Якщо `file` не може визначити формат, пошукайте сигнатурні байти за допомогою `xxd` і порівняйте їх із відомими сигнатурами:

```bash
xxd -g 1 -l 32 file
```

#### <span class="translation-source-anchor" id="zip-in-disguise"></span>Замаскований ZIP

Спробуйте `7z` і `unzip`, навіть якщо розширення не вказує на ZIP:

```bash
7z l file
unzip -l file
```

### <span class="translation-source-anchor" id="near-stego-oddities"></span>Дивні суміжні випадки

Корисні посилання на способи, які часто трапляються поруч зі стеганографією (QR-коди з двійкових даних, шрифт Брайля тощо).

#### <span class="translation-source-anchor" id="qr-codes-from-binary"></span>QR-коди з двійкових даних

Якщо довжина двійкового блока є повним квадратом, це можуть бути необроблені пікселі зображення або QR-коду.

```python
import math
math.isqrt(2500)  # 50
```

Інструмент для перетворення двійкових даних на зображення:

- Двійковий аналізатор зображень dCode.<sup>[[5]](#references)</sup>

#### <span class="translation-source-anchor" id="braille"></span>Шрифт Брайля

- Перекладач шрифту Брайля Branah.<sup>[[6]](#references)</sup>

Більше збірок утиліт для стеганографії та ресурсів, присвячених окремим методам, дивіться в комплектному наборі інструментів для стеганографії та кураторському списку 0xRick.<sup>[[1]](#references)[[7]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [DominicBreuker/stego-toolkit — Docker-образ із найпопулярнішими інструментами стеганографії в одному комплекті](https://github.com/DominicBreuker/stego-toolkit)
- [2] [Daston та ін. — ECMA-376 Open Packaging Conventions](https://ecma-international.org/publications-and-standards/standards/ecma-376/)
- [3] [ReFirmLabs/binwalk](https://github.com/ReFirmLabs/binwalk)
- [4] [korczis/foremost](https://github.com/korczis/foremost)
- [5] [dCode — двійковий аналізатор зображень](https://www.dcode.fr/binary-image)
- [6] [Branah — перекладач шрифту Брайля](https://www.branah.com/braille-translator)
- [7] [0xRick — ресурси зі стеганографії](https://0xrick.github.io/lists/stego/)

{{#include ../../banners/hacktricks-training.md}}
