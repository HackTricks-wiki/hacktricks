# <span class="translation-source-anchor" id="zips-tricks"></span>Хитрощі ZIP

{{#include ../../../banners/hacktricks-training.md}}

**Інструменти командного рядка** для роботи з **ZIP-файлами** необхідні для діагностики, відновлення та зламу ZIP-файлів. Ось кілька ключових утиліт:<sup>[[1]](#references)</sup>

- **`unzip`**: показує, чому ZIP-файл може не розпаковуватися.
- **`zipdetails -v`**: докладно аналізує поля формату ZIP-файлу.<sup>[[3]](#references)</sup>
- **`zipinfo`**: показує вміст ZIP-файлу, не розпаковуючи його.
- **`zip -F input.zip --out output.zip`** і **`zip -FF input.zip --out output.zip`**: намагаються відновити пошкоджені ZIP-файли.
- **[fcrackzip](https://github.com/hyc/fcrackzip)**: інструмент для словникових атак і перебору паролів ZIP; практична здійсненність залежить від простору пошуку паролів.<sup>[[15]](#references)</sup>

[Специфікація формату ZIP-файлів](https://pkware.cachefly.net/webdocs/casestudies/APPNOTE.TXT) містить докладну інформацію про структуру ZIP-файлів і відповідні стандарти.<sup>[[4]](#references)</sup>

У традиційних ZIP-файлах із захистом паролем зазвичай видно імена файлів і їхні розміри — на відміну від режимів шифрування заголовків, які підтримують RAR і 7z. Атака ZipCrypto з відомим відкритим текстом відновлює **внутрішні ключі шифрування**, але не обов’язково початковий пароль; цих ключів достатньо, щоб розшифрувати записи, зашифровані тим самим паролем.<sup>[[13]](#references)</sup> Для атаки потрібні відомі байти потоку **до шифрування**: для збереженого файла це байти вихідного файла, а для файла, стиснутого методом DEFLATE, — стиснуті байти, для відтворення яких може знадобитися точно відтворити результат стиснення.<sup>[[13]](#references)[[14]](#references)</sup> Практичний процес описано в статті [Атака ZIP із відомим відкритим текстом](../../../generic-hacking/brute-force.md#known-plaintext-zip-attack). Щоб ознайомитися з основами криптоаналізу, перегляньте [статтю](https://math.ucr.edu/~mike/zipattacks.pdf) та [покроковий розбір](https://www.hackthissite.org/articles/read/793).<sup>[[11]](#references)[[12]](#references)</sup> Ця атака ZipCrypto не застосовується до записів ZIP, зашифрованих за допомогою AES.<sup>[[13]](#references)</sup>

---

## <span class="translation-source-anchor" id="anti-reversing-tricks-in-apks-using-manipulated-zip-headers"></span>Прийоми захисту APK від зворотного аналізу за допомогою маніпуляцій із заголовками ZIP

Сучасні шкідливі програми-завантажувачі для Android використовують некоректні метадані ZIP, щоб порушити роботу статичних інструментів (jadx/apktool/unzip), водночас залишаючи APK придатним для встановлення на пристрої. Найпоширеніші прийоми:<sup>[[2]](#references)</sup>

- Імітація шифрування шляхом встановлення біта 0 прапорця загального призначення ZIP (GPBF)
- Зловживання великими або нестандартними полями Extra, щоб заплутати парсери
- Колізії імен файлів і каталогів, що приховують справжні артефакти (наприклад, каталог із назвою `classes.dex/` поруч зі справжнім файлом `classes.dex`)

### <span class="translation-source-anchor" id="1-fake-encryption-gpbf-bit-0-set-without-real-crypto"></span>1) Імітація шифрування (встановлено біт 0 GPBF) без справжнього шифрування

Symptoms:
- `jadx-gui` завершує роботу з помилками на кшталт:
  
  ```
  java.util.zip.ZipException: invalid CEN header (encrypted entry)
  ```
- `unzip` запитує пароль для основних файлів APK, хоча коректний APK не може містити зашифровані файли `classes*.dex`, `resources.arsc` або `AndroidManifest.xml`:
  
  ```bash
  unzip sample.apk
  [sample.apk] classes3.dex password:
    skipping: classes3.dex                          incorrect password
    skipping: AndroidManifest.xml/res/vhpng-xhdpi/mxirm.png  incorrect password
    skipping: resources.arsc/res/domeo/eqmvo.xml            incorrect password
    skipping: classes2.dex                          incorrect password
  ```

Виявлення за допомогою zipdetails:

```bash
zipdetails -v sample.apk | less
```

Перевірте прапорець загального призначення в локальних і центральних заголовках. Характерна ознака — встановлений біт 0 (шифрування), навіть для основних записів:

```
Extract Zip Spec      2D '4.5'
General Purpose Flag  0A09
  [Bit 0]   1 'Encryption'
  [Bits 1-2] 1 'Maximum Compression'
  [Bit 3]   1 'Streamed'
  [Bit 11]  1 'Language Encoding'
```

Евристика: якщо APK встановлюється та запускається на пристрої, але інструменти вважають основні записи «зашифрованими», значення GPBF було підмінено.

Щоб виправити це, очистьте біт 0 GPBF як у заголовках локальних файлів (LFH), так і в записах центрального каталогу (CD). Мінімальний редактор байтів:

<details>
<summary>Мінімальний засіб очищення біта GPBF</summary>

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

Має змінитися лише біт 0: наприклад, `0A09` стає `0A08`, а не `0000`. Цей мінімальний засіб шукає сигнатури заголовків у необроблених байтах, тому байти, схожі на сигнатури, усередині даних файлів можуть спричинити хибні збіги; працюйте з копією та перевірте список записів і заголовки в результаті, перш ніж використовувати його.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="2-largecustom-extra-fields-to-break-parsers"></span>2) Великі/нестандартні поля Extra для збоїв парсерів

Зловмисники заповнюють заголовки надмірно великими полями Extra та незвичними ідентифікаторами, щоб вивести з ладу декомпілятори. У реальних випадках там можна побачити вбудовані власні маркери (наприклад, рядки на кшталт `JADXBLOCK`).

Inspection:

```bash
zipdetails -v sample.apk | sed -n '/Extra ID/,+4p' | head -n 50
```

Приклади з практики: невідомі ідентифікатори, як-от `0xCAFE` («Java Executable») або `0x414A` («JA:»), із великими корисними даними.<sup>[[2]](#references)</sup>

Евристики DFIR:
- Сповіщайте, якщо поля Extra в основних записах (`classes*.dex`, `AndroidManifest.xml`, `resources.arsc`) мають незвично великий розмір.
- Вважайте невідомі ідентифікатори Extra в таких записах підозрілими.

Практичний спосіб усунення: перебудова архіву (наприклад, повторне пакування витягнутих файлів у ZIP) видаляє шкідливі поля Extra. Якщо інструменти відмовляються розпаковувати архів через фальшиве шифрування, спершу очистьте біт 0 GPBF, як описано вище, а потім перепакуйте:

```bash
mkdir /tmp/apk
unzip -qq normalized.apk -d /tmp/apk
(cd /tmp/apk && zip -qr ../clean.apk .)
```

### <span class="translation-source-anchor" id="3-filedirectory-name-collisions-hiding-real-artifacts"></span>3) Конфлікти імен файлів і каталогів (приховування справжніх артефактів)

ZIP-архів може містити і файл `X`, і каталог `X/`. Деякі засоби розпакування та декомпілятори плутаються й можуть накласти каталог на справжній файл або приховати його записом каталогу. Таке спостерігалося для записів, що конфліктують з основними іменами APK, як-от `classes.dex`.

Первинний аналіз і безпечне розпакування:

```bash
# List potential collisions (names that differ only by trailing slash)
zipinfo -1 sample.apk | awk '{n=$0; sub(/\/$/,"",n); print n}' | sort | uniq -d

# Extract while preserving the real files by renaming on conflict
unzip normalized.apk -d outdir
# When prompted:
# replace outdir/classes.dex? [y]es/[n]o/[A]ll/[N]one/[r]ename: r
# new name: unk_classes.dex
```

Програмне виявлення після виправлення:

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

Ідеї для виявлення командою захисту:
- Позначайте APK, у локальних заголовках яких указано шифрування (біт 0 GPBF = 1), але які встановлюються та запускаються.
- Позначайте великі поля Extra або поля з невідомими ідентифікаторами в основних записах (шукайте маркери на кшталт `JADXBLOCK`).
- Позначайте конфлікти шляхів (`X` і `X/`), зокрема для `AndroidManifest.xml`, `resources.arsc`, `classes*.dex`.

---

## <span class="translation-source-anchor" id="other-malicious-zip-tricks-20242026"></span>Інші шкідливі прийоми з ZIP (2024–2026)

### <span class="translation-source-anchor" id="concatenated-central-directories-multi-eocd-evasion"></span>Об’єднані центральні каталоги (ухилення за допомогою кількох EOCD)

Під час фішингової кампанії 2024 року зловмисники надіслали один файл, який насправді був **двома об’єднаними ZIP-файлами**. Кожен із них мав власний запис кінця центрального каталогу (EOCD) і центральний каталог. Різні засоби розпакування обробляли різні каталоги (7-Zip читав перший, а WinRAR — останній), даючи зловмисникам змогу приховувати корисне навантаження, яке показували лише деякі засоби; сканери, що перевіряють лише один каталог, можуть не виявити інший архів.<sup>[[5]](#references)[[6]](#references)</sup>

**Команди для первинного аналізу**

```bash
# Count EOCD signatures
binwalk -R "PK\x05\x06" suspect.zip
# Show EOCD records and their central-directory offsets
zipdetails --scan -v suspect.zip | grep -ni -A2 "end central"
```

Якщо виявлено кілька записів EOCD або попередження «дані після корисного навантаження», розділіть двійкові дані та перевірте кожну частину:

```bash
# Recover the second archive from its first local-file-header offset.
binwalk -R "PK\x03\x04" suspect.zip
# Adjust OFF to the second archive's local-header offset from that output.
OFF=123456
dd if=suspect.zip bs=1 skip="$OFF" of=tail.zip
7z l tail.zip   # list hidden content
```

### <span class="translation-source-anchor" id="quoted-overlap--overlapping-entry-bombs-non-recursive"></span>Бомби з перекриттям (без рекурсії)

ZIP-бомби з перекриттям створюють невелике **ядро** (сильно стиснений блок DEFLATE) і повторно використовують його в записах, що перекриваються. У варіантах із повним перекриттям кілька записів центрального каталогу вказують на один локальний заголовок, тоді як у варіантах із цитованим перекриттям локальні заголовки містяться всередині потоків DEFLATE; опублікована конструкція забезпечує коефіцієнт стиснення понад 28M:1 без вкладених архівів.<sup>[[7]](#references)</sup>

**Швидке виявлення (дубльовані зсуви LFH)**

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

**Обробка**
- Виконайте пробний обхід: `zipdetails -v file.zip | grep -n "Local Header Offset"` і порівняйте вказані зсуви локальних заголовків та діапазони стиснених даних; дубльовані зсуви вказують на варіанти з повним перекриттям.<sup>[[7]](#references)[[8]](#references)</sup>
- Перед розпакуванням обмежте парсером допустимий загальний розмір розпакованих даних і кількість записів; `zipinfo -t file.zip` показує загальні значення, але не встановлює меж безпеки.<sup>[[8]](#references)</sup>
- Якщо розпакування необхідне, виконуйте його в cgroup/VM з обмеженнями на процесор і диск (щоб уникнути збоїв через неконтрольоване розпакування).<sup>[[8]](#references)</sup>

---

### <span class="translation-source-anchor" id="local-header-vs-central-directory-parser-confusion"></span>Розбіжності між парсерами локального заголовка та центрального каталогу

Нещодавні дослідження диференційних парсерів показали, що неоднозначність ZIP і досі можна використовувати в сучасних ланцюжках інструментів. Основна ідея проста: одне програмне забезпечення довіряє **локальному заголовку файлу (LFH)** , а інше — **центральному каталогу (CD)**, тож один архів може показувати різним інструментам різні імена файлів, шляхи, коментарі, зсуви або набори записів.<sup>[[9]](#references)</sup>

Практичне використання в атаках:
- Змусити фільтр завантажень, антивірусне попереднє сканування чи валідатор пакунків побачити в CD безпечний файл, тоді як засіб розпакування використовує інше ім’я/шлях із LFH.
- Зловживати дубльованими іменами, записами, наявними лише в одній структурі, або неоднозначними метаданими шляхів Unicode (наприклад, додатковим полем Unicode Path від Info-ZIP `0x7075`), щоб різні парсери відтворювали різні структури каталогів.
- Поєднати це з обходом шляхів, щоб перетворити «нешкідливе» представлення архіву на примітив для запису під час розпакування. Про сторону розпакування див. [Обхід шляхів під час розпакування архівів](../../../generic-hacking/archive-extraction-path-traversal.md).

Первинний аналіз DFIR:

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

Доповніть його такими перевірками:

```bash
zipdetails -v suspect.zip | less
zipinfo -v suspect.zip | grep -E "file name|offset|comment"
```

Heuristics:
- Для обробки даних із підвищеними вимогами до безпеки відхиляйте або ізолюйте архіви, у яких імена LFH/CD не збігаються, є дубльовані імена файлів, кілька записів EOCD або кінцеві байти після останнього EOCD.<sup>[[9]](#references)[[10]](#references)</sup>
- Вважайте ZIP-архіви з незвичними додатковими полями шляхів Unicode або неузгодженими коментарями підозрілими, якщо різні інструменти по-різному відтворюють структуру каталогів після розпакування.<sup>[[4]](#references)[[9]](#references)</sup>
- Якщо аналіз важливіший за збереження вихідних байтів, після розпакування в ізольованому середовищі перепакуйте архів за допомогою суворого парсера й порівняйте отриманий список файлів із вихідними метаданими.

Це важливо не лише для екосистем пакунків: той самий клас неоднозначностей може приховувати корисне навантаження від поштових шлюзів, статичних сканерів і спеціалізованих конвеєрів обробки даних, які попередньо «заглядають» у вміст ZIP, перш ніж архів обробить інший засіб розпакування.<sup>[[9]](#references)</sup>

---





## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [Посібник із цифрової криміналістики CTF (блог Майка, категорія CTF)](https://michael-myers.github.io/blog/categories/ctf/)
- [2] [GodFather — частина 1 — багатоступеневий дропер (обхід реверс-інжинірингу APK ZIP)](https://shindan.io/blog/godfather-part-1-a-multistage-dropper)
- [3] [zipdetails (скрипт IO::Compress)](https://metacpan.org/dist/IO-Compress/view/bin/zipdetails)
- [4] [Специфікація формату файлів ZIP (PKWARE APPNOTE.TXT)](https://pkware.cachefly.net/webdocs/casestudies/APPNOTE.TXT)
- [5] [Гнучка структура ZIP-архівів, використана для непомітного приховування шкідливого ПЗ (Perception Point)](https://perception-point.io/news/flexible-structure-of-zip-archives-exploited-to-hide-malware-undetected/)
- [6] [Хакери приховують шкідливе ПЗ у новій ZIP-атаці — об’єднані центральні каталоги ZIP](https://www.tomshardware.com/tech-industry/cyber-security/hackers-bury-malware-in-new-zip-file-attack-combining-multiple-zips-into-one-bypasses-antivirus-protections)
- [7] [Краща ZIP-бомба (Девід Фіфілд, USENIX WOOT 2019)](https://www.usenix.org/system/files/woot19-paper_fifield_0.pdf)
- [8] [Розуміння ZIP-бомб: конструкція ядра з перекриттям/цитованим перекриттям](https://ubos.tech/news/understanding-zip-bombs-construction-risks-and-mitigation-2/)
- [9] [Мій ZIP — це не ваш ZIP: виявлення й використання семантичних розбіжностей між ZIP-парсерами (USENIX Security 2025)](https://www.usenix.org/conference/usenixsecurity25/presentation/you)
- [10] [Запобігання атакам через плутанину ZIP-парсерів у засобах встановлення пакетів Python](https://blog.pypi.org/posts/2025-08-07-wheel-archive-confusion-attacks/)
- [11] [ZIP-атаки зі скороченим обсягом відомого відкритого тексту (Майкл Стей, AccessData Corporation)](https://math.ucr.edu/~mike/zipattacks.pdf)
- [12] [Зламай цей сайт: реалістичне вебзавдання, рівень 15 (ZIP-атака на основі відомого відкритого тексту)](https://www.hackthissite.org/articles/read/793)
- [13] [Використання bkcrack](https://github.com/kimci86/bkcrack/blob/master/readme.md)
- [14] [Посібник із bkcrack на основі відомого відкритого тексту](https://github.com/kimci86/bkcrack/blob/master/example/tutorial.md)
- [15] [Репозиторій fcrackzip](https://github.com/hyc/fcrackzip)
{{#include ../../../banners/hacktricks-training.md}}
