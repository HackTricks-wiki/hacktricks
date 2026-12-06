# <span class="translation-source-anchor" id="filedata-carving--recovery-tools"></span>Інструменти для карвінгу та відновлення файлів і даних

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="carving--recovery-tools"></span>Інструменти для карвінгу та відновлення

Завжди виконуйте карвінг із **перевіреної копії**, а не з оригінального пристрою. Див. [Отримання та монтування образу](../image-acquisition-and-mount.md), щоб ознайомитися з процесами отримання даних лише для читання та хешування.

Більше інструментів у [https://github.com/Claudio-C/awesome-datarecovery](https://github.com/Claudio-C/awesome-datarecovery)

### Autopsy

Найпоширеніший інструмент для вилучення файлів з образів у криміналістиці — [**Autopsy**](https://www.autopsy.com/download/). Завантажте й установіть його, а потім запустіть обробку файлу, щоб знайти «приховані» файли. Зверніть увагу: Autopsy призначений для роботи з образами дисків та іншими типами образів, але не зі звичайними файлами.

### Binwalk <a href="#binwalk" id="binwalk"></a>

**Binwalk** — це інструмент для аналізу двійкових файлів і пошуку вбудованого вмісту. **Binwalk v3** — переписана мовою Rust версія з автоматичним вилученням (`-e`), карвінгом відомих і невідомих об’єктів (`-c`), рекурсивним скануванням/скануванням «матрьошкою» (`-M`) і налаштовуваними робочими потоками. Проєкт рекомендує збірку Docker, якщо потрібні всі зовнішні засоби вилучення; `cargo install binwalk` встановлює CLI на Rust, але не ці зовнішні залежності.<sup>[[11]](#references)</sup>

**Корисні команди v3**:

```bash
cargo install binwalk                 # CLI only; install extractors separately
binwalk firmware.bin                  # Identify embedded content
binwalk -e firmware.bin               # Extract recognised objects
binwalk -c -d carved firmware.bin     # Carve known and unknown objects
binwalk -Me -d extracted firmware.bin # Extract and recursively scan results
binwalk -e -l results.json firmware.bin
```

Застарілий рецепт для v2 `--dd='.*'` **не** є еквівалентом `-c` у v3; перш ніж використовувати старі команди з CTF/звітів, перевірте `binwalk --version`.<sup>[[11]](#references)</sup>

⚠️  **Примітка щодо безпеки** – Версії від **2.1.2b до 2.3.3** уразливі до **обходу шляху** (CVE-2022-4510); в рекомендації не вказано виправленої версії pip. Не вилучайте ненадійні зразки за допомогою вразливих версій або ізолюйте інструмент у контейнері/під непривілейованим UID.<sup>[[4]](#references)</sup>

### Foremost

Ще один поширений інструмент для пошуку прихованих файлів — **foremost**. Файл конфігурації foremost розташований у `/etc/foremost.conf`. Якщо потрібно шукати лише певні файли, розкоментуйте відповідні рядки. Якщо нічого не розкоментувати, foremost шукатиме типи файлів, налаштовані за замовчуванням.

```bash
sudo apt-get install foremost
foremost -v -i file.img -o output
# Discovered files will appear inside the folder "output"
```

### **Scalpel**

**Scalpel** — ще один інструмент для пошуку й вилучення **файлів, вбудованих у файл**. Для цього потрібно розкоментувати в файлі конфігурації (_/etc/scalpel/scalpel.conf_) типи файлів, які потрібно вилучити.

```bash
sudo apt-get install scalpel
scalpel file.img -o output
```

### <span class="translation-source-anchor" id="scalpel3-fragmented-carving"></span>Фрагментований карвінг у Scalpel3

Коли відновлення спочатку за метаданими та карвери суміжних даних не можуть повністю відновити розділені файли, **Scalpel3** може зібрати підтримувані формати за допомогою валідаторів файлів/блоків. Це окрема кодова база, не пов’язана із застарілою командою `scalpel` вище. Спочатку створіть необхідну для нього карту блоків, використовуючи **той самий розмір блока** , що й для карвінгу; якщо відомий розмір кластера файлової системи, отримайте його за допомогою `fsstat`, або визначте обґрунтоване значення до сканування образу розділу. Запускайте інструмент лише на перевіреній копії, а результати зберігайте на окремому томі.<sup>[[13]](#references)[[14]](#references)[[15]](#references)</sup>

```bash
git clone https://github.com/nolaforensix/scalpel3-release.git
cd scalpel3-release && ./init_scalpel3.sh && cd src
./crblockmap -q 4096 /evidence/partition.img /analysis/partition.blockmap
./scalpel3 -Y cpu -q 4096 -w -b -o /analysis/scalpel3 \
  /evidence/partition.img /analysis/partition.blockmap
```

Замініть `4096` вибраним розміром блока. Параметр `-w` зберігає як перевірені, так і **ПЕРСПЕКТИВНІ** кандидати, а `-b` записує вектори блоків, які допомагають перевірити структуру відновлених даних. Файл у категорії «ПЕРСПЕКТИВНІ» або файл зі знайомим розширенням — це ще не доказ повного відновлення; перевірте вміст перед використанням.<sup>[[13]](#references)[[14]](#references)</sup> Щоб перед карвінгом знайти видалені розділи або проміжки, див. [Пошук даних за межами перелічених розділів](./#finding-data-outside-listed-partitions).

### <span class="translation-source-anchor" id="bulk-extractor-2x"></span>Масовий екстрактор 2.x   

Цей інструмент входить до Kali, але його можна знайти тут: <https://github.com/simsong/bulk_extractor>

Bulk Extractor може сканувати образ носія з доказами та паралельно вирізати **фрагменти pcap**, **мережеві артефакти (URL-адреси, домени, IP-адреси, MAC-адреси, електронні адреси)** та багато інших об’єктів **за допомогою кількох сканерів**.

У випуску v2.1.1 описано збірку за допомогою Autotools і параметр `-S jpeg_carve_mode=2` для вирізання всіх суміжних JPEG-зображень.<sup>[[2]](#references)</sup>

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

Доданий до комплекту скрипт `bulk_diff.py` порівнює результати двох запусків bulk_extractor, а `bulk_extractor_reader.py` читає звіт і файли з даними про знайдені об’єкти.<sup>[[3]](#references)</sup>

### PhotoRec

Його можна знайти тут: <https://www.cgsecurity.org/wiki/TestDisk_Download>

Він доступний у версіях із графічним інтерфейсом і командним рядком. Ви можете вибрати **типи файлів** , які має шукати PhotoRec.

![Запустіть усі сканери, агресивно вирізайте JPEG-зображення та створіть bodyfile — PhotoRec: доступний у версіях із графічним інтерфейсом і командним рядком. Ви можете вибрати типи файлів, які має шукати PhotoRec](<../../../images/image (242).png>)

### <span class="translation-source-anchor" id="the-sleuth-kit-tsk_recover-metadata-first"></span>The Sleuth Kit `tsk_recover` (спочатку метадані)

Перш ніж вирізати дані за сигнатурами, спробуйте відновлення з урахуванням файлової системи, якщо метадані тому ще можна розібрати. За замовчуванням `tsk_recover` експортує лише незайняті файли; `-a` вибирає зайняті файли, а `-e` експортує обидва типи. Для образу всього диска передайте до `-o` **початковий сектор** розділу з `mmls` (не перетворюйте його на байти). Якщо вхідний файл уже є образом розділу, не вказуйте `-o`.<sup>[[12]](#references)</sup>

```bash
sudo apt install sleuthkit
mmls disk.img                         # Note the partition start sector, e.g. 2048
mkdir recovered-deleted recovered-all
tsk_recover -o 2048 disk.img recovered-deleted/
tsk_recover -e -o 2048 disk.img recovered-all/
```

Цей етап може зберегти імена й шляхи, отримані з файлової системи, які неможливо відновити вирізанням за заголовками й кінцевими маркерами; потім запустіть Foremost, Scalpel або PhotoRec для записів, метадані яких відсутні або непридатні до використання.<sup>[[12]](#references)</sup>

### <span class="translation-source-anchor" id="ddrescue--ddrescueview-imaging-failing-drives"></span>ddrescue + ddrescueview (створення образу з несправних дисків)

Якщо фізичний диск нестабільний, найкраще спочатку **створити його образ** і запускати інструменти вирізання лише для образу. `ddrescue` (проєкт GNU) призначений для надійного копіювання пошкоджених дисків із веденням журналу нечитабельних секторів.

```bash
sudo apt install gddrescue ddrescueview   # On Debian-based systems
# First pass – try to get as much data as possible without retries
sudo ddrescue -f -n /dev/sdX suspect.img suspect.log
# Second pass – aggressive, 3 retries on the remaining bad areas
sudo ddrescue -d -r3 /dev/sdX suspect.img suspect.log

# Visualise the status map (green=good, red=bad)
 ddrescueview suspect.log
```

Параметр **`--cluster-size`** визначає, скільки секторів копіюється за раз; менші значення можуть допомогти під час роботи з повільними дисками.<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="extundelete--ext4magic-ext-34-undelete"></span>Extundelete / Ext4magic (відновлення видалених файлів EXT 3/4)

Якщо вихідна файлова система базується на Linux EXT, можливо, вдасться відновити нещодавно видалені файли **без повного вирізання**; ці інструменти, що працюють із журналом, призначені для відмонтованої файлової системи або образу лише для читання.<sup>[[8]](#references)[[9]](#references)</sup>

```bash
# Attempt journal-based undelete (metadata must still be present)
extundelete disk.img --restore-all

# Multi-stage recovery from an ext4 image
ext4magic disk.img -M -d ./recovered
```

> **Примітка щодо сумісності** — ext4magic більше не розвивається; на сторінці проєкту зазначено, що поточні файлові системи з ним уже несумісні.<sup>[[10]](#references)</sup>

> 🛈 Якщо файлову систему було змонтовано після видалення, блоки даних могли вже бути повторно використані — у такому разі все одно потрібне належне вирізання (Foremost/Scalpel).

### <span class="translation-source-anchor" id="binvis"></span>Візуалізація бінарних файлів

Перегляньте [код](https://code.google.com/archive/p/binvis/) і [вебінструмент](https://binvis.io/#/).

#### <span class="translation-source-anchor" id="features-of-binvis"></span>Можливості BinVis

- Візуальний та інтерактивний **переглядач структури**
- Кілька графіків для різних фокусних точок
- Зосередження на частинах зразка
- **Пошук рядків і ресурсів**, наприклад, у виконуваних файлах PE або ELF
- Отримання **шаблонів** для криптоаналізу файлів
- **Виявлення** пакувальників або алгоритмів кодування
- **Виявлення** стеганографії за шаблонами
- **Візуальне** порівняння двійкових файлів

BinVis — чудова **відправна точка для знайомства з невідомою ціллю** у сценарії аналізу за принципом чорної скриньки.

Після відновлення підозрілого файла дотримуйтеся [процесу первинного аналізу стеганографії](../../../stego/workflow/README.md#quick-triage-checklist), щоб відрізнити вбудовані файли або дописані байти від приховування на рівні вмісту.

## <span class="translation-source-anchor" id="specific-data-carving-tools"></span>Спеціалізовані інструменти для вилучення даних

### FindAES

Шукає ключі AES за їхніми розкладами ключів. Здатний знаходити ключі довжиною 128, 192 і 256 біт, зокрема ті, що використовуються у TrueCrypt і BitLocker.

Завантажити [тут](https://sourceforge.net/projects/findaes/).

### <span class="translation-source-anchor" id="yara-x-triaging-carved-artefacts"></span>YARA-X (первинний аналіз вилучених артефактів)

[YARA-X](https://github.com/VirusTotal/yara-x) — це переписана мовою Rust версія YARA, представлена у 2024 році; VirusTotal повідомляє, що деякі правила з регулярними виразами та складними циклами можуть виконуватися значно швидше.<sup>[[5]](#references)</sup> Інтерфейс командного рядка має назву `yr`, а команда `scan` підтримує рекурсивне сканування, налаштування кількості потоків і виведення метаданих.<sup>[[6]](#references)</sup>

```bash
# Scan every carved object produced by bulk_extractor
yr scan --recursive --threads 8 --print-meta rules/index.yar out_folder/
```

## <span class="translation-source-anchor" id="complementary-tools"></span>Допоміжні інструменти

За допомогою [**viu** ](https://github.com/atanunq/viu)можна переглядати зображення в терміналі.  \
Інструмент командного рядка Linux **pdftotext** дає змогу перетворювати PDF на текст і читати його.







## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [Примітки до випуску Autopsy 4.21](https://github.com/sleuthkit/autopsy/releases/tag/autopsy-4.21.0)
- [2] [Файл README bulk_extractor v2.1.1](https://github.com/simsong/bulk_extractor/blob/v2.1.1/README.md)
- [3] [Файл README інструментів bulk_extractor для Python](https://raw.githubusercontent.com/simsong/bulk_extractor/v2.1.1/python/README.txt)
- [4] [Обхід каталогів у binwalk (CVE-2022-4510) — база даних рекомендацій GitHub](https://github.com/advisories/GHSA-3cm8-v4mc-gppg)
- [5] [YARA померла, хай живе YARA-X — блог VirusTotal](https://blog.virustotal.com/2024/05/yara-is-dead-long-live-yara-x.html)
- [6] [Команди CLI YARA-X](https://virustotal.github.io/yara-x/docs/cli/commands/)
- [7] [Посібник GNU ddrescue](https://www.gnu.org/software/ddrescue/manual/ddrescue_manual.html)
- [8] [extundelete](https://extundelete.sourceforge.net/)
- [9] [Посібник ext4magic](https://ext4magic.sourceforge.net/manpage_en.html)
- [10] [Стан проєкту ext4magic](https://sourceforge.net/projects/ext4magic/)
- [11] [Файл README Binwalk v3](https://github.com/ReFirmLabs/binwalk/blob/master/README.md)
- [12] [The Sleuth Kit: посібник tsk_recover](https://sleuthkit.org/sleuthkit/man/tsk_recover.html)
- [13] [Файл README Scalpel3](https://github.com/nolaforensix/scalpel3-release/blob/main/README.md)
- [14] [Посібник Scalpel3](https://github.com/nolaforensix/scalpel3-release/blob/main/man/scalpel3.1)
- [15] [Процес тестування Scalpel3](https://github.com/nolaforensix/scalpel3-release/blob/main/src/TESTS/cmdline.test)
{{#include ../../../banners/hacktricks-training.md}}
